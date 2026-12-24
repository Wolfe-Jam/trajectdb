//! v1.8.0 Red-Team Cluster, Consensus, WAL & Engine Hardening Regression Suite (Bugs #1-#15).
//!
//! Covers every verified P0/P1 vulnerability fixed on `wt_fix_consensus_wal_engine`:
//! 1. WAL AEAD `wal_frame_aad(lsn, record_type)`, `FlushMarker` authentication & `verify_integrity` parity.
//! 2. WAL archive `scan_segment_max_lsn`, atomic temp+rename archival, and active `wal/` dedup priority.
//! 3. WAL mid-segment bit-flip / length corruption failing closed vs. EOF torn-tail & torn-header repair.
//! 4. WAL replay of `GdprPurgeUser`/`GdprPurgeTrace` preserving post-purge flushed segments and inline
//!    `RebalancePruneSpans` preserving post-prune WAL spans.
//! 5. GDPR / Delete serialization against off-lock S3 publish (`s3_publish_lock`) without deadlock.
//! 6. `AutoTenantCompactor` updating `tier_manager` after segment repack commit.
//! 7. `refresh_object_store_manifest` unmounting retired remote Eval LSM SSTs when `manifest.eval_ssts` empties.
//! 8. Async WAL replication persisting `wal/REPLICATED_LSN` across restart, replaying ALL 33 `WalRecordType`s,
//!    and hydrating/re-interning Merkle-DAG span payloads on followers.
//! 9. `is_superuser` RLS custom-table write-scope enforcement (no `can_admin` bypass) & local admin path
//!    sandboxing (`backup_to`, `restore_pitr`, `archive_to_tape`, `restore_from_tape`, `export_iceberg_v2`).
//! 10. Raft `InstallSnapshot` crash term monotonicity & `step_down` clearing stale `leader_id`.
//! 11. Multi-Raft poison-pill deterministic apply errors (`InsertCustomRows` on dropped table) advancing
//!     `applied_index` without bricking the shard.
//! 12. Multi-Raft snapshot compaction preserving custom tables, isolating `export_hydrated_spans_page_for_key`,
//!     fsyncing chunk dirs before `compact_log`, and eliminating `owned_traces.state` clobber races.
//! 13. `reset_election_deadline` not refreshing `last_leader_contact`, `sent_at` lease accounting, and
//!     control-plane `has_fresh_quorum()` failing closed when quorum is lost.
//! 14. `CoordinatorClickHouseHandler` session credentials survive >256 subsequent logins,
//!     fail-closed 401 on missing credentials, and non-constant SQL `INSERT` invalidating `CoordQueryCache`.
//! 15. `purge_trace_scores_batch` eliminating 2x scores on live shard rebalance & isolated `export_id`
//!     + control-plane coordinated rebalance cutover.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    spawn_coordinator, spawn_coordinator_with_config, CoordinatorApiKeyPolicy,
    CoordinatorClickHouseHandler, CoordinatorConfig,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
    ShardRaftGroup, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::{
    AppendEntriesReq, InstallSnapshotReq, RaftLogEntry, RaftNode, RaftRole, RequestVoteReq,
};
use trajectdb::cluster::raft_net::{ClusterCatalogCommand, NetworkedRaftNode, RaftNetConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{AuthenticatedPrincipal, DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{
    DatasetItem, DatasetSnapshot, EvalScore, Experiment, ReplayCheckpoint, ScoreSource,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};
use trajectdb::robotics::{PlanGraph, PlanStep, SensorFrame};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::compactor::{AutoTenantCompactorConfig, ManifestCatalog};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::object_store::InMemoryObjectStore;
use trajectdb::storage::wal::{
    read_wal_history_up_to, scan_segment_max_lsn, wal_frame_aad, SyncMode, WalEntry, WalRecordType,
    WriteAheadLog,
};

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v180_rt_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test tempdir");
    dir
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().to_string()
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut hdrs = String::new();
    for (k, v) in extra_headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

fn make_span(tid: TraceId, user: &str, text: &str) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        user_id: user.to_string(),
        agent_name: "redteam-agent".to_string(),
        name: "llm_step".to_string(),
        kind: SpanKind::Llm,
        provider: "anthropic".to_string(),
        model: "claude-4-sonnet".to_string(),
        output_text: text.to_string(),
        start_ns: now_unix_nanos(),
        end_ns: now_unix_nanos() + 1_000_000,
        ..Span::default()
    }
}

fn make_score(tid: TraceId, name: &str, val: f64, id: &str) -> EvalScore {
    let now = now_unix_nanos();
    EvalScore {
        score_id: id.to_string(),
        trace_id: tid,
        span_id: None,
        name: name.to_string(),
        value_num: Some(val),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".to_string(),
        rationale: "redteam-test".to_string(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now,
        version_ns: now,
    }
}

fn json_first_i64(body: &str) -> Option<i64> {
    let v = json::parse(body).ok()?;
    let first_row = v.get("rows")?.as_array()?.first()?;
    match first_row {
        JsonValue::Array(arr) => arr.first()?.as_i64(),
        JsonValue::Object(map) => map.values().next()?.as_i64(),
        _ => None,
    }
}

/// Recompute a WAL frame's CRC32C after mutating `raw` at frame starting at `frame_pos`.
fn recompute_wal_frame_crc(raw: &mut [u8], frame_pos: usize) {
    let body_len = u32::from_le_bytes(raw[frame_pos..frame_pos + 4].try_into().unwrap()) as usize;
    let body = &raw[frame_pos + 8..frame_pos + 8 + body_len];
    let crc = crc32c(body);
    raw[frame_pos + 4..frame_pos + 8].copy_from_slice(&crc.to_le_bytes());
}

// =================================================================================================
// Bug #1: WAL AEAD authenticates `record_type` + `FlushMarker` + `verify_integrity` AAD parity
// =================================================================================================
#[test]
fn test_bug01_wal_aead_record_type_flush_marker_and_verify() {
    let dir = tmp_dir("bug01_wal_aead");
    let key = [0xA5u8; 32];
    let kr = KeyRing::new(1, key);

    // Verify canonical 9-byte AAD layout matches `lsn_le || [record_type as u8]`
    let aad = wal_frame_aad(42, WalRecordType::FlushMarker);
    assert_eq!(&aad[0..8], &42u64.to_le_bytes());
    assert_eq!(aad[8], WalRecordType::FlushMarker as u8);

    // 1. Encrypted TrajectDb flush writes encrypted FlushMarker -> verify_integrity() MUST pass!
    let db_dir = dir.join("enc_db");
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.key_ring = Some(kr.clone());
        let db = TrajectDb::open(cfg).expect("open encrypted db");
        let sp = make_span(TraceId::new_random(), "alice", "encrypted secret payload");
        db.ingest_spans(vec![sp]).expect("ingest encrypted span");
        db.flush().expect("flush encrypted db (writes encrypted FlushMarker)");
        let scrub = db.verify_integrity().expect("verify_integrity");
        assert!(
            scrub.corruptions_found.is_empty(),
            "encrypted WAL (including FlushMarker) must pass verify_wal_segment_file: {:?}",
            scrub.corruptions_found
        );
    }

    // 2. Flipping `record_type` byte with recomputed CRC32C MUST fail AEAD decryption!
    let wal_dir1 = dir.join("wal_rtype_flip");
    {
        let (mut wal, _, _) =
            WriteAheadLog::open_with_keyring(&wal_dir1, 1024 * 1024, SyncMode::Always, Some(kr.clone()))
                .unwrap();
        assert_eq!(wal.append(WalRecordType::Span, b"payload-1").unwrap(), 1);
    }
    let seg1 = wal_dir1.join("wal_00000001.log");
    {
        let mut raw = fs::read(&seg1).unwrap();
        // Frame starts at byte 8; body starts at 16; body[0..8] is LSN; body[8] (offset 24) is record_type!
        assert_eq!(raw[24], WalRecordType::Span as u8);
        raw[24] = WalRecordType::EvalPut as u8;
        recompute_wal_frame_crc(&mut raw, 8);
        fs::write(&seg1, &raw).unwrap();
    }
    let reopen1 =
        WriteAheadLog::open_with_keyring(&wal_dir1, 1024 * 1024, SyncMode::Always, Some(kr.clone()));
    assert!(
        reopen1.is_err(),
        "tampering WAL record_type byte (even with valid CRC32C) MUST fail AEAD auth"
    );

    // 3. Tampering a `FlushMarker` payload (or injecting plaintext FlushMarker) MUST fail AEAD auth!
    let wal_dir2 = dir.join("wal_flush_tamper");
    {
        let (mut wal, _, _) =
            WriteAheadLog::open_with_keyring(&wal_dir2, 1024 * 1024, SyncMode::Always, Some(kr.clone()))
                .unwrap();
        assert_eq!(
            wal.append(WalRecordType::FlushMarker, &10u64.to_le_bytes())
                .unwrap(),
            1
        );
    }
    let seg2 = wal_dir2.join("wal_00000001.log");
    {
        let mut raw = fs::read(&seg2).unwrap();
        // Verify stored payload is AEAD-encrypted (longer than 8-byte raw u64!)
        let body_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        assert!(
            body_len > 9 + 8,
            "FlushMarker must be AEAD-encrypted when KeyRing is configured"
        );
        // Flip last ciphertext/tag byte and recompute CRC32C
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        recompute_wal_frame_crc(&mut raw, 8);
        fs::write(&seg2, &raw).unwrap();
    }
    let reopen2 =
        WriteAheadLog::open_with_keyring(&wal_dir2, 1024 * 1024, SyncMode::Always, Some(kr));
    assert!(
        reopen2.is_err(),
        "tampered FlushMarker ciphertext MUST fail AEAD authentication"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #2: `scan_segment_max_lsn`, atomic WAL archive copy, and active `wal/` priority over archive
// =================================================================================================
#[test]
fn test_bug02_wal_archive_scan_max_lsn_and_active_priority() {
    let dir = tmp_dir("bug02_wal_archive");
    let wal_dir = dir.join("wal");
    let archive_dir = dir.join("wal_archive");
    let kr = KeyRing::new(1, [0x33u8; 32]);

    {
        let (mut wal, _, _) =
            WriteAheadLog::open_with_keyring(&wal_dir, 1024 * 1024, SyncMode::Always, Some(kr.clone()))
                .unwrap();
        for i in 1..=5u64 {
            assert_eq!(
                wal.append(WalRecordType::Span, format!("rec-{i}").as_bytes())
                    .unwrap(),
                i
            );
        }
        let seg_path = wal_dir.join("wal_00000001.log");
        // Must return exact max LSN 5 (previously returned 0 because pos started at 0 on "TWAL"!).
        assert_eq!(scan_segment_max_lsn(&seg_path), 5);

        // Simulate a corrupt/truncated duplicate in `wal_archive/` with the same segment ID 1
        // while intact active `wal/wal_00000001.log` still exists!
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("wal_00000001.log"), b"TWAL\x01\x00\x00\x00CORRUPT").unwrap();

        let since = wal.read_entries_since(0, 100).expect(
            "active wal/ segment must win deduplication over corrupt wal_archive/ duplicate",
        );
        assert_eq!(since.len(), 5);
        assert_eq!(since.last().unwrap().lsn, 5);
    }

    // Same check for `read_wal_history_up_to` on plaintext WAL
    let dir2 = tmp_dir("bug02_pitr_priority");
    let wal_dir2 = dir2.join("wal");
    let archive_dir2 = dir2.join("wal_archive");
    {
        let (mut wal, _, _) = WriteAheadLog::open(&wal_dir2, 1024 * 1024, SyncMode::Always).unwrap();
        wal.append(WalRecordType::Span, b"one").unwrap();
        wal.append(WalRecordType::Span, b"two").unwrap();
        fs::create_dir_all(&archive_dir2).unwrap();
        fs::write(archive_dir2.join("wal_00000001.log"), b"BAD!").unwrap();
        let hist = read_wal_history_up_to(&dir2, 100)
            .expect("read_wal_history_up_to must prioritize active wal/ over wal_archive/");
        assert_eq!(hist.len(), 2);

        // Checkpoint & prune atomically archives segment 1 without leaving `.tmp.*` files behind
        let pruned = wal.checkpoint_and_prune(2).unwrap();
        assert_eq!(pruned, 1);
        let leftover_tmps: Vec<_> = fs::read_dir(&archive_dir2)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp."))
            .collect();
        assert!(leftover_tmps.is_empty(), "no .tmp.* archive files left behind");
        assert_eq!(
            scan_segment_max_lsn(&archive_dir2.join("wal_00000001.log")),
            2
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

// =================================================================================================
// Bug #3: WAL mid-segment bit-flip fails closed vs EOF torn tail & torn short header repair
// =================================================================================================
#[test]
fn test_bug03_wal_mid_segment_bitflip_fails_closed_vs_torn_tail() {
    let dir = tmp_dir("bug03_mid_bitflip");
    let seg_path = dir.join("wal_00000001.log");

    {
        let (mut wal, _, _) = WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always).unwrap();
        assert_eq!(wal.append(WalRecordType::Span, b"committed-1").unwrap(), 1);
        assert_eq!(wal.append(WalRecordType::Span, b"committed-2").unwrap(), 2);
        assert_eq!(wal.append(WalRecordType::Span, b"committed-3").unwrap(), 3);
    }

    // 1. Mid-segment bit-flip in frame 1 (frames 2 & 3 are non-zero trailing committed entries) -> MUST FAIL CLOSED!
    let orig = fs::read(&seg_path).unwrap();
    let mut flipped = orig.clone();
    // Byte 26 is inside frame 1's payload
    flipped[26] ^= 0xFF;
    fs::write(&seg_path, &flipped).unwrap();

    let err = WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always);
    assert!(
        matches!(err, Err(DbError::Corruption(_))),
        "mid-segment bit-flip MUST fail closed with DbError::Corruption (never silently truncate frames 1..3!)"
    );
    // File must NOT have been truncated on corruption!
    assert_eq!(fs::read(&seg_path).unwrap().len(), orig.len());

    // 2. Restore original + append EOF torn garbage -> MUST repair cleanly and recover all 3 frames!
    let mut with_tail = orig.clone();
    with_tail.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
    fs::write(&seg_path, &with_tail).unwrap();
    {
        let (_, recovered, report) =
            WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always).unwrap();
        assert_eq!(recovered.len(), 3);
        assert_eq!(report.truncated_corrupt_tail_bytes, 5);
    }

    // 3. Torn newly-created empty last segment (< 8 bytes) -> repairs cleanly instead of failing boot!
    let seg2 = dir.join("wal_00000002.log");
    fs::write(&seg2, b"TW").unwrap();
    {
        let (mut wal, recovered, report) =
            WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always).unwrap();
        assert_eq!(recovered.len(), 3);
        assert_eq!(report.truncated_corrupt_tail_bytes, 2);
        assert_eq!(wal.append(WalRecordType::Span, b"after-repair").unwrap(), 4);
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #4: WAL replay of GdprPurgeUser/GdprPurgeTrace & inline RebalancePruneSpans
// =================================================================================================
#[test]
fn test_bug04_gdpr_and_rebalance_wal_replay_preserves_post_writes() {
    let dir = tmp_dir("bug04_wal_replay");

    // Part A: GdprPurgeUser & GdprPurgeTrace at LSN <= flushed_lsn MUST NOT wipe post-purge flushed segments!
    let db_dir = dir.join("gdpr_db");
    let t_pre = TraceId::new_random();
    let t_post = TraceId::new_random();
    let t_trace_reused = TraceId::new_random();
    let saved_wal_seg: Vec<u8>;
    let saved_wal_name: String;
    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        db.ingest_spans(vec![
            make_span(t_pre, "user_rejoin", "before-user-purge"),
            make_span(t_trace_reused, "bob", "before-trace-purge"),
        ])
        .unwrap();
        db.flush().unwrap();

        // Live GDPR user purge + trace purge (appended to active WAL segment)
        db.delete_user_data("user_rejoin").unwrap();
        db.purge_trace(&t_trace_reused).unwrap();

        // Snapshot active WAL segment containing the GDPR purge records (simulating crash where
        // columnar flush updated `flushed_lsn` before this WAL segment was pruned!)
        let wal_entries: Vec<PathBuf> = fs::read_dir(db_dir.join("wal"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("log"))
            .collect();
        let latest = wal_entries.into_iter().max().unwrap();
        saved_wal_name = latest.file_name().unwrap().to_string_lossy().to_string();
        saved_wal_seg = fs::read(&latest).unwrap();

        // Now user_rejoin and t_trace_reused write NEW post-purge spans and flush to columnar segments!
        db.ingest_spans(vec![
            make_span(t_post, "user_rejoin", "after-user-purge-MUST-SURVIVE"),
            make_span(t_trace_reused, "bob", "after-trace-purge-MUST-SURVIVE"),
        ])
        .unwrap();
        db.flush().unwrap();
    }
    // Restore the pre-prune WAL segment containing older GdprPurgeUser/GdprPurgeTrace (LSN <= flushed_lsn)
    fs::write(db_dir.join("wal").join(&saved_wal_name), &saved_wal_seg).unwrap();

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let u_spans = db
            .query("SELECT output_text FROM spans WHERE user_id = 'user_rejoin'")
            .unwrap();
        assert_eq!(
            u_spans.rows.len(),
            1,
            "post-purge flushed span for user_rejoin MUST survive WAL replay of older GdprPurgeUser"
        );
        assert_eq!(
            u_spans.rows[0][0].as_str(),
            Some("after-user-purge-MUST-SURVIVE")
        );

        let tr_spans = db.get_trace_spans_hydrated(&t_trace_reused).unwrap();
        assert_eq!(
            tr_spans.len(),
            1,
            "post-purge flushed span for t_trace_reused MUST survive WAL replay of older GdprPurgeTrace"
        );
        assert_eq!(tr_spans[0].output_text, "after-trace-purge-MUST-SURVIVE");
    }

    // Part B: RebalancePruneSpans MUST apply inline so post-prune WAL spans for the same trace survive!
    let reb_dir = dir.join("rebalance_wal_db");
    let reb_tid = TraceId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&reb_dir)).unwrap();
        // Keep everything unflushed in WAL (`entry.lsn > flushed_lsn`):
        db.ingest_spans(vec![make_span(reb_tid, "alice", "pre-rebalance-span")])
            .unwrap();
        db.purge_trace_spans_batch(&[reb_tid]).unwrap();
        db.ingest_spans(vec![make_span(reb_tid, "alice", "post-rebalance-span-MUST-SURVIVE")])
            .unwrap();
        // Drop WITHOUT flushing so restart replays [Span(pre), RebalancePruneSpans(reb_tid), Span(post)]!
    }
    {
        let db = TrajectDb::open(DbConfig::new(&reb_dir)).unwrap();
        let spans = db.get_trace_spans_hydrated(&reb_tid).unwrap();
        assert_eq!(
            spans.len(),
            1,
            "inline RebalancePruneSpans replay must drop pre-prune span and preserve post-prune span"
        );
        assert_eq!(spans[0].output_text, "post-rebalance-span-MUST-SURVIVE");
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bugs #5, #6, #7: s3_publish_lock GDPR serialization, AutoTenantCompactor tier_manager, empty SST unmount
// =================================================================================================
#[test]
fn test_bug05_06_07_gdpr_lock_tier_manager_and_empty_eval_sst_unmount() {
    let dir = tmp_dir("bug05_06_07");

    // Bug #5: Concurrent object_store_primary flush + GDPR/delete ops must not deadlock or resurrect data
    {
        let store = Arc::new(InMemoryObjectStore::new());
        let mut cfg = DbConfig::new(dir.join("s3_gdpr"));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "rt_bug05".into();
        cfg.cold_store = Some(store);
        let db = Arc::new(TrajectDb::open(cfg).unwrap());

        for i in 0..10 {
            db.ingest_spans(vec![make_span(
                TraceId::new_random(),
                if i % 2 == 0 { "victim" } else { "keeper" },
                &format!("payload-{i}"),
            )])
            .unwrap();
        }
        let db1 = db.clone();
        let t_flush = thread::spawn(move || {
            for _ in 0..5 {
                let _ = db1.flush();
            }
        });
        let db2 = db.clone();
        let t_gdpr = thread::spawn(move || {
            db2.delete_user_data("victim").unwrap();
        });
        t_flush.join().expect("flush thread no panic/deadlock");
        t_gdpr.join().expect("gdpr thread no panic/deadlock");
        db.flush().unwrap();
        let cnt = db
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'victim'")
            .unwrap()
            .rows[0][0]
            .as_i64();
        assert_eq!(cnt, Some(0), "victim spans must stay purged");
    }

    // Bug #6: AutoTenantCompactor updates `tier_manager` after repacking mixed-tenant segments!
    {
        let mut cfg = DbConfig::new(dir.join("tier_compactor"));
        cfg.auto_tenant_compaction = AutoTenantCompactorConfig {
            enabled: true,
            check_interval: Duration::from_secs(60),
            min_mixed_segments: 2,
            tenant_split_threshold_rows: 2,
            auto_upgrade_scores_scol: false,
            ..AutoTenantCompactorConfig::default()
        };
        let db = TrajectDb::open(cfg).unwrap();
        for seg_idx in 0..3 {
            let mut batch = Vec::new();
            for proj in ["proj_alpha", "proj_beta"] {
                let mut sp = make_span(
                    TraceId::new_random(),
                    "u1",
                    &format!("mixed-{seg_idx}-{proj}"),
                );
                sp.attributes
                    .insert("project_id".into(), JsonValue::String(proj.into()));
                batch.push(sp);
            }
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
        assert!(db.trigger_auto_tenant_compaction());
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(st) = db.auto_tenant_compactor_stats()
                && st.segments_repacked > 0
            {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let st = db.auto_tenant_compactor_stats().unwrap();
        assert!(
            st.segments_repacked >= 2,
            "AutoTenantCompactor should repack mixed segments: {st:?}"
        );
        let parts = db.list_span_parts();
        let live_seg_ids: HashSet<u64> = parts
            .iter()
            .filter_map(|p| {
                p.name
                    .strip_prefix("seg_")
                    .and_then(|s| s.strip_suffix(".tseg"))
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .collect();
        assert!(!live_seg_ids.is_empty());
        let tier_rows = db.query("SELECT segment_id FROM storage_tiers").unwrap();
        let tier_seg_ids: HashSet<u64> = tier_rows
            .rows
            .iter()
            .filter_map(|r| r[0].as_u64())
            .collect();
        assert_eq!(
            tier_seg_ids, live_seg_ids,
            "tier_manager records must match live columnar segments after AutoTenantCompactor commit"
        );
    }

    // Bug #7: refresh_object_store_manifest unmounts retired remote Eval LSM SSTs when manifest.eval_ssts becomes empty
    {
        let store = Arc::new(InMemoryObjectStore::new());
        let prefix = "rt_bug07";
        let mut wcfg = DbConfig::new(dir.join("bug07_writer"));
        wcfg.object_store_primary = true;
        wcfg.object_store_prefix = prefix.into();
        wcfg.cold_store = Some(store.clone());
        let writer = TrajectDb::open(wcfg).unwrap();
        let tid = TraceId::new_random();
        writer
            .put_score(make_score(tid, "accuracy", 0.95, "sc-bug07"))
            .unwrap();
        writer.flush().unwrap();

        let mut rcfg = DbConfig::new(dir.join("bug07_reader"));
        rcfg.object_store_primary = true;
        rcfg.object_store_prefix = prefix.into();
        rcfg.cold_store = Some(store.clone());
        let reader = TrajectDb::open(rcfg).unwrap();
        assert_eq!(
            reader.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(1)
        );

        // Publish a newer manifest epoch where all remote eval SSTs have been retired (`eval_ssts = []`)
        let catalog = ManifestCatalog::new(store.clone(), prefix);
        let mut latest = catalog.load_latest().unwrap().expect("latest manifest");
        latest.epoch += 1;
        latest.eval_ssts.clear();
        assert!(catalog.try_commit(&latest).unwrap());

        reader.refresh_object_store_manifest().unwrap();
        assert_eq!(
            reader.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(0),
            "refresh_object_store_manifest MUST unmount retired remote SSTs when manifest.eval_ssts is empty"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #8: Async WAL replication persists `REPLICATED_LSN`, replays ALL WAL types, hydrates Merkle!
// =================================================================================================
#[test]
fn test_bug08_replication_persists_lsn_all_wal_types_and_merkle_hydration() {
    let dir = tmp_dir("bug08_replication");
    let leader_dir = dir.join("leader");
    let follower_dir = dir.join("follower");

    let leader = TrajectDb::open(DbConfig::new(&leader_dir)).unwrap();
    let tid_keep = TraceId::new_random();
    let tid_prune = TraceId::new_random();

    // 1. Span with full Merkle-DAG payloads (input_messages, output_text, tool_args, tool_result, large attr)
    let large_attr = "L".repeat(8192);
    let mut sp_keep = make_span(tid_keep, "alice", "merkle-hydrated-output-text");
    sp_keep.input_messages = vec![
        ChatMessage::new("system", "You are a red-team verification assistant."),
        ChatMessage::new("user", "Verify Merkle-DAG replication hydration!"),
    ];
    sp_keep.tool_args = r#"{"query":"select * from spans"}"#.to_string();
    sp_keep.tool_result = r#"{"ok":true,"rows":42}"#.to_string();
    sp_keep
        .attributes
        .insert("large_payload".into(), JsonValue::String(large_attr.clone()));
    let sp_prune = make_span(tid_prune, "bob", "to-be-pruned");
    leader.ingest_spans(vec![sp_keep, sp_prune]).unwrap();

    // 2. All previously dropped WAL record types!
    leader
        .put_dataset(DatasetSnapshot {
            name: "eval_ds".into(),
            version: 1,
            parent_version: None,
            description: "replicated dataset".into(),
            created_ns: now_unix_nanos(),
            items: vec![DatasetItem {
                item_id: "item-1".into(),
                input: Some(JsonValue::String("q1".into())),
                expected: Some(JsonValue::String("a1".into())),
                source_trace_id: Some(tid_keep),
                source_span_id: None,
                metadata: BTreeMap::new(),
                tags: vec!["rt".into()],
            }],
        })
        .unwrap();
    leader
        .put_experiment(Experiment {
            experiment_id: "exp-1".into(),
            name: "redteam-exp".into(),
            dataset_name: "eval_ds".into(),
            dataset_version: 1,
            agent_name: "agent".into(),
            agent_version: "1.0".into(),
            model: "claude".into(),
            prompt_hash: "ph1".into(),
            config: BTreeMap::new(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    leader
        .put_sensor_frame(SensorFrame {
            frame_id: "sf-1".into(),
            embodiment_id: "arm-01".into(),
            episode_id: "ep-01".into(),
            trace_id: tid_keep,
            step_index: 1,
            timestamp_ns: now_unix_nanos(),
            control_hz: 50.0,
            joint_positions: vec![0.1, 0.2],
            joint_velocities: vec![0.0, 0.0],
            joint_torques: vec![1.0, 1.5],
            ee_pose: [0.0; 7],
            action_chunk: vec![0.5],
            modal_blob_refs: BTreeMap::new(),
            task_instruction: "pick cube".into(),
            vla_latency_ms: 12.5,
            safety_interlock_triggered: false,
            battery_pct: 95.0,
            thermal_c: 34.0,
            reward: Some(1.0),
            is_terminal: false,
            attributes: BTreeMap::new(),
        })
        .unwrap();
    leader
        .put_plan(PlanGraph {
            plan_id: "plan-1".into(),
            trace_id: tid_keep,
            agent_name: "planner".into(),
            version: 1,
            goal: "verify replication".into(),
            steps: vec![PlanStep {
                node_id: "n1".into(),
                parent_id: None,
                description: "step 1".into(),
                status: "DONE".into(),
                predicted_outcome: "ok".into(),
                actual_outcome: "ok".into(),
                prediction_error: 0.0,
            }],
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    leader
        .create_materialized_view("mv_keep", "SELECT model, COUNT(*) FROM spans GROUP BY model")
        .unwrap();
    leader
        .create_materialized_view("mv_drop", "SELECT user_id, COUNT(*) FROM spans GROUP BY user_id")
        .unwrap();
    leader.drop_materialized_view("mv_drop").unwrap();
    leader.purge_trace_spans_batch(&[tid_prune]).unwrap();

    // Also build a synthetic Checkpoint WalEntry to verify WalRecordType::Checkpoint arm directly!
    let mut entries = leader.wal_entries_since(0, 5000).unwrap();
    let next_lsn = entries.last().map(|e| e.lsn).unwrap_or(0) + 1;
    let cp = ReplayCheckpoint {
        checkpoint_id: "cp-1".into(),
        trace_id: tid_keep,
        span_id: SpanId::new_random(),
        step_index: 3,
        context_dag_head: None,
        env_state_ref: None,
        scratchpad_ref: None,
        cassettes: Vec::new(),
        created_ns: now_unix_nanos(),
    };
    entries.push(WalEntry {
        lsn: next_lsn,
        record_type: WalRecordType::Checkpoint,
        payload: cp.encode_bin(),
    });

    // Apply on follower
    {
        let follower = TrajectDb::open(DbConfig::new(&follower_dir)).unwrap();
        let applied = follower
            .apply_replicated_wal_entries(entries.clone())
            .expect("apply replicated WAL entries");
        assert!(applied >= 9, "expected all WAL record types applied, got {applied}");
        assert_eq!(follower.last_replicated_lsn(), next_lsn);
        assert!(
            follower_dir.join("wal").join("REPLICATED_LSN").exists(),
            "wal/REPLICATED_LSN must be durably persisted"
        );

        // Verify Merkle-hydrated span payloads on follower!
        let f_spans = follower.get_trace_spans_hydrated(&tid_keep).unwrap();
        assert_eq!(f_spans.len(), 1);
        assert_eq!(f_spans[0].output_text, "merkle-hydrated-output-text");
        assert_eq!(f_spans[0].input_messages.len(), 2);
        assert_eq!(
            f_spans[0].input_messages[1].content,
            "Verify Merkle-DAG replication hydration!"
        );
        assert_eq!(f_spans[0].tool_args, r#"{"query":"select * from spans"}"#);
        assert_eq!(f_spans[0].tool_result, r#"{"ok":true,"rows":42}"#);
        assert_eq!(
            f_spans[0].attributes.get("large_payload").and_then(|v| v.as_str()),
            Some(large_attr.as_str())
        );

        // Verify RebalancePruneSpans removed `tid_prune`
        assert!(follower.get_trace_spans(&tid_prune).unwrap().is_empty());

        // Verify Dataset, Experiment, SensorFrame, PlanGraph, MaterializedView + Drop replicated!
        assert!(follower.get_dataset("eval_ds", Some(1)).unwrap().is_some());
        let exp_cnt = follower
            .query("SELECT COUNT(*) FROM experiments WHERE experiment_id = 'exp-1'")
            .unwrap()
            .rows[0][0]
            .as_i64();
        assert_eq!(exp_cnt, Some(1));
        assert_eq!(follower.stats().unwrap().sensor_frames_count, 1);
        let mvs = follower.list_materialized_views().unwrap();
        assert!(mvs.iter().any(|m| m.name == "mv_keep"));
        assert!(!mvs.iter().any(|m| m.name == "mv_drop"));
        let cp_cnt = follower
            .query("SELECT COUNT(*) FROM checkpoints WHERE checkpoint_id = 'cp-1'")
            .unwrap()
            .rows[0][0]
            .as_i64();
        assert_eq!(
            cp_cnt,
            Some(1),
            "Checkpoint WAL record must replicate cleanly"
        );
        let plan_cnt = follower
            .query("SELECT COUNT(*) FROM plans WHERE plan_id = 'plan-1'")
            .unwrap()
            .rows[0][0]
            .as_i64();
        assert_eq!(
            plan_cnt,
            Some(1),
            "PlanGraph WAL record must replicate cleanly"
        );
        follower.flush().unwrap();
    }

    // Reopen follower -> `last_replicated_lsn` MUST survive restart and deduplicate old entries!
    {
        let follower2 = TrajectDb::open(DbConfig::new(&follower_dir)).unwrap();
        assert_eq!(follower2.last_replicated_lsn(), next_lsn);
        let dup = follower2
            .apply_replicated_wal_entries(entries)
            .expect("idempotent re-apply after restart");
        assert_eq!(dup, 0, "persisted REPLICATED_LSN must skip already-applied entries");

        // Hydrated span payloads MUST still resolve cleanly after follower flush + restart!
        let f_spans = follower2.get_trace_spans_hydrated(&tid_keep).unwrap();
        assert_eq!(f_spans.len(), 1);
        assert_eq!(f_spans[0].output_text, "merkle-hydrated-output-text");
        assert_eq!(f_spans[0].input_messages.len(), 2);
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #9: `is_superuser` RLS write-scope enforcement & local admin path sandboxing
// =================================================================================================
#[test]
fn test_bug09_is_superuser_rls_and_local_admin_path_sandboxing() {
    let dir = tmp_dir("bug09_security");
    let db_dir = dir.join("db");
    let sandbox_dir = dir.join("allowed_exports");
    fs::create_dir_all(&sandbox_dir).unwrap();

    let mut cfg = DbConfig::new(&db_dir);
    cfg.copy_allowed_dir = Some(sandbox_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Custom table RLS write-scope: `can_admin = true` WITHOUT `is_superuser = true` MUST NOT bypass RLS!
    let schema = CustomTableSchema::new(
        "tenant_events",
        vec![
            CustomColDef::new("id", CustomColType::String),
            CustomColDef::new("project_id", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".to_string()],
    );
    db.custom_tables().create_table(schema, false).unwrap();

    db.create_role(RoleDef {
        role_name: "tenant_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "real_super".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_tenant_admin".into(),
        table_name: "tenant_events".into(),
        role_name: "tenant_admin".into(),
        filter_column: "project_id".into(),
        filter_value: "proj_a".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let mut bad_row = BTreeMap::new();
    bad_row.insert("id".into(), JsonValue::String("e1".into()));
    bad_row.insert("project_id".into(), JsonValue::String("proj_b".into()));
    let err = db.insert_custom_rows_as_role("tenant_events", vec![bad_row.clone()], Some("tenant_admin"));
    assert!(
        matches!(err, Err(DbError::PermissionDenied(_))),
        "can_admin role with is_superuser=false MUST NOT bypass custom-table RLS write scope!"
    );

    // Same-tenant write succeeds for tenant_admin
    let mut good_row = BTreeMap::new();
    good_row.insert("id".into(), JsonValue::String("e0".into()));
    good_row.insert("project_id".into(), JsonValue::String("proj_a".into()));
    assert_eq!(
        db.insert_custom_rows_as_role("tenant_events", vec![good_row], Some("tenant_admin"))
            .unwrap(),
        1
    );

    // True superuser CAN write proj_b
    assert_eq!(
        db.insert_custom_rows_as_role("tenant_events", vec![bad_row], Some("real_super"))
            .unwrap(),
        1
    );

    // 2. Local admin path sandboxing: `..` traversal & outside `copy_allowed_dir` MUST be rejected!
    let outside = dir.join("outside_dir");
    assert!(db.validate_local_admin_path("../escape", false).is_err());
    assert!(db.backup_to(&outside).is_err());
    assert!(db.archive_to_tape(outside.join("x.ttape"), None, false).is_err());
    assert!(db.restore_from_tape(outside.join("x.ttape")).is_err());
    assert!(db
        .export_iceberg_v2(
            &outside.to_string_lossy(),
            "ice_tbl",
            "SELECT COUNT(*) FROM spans",
            false,
            None
        )
        .is_err());
    // Inside `copy_allowed_dir` succeeds!
    db.backup_to(sandbox_dir.join("ok_backup"))
        .expect("backup inside copy_allowed_dir must succeed");

    // 3. `restore_pitr` MUST reject `..`, `dst == src`, `dst == ancestor(src)`, and live `storage_root`!
    let marker = db_dir.join("sentinel_alive.txt");
    fs::write(&marker, b"ALIVE").unwrap();
    assert!(TrajectDb::restore_pitr(&db_dir, dir.join("../pitr_escape"), 1).is_err());
    assert!(TrajectDb::restore_pitr(dir.join("../bad_src"), dir.join("pitr_ok"), 1).is_err());
    assert!(TrajectDb::restore_pitr(&db_dir, &db_dir, 1).is_err());
    assert!(TrajectDb::restore_pitr(&db_dir, &dir, 1).is_err());
    assert!(TrajectDb::restore_pitr(&db_dir, db_dir.join("nested"), 1).is_err());
    // Live open DB storage_root MUST NOT be deleted even when src != dst!
    let dummy_src = dir.join("other_src");
    fs::create_dir_all(&dummy_src).unwrap();
    assert!(TrajectDb::restore_pitr(&dummy_src, &db_dir, 1).is_err());
    assert_eq!(
        fs::read(&marker).unwrap(),
        b"ALIVE",
        "rejected restore_pitr must NEVER delete storage_root"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #10: Raft `InstallSnapshot` crash term monotonicity + `step_down` clears `leader_id`
// =================================================================================================
#[test]
fn test_bug10_raft_install_snapshot_crash_monotonicity_and_step_down_leader_id() {
    let dir = tmp_dir("bug10_raft_snap_crash");
    let node_dir = dir.join("node1");
    let snap_donor_dir = dir.join("donor");

    // 1. Create persisted node with uncommitted stale-term log entries 1..=5 in term 1
    {
        let mut n = RaftNode::new(1, vec![2, 3], Some(node_dir.clone())).unwrap();
        let req = AppendEntriesReq {
            term: 1,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: (1..=5)
                .map(|i| RaftLogEntry {
                    index: i,
                    term: 1,
                    command: format!("stale-{i}").into_bytes(),
                })
                .collect(),
            leader_commit: 0,
        };
        assert!(n.handle_append_entries(&req).unwrap().success);
        assert_eq!(n.leader_id, Some(2));

        // Also test `step_down` clears `leader_id` on higher-term RequestVote!
        let rv = RequestVoteReq {
            term: 2,
            candidate_id: 3,
            last_log_index: 5,
            last_log_term: 2,
        };
        let rv_resp = n.handle_request_vote(&rv).unwrap();
        assert!(rv_resp.vote_granted);
        assert_eq!(n.current_term, 2);
        assert_eq!(
            n.leader_id, None,
            "step_down on higher term MUST clear stale leader_id"
        );
    }

    // 2. Produce a valid `raft_snapshot.bin` for (snapshot_index=3, snapshot_term=2) on a donor node
    //    and copy ONLY `raft_snapshot.bin` into `node_dir` — simulating a crash strictly between
    //    `persist_snapshot_parts` and `persist_log_slice`!
    {
        let mut donor = RaftNode::new(9, vec![1, 2], Some(snap_donor_dir.clone())).unwrap();
        let snap_req = InstallSnapshotReq {
            term: 2,
            leader_id: 3,
            last_included_index: 3,
            last_included_term: 2,
            data: b"snap-term2-idx3".to_vec(),
        };
        assert!(donor.handle_install_snapshot(&snap_req).unwrap().success);
    }
    fs::copy(
        snap_donor_dir.join("raft_snapshot.bin"),
        node_dir.join("raft_snapshot.bin"),
    )
    .unwrap();

    // 3. Reopen `node_dir` -> MUST discard stale term-1 suffix (idx 4, 5) and rewrite `raft_log.bin` empty!
    {
        let recovered = RaftNode::new(1, vec![2, 3], Some(node_dir.clone())).unwrap();
        assert_eq!(recovered.snapshot_index, 3);
        assert_eq!(recovered.snapshot_term, 2);
        assert!(
            recovered.log.is_empty(),
            "stale pre-crash term-1 suffix must be discarded on snapshot term conflict"
        );
        assert_eq!(
            recovered.last_log_term(),
            2,
            "last_log_term must never regress below snapshot_term!"
        );
        assert_eq!(
            fs::metadata(node_dir.join("raft_log.bin")).unwrap().len(),
            0,
            "raft_log.bin must be rewritten empty immediately on stale suffix discard"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_raft_qualified_writes_and_drop_replay() {
    let dir = tmp_dir("qualified_ddl");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).expect("open db"));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0, 1, "127.0.0.1:0", HashMap::new(), dir.join("raft"), db.clone(),
    )).expect("open group");
    let _ = group.trigger_election().expect("elect leader");
    assert_eq!(group.status().expect("status").role, RaftRole::Leader);
    let commit = |cmd| {
        let (idx, term, n) = group.propose_cmd_local(cmd, None)?.expect("leader");
        group.wait_for_commit(idx, term, n, Duration::from_secs(5)).map(|_| ())
    };
    let ddl = |sql: &str| commit(MultiRaftCmd::execute_ddl(0, sql.to_string(), None));
    let insert = |table: &str| commit(MultiRaftCmd::insert_custom_rows(
        0, table.to_string(), r#"[{"id":1}]"#.to_string(), None,
    ));
    ddl("CREATE DATABASE analytics").expect("analytics");
    ddl("CREATE DATABASE staging").expect("staging");
    ddl("CREATE TABLE analytics.events (id Int64) ENGINE = MergeTree ORDER BY id").expect("create");
    insert("analytics.events").expect("qualified write");
    assert!(matches!(insert("staging.events"), Err(DbError::NotFound(_))));
    ddl("DROP TABLE IF EXISTS staging.events").expect("optional drop");
    assert!(matches!(ddl("DROP TABLE staging.events"), Err(DbError::NotFound(_))));
    assert_eq!(db.query("SELECT id FROM analytics.events").expect("retained").rows.len(), 1);
    ddl("DROP TABLE analytics.events").expect("drop");
    // TRA-229: the leader refuses a repeated DROP of the dropped table before the log, with the
    // definite NotFound a single node gives (SQLSTATE 42P01). Nothing is appended, the group
    // keeps applying, and the IF EXISTS form still succeeds.
    let before = group.status().expect("status");
    assert!(
        matches!(ddl("DROP TABLE analytics.events"), Err(DbError::NotFound(_))),
        "repeated drop"
    );
    let after = group.status().expect("status");
    assert_eq!(after.commit_index, before.commit_index, "a refused DROP appends nothing");
    assert!(after.last_apply_error.is_none(), "{:?}", after.last_apply_error);
    ddl("DROP TABLE IF EXISTS analytics.events").expect("optional repeated drop");
    assert!(db.query("SELECT id FROM analytics.events").is_err());

    // Replay: a committed log that holds the same DROP twice (as a leader without that check
    // wrote it) still applies on a replica. The second DROP finds nothing and applies as a no-op
    // instead of halting apply.
    let replica_db =
        Arc::new(TrajectDb::open(DbConfig::new(dir.join("replica_db"))).expect("open replica db"));
    let mut leader_peer = HashMap::new();
    leader_peer.insert(1u64, "127.0.0.1:1".to_string());
    let replica = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        2,
        "127.0.0.1:2",
        leader_peer,
        dir.join("replica_raft"),
        replica_db.clone(),
    ))
    .expect("open replica group");
    let entries: Vec<RaftLogEntry> = [
        "CREATE DATABASE analytics",
        "CREATE TABLE analytics.events (id Int64) ENGINE = MergeTree ORDER BY id",
        "DROP TABLE analytics.events",
        "DROP TABLE analytics.events",
    ]
    .iter()
    .enumerate()
    .map(|(i, sql)| RaftLogEntry {
        index: i as u64 + 1,
        term: 1,
        command: MultiRaftCmd::execute_ddl(1, (*sql).to_string(), None).to_bytes(),
    })
    .collect();
    let resp = replica
        .handle_append_entries(&AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries,
            leader_commit: 4,
        })
        .expect("append entries");
    assert!(resp.success);
    let st = replica.status().expect("replica status");
    assert_eq!(st.last_applied, 4, "replayed drop: {:?}", st.last_apply_error);
    assert!(st.last_apply_error.is_none(), "{:?}", st.last_apply_error);
    assert!(replica_db.query("SELECT id FROM analytics.events").is_err());
    drop(replica);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #11: Multi-Raft poison-pill `InsertCustomRows` on dropped table advances `applied_index`
// =================================================================================================
#[test]
fn test_bug11_multi_raft_poison_pill_advances_applied_index() {
    let dir = tmp_dir("bug11_poison_pill");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.join("raft"),
        db.clone(),
    ))
    .unwrap();

    // Elect single-node leader
    let _ = group.trigger_election().unwrap();
    assert_eq!(group.status().unwrap().role, RaftRole::Leader);

    // Create & drop a custom table through Multi-Raft DDL
    let (idx1, term1, _) = group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE dropped_tbl (id String, v Int64) ENGINE = MergeTree ORDER BY id"
                    .to_string(),
                None,
            ),
            None,
        )
        .unwrap()
        .unwrap();
    group
        .wait_for_commit(idx1, term1, 1, Duration::from_secs(5))
        .unwrap();

    let (idx2, term2, _) = group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(0, "DROP TABLE dropped_tbl".to_string(), None),
            None,
        )
        .unwrap()
        .unwrap();
    group
        .wait_for_commit(idx2, term2, 1, Duration::from_secs(5))
        .unwrap();

    // Typed `InsertCustomRows` targeting a missing/dropped table is now rejected cleanly at
    // leader pre-check BEFORE entering the Raft log, preventing cluster-wide follower halts.
    let before_st = group.status().unwrap();
    let log_before = before_st.snapshot_index + before_st.log_len as u64;
    let precheck_res = group.propose_cmd_local(
        MultiRaftCmd::insert_custom_rows(
            0,
            "dropped_tbl".to_string(),
            r#"[{"id":"x","v":1}]"#.to_string(),
            None,
        ),
        None,
    );
    assert!(
        matches!(precheck_res, Err(DbError::NotFound(_))),
        "proposer must reject missing-table InsertCustomRows with NotFound before Raft append, got: {precheck_res:?}"
    );
    let after_st = group.status().unwrap();
    assert_eq!(
        after_st.snapshot_index + after_st.log_len as u64,
        log_before,
        "missing-table InsertCustomRows must not append a Raft log entry"
    );

    // Also prove that a committed poison-pill entry that reaches apply still returns a
    // deterministic error and advances `applied_index` so the shard never bricks: create a
    // second table with a Vector(3) column and propose an insert whose row fails vector
    // dimension validation at apply time.
    let (idx3, term3, _) = group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE typed_tbl (id String, vec Vector(3)) ENGINE = MergeTree ORDER BY id"
                    .to_string(),
                None,
            ),
            None,
        )
        .unwrap()
        .unwrap();
    group
        .wait_for_commit(idx3, term3, 1, Duration::from_secs(5))
        .unwrap();

    let (poison_idx, poison_term, _) = group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(
                0,
                "typed_tbl".to_string(),
                r#"[{"id":"x","vec":[1.0,2.0]}]"#.to_string(),
                None,
            ),
            None,
        )
        .unwrap()
        .unwrap();
    let poison_res = group.wait_for_commit(poison_idx, poison_term, 1, Duration::from_secs(5));
    assert!(
        matches!(poison_res, Err(DbError::InvalidArgument(_))),
        "proposer must receive deterministic validation error, got: {poison_res:?}"
    );
    assert!(
        group.last_applied_index() >= poison_idx,
        "applied_index MUST advance past poison-pill entry so shard never bricks!"
    );

    // Subsequent valid write MUST commit and apply cleanly!
    let good_tid = TraceId::new_random();
    let (ok_idx, ok_term, n) = group
        .propose_cmd_local(
            MultiRaftCmd::from_spans(0, &[make_span(good_tid, "alice", "healthy-after-poison")]),
            None,
        )
        .unwrap()
        .unwrap();
    group
        .wait_for_commit(ok_idx, ok_term, n, Duration::from_secs(5))
        .expect("subsequent write must succeed after poison-pill entry");
    assert_eq!(db.get_trace_spans(&good_tid).unwrap().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #12: Multi-Raft snapshot preserves custom tables, isolates export key & owned_traces
// =================================================================================================
#[test]
fn test_bug12_multi_raft_snapshot_custom_tables_export_key_and_owned_traces() {
    let dir = tmp_dir("bug12_mr_snap");
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();

    for i in 0..3usize {
        let nid = (i + 1) as u64;
        let mut cfg =
            MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for (i, node) in nodes.iter().enumerate() {
        let nid = (i + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    // Wait for leader election
    let leader_idx = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            for (i, n) in nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && st.commit_index >= 1
                {
                    found = Some(i);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        found.expect("3-node Multi-Raft leader election")
    };
    let lag_idx = (leader_idx + 1) % 3;

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    // Partition follower `lag_idx` BEFORE DDL + custom-table rows + spans + snapshot compaction!
    nodes[lag_idx].set_partitioned(true);

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE snap_metrics (id String, val Int64) ENGINE = MergeTree ORDER BY id"
                .to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("CREATE TABLE quorum commit");
    router
        .propose_custom_rows_quorum(
            0,
            "snap_metrics".to_string(),
            r#"[{"id":"m1","val":101},{"id":"m2","val":202}]"#.to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("InsertCustomRows quorum commit");

    let mut tids = Vec::new();
    for i in 0..6 {
        let tid = TraceId::new_random();
        tids.push(tid);
        router
            .propose_span_batch_quorum(
                0,
                vec![make_span(tid, "alice", &format!("snap-span-{i}"))],
                Duration::from_secs(5),
            )
            .expect("span batch commit");
    }

    // Wait for both active quorum nodes to observe & apply all committed DDL + custom rows + 6 spans,
    // then compact BOTH active quorum nodes so neither surviving node retains uncompacted log entries
    // across a re-election. Before unpartitioning `lag_idx`, we also wait for the active leader's
    // `snapshot_send_blocked_reason` to name `lag_idx` so any pre-compaction `AppendEntries` RPC has
    // already cleared and `lag_idx` catches up deterministically through `InstallSnapshot`.
    let target_commit = (0..3)
        .filter(|&i| i != lag_idx)
        .filter_map(|i| nodes[i].shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(8);
    for i in 0..3 {
        if i == lag_idx {
            continue;
        }
        let sync_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < sync_deadline {
            let committed = nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.commit_index >= target_commit);
            let spans_ok = dbs[i]
                .query("SELECT COUNT(*) FROM spans")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(6);
            let custom_ok = dbs[i]
                .query("SELECT SUM(val) FROM snap_metrics")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(303);
            if committed && spans_ok && custom_ok {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    let cur_leader_idx = (0..3)
        .filter(|&i| i != lag_idx)
        .find(|&i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader)
        })
        .unwrap_or(leader_idx);

    // Pin an active `"default"` export cursor on leader's DB BEFORE compacting snapshot:
    // compact_snapshot_io uses isolated key `raft-snap-0-{idx}`, so `"default"` MUST NOT be stomped!
    let p0 = dbs[cur_leader_idx]
        .export_hydrated_spans_page_for_key("default", 0, 2)
        .unwrap();
    assert_eq!(p0.len(), 2);

    let mut snap_idx = u64::MAX;
    for (i, node) in nodes.iter().enumerate() {
        if i == lag_idx {
            continue;
        }
        let sidx = node.force_compact_snapshot(0).unwrap();
        snap_idx = snap_idx.min(sidx);
    }
    assert!(snap_idx >= 8, "snapshot must compact committed entries (got {snap_idx})");

    // Verify `"default"` pagination cursor was NOT stomped by snapshot compaction!
    let p1 = dbs[cur_leader_idx]
        .export_hydrated_spans_page_for_key("default", 2, 2)
        .unwrap();
    let p2 = dbs[cur_leader_idx]
        .export_hydrated_spans_page_for_key("default", 4, 2)
        .unwrap();
    let mut seen_ids: HashSet<SpanId> = HashSet::new();
    for sp in p0.iter().chain(p1.iter()).chain(p2.iter()) {
        seen_ids.insert(sp.span_id);
    }
    assert_eq!(seen_ids.len(), 6, "isolated export key must preserve default cursor cleanly");

    // Heal lagging follower -> receives streaming InstallSnapshot and MUST restore custom table + spans!
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != lag_idx).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        Duration::from_secs(10),
    );
    nodes[lag_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        snap_idx,
        0,
        Duration::from_secs(15),
        "lagging follower to install compacted snapshot",
    );

    let lag_spans = dbs[lag_idx].query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64();
    assert_eq!(lag_spans, Some(6));
    let lag_custom = dbs[lag_idx]
        .query("SELECT SUM(val) FROM snap_metrics")
        .expect("custom table snap_metrics must be restored by InstallSnapshot");
    assert_eq!(lag_custom.rows[0][0].as_i64(), Some(303));

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #13: `reset_election_deadline` never refreshes `last_leader_contact` + control-plane quorum
// =================================================================================================
#[test]
fn test_bug13_election_deadline_does_not_refresh_leader_contact_and_lease_window() {
    let dir = tmp_dir("bug13_election_lease");

    // Part A: ShardRaftGroup `handle_request_vote` calls `reset_election_deadline` — MUST NOT refresh
    // `last_leader_contact` and block subsequent PreVote RPCs!
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("mr_db"))).unwrap());
        let mut peers = HashMap::new();
        peers.insert(1, "127.0.0.1:1".to_string());
        peers.insert(3, "127.0.0.1:2".to_string());
        let mut scfg = ShardRaftConfig::new(0, 2, "127.0.0.1:0", peers, dir.join("mr"), db);
        scfg.election_timeout_ms = 120;
        let grp = ShardRaftGroup::open(scfg).unwrap();

        // Receive real leader heartbeat from node 1
        let ae = AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Vec::new(),
            leader_commit: 0,
        };
        assert!(grp.handle_append_entries(&ae).unwrap().success);

        // Immediately after heartbeat: PreVote must be rejected due to recent leader contact
        let pv = RequestVoteReq {
            term: 2,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
        };
        assert!(
            !grp.handle_pre_vote(&pv).unwrap().vote_granted,
            "fresh leader heartbeat must block disruptive PreVote"
        );

        // Wait past 0.75 * 120ms = 90ms so leader contact expires
        thread::sleep(Duration::from_millis(110));

        // Grant RequestVote to candidate 3 (this calls `reset_election_deadline`!)
        let rv = RequestVoteReq {
            term: 2,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
        };
        assert!(grp.handle_request_vote(&rv).unwrap().vote_granted);

        // Immediately afterwards, PreVote for term 3 MUST STILL BE GRANTED (proving
        // `reset_election_deadline` did NOT refresh `last_leader_contact`!)
        let pv3 = RequestVoteReq {
            term: 3,
            candidate_id: 1,
            last_log_index: 0,
            last_log_term: 0,
        };
        assert!(
            grp.handle_pre_vote(&pv3).unwrap().vote_granted,
            "reset_election_deadline on RequestVote MUST NOT refresh last_leader_contact!"
        );
    }

    // Part B: 3-node `NetworkedRaftNode` control plane fails closed when quorum is lost!
    {
        let addrs = [free_addr(), free_addr(), free_addr()];
        let mut nodes = Vec::new();
        for i in 0..3usize {
            let nid = (i + 1) as u64;
            let mut peers = HashMap::new();
            for (j, a) in addrs.iter().enumerate() {
                if j != i {
                    peers.insert((j + 1) as u64, a.clone());
                }
            }
            let mut rcfg = RaftNetConfig::new(nid, &addrs[i], peers);
            rcfg.heartbeat_ms = 25;
            rcfg.election_timeout_ms = 120;
            rcfg.persist_dir = Some(dir.join(format!("cp_{nid}")));
            nodes.push(NetworkedRaftNode::spawn(rcfg).unwrap());
        }

        // Wait for all 3 nodes to establish fresh quorum
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if nodes.iter().all(|n| n.has_fresh_quorum()) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            nodes.iter().all(|n| n.has_fresh_quorum()),
            "all 3 healthy Raft control-plane nodes must hold fresh quorum"
        );

        // Kill 2 nodes so the 1 surviving node loses quorum!
        let survivor = nodes
            .iter()
            .position(|n| n.status().unwrap().role == RaftRole::Follower)
            .unwrap_or(0);
        for (i, n) in nodes.iter().enumerate() {
            if i != survivor {
                n.stop();
            }
        }

        // Wait past lease window (and let election timer fire & call `reset_election_deadline`!)
        thread::sleep(Duration::from_millis(350));
        assert!(
            !nodes[survivor].has_fresh_quorum(),
            "partitioned survivor MUST lose quorum lease (reset_election_deadline must not refresh it)"
        );
        assert!(
            nodes[survivor].catalog_quorum_checked().is_err(),
            "catalog_quorum_checked MUST fail closed after losing quorum"
        );
        nodes[survivor].stop();
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #14: Coordinator session key retention (>256) + fail-closed 401 + non-const SQL INSERT cache
// =================================================================================================
#[test]
fn test_bug14_coord_key_cache_bounded_fail_closed_and_nonconst_insert_cache_invalidation() {
    let dir = tmp_dir("bug14_coord_cache");

    // Spawn 1 live shard DB + HTTP server with custom table
    let shard_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    shard_db
        .query("CREATE TABLE events (id String, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let shard_srv = spawn_server(shard_db.clone(), "127.0.0.1:0", 4).unwrap();
    let shard_ep = format!("http://{}", shard_srv.addr);

    // Build 300 distinct API key policies (> old 256 clear threshold!)
    let mut policies = Vec::with_capacity(300);
    for i in 0..300usize {
        let key_str = format!("secret-key-{i:04}");
        policies.push(CoordinatorApiKeyPolicy::new(
            format!("role_{i}"),
            &key_str,
            true,
            true,
            BTreeMap::new(),
        ));
    }

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![shard_ep]);
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_api_key_policies(policies)
        .with_query_cache(true);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();

    // Part A: CoordinatorClickHouseHandler authenticates 300 distinct keys (>256!)
    // First authenticated session MUST NOT be evicted by `.clear()`!
    let handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    let first_principal = handler
        .authenticate(Some("secret-key-0000"))
        .expect("auth key 0");
    for i in 1..300usize {
        let _ = handler
            .authenticate(Some(&format!("secret-key-{i:04}")))
            .expect("auth subsequent keys");
    }
    let res0 = handler
        .execute_query("SELECT COUNT(*) FROM events", &first_principal)
        .expect("first authenticated principal must retain its key past 256 connections!");
    assert_eq!(res0.rows[0][0].as_i64(), Some(0));

    // Part B: Non-anonymous principal without a forwarding key MUST fail closed (PermissionDenied / 401)!
    let forged_missing = AuthenticatedPrincipal {
        actor: "ch_tcp:00000000deadbeef".into(),
        resolved_role: Some("role_0".into()),
        is_admin: false,
        is_superuser: false,
        can_write: true,
        tenant_scopes: vec!["tenant_a".into()],
        unscoped_single_tenant: false,
        auth_method: "api_key",
        forwarding_credential: None,
    };
    let denied = handler.execute_query("SELECT COUNT(*) FROM events", &forged_missing);
    assert!(
        matches!(denied, Err(DbError::PermissionDenied(_))),
        "missing API key for authenticated principal MUST fail closed (never forward empty headers!)"
    );

    // Part C: Populate CoordQueryCache with SELECT COUNT(*) FROM events, then run a NON-CONSTANT
    // SQL INSERT (`1 + 2` cannot be constant-folded by `eval_const_insert_expr`) -> cache MUST invalidate!
    let auth_hdr = [("X-Api-Key", "secret-key-0000")];
    let q_count = br#"{"query":"SELECT COUNT(*) FROM events"}"#;
    let (st1, body1) = http_req(&coord.addr, "POST", "/api/v1/query", q_count, &auth_hdr);
    assert_eq!(st1, 200, "initial count query: {body1}");
    assert_eq!(json_first_i64(&body1), Some(0));
    // Run once more to be certain it's cached in CoordQueryCache
    let (st1b, _) = http_req(&coord.addr, "POST", "/api/v1/query", q_count, &auth_hdr);
    assert_eq!(st1b, 200);

    // Non-constant SQL INSERT (arithmetic expression `1 + 2` forces shard-0 fallback in `try_route_sql_insert`)
    let q_ins = br#"{"query":"INSERT INTO events (id, ts) VALUES ('ev1', 1 + 2)"}"#;
    let (st_ins, body_ins) = http_req(&coord.addr, "POST", "/api/v1/query", q_ins, &auth_hdr);
    assert_eq!(st_ins, 200, "non-const INSERT must succeed: {body_ins}");

    // Immediately run the EXACT same SELECT COUNT(*) -> MUST see 1, NOT stale cached 0!
    let (st2, body2) = http_req(&coord.addr, "POST", "/api/v1/query", q_count, &auth_hdr);
    assert_eq!(st2, 200, "post-insert count query: {body2}");
    assert_eq!(
        json_first_i64(&body2),
        Some(1),
        "CoordQueryCache MUST be invalidated by non-constant SQL INSERT!"
    );

    // A write made directly on the shard bypasses the coordinator, so the opt-in cache MUST still
    // serve the post-insert count (proves Part C runs with `CoordQueryCache` enabled).
    shard_db
        .query("INSERT INTO events (id, ts) VALUES ('ev2', 4)")
        .unwrap();
    let (st3, body3) = http_req(&coord.addr, "POST", "/api/v1/query", q_count, &auth_hdr);
    assert_eq!(st3, 200, "cached count query: {body3}");
    assert_eq!(
        json_first_i64(&body3),
        Some(1),
        "Part C must run with CoordQueryCache enabled (direct shard write must not be visible)"
    );

    coord.stop();
    shard_srv.stop();
    drop(shard_db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Bug #15: `purge_trace_scores_batch` + control-plane coordinated rebalance with isolated `export_id`
// =================================================================================================
#[test]
fn test_bug15_purge_trace_scores_batch_and_control_plane_rebalance() {
    let dir = tmp_dir("bug15_rebalance_scores");

    // Part A: `purge_trace_scores_batch` durably deletes scores for migrated traces WITHOUT deleting spans!
    let score_db_dir = dir.join("score_prune_db");
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&score_db_dir)).unwrap();
        db.ingest_spans(vec![
            make_span(t1, "alice", "span-t1"),
            make_span(t2, "alice", "span-t2"),
        ])
        .unwrap();
        db.put_scores(vec![
            make_score(t1, "quality", 0.9, "sc-t1"),
            make_score(t2, "quality", 0.8, "sc-t2"),
        ])
        .unwrap();
        assert_eq!(
            db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(2)
        );

        let pruned = db.purge_trace_scores_batch(&[t1]).unwrap();
        assert_eq!(pruned, 1);
        assert_eq!(
            db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(1),
            "t1 score must be pruned while t2 score remains"
        );
        assert_eq!(
            db.get_trace_spans(&t1).unwrap().len(),
            1,
            "purge_trace_scores_batch must NOT delete spans"
        );
    }
    // Reopen from WAL -> deletion MUST be durable across restart!
    {
        let db = TrajectDb::open(DbConfig::new(&score_db_dir)).unwrap();
        assert_eq!(
            db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(1),
            "purge_trace_scores_batch EvalDelete tombstone must survive restart"
        );
        assert_eq!(db.get_trace_spans(&t1).unwrap().len(), 1);
    }

    // Part B: Live 1 -> 2 shard rebalance with embedded Raft control plane!
    let s0_db = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let s0_srv = spawn_server(s0_db, "127.0.0.1:0", 4).unwrap();
    let s1_srv = spawn_server(s1_db, "127.0.0.1:0", 4).unwrap();
    let s0_ep = format!("http://{}", s0_srv.addr);
    let s1_ep = format!("http://{}", s1_srv.addr);

    let mut cp_cfg = RaftNetConfig::new(1, free_addr(), HashMap::new());
    cp_cfg.heartbeat_ms = 25;
    cp_cfg.election_timeout_ms = 80;
    cp_cfg.persist_dir = Some(dir.join("cp1"));
    let cp = NetworkedRaftNode::spawn(cp_cfg).unwrap();
    // Wait for single-node Raft control-plane leader
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if cp.has_fresh_quorum() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    cp.propose_and_wait(
        &ClusterCatalogCommand::RegisterShard {
            shard_id: 0,
            endpoints: vec![s0_ep.clone()],
        },
        Duration::from_secs(5),
    )
    .unwrap();

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![s0_ep.clone()]);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    ccfg.control_plane = Some(cp.clone());
    let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();

    // Ingest 20 traces into Shard 0 via Coordinator
    let mut batch = Vec::new();
    for i in 0..20 {
        batch.push(make_span(TraceId::new_random(), "alice", &format!("reb-{i}")).to_json());
    }
    let ingest_body = JsonValue::Array(batch).to_canonical_string().into_bytes();
    let (st_ing, b_ing) = http_req(&coord.addr, "POST", "/api/v1/spans", &ingest_body, &[]);
    assert!(st_ing == 200 || st_ing == 201, "ingest before rebalance HTTP {st_ing}: {b_ing}");

    // Trigger live rebalance adding Shard 1
    let reb_body = format!(r#"{{"shard_id":1,"endpoints":["{s1_ep}"],"prune_source":true}}"#);
    let (st_reb, b_reb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/cluster/rebalance",
        reb_body.as_bytes(),
        &[],
    );
    assert_eq!(st_reb, 200, "live rebalance must succeed: {b_reb}");

    // Control plane catalog MUST now have both shard 0 & shard 1, with rebalance.dual_write inactive!
    let cat = cp.catalog().unwrap();
    assert!(cat.shards.contains_key(&0));
    assert!(cat.shards.contains_key(&1));
    assert!(
        cat.metadata
            .get("rebalance.dual_write")
            .is_some_and(|v| v.contains("\"active\":false")),
        "rebalance.dual_write metadata must be deactivated after cutover: {:?}",
        cat.metadata
    );

    // Distributed span count MUST be exact (20, zero loss, zero double-count!)
    let (st_cnt, b_cnt) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT COUNT(*) FROM spans"}"#,
        &[],
    );
    assert_eq!(st_cnt, 200, "post-rebalance count: {b_cnt}");
    assert_eq!(
        json_first_i64(&b_cnt),
        Some(20),
        "distributed COUNT(*) must remain exact after live rebalance"
    );

    coord.stop();
    cp.stop();
    s0_srv.stop();
    s1_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delete_user_purges_linked_scores_on_leader_replay_and_follower() {
    for flush_first in [false, true] {
        let dir = tmp_dir("user_score_purge");
        let leader_dir = dir.join("leader");
        let follower_dir = dir.join("follower");
        let [exclusive, bob, carol, mixed]: [TraceId; 4] =
            std::array::from_fn(|_| TraceId::new_random());
        let leader = TrajectDb::open(DbConfig::new(&leader_dir)).unwrap();
        let follower = TrajectDb::open(DbConfig::new(&follower_dir)).unwrap();
        let alice = make_span(exclusive, "alice", "private");
        let shared_a = make_span(mixed, "alice", "shared-a");
        let shared_b = make_span(mixed, "bob", "shared-b");
        let mut private = make_score(exclusive, "quality", 0.1, "private-span");
        private.span_id = Some(alice.span_id);
        private.version_ns = i64::MAX as u64;
        private.rationale = "private review".into();
        let mut trace = make_score(exclusive, "quality", 0.2, "private-trace");
        trace.rationale = "private review".into();
        let mut mixed_a = make_score(mixed, "quality", 0.3, "shared-a");
        mixed_a.span_id = Some(shared_a.span_id);
        let mut mixed_b = make_score(mixed, "quality", 0.4, "shared-b");
        mixed_b.span_id = Some(shared_b.span_id);

        // In the flushed case the other owner lives in a segment with no Alice rows.
        leader.ingest_span(shared_b).unwrap();
        follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100).unwrap()).unwrap();
        if flush_first {
            leader.flush().unwrap();
        }
        leader.ingest_spans(vec![
            alice, shared_a, make_span(bob, "bob", "keep"), make_span(carol, "carol", "control"),
        ]).unwrap();
        leader.put_scores(vec![
            private, trace, mixed_a, mixed_b,
            make_score(mixed, "quality", 0.5, "shared-trace"),
            make_score(bob, "quality", 0.6, "bob"),
            make_score(carol, "quality", 0.7, "carol"),
        ]).unwrap();
        let entries = leader.wal_entries_since(follower.last_replicated_lsn(), 100).unwrap();
        follower.apply_replicated_wal_entries(entries).unwrap();
        if flush_first {
            leader.flush().unwrap();
        }
        follower.flush().unwrap();
        let sql = "SELECT score_id, rationale FROM scores ORDER BY score_id";
        for db in [&leader, &follower] {
            assert_eq!(db.query(sql).unwrap().rows.len(), 7);
        }
        let check = |db: &TrajectDb| {
            assert!(db.get_trace_spans(&exclusive).unwrap().is_empty());
            assert!(db.query(&format!("SELECT * FROM scores WHERE trace_id = '{}'", exclusive.to_hex()))
                .unwrap().rows.is_empty());
            let expected: Vec<_> = ["bob", "carol", "shared-b", "shared-trace"]
                .into_iter()
                .map(|id| vec![JsonValue::String(id.into()), JsonValue::String("redteam-test".into())])
                .collect();
            assert_eq!(db.query(sql).unwrap().rows, expected);
            assert_eq!(
                db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
                Some(4)
            );
        };
        let before = leader.wal_last_lsn();
        let result = leader.query("DELETE USER 'alice'").unwrap();
        assert_eq!(result.rows[0][1].as_i64(), Some(2));
        assert_eq!(result.rows[0][3].as_i64(), Some(3));
        check(&leader);
        let mut purge = leader.wal_entries_since(before, 100).unwrap();
        // The whole erasure is one WAL append: a single `GdprPurgeUser` record carries the
        // linked score keys, and no separate `EvalDelete` record precedes it.
        assert_eq!(purge.iter().filter(|e| e.record_type == WalRecordType::EvalDelete).count(), 0);
        let purge_records: Vec<_> = purge
            .iter()
            .filter(|e| e.record_type == WalRecordType::GdprPurgeUser)
            .collect();
        assert_eq!(purge_records.len(), 1, "exactly one GdprPurgeUser record per DELETE USER");
        let payload_has = |needle: &str| {
            purge_records[0]
                .payload
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        };
        for erased in ["private-span", "private-trace", "shared-a"] {
            assert!(payload_has(&format!(":quality:{erased}")), "purge record must log score {erased}");
        }
        for kept in ["shared-b", "shared-trace", "bob", "carol"] {
            assert!(!payload_has(&format!(":quality:{kept}")), "purge record must not log score {kept}");
        }
        assert_eq!(purge.last().unwrap().record_type, WalRecordType::GdprPurgeUser);
        if flush_first && purge.len() > 1 {
            let last_page = purge.split_off(purge.len() - 1);
            follower.apply_replicated_wal_entries(purge).unwrap();
            follower.apply_replicated_wal_entries(last_page).unwrap();
        } else {
            follower.apply_replicated_wal_entries(purge).unwrap();
        }
        check(&follower);
        // No flush after DELETE: recovery cannot depend on re-reading already erased spans.
        drop(leader);
        drop(follower);
        for path in [&leader_dir, &follower_dir] {
            let db = TrajectDb::open(DbConfig::new(path)).unwrap();
            check(&db);
            db.query("VACUUM").unwrap();
            check(&db);
            drop(db);
            let db = TrajectDb::open(DbConfig::new(path)).unwrap();
            check(&db);
            db.query(&format!("PURGE TRACE '{}'", carol.to_hex())).unwrap();
            assert_eq!(db.query(sql).unwrap().rows.len(), 3);
            assert!(db.query(&format!("SELECT * FROM scores WHERE trace_id = '{}'", carol.to_hex()))
                .unwrap().rows.is_empty());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn delete_user_preserves_scoped_scores_when_span_ids_are_reused() {
    let dir = tmp_dir("scoped_user_scores");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    for (user, project) in [("alice", "one"), ("bob", "two")] {
        let mut span = make_span(tid, user, "shared");
        span.span_id = sid;
        span.attributes.insert("project_id".into(), JsonValue::String(project.into()));
        span.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_span(span).unwrap();
        let mut score = make_score(tid, "quality", 0.5, project);
        score.span_id = Some(sid);
        score.set_tenant_scope(project);
        db.put_score(score).unwrap();
    }
    assert_eq!(db.query("SELECT score_id FROM scores").unwrap().rows.len(), 2);
    db.query("DELETE USER 'alice'").unwrap();
    assert_eq!(
        db.query("SELECT score_id FROM scores").unwrap().rows,
        vec![vec![JsonValue::String("two".into())]]
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// Builds before tenant-scoped score keys stored a scoped score under its unscoped key. DELETE
/// USER must erase such a row when it links to the user's span: on the leader, on a WAL
/// follower that applies the leader's purge record, and after reopen. Another user's score stays.
#[test]
fn delete_user_erases_scores_stored_under_legacy_unscoped_keys() {
    let dir = tmp_dir("legacy_score_keys");
    let leader_dir = dir.join("leader");
    let follower_dir = dir.join("follower");
    let leader = TrajectDb::open(DbConfig::new(&leader_dir)).unwrap();
    let follower = TrajectDb::open(DbConfig::new(&follower_dir)).unwrap();
    let [private, other]: [TraceId; 2] = std::array::from_fn(|_| TraceId::new_random());
    let alice = make_span(private, "alice", "private");
    let mut legacy = make_score(private, "quality", 0.4, "legacy-scoped");
    legacy.span_id = Some(alice.span_id);
    legacy.set_tenant_scope("acme");
    let legacy_key = legacy.legacy_unscoped_lsm_key();
    assert_ne!(legacy_key, legacy.lsm_key(), "fixture must use an older unscoped key");
    leader.ingest_spans(vec![alice, make_span(other, "bob", "keep")]).unwrap();
    leader.put_score(make_score(other, "quality", 0.9, "bob")).unwrap();
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100).unwrap()).unwrap();
    // Plant the row as an earlier build stored it: scoped content under the unscoped key.
    let chunk = format!(
        r#"[[1,"{legacy_key}","{}"]]"#,
        trajectdb::codec::base64::base64_encode(&legacy.encode_bin())
    );
    for db in [&leader, &follower] {
        db.import_keyed_tables_json(&chunk).unwrap();
    }
    let sql = "SELECT score_id FROM scores ORDER BY score_id";
    let ids = |want: &[&str]| -> Vec<Vec<JsonValue>> {
        want.iter().map(|id| vec![JsonValue::String((*id).into())]).collect()
    };
    // Control: the planted row is visible before the erasure.
    for db in [&leader, &follower] {
        assert_eq!(db.query(sql).unwrap().rows, ids(&["bob", "legacy-scoped"]));
    }
    leader.query("DELETE USER 'alice'").unwrap();
    assert_eq!(leader.query(sql).unwrap().rows, ids(&["bob"]), "leader");
    let entries = leader.wal_entries_since(follower.last_replicated_lsn(), 100).unwrap();
    follower.apply_replicated_wal_entries(entries).unwrap();
    assert_eq!(follower.query(sql).unwrap().rows, ids(&["bob"]), "follower");
    drop(leader);
    drop(follower);
    for path in [&leader_dir, &follower_dir] {
        let db = TrajectDb::open(DbConfig::new(path)).unwrap();
        assert_eq!(db.query(sql).unwrap().rows, ids(&["bob"]), "after reopen");
        drop(db);
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A migration on a single node runs its statements as a replicated apply, but no Multi-Raft log
/// entry replays them on other replicas. `DELETE USER` there erases a linked score's row stored
/// under its older unscoped key, as a direct `DELETE USER` does.
#[test]
fn delete_user_in_a_standalone_migration_erases_legacy_unscoped_score_keys() {
    let dir = tmp_dir("legacy_score_keys_migration");
    let db_dir = dir.join("db");
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    let [private, other]: [TraceId; 2] = std::array::from_fn(|_| TraceId::new_random());
    let alice = make_span(private, "alice", "private");
    let mut legacy = make_score(private, "quality", 0.4, "legacy-scoped");
    legacy.span_id = Some(alice.span_id);
    legacy.set_tenant_scope("acme");
    let legacy_key = legacy.legacy_unscoped_lsm_key();
    assert_ne!(legacy_key, legacy.lsm_key(), "fixture must use an older unscoped key");
    db.ingest_spans(vec![alice, make_span(other, "bob", "keep")]).unwrap();
    db.put_score(make_score(other, "quality", 0.9, "bob")).unwrap();
    // Plant the row as an earlier build stored it: scoped content under the unscoped key.
    db.import_keyed_tables_json(&format!(
        r#"[[1,"{legacy_key}","{}"]]"#,
        trajectdb::codec::base64::base64_encode(&legacy.encode_bin())
    ))
    .unwrap();
    let sql = "SELECT score_id FROM scores ORDER BY score_id";
    let ids = |want: &[&str]| -> Vec<Vec<JsonValue>> {
        want.iter().map(|id| vec![JsonValue::String((*id).into())]).collect()
    };
    // Control: the planted row is visible before the erasure.
    assert_eq!(db.query(sql).unwrap().rows, ids(&["bob", "legacy-scoped"]));
    let mig_dir = dir.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(mig_dir.join("0001_erase_alice.sql"), "DELETE USER 'alice';\n").unwrap();
    db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert!(db.get_trace_spans(&private).unwrap().is_empty(), "alice's span is erased");
    assert_eq!(db.query(sql).unwrap().rows, ids(&["bob"]), "after the migration");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    assert_eq!(db.query(sql).unwrap().rows, ids(&["bob"]), "after reopen");
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delete_user_resolves_cold_score_links_before_rewriting_segments() {
    let dir = tmp_dir("cold_user_scores");
    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(Arc::new(InMemoryObjectStore::new()));
    let db = TrajectDb::open(cfg).unwrap();
    let private = TraceId::new_random();
    let mixed = TraceId::new_random();
    let a = make_span(mixed, "alice", "private");
    let mut span_score = make_score(mixed, "quality", 0.3, "private-span");
    span_score.span_id = Some(a.span_id);
    db.ingest_spans(vec![make_span(private, "alice", "private"), a]).unwrap();
    db.flush().unwrap();
    db.ingest_span(make_span(mixed, "bob", "keep")).unwrap();
    let now = now_unix_nanos();
    db.set_retention_policy(trajectdb::RetentionPolicy {
        policy_id: "cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
            created_ns: now,
    }).unwrap();
    let report = db.apply_retention(None, None, Some(now + 7_200_000_000_000)).unwrap();
    assert_eq!(report.get("moved_cold").and_then(JsonValue::as_i64), Some(2));
    db.put_scores(vec![
        span_score,
        make_score(private, "quality", 0.1, "private-trace"),
        make_score(mixed, "quality", 0.9, "keep"),
    ]).unwrap();
    let result = db.query("DELETE USER 'alice'").unwrap();
    assert_eq!(result.rows[0][3].as_i64(), Some(2));
    assert_eq!(
        db.query("SELECT score_id FROM scores").unwrap().rows,
        vec![vec![JsonValue::String("keep".into())]]
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delete_user_does_not_acknowledge_an_unreachable_stateless_purge() {
    let dir = tmp_dir("stateless_user_scores");
    let db = TrajectDb::open_stateless_s3(
        Arc::new(InMemoryObjectStore::new()),
        trajectdb::storage::stateless_ingest::StatelessS3Config::new("user_scores", &dir),
        None,
    ).unwrap();
    let tid = TraceId::new_random();
    db.ingest_span(make_span(tid, "alice", "private")).unwrap();
    db.put_score(make_score(tid, "quality", 0.1, "private")).unwrap();
    let err = db.query("DELETE USER 'alice'").expect_err("manifest-only span storage");
    assert!(err.to_string().contains("stateless S3"));
    assert_eq!(db.query("SELECT score_id FROM scores").unwrap().rows.len(), 1);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delete_user_broadcast_erases_scores_on_each_owning_shard() {
    let dir = tmp_dir("shard_user_scores");
    let mut ring = ConsistentHashRing::new(128);
    let mut shards = Vec::new();
    for sid in 0..2 {
        let db = TrajectDb::open(DbConfig::new(dir.join(format!("shard-{sid}")))).unwrap();
        let server = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", server.addr)]);
        shards.push((sid, db, server));
    }
    for (sid, db, _) in &shards {
        let tid = (1u128..1000)
            .map(|i| TraceId(i.to_be_bytes()))
            .find(|tid| ring.route(&tid.to_hex()).unwrap().shard_id == *sid)
            .expect("trace routed to shard");
        db.ingest_span(make_span(tid, "alice", "private")).unwrap();
        db.put_score(make_score(tid, "quality", 0.1, "private")).unwrap();
        assert_eq!(db.query("SELECT rationale FROM scores").unwrap().rows.len(), 1);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let (status, body) = http_req(
        &coord.addr, "POST", "/api/v1/query", br#"{"query":"DELETE USER 'alice'"}"#, &[],
    );
    assert_eq!(status, 200, "{body}");
    coord.stop();
    for (sid, db, server) in shards {
        server.stop();
        assert!(db.query("SELECT rationale FROM scores").unwrap().rows.is_empty(), "shard {sid}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bug14_spawn_coordinator_smoke_with_zero_auth_anonymous() {
    let dir = tmp_dir("bug14_anon");
    let shard_db = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let shard_srv = spawn_server(shard_db, "127.0.0.1:0", 2).unwrap();
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", shard_srv.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    let anon = handler.authenticate(None).expect("anonymous auth when unconfigured");
    let res = handler
        .execute_query("SELECT COUNT(*) FROM spans", &anon)
        .expect("anonymous query succeeds when auth unconfigured");
    assert_eq!(res.rows[0][0].as_i64(), Some(0));
    coord.stop();
    shard_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra199_snapshot_catchup_drops_last_table_and_syncs_builtin_extensions_across_restart_and_wipe() {
    let dir = tmp_dir("tra199_snap_catalog_ext");
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for i in 0..3 {
        let nid = (i + 1) as u64;
        let mut cfg =
            MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for (i, node) in nodes.iter().enumerate() {
        let nid = (i + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    let leader_idx = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            for (i, n) in nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && st.commit_index >= 1
                {
                    found = Some(i);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        found.expect("3-node Multi-Raft leader election")
    };
    let lag_idx = (leader_idx + 1) % 3;

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology.clone(), None, "localhost");

    // Seed an initial custom table + row AND an initial built-in extension on all 3 nodes.
    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE old_events (id UInt64) ENGINE = MergeTree() ORDER BY id".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("CREATE TABLE old_events");
    router
        .propose_custom_rows_quorum(
            0,
            "old_events".to_string(),
            r#"[{"id":7}]"#.to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("Insert old_events row");
    router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE spans ADD COLUMN IF NOT EXISTS legacy_ext String DEFAULT 'old'".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("ADD legacy_ext");

    let wait_all_initial = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_all_initial {
        let all_ok = dbs.iter().all(|db| {
            db.query("SELECT id FROM old_events")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(7)
                && db
                    .builtin_table_extensions("spans")
                    .iter()
                    .any(|e| e.name == "legacy_ext")
        });
        if all_ok {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT id FROM old_events")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(7)
    );
    assert!(
        dbs[lag_idx]
            .builtin_table_extensions("spans")
            .iter()
            .any(|e| e.name == "legacy_ext")
    );

    // Partition follower F before dropping last custom table and evolving spans/scores columns.
    nodes[lag_idx].set_partitioned(true);

    router
        .propose_ddl_quorum(
            0,
            "DROP TABLE old_events".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("DROP TABLE old_events");
    router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE spans DROP COLUMN IF EXISTS legacy_ext".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("DROP legacy_ext");
    router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE spans ADD COLUMN IF NOT EXISTS customer_tier String DEFAULT 'free'"
                .to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("ADD customer_tier");
    router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE scores ADD COLUMN IF NOT EXISTS reviewer_team String DEFAULT 'core'"
                .to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("ADD reviewer_team");

    let tid = TraceId::new_random();
    router
        .propose_span_batch_quorum(
            0,
            vec![make_span(tid, "alice", "snap-ext-span")],
            Duration::from_secs(5),
        )
        .expect("insert span without customer_tier");

    let target_commit = (0..3)
        .filter(|&i| i != lag_idx)
        .filter_map(|i| nodes[i].shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(0);
    let wait_active = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_active {
        let ready = (0..3).filter(|&i| i != lag_idx).all(|i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.commit_index >= target_commit)
                && dbs[i].query("SELECT id FROM old_events").is_err()
                && dbs[i]
                    .builtin_table_extensions("spans")
                    .iter()
                    .any(|e| e.name == "customer_tier")
                && !dbs[i]
                    .builtin_table_extensions("spans")
                    .iter()
                    .any(|e| e.name == "legacy_ext")
                && dbs[i]
                    .builtin_table_extensions("scores")
                    .iter()
                    .any(|e| e.name == "reviewer_team")
                && dbs[i]
                    .query("SELECT customer_tier FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_str().map(str::to_string)))
                    .as_deref()
                    == Some("free")
        });
        if ready {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let mut snap_idx = u64::MAX;
    for (i, node) in nodes.iter().enumerate() {
        if i == lag_idx {
            continue;
        }
        let sidx = node.force_compact_snapshot(0).unwrap();
        snap_idx = snap_idx.min(sidx);
    }
    assert!(snap_idx >= target_commit);

    // Unpartition F -> installs snapshot and must match leader on custom tables + extensions.
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != lag_idx).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        Duration::from_secs(10),
    );
    nodes[lag_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        snap_idx,
        snap_idx,
        Duration::from_secs(15),
        "F to install compacted snapshot (drop last table + extensions)",
    );

    let active_idx = (0..3).find(|&i| i != lag_idx).unwrap();
    let assert_replica_matches = |db: &TrajectDb, label: &str| {
        let old_res = db.query("SELECT id FROM old_events");
        let old_tables: Vec<String> = db
            .custom_tables()
            .list_tables()
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.name)
            .collect();
        let exts_dbg = db.builtin_table_extensions("spans");
        assert!(
            old_res.is_err(),
            "{label}: dropped last custom table old_events must not exist (got res={old_res:?}, tables={old_tables:?}, exts={exts_dbg:?})"
        );
        let desc_spans = db.query("DESCRIBE spans").unwrap();
        let has_tier_desc = desc_spans
            .rows
            .iter()
            .any(|r| r.first().and_then(|v| v.as_str()) == Some("customer_tier"));
        assert!(has_tier_desc, "{label}: DESCRIBE spans must list customer_tier");
        let has_legacy_desc = desc_spans
            .rows
            .iter()
            .any(|r| r.first().and_then(|v| v.as_str()) == Some("legacy_ext"));
        assert!(
            !has_legacy_desc,
            "{label}: DESCRIBE spans must not list dropped legacy_ext"
        );
        let desc_scores = db.query("DESCRIBE scores").unwrap();
        let has_team_desc = desc_scores
            .rows
            .iter()
            .any(|r| r.first().and_then(|v| v.as_str()) == Some("reviewer_team"));
        assert!(
            has_team_desc,
            "{label}: DESCRIBE scores must list reviewer_team"
        );

        let span_exts = db.builtin_table_extensions("spans");
        assert_eq!(span_exts.len(), 1, "{label}: spans extensions = {span_exts:?}");
        assert_eq!(span_exts[0].name, "customer_tier");
        assert_eq!(
            span_exts[0].default_value.as_ref().and_then(|v| v.as_str()),
            Some("free")
        );

        let score_exts = db.builtin_table_extensions("scores");
        assert_eq!(score_exts.len(), 1, "{label}: scores extensions = {score_exts:?}");
        assert_eq!(score_exts[0].name, "reviewer_team");
        assert_eq!(
            score_exts[0].default_value.as_ref().and_then(|v| v.as_str()),
            Some("core")
        );

        let tier_res = db.query("SELECT customer_tier FROM spans").unwrap();
        assert_eq!(tier_res.rows[0][0].as_str(), Some("free"));
    };
    assert_replica_matches(&dbs[active_idx], "leader/active");
    assert_replica_matches(&dbs[lag_idx], "follower after snapshot");

    // Check 3: Restart F with its existing data dir and verify everything persists.
    let lag_nid = (lag_idx + 1) as u64;
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers: HashMap<u64, String> = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != lag_idx)
        .map(|(_, n)| (n.node_id(), n.addr().to_string()))
        .collect();
    nodes[lag_idx].stop();
    drop(dbs.remove(lag_idx));
    let reopened_db =
        Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{lag_nid}")))).unwrap());
    let mut restart_cfg =
        MultiRaftNodeConfig::new(lag_nid, &lag_addr, dir.join(format!("mr_{lag_nid}")));
    restart_cfg.heartbeat_ms = 35;
    restart_cfg.election_timeout_ms = 240;
    restart_cfg.snapshot_threshold = 0;
    let restarted_node = MultiRaftClusterNode::spawn(restart_cfg).unwrap();
    restarted_node
        .add_shard(0, lag_peers.clone(), reopened_db.clone(), None)
        .unwrap();
    assert_replica_matches(&reopened_db, "follower after restart");

    // Check 4: Wipe F completely and rejoin after compaction; must receive extensions via snapshot.
    restarted_node.stop();
    drop(reopened_db);
    let _ = fs::remove_dir_all(dir.join(format!("db_{lag_nid}")));
    let _ = fs::remove_dir_all(dir.join(format!("mr_{lag_nid}")));
    let wiped_db =
        Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{lag_nid}")))).unwrap());
    let mut wiped_cfg =
        MultiRaftNodeConfig::new(lag_nid, &lag_addr, dir.join(format!("mr_{lag_nid}")));
    wiped_cfg.heartbeat_ms = 35;
    wiped_cfg.election_timeout_ms = 240;
    wiped_cfg.snapshot_threshold = 0;
    let wiped_node = MultiRaftClusterNode::spawn(wiped_cfg).unwrap();
    wiped_node
        .add_shard(0, lag_peers, wiped_db.clone(), None)
        .unwrap();

    let wipe_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wipe_deadline {
        if let Ok(st) = wiped_node.shard_status(0)
            && st.snapshot_index >= snap_idx
            && st.last_applied >= snap_idx
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(wiped_node.shard_status(0).unwrap().snapshot_index >= snap_idx);
    assert_replica_matches(&wiped_db, "wiped follower after snapshot");

    wiped_node.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != lag_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra199_snapshot_catchup_partial_custom_table_drop_keeps_remaining_table() {
    let dir = tmp_dir("tra199_partial_drop");
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for i in 0..3 {
        let nid = (i + 1) as u64;
        let mut cfg =
            MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for (i, node) in nodes.iter().enumerate() {
        let nid = (i + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    let leader_idx = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            for (i, n) in nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && st.commit_index >= 1
                {
                    found = Some(i);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        found.expect("3-node Multi-Raft leader election")
    };
    let lag_idx = (leader_idx + 1) % 3;

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE keep_tbl (id UInt64) ENGINE = MergeTree() ORDER BY id".to_string(),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
    router
        .propose_custom_rows_quorum(
            0,
            "keep_tbl".to_string(),
            r#"[{"id":42}]"#.to_string(),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE drop_tbl (id UInt64) ENGINE = MergeTree() ORDER BY id".to_string(),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
    router
        .propose_custom_rows_quorum(
            0,
            "drop_tbl".to_string(),
            r#"[{"id":99}]"#.to_string(),
            None,
            Duration::from_secs(5),
        )
        .unwrap();

    let wait_all = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_all {
        if dbs.iter().all(|db| {
            db.query("SELECT id FROM keep_tbl")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(42)
                && db
                    .query("SELECT id FROM drop_tbl")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(99)
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    nodes[lag_idx].set_partitioned(true);
    router
        .propose_ddl_quorum(
            0,
            "DROP TABLE drop_tbl".to_string(),
            None,
            Duration::from_secs(5),
        )
        .unwrap();

    let target_commit = (0..3)
        .filter(|&i| i != lag_idx)
        .filter_map(|i| nodes[i].shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(0);
    let wait_active = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_active {
        if (0..3).filter(|&i| i != lag_idx).all(|i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.commit_index >= target_commit)
                && dbs[i].query("SELECT id FROM drop_tbl").is_err()
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let mut snap_idx = u64::MAX;
    for (i, node) in nodes.iter().enumerate() {
        if i == lag_idx {
            continue;
        }
        snap_idx = snap_idx.min(node.force_compact_snapshot(0).unwrap());
    }

    let active_indices: Vec<usize> = (0..3).filter(|&i| i != lag_idx).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        Duration::from_secs(10),
    );
    nodes[lag_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        snap_idx,
        snap_idx,
        Duration::from_secs(15),
        "F to install compacted snapshot (partial custom table drop)",
    );

    assert!(dbs[lag_idx].query("SELECT id FROM drop_tbl").is_err());
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT id FROM keep_tbl")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(42)
    );

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// TRA-199: importing keyed snapshot entries must refresh the API-key auth cache. Before the fix a
// populated cache kept serving the pre-import roles, so a role delivered by the snapshot did not
// authenticate until a restart.
#[test]
fn test_tra199_keyed_snapshot_import_refreshes_api_key_auth_cache() {
    let dir = tmp_dir("tra199_auth_cache");
    let leader = TrajectDb::open(DbConfig::new(dir.join("leader"))).unwrap();
    leader
        .query("CREATE ROLE late_reader API_KEY 'k-tra199-late'")
        .unwrap();
    leader
        .query("CREATE POLICY late_pol ON spans FOR late_reader USING (user_id = 'alice')")
        .unwrap();
    let keyed = leader
        .export_keyed_tables_json()
        .unwrap()
        .expect("roles and RLS policies are keyed snapshot entries");

    let follower = TrajectDb::open(DbConfig::new(dir.join("follower"))).unwrap();
    follower
        .query("CREATE ROLE early_reader API_KEY 'k-tra199-early'")
        .unwrap();
    // These lookups leave a valid, populated cache behind.
    assert_eq!(
        follower
            .resolve_api_key_role(Some("k-tra199-early"))
            .as_deref(),
        Some("early_reader")
    );
    assert_eq!(follower.resolve_api_key_role(Some("k-tra199-late")), None);

    follower.import_keyed_tables_json(&keyed).unwrap();
    assert_eq!(
        follower
            .resolve_api_key_role(Some("k-tra199-late"))
            .as_deref(),
        Some("late_reader"),
        "a role delivered by a snapshot must authenticate without a restart"
    );
    assert_eq!(
        follower
            .resolve_api_key_role(Some("k-tra199-early"))
            .as_deref(),
        Some("early_reader")
    );
    let policies = follower.list_policies().unwrap();
    assert!(
        policies.iter().any(|p| p.policy_name.eq_ignore_ascii_case("late_pol")
            && p.role_name.eq_ignore_ascii_case("late_reader")),
        "{policies:?}"
    );
    drop(follower);
    drop(leader);
    let _ = fs::remove_dir_all(&dir);
}

// TRA-199: a role (with API key and grant), an RLS policy and a view created while follower F is
// partitioned reach F through InstallSnapshot, and F authenticates the new role's API key without
// a restart. A role, policy and view that F already holds and that are dropped while it lags are
// removed by the same install, and F then refuses the dropped role's API key.
#[test]
fn test_tra199_snapshot_catchup_delivers_roles_policies_and_views_created_while_lagging() {
    fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ok() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    let dir = tmp_dir("tra199_snap_rbac");
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for i in 0..3 {
        let nid = (i + 1) as u64;
        let mut cfg =
            MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for (i, node) in nodes.iter().enumerate() {
        let nid = (i + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    let mut leader_idx = None;
    wait_for("3-node Multi-Raft leader election", || {
        leader_idx = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        leader_idx.is_some()
    });
    let lag_idx = (leader_idx.unwrap() + 1) % 3;

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");
    let ddl = |sql: &str| {
        router
            .propose_ddl_quorum(0, sql.to_string(), None, Duration::from_secs(5))
            .expect(sql);
    };

    ddl("CREATE ROLE early_reader API_KEY 'k-tra199-early'");
    // Resolving the key on every replica also leaves each auth cache valid and populated.
    wait_for("early_reader on every replica", || {
        dbs.iter().all(|db| {
            db.resolve_api_key_role(Some("k-tra199-early")).as_deref() == Some("early_reader")
        })
    });

    // Created before the partition and dropped while F lags (below).
    for sql in [
        "CREATE ROLE doomed_reader API_KEY 'k-tra199-doomed'",
        "CREATE POLICY doomed_pol ON spans FOR doomed_reader USING (user_id = 'bob')",
        "CREATE VIEW doomed_view AS SELECT name FROM spans",
    ] {
        ddl(sql);
    }
    let has_doomed_role = |db: &TrajectDb| -> bool {
        db.resolve_api_key_role(Some("k-tra199-doomed")).as_deref() == Some("doomed_reader")
    };
    let has_doomed_policy = |db: &TrajectDb| -> bool {
        db.list_policies()
            .is_ok_and(|ps| ps.iter().any(|p| p.policy_name.eq_ignore_ascii_case("doomed_pol")))
    };
    let has_doomed_view =
        |db: &TrajectDb| -> bool { db.query("SELECT name FROM doomed_view").is_ok() };
    wait_for("doomed role, policy and view on every replica", || {
        dbs.iter()
            .all(|db| has_doomed_role(db) && has_doomed_policy(db) && has_doomed_view(db))
    });

    nodes[lag_idx].set_partitioned(true);
    for sql in [
        "CREATE ROLE late_reader API_KEY 'k-tra199-late'",
        "GRANT SELECT ON spans TO late_reader",
        "CREATE POLICY late_pol ON spans FOR late_reader USING (user_id = 'alice')",
        "CREATE VIEW late_view AS SELECT name FROM spans",
    ] {
        ddl(sql);
    }
    router
        .propose_span_batch_quorum(
            0,
            vec![make_span(TraceId::new_random(), "alice", "tra199-rbac-span")],
            Duration::from_secs(5),
        )
        .expect("insert span while F lags");
    // The policy goes before the role it names.
    for sql in [
        "DROP POLICY doomed_pol",
        "DROP ROLE doomed_reader",
        "DROP VIEW doomed_view",
    ] {
        ddl(sql);
    }

    let has_late_state = |db: &TrajectDb| -> bool {
        db.resolve_api_key_role(Some("k-tra199-late")).as_deref() == Some("late_reader")
            && db.list_policies().is_ok_and(|ps| {
                ps.iter().any(|p| {
                    p.policy_name.eq_ignore_ascii_case("late_pol")
                        && p.role_name.eq_ignore_ascii_case("late_reader")
                })
            })
            && db
                .query("SELECT name FROM late_view")
                .is_ok_and(|r| r.rows.len() == 1)
    };
    let target_commit = (0..3)
        .filter(|&i| i != lag_idx)
        .filter_map(|i| nodes[i].shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(0);
    wait_for("late state on both active replicas", || {
        (0..3).filter(|&i| i != lag_idx).all(|i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.commit_index >= target_commit)
                && has_late_state(&dbs[i])
        })
    });
    // F saw none of it, and its populated cache does not know the new key.
    assert!(!has_late_state(&dbs[lag_idx]));
    wait_for("the drops on both active replicas", || {
        (0..3).filter(|&i| i != lag_idx).all(|i| {
            !has_doomed_role(&dbs[i]) && !has_doomed_policy(&dbs[i]) && !has_doomed_view(&dbs[i])
        })
    });
    // F missed the drops too and still holds all three.
    assert!(
        has_doomed_role(&dbs[lag_idx])
            && has_doomed_policy(&dbs[lag_idx])
            && has_doomed_view(&dbs[lag_idx]),
        "F must still hold the doomed role, policy and view before the install"
    );

    let mut snap_idx = u64::MAX;
    for (i, node) in nodes.iter().enumerate() {
        if i != lag_idx {
            snap_idx = snap_idx.min(node.force_compact_snapshot(0).unwrap());
        }
    }
    assert!(snap_idx >= target_commit);

    let active_indices: Vec<usize> = (0..3).filter(|&i| i != lag_idx).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        Duration::from_secs(10),
    );
    nodes[lag_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        snap_idx,
        snap_idx,
        Duration::from_secs(15),
        "F to install the snapshot (roles/policies/views)",
    );
    assert!(
        has_late_state(&dbs[lag_idx]),
        "F must hold the role, policy and view and authenticate the new key after InstallSnapshot"
    );
    assert_eq!(
        dbs[lag_idx]
            .resolve_api_key_role(Some("k-tra199-early"))
            .as_deref(),
        Some("early_reader")
    );
    // The install replaces these keyed namespaces: what was dropped while F lagged is gone.
    assert_eq!(
        dbs[lag_idx].resolve_api_key_role(Some("k-tra199-doomed")),
        None,
        "F must refuse the API key of a role dropped while it lagged"
    );
    assert!(
        !has_doomed_policy(&dbs[lag_idx]),
        "F must not keep an RLS policy dropped while it lagged"
    );
    assert!(
        !has_doomed_view(&dbs[lag_idx]),
        "F must not keep a view dropped while it lagged"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// Leaders on a build before the snapshot format marker stream chunks without it. A transport
// test hook on both active replicas stands in for them, whichever one leads. Lagging follower F
// refuses those chunks, reports why in its shard status and keeps its state. Once leadership
// moves to a replica that sends the marker, F installs the snapshot, the reason clears, and a
// role, policy and view dropped while F lagged are gone from F: the dropped role's API key no
// longer resolves there, so a request with it is not authenticated.
#[test]
fn snapshot_catchup_refuses_unmarked_chunks_until_leadership_moves_to_an_upgraded_replica() {
    fn wait_for(what: &str, timeout: Duration, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + timeout;
        while !ok() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }
    let wait = Duration::from_secs(10);

    let dir = tmp_dir("snap_format_gate");
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for i in 0..3 {
        let nid = (i + 1) as u64;
        let mut cfg =
            MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for (i, node) in nodes.iter().enumerate() {
        let nid = (i + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    let mut leader_idx = None;
    wait_for("3-node Multi-Raft leader election", wait, || {
        leader_idx = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        leader_idx.is_some()
    });
    let lag_idx = (leader_idx.unwrap() + 1) % 3;
    let active: Vec<usize> = (0..3).filter(|&i| i != lag_idx).collect();
    let is_leader = |i: usize| {
        nodes[i]
            .shard_status(0)
            .is_ok_and(|st| st.role == RaftRole::Leader)
    };

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");
    let ddl = |sql: &str| {
        router
            .propose_ddl_quorum(0, sql.to_string(), None, Duration::from_secs(5))
            .expect(sql);
    };

    // Created before the partition and dropped while F lags (below).
    for sql in [
        "CREATE ROLE doomed_reader API_KEY 'k-snapfmt-doomed'",
        "CREATE POLICY doomed_pol ON spans FOR doomed_reader USING (user_id = 'bob')",
        "CREATE VIEW doomed_view AS SELECT name FROM spans",
    ] {
        ddl(sql);
    }
    let has_doomed_role = |db: &TrajectDb| -> bool {
        db.resolve_api_key_role(Some("k-snapfmt-doomed")).as_deref() == Some("doomed_reader")
    };
    let has_doomed_policy = |db: &TrajectDb| -> bool {
        db.list_policies()
            .is_ok_and(|ps| ps.iter().any(|p| p.policy_name.eq_ignore_ascii_case("doomed_pol")))
    };
    let has_doomed_view =
        |db: &TrajectDb| -> bool { db.query("SELECT name FROM doomed_view").is_ok() };
    let has_any_doomed = |db: &TrajectDb| -> bool {
        has_doomed_role(db) || has_doomed_policy(db) || has_doomed_view(db)
    };
    wait_for("doomed role, policy and view on every replica", wait, || {
        dbs.iter()
            .all(|db| has_doomed_role(db) && has_doomed_policy(db) && has_doomed_view(db))
    });

    // Both active replicas now send snapshots the way an earlier build did.
    for &i in &active {
        nodes[i].set_test_strip_snapshot_format_version(true);
    }

    nodes[lag_idx].set_partitioned(true);
    for sql in [
        "CREATE ROLE late_reader API_KEY 'k-snapfmt-late'",
        "GRANT SELECT ON spans TO late_reader",
        "CREATE POLICY late_pol ON spans FOR late_reader USING (user_id = 'alice')",
        "CREATE VIEW late_view AS SELECT name FROM spans",
    ] {
        ddl(sql);
    }
    router
        .propose_span_batch_quorum(
            0,
            vec![make_span(TraceId::new_random(), "alice", "snapfmt-span")],
            Duration::from_secs(5),
        )
        .expect("insert span while F lags");
    // The policy goes before the role it names.
    for sql in [
        "DROP POLICY doomed_pol",
        "DROP ROLE doomed_reader",
        "DROP VIEW doomed_view",
    ] {
        ddl(sql);
    }

    let has_late_state = |db: &TrajectDb| -> bool {
        db.resolve_api_key_role(Some("k-snapfmt-late")).as_deref() == Some("late_reader")
            && db.list_policies().is_ok_and(|ps| {
                ps.iter().any(|p| {
                    p.policy_name.eq_ignore_ascii_case("late_pol")
                        && p.role_name.eq_ignore_ascii_case("late_reader")
                })
            })
            && db
                .query("SELECT name FROM late_view")
                .is_ok_and(|r| r.rows.len() == 1)
    };
    let target_commit = active
        .iter()
        .filter_map(|&i| nodes[i].shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(0);
    wait_for("late state and the drops on both active replicas", wait, || {
        active.iter().all(|&i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.commit_index >= target_commit)
                && has_late_state(&dbs[i])
                && !has_any_doomed(&dbs[i])
        })
    });
    assert!(!has_late_state(&dbs[lag_idx]));
    assert!(
        has_doomed_role(&dbs[lag_idx])
            && has_doomed_policy(&dbs[lag_idx])
            && has_doomed_view(&dbs[lag_idx]),
        "F must still hold the doomed role, policy and view before any install"
    );

    // Compact both active replicas so F can only catch up through a snapshot.
    let mut snap_idx = u64::MAX;
    for &i in &active {
        snap_idx = snap_idx.min(nodes[i].force_compact_snapshot(0).unwrap());
    }
    assert!(snap_idx >= target_commit);

    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active,
        0,
        &nodes[lag_idx],
        wait,
    );
    nodes[lag_idx].set_partitioned(false);
    {
        let deadline = Instant::now() + wait;
        while !nodes[lag_idx].shard_status(0).is_ok_and(|st| {
            st.snapshot_install_blocked_reason
                .as_deref()
                .is_some_and(|r| r.starts_with("snapshot_format_too_old"))
        }) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for F to refuse the unmarked snapshot: {}",
                crate::raft_snapshot::format_snapshot_catchup_diag(
                    &nodes,
                    &active,
                    0,
                    &nodes[lag_idx],
                )
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
    let st = nodes[lag_idx].shard_status(0).unwrap();
    assert!(st.snapshot_install_refused_count >= 1, "each refusal is counted");
    assert!(st.last_apply_error.is_none(), "a refusal is not an apply error");
    assert!(
        st.snapshot_index < snap_idx && st.last_applied < snap_idx,
        "F must stay behind rather than install an unmarked snapshot"
    );
    assert!(!has_late_state(&dbs[lag_idx]), "nothing from the refused snapshot is installed");
    assert!(
        has_doomed_role(&dbs[lag_idx])
            && has_doomed_policy(&dbs[lag_idx])
            && has_doomed_view(&dbs[lag_idx]),
        "a refusal leaves F's catalog and keyed namespaces as they were"
    );

    // The active replica that does not lead now is upgraded, and leadership moves to it. F's
    // log stays behind the compaction point, so it is never a transfer target and never wins
    // an election. The replica that keeps stripping hands leadership over whenever it leads, so
    // only the upgraded replica's snapshot can reach F.
    let mut current = None;
    wait_for("an active replica to lead", wait, || {
        current = active.iter().copied().find(|&i| is_leader(i));
        current.is_some()
    });
    let earlier = current.unwrap();
    let upgraded = active.iter().copied().find(|&i| i != earlier).unwrap();
    nodes[upgraded].set_test_strip_snapshot_format_version(false);
    {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !nodes[lag_idx]
            .shard_status(0)
            .is_ok_and(|st| st.snapshot_index >= snap_idx && st.last_applied >= snap_idx)
        {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for F to install the upgraded leader's snapshot (expected >= {snap_idx}): {}",
                crate::raft_snapshot::format_snapshot_catchup_diag(
                    &nodes,
                    &active,
                    0,
                    &nodes[lag_idx],
                )
            );
            if is_leader(earlier) {
                let _ = nodes[earlier].transfer_all_leaderships_gracefully(Duration::from_secs(3));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    let st = nodes[lag_idx].shard_status(0).unwrap();
    assert!(
        st.snapshot_install_blocked_reason.is_none(),
        "the refusal reason clears once F installs: {:?}",
        st.snapshot_install_blocked_reason
    );
    assert!(
        has_late_state(&dbs[lag_idx]),
        "F must hold the role, policy and view created while it lagged"
    );
    assert_eq!(
        dbs[lag_idx].resolve_api_key_role(Some("k-snapfmt-doomed")),
        None,
        "F must not authenticate the API key of a role dropped while it lagged"
    );
    assert!(
        !has_doomed_policy(&dbs[lag_idx]),
        "F must not keep an RLS policy dropped while it lagged"
    );
    assert!(
        !has_doomed_view(&dbs[lag_idx]),
        "F must not keep a view dropped while it lagged"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_three_replica_coordinator_delete_user_commits_all_shards() {
    let dir = tmp_dir("mr_3rep_coord_deluser");

    // Spin up 2 shards, each backed by an independent 3-replica Multi-Raft group + HTTP servers.
    let mut ring = ConsistentHashRing::new(128);
    let mut replica_map: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    let mut shard_nodes: Vec<Vec<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut shard_dbs: Vec<Vec<Arc<TrajectDb>>> = Vec::new();
    let mut shard_http_servers = Vec::new();

    for sid in 0..2u32 {
        let mut nodes = Vec::new();
        let mut dbs = Vec::new();
        let mut http_eps = Vec::new();
        let mut mr_reps = Vec::new();

        for r in 0..3u64 {
            let nid = u64::from(sid) * 10 + r + 1;
            let mut cfg = MultiRaftNodeConfig::new(
                nid,
                "127.0.0.1:0",
                dir.join(format!("s{sid}_raft_{nid}")),
            );
            cfg.heartbeat_ms = 50;
            cfg.election_timeout_ms = 240;
            nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn multiraft node"));
        }
        for node in &nodes {
            let nid = node.node_id();
            let db = Arc::new(
                TrajectDb::open(DbConfig::new(dir.join(format!("s{sid}_db_{nid}"))))
                    .expect("open shard replica db"),
            );
            let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn replica http");
            let http_url = format!("http://{}", srv.addr);
            http_eps.push(http_url.clone());
            mr_reps.push(ShardReplicaEndpoint::new(
                nid,
                sid,
                http_url,
                node.addr().to_string(),
            ));
            let peers: HashMap<u64, String> = nodes
                .iter()
                .filter(|n| n.node_id() != nid)
                .map(|n| (n.node_id(), n.addr().to_string()))
                .collect();
            node.add_shard(sid, peers, db.clone(), None)
                .expect("add multiraft shard");
            dbs.push(db);
            shard_http_servers.push(srv);
        }
        ring.add_shard(sid, http_eps);
        replica_map.insert(sid, mr_reps);
        shard_nodes.push(nodes);
        shard_dbs.push(dbs);
    }

    // Wait for leader election and initial term commit on both 3-replica Raft groups.
    let mut leader_idxs = Vec::new();
    for (sid, nodes) in shard_nodes.iter().enumerate() {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut found = None;
        while Instant::now() < deadline {
            for (i, n) in nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(sid as u32)
                    && st.role == RaftRole::Leader
                    && st.commit_index >= 1
                {
                    found = Some(i);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        leader_idxs.push(found.expect("multiraft shard must elect a leader"));
    }

    let router = Arc::new(ShardLeaderRouter::with_replicas(
        replica_map,
        None,
        "localhost",
    ));
    let coord = spawn_coordinator_with_config(
        ring.clone(),
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .expect("spawn multiraft coordinator");

    // Pick traces routing to shard 0 and shard 1, including a mixed trace (alice + bob spans) on
    // each shard with span-level and trace-level eval scores.
    let pick_traces_for_shard = |target_sid: u32, count: usize, start: u128| -> Vec<TraceId> {
        let mut out = Vec::with_capacity(count);
        let mut i = start;
        while out.len() < count {
            let tid = TraceId(i.to_be_bytes());
            if ring.route(&tid.to_hex()).map(|s| s.shard_id) == Some(target_sid) {
                out.push(tid);
            }
            i += 1;
        }
        out
    };

    for sid in 0..2u32 {
        let tids = pick_traces_for_shard(sid, 3, (u128::from(sid) + 1) * 10_000);
        let (t_alice, t_bob, t_mixed) = (tids[0], tids[1], tids[2]);

        let sp_alice = make_span(t_alice, "alice", "alice-private-payload");
        let sp_bob = make_span(t_bob, "bob", "bob-retained-payload");
        let sp_mix_alice = make_span(t_mixed, "alice", "alice-mixed-payload");
        let sp_mix_bob = make_span(t_mixed, "bob", "bob-mixed-payload");

        let spans_json = JsonValue::Array(vec![
            sp_alice.to_json(),
            sp_bob.to_json(),
            sp_mix_alice.to_json(),
            sp_mix_bob.to_json(),
        ])
        .to_canonical_string();
        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/spans/batch",
            spans_json.as_bytes(),
            &[],
        );
        assert!(
            (200..300).contains(&st),
            "span ingest failed on shard {sid}: HTTP {st} {body}"
        );

        let mut sc_alice = make_score(t_alice, "quality", 0.2, &format!("sc_a_{sid}"));
        sc_alice.rationale = "alice confidential rationale".into();
        let mut sc_bob = make_score(t_bob, "quality", 0.9, &format!("sc_b_{sid}"));
        sc_bob.rationale = "bob kept rationale".into();
        let mut sc_mix_a = make_score(t_mixed, "quality", 0.3, &format!("sc_ma_{sid}"));
        sc_mix_a.span_id = Some(sp_mix_alice.span_id);
        sc_mix_a.rationale = "alice mixed span rationale".into();
        let mut sc_mix_b = make_score(t_mixed, "quality", 0.8, &format!("sc_mb_{sid}"));
        sc_mix_b.span_id = Some(sp_mix_bob.span_id);
        sc_mix_b.rationale = "bob mixed span rationale".into();
        let mut sc_mix_trace = make_score(t_mixed, "quality", 0.7, &format!("sc_mt_{sid}"));
        sc_mix_trace.rationale = "shared trace rationale".into();

        for sc in [sc_alice, sc_bob, sc_mix_a, sc_mix_b, sc_mix_trace] {
            let payload = sc.to_json().to_canonical_string();
            let (sst, sbody) =
                http_req(&coord.addr, "POST", "/api/v1/scores", payload.as_bytes(), &[]);
            assert!(
                (200..300).contains(&sst),
                "score ingest failed on shard {sid}: HTTP {sst} {sbody}"
            );
        }
    }

    // Record commit_index before DELETE USER and inject a 3.0 s leader apply delay on shard 0
    // (exceeding the legacy 0.8 s / 1.6 s / 2.5 s attempt caps) to verify a single clean Raft
    // commit without duplicate proposals or HTTP 503 committed_shards [].
    let pre_commit: Vec<u64> = (0..2usize)
        .map(|sid| {
            shard_nodes[sid][leader_idxs[sid]]
                .shard_status(sid as u32)
                .unwrap()
                .commit_index
        })
        .collect();
    shard_nodes[0][leader_idxs[0]].set_test_delay_next_propose_ms(3_000);

    let (del_status, del_body) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"DELETE USER 'alice'"}"#,
        &[],
    );
    assert_eq!(
        del_status, 200,
        "Multi-Raft coordinator DELETE USER must return 200 (not 503): {del_body}"
    );
    let del_json = json::parse(&del_body).expect("valid DELETE USER response JSON");
    let committed_shards: Vec<i64> = del_json
        .get("committed_shards")
        .and_then(|v| v.as_array())
        .expect("200 DELETE USER response must include committed_shards")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    assert_eq!(
        committed_shards,
        vec![0, 1],
        "expected all shards in committed_shards: {del_body}"
    );

    // Verify each shard appended exactly one Raft entry for DELETE USER and wait for all 6
    // replicas (leaders + followers) to apply through that index.
    let mut target_indices = Vec::new();
    for sid in 0..2usize {
        let post = shard_nodes[sid][leader_idxs[sid]]
            .shard_status(sid as u32)
            .unwrap()
            .commit_index;
        assert_eq!(
            post,
            pre_commit[sid] + 1,
            "shard {sid} DELETE USER must commit in exactly 1 Raft entry (pre={}, post={})",
            pre_commit[sid],
            post
        );
        target_indices.push(post);
    }
    for sid in 0..2usize {
        let need = target_indices[sid];
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if shard_nodes[sid]
                .iter()
                .all(|n| n.shard_status(sid as u32).is_ok_and(|st| st.last_applied >= need))
            {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        for (r, node) in shard_nodes[sid].iter().enumerate() {
            let st = node.shard_status(sid as u32).unwrap();
            assert!(
                st.last_applied >= need,
                "shard {sid} replica {r} did not apply up to {need} (last_applied={})",
                st.last_applied
            );
        }
    }

    // Verify per-replica span and score erasure across ALL 6 replicas (leader + 2 followers per shard).
    for (sid, dbs) in shard_dbs.iter().enumerate() {
        let expected_scores: HashSet<String> = [
            format!("sc_b_{sid}"),
            format!("sc_mb_{sid}"),
            format!("sc_mt_{sid}"),
        ]
        .into_iter()
        .collect();
        for (r, db) in dbs.iter().enumerate() {
            let alice_spans = db
                .query("SELECT count() FROM spans WHERE user_id = 'alice'")
                .unwrap();
            assert_eq!(
                alice_spans.rows[0][0].as_i64(),
                Some(0),
                "shard {sid} replica {r} still has alice spans"
            );
            let bob_spans = db
                .query("SELECT count() FROM spans WHERE user_id = 'bob'")
                .unwrap();
            assert_eq!(
                bob_spans.rows[0][0].as_i64(),
                Some(2),
                "shard {sid} replica {r} lost bob spans"
            );
            let scores = db
                .query("SELECT score_id, rationale FROM scores")
                .unwrap();
            let got_ids: HashSet<String> = scores
                .rows
                .iter()
                .filter_map(|row| row[0].as_str().map(str::to_string))
                .collect();
            assert_eq!(
                got_ids, expected_scores,
                "shard {sid} replica {r} unexpected surviving scores"
            );
            for row in &scores.rows {
                let rat = row[1].as_str().unwrap_or("");
                assert!(
                    !rat.contains("alice"),
                    "shard {sid} replica {r} retained erased user rationale: {rat}"
                );
            }
        }
    }

    coord.stop();
    for srv in shard_http_servers {
        srv.stop();
    }
    for nodes in shard_nodes {
        for n in nodes {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
