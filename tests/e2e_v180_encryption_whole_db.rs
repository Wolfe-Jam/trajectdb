//! End-to-End Verification Suite for Whole-DB Zero-Plaintext Encryption-at-Rest (Track 5B):
//!
//! 1. **Forensic Zero-Plaintext Disk Walk**:
//!    Ingests high-entropy secret canaries across Spans (`.tseg`, Merkle `.tpak`, `fulltext.tidx`,
//!    `vectors.thnsw`), Scores & Memories (`.tsst`), Materialized Views (`mv_catalog.json`,
//!    `.bin`, `.wal`), Dictionaries (`dictionaries/*.json`), IVF-RaBitQ++ Vector Indexes (`TIV2`
//!    `B=4` + `TV01` & `TIV1` + `SQ8` + `TV01`, local + cold remote ObjectStore), Standalone
//!    `RaftNode` (`raft_log.bin` + `raft_snapshot.bin`), and Live `MultiRaftClusterNode`
//!    (streaming snapshot chunk files `chunk_*.bin`), then recursively walks EVERY file on disk
//!    proving ZERO bytes match ANY canary token (exact-case OR lowercased)!
//! 2. **Restart, Online Master Key Rotation & Tamper Rejection**:
//!    Verifies full state restoration across restarts, zero-downtime live master key rotation
//!    (`kid = 1 -> kid = 2`) with dual-version persistence, fail-closed rejection on wrong/missing
//!    key, and 1-bit tamper rejection across secondary indexes, MVs, and dictionaries.
//! 3. **Named KMS Vault Persistence Across Restart**:
//!    Verifies `kms/named_keys.tae2` seals named KMS keys under the master key with zero plaintext
//!    key hex on disk, automatically reloads all named keys + versions on DB restart, survives
//!    master key rotation, and fails closed on wrong/missing master key.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftConfig};
use trajectdb::cluster::raft::{RaftNode, RaftRole};
use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, is_aead_envelope, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::memory::{MemoryRecord, MemoryTier};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::dictionaries::{
    DictKey, DictValue, DictionaryAttrDef, DictionaryAttrType, DictionaryDef, DictionaryLayout,
    DictionarySource,
};
use trajectdb::storage::ivf_vector::{
    IvfBuildConfig, IvfQuantBits, IvfVectorIndex, IvfVectorItem,
};
use trajectdb::storage::materialized_views::{
    MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::vector::DistanceMetric;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v180_enc_{prefix}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn collect_files_recursive(root: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_files_recursive(&p, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir src").flatten() {
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target);
        } else if p.is_file() {
            fs::copy(&p, &target).expect("copy file");
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_unit_vec(dim: usize, seed: u64) -> Vec<f32> {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut v = Vec::with_capacity(dim);
    let mut norm_sq = 0.0f32;
    for _ in 0..dim {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let f = (((x >> 40) as f32) / ((1u32 << 24) as f32)) * 2.0 - 1.0;
        norm_sq += f * f;
        v.push(f);
    }
    let inv = 1.0 / norm_sq.sqrt().max(1e-6);
    for c in &mut v {
        *c *= inv;
    }
    v
}

fn make_secret_span(
    trace_id: TraceId,
    prompt_canary: &str,
    output_canary: &str,
    mv_canary: &str,
    embedding: Vec<f32>,
    ts: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "secret_note".into(),
        JsonValue::String(format!("attr_{prompt_canary}_{mv_canary}")),
    );
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        parent_span_id: None,
        name: format!("span_{mv_canary}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: ts,
        end_ns: ts + 25_000_000,
        model: format!("model_{mv_canary}"),
        provider: "openai".into(),
        agent_name: format!("agent_{mv_canary}"),
        user_id: "user_zero_plain".into(),
        conversation_id: "conv_zero_plain".into(),
        session_id: "sess_zero_plain".into(),
        input_messages: vec![ChatMessage {
            role: "user".into(),
            content: format!("Highly confidential prompt: {prompt_canary} payload"),
            name: None,
            tool_call_id: None,
            parts: None,
            tool_calls: Vec::new(),
        }],
        output_text: format!("Highly confidential output: {output_canary} response"),
        input_tokens: 120,
        output_tokens: 80,
        cost_usd: 0.015,
        embedding: Some(embedding),
        attributes: attrs,
        ..Span::default()
    }
}

fn make_canary_mv(name: &str) -> MaterializedViewDef {
    MaterializedViewDef::new(
        name,
        MvSourceTable::Spans,
        None,
        vec![
            MvGroupKey::Column("model".into()),
            MvGroupKey::Column("agent_name".into()),
        ],
        None,
        vec![
            MvAggregateSpec::new("span_cnt", MvAggregateFunc::Count, ""),
            MvAggregateSpec::new("tok_sum", MvAggregateFunc::Sum, "total_tokens"),
        ],
    )
}

fn make_canary_dict(name: &str) -> DictionaryDef {
    DictionaryDef::new(
        name,
        DictionaryLayout::Hashed,
        vec!["secret_id".into()],
        vec![
            DictionaryAttrDef::new(
                "secret_label",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            ),
            DictionaryAttrDef::new(
                "priority",
                DictionaryAttrType::Int64,
                DictValue::Int64(0),
            ),
        ],
        DictionarySource::Inline,
        300,
    )
}

#[test]
fn test_whole_db_zero_plaintext_forensic_disk_walk() {
    let tmp = TempDirGuard::new("forensic_walk");
    let data_dir = tmp.path().join("db_root");
    let key1 = derive_key_from_secret("trajectdb-forensic-master-key-v1-2026");
    let wrong_key = derive_key_from_secret("trajectdb-wrong-attacker-key-9999");
    let kr = KeyRing::new(1, key1);
    let wrong_kr = KeyRing::new(1, wrong_key);

    let now = now_unix_nanos();
    let tid = TraceId::new_random();
    let dim = 64usize;
    let emb0 = make_unit_vec(dim, 1001);

    // 1. Open encrypted TrajectDb and ingest canaries across EVERY storage subsystem!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(kr.clone());
        let db = TrajectDb::open(cfg).expect("open encrypted TrajectDb");

        // Materialized view (captures `CANARY_MV_4466` in flushed `.bin` AND `CANARY_MV_WAL_4467` in `.wal`)
        db.mv_catalog()
            .create_mv(make_canary_mv("mv_forensic_audit"), false)
            .expect("create encrypted MV");

        // Dictionary (captures `CANARY_DICT_3377` in `dictionaries/dict_forensic_audit.json`)
        db.dictionaries()
            .create_dictionary(make_canary_dict("dict_forensic_audit"), false)
            .expect("create encrypted dictionary");
        let mut drow = BTreeMap::new();
        drow.insert(
            "secret_id".into(),
            DictValue::String("key_CANARY_DICT_3377".into()),
        );
        drow.insert(
            "secret_label".into(),
            DictValue::String("val_CANARY_DICT_3377_confidential".into()),
        );
        drow.insert("priority".into(), DictValue::Int64(42));
        db.dictionaries()
            .upsert_rows("dict_forensic_audit", vec![drow])
            .expect("upsert encrypted dictionary row");

        // Spans -> .tseg + Merkle .tpak + indexes/fulltext.tidx + indexes/vectors.thnsw + MV
        let sp1 = make_secret_span(
            tid,
            "CANARY_SPAN_PROMPT_9911",
            "CANARY_SPAN_OUTPUT_9922",
            "CANARY_MV_4466",
            emb0.clone(),
            now,
        );
        db.ingest_span(sp1).expect("ingest encrypted span 1");

        // Score -> EvalLSM .tsst (metric name is part of LSM routing key; sensitive payload fields carry canary!)
        let score = EvalScore {
            score_id: SpanId::new_random().to_hex(),
            trace_id: tid,
            span_id: None,
            name: "faithfulness".into(),
            value_num: Some(0.97),
            value_bool: Some(true),
            value_cat: Some("CANARY_SCORE_7733_PASS".into()),
            source: ScoreSource::LlmJudge,
            evaluator_version: "judge-v1".into(),
            rationale: "Detailed rubric containing CANARY_SCORE_7733 secret".into(),
            experiment_id: "exp_CANARY_SCORE_7733".into(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        };
        db.put_score(score).expect("put encrypted score");

        // Memory -> EvalLSM .tsst
        let mem = MemoryRecord {
            memory_id: "mem_forensic_1".into(),
            tier: MemoryTier::Episodic,
            agent_name: "forensic_agent".into(),
            user_id: "user_zero_plain".into(),
            conversation_id: "conv_zero_plain".into(),
            content: "Private episodic memory CANARY_MEMORY_6644 never plaintext".into(),
            salience: 0.95,
            confidence: 0.99,
            valid_from_ns: now,
            valid_until_ns: None,
            recorded_ns: now,
            superseded_by: None,
            source_trace_id: Some(tid),
            source_span_id: None,
            edges: Vec::new(),
            tags: vec!["tag_CANARY_MEMORY_6644".into()],
            attributes: BTreeMap::new(),
        };
        db.put_memory(mem).expect("put encrypted memory");

        // Flush segments, Merkle, EvalLSM, secondary FST & HNSW, and checkpoint MV `.bin`!
        db.flush().expect("flush encrypted db");
        db.mv_catalog().flush().expect("checkpoint encrypted MV");

        // Ingest one more span into MV `.wal` (uncheckpointed) so `.wal` is ALSO encrypted on disk!
        let sp2 = make_secret_span(
            TraceId::new_random(),
            "CANARY_SPAN_PROMPT_9911",
            "CANARY_SPAN_OUTPUT_9922",
            "CANARY_MV_WAL_4467",
            make_unit_vec(dim, 1002),
            now + 1_000,
        );
        db.ingest_span(sp2).expect("ingest encrypted span 2");
        db.flush().expect("flush span 2");

        // Verify secondary index files on disk ARE AEAD envelopes!
        let ft_disk = fs::read(data_dir.join("indexes").join("fulltext.tidx"))
            .expect("read fulltext.tidx");
        assert!(
            is_aead_envelope(&ft_disk),
            "indexes/fulltext.tidx must be sealed in a TAE2 AEAD envelope"
        );
        let hnsw_disk = fs::read(data_dir.join("indexes").join("vectors.thnsw"))
            .expect("read vectors.thnsw");
        assert!(
            is_aead_envelope(&hnsw_disk),
            "indexes/vectors.thnsw must be sealed in a TAE2 AEAD envelope"
        );

        // Verify MV catalog, MV .bin, and dictionary file ARE AEAD envelopes!
        assert!(is_aead_envelope(
            &fs::read(data_dir.join("mv_catalog.json")).expect("read mv_catalog.json")
        ));
        assert!(is_aead_envelope(
            &fs::read(data_dir.join("mv_states").join("mv_forensic_audit.bin"))
                .expect("read mv .bin")
        ));
        assert!(is_aead_envelope(
            &fs::read(data_dir.join("dictionaries").join("dict_forensic_audit.json"))
                .expect("read dict json")
        ));

        // Build encrypted IVF-RaBitQ++ (TIV2 B=4 + TV01 exact) via TrajectDb directly too!
        let ivf_items: Vec<IvfVectorItem> = (0..128u64)
            .map(|i| IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: if i % 2 == 0 {
                    "tenant_alpha".into()
                } else {
                    "tenant_beta".into()
                },
                vector: make_unit_vec(dim, 5000 + i),
            })
            .collect();
        let ivf_cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 8,
            kmeans_iters: 6,
            store_exact_f32: true,
            seed: 42,
            ..IvfBuildConfig::default()
        }
        .with_quant_bits(IvfQuantBits::Bits4);
        let ivf_sum = db
            .build_ivf_vector_index(&ivf_items, &ivf_cfg)
            .expect("build encrypted IVF via db");
        assert_eq!(ivf_sum.total_vectors, 128);
        let (ivf_hits, _) = db
            .search_vector_ivf(&ivf_items[0].vector, 5, 8, Some("tenant_alpha"))
            .expect("search encrypted IVF");
        assert_eq!(ivf_hits[0].trace_id, ivf_items[0].trace_id);
    }

    // 2. Test standalone IvfVectorIndex (TIV2 B=4 + TV01 AND TIV1 + SQ8 + TV01, Local + Remote ObjectStore)
    {
        let items: Vec<IvfVectorItem> = (0..96u64)
            .map(|i| IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: "tenant_sec".into(),
                vector: make_unit_vec(dim, 9000 + i),
            })
            .collect();

        for (label, bits) in [("tiv1_b1", IvfQuantBits::Bits1), ("tiv2_b4", IvfQuantBits::Bits4)] {
            let p = data_dir.join("indexes").join(format!("enc_{label}.tivf"));
            let cfg = IvfBuildConfig {
                dim,
                metric: DistanceMetric::Cosine,
                nlist: 6,
                kmeans_iters: 6,
                store_exact_f32: true,
                seed: 123,
                ..IvfBuildConfig::default()
            }
            .with_quant_bits(bits)
            .with_key_ring(kr.clone());

            let built = IvfVectorIndex::build_and_save(&items, &cfg, &p).expect("build enc IVF");
            assert!(built.is_encrypted());
            let (hits_built, _) = built
                .search_with_stats(&items[3].vector, 5, 6, Some("tenant_sec"))
                .expect("search built enc IVF");
            assert_eq!(hits_built[0].trace_id, items[3].trace_id);

            // Reopen locally with right KeyRing (both cached and streaming cache=0 paths!)
            let reopened = IvfVectorIndex::open_with_keyring(&p, Some(kr.clone()))
                .expect("reopen enc IVF with key");
            assert!(reopened.is_encrypted());
            let (hits_reopen, _) = reopened
                .search_with_stats(&items[3].vector, 5, 6, Some("tenant_sec"))
                .expect("search reopened enc IVF");
            assert_eq!(hits_reopen[0].trace_id, items[3].trace_id);

            reopened.set_cache_capacity_bytes(0);
            reopened.clear_cache();
            let (hits_stream, _) = reopened
                .search_with_stats(&items[3].vector, 5, 6, Some("tenant_sec"))
                .expect("search streaming enc IVF");
            assert_eq!(hits_stream[0].trace_id, items[3].trace_id);

            // Cold remote ObjectStore range-GET transparent decryption!
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let rkey = format!("vectors/{label}.tivf");
            let fsize = IvfVectorIndex::publish_file_to_object_store(&p, store.as_ref(), &rkey)
                .expect("publish enc IVF");
            let remote = IvfVectorIndex::open_remote_with_keyring(
                &rkey,
                fsize,
                Arc::clone(&store),
                Some(kr.clone()),
            )
            .expect("open remote enc IVF");
            let (hits_rem, _) = remote
                .search_with_stats(&items[3].vector, 5, 6, Some("tenant_sec"))
                .expect("search remote enc IVF");
            assert_eq!(hits_rem[0].trace_id, items[3].trace_id);

            // Missing key & wrong key MUST FAIL CLOSED (both local and remote)!
            assert!(
                IvfVectorIndex::open_local(&p).is_err(),
                "{label}: encrypted .tivf must fail closed without key"
            );
            assert!(
                IvfVectorIndex::open_with_keyring(&p, Some(wrong_kr.clone())).is_err(),
                "{label}: encrypted .tivf must fail closed with wrong key"
            );
            assert!(
                IvfVectorIndex::open_remote(&rkey, fsize, Arc::clone(&store)).is_err(),
                "{label}: remote encrypted .tivf must fail closed without key"
            );
            assert!(
                IvfVectorIndex::open_remote_with_keyring(
                    &rkey,
                    fsize,
                    Arc::clone(&store),
                    Some(wrong_kr.clone())
                )
                .is_err(),
                "{label}: remote encrypted .tivf must fail closed with wrong key"
            );

            // 1-bit tamper in centroids AND 1-bit tamper in postings (even if CRCs were recomputed!)
            let raw = fs::read(&p).expect("read enc .tivf");
            let c_off = u64::from_le_bytes(raw[32..40].try_into().unwrap()) as usize;
            let p_off = u64::from_le_bytes(raw[48..56].try_into().unwrap()) as usize;
            let mut tampered_centroids = raw.clone();
            tampered_centroids[c_off + 24] ^= 0x01;
            // Recompute trailer meta CRC to prove AES-256-GCM tag itself catches the flip!
            let new_meta_crc = crc32c(&tampered_centroids[..p_off]);
            let tlen = tampered_centroids.len();
            tampered_centroids[tlen - 8..tlen - 4].copy_from_slice(&new_meta_crc.to_le_bytes());
            let tc_path = tmp.path().join(format!("tampered_c_{label}.tivf"));
            fs::write(&tc_path, &tampered_centroids).unwrap();
            assert!(
                IvfVectorIndex::open_with_keyring(&tc_path, Some(kr.clone())).is_err(),
                "{label}: 1-bit tamper in encrypted centroids must fail GCM auth"
            );

            let mut tampered_block = raw.clone();
            tampered_block[p_off + 24] ^= 0x01;
            let tb_path = tmp.path().join(format!("tampered_b_{label}.tivf"));
            fs::write(&tb_path, &tampered_block).unwrap();
            let opened_tb = IvfVectorIndex::open_with_keyring(&tb_path, Some(kr.clone()))
                .expect("header still intact");
            assert!(
                opened_tb
                    .search_with_stats(&items[3].vector, 5, 6, Some("tenant_sec"))
                    .is_err(),
                "{label}: 1-bit tamper in encrypted cluster block must fail closed on search"
            );
        }

        // Legacy unencrypted `.tivf` opens cleanly without a KeyRing, while opening it with
        // an active master KeyRing MUST fail closed (plaintext downgrade rejection)!
        let legacy_path = tmp.path().join("legacy_plain.tivf");
        let legacy_cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 7,
            ..IvfBuildConfig::default()
        };
        let _ = IvfVectorIndex::build_and_save(&items, &legacy_cfg, &legacy_path)
            .expect("build legacy plain IVF");
        let legacy_open = IvfVectorIndex::open_local(&legacy_path)
            .expect("legacy unencrypted .tivf must open cleanly without KeyRing");
        assert!(!legacy_open.is_encrypted());
        let (lhits, _) = legacy_open
            .search_with_stats(&items[0].vector, 3, 4, Some("tenant_sec"))
            .expect("search legacy IVF");
        assert_eq!(lhits[0].trace_id, items[0].trace_id);
        assert!(
            IvfVectorIndex::open_with_keyring(&legacy_path, Some(kr.clone())).is_err(),
            "plaintext .tivf must fail closed when opened with an active master KeyRing"
        );
    }

    // 3. Test Standalone RaftNode + Live MultiRaftClusterNode encryption-at-rest!
    {
        let raft_dir = data_dir.join("raft_standalone");
        {
            let mut node = RaftNode::open_with_keyring(1, vec![], Some(raft_dir.clone()), Some(kr.clone()))
                .expect("open encrypted RaftNode");
            let _ = node.start_election().expect("elect self");
            let idx1 = node
                .propose(b"cmd1:CANARY_RAFT_2288:secret_sql_ddl".to_vec())
                .expect("propose 1");
            let idx2 = node
                .propose(b"cmd2:CANARY_RAFT_2288:secret_span".to_vec())
                .expect("propose 2");
            assert_eq!(idx1, 1);
            assert_eq!(idx2, 2);
            node.compact_log(2, b"snapshot_body:CANARY_RAFT_2288:state".to_vec())
                .expect("compact encrypted snapshot");
            let idx3 = node
                .propose(b"cmd3:CANARY_RAFT_2288:post_snap".to_vec())
                .expect("propose 3");
            assert_eq!(idx3, 3);
        }

        // Verify reload with right KeyRing succeeds with exact state!
        let recovered = RaftNode::open_with_keyring(1, vec![], Some(raft_dir.clone()), Some(kr.clone()))
            .expect("reload encrypted RaftNode");
        assert_eq!(recovered.snapshot_index, 2);
        assert_eq!(
            recovered.snapshot_data,
            b"snapshot_body:CANARY_RAFT_2288:state"
        );
        assert_eq!(recovered.log.len(), 1);
        assert_eq!(
            recovered.log[0].command,
            b"cmd3:CANARY_RAFT_2288:post_snap"
        );

        // Missing key & wrong key MUST FAIL CLOSED!
        assert!(
            RaftNode::new(1, vec![], Some(raft_dir.clone())).is_err(),
            "encrypted RaftNode must fail closed without key"
        );
        assert!(
            RaftNode::open_with_keyring(1, vec![], Some(raft_dir.clone()), Some(wrong_kr.clone()))
                .is_err(),
            "encrypted RaftNode must fail closed with wrong key"
        );

        // 1-bit tamper on raft_log.bin -> fails closed!
        let tamper_log_dir = tmp.path().join("raft_tamper_log");
        copy_dir_recursive(&raft_dir, &tamper_log_dir);
        let mut log_bytes = fs::read(tamper_log_dir.join("raft_log.bin")).unwrap();
        let last = log_bytes.len() - 1;
        log_bytes[last] ^= 0x01;
        fs::write(tamper_log_dir.join("raft_log.bin"), &log_bytes).unwrap();
        assert!(
            RaftNode::open_with_keyring(1, vec![], Some(tamper_log_dir), Some(kr.clone())).is_err(),
            "1-bit tamper in encrypted raft_log.bin must fail closed"
        );

        // 1-bit tamper on raft_snapshot.bin -> fails closed!
        let tamper_snap_dir = tmp.path().join("raft_tamper_snap");
        copy_dir_recursive(&raft_dir, &tamper_snap_dir);
        let mut snap_bytes = fs::read(tamper_snap_dir.join("raft_snapshot.bin")).unwrap();
        snap_bytes[30] ^= 0x01;
        fs::write(tamper_snap_dir.join("raft_snapshot.bin"), &snap_bytes).unwrap();
        assert!(
            RaftNode::open_with_keyring(1, vec![], Some(tamper_snap_dir), Some(kr.clone()))
                .is_err(),
            "1-bit tamper in encrypted raft_snapshot.bin must fail closed"
        );

        // Live MultiRaftClusterNode (propagates KeyRing into shard RaftNode + streaming snapshot chunks!)
        let mr_dir = data_dir.join("multi_raft_enc");
        let mr_db_dir = data_dir.join("multi_raft_db");
        {
            let mut db_cfg = DbConfig::new(&mr_db_dir);
            db_cfg.key_ring = Some(kr.clone());
            let mr_db = Arc::new(TrajectDb::open(db_cfg).expect("open encrypted mr_db"));

            let mr_cfg = MultiRaftConfig::new(1, "127.0.0.1:0", &mr_dir)
                .with_snapshot_interval_entries(0)
                .with_key_ring(kr.clone());
            let node = MultiRaftClusterNode::spawn(mr_cfg).expect("spawn encrypted MultiRaft node");
            let _group = node
                .add_shard(0, HashMap::new(), Arc::clone(&mr_db), None)
                .expect("add encrypted shard 0");

            // Wait briefly for single-node shard 0 leader election
            let mut elected = false;
            for _ in 0..100 {
                if let Ok(st) = node.shard_status(0)
                    && st.role == RaftRole::Leader
                {
                    elected = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(elected, "single-node MultiRaft shard 0 should elect leader");

            let mr_span = make_secret_span(
                TraceId::new_random(),
                "CANARY_RAFT_2288",
                "CANARY_RAFT_2288",
                "CANARY_RAFT_2288",
                make_unit_vec(dim, 7777),
                now,
            );
            node.propose_span_batch_quorum(0, vec![mr_span], Duration::from_secs(5))
                .expect("propose encrypted span batch via MultiRaft");
            let compacted_idx = node
                .force_compact_snapshot(0)
                .expect("force compact encrypted streaming snapshot");
            assert!(compacted_idx >= 1);

            // Verify at least one streaming snapshot chunk file exists and is a TAE2 envelope!
            let mut chunk_files = Vec::new();
            collect_files_recursive(&mr_dir, &mut chunk_files);
            let stream_chunks: Vec<&PathBuf> = chunk_files
                .iter()
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("chunk_") && n.ends_with(".bin"))
                })
                .collect();
            assert!(
                !stream_chunks.is_empty(),
                "MultiRaft streaming snapshot must have written encrypted chunk_*.bin files"
            );
            for cf in stream_chunks {
                let raw_chunk = fs::read(cf).expect("read stream chunk");
                assert!(
                    is_aead_envelope(&raw_chunk),
                    "MultiRaft streaming chunk '{}' must be AEAD-encrypted!",
                    cf.display()
                );
            }
            node.stop();
        }

        // Reopen MultiRaft node with WRONG key -> add_shard MUST FAIL CLOSED!
        {
            let mut db_cfg = DbConfig::new(&mr_db_dir);
            db_cfg.key_ring = Some(kr.clone());
            let mr_db = Arc::new(TrajectDb::open(db_cfg).expect("reopen mr_db"));

            let wrong_mr_cfg =
                MultiRaftConfig::new(1, "127.0.0.1:0", &mr_dir).with_key_ring(wrong_kr.clone());
            let bad_node = MultiRaftClusterNode::spawn(wrong_mr_cfg).expect("spawn node");
            assert!(
                bad_node
                    .add_shard(0, HashMap::new(), Arc::clone(&mr_db), None)
                    .is_err(),
                "MultiRaft add_shard with wrong key must fail closed!"
            );
            bad_node.stop();

            // Reopen with RIGHT key -> succeeds!
            let ok_mr_cfg =
                MultiRaftConfig::new(1, "127.0.0.1:0", &mr_dir).with_key_ring(kr.clone());
            let ok_node = MultiRaftClusterNode::spawn(ok_mr_cfg).expect("spawn ok node");
            let grp = ok_node
                .add_shard(0, HashMap::new(), Arc::clone(&mr_db), None)
                .expect("reopen encrypted MultiRaft shard with right key");
            assert!(grp.last_applied_index() >= 1);
            ok_node.stop();
        }
    }

    // 4. FORENSIC RECURSIVE DISK WALK: Assert ZERO bytes across EVERY SINGLE FILE under `data_dir`
    //    match ANY canary token (exact-case OR lowercased)!
    let canaries = [
        "CANARY_SPAN_PROMPT_9911",
        "CANARY_SPAN_OUTPUT_9922",
        "CANARY_SCORE_7733",
        "CANARY_MEMORY_6644",
        "CANARY_MV_4466",
        "CANARY_MV_WAL_4467",
        "CANARY_DICT_3377",
        "CANARY_RAFT_2288",
    ];
    let mut all_files = Vec::new();
    collect_files_recursive(&data_dir, &mut all_files);
    assert!(
        all_files.len() >= 15,
        "expected >= 15 persisted files across all subsystems, found {}",
        all_files.len()
    );

    for file_path in &all_files {
        let bytes = fs::read(file_path).expect("read disk file for forensic audit");
        let lower_bytes: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
        for canary in &canaries {
            assert!(
                !contains_subslice(&bytes, canary.as_bytes()),
                "PLAINTEXT LEAK DETECTED: canary '{canary}' found verbatim in '{}'",
                file_path.display()
            );
            let low = canary.to_ascii_lowercase();
            assert!(
                !contains_subslice(&lower_bytes, low.as_bytes()),
                "PLAINTEXT LEAK DETECTED: lowercased canary '{low}' found in '{}'",
                file_path.display()
            );
        }
    }
}

#[test]
fn test_restart_online_master_key_rotation_and_tamper_rejection() {
    let tmp = TempDirGuard::new("rotation_tamper");
    let data_dir = tmp.path().join("db_rot");
    let key1 = derive_key_from_secret("trajectdb-master-key-v1-alpha");
    let key2 = derive_key_from_secret("trajectdb-master-key-v2-beta");
    let wrong_key = derive_key_from_secret("trajectdb-attacker-wrong-key");

    let dim = 64usize;
    let now = now_unix_nanos();
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    let vec1 = make_unit_vec(dim, 111);
    let vec2 = make_unit_vec(dim, 222);

    // Phase 1: Write initial encrypted data under kid = 1
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(KeyRing::new(1, key1));
        let db = TrajectDb::open(cfg).expect("open db kid=1");

        db.mv_catalog()
            .create_mv(make_canary_mv("mv_rot"), false)
            .expect("create mv_rot");
        db.dictionaries()
            .create_dictionary(make_canary_dict("dict_rot"), false)
            .expect("create dict_rot");
        let mut row1 = BTreeMap::new();
        row1.insert("secret_id".into(), DictValue::String("k1".into()));
        row1.insert("secret_label".into(), DictValue::String("v1_under_kid1".into()));
        row1.insert("priority".into(), DictValue::Int64(1));
        db.dictionaries()
            .upsert_rows("dict_rot", vec![row1])
            .expect("upsert dict row 1");

        db.ingest_span(make_secret_span(
            tid1,
            "ROTATION_ALPHA_TOKEN_111",
            "ROTATION_ALPHA_OUT_111",
            "mv_gen1",
            vec1.clone(),
            now,
        ))
        .expect("ingest span 1");
        db.put_score(EvalScore {
            score_id: "sc_kid1".into(),
            trace_id: tid1,
            span_id: None,
            name: "faithfulness".into(),
            value_num: Some(0.91),
            value_bool: Some(true),
            value_cat: Some("pass".into()),
            source: ScoreSource::LlmJudge,
            evaluator_version: "eval1".into(),
            rationale: "score_under_kid1".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        })
        .expect("put score 1");
        db.put_memory(MemoryRecord {
            memory_id: "mem_kid1".into(),
            tier: MemoryTier::Semantic,
            agent_name: "agent_rot".into(),
            user_id: "u1".into(),
            conversation_id: "c1".into(),
            content: "memory_under_kid1".into(),
            salience: 0.9,
            confidence: 0.95,
            valid_from_ns: now,
            valid_until_ns: None,
            recorded_ns: now,
            superseded_by: None,
            source_trace_id: Some(tid1),
            source_span_id: None,
            edges: Vec::new(),
            tags: vec!["kid1".into()],
            attributes: BTreeMap::new(),
        })
        .expect("put mem 1");

        db.flush().expect("flush kid=1");
        db.mv_catalog().flush().expect("flush mv kid=1");

        // Verify CHECK TABLE spans passes with encrypted fulltext.tidx!
        let reports = db.check_spans_integrity().expect("check_spans_integrity");
        assert!(
            reports.iter().all(|r| r.passed),
            "all CHECK TABLE parts must pass under encryption: {reports:?}"
        );
    }

    // Phase 2: Restart with kid = 1 -> verify 100% restored, then LIVE-ROTATE kid = 1 -> kid = 2!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(KeyRing::new(1, key1));
        let db = TrajectDb::open(cfg).expect("restart db kid=1");

        assert_eq!(db.get_trace_spans(&tid1).unwrap().len(), 1);
        let sc_res = db
            .query("SELECT score_id, rationale FROM scores")
            .expect("query scores after restart");
        assert_eq!(sc_res.rows.len(), 1);
        let mems1 = db
            .recall_memories("memory_under_kid1", Some("u1"), None, 5)
            .expect("recall mem 1");
        assert!(
            mems1.iter().any(|(_, m)| m.content == "memory_under_kid1"),
            "mem_kid1 must be restored across restart"
        );
        assert_eq!(
            db.dictionaries()
                .dict_get("dict_rot", "secret_label", &DictKey::single("k1"))
                .unwrap(),
            Some(DictValue::String("v1_under_kid1".into()))
        );
        assert_eq!(db.mv_catalog().query_mv_rows("mv_rot").unwrap().len(), 1);
        assert!(
            !db.search_fulltext("ROTATION_ALPHA_TOKEN_111", 5)
                .unwrap()
                .is_empty()
        );
        let vhits = db.search_vector_raw(&vec1, 5).unwrap();
        assert_eq!(vhits[0].trace_id, tid1);

        // Live-rotate master key (kid=1 -> kid=2) across ALL subsystems!
        db.rotate_encryption_key(2, key2)
            .expect("live rotate master key to kid=2");

        // Write new data under kid=2 across Spans, Scores, Memories, MV, Dictionaries, FST, HNSW!
        let mut row2 = BTreeMap::new();
        row2.insert("secret_id".into(), DictValue::String("k2".into()));
        row2.insert("secret_label".into(), DictValue::String("v2_under_kid2".into()));
        row2.insert("priority".into(), DictValue::Int64(2));
        db.dictionaries()
            .upsert_rows("dict_rot", vec![row2])
            .expect("upsert dict row 2 under kid=2");

        db.ingest_span(make_secret_span(
            tid2,
            "ROTATION_BETA_TOKEN_222",
            "ROTATION_BETA_OUT_222",
            "mv_gen2",
            vec2.clone(),
            now + 5_000,
        ))
        .expect("ingest span 2 under kid=2");
        db.put_score(EvalScore {
            score_id: "sc_kid2".into(),
            trace_id: tid2,
            span_id: None,
            name: "relevance".into(),
            value_num: Some(0.99),
            value_bool: Some(true),
            value_cat: Some("pass".into()),
            source: ScoreSource::LlmJudge,
            evaluator_version: "eval2".into(),
            rationale: "score_under_kid2".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now + 5_000,
            version_ns: now + 5_000,
        })
        .expect("put score 2");
        db.put_memory(MemoryRecord {
            memory_id: "mem_kid2".into(),
            tier: MemoryTier::Semantic,
            agent_name: "agent_rot".into(),
            user_id: "u2".into(),
            conversation_id: "c2".into(),
            content: "memory_under_kid2".into(),
            salience: 0.9,
            confidence: 0.95,
            valid_from_ns: now + 5_000,
            valid_until_ns: None,
            recorded_ns: now + 5_000,
            superseded_by: None,
            source_trace_id: Some(tid2),
            source_span_id: None,
            edges: Vec::new(),
            tags: vec!["kid2".into()],
            attributes: BTreeMap::new(),
        })
        .expect("put mem 2");

        db.flush().expect("flush under kid=2");
        db.mv_catalog().flush().expect("flush mv under kid=2");
    }

    // Phase 3: Restart with multi-key KeyRing {1, 2} -> 100% of old + new data readable!
    {
        let multi_kr = KeyRing::new(1, key1);
        multi_kr.rotate(2, key2).unwrap();
        let mut cfg = DbConfig::new(&data_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(multi_kr);
        let db = TrajectDb::open(cfg).expect("restart db with multi-key KeyRing {1, 2}");

        assert_eq!(db.get_trace_spans(&tid1).unwrap().len(), 1);
        assert_eq!(db.get_trace_spans(&tid2).unwrap().len(), 1);
        let sc_all = db
            .query("SELECT score_id, rationale FROM scores")
            .expect("query all scores after rotation restart");
        assert_eq!(sc_all.rows.len(), 2);
        assert!(
            db.recall_memories("memory_under_kid1", Some("u1"), None, 5)
                .unwrap()
                .iter()
                .any(|(_, m)| m.content == "memory_under_kid1")
        );
        assert!(
            db.recall_memories("memory_under_kid2", Some("u2"), None, 5)
                .unwrap()
                .iter()
                .any(|(_, m)| m.content == "memory_under_kid2")
        );
        assert_eq!(
            db.dictionaries()
                .dict_get("dict_rot", "secret_label", &DictKey::single("k1"))
                .unwrap(),
            Some(DictValue::String("v1_under_kid1".into()))
        );
        assert_eq!(
            db.dictionaries()
                .dict_get("dict_rot", "secret_label", &DictKey::single("k2"))
                .unwrap(),
            Some(DictValue::String("v2_under_kid2".into()))
        );
        assert_eq!(db.mv_catalog().query_mv_rows("mv_rot").unwrap().len(), 2);
        assert!(
            !db.search_fulltext("ROTATION_ALPHA_TOKEN_111", 5)
                .unwrap()
                .is_empty()
        );
        assert!(
            !db.search_fulltext("ROTATION_BETA_TOKEN_222", 5)
                .unwrap()
                .is_empty()
        );
        assert_eq!(db.search_vector_raw(&vec1, 5).unwrap()[0].trace_id, tid1);
        assert_eq!(db.search_vector_raw(&vec2, 5).unwrap()[0].trace_id, tid2);
    }

    // Phase 4: Wrong key & missing key MUST FAIL CLOSED!
    {
        let mut bad_cfg = DbConfig::new(&data_dir);
        bad_cfg.vector_dim = dim;
        bad_cfg.key_ring = Some(KeyRing::new(1, wrong_key));
        assert!(
            TrajectDb::open(bad_cfg).is_err(),
            "encrypted DB opened with wrong key must fail closed"
        );

        let mut no_key_cfg = DbConfig::new(&data_dir);
        no_key_cfg.vector_dim = dim;
        assert!(
            TrajectDb::open(no_key_cfg).is_err(),
            "encrypted DB opened without key must fail closed"
        );
    }

    // Phase 5: Targeted 1-bit tamper rejection across secondary indexes, MV catalog/state, & dictionaries!
    let tamper_targets = [
        "indexes/fulltext.tidx",
        "indexes/vectors.thnsw",
        "mv_catalog.json",
        "mv_states/mv_rot.bin",
        "dictionaries/dict_rot.json",
    ];
    for (idx, rel) in tamper_targets.iter().enumerate() {
        let clone_dir = tmp.path().join(format!("tamper_clone_{idx}"));
        copy_dir_recursive(&data_dir, &clone_dir);
        let target = clone_dir.join(rel);
        let mut bytes = fs::read(&target).expect("read tamper target");
        let flip_pos = bytes.len() / 2;
        bytes[flip_pos] ^= 0x01;
        fs::write(&target, &bytes).expect("write tampered file");

        let multi_kr = KeyRing::new(1, key1);
        multi_kr.rotate(2, key2).unwrap();
        let mut cfg = DbConfig::new(&clone_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(multi_kr);
        assert!(
            TrajectDb::open(cfg).is_err(),
            "1-bit tamper in '{rel}' MUST fail closed on TrajectDb::open!"
        );
    }
}

#[test]
fn test_named_kms_vault_persistence_across_restart() {
    let tmp = TempDirGuard::new("named_kms_vault");
    let data_dir = tmp.path().join("db_kms");
    let master_k1 = derive_key_from_secret("trajectdb-kms-vault-master-1");
    let master_k2 = derive_key_from_secret("trajectdb-kms-vault-master-2");
    let wrong_master = derive_key_from_secret("trajectdb-kms-vault-wrong");
    let eu_k1 = [0x3Au8; 32];
    let eu_k2 = [0x7Fu8; 32];

    // 1. Create named KMS key & rotate to kid = 2
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(KeyRing::new(1, master_k1));
        let db = TrajectDb::open(cfg).expect("open db");

        let kid1 = db
            .create_named_encryption_key("tenant_eu_kms", eu_k1)
            .expect("create named key");
        assert_eq!(kid1, 1);
        let kid2 = db
            .rotate_named_encryption_key("tenant_eu_kms", eu_k2)
            .expect("rotate named key");
        assert_eq!(kid2, 2);
    }

    // 2. Verify `kms/named_keys.tae2` exists, is a TAE2 envelope, and leaks ZERO key hex or name!
    let vault_path = data_dir.join("kms").join("named_keys.tae2");
    assert!(vault_path.exists(), "kms/named_keys.tae2 must be persisted");
    let vault_bytes = fs::read(&vault_path).expect("read named_keys.tae2");
    assert!(
        is_aead_envelope(&vault_bytes),
        "kms/named_keys.tae2 must be a TAE2 AEAD envelope"
    );
    let eu_k1_hex = hex_encode(&eu_k1);
    let eu_k2_hex = hex_encode(&eu_k2);
    assert!(
        !contains_subslice(&vault_bytes, eu_k1_hex.as_bytes()),
        "named_keys.tae2 must contain ZERO plaintext key v1 hex"
    );
    assert!(
        !contains_subslice(&vault_bytes, eu_k2_hex.as_bytes()),
        "named_keys.tae2 must contain ZERO plaintext key v2 hex"
    );
    assert!(
        !contains_subslice(&vault_bytes, b"tenant_eu_kms"),
        "named_keys.tae2 must contain ZERO plaintext key name"
    );

    // 3. Restart DB with fresh master KeyRing (empty named keys in RAM) -> auto-reloads vault!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(KeyRing::new(1, master_k1));
        let db = TrajectDb::open(cfg).expect("restart db with master key");

        let keys = db
            .list_named_encryption_keys()
            .expect("list restored named keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "tenant_eu_kms");
        assert_eq!(keys[0].active_kid, 2);
        assert_eq!(keys[0].key_count, 2);

        // Rotate master key (kid=1 -> kid=2) -> re-seals vault under kid=2 cleanly!
        db.rotate_encryption_key(2, master_k2)
            .expect("rotate master key to kid=2");
    }

    // 4. Restart with master_k2 ONLY -> proves vault was re-sealed under master_k2!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(KeyRing::new(2, master_k2));
        let db = TrajectDb::open(cfg).expect("restart db with master_k2");
        let keys = db.list_named_encryption_keys().expect("list named keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "tenant_eu_kms");
        assert_eq!(keys[0].active_kid, 2);
        assert_eq!(keys[0].key_count, 2);
    }

    // 5. Wrong master key or missing master key MUST FAIL CLOSED on named_keys.tae2!
    {
        let mut wrong_cfg = DbConfig::new(&data_dir);
        wrong_cfg.key_ring = Some(KeyRing::new(2, wrong_master));
        assert!(
            TrajectDb::open(wrong_cfg).is_err(),
            "wrong master key must fail closed when kms/named_keys.tae2 exists"
        );

        let no_key_cfg = DbConfig::new(&data_dir);
        assert!(
            TrajectDb::open(no_key_cfg).is_err(),
            "missing master key must fail closed when kms/named_keys.tae2 exists"
        );
    }
}

#[test]
fn test_multi_raft_encrypted_streaming_snapshot_replication() {
    let tmp = TempDirGuard::new("mr_enc_snap_repl");
    let key = derive_key_from_secret("trajectdb-multi-raft-cluster-key-2026");
    let kr = KeyRing::new(1, key);
    let dim = 32usize;
    let now = now_unix_nanos();

    // Spawn 3-node Multi-Raft cluster with shared KMS KeyRing
    let mut nodes = Vec::new();
    let mut dbs = Vec::new();
    for nid in 1..=3u64 {
        let mut db_cfg = DbConfig::new(tmp.path().join(format!("db_{nid}")));
        db_cfg.vector_dim = dim;
        db_cfg.key_ring = Some(kr.clone());
        dbs.push(Arc::new(TrajectDb::open(db_cfg).expect("open shard db")));

        let mr_cfg = MultiRaftConfig::new(
            nid,
            "127.0.0.1:0",
            tmp.path().join(format!("raft_{nid}")),
        )
        .with_snapshot_interval_entries(0)
        .with_key_ring(kr.clone());
        nodes.push(MultiRaftClusterNode::spawn(mr_cfg).expect("spawn mr node"));
    }

    let addrs: Vec<String> = nodes.iter().map(|n| n.addr().to_string()).collect();
    for i in 0..3 {
        let mut peers = HashMap::new();
        for (j, addr) in addrs.iter().enumerate() {
            if i != j {
                peers.insert((j + 1) as u64, addr.clone());
            }
        }
        nodes[i]
            .add_shard(0, peers, Arc::clone(&dbs[i]), None)
            .expect("add shard 0");
    }

    // Wait for shard 0 leader election
    let mut leader_idx = None;
    for _ in 0..150 {
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
            {
                leader_idx = Some(i);
                break;
            }
        }
        if leader_idx.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let leader_idx = leader_idx.expect("3-node MultiRaft must elect a leader");
    let lagging_idx = (leader_idx + 1) % 3;

    // Partition one follower so it lags behind the snapshot compaction boundary!
    nodes[lagging_idx].set_partitioned(true);

    // Propose secret spans across the remaining 2/3 quorum (re-discovering current leader if
    // CI CPU load triggers an election) and compact snapshots on BOTH active quorum nodes so
    // whichever node holds leadership MUST stream encrypted InstallSnapshot when `lagging_idx` heals!
    let mut tids = Vec::new();
    for k in 0..4u64 {
        let tid = TraceId::new_random();
        tids.push(tid);
        let sp = make_secret_span(
            tid,
            "CANARY_STREAM_REPL_8855",
            "CANARY_STREAM_REPL_8855",
            "CANARY_STREAM_REPL_8855",
            make_unit_vec(dim, 8000 + k),
            now + k * 1_000,
        );
        let prop_deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut committed = false;
        while std::time::Instant::now() < prop_deadline {
            let cur_leader = (0..3)
                .filter(|&i| i != lagging_idx)
                .find(|&i| {
                    nodes[i]
                        .shard_status(0)
                        .is_ok_and(|st| st.role == RaftRole::Leader)
                })
                .unwrap_or(leader_idx);
            if nodes[cur_leader]
                .propose_span_batch_quorum(0, vec![sp.clone()], Duration::from_secs(3))
                .is_ok()
            {
                committed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(committed, "quorum commit while 1 follower partitioned");
    }

    // Wait for both active quorum nodes to observe & apply the committed entries, then compact both.
    let target_commit = (0..3)
        .filter(|&i| i != lagging_idx)
        .filter_map(|i| nodes[i].shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(4);
    let mut min_snap_idx = u64::MAX;
    for i in 0..3 {
        if i == lagging_idx {
            continue;
        }
        let sync_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < sync_deadline {
            if nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.commit_index >= target_commit)
                && tids
                    .iter()
                    .all(|tid| dbs[i].get_trace_spans(tid).map(|v| v.len()).unwrap_or(0) == 1)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let sidx = nodes[i]
            .force_compact_snapshot(0)
            .expect("active quorum node compact encrypted streaming snapshot");
        min_snap_idx = min_snap_idx.min(sidx);
    }
    assert!(min_snap_idx >= 4, "snapshot must compact committed entries (got {min_snap_idx})");

    // Heal partition -> leader decrypts encrypted chunk files on disk, streams InstallSnapshot
    // over RPC, and lagging follower applies spans + promotes its own encrypted chunk files!
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != lagging_idx).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[lagging_idx],
        Duration::from_secs(10),
    );
    nodes[lagging_idx].set_partitioned(false);

    let mut caught_up = false;
    for _ in 0..300 {
        let snap_installed = nodes[lagging_idx]
            .shard_status(0)
            .is_ok_and(|st| st.snapshot_index >= min_snap_idx);
        let mut all_present = true;
        for tid in &tids {
            if dbs[lagging_idx]
                .get_trace_spans(tid)
                .map(|v| v.len())
                .unwrap_or(0)
                != 1
            {
                all_present = false;
                break;
            }
        }
        if snap_installed && all_present {
            caught_up = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        caught_up,
        "lagging follower must catch up via encrypted streaming InstallSnapshot (min={min_snap_idx}): {}",
        crate::raft_snapshot::format_snapshot_catchup_diag(
            &nodes,
            &active_indices,
            0,
            &nodes[lagging_idx],
        )
    );

    for n in &nodes {
        n.stop();
    }

    // Forensic check across ALL 3 nodes' Raft persistence directories: ZERO plaintext canaries,
    // and EVERY persisted `chunk_*.bin` on both leader & follower is a `TAE2` envelope!
    let mut chunk_count = 0usize;
    let mut lagging_chunk_count = 0usize;
    let lagging_nid = (lagging_idx + 1) as u64;
    for nid in 1..=3u64 {
        let mut files = Vec::new();
        collect_files_recursive(&tmp.path().join(format!("raft_{nid}")), &mut files);
        for f in files {
            let bytes = fs::read(&f).expect("read raft file");
            assert!(
                !contains_subslice(&bytes, b"CANARY_STREAM_REPL_8855"),
                "plaintext canary leaked in Multi-Raft file '{}'",
                f.display()
            );
            if f.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("chunk_") && n.ends_with(".bin"))
            {
                assert!(
                    is_aead_envelope(&bytes),
                    "Multi-Raft chunk '{}' must be AEAD-encrypted",
                    f.display()
                );
                chunk_count += 1;
                if nid == lagging_nid {
                    lagging_chunk_count += 1;
                }
            }
        }
    }
    assert!(
        lagging_chunk_count >= 1,
        "catching-up follower (node {lagging_nid}) must persist encrypted streaming chunks on disk"
    );
    assert!(
        chunk_count >= 2,
        "both leader and catching-up follower must have encrypted streaming chunks on disk (found {chunk_count})"
    );
}


fn craft_over_load_limit_thn3() -> Vec<u8> {
    // THN3 header + payload length 6 + LZ4 frame declaring 256 MiB + 1 uncompressed bytes
    // ([mode=1, orig_len=0x1000_0001 LE, 0x00]) + trailer flags 0 + outer CRC32C.
    let payload: [u8; 6] = [1, 0x01, 0x00, 0x00, 0x10, 0x00];
    let mut out = Vec::with_capacity(4 + 4 + payload.len() + 1 + 4);
    out.extend_from_slice(b"THN3");
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out.push(0u8);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

#[test]
fn encrypted_open_rebuilds_vector_index_over_load_limit() {
    let tmp = TempDirGuard::new("enc_vec_over_load_limit");
    let key = derive_key_from_secret("enc-vec-over-load-limit-key");
    let kr = KeyRing::new(1, key);
    let base_dir = tmp.path().join("base");
    let t_primary = TraceId::new_random();
    let s_primary = SpanId::new_random();
    let t_part = TraceId::new_random();
    let s_part = SpanId::new_random();
    let emb_primary = vec![0.25f32; 128];
    let emb_part = vec![0.8f32, 0.6f32, 0.0f32];

    {
        let mut cfg = DbConfig::new(&base_dir);
        cfg.key_ring = Some(KeyRing::new(1, key));
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open base encrypted db");
        let sp_primary = Span {
            trace_id: t_primary,
            span_id: s_primary,
            name: "primary_vec_span".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_001_000_000,
            embedding: Some(emb_primary.clone()),
            ..Span::default()
        };
        let sp_part = Span {
            trace_id: t_part,
            span_id: s_part,
            name: "part_vec_span".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_002_000_000,
            end_ns: 1_700_000_000_003_000_000,
            embedding: Some(emb_part.clone()),
            ..Span::default()
        };
        db.ingest_spans(vec![sp_primary, sp_part]).unwrap();
        db.flush().unwrap();
    }

    let plain_over_limit = craft_over_load_limit_thn3();
    let sealed_over_limit = kr
        .encrypt(b"trajectdb:idx:hnsw", &plain_over_limit)
        .expect("seal over-limit THN3");
    let sealed_wrong_aad = kr
        .encrypt(b"trajectdb:idx:fulltext", &plain_over_limit)
        .expect("seal with fulltext AAD");
    let mut sealed_tampered = sealed_over_limit.clone();
    let mid = sealed_tampered.len() / 2;
    sealed_tampered[mid] ^= 0x01;

    // 1. Over-limit `vectors.thnsw` with key: rebuilds on open, search finds spans,
    //    and after flush + reopen spans are still found.
    {
        let dir = tmp.path().join("primary_over_limit");
        copy_dir_recursive(&base_dir, &dir);
        fs::write(dir.join("indexes").join("vectors.thnsw"), &sealed_over_limit).unwrap();

        {
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg)
                .expect("writable encrypted open must rebuild over-limit vectors.thnsw");
            let hits_p = db.search_vector_raw(&emb_primary, 5).unwrap();
            assert!(
                hits_p
                    .iter()
                    .any(|h| h.trace_id == t_primary && h.span_id == s_primary),
                "primary span must be found after rebuild, got {hits_p:?}"
            );
            let hits_3 = db.search_vector_raw(&emb_part, 5).unwrap();
            assert!(
                hits_3
                    .iter()
                    .any(|h| h.trace_id == t_part && h.span_id == s_part),
                "partition span must be found after rebuild, got {hits_3:?}"
            );
            db.flush().unwrap();
        }
        {
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).expect("reopen after flush must succeed");
            let hits_p = db.search_vector_raw(&emb_primary, 5).unwrap();
            assert!(
                hits_p
                    .iter()
                    .any(|h| h.trace_id == t_primary && h.span_id == s_primary),
                "primary span must remain found after flush + reopen, got {hits_p:?}"
            );
            let hits_3 = db.search_vector_raw(&emb_part, 5).unwrap();
            assert!(
                hits_3
                    .iter()
                    .any(|h| h.trace_id == t_part && h.span_id == s_part),
                "partition span must remain found after flush + reopen, got {hits_3:?}"
            );
        }
    }

    // 2. Over-limit partition file only (`vectors_d3.thnsw`) with key: rebuilds on open,
    //    search finds spans, and after flush + reopen spans are still found.
    {
        let dir = tmp.path().join("part_over_limit");
        copy_dir_recursive(&base_dir, &dir);
        fs::write(
            dir.join("indexes").join("vectors_d3.thnsw"),
            &sealed_over_limit,
        )
        .unwrap();

        {
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg)
                .expect("writable encrypted open must rebuild over-limit vectors_d3.thnsw");
            let hits_3 = db.search_vector_raw(&emb_part, 5).unwrap();
            assert!(
                hits_3
                    .iter()
                    .any(|h| h.trace_id == t_part && h.span_id == s_part),
                "partition span must be found after partition rebuild, got {hits_3:?}"
            );
            let hits_p = db.search_vector_raw(&emb_primary, 5).unwrap();
            assert!(
                hits_p
                    .iter()
                    .any(|h| h.trace_id == t_primary && h.span_id == s_primary),
                "primary span must remain found after partition rebuild, got {hits_p:?}"
            );
            db.flush().unwrap();
        }
        {
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let db = TrajectDb::open(cfg).expect("reopen after partition flush must succeed");
            let hits_3 = db.search_vector_raw(&emb_part, 5).unwrap();
            assert!(
                hits_3
                    .iter()
                    .any(|h| h.trace_id == t_part && h.span_id == s_part),
                "partition span must remain found after flush + reopen, got {hits_3:?}"
            );
        }
    }

    // 3. Mixed over-limit partition alongside a tampered partition, in BOTH alphabetical orders:
    //    must refuse open both ways and name the tampered file.
    for (label, over_name, tampered_name) in [
        ("over_d3_tampered_d4", "vectors_d3.thnsw", "vectors_d4.thnsw"),
        ("tampered_d3_over_d4", "vectors_d4.thnsw", "vectors_d3.thnsw"),
    ] {
        let dir = tmp.path().join(label);
        copy_dir_recursive(&base_dir, &dir);
        fs::write(dir.join("indexes").join(over_name), &sealed_over_limit).unwrap();
        fs::write(dir.join("indexes").join(tampered_name), &sealed_tampered).unwrap();

        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, key));
        cfg.async_secondary_indexing = false;
        let err = TrajectDb::open(cfg)
            .err()
            .unwrap_or_else(|| panic!("{label}: tampered partition must refuse open"));
        let msg = err.to_string();
        assert!(
            msg.contains(tampered_name),
            "{label}: error must name {tampered_name}, got: {msg}"
        );
    }

    // 4. Outer errors (tampered envelope, plain file, wrong fulltext AAD) must refuse open
    //    and name the file for both `vectors.thnsw` and `vectors_d3.thnsw`.
    for target_file in ["vectors.thnsw", "vectors_d3.thnsw"] {
        for (case, bytes) in [
            ("tampered", &sealed_tampered),
            ("plain", &plain_over_limit),
            ("wrong_aad", &sealed_wrong_aad),
        ] {
            let dir = tmp.path().join(format!("outer_{case}_{target_file}"));
            copy_dir_recursive(&base_dir, &dir);
            fs::write(dir.join("indexes").join(target_file), bytes).unwrap();

            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.async_secondary_indexing = false;
            let err = TrajectDb::open(cfg).err().unwrap_or_else(|| {
                panic!("outer/{case} on {target_file} must refuse encrypted open")
            });
            let msg = err.to_string();
            assert!(
                msg.contains(target_file),
                "outer/{case} on {target_file}: error must name file, got: {msg}"
            );
        }
    }

    // 5. Read-only and object_store_primary nodes must refuse over-limit files and name the file.
    for target_file in ["vectors.thnsw", "vectors_d3.thnsw"] {
        let dir = tmp.path().join(format!("ro_osp_{target_file}"));
        copy_dir_recursive(&base_dir, &dir);
        fs::write(dir.join("indexes").join(target_file), &sealed_over_limit).unwrap();

        // Read-only
        {
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.read_only = true;
            cfg.async_secondary_indexing = false;
            let err = TrajectDb::open(cfg).err().unwrap_or_else(|| {
                panic!("read_only must refuse over-limit {target_file}")
            });
            let msg = err.to_string();
            assert!(
                msg.contains(target_file),
                "read_only error must name {target_file}, got: {msg}"
            );
        }

        // object_store_primary
        {
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, key));
            cfg.object_store_primary = true;
            cfg.cold_store = Some(store);
            cfg.async_secondary_indexing = false;
            let err = TrajectDb::open(cfg).err().unwrap_or_else(|| {
                panic!("object_store_primary must refuse over-limit {target_file}")
            });
            let msg = err.to_string();
            assert!(
                msg.contains(target_file),
                "object_store_primary error must name {target_file}, got: {msg}"
            );
        }
    }

    // 6. `verify_integrity` on a running store after a flush: clean with and without a key,
    //    and still catches a flipped bit in the over-limit file.
    {
        // With key
        let enc_dir = tmp.path().join("verify_enc");
        let mut cfg = DbConfig::new(&enc_dir);
        cfg.key_ring = Some(KeyRing::new(1, key));
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open encrypted store for verify_integrity");
        db.ingest_spans(vec![
            Span {
                trace_id: t_primary,
                span_id: s_primary,
                name: "verify_enc_primary".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_700_000_000_000_000_000,
                end_ns: 1_700_000_000_001_000_000,
                embedding: Some(emb_primary.clone()),
                ..Span::default()
            },
            Span {
                trace_id: t_part,
                span_id: s_part,
                name: "verify_enc_part".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_700_000_000_002_000_000,
                end_ns: 1_700_000_000_003_000_000,
                embedding: Some(emb_part.clone()),
                ..Span::default()
            },
        ])
        .unwrap();
        db.flush().unwrap();

        let thnsw_path = enc_dir.join("indexes").join("vectors.thnsw");
        let part_path = enc_dir.join("indexes").join("vectors_d3.thnsw");
        fs::write(&thnsw_path, &sealed_over_limit).unwrap();
        fs::write(&part_path, &sealed_over_limit).unwrap();

        let rep = db.verify_integrity().expect("verify_integrity with key");
        assert!(
            rep.corruptions_found.is_empty(),
            "over-limit encrypted vector index must verify clean, got: {:?}",
            rep.corruptions_found
        );
        assert_eq!(
            fs::read(&thnsw_path).unwrap(),
            sealed_over_limit,
            "verify_integrity must have checked the planted over-limit vectors.thnsw"
        );

        // Flip 1 bit -> must be flagged as corruption!
        fs::write(&thnsw_path, &sealed_tampered).unwrap();
        let rep_bad = db
            .verify_integrity()
            .expect("verify_integrity on tampered sealed file");
        assert!(
            rep_bad
                .corruptions_found
                .iter()
                .any(|m| m.contains("vectors.thnsw")),
            "tampered over-limit encrypted vectors.thnsw must be flagged, got: {:?}",
            rep_bad.corruptions_found
        );
    }

    {
        // Without key
        let plain_dir = tmp.path().join("verify_plain");
        let mut cfg = DbConfig::new(&plain_dir);
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open plaintext store for verify_integrity");
        db.ingest_span(Span {
            trace_id: t_primary,
            span_id: s_primary,
            name: "verify_plain_primary".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_001_000_000,
            embedding: Some(emb_primary.clone()),
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();

        let thnsw_path = plain_dir.join("indexes").join("vectors.thnsw");
        fs::write(&thnsw_path, &plain_over_limit).unwrap();

        let rep = db.verify_integrity().expect("verify_integrity without key");
        assert!(
            rep.corruptions_found.is_empty(),
            "over-limit plaintext vector index must verify clean, got: {:?}",
            rep.corruptions_found
        );
        assert_eq!(
            fs::read(&thnsw_path).unwrap(),
            plain_over_limit,
            "verify_integrity must have checked the planted over-limit plaintext vectors.thnsw"
        );

        // Flip 1 bit in plaintext file -> CRC fails -> must be flagged as corruption!
        let mut bad_plain = plain_over_limit.clone();
        bad_plain[9] ^= 0x01;
        fs::write(&thnsw_path, &bad_plain).unwrap();
        let rep_bad = db
            .verify_integrity()
            .expect("verify_integrity on tampered plaintext file");
        assert!(
            rep_bad
                .corruptions_found
                .iter()
                .any(|m| m.contains("vectors.thnsw")),
            "tampered over-limit plaintext vectors.thnsw must be flagged, got: {:?}",
            rep_bad.corruptions_found
        );
    }
}
