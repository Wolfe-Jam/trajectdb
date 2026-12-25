//! End-to-end tests for compaction edge index limits:
//! - leader pre-proposal budget checks with no node-local budget enforcement during apply,
//! - apply-level gating of the 512-byte identifier cap (levels 1/2 keep 65,536 bytes; level 3
//!   and leader pre-checks enforce 512 bytes),
//! - per-tenant isolation, zero-growth trace-head updates, and Prometheus metric visibility.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::{base64_encode, hex_encode};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::merkle_dag::CompactionEdge;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_compaction_limits_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = l.local_addr().expect("local_addr").to_string();
    drop(l);
    addr
}

fn make_turn_hashes(seed: u32, count: usize) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&seed.to_le_bytes());
        h[4..8].copy_from_slice(&((i as u32) + 1).to_le_bytes());
        h[31] = 0x5A;
        out.push(h);
    }
    out
}

fn make_edge(trace_id: &str, tenant_id: &str, seed: u32, turn_count: usize) -> CompactionEdge {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x11;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x22;
    CompactionEdge::new(
        trace_id,
        tenant_id,
        1,
        pre,
        make_turn_hashes(seed, turn_count),
        sum,
        None,
        1_000,
        100,
        1_000_000 + i64::from(seed),
        "summary",
        BTreeMap::new(),
    )
}

fn make_compaction_record_body(
    trace_id: &str,
    tenant_id: &str,
    strategy: &str,
    seed: u32,
) -> Vec<u8> {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x31;
    let mut turn = [0u8; 32];
    turn[0..4].copy_from_slice(&seed.to_le_bytes());
    turn[30] = 0x32;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x33;
    format!(
        r#"{{"trace_id":"{trace_id}","tenant_id":"{tenant_id}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_node_hash":"{}","strategy":"{strategy}","timestamp_ns":1000001}}"#,
        hex_encode(&pre),
        hex_encode(&turn),
        hex_encode(&sum),
    )
    .into_bytes()
}

fn post_compaction_record(db: &TrajectDb, body: Vec<u8>) -> u16 {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/compaction/record".into(),
        query: String::new(),
        headers: HashMap::new(),
        body,
    };
    handle_request(db, &req).status
}

#[test]
fn e2e_compaction_id_cap_respects_apply_level_and_leader_precheck() {
    let dir = make_temp_dir("id_cap_levels");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    let long_trace = "t".repeat(600);
    let long_strat = "s".repeat(600);

    // Direct single-node requests must enforce the 512-byte cap.
    assert_eq!(
        post_compaction_record(
            &db,
            make_compaction_record_body(&long_trace, "tenant-a", "summary", 1)
        ),
        413,
        "direct request with 600-byte trace_id must return 413"
    );
    assert_eq!(
        post_compaction_record(
            &db,
            make_compaction_record_body("trace-short-strat", "tenant-a", &long_strat, 2)
        ),
        413,
        "direct request with 600-byte strategy must return 413"
    );

    // At apply levels 1 and 2 (rolling upgrade parity with v1.13.2), 600-byte trace_id and
    // strategy must succeed during replicated apply.
    {
        let _l1 = ApplyLevelScope::enter(1);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body(&long_trace, "tenant-a", "summary", 3)
            ),
            201,
            "apply level 1 must keep v1.13.2 65536-byte cap for trace_id"
        );
    }
    {
        let _l2 = ApplyLevelScope::enter(2);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body("trace-l2-strat", "tenant-a", &long_strat, 4)
            ),
            201,
            "apply level 2 must keep v1.13.2 65536-byte cap for strategy"
        );
    }

    // At apply level 3, the 512-byte cap is enforced at apply too.
    {
        let _l3 = ApplyLevelScope::enter(3);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body(&"z".repeat(600), "tenant-a", "summary", 5)
            ),
            413,
            "apply level 3 must enforce the 512-byte cap"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_per_tenant_isolation_zero_growth_head_and_metrics() {
    let dir = make_temp_dir("tenant_isolation");
    let mut cfg = DbConfig::new(&dir);
    cfg.compaction_index_max_bytes = Some(256 * 1024 * 1024);
    let db = TrajectDb::open(cfg).expect("open db");

    // Fill tenant-a's compaction index share with 100,000-turn edges until tenant-a hits its cap.
    let mut hit_cap = false;
    let mut stored_a = 0u32;
    for i in 1..=140u32 {
        let edge = make_edge(&format!("tenant-a-trace-{i}"), "tenant-a", i, 100_000);
        match db.record_compaction_edge(edge) {
            Ok(_) => stored_a += 1,
            Err(DbError::PayloadTooLarge(_)) => {
                hit_cap = true;
                break;
            }
            Err(other) => panic!("unexpected error on edge {i}: {other:?}"),
        }
    }
    assert!(hit_cap, "tenant-a should reach its compaction index budget cap");
    assert!(stored_a >= 1, "at least one edge for tenant-a must succeed");

    // Another tenant MUST NOT be locked out when tenant-a hits its cap (use a 50k-turn edge
    // (~8.8 MB), which would fail against a full shared 256 MiB global cap where <5 MB remains).
    let tenant_b_edge = make_edge("tenant-b-trace-1", "tenant-b", 900_001, 50_000);
    db.record_compaction_edge(tenant_b_edge)
        .expect("tenant-b must still be able to record compaction edges when tenant-a is full");

    // Updating the trace head of an already-tracked tenant-a trace adds 0 bytes and MUST succeed.
    let mut new_head = [0u8; 32];
    new_head[0] = 0x77;
    new_head[31] = 0x88;
    db.record_compaction_trace_head("tenant-a-trace-1", "tenant-a", new_head)
        .expect("zero-growth trace head update on existing trace must succeed even at cap");

    // Prometheus metrics must report compaction index usage and budget.
    let metrics = db.prometheus_metrics().expect("prometheus_metrics");
    assert!(
        metrics.contains("trajectdb_compaction_index_bytes "),
        "metrics must expose trajectdb_compaction_index_bytes"
    );
    assert!(
        metrics.contains("trajectdb_compaction_index_limit_bytes "),
        "metrics must expose trajectdb_compaction_index_limit_bytes"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_multiraft_replicas_with_different_index_sizes_do_not_diverge() {
    let dir = make_temp_dir("multiraft_parity");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let peers_excluding = |self_id: u64| -> HashMap<u64, String> {
        addrs
            .iter()
            .filter(|&&(id, _)| id != self_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };

    // Give all 3 replicas the exact same explicit compaction index budget (16 MiB total / 4 MiB
    // per tenant) so we can deterministically saturate a follower or leader regardless of which
    // node wins leader election.
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n1"))).expect("open db1"));
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n2"))).expect("open db2"));
    let db3 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n3"))).expect("open db3"));
    let dbs = [Arc::clone(&db1), Arc::clone(&db2), Arc::clone(&db3)];
    for db in &dbs {
        db.set_compaction_index_budget(16 * 1024 * 1024, Some(4 * 1024 * 1024))
            .expect("set explicit budget");
    }

    let mut nodes = Vec::new();
    for (idx, &(id, ref addr)) in addrs.iter().enumerate() {
        let node_dir = dir.join(format!("node_{id}"));
        let mut ncfg = MultiRaftNodeConfig::new(id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn node");
        let mut scfg = ShardRaftConfig::new(
            0,
            id,
            node.addr().to_string(),
            peers_excluding(id),
            node_dir,
            Arc::clone(&dbs[idx]),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        node.add_shard_with_config(scfg).expect("attach shard");
        nodes.push(node);
    }

    // Wait for leader election FIRST so the test deterministically exercises BOTH:
    //  (A) emptier leader committing an edge that exceeds a full follower's local cap (verifying
    //      ALL 3 replicas apply it identically with zero halts or divergence), AND
    //  (B) full leader rejecting an over-cap edge BEFORE appending to Raft (0 replicas change).
    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(li) = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader)
        }) {
            break li;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(20));
    };
    let follower_idx = (leader_idx + 1) % 3;
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Leader pre-proposal check: an oversized 600-byte trace_id must be rejected BEFORE commit.
    let oversized_body =
        make_compaction_record_body(&"q".repeat(600), "tenant-pre", "summary", 888_001);
    let pre_err = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/compaction/record".into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body_b64: base64_encode(&oversized_body),
            auth_token: None,
            principal: None,
        },
        None,
    );
    assert!(
        matches!(pre_err, Err(DbError::PayloadTooLarge(_))),
        "leader must refuse 600-byte trace_id pre-proposal before Raft log, got {pre_err:?}"
    );

    let fill_to_cap = |db: &TrajectDb, tag: &str, seed_base: u32| {
        let mut filled = 0u32;
        for i in 1..=20u32 {
            let edge = make_edge(&format!("{tag}-big-{i}"), "tenant-pre", seed_base + i, 5_000);
            match db.record_compaction_edge(edge) {
                Ok(_) => filled += 1,
                Err(DbError::PayloadTooLarge(_)) => break,
                Err(other) => panic!("unexpected fill error: {other:?}"),
            }
        }
        for i in 1..=20u32 {
            let edge = make_edge(
                &format!("{tag}-top-{i}"),
                "tenant-pre",
                seed_base + 1_000 + i,
                1_000,
            );
            match db.record_compaction_edge(edge) {
                Ok(_) => filled += 1,
                Err(DbError::PayloadTooLarge(_)) => break,
                Err(other) => panic!("unexpected top-off error: {other:?}"),
            }
        }
        assert!(filled >= 1, "must fill at least one edge for {tag}");
        assert!(
            matches!(
                db.record_compaction_edge(make_edge(
                    &format!("{tag}-overflow-probe"),
                    "tenant-pre",
                    seed_base + 5_000,
                    10_000,
                )),
                Err(DbError::PayloadTooLarge(_))
            ),
            "{tag} must be saturated so a 10k-turn edge overflows its local per-tenant cap"
        );
    };

    let make_big_cmd = |trace_id: &str, seed: u32| {
        let hashes: Vec<String> = make_turn_hashes(seed, 10_000)
            .into_iter()
            .map(|h| format!("\"{}\"", hex_encode(&h)))
            .collect();
        let pre = hex_encode(&[0x41u8; 32]);
        let sum = hex_encode(&[0x42u8; 32]);
        let body = format!(
            r#"{{"trace_id":"{trace_id}","tenant_id":"tenant-pre","compaction_seq":1,"pre_compaction_head":"{pre}","compacted_turn_hashes":[{}],"summary_node_hash":"{sum}","strategy":"summary","timestamp_ns":1000002}}"#,
            hashes.join(",")
        )
        .into_bytes();
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/compaction/record".into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body_b64: base64_encode(&body),
            auth_token: None,
            principal: None,
        }
    };

    // Scenario A: Saturate `follower_idx`'s local compaction index while `leader_idx` is empty.
    // Proposing a 10,000-turn edge (~1.76 MiB) on the emptier leader MUST commit and apply
    // identically on ALL 3 replicas — including the full follower!
    fill_to_cap(&dbs[follower_idx], "follower-pre", 10_000);
    let before_mem: Vec<usize> = dbs
        .iter()
        .map(|db| db.compaction_index_mem_stats().expect("mem stats before").0)
        .collect();
    let (idx, term, n) = leader_group
        .propose_cmd_local(make_big_cmd("replicated-big-parity", 777_002), None)
        .expect("emptier leader propose ok")
        .expect("leader");
    leader_group
        .wait_for_commit(idx, term, n, Duration::from_secs(10))
        .expect("commit big_cmd");
    let wait_dl = Instant::now() + Duration::from_secs(10);
    while !nodes
        .iter()
        .all(|node| node.shard_status(0).is_ok_and(|s| s.last_applied >= idx))
    {
        assert!(Instant::now() < wait_dl, "wait apply big_cmd on all 3 replicas");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, node) in nodes.iter().enumerate() {
        let st = node.shard_status(0).expect("shard status");
        assert!(
            st.last_apply_error.is_none()
                && st.apply_error_count == 0
                && st.apply_results_mismatch_peers.is_empty(),
            "replica {i} must NOT halt or report mismatch when applying replicated compaction edge above local cap: last_apply_error={:?}, apply_error_count={}, mismatch={:?}",
            st.last_apply_error,
            st.apply_error_count,
            st.apply_results_mismatch_peers
        );
    }
    let deltas: Vec<usize> = dbs
        .iter()
        .enumerate()
        .map(|(i, db)| {
            let (after, _, _) = db.compaction_index_mem_stats().expect("mem stats after");
            let delta = after.saturating_sub(before_mem[i]);
            assert!(
                delta >= 1_500_000,
                "replica {i} (leader={leader_idx}, full_follower={follower_idx}) must store replicated 10k-turn edge (before={}, after={}, delta={delta})",
                before_mem[i],
                after
            );
            delta
        })
        .collect();
    assert_eq!(
        deltas[0], deltas[1],
        "replica 0 and replica 1 must record identical compaction index growth: {deltas:?}"
    );
    assert_eq!(
        deltas[1], deltas[2],
        "replica 1 and replica 2 must record identical compaction index growth: {deltas:?}"
    );

    // Scenario B: Now saturate `leader_idx` as well; the full leader MUST refuse the next
    // over-cap proposal BEFORE appending to the Raft log, leaving ALL 3 replicas unchanged!
    fill_to_cap(&dbs[leader_idx], "leader-pre", 20_000);
    let mem_before_reject: Vec<usize> = dbs
        .iter()
        .map(|db| db.compaction_index_mem_stats().expect("mem before reject").0)
        .collect();
    let applied_before_reject: Vec<u64> = nodes
        .iter()
        .map(|n| n.shard_status(0).expect("status").last_applied)
        .collect();
    let res = leader_group.propose_cmd_local(make_big_cmd("rejected-full-leader", 777_003), None);
    assert!(
        matches!(res, Err(DbError::PayloadTooLarge(_))),
        "full leader must reject over-cap compaction record before Raft commit, got {res:?}"
    );
    for (i, db) in dbs.iter().enumerate() {
        let (after, _, _) = db.compaction_index_mem_stats().expect("mem after reject");
        assert_eq!(
            after, mem_before_reject[i],
            "rejected leader proposal must leave replica {i} compaction index unchanged"
        );
        assert_eq!(
            nodes[i].shard_status(0).expect("status").last_applied,
            applied_before_reject[i],
            "rejected leader proposal must not append to Raft log on replica {i}"
        );
    }

    for n in nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

fn post_compaction_record_resp(db: &TrajectDb, body: Vec<u8>) -> (u16, String) {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/compaction/record".into(),
        query: String::new(),
        headers: HashMap::new(),
        body,
    };
    let resp = handle_request(db, &req);
    let body_text = String::from_utf8_lossy(&resp.body).into_owned();
    (resp.status, body_text)
}

fn make_compaction_record_body_with_turns(
    trace_id: &str,
    tenant_id: &str,
    seed: u32,
    turn_count: usize,
) -> Vec<u8> {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x51;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x53;
    let hashes: Vec<String> = make_turn_hashes(seed, turn_count)
        .into_iter()
        .map(|h| format!("\"{}\"", hex_encode(&h)))
        .collect();
    format!(
        r#"{{"trace_id":"{trace_id}","tenant_id":"{tenant_id}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":[{}],"summary_node_hash":"{}","strategy":"summary","timestamp_ns":{}}}"#,
        hex_encode(&pre),
        hashes.join(","),
        hex_encode(&sum),
        1_000_000 + u64::from(seed),
    )
    .into_bytes()
}

#[test]
fn e2e_compaction_budget_survives_vacuum_repack() {
    use trajectdb::codec::json::JsonValue;
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::span::{ChatMessage, Span};

    let dir = make_temp_dir("vacuum_keeps_budget");
    let mut cfg = DbConfig::new(&dir);
    cfg.compaction_index_max_bytes = Some(16 * 1024 * 1024);
    cfg.compaction_index_per_tenant_max_bytes = Some(3 * 1024 * 1024);
    let db = TrajectDb::open(cfg).expect("open db with explicit budget");

    assert_eq!(
        db.compaction_index_mem_stats().expect("stats before vacuum"),
        (0, 16_777_216, 3_145_728),
        "initial explicit budget must be 16 MiB total / 3 MiB per tenant"
    );

    let span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "alice".into(),
        input_messages: vec![ChatMessage::new(
            "user",
            "unique-alice-payload-that-nobody-else-shares-for-repack",
        )],
        output_text: "unique-alice-output-for-repack".into(),
        ..Span::default()
    };
    db.ingest_span(span).expect("ingest alice span");
    db.query("DELETE USER 'alice'").expect("DELETE USER alice");

    let mut reclaimed = false;
    for _ in 0..10 {
        let vac = db.vacuum().expect("vacuum");
        match vac.get("merkle_reclaim").and_then(JsonValue::as_str) {
            Some("reclaimed_local") => {
                reclaimed = true;
                break;
            }
            Some("deferred_busy") => std::thread::sleep(Duration::from_millis(25)),
            other => panic!("unexpected merkle_reclaim outcome: {other:?} ({vac})"),
        }
    }
    assert!(reclaimed, "VACUUM must complete local Merkle repack (reclaimed_local)");

    assert_eq!(
        db.compaction_index_mem_stats().expect("stats after vacuum"),
        (0, 16_777_216, 3_145_728),
        "VACUUM repack must preserve compaction index total and per-tenant limits"
    );
    let metrics = db.prometheus_metrics().expect("metrics after vacuum");
    assert!(
        metrics.contains("trajectdb_compaction_index_limit_bytes 16777216\n"),
        "metrics must still report 16777216 after VACUUM: {metrics}"
    );
    assert!(
        metrics.contains("trajectdb_compaction_index_per_tenant_limit_bytes 3145728\n"),
        "metrics must still report 3145728 after VACUUM: {metrics}"
    );

    let (status, body) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("post-vacuum-30k", "tenant-a", 101, 30_000),
    );
    assert_eq!(
        status, 413,
        "30,000-hash record must still be refused after VACUUM repack; got {status}: {body}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_default_is_unlimited_and_survives_reopen() {
    let dir = make_temp_dir("default_unlimited");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open default db");
        let (used, limit, per_tenant) = db
            .compaction_index_mem_stats()
            .expect("default compaction stats");
        assert_eq!(used, 0);
        assert_eq!(
            limit,
            usize::MAX,
            "default total compaction index limit must be usize::MAX"
        );
        assert_eq!(
            per_tenant,
            usize::MAX,
            "default per-tenant compaction index limit must be usize::MAX"
        );
        let metrics = db.prometheus_metrics().expect("default metrics");
        assert!(
            metrics.contains("trajectdb_compaction_index_limit_bytes +Inf\n"),
            "default total limit metric must be +Inf"
        );
        assert!(
            metrics.contains("trajectdb_compaction_index_per_tenant_limit_bytes +Inf\n"),
            "default per-tenant limit metric must be +Inf"
        );

        for i in 1..=4u32 {
            let (status, body) = post_compaction_record_resp(
                &db,
                make_compaction_record_body_with_turns(
                    &format!("unlimited-trace-{i}"),
                    "tenant-single",
                    1000 + i,
                    100_000,
                ),
            );
            assert_eq!(
                status, 201,
                "request {i} with 100,000 hashes must return 201 with default unlimited budget: {body}"
            );
        }
    }

    // Reopen and verify another record still returns 201.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen default db");
    let (used_reopen, limit_reopen, per_tenant_reopen) = db
        .compaction_index_mem_stats()
        .expect("reopen compaction stats");
    assert!(used_reopen > 64 * 1024 * 1024, "reopened index must track loaded bytes");
    assert_eq!(limit_reopen, usize::MAX);
    assert_eq!(per_tenant_reopen, usize::MAX);

    let (status, body) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("unlimited-trace-5", "tenant-single", 1005, 1),
    );
    assert_eq!(
        status, 201,
        "post-reopen compaction record must return 201 with default unlimited budget: {body}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_explicit_budget_413_names_options_and_isolates_tenants() {
    let dir = make_temp_dir("explicit_budget_413");
    let mut cfg = DbConfig::new(&dir);
    cfg.compaction_index_max_bytes = Some(16 * 1024 * 1024);
    cfg.compaction_index_per_tenant_max_bytes = Some(4 * 1024 * 1024);
    let db = TrajectDb::open(cfg).expect("open db");

    // Per-tenant limit 413 must name both CLI options.
    let (status, body) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("t-a-oversized", "tenant-a", 2001, 30_000),
    );
    assert_eq!(status, 413, "expected 413 on per-tenant cap overflow: {body}");
    assert!(
        body.contains("; raise --compaction-index-max-mb or --compaction-index-per-tenant-max-mb")
            && !body.contains("  "),
        "per-tenant 413 must cleanly name both options without extra spaces, got: {body}"
    );

    // Fill tenant-a within its 4 MiB share, confirm second record overflows tenant-a, and confirm
    // tenant-b can still record.
    let (st_a1, body_a1) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("t-a-ok", "tenant-a", 2002, 20_000),
    );
    assert_eq!(st_a1, 201, "tenant-a 20k-hash edge fits within 4 MiB: {body_a1}");
    let (st_a2, body_a2) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("t-a-overflow", "tenant-a", 2003, 10_000),
    );
    assert_eq!(st_a2, 413, "tenant-a second edge must overflow per-tenant cap: {body_a2}");
    assert!(
        body_a2.contains("; raise --compaction-index-max-mb or --compaction-index-per-tenant-max-mb")
            && !body_a2.contains("  "),
        "per-tenant 413 must cleanly name both options without extra spaces, got: {body_a2}"
    );

    let (st_b1, body_b1) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("t-b-ok", "tenant-b", 2004, 20_000),
    );
    assert_eq!(
        st_b1, 201,
        "second tenant must still record when first tenant is at its cap: {body_b1}"
    );

    // Total budget 413 must also name both options: fill 3 more tenants (~3.5 MiB each -> ~17.6 MiB > 16 MiB).
    for (idx, tenant) in [(2005u32, "tenant-c"), (2006, "tenant-d")] {
        let (st, b) = post_compaction_record_resp(
            &db,
            make_compaction_record_body_with_turns(&format!("trace-{tenant}"), tenant, idx, 20_000),
        );
        assert_eq!(st, 201, "{tenant} must fit before total 16 MiB cap: {b}");
    }
    let (st_tot, body_tot) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("trace-tenant-e", "tenant-e", 2007, 20_000),
    );
    assert_eq!(st_tot, 413, "5th tenant must hit 16 MiB total cap: {body_tot}");
    assert!(
        body_tot.contains("; raise --compaction-index-max-mb")
            && !body_tot.contains("--compaction-index-per-tenant-max-mb")
            && !body_tot.contains("  "),
        "total-budget 413 must cleanly name only --compaction-index-max-mb without extra spaces, got: {body_tot}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);

    // Setting total alone gives each tenant a quarter; setting per-tenant alone keeps total unlimited (+Inf).
    let dir_tot_only = make_temp_dir("total_only_quarter");
    let mut cfg_tot = DbConfig::new(&dir_tot_only);
    cfg_tot.compaction_index_max_bytes = Some(16 * 1024 * 1024);
    let db_tot = TrajectDb::open(cfg_tot).expect("open total-only db");
    assert_eq!(
        db_tot.compaction_index_mem_stats().expect("total-only stats"),
        (0, 16_777_216, 4_194_304)
    );
    drop(db_tot);
    let _ = fs::remove_dir_all(&dir_tot_only);

    let dir_pt_only = make_temp_dir("per_tenant_only");
    let mut cfg_pt = DbConfig::new(&dir_pt_only);
    cfg_pt.compaction_index_per_tenant_max_bytes = Some(4 * 1024 * 1024);
    let db_pt = TrajectDb::open(cfg_pt).expect("open per-tenant-only db");
    assert_eq!(
        db_pt.compaction_index_mem_stats().expect("per-tenant-only stats"),
        (0, usize::MAX, 4_194_304)
    );
    let pt_metrics = db_pt.prometheus_metrics().expect("per-tenant-only metrics");
    assert!(pt_metrics.contains("trajectdb_compaction_index_limit_bytes +Inf\n"));
    assert!(pt_metrics.contains("trajectdb_compaction_index_per_tenant_limit_bytes 4194304\n"));
    db_pt
        .set_compaction_index_budget(usize::MAX, None)
        .expect("reset budget to unlimited");
    assert_eq!(
        db_pt.compaction_index_mem_stats().expect("unlimited reset stats"),
        (0, usize::MAX, usize::MAX)
    );
    drop(db_pt);
    let _ = fs::remove_dir_all(&dir_pt_only);
}
