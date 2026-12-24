use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::TraceId;
use trajectdb::server::http::spawn_server;

fn tmp_dir(prefix: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "trajectdb_tra201_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn http_req(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let raw = String::from_utf8_lossy(&resp).to_string();
    let (head, rest) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, rest.to_string())
}

fn make_score_json(
    tid: &TraceId,
    score_id: &str,
    created_ns: u64,
    version_key: &str,
    version_val: u64,
    value_num: f64,
) -> JsonValue {
    let raw = format!(
        r#"{{"trace_id":"{}","score_id":"{}","name":"quality","created_ns":{},"value_num":{},"{}":{}}}"#,
        tid.to_hex(),
        score_id,
        created_ns,
        value_num,
        version_key,
        version_val
    );
    json::parse(&raw).unwrap()
}

#[test]
fn test_tra201_unit_score_export_preserves_version_ns_below_equal_above_created_ns() {
    let dir = tmp_dir("unit_versions");
    let db = TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap();
    let tid = TraceId::new_random();
    let c = 1_700_000_000_000_000_000u64;

    let s_below = EvalScore::from_json(&make_score_json(&tid, "sc-below", c, "_version", 1, 0.25))
        .unwrap();
    let s_equal =
        EvalScore::from_json(&make_score_json(&tid, "sc-equal", c, "version_ns", c, 0.50)).unwrap();
    let s_above = EvalScore::from_json(&make_score_json(
        &tid,
        "sc-above",
        c,
        "version_ns",
        c + 300,
        0.75,
    ))
    .unwrap();
    assert_eq!(s_below.version_ns, 1);
    assert_eq!(s_equal.version_ns, c);
    assert_eq!(s_above.version_ns, c + 300);

    db.put_scores(vec![s_below, s_equal, s_above]).unwrap();

    // 1. Snapshot exporter (`export_scores_for_trace`) must preserve exact stored version_ns.
    let snap_scores = db.export_scores_for_trace(&tid).unwrap();
    let snap_by_id: HashMap<String, u64> = snap_scores
        .iter()
        .map(|s| (s.score_id.clone(), s.version_ns))
        .collect();
    assert_eq!(snap_by_id.get("sc-below"), Some(&1));
    assert_eq!(snap_by_id.get("sc-equal"), Some(&c));
    assert_eq!(snap_by_id.get("sc-above"), Some(&(c + 300)));

    // 2. Rebalance SQL exporter (`SELECT ..., created_ns, version_ns FROM scores` + `from_json`)
    //    must preserve exact stored version_ns.
    let qr = db
        .query("SELECT score_id, trace_id, span_id, name, value_num, value_bool, value_cat, source, evaluator_version, rationale, experiment_id, dataset_item_id, created_ns, version_ns FROM scores")
        .unwrap();
    let qr_json = qr.to_json();
    let rows = qr_json.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows.len(), 3);
    let mut reb_by_id = HashMap::new();
    for row in rows {
        let sc = EvalScore::from_json(row).unwrap();
        reb_by_id.insert(sc.score_id, sc.version_ns);
    }
    assert_eq!(reb_by_id.get("sc-below"), Some(&1));
    assert_eq!(reb_by_id.get("sc-equal"), Some(&c));
    assert_eq!(reb_by_id.get("sc-above"), Some(&(c + 300)));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra201_multiraft_snapshot_catchup_preserves_score_lww_versions() {
    let dir = tmp_dir("multiraft_lww");
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for i in 0..3 {
        let nid = (i + 1) as u64;
        let mut cfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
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
        found.expect("3-node leader election")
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

    let tid = TraceId::new_random();
    let c = 1_700_000_000_000_000_000u64;

    // Seed scores while all 3 replicas are up:
    // - eval-9 with counter _version=1 (below created_ns)
    // - eval-8 with version_ns=C+100 (older correction that will be superseded while F is down)
    // - eval-static (positive control: never updated)
    let init_scores = vec![
        EvalScore::from_json(&make_score_json(&tid, "eval-9", c, "_version", 1, 0.5)).unwrap(),
        EvalScore::from_json(&make_score_json(&tid, "eval-8", c, "version_ns", c + 100, 0.5))
            .unwrap(),
        EvalScore::from_json(&make_score_json(&tid, "eval-static", c, "version_ns", c, 0.42))
            .unwrap(),
    ];
    router
        .propose_score_batch_quorum(0, init_scores, Duration::from_secs(5))
        .unwrap();

    let wait_init = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_init {
        if dbs.iter().all(|db| {
            db.export_scores_for_trace(&tid)
                .map(|v| v.len() == 3)
                .unwrap_or(false)
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(dbs[lag_idx].export_scores_for_trace(&tid).unwrap().len(), 3);

    // Partition follower F.
    nodes[lag_idx].set_partitioned(true);

    // While F is partitioned:
    // - eval-7 with version_ns=C+300, value=0.9 (Check 1)
    // - eval-8 updated to version_ns=C+300, value=0.9 (Check 3)
    let missed_scores = vec![
        EvalScore::from_json(&make_score_json(&tid, "eval-7", c, "version_ns", c + 300, 0.9))
            .unwrap(),
        EvalScore::from_json(&make_score_json(&tid, "eval-8", c, "version_ns", c + 300, 0.9))
            .unwrap(),
    ];
    router
        .propose_score_batch_quorum(0, missed_scores, Duration::from_secs(5))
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
                .is_ok_and(|st| st.last_applied >= target_commit)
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
    assert!(snap_idx >= target_commit);

    // Reconnect F -> catches up via snapshot.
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
        "F installs score LWW snapshot",
    );

    // Now send post-catchup writes:
    // - Check 1: delayed older revision of eval-7 (version_ns=C+200, value=0.2) -> MUST stay 0.9 on all 3.
    // - Check 2: counter update of eval-9 (_version=2, value=0.9) -> MUST become 0.9 on all 3.
    // - Check 6: positive control eval-post (_version=1, then _version=2).
    router
        .propose_score_batch_quorum(
            0,
            vec![
                EvalScore::from_json(&make_score_json(
                    &tid,
                    "eval-7",
                    c,
                    "version_ns",
                    c + 200,
                    0.2,
                ))
                .unwrap(),
                EvalScore::from_json(&make_score_json(&tid, "eval-9", c, "_version", 2, 0.9))
                    .unwrap(),
                EvalScore::from_json(&make_score_json(&tid, "eval-post", c, "_version", 1, 0.3))
                    .unwrap(),
            ],
            Duration::from_secs(5),
        )
        .unwrap();

    router
        .propose_score_batch_quorum(
            0,
            vec![
                EvalScore::from_json(&make_score_json(&tid, "eval-post", c, "_version", 2, 0.8))
                    .unwrap(),
            ],
            Duration::from_secs(5),
        )
        .unwrap();

    let final_commit = nodes
        .iter()
        .filter_map(|n| n.shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(0);
    let wait_all = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_all {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= final_commit))
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let query_val = |db: &TrajectDb, sid: &str| -> f64 {
        let q = format!("SELECT value_num FROM scores WHERE score_id = '{sid}'");
        db.query(&q).unwrap().rows[0][0].as_f64().unwrap()
    };

    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_val(db, "eval-7"), 0.9, "replica {i} eval-7 must keep 0.9");
        assert_eq!(query_val(db, "eval-8"), 0.9, "replica {i} eval-8 must advance to 0.9");
        assert_eq!(query_val(db, "eval-9"), 0.9, "replica {i} eval-9 must advance to _version 2 (0.9)");
        assert_eq!(query_val(db, "eval-post"), 0.8, "replica {i} eval-post must advance to 0.8");
        assert_eq!(query_val(db, "eval-static"), 0.42, "replica {i} eval-static must stay 0.42");
    }

    // Check 2 follow-up: _version=3 -> 0.1 on all 3 replicas.
    router
        .propose_score_batch_quorum(
            0,
            vec![
                EvalScore::from_json(&make_score_json(&tid, "eval-9", c, "_version", 3, 0.1))
                    .unwrap(),
            ],
            Duration::from_secs(5),
        )
        .unwrap();
    let v3_commit = nodes
        .iter()
        .filter_map(|n| n.shard_status(0).ok().map(|st| st.commit_index))
        .max()
        .unwrap_or(0);
    let wait_v3 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_v3 {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= v3_commit))
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_val(db, "eval-9"),
            0.1,
            "replica {i} eval-9 must advance to _version 3 (0.1)"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra201_live_rebalance_preserves_score_lww_versions() {
    let dir = tmp_dir("rebalance_lww");
    let s0_db = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let s2_db = TrajectDb::open(DbConfig::new(dir.join("s2"))).unwrap();
    let s0_srv = spawn_server(s0_db, "127.0.0.1:0", 2).unwrap();
    let s1_srv = spawn_server(s1_db, "127.0.0.1:0", 2).unwrap();
    let s2_srv = spawn_server(s2_db, "127.0.0.1:0", 2).unwrap();

    let s0_ep = format!("http://{}", s0_srv.addr);
    let s1_ep = format!("http://{}", s1_srv.addr);
    let s2_ep = format!("http://{}", s2_srv.addr);

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![s0_ep]);
    ring.add_shard(1, vec![s1_ep]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let c = 1_700_000_000_000_000_000u64;
    let mut tids = Vec::new();
    let mut batch_v1 = Vec::new();
    for i in 0..20 {
        let tid = TraceId::new_random();
        tids.push(tid);
        batch_v1.push(make_score_json(
            &tid,
            &format!("reb-sc-{i}"),
            c,
            "_version",
            1,
            0.25,
        ));
    }
    let body_v1 = JsonValue::Array(batch_v1).to_canonical_string().into_bytes();
    let (st1, b1) = http_req(&coord.addr, "POST", "/api/v1/scores", &body_v1);
    assert!(st1 == 200 || st1 == 201, "POST v1 scores HTTP {st1}: {b1}");

    // Trigger live rebalance adding shard 2.
    let reb_body = format!(r#"{{"shard_id":2,"endpoints":["{s2_ep}"],"prune_source":true}}"#);
    let (st_reb, b_reb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/cluster/rebalance",
        reb_body.as_bytes(),
    );
    assert_eq!(st_reb, 200, "rebalance HTTP {st_reb}: {b_reb}");

    // Verify at least one score actually moved to shard 2!
    let (st_s2, b_s2) = http_req(
        &s2_srv.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT COUNT(*) FROM scores"}"#,
    );
    assert_eq!(st_s2, 200, "shard 2 count HTTP {st_s2}: {b_s2}");
    let s2_count = json::parse(&b_s2)
        .unwrap()
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.as_object())
        .and_then(|m| m.values().next())
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    assert!(s2_count > 0, "expected scores to migrate to shard 2, got {b_s2}");

    // POST every score again with _version=2 and value_num=0.9.
    let batch_v2: Vec<JsonValue> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| make_score_json(tid, &format!("reb-sc-{i}"), c, "_version", 2, 0.9))
        .collect();
    let body_v2 = JsonValue::Array(batch_v2).to_canonical_string().into_bytes();
    let (st2, b2) = http_req(&coord.addr, "POST", "/api/v1/scores", &body_v2);
    assert!(st2 == 200 || st2 == 201, "POST v2 scores HTTP {st2}: {b2}");

    // Every score (including every score migrated to shard 2!) MUST show 0.9.
    let (st_q2, b_q2) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT score_id, value_num FROM scores"}"#,
    );
    assert_eq!(st_q2, 200, "query after v2 HTTP {st_q2}: {b_q2}");
    let rows_v2 = json::parse(&b_q2)
        .unwrap()
        .get("rows")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    assert_eq!(rows_v2.len(), 20, "expected 20 scores after rebalance: {b_q2}");
    for row in &rows_v2 {
        let sid = row.get("score_id").and_then(|v| v.as_str()).unwrap_or("");
        let val = row.get("value_num").and_then(|v| v.as_f64()).unwrap_or(-1.0);
        assert_eq!(
            val, 0.9,
            "score {sid} must reflect _version=2 value 0.9 after rebalance (got {val})"
        );
    }

    // Now POST a lower version (_version=1, value_num=0.1) -> MUST leave value unchanged at 0.9.
    let batch_old: Vec<JsonValue> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| make_score_json(tid, &format!("reb-sc-{i}"), c, "_version", 1, 0.1))
        .collect();
    let body_old = JsonValue::Array(batch_old).to_canonical_string().into_bytes();
    let (st_old, b_old) = http_req(&coord.addr, "POST", "/api/v1/scores", &body_old);
    assert!(st_old == 200 || st_old == 201, "POST stale v1 scores HTTP {st_old}: {b_old}");

    let (st_q3, b_q3) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT score_id, value_num FROM scores"}"#,
    );
    assert_eq!(st_q3, 200);
    let rows_v3 = json::parse(&b_q3)
        .unwrap()
        .get("rows")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    assert_eq!(rows_v3.len(), 20);
    for row in &rows_v3 {
        let sid = row.get("score_id").and_then(|v| v.as_str()).unwrap_or("");
        let val = row.get("value_num").and_then(|v| v.as_f64()).unwrap_or(-1.0);
        assert_eq!(
            val, 0.9,
            "score {sid} must ignore stale _version=1 after rebalance (got {val})"
        );
    }

    coord.stop();
    s0_srv.stop();
    s1_srv.stop();
    s2_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
