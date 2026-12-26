//! TRA-62 Regression Test: Multi-Raft follower MUST NOT silently drop committed entries on
//! local-state apply errors (missing custom table, locked KMS KeyRing) while leader acks success.
//!
//! Uses only APIs present on the pre-fix baseline so it compiles and proves failure there
//! and passes after the TRA-62 fix.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::APPLY_LEVEL_MAX;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, MultiRaftTransport, ShardGroupStatus,
    ShardLeaderRouter, ShardLeaderTracker, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra62_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn peer_map_for(nodes: &[Arc<MultiRaftClusterNode>], self_id: u64) -> HashMap<u64, String> {
    nodes
        .iter()
        .filter(|n| n.node_id() != self_id)
        .map(|n| (n.node_id(), n.addr().to_string()))
        .collect()
}

fn wait_for_shard_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(shard_id)
                && st.role == RaftRole::Leader
            {
                let replace = best
                    .as_ref()
                    .map(|(_, b)| st.current_term > b.current_term)
                    .unwrap_or(true);
                if replace {
                    best = Some((i, st));
                }
            }
        }
        if let Some(found) = best {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shard {shard_id} leader election"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn query_count(db: &TrajectDb, table: &str) -> u64 {
    let res = db
        .query(&format!("SELECT count() FROM {table}"))
        .expect("count query");
    let row = res.rows.first().expect("count row");
    match row.first().expect("count col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected count value: {other:?}"),
    }
}

fn make_rows_json(n: usize) -> String {
    let mut s = String::with_capacity(n * 16);
    s.push('[');
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"id\":{}}}", i + 1));
    }
    s.push(']');
    s
}

#[test]
fn test_tra62_missing_table_on_follower_halts_apply_and_recovers_on_repair() {
    let dir = make_temp_dir("missing_table");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Positive control: table created via Raft replicates to all 3 nodes.
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_ok (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose ddl")
        .expect("leader ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit t_ok ddl");

    let (ok_ins_idx, ok_ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_ok".to_string(), make_rows_json(10), None),
            None,
        )
        .expect("propose ok insert")
        .expect("leader ok insert");
    leader_group
        .wait_for_commit(ok_ins_idx, ok_ins_term, 10, Duration::from_secs(5))
        .expect("commit ok insert");

    let ctrl_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|node| node.shard_status(0).unwrap().last_applied < ok_ins_idx)
    {
        assert!(
            Instant::now() < ctrl_deadline,
            "not all nodes applied positive control"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_count(db, "t_ok"), 10, "positive control node {i}");
    }

    // TRA-62 repro: create custom table `t` locally (not via Raft) on leader and f1 ONLY.
    let create_sql = "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id";
    dbs[leader_idx].query(create_sql).expect("create t on leader");
    dbs[f1_idx].query(create_sql).expect("create t on f1");

    // Propose InsertCustomRows with 1000 rows through the leader and wait for commit Ok.
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t".to_string(), make_rows_json(1000), None),
            None,
        )
        .expect("propose 1000 rows")
        .expect("leader 1000 rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 1000, Duration::from_secs(5))
        .expect("leader commit 1000 rows");

    // Wait for f1 to apply the 1000 rows.
    let f1_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins_idx {
        assert!(Instant::now() < f1_deadline, "f1 did not apply ins_idx");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[leader_idx], "t"), 1000);
    assert_eq!(query_count(&dbs[f1_idx], "t"), 1000);

    // Assert that f2 NEVER reports last_applied >= ins_idx without holding the rows,
    // and that f2 marks the DB apply-halted so `/readyz` fails closed with HTTP 503!
    let observe_until = Instant::now() + Duration::from_millis(750);
    let mut saw_halted_flag = false;
    while Instant::now() < observe_until {
        let f2_st = nodes[f2_idx].shard_status(0).expect("f2 status");
        assert!(
            f2_st.last_applied < ins_idx,
            "TRA-62 violation: follower f2 silently advanced last_applied={} >= ins_idx={} while table `t` is missing!",
            f2_st.last_applied,
            ins_idx
        );
        if dbs[f2_idx].is_multi_raft_apply_halted() {
            saw_halted_flag = true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        saw_halted_flag && dbs[f2_idx].is_multi_raft_apply_halted(),
        "TRA-62 violation: halted follower f2 must set multi_raft_apply_halted so /readyz returns 503"
    );
    let readyz_halted = trajectdb::server::routes::handle_request(
        &dbs[f2_idx],
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        readyz_halted.status, 503,
        "TRA-62 violation: /readyz must return 503 while follower apply is halted, got {}",
        readyz_halted.status
    );

    // Repair f2 by creating table `t` locally so the halted applier catches up cleanly.
    dbs[f2_idx].query(create_sql).expect("repair create t on f2");
    let repair_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx {
        assert!(
            Instant::now() < repair_deadline,
            "repaired f2 did not apply ins_idx={ins_idx} (last_applied={})",
            nodes[f2_idx].shard_status(0).unwrap().last_applied
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !dbs[f2_idx].is_multi_raft_apply_halted(),
        "f2 must clear multi_raft_apply_halted after apply recovers"
    );
    let readyz_recovered = trajectdb::server::routes::handle_request(
        &dbs[f2_idx],
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        readyz_recovered.status, 200,
        "/readyz must return 200 after follower apply recovers, got {}",
        readyz_recovered.status
    );

    // All three nodes must hold all 1000 rows locally.
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count(db, "t"),
            1000,
            "node {i} must hold 1000 rows after repair"
        );
    }

    // Transfer leadership directly to f2 (stop() may pick f1), then stop the old leader.
    let previous = nodes[leader_idx].shard_status(0).unwrap();
    assert_eq!(previous.role, RaftRole::Leader);
    let f2_group = nodes[f2_idx].shard_group(0).expect("f2 group");
    leader_group.step_down_for_transfer();
    let (accepted, _, _) = f2_group
        .handle_timeout_now(previous.current_term, previous.node_id)
        .expect("transfer to repaired follower");
    assert!(accepted, "f2 did not accept the leadership transfer");
    let elect_deadline = Instant::now() + Duration::from_secs(8);
    while nodes[f2_idx].shard_status(0).unwrap().role != RaftRole::Leader {
        assert!(Instant::now() < elect_deadline, "f2 did not become leader");
        std::thread::sleep(Duration::from_millis(25));
    }
    nodes[leader_idx].stop();
    let repaired = nodes[f2_idx].shard_status(0).unwrap();
    assert_eq!(repaired.role, RaftRole::Leader);
    assert!(repaired.current_term > previous.current_term);
    assert_eq!(
        query_count(&dbs[f2_idx], "t"),
        1000,
        "f2 must still hold 1000 rows after becoming leader"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_tra62_tde_locked_keyring_on_follower_halts_apply_and_recovers_on_unlock() {
    let dir = make_temp_dir("tde_locked");
    let master_key = derive_key_from_secret("tra62-tde-master-secret");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut key_rings = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let kr = KeyRing::new(1, master_key);
        let mut cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(cfg).expect("open tde db"));
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
        key_rings.push(kr);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f2_idx = followers[1];

    // Create TDE custom table on all 3 nodes via Raft DDL.
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_tde (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose tde ddl")
        .expect("leader tde ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit tde ddl");

    let ddl_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ddl_idx {
        assert!(Instant::now() < ddl_deadline, "f2 did not apply tde ddl");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Insert 1 seed row so `t_tde` has TDE-encrypted data on all 3 nodes before locking f2.
    let (seed_idx, seed_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_tde".to_string(), make_rows_json(1), None),
            None,
        )
        .expect("propose seed tde row")
        .expect("leader seed tde row");
    leader_group
        .wait_for_commit(seed_idx, seed_term, 1, Duration::from_secs(5))
        .expect("commit seed tde row");
    let seed_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < seed_idx {
        assert!(Instant::now() < seed_deadline, "f2 did not apply seed row");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Lock f2's KMS KeyRing so TDE inserts fail locally on f2.
    key_rings[f2_idx].lock_and_zeroize().expect("lock f2 keyring");

    // Propose 100 rows on leader -> succeeds on leader + f1.
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_tde".to_string(), make_rows_json(100), None),
            None,
        )
        .expect("propose 100 tde rows")
        .expect("leader 100 tde rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 100, Duration::from_secs(5))
        .expect("leader commit 100 tde rows");

    // f2 MUST NOT advance last_applied past ins_idx while its KeyRing is locked,
    // and `/readyz` MUST report 503 while halted!
    let observe_until = Instant::now() + Duration::from_millis(750);
    while Instant::now() < observe_until {
        let f2_st = nodes[f2_idx].shard_status(0).expect("f2 status");
        assert!(
            f2_st.last_applied < ins_idx,
            "TRA-62 TDE violation: locked follower f2 silently advanced last_applied={} >= ins_idx={}!",
            f2_st.last_applied,
            ins_idx
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        dbs[f2_idx].is_multi_raft_apply_halted(),
        "TRA-62 TDE violation: locked follower f2 must set multi_raft_apply_halted"
    );

    // Unlock f2's KeyRing and verify it applies the 100 rows cleanly.
    key_rings[f2_idx]
        .restore_master_key(1, master_key)
        .expect("unlock f2 keyring");
    let unlock_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx {
        assert!(
            Instant::now() < unlock_deadline,
            "unlocked f2 did not apply ins_idx={ins_idx}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !dbs[f2_idx].is_multi_raft_apply_halted(),
        "f2 must clear multi_raft_apply_halted after KeyRing unlock recovery"
    );
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_count(db, "t_tde"), 101, "tde node {i}");
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Missing-table follower automatically recovers via leader-initiated snapshot repair (without
/// manual local `CREATE TABLE`), holds all acked rows, clears `/readyz` to 200, and retains all
/// rows after taking leadership.
#[test]
fn test_multiraft_halted_follower_auto_snapshot_repair_and_leader_takeover() {
    let dir = make_temp_dir("auto_snap_repair");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Create custom table `t_auto` locally on leader + f1 ONLY (simulating schema divergence on f2).
    let create_sql = "CREATE TABLE t_auto (id Int64) ENGINE = MergeTree ORDER BY id";
    dbs[leader_idx].query(create_sql).expect("create on leader");
    dbs[f1_idx].query(create_sql).expect("create on f1");

    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_auto".to_string(), make_rows_json(1000), None),
            None,
        )
        .expect("propose 1000 rows")
        .expect("leader 1000 rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 1000, Duration::from_secs(5))
        .expect("commit 1000 rows");

    // First verify f2 halts instead of silently skipping the entry.
    let halt_deadline = Instant::now() + Duration::from_secs(3);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(Instant::now() < halt_deadline, "f2 did not halt on missing table");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx);

    // Without any manual `CREATE TABLE` on f2, the healthy leader automatically compacts and
    // streams a repair snapshot to f2 after the 3 s grace period.
    let repair_deadline = Instant::now() + Duration::from_secs(15);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx
        || dbs[f2_idx].is_multi_raft_apply_halted()
    {
        assert!(
            Instant::now() < repair_deadline,
            "halted follower f2 did not automatically recover via snapshot repair (status={:?}, halted={})",
            nodes[f2_idx].shard_status(0),
            dbs[f2_idx].is_multi_raft_apply_halted()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let readyz_recovered = trajectdb::server::routes::handle_request(
        &dbs[f2_idx],
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(readyz_recovered.status, 200);
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count(db, "t_auto"),
            1000,
            "node {i} must hold 1000 rows after automatic snapshot repair"
        );
    }

    // Transfer leadership to the auto-repaired follower f2 and stop the old leader.
    let previous = nodes[leader_idx].shard_status(0).unwrap();
    let f2_group = nodes[f2_idx].shard_group(0).expect("f2 group");
    leader_group.step_down_for_transfer();
    let (accepted, _, _) = f2_group
        .handle_timeout_now(previous.current_term, previous.node_id)
        .expect("transfer to auto-repaired follower");
    assert!(accepted);
    let elect_deadline = Instant::now() + Duration::from_secs(8);
    while nodes[f2_idx].shard_status(0).unwrap().role != RaftRole::Leader {
        assert!(Instant::now() < elect_deadline, "f2 did not become leader");
        std::thread::sleep(Duration::from_millis(25));
    }
    nodes[leader_idx].stop();
    assert_eq!(
        query_count(&dbs[f2_idx], "t_auto"),
        1000,
        "f2 must retain all 1000 rows as new leader"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Typed `InsertCustomRows` targeting a missing table must fail cleanly with `NotFound` at leader
/// pre-check BEFORE appending to the Raft log, so zero entries are appended and no follower halts.
#[test]
fn test_multiraft_typed_insert_custom_rows_missing_table_rejected_before_log() {
    let dir = make_temp_dir("missing_table_precheck");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Wait for initial leader no-op to commit & apply everywhere.
    let init_st = leader_group.status().unwrap();
    let init_idx = init_st.snapshot_index + init_st.log_len as u64;
    let init_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < init_idx)
    {
        assert!(Instant::now() < init_deadline, "initial no-op did not apply");
        std::thread::sleep(Duration::from_millis(20));
    }

    let before_st = leader_group.status().unwrap();
    let before_log_idx = before_st.snapshot_index + before_st.log_len as u64;
    let res = leader_group.propose_cmd_local(
        MultiRaftCmd::insert_custom_rows(
            0,
            "never_created_table".to_string(),
            make_rows_json(5),
            None,
        ),
        None,
    );
    assert!(
        matches!(res, Err(trajectdb::error::DbError::NotFound(_))),
        "missing table InsertCustomRows must return NotFound before proposal, got: {res:?}"
    );
    let after_st = leader_group.status().unwrap();
    assert_eq!(
        after_st.snapshot_index + after_st.log_len as u64,
        before_log_idx,
        "missing-table InsertCustomRows must append zero Raft entries"
    );

    // Wait briefly and confirm no follower halted.
    std::thread::sleep(Duration::from_millis(250));
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "node {i} must remain healthy after pre-checked missing-table rejection"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Losing the leader while both remaining followers are halted must NOT leave the shard
/// permanently leaderless: after the priority fallback window, a remaining voter elects leader
/// and once its local blocker is cleared the shard resumes full operation.
#[test]
fn test_multiraft_leader_loss_while_followers_halted_elects_fallback_leader() {
    let dir = make_temp_dir("leader_loss_halted_followers");
    let master_key = derive_key_from_secret("mr-leader-loss-halted-secret");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 220;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut key_rings = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let kr = KeyRing::new(1, master_key);
        let mut cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(cfg).expect("open tde db"));
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
        key_rings.push(kr);
    }

    let (leader_idx, prev_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();

    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_loss (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose ddl")
        .expect("leader ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit ddl");

    let (seed_idx, seed_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_loss".to_string(), make_rows_json(1), None),
            None,
        )
        .expect("propose seed")
        .expect("leader seed");
    leader_group
        .wait_for_commit(seed_idx, seed_term, 1, Duration::from_secs(5))
        .expect("commit seed");
    let seed_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < seed_idx)
    {
        assert!(Instant::now() < seed_deadline, "seed did not apply");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Lock BOTH followers' KMS KeyRings so both halt on the next committed TDE insert.
    for &fi in &followers {
        key_rings[fi].lock_and_zeroize().expect("lock follower kr");
    }
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_loss".to_string(), make_rows_json(10), None),
            None,
        )
        .expect("propose tde rows")
        .expect("leader tde rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 10, Duration::from_secs(5))
        .expect("commit tde rows");

    let halt_deadline = Instant::now() + Duration::from_secs(5);
    while followers
        .iter()
        .any(|&fi| !dbs[fi].is_multi_raft_apply_halted())
    {
        assert!(Instant::now() < halt_deadline, "followers did not halt");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Kill the leader while both remaining followers are halted.
    nodes[leader_idx].stop();

    // After the priority fallback delay, one of the remaining halted replicas must elect leader.
    let elect_deadline = Instant::now() + Duration::from_secs(10);
    let new_leader_idx = loop {
        if let Some(&fi) = followers.iter().find(|&&fi| {
            nodes[fi]
                .shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.current_term > prev_st.current_term)
        }) {
            break fi;
        }
        assert!(
            Instant::now() < elect_deadline,
            "shard remained leaderless after leader loss while followers halted"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    // Unlock both surviving nodes and verify they recover and apply all 11 rows cleanly.
    for &fi in &followers {
        key_rings[fi]
            .restore_master_key(1, master_key)
            .expect("unlock follower kr");
    }
    let recover_deadline = Instant::now() + Duration::from_secs(8);
    while followers
        .iter()
        .any(|&fi| nodes[fi].shard_status(0).unwrap().last_applied < ins_idx || dbs[fi].is_multi_raft_apply_halted())
    {
        assert!(
            Instant::now() < recover_deadline,
            "surviving nodes did not recover after unlock"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    for &fi in &followers {
        assert_eq!(query_count(&dbs[fi], "t_loss"), 11);
    }
    assert_eq!(
        nodes[new_leader_idx].shard_status(0).unwrap().role,
        RaftRole::Leader
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn query_count_where(db: &TrajectDb, sql: &str) -> u64 {
    let res = db.query(sql).expect("count query");
    let row = res.rows.first().expect("count row");
    match row.first().expect("count col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected count value: {other:?}"),
    }
}

fn wait_all_replicas_applied(
    nodes: &[Arc<MultiRaftClusterNode>],
    target_index: u64,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while nodes
        .iter()
        .any(|node| node.shard_status(0).unwrap().last_applied < target_index)
    {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all replicas to apply index {target_index}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn_three_node_shard_with_router(
    tag: &str,
) -> (
    PathBuf,
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    let dir = make_temp_dir(tag);
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let tracker = Arc::new(ShardLeaderTracker::new());
    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id: 0,
            http_addr: String::new(),
            raft_addr: n.addr().to_string(),
        })
        .collect();
    tracker.register_shard(0, endpoints);
    let transport = Arc::new(MultiRaftTransport::new(None, "localhost"));
    let router = ShardLeaderRouter::new(tracker, transport);
    let _ = router.discover_leader(0);

    // Wait for automatic apply-level adoption to settle on all replicas so background adoption
    // entries do not change commit_index during the assertions below.
    let settle_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let leader_commit = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = leader_commit
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == APPLY_LEVEL_MAX && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "timed out waiting for shard 0 replicas to adopt apply level {APPLY_LEVEL_MAX}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (dir, nodes, dbs, router)
}

#[test]
fn test_unsupported_builtin_sql_mutation_rejected_before_log_without_halting_replicas() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("unsupported_builtin_sql");

    let create_receipt = router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE t_after (id Int64) ENGINE = MergeTree ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create t_after");
    wait_all_replicas_applied(&nodes, create_receipt.index, Duration::from_secs(5));

    let before_commits: Vec<u64> = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .collect();

    // 1. `DELETE FROM memories` via `/api/v1/query` is rejected with 4xx (`InvalidArgument`)
    //    well within 5 seconds without entering the Raft log.
    let start = Instant::now();
    let http_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            br#"{"query":"DELETE FROM memories WHERE memory_id = 'x'"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("DELETE FROM memories must be rejected");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "rejection took too long: {:?}",
        start.elapsed()
    );
    match http_err {
        DbError::InvalidArgument(msg) => {
            assert!(
                msg.contains("DELETE FROM is not supported on table 'memories'"),
                "unexpected message: {msg}"
            );
            assert!(
                msg.contains("/api/v1/admin/delete-by-filter"),
                "message should point to admin delete API: {msg}"
            );
        }
        other => panic!("expected InvalidArgument for DELETE FROM memories, got {other:?}"),
    }

    // 2. Direct ExecuteDdl variants targeting unsupported built-in tables are also rejected
    //    before the Raft log with `InvalidArgument`.
    for sql in [
        "DELETE FROM memories WHERE memory_id = 'x'",
        "UPDATE memories SET content = 'y' WHERE memory_id = 'x'",
        "INSERT INTO memories (memory_id) VALUES ('x')",
        "ALTER TABLE memories ADD COLUMN extra String",
        "TRUNCATE TABLE memories",
        "RENAME TABLE memories TO memories_renamed",
    ] {
        let t0 = Instant::now();
        let err = match router.propose_ddl_quorum(0, sql.into(), None, Duration::from_secs(5)) {
            Err(err) => err,
            Ok(receipt) => panic!("expected rejection for `{sql}`, got {receipt:?}"),
        };
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "`{sql}` took too long: {:?}",
            t0.elapsed()
        );
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for `{sql}`, got {err:?}"
        );
    }

    let (_, leader_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    for (i, node) in nodes.iter().enumerate() {
        let st = node.shard_status(0).unwrap();
        assert!(
            st.commit_index <= before_commits[i] + 1,
            "replica {i} commit_index grew unexpectedly: before={} after={}",
            before_commits[i],
            st.commit_index
        );
        assert!(
            !dbs[i].is_multi_raft_apply_halted(),
            "replica {i} halted apply unexpectedly"
        );
        assert_eq!(
            st.last_applied, leader_st.commit_index,
            "replica {i} did not stay at leader commit_index"
        );
    }

    // Subsequent writes continue to replicate and apply across all 3 replicas.
    let ins_receipt = router
        .propose_custom_rows_quorum(
            0,
            "t_after".into(),
            make_rows_json(3),
            None,
            Duration::from_secs(5),
        )
        .expect("subsequent write after rejected built-in mutation");
    wait_all_replicas_applied(&nodes, ins_receipt.index, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(query_count(db, "t_after"), 3, "replica {i} row count");
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_leader_not_found_proposed_at_most_once() {
    let (dir, nodes, dbs, router) = spawn_three_node_shard_with_router("leader_not_found_once");

    let create_receipt = router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE t_nf (id Int64) ENGINE = MergeTree ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create t_nf");
    wait_all_replicas_applied(&nodes, create_receipt.index, Duration::from_secs(5));

    let (leader_idx, before_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let before_commit = before_st.commit_index;

    let start = Instant::now();
    let ddl_err = router
        .propose_ddl_quorum(
            0,
            "DELETE FROM unknown_missing_table WHERE id = 1".into(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("missing table DELETE must return NotFound");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "NotFound took too long: {:?}",
        start.elapsed()
    );
    assert!(
        matches!(ddl_err, DbError::NotFound(_)),
        "expected NotFound, got {ddl_err:?}"
    );

    let after_ddl_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert!(
        after_ddl_commit <= before_commit + 1,
        "NotFound DDL must be proposed at most once: before={before_commit} after={after_ddl_commit}"
    );

    let http_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            br#"{"query":"DELETE FROM unknown_missing_table WHERE id = 1"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("missing table HTTP DELETE must return NotFound");
    assert!(
        matches!(http_err, DbError::NotFound(_)),
        "expected NotFound for HTTP query, got {http_err:?}"
    );
    let after_http_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert!(
        after_http_commit <= after_ddl_commit + 1,
        "NotFound HTTP query must be proposed at most once: before={after_ddl_commit} after={after_http_commit}"
    );

    let col_err = router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE t_nf DROP COLUMN missing_column_xyz".into(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("missing column ALTER must return NotFound");
    assert!(
        matches!(col_err, DbError::NotFound(_)),
        "expected NotFound for missing column, got {col_err:?}"
    );
    let after_col_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert!(
        after_col_commit <= after_http_commit + 1,
        "NotFound ALTER must be proposed at most once: before={after_http_commit} after={after_col_commit}"
    );

    // No replica halts, and a subsequent write still succeeds on all 3 replicas.
    let ins_receipt = router
        .propose_custom_rows_quorum(
            0,
            "t_nf".into(),
            make_rows_json(2),
            None,
            Duration::from_secs(5),
        )
        .expect("subsequent insert into t_nf");
    wait_all_replicas_applied(&nodes, ins_receipt.index, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(query_count(db, "t_nf"), 2, "replica {i} row count");
    }

    // Built-in / namespace parity: `DELETE FROM spans` in `default` succeeds, `DELETE FROM spans`
    // in a non-default database is rejected before the log with `NotFound` (matching single-node
    // namespace binding without halting followers), and `DROP TABLE <builtin>` keeps v1.12.0 no-op.
    let def_spans_receipt = router
        .propose_ddl_quorum(
            0,
            "DELETE FROM spans WHERE name = 'nonexistent_span'".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("DELETE FROM spans in default database must succeed");
    wait_all_replicas_applied(&nodes, def_spans_receipt.index, Duration::from_secs(5));
    let create_db_receipt = router
        .propose_ddl_quorum(0, "CREATE DATABASE alt_db".into(), None, Duration::from_secs(5))
        .expect("create alt_db");
    wait_all_replicas_applied(&nodes, create_db_receipt.index, Duration::from_secs(5));
    let alt_spans_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            "database=alt_db".into(),
            br#"{"query":"DELETE FROM spans WHERE name = 'nonexistent_span'"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("DELETE FROM spans in alt_db must match single-node NotFound");
    assert!(
        matches!(alt_spans_err, DbError::NotFound(_)),
        "expected NotFound for alt_db.spans, got {alt_spans_err:?}"
    );
    let drop_mem_receipt = router
        .propose_ddl_quorum(0, "DROP TABLE memories".into(), None, Duration::from_secs(5))
        .expect("DROP TABLE memories admin no-op must preserve v1.12.0 behavior");
    wait_all_replicas_applied(&nodes, drop_mem_receipt.index, Duration::from_secs(5));

    // Non-vacuous AC3: a statement whose target exists (so leader pre-check admits it)
    // but whose referenced source table is missing fails with `NotFound` AT APPLY TIME on
    // the leader. Verify it enters the Raft log ONCE (`commit_index` grows by exactly 1)
    // and the router returns `NotFound` immediately without re-proposing.
    let (leader_idx, pre_apply_nf_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let before_apply_nf_commit = pre_apply_nf_st.commit_index;
    let apply_nf_start = Instant::now();
    let apply_nf_err = router
        .propose_ddl_quorum(
            0,
            "DELETE FROM t_nf WHERE id IN (SELECT missing_col FROM missing_source_tbl_ac3)".into(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("apply-time missing subquery source must return NotFound");
    assert!(
        apply_nf_start.elapsed() < Duration::from_secs(5),
        "apply-time NotFound took too long: {:?}",
        apply_nf_start.elapsed()
    );
    assert!(
        matches!(apply_nf_err, DbError::NotFound(_)),
        "expected apply-time NotFound, got {apply_nf_err:?}"
    );
    let after_apply_nf_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert_eq!(
        after_apply_nf_commit,
        before_apply_nf_commit + 1,
        "apply-time NotFound must be proposed into the Raft log exactly once (not 0 and not retried): before={before_apply_nf_commit} after={after_apply_nf_commit}"
    );
    assert!(
        !dbs[leader_idx].is_multi_raft_apply_halted(),
        "leader must record locally proposed apply-time NotFound without halting"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_admin_delete_by_filter_replicates_and_survives_follower_snapshot_catchup() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("delete_by_filter_snapshot");

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Seed spans for two users across all 3 replicas via replicated span ingestion.
    let s1 = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(
                    "000000000000000000000000000000a1",
                )
                .unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex("00000000000000a1").unwrap(),
                user_id: "user_del".into(),
                name: "del_span".into(),
                output_text: "remove_me".into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("insert user_del span");
    let s2 = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(
                    "000000000000000000000000000000b2",
                )
                .unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex("00000000000000b2").unwrap(),
                user_id: "user_keep".into(),
                name: "keep_span".into(),
                output_text: "keep_me".into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("insert user_keep span");
    // Seed a memory record for each user via the replicated `/api/v1/memories` endpoint too.
    let m1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            br#"{"memory_id":"mem_del","user_id":"user_del","content":"delete me"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect("insert user_del memory");
    let m2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            br#"{"memory_id":"mem_keep","user_id":"user_keep","content":"keep me"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect("insert user_keep memory");
    wait_all_replicas_applied(
        &nodes,
        s1.index.max(s2.index).max(m1.index).max(m2.index),
        Duration::from_secs(5),
    );
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_del'"),
            1,
            "seed user_del on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_keep'"),
            1,
            "seed user_keep on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_del'"),
            1,
            "seed user_del memory on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_keep'"),
            1,
            "seed user_keep memory on replica {i}"
        );
    }

    // Partition follower f2 so it misses the delete and must catch up via snapshot.
    nodes[f2_idx].set_partitioned(true);

    let del_receipt = router
        .propose_delete_by_filter_quorum(
            0,
            None,
            Some("user_del".into()),
            None,
            Duration::from_secs(5),
        )
        .expect("propose /api/v1/admin/delete-by-filter");
    assert!(
        del_receipt.index > 0,
        "expected committed index from delete-by-filter"
    );

    // Wait for leader and f1 to apply the deletion.
    let del_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[leader_idx].shard_status(0).unwrap().last_applied < del_receipt.index
        || nodes[f1_idx].shard_status(0).unwrap().last_applied < del_receipt.index
    {
        assert!(Instant::now() < del_deadline, "quorum did not apply delete");
        std::thread::sleep(Duration::from_millis(20));
    }
    for idx in [leader_idx, f1_idx] {
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM spans WHERE user_id = 'user_del'"
            ),
            0,
            "deleted user_del still visible on replica {idx}"
        );
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM spans WHERE user_id = 'user_keep'"
            ),
            1,
            "user_keep missing on replica {idx}"
        );
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM memories WHERE user_id = 'user_del'"
            ),
            0,
            "deleted user_del memory still visible on replica {idx}"
        );
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM memories WHERE user_id = 'user_keep'"
            ),
            1,
            "user_keep memory missing on replica {idx}"
        );
    }

    // Append one more write before compacting so the snapshot index strictly exceeds f2's next_index.
    let pre_snap = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(
                    "000000000000000000000000000000c3",
                )
                .unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex("00000000000000c3").unwrap(),
                user_id: "user_keep".into(),
                name: "keep_span_2".into(),
                output_text: "keep_me_2".into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("insert pre-snapshot span");
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != f2_idx).collect();
    let pre_deadline = Instant::now() + Duration::from_secs(10);
    while !active_indices.iter().all(|&i| {
        nodes[i]
            .shard_status(0)
            .is_ok_and(|st| st.last_applied >= pre_snap.index)
    }) {
        assert!(Instant::now() < pre_deadline, "active replicas did not apply pre_snap");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut snap_idx = u64::MAX;
    for &i in &active_indices {
        let sidx = nodes[i]
            .force_compact_snapshot(0)
            .expect("compact active replica snapshot");
        snap_idx = snap_idx.min(sidx);
    }
    assert!(
        snap_idx >= del_receipt.index,
        "snapshot index {snap_idx} should cover delete index {}",
        del_receipt.index
    );

    // Wait for any pre-compaction AppendEntries to f2 to clear, then unpartition f2 and wait for
    // it to install the snapshot and reach the leader's index.
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        Duration::from_secs(10),
    );
    nodes[f2_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        snap_idx,
        pre_snap.index,
        Duration::from_secs(15),
        "f2 to catch up via snapshot",
    );

    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_del'"),
            0,
            "deleted user_del resurrected on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_keep'"),
            2,
            "user_keep count mismatch on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_del'"),
            0,
            "deleted user_del memory resurrected on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_keep'"),
            1,
            "user_keep memory count mismatch on replica {i}"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_media_and_robotics_refusals_do_not_halt_followers() {
    use std::collections::HashSet;
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
    use trajectdb::ingest::mcap::{McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter};
    use trajectdb::model::ids::{now_unix_nanos, TraceId};

    let dir = make_temp_dir("media_robotics_refusals");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())))
            .with_region_id("us-east-1");
        use trajectdb::security::{RlsPolicy, RoleDef};
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin_super".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create admin_super");
        db.create_role(RoleDef {
            role_name: "writer_a".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_writer_a".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create writer_a");
        for tbl in ["spans", "media_assets", "media_tracks"] {
            db.create_policy(RlsPolicy {
                policy_name: format!("rls_writer_a_{tbl}"),
                table_name: tbl.into(),
                role_name: "writer_a".into(),
                filter_column: "user_id".into(),
                filter_value: "tenant_a".into(),
                created_ns: now_unix_nanos(),
            })
            .expect("create rls");
        }
        // Geo-residency policies: allow us-east-1 for tenant_a (positive control) and forbid us-east-1 for tenant_eu_only.
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-central-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("tenant_a", us.clone(), vec![us]).unwrap(),
        )
        .expect("set tenant_a geo policy");
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("tenant_eu_only", eu.clone(), vec![eu]).unwrap(),
        )
        .expect("set tenant_eu_only geo policy");
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let mut replicas = HashMap::new();
    replicas.insert(
        0,
        nodes
            .iter()
            .map(|n| {
                ShardReplicaEndpoint::new(
                    n.node_id(),
                    0,
                    format!("http://{}", n.addr()),
                    n.addr().to_string(),
                )
            })
            .collect::<Vec<_>>(),
    );
    let router = ShardLeaderRouter::with_replicas(replicas, None, "localhost");

    let writer_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_writer_a".into());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let super_json_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_admin_super".into());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let super_mcap_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_admin_super".into());
        h.insert("content-type".into(), "application/x-mcap".into());
        h
    };

    // Build a minimal valid MCAP episode with topic `/imu` and a minimal valid H.264 Annex-B IDR stream.
    let mut w = McapWriter::new(
        McapHeader::default(),
        McapWriteOptions {
            compression: McapCompression::None,
            use_chunks: false,
            chunk_target_bytes: 1024,
        },
    );
    let sid = w.add_schema("test", "raw", b"").unwrap();
    let cid = w.add_channel(sid, "/imu", "raw", BTreeMap::new()).unwrap();
    w.write_message(&McapMessage {
        channel_id: cid,
        sequence: 0,
        log_time: 100,
        publish_time: 100,
        data: b"ok".to_vec(),
    })
    .unwrap();
    let mcap_bytes = w.finish().unwrap();

    let mut h264_idr = Vec::new();
    h264_idr.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, 0x8D, 0x68, 0x05, 0x00]);
    h264_idr.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80]);
    h264_idr.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xA0, 0x00, 0x11, 0x22]);
    let h264_b64 = trajectdb::codec::base64::base64_encode(&h264_idr);

    // Positive controls for ALL 4 endpoints: valid requests succeed (201) and replicate to all nodes.
    let ok_tid = TraceId::new_random().to_hex();
    let create_track_body = format!(
        r#"{{"track_id":"trk_ok","trace_id":"{ok_tid}","user_id":"tenant_a","attributes":{{"tenant_id":"tenant_a"}},"modality":"AUDIO","codec":"pcm16"}}"#
    );
    let r_trk = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/media/tracks".into(),
            String::new(),
            create_track_body.as_bytes(),
            writer_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control track create");
    assert_eq!(r_trk.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_trk.index, Duration::from_secs(5));

    let ok_chunk_body = format!(r#"{{"trace_id":"{ok_tid}","data_b64":"AAAA"}}"#);
    let r_chunk = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/media/tracks/trk_ok/chunks".into(),
            String::new(),
            ok_chunk_body.as_bytes(),
            writer_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control chunk append");
    assert_eq!(r_chunk.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_chunk.index, Duration::from_secs(5));

    let r_img_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/media/image".into(),
            String::new(),
            br#"{"user_id":"tenant_a","attributes":{"tenant_id":"tenant_a"},"width":1,"height":1,"pixel_format":"rgb8","pixels_b64":"AAAA"}"#,
            writer_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control media image upload");
    assert_eq!(r_img_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_img_ok.index, Duration::from_secs(5));

    let r_mcap_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/robotics/mcap".into(),
            "tenant_id=tenant_a&master_channel=/imu".into(),
            &mcap_bytes,
            super_mcap_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control MCAP upload");
    assert_eq!(r_mcap_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_mcap_ok.index, Duration::from_secs(5));

    let valid_video_body = format!(
        r#"{{"tenant_id":"tenant_a","track_id":"vid_ok","camera_name":"front","codec":"h264","raw_b64":"{h264_b64}"}}"#
    );
    let r_vid_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/robotics/video/ingest".into(),
            String::new(),
            valid_video_body.as_bytes(),
            super_json_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control robotics video ingest");
    assert_eq!(r_vid_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_vid_ok.index, Duration::from_secs(5));

    let r_sp_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/robotics/spatial/ingest".into(),
            String::new(),
            br#"{"tenant_id":"tenant_a","entries":[{"record_id":1,"timestamp_ns":100,"lat":37.77,"lon":-122.41}]}"#,
            super_json_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control robotics spatial ingest");
    assert_eq!(r_sp_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_sp_ok.index, Duration::from_secs(5));

    let index_before_refusals = nodes[leader_idx].shard_status(0).unwrap().commit_index;

    // (a1) Non-admin writer unknown media track chunk append with trace_id -> NotFound before Raft append.
    let missing_chunk_body = format!(
        r#"{{"trace_id":"{}","data_b64":"AAAA"}}"#,
        TraceId::new_random().to_hex()
    );
    let res_a1 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/media/tracks/no-such-track/chunks".into(),
        String::new(),
        missing_chunk_body.as_bytes(),
        writer_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_a1 {
        Err(DbError::NotFound(msg)) => assert!(
            msg.contains("no-such-track"),
            "unexpected NotFound message: {msg}"
        ),
        other => panic!("expected NotFound for writer unknown track append, got {other:?}"),
    }

    // (a2) Superuser unknown media track chunk append -> MUST ALSO return NotFound before Raft append.
    let res_a2 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/media/tracks/no-such-track/chunks".into(),
        String::new(),
        missing_chunk_body.as_bytes(),
        super_json_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_a2 {
        Err(DbError::NotFound(msg)) => assert!(
            msg.contains("no-such-track"),
            "unexpected superuser NotFound message: {msg}"
        ),
        other => panic!("expected NotFound for superuser unknown track append, got {other:?}"),
    }

    // (b) Tenant-scoped image upload with unowned prev_frame_hash -> PermissionDenied before Raft append.
    let bad_prev_hash = "ab".repeat(32);
    let img_body = format!(
        r#"{{"user_id":"tenant_a","attributes":{{"tenant_id":"tenant_a"}},"width":1,"height":1,"pixel_format":"rgb8","pixels_b64":"AAAA","prev_frame_hash":"{bad_prev_hash}"}}"#
    );
    let res_b = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/media/image".into(),
        String::new(),
        img_body.as_bytes(),
        writer_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_b {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("prev_frame_hash"),
            "unexpected prev_frame_hash refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for unowned prev_frame_hash, got {other:?}"),
    }

    // (c) Authenticated MCAP with unknown master_channel -> NotFound before Raft append.
    let res_c = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/mcap".into(),
        "tenant_id=tenant_a&master_channel=/typo".into(),
        &mcap_bytes,
        super_mcap_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_c {
        Err(DbError::NotFound(msg)) => assert!(
            msg.contains("/typo"),
            "unexpected MCAP master_channel refusal message: {msg}"
        ),
        other => panic!("expected NotFound for unknown MCAP master_channel, got {other:?}"),
    }

    // (d) Authenticated geo-residency refusals on MCAP, robotics video, and robotics spatial -> PermissionDenied before append.
    let res_d1 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/mcap".into(),
        "tenant_id=tenant_eu_only".into(),
        &mcap_bytes,
        super_mcap_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_d1 {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("geo_residency") || msg.contains("residency"),
            "unexpected geo MCAP refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for geo-blocked MCAP, got {other:?}"),
    }

    let geo_vid_body = format!(
        r#"{{"tenant_id":"tenant_eu_only","track_id":"vid1","camera_name":"front","codec":"h264","raw_b64":"{h264_b64}"}}"#
    );
    let res_d2 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/video/ingest".into(),
        String::new(),
        geo_vid_body.as_bytes(),
        super_json_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_d2 {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("geo_residency") || msg.contains("residency"),
            "unexpected geo video refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for geo-blocked video ingest, got {other:?}"),
    }

    let res_d3 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/spatial/ingest".into(),
        String::new(),
        br#"{"tenant_id":"tenant_eu_only","entries":[{"record_id":2,"timestamp_ns":200,"lat":37.77,"lon":-122.41}]}"#,
        super_json_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_d3 {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("geo_residency") || msg.contains("residency"),
            "unexpected geo spatial refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for geo-blocked spatial ingest, got {other:?}"),
    }

    // Confirm NO refused request advanced the Raft log and ZERO followers halted.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        nodes[leader_idx].shard_status(0).unwrap().commit_index,
        index_before_refusals,
        "refused requests must not advance leader commit_index"
    );
    for (i, n) in nodes.iter().enumerate() {
        let st = n.shard_status(0).unwrap();
        assert_eq!(
            st.last_applied, index_before_refusals,
            "replica {i} last_applied must not advance past pre-refusal index"
        );
        let halted_idx = n
            .shard_group(0)
            .and_then(|g| g.apply_halted_index());
        assert!(
            halted_idx.is_none() && !dbs[i].is_multi_raft_apply_halted(),
            "replica {i} halted after refused media/robotics requests: halted_idx={halted_idx:?}"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}


/// Replica restored from a Multi-Raft snapshot (which does not carry `branches/catalog.json`)
/// before a scoped `PURGE TRACE` / `DELETE /api/v1/traces/{id}` must make the EXACT same `main`
/// decision and return the exact same reply as the leader (which holds another tenant's branch
/// overlay for the same trace ID), with zero divergence and zero halted followers.
#[test]
fn test_scoped_trace_purge_matches_leader_on_snapshot_restored_replica() {
    use std::collections::HashSet;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::Span;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("scoped_trace_purge_snapshot_replica");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Wait for shard 0 to adopt APPLY_LEVEL_MAX (level 3) across all 3 voters.
    let level_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|s| s.apply_level >= 3))
        {
            break;
        }
        assert!(
            Instant::now() < level_deadline,
            "shard 0 did not adopt apply level 3 across all replicas"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Provision scoped tenant roles (with API key on `admin_b`) & RLS policies on every replica
    // BEFORE snapshot compaction so the snapshot installed onto f2 carries the exact RBAC/RLS state.
    let key_b = "k-mr-snap-admin-b-01234567";
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    for db in &dbs {
        for (role, key, proj) in [
            ("admin_a", None, "tenant_a"),
            ("admin_b", Some(key_b.to_string()), "tenant_b"),
        ] {
            db.create_role(RoleDef {
                role_name: role.into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: key,
                created_ns: now_ns,
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("p_{role}"),
                table_name: "spans".into(),
                role_name: role.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: now_ns,
            })
            .unwrap();
        }
    }
    let wait_all = |target: u64| {
        let dl = Instant::now() + Duration::from_secs(8);
        for (i, n) in nodes.iter().enumerate() {
            while n.shard_status(0).unwrap().last_applied < target {
                assert!(Instant::now() < dl, "replica {i} lagged behind index {target}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };

    // Partition follower f2, write B's own main traces + A's foreign main trace, compact snapshot
    // on leader, then unpartition f2 so f2 restores from the snapshot (NO branches on f2!).
    nodes[f2_idx].set_partitioned(true);

    let tid_b_http = TraceId::new_random();
    let tid_b_sql = TraceId::new_random();
    let tid_a_foreign = TraceId::new_random();
    let mk_span = |tid: TraceId, proj: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(proj.into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            user_id: "u_snap".into(),
            attributes: attrs,
            ..Span::default()
        }
    };
    let seed = router
        .propose_span_batch_quorum(
            0,
            vec![
                mk_span(tid_b_http, "tenant_b", "b_main_http"),
                mk_span(tid_b_sql, "tenant_b", "b_main_sql"),
                mk_span(tid_a_foreign, "tenant_a", "a_main_foreign"),
            ],
            Duration::from_secs(5),
        )
        .expect("seed main spans");
    let seed_dl = Instant::now() + Duration::from_secs(5);
    while nodes[leader_idx].shard_status(0).unwrap().last_applied < seed.index
        || nodes[f1_idx].shard_status(0).unwrap().last_applied < seed.index
    {
        assert!(Instant::now() < seed_dl, "leader/f1 did not apply seed");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Create Tenant A's branch overlay on leader (and f1) for ALL THREE trace IDs, plus Tenant B's
    // own branch overlay for `tid_a_foreign` on leader. Snapshot-restored f2 will NOT have them!
    for &idx in &[leader_idx, f1_idx] {
        dbs[idx]
            .query_as_role("CREATE BRANCH alt", Some("admin_a"))
            .unwrap();
        for tid in [tid_b_http, tid_b_sql, tid_a_foreign] {
            dbs[idx]
                .query_as_role(
                    &format!(
                        "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'a_br_snap', 'tenant_a')",
                        tid.to_hex(),
                        SpanId::new_random().to_hex(),
                    ),
                    Some("admin_a"),
                )
                .unwrap();
        }
        dbs[idx]
            .query_as_role("CREATE BRANCH alt", Some("admin_b"))
            .unwrap();
        dbs[idx]
            .query_as_role(
                &format!(
                    "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'b_br_foreign', 'tenant_b')",
                    tid_a_foreign.to_hex(),
                    SpanId::new_random().to_hex(),
                ),
                Some("admin_b"),
            )
            .unwrap();
    }

    let snap_idx = nodes[leader_idx]
        .force_compact_snapshot(0)
        .expect("compact leader snapshot");
    assert!(snap_idx >= seed.index);

    // Unpartition f2 so f2 restores from the snapshot (snapshot does NOT carry branches).
    nodes[f2_idx].set_partitioned(false);
    let snap_dl = Instant::now() + Duration::from_secs(10);
    loop {
        let st = nodes[f2_idx].shard_status(0).unwrap();
        if st.last_applied >= seed.index && st.snapshot_index >= snap_idx {
            break;
        }
        assert!(Instant::now() < snap_dl, "f2 did not restore snapshot: {st:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !dbs[f2_idx].branches.has_any_overlays(),
        "snapshot-restored replica f2 has no branch overlays before purge"
    );

    // 1. Tenant B runs HTTP DELETE /api/v1/traces/{tid_b_http} (main all B's, A has branch on leader).
    let auth_headers = || BTreeMap::from([("authorization".into(), format!("Bearer {key_b}"))]);
    let http_del = router
        .propose_local_http_write_quorum(
            0,
            "DELETE".into(),
            format!("/api/v1/traces/{}", tid_b_http.to_hex()),
            String::new(),
            b"",
            auth_headers(),
            Some(key_b.into()),
            Duration::from_secs(5),
        )
        .expect("propose Tenant B HTTP DELETE on own main trace");

    // 2. Tenant B runs SQL PURGE TRACE `{tid_b_sql}` (main all B's, A has branch on leader).
    let sql_body = format!(
        r#"{{"query":"PURGE TRACE '{}'"}}"#,
        tid_b_sql.to_hex()
    );
    let mut sql_headers = auth_headers();
    sql_headers.insert("content-type".into(), "application/json".into());
    let sql_del = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            sql_body.as_bytes(),
            sql_headers,
            Some(key_b.into()),
            Duration::from_secs(5),
        )
        .expect("propose Tenant B SQL PURGE TRACE on own main trace");

    // 3. Tenant B runs HTTP DELETE on `tid_a_foreign` (main has A's foreign row, B has branch row
    //    on leader -> leader proposes; BOTH leader and snapshot-restored f2 keep main intact and
    //    return deterministic 403 without halting; leader erases B's branch row while keeping A's).
    let foreign_del = router
        .propose_local_http_write_quorum(
            0,
            "DELETE".into(),
            format!("/api/v1/traces/{}", tid_a_foreign.to_hex()),
            String::new(),
            b"",
            auth_headers(),
            Some(key_b.into()),
            Duration::from_secs(5),
        )
        .expect("propose Tenant B HTTP DELETE when B has branch row on foreign main trace");

    assert_eq!(
        http_del.http_status,
        Some(200),
        "leader HTTP DELETE on own main trace must return 200"
    );
    assert_eq!(
        sql_del.http_status,
        Some(200),
        "leader SQL PURGE TRACE on own main trace must return 200"
    );
    assert_eq!(
        foreign_del.http_status,
        Some(403),
        "leader HTTP DELETE on foreign main trace must return 403"
    );

    let final_idx = http_del.index.max(sql_del.index).max(foreign_del.index);
    wait_all(final_idx);

    // Compare recorded HTTP replies across leader, f1, and snapshot-restored f2 for all 3 entries
    // (stripping only the non-deterministic wall-clock `elapsed_ms` field from SQL JSON bodies).
    let normalize_reply = |rep: (u16, Vec<u8>)| -> (u16, String) {
        let mut val = trajectdb::codec::json::parse(std::str::from_utf8(&rep.1).unwrap()).unwrap();
        if let JsonValue::Object(ref mut obj) = val {
            obj.remove("elapsed_ms");
        }
        (rep.0, val.to_canonical_string())
    };
    for (label, idx, expected_status) in [
        ("http_del", http_del.index, 200u16),
        ("sql_del", sql_del.index, 200u16),
        ("foreign_del", foreign_del.index, 403u16),
    ] {
        let leader_reply = normalize_reply(
            nodes[leader_idx]
                .shard_group(0)
                .unwrap()
                .applied_http_response(idx)
                .unwrap_or_else(|| panic!("leader missing applied_http_response for {label} idx={idx}")),
        );
        assert_eq!(
            leader_reply.0, expected_status,
            "leader {label} status mismatch"
        );
        for (i, n) in nodes.iter().enumerate() {
            let g = n.shard_group(0).unwrap();
            assert!(
                g.apply_results_mismatch_peers().is_empty(),
                "replica {i} reported apply_results mismatch: {:?}",
                g.apply_results_mismatch_peers()
            );
            let rep = normalize_reply(
                g.applied_http_response(idx)
                    .unwrap_or_else(|| panic!("replica {i} missing applied_http_response for {label} idx={idx}")),
            );
            assert_eq!(
                rep, leader_reply,
                "replica {i} reply diverged from leader for {label} (idx={idx})",
            );
        }
    }

    // Every replica (including snapshot-restored f2!) must have IDENTICAL `main` state and ZERO halts.
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            nodes[i]
                .shard_group(0)
                .and_then(|g| g.apply_halted_index())
                .is_none(),
            "replica {i} halted unexpectedly"
        );
        assert!(
            db.get_trace_spans(&tid_b_http).unwrap().is_empty(),
            "replica {i}: tid_b_http main span must be erased"
        );
        assert!(
            db.get_trace_spans(&tid_b_sql).unwrap().is_empty(),
            "replica {i}: tid_b_sql main span must be erased"
        );
        assert_eq!(
            db.get_trace_spans(&tid_a_foreign).unwrap().len(),
            1,
            "replica {i}: foreign main span must remain intact"
        );
    }
    // Leader & f1: Tenant A's branch overlay rows for ALL 3 traces must remain intact; B's branch
    // overlay row for `tid_a_foreign` must be erased!
    for &idx in &[leader_idx, f1_idx] {
        let a_meta = dbs[idx]
            .branches
            .get_branch("alt", "project_id=tenant_a")
            .unwrap();
        assert_eq!(
            a_meta.overlay_spans.len(),
            3,
            "replica {idx}: all 3 of Tenant A's branch overlay rows must remain intact"
        );
        let a_rows = dbs[idx]
            .query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("admin_a"))
            .unwrap()
            .rows;
        assert_eq!(
            a_rows.len(),
            4,
            "replica {idx}: Tenant A CoW branch view must see 1 main + 3 overlay spans"
        );
        let b_meta = dbs[idx]
            .branches
            .get_branch("alt", "project_id=tenant_b")
            .unwrap();
        assert!(
            b_meta.overlay_spans.is_empty(),
            "replica {idx}: Tenant B's branch overlay row on foreign main trace must be erased"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_three_node_shard_from_dirs(
    dir: &std::path::Path,
    key_rings: Option<&[KeyRing]>,
    with_admin_role: bool,
) -> (
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let peers = peer_map_for(&nodes, node.node_id());
        let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        if let Some(krs) = key_rings {
            db_cfg.key_ring = Some(krs[idx].clone());
        }
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        if with_admin_role {
            let _ = db.create_role(RoleDef {
                role_name: "admin_super".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some("key_admin_super".into()),
                created_ns: now_unix_nanos(),
            });
        }
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let tracker = Arc::new(ShardLeaderTracker::new());
    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id: 0,
            http_addr: String::new(),
            raft_addr: n.addr().to_string(),
        })
        .collect();
    tracker.register_shard(0, endpoints);
    let transport = Arc::new(MultiRaftTransport::new(None, "localhost"));
    let router = ShardLeaderRouter::new(tracker, transport);
    let _ = router.discover_leader(0);

    let settle_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let leader_commit = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = leader_commit
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == APPLY_LEVEL_MAX && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "timed out waiting for shard 0 replicas to settle"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (nodes, dbs, router)
}

fn propose_span_and_verify_all_three(
    nodes: &[Arc<MultiRaftClusterNode>],
    dbs: &[Arc<TrajectDb>],
    router: &ShardLeaderRouter,
    trace_hex: &str,
    span_hex: &str,
    name: &str,
) {
    let receipt = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(trace_hex).unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex(span_hex).unwrap(),
                user_id: "default".into(),
                name: name.into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("propose span batch");
    wait_all_replicas_applied(nodes, receipt.index, Duration::from_secs(5));
    let sql = format!("SELECT count() FROM spans WHERE name = '{name}'");
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "replica {i} must not be halted after span '{name}'"
        );
        assert_eq!(
            query_count_where(db, &sql),
            1,
            "replica {i} must hold span '{name}'"
        );
    }
}

#[test]
fn test_multiraft_refused_bad_input_phrases_do_not_halt_and_survive_restart() {
    let dir = make_temp_dir("refused_bad_input_phrases");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let phrases = [
        ("read-only replica", "read-only%20replica"),
        ("key ring is locked", "key%20ring%20is%20locked"),
        ("keyring is locked", "keyring%20is%20locked"),
    ];

    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };

    for (phrase, encoded) in phrases {
        // 1. POST /api/v1/branches/merge
        let before_merge = max_commit_index(&nodes);
        let merge_body = format!(r#"{{"source":"{phrase}","target":"main","tenant_id":"default"}}"#);
        let merge_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/branches/merge".into(),
                String::new(),
                merge_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("branches/merge with {phrase:?} must return 400, got {e:?}"));
        assert_eq!(
            merge_receipt.http_status,
            Some(400),
            "branches/merge with {phrase:?} must return HTTP 400"
        );
        assert!(
            merge_receipt.index > before_merge && max_commit_index(&nodes) > before_merge,
            "branches/merge with {phrase:?} must advance commit_index past {before_merge}"
        );

        // 2. DELETE /v1/namespaces/<encoded> (admin key)
        let before_ns = max_commit_index(&nodes);
        let ns_receipt = router
            .propose_local_http_write_quorum(
                0,
                "DELETE".into(),
                format!("/v1/namespaces/{encoded}"),
                String::new(),
                &[],
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("DELETE /v1/namespaces/{encoded} must return 400, got {e:?}")
            });
        assert_eq!(
            ns_receipt.http_status,
            Some(400),
            "DELETE /v1/namespaces/{encoded} must return HTTP 400"
        );
        assert!(
            ns_receipt.index > before_ns && max_commit_index(&nodes) > before_ns,
            "DELETE /v1/namespaces/{encoded} must advance commit_index past {before_ns}"
        );

        // 3. ALTER TABLE scores DELETE WHERE name = '<phrase>'
        let before_alter = max_commit_index(&nodes);
        let alter_sql = format!("ALTER TABLE scores DELETE WHERE name = '{phrase}'");
        let alter_body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(alter_sql).to_canonical_string()
        );
        let alter_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                alter_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("ALTER TABLE scores DELETE with {phrase:?} must return 400, got {e:?}")
            });
        assert_eq!(
            alter_receipt.http_status,
            Some(400),
            "ALTER TABLE scores DELETE with {phrase:?} must return HTTP 400"
        );
        assert!(
            alter_receipt.index > before_alter && max_commit_index(&nodes) > before_alter,
            "ALTER TABLE scores DELETE with {phrase:?} must advance commit_index past {before_alter}"
        );
    }

    let leader_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, leader_commit, Duration::from_secs(5));
    for (i, n) in nodes.iter().enumerate() {
        assert!(
            !dbs[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt on refused bad-input phrases"
        );
    }

    // Next span reaches all 3 replicas.
    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000901",
        "0000000000000901",
        "span_before_restart",
    );

    // Restart all 3 servers from the same data and raft directories.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) = spawn_three_node_shard_from_dirs(&dir, None, false);
    for (i, n) in nodes2.iter().enumerate() {
        assert!(
            !dbs2[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt after restart"
        );
        assert_eq!(
            query_count_where(
                &dbs2[i],
                "SELECT count() FROM spans WHERE name = 'span_before_restart'",
            ),
            1,
            "replica {i} must retain pre-restart span"
        );
    }

    propose_span_and_verify_all_three(
        &nodes2,
        &dbs2,
        &router2,
        "00000000000000000000000000000902",
        "0000000000000902",
        "span_after_restart",
    );

    for n in &nodes2 {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_missing_name_phrases_leader_continues_and_repairs_followers() {
    let dir = make_temp_dir("missing_name_phrases_repair");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let statements = [
        "USE 'read-only replica'",
        "USE 'key ring is locked'",
        "CHECK TABLE 'read-only replica'",
        "CHECK TABLE 'keyring is locked'",
        "PROVE TRACE 'read-only replica'",
        "PROVE TRACE 'key ring is locked'",
        "SYSTEM RELOAD DICTIONARY 'read-only replica'",
        "SYSTEM RELOAD DICTIONARY 'key ring is locked'",
        "REFRESH MATERIALIZED VIEW 'read-only replica'",
        "REFRESH MATERIALIZED VIEW 'keyring is locked'",
    ];

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();

    for (stmt_i, sql) in statements.iter().enumerate() {
        let before_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String((*sql).to_string()).to_canonical_string()
        );
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("missing-name statement `{sql}` must return recorded HTTP 400, got {e:?}")
            });
        assert_eq!(
            receipt.http_status,
            Some(400),
            "missing-name statement `{sql}` must return HTTP 400"
        );
        assert!(
            receipt.index > before_commit
                && nodes[leader_idx].shard_status(0).unwrap().commit_index > before_commit,
            "missing-name statement `{sql}` must advance commit_index past {before_commit}"
        );

        // After the first missing-name entry, verify both followers report a stop while the
        // leader keeps going.
        if stmt_i == 0 {
            let halt_deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let both_stopped = followers.iter().all(|&fi| {
                    dbs[fi].is_multi_raft_apply_halted()
                        && nodes[fi]
                            .shard_group(0)
                            .and_then(|g| g.apply_halted_index())
                            .is_some()
                });
                if both_stopped {
                    break;
                }
                assert!(
                    Instant::now() < halt_deadline,
                    "both followers must report a stop on missing-name entry: {:?}",
                    followers
                        .iter()
                        .map(|&fi| (
                            fi,
                            dbs[fi].is_multi_raft_apply_halted(),
                            nodes[fi].shard_group(0).and_then(|g| g.apply_halted_index()),
                            nodes[fi].shard_status(0),
                        ))
                        .collect::<Vec<_>>()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !dbs[leader_idx].is_multi_raft_apply_halted()
                    && nodes[leader_idx]
                        .shard_group(0)
                        .and_then(|g| g.apply_halted_index())
                        .is_none(),
                "leader must stay unhalted while followers halt on missing-name entry"
            );
        }
    }

    // Leader must stay unhalted and continue accepting writes.
    assert!(
        !dbs[leader_idx].is_multi_raft_apply_halted()
            && nodes[leader_idx]
                .shard_group(0)
                .and_then(|g| g.apply_halted_index())
                .is_none(),
        "leader must keep going after missing-name statements"
    );

    // Wait for automatic snapshot repair of any halted followers, then verify the next span
    // reaches all 3 servers.
    let leader_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    let repair_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let all_ready = nodes.iter().enumerate().all(|(i, n)| {
            !dbs[i].is_multi_raft_apply_halted()
                && n.shard_status(0)
                    .is_ok_and(|st| st.last_applied >= leader_commit)
        });
        if all_ready {
            break;
        }
        assert!(
            Instant::now() < repair_deadline,
            "replicas did not finish repair after missing-name entries: {:?}",
            nodes
                .iter()
                .enumerate()
                .map(|(i, n)| (i, dbs[i].is_multi_raft_apply_halted(), n.shard_status(0)))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000903",
        "0000000000000903",
        "span_after_missing_name_repair",
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_blocked_replica_states_halt_apply_while_peers_continue() {
    let dir = make_temp_dir("blocked_replica_states");
    let master_key = derive_key_from_secret("blocked-replica-states-tde-secret");
    let key_rings: Vec<KeyRing> = (0..3).map(|_| KeyRing::new(1, master_key)).collect();
    let (mut nodes, mut dbs, router) =
        spawn_three_node_shard_from_dirs(&dir, Some(&key_rings), true);

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Create a TDE custom table and insert 1 encrypted seed row on all 3 servers.
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_blk (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose ddl")
        .expect("leader ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit ddl");
    let (seed_idx, seed_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(1), None),
            None,
        )
        .expect("propose seed")
        .expect("leader seed");
    leader_group
        .wait_for_commit(seed_idx, seed_term, 1, Duration::from_secs(5))
        .expect("commit seed");
    wait_all_replicas_applied(&nodes, seed_idx, Duration::from_secs(5));

    // 1. Locked master KeyRing on f2: f2 halts while leader + f1 apply typed insert_custom_rows.
    key_rings[f2_idx].lock_and_zeroize().expect("lock f2");
    let (ins1_idx, ins1_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(5), None),
            None,
        )
        .expect("propose ins1")
        .expect("leader ins1");
    leader_group
        .wait_for_commit(ins1_idx, ins1_term, 5, Duration::from_secs(5))
        .expect("commit ins1");
    let wait_halt = |db: &TrajectDb, node: &MultiRaftClusterNode, target_idx: u64, label: &str| {
        let dl = Instant::now() + Duration::from_secs(3);
        while !db.is_multi_raft_apply_halted() {
            assert!(Instant::now() < dl, "{label}: follower did not halt");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            node.shard_status(0).unwrap().last_applied < target_idx,
            "{label}: halted follower must not advance past target_idx={target_idx}"
        );
    };
    wait_halt(&dbs[f2_idx], &nodes[f2_idx], ins1_idx, "locked keyring");
    assert_eq!(query_count(&dbs[leader_idx], "t_blk"), 6);
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins1_idx {
        assert!(Instant::now() < dl, "f1 did not apply ins1");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "t_blk"), 6);

    key_rings[f2_idx]
        .restore_master_key(1, master_key)
        .expect("unlock f2");
    wait_all_replicas_applied(&nodes, ins1_idx, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted());
    assert_eq!(query_count(&dbs[f2_idx], "t_blk"), 6);

    // 2. custom_tables().set_key_ring(None) on f2 while DB master KeyRing stays unlocked.
    dbs[f2_idx].custom_tables().set_key_ring(None);
    let (ins2_idx, ins2_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(5), None),
            None,
        )
        .expect("propose ins2")
        .expect("leader ins2");
    leader_group
        .wait_for_commit(ins2_idx, ins2_term, 5, Duration::from_secs(5))
        .expect("commit ins2");
    wait_halt(
        &dbs[f2_idx],
        &nodes[f2_idx],
        ins2_idx,
        "custom_tables set_key_ring(None)",
    );
    assert_eq!(query_count(&dbs[leader_idx], "t_blk"), 11);
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins2_idx {
        assert!(Instant::now() < dl, "f1 did not apply ins2");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "t_blk"), 11);

    dbs[f2_idx]
        .custom_tables()
        .set_key_ring(Some(key_rings[f2_idx].clone()));
    wait_all_replicas_applied(&nodes, ins2_idx, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted());
    assert_eq!(query_count(&dbs[f2_idx], "t_blk"), 11);

    // 3. Branch write when f2's branch store lost its key ring while DB master KeyRing stays unlocked.
    let branch_kr = KeyRing::new(1, master_key);
    dbs[f2_idx]
        .branches
        .set_key_ring(Some(branch_kr.clone()))
        .expect("install separate branch keyring on f2");
    branch_kr.lock_and_zeroize().expect("lock f2 branch keyring");

    let admin_headers = BTreeMap::from([
        ("x-api-key".into(), "key_admin_super".into()),
        ("content-type".into(), "application/json".into()),
    ]);
    let br_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            br#"{"name":"feat-branch-locked","tenant_id":"default"}"#,
            admin_headers,
            None,
            Duration::from_secs(5),
        )
        .expect("propose create branch");
    assert_eq!(br_receipt.http_status, Some(201), "leader must create branch");
    let br_idx = br_receipt.index;
    wait_halt(&dbs[f2_idx], &nodes[f2_idx], br_idx, "branch store lost ring");
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < br_idx {
        assert!(Instant::now() < dl, "f1 did not apply branch write");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(dbs[leader_idx].branches.get_branch("feat-branch-locked", "default").is_ok());
    assert!(dbs[f1_idx].branches.get_branch("feat-branch-locked", "default").is_ok());
    assert!(dbs[f2_idx].branches.get_branch("feat-branch-locked", "default").is_err());

    branch_kr
        .restore_master_key(1, master_key)
        .expect("unlock f2 branch keyring");
    wait_all_replicas_applied(&nodes, br_idx, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted());
    assert!(dbs[f2_idx].branches.get_branch("feat-branch-locked", "default").is_ok());

    // 4. Follower reopened read_only: f2 halts while leader + f1 apply typed insert_custom_rows.
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_addr = nodes[f2_idx].addr().to_string();
    let f2_peers = peer_map_for(&nodes, f2_node_id);
    nodes[f2_idx].stop();
    let dummy_db = Arc::clone(&dbs[leader_idx]);
    let old_f2_db = std::mem::replace(&mut dbs[f2_idx], dummy_db);
    drop(old_f2_db);
    let mut ro_cfg = DbConfig::new(dir.join(format!("db_n{f2_node_id}_s0")))
        .with_read_only(true);
    ro_cfg.key_ring = Some(key_rings[f2_idx].clone());
    let f2_ro_db = Arc::new(TrajectDb::open(ro_cfg).expect("reopen f2 read_only"));
    dbs[f2_idx] = Arc::clone(&f2_ro_db);

    let mut f2_cfg = MultiRaftNodeConfig::new(
        f2_node_id,
        &f2_addr,
        dir.join(format!("node_{f2_node_id}")),
    );
    f2_cfg.heartbeat_ms = 35;
    f2_cfg.election_timeout_ms = 260;
    let f2_ro_node = MultiRaftClusterNode::spawn(f2_cfg).expect("respawn f2 on same addr");
    f2_ro_node
        .add_shard(0, f2_peers, f2_ro_db, None)
        .expect("re-add shard 0 on read_only f2");
    nodes[f2_idx] = f2_ro_node;

    let (ins3_idx, ins3_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(5), None),
            None,
        )
        .expect("propose ins3")
        .expect("leader ins3");
    leader_group
        .wait_for_commit(ins3_idx, ins3_term, 5, Duration::from_secs(5))
        .expect("commit ins3");
    wait_halt(&dbs[f2_idx], &nodes[f2_idx], ins3_idx, "read_only follower");
    assert_eq!(query_count(&dbs[leader_idx], "t_blk"), 16);
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins3_idx {
        assert!(Instant::now() < dl, "f1 did not apply ins3");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "t_blk"), 16);

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
#[test]
fn test_multiraft_untagged_400_embedded_fault_phrases_do_not_halt_and_survive_restart() {
    let dir = make_temp_dir("untagged_400_embedded_phrases");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };

    // Create namespace `acme` so `POST /v1/namespaces/acme/tables` reaches table-name validation.
    let ns_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/v1/namespaces".into(),
            String::new(),
            br#"{"namespace":["acme"]}"#,
            admin_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("create acme namespace");
    assert_eq!(ns_receipt.http_status, Some(200), "expected HTTP 200 creating namespace acme");
    wait_all_replicas_applied(&nodes, ns_receipt.index, Duration::from_secs(5));

    let phrases = [
        "storage error: x",
        "unavailable: x",
        "i/o error: x",
        "data corruption: x",
        "lock poisoned: x",
        "timeout exceeded: x",
        "resource exhausted: x",
        "not found: x",
    ];

    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };

    for phrase in phrases {
        // 1. POST /v1/namespaces/acme/tables
        let before_tbl = max_commit_index(&nodes);
        let tbl_body = format!(
            r#"{{"name":{}}}"#,
            JsonValue::String(phrase.into()).to_canonical_string()
        );
        let tbl_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/v1/namespaces/acme/tables".into(),
                String::new(),
                tbl_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("tables create with {phrase:?} must return 400, got {e:?}"));
        assert_eq!(tbl_receipt.http_status, Some(400), "tables create with {phrase:?}");
        assert!(
            tbl_receipt.index > before_tbl && max_commit_index(&nodes) > before_tbl,
            "tables create with {phrase:?} must advance commit_index past {before_tbl}"
        );

        // 2. POST /api/v1/branches/merge
        let before_merge = max_commit_index(&nodes);
        let merge_body = format!(
            r#"{{"source":{},"target":"main","tenant_id":"default"}}"#,
            JsonValue::String(phrase.into()).to_canonical_string()
        );
        let merge_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/branches/merge".into(),
                String::new(),
                merge_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("branches/merge with {phrase:?} must return 400, got {e:?}"));
        assert_eq!(merge_receipt.http_status, Some(400), "branches/merge with {phrase:?}");
        assert!(
            merge_receipt.index > before_merge && max_commit_index(&nodes) > before_merge,
            "branches/merge with {phrase:?} must advance commit_index past {before_merge}"
        );
    }

    let leader_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, leader_commit, Duration::from_secs(5));
    for (i, n) in nodes.iter().enumerate() {
        assert!(
            !dbs[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt on refused embedded fault phrases"
        );
    }

    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000911",
        "0000000000000911",
        "span_untagged_400_before_restart",
    );

    // Restart all 3 servers and verify none halt and another span reaches all three.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) = spawn_three_node_shard_from_dirs(&dir, None, false);
    for (i, n) in nodes2.iter().enumerate() {
        assert!(
            !dbs2[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt after restart"
        );
        assert_eq!(
            query_count_where(
                &dbs2[i],
                "SELECT count() FROM spans WHERE name = 'span_untagged_400_before_restart'",
            ),
            1,
            "replica {i} must retain pre-restart span"
        );
    }

    propose_span_and_verify_all_three(
        &nodes2,
        &dbs2,
        &router2,
        "00000000000000000000000000000912",
        "0000000000000912",
        "span_untagged_400_after_restart",
    );

    for n in &nodes2 {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_iceberg_schedule_export_io_fault_halts_only_broken_follower_and_repairs() {
    let dir = make_temp_dir("iceberg_schedule_export_io_fault");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];
    let f2_node_id = nodes[f2_idx].node_id();

    // Place a regular file at `<data_dir>/exports` on follower f2 so local export directory
    // validation returns an untagged HTTP 400 starting with `I/O error: `.
    let f2_exports_path = dir.join(format!("db_n{f2_node_id}_s0")).join("exports");
    let _ = std::fs::remove_dir_all(&f2_exports_path);
    std::fs::write(&f2_exports_path, b"not-a-directory").expect("write blocking exports file");

    let admin_headers = BTreeMap::from([
        ("x-api-key".into(), "key_admin_super".into()),
        ("content-type".into(), "application/json".into()),
    ]);
    let sched_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/iceberg/schedules".into(),
            String::new(),
            br#"{"schedule_id":"s1","target":"s1"}"#,
            admin_headers,
            None,
            Duration::from_secs(5),
        )
        .expect("propose iceberg schedule");
    assert!(
        matches!(sched_receipt.http_status, Some(200 | 201)),
        "expected leader to accept iceberg schedule, got HTTP {:?}",
        sched_receipt.http_status
    );
    let sched_idx = sched_receipt.index;

    // Wait for healthy follower f1 to apply, and verify leader + f1 list schedule `s1`.
    let f1_dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < sched_idx {
        assert!(Instant::now() < f1_dl, "healthy follower f1 did not apply schedule");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!dbs[leader_idx].is_multi_raft_apply_halted());
    assert!(!dbs[f1_idx].is_multi_raft_apply_halted());
    assert!(
        dbs[leader_idx]
            .list_iceberg_refresh_schedules()
            .iter()
            .any(|s| s.schedule_id == "s1"),
        "leader must list schedule s1"
    );
    assert!(
        dbs[f1_idx]
            .list_iceberg_refresh_schedules()
            .iter()
            .any(|s| s.schedule_id == "s1"),
        "healthy follower f1 must list schedule s1"
    );

    // For the first second, only f2 stays halted below sched_idx with an empty schedule list.
    let halt_dl = Instant::now() + Duration::from_secs(2);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(Instant::now() < halt_dl, "f2 did not halt on export I/O error");
        std::thread::sleep(Duration::from_millis(20));
    }
    let observe_until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < observe_until {
        assert!(
            nodes[f2_idx].shard_status(0).unwrap().last_applied < sched_idx,
            "f2 must stay below sched_idx={sched_idx} during the first second"
        );
        assert!(
            dbs[f2_idx].list_iceberg_refresh_schedules().is_empty(),
            "f2 schedule list must stay empty while halted"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // After the leader's 3-second grace period, automatic snapshot repair brings f2 up to date.
    let repair_dl = Instant::now() + Duration::from_secs(15);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < sched_idx
        || dbs[f2_idx].is_multi_raft_apply_halted()
    {
        assert!(
            Instant::now() < repair_dl,
            "leader did not repair halted follower f2 (status={:?}, halted={})",
            nodes[f2_idx].shard_status(0),
            dbs[f2_idx].is_multi_raft_apply_halted()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000913",
        "0000000000000913",
        "span_after_export_io_repair",
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_row_policy_refusals_record_across_replicas_and_survive_restart() {
    let dir = make_temp_dir("row_policy_refusals");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let acme_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "k1".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let acme_ch_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "k1".into()),
            ("content-type".into(), "text/plain".into()),
        ])
    };
    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };
    let assert_all_replicas_healthy = |nodes: &[Arc<MultiRaftClusterNode>], dbs: &[Arc<TrajectDb>], label: &str| {
        let target = max_commit_index(nodes);
        wait_all_replicas_applied(nodes, target, Duration::from_secs(6));
        let expected_err_count = nodes[0].shard_status(0).unwrap().apply_error_count;
        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).unwrap();
            assert_eq!(
                st.apply_error_count, expected_err_count,
                "{label}: replica {i} apply_error_count must match peers (status={st:?})"
            );
            assert!(
                st.last_apply_error.is_none(),
                "{label}: replica {i} last_apply_error must stay None (status={st:?})"
            );
            assert!(
                !dbs[i].is_multi_raft_apply_halted()
                    && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
                "{label}: replica {i} must not stop apply"
            );
            assert_eq!(
                st.snapshot_index, 0,
                "{label}: replica {i} must not install a snapshot (status={st:?})"
            );
            assert!(
                st.apply_results_mismatch_peers.is_empty(),
                "{label}: replica {i} must not report apply result mismatch (status={st:?})"
            );
        }
    };

    // Setup: admin creates role acme; acme creates MergeTree `orders` and relational `rel`;
    // admin attaches row-level policies on `orders`, `rel`, and `scores`.
    router
        .propose_ddl_quorum(
            0,
            "CREATE ROLE acme WRITE API_KEY 'k1'".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("CREATE ROLE acme");
    router
        .propose_ddl_quorum(
            0,
            "GRANT ALL ON * TO acme".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("GRANT ALL ON * TO acme");

    for sql in [
        "CREATE TABLE orders (id Int64, project_id String, note String) ENGINE = MergeTree ORDER BY id",
        "INSERT INTO orders VALUES (1, 'a', 'x')",
        "CREATE TABLE rel (id Int64, project_id String, note String)",
        "INSERT INTO rel VALUES (1, 'a', 'x')",
    ] {
        router
            .propose_ddl_quorum(0, sql.into(), Some("acme".into()), Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("setup SQL `{sql}` failed: {e:?}"));
    }

    for sql in [
        "CREATE POLICY p_orders ON orders FOR acme USING (project_id = 'a')",
        "CREATE POLICY p_rel ON rel FOR acme USING (project_id = 'a')",
        "CREATE POLICY p_scores ON scores FOR acme USING (name = 'a')",
    ] {
        router
            .propose_ddl_quorum(0, sql.into(), None, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("policy SQL `{sql}` failed: {e:?}"));
    }
    assert_all_replicas_healthy(&nodes, &dbs, "after_setup");

    let refused_sqls = [
        ("case1_update_orders", "UPDATE orders SET project_id = 'b' WHERE id = 1"),
        (
            "case2_insert_orders_concat",
            "INSERT INTO orders (id, note) VALUES (2, concat('a', 'b'))",
        ),
        (
            "case3_alter_rel_update",
            "ALTER TABLE rel UPDATE project_id = 'b' WHERE id = 1",
        ),
        (
            "case1_explain_analyze_update_orders",
            "EXPLAIN ANALYZE UPDATE orders SET project_id = 'b' WHERE id = 1",
        ),
        (
            "scores_explain_analyze_insert",
            "EXPLAIN ANALYZE INSERT INTO scores (trace_id, name, value) VALUES ('0102030405060708090a0b0c0d0e0f10', 'b', 0.5)",
        ),
    ];

    for (label, sql) in refused_sqls {
        // 1. ExecuteDdl path
        let before_ddl = max_commit_index(&nodes);
        let ddl_err = router
            .propose_ddl_quorum(0, sql.into(), Some("acme".into()), Duration::from_secs(5))
            .expect_err(&format!("{label} ExecuteDdl must be refused"));
        assert!(
            matches!(ddl_err, DbError::PermissionDenied(_)),
            "{label} ExecuteDdl expected PermissionDenied, got {ddl_err:?}"
        );
        assert!(
            max_commit_index(&nodes) > before_ddl,
            "{label} ExecuteDdl must commit refusal entry past {before_ddl}"
        );
        assert_all_replicas_healthy(&nodes, &dbs, &format!("{label}_ddl"));

        // 2. POST /api/v1/query path
        let before_http = max_commit_index(&nodes);
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                body.as_bytes(),
                acme_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("{label} POST /api/v1/query failed unexpectedly: {e:?}"));
        assert_eq!(
            receipt.http_status,
            Some(403),
            "{label} POST /api/v1/query must return HTTP 403"
        );
        assert!(
            receipt.index > before_http && max_commit_index(&nodes) > before_http,
            "{label} POST /api/v1/query must commit refusal entry past {before_http}"
        );
        assert_all_replicas_healthy(&nodes, &dbs, &format!("{label}_http"));
    }

    // Also verify ClickHouse HTTP POST / refuses and records identically across all three servers.
    let before_ch = max_commit_index(&nodes);
    let ch_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            String::new(),
            b"UPDATE orders SET project_id = 'b' WHERE id = 1",
            acme_ch_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("case1 POST / must return 403");
    assert_eq!(ch_receipt.http_status, Some(403));
    assert!(ch_receipt.index > before_ch && max_commit_index(&nodes) > before_ch);
    assert_all_replicas_healthy(&nodes, &dbs, "case1_ch_http");

    // Verify row 1 keeps `a` in both `orders` and `rel`, and no refused rows were written.
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 1 AND project_id = 'a'"),
            1,
            "replica {i}: orders row 1 must keep project_id = a"
        );
        assert_eq!(query_count(db, "orders"), 1, "replica {i}: orders row count");
        assert_eq!(
            query_count_where(db, "SELECT count() FROM rel WHERE id = 1 AND project_id = 'a'"),
            1,
            "replica {i}: rel row 1 must keep project_id = a"
        );
        assert_eq!(query_count(db, "rel"), 1, "replica {i}: rel row count");
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'b'"),
            0,
            "replica {i}: refused score row must not exist"
        );
    }

    // Subsequent allowed inserts reach all three replicas before restart.
    router
        .propose_ddl_quorum(
            0,
            "INSERT INTO orders VALUES (3, 'a', 'ok_before_restart')".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed orders insert before restart");
    router
        .propose_ddl_quorum(
            0,
            "INSERT INTO scores (trace_id, name, value) VALUES ('0102030405060708090a0b0c0d0e0f10', 'a', 0.5)".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed scores insert before restart");
    assert_all_replicas_healthy(&nodes, &dbs, "before_restart_inserts");
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 3 AND note = 'ok_before_restart'"),
            1,
            "replica {i}: pre-restart orders insert must reach all replicas"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'a'"),
            1,
            "replica {i}: pre-restart scores insert must reach all replicas"
        );
    }

    // Stop and restart all three servers from the same data directories.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) = spawn_three_node_shard_from_dirs(&dir, None, true);
    assert_all_replicas_healthy(&nodes2, &dbs2, "after_restart");
    for (i, db) in dbs2.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 1 AND project_id = 'a'"),
            1,
            "restarted replica {i}: orders row 1 must keep project_id = a"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 3 AND note = 'ok_before_restart'"),
            1,
            "restarted replica {i}: pre-restart orders insert must survive restart"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM rel WHERE id = 1 AND project_id = 'a'"),
            1,
            "restarted replica {i}: rel row 1 must keep project_id = a"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'a'"),
            1,
            "restarted replica {i}: pre-restart scores insert must survive restart"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'b'"),
            0,
            "restarted replica {i}: refused score row must remain absent"
        );
    }

    // Subsequent allowed inserts reach all three replicas after restart.
    router2
        .propose_ddl_quorum(
            0,
            "INSERT INTO orders VALUES (4, 'a', 'ok_after_restart')".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed orders insert after restart");
    router2
        .propose_ddl_quorum(
            0,
            "INSERT INTO scores (trace_id, name, value) VALUES ('0102030405060708090a0b0c0d0e0f11', 'a', 0.75)".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed scores insert after restart");
    assert_all_replicas_healthy(&nodes2, &dbs2, "after_restart_inserts");
    for (i, db) in dbs2.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 4 AND note = 'ok_after_restart'"),
            1,
            "restarted replica {i}: post-restart orders insert must reach all replicas"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'a'"),
            2,
            "restarted replica {i}: post-restart scores insert must reach all replicas"
        );
    }

    for n in &nodes2 {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
