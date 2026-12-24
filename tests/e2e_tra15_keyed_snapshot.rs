//! TRA-15: a follower is down while the leader deletes a memory and compacts its evaluation
//! store and Raft log. The restarted follower installs a snapshot, then receives a correction
//! stamped earlier than its local installation clock and a stale write.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::memory::MemoryRecord;
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra15_keyed_snapshot_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn open_db(base: &Path, node_id: u64) -> Arc<TrajectDb> {
    let mut cfg = DbConfig::new(base.join(format!("db_{node_id}")));
    cfg.node_id = format!("node-{node_id}-shard-0");
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    Arc::new(TrajectDb::open(cfg).expect("open shard db"))
}

fn node_config(node_id: u64, addr: &str, base: &Path) -> MultiRaftNodeConfig {
    let mut cfg = MultiRaftNodeConfig::new(node_id, addr, base.join(format!("node_{node_id}")));
    cfg.heartbeat_ms = 35;
    cfg.election_timeout_ms = 260;
    cfg.snapshot_threshold = 0;
    cfg
}

fn peer_map_for(nodes: &[Arc<MultiRaftClusterNode>], self_id: u64) -> HashMap<u64, String> {
    nodes
        .iter()
        .filter(|n| n.node_id() != self_id)
        .map(|n| (n.node_id(), n.addr().to_string()))
        .collect()
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for condition: {desc}");
}

fn wait_for_leader(nodes: &[Arc<MultiRaftClusterNode>]) -> usize {
    let mut leader = None;
    wait_until(Duration::from_secs(6), "shard 0 leader commits its no-op", || {
        leader = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        leader.is_some()
    });
    leader.expect("shard 0 leader")
}

fn memory(id: &str, version: u64, content: &str) -> MemoryRecord {
    let raw = format!(
        r#"{{"memory_id":"{id}","user_id":"{id}","valid_from_ns":1,"recorded_ns":{version},"content":"{content}"}}"#
    );
    MemoryRecord::from_json(&trajectdb::codec::json::parse(&raw).expect("memory json"))
        .expect("memory record")
}

/// Memory contents ordered by `memory_id`.
fn contents(db: &TrajectDb) -> Vec<String> {
    let mut rows: Vec<(String, String)> = db
        .query("SELECT memory_id, content FROM memories")
        .expect("query memories")
        .rows
        .iter()
        .map(|row| {
            (
                row[0].as_str().expect("memory_id").to_owned(),
                row[1].as_str().expect("content").to_owned(),
            )
        })
        .collect();
    rows.sort();
    rows.into_iter().map(|(_, content)| content).collect()
}

#[test]
fn tra15_keyed_snapshot_preserves_deletion_and_version() {
    let dir = temp_dir();
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn node"),
        );
    }
    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        node.add_shard(0, peer_map_for(&nodes, node.node_id()), db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }
    let leader_idx = wait_for_leader(&nodes);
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

    // Every replica starts with the same two rows at version 100.
    for db in &dbs {
        db.put_memory(memory("a", 100, "removed")).expect("put a");
        db.put_memory(memory("b", 100, "original")).expect("put b");
        assert_eq!(contents(db), ["removed", "original"]);
    }

    // The follower is down while the leader deletes `a`.
    let lag_idx = (leader_idx + 1) % 3;
    let lag_node_id = nodes[lag_idx].node_id();
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers = peer_map_for(&nodes, lag_node_id);
    nodes[lag_idx].stop();
    drop(dbs.remove(lag_idx));
    let deleted = router
        .propose_delete_by_filter_quorum(0, None, Some("a".into()), None, Duration::from_secs(5))
        .expect("replicated user delete");
    wait_until(
        Duration::from_secs(5),
        "remaining replicas apply the delete",
        || {
            nodes.iter().enumerate().all(|(i, n)| {
                i == lag_idx
                    || n.shard_status(0)
                        .is_ok_and(|st| st.last_applied >= deleted.index)
            }) && dbs.iter().all(|db| contents(db) == ["original"])
        },
    );

    // Compact the evaluation store files, then the Raft log of either possible leader, so the
    // follower can only learn about the delete from a snapshot.
    for db in &dbs {
        db.vacuum().expect("vacuum");
    }
    for (i, node) in nodes.iter().enumerate() {
        if i != lag_idx {
            node.force_compact_snapshot(0).expect("compact snapshot");
        }
    }

    // Restart the follower on its old address with its old data.
    let restart_cfg = node_config(lag_node_id, &lag_addr, &dir);
    let mut spawned = None;
    for _ in 0..20 {
        match MultiRaftClusterNode::spawn(restart_cfg.clone()) {
            Ok(n) => {
                spawned = Some(n);
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    let restarted = spawned.expect("restart lagging follower");
    let restarted_db = open_db(&dir, lag_node_id);
    restarted
        .add_shard(0, lag_peers, restarted_db.clone(), None)
        .expect("re-attach shard 0");
    wait_until(
        Duration::from_secs(15),
        "follower installs the snapshot and drops the deleted memory",
        || {
            restarted
                .shard_status(0)
                .is_ok_and(|st| st.snapshot_index >= deleted.index)
                && contents(&restarted_db) == ["original"]
        },
    );

    // The installed row keeps the leader's version: a correction stamped before the install
    // clock wins on every replica, and an older write loses on every replica.
    dbs.push(restarted_db);
    for (version, content) in [(101, "corrected"), (99, "stale")] {
        for db in &dbs {
            db.put_memory(memory("b", version, content)).expect("put b");
        }
    }
    for db in &dbs {
        assert_eq!(contents(db), ["corrected"]);
    }

    restarted.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != lag_idx {
            n.stop();
        }
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_relational_table_insert_update_raft_replay_and_snapshot_convergence() {
    use trajectdb::codec::json::JsonValue;

    let dir = temp_dir();
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn node"),
        );
    }
    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        node.add_shard(0, peer_map_for(&nodes, node.node_id()), db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }
    let leader_idx = wait_for_leader(&nodes);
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

    let run_ddl = |sql: &str| -> u64 {
        router
            .propose_ddl_quorum(0, sql.to_string(), None, Duration::from_secs(5))
            .expect("propose ddl")
            .index
    };
    let read_int = |db: &TrajectDb, sql: &str| -> i64 {
        let res = db.query(sql).expect("query");
        match res.rows.first().and_then(|r| r.first()) {
            Some(JsonValue::Int(n)) => *n,
            Some(JsonValue::Float(f)) => *f as i64,
            other => panic!("expected int from `{sql}`, got {other:?}"),
        }
    };

    // Positive control: create relational tables (with PK and without PK) and seed initial row.
    run_ddl("CREATE TABLE counters (id INT PRIMARY KEY, n INT)");
    run_ddl("CREATE TABLE events_nopk (val INT)");
    let seed_idx = run_ddl("INSERT INTO counters (id, n) VALUES (1, 0)");
    wait_until(Duration::from_secs(5), "all replicas apply seed", || {
        nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|s| s.last_applied >= seed_idx))
    });
    for db in &dbs {
        assert_eq!(read_int(db, "SELECT n FROM counters WHERE id = 1"), 0);
        assert_eq!(read_int(db, "SELECT count(*) FROM events_nopk"), 0);
    }

    // Apply 8 non-idempotent updates (n = n + 1) and 8 no-PK inserts.
    let mut last_idx = seed_idx;
    for i in 1..=8i64 {
        let _ = run_ddl("UPDATE counters SET n = n + 1 WHERE id = 1");
        last_idx = run_ddl(&format!("INSERT INTO events_nopk (val) VALUES ({i})"));
    }
    wait_until(Duration::from_secs(5), "all replicas apply batch 1", || {
        nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|s| s.last_applied >= last_idx))
    });
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            read_int(db, "SELECT n FROM counters WHERE id = 1"),
            8,
            "replica {i} counter mismatch before replay"
        );
        assert_eq!(
            read_int(db, "SELECT count(*) FROM events_nopk"),
            8,
            "replica {i} nopk count mismatch before replay"
        );
    }

    // Case B: Simulate follower crash AFTER engine WAL persisted updates/inserts and BEFORE
    // applied_index.state was updated: roll back follower's applied_index.state to seed_idx and restart.
    let f_idx = (leader_idx + 1) % 3;
    let f_node_id = nodes[f_idx].node_id();
    let f_addr = nodes[f_idx].addr().to_string();
    let f_peers = peer_map_for(&nodes, f_node_id);
    nodes[f_idx].stop();
    drop(dbs.remove(f_idx));
    let state_file = dir
        .join(format!("node_{f_node_id}"))
        .join("multi_raft")
        .join("shard_0")
        .join("applied_index.state");
    assert!(
        state_file.exists(),
        "expected applied_index.state at {}",
        state_file.display()
    );
    fs::write(&state_file, format!("applied_index={seed_idx}\n")).expect("rewind applied_index");

    let mut restarted = None;
    for _ in 0..40 {
        match MultiRaftClusterNode::spawn(node_config(f_node_id, &f_addr, &dir)) {
            Ok(n) => {
                restarted = Some(n);
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    let f_restarted = restarted.expect("restart follower");
    let f_db = open_db(&dir, f_node_id);
    f_restarted
        .add_shard(0, f_peers, f_db.clone(), None)
        .expect("re-attach shard 0");

    // Apply 2 more updates & inserts after restart so follower replays seed_idx+1..=final_idx.
    let mut final_idx = last_idx;
    for i in 9..=10i64 {
        let _ = run_ddl("UPDATE counters SET n = n + 1 WHERE id = 1");
        final_idx = run_ddl(&format!("INSERT INTO events_nopk (val) VALUES ({i})"));
    }
    wait_until(
        Duration::from_secs(10),
        "restarted follower catches up to final_idx",
        || {
            f_restarted
                .shard_status(0)
                .is_ok_and(|s| s.last_applied >= final_idx)
        },
    );

    assert_eq!(
        read_int(&f_db, "SELECT n FROM counters WHERE id = 1"),
        10,
        "restarted follower must not apply UPDATE n = n + 1 twice on WAL+Raft replay"
    );
    assert_eq!(
        read_int(&f_db, "SELECT count(*) FROM events_nopk"),
        10,
        "restarted follower must not duplicate no-PK INSERT rows on WAL+Raft replay"
    );

    // Case A: Snapshot containing post-target_idx keyed user-table state followed by log replay.
    // Export the leader's keyed tables at final_idx (n = 10, events_nopk = 10) into a fresh DB
    // whose applied_index.state is rewound to seed_idx, then replay entries seed_idx+1..=final_idx.
    let leader_db = &dbs[if leader_idx > f_idx {
        leader_idx - 1
    } else {
        leader_idx
    }];
    let keyed_snap = leader_db
        .export_keyed_tables_json()
        .expect("export keyed tables")
        .expect("keyed tables payload");

    let snap_node_id = f_node_id;
    let snap_peers = peer_map_for(&nodes, snap_node_id);
    f_restarted.stop();
    drop(f_db);
    let snap_db_dir = dir.join(format!("db_{snap_node_id}"));
    let _ = fs::remove_dir_all(&snap_db_dir);
    let snap_db = open_db(&dir, snap_node_id);
    snap_db
        .import_keyed_tables_json(&keyed_snap)
        .expect("import keyed snapshot with post-target_idx relational state");
    fs::write(&state_file, format!("applied_index={seed_idx}\n")).expect("set snapshot target_idx");

    let mut restarted2 = None;
    for _ in 0..40 {
        match MultiRaftClusterNode::spawn(node_config(snap_node_id, &f_addr, &dir)) {
            Ok(n) => {
                restarted2 = Some(n);
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    let f_snap = restarted2.expect("restart snapshot follower");
    f_snap
        .add_shard(0, snap_peers, snap_db.clone(), None)
        .expect("re-attach shard 0 for snapshot replay");

    let _ = run_ddl("UPDATE counters SET n = n + 1 WHERE id = 1");
    let post_snap_idx = run_ddl("INSERT INTO events_nopk (val) VALUES (11)");
    wait_until(
        Duration::from_secs(10),
        "snapshot follower catches up after post-snapshot replay",
        || {
            f_snap
                .shard_status(0)
                .is_ok_and(|s| s.last_applied >= post_snap_idx)
        },
    );
    assert_eq!(
        read_int(&snap_db, "SELECT n FROM counters WHERE id = 1"),
        11,
        "snapshot follower must converge to exact n = 11 after replaying post-target_idx log entries"
    );
    assert_eq!(
        read_int(&snap_db, "SELECT count(*) FROM events_nopk"),
        11,
        "snapshot follower must converge to exact 11 no-PK rows after replaying post-target_idx log entries"
    );

    // Case C: Multi-op-per-table transaction (`BEGIN` -> 2x UPDATE -> 2x INSERT -> `COMMIT`)
    // applied via Raft must execute all ops on first apply and skip the entire tx on crash/WAL replay.
    let pre_tx_idx = post_snap_idx;
    let _ = run_ddl("BEGIN");
    let _ = run_ddl("UPDATE counters SET n = n + 1 WHERE id = 1");
    let _ = run_ddl("UPDATE counters SET n = n + 1 WHERE id = 1");
    let _ = run_ddl("INSERT INTO events_nopk (val) VALUES (100)");
    let _ = run_ddl("INSERT INTO events_nopk (val) VALUES (101)");
    let tx_idx = run_ddl("COMMIT");
    wait_until(
        Duration::from_secs(10),
        "snapshot follower applies multi-op transaction",
        || {
            f_snap
                .shard_status(0)
                .is_ok_and(|s| s.last_applied >= tx_idx)
        },
    );
    assert_eq!(
        read_int(&snap_db, "SELECT n FROM counters WHERE id = 1"),
        13,
        "multi-op tx must apply both UPDATE n = n + 1 increments (11 -> 13)"
    );
    assert_eq!(
        read_int(&snap_db, "SELECT count(*) FROM events_nopk"),
        13,
        "multi-op tx must apply both no-PK INSERTs (11 -> 13)"
    );

    // Rewind applied_index.state to pre_tx_idx and restart follower to force Raft replay of the tx.
    let tx_peers = peer_map_for(&nodes, snap_node_id);
    f_snap.stop();
    drop(snap_db);
    fs::write(&state_file, format!("applied_index={pre_tx_idx}\n"))
        .expect("rewind applied_index before multi-op tx");

    let mut restarted3 = None;
    for _ in 0..40 {
        match MultiRaftClusterNode::spawn(node_config(snap_node_id, &f_addr, &dir)) {
            Ok(n) => {
                restarted3 = Some(n);
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    let f_tx = restarted3.expect("restart follower for multi-op tx replay");
    let tx_db = open_db(&dir, snap_node_id);
    f_tx.add_shard(0, tx_peers, tx_db.clone(), None)
        .expect("re-attach shard 0 for multi-op tx replay");
    let after_tx_idx = run_ddl("UPDATE counters SET n = n + 1 WHERE id = 1");
    wait_until(
        Duration::from_secs(10),
        "follower catches up after replaying multi-op tx",
        || {
            f_tx.shard_status(0)
                .is_ok_and(|s| s.last_applied >= after_tx_idx)
        },
    );
    assert_eq!(
        read_int(&tx_db, "SELECT n FROM counters WHERE id = 1"),
        14,
        "replaying multi-op tx must not double-apply UPDATEs (expected 13 + 1 = 14)"
    );
    assert_eq!(
        read_int(&tx_db, "SELECT count(*) FROM events_nopk"),
        13,
        "replaying multi-op tx must not duplicate no-PK INSERT rows (expected 13)"
    );

    f_tx.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != f_idx {
            n.stop();
        }
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}
