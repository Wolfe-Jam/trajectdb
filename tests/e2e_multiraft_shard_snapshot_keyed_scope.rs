//! Multi-Raft shard snapshot keyed namespace scoping tests.
//!
//! Verifies that when multiple Multi-Raft shard groups share one `TrajectDb` on a node:
//! 1. Installing a group-1 snapshot leaves newer group-0 keyed rows, deletes, and recreates
//!    unchanged on the installing node (both for direct writes and for writes applied through
//!    group 0's own Raft log, across multiple keyed namespaces).
//! 2. Group-1 keyed rows and deletes still install from the group-1 snapshot (positive control).
//! 3. Group-1 trace reconciliation during snapshot install never tombstones cross-group
//!    trace-linked keyed overlays owned by group 0.
//! 4. Per-shard keyed ownership rebuilds from the retained Raft log on upgrade when
//!    `owned_keys.state` is absent, persists cleanly across restarts, and single-group followers
//!    remain leader-authoritative when installing from a shared-DB leader.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::memory::MemoryRecord;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_shard_snapshot_keyed_scope_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn open_db(base: &Path, node_id: u64) -> Arc<TrajectDb> {
    let mut cfg = DbConfig::new(base.join(format!("db_{node_id}")));
    cfg.node_id = format!("node-{node_id}-shared");
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    Arc::new(TrajectDb::open(cfg).expect("open shared shard db"))
}

fn node_config(node_id: u64, addr: &str, base: &Path) -> MultiRaftNodeConfig {
    let mut cfg = MultiRaftNodeConfig::new(node_id, addr, base.join(format!("node_{node_id}")));
    cfg.heartbeat_ms = 35;
    cfg.election_timeout_ms = 260;
    cfg.snapshot_threshold = 0;
    cfg
}

fn spawn_with_retry(cfg: MultiRaftNodeConfig) -> Arc<MultiRaftClusterNode> {
    for _ in 0..30 {
        match MultiRaftClusterNode::spawn(cfg.clone()) {
            Ok(n) => return n,
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    MultiRaftClusterNode::spawn(cfg).expect("spawn multi-raft node after retries")
}

fn peer_map_for(
    nodes: &[Arc<MultiRaftClusterNode>],
    member_indices: &[usize],
    self_id: u64,
) -> HashMap<u64, String> {
    member_indices
        .iter()
        .map(|&idx| &nodes[idx])
        .filter(|n| n.node_id() != self_id)
        .map(|n| (n.node_id(), n.addr().to_string()))
        .collect()
}

fn replica_endpoints(
    nodes: &[Arc<MultiRaftClusterNode>],
    member_indices: &[usize],
    shard_id: u32,
) -> Vec<ShardReplicaEndpoint> {
    member_indices
        .iter()
        .map(|&idx| {
            let n = &nodes[idx];
            ShardReplicaEndpoint::new(
                n.node_id(),
                shard_id,
                format!("http://{}", n.addr()),
                n.addr().to_string(),
            )
        })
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

fn wait_for_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    member_indices: &[usize],
    shard_id: u32,
) -> usize {
    let mut leader = None;
    wait_until(
        Duration::from_secs(10),
        &format!("shard {shard_id} leader commits its no-op"),
        || {
            leader = member_indices.iter().copied().find(|&idx| {
                nodes[idx]
                    .shard_status(shard_id)
                    .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
            });
            leader.is_some()
        },
    );
    leader.expect("shard leader")
}

fn memory_json(id: &str, user_id: &str, version: u64, content: &str) -> String {
    format!(
        r#"{{"memory_id":"{id}","user_id":"{user_id}","valid_from_ns":1,"recorded_ns":{version},"content":"{content}"}}"#
    )
}

fn memory_json_with_trace(
    id: &str,
    user_id: &str,
    trace_id: TraceId,
    version: u64,
    content: &str,
) -> String {
    format!(
        r#"{{"memory_id":"{id}","user_id":"{user_id}","source_trace_id":"{}","valid_from_ns":1,"recorded_ns":{version},"content":"{content}"}}"#,
        trace_id.to_hex()
    )
}

fn memory_record(id: &str, user_id: &str, version: u64, content: &str) -> MemoryRecord {
    let raw = memory_json(id, user_id, version, content);
    MemoryRecord::from_json(&trajectdb::codec::json::parse(&raw).expect("memory json"))
        .expect("memory record")
}

fn memory_content(db: &TrajectDb, memory_id: &str) -> Option<String> {
    let rows = db
        .query("SELECT memory_id, content FROM memories")
        .expect("query memories")
        .rows;
    rows.into_iter().find_map(|row| {
        (row[0].as_str() == Some(memory_id))
            .then(|| row[1].as_str().expect("memory content").to_owned())
    })
}

fn media_transcript(db: &TrajectDb, asset_id: &str) -> Option<String> {
    let rows = db
        .query("SELECT asset_id, transcript FROM media_assets")
        .expect("query media_assets")
        .rows;
    rows.into_iter().find_map(|row| {
        (row[0].as_str() == Some(asset_id))
            .then(|| row[1].as_str().expect("media transcript").to_owned())
    })
}

fn future_version_ns() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos() as u64;
    now.saturating_add(60_000_000_000)
}

fn router_for(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
    member_indices: &[usize],
) -> ShardLeaderRouter {
    ShardLeaderRouter::with_replicas(
        HashMap::from([(shard_id, replica_endpoints(nodes, member_indices, shard_id))]),
        None,
        "localhost",
    )
}

fn propose_memory(
    router: &ShardLeaderRouter,
    shard_id: u32,
    id: &str,
    user_id: &str,
    version: u64,
    content: &str,
) -> u64 {
    let body = memory_json(id, user_id, version, content);
    let receipt = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            body.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(8),
        )
        .expect("propose memory write");
    receipt.index
}

fn propose_memory_linked(
    router: &ShardLeaderRouter,
    shard_id: u32,
    id: &str,
    user_id: &str,
    trace_id: TraceId,
    version: u64,
    content: &str,
) -> u64 {
    let body = memory_json_with_trace(id, user_id, trace_id, version, content);
    let receipt = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            body.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(8),
        )
        .expect("propose linked memory write");
    receipt.index
}

fn propose_media(
    router: &ShardLeaderRouter,
    shard_id: u32,
    asset_id: &str,
    user_id: &str,
    trace_id: TraceId,
    version: u64,
    transcript: &str,
) -> u64 {
    let body = format!(
        r#"{{"asset_id":"{asset_id}","user_id":"{user_id}","trace_id":"{}","timestamp_ns":{version},"modality":"SCREENSHOT","mime_type":"text/plain","transcript":"{transcript}","data_text":"payload-{transcript}"}}"#,
        trace_id.to_hex()
    );
    let receipt = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/media".into(),
            String::new(),
            body.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(8),
        )
        .expect("propose media write");
    receipt.index
}

#[test]
fn shared_db_group1_snapshot_preserves_direct_group0_update_delete_and_recreate() {
    let dir = temp_dir("direct");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn node"),
        );
    }
    let all = [0usize, 1, 2];
    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        let peers = peer_map_for(&nodes, &all, node.node_id());
        node.add_shards_shared_db(vec![(0, peers.clone()), (1, peers)], db.clone(), None)
            .expect("attach shared shards 0 & 1");
        dbs.push(db);
    }

    let _g0_leader = wait_for_leader(&nodes, &all, 0);
    let g1_leader = wait_for_leader(&nodes, &all, 1);
    let target = (g1_leader + 1) % 3;

    // Seed shared baseline rows directly across all 3 nodes at version 100.
    for db in &dbs {
        db.put_memory(memory_record("k_upd", "u_upd", 100, "v1"))
            .expect("seed k_upd");
        db.put_memory(memory_record("k_del", "u_del", 100, "alive"))
            .expect("seed k_del");
        db.put_memory(memory_record("k_rec", "u_rec", 100, "old"))
            .expect("seed k_rec");
    }

    // Partition target so group 1 advances and compacts without it, while target's local DB
    // advances group-0 rows (update, delete, and delete+recreate).
    nodes[target].set_partitioned(true);

    dbs[target]
        .put_memory(memory_record("k_upd", "u_upd", 200, "v2"))
        .expect("advance k_upd on target");
    dbs[target]
        .delete_user_data("u_del")
        .expect("delete k_del on target");
    dbs[target]
        .delete_user_data("u_rec")
        .expect("delete k_rec before recreate on target");
    dbs[target]
        .put_memory(memory_record(
            "k_rec",
            "u_rec",
            future_version_ns(),
            "recreated",
        ))
        .expect("recreate k_rec on target");
    assert_eq!(memory_content(&dbs[target], "k_upd").as_deref(), Some("v2"));
    assert_eq!(memory_content(&dbs[target], "k_del"), None);
    assert_eq!(
        memory_content(&dbs[target], "k_rec").as_deref(),
        Some("recreated")
    );

    // Positive controls on active group-1 replicas: one direct-seeded row and one group-1 Raft row.
    for (idx, db) in dbs.iter().enumerate() {
        if idx != target {
            db.put_memory(memory_record("ctrl_direct", "u_ctrl_d", 100, "direct_ok"))
                .expect("seed direct positive control");
        }
    }
    let active_members: Vec<usize> = all.iter().copied().filter(|&i| i != target).collect();
    let _ = wait_for_leader(&nodes, &active_members, 1);
    let active_router = router_for(&nodes, 1, &active_members);
    let ctrl_idx = propose_memory(&active_router, 1, "ctrl_raft", "u_ctrl_r", 100, "raft_ok");
    wait_until(
        Duration::from_secs(10),
        "active group-1 replicas apply positive control",
        || {
            all.iter().filter(|&&i| i != target).all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= ctrl_idx)
                    && memory_content(&dbs[i], "ctrl_raft").as_deref() == Some("raft_ok")
            })
        },
    );

    let mut snap_idx = u64::MAX;
    for &i in &all {
        if i != target {
            snap_idx = snap_idx.min(
                nodes[i]
                    .force_compact_snapshot(1)
                    .expect("compact group 1"),
            );
        }
    }
    assert!(snap_idx >= ctrl_idx);

    let active_indices: Vec<usize> = all.iter().copied().filter(|&i| i != target).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        1,
        &nodes[target],
        Duration::from_secs(10),
    );
    nodes[target].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        1,
        &nodes[target],
        snap_idx,
        snap_idx,
        Duration::from_secs(15),
        "target installs group-1 snapshot",
    );

    assert_eq!(
        memory_content(&dbs[target], "ctrl_direct").as_deref(),
        Some("direct_ok"),
        "group-1 direct positive control must install from snapshot"
    );
    assert_eq!(
        memory_content(&dbs[target], "ctrl_raft").as_deref(),
        Some("raft_ok"),
        "group-1 Raft positive control must install from snapshot"
    );
    assert_eq!(
        memory_content(&dbs[target], "k_upd").as_deref(),
        Some("v2"),
        "group-1 snapshot must not regress newer group-0 row"
    );
    assert_eq!(
        memory_content(&dbs[target], "k_del"),
        None,
        "group-1 snapshot must not resurrect deleted group-0 row"
    );
    assert_eq!(
        memory_content(&dbs[target], "k_rec").as_deref(),
        Some("recreated"),
        "group-1 snapshot must not regress recreated group-0 row"
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shared_db_group1_snapshot_preserves_raft_group0_update_delete_and_recreate() {
    let dir = temp_dir("raft");
    let mut nodes = Vec::new();
    for node_id in 1..=4u64 {
        nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn node"),
        );
    }

    // Group 0 runs on nodes {0, 1, 2}; group 1 runs on nodes {0, 2, 3}.
    // Nodes 0 and 2 each share a single `TrajectDb` across both shard groups.
    let g0_members = [0usize, 1, 2];
    let g1_members = [0usize, 2, 3];
    let mut dbs = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let db = open_db(&dir, node.node_id());
        let mut shards = Vec::new();
        if g0_members.contains(&idx) {
            shards.push((0, peer_map_for(&nodes, &g0_members, node.node_id())));
        }
        if g1_members.contains(&idx) {
            shards.push((1, peer_map_for(&nodes, &g1_members, node.node_id())));
        }
        node.add_shards_shared_db(shards, db.clone(), None)
            .expect("attach shards");
        dbs.push(db);
    }

    let _ = wait_for_leader(&nodes, &g0_members, 0);
    let _ = wait_for_leader(&nodes, &g1_members, 1);

    let mut topology = HashMap::new();
    topology.insert(0, replica_endpoints(&nodes, &g0_members, 0));
    topology.insert(1, replica_endpoints(&nodes, &g1_members, 1));
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    // Seed initial rows strictly through each group's own Raft log across BOTH memories and media_assets.
    let g0_media_tid = TraceId::new_random();
    let g1_media_tid = TraceId::new_random();
    propose_memory(&router, 0, "g0_upd", "u_g0_upd", 100, "v1");
    propose_memory(&router, 0, "g0_del", "u_g0_del", 100, "alive");
    propose_media(&router, 0, "g0_asset", "u_g0_media", g0_media_tid, 100, "m_v1");
    let g0_init_idx = propose_memory(&router, 0, "g0_rec", "u_g0_rec", 100, "old");
    let g1_init_idx = propose_memory(&router, 1, "g1_del", "u_g1_del", 100, "g1_alive");

    wait_until(
        Duration::from_secs(10),
        "all replicas apply initial group-0 and group-1 Raft entries",
        || {
            g0_members.iter().all(|&i| {
                nodes[i]
                    .shard_status(0)
                    .is_ok_and(|st| st.last_applied >= g0_init_idx)
                    && memory_content(&dbs[i], "g0_upd").as_deref() == Some("v1")
                    && memory_content(&dbs[i], "g0_del").as_deref() == Some("alive")
                    && memory_content(&dbs[i], "g0_rec").as_deref() == Some("old")
                    && media_transcript(&dbs[i], "g0_asset").as_deref() == Some("m_v1")
            }) && g1_members.iter().all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= g1_init_idx)
                    && memory_content(&dbs[i], "g1_del").as_deref() == Some("g1_alive")
            })
        },
    );

    // Phase 1: partition node 0 so group 0 advances (memory update/delete/recreate + media update)
    // on {1, 2} through group 0's own Raft log while node 0 stays at v1 for group 0.
    nodes[0].set_partitioned(true);
    let _ = wait_for_leader(&nodes, &[1, 2], 0);
    let g0_live_router = router_for(&nodes, 0, &[1, 2]);
    propose_memory(&g0_live_router, 0, "g0_upd", "u_g0_upd", 200, "v2");
    propose_media(&g0_live_router, 0, "g0_asset", "u_g0_media", g0_media_tid, 200, "m_v2");
    g0_live_router
        .propose_delete_by_filter_quorum(0, None, Some("u_g0_del".into()), None, Duration::from_secs(8))
        .expect("group-0 delete g0_del");
    g0_live_router
        .propose_delete_by_filter_quorum(0, None, Some("u_g0_rec".into()), None, Duration::from_secs(8))
        .expect("group-0 delete g0_rec");
    let g0_adv_idx = propose_memory(
        &g0_live_router,
        0,
        "g0_rec",
        "u_g0_rec",
        future_version_ns(),
        "recreated",
    );
    wait_until(
        Duration::from_secs(10),
        "node 2 applies advanced group-0 Raft log",
        || {
            nodes[2]
                .shard_status(0)
                .is_ok_and(|st| st.last_applied >= g0_adv_idx)
                && memory_content(&dbs[2], "g0_upd").as_deref() == Some("v2")
                && memory_content(&dbs[2], "g0_del").is_none()
                && memory_content(&dbs[2], "g0_rec").as_deref() == Some("recreated")
                && media_transcript(&dbs[2], "g0_asset").as_deref() == Some("m_v2")
        },
    );
    assert_eq!(memory_content(&dbs[0], "g0_upd").as_deref(), Some("v1"));
    assert_eq!(media_transcript(&dbs[0], "g0_asset").as_deref(), Some("m_v1"));

    // Phase 2: isolate nodes 1 & 2 and unpartition node 0 so group 1 commits a new memory, a new
    // media asset, and a delete on {0, 3} while node 0's group-0 replica remains lagging at v1.
    nodes[1].set_partitioned(true);
    nodes[2].set_partitioned(true);
    nodes[0].set_partitioned(false);

    let _ = wait_for_leader(&nodes, &[0, 3], 1);
    let g1_live_router = router_for(&nodes, 1, &[0, 3]);
    propose_memory(&g1_live_router, 1, "g1_ctrl", "u_g1_ctrl", 100, "g1_ok");
    propose_media(&g1_live_router, 1, "g1_asset", "u_g1_media", g1_media_tid, 100, "g1_media_ok");
    let g1_del_receipt = g1_live_router
        .propose_delete_by_filter_quorum(1, None, Some("u_g1_del".into()), None, Duration::from_secs(8))
        .expect("group-1 delete g1_del");
    wait_until(
        Duration::from_secs(10),
        "nodes 0 and 3 apply group-1 entries",
        || {
            [0usize, 3].iter().all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= g1_del_receipt.index)
                    && memory_content(&dbs[i], "g1_ctrl").as_deref() == Some("g1_ok")
                    && media_transcript(&dbs[i], "g1_asset").as_deref() == Some("g1_media_ok")
                    && memory_content(&dbs[i], "g1_del").is_none()
            })
        },
    );

    let g1_snap_idx = nodes[0]
        .force_compact_snapshot(1)
        .expect("compact group 1 on node 0");
    assert!(g1_snap_idx >= g1_del_receipt.index);
    let _ = nodes[3]
        .force_compact_snapshot(1)
        .expect("compact group 1 on node 3 before stop");
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &[0, 3],
        1,
        &nodes[2],
        Duration::from_secs(10),
    );

    // Stop node 3 before unpartitioning node 2 so node 0 (the lagging group-0 node) is the sole
    // eligible group-1 leader and MUST deliver its compacted snapshot to node 2.
    nodes[3].stop();
    nodes[2].set_partitioned(false);

    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &[0],
        1,
        &nodes[2],
        g1_snap_idx,
        g1_snap_idx,
        Duration::from_secs(15),
        "node 2 installs node 0's group-1 snapshot",
    );

    // Group-1 positive controls (memories + media_assets) and group-1 delete must install on node 2.
    assert_eq!(memory_content(&dbs[2], "g1_ctrl").as_deref(), Some("g1_ok"));
    assert_eq!(
        media_transcript(&dbs[2], "g1_asset").as_deref(),
        Some("g1_media_ok")
    );
    assert_eq!(memory_content(&dbs[2], "g1_del"), None);

    // Group-0 update, delete, recreate, and media update produced through group 0's Raft log stay intact.
    assert_eq!(memory_content(&dbs[2], "g0_upd").as_deref(), Some("v2"));
    assert_eq!(memory_content(&dbs[2], "g0_del"), None);
    assert_eq!(
        memory_content(&dbs[2], "g0_rec").as_deref(),
        Some("recreated")
    );
    assert_eq!(
        media_transcript(&dbs[2], "g0_asset").as_deref(),
        Some("m_v2")
    );

    // Restart node 0 and verify its control/media/delete rows survive reloading `owned_keys.state`.
    let node0_addr = nodes[0].addr().to_string();
    let node0_g0_peers = peer_map_for(&nodes, &g0_members, 1);
    let node0_g1_peers = peer_map_for(&nodes, &g1_members, 1);
    nodes[0].stop();
    nodes[1].stop();
    nodes[2].stop();
    drop(dbs);

    let reopened_db0 = open_db(&dir, 1);
    let reopened_node0 = spawn_with_retry(node_config(1, &node0_addr, &dir));
    reopened_node0
        .add_shards_shared_db(
            vec![(0, node0_g0_peers), (1, node0_g1_peers)],
            reopened_db0.clone(),
            None,
        )
        .expect("re-attach shared shards after restart");
    assert_eq!(memory_content(&reopened_db0, "g1_ctrl").as_deref(), Some("g1_ok"));
    assert_eq!(
        media_transcript(&reopened_db0, "g1_asset").as_deref(),
        Some("g1_media_ok")
    );
    assert_eq!(memory_content(&reopened_db0, "g1_del"), None);
    reopened_node0.stop();
    drop(reopened_db0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shared_db_group1_trace_reconciliation_preserves_cross_group_trace_linked_overlays() {
    let dir = temp_dir("cross_group_trace_overlay");
    let mut nodes = Vec::new();
    for node_id in 1..=4u64 {
        nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn node"),
        );
    }

    let g0_members = [0usize, 1, 2];
    let g1_members = [0usize, 2, 3];
    let mut dbs = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let db = open_db(&dir, node.node_id());
        let mut shards = Vec::new();
        if g0_members.contains(&idx) {
            shards.push((0, peer_map_for(&nodes, &g0_members, node.node_id())));
        }
        if g1_members.contains(&idx) {
            shards.push((1, peer_map_for(&nodes, &g1_members, node.node_id())));
        }
        node.add_shards_shared_db(shards, db.clone(), None)
            .expect("attach shards");
        dbs.push(db);
    }

    let _ = wait_for_leader(&nodes, &g0_members, 0);
    let _ = wait_for_leader(&nodes, &g1_members, 1);

    let mut topology = HashMap::new();
    topology.insert(0, replica_endpoints(&nodes, &g0_members, 0));
    topology.insert(1, replica_endpoints(&nodes, &g1_members, 1));
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    // Trace `tid` is owned by group 1 (two spans), while group 0 owns a memory (`user_id`-routed)
    // and a media asset referencing `tid`.
    let tid = TraceId::new_random();
    let keep_span = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "keep_span".into(),
        ..Span::default()
    };
    let drop_span = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "drop_span".into(),
        ..Span::default()
    };
    let g1_span_idx = router
        .propose_span_batch_quorum(1, vec![keep_span.clone(), drop_span], Duration::from_secs(8))
        .expect("propose initial group-1 trace")
        .index;
    propose_memory_linked(&router, 0, "g0_linked_mem", "u_g0", tid, 100, "linked_mem_ok");
    let g0_link_idx = propose_media(&router, 0, "g0_linked_media", "u_g0", tid, 100, "linked_media_ok");

    wait_until(
        Duration::from_secs(10),
        "all replicas apply trace and cross-group trace-linked overlays",
        || {
            g1_members.iter().all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= g1_span_idx)
                    && dbs[i].get_trace_spans(&tid).is_ok_and(|sp| sp.len() == 2)
            }) && g0_members.iter().all(|&i| {
                nodes[i]
                    .shard_status(0)
                    .is_ok_and(|st| st.last_applied >= g0_link_idx)
                    && memory_content(&dbs[i], "g0_linked_mem").as_deref() == Some("linked_mem_ok")
                    && media_transcript(&dbs[i], "g0_linked_media").as_deref()
                        == Some("linked_media_ok")
            })
        },
    );

    // Partition node 2. On group 1 ({0, 3}), delete only `drop_span` (leaving `keep_span` and
    // cross-group trace-linked overlays alive on the leader) so node 2 must run partial-delete
    // trace reconciliation (`purge_trace_for_shard_snapshot`) on snapshot install!
    nodes[2].set_partitioned(true);
    let _ = wait_for_leader(&nodes, &[0, 3], 1);
    let g1_live_router = router_for(&nodes, 1, &[0, 3]);
    let g1_reingest_idx = g1_live_router
        .propose_ddl_quorum(
            1,
            "DELETE FROM spans WHERE name = 'drop_span'".to_string(),
            None,
            Duration::from_secs(8),
        )
        .expect("group-1 partial span delete")
        .index;
    wait_until(
        Duration::from_secs(10),
        "nodes 0 and 3 apply group-1 partial trace update",
        || {
            [0usize, 3].iter().all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= g1_reingest_idx)
                    && dbs[i].get_trace_spans(&tid).is_ok_and(|sp| sp.len() == 1)
            })
        },
    );

    let g1_snap_idx = nodes[0]
        .force_compact_snapshot(1)
        .expect("compact group 1 on node 0");
    assert!(g1_snap_idx >= g1_reingest_idx);
    let _ = nodes[3]
        .force_compact_snapshot(1)
        .expect("compact group 1 on node 3 before stop");
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &[0, 3],
        1,
        &nodes[2],
        Duration::from_secs(10),
    );

    nodes[3].stop();
    nodes[2].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &[0],
        1,
        &nodes[2],
        g1_snap_idx,
        g1_snap_idx,
        Duration::from_secs(15),
        "node 2 installs group-1 snapshot and reconciles trace",
    );

    // Trace reconciliation ran on node 2 (dropped `drop_span`, kept `keep_span`)...
    let spans = dbs[2].get_trace_spans(&tid).expect("spans on node 2");
    assert_eq!(spans.len(), 1, "group-1 snapshot must reconcile deleted span");
    assert_eq!(spans[0].name, "keep_span");

    // ...and NEVER tombstoned group 0's trace-linked memory or media asset!
    assert_eq!(
        memory_content(&dbs[2], "g0_linked_mem").as_deref(),
        Some("linked_mem_ok"),
        "group-1 trace reconciliation must not tombstone group-0 trace-linked memory"
    );
    assert_eq!(
        media_transcript(&dbs[2], "g0_linked_media").as_deref(),
        Some("linked_media_ok"),
        "group-1 trace reconciliation must not tombstone group-0 trace-linked media asset"
    );

    nodes[0].stop();
    nodes[1].stop();
    nodes[2].stop();
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owned_keys_rebuild_from_retained_raft_log_and_single_group_follower_stays_authoritative() {
    let dir = temp_dir("log_rebuild_and_single_follower");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn node"),
        );
    }
    let all = [0usize, 1, 2];
    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        let peers = peer_map_for(&nodes, &all, node.node_id());
        node.add_shards_shared_db(vec![(0, peers.clone()), (1, peers)], db.clone(), None)
            .expect("attach shared shards 0 & 1");
        dbs.push(db);
    }

    let _ = wait_for_leader(&nodes, &all, 0);
    let _ = wait_for_leader(&nodes, &all, 1);

    let mut topology = HashMap::new();
    topology.insert(0, replica_endpoints(&nodes, &all, 0));
    topology.insert(1, replica_endpoints(&nodes, &all, 1));
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    // Write group-0 and group-1 memories through Raft WITHOUT compacting so they stay in the log.
    let g0_idx = propose_memory(&router, 0, "g0_log_mem", "u_g0_log", 100, "g0_v1");
    let g1_idx = propose_memory(&router, 1, "g1_log_mem", "u_g1_log", 100, "g1_from_log");
    wait_until(
        Duration::from_secs(10),
        "all 3 nodes apply retained log entries",
        || {
            all.iter().all(|&i| {
                nodes[i]
                    .shard_status(0)
                    .is_ok_and(|st| st.last_applied >= g0_idx)
                    && nodes[i]
                        .shard_status(1)
                        .is_ok_and(|st| st.last_applied >= g1_idx)
            })
        },
    );

    // Stop every node and delete `owned_keys.state` everywhere to simulate upgrading from a build
    // that did not persist `owned_keys.state`.
    let addrs: Vec<String> = nodes.iter().map(|n| n.addr().to_string()).collect();
    for n in &nodes {
        n.stop();
    }
    drop(nodes);
    drop(dbs);
    for node_id in 1..=3u64 {
        for shard_id in [0u32, 1] {
            let p = dir.join(format!("node_{node_id}/multi_raft/shard_{shard_id}/owned_keys.state"));
            let _ = fs::remove_file(p);
        }
    }

    // Reopen nodes 0 and 1 as shared-DB (groups 0 & 1), and reopen node 2 as shared-DB too for
    // Part A: `owned_keys` must rebuild from the retained Raft log on open!
    let mut nodes = Vec::new();
    for (idx, addr) in addrs.iter().enumerate() {
        let node_id = (idx + 1) as u64;
        nodes.push(spawn_with_retry(node_config(node_id, addr, &dir)));
    }
    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        let peers = peer_map_for(&nodes, &all, node.node_id());
        node.add_shards_shared_db(vec![(0, peers.clone()), (1, peers)], db.clone(), None)
            .expect("re-attach shared shards after upgrade");
        dbs.push(db);
    }

    let _ = wait_for_leader(&nodes, &all, 0);
    let _ = wait_for_leader(&nodes, &all, 1);

    let mut topology2 = HashMap::new();
    topology2.insert(0, replica_endpoints(&nodes, &all, 0));
    topology2.insert(1, replica_endpoints(&nodes, &all, 1));
    let router2 = ShardLeaderRouter::with_replicas(topology2, None, "localhost");

    // Partition node 2, skew `g1_log_mem` locally to v=900 and advance `g0_log_mem` to v=200.
    // On {0, 1}, propose ONLY an unrelated bump entry on group 1 (never touching `g1_log_mem` or
    // `g0_log_mem` after restart!) and compact group 1.
    nodes[2].set_partitioned(true);
    dbs[2]
        .put_memory(memory_record("g1_log_mem", "u_g1_log", 900, "skewed_g1"))
        .expect("skew g1_log_mem on node 2");
    dbs[2]
        .put_memory(memory_record("g0_log_mem", "u_g0_log", 200, "g0_v2"))
        .expect("advance g0_log_mem on node 2");

    let _ = wait_for_leader(&nodes, &[0, 1], 1);
    let g1_live_router = router_for(&nodes, 1, &[0, 1]);
    let bump_idx = propose_memory(&g1_live_router, 1, "g1_bump", "u_g1_bump", 100, "bump");
    wait_until(
        Duration::from_secs(10),
        "nodes 0 and 1 apply group-1 bump",
        || {
            [0usize, 1].iter().all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= bump_idx)
            })
        },
    );
    let mut snap_idx = u64::MAX;
    for i in [0usize, 1] {
        snap_idx = snap_idx.min(nodes[i].force_compact_snapshot(1).expect("compact group 1"));
    }

    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &[0, 1],
        1,
        &nodes[2],
        Duration::from_secs(10),
    );
    nodes[2].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &[0, 1],
        1,
        &nodes[2],
        snap_idx,
        snap_idx,
        Duration::from_secs(15),
        "node 2 installs rebuilt-ownership group-1 snapshot",
    );

    // Because `g1_log_mem` ownership was rebuilt from the retained Raft log, group 1's snapshot
    // exported it as owned and authoritatively overrode node 2's clock-skewed v=900 revision!
    assert_eq!(
        memory_content(&dbs[2], "g1_log_mem").as_deref(),
        Some("g1_from_log"),
        "rebuilt group-1 key ownership must keep snapshot install leader-authoritative"
    );
    // Because `g0_log_mem` ownership was rebuilt from group 0's retained Raft log, group 1's
    // snapshot omitted `g0_log_mem` and left node 2's v=200 revision intact!
    assert_eq!(
        memory_content(&dbs[2], "g0_log_mem").as_deref(),
        Some("g0_v2"),
        "rebuilt group-0 key ownership must prevent group-1 snapshot from regressing g0_log_mem"
    );

    // Part B: a single-group follower (shard 1 only, NOT shared) installing a snapshot from a
    // shared-DB leader must stay leader-authoritative even on unowned rows (`keyed_shard_owned = false`).
    let single_addr = nodes[2].addr().to_string();
    let single_peers = peer_map_for(&nodes, &all, 3);
    nodes[2].stop();
    drop(dbs.pop());

    // Seed an unowned row directly on shared leaders {0, 1} at v=100, and on a fresh single-group
    // follower DB at clock-skewed v=900.
    for db in &dbs {
        db.put_memory(memory_record("unowned_auth", "u_unowned", 100, "leader_v1"))
            .expect("seed unowned_auth on shared leaders");
    }
    let bump2 = propose_memory(&router2, 1, "g1_bump2", "u_g1_bump2", 100, "bump2");
    wait_until(Duration::from_secs(10), "nodes 0 and 1 apply bump2", || {
        [0usize, 1].iter().all(|&i| {
            nodes[i]
                .shard_status(1)
                .is_ok_and(|st| st.last_applied >= bump2)
        })
    });
    let mut snap2 = u64::MAX;
    for i in [0usize, 1] {
        snap2 = snap2.min(nodes[i].force_compact_snapshot(1).expect("compact group 1 part B"));
    }

    let single_dir = dir.join("single_follower_part_b");
    fs::create_dir_all(&single_dir).expect("create single follower dir");
    let single_db = open_db(&single_dir, 3);
    single_db
        .put_memory(memory_record("unowned_auth", "u_unowned", 900, "skewed_single"))
        .expect("seed clock-skewed row on single-group follower");
    let single_node = spawn_with_retry(node_config(3, &single_addr, &single_dir));
    single_node
        .add_shard(1, single_peers, single_db.clone(), None)
        .expect("attach single group 1");
    wait_until(
        Duration::from_secs(15),
        "single-group follower installs snapshot from shared leader",
        || {
            single_node
                .shard_status(1)
                .is_ok_and(|st| st.snapshot_index >= snap2 && st.last_applied >= snap2)
        },
    );
    assert_eq!(
        memory_content(&single_db, "unowned_auth").as_deref(),
        Some("leader_v1"),
        "single-group follower must stay leader-authoritative even when leader is a shared store"
    );

    single_node.stop();
    nodes[0].stop();
    nodes[1].stop();
    drop(single_db);
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v112_upgrade_sequential_add_shard_with_separate_raft_dirs_preserves_both_shards() {
    let dir = temp_dir("v112_seq_add_shard_upgrade");
    let all = [0usize, 1, 2];

    // Phase 1: Produce a realistic pre-upgrade on-disk state with SEPARATE Raft (`node_N`) and DB
    // (`db_N`) directories: shard 0 runs alone first and takes an unfiltered format-3 snapshot
    // carrying BOTH `g0_pre_snap` and `g1_pre_snap`, with `LSM_MANIFEST` having no
    // `shared_raft_store=1` and no `owned_keys.state`.
    let mut phase1_nodes = Vec::new();
    for node_id in 1..=3u64 {
        phase1_nodes.push(
            MultiRaftClusterNode::spawn(node_config(node_id, "127.0.0.1:0", &dir))
                .expect("spawn phase1 node"),
        );
    }
    let mut phase1_dbs = Vec::new();
    for node in &phase1_nodes {
        let db = open_db(&dir, node.node_id());
        let peers = peer_map_for(&phase1_nodes, &all, node.node_id());
        node.add_shard(0, peers, db.clone(), None)
            .expect("attach shard 0 in phase 1");
        phase1_dbs.push(db);
    }
    let _ = wait_for_leader(&phase1_nodes, &all, 0);
    // Seed `g0_pre_snap` on all 3 DBs, and seed `g1_pre_snap` on nodes 0 and 1 (absent on node 2
    // so only group 1's snapshot can deliver it to node 2 after upgrade!).
    for (idx, db) in phase1_dbs.iter().enumerate() {
        db.put_memory(memory_record("g0_pre_snap", "u_g0_pre", 100, "g0_v1"))
            .expect("seed g0_pre_snap");
        if idx != 2 {
            db.put_memory(memory_record("g1_pre_snap", "u_g1_pre", 100, "g1_pre_ok"))
                .expect("seed g1_pre_snap on nodes 0 & 1");
        }
    }
    let mut p1_topo = HashMap::new();
    p1_topo.insert(0, replica_endpoints(&phase1_nodes, &all, 0));
    let p1_router = ShardLeaderRouter::with_replicas(p1_topo, None, "localhost");
    let g0_seed_idx = propose_memory(&p1_router, 0, "g0_snap_trigger", "u_trig", 100, "trig");
    wait_until(
        Duration::from_secs(10),
        "all 3 nodes apply phase-1 shard-0 entry",
        || {
            all.iter().all(|&i| {
                phase1_nodes[i]
                    .shard_status(0)
                    .is_ok_and(|st| st.last_applied >= g0_seed_idx)
            })
        },
    );
    for node in &phase1_nodes {
        node.force_compact_snapshot(0)
            .expect("compact unfiltered pre-upgrade shard-0 snapshot");
    }

    let addrs: Vec<String> = phase1_nodes.iter().map(|n| n.addr().to_string()).collect();
    for n in &phase1_nodes {
        n.stop();
    }
    drop(phase1_nodes);
    drop(phase1_dbs);
    // Ensure no `owned_keys.state` exists on disk (exact v1.12.0 upgrade layout).
    for node_id in 1..=3u64 {
        let p = dir.join(format!("node_{node_id}/multi_raft/shard_0/owned_keys.state"));
        let _ = fs::remove_file(p);
    }

    // Phase 2: Upgraded embedder restarts all 3 nodes with SEPARATE Raft & DB dirs and calls
    // sequential per-shard `node.add_shard(0, ...)` followed by `node.add_shard(1, ...)` (NO
    // `.with_shared_db(true)` opt-in flag, NO `add_shards_shared_db`!).
    let mut nodes = Vec::new();
    for (idx, addr) in addrs.iter().enumerate() {
        let node_id = (idx + 1) as u64;
        nodes.push(spawn_with_retry(node_config(node_id, addr, &dir)));
    }
    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        let peers = peer_map_for(&nodes, &all, node.node_id());
        node.add_shard(0, peers.clone(), db.clone(), None)
            .expect("sequential add_shard(0)");
        node.add_shard(1, peers, db.clone(), None)
            .expect("sequential add_shard(1)");
        dbs.push(db);
    }

    let _ = wait_for_leader(&nodes, &all, 0);
    let _ = wait_for_leader(&nodes, &all, 1);

    let mut topology = HashMap::new();
    topology.insert(0, replica_endpoints(&nodes, &all, 0));
    topology.insert(1, replica_endpoints(&nodes, &all, 1));
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    let g0_post_idx = propose_memory(&router, 0, "g0_post_log", "u_g0_post", 100, "g0_post_v1");
    let g1_post_idx = propose_memory(&router, 1, "g1_post_log", "u_g1_post", 100, "g1_post_ok");
    wait_until(
        Duration::from_secs(10),
        "all 3 nodes apply post-upgrade group-0 and group-1 entries",
        || {
            all.iter().all(|&i| {
                nodes[i]
                    .shard_status(0)
                    .is_ok_and(|st| st.last_applied >= g0_post_idx)
                    && nodes[i]
                        .shard_status(1)
                        .is_ok_and(|st| st.last_applied >= g1_post_idx)
            })
        },
    );

    // Partition node 2. Advance group-0 rows locally on node 2 (`v200`), advance group 1 on {0, 1},
    // and compact group 1 so node 2 must install group 1's snapshot.
    nodes[2].set_partitioned(true);
    dbs[2]
        .put_memory(memory_record("g0_pre_snap", "u_g0_pre", 200, "g0_v2"))
        .expect("advance g0_pre_snap on node 2");
    dbs[2]
        .put_memory(memory_record("g0_post_log", "u_g0_post", 200, "g0_post_v2"))
        .expect("advance g0_post_log on node 2");

    let _ = wait_for_leader(&nodes, &[0, 1], 1);
    let g1_live_router = router_for(&nodes, 1, &[0, 1]);
    let g1_bump_idx = propose_memory(&g1_live_router, 1, "g1_after_part", "u_g1_ap", 100, "g1_ap_ok");
    wait_until(
        Duration::from_secs(10),
        "nodes 0 and 1 apply g1_after_part",
        || {
            [0usize, 1].iter().all(|&i| {
                nodes[i]
                    .shard_status(1)
                    .is_ok_and(|st| st.last_applied >= g1_bump_idx)
            })
        },
    );
    let mut g1_snap_idx = u64::MAX;
    for i in [0usize, 1] {
        g1_snap_idx = g1_snap_idx.min(
            nodes[i]
                .force_compact_snapshot(1)
                .expect("compact group 1 on active node"),
        );
    }

    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &[0, 1],
        1,
        &nodes[2],
        Duration::from_secs(10),
    );
    nodes[2].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &[0, 1],
        1,
        &nodes[2],
        g1_snap_idx,
        g1_snap_idx,
        Duration::from_secs(15),
        "node 2 installs group-1 snapshot after sequential add_shard upgrade",
    );

    // Group 1's snapshot MUST deliver `g1_pre_snap` (never dropped by shard-0 over-claiming the
    // pre-upgrade unfiltered snapshot!), `g1_post_log`, and `g1_after_part`...
    assert_eq!(
        memory_content(&dbs[2], "g1_pre_snap").as_deref(),
        Some("g1_pre_ok"),
        "sequential add_shard(0)->add_shard(1) upgrade must not let shard 0 over-claim pre-upgrade rows and hide them from group-1 snapshots"
    );
    assert_eq!(
        memory_content(&dbs[2], "g1_post_log").as_deref(),
        Some("g1_post_ok")
    );
    assert_eq!(
        memory_content(&dbs[2], "g1_after_part").as_deref(),
        Some("g1_ap_ok")
    );
    // ...AND MUST preserve node 2's newer group-0 rows (`g0_pre_snap` v200 and `g0_post_log` v200)!
    assert_eq!(
        memory_content(&dbs[2], "g0_pre_snap").as_deref(),
        Some("g0_v2"),
        "group-1 snapshot must not regress group-0 pre-upgrade row after sequential add_shard upgrade"
    );
    assert_eq!(
        memory_content(&dbs[2], "g0_post_log").as_deref(),
        Some("g0_post_v2"),
        "group-1 snapshot must not regress group-0 post-upgrade row after sequential add_shard upgrade"
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v112_plaintext_raft_state_upgrades_cleanly_under_kms_key_ring_and_ratchets_tde() {
    use trajectdb::crypto::aead::{KeyRing, is_aead_envelope};

    let dir = temp_dir("v112_kms_plaintext_raft_upgrade");
    let data_dir = dir.join("node_data");
    let kr = KeyRing::new(1, [0x4Bu8; 32]);
    let wrong_kr = KeyRing::new(1, [0x99u8; 32]);
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let canary_mem_id = "canary_v112_kms_upgrade_mem";
    let canary_span_name = "canary_v112_kms_upgrade_span";

    // Phase 1: Simulate a v1.12.0 `trajectdb serve --kms-key-file` node where the DB used `kr`
    // while `MultiRaftNodeConfig` had NO `key_ring` (writing plaintext Raft state under `data_dir`).
    {
        let mut db_cfg = DbConfig::new(&data_dir);
        db_cfg.node_id = "node-1-v112".into();
        db_cfg.auto_sketch_embeddings = false;
        db_cfg.async_secondary_indexing = false;
        db_cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open encrypted db"));

        let mut mr_cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", &data_dir);
        mr_cfg.heartbeat_ms = 35;
        mr_cfg.election_timeout_ms = 260;
        mr_cfg.snapshot_threshold = 0;
        let node = MultiRaftClusterNode::spawn(mr_cfg).expect("spawn v1.12.0 plaintext mr node");
        node.add_shard(0, HashMap::new(), db.clone(), None)
            .expect("attach shard 0");
        let _ = wait_for_leader(std::slice::from_ref(&node), &[0], 0);

        let mut topo = HashMap::new();
        topo.insert(0, replica_endpoints(std::slice::from_ref(&node), &[0], 0));
        let router = ShardLeaderRouter::with_replicas(topo, None, "localhost");
        let sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: canary_span_name.into(),
            ..Span::default()
        };
        router
            .propose_span_batch_quorum(0, vec![sp], Duration::from_secs(8))
            .expect("propose span");
        let mem_idx = propose_memory(&router, 0, canary_mem_id, "u_kms", 100, "secret_v112");
        wait_until(Duration::from_secs(8), "apply v1.12.0 entries", || {
            node.shard_status(0)
                .is_ok_and(|st| st.last_applied >= mem_idx)
        });
        node.force_compact_snapshot(0)
            .expect("compact plaintext v1.12.0 snapshot");
        // Append one more post-snapshot log entry so `raft_log.bin` is also non-empty plaintext.
        let post_idx = propose_memory(&router, 0, "post_snap_v112", "u_kms2", 100, "post_ok");
        wait_until(Duration::from_secs(8), "apply post-snapshot entry", || {
            node.shard_status(0)
                .is_ok_and(|st| st.last_applied >= post_idx)
        });
        node.stop();
    }

    let shard0_dir = data_dir.join("multi_raft").join("shard_0");
    assert!(
        !is_aead_envelope(&fs::read(shard0_dir.join("owned_traces.state")).unwrap()),
        "phase 1 must produce plaintext owned_traces.state"
    );
    assert!(
        !shard0_dir.join("raft_tde.marker").exists(),
        "phase 1 must not have raft_tde.marker"
    );

    // Phase 2: Upgrade node using the new `cmd_serve` wiring (`db.active_key_ring()` +
    // `.with_legacy_plaintext_raft_migration(true)`): must start cleanly, preserve data, and
    // rewrite all Raft state encrypted on disk with zero plaintext leakage!
    {
        let mut db_cfg = DbConfig::new(&data_dir);
        db_cfg.node_id = "node-1-upgraded".into();
        db_cfg.auto_sketch_embeddings = false;
        db_cfg.async_secondary_indexing = false;
        db_cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(db_cfg).expect("reopen encrypted db"));
        let active_kr = db.active_key_ring().expect("db must expose active_key_ring");

        let mut mr_cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", &data_dir)
            .with_key_ring(active_kr)
            .with_legacy_plaintext_raft_migration(true);
        mr_cfg.heartbeat_ms = 35;
        mr_cfg.election_timeout_ms = 260;
        mr_cfg.snapshot_threshold = 0;
        let node = MultiRaftClusterNode::spawn(mr_cfg).expect("spawn upgraded kms mr node");
        node.add_shard(0, HashMap::new(), db.clone(), None)
            .expect("upgraded node must migrate legacy plaintext Raft state under KMS");
        let _ = wait_for_leader(std::slice::from_ref(&node), &[0], 0);

        assert_eq!(
            memory_content(&db, canary_mem_id).as_deref(),
            Some("secret_v112")
        );
        assert_eq!(
            memory_content(&db, "post_snap_v112").as_deref(),
            Some("post_ok")
        );
        assert_eq!(db.get_trace_spans(&tid).expect("get migrated span").len(), 1);
        node.stop();
    }

    // Verify every persisted Raft file is now AEAD-encrypted with zero plaintext leakage.
    assert!(shard0_dir.join("raft_tde.marker").exists());
    let enc_traces = fs::read(shard0_dir.join("owned_traces.state")).unwrap();
    assert!(is_aead_envelope(&enc_traces));
    assert!(!enc_traces.windows(tid_hex.len()).any(|w| w == tid_hex.as_bytes()));
    let enc_snap = fs::read(shard0_dir.join("raft_snapshot.bin")).unwrap();
    assert_eq!(&enc_snap[0..4], b"TSNE");
    let enc_log = fs::read(shard0_dir.join("raft_log.bin")).unwrap();
    assert!(!enc_log.windows("post_snap_v112".len()).any(|w| w == b"post_snap_v112"));
    let stream_base = shard0_dir.join("snapshot_stream_v2");
    let mut checked_chunks = 0usize;
    for dir_ent in fs::read_dir(&stream_base).unwrap() {
        let p = dir_ent.unwrap().path();
        if p.is_dir() {
            for f_ent in fs::read_dir(&p).unwrap() {
                let fp = f_ent.unwrap().path();
                if fp
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("chunk_") && n.ends_with(".bin"))
                {
                    let raw = fs::read(&fp).unwrap();
                    assert!(is_aead_envelope(&raw), "migrated chunk {fp:?} must be encrypted");
                    assert!(
                        !raw.windows(canary_span_name.len())
                            .any(|w| w == canary_span_name.as_bytes()),
                        "migrated chunk {fp:?} must not leak span plaintext"
                    );
                    checked_chunks += 1;
                }
            }
        }
    }
    assert!(checked_chunks > 0, "must have verified at least one migrated chunk");

    // Phase 3: One-way TDE ratchet: wrong key AND post-migration plaintext downgrade MUST both
    // fail closed even when `with_legacy_plaintext_raft_migration(true)` is set!
    {
        let mut db_cfg = DbConfig::new(&data_dir);
        db_cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(db_cfg).expect("reopen db for ratchet check"));

        let wrong_node = MultiRaftClusterNode::spawn(
            MultiRaftNodeConfig::new(1, "127.0.0.1:0", &data_dir)
                .with_key_ring(wrong_kr)
                .with_legacy_plaintext_raft_migration(true),
        )
        .expect("spawn wrong-key node");
        assert!(
            wrong_node
                .add_shard(0, HashMap::new(), db.clone(), None)
                .is_err(),
            "wrong KMS key must fail closed on migrated Raft state"
        );
        wrong_node.stop();

        // Downgrading `owned_traces.state` back to plaintext after migration must fail closed.
        fs::write(shard0_dir.join("owned_traces.state"), format!("{tid_hex}\n")).unwrap();
        let downgrade_node = MultiRaftClusterNode::spawn(
            MultiRaftNodeConfig::new(1, "127.0.0.1:0", &data_dir)
                .with_key_ring(kr)
                .with_legacy_plaintext_raft_migration(true),
        )
        .expect("spawn downgrade-check node");
        assert!(
            downgrade_node
                .add_shard(0, HashMap::new(), db.clone(), None)
                .is_err(),
            "post-migration plaintext downgrade must fail closed once raft_tde.marker is latched"
        );
        downgrade_node.stop();
    }

    let _ = fs::remove_dir_all(&dir);
}
