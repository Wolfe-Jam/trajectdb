//! Multi-Raft integration test for multi-action legacy relational `ALTER TABLE` sub-action
//! step ordinals on first apply and crash-recovery replay across apply levels 1, 2, and 3.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ReplicatedPrincipal, ShardGroupStatus,
    ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_mr_alter_analyze_{}_{}_{}",
        tag,
        std::process::id(),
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

fn peers_excluding(addrs: &[(u64, String)], self_id: u64) -> HashMap<u64, String> {
    addrs
        .iter()
        .filter(|&&(id, _)| id != self_id)
        .map(|(id, addr)| (*id, addr.clone()))
        .collect()
}

fn spawn_replica(
    dir: &Path,
    node_id: u64,
    addr: &str,
    all_addrs: &[(u64, String)],
    apply_level_max_override: Option<u32>,
    preserve_downgrade: bool,
) -> (Arc<MultiRaftClusterNode>, Arc<TrajectDb>) {
    let node_dir = dir.join(format!("node_{node_id}"));
    let db_dir = dir.join(format!("db_n{node_id}_s0"));
    let mut ncfg = MultiRaftNodeConfig::new(node_id, addr, &node_dir);
    ncfg.heartbeat_ms = 35;
    ncfg.election_timeout_ms = 260;
    let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn MultiRaftClusterNode");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open TrajectDb"));
    let mut scfg = ShardRaftConfig::new(
        0,
        node_id,
        node.addr().to_string(),
        peers_excluding(all_addrs, node_id),
        node_dir,
        Arc::clone(&db),
    );
    scfg.heartbeat_ms = 35;
    scfg.election_timeout_ms = 260;
    scfg.apply_level_max_override = apply_level_max_override;
    scfg.preserve_downgrade = preserve_downgrade;
    node.add_shard_with_config(scfg).expect("attach shard 0");
    (node, db)
}

fn wait_for_leader(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n_opt) in nodes.iter().enumerate() {
            let Some(n) = n_opt else {
                continue;
            };
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
                && best
                    .as_ref()
                    .is_none_or(|(_, b)| st.current_term > b.current_term)
            {
                best = Some((i, st));
            }
        }
        if let Some(found) = best {
            return found;
        }
        assert!(Instant::now() < deadline, "timed out waiting for shard 0 leader");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_all_apply_level(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    expected_level: u32,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut all_ok = true;
        for n in nodes.iter().flatten() {
            match n.shard_status(0) {
                Ok(st) if st.apply_level == expected_level && st.last_apply_error.is_none() => {}
                _ => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for apply_level={expected_level}; statuses={:?}",
            nodes
                .iter()
                .flatten()
                .map(|n| n.shard_status(0))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_all_applied(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    min_index: u64,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut all_ok = true;
        for n in nodes.iter().flatten() {
            match n.shard_status(0) {
                Ok(st) => {
                    assert!(
                        st.last_apply_error.is_none(),
                        "replica node_id={} halted apply: {:?}",
                        st.node_id,
                        st.last_apply_error
                    );
                    if st.last_applied < min_index {
                        all_ok = false;
                    }
                }
                Err(_) => {
                    all_ok = false;
                }
            }
        }
        if all_ok {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all replicas to apply index={min_index}; statuses={:?}",
            nodes
                .iter()
                .flatten()
                .map(|n| n.shard_status(0))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn superuser_principal() -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: "admin".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: true,
        auth_method: "local_open".into(),
    }
}

fn http_sql_cmd_with_token(
    sql: &str,
    principal: ReplicatedPrincipal,
    auth_token: Option<&str>,
) -> MultiRaftCmd {
    let mut body_obj = BTreeMap::new();
    body_obj.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(body_obj).to_canonical_string();
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: base64_encode(body.as_bytes()),
        headers: BTreeMap::new(),
        auth_token: auth_token.map(str::to_string),
        principal: Some(principal),
    }
}

fn http_sql_cmd(sql: &str, principal: ReplicatedPrincipal) -> MultiRaftCmd {
    http_sql_cmd_with_token(sql, principal, None)
}

fn commit_cmd(nodes: &[Option<Arc<MultiRaftClusterNode>>], cmd: MultiRaftCmd) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        match group.propose_cmd_local(cmd.clone(), None) {
            Ok(Ok((idx, term, n))) => {
                if let Ok(res) = group.wait_for_commit(idx, term, n, Duration::from_secs(6)) {
                    if let Some(status) = res.http_status {
                        assert!(
                            (200..300).contains(&status),
                            "unexpected HTTP status {status} at idx={idx}: {:?}",
                            res.http_body_b64
                        );
                    }
                    return idx;
                }
            }
            Ok(Err(_)) => {}
            Err(e) => panic!("unexpected propose_cmd_local error: {e}"),
        }
        assert!(Instant::now() < deadline, "timed out committing command");
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn commit_ddl(nodes: &[Option<Arc<MultiRaftClusterNode>>], sql: &str) -> u64 {
    commit_cmd(nodes, MultiRaftCmd::execute_ddl(0, sql.to_string(), None))
}

fn describe_column_names(db: &TrajectDb, table: &str) -> Vec<String> {
    let res = db
        .query(&format!("DESCRIBE TABLE {table}"))
        .expect("DESCRIBE TABLE");
    res.rows
        .iter()
        .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_ascii_lowercase))
        .collect()
}

#[test]
fn multiraft_legacy_relational_multi_action_alter_first_apply_and_replay_all_levels() {
    for level in [1u32, 2u32, 3u32] {
        let dir = make_temp_dir(&format!("rel_alter_l{level}"));
        let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
        let preserve_downgrade = level == 1;

        let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
        let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
        for &(id, ref addr) in &addrs {
            let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(level), preserve_downgrade);
            nodes.push(Some(node));
            dbs.push(Some(db));
        }

        wait_all_apply_level(&nodes, level, Duration::from_secs(12));

        commit_ddl(&nodes, "CREATE TABLE rel_t (id INT PRIMARY KEY, n INT)");
        let seed_idx = commit_ddl(&nodes, "INSERT INTO rel_t (id, n) VALUES (1, 10), (2, 20)");
        wait_all_applied(&nodes, seed_idx, Duration::from_secs(10));

        // 1. Multi-action ADD COLUMN on legacy relational table via ExecuteDdl.
        let alter_cols_idx = commit_ddl(&nodes, "ALTER TABLE rel_t ADD COLUMN a INT, ADD COLUMN b INT");
        wait_all_applied(&nodes, alter_cols_idx, Duration::from_secs(10));

        for (i, db) in dbs.iter().flatten().enumerate() {
            let cols = describe_column_names(db, "rel_t");
            assert!(
                cols.iter().any(|c| c == "a") && cols.iter().any(|c| c == "b"),
                "level={level} node={i}: expected both columns a and b after first apply, got {cols:?}"
            );
        }

        // 2. Multi-action UPDATE + DELETE WHERE on legacy relational table with row id=1 present
        //    via ApplyLocalHttpWrite (`POST /api/v1/query`).
        let alter_dml_idx = commit_cmd(
            &nodes,
            http_sql_cmd(
                "ALTER TABLE rel_t UPDATE n = n + 1 WHERE id = 1, DELETE WHERE id = 2",
                superuser_principal(),
            ),
        );
        wait_all_applied(&nodes, alter_dml_idx, Duration::from_secs(10));

        for (i, db) in dbs.iter().flatten().enumerate() {
            let res = db
                .query("SELECT id, n, a, b FROM rel_t ORDER BY id")
                .expect("select rel_t after multi-action UPDATE+DELETE");
            assert_eq!(
                res.rows.len(),
                1,
                "level={level} node={i}: row id=2 must be deleted by second ALTER action, got {:?}",
                res.rows
            );
            assert_eq!(res.rows[0][0], JsonValue::Int(1));
            assert_eq!(
                res.rows[0][1],
                JsonValue::Int(11),
                "level={level} node={i}: row id=1 must be incremented once to 11"
            );
        }

        // 3. Rewind a follower replica before BOTH multi-action ALTER entries, reopen it, and
        //    verify crash-recovery replay keeps both columns, keeps row id=2 deleted, and does NOT
        //    double-increment row id=1.
        let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
        let replay_idx = (leader_idx + 1) % 3;
        let replay_node_id = addrs[replay_idx].0;
        let replay_addr = addrs[replay_idx].1.clone();
        if let Some(n) = nodes[replay_idx].take() {
            n.stop();
        }
        dbs[replay_idx] = None;

        let applied_state_path = dir
            .join(format!("node_{replay_node_id}"))
            .join("multi_raft")
            .join("shard_0")
            .join("applied_index.state");
        fs::write(&applied_state_path, format!("applied_index={seed_idx}\n"))
            .expect("rewind applied_index.state");

        let (reopened_node, reopened_db) = spawn_replica(
            &dir,
            replay_node_id,
            &replay_addr,
            &addrs,
            Some(level),
            preserve_downgrade,
        );
        nodes[replay_idx] = Some(reopened_node);
        dbs[replay_idx] = Some(reopened_db);

        wait_all_applied(&nodes, alter_dml_idx, Duration::from_secs(12));
        let st = nodes[replay_idx]
            .as_ref()
            .unwrap()
            .shard_status(0)
            .expect("reopened status");
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "level={level}: replayed replica had apply error: {st:?}"
        );

        let replay_db = dbs[replay_idx].as_ref().unwrap();
        let cols = describe_column_names(replay_db, "rel_t");
        assert!(
            cols.iter().any(|c| c == "a") && cols.iter().any(|c| c == "b"),
            "level={level}: both columns a and b must persist after replay, got {cols:?}"
        );
        let res = replay_db
            .query("SELECT id, n, a, b FROM rel_t ORDER BY id")
            .expect("select rel_t after replay");
        assert_eq!(
            res.rows.len(),
            1,
            "level={level}: row id=2 must stay deleted after replay, got {:?}",
            res.rows
        );
        assert_eq!(res.rows[0][0], JsonValue::Int(1));
        assert_eq!(
            res.rows[0][1],
            JsonValue::Int(11),
            "level={level}: replay must not double-increment row id=1"
        );

        for n in nodes.drain(..).flatten() {
            n.stop();
        }
        dbs.clear();
        let _ = fs::remove_dir_all(&dir);
    }
}

