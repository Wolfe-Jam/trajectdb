//! Multi-Raft integration tests for:
//! 1. Multi-action legacy relational `ALTER TABLE` sub-action step ordinals on first apply and
//!    crash-recovery replay across apply levels 1, 2, and 3.
//! 2. `ANALYZE TABLE` authorization and rolling-upgrade parity for scoped non-superuser admin
//!    roles: leader pre-checks on views and missing targets, non-halting level-3 apply on
//!    deterministic permission refusals, and exact level-1 / level-2 compatibility with prior
//!    releases.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::APPLY_LEVEL_LOG_KEY;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ReplicatedPrincipal, ShardGroupStatus,
    ShardRaftConfig, ShardRaftGroup,
};
use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry, RaftRole};
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::security::{RlsPolicy, RoleDef};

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

fn scoped_admin_principal(role: &str) -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: role.into(),
        resolved_role: Some(role.into()),
        is_admin: true,
        is_superuser: false,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: false,
        auth_method: "api_key".into(),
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

fn ch_http_sql_cmd_with_token(
    sql: &str,
    principal: ReplicatedPrincipal,
    auth_token: Option<&str>,
) -> MultiRaftCmd {
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/".into(),
        query: String::new(),
        body_b64: base64_encode(sql.as_bytes()),
        headers: BTreeMap::new(),
        auth_token: auth_token.map(str::to_string),
        principal: Some(principal),
    }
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

fn stamped_entry_bytes(cmd: &MultiRaftCmd, apply_level: Option<u32>) -> Vec<u8> {
    let mut val = cmd.to_json();
    if let Some(level) = apply_level
        && let JsonValue::Object(ref mut map) = val
    {
        map.insert(APPLY_LEVEL_LOG_KEY.into(), JsonValue::Int(level as i64));
    }
    val.to_canonical_string().into_bytes()
}

fn append_and_apply_on_follower(
    follower: &ShardRaftGroup,
    term: u64,
    prev_index: &mut u64,
    cmd: &MultiRaftCmd,
    apply_level: Option<u32>,
) -> u64 {
    let next_index = *prev_index + 1;
    let prev_term = if *prev_index == 0 { 0 } else { term };
    let entry = RaftLogEntry {
        index: next_index,
        term,
        command: stamped_entry_bytes(cmd, apply_level),
    };
    let resp = follower
        .handle_append_entries(&AppendEntriesReq {
            term,
            leader_id: 1,
            prev_log_index: *prev_index,
            prev_log_term: prev_term,
            entries: vec![entry],
            leader_commit: next_index,
        })
        .expect("handle_append_entries");
    assert!(resp.success, "AppendEntries failed at index={next_index}");
    follower
        .apply_committed()
        .unwrap_or_else(|e| panic!("follower apply_committed failed at index={next_index}: {e}"));
    *prev_index = next_index;
    next_index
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

#[test]
fn multiraft_analyze_table_scoped_admin_view_refused_on_leader_never_halts_followers() {
    let dir = make_temp_dir("analyze_view_l3");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, None, false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    wait_all_apply_level(&nodes, 3, Duration::from_secs(12));

    commit_ddl(
        &nodes,
        "CREATE TABLE payroll (id Int64, secret String) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO payroll VALUES (1, top-secret)");
    commit_ddl(&nodes, "CREATE VIEW pay_view AS SELECT * FROM payroll");
    commit_ddl(&nodes, "CREATE VIEW nested_pay_view AS SELECT * FROM pay_view");
    commit_ddl(
        &nodes,
        "CREATE TABLE allowed_tbl (id Int64, val String) ENGINE = MergeTree ORDER BY id",
    );
    let setup_idx = commit_ddl(&nodes, "INSERT INTO allowed_tbl VALUES (1, ok)");
    wait_all_applied(&nodes, setup_idx, Duration::from_secs(10));

    let ops_key = "ops-admin-secret-key-01";
    let root_key = "root-superuser-secret-key-01";
    for db in dbs.iter().flatten() {
        db.create_role(RoleDef {
            role_name: "root_su".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some(root_key.into()),
            created_ns: 1,
        })
        .expect("create root_su role");
        db.create_role(RoleDef {
            role_name: "ops_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from([
                "pay_view".to_string(),
                "nested_pay_view".to_string(),
                "allowed_tbl".to_string(),
            ]),
            api_key: Some(ops_key.into()),
            created_ns: 1,
        })
        .expect("create ops_admin role");
    }

    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    let leader_group = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .shard_group(0)
        .expect("leader shard group");

    // Case A.1: ANALYZE TABLE pay_view (REST HTTP, ClickHouse HTTP, and ExecuteDdl) must be
    // refused on the leader before committing to Raft because pay_view reads ungranted payroll.
    let err_http_view = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                "ANALYZE TABLE pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("ANALYZE TABLE pay_view must be refused on leader before Raft proposal");
    assert!(
        matches!(
            err_http_view,
            DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
        ) && err_http_view.to_string().to_ascii_lowercase().contains("permission denied"),
        "expected permission denial on leader for ANALYZE TABLE pay_view, got {err_http_view:?}"
    );

    let err_ch_view = leader_group
        .propose_cmd_local(
            ch_http_sql_cmd_with_token(
                "ANALYZE TABLE pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("ClickHouse HTTP ANALYZE TABLE pay_view must be refused on leader");
    assert!(
        matches!(
            err_ch_view,
            DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
        ) && err_ch_view.to_string().to_ascii_lowercase().contains("permission denied"),
        "expected permission denial on leader for ClickHouse HTTP ANALYZE TABLE pay_view, got {err_ch_view:?}"
    );

    let err_ddl_view = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE pay_view".into(), Some("ops_admin".into())),
            None,
        )
        .expect_err("ExecuteDdl ANALYZE TABLE pay_view must be refused on leader");
    assert!(
        matches!(
            err_ddl_view,
            DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
        ) && err_ddl_view.to_string().to_ascii_lowercase().contains("permission denied"),
        "expected permission denial on leader for ExecuteDdl ANALYZE TABLE pay_view, got {err_ddl_view:?}"
    );

    // Case A.2: Nested view reading ungranted table must also be refused on the leader.
    let err_nested = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                "ANALYZE TABLE nested_pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("ANALYZE TABLE nested_pay_view must be refused on leader");
    assert!(
        matches!(
            err_nested,
            DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
        ) && err_nested.to_string().to_ascii_lowercase().contains("permission denied"),
        "expected permission denial for nested view, got {err_nested:?}"
    );

    // Case A.3: Missing target table must be refused on the leader (both superuser and scoped admin).
    let err_missing_su = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                "ANALYZE TABLE does_not_exist",
                superuser_principal(),
                Some(root_key),
            ),
            None,
        )
        .expect_err("ANALYZE TABLE on missing table must be refused on leader");
    assert!(
        matches!(err_missing_su, DbError::NotFound(_)),
        "expected NotFound for missing ANALYZE TABLE target, got {err_missing_su:?}"
    );

    // Positive control: ANALYZE TABLE on granted table succeeds and replicates cleanly.
    let ok_idx = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            "ANALYZE TABLE allowed_tbl",
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    let tail_idx = commit_ddl(&nodes, "INSERT INTO allowed_tbl VALUES (2, healthy)");
    assert!(tail_idx > ok_idx);
    wait_all_applied(&nodes, tail_idx, Duration::from_secs(10));

    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "node {i} must never halt: {st:?}"
        );
    }
    for (i, db) in dbs.iter().flatten().enumerate() {
        let res = db
            .query("SELECT count() FROM allowed_tbl")
            .expect("count allowed_tbl");
        assert_eq!(res.rows[0][0], JsonValue::Int(2), "node {i} count mismatch");
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_analyze_table_level3_committed_permission_refusal_never_halts_follower() {
    let dir = make_temp_dir("analyze_l3_follower_refusal");
    let db_dir = dir.join("db_follower");
    let raft_dir = dir.join("raft_follower");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open follower db"));
    let peers = HashMap::from([(1u64, "127.0.0.1:1".to_string())]);
    let follower = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        2,
        "127.0.0.1:0",
        peers,
        &raft_dir,
        Arc::clone(&db),
    ))
    .expect("open follower shard group");

    let mut idx = 0u64;
    let term = 1u64;
    append_and_apply_on_follower(&follower, term, &mut idx, &MultiRaftCmd::AdoptApplyLevel { level: 3 }, Some(1));
    assert_eq!(follower.status().unwrap().apply_level, 3);

    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(
            0,
            "CREATE TABLE payroll (id Int64, secret String) ENGINE = MergeTree ORDER BY id".into(),
            None,
        ),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (1, top-secret)".into(), None),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "CREATE VIEW pay_view AS SELECT * FROM payroll".into(), None),
        Some(3),
    );

    db.create_role(RoleDef {
        role_name: "ops_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["pay_view".to_string()]),
        api_key: None,
        created_ns: 1,
    })
    .expect("create ops_admin role");

    // Even if a pipelined grant/view change causes a level-3 ANALYZE TABLE entry to commit before
    // apply-time permission denial, followers must record it cleanly and never halt (across REST
    // HTTP, ClickHouse HTTP, and ExecuteDdl).
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &http_sql_cmd("ANALYZE TABLE pay_view", scoped_admin_principal("ops_admin")),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &ch_http_sql_cmd_with_token(
            "ANALYZE TABLE pay_view FORMAT JSON",
            scoped_admin_principal("ops_admin"),
            None,
        ),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE payroll".into(), Some("ops_admin".into())),
        Some(3),
    );
    let final_idx = append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (2, still-alive)".into(), None),
        Some(3),
    );

    let st = follower.status().expect("follower status");
    assert_eq!(st.last_applied, final_idx);
    assert!(
        st.last_apply_error.is_none(),
        "level-3 follower must never halt on deterministic ANALYZE TABLE refusal: {st:?}"
    );
    assert_eq!(
        st.apply_error_count, 1,
        "expected exactly the single ExecuteDdl deterministic refusal recorded without halting: {st:?}"
    );
    let cnt = db.query("SELECT count() FROM payroll").expect("count payroll");
    assert_eq!(cnt.rows[0][0], JsonValue::Int(2));

    drop(follower);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_analyze_table_rolling_upgrade_level_1_and_level_2_parity() {
    for level in [1u32, 2u32] {
        let dir = make_temp_dir(&format!("analyze_rolling_l{level}"));
        let db_dir = dir.join("db_follower");
        let raft_dir = dir.join("raft_follower");
        let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open follower db"));
        let peers = HashMap::from([(1u64, "127.0.0.1:1".to_string())]);
        let mut scfg = ShardRaftConfig::new(
            0,
            2,
            "127.0.0.1:0",
            peers,
            &raft_dir,
            Arc::clone(&db),
        );
        scfg.apply_level_max_override = Some(level);
        scfg.preserve_downgrade = level == 1;
        let follower = ShardRaftGroup::open(scfg).expect("open follower shard group");

        let mut idx = 0u64;
        let term = 1u64;
        if level == 2 {
            append_and_apply_on_follower(
                &follower,
                term,
                &mut idx,
                &MultiRaftCmd::AdoptApplyLevel { level: 2 },
                Some(1),
            );
        }
        assert_eq!(follower.status().unwrap().apply_level, level);

        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE payroll (id Int64, secret String) ENGINE = MergeTree ORDER BY id"
                    .into(),
                None,
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (1, top-secret)".into(), None),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "CREATE VIEW pay_view AS SELECT * FROM payroll".into(), None),
            Some(level),
        );

        // Seed 2 spans in different projects so we verify level-1/2 unscoped ANALYZE TABLE spans
        // populates global table_stats with row_count = 2 (matching v1.13.2).
        for (i, proj) in [(1u8, "acme"), (2u8, "other")] {
            let mut s = Span {
                trace_id: TraceId([i; 16]),
                span_id: SpanId([i; 8]),
                step_index: 0,
                start_ns: 1_700_000_000_000_000_000 + u64::from(i) * 1_000,
                end_ns: 1_700_000_000_000_001_000 + u64::from(i) * 1_000,
                name: format!("span-{proj}"),
                user_id: proj.into(),
                ..Default::default()
            };
            s.attributes
                .insert("project_id".into(), JsonValue::String(proj.into()));
            db.ingest_span(s).expect("ingest span");
        }

        db.create_role(RoleDef {
            role_name: "ops_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["spans".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create ops_admin role");
        db.create_policy(RlsPolicy {
            policy_name: "p_ops_acme".into(),
            table_name: "*".into(),
            role_name: "ops_admin".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: 1,
        })
        .expect("create ops_admin RLS policy");

        let stamp = if level == 1 { None } else { Some(2) };
        // 1. Ungranted table ANALYZE TABLE committed by a pre-level-3 leader.
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &http_sql_cmd("ANALYZE TABLE payroll", scoped_admin_principal("ops_admin")),
            stamp,
        );
        // 2. View over ungranted table committed by a pre-level-3 leader.
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &http_sql_cmd("ANALYZE TABLE pay_view", scoped_admin_principal("ops_admin")),
            stamp,
        );
        // 3. Double-quoted identifier (`StringLit`) committed by a pre-level-3 leader.
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &http_sql_cmd(
                "ANALYZE TABLE \"payroll\"",
                scoped_admin_principal("ops_admin"),
            ),
            stamp,
        );
        // 4. RLS-bound admin ANALYZE TABLE spans at level 1/2 must run unscoped and update global
        //    table_stats with all 2 rows (matching v1.13.2).
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE spans".into(), Some("ops_admin".into())),
            stamp,
        );
        let final_idx = append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (2, after-rolling)".into(), None),
            stamp,
        );

        let st = follower.status().expect("follower status");
        assert_eq!(st.last_applied, final_idx);
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "level={level} follower must match v1.13.2 without halting: {st:?}"
        );

        let ts = db
            .query("SELECT table_name, column_name, row_count FROM table_stats")
            .expect("query table_stats");
        let has_payroll = ts.rows.iter().any(|r| {
            r.first() == Some(&JsonValue::String("payroll".into()))
                && r.get(2) == Some(&JsonValue::Int(1))
        });
        assert!(
            has_payroll,
            "level={level}: expected payroll stats populated in table_stats, got {:?}",
            ts.rows
        );
        let spans_name_cnt = ts
            .rows
            .iter()
            .find(|r| {
                r.first() == Some(&JsonValue::String("spans".into()))
                    && r.get(1) == Some(&JsonValue::String("name".into()))
            })
            .and_then(|r| r.get(2).cloned());
        assert_eq!(
            spans_name_cnt,
            Some(JsonValue::Int(2)),
            "level={level}: expected unscoped 2-row spans stats in table_stats matching v1.13.2, got {:?}",
            ts.rows
        );
        let cnt = db.query("SELECT count() FROM payroll").expect("count payroll");
        assert_eq!(cnt.rows[0][0], JsonValue::Int(2));

        drop(follower);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
