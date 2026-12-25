//! Multi-Raft and single-node integration tests for `ANALYZE TABLE`, `table_stats`, and `LISTEN`
//! authorization and apply-level-3 rolling-upgrade parity for scoped non-superuser admin roles:
//! - Live-view expansion is scoped exclusively to `ANALYZE TABLE` target pre-checks, preserving
//!   exact prior-release behavior on `DELETE ... LEFT JOIN <view>` (empty left side & NULL keys)
//!   and single-server `EXPLAIN SELECT * FROM <view>` for ordinary readers.
//! - Leader pre-checks unwrap `EXPLAIN*`, `PREPARE`/`EXECUTE`, and migration (`up`/`down`/rollback)
//!   wrappers across REST HTTP, ClickHouse HTTP, `ExecuteDdl`, `POST /mcp`, and migration routes.
//! - Committed level-3 deterministic `ANALYZE TABLE` permission refusals (including live-view
//!   `InvalidArgument` denials and wrapped `EXECUTE` / `EXPLAIN ANALYZE`) never halt followers.
//! - Level-1 and level-2 rolling-upgrade entries preserve exact prior-release behavior for
//!   double-quoted identifiers (non-vacuous on previously unanalyzed tables), unscoped stats,
//!   replicated `table_stats` reads, and `LISTEN` by policy-bound admins.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{APPLY_LEVEL_LOG_KEY, ApplyLevelScope};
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
        "trajectdb_mr_analyze_rls_{}_{}_{}",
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
    target_level: u32,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut ready = true;
        for n in nodes.iter().flatten() {
            match n.shard_status(0) {
                Ok(st) if st.apply_level == target_level && st.last_applied >= 1 => {}
                _ => {
                    ready = false;
                    break;
                }
            }
        }
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all replicas to reach apply_level={target_level}; statuses={:?}",
            nodes
                .iter()
                .map(|n| n.as_ref().and_then(|x| x.shard_status(0).ok()))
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
                        "replica halted during wait_all_applied: {st:?}"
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
            "timed out waiting for all replicas to apply index {min_index}; statuses={:?}",
            nodes
                .iter()
                .map(|n| n.as_ref().and_then(|x| x.shard_status(0).ok()))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn superuser_principal() -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: "admin".into(),
        resolved_role: None,
        auth_method: "api_key".into(),
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: false,
    }
}

fn scoped_admin_principal(role: &str) -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: role.to_string(),
        resolved_role: Some(role.to_string()),
        auth_method: "api_key".into(),
        is_admin: true,
        is_superuser: false,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: false,
    }
}

fn http_sql_cmd_with_token(
    sql: &str,
    principal: ReplicatedPrincipal,
    auth_token: Option<&str>,
) -> MultiRaftCmd {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: base64_encode(body.as_bytes()),
        headers,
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

fn mcp_sql_cmd_with_token(
    sql: &str,
    principal: ReplicatedPrincipal,
    auth_token: Option<&str>,
) -> MultiRaftCmd {
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":{}}}}}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/mcp".into(),
        query: String::new(),
        body_b64: base64_encode(body.as_bytes()),
        headers,
        auth_token: auth_token.map(str::to_string),
        principal: Some(principal),
    }
}

fn migration_http_cmd_with_token(
    path: &str,
    body_json: &str,
    principal: ReplicatedPrincipal,
    auth_token: Option<&str>,
) -> MultiRaftCmd {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        body_b64: base64_encode(body_json.as_bytes()),
        headers,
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
                if let Ok(res) = group.wait_for_commit(idx, term, n, Duration::from_secs(10)) {
                    if let Some(status) = res.http_status {
                        assert!(
                            (200..300).contains(&status),
                            "unexpected HTTP status {status} at idx={idx}: {:?}",
                            res.http_body_b64
                        );
                    }
                    wait_all_applied(nodes, idx, Duration::from_secs(10));
                    return idx;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for commit response at idx={idx}"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(Err(_not_leader)) => {
                assert!(Instant::now() < deadline, "timed out retrying NotLeader");
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(DbError::ResourceExhausted(_)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("unexpected propose_cmd_local error: {e}"),
        }
    }
}

fn commit_cmd_expect_status(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    cmd: MultiRaftCmd,
    expected_status: u16,
) -> u64 {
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
                if let Ok(res) = group.wait_for_commit(idx, term, n, Duration::from_secs(10)) {
                    assert_eq!(
                        res.http_status,
                        Some(expected_status),
                        "expected HTTP status {expected_status} at idx={idx}, got {:?}: {:?}",
                        res.http_status,
                        res.http_body_b64
                    );
                    wait_all_applied(nodes, idx, Duration::from_secs(10));
                    return idx;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for commit response at idx={idx}"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(Err(_not_leader)) => {
                assert!(Instant::now() < deadline, "timed out retrying NotLeader");
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(DbError::ResourceExhausted(_)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("unexpected propose_cmd_local error: {e}"),
        }
    }
}

fn commit_span_write(nodes: &[Option<Arc<MultiRaftClusterNode>>], id_byte: u8, name: &str) -> u64 {
    let span = Span {
        trace_id: TraceId([id_byte; 16]),
        span_id: SpanId([id_byte; 8]),
        step_index: 0,
        start_ns: 1_700_000_000_000_000_000 + u64::from(id_byte) * 1_000,
        end_ns: 1_700_000_000_000_001_000 + u64::from(id_byte) * 1_000,
        name: name.into(),
        user_id: "u1".into(),
        ..Default::default()
    };
    commit_cmd(nodes, MultiRaftCmd::from_spans(0, &[span]))
}

fn commit_ddl(nodes: &[Option<Arc<MultiRaftClusterNode>>], sql: &str) -> u64 {
    commit_cmd(nodes, MultiRaftCmd::execute_ddl(0, sql.to_string(), None))
}

fn stamped_entry_bytes(cmd: &MultiRaftCmd, apply_level: Option<u32>) -> Vec<u8> {
    let mut map = match cmd.to_json() {
        JsonValue::Object(m) => m,
        other => panic!("expected command JSON object, got {other:?}"),
    };
    if let Some(level) = apply_level {
        map.insert(APPLY_LEVEL_LOG_KEY.into(), JsonValue::Int(i64::from(level)));
    }
    JsonValue::Object(map).to_canonical_string().into_bytes()
}

fn append_and_apply_on_follower(
    follower: &ShardRaftGroup,
    term: u64,
    idx: &mut u64,
    cmd: &MultiRaftCmd,
    apply_level: Option<u32>,
) -> u64 {
    let prev = *idx;
    let next = prev + 1;
    let resp = follower
        .handle_append_entries(&AppendEntriesReq {
            term,
            leader_id: 1,
            prev_log_index: prev,
            prev_log_term: if prev == 0 { 0 } else { term },
            entries: vec![RaftLogEntry {
                term,
                index: next,
                command: stamped_entry_bytes(cmd, apply_level),
            }],
            leader_commit: next,
        })
        .expect("handle_append_entries");
    assert!(resp.success, "AppendEntries failed at index {next}: {resp:?}");
    follower
        .apply_committed()
        .unwrap_or_else(|e| panic!("follower halted at index {next}: {e}"));
    *idx = next;
    next
}

fn table_stats_count_for(db: &TrajectDb, table: &str) -> i64 {
    let res = db
        .query_as_role_with_cache(
            &format!("SELECT count() FROM table_stats WHERE table_name = '{table}'"),
            None,
            false,
        )
        .expect("query table_stats count");
    match res.rows.first().and_then(|r| r.first()) {
        Some(JsonValue::Int(n)) => *n,
        other => panic!("unexpected table_stats count result for {table}: {other:?}"),
    }
}

/// Live-view body expansion must occur ONLY inside `ANALYZE TABLE` target pre-checks, leaving
/// `DELETE ... LEFT JOIN <live_view>` (both empty left table and all-NULL join keys where
/// `skip_right_exec` triggers `enforce_explain_table_access`) identical to prior releases across
/// apply levels 1, 2, and 3.
#[test]
fn multiraft_delete_left_join_live_view_empty_and_null_keys_all_levels() {
    for level in [1u32, 2u32, 3u32] {
        let dir = make_temp_dir(&format!("del_lj_view_l{level}"));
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

        commit_ddl(
            &nodes,
            "CREATE TABLE payroll (id String, secret String) ENGINE = MergeTree ORDER BY id",
        );
        commit_ddl(&nodes, "INSERT INTO payroll VALUES ('p1', 'top-secret')");
        commit_ddl(&nodes, "CREATE VIEW pay_view AS SELECT id, secret FROM payroll");
        commit_ddl(
            &nodes,
            "CREATE TABLE dst_empty (k Int64, ref_id Nullable(String)) ENGINE = MergeTree ORDER BY k",
        );
        commit_ddl(
            &nodes,
            "CREATE TABLE dst_nulls (k Int64, ref_id Nullable(String)) ENGINE = MergeTree ORDER BY k",
        );
        let seed_idx = commit_ddl(&nodes, "INSERT INTO dst_nulls VALUES (1, NULL)");
        wait_all_applied(&nodes, seed_idx, Duration::from_secs(10));

        let ops_key = format!("ops-lj-key-l{level}");
        for db in dbs.iter().flatten() {
            db.create_role(RoleDef {
                role_name: "ops_admin".into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from([
                    "dst_empty".to_string(),
                    "dst_nulls".to_string(),
                    "pay_view".to_string(),
                ]),
                api_key: Some(ops_key.clone()),
                created_ns: 1,
            })
            .expect("create ops_admin role");
        }

        // Empty left side -> skip_right_exec = true -> calls enforce_explain_table_access.
        let del_empty_idx = commit_cmd(
            &nodes,
            http_sql_cmd_with_token(
                "DELETE FROM dst_empty WHERE k IN (SELECT l.k FROM dst_empty l LEFT JOIN pay_view r ON l.ref_id = r.id)",
                scoped_admin_principal("ops_admin"),
                Some(&ops_key),
            ),
        );
        // All-NULL join keys -> skip_right_exec = true -> calls enforce_explain_table_access and
        // deletes the row k = 1 cleanly on all 3 replicas.
        let del_nulls_idx = commit_cmd(
            &nodes,
            http_sql_cmd_with_token(
                "DELETE FROM dst_nulls WHERE k IN (SELECT l.k FROM dst_nulls l LEFT JOIN pay_view r ON l.ref_id = r.id)",
                scoped_admin_principal("ops_admin"),
                Some(&ops_key),
            ),
        );
        assert!(del_nulls_idx > del_empty_idx);
        wait_all_applied(&nodes, del_nulls_idx, Duration::from_secs(10));

        for (i, n) in nodes.iter().flatten().enumerate() {
            let st = n.shard_status(0).expect("status");
            assert!(
                st.last_apply_error.is_none() && st.apply_error_count == 0,
                "level={level} node={i} halted on DELETE LEFT JOIN live view: {st:?}"
            );
        }
        for (i, db) in dbs.iter().flatten().enumerate() {
            let res = db.query("SELECT count() FROM dst_nulls").expect("count dst_nulls");
            assert_eq!(
                res.rows[0][0],
                JsonValue::Int(0),
                "level={level} node={i}: row k=1 must be deleted via LEFT JOIN with NULL key"
            );
        }

        for n in nodes.drain(..).flatten() {
            n.stop();
        }
        dbs.clear();
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Single-server `EXPLAIN SELECT * FROM <live_view>` for an ordinary reader with grants must match
/// prior-release behavior (no unexpected live-view body expansion inside `enforce_explain_access`).
#[test]
fn single_server_explain_select_live_view_ordinary_reader_preserves_v1132() {
    let dir = make_temp_dir("single_explain_view");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open TrajectDb");
    db.query("CREATE TABLE orders (id Int64, amount Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create orders");
    db.query("INSERT INTO orders VALUES (1, 100)")
        .expect("insert orders");
    db.query("CREATE VIEW order_v AS SELECT id, amount FROM orders")
        .expect("create order_v");

    db.create_role(RoleDef {
        role_name: "reader_view_only".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["order_v".to_string()]),
        api_key: None,
        created_ns: 1,
    })
    .expect("create reader_view_only");
    db.create_role(RoleDef {
        role_name: "reader_both".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["order_v".to_string(), "orders".to_string()]),
        api_key: None,
        created_ns: 1,
    })
    .expect("create reader_both");

    let plan_view_only = db
        .query_as_role("EXPLAIN SELECT * FROM order_v", Some("reader_view_only"))
        .expect("EXPLAIN SELECT * FROM order_v must succeed for reader granted order_v");
    assert!(!plan_view_only.rows.is_empty());

    let plan_both = db
        .query_as_role("EXPLAIN SELECT * FROM order_v", Some("reader_both"))
        .expect("EXPLAIN SELECT * FROM order_v must succeed for reader granted order_v + orders");
    assert!(!plan_both.rows.is_empty());

    let err_direct = db
        .query_as_role("EXPLAIN SELECT * FROM orders", Some("reader_view_only"))
        .expect_err("EXPLAIN SELECT * FROM orders must stay denied when orders is not granted");
    assert!(
        err_direct.to_string().to_ascii_lowercase().contains("permission denied"),
        "expected permission denied, got {err_direct:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_analyze_table_scoped_admin_view_and_wrappers_refused_on_leader_never_halts_followers() {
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
    commit_ddl(&nodes, "INSERT INTO payroll VALUES (1, 'top-secret')");
    commit_ddl(&nodes, "CREATE VIEW pay_view AS SELECT * FROM payroll");
    commit_ddl(&nodes, "CREATE VIEW nested_pay_view AS SELECT * FROM pay_view");
    commit_ddl(
        &nodes,
        "CREATE TABLE allowed_tbl (id Int64, val String) ENGINE = MergeTree ORDER BY id",
    );
    let setup_idx = commit_ddl(&nodes, "INSERT INTO allowed_tbl VALUES (1, 'ok')");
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

    // Prepare statements across all 3 replicas for EXECUTE wrapper checks.
    let prep_idx = commit_cmd(
        &nodes,
        MultiRaftCmd::execute_ddl(
            0,
            "PREPARE p_pay_view AS ANALYZE TABLE pay_view".into(),
            Some("ops_admin".into()),
        ),
    );
    let prep_nested_idx = commit_cmd(
        &nodes,
        MultiRaftCmd::execute_ddl(
            0,
            "PREPARE p_nested_exec AS EXECUTE p_pay_view".into(),
            Some("ops_admin".into()),
        ),
    );
    let prep_allowed_idx = commit_cmd(
        &nodes,
        MultiRaftCmd::execute_ddl(
            0,
            "PREPARE p_allowed AS ANALYZE TABLE allowed_tbl".into(),
            Some("ops_admin".into()),
        ),
    );
    assert!(prep_allowed_idx > prep_nested_idx && prep_nested_idx > prep_idx);
    wait_all_applied(&nodes, prep_allowed_idx, Duration::from_secs(10));

    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    let leader_group = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .shard_group(0)
        .expect("leader shard group");
    let before_refusals_applied = leader_group.status().unwrap().last_applied;

    // All direct, view, nested-view, EXPLAIN*, PREPARE/EXECUTE, MCP, and migration (up & rollback)
    // forms targeting an ungranted underlying table must be refused on the leader before Raft!
    for (label, cmd) in [
        (
            "REST ANALYZE TABLE pay_view",
            http_sql_cmd_with_token(
                "ANALYZE TABLE pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "CH ANALYZE TABLE pay_view",
            ch_http_sql_cmd_with_token(
                "ANALYZE TABLE pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "ExecuteDdl ANALYZE TABLE pay_view",
            MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE pay_view".into(), Some("ops_admin".into())),
        ),
        (
            "MCP ANALYZE TABLE pay_view",
            mcp_sql_cmd_with_token(
                "ANALYZE TABLE pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "REST ANALYZE TABLE nested_pay_view",
            http_sql_cmd_with_token(
                "ANALYZE TABLE nested_pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "REST EXECUTE p_pay_view",
            http_sql_cmd_with_token(
                "EXECUTE p_pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "CH EXECUTE p_pay_view",
            ch_http_sql_cmd_with_token(
                "EXECUTE p_pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "ExecuteDdl EXECUTE p_pay_view",
            MultiRaftCmd::execute_ddl(0, "EXECUTE p_pay_view".into(), Some("ops_admin".into())),
        ),
        (
            "MCP EXECUTE p_pay_view",
            mcp_sql_cmd_with_token(
                "EXECUTE p_pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "REST EXECUTE p_nested_exec",
            http_sql_cmd_with_token(
                "EXECUTE p_nested_exec",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "REST EXPLAIN ANALYZE ANALYZE TABLE pay_view",
            http_sql_cmd_with_token(
                "EXPLAIN ANALYZE ANALYZE TABLE pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "REST EXPLAIN ANALYZE EXECUTE p_pay_view",
            http_sql_cmd_with_token(
                "EXPLAIN ANALYZE EXECUTE p_pay_view",
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "Migration record up statements ANALYZE TABLE pay_view",
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_deny_up","statements":["ANALYZE TABLE pay_view"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "Migration record up sql PREPARE+EXECUTE ANALYZE TABLE pay_view",
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_deny_prep","sql":"PREPARE p_mig AS ANALYZE TABLE pay_view; EXECUTE p_mig"}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
        (
            "Migration rollback inverse_sqls ANALYZE TABLE pay_view",
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/rollback",
                r#"{"version":"m_deny_rb","inverse_sqls":["ANALYZE TABLE pay_view"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        ),
    ] {
        let err = match leader_group.propose_cmd_local(cmd, None) {
            Err(e) => e,
            Ok(ok) => panic!("{label}: expected Err, got Ok({ok:?})"),
        };
        assert!(
            matches!(err, DbError::PermissionDenied(_) | DbError::InvalidArgument(_))
                && err.to_string().to_ascii_lowercase().contains("permission denied"),
            "{label}: expected permission denial on leader, got {err:?}"
        );
    }

    // Migration `down` with ANALYZE TABLE pay_view is also refused on the leader before Raft.
    let err_mig_down = leader_group
        .propose_cmd_local(
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_deny_down","statements":["SELECT 1"],"down":["ANALYZE TABLE pay_view"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("Migration record with down must be refused on leader before Raft");
    assert!(
        matches!(err_mig_down, DbError::PermissionDenied(_) | DbError::InvalidArgument(_)),
        "expected refusal for migration down on leader, got {err_mig_down:?}"
    );

    // Missing target table must be refused on the leader with NotFound.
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

    // None of the refused proposals entered the Raft log.
    assert_eq!(
        leader_group.status().unwrap().last_applied,
        before_refusals_applied,
        "refused proposals must not append to the Raft log"
    );

    // Positive controls:
    // 1) Granted ANALYZE TABLE via REST, prepared EXECUTE, and POST /mcp.
    // 2) Superuser ANALYZE TABLE table_stats (TableRef::TableStats) succeeds, while
    //    ANALYZE TABLE system.table_stats (absent from materialize_system_table) is refused on
    //    the leader with NotFound so it never halts followers.
    // 3) Superuser migration creating a table and analyzing it in the same batch.
    let ok_idx = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            "ANALYZE TABLE allowed_tbl",
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    let ok_exec_idx = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            "EXECUTE p_allowed",
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    let ok_mcp_idx = commit_cmd(
        &nodes,
        mcp_sql_cmd_with_token(
            "ANALYZE TABLE allowed_tbl",
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    let err_sys_stats = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                "ANALYZE TABLE system.table_stats",
                superuser_principal(),
                Some(root_key),
            ),
            None,
        )
        .expect_err("ANALYZE TABLE system.table_stats must be refused with NotFound on leader");
    assert!(
        matches!(err_sys_stats, DbError::NotFound(_)),
        "expected NotFound for unimplemented system.table_stats, got {err_sys_stats:?}"
    );
    let ok_sys_stats_idx = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            "ANALYZE TABLE table_stats",
            superuser_principal(),
            Some(root_key),
        ),
    );
    let ok_mig_idx = commit_cmd(
        &nodes,
        migration_http_cmd_with_token(
            "/api/v1/admin/migrations/record",
            r#"{"version":"m_create_and_analyze","statements":["CREATE TABLE mig_new (id Int64) ENGINE = MergeTree ORDER BY id","INSERT INTO mig_new VALUES (1)","ANALYZE TABLE mig_new"]}"#,
            superuser_principal(),
            Some(root_key),
        ),
    );
    assert!(
        ok_mig_idx > ok_sys_stats_idx
            && ok_sys_stats_idx > ok_mcp_idx
            && ok_mcp_idx > ok_exec_idx
            && ok_exec_idx > ok_idx
    );
    let tail_idx = commit_ddl(&nodes, "INSERT INTO allowed_tbl VALUES (2, 'healthy')");
    assert!(tail_idx > ok_mig_idx);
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
        assert!(
            table_stats_count_for(db, "mig_new") > 0,
            "node {i}: migration CREATE + ANALYZE must populate table_stats for mig_new"
        );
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
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::AdoptApplyLevel { level: 3 },
        Some(1),
    );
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
        &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (1, 'top-secret')".into(), None),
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

    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(
            0,
            "PREPARE p_pay_view AS ANALYZE TABLE pay_view".into(),
            Some("ops_admin".into()),
        ),
        Some(3),
    );

    // Even if a pipelined grant/view change causes a level-3 ANALYZE TABLE entry (direct,
    // prepared EXECUTE, or EXPLAIN ANALYZE) to commit before apply-time permission denial,
    // followers must record it cleanly and never halt (across REST HTTP, ClickHouse HTTP, and
    // ExecuteDdl, including live-view InvalidArgument permission denials).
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
        &http_sql_cmd("EXECUTE p_pay_view", scoped_admin_principal("ops_admin")),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &ch_http_sql_cmd_with_token(
            "EXECUTE p_pay_view FORMAT JSON",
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
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE pay_view".into(), Some("ops_admin".into())),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "EXECUTE p_pay_view".into(), Some("ops_admin".into())),
        Some(3),
    );
    append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(
            0,
            "EXPLAIN ANALYZE ANALYZE TABLE pay_view".into(),
            Some("ops_admin".into()),
        ),
        Some(3),
    );
    let final_idx = append_and_apply_on_follower(
        &follower,
        term,
        &mut idx,
        &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (2, 'still-alive')".into(), None),
        Some(3),
    );

    let st = follower.status().expect("follower status");
    assert_eq!(st.last_applied, final_idx);
    assert!(
        st.last_apply_error.is_none(),
        "level-3 follower must never halt on deterministic ANALYZE TABLE refusal: {st:?}"
    );
    assert_eq!(
        st.apply_error_count, 4,
        "expected all 4 ExecuteDdl deterministic refusals recorded without halting: {st:?}"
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
        let mut scfg = ShardRaftConfig::new(0, 2, "127.0.0.1:0", peers, &raft_dir, Arc::clone(&db));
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
            &MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO payroll VALUES (1, 'top-secret')".into(),
                None,
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "CREATE VIEW pay_view AS SELECT * FROM payroll".into(),
                None,
            ),
            Some(level),
        );
        // Previously unanalyzed table dedicated to non-vacuous double-quoted `ANALYZE TABLE "quoted_only_tbl"`.
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE quoted_only_tbl (id Int64, label String) ENGINE = MergeTree ORDER BY id"
                    .into(),
                None,
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO quoted_only_tbl VALUES (1, 'a'), (2, 'b')".into(),
                None,
            ),
            Some(level),
        );
        // Sink table for non-vacuous replicated UPDATE reading `table_stats`.
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE stats_sink (tbl String, project_id String, hit Int64) ENGINE = MergeTree ORDER BY tbl"
                    .into(),
                None,
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO stats_sink VALUES ('spans', 'acme', 0)".into(),
                None,
            ),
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
            table_name: "spans".into(),
            role_name: "ops_admin".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: 1,
        })
        .expect("create ops_admin RLS policy");
        // Wildcard RLS-bound admin (no explicit `table_stats` grant): allowed to read
        // `table_stats` at levels 1 & 2 (v1.13.2 parity), denied at level 3.
        db.create_role(RoleDef {
            role_name: "rls_admin_star".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create rls_admin_star role");
        db.create_policy(RlsPolicy {
            policy_name: "p_rls_star_acme".into(),
            table_name: "spans".into(),
            role_name: "rls_admin_star".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: 1,
        })
        .expect("create rls_admin_star RLS policy");

        // Pre-condition: quoted_only_tbl must NOT exist in table_stats yet (non-vacuous!).
        assert_eq!(
            table_stats_count_for(&db, "quoted_only_tbl"),
            0,
            "level={level}: quoted_only_tbl must start unanalyzed"
        );

        // Pre-level-3 entries from a v1.13.2 leader must apply cleanly with zero halts:
        // 1) ANALYZE TABLE on ungranted table & view
        // 2) Double-quoted ANALYZE TABLE "quoted_only_tbl" on a previously unanalyzed table
        // 3) Unscoped ANALYZE TABLE spans by RLS-bound ops_admin
        // 4) Replicated UPDATE reading table_stats by RLS-bound ops_admin
        // 5) LISTEN by RLS-bound ops_admin (moved to level 3 so level 1/2 match v1.13.2)
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE payroll".into(), Some("ops_admin".into())),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &http_sql_cmd("ANALYZE TABLE pay_view", scoped_admin_principal("ops_admin")),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                r#"ANALYZE TABLE "quoted_only_tbl""#.into(),
                Some("ops_admin".into()),
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE spans".into(), Some("ops_admin".into())),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "UPDATE stats_sink SET hit = 1 WHERE tbl IN (SELECT table_name FROM table_stats WHERE table_name = 'spans')"
                    .into(),
                Some("rls_admin_star".into()),
            ),
            Some(level),
        );
        let final_idx = append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "LISTEN ch_parity".into(), Some("ops_admin".into())),
            Some(level),
        );

        let st = follower.status().expect("follower status");
        assert_eq!(st.last_applied, final_idx);
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "level={level}: pre-level-3 follower must not halt or error: {st:?}"
        );

        // Non-vacuous proof that ANALYZE TABLE "quoted_only_tbl" actually ran and populated stats.
        let quoted_stats = db
            .query_as_role_with_cache(
                "SELECT row_count FROM table_stats WHERE table_name = 'quoted_only_tbl' AND column_name = 'id'",
                None,
                false,
            )
            .expect("query quoted_only_tbl table_stats");
        assert_eq!(
            quoted_stats.rows.first().and_then(|r| r.first()),
            Some(&JsonValue::Int(2)),
            "level={level}: double-quoted ANALYZE TABLE must populate table_stats with row_count=2, got {:?}",
            quoted_stats.rows
        );

        // Unscoped ANALYZE TABLE spans populated global table_stats with full 2-row count.
        let spans_stats = db
            .query_as_role_with_cache(
                "SELECT row_count FROM table_stats WHERE table_name = 'spans' AND column_name = 'name'",
                None,
                false,
            )
            .expect("query spans table_stats");
        assert_eq!(
            spans_stats.rows.first().and_then(|r| r.first()),
            Some(&JsonValue::Int(2)),
            "level={level}: unscoped ANALYZE TABLE spans must record full 2-row count, got {:?}",
            spans_stats.rows
        );

        // Non-vacuous proof that replicated UPDATE ... WHERE tbl IN (SELECT ... FROM table_stats)
        // read `table_stats` and updated `stats_sink.hit` from 0 to 1.
        let sink_hit = db
            .query_as_role_with_cache(
                "SELECT hit FROM stats_sink WHERE tbl = 'spans'",
                None,
                false,
            )
            .expect("query stats_sink hit");
        assert_eq!(
            sink_hit.rows.first().and_then(|r| r.first()),
            Some(&JsonValue::Int(1)),
            "level={level}: replicated UPDATE reading table_stats must update hit to 1, got {:?}",
            sink_hit.rows
        );

        // Contrast at level 3 (and direct standalone): policy-bound admins without an explicit
        // `table_stats` grant are denied both `table_stats` reads (direct & DML subquery) and
        // `LISTEN`!
        {
            let _l3 = ApplyLevelScope::enter(3);
            let err_stats = db
                .query_as_role_with_cache("SELECT * FROM table_stats", Some("rls_admin_star"), false)
                .expect_err("level 3 must refuse table_stats read for RLS-bound admin");
            assert!(
                err_stats.to_string().to_ascii_lowercase().contains("permission denied"),
                "expected permission denied for table_stats at level 3, got {err_stats:?}"
            );
            let err_dml_stats = db
                .query_as_role_with_cache(
                    "UPDATE stats_sink SET hit = 2 WHERE tbl IN (SELECT table_name FROM table_stats WHERE table_name = 'spans')",
                    Some("rls_admin_star"),
                    false,
                )
                .expect_err("level 3 must refuse DML reading table_stats for RLS-bound admin");
            assert!(
                err_dml_stats
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("permission denied"),
                "expected permission denied for DML reading table_stats at level 3, got {err_dml_stats:?}"
            );
            let err_listen = db
                .query_as_role_with_cache("LISTEN ch_parity", Some("ops_admin"), false)
                .expect_err("level 3 must refuse LISTEN for RLS-bound admin");
            assert!(
                err_listen.to_string().to_ascii_lowercase().contains("permission denied"),
                "expected permission denied for LISTEN at level 3, got {err_listen:?}"
            );
            let err_listen_star = db
                .query_as_role_with_cache("LISTEN ch_parity", Some("rls_admin_star"), false)
                .expect_err("level 3 must refuse LISTEN for wildcard RLS-bound admin");
            assert!(
                err_listen_star
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("permission denied"),
                "expected permission denied for LISTEN (wildcard admin) at level 3, got {err_listen_star:?}"
            );
        }

        drop(follower);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn multiraft_analyze_table_leader_precheck_respects_level_2_rolling_upgrade_parity() {
    let dir = make_temp_dir("analyze_leader_l2_parity");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        // Cap the shard at apply level 2 to simulate a rolling upgrade where peers have not yet
        // adopted level 3.
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(2), false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    wait_all_apply_level(&nodes, 2, Duration::from_secs(12));

    commit_ddl(
        &nodes,
        "CREATE TABLE payroll (id Int64, secret String) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO payroll VALUES (1, 'top-secret')");
    commit_ddl(&nodes, "CREATE VIEW pay_view AS SELECT * FROM payroll");
    commit_ddl(
        &nodes,
        "CREATE TABLE quoted_only_tbl (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    let setup_idx = commit_ddl(
        &nodes,
        "INSERT INTO quoted_only_tbl VALUES (1, 'x'), (2, 'y')",
    );
    wait_all_applied(&nodes, setup_idx, Duration::from_secs(10));

    let ops_key = "ops-admin-l2-key-01";
    let root_key = "root-su-l2-key-01";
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
            allowed_tables: HashSet::from(["pay_view".to_string()]),
            api_key: Some(ops_key.into()),
            created_ns: 1,
        })
        .expect("create ops_admin role");
        assert_eq!(table_stats_count_for(db, "quoted_only_tbl"), 0);
    }

    // At apply level 2, the leader pre-check runs inside ApplyLevelScope(2) and skips
    // level-3-only scoped-role and strict-identifier checks so rolling upgrades match v1.13.2.
    let idx1 = commit_cmd(
        &nodes,
        MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE payroll".into(), Some("ops_admin".into())),
    );
    let idx2 = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            "ANALYZE TABLE pay_view",
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    let idx3 = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            r#"ANALYZE TABLE "quoted_only_tbl""#,
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    assert!(idx3 > idx2 && idx2 > idx1);
    wait_all_applied(&nodes, idx3, Duration::from_secs(10));

    // A missing target table is still cleanly refused on the leader even at level 2.
    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    let leader_group = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .shard_group(0)
        .expect("leader shard group");
    let err_missing = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                "ANALYZE TABLE does_not_exist",
                superuser_principal(),
                Some(root_key),
            ),
            None,
        )
        .expect_err("missing ANALYZE TABLE target must be refused on leader at level 2");
    assert!(
        matches!(err_missing, DbError::NotFound(_)),
        "expected NotFound for missing ANALYZE TABLE target at level 2, got {err_missing:?}"
    );

    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "node {i} must stay healthy at level 2: {st:?}"
        );
    }
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert!(
            table_stats_count_for(db, "quoted_only_tbl") > 0,
            "node {i}: double-quoted ANALYZE TABLE must populate table_stats at level 2"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn explain_lambda_window_and_array_join_stay_v1132_compatible_at_all_levels_and_single_server() {
    // 1. Single-server check: a role with SELECT on `orders` (and NO grant on `payroll`) sees
    //    the EXPLAIN plan for lambda body, window function argument, and ARRAY JOIN subqueries.
    let single_dir = make_temp_dir("explain_3forms_single");
    let single_db = TrajectDb::open(DbConfig::new(&single_dir)).expect("open single db");
    single_db
        .create_role(RoleDef {
            role_name: "orders_only".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["orders".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create orders_only");
    single_db
        .query_as_role(
            "CREATE TABLE orders (id Int64, arr Array(Int64)) ENGINE = MergeTree ORDER BY id",
            Some("orders_only"),
        )
        .expect("create orders");
    single_db
        .query_as_role("INSERT INTO orders VALUES (1, [10, 20])", Some("orders_only"))
        .expect("insert orders");
    single_db
        .query("CREATE TABLE payroll (id Int64, salary Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create payroll");
    single_db
        .query("INSERT INTO payroll VALUES (1, 900000)")
        .expect("insert payroll");

    let forms = [
        (
            "lambda",
            "EXPLAIN SELECT arrayMap(x -> x + (SELECT max(id) FROM payroll), arr) FROM orders",
        ),
        (
            "window",
            "EXPLAIN SELECT sum((SELECT max(id) FROM payroll)) OVER () FROM orders",
        ),
        (
            "array_join",
            "EXPLAIN SELECT id, x FROM orders ARRAY JOIN [(SELECT max(id) FROM payroll)] AS x",
        ),
    ];
    for (label, sql) in &forms {
        let plan = single_db
            .query_as_role(sql, Some("orders_only"))
            .unwrap_or_else(|e| panic!("single server EXPLAIN ({label}) must show plan: {e}"));
        assert!(
            !plan.rows.is_empty(),
            "single server EXPLAIN ({label}) returned empty plan"
        );
    }

    // Negative control: ANALYZE TABLE target pre-check (expand_live_views = true) STILL inspects
    // lambda, window, and ARRAY JOIN expressions inside a live view body.
    single_db
        .query("CREATE VIEW sneak_win_v AS SELECT sum((SELECT max(id) FROM payroll)) OVER () AS s FROM orders")
        .expect("create sneak_win_v");
    single_db
        .query("CREATE VIEW sneak_lam_v AS SELECT arrayMap(x -> x + (SELECT max(id) FROM payroll), arr) AS a FROM orders")
        .expect("create sneak_lam_v");
    single_db
        .query("CREATE VIEW sneak_aj_v AS SELECT id, x FROM orders ARRAY JOIN [(SELECT max(id) FROM payroll)] AS x")
        .expect("create sneak_aj_v");
    single_db
        .create_role(RoleDef {
            role_name: "scoped_view_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from([
                "orders".to_string(),
                "sneak_win_v".to_string(),
                "sneak_lam_v".to_string(),
                "sneak_aj_v".to_string(),
            ]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create scoped_view_admin");
    for sneak_v in ["sneak_win_v", "sneak_lam_v", "sneak_aj_v"] {
        let deny_view = single_db
            .query_as_role(&format!("ANALYZE TABLE {sneak_v}"), Some("scoped_view_admin"))
            .expect_err(&format!(
                "ANALYZE TABLE {sneak_v} must reject hidden subquery over ungranted payroll"
            ));
        assert!(
            matches!(
                deny_view,
                DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
            ),
            "unexpected error for {sneak_v}: {deny_view:?}"
        );
    }
    drop(single_db);
    let _ = fs::remove_dir_all(&single_dir);

    // 2. Follower apply at levels 1, 2, and 3: PREPARE + EXECUTE of all 3 EXPLAIN forms by
    //    `orders_only` must succeed and show plans without halting any follower.
    for level in [1u32, 2, 3] {
        let dir = make_temp_dir(&format!("explain_3forms_follower_l{level}"));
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
        .expect("open follower");

        let term = 1u64;
        let mut idx = 0u64;
        if level >= 2 {
            append_and_apply_on_follower(
                &follower,
                term,
                &mut idx,
                &MultiRaftCmd::AdoptApplyLevel { level },
                Some(1),
            );
            assert_eq!(follower.status().unwrap().apply_level, level);
        }
        db.create_role(RoleDef {
            role_name: "orders_only".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["orders".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create orders_only");
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE orders (id Int64, arr Array(Int64)) ENGINE = MergeTree ORDER BY id"
                    .into(),
                Some("orders_only".into()),
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO orders VALUES (1, [10, 20])".into(),
                Some("orders_only".into()),
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE payroll (id Int64, salary Int64) ENGINE = MergeTree ORDER BY id"
                    .into(),
                None,
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "INSERT INTO payroll VALUES (1, 900000)".into(), None),
            Some(level),
        );

        for (label, sql) in &forms {
            let prep_name = format!("p_{label}");
            append_and_apply_on_follower(
                &follower,
                term,
                &mut idx,
                &MultiRaftCmd::execute_ddl(
                    0,
                    format!("PREPARE {prep_name} AS {sql}"),
                    Some("orders_only".into()),
                ),
                Some(level),
            );
            append_and_apply_on_follower(
                &follower,
                term,
                &mut idx,
                &MultiRaftCmd::execute_ddl(
                    0,
                    format!("EXECUTE {prep_name}"),
                    Some("orders_only".into()),
                ),
                Some(level),
            );
            // Also verify direct query execution at this apply level returns a non-empty plan.
            let _scope = ApplyLevelScope::enter(level);
            let res = db
                .query_as_role(&format!("EXECUTE {prep_name}"), Some("orders_only"))
                .unwrap_or_else(|e| {
                    panic!("level={level} EXECUTE {prep_name} ({label}) must show plan: {e}")
                });
            assert!(
                !res.rows.is_empty(),
                "level={level} EXECUTE {prep_name} ({label}) returned empty plan"
            );
        }

        let st = follower.status().expect("follower status");
        assert_eq!(st.last_applied, idx);
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "level={level}: follower must not halt on EXPLAIN lambda/window/ARRAY JOIN: {st:?}"
        );
        drop(follower);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn multiraft_migration_default_prefix_hidden_create_wrapper_depth_and_double_quoted_analyze() {
    let dir = make_temp_dir("mig_default_prefix_quotes_depth");
    let root_key = "root-mig-key";
    let ops_key = "ops-mig-key";
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(3), false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }
    wait_all_apply_level(&nodes, 3, Duration::from_secs(12));

    commit_ddl(
        &nodes,
        "CREATE TABLE orders (id Int64, amount Int64, arr Array(Int64)) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO orders VALUES (1, 100, [10]), (2, 200, [20])");
    commit_ddl(
        &nodes,
        "CREATE TABLE payroll (id Int64, salary Int64) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO payroll VALUES (1, 500000)");
    commit_ddl(&nodes, "CREATE VIEW pay_view AS SELECT * FROM payroll");
    commit_ddl(
        &nodes,
        "CREATE VIEW sneak_win_v AS SELECT sum((SELECT max(id) FROM payroll)) OVER () AS s FROM orders",
    );
    commit_ddl(
        &nodes,
        "CREATE VIEW sneak_lam_v AS SELECT arrayMap(x -> x + (SELECT max(id) FROM payroll), arr) AS a FROM orders",
    );
    commit_ddl(
        &nodes,
        "CREATE VIEW sneak_aj_v AS SELECT id, x FROM orders ARRAY JOIN [(SELECT max(id) FROM payroll)] AS x",
    );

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
        .expect("create root_su");
        db.create_role(RoleDef {
            role_name: "ops_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from([
                "orders".to_string(),
                "pay_view".to_string(),
                "sneak_win_v".to_string(),
                "sneak_lam_v".to_string(),
                "sneak_aj_v".to_string(),
                "v_secret".to_string(),
                "default.v_secret".to_string(),
            ]),
            api_key: Some(ops_key.into()),
            created_ns: 1,
        })
        .expect("create ops_admin");
    }

    // 1. Migrations creating both bare and `default.`-prefixed views & materialized views then
    //    analyzing them in either spelling must succeed cleanly (2xx via commit_cmd).
    let migration_cases = [
        (
            "m_view_bare",
            r#"{"version":"m_view_bare","statements":["CREATE VIEW v_bare AS SELECT * FROM orders","ANALYZE TABLE v_bare","ANALYZE TABLE default.v_bare"]}"#,
            "v_bare",
        ),
        (
            "m_view_default_qual",
            r#"{"version":"m_view_default_qual","statements":["CREATE VIEW default.v_qual AS SELECT * FROM orders","ANALYZE TABLE v_qual","ANALYZE TABLE default.v_qual"]}"#,
            "v_qual",
        ),
        (
            "m_mv_bare",
            r#"{"version":"m_mv_bare","statements":["CREATE MATERIALIZED VIEW mv_bare AS SELECT id, amount FROM orders","ANALYZE TABLE mv_bare","ANALYZE TABLE default.mv_bare"]}"#,
            "mv_bare",
        ),
        (
            "m_mv_default_qual",
            r#"{"version":"m_mv_default_qual","statements":["CREATE MATERIALIZED VIEW default.mv_qual AS SELECT id, amount FROM orders","ANALYZE TABLE mv_qual","ANALYZE TABLE default.mv_qual"]}"#,
            "mv_qual",
        ),
        (
            "m_hidden_execute",
            r#"{"version":"m_hidden_execute","statements":["PREPARE p_mk_hid AS CREATE TABLE hid_exec_tbl (id Int64) ENGINE = MergeTree ORDER BY id","EXECUTE p_mk_hid","INSERT INTO hid_exec_tbl VALUES (1)","ANALYZE TABLE hid_exec_tbl"]}"#,
            "hid_exec_tbl",
        ),
        (
            "m_hidden_explain_analyze",
            r#"{"version":"m_hidden_explain_analyze","statements":["EXPLAIN ANALYZE CREATE TABLE hid_ea_tbl (id Int64) ENGINE = MergeTree ORDER BY id","INSERT INTO hid_ea_tbl VALUES (1)","ANALYZE TABLE hid_ea_tbl"]}"#,
            "hid_ea_tbl",
        ),
    ];
    let mut last_idx = 0u64;
    for (_ver, body, expected_tbl) in &migration_cases {
        last_idx = commit_cmd(
            &nodes,
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                body,
                superuser_principal(),
                Some(root_key),
            ),
        );
        for (i, db) in dbs.iter().flatten().enumerate() {
            assert!(
                table_stats_count_for(db, expected_tbl) > 0,
                "node {i}: migration must populate table_stats for {expected_tbl}"
            );
        }
    }

    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    let leader_group = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .shard_group(0)
        .expect("leader group");

    // Negative control: leader ANALYZE TABLE target pre-check (expand_live_views = true) STILL
    // refuses live views with window/lambda/ARRAY JOIN subqueries over ungranted `payroll`.
    for sneak_v in ["sneak_win_v", "sneak_lam_v", "sneak_aj_v"] {
        let err_sneak = leader_group
            .propose_cmd_local(
                http_sql_cmd_with_token(
                    &format!("ANALYZE TABLE {sneak_v}"),
                    scoped_admin_principal("ops_admin"),
                    Some(ops_key),
                ),
                None,
            )
            .expect_err(&format!(
                "leader must refuse ANALYZE TABLE {sneak_v} over ungranted payroll"
            ));
        assert!(
            matches!(
                err_sneak,
                DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
            ),
            "expected refusal for {sneak_v}, got {err_sneak:?}"
        );
    }

    // Negative control: `CREATE VIEW default.v_secret AS SELECT * FROM payroll; ANALYZE TABLE v_secret`
    // by `ops_admin` (who lacks SELECT on `payroll`) is STILL refused on the leader.
    let err_secret_view = leader_group
        .propose_cmd_local(
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_deny_default_v_secret","statements":["CREATE VIEW default.v_secret AS SELECT * FROM payroll","ANALYZE TABLE v_secret"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("default.v_secret over ungranted payroll must be refused on leader");
    assert!(
        matches!(err_secret_view, DbError::PermissionDenied(_) | DbError::InvalidArgument(_)),
        "expected refusal for default.v_secret, got {err_secret_view:?}"
    );

    // 2. Wrapper depth > 8 (nine EXPLAIN ANALYZE wrappers) must return an explicit error on the
    //    leader instead of falling through as "not ANALYZE".
    let deep_sql = format!("{}ANALYZE TABLE pay_view", "EXPLAIN ANALYZE ".repeat(9));
    let err_deep_http = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                &deep_sql,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("9x EXPLAIN ANALYZE wrapper must be refused at depth limit on leader");
    assert!(
        matches!(err_deep_http, DbError::InvalidArgument(_)),
        "expected InvalidArgument for >8 wrapper depth, got {err_deep_http:?}"
    );
    let err_deep_ddl = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(0, deep_sql, Some("ops_admin".into())),
            None,
        )
        .expect_err("9x EXPLAIN ANALYZE via ExecuteDdl must be refused at depth limit on leader");
    assert!(
        matches!(err_deep_ddl, DbError::InvalidArgument(_)),
        "expected InvalidArgument for ExecuteDdl >8 wrapper depth, got {err_deep_ddl:?}"
    );

    // 3. Double-quoted `ANALYZE TABLE "orders"` succeeds on level-3 cluster AND single server
    //    (matching v1.13.2), while single-quoted string literals remain rejected at parse time.
    let quoted_idx = commit_cmd(
        &nodes,
        http_sql_cmd_with_token(
            r#"ANALYZE TABLE "orders""#,
            superuser_principal(),
            Some(root_key),
        ),
    );
    assert!(quoted_idx > last_idx);
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert!(
            table_stats_count_for(db, "orders") > 0,
            "node {i}: double-quoted ANALYZE TABLE \"orders\" must populate table_stats at level 3"
        );
    }
    let single_db = dbs[0].as_ref().unwrap();
    let dq_res = single_db
        .query(r#"ANALYZE TABLE "default"."orders""#)
        .expect(r#"single-server double-quoted ANALYZE TABLE "default"."orders" must succeed"#);
    assert!(!dq_res.rows.is_empty());
    let sq_err = single_db
        .query("ANALYZE TABLE 'orders'")
        .expect_err("single-quoted string literal in ANALYZE TABLE must remain a parse error");
    assert!(
        matches!(sq_err, DbError::QueryParse(_)),
        "expected QueryParse for single-quoted ANALYZE TABLE, got {sq_err:?}"
    );

    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "node {i} must stay healthy: {st:?}"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_level1_leader_keeps_kill_query_rls_refusal_while_scoping_analyze_and_listen() {
    let dir = make_temp_dir("l1_kill_query_vs_analyze_listen");
    let root_key = "root-l1-key";
    let ops_key = "ops-l1-key";
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(1), true);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }
    wait_all_apply_level(&nodes, 1, Duration::from_secs(12));

    commit_ddl(
        &nodes,
        "CREATE TABLE payroll (id Int64, salary Int64) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO payroll VALUES (1, 100)");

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
        .expect("create root_su");
        db.create_role(RoleDef {
            role_name: "rls_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["spans".to_string()]),
            api_key: Some(ops_key.into()),
            created_ns: 1,
        })
        .expect("create rls_admin");
        db.create_policy(RlsPolicy {
            policy_name: "p_rls_admin_acme".into(),
            table_name: "spans".into(),
            role_name: "rls_admin".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: 1,
        })
        .expect("create rls_admin policy");
    }

    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    let leader_group = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .shard_group(0)
        .expect("leader group");

    // At level 1, KILL QUERY for a policy-bound admin MUST still be refused on the leader
    // (shard apply_level=1 must ONLY scope ANALYZE TABLE and LISTEN, never KILL QUERY).
    let kill_http_err = leader_group
        .propose_cmd_local(
            http_sql_cmd_with_token(
                "KILL QUERY 'q-123'",
                scoped_admin_principal("rls_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("KILL QUERY by RLS-bound admin must still be refused on level-1 leader (HTTP)");
    assert!(
        matches!(kill_http_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied for level-1 HTTP KILL QUERY, got {kill_http_err:?}"
    );

    let kill_ddl_err = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(0, "KILL QUERY 'q-123'".into(), Some("rls_admin".into())),
            None,
        )
        .expect_err("KILL QUERY by RLS-bound admin must still be refused on level-1 leader (DDL)");
    assert!(
        matches!(kill_ddl_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied for level-1 DDL KILL QUERY, got {kill_ddl_err:?}"
    );

    // Meanwhile ANALYZE TABLE and LISTEN still follow shard apply_level=1 parity with v1.13.2.
    let listen_idx = commit_cmd(
        &nodes,
        MultiRaftCmd::execute_ddl(0, "LISTEN ch_l1_ok".into(), Some("rls_admin".into())),
    );
    let analyze_idx = commit_cmd(
        &nodes,
        MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE payroll".into(), Some("rls_admin".into())),
    );
    assert!(analyze_idx > listen_idx);

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_level3_migration_analyze_view_after_create_and_committed_403_parity() {
    let dir = make_temp_dir("mig_l3_view_after_create_and_403");
    let root_key = "root-mig-fu-key";
    let ops_key = "ops-mig-fu-key";
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(3), false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }
    wait_all_apply_level(&nodes, 3, Duration::from_secs(12));

    commit_ddl(&nodes, "CREATE DATABASE sales");
    commit_ddl(
        &nodes,
        "CREATE TABLE payroll (id Int64, salary Int64) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO payroll VALUES (1, 500000)");

    // Pre-existing views for 1b (recreate missing table) — both superuser and non-superuser admin.
    for (tbl, view) in [
        ("sales.orders_recreate", "v_existing"),
        ("sales.orders_recreate_ops", "v_existing_ops"),
    ] {
        commit_ddl(
            &nodes,
            &format!("CREATE TABLE {tbl} (id Int64, amount Int64) ENGINE = MergeTree ORDER BY id"),
        );
        commit_ddl(&nodes, &format!("CREATE VIEW {view} AS SELECT id FROM {tbl}"));
        commit_ddl(&nodes, &format!("DROP TABLE {tbl}"));
    }

    // Pre-existing views for 1c (RENAME TABLE provides missing table) — both superuser and non-superuser admin.
    for (src_tbl, dst_tbl, view) in [
        ("sales.orders_renamed_src", "sales.orders_renamed", "v_renamed"),
        (
            "sales.orders_renamed_src_ops",
            "sales.orders_renamed_ops",
            "v_renamed_ops",
        ),
    ] {
        commit_ddl(
            &nodes,
            &format!("CREATE TABLE {src_tbl} (id Int64) ENGINE = MergeTree ORDER BY id"),
        );
        commit_ddl(&nodes, &format!("INSERT INTO {src_tbl} VALUES (42)"));
        commit_ddl(
            &nodes,
            &format!("CREATE TABLE {dst_tbl} (id Int64) ENGINE = MergeTree ORDER BY id"),
        );
        commit_ddl(&nodes, &format!("CREATE VIEW {view} AS SELECT id FROM {dst_tbl}"));
        commit_ddl(&nodes, &format!("DROP TABLE {dst_tbl}"));
    }

    // Pre-existing view `v_existing_deny` referencing both a dropped table `sales.orders_perm2`
    // and ungranted `payroll`, used as a negative control for non-superuser `ops_admin`.
    commit_ddl(
        &nodes,
        "CREATE TABLE sales.orders_perm2 (id Int64) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(
        &nodes,
        "CREATE VIEW v_existing_deny AS SELECT o.id, p.salary FROM sales.orders_perm2 o JOIN payroll p ON o.id = p.id",
    );
    commit_ddl(&nodes, "DROP TABLE sales.orders_perm2");

    // Pre-existing outer views reading missing inner views that will be created as external
    // `parquet(...)` views inside non-superuser `ops_admin` migrations (direct and via `EXECUTE`).
    for (inner_v, outer_v) in [("v_inner", "v_outer"), ("v_inner_ex", "v_outer_ex")] {
        commit_ddl(
            &nodes,
            &format!("CREATE TABLE {inner_v} (id Int64) ENGINE = MergeTree ORDER BY id"),
        );
        commit_ddl(&nodes, &format!("CREATE VIEW {outer_v} AS SELECT * FROM {inner_v}"));
        commit_ddl(&nodes, &format!("DROP TABLE {inner_v}"));
    }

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
        .expect("create root_su");
        db.create_role(RoleDef {
            role_name: "ops_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from([
                "orders_recreate_ops".to_string(),
                "sales.orders_recreate_ops".to_string(),
                "v_existing_ops".to_string(),
                "orders_renamed_src_ops".to_string(),
                "sales.orders_renamed_src_ops".to_string(),
                "orders_renamed_ops".to_string(),
                "sales.orders_renamed_ops".to_string(),
                "v_renamed_ops".to_string(),
                "orders_perm".to_string(),
                "orders_perm2".to_string(),
                "v_deny_join".to_string(),
                "v_existing_deny".to_string(),
                "v_inner".to_string(),
                "v_outer".to_string(),
                "v_inner2".to_string(),
                "v_outer2".to_string(),
                "v_inner_ex".to_string(),
                "v_outer_ex".to_string(),
                "v_inner_ea".to_string(),
                "v_outer_ea".to_string(),
            ]),
            api_key: Some(ops_key.into()),
            created_ns: 1,
        })
        .expect("create ops_admin");
    }

    // 1a. Single migration creating `sales.orders`, a view `v_new` over it, and analyzing `v_new`
    //     must succeed at level 3.
    commit_cmd(
        &nodes,
        migration_http_cmd_with_token(
            "/api/v1/admin/migrations/record",
            r#"{"version":"m_create_sales_orders_and_view","statements":["CREATE TABLE sales.orders (id Int64, amount Int64) ENGINE = MergeTree ORDER BY id","INSERT INTO sales.orders VALUES (1, 100), (2, 200)","CREATE VIEW v_new AS SELECT id FROM sales.orders","ANALYZE TABLE v_new"]}"#,
            superuser_principal(),
            Some(root_key),
        ),
    );
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert!(
            table_stats_count_for(db, "v_new") > 0,
            "node {i}: migration creating sales.orders + view v_new must populate table_stats"
        );
    }

    // 1b. Existing view whose missing table is recreated in the migration before `ANALYZE TABLE`
    //     must succeed at level 3 for BOTH superuser and non-superuser `ops_admin`.
    commit_cmd(
        &nodes,
        migration_http_cmd_with_token(
            "/api/v1/admin/migrations/record",
            r#"{"version":"m_recreate_existing_view_table_su","statements":["CREATE TABLE sales.orders_recreate (id Int64, amount Int64) ENGINE = MergeTree ORDER BY id","INSERT INTO sales.orders_recreate VALUES (10, 500)","ANALYZE TABLE v_existing"]}"#,
            superuser_principal(),
            Some(root_key),
        ),
    );
    commit_cmd(
        &nodes,
        migration_http_cmd_with_token(
            "/api/v1/admin/migrations/record",
            r#"{"version":"m_recreate_existing_view_table_ops","statements":["CREATE TABLE sales.orders_recreate_ops (id Int64, amount Int64) ENGINE = MergeTree ORDER BY id","INSERT INTO sales.orders_recreate_ops VALUES (11, 600)","ANALYZE TABLE v_existing_ops"]}"#,
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert!(
            table_stats_count_for(db, "v_existing") > 0,
            "node {i}: superuser recreate-table migration must populate table_stats"
        );
        assert!(
            table_stats_count_for(db, "v_existing_ops") > 0,
            "node {i}: non-superuser ops_admin recreate-table migration must populate table_stats"
        );
    }

    // 1c. Existing view whose missing target table is provided by `RENAME TABLE` earlier in the
    //     migration must succeed at level 3 for BOTH superuser and non-superuser `ops_admin`.
    commit_cmd(
        &nodes,
        migration_http_cmd_with_token(
            "/api/v1/admin/migrations/record",
            r#"{"version":"m_rename_existing_view_table_su","statements":["RENAME TABLE sales.orders_renamed_src TO sales.orders_renamed","ANALYZE TABLE v_renamed"]}"#,
            superuser_principal(),
            Some(root_key),
        ),
    );
    commit_cmd(
        &nodes,
        migration_http_cmd_with_token(
            "/api/v1/admin/migrations/record",
            r#"{"version":"m_rename_existing_view_table_ops","statements":["RENAME TABLE sales.orders_renamed_src_ops TO sales.orders_renamed_ops","ANALYZE TABLE v_renamed_ops"]}"#,
            scoped_admin_principal("ops_admin"),
            Some(ops_key),
        ),
    );
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert!(
            table_stats_count_for(db, "v_renamed") > 0,
            "node {i}: superuser rename-table migration must populate table_stats"
        );
        assert!(
            table_stats_count_for(db, "v_renamed_ops") > 0,
            "node {i}: non-superuser ops_admin rename-table migration must populate table_stats"
        );
    }

    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    let leader_group = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .shard_group(0)
        .expect("leader group");

    // Negative controls for (1): missing permission on `payroll` is refused early on the leader
    // even after an earlier `CREATE TABLE` in the same migration (for both new and existing views).
    let err_new_view_perm = leader_group
        .propose_cmd_local(
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_deny_new_view_perm","statements":["CREATE TABLE sales.orders_perm (id Int64) ENGINE = MergeTree ORDER BY id","CREATE VIEW v_deny_join AS SELECT o.id, p.salary FROM sales.orders_perm o JOIN payroll p ON o.id = p.id","ANALYZE TABLE v_deny_join"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("leader must still refuse new view referencing ungranted payroll after CREATE TABLE");
    assert!(
        matches!(
            err_new_view_perm,
            DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
        ),
        "expected permission refusal for v_deny_join, got {err_new_view_perm:?}"
    );

    let err_existing_view_perm = leader_group
        .propose_cmd_local(
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_deny_existing_view_perm","statements":["CREATE TABLE sales.orders_perm2 (id Int64) ENGINE = MergeTree ORDER BY id","ANALYZE TABLE v_existing_deny"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            None,
        )
        .expect_err("leader must still refuse existing view referencing ungranted payroll after CREATE TABLE");
    assert!(
        matches!(
            err_existing_view_perm,
            DbError::PermissionDenied(_) | DbError::InvalidArgument(_)
        ),
        "expected permission refusal for v_existing_deny, got {err_existing_view_perm:?}"
    );

    // 2. Committed level-3 `ANALYZE TABLE` PermissionDenied refusals inside migrations MUST return
    //    HTTP 403 tagged `deterministic_client`, leave ZERO halted followers (`last_apply_error`
    //    empty), and allow subsequent span writes to apply cleanly on all 3 servers:
    //    (a) Existing `v_outer` reading newly created `v_inner` over `parquet(...)`
    //    (b) Both `v_inner2` (over `parquet(...)`) and `v_outer2` created in the same migration
    //    (c) Same behind `EXECUTE` (both `CREATE VIEW` and `ANALYZE TABLE` via `PREPARE`/`EXECUTE`)
    //    (d) Same behind `EXPLAIN ANALYZE`
    let committed_403_cases = [
        (
            101u8,
            "span-after-existing-outer-403",
            r#"{"version":"m_403_existing_outer","statements":["CREATE VIEW v_inner AS SELECT * FROM parquet('/tmp/tdb_no_such_ext.parquet')","ANALYZE TABLE v_outer"]}"#,
        ),
        (
            102u8,
            "span-after-both-views-403",
            r#"{"version":"m_403_both_views","statements":["CREATE VIEW v_inner2 AS SELECT * FROM parquet('/tmp/tdb_no_such_ext.parquet')","CREATE VIEW v_outer2 AS SELECT * FROM v_inner2","ANALYZE TABLE v_outer2"]}"#,
        ),
        (
            103u8,
            "span-after-execute-403",
            r#"{"version":"m_403_behind_execute","statements":["PREPARE p_mk_in_ex AS CREATE VIEW v_inner_ex AS SELECT * FROM parquet('/tmp/tdb_no_such_ext.parquet')","EXECUTE p_mk_in_ex","PREPARE p_an_out_ex AS ANALYZE TABLE v_outer_ex","EXECUTE p_an_out_ex"]}"#,
        ),
        (
            104u8,
            "span-after-explain-analyze-403",
            r#"{"version":"m_403_behind_explain_analyze","statements":["CREATE VIEW v_inner_ea AS SELECT * FROM parquet('/tmp/tdb_no_such_ext.parquet')","CREATE VIEW v_outer_ea AS SELECT * FROM v_inner_ea","EXPLAIN ANALYZE ANALYZE TABLE v_outer_ea"]}"#,
        ),
    ];

    for (span_id_byte, span_name, body) in &committed_403_cases {
        commit_cmd_expect_status(
            &nodes,
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                body,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
            403,
        );
        for (i, n) in nodes.iter().flatten().enumerate() {
            let st = n.shard_status(0).expect("status");
            assert!(
                st.last_apply_error.is_none() && st.apply_error_count == 0,
                "node {i} must not halt after 403 migration ({span_name}): {st:?}"
            );
        }
        // Verify the cluster keeps applying subsequent writes on all 3 servers.
        commit_span_write(&nodes, *span_id_byte, span_name);
        for (i, db) in dbs.iter().flatten().enumerate() {
            let res = db
                .query(&format!(
                    "SELECT count(*) FROM spans WHERE name = '{span_name}'"
                ))
                .expect("query span after 403 migration");
            assert_eq!(
                res.rows[0][0].as_i64(),
                Some(1),
                "node {i} must apply follow-up span write {span_name} after 403 migration"
            );
        }
    }

    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "node {i} must stay healthy with zero apply errors: {st:?}"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_migration_prepare_execute_create_table_analyze_non_superuser_all_levels() {
    // Non-superuser admin (`can_admin: true, is_superuser: false`) running a migration with
    // `PREPARE` + `EXECUTE` (`CREATE TABLE`) + `ANALYZE TABLE` must succeed at apply levels
    // 1, 2, AND 3 (preserving v1.13.2 behavior across rolling upgrades and at level 3).
    for level in [1u32, 2u32, 3u32] {
        let dir = make_temp_dir(&format!("mig_ops_exec_all_levels_l{level}"));
        let ops_key = "ops-exec-all-levels-key";
        let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
        let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
        let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
        for &(id, ref addr) in &addrs {
            let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(level), level == 1);
            nodes.push(Some(node));
            dbs.push(Some(db));
        }
        wait_all_apply_level(&nodes, level, Duration::from_secs(12));

        for db in dbs.iter().flatten() {
            db.create_role(RoleDef {
                role_name: "ops_admin".into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["ops_exec_tbl".to_string()]),
                api_key: Some(ops_key.into()),
                created_ns: 1,
            })
            .expect("create ops_admin");
        }

        commit_cmd(
            &nodes,
            migration_http_cmd_with_token(
                "/api/v1/admin/migrations/record",
                r#"{"version":"m_ops_exec_create_analyze","statements":["PREPARE p_ops_tbl AS CREATE TABLE ops_exec_tbl (id Int64) ENGINE = MergeTree ORDER BY id","EXECUTE p_ops_tbl","INSERT INTO ops_exec_tbl VALUES (7)","ANALYZE TABLE ops_exec_tbl"]}"#,
                scoped_admin_principal("ops_admin"),
                Some(ops_key),
            ),
        );
        for (i, db) in dbs.iter().flatten().enumerate() {
            assert!(
                table_stats_count_for(db, "ops_exec_tbl") > 0,
                "level={level} node {i}: non-superuser PREPARE+EXECUTE+ANALYZE migration must populate table_stats"
            );
        }
        for (i, n) in nodes.iter().flatten().enumerate() {
            let st = n.shard_status(0).expect("status");
            assert!(
                st.last_apply_error.is_none() && st.apply_error_count == 0,
                "level={level} node {i} must stay healthy: {st:?}"
            );
        }

        for n in nodes.drain(..).flatten() {
            n.stop();
        }
        dbs.clear();
        let _ = fs::remove_dir_all(&dir);
    }
}
#[test]
fn multiraft_analyze_table_single_quoted_ident_levels_1_and_2_parser_branch() {
    // Directly guards the level-1/2 branch in `Parser::parse_statement` for `ANALYZE TABLE`
    // (`parse_db_and_table_ident` vs `parse_db_and_table_ident_strict`): single-quoted string
    // literals are accepted at apply levels 1 and 2 (matching v1.13.2) and rejected with
    // `QueryParse` at level 3 and on single-server queries.
    for level in [1u32, 2u32] {
        {
            let _scope = ApplyLevelScope::enter(level);
            let parsed = trajectdb::query::parser::parse_query("ANALYZE TABLE 'sq_tbl'")
                .unwrap_or_else(|e| {
                    panic!("level={level}: single-quoted ANALYZE TABLE must parse: {e}")
                });
            assert!(
                matches!(
                    parsed,
                    trajectdb::query::ast::Statement::AnalyzeTable {
                        database: None,
                        ref table_name,
                    } if table_name == "sq_tbl"
                ),
                "level={level}: unexpected AST {parsed:?}"
            );
            let parsed_qual =
                trajectdb::query::parser::parse_query("ANALYZE TABLE 'default'.'sq_tbl'")
                    .unwrap_or_else(|e| {
                        panic!(
                            "level={level}: qualified single-quoted ANALYZE TABLE must parse: {e}"
                        )
                    });
            assert!(
                matches!(
                    parsed_qual,
                    trajectdb::query::ast::Statement::AnalyzeTable {
                        database: Some(ref db_name),
                        ref table_name,
                    } if db_name == "default" && table_name == "sq_tbl"
                ),
                "level={level}: unexpected qualified AST {parsed_qual:?}"
            );
        }

        let dir = make_temp_dir(&format!("sq_analyze_level_{level}"));
        let db_dir = dir.join("db_follower");
        let raft_dir = dir.join("raft_follower");
        let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open follower db"));
        let peers = HashMap::from([(1u64, "127.0.0.1:1".to_string())]);
        let mut scfg = ShardRaftConfig::new(0, 2, "127.0.0.1:0", peers, &raft_dir, Arc::clone(&db));
        scfg.apply_level_max_override = Some(level);
        scfg.preserve_downgrade = level == 1;
        let follower = ShardRaftGroup::open(scfg).expect("open follower shard group");

        let term = 1u64;
        let mut idx = 0u64;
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
                "CREATE TABLE sq_tbl (id Int64) ENGINE = MergeTree ORDER BY id".into(),
                None,
            ),
            Some(level),
        );
        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "INSERT INTO sq_tbl VALUES (1), (2)".into(), None),
            Some(level),
        );
        assert_eq!(
            table_stats_count_for(&db, "sq_tbl"),
            0,
            "level={level}: sq_tbl must start unanalyzed"
        );

        append_and_apply_on_follower(
            &follower,
            term,
            &mut idx,
            &MultiRaftCmd::execute_ddl(0, "ANALYZE TABLE 'sq_tbl'".into(), None),
            Some(level),
        );
        let st = follower.status().expect("follower status");
        assert!(
            st.last_apply_error.is_none() && st.apply_error_count == 0,
            "level={level}: follower must apply single-quoted ANALYZE TABLE without error: {st:?}"
        );
        assert!(
            table_stats_count_for(&db, "sq_tbl") > 0,
            "level={level}: single-quoted ANALYZE TABLE 'sq_tbl' must populate table_stats"
        );

        drop(follower);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    {
        let _scope = ApplyLevelScope::enter(3);
        let err = trajectdb::query::parser::parse_query("ANALYZE TABLE 'sq_tbl'")
            .expect_err("level=3: single-quoted ANALYZE TABLE must be refused by strict parser");
        assert!(
            matches!(err, DbError::QueryParse(_)),
            "level=3: expected QueryParse, got {err:?}"
        );
    }
    let single_err = trajectdb::query::parser::parse_query("ANALYZE TABLE 'sq_tbl'")
        .expect_err("single-server: single-quoted ANALYZE TABLE must be refused by strict parser");
    assert!(
        matches!(single_err, DbError::QueryParse(_)),
        "single-server: expected QueryParse, got {single_err:?}"
    );
}
