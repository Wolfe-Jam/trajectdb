//! End-to-end Multi-Raft tests verifying apply level 3 voter-gated adoption and rolling-upgrade
//! parity across mixed level-2 and level-3 replicas for:
//! - custom-row Map column access in incremental materialized views,
//! - wide-integer Top-K ordering in DML subqueries,
//! - derived-table JSON path merge refusal in DML subqueries,
//! - SELECT projection alias filter pushdown in DML subqueries,
//! - LIKE and regex operator rendering in stored definitions.

use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_apply_level_3_{}_{}",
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

fn peers_excluding(addrs: &[(u64, String)], self_id: u64) -> HashMap<u64, String> {
    addrs
        .iter()
        .filter(|&&(id, _)| id != self_id)
        .map(|(id, addr)| (*id, addr.clone()))
        .collect()
}

fn spawn_replica(
    dir: &std::path::Path,
    node_id: u64,
    addr: &str,
    all_addrs: &[(u64, String)],
    apply_level_max_override: Option<u32>,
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
    scfg.preserve_downgrade = false;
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
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn commit_sql(nodes: &[Option<Arc<MultiRaftClusterNode>>], sql: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        let last_err = match group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(_) => return idx,
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(e)) => format!("propose inner: {e:?}"),
            Err(e) => format!("propose outer: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit SQL: {sql} (last_err={last_err})"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn wait_all_applied(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    target_idx: u64,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let ready = nodes.iter().flatten().all(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.last_applied >= target_idx)
        });
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for replicas to apply index {target_idx}"
        );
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
        let ready = nodes.iter().flatten().all(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.apply_level == expected_level)
        });
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for apply_level={expected_level}; statuses={:?}",
            nodes
                .iter()
                .flatten()
                .map(|n| n
                    .shard_status(0)
                    .map(|s| (s.node_id, s.role, s.apply_level, s.apply_level_max)))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn query_col(db: &TrajectDb, table: &str, col: &str) -> Vec<i64> {
    let res = db
        .query(&format!("SELECT {col} FROM {table} ORDER BY {col}"))
        .expect("query col");
    res.rows
        .iter()
        .map(|r| r[0].as_i64().expect("int col"))
        .collect()
}

fn query_ids(db: &TrajectDb, table: &str) -> Vec<i64> {
    query_col(db, table, "id")
}

#[test]
fn e2e_apply_level_3_rolling_upgrade_parity_and_adoption() {
    const { assert!(APPLY_LEVEL_MAX >= 3) };
    let dir = make_temp_dir("rolling_upgrade");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    // Mixed cluster: replicas 1 & 2 support level 3; replica 3 is capped at level 2 (v1.13.2).
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let override_max = (id == 3).then_some(2);
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, override_max);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    // All voters support level 2, so the shard adopts level 2 and stays at level 2 while voter 3
    // remains capped at level 2.
    wait_all_apply_level(&nodes, 2, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(350));
    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert_eq!(
            st.apply_level, 2,
            "mixed level-2/level-3 cluster node {i} must hold at apply_level=2"
        );
    }

    // --- 1. Map access in incremental MV at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE mv_map_l2 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "CREATE MATERIALIZED VIEW mv_map_l2_v ENGINE = AggregatingMergeTree() ORDER BY r AS \
         SELECT metadata['region'] AS r, countState() AS c FROM mv_map_l2 GROUP BY r",
    );
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO mv_map_l2 VALUES (1, '{"region":"eu"}'), (2, '{"region":"us"}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let mv_def = db
            .mv_catalog()
            .get_mv("mv_map_l2_v")
            .expect("get mv_map_l2_v")
            .expect("mv_map_l2_v exists");
        assert!(
            mv_def.map_col_defaults.is_empty(),
            "node {i}: CREATE MATERIALIZED VIEW at apply level 2 must leave map_col_defaults empty for v1.13.2 parity, got {:?}",
            mv_def.map_col_defaults
        );
        let qr = db
            .query("SELECT r, countMerge(c) AS cnt FROM mv_map_l2_v GROUP BY r ORDER BY r")
            .expect("query mv_map_l2_v");
        assert_eq!(
            qr.rows,
            vec![vec![JsonValue::String(String::new()), JsonValue::Int(2)]],
            "node {i}: at apply level 2, custom-table metadata['region'] MV must preserve v1.13.2 single empty group"
        );
    }

    // --- 2. Wide-integer Top-K DELETE at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE wide_l2 (id Int64, u UInt64) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO wide_l2 VALUES (1, 9500000000000000000), (2, 10000000000000000000)",
    );
    let idx = commit_sql(
        &nodes,
        "DELETE FROM wide_l2 WHERE id IN (SELECT id FROM wide_l2 ORDER BY u DESC LIMIT 1)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        // v1.13.2 compared UInt64 Top-K keys as text ("9500..." > "10000..."), deleting id=1.
        assert_eq!(
            query_ids(db, "wide_l2"),
            vec![2],
            "node {i}: at apply level 2, wide UInt64 Top-K DELETE must preserve v1.13.2 ordering"
        );
    }

    // --- 3. Derived-table JSON path DELETE at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE drv_l2 (id Int64, payload String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        r#"INSERT INTO drv_l2 VALUES (1, '{"user":{"name":"ann"}}'), (2, '{"user":{"name":"bob"}}')"#,
    );
    commit_sql(
        &nodes,
        "CREATE TABLE drv_l2_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO drv_l2_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM drv_l2_dst WHERE k IN \
         (SELECT id FROM (SELECT id, payload->'user' AS u FROM drv_l2) s WHERE u->'name' = 'ann')",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        // v1.13.2 merged the derived table and evaluated u->'name' against base rows (NULL), deleting 0 rows.
        assert_eq!(
            query_col(db, "drv_l2_dst", "k"),
            vec![1, 2],
            "node {i}: at apply level 2, derived-table JSON path DELETE must preserve v1.13.2 merge"
        );
    }

    // --- 4. SELECT alias filter DELETE at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE alias_l2 (id Int64, tag String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO alias_l2 VALUES (1, 'alpha'), (2, 'beta')",
    );
    commit_sql(
        &nodes,
        "CREATE TABLE alias_l2_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO alias_l2_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM alias_l2_dst WHERE k IN \
         (SELECT id FROM (SELECT id, concat(tag, '_x') AS tag_lbl FROM alias_l2 WHERE tag_lbl LIKE 'a%') s)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        // v1.13.2 pushed tag_lbl down as an extra column predicate, matching 0 rows.
        assert_eq!(
            query_col(db, "alias_l2_dst", "k"),
            vec![1, 2],
            "node {i}: at apply level 2, SELECT alias filter DELETE must preserve v1.13.2 pushdown"
        );
    }

    // --- 5. LIKE/regex text in stored definitions at level 2 ---
    let idx = commit_sql(
        &nodes,
        "CREATE TABLE like_def_l2 (id Int64, tag String, flag Int64 MATERIALIZED (tag LIKE 'a%')) ENGINE = MergeTree ORDER BY id",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let schema = db
            .custom_tables()
            .describe_table("like_def_l2")
            .expect("like_def_l2 schema");
        let flag_col = schema
            .columns
            .iter()
            .find(|c| c.name == "flag")
            .expect("flag col");
        let def_sql = flag_col.materialized_expr.as_deref().unwrap_or("");
        assert!(
            def_sql.contains('=') && !def_sql.contains("LIKE"),
            "node {i}: at apply level 2, expr_to_sql must preserve v1.13.2 '=' rendering for LIKE, got '{def_sql}'"
        );
        // `default_expr_name` must still print LIKE properly at level 2 (matching v1.13.2).
        let _l2 = ApplyLevelScope::enter(2);
        let lbl_res = db
            .query("SELECT tag LIKE 'a%' FROM like_def_l2 LIMIT 1")
            .expect("query LIKE label at level 2");
        assert!(
            lbl_res
                .columns
                .first()
                .is_some_and(|c| c.contains("LIKE") && !c.contains('=')),
            "node {i}: default_expr_name must keep LIKE at level 2, got {:?}",
            lbl_res.columns
        );
    }

    // --- 5b. RENAME COLUMN on a bracket-subscript MV column succeeds at level 2 (v1.13.2 parity) ---
    {
        use trajectdb::storage::materialized_views::{
            MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
        };
        let idx = commit_sql(
            &nodes,
            "CREATE TABLE mv_ren_l2 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
        );
        wait_all_applied(&nodes, idx, Duration::from_secs(10));
        // Install an MV whose group key stores the raw bracket-subscript expression
        // `coalesce(metadata['region'], 'none')` on all 3 replicas (as persisted or written via
        // bracket subscript); v1.13.2 accepted RENAME COLUMN on `metadata` while level 3 refuses it.
        for db in dbs.iter().flatten() {
            let def = MaterializedViewDef::new(
                "mv_ren_l2_v",
                MvSourceTable::Custom("mv_ren_l2".into()),
                None,
                vec![MvGroupKey::Expr {
                    expr: "coalesce(metadata['region'], 'none')".into(),
                    alias: "r".into(),
                }],
                None,
                vec![MvAggregateSpec {
                    alias: "c".into(),
                    func: MvAggregateFunc::Count,
                    expr: "*".into(),
                    condition: None,
                }],
            );
            db.mv_catalog()
                .create_mv(def, false)
                .expect("install bracket-subscript MV on replica");
        }
    }
    let idx = commit_sql(
        &nodes,
        "ALTER TABLE mv_ren_l2 RENAME COLUMN metadata TO meta_renamed",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let schema = db
            .custom_tables()
            .describe_table("mv_ren_l2")
            .expect("mv_ren_l2 schema");
        assert!(
            schema.columns.iter().any(|c| c.name == "meta_renamed"),
            "node {i}: RENAME COLUMN on bracket-subscript MV column must succeed at apply level 2"
        );
    }

    // --- Upgrade replica 3 to level 3: cluster must adopt level 3 ---
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);

    wait_all_apply_level(&nodes, 3, Duration::from_secs(10));

    // Positive controls at level 3: all 5 changes now activate identically across all 3 replicas.
    commit_sql(
        &nodes,
        "CREATE TABLE mv_map_l3 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "CREATE MATERIALIZED VIEW mv_map_l3_v ENGINE = AggregatingMergeTree() ORDER BY r AS \
         SELECT metadata['region'] AS r, countState() AS c FROM mv_map_l3 GROUP BY r",
    );
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO mv_map_l3 VALUES (1, '{"region":"eu"}'), (2, '{"region":"us"}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let mv_def = db
            .mv_catalog()
            .get_mv("mv_map_l3_v")
            .expect("get mv_map_l3_v")
            .expect("mv_map_l3_v exists");
        assert_eq!(
            mv_def.map_col_defaults.get("metadata"),
            Some(&JsonValue::String(String::new())),
            "node {i}: CREATE MATERIALIZED VIEW at apply level 3 must record map_col_defaults"
        );
        let qr = db
            .query("SELECT r, countMerge(c) AS cnt FROM mv_map_l3_v GROUP BY r ORDER BY r")
            .expect("query mv_map_l3_v");
        assert_eq!(
            qr.rows,
            vec![
                vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
                vec![JsonValue::String("us".into()), JsonValue::Int(1)],
            ],
            "node {i}: at apply level 3, custom-table metadata['region'] MV must group by actual map values"
        );
    }

    commit_sql(
        &nodes,
        "CREATE TABLE wide_l3 (id Int64, u UInt64) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO wide_l3 VALUES (1, 9500000000000000000), (2, 10000000000000000000)",
    );
    let idx = commit_sql(
        &nodes,
        "DELETE FROM wide_l3 WHERE id IN (SELECT id FROM wide_l3 ORDER BY u DESC LIMIT 1)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "wide_l3"),
            vec![1],
            "node {i}: at apply level 3, wide UInt64 Top-K DELETE must delete numeric max (id=2)"
        );
    }

    commit_sql(
        &nodes,
        "CREATE TABLE drv_l3 (id Int64, payload String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        r#"INSERT INTO drv_l3 VALUES (1, '{"user":{"name":"ann"}}'), (2, '{"user":{"name":"bob"}}')"#,
    );
    commit_sql(
        &nodes,
        "CREATE TABLE drv_l3_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO drv_l3_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM drv_l3_dst WHERE k IN \
         (SELECT id FROM (SELECT id, payload->'user' AS u FROM drv_l3) s WHERE u->'name' = 'ann')",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_col(db, "drv_l3_dst", "k"),
            vec![2],
            "node {i}: at apply level 3, derived-table JSON path DELETE must delete matching row"
        );
    }

    commit_sql(
        &nodes,
        "CREATE TABLE alias_l3 (id Int64, tag String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO alias_l3 VALUES (1, 'alpha'), (2, 'beta')",
    );
    commit_sql(
        &nodes,
        "CREATE TABLE alias_l3_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO alias_l3_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM alias_l3_dst WHERE k IN \
         (SELECT id FROM (SELECT id, concat(tag, '_x') AS tag_lbl FROM alias_l3 WHERE tag_lbl LIKE 'a%') s)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_col(db, "alias_l3_dst", "k"),
            vec![2],
            "node {i}: at apply level 3, SELECT alias filter DELETE must delete matching row"
        );
    }

    let idx = commit_sql(
        &nodes,
        "CREATE TABLE like_def_l3 (id Int64, tag String, flag Int64 MATERIALIZED (tag LIKE 'a%')) ENGINE = MergeTree ORDER BY id",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let schema = db
            .custom_tables()
            .describe_table("like_def_l3")
            .expect("like_def_l3 schema");
        let flag_col = schema
            .columns
            .iter()
            .find(|c| c.name == "flag")
            .expect("flag col");
        let def_sql = flag_col.materialized_expr.as_deref().unwrap_or("");
        assert!(
            def_sql.contains("LIKE"),
            "node {i}: at apply level 3, expr_to_sql must preserve LIKE operator, got '{def_sql}'"
        );
    }

    // Verify level 1 also keeps v1.13.2 semantics via explicit ApplyLevelScope.
    let db1 = dbs[0].as_ref().unwrap();
    {
        let _l1 = ApplyLevelScope::enter(1);
        db1.query("CREATE TABLE like_def_l1 (id Int64, tag String, flag Int64 MATERIALIZED (tag ~ '^a')) ENGINE = MergeTree ORDER BY id")
            .expect("create like_def_l1");
    }
    let l1_schema = db1
        .custom_tables()
        .describe_table("like_def_l1")
        .expect("like_def_l1 schema");
    let l1_def = l1_schema
        .columns
        .iter()
        .find(|c| c.name == "flag")
        .unwrap()
        .materialized_expr
        .as_deref()
        .unwrap_or("");
    assert!(
        l1_def.contains('=') && !l1_def.contains('~'),
        "apply level 1 must also keep v1.13.2 '=' rendering for regex, got '{l1_def}'"
    );

    // At apply level 3, RENAME COLUMN on a column referenced via `coalesce(metadata['region'], 'none')`
    // in an MV must be refused.
    {
        let _l3 = ApplyLevelScope::enter(3);
        db1.query(
            "CREATE TABLE mv_ren_l3 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .expect("create mv_ren_l3");
        db1.query(
            "CREATE MATERIALIZED VIEW mv_ren_l3_v ENGINE = AggregatingMergeTree() ORDER BY r AS \
             SELECT coalesce(metadata['region'], 'none') AS r, countState() AS c FROM mv_ren_l3 GROUP BY r",
        )
        .expect("create mv_ren_l3_v");
        let ren_err = db1.query("ALTER TABLE mv_ren_l3 RENAME COLUMN metadata TO meta_l3_renamed");
        assert!(
            ren_err.is_err(),
            "apply level 3 must refuse RENAME COLUMN on column referenced by MV bracket subscript, got {ren_err:?}"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_restart_view_catchup_honors_persisted_shard_apply_level_2() {
    let dir = make_temp_dir("restart_catchup_l2");

    // 1. Create a custom table + bracket-subscript MV and insert rows under apply level 2,
    //    then rewind the MV's custom_table write_seq watermark by removing its checkpoint/WAL
    //    so reopen must catch up the view from the base table's committed rows.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query(
                "CREATE TABLE ev_restart (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
            )
            .expect("create ev_restart");
            db.query(
                "CREATE MATERIALIZED VIEW mv_restart_l2 ENGINE = AggregatingMergeTree() ORDER BY r AS \
                 SELECT metadata['region'] AS r, countState() AS c FROM ev_restart GROUP BY r",
            )
            .expect("create mv_restart_l2");
        }
        // Commit base-table rows WITHOUT feeding the MV, simulating a crash right after base-table
        // WAL/segment commit while the shard's persisted apply level is 2.
        {
            let _l2 = ApplyLevelScope::enter(2);
            let mut r1 = std::collections::BTreeMap::new();
            r1.insert("id".into(), JsonValue::Int(1));
            let mut m1 = std::collections::BTreeMap::new();
            m1.insert("region".into(), JsonValue::String("eu".into()));
            r1.insert("metadata".into(), JsonValue::Object(m1));
            let mut r2 = std::collections::BTreeMap::new();
            r2.insert("id".into(), JsonValue::Int(2));
            let mut m2 = std::collections::BTreeMap::new();
            m2.insert("region".into(), JsonValue::String("us".into()));
            r2.insert("metadata".into(), JsonValue::Object(m2));
            db.custom_tables()
                .insert_rows("ev_restart", vec![r1, r2])
                .expect("insert base rows directly");
        }
        db.flush().expect("flush base table");
    }

    // Persist shard 0 at apply level 2 (`multi_raft/shard_0/apply_level.state`).
    let shard0_dir = dir.join("multi_raft").join("shard_0");
    fs::create_dir_all(&shard0_dir).expect("create multi_raft/shard_0");
    fs::write(
        shard0_dir.join("apply_level.state"),
        trajectdb::cluster::apply_level::encode_apply_level_state(2),
    )
    .expect("write apply_level.state = 2");

    // 2. Reopen: custom-table MV startup reconciliation MUST run at shard 0's persisted level 2
    //    (grouping all 2 rows under "" like v1.13.2), NOT under level 3 rules ("eu"/"us")!
    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen at level 2");
    let qr_l2 = reopened
        .query("SELECT r, countMerge(c) AS cnt FROM mv_restart_l2 GROUP BY r ORDER BY r")
        .expect("query mv_restart_l2 after level-2 catchup");
    assert_eq!(
        qr_l2.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(2)]],
        "restart catch-up on a level-2 shard must run under level 2 rules, not level 3: got {:?}",
        qr_l2.rows
    );
    drop(reopened);

    // 3. Positive control: when shard 0's persisted apply level is 3 and a fresh MV catches up
    //    on reopen, it uses level 3 rules and groups by "ap".
    fs::write(
        shard0_dir.join("apply_level.state"),
        trajectdb::cluster::apply_level::encode_apply_level_state(3),
    )
    .expect("write apply_level.state = 3");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open at level 3");
        db.query(
            "CREATE MATERIALIZED VIEW mv_restart_l3 ENGINE = AggregatingMergeTree() ORDER BY r AS \
             SELECT metadata['region'] AS r, countState() AS c FROM ev_restart GROUP BY r",
        )
        .expect("create mv_restart_l3");
        let mut r3 = std::collections::BTreeMap::new();
        r3.insert("id".into(), JsonValue::Int(3));
        let mut m3 = std::collections::BTreeMap::new();
        m3.insert("region".into(), JsonValue::String("ap".into()));
        r3.insert("metadata".into(), JsonValue::Object(m3));
        db.custom_tables()
            .insert_rows("ev_restart", vec![r3])
            .expect("insert row 3 directly for catchup");
        db.flush().expect("flush");
    }
    let reopened_l3 = TrajectDb::open(DbConfig::new(&dir)).expect("reopen at level 3");
    let qr_l3 = reopened_l3
        .query("SELECT r, countMerge(c) AS cnt FROM mv_restart_l3 GROUP BY r ORDER BY r")
        .expect("query mv_restart_l3 after level-3 catchup");
    assert_eq!(
        qr_l3.rows,
        vec![vec![JsonValue::String("ap".into()), JsonValue::Int(1)]],
        "positive control: restart catch-up on a level-3 shard must group by map value 'ap': got {:?}",
        qr_l3.rows
    );

    drop(reopened_l3);

    // 4. Also verify open-time span-MV WAL replay (`src/engine.rs:8261-8299`) honors persisted
    //    `apply_level.state = 2` vs `3`!
    let span_dir = make_temp_dir("restart_span_wal_l2");
    {
        use trajectdb::model::ids::{SpanId, TraceId};
        use trajectdb::model::span::{Span, SpanKind, SpanStatus};
        use trajectdb::storage::materialized_views::{
            MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec,
            MvGroupKey, MvSourceTable,
        };

        let db = TrajectDb::open(DbConfig::new(&span_dir)).expect("open span_dir db");
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("env".into(), JsonValue::String("prod".into()));
        // Write span to WAL WITHOUT flushing segments so WAL replay feeds it to MVs on reopen.
        db.ingest_spans(vec![sp]).expect("ingest span to wal");
        drop(db);

        // Add a span MV grouping on `attributes['env']` and rewind `mv_watermark.lsn` to 0 so
        // open-time WAL replay feeds the unflushed WAL span into `mv_span_wal`.
        let cat = MaterializedViewCatalog::open(&span_dir).expect("open mv cat");
        let def = MaterializedViewDef::new(
            "mv_span_wal",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Expr {
                expr: "attributes['env']".into(),
                alias: "env".into(),
            }],
            None,
            vec![MvAggregateSpec {
                alias: "cnt".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        );
        cat.create_mv(def, false).expect("create mv_span_wal");
        cat.flush().expect("flush mv cat");
        fs::write(span_dir.join("mv_watermark.lsn"), b"0\n").expect("rewind mv_watermark.lsn");

        let s0 = span_dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(
            s0.join("apply_level.state"),
            trajectdb::cluster::apply_level::encode_apply_level_state(2),
        )
        .expect("write level 2");
    }

    let span_reopened_l2 = TrajectDb::open(DbConfig::new(&span_dir)).expect("reopen span_dir l2");
    let span_l2_rows = span_reopened_l2
        .query("SELECT env, countMerge(cnt) FROM mv_span_wal GROUP BY env")
        .expect("query mv_span_wal after level-2 WAL replay");
    assert_eq!(
        span_l2_rows.rows,
        vec![vec![JsonValue::Null, JsonValue::Int(1)]],
        "open-time span-MV WAL replay at persisted level 2 must use level 2 rules (NULL), not level 3: got {:?}",
        span_l2_rows.rows
    );
    drop(span_reopened_l2);

    // Positive control: open-time span-MV WAL replay at persisted level 3 evaluates attributes['env'] = "prod".
    let span_dir_l3 = make_temp_dir("restart_span_wal_l3");
    {
        use trajectdb::model::ids::{SpanId, TraceId};
        use trajectdb::model::span::{Span, SpanKind, SpanStatus};
        use trajectdb::storage::materialized_views::{
            MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec,
            MvGroupKey, MvSourceTable,
        };

        let db = TrajectDb::open(DbConfig::new(&span_dir_l3)).expect("open span_dir_l3 db");
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("env".into(), JsonValue::String("prod".into()));
        db.ingest_spans(vec![sp]).expect("ingest span to wal");
        drop(db);

        let cat = MaterializedViewCatalog::open(&span_dir_l3).expect("open mv cat l3");
        let def = MaterializedViewDef::new(
            "mv_span_wal_l3",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Expr {
                expr: "attributes['env']".into(),
                alias: "env".into(),
            }],
            None,
            vec![MvAggregateSpec {
                alias: "cnt".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        );
        cat.create_mv(def, false).expect("create mv_span_wal_l3");
        cat.flush().expect("flush mv cat l3");
        fs::write(span_dir_l3.join("mv_watermark.lsn"), b"0\n").expect("rewind mv_watermark.lsn");

        let s0 = span_dir_l3.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(
            s0.join("apply_level.state"),
            trajectdb::cluster::apply_level::encode_apply_level_state(3),
        )
        .expect("write level 3");
    }

    let span_reopened_l3 =
        TrajectDb::open(DbConfig::new(&span_dir_l3)).expect("reopen span_dir_l3");
    let span_l3_rows = span_reopened_l3
        .query("SELECT env, countMerge(cnt) FROM mv_span_wal_l3 GROUP BY env")
        .expect("query mv_span_wal_l3 after level-3 WAL replay");
    assert_eq!(
        span_l3_rows.rows,
        vec![vec![JsonValue::String("prod".into()), JsonValue::Int(1)]],
        "positive control: open-time span-MV WAL replay at persisted level 3 must evaluate 'prod': got {:?}",
        span_l3_rows.rows
    );
    drop(span_reopened_l3);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&span_dir);
    let _ = fs::remove_dir_all(&span_dir_l3);
}

#[test]
fn e2e_standalone_migration_uses_level_3_rules() {
    let dir = make_temp_dir("standalone_migrate_l3");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open standalone db");

    // Pre-populate base table with Map(String, String) rows before running a standalone migration.
    db.query(
        "CREATE TABLE ev_mig (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create ev_mig");
    db.query(r#"INSERT INTO ev_mig VALUES (1, '{"region":"eu"}'), (2, '{"region":"us"}')"#)
        .expect("insert ev_mig");

    // `trajectdb migrate up` (`apply_migrations_dir`) runs inside replicated apply without a
    // Multi-Raft shard apply level (`scoped_apply_level() == None`). Standalone migrations MUST
    // execute under level 3 rules (NOT fall back to level-1/2 legacy rules)!
    let mig_dir = dir.join("migrations");
    fs::create_dir_all(&mig_dir).expect("create migrations dir");
    fs::write(
        mig_dir.join("0001_mv_pop_and_like.sql"),
        "CREATE MATERIALIZED VIEW mv_mig_pop ENGINE = AggregatingMergeTree() ORDER BY r POPULATE AS \
         SELECT metadata['region'] AS r, countState() AS c FROM ev_mig GROUP BY r;\n\
         CREATE TABLE mig_like (id Int64, tag String, flag Int64 MATERIALIZED (tag LIKE 'a%')) ENGINE = MergeTree ORDER BY id;\n",
    )
    .expect("write migration file");
    let applied = db
        .apply_migrations_dir(&mig_dir, None)
        .expect("standalone apply_migrations_dir must succeed");
    assert_eq!(applied.len(), 1);

    let qr = db
        .query("SELECT r, countMerge(c) AS cnt FROM mv_mig_pop GROUP BY r ORDER BY r ASC")
        .expect("query mv_mig_pop");
    assert_eq!(
        qr.rows,
        vec![
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
            vec![JsonValue::String("us".into()), JsonValue::Int(1)],
        ],
        "standalone migration POPULATE MV must group by actual map values ('eu'/'us'), not '' (level 1/2 legacy): got {:?}",
        qr.rows
    );

    let like_schema = db
        .custom_tables()
        .describe_table("mig_like")
        .expect("mig_like schema");
    let flag_expr = like_schema
        .columns
        .iter()
        .find(|c| c.name == "flag")
        .unwrap()
        .materialized_expr
        .as_deref()
        .unwrap_or("");
    assert!(
        flag_expr.contains("LIKE"),
        "standalone migration must preserve LIKE in expr_to_sql, got '{flag_expr}'"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
