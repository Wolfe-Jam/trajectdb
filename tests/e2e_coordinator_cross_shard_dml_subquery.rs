//! End-to-end tests verifying that a multi-shard coordinator refuses broadcast
//! `DELETE`, `UPDATE`, and `ALTER TABLE ... DELETE/UPDATE` statements whose `WHERE`
//! or `SET` clauses contain subqueries reading sharded rows, while preserving
//! single-shard execution and the co-located `spans` `trace_id IN (...)` exception.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    spawn_coordinator, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::spawn_server;

const EXPECTED_ERR: &str = "DELETE/UPDATE with a subquery over sharded rows is not run across shards: each shard would answer it from its own rows. Run the subquery first and pass its result as literals.";

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_coord_dml_subq_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let header_str = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = header_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, resp_body)
}

fn http_sql(addr: &str, sql: &str) -> (u16, String) {
    let mut obj = BTreeMap::new();
    obj.insert("sql".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(obj).to_canonical_string();
    http_req(addr, "POST", "/api/v1/query", body.as_bytes(), &[])
}

fn shard_count(db: &TrajectDb, table: &str) -> i64 {
    let res = db.query(&format!("SELECT count() FROM {table}")).unwrap();
    match res.rows.first().and_then(|r| r.first()) {
        Some(JsonValue::Int(n)) => *n,
        Some(JsonValue::UInt(n)) => *n as i64,
        other => panic!("unexpected count for {table}: {other:?}"),
    }
}

fn seed_events_and_keep_users(coord_addr: &str) {
    let (st, body) = http_sql(
        coord_addr,
        "CREATE TABLE events (trace_id String, user_id String, flag Int64) ENGINE = MergeTree ORDER BY (trace_id, user_id)",
    );
    assert_eq!(st, 200, "create events: {body}");
    let (st, body) = http_sql(
        coord_addr,
        "CREATE TABLE keep_users (user_id String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create keep_users: {body}");

    // Insert 300 events distributed across u1, u2, u3 with distinct trace_ids so all 3 shards
    // hold rows for all users.
    for batch_start in (0..300usize).step_by(50) {
        let mut vals = Vec::new();
        for i in batch_start..(batch_start + 50) {
            let tid = TraceId((0x1000_0000u128 + i as u128).to_be_bytes()).to_hex();
            let uid = format!("u{}", (i % 3) + 1);
            vals.push(format!("('{tid}', '{uid}', 0)"));
        }
        let sql = format!("INSERT INTO events VALUES {}", vals.join(", "));
        let (st, body) = http_sql(coord_addr, &sql);
        assert_eq!(st, 200, "insert events batch {batch_start}: {body}");
    }
    // Insert u1 and u2 into keep_users (each lands on one shard via default routing).
    let (st, body) = http_sql(coord_addr, "INSERT INTO keep_users VALUES ('u1'), ('u2')");
    assert_eq!(st, 200, "insert keep_users: {body}");
}

#[test]
fn coordinator_refuses_not_in_delete() {
    // Part A: 3 real HTTP shards + coordinator
    {
        let dir = tmp_dir("3shard_http");
        let mut dbs = Vec::new();
        let mut servers = Vec::new();
        let mut ring = ConsistentHashRing::new(64);
        for sid in 0..3u32 {
            let db = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
            let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
            ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
            dbs.push(db);
            servers.push(srv);
        }
        let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
        let caddr = coord.addr.to_string();

        seed_events_and_keep_users(&caddr);

        let before_counts: Vec<i64> = dbs.iter().map(|db| shard_count(db, "events")).collect();
        assert_eq!(before_counts.iter().sum::<i64>(), 300);
        assert!(
            before_counts.iter().all(|&c| c > 0),
            "events must span all 3 shards: {before_counts:?}"
        );

        // 1. DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users) -> 400
        let (st, body) = http_sql(
            &caddr,
            "DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
        );
        assert_eq!(st, 400, "expected 400 for NOT IN DELETE: {body}");
        assert!(body.contains(EXPECTED_ERR), "unexpected message: {body}");
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_counts,
            "per-shard row counts must remain unchanged after refused DELETE"
        );

        // 2. ALTER TABLE events DELETE WHERE ... -> 400
        let (st, body) = http_sql(
            &caddr,
            "ALTER TABLE events DELETE WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
        );
        assert_eq!(st, 400, "expected 400 for ALTER DELETE: {body}");
        assert!(body.contains(EXPECTED_ERR), "unexpected message: {body}");
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_counts,
        );

        // 3. UPDATE events SET ... WHERE user_id IN (SELECT ...) -> 400
        let (st, body) = http_sql(
            &caddr,
            "UPDATE events SET flag = 7 WHERE user_id IN (SELECT user_id FROM keep_users)",
        );
        assert_eq!(st, 400, "expected 400 for UPDATE IN subquery: {body}");
        assert!(body.contains(EXPECTED_ERR), "unexpected message: {body}");
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_counts,
        );
        for db in &dbs {
            let res = db.query("SELECT count() FROM events WHERE flag != 0").unwrap();
            assert_eq!(res.rows[0][0], JsonValue::Int(0));
        }

        // 4. ClickHouse HTTP POST / also refuses with 400 and leaves every shard untouched.
        let (st, body) = http_req(
            &caddr,
            "POST",
            "/",
            b"DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
            &[("Content-Type", "text/plain")],
        );
        assert_eq!(st, 400, "expected 400 on ClickHouse HTTP: {body}");
        assert!(body.contains(EXPECTED_ERR), "unexpected CH HTTP msg: {body}");
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_counts,
        );

        drop(coord);
        drop(servers);
        drop(dbs);
        let _ = fs::remove_dir_all(&dir);
    }

    // Part B: 2-shard Multi-Raft cluster + coordinator
    {
        let dir = tmp_dir("2shard_multiraft");
        let mut ring = ConsistentHashRing::new(64);
        let mut replica_map: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
        let mut shard_nodes: Vec<Vec<Arc<MultiRaftClusterNode>>> = Vec::new();
        let mut shard_dbs: Vec<Vec<Arc<TrajectDb>>> = Vec::new();
        let mut shard_servers = Vec::new();

        for sid in 0..2u32 {
            let mut nodes = Vec::new();
            let mut dbs = Vec::new();
            let mut http_eps = Vec::new();
            let mut mr_reps = Vec::new();
            for r in 0..3u64 {
                let nid = u64::from(sid) * 10 + r + 1;
                let mut cfg = MultiRaftNodeConfig::new(
                    nid,
                    "127.0.0.1:0",
                    dir.join(format!("s{sid}_raft_{nid}")),
                );
                cfg.heartbeat_ms = 50;
                cfg.election_timeout_ms = 240;
                nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
            }
            for node in &nodes {
                let nid = node.node_id();
                let db = Arc::new(
                    TrajectDb::open(DbConfig::new(dir.join(format!("s{sid}_db_{nid}")))).unwrap(),
                );
                let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).unwrap();
                let http_url = format!("http://{}", srv.addr);
                http_eps.push(http_url.clone());
                mr_reps.push(ShardReplicaEndpoint::new(
                    nid,
                    sid,
                    http_url,
                    node.addr().to_string(),
                ));
                let peers: HashMap<u64, String> = nodes
                    .iter()
                    .filter(|n| n.node_id() != nid)
                    .map(|n| (n.node_id(), n.addr().to_string()))
                    .collect();
                node.add_shard(sid, peers, db.clone(), None).unwrap();
                dbs.push(db);
                shard_servers.push(srv);
            }
            ring.add_shard(sid, http_eps);
            replica_map.insert(sid, mr_reps);
            shard_nodes.push(nodes);
            shard_dbs.push(dbs);
        }

        let mut leader_idxs = Vec::new();
        for (sid, nodes) in shard_nodes.iter().enumerate() {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut found = None;
            while Instant::now() < deadline {
                for (i, n) in nodes.iter().enumerate() {
                    if let Ok(st) = n.shard_status(sid as u32)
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
            leader_idxs.push(found.expect("multiraft shard must elect leader"));
        }

        let router = Arc::new(ShardLeaderRouter::with_replicas(
            replica_map,
            None,
            "localhost",
        ));
        let coord = spawn_coordinator_with_config(
            ring,
            CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
        )
        .unwrap();
        let caddr = coord.addr.to_string();

        seed_events_and_keep_users(&caddr);

        let leader_counts = |shard_dbs: &[Vec<Arc<TrajectDb>>], leaders: &[usize]| -> Vec<i64> {
            shard_dbs
                .iter()
                .zip(leaders.iter())
                .map(|(dbs, &li)| shard_count(&dbs[li], "events"))
                .collect()
        };
        let before = leader_counts(&shard_dbs, &leader_idxs);
        assert_eq!(before.iter().sum::<i64>(), 300);

        for sql in [
            "DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
            "ALTER TABLE events DELETE WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
            "UPDATE events SET flag = 3 WHERE user_id IN (SELECT user_id FROM keep_users)",
        ] {
            let (st, body) = http_sql(&caddr, sql);
            assert_eq!(st, 400, "Multi-Raft expected 400 for `{sql}`: {body}");
            assert!(body.contains(EXPECTED_ERR), "Multi-Raft msg: {body}");
        }
        assert_eq!(
            leader_counts(&shard_dbs, &leader_idxs),
            before,
            "Multi-Raft shard counts must remain unchanged after refused DML subqueries"
        );

        // Multi-Raft migration record with cross-shard DML subquery is also refused with 400.
        let mig_body = br#"{"version":"mr_subq_1","statements":["DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)"]}"#;
        let (st, body) = http_req(
            &caddr,
            "POST",
            "/api/v1/admin/migrations/record",
            mig_body,
            &[],
        );
        assert_eq!(st, 400, "Multi-Raft migration expected 400: {body}");
        assert!(body.contains(EXPECTED_ERR), "Multi-Raft migration msg: {body}");
        assert_eq!(leader_counts(&shard_dbs, &leader_idxs), before);

        drop(coord);
        drop(shard_servers);
        drop(shard_nodes);
        drop(shard_dbs);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn cross_shard_dml_shapes() {
    // 1. Multi-shard coordinator covering all refused shapes, migrations, rollback, and safe exception.
    {
        let dir = tmp_dir("shapes_3shard");
        let mut dbs = Vec::new();
        let mut servers = Vec::new();
        let mut ring = ConsistentHashRing::new(64);
        for sid in 0..3u32 {
            let db = TrajectDb::open(DbConfig::new(dir.join(format!("shard_{sid}")))).unwrap();
            let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
            ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
            dbs.push(db);
            servers.push(srv);
        }
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
        cfg.broadcast_dimension_tables.insert("dim".into());
        let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();
        let caddr = coord.addr.to_string();

        seed_events_and_keep_users(&caddr);
        let (st, body) = http_sql(
            &caddr,
            "CREATE TABLE keep_pairs (user_id String, trace_id String) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "create keep_pairs: {body}");
        let (st, body) = http_sql(
            &caddr,
            "CREATE TABLE dim (id String, label String) ENGINE = MergeTree ORDER BY id",
        );
        assert_eq!(st, 200, "create dim: {body}");
        let (st, body) = http_sql(&caddr, "INSERT INTO dim VALUES ('u1', 'keep'), ('u3', 'drop')");
        assert_eq!(st, 200, "insert dim: {body}");

        let before_events: Vec<i64> = dbs.iter().map(|db| shard_count(db, "events")).collect();
        let before_dim: Vec<i64> = dbs.iter().map(|db| shard_count(db, "dim")).collect();

        // All refused DML shapes across broadcast_cluster_ddl, try_route_broadcast_dim_dml,
        // and execute_scatter_gather_sql_cancellable:
        let refused_sqls = [
            // UPDATE WHERE subquery
            "UPDATE events SET flag = 1 WHERE user_id IN (SELECT user_id FROM keep_users)",
            // UPDATE SET scalar subquery
            "UPDATE events SET flag = (SELECT count() FROM keep_users) WHERE user_id = 'u1'",
            // ALTER DELETE EXISTS
            "ALTER TABLE events DELETE WHERE EXISTS (SELECT 1 FROM keep_users WHERE keep_users.user_id = events.user_id)",
            // ALTER UPDATE CASE with subquery
            "ALTER TABLE events UPDATE flag = CASE WHEN user_id IN (SELECT user_id FROM keep_users) THEN 1 ELSE 0 END WHERE user_id = 'u1'",
            // Multi-action ALTER (ADD COLUMN + DELETE subquery) - must refuse BEFORE any shard adds column!
            "ALTER TABLE events ADD COLUMN extra_note String DEFAULT '', DELETE WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
            // Tuple NOT IN subquery
            "DELETE FROM events WHERE (user_id, trace_id) NOT IN (SELECT user_id, trace_id FROM keep_pairs)",
            // EXPLAIN ANALYZE DELETE with subquery
            "EXPLAIN ANALYZE DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
            // EXPLAIN ANALYZE DELETE with a pinned trace_id AND subquery over another table
            "EXPLAIN ANALYZE DELETE FROM events WHERE trace_id = '00000000000000000000000010000000' AND user_id NOT IN (SELECT user_id FROM keep_users)",
            // Space-qualified broadcast dimension UPDATE (handled by try_route_broadcast_dim_dml)
            "UPDATE default . dim SET label = 'updated' WHERE id NOT IN (SELECT user_id FROM keep_users)",
            // Space-qualified non-broadcast table UPDATE (handled by execute_scatter_gather_sql)
            "UPDATE default . events SET flag = 9 WHERE user_id IN (SELECT user_id FROM keep_users)",
        ];

        for sql in refused_sqls {
            let (st, body) = http_sql(&caddr, sql);
            assert_eq!(st, 400, "expected HTTP 400 for `{sql}`: {body}");
            assert!(
                body.contains(EXPECTED_ERR),
                "unexpected error text for `{sql}`: {body}"
            );
        }

        // Verify zero side effects on any shard (including multi-action ALTER did not add `extra_note`).
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_events
        );
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "dim")).collect::<Vec<_>>(),
            before_dim
        );
        for db in &dbs {
            let desc = db.query("DESCRIBE TABLE events").unwrap();
            assert!(
                !desc.rows.iter().any(|r| matches!(r.first(), Some(JsonValue::String(c)) if c == "extra_note")),
                "multi-action ALTER must be refused before any shard adds column: {:?}",
                desc.rows
            );
            let dim_updated = db
                .query("SELECT count() FROM dim WHERE label = 'updated'")
                .unwrap();
            assert_eq!(dim_updated.rows[0][0], JsonValue::Int(0));
        }

        // Migrations: forward statement, `down` statement, and `PREPARE` template all refused.
        for (label, payload) in [
            (
                "forward",
                r#"{"version":"m_fwd_1","statements":["DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)"]}"#,
            ),
            (
                "down",
                r#"{"version":"m_down_1","statements":["CREATE TABLE mig_tmp (id Int64) ENGINE=MergeTree ORDER BY id"],"down":["DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)"]}"#,
            ),
            (
                "prepare",
                r#"{"version":"m_prep_1","statements":["PREPARE del_ev AS DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users WHERE user_id != $1)"]}"#,
            ),
        ] {
            let (st, body) = http_req(
                &caddr,
                "POST",
                "/api/v1/admin/migrations/record",
                payload.as_bytes(),
                &[],
            );
            assert_eq!(st, 400, "migration {label} expected 400: {body}");
            assert!(body.contains(EXPECTED_ERR), "migration {label} msg: {body}");
        }
        for db in &dbs {
            assert!(
                db.query("SELECT * FROM mig_tmp LIMIT 1").is_err(),
                "refused `down` migration must not create mig_tmp on any shard"
            );
        }

        // Idempotent resend when every replica already records that migration version is allowed through.
        let rec_ok = r#"{"version":"m_already_1","name":"already","checksum":"abc123","statements":[]}"#;
        let (st, body) = http_req(
            &caddr,
            "POST",
            "/api/v1/admin/migrations/record",
            rec_ok.as_bytes(),
            &[],
        );
        assert_eq!(st, 200, "seed already-recorded migration: {body}");
        let resend_with_subq = r#"{"version":"m_already_1","name":"already","checksum":"abc123","statements":["DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)"]}"#;
        let (st, body) = http_req(
            &caddr,
            "POST",
            "/api/v1/admin/migrations/record",
            resend_with_subq.as_bytes(),
            &[],
        );
        assert_eq!(
            st, 200,
            "already-recorded migration version must pass through idempotently: {body}"
        );
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_events
        );

        // Migration rollback (`inverse_sqls`) with cross-shard DML subquery is refused with 400.
        let rb_body = r#"{"version":"m_already_1","inverse_sqls":["DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)"]}"#;
        let (st, body) = http_req(
            &caddr,
            "POST",
            "/api/v1/admin/migrations/rollback",
            rb_body.as_bytes(),
            &[],
        );
        assert_eq!(st, 400, "rollback expected 400: {body}");
        assert!(body.contains(EXPECTED_ERR), "rollback msg: {body}");
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "events")).collect::<Vec<_>>(),
            before_events
        );

        // Tableless subquery is still allowed on multi-shard.
        let (st, body) = http_sql(
            &caddr,
            "DELETE FROM events WHERE user_id IN (SELECT 'no_such_user')",
        );
        assert_eq!(st, 200, "tableless subquery must remain allowed: {body}");

        // Safe co-located exception: `DELETE FROM spans WHERE trace_id IN (SELECT DISTINCT trace_id FROM scores WHERE value_num < 0.5)`
        // Seed spans + scores routed to all 3 shards by trace_id!
        let mut low_traces = Vec::new();
        let mut high_traces = Vec::new();
        for sid in 0..3u32 {
            let mut found_low = None;
            let mut found_high = None;
            for n in 1u128..5000 {
                let tid = TraceId((0x9000_0000u128 + u128::from(sid) * 10_000 + n).to_be_bytes());
                if ring.route(&tid.to_hex()).map(|s| s.shard_id) == Some(sid) {
                    if found_low.is_none() {
                        found_low = Some(tid);
                    } else if found_high.is_none() {
                        found_high = Some(tid);
                        break;
                    }
                }
            }
            let t_low = found_low.expect("find low trace for shard");
            let t_high = found_high.expect("find high trace for shard");
            low_traces.push((sid, t_low));
            high_traces.push((sid, t_high));
            for (tid, score_val) in [(t_low, 0.2f64), (t_high, 0.9f64)] {
                let span_id = SpanId::new_random();
                dbs[sid as usize]
                    .ingest_span(Span {
                        trace_id: tid,
                        span_id,
                        user_id: "alice".into(),
                        name: "step".into(),
                        output_text: "ok".into(),
                        start_ns: now_unix_nanos(),
                        end_ns: now_unix_nanos() + 1000,
                        ..Span::default()
                    })
                    .unwrap();
                let ts = now_unix_nanos();
                dbs[sid as usize]
                    .put_score(EvalScore {
                        score_id: format!("sc_{sid}_{}", (score_val * 10.0) as i64),
                        trace_id: tid,
                        span_id: Some(span_id),
                        name: "quality".into(),
                        value_num: Some(score_val),
                        value_bool: Some(score_val >= 0.5),
                        value_cat: None,
                        source: ScoreSource::Heuristic,
                        evaluator_version: String::new(),
                        rationale: String::new(),
                        experiment_id: String::new(),
                        dataset_item_id: String::new(),
                        created_ns: ts,
                        version_ns: ts,
                    })
                    .unwrap();
            }
        }

        // First confirm NOT IN on spans/scores IS refused with 400 and leaves all 6 spans intact.
        let (st, body) = http_sql(
            &caddr,
            "DELETE FROM spans WHERE trace_id NOT IN (SELECT DISTINCT trace_id FROM scores WHERE value_num < 0.5)",
        );
        assert_eq!(st, 400, "spans NOT IN must be refused: {body}");
        assert!(body.contains(EXPECTED_ERR), "spans NOT IN msg: {body}");
        assert_eq!(
            dbs.iter().map(|db| shard_count(db, "spans")).sum::<i64>(),
            6
        );

        // Now run the safe IN exception -> HTTP 200, removes all 3 low-score traces, keeps all 3 high-score traces!
        let (st, body) = http_sql(
            &caddr,
            "DELETE FROM spans WHERE trace_id IN (SELECT DISTINCT trace_id FROM scores WHERE value_num < 0.5)",
        );
        assert_eq!(st, 200, "safe co-located spans IN must succeed: {body}");
        for (sid, tid) in &low_traces {
            assert!(
                dbs[*sid as usize].get_trace_spans(tid).unwrap().is_empty(),
                "low-score trace on shard {sid} must be deleted"
            );
        }
        for (sid, tid) in &high_traces {
            assert_eq!(
                dbs[*sid as usize].get_trace_spans(tid).unwrap().len(),
                1,
                "high-score trace on shard {sid} must remain"
            );
        }

        drop(coord);
        drop(servers);
        drop(dbs);
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Positive control: single-shard coordinator STILL allows cross-shard-shaped DML subqueries
    //    and migrations!
    {
        let dir = tmp_dir("single_shard_ok");
        let db = TrajectDb::open(DbConfig::new(dir.join("shard_0"))).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, vec![format!("http://{}", srv.addr)]);
        let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
        let caddr = coord.addr.to_string();

        seed_events_and_keep_users(&caddr);
        assert_eq!(shard_count(&db, "events"), 300);

        let (st, body) = http_sql(
            &caddr,
            "DELETE FROM events WHERE user_id NOT IN (SELECT user_id FROM keep_users)",
        );
        assert_eq!(st, 200, "single-shard DELETE NOT IN must succeed: {body}");
        // u1 (100) + u2 (100) remain; u3 (100) removed.
        assert_eq!(shard_count(&db, "events"), 200);

        let mig_body = r#"{"version":"single_1","statements":["UPDATE events SET flag = 5 WHERE user_id IN (SELECT user_id FROM keep_users)"]}"#;
        let (st, body) = http_req(
            &caddr,
            "POST",
            "/api/v1/admin/migrations/record",
            mig_body.as_bytes(),
            &[],
        );
        assert_eq!(st, 200, "single-shard migration with subquery must succeed: {body}");
        let updated = db
            .query("SELECT count() FROM events WHERE flag = 5")
            .unwrap();
        assert_eq!(updated.rows[0][0], JsonValue::Int(200));

        drop(coord);
        drop(srv);
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
