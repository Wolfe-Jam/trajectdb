//! End-to-end tests for derived-table JSON path and alias filter edge cases:
//! 1. `attrs_string['key']` and `mapContains(attrs_string, 'key')` over a derived column.
//! 2. `LIMIT n BY` over a JSON path of a derived column.
//! 3. Multi-shard coordinator execution of dotted JSON paths (`p.name`), chained arrow paths
//!    (`p->'user'->'name'`), and `WHERE` filters on outer `SELECT` aliases over derived tables.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::spawn_server;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_derived_followups_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn http_sql(addr: &str, sql: &str) -> (u16, JsonValue) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut body_obj = std::collections::BTreeMap::new();
    body_obj.insert("sql".to_string(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(body_obj).to_canonical_string();
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed = json::parse(&String::from_utf8_lossy(&raw[split + 4..])).unwrap_or(JsonValue::Null);
    (status, parsed)
}

#[test]
fn e2e_derived_attrs_string_and_map_contains_subscripts() {
    let dir = make_temp_dir("attrs_string_derived");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. Base table without its own `attrs_string` column: aliasing `labels AS attrs_string`.
    db.query("CREATE TABLE ev (id Int64, labels Map(String, String)) ENGINE = MergeTree ORDER BY id")
        .expect("create ev");
    db.query(r#"INSERT INTO ev VALUES (1, '{"region":"eu"}')"#)
        .expect("insert ev");

    let r1 = db
        .query("SELECT attrs_string['region'] FROM (SELECT labels AS attrs_string FROM ev) s")
        .expect("attrs_string derived subscript");
    assert_eq!(
        r1.rows,
        vec![vec![JsonValue::String("eu".into())]],
        "attrs_string['region'] over derived column must read aliased labels map, not NULL"
    );

    let r_mc = db
        .query("SELECT mapContains(attrs_string, 'region') FROM (SELECT labels AS attrs_string FROM ev) s")
        .expect("mapContains derived");
    assert_eq!(r_mc.rows.len(), 1);
    assert!(
        matches!(r_mc.rows[0][0], JsonValue::Bool(true) | JsonValue::Int(1)),
        "mapContains(attrs_string, 'region') over derived column must be true, got {:?}",
        r_mc.rows[0][0]
    );

    // 2. Base table WITH its own `attrs_string` column: aliasing `labels AS attrs_string` MUST
    //    NOT silently read the base table's own `attrs_string` column!
    db.query(
        "CREATE TABLE ev_both (id Int64, labels Map(String, String), attrs_string Map(String, String)) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create ev_both");
    db.query(r#"INSERT INTO ev_both VALUES (1, '{"region":"eu"}', '{"region":"us"}')"#)
        .expect("insert ev_both");

    let r_shadow = db
        .query("SELECT attrs_string['region'] FROM (SELECT labels AS attrs_string FROM ev_both) s")
        .expect("attrs_string shadow");
    assert_eq!(
        r_shadow.rows,
        vec![vec![JsonValue::String("eu".into())]],
        "derived alias attrs_string must shadow base table's own attrs_string column"
    );

    // Positive control: identity pass-through `SELECT attrs_string FROM ev_both` still reads `'us'`.
    let r_id = db
        .query("SELECT attrs_string['region'] FROM (SELECT attrs_string FROM ev_both) s")
        .expect("attrs_string identity");
    assert_eq!(r_id.rows, vec![vec![JsonValue::String("us".into())]]);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_derived_limit_by_json_path_preserves_distinct_groups() {
    let dir = make_temp_dir("limit_by_json_path");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    db.query("CREATE TABLE ev (id Int64, payload String) ENGINE = MergeTree ORDER BY id")
        .expect("create ev");
    db.query(
        r#"INSERT INTO ev VALUES (1, '{"user":{"name":"ann"}}'), (2, '{"user":{"name":"bob"}}'), (3, '{"user":{"name":"ann"}}')"#,
    )
    .expect("insert ev");

    let r_arrow = db
        .query("SELECT id FROM (SELECT id, payload->'user' AS u FROM ev) s ORDER BY id LIMIT 1 BY u->'name'")
        .expect("limit 1 by arrow");
    assert_eq!(
        r_arrow.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
        "LIMIT 1 BY u->'name' must return one row per distinct user.name (ids 1 and 2)"
    );

    let r_dot = db
        .query("SELECT id FROM (SELECT id, payload->'user' AS u FROM ev) s ORDER BY id LIMIT 1 BY u.name")
        .expect("limit 1 by dot");
    assert_eq!(
        r_dot.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
        "LIMIT 1 BY u.name must return one row per distinct user.name (ids 1 and 2)"
    );

    // Replicated apply level 2 preserves v1.13.2 parity; level 3 enforces the fixed semantics.
    {
        let _l2 = ApplyLevelScope::enter(2);
        let r_l2 = db
            .query("SELECT id FROM (SELECT id, payload->'user' AS u FROM ev) s ORDER BY id LIMIT 1 BY u->'name'")
            .expect("l2 limit 1 by");
        assert_eq!(
            r_l2.rows,
            vec![vec![JsonValue::Int(1)]],
            "replicated apply level 2 must preserve legacy merge behavior for rolling-upgrade parity"
        );
    }
    {
        let _l3 = ApplyLevelScope::enter(3);
        let r_l3 = db
            .query("SELECT id FROM (SELECT id, payload->'user' AS u FROM ev) s ORDER BY id LIMIT 1 BY u->'name'")
            .expect("l3 limit 1 by");
        assert_eq!(r_l3.rows, vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]);
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_coordinator_two_shards_derived_json_paths_and_alias_filters() {
    let dir = make_temp_dir("coord_derived");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("shard_0"))).expect("open shard 0");
    let db1 = TrajectDb::open(DbConfig::new(dir.join("shard_1"))).expect("open shard 1");

    for db in [&db0, &db1] {
        db.query("CREATE TABLE ev (id Int64, payload String, name String) ENGINE = MergeTree ORDER BY id")
            .expect("create ev on shard");
        db.query("CREATE TABLE ev_nested (id Int64, payload String, name String) ENGINE = MergeTree ORDER BY id")
            .expect("create ev_nested on shard");
        db.query("CREATE TABLE ev_case (id Int64, name String) ENGINE = MergeTree ORDER BY id")
            .expect("create ev_case on shard");
    }
    db0.query(
        r#"INSERT INTO ev VALUES (1, '{"name":"json_ann","status":"ok","user":{"name":"u_ann"}}', 'col_ann')"#,
    )
    .expect("insert shard 0");
    db1.query(
        r#"INSERT INTO ev VALUES (2, '{"name":"json_bob","status":"err","user":{"name":"u_bob"}}', 'col_bob')"#,
    )
    .expect("insert shard 1");
    db0.query(
        r#"INSERT INTO ev_nested VALUES (1, '{"name":{"first":"f_ann"}}', '{"first":"wrong_ann"}')"#,
    )
    .expect("insert ev_nested shard 0");
    db1.query(
        r#"INSERT INTO ev_nested VALUES (2, '{"name":{"first":"f_bob"}}', '{"first":"wrong_bob"}')"#,
    )
    .expect("insert ev_nested shard 1");
    db0.query("INSERT INTO ev_case VALUES (1, 'A')")
        .expect("insert ev_case shard 0");
    db1.query("INSERT INTO ev_case VALUES (2, 'a')")
        .expect("insert ev_case shard 1");

    let s0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn shard 0");
    let s1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn shard 1");

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", s0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", s1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");

    let extract_row_pairs = |resp: &JsonValue, col2: &str| -> Vec<(JsonValue, JsonValue)> {
        resp.get("rows")
            .and_then(|v| v.as_array())
            .expect("rows array")
            .iter()
            .map(|r| match r {
                JsonValue::Array(arr) => (
                    arr.first().cloned().unwrap_or(JsonValue::Null),
                    arr.get(1).cloned().unwrap_or(JsonValue::Null),
                ),
                JsonValue::Object(m) => (
                    m.get("id").cloned().unwrap_or(JsonValue::Null),
                    m.get(col2).cloned().unwrap_or(JsonValue::Null),
                ),
                other => panic!("unexpected row shape: {other:?}"),
            })
            .collect()
    };

    // 1. Dotted JSON path `p.name` over derived column `payload AS p`.
    let (st1, j1) = http_sql(
        &coord.addr,
        "SELECT id, p.name FROM (SELECT id, payload AS p FROM ev) s ORDER BY id ASC",
    );
    assert_eq!(st1, 200, "coord p.name failed: {j1:?}");
    assert_eq!(
        extract_row_pairs(&j1, "p.name"),
        vec![
            (JsonValue::Int(1), JsonValue::String("json_ann".into())),
            (JsonValue::Int(2), JsonValue::String("json_bob".into())),
        ],
        "coordinator must resolve dotted JSON path p.name on derived column"
    );

    // 2. Dotted JSON path `p.name` when inner SELECT ALSO projects an unrelated `name` column.
    let (st2, j2) = http_sql(
        &coord.addr,
        "SELECT id, p.name FROM (SELECT id, payload AS p, name FROM ev) s ORDER BY id ASC",
    );
    assert_eq!(st2, 200, "coord p.name shadow failed: {j2:?}");
    assert_eq!(
        extract_row_pairs(&j2, "p.name"),
        vec![
            (JsonValue::Int(1), JsonValue::String("json_ann".into())),
            (JsonValue::Int(2), JsonValue::String("json_bob".into())),
        ],
        "coordinator must resolve p.name from p rather than unrelated inner `name` column"
    );

    // 3. Multi-step arrow JSON path `p->'user'->'name'`.
    let (st3, j3) = http_sql(
        &coord.addr,
        "SELECT id, p->'user'->'name' AS uname FROM (SELECT id, payload AS p FROM ev) s ORDER BY id ASC",
    );
    assert_eq!(st3, 200, "coord p->user->name failed: {j3:?}");
    assert_eq!(
        extract_row_pairs(&j3, "uname"),
        vec![
            (JsonValue::Int(1), JsonValue::String("u_ann".into())),
            (JsonValue::Int(2), JsonValue::String("u_bob".into())),
        ],
        "coordinator must resolve nested JSON arrow path p->'user'->'name'"
    );

    // 3b. Dotted JSON path followed by arrow (`p.name->'first'`) when inner SELECT also projects
    //     an unrelated `name` column must resolve `p.name` on `p` before falling back to `name`.
    let (st3b, j3b) = http_sql(
        &coord.addr,
        "SELECT id, p.name->'first' AS fname FROM (SELECT id, payload AS p, name FROM ev_nested) s ORDER BY id ASC",
    );
    assert_eq!(st3b, 200, "coord p.name->first failed: {j3b:?}");
    assert_eq!(
        extract_row_pairs(&j3b, "fname"),
        vec![
            (JsonValue::Int(1), JsonValue::String("f_ann".into())),
            (JsonValue::Int(2), JsonValue::String("f_bob".into())),
        ],
        "coordinator must resolve p.name->'first' via p rather than unrelated inner `name` column"
    );

    // 4. Filter on an outer SELECT alias over a derived table through the coordinator.
    let (st4, j4) = http_sql(
        &coord.addr,
        "SELECT id, upper(name) AS uname FROM (SELECT id, name FROM ev) s WHERE uname LIKE 'COL_A%' ORDER BY id ASC",
    );
    assert_eq!(st4, 200, "coord alias LIKE failed: {j4:?}");
    assert_eq!(
        extract_row_pairs(&j4, "uname"),
        vec![(JsonValue::Int(1), JsonValue::String("COL_ANN".into()))],
        "coordinator WHERE filter on outer SELECT alias must match rows"
    );

    let (st5, j5) = http_sql(
        &coord.addr,
        "SELECT id, p->'status' AS st FROM (SELECT id, payload AS p FROM ev) s WHERE st IS NOT NULL AND st != 'ok' ORDER BY id ASC",
    );
    assert_eq!(st5, 200, "coord alias IS NOT NULL failed: {j5:?}");
    assert_eq!(
        extract_row_pairs(&j5, "st"),
        vec![(JsonValue::Int(2), JsonValue::String("err".into()))],
        "coordinator WHERE filter on JSON-path SELECT alias must match rows"
    );

    // 5. Self-referential and mutually cyclic outer aliases over missing inner columns must NOT
    //    hang/recurse in the coordinator.
    let t_self = std::time::Instant::now();
    let (st6, j6) = http_sql(
        &coord.addr,
        "SELECT id, if(status = '', 'unknown', status) AS status FROM (SELECT id FROM ev) s ORDER BY id ASC",
    );
    assert!(
        t_self.elapsed() < Duration::from_secs(2),
        "self-referential alias query must terminate immediately, took {:?}",
        t_self.elapsed()
    );
    assert_eq!(st6, 200, "self-referential alias query failed: {j6:?}");
    assert_eq!(
        extract_row_pairs(&j6, "status"),
        vec![
            (JsonValue::Int(1), JsonValue::Null),
            (JsonValue::Int(2), JsonValue::Null),
        ],
        "self-referential alias over missing inner column must stop expanding cleanly"
    );

    let t_cyc = std::time::Instant::now();
    let (st7, j7) = http_sql(
        &coord.addr,
        "SELECT id, if(a = '', 'x', b) AS b, if(b = '', 'y', a) AS a FROM (SELECT id FROM ev) s ORDER BY id ASC",
    );
    assert!(
        t_cyc.elapsed() < Duration::from_secs(2),
        "mutually cyclic alias query must terminate immediately, took {:?}",
        t_cyc.elapsed()
    );
    assert_eq!(st7, 200, "mutually cyclic alias query failed: {j7:?}");

    // Positive control: when the inner query DOES project the same column name, `if(...) AS name`
    // reads the inner column cleanly.
    let (st8, j8) = http_sql(
        &coord.addr,
        "SELECT id, if(name = 'col_ann', 'matched', name) AS name FROM (SELECT id, name FROM ev) s ORDER BY id ASC",
    );
    assert_eq!(st8, 200, "inner-present alias query failed: {j8:?}");
    assert_eq!(
        extract_row_pairs(&j8, "name"),
        vec![
            (JsonValue::Int(1), JsonValue::String("matched".into())),
            (JsonValue::Int(2), JsonValue::String("col_bob".into())),
        ],
        "positive control: same-name alias over present inner column must resolve inner column"
    );

    // 6. GROUP BY on an alias shadowing an inner column (`lower(name) AS name ... GROUP BY name`)
    //    must merge 'A' and 'a' across shards into a single group ('a', 2), not two ('a', 1) rows!
    let (st9, j9) = http_sql(
        &coord.addr,
        "SELECT lower(name) AS name, count(*) AS cnt FROM (SELECT name FROM ev_case) s GROUP BY name",
    );
    assert_eq!(st9, 200, "coord GROUP BY shadowing alias failed: {j9:?}");
    let gb_rows = j9
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    assert_eq!(
        gb_rows.len(),
        1,
        "GROUP BY lower(name) AS name over 'A' and 'a' must collapse to 1 group, got {gb_rows:?}"
    );
    let (gb_name, gb_cnt) = match &gb_rows[0] {
        JsonValue::Array(arr) => (arr[0].clone(), arr[1].clone()),
        JsonValue::Object(m) => (
            m.get("name").cloned().unwrap_or(JsonValue::Null),
            m.get("cnt").cloned().unwrap_or(JsonValue::Null),
        ),
        other => panic!("unexpected row shape: {other:?}"),
    };
    assert_eq!(gb_name, JsonValue::String("a".into()));
    assert_eq!(gb_cnt, JsonValue::Int(2));

    // 7. Diamond-chained aliases (18 levels -> 2^18 without memoization) must stay O(N) per row!
    let mut chain_terms = vec!["id + 1 AS a1".to_string()];
    for lvl in 2..=18usize {
        let prev = lvl - 1;
        chain_terms.push(format!("a{prev} + a{prev} AS a{lvl}"));
    }
    let diamond_sql = format!(
        "SELECT id, {} FROM (SELECT id FROM ev) s ORDER BY id ASC",
        chain_terms.join(", ")
    );
    let t_diamond = std::time::Instant::now();
    let (st10, j10) = http_sql(&coord.addr, &diamond_sql);
    assert!(
        t_diamond.elapsed() < Duration::from_secs(2),
        "memoized diamond alias chain must complete in O(N), took {:?}",
        t_diamond.elapsed()
    );
    assert_eq!(st10, 200, "diamond alias query failed: {j10:?}");
    let d_rows = j10
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("diamond rows");
    assert_eq!(d_rows.len(), 2);
    let last_col = |row: &JsonValue| match row {
        JsonValue::Array(arr) => arr.last().cloned().unwrap_or(JsonValue::Null),
        JsonValue::Object(m) => m.get("a18").cloned().unwrap_or(JsonValue::Null),
        other => panic!("unexpected diamond row: {other:?}"),
    };
    // For id=1: a1=2, a18 = 2 * 2^17 = 262144; for id=2: a1=3, a18 = 3 * 2^17 = 393216.
    assert_eq!(last_col(&d_rows[0]), JsonValue::Int(262_144));
    assert_eq!(last_col(&d_rows[1]), JsonValue::Int(393_216));

    drop(coord);
    drop(s0);
    drop(s1);
    let _ = fs::remove_dir_all(&dir);
}
