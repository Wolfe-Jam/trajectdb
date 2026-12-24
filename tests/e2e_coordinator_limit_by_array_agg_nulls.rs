//! End-to-end 3-shard coordinator vs single-node parity tests covering:
//! 1. `LIMIT n BY <exprs>` combined with outer `LIMIT`/`OFFSET` (on both `spans` and custom tables).
//! 2. Unclamped distributed `groupArray`, `groupArray(N)`, `groupUniqArray`, `groupArraySorted`,
//!    and `string_agg` over 120,000 rows plus HTTP 429 refusal when exceeding the coordinator
//!    working-memory budget (`--coordinator-memory-limit-mb`).
//! 3. `ORDER BY ... ASC|DESC NULLS FIRST|LAST` across `DISTINCT`, `GROUP BY`, plain scans,
//!    unprojected `ORDER BY`, derived subqueries, and set operations with and without `LIMIT`/`OFFSET`.

use super::cluster_http_common::*;

use std::fmt::Write as _;
use std::thread;
use trajectdb::codec::json::{self, JsonValue};

fn run_sql_status(addr: &str, sql: &str) -> (u16, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    http_request(addr, "POST", "/api/v1/query", &body)
}

fn run_sql_ok(addr: &str, sql: &str) -> JsonValue {
    let (st, resp) = run_sql_status(addr, sql);
    assert_eq!(st, 200, "query `{sql}` on {addr} failed ({st}): {resp}");
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}) for `{sql}`: {resp}"))
}

fn extract_rows(doc: &JsonValue, sql: &str) -> Vec<Vec<JsonValue>> {
    let cols: Vec<String> = doc
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("missing columns for `{sql}`: {doc:?}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows = doc
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("missing rows for `{sql}`: {doc:?}"));
    rows.iter()
        .map(|r| match r {
            JsonValue::Array(arr) => arr.clone(),
            JsonValue::Object(map) => cols
                .iter()
                .map(|c| map.get(c).cloned().unwrap_or(JsonValue::Null))
                .collect(),
            other => vec![other.clone()],
        })
        .collect()
}

fn exact_eq_val(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        (JsonValue::Int(x), JsonValue::Int(y)) => x == y,
        (JsonValue::Float(x), JsonValue::Float(y)) => {
            if x.is_nan() && y.is_nan() {
                true
            } else {
                (x - y).abs() <= 1e-6 * x.abs().max(y.abs()).max(1.0)
            }
        }
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| exact_eq_val(x, y))
        }
        (JsonValue::Object(xm), JsonValue::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| exact_eq_val(xv, yv)))
        }
        _ => false,
    }
}

fn assert_rows_parity(
    coord_addr: &str,
    single_addr: &str,
    sql: &str,
    label: &str,
) -> Vec<Vec<JsonValue>> {
    let c_rows = extract_rows(&run_sql_ok(coord_addr, sql), sql);
    let s_rows = extract_rows(&run_sql_ok(single_addr, sql), sql);
    assert_eq!(
        c_rows.len(),
        s_rows.len(),
        "{label}: row count mismatch for `{sql}`\n  coordinator: {c_rows:?}\n  single_node: {s_rows:?}"
    );
    for (ri, (cr, sr)) in c_rows.iter().zip(s_rows.iter()).enumerate() {
        assert_eq!(
            cr.len(),
            sr.len(),
            "{label}: col count mismatch at row {ri} for `{sql}`\n  coordinator: {cr:?}\n  single_node: {sr:?}"
        );
        for (ci, (cv, sv)) in cr.iter().zip(sr.iter()).enumerate() {
            assert!(
                exact_eq_val(cv, sv),
                "{label}: value mismatch at row {ri} col {ci} for `{sql}`\n  coordinator: {cv:?}\n  single_node: {sv:?}\n  all coord: {c_rows:?}\n  all single: {s_rows:?}"
            );
        }
    }
    c_rows
}

fn post_json_each_row(addr: &str, table: &str, ndjson: &str) {
    let path = format!("/?query=INSERT%20INTO%20{table}%20FORMAT%20JSONEachRow");
    let (st, _, body) = http_raw(
        addr,
        "POST",
        &path,
        &[("Content-Type", "text/plain")],
        ndjson.as_bytes(),
    );
    assert!(
        (200..300).contains(&st),
        "JSONEachRow insert into `{table}` on {addr} failed ({st}): {}",
        String::from_utf8_lossy(&body)
    );
}

#[test]
fn coordinator_limit_by_with_outer_limit_offset_matches_single_node() {
    let dir = make_temp_dir("coord_limit_by_outer_page");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // 1. Ingest 30 traces x 10 spans = 300 spans into both coordinator and single-node reference.
    //    Use 1..=30 so trace_id is never all-zeros (which ingest treats as unset/auto-generated).
    let mut span_objs = Vec::with_capacity(300);
    for t in 1..=30u64 {
        let tid = format!("{t:032x}");
        for s in 0..10u64 {
            let sid = format!("{:016x}", t * 100 + s + 1);
            let dur = ((t * 7 + s * 13) % 100) + 1;
            let start_ns = 1_700_000_000_000_000_000u64 + (t * 100 + s) * 1_000_000;
            span_objs.push(format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op_{t:03}_{s:02}","start_ns":{start_ns},"duration_ms":{dur}}}"#
            ));
        }
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!((200..300).contains(&st), "spans batch ingest to {target} failed ({st}): {resp}");
    }

    // Confirm all 3 shards hold spans so coordinator queries genuinely merge across shards.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 spans");
    }

    // 2. Create custom table `events` with 30 logical keys x 10 rows scattered across all 3 shards
    //    (each key spans multiple shards because `trace_id` differs from `k`).
    let ddl = "CREATE TABLE events (\
        trace_id String, \
        k String, \
        seq Int64, \
        grp String, \
        sub String, \
        score Int64\
    ) ENGINE = MergeTree() ORDER BY (k, seq)";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    let mut ev_rows = String::new();
    for k_idx in 0..30i64 {
        let k = format!("k{k_idx:03}");
        let grp = format!("g{:02}", k_idx % 6);
        for seq in 0..10i64 {
            let tid = format!("{:032x}", 0x50000 + (k_idx * 10 + seq) * 7919);
            let sub = format!("sub_{}", seq % 4);
            let score = ((k_idx * 11 + seq * 17) % 97) + 1;
            let _ = writeln!(
                ev_rows,
                r#"{{"trace_id":"{tid}","k":"{k}","seq":{seq},"grp":"{grp}","sub":"{sub}","score":{score}}}"#
            );
        }
    }
    post_json_each_row(&coord, "events", &ev_rows);
    post_json_each_row(&single, "events", &ev_rows);

    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt =
            extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM events"), "cnt")[0][0]
                .as_i64()
                .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 rows in `events`");
    }

    // 3. Spans parity: LIMIT n BY with and without outer LIMIT/OFFSET (plus controls & unprojected BY).
    let span_queries = [
        (
            "spans_limit_2_by_limit_6",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 6",
            6usize,
        ),
        (
            "spans_limit_2_by_limit_6_offset_20",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 6 OFFSET 20",
            6usize,
        ),
        (
            "spans_limit_1_by_limit_12",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 1 BY trace_id LIMIT 12",
            12usize,
        ),
        (
            "spans_limit_2_by_comma_offset_limit",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 20, 6",
            6usize,
        ),
        (
            "spans_limit_2_by_pg_offset_limit",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id OFFSET 20 LIMIT 6",
            6usize,
        ),
        (
            "spans_limit_2_by_offset_only",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id OFFSET 50",
            10usize,
        ),
        (
            "spans_limit_2_by_only_control",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id",
            60usize,
        ),
        (
            "spans_plain_limit_offset_control",
            "SELECT trace_id, span_id FROM spans ORDER BY trace_id, span_id LIMIT 6 OFFSET 20",
            6usize,
        ),
        (
            "spans_limit_by_non_key_order",
            "SELECT trace_id, span_id, duration_ms FROM spans ORDER BY duration_ms DESC, trace_id ASC, span_id ASC LIMIT 2 BY trace_id LIMIT 8 OFFSET 4",
            8usize,
        ),
        (
            "spans_limit_by_unprojected_key",
            "SELECT span_id FROM spans ORDER BY trace_id, span_id LIMIT 2 BY trace_id LIMIT 6 OFFSET 4",
            6usize,
        ),
    ];

    for (label, sql, expected_len) in span_queries {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), expected_len, "{label}: expected {expected_len} rows");
    }

    // 4. Custom table parity: cross-shard keys split across shards + grouped LIMIT n BY.
    let custom_queries = [
        (
            "custom_limit_2_by_limit_6",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 2 BY k LIMIT 6",
            6usize,
        ),
        (
            "custom_limit_2_by_limit_6_offset_20",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 2 BY k LIMIT 6 OFFSET 20",
            6usize,
        ),
        (
            "custom_limit_1_by_limit_12",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 1 BY k LIMIT 12",
            12usize,
        ),
        (
            "custom_limit_2_by_only",
            "SELECT k, seq FROM events ORDER BY k, seq LIMIT 2 BY k",
            60usize,
        ),
        (
            "custom_limit_2_by_non_key_sort",
            "SELECT k, seq, score FROM events ORDER BY score DESC, k ASC, seq ASC LIMIT 2 BY k LIMIT 10 OFFSET 5",
            10usize,
        ),
        (
            "custom_grouped_limit_2_by_limit_6_offset_2",
            "SELECT grp, sub, count(*) AS c FROM events GROUP BY grp, sub ORDER BY grp ASC, c DESC, sub ASC LIMIT 2 BY grp LIMIT 6 OFFSET 2",
            6usize,
        ),
        (
            "custom_grouped_limit_1_by_only",
            "SELECT grp, sub, count(*) AS c FROM events GROUP BY grp, sub ORDER BY grp ASC, c DESC, sub ASC LIMIT 1 BY grp",
            6usize,
        ),
        (
            "custom_unprojected_limit_by_comment_before_from",
            "SELECT seq/*c*/FROM events ORDER BY k, seq LIMIT 1 BY k LIMIT 6",
            6usize,
        ),
        (
            "custom_unprojected_order_by_comment_before_from",
            "SELECT k/*c*/FROM events ORDER BY score DESC, k ASC, seq ASC LIMIT 5",
            5usize,
        ),
    ];

    for (label, sql, expected_len) in custom_queries {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        assert_eq!(rows.len(), expected_len, "{label}: expected {expected_len} rows");
    }

    // 5. Comment directly before `FROM` on spans with unprojected `ORDER BY` must preserve user
    //    column count (never strip real columns) and match single-node output.
    let comment_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT span_id/*c*/FROM spans ORDER BY start_time DESC, span_id ASC LIMIT 5",
        "spans_comment_before_from_unprojected_order_by",
    );
    assert_eq!(comment_rows.len(), 5);
    assert!(
        comment_rows.iter().all(|r| r.len() == 1),
        "comment before FROM must preserve single projected column, got {comment_rows:?}"
    );

    // 6. Unprojected `LIMIT n BY` on DISTINCT, GROUP BY, or SELECT * expression must fail closed
    //    with HTTP 400 rather than collapsing all rows into one empty bucket.
    for (label, sql) in [
        (
            "distinct_unprojected_limit_by_fail_closed",
            "SELECT DISTINCT grp FROM events ORDER BY grp LIMIT 1 BY sub",
        ),
        (
            "grouped_unprojected_limit_by_fail_closed",
            "SELECT grp, count(*) AS c FROM events GROUP BY grp ORDER BY grp LIMIT 1 BY sub",
        ),
        (
            "wildcard_expr_limit_by_fail_closed",
            "SELECT * FROM events ORDER BY k, seq LIMIT 1 BY seq + 1",
        ),
    ] {
        let (st, body) = run_sql_status(&coord, sql);
        assert_eq!(
            st, 400,
            "{label}: expected HTTP 400 fail-closed, got {st}: {body}"
        );
    }
}

#[test]
fn coordinator_array_and_string_aggs_over_100k_and_memory_budget() {
    let dir = make_temp_dir("coord_array_120k_budget");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c_default, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_c_tight, coord_tight) = spawn_coordinator(
        &[a0.clone(), a1.clone(), a2.clone()],
        &["--coordinator-memory-limit-mb", "1"],
    );
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE big_arr (\
        id Int64, \
        s String\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Populate 120,000 rows: 40,000 per shard (exact disjoint partitions) and all 120,000 on single.
    let per_shard = 40_000i64;
    let build_ndjson = |start: i64, count: i64| -> String {
        let mut buf = String::with_capacity((count as usize) * 32);
        for id in start..start + count {
            let _ = writeln!(buf, r#"{{"id":{id},"s":"r{id:07}"}}"#);
        }
        buf
    };

    let shard_addrs = [a0.clone(), a1.clone(), a2.clone()];
    let single_addr = single.clone();
    thread::scope(|scope| {
        for (idx, addr) in shard_addrs.iter().enumerate() {
            let start = (idx as i64) * per_shard;
            scope.spawn(move || {
                // Split into two 20k batches per shard so each HTTP request stays small and fast.
                let b1 = build_ndjson(start, 20_000);
                let b2 = build_ndjson(start + 20_000, 20_000);
                post_json_each_row(addr, "big_arr", &b1);
                post_json_each_row(addr, "big_arr", &b2);
            });
        }
        scope.spawn(move || {
            for chunk in 0..6i64 {
                let b = build_ndjson(chunk * 20_000, 20_000);
                post_json_each_row(&single_addr, "big_arr", &b);
            }
        });
    });

    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM big_arr"), "cnt")
            [0][0]
            .as_i64()
            .unwrap_or(0);
        assert_eq!(cnt, per_shard, "shard {idx} row count");
    }

    // 1. Default 256 MiB coordinator must match single-node lengths across all 120,000 rows.
    for (label, sql, expected) in [
        ("group_array_all", "SELECT length(groupArray(id)) AS n FROM big_arr", 120_000i64),
        (
            "group_array_explicit_150k",
            "SELECT length(groupArray(150000)(id)) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "group_array_explicit_50",
            "SELECT length(groupArray(50)(id)) AS n FROM big_arr",
            50i64,
        ),
        (
            "group_uniq_array_all",
            "SELECT length(groupUniqArray(id)) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "group_array_sorted_150k",
            "SELECT length(groupArraySorted(150000)(id)) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "string_agg_all",
            "SELECT length(string_agg(s, ',')) AS n FROM big_arr",
            120_000 * 9 - 1,
        ),
        ("control_count", "SELECT count() AS n FROM big_arr", 120_000i64),
        (
            "control_uniq_exact",
            "SELECT uniqExact(id) AS n FROM big_arr",
            120_000i64,
        ),
        (
            "control_quantile_exact",
            "SELECT quantileExact(0.5)(id) AS n FROM big_arr",
            60_000i64,
        ),
    ] {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        let got = rows[0][0]
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: non-numeric result {:?}", rows[0][0]));
        assert_eq!(got as i64, expected, "{label}: unexpected length for `{sql}`");
    }

    // 2. Tight 1 MiB coordinator budget must fail with HTTP 429 memory-budget error, NEVER a
    //    silently truncated array or string.
    for (label, sql) in [
        ("budget_group_array", "SELECT length(groupArray(id)) AS n FROM big_arr"),
        (
            "budget_group_array_150k",
            "SELECT length(groupArray(150000)(id)) AS n FROM big_arr",
        ),
        (
            "budget_group_uniq_array",
            "SELECT length(groupUniqArray(id)) AS n FROM big_arr",
        ),
        (
            "budget_group_array_sorted_150k",
            "SELECT length(groupArraySorted(150000)(id)) AS n FROM big_arr",
        ),
        (
            "budget_string_agg",
            "SELECT length(string_agg(s, ',')) AS n FROM big_arr",
        ),
    ] {
        let (st, resp) = run_sql_status(&coord_tight, sql);
        assert_eq!(
            st, 429,
            "{label}: expected HTTP 429 budget error on 1 MiB coordinator for `{sql}`, got {st}: {resp}"
        );
        assert!(
            resp.contains("coordinator_memory_limit_bytes"),
            "{label}: expected budget error message for `{sql}`, got: {resp}"
        );
    }

    // Small explicit N=50 stays well within the 1 MiB coordinator budget and still succeeds.
    let small_rows = assert_rows_parity(
        &coord_tight,
        &single,
        "SELECT length(groupArray(50)(id)) AS n FROM big_arr",
        "budget_small_explicit_n_succeeds",
    );
    assert_eq!(small_rows[0][0].as_i64(), Some(50));
}

#[test]
fn coordinator_nulls_first_last_merge_sort_matches_single_node() {
    let dir = make_temp_dir("coord_nulls_order_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE null_t (\
        trace_id String, \
        id Int64, \
        nk Nullable(String), \
        grp String, \
        val Nullable(Int64)\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Put both NULLs and non-NULL keys onto every shard explicitly so cross-shard merge always
    // encounters NULLs from multiple shards.
    type NullsRow = (i64, Option<&'static str>, &'static str, Option<i64>);
    let shard_data: [&[NullsRow]; 3] = [
        &[
            (1, None, "g_null_a", None),
            (2, Some("charlie"), "g_30", Some(30)),
            (3, Some("alpha"), "g_10", Some(10)),
            (4, None, "g_null_b", None),
            (5, Some("echo"), "g_50", Some(50)),
        ],
        &[
            (6, None, "g_null_a", None),
            (7, Some("bravo"), "g_20", Some(20)),
            (8, Some("delta"), "g_40", Some(40)),
            (9, Some("alpha"), "g_10", Some(12)),
            (10, None, "g_null_c", None),
        ],
        &[
            (11, None, "g_null_b", None),
            (12, Some("foxtrot"), "g_60", Some(60)),
            (13, Some("charlie"), "g_30", Some(35)),
            (14, None, "g_null_c", None),
            (15, Some("bravo"), "g_20", Some(25)),
        ],
    ];

    let build_rows = |rows: &[NullsRow]| -> String {
        let mut out = String::new();
        for &(id, nk, grp, val) in rows {
            let tid = format!("{:032x}", 0x90000 + id * 101);
            let nk_json = match nk {
                Some(s) => format!(r#""{s}""#),
                None => "null".to_string(),
            };
            let val_json = match val {
                Some(v) => v.to_string(),
                None => "null".to_string(),
            };
            let _ = writeln!(
                out,
                r#"{{"trace_id":"{tid}","id":{id},"nk":{nk_json},"grp":"{grp}","val":{val_json}}}"#
            );
        }
        out
    };

    for (shard_addr, rows) in [&a0, &a1, &a2].iter().zip(shard_data.iter()) {
        let ndjson = build_rows(rows);
        post_json_each_row(shard_addr, "null_t", &ndjson);
        post_json_each_row(&single, "null_t", &ndjson);
    }

    // Verify every shard holds both NULL and non-NULL rows in `nk`.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let nulls = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) AS n FROM null_t WHERE nk IS NULL"),
            "nulls",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        let non_nulls = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) AS n FROM null_t WHERE nk IS NOT NULL"),
            "non_nulls",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(nulls > 0 && non_nulls > 0, "shard {idx} must hold both NULL and non-NULL rows");
    }

    let order_variants = [
        ("asc_default", "ASC"),
        ("asc_nulls_first", "ASC NULLS FIRST"),
        ("asc_nulls_last", "ASC NULLS LAST"),
        ("desc_default", "DESC"),
        ("desc_nulls_first", "DESC NULLS FIRST"),
        ("desc_nulls_last", "DESC NULLS LAST"),
    ];

    // 1. DISTINCT (full + paginated)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT DISTINCT nk FROM null_t ORDER BY nk {ord}"),
            &format!("distinct_{tag}"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT DISTINCT nk FROM null_t ORDER BY nk {ord} LIMIT 3 OFFSET 1"),
            &format!("distinct_{tag}_page"),
        );
    }

    // 2. GROUP BY on nullable key (full + LIMIT 2 + LIMIT 2 OFFSET 2)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT nk, count(*) AS c FROM null_t GROUP BY nk ORDER BY nk {ord}"),
            &format!("groupby_nk_{tag}"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT nk, count(*) AS c FROM null_t GROUP BY nk ORDER BY nk {ord} LIMIT 2"),
            &format!("groupby_nk_{tag}_lim2"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT nk, count(*) AS c FROM null_t GROUP BY nk ORDER BY nk {ord} LIMIT 2 OFFSET 2"
            ),
            &format!("groupby_nk_{tag}_lim2_off2"),
        );
    }

    // 3. GROUP BY on non-null string key ordered by nullable aggregate (`min(val)` -> raw TDBR inline Top-K path)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT grp, min(val) AS mv FROM null_t GROUP BY grp ORDER BY mv {ord}, grp ASC LIMIT 3"
            ),
            &format!("groupby_min_val_{tag}_lim3"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT grp, avg(val) AS av FROM null_t GROUP BY grp ORDER BY av {ord}, grp ASC LIMIT 3 OFFSET 1"
            ),
            &format!("groupby_avg_val_{tag}_lim3_off1"),
        );
    }

    // 4. Plain scan with secondary tiebreaker (full + LIMIT/OFFSET + unprojected ORDER BY)
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT id, nk FROM null_t ORDER BY nk {ord}, id ASC"),
            &format!("scan_{tag}"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT id, nk FROM null_t ORDER BY nk {ord}, id ASC LIMIT 5 OFFSET 3"),
            &format!("scan_{tag}_lim5_off3"),
        );
        assert_rows_parity(
            &coord,
            &single,
            &format!("SELECT id FROM null_t ORDER BY nk {ord}, id ASC LIMIT 5 OFFSET 2"),
            &format!("scan_unprojected_{tag}_lim5_off2"),
        );
    }

    // 5. Derived subquery outer ORDER BY with NULLS FIRST / NULLS LAST
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT nk, c FROM (SELECT nk, count(*) AS c FROM null_t GROUP BY nk) sub ORDER BY nk {ord} LIMIT 4 OFFSET 1"
            ),
            &format!("derived_{tag}"),
        );
    }

    // 6. Set operation (UNION ALL) trailing ORDER BY with NULLS FIRST / NULLS LAST
    for (tag, ord) in order_variants {
        assert_rows_parity(
            &coord,
            &single,
            &format!(
                "SELECT id, nk FROM null_t WHERE id <= 7 UNION ALL SELECT id, nk FROM null_t WHERE id > 7 ORDER BY nk {ord}, id ASC LIMIT 6 OFFSET 2"
            ),
            &format!("union_all_{tag}"),
        );
    }
}

#[test]
fn coordinator_dotted_attribute_order_by_limit_matches_single_node() {
    let dir = make_temp_dir("coord_dotted_attr_orderby_limit");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    // 40 traces x 5 spans = 200 spans spread across both shards so each shard holds > LIMIT rows.
    let mut span_objs = Vec::with_capacity(200);
    for idx in 1..=200u64 {
        let trace_num = ((idx - 1) / 5) + 1;
        let tid = format!("{trace_num:032x}");
        let sid = format!("{idx:016x}");
        let start_ns = 1_790_000_000_000_000_000u64 + idx * 1_000_000;
        let rev = 201 - idx;
        let status_msg = format!(r#"{{\"cost\":{rev}}}"#);
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op_{idx:03}","start_ns":{start_ns},"duration_ms":10,"cost_usd":{idx},"status_message":"{status_msg}","attributes":{{"priority":{idx},"cost":{rev},"COST_USD":{rev}}}}}"#
        ));
    }
    let span_batch = format!("[{}]", span_objs.join(","));
    for target in [&coord, &single] {
        let (st, resp) = http_request(target, "POST", "/api/v1/spans/batch", &span_batch);
        assert!(
            (200..300).contains(&st),
            "spans batch ingest to {target} failed ({st}): {resp}"
        );
    }
    for (idx, shard_addr) in [&a0, &a1].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM spans"), "cnt")[0]
            [0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt >= 20, "shard {idx} must have >= 20 spans, got {cnt}");
    }

    let queries = [
        (
            "bare_priority_desc",
            "SELECT span_id, attributes.priority FROM spans ORDER BY attributes.priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "aliased_source_priority_desc",
            "SELECT s.span_id, s.attributes.priority FROM spans s ORDER BY s.attributes.priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "unaliased_short_priority_desc",
            "SELECT span_id, attributes.priority FROM spans ORDER BY priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "explicit_alias_priority_desc",
            "SELECT span_id, attributes.priority AS priority FROM spans ORDER BY priority DESC LIMIT 10",
            (191..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "attr_named_like_core_cost_desc",
            "SELECT span_id, attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 5",
            (1..=5).collect::<Vec<u64>>(),
        ),
        (
            "unaliased_short_attr_cost_desc",
            "SELECT span_id, attributes.cost FROM spans ORDER BY cost DESC LIMIT 5",
            (1..=5).collect::<Vec<u64>>(),
        ),
        (
            "case_distinct_core_cost_usd_desc",
            "SELECT span_id, attributes.COST_USD FROM spans ORDER BY cost_usd DESC LIMIT 5",
            (196..=200).rev().collect::<Vec<u64>>(),
        ),
        (
            "json_text_status_message_cost_desc",
            "SELECT span_id, status_message.cost FROM spans ORDER BY status_message.cost DESC LIMIT 5",
            (1..=5).collect::<Vec<u64>>(),
        ),
    ];

    for (label, sql, expected_ids) in queries {
        let rows = assert_rows_parity(&coord, &single, sql, label);
        let got_ids: Vec<String> = rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        let want_ids: Vec<String> = expected_ids.iter().map(|id| format!("{id:016x}")).collect();
        assert_eq!(got_ids, want_ids, "{label}: exact top-N mismatch for `{sql}`");
    }
}
