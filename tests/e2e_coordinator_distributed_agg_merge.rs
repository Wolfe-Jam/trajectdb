//! End-to-end 3-shard coordinator vs single-node parity tests for distributed aggregate
//! merging, including `DISTINCT` aggregates (`sum`, `avg`, `string_agg`), `FILTER (WHERE ...)`,
//! `pass_total`/`pass_count`, incremental materialized view `*Merge` combinators, derived
//! `*State` -> `*Merge` queries, and fail-closed rejection of unmergeable queries.

use super::cluster_http_common::*;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use trajectdb::codec::json::{self, JsonValue};

fn http_request_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr)
        .unwrap_or_else(|e| panic!("connect to {addr} failed: {e}"));
    let mut hdrs = String::new();
    for (k, v) in extra_headers {
        hdrs.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let raw_str = String::from_utf8_lossy(&raw);
    let (head, resp_body) = raw_str.split_once("\r\n\r\n").unwrap_or((&raw_str, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn sorted_canonical_array(v: &JsonValue) -> Vec<String> {
    let mut items: Vec<String> = v
        .as_array()
        .unwrap_or_else(|| panic!("expected JSON array, got {v:?}"))
        .iter()
        .map(|x| x.to_canonical_string())
        .collect();
    items.sort();
    items
}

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

fn exact_eq_val(a: &JsonValue, b: &JsonValue, tol: f64) -> bool {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        (JsonValue::Int(x), JsonValue::Int(y)) => x == y,
        (JsonValue::Float(x), JsonValue::Float(y)) => {
            if x.is_nan() && y.is_nan() {
                true
            } else {
                (x - y).abs() <= tol.max(tol * x.abs().max(y.abs()))
            }
        }
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| exact_eq_val(x, y, tol))
        }
        (JsonValue::Object(xm), JsonValue::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| exact_eq_val(xv, yv, tol)))
        }
        _ => false,
    }
}

fn assert_rows_parity(
    coord_addr: &str,
    single_addr: &str,
    sql: &str,
    tol: f64,
    label: &str,
) -> Vec<Vec<JsonValue>> {
    let c_doc = run_sql_ok(coord_addr, sql);
    let s_doc = run_sql_ok(single_addr, sql);
    let c_rows = extract_rows(&c_doc, sql);
    let s_rows = extract_rows(&s_doc, sql);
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
                exact_eq_val(cv, sv, tol),
                "{label}: value/type mismatch at row {ri} col {ci} for `{sql}`\n  coordinator: {cv:?}\n  single_node: {sv:?}\n  all coord: {c_rows:?}\n  all single: {s_rows:?}"
            );
        }
    }
    c_rows
}

fn split_token_set(v: &JsonValue, sep: &str) -> BTreeSet<String> {
    match v {
        JsonValue::String(s) if !s.is_empty() => s.split(sep).map(str::to_string).collect(),
        _ => BTreeSet::new(),
    }
}

#[test]
fn coordinator_distinct_filter_pass_and_all_aggregates_match_single_node() {
    let dir = make_temp_dir("coord_agg_merge_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (\
        trace_id String, \
        id Int64, \
        k Int64, \
        x Float64, \
        ok Bool, \
        s String, \
        g String, \
        w Float64\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Build 36 rows spanning 18 distinct trace_ids so all 3 shards receive overlapping
    // distinct values of `k`, `s`, `ok`, and all 3 groups `g1`/`g2`/`g3`.
    let mut values_sql = Vec::new();
    let groups = ["g1", "g2", "g3"];
    let labels = ["alpha", "beta", "gamma", "delta", "alpha", "beta"];
    for i in 0..36i64 {
        let tid = format!("{:032x}", 0x10000 + (i / 2) * 7919);
        let id = i + 1;
        // Distinct k across full table: {1, 2, 3, 4, 5, 6} -> sum(DISTINCT k) = 21, avg(DISTINCT k) = 3.5
        let k = (i % 6) + 1;
        let x = ((i % 8) as f64) * 0.25;
        let ok = if i % 3 == 0 { "TRUE" } else { "FALSE" };
        let s = labels[(i as usize) % labels.len()];
        let g = groups[(i as usize) % groups.len()];
        let w = ((i % 4) + 1) as f64;
        values_sql.push(format!("('{tid}', {id}, {k}, {x}, {ok}, '{s}', '{g}', {w})"));
    }
    let insert_sql = format!(
        "INSERT INTO t (trace_id, id, k, x, ok, s, g, w) VALUES {}",
        values_sql.join(", ")
    );
    run_sql_ok(&coord, &insert_sql);
    run_sql_ok(&single, &insert_sql);

    // Verify all 3 shards hold rows so every query below genuinely exercises cross-shard merge.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt_doc = run_sql_ok(shard_addr, "SELECT count(*) AS n FROM t");
        let cnt = extract_rows(&cnt_doc, "shard count")[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 rows in `t`");
    }

    // 1. DISTINCT aggregates (ungrouped, grouped, and with FILTER)
    let exact_queries = [
        ("sum_distinct", "SELECT sum(DISTINCT k) AS sd FROM t"),
        ("avg_distinct", "SELECT avg(DISTINCT k) AS ad FROM t"),
        (
            "sum_avg_distinct_filter",
            "SELECT sum(DISTINCT k) FILTER (WHERE k > 3) AS sdf, \
                    avg(DISTINCT k) FILTER (WHERE k > 3) AS adf, \
                    count(DISTINCT k) FILTER (WHERE k > 3) AS cdf \
             FROM t",
        ),
        (
            "grouped_distinct",
            "SELECT g, sum(DISTINCT k) AS sd, avg(DISTINCT k) AS ad, count(DISTINCT k) AS cd \
             FROM t GROUP BY g ORDER BY g",
        ),
        (
            "grouped_distinct_filter",
            "SELECT g, \
                    sum(DISTINCT k) FILTER (WHERE k > 2) AS sdf, \
                    avg(DISTINCT k) FILTER (WHERE k > 2) AS adf \
             FROM t GROUP BY g ORDER BY g",
        ),
        (
            "distinct_post_agg_and_having",
            "SELECT g, sum(DISTINCT k) + 10 AS sd10 \
             FROM t GROUP BY g HAVING sum(DISTINCT k) >= 9 ORDER BY g",
        ),
        // 2. pass_total / pass_count / pass_at_k / pass_pow_k
        (
            "pass_totals_ungrouped",
            "SELECT pass_total(ok) AS pt, pass_count(ok) AS pc, \
                    pass_at_k(ok, 1) AS p1, pass_pow_k(ok, 2) AS pp2 \
             FROM t",
        ),
        (
            "pass_totals_grouped",
            "SELECT g, pass_total(ok) AS pt, pass_count(ok) AS pc \
             FROM t GROUP BY g ORDER BY g",
        ),
        // 3. GROUP BY with no aggregates (must deduplicate across shards, not emit per-shard dupes)
        ("group_by_no_agg", "SELECT g FROM t GROUP BY g ORDER BY g"),
        // 4. FILTER (WHERE ...) across aggregate families
        (
            "filter_suite_ungrouped",
            "SELECT count(*) FILTER (WHERE k > 3) AS cf, \
                    count(k) FILTER (WHERE k > 3) AS ckf, \
                    sum(k) FILTER (WHERE k > 3) AS sf, \
                    sumOrNull(k) FILTER (WHERE k > 999) AS snf, \
                    sum(k) FILTER (WHERE k > 999) AS szf, \
                    avg(x) FILTER (WHERE ok) AS af, \
                    min(k) FILTER (WHERE k > 2) AS mnf, \
                    max(k) FILTER (WHERE k < 5) AS mxf, \
                    argMax(s, id) FILTER (WHERE ok) AS amf, \
                    argMin(s, id) FILTER (WHERE ok) AS anf, \
                    quantileExact(0.5)(k) FILTER (WHERE k >= 3) AS qef \
             FROM t",
        ),
        (
            "filter_suite_grouped",
            "SELECT g, \
                    count(*) FILTER (WHERE ok) AS cf, \
                    sum(k) FILTER (WHERE k > 3) AS sf, \
                    avg(x) FILTER (WHERE k <= 4) AS af \
             FROM t GROUP BY g ORDER BY g",
        ),
        // 5. Core, statistical, quantile, extremum, collection & topK parity
        (
            "core_stats_ungrouped",
            "SELECT count(*) AS c, count(k) AS ck, count(DISTINCT k) AS cd, \
                    uniqExact(k) AS ue, sum(k) AS s, sumOrNull(k) AS sn, \
                    sumKahan(x) AS sk, avg(x) AS a, avgOrNull(x) AS an, \
                    min(k) AS mn, max(k) AS mx, \
                    stddev(x) AS sd, stddevSamp(x) AS sds, \
                    var(x) AS v, varSamp(x) AS vs, \
                    corr(x, w) AS cr, covarPop(x, w) AS cp, covarSamp(x, w) AS cs \
             FROM t",
        ),
        (
            "quantiles_and_extremum_ungrouped",
            "SELECT quantileExact(0.5)(k) AS qe50, \
                    quantilesExact(0.25, 0.75)(k) AS qse, \
                    quantileExactWeighted(0.5)(k, w) AS qew, \
                    PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY k) AS pd50, \
                    argMax(s, id) AS amax, argMin(s, id) AS amin, \
                    groupArraySorted(4)(k) AS gas, \
                    topK(2)(s) AS tk, \
                    topk_counts(s) AS tkc \
             FROM t",
        ),
        (
            "core_grouped",
            "SELECT g, count(*) AS c, sum(k) AS s, avg(x) AS a, \
                    min(k) AS mn, max(k) AS mx, stddev(x) AS sd, \
                    argMax(s, id) AS amax, argMin(s, id) AS amin, \
                    groupArraySorted(3)(k) AS gas \
             FROM t GROUP BY g ORDER BY g",
        ),
    ];

    for (label, sql) in exact_queries {
        assert_rows_parity(&coord, &single, sql, 1e-9, label);
    }

    // Approximate sketch-based aggregates (1% relative tolerance for DDSketch / HLL).
    for (label, sql) in [
        ("approx_uniq", "SELECT uniq(s) AS u, uniqCombined(k) AS uc FROM t"),
        ("approx_quantiles", "SELECT p50(x) AS p50, p95(x) AS p95, median(x) AS med FROM t"),
    ] {
        assert_rows_parity(&coord, &single, sql, 0.05, label);
    }

    // Wire sketch & internal helper aggregates must return 1 merged row (never 1 per shard).
    for (label, sql) in [
        ("hll_sketch", "SELECT hll_sketch(s) AS h FROM t"),
        ("ddsketch", "SELECT ddsketch(x) AS d FROM t"),
    ] {
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        assert_eq!(c_rows.len(), 1, "{label}: expected 1 merged row, got {c_rows:?}");
        assert!(
            c_rows[0][0].as_str().is_some_and(|s| !s.is_empty()),
            "{label}: expected non-empty sketch wire string, got {c_rows:?}"
        );
    }
    {
        let sql = "SELECT exact_distinct_set(k) AS eds FROM t";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "exact_distinct_set must return 1 row: {c_rows:?}");
        let c_set: BTreeSet<String> = c_rows[0][0]
            .as_array()
            .expect("coord eds array")
            .iter()
            .map(|v| v.to_canonical_string())
            .collect();
        let s_set: BTreeSet<String> = s_rows[0][0]
            .as_array()
            .expect("single eds array")
            .iter()
            .map(|v| v.to_canonical_string())
            .collect();
        assert_eq!(c_set, s_set, "exact_distinct_set parity mismatch");
    }
    {
        let sql = "SELECT weighted_pairs(k, w) AS wp FROM t";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "weighted_pairs must return 1 row: {c_rows:?}");
        let to_map = |v: &JsonValue| -> BTreeMap<String, f64> {
            let mut m = BTreeMap::new();
            for pair in v.as_array().expect("weighted_pairs array") {
                let ab = pair.as_array().expect("pair");
                let key = ab[0].to_canonical_string();
                *m.entry(key).or_insert(0.0) += ab[1].as_f64().unwrap_or(0.0);
            }
            m
        };
        assert_eq!(to_map(&c_rows[0][0]), to_map(&s_rows[0][0]), "weighted_pairs parity");
    }

    // 6. string_agg(DISTINCT ...) (1 merged row / 1 per group, exact distinct token set)
    {
        let sql = "SELECT string_agg(DISTINCT s, ',') AS sad FROM t";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "string_agg(DISTINCT) must return 1 row: {c_rows:?}");
        let c_toks = split_token_set(&c_rows[0][0], ",");
        let s_toks = split_token_set(&s_rows[0][0], ",");
        assert_eq!(c_toks, s_toks, "string_agg(DISTINCT) token set mismatch");
        assert_eq!(
            c_rows[0][0].as_str().unwrap().split(',').count(),
            c_toks.len(),
            "string_agg(DISTINCT) must not contain duplicate tokens: {:?}",
            c_rows[0][0]
        );
    }
    {
        let sql = "SELECT g, string_agg(DISTINCT s, '|') AS sad FROM t GROUP BY g ORDER BY g";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), s_rows.len(), "grouped string_agg(DISTINCT) row count");
        for (cr, sr) in c_rows.iter().zip(s_rows.iter()) {
            assert_eq!(cr[0], sr[0], "group key mismatch");
            let c_toks = split_token_set(&cr[1], "|");
            let s_toks = split_token_set(&sr[1], "|");
            assert_eq!(c_toks, s_toks, "grouped string_agg(DISTINCT) tokens mismatch for {:?}", cr[0]);
            assert_eq!(
                cr[1].as_str().unwrap().split('|').count(),
                c_toks.len(),
                "grouped string_agg(DISTINCT) duplicate tokens for {:?}: {:?}",
                cr[0],
                cr[1]
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_mv_merge_and_derived_state_merge_match_single_node() {
    let dir = make_temp_dir("coord_mv_merge_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let table_ddl = "CREATE TABLE ev (\
        trace_id String, \
        id Int64, \
        model String, \
        x Float64, \
        lat Float64, \
        u String, \
        s String, \
        k Int64\
    ) ENGINE = MergeTree() ORDER BY id";

    let mv_ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS ev_mv \
        TO ev_mv_t \
        ENGINE = AggregatingMergeTree \
        ORDER BY (model) \
        AS SELECT \
            model, \
            countState() AS c, \
            sumState(x) AS s_sum, \
            avgState(x) AS a, \
            minState(k) AS mn, \
            maxState(k) AS mx, \
            uniqState(u) AS u_hll, \
            uniqExactState(u) AS ue, \
            argMaxState(s, k) AS am, \
            argMinState(s, k) AS an, \
            quantileTDigestState(0.5)(x) AS q, \
            quantileIfState(0.5)(lat, lat > 0.0) AS q_if, \
            countIfState(x > 0.5) AS c_if, \
            sumIfState(x, x > 0.5) AS s_if, \
            avgIfState(x, k >= 50) AS a_if, \
            minIfState(k, x > 0.5) AS mn_if, \
            maxIfState(k, x > 0.5) AS mx_if, \
            uniqIfState(u, x > 0.5) AS u_if, \
            uniqExactIfState(u, x > 0.5) AS ue_if, \
            argMaxIfState(s, k, x > 0.5) AS am_if, \
            argMinIfState(s, k, x > 0.5) AS an_if \
        FROM ev \
        GROUP BY model";

    for addr in [&coord, &single] {
        run_sql_ok(addr, table_ddl);
        run_sql_ok(addr, mv_ddl);
    }

    // Probe which candidate trace_ids hash to shard 0 vs shard 1 so we can assign strictly
    // separated `lat` ranges ([10..40] on shard 0, [1000..4000] on shard 1) and prove
    // `quantileIfMerge` / `quantileExactIfMerge` genuinely merge across shards rather than
    // returning either individual shard's local quantile!
    run_sql_ok(
        &coord,
        "CREATE TABLE route_probe (trace_id String, id Int64) ENGINE = MergeTree() ORDER BY id",
    );
    let mut probe_vals = Vec::new();
    for i in 0..36i64 {
        let tid = format!("{:032x}", 0x50000 + i * 7919);
        probe_vals.push(format!("('{tid}', {})", i + 1));
    }
    run_sql_ok(
        &coord,
        &format!("INSERT INTO route_probe (trace_id, id) VALUES {}", probe_vals.join(", ")),
    );
    let s0_tids: BTreeSet<String> = extract_rows(
        &run_sql_ok(&a0, "SELECT trace_id FROM route_probe"),
        "s0 probe",
    )
    .into_iter()
    .filter_map(|r| r[0].as_str().map(str::to_string))
    .collect();
    let s1_tids: BTreeSet<String> = extract_rows(
        &run_sql_ok(&a1, "SELECT trace_id FROM route_probe"),
        "s1 probe",
    )
    .into_iter()
    .filter_map(|r| r[0].as_str().map(str::to_string))
    .collect();
    assert!(s0_tids.len() >= 4 && s1_tids.len() >= 4, "need >= 4 tids on s0 and s1");

    // 16 rows across 3 models and distinct trace_ids so all 3 shards receive rows for each model.
    // Values of `x` sum to 9.0 over 16 rows -> exact global average 9.0 / 16.0 = 0.5625.
    // On shard 0, 4 rows carry `lat` in {10, 20, 30, 40}; on shard 1, 4 rows carry `lat` in
    // {1000, 2000, 3000, 4000}; all other rows carry `lat = -1.0` (filtered out by `lat > 0.0`).
    let models = ["m1", "m2", "m3"];
    let s0_lats = [10.0f64, 20.0, 30.0, 40.0];
    let s1_lats = [1000.0f64, 2000.0, 3000.0, 4000.0];
    let mut s0_lat_idx = 0usize;
    let mut s1_lat_idx = 0usize;
    let mut vals = Vec::new();
    for i in 0..16i64 {
        let tid = format!("{:032x}", 0x50000 + i * 7919);
        let id = i + 1;
        let model = models[(i as usize) % models.len()];
        let x = if i < 9 { 1.0 } else { 0.0 };
        let lat = if s0_tids.contains(&tid) && s0_lat_idx < s0_lats.len() {
            let v = s0_lats[s0_lat_idx];
            s0_lat_idx += 1;
            v
        } else if s1_tids.contains(&tid) && s1_lat_idx < s1_lats.len() {
            let v = s1_lats[s1_lat_idx];
            s1_lat_idx += 1;
            v
        } else {
            -1.0
        };
        let u = format!("user_{}", i % 5);
        let s = format!("lbl_{id}");
        let k = (i + 1) * 10;
        vals.push(format!("('{tid}', {id}, '{model}', {x}, {lat}, '{u}', '{s}', {k})"));
    }
    assert!(s0_lat_idx >= 2 && s1_lat_idx >= 2, "must populate separated lat ranges on s0 and s1");
    let ins = format!(
        "INSERT INTO ev (trace_id, id, model, x, lat, u, s, k) VALUES {}",
        vals.join(", ")
    );
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    // Ensure rows landed on all 3 shards.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt_doc = run_sql_ok(shard_addr, "SELECT count(*) AS n FROM ev");
        let cnt = extract_rows(&cnt_doc, "shard ev count")[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have > 0 rows in `ev`");
    }

    // 1. Grouped MV target `*Merge` rollup: MUST return 3 rows (1 per model), NOT 9!
    let mv_grouped_sql = "SELECT model, \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            avgMerge(a) AS a, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            uniqMerge(u_hll) AS u_hll, \
            uniqExactMerge(ue) AS ue, \
            argMaxMerge(am) AS am, \
            arg_max_merge(am) AS am_snake, \
            argMinMerge(an) AS an, \
            arg_min_merge(an) AS an_snake, \
            countIfMerge(c_if) AS c_if, \
            sumIfMerge(s_if) AS s_if, \
            avgIfMerge(a_if) AS a_if, \
            minIfMerge(mn_if) AS mn_if, \
            maxIfMerge(mx_if) AS mx_if, \
            uniqIfMerge(u_if) AS u_if, \
            uniqExactIfMerge(ue_if) AS ue_if, \
            argMaxIfMerge(am_if) AS am_if, \
            argMinIfMerge(an_if) AS an_if \
        FROM ev_mv_t \
        GROUP BY model \
        ORDER BY model";
    let mv_grouped_rows = assert_rows_parity(&coord, &single, mv_grouped_sql, 1e-9, "mv_grouped_merge");
    assert_eq!(
        mv_grouped_rows.len(),
        3,
        "grouped MV merge must return exactly 3 rows (1 per model), got {mv_grouped_rows:?}"
    );
    assert_eq!(
        mv_grouped_rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or(""))
            .collect::<Vec<_>>(),
        vec!["m1", "m2", "m3"],
        "grouped MV merge must cover all 3 models"
    );

    // 2. Ungrouped MV target `*Merge` rollup across all buckets and shards.
    let mv_ungrouped_sql = "SELECT \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            avgMerge(a) AS a, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            uniqMerge(u_hll) AS u_hll, \
            uniqExactMerge(ue) AS ue, \
            argMaxMerge(am) AS am, \
            arg_max_merge(am) AS am_snake, \
            argMinMerge(an) AS an, \
            arg_min_merge(an) AS an_snake, \
            countIfMerge(c_if) AS c_if, \
            sumIfMerge(s_if) AS s_if, \
            avgIfMerge(a_if) AS a_if, \
            minIfMerge(mn_if) AS mn_if, \
            maxIfMerge(mx_if) AS mx_if, \
            uniqIfMerge(u_if) AS u_if, \
            uniqExactIfMerge(ue_if) AS ue_if, \
            argMaxIfMerge(am_if) AS am_if, \
            argMinIfMerge(an_if) AS an_if \
        FROM ev_mv_t";
    let mv_ungrouped_rows =
        assert_rows_parity(&coord, &single, mv_ungrouped_sql, 1e-9, "mv_ungrouped_merge");
    assert_eq!(mv_ungrouped_rows.len(), 1);

    // Single, conditional, and multi-quantile MV merge (t-digest state merge across shards).
    // Also prove `quantileIfMerge` over separated per-shard `lat` ranges produces a merged global
    // median strictly distinct from BOTH shard 0's local median and shard 1's local median!
    let q_mv_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT quantileTDigestMerge(0.5)(q) AS q50, \
                quantileMerge(0.5)(q) AS qm50, \
                quantileIfMerge(0.5)(q_if) AS qif50, \
                quantilesTDigestMerge(0.25, 0.5, 0.75)(q) AS qst, \
                quantilesMerge(0.25, 0.75)(q) AS qsm \
         FROM ev_mv_t",
        0.05,
        "mv_quantile_and_multi_quantile_merge",
    );
    let coord_qif = q_mv_rows[0][2].as_f64().expect("coord quantileIfMerge f64");
    let s0_qif = extract_rows(
        &run_sql_ok(&a0, "SELECT quantileIfMerge(0.5)(q_if) AS qif50 FROM ev_mv_t"),
        "s0 qif",
    )[0][0]
        .as_f64()
        .expect("s0 quantileIfMerge f64");
    let s1_qif = extract_rows(
        &run_sql_ok(&a1, "SELECT quantileIfMerge(0.5)(q_if) AS qif50 FROM ev_mv_t"),
        "s1 qif",
    )[0][0]
        .as_f64()
        .expect("s1 quantileIfMerge f64");
    assert!(
        (coord_qif - s0_qif).abs() > 100.0 && (coord_qif - s1_qif).abs() > 100.0,
        "merged quantileIfMerge ({coord_qif}) must be strictly distinct from shard 0 ({s0_qif}) and shard 1 ({s1_qif})"
    );

    // Conditional `*MergeIf` over MV target table.
    assert_rows_parity(
        &coord,
        &single,
        "SELECT countMergeIf(c, model = 'm1') AS c1, sumMergeIf(s_sum, model = 'm1') AS s1 FROM ev_mv_t",
        1e-9,
        "mv_merge_if",
    );

    // 3. Derived `*State` -> `*Merge` (both ungrouped and grouped).
    let derived_avg_sql = "SELECT avgMerge(a) AS av FROM (SELECT avgState(x) AS a FROM ev)";
    assert_rows_parity(&coord, &single, derived_avg_sql, 1e-9, "derived_avg_state_merge");
    let av_rows = extract_rows(&run_sql_ok(&coord, derived_avg_sql), derived_avg_sql);
    assert!(
        (av_rows[0][0].as_f64().unwrap() - 0.5625).abs() < 1e-9,
        "expected exact 0.5625, got {av_rows:?}"
    );

    let derived_grouped_sql = "SELECT model, \
            avgMerge(a) AS av, \
            uniqExactMerge(ue) AS ue, \
            argMaxMerge(am) AS am, \
            argMinMerge(an) AS an, \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx \
        FROM ( \
            SELECT model, \
                   avgState(x) AS a, \
                   uniqExactState(u) AS ue, \
                   argMaxState(s, k) AS am, \
                   argMinState(s, k) AS an, \
                   countState() AS c, \
                   sumState(x) AS s_sum, \
                   minState(k) AS mn, \
                   maxState(k) AS mx \
            FROM ev \
            GROUP BY model \
        ) \
        GROUP BY model \
        ORDER BY model";
    assert_rows_parity(&coord, &single, derived_grouped_sql, 1e-9, "derived_grouped_state_merge");

    assert_rows_parity(
        &coord,
        &single,
        "SELECT quantileExactMerge(0.5)(q) AS qe, \
                quantilesExactMerge(0.25, 0.5, 0.75)(q) AS qse \
         FROM (SELECT quantileExactState(0.5)(k) AS q FROM ev)",
        1e-9,
        "derived_quantile_and_multi_quantile_exact_state_merge",
    );
    let derived_qif_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT uniqMerge(u_st) AS um, \
                avgIfMerge(a_st) AS aim, \
                quantileIfMerge(0.5)(q_if_st) AS qim, \
                quantileExactIfMerge(0.5)(qe_if_st) AS qeim, \
                arg_max_merge(am_st) AS ams, \
                arg_min_merge(an_st) AS ans \
         FROM ( \
             SELECT uniqState(u) AS u_st, \
                    avgIfState(x, k >= 50) AS a_st, \
                    quantileIfState(0.5)(lat, lat > 0.0) AS q_if_st, \
                    quantileExactStateIf(0.5)(lat, lat > 0.0) AS qe_if_st, \
                    argMaxState(s, k) AS am_st, \
                    argMinState(s, k) AS an_st \
             FROM ev \
         )",
        1e-9,
        "derived_uniq_avgif_quantileif_and_snake_arg_merge",
    );
    let derived_qim = derived_qif_rows[0][2].as_f64().expect("derived qim f64");
    assert!(
        (derived_qim - s0_qif).abs() > 100.0 && (derived_qim - s1_qif).abs() > 100.0,
        "derived quantileIfMerge ({derived_qim}) must differ from shard 0 ({s0_qif}) and shard 1 ({s1_qif})"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_fail_closed_rejects_unmergeable_aggregates() {
    let dir = make_temp_dir("coord_agg_fail_closed");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (trace_id String, id Int64, k Int64, s String) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);
    let mut vals = Vec::new();
    for i in 0..9i64 {
        let tid = format!("{:032x}", 0x90000 + i * 7919);
        vals.push(format!("('{tid}', {}, {}, 'v{}')", i + 1, (i % 3) + 1, i % 3));
    }
    let ins = format!("INSERT INTO t (trace_id, id, k, s) VALUES {}", vals.join(", "));
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    let rejected_queries = [
        ("top_level_avg_state", "SELECT avgState(k) FROM t"),
        ("top_level_uniq_exact_state", "SELECT uniqExactState(s) FROM t"),
        ("top_level_arg_max_state", "SELECT argMaxState(s, id) FROM t"),
        (
            "union_all_top_level_avg_state",
            "SELECT avgState(k) FROM t UNION ALL SELECT avgState(k) FROM t",
        ),
        (
            "union_distinct_top_level_uniq_state",
            "SELECT uniqExactState(s) FROM t UNION SELECT uniqExactState(s) FROM t",
        ),
        (
            "intersect_top_level_state",
            "SELECT avgState(k) FROM t INTERSECT SELECT avgState(k) FROM t",
        ),
        (
            "except_top_level_state",
            "SELECT avgState(k) FROM t EXCEPT SELECT avgState(k) FROM t",
        ),
        (
            "direct_internal_mv_state_merge",
            "SELECT __MV_STATE_MERGE__('AVGMERGE', k) FROM t",
        ),
        (
            "derived_outer_corr_unimplemented",
            "SELECT corr(id, k) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_covar_pop_unimplemented",
            "SELECT covarPop(id, k) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_topk_unimplemented",
            "SELECT topK(2)(s) FROM (SELECT s FROM t)",
        ),
        (
            "derived_outer_sum_array_unimplemented",
            "SELECT sumArray(k) FROM (SELECT k FROM t)",
        ),
        (
            "derived_outer_group_array_array_unimplemented",
            "SELECT groupArrayArray(s) FROM (SELECT s FROM t)",
        ),
        (
            "derived_outer_quantile_non_literal_level",
            "SELECT quantile(k)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantile_negative_level",
            "SELECT quantile(-0.1)(id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_quantile_over_100_level",
            "SELECT quantile(150)(id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_quantile_exact_non_literal_level",
            "SELECT quantileExact(k)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantile_tdigest_non_literal_level",
            "SELECT quantileTDigest(k)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantiles_non_literal_level",
            "SELECT quantiles(k, 0.5)(id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantile_exact_if_non_literal_level",
            "SELECT quantileExactIf(k)(id, k > 0) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_quantiles_exact_if_non_literal_level",
            "SELECT quantilesExactIf(k, 0.5)(id, k > 0) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_percentile_disc_over_1",
            "SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_percentile_disc_negative",
            "SELECT PERCENTILE_DISC(-0.1) WITHIN GROUP (ORDER BY id) FROM (SELECT id FROM t)",
        ),
        (
            "derived_outer_percentile_disc_non_literal",
            "SELECT PERCENTILE_DISC(k) WITHIN GROUP (ORDER BY id) FROM (SELECT id, k FROM t)",
        ),
        (
            "derived_outer_empty_subquery_quantile_non_literal",
            "SELECT quantile(k)(id) FROM (SELECT id, k FROM t WHERE 1 = 0)",
        ),
        (
            "derived_outer_empty_subquery_percentile_disc_over_1",
            "SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY id) FROM (SELECT id FROM t WHERE 1 = 0)",
        ),
        ("window_over_shards", "SELECT id, sum(k) OVER (ORDER BY id) FROM t"),
        ("nested_agg", "SELECT sum(count(k)) FROM t"),
        ("non_literal_quantile_param", "SELECT quantile(k)(id) FROM t"),
        ("negative_quantile_param", "SELECT quantile(-0.1)(id) FROM t"),
        ("over_100_quantile_param", "SELECT quantile(150)(id) FROM t"),
        ("non_literal_string_agg_distinct_sep", "SELECT string_agg(DISTINCT s, s) FROM t"),
        ("wildcard_with_agg", "SELECT *, count(*) FROM t"),
        ("group_by_with_rollup", "SELECT s, count(*) FROM t GROUP BY s WITH ROLLUP"),
    ];

    for (label, sql) in rejected_queries {
        let (st, body) = run_sql_status(&coord, sql);
        assert_eq!(
            st, 400,
            "{label}: coordinator MUST reject unmergeable query with HTTP 400 (never 200 partial rows or silent NULL), got {st}: {body}\nSQL: {sql}"
        );
    }

    // Direct user SQL calling internal `__MV_STATE_MERGE__` must be rejected on single-node
    // BOTH with normal JSON Accept AND even if a client sets `Accept: application/x-trajectdb-rows`!
    let mv_internal_body = r#"{"query":"SELECT __MV_STATE_MERGE__('AVGMERGE', k) FROM t"}"#;
    let (st_json, body_json) = run_sql_status(&single, "SELECT __MV_STATE_MERGE__('AVGMERGE', k) FROM t");
    assert_eq!(
        st_json, 400,
        "single-node MUST reject direct __MV_STATE_MERGE__ in user SQL with HTTP 400, got {st_json}: {body_json}"
    );
    let (st_tdbr, body_tdbr) = http_request_with_headers(
        &single,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-rows")],
        mv_internal_body,
    );
    assert_eq!(
        st_tdbr, 400,
        "single-node MUST NOT allow client-settable Accept header to unlock __MV_STATE_MERGE__, got {st_tdbr}: {body_tdbr}"
    );
    // Coordinator must refuse direct client requests to `/api/v1/internal/dremel/query` with 404.
    let (st_coord_int, body_coord_int) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/internal/dremel/query",
        &[("X-TrajectDB-Internal-Dremel", "1")],
        mv_internal_body,
    );
    assert_eq!(
        st_coord_int, 404,
        "coordinator MUST refuse external /api/v1/internal/dremel/query with HTTP 404, got {st_coord_int}: {body_coord_int}"
    );
    // Shard `/api/v1/internal/dremel/query` without internal coordinator header must return 403.
    let (st_no_hdr, body_no_hdr) = http_request_with_headers(
        &single,
        "POST",
        "/api/v1/internal/dremel/query",
        &[],
        mv_internal_body,
    );
    assert_eq!(
        st_no_hdr, 403,
        "shard /api/v1/internal/dremel/query without internal header MUST return HTTP 403, got {st_no_hdr}: {body_no_hdr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_function_index_aggregate_sweep_matches_single_node() {
    let dir = make_temp_dir("coord_fn_index_sweep");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE sw (\
        trace_id String, \
        id Int64, \
        k Int64, \
        x Float64, \
        ok Bool, \
        s String, \
        g String, \
        w Float64, \
        nums Array(Float64), \
        tags Array(String)\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    let groups = ["g1", "g2", "g3"];
    let labels = ["alpha", "beta", "gamma", "delta"];
    let mut vals = Vec::new();
    for i in 0..48i64 {
        let tid = format!("{:032x}", 0x20000 + i * 7919);
        let id = i + 1;
        let k = (i % 6) + 1;
        let x = 10.0 + (i as f64) * 0.1;
        let ok = if i % 2 == 0 { "TRUE" } else { "FALSE" };
        let s = labels[(i as usize) % labels.len()];
        let g = groups[(i as usize) % groups.len()];
        let w = ((i % 4) + 1) as f64;
        let n0 = (k as f64) * 1.0;
        let n1 = x + 1.0;
        let n2 = w * 2.0;
        let t0 = labels[(i as usize) % labels.len()];
        let t1 = labels[((i as usize) + 1) % labels.len()];
        vals.push(format!(
            "('{tid}', {id}, {k}, {x}, {ok}, '{s}', '{g}', {w}, [{n0}, {n1}, {n2}], ['{t0}', '{t1}'])"
        ));
    }
    let ins = format!(
        "INSERT INTO sw (trace_id, id, k, x, ok, s, g, w, nums, tags) VALUES {}",
        vals.join(", ")
    );
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    // Ensure all 3 shards have rows.
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let cnt = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) AS n FROM sw"), "cnt")[0][0]
            .as_i64()
            .unwrap_or(0);
        assert!(cnt > 0, "shard {idx} must have rows in `sw`");
    }

    // Exact parity sweep across all remaining scalar, conditional, distinct, statistical,
    // ordered-set, weighted-quantile, topK, -Array, and -ForEach aggregate spellings from
    // `docs/sql/function-index.md`.
    let exact_sweep = [
        (
            "cond_and_ornull_aliases",
            "SELECT count_if(ok) AS c1, countIf(ok) AS c2, sum_if(k, ok) AS s1, sumIf(k, ok) AS s2, \
                    sumKahanIf(x, ok) AS sk1, \
                    sumOrNullIf(k, ok) AS son1, sumIfOrNull(k, k > 999) AS sion1, \
                    avg_if(x, ok) AS a1, avgIf(x, ok) AS a2, \
                    avgOrNullIf(x, ok) AS aon1, avgIfOrNull(x, k > 999) AS aion1, \
                    min_if(k, ok) AS mn1, minIf(k, ok) AS mn2, minOrNull(k) AS mnn, \
                    minOrNullIf(k, ok) AS mnni, minIfOrNull(k, k > 999) AS mnin, \
                    max_if(k, ok) AS mx1, maxIf(k, ok) AS mx2, maxOrNull(k) AS mxn, \
                    maxOrNullIf(k, ok) AS mxni, maxIfOrNull(k, k > 999) AS mxin \
             FROM sw",
        ),
        (
            "distinct_if_and_stats_aliases",
            "SELECT sum_distinct_if(k, ok) AS sdi, avg_distinct_if(k, ok) AS adi, \
                    stddevPop(x) AS sp1, stddev_pop(x) AS sp2, stddev_samp(x) AS ss1, \
                    varPop(x) AS vp1, var_pop(x) AS vp2, variance(x) AS v1, var_samp(x) AS vs1, \
                    covar_pop(x, w) AS cp1, covar_samp(x, w) AS cs1, \
                    arg_max(s, id) AS am0, argMaxIf(s, id, ok) AS ami0, arg_max_if(s, id, ok) AS ami, \
                    arg_min(s, id) AS an1, argMinIf(s, id, ok) AS ani0, arg_min_if(s, id, ok) AS ani, \
                    uniq_exact(s) AS ue0, uniqExactIf(s, ok) AS uei0, uniq_exact_if(s, ok) AS uei \
             FROM sw",
        ),
        (
            "quantiles_exact_and_weighted",
            "SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY k ASC) AS pd_asc, \
                    PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY k DESC) AS pd_desc, \
                    quantileExactIf(0.5)(k, ok) AS qei, \
                    quantilesExactIf(0.25, 0.75)(k, ok) AS qsei, \
                    quantileExactWeightedIf(0.5)(k, w, ok) AS qewi, \
                    quantilesExactWeighted(0.25, 0.75)(k, w) AS qsew, \
                    quantilesExactWeightedIf(0.25, 0.75)(k, w, ok) AS qsewi \
             FROM sw",
        ),
        (
            "topk_and_sorted_arrays",
            "SELECT top_k(2)(s) AS tk1, topKIf(2)(s, ok) AS tk2, top_k_if(2)(s, ok) AS tk3, \
                    group_array_sorted(4)(k) AS gas1, \
                    groupArraySortedIf(4)(k, ok) AS gas2, \
                    group_array_sorted_if(4)(k, ok) AS gas3 \
             FROM sw",
        ),
        (
            "array_and_foreach_combinators",
            "SELECT g, \
                    countArray(nums) AS ca, sumArray(nums) AS sa, avgArray(nums) AS aa, \
                    minArray(nums) AS mna, maxArray(nums) AS mxa, uniqArray(tags) AS ua, \
                    countForEach(nums) AS cfe, sumForEach(nums) AS sfe, avgForEach(nums) AS afe, \
                    minForEach(nums) AS mnfe, maxForEach(nums) AS mxfe, \
                    groupArraySortedForEach(2)(nums) AS gsfe1, \
                    group_array_sorted_for_each(2)(nums) AS gsfe2 \
             FROM sw GROUP BY g ORDER BY g",
        ),
    ];
    for (label, sql) in exact_sweep {
        assert_rows_parity(&coord, &single, sql, 1e-9, label);
    }

    // Approximate sketch / quantile aliases (HLL / DDSketch tolerance).
    let approx_sweep = [
        (
            "approx_percentile_and_quantile_if",
            "SELECT p25(x) AS p25, p75(x) AS p75, p90(x) AS p90, p99(x) AS p99, \
                    quantile(0.5)(x) AS q0, quantileTDigest(0.5)(x) AS qt0, \
                    quantiles(0.25, 0.75)(x) AS qs0, quantilesTDigest(0.25, 0.75)(x) AS qst0, \
                    quantileIf(0.5)(x, ok) AS qi, quantileTDigestIf(0.5)(x, ok) AS qti, \
                    quantilesIf(0.25, 0.75)(x, ok) AS qsi, quantilesTDigestIf(0.25, 0.75)(x, ok) AS qsti \
             FROM sw",
        ),
        (
            "approx_uniq_aliases",
            "SELECT uniqCombined64(s) AS u1, uniqHLL12(s) AS u2, \
                    uniqIf(s, ok) AS u3, uniq_if(s, ok) AS u4, \
                    uniqCombinedIf(s, ok) AS u5, uniqCombined64If(s, ok) AS u6, \
                    uniqHLL12If(s, ok) AS u7 \
             FROM sw",
        ),
    ];
    for (label, sql) in approx_sweep {
        assert_rows_parity(&coord, &single, sql, 0.05, label);
    }

    // Order-insensitive collection aggregates: assert 1 merged row and identical sorted multiset/set.
    let collection_sweep = [
        "SELECT array_agg(s) AS c0, groupArray(s) AS ga0, group_array(s) AS ga1, \
                groupArrayIf(s, ok) AS c1, group_array_if(s, ok) AS c2, \
                groupUniqArray(s) AS c3, group_uniq_array(s) AS c4, \
                groupUniqArrayIf(s, ok) AS c5, group_uniq_array_if(s, ok) AS c6, \
                groupArrayArray(tags) AS c7, groupArrayArrayIf(tags, ok) AS c8, \
                groupUniqArrayArray(tags) AS c9, groupUniqArrayArrayIf(tags, ok) AS c10 \
         FROM sw",
    ];
    for sql in collection_sweep {
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1, "collection sweep must return 1 merged row");
        assert_eq!(s_rows.len(), 1);
        for ci in 0..c_rows[0].len() {
            assert_eq!(
                sorted_canonical_array(&c_rows[0][ci]),
                sorted_canonical_array(&s_rows[0][ci]),
                "collection sweep col {ci} sorted multiset mismatch"
            );
        }
    }

    // `group_concat` multiset parity.
    {
        let sql = "SELECT group_concat(s, ',') AS gc FROM sw";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        let s_rows = extract_rows(&run_sql_ok(&single, sql), sql);
        assert_eq!(c_rows.len(), 1);
        let mut c_toks: Vec<&str> = c_rows[0][0].as_str().unwrap().split(',').collect();
        let mut s_toks: Vec<&str> = s_rows[0][0].as_str().unwrap().split(',').collect();
        c_toks.sort();
        s_toks.sort();
        assert_eq!(c_toks, s_toks, "group_concat multiset parity");
    }

    // `any*` family: must return 1 merged row (not 3 per-shard rows) with valid non-null candidates.
    {
        let sql = "SELECT any(s) AS a0, anyHeavy(s) AS a1, anyIf(s, ok) AS a2, any_if(s, ok) AS a3, \
                          anyLast(s) AS a4, any_last(s) AS a5, anyLastIf(s, ok) AS a6, any_last_if(s, ok) AS a7 \
                   FROM sw";
        let c_rows = extract_rows(&run_sql_ok(&coord, sql), sql);
        assert_eq!(c_rows.len(), 1, "any* family must return 1 merged row: {c_rows:?}");
        let valid: BTreeSet<&str> = labels.iter().copied().collect();
        for (ci, v) in c_rows[0].iter().enumerate() {
            let s = v.as_str().unwrap_or_else(|| panic!("any* col {ci} returned non-string: {v:?}"));
            assert!(valid.contains(s), "any* col {ci} returned unexpected value {s:?}");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Spawn a lightweight HTTP/1.1 proxy simulating an older v1.12.0 shard that does not implement
/// `/api/v1/internal/dremel/query` (returns 404) and does not know `__MV_STATE_MERGE__` (returns
/// 400 on `/api/v1/query`), while proxying all standard requests to `real_addr`.
fn spawn_legacy_shard_proxy(
    real_addr: String,
) -> (String, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind legacy proxy");
    listener.set_nonblocking(true).expect("set_nonblocking");
    let proxy_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let internal_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = internal_hits.clone();

    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let real = real_addr.clone();
                    let hits = hits_bg.clone();
                    std::thread::spawn(move || {
                        // Read one HTTP/1.1 request and reply with `Connection: close`.
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            match client.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if let Some(pos) =
                                        buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        break pos + 4;
                                    }
                                }
                            }
                        };
                        let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head_str.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let _method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let bare_path = path.split('?').next().unwrap_or(path);
                        let content_len: usize = head_str
                            .lines()
                            .skip(1)
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        while buf.len() < header_end + content_len {
                            match client.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let body = &buf[header_end..buf.len().min(header_end + content_len)];
                        let body_str = String::from_utf8_lossy(body);

                        if bare_path == "/api/v1/internal/dremel/query" {
                            hits.fetch_add(1, Ordering::Relaxed);
                            let is_ro = head_str.lines().skip(1).any(|l| {
                                l.split_once(':').is_some_and(|(k, v)| {
                                    k.trim().eq_ignore_ascii_case("x-trajectdb-read-only")
                                        && matches!(
                                            v.trim().to_ascii_lowercase().as_str(),
                                            "1" | "true" | "yes"
                                        )
                                })
                            });
                            if is_ro {
                                // Legacy v1.12.0 shards reject unknown POST routes with 403 before
                                // route dispatch when `X-TrajectDB-Read-Only: 1` is set!
                                let err = r#"{"error":"read-only request: mutating HTTP endpoints are not permitted"}"#;
                                let resp = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                    err.len()
                                );
                                let _ = client.write_all(resp.as_bytes());
                            } else {
                                let err = r#"{"error":"route not found"}"#;
                                let resp = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                    err.len()
                                );
                                let _ = client.write_all(resp.as_bytes());
                            }
                            return;
                        }
                        if bare_path == "/api/v1/query" && body_str.contains("__MV_STATE_MERGE__") {
                            let err = r#"{"error":"unknown SQL function __MV_STATE_MERGE__"}"#;
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                err.len()
                            );
                            let _ = client.write_all(resp.as_bytes());
                            return;
                        }

                        // Forward standard request to real shard with `Connection: close`.
                        let Ok(mut upstream) = TcpStream::connect(&real) else {
                            return;
                        };
                        let mut fwd_head = String::new();
                        for (idx, line) in head_str.split("\r\n").enumerate() {
                            if line.is_empty() {
                                continue;
                            }
                            if idx > 0
                                && line
                                    .split_once(':')
                                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("connection"))
                            {
                                continue;
                            }
                            fwd_head.push_str(line);
                            fwd_head.push_str("\r\n");
                        }
                        fwd_head.push_str("Connection: close\r\n\r\n");
                        if upstream.write_all(fwd_head.as_bytes()).is_err()
                            || upstream.write_all(body).is_err()
                        {
                            return;
                        }
                        let mut resp_bytes = Vec::new();
                        let _ = upstream.read_to_end(&mut resp_bytes);
                        let _ = client.write_all(&resp_bytes);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (proxy_addr, stop, internal_hits)
}

#[test]
fn coordinator_mixed_version_legacy_shard_mv_merge_compat() {
    let dir = make_temp_dir("coord_mixed_version_mv_merge");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2_real) = spawn_shard(&dir, "s2");
    let (a2_legacy, proxy_stop, internal_hits) = spawn_legacy_shard_proxy(a2_real.clone());
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2_legacy.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let table_ddl = "CREATE TABLE mv_mix (\
        trace_id String, \
        id Int64, \
        model String, \
        x Float64, \
        k Int64\
    ) ENGINE = MergeTree() ORDER BY id";
    let mv_ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS mv_mix_v \
        TO mv_mix_t \
        ENGINE = AggregatingMergeTree \
        ORDER BY (model) \
        AS SELECT \
            model, \
            countState() AS c, \
            sumState(x) AS s_sum, \
            avgState(x) AS a, \
            minState(k) AS mn, \
            maxState(k) AS mx, \
            countIfState(x > 0.5) AS c_if, \
            sumIfState(x, x > 0.5) AS s_if, \
            minIfState(k, x > 0.5) AS mn_if, \
            maxIfState(k, x > 0.5) AS mx_if \
        FROM mv_mix \
        GROUP BY model";

    for addr in [&coord, &single] {
        run_sql_ok(addr, table_ddl);
        run_sql_ok(addr, mv_ddl);
    }

    let models = ["m1", "m2", "m3"];
    let mut vals = Vec::new();
    for i in 0..18i64 {
        let tid = format!("{:032x}", 0x70000 + i * 7919);
        let id = i + 1;
        let model = models[(i as usize) % models.len()];
        let x = if i % 2 == 0 { 1.5 } else { 0.25 };
        let k = (i + 1) * 10;
        vals.push(format!("('{tid}', {id}, '{model}', {x}, {k})"));
    }
    let ins = format!(
        "INSERT INTO mv_mix (trace_id, id, model, x, k) VALUES {}",
        vals.join(", ")
    );
    run_sql_ok(&coord, &ins);
    run_sql_ok(&single, &ins);

    // Ensure the legacy-proxied shard `s2` actually received rows.
    let s2_cnt = extract_rows(&run_sql_ok(&a2_real, "SELECT count(*) AS n FROM mv_mix"), "s2")[0][0]
        .as_i64()
        .unwrap_or(0);
    assert!(s2_cnt > 0, "legacy-proxied shard s2 must hold rows");

    // 1. Associative `*Merge` queries MUST succeed seamlessly across the mixed-version cluster
    //    via automatic legacy fallback onto `/api/v1/query`, matching single-node exact parity!
    let grouped_assoc = "SELECT model, \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            countIfMerge(c_if) AS c_if, \
            sumIfMerge(s_if) AS s_if, \
            minIfMerge(mn_if) AS mn_if, \
            maxIfMerge(mx_if) AS mx_if \
        FROM mv_mix_t \
        GROUP BY model \
        ORDER BY model";
    let rows = assert_rows_parity(&coord, &single, grouped_assoc, 1e-9, "mixed_ver_grouped_assoc");
    assert_eq!(rows.len(), 3, "mixed-version grouped *Merge must return 3 merged rows");

    let ungrouped_assoc = "SELECT \
            countMerge(c) AS c, \
            sumMerge(s_sum) AS s_sum, \
            minMerge(mn) AS mn, \
            maxMerge(mx) AS mx, \
            countMergeIf(c, model = 'm1') AS c1, \
            sumMergeIf(s_sum, model = 'm1') AS s1 \
        FROM mv_mix_t";
    let urows = assert_rows_parity(&coord, &single, ungrouped_assoc, 1e-9, "mixed_ver_ungrouped_assoc");
    assert_eq!(urows.len(), 1);
    assert!(
        internal_hits.load(Ordering::Relaxed) >= 2,
        "legacy shard proxy must have intercepted /api/v1/internal/dremel/query and triggered fallback"
    );

    // 2. Legacy 403 fallback (`X-TrajectDB-Read-Only: 1` hits legacy shard's pre-dispatch 403
    //    on `/api/v1/internal/dremel/query` and MUST fall back cleanly onto `/api/v1/query`!).
    let ro_body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(grouped_assoc.into()).to_canonical_string()
    );
    let (ro_st, ro_resp) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        &ro_body,
    );
    assert_eq!(
        ro_st, 200,
        "read-only associative *Merge over legacy shard returning 403 MUST fall back cleanly, got {ro_st}: {ro_resp}"
    );
    let ro_doc = json::parse(&ro_resp).expect("valid JSON for ro_resp");
    let ro_rows = extract_rows(&ro_doc, grouped_assoc);
    assert_eq!(ro_rows, rows, "read-only legacy-fallback rows must match exact parity");

    // 3. Non-associative `*Merge` (`avgMerge`) against a legacy shard MUST fail closed with 501
    //    (both normal and read-only, never silently returning partial per-shard rows).
    let (st, body) = run_sql_status(&coord, "SELECT avgMerge(a) AS a FROM mv_mix_t");
    assert_eq!(
        st, 501,
        "non-associative avgMerge over legacy shard MUST fail closed with HTTP 501, got {st}: {body}"
    );
    let avg_body = r#"{"query":"SELECT avgMerge(a) AS a FROM mv_mix_t"}"#;
    let (st_ro_avg, body_ro_avg) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Read-Only", "1")],
        avg_body,
    );
    assert_eq!(
        st_ro_avg, 501,
        "read-only non-associative avgMerge over legacy shard returning 403 MUST fail closed with HTTP 501, got {st_ro_avg}: {body_ro_avg}"
    );

    proxy_stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_shard_with_extra(dir: &std::path::Path, name: &str, extra: &[&str]) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let mut args: Vec<String> = vec![
        "serve".into(),
        "--bind".into(),
        addr.clone(),
        "--data".into(),
        dir.join(name).to_str().unwrap().into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn shard with extra args");
    wait_ready(&addr, std::time::Duration::from_secs(30));
    (ChildGuard(child), addr)
}

#[test]
fn coordinator_internal_dremel_auth_and_header_stripping() {
    let dir = make_temp_dir("coord_internal_dremel_auth");
    let peer_tok = "coord-internal-dremel-secret-tok";
    let (_s0, a0) = spawn_shard_with_extra(&dir, "s0", &["--raft-peer-token", peer_tok]);
    let (_s1, a1) = spawn_shard_with_extra(&dir, "s1", &["--raft-peer-token", peer_tok]);
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &["--raft-peer-token", peer_tok]);

    let ddl = "CREATE TABLE auth_ev (trace_id String, id Int64, model String, x Float64) ENGINE = MergeTree() ORDER BY id";
    let mv_ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS auth_mv TO auth_mv_t \
        ENGINE = AggregatingMergeTree ORDER BY (model) AS \
        SELECT model, avgState(x) AS a FROM auth_ev GROUP BY model";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&coord, mv_ddl);

    let mut vals = Vec::new();
    for i in 0..10i64 {
        let tid = format!("{:032x}", 0x80000 + i * 7919);
        let x = if i < 6 { 1.0 } else { 0.0 };
        vals.push(format!("('{tid}', {}, 'm1', {x})", i + 1));
    }
    run_sql_ok(
        &coord,
        &format!("INSERT INTO auth_ev (trace_id, id, model, x) VALUES {}", vals.join(", ")),
    );

    let spoof_body = r#"{"query":"SELECT __MV_STATE_MERGE__('AVGMERGE', a) FROM auth_mv_t"}"#;

    // 1. External client spoofing `X-TrajectDB-Internal-Dremel: 1` on coordinator `/api/v1/query`
    //    must be stripped & rejected with HTTP 400.
    let (st1, b1) = http_request_with_headers(
        &coord,
        "POST",
        "/api/v1/query",
        &[("X-TrajectDB-Internal-Dremel", "1")],
        spoof_body,
    );
    assert_eq!(st1, 400, "coordinator must strip/reject external internal-dremel header: {st1} {b1}");

    // 2. External client spoofing `X-TrajectDB-Internal-Dremel: 1` + `Accept: TDBR` on shard
    //    `/api/v1/query` must be stripped at HTTP listener edge & rejected with HTTP 400.
    let (st2, b2) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/query",
        &[
            ("X-TrajectDB-Internal-Dremel", "1"),
            ("Accept", "application/x-trajectdb-rows"),
        ],
        spoof_body,
    );
    assert_eq!(st2, 400, "shard /api/v1/query must strip external internal-dremel header: {st2} {b2}");

    // 3. External client calling shard `/api/v1/internal/dremel/query` with spoofed
    //    `X-TrajectDB-Internal-Dremel: 1` (without token or with wrong token) MUST get HTTP 403!
    let (st3, b3) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/internal/dremel/query",
        &[("X-TrajectDB-Internal-Dremel", "1")],
        spoof_body,
    );
    assert_eq!(st3, 403, "shard internal dremel route without cluster peer token must return 403: {st3} {b3}");

    let (st4, b4) = http_request_with_headers(
        &a0,
        "POST",
        "/api/v1/internal/dremel/query",
        &[
            ("X-TrajectDB-Internal-Dremel", "1"),
            ("X-TrajectDB-Cluster-Token", "wrong-token"),
        ],
        spoof_body,
    );
    assert_eq!(st4, 403, "shard internal dremel route with wrong cluster peer token must return 403: {st4} {b4}");

    // 4. Authenticated coordinator (matching `--raft-peer-token`) succeeds on `avgMerge` with
    //    exact merged global average (6.0 / 10.0 = 0.6).
    let rows = extract_rows(
        &run_sql_ok(&coord, "SELECT avgMerge(a) AS av FROM auth_mv_t"),
        "coord authed avgMerge",
    );
    assert_eq!(rows.len(), 1);
    assert!(
        (rows[0][0].as_f64().unwrap() - 0.6).abs() < 1e-9,
        "expected exact 0.6 merged average, got {rows:?}"
    );

    // 5. Real production HTTP listener WITHOUT `--raft-peer-token` on loopback with RBAC active:
    //    a non-admin caller setting `X-TrajectDB-Internal-Dremel: 1` MUST be refused with HTTP 403,
    //    while an admin caller on loopback succeeds!
    let keys_path = dir.join("dremel_rbac_keys.txt");
    std::fs::write(
        &keys_path,
        "admin:admin-key\nreader:reader-key\n",
    )
    .expect("write rbac api keys file");
    let keys_arg = keys_path.to_str().unwrap();
    let (_s_rbac, a_rbac) =
        spawn_shard_with_extra(&dir, "s_rbac", &["--api-keys-file", keys_arg]);
    let (st_setup, b_setup) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/query",
        &[("Authorization", "Bearer admin-key")],
        &format!(r#"{{"query":"{}"}}"#, ddl.replace('"', "\\\"")),
    );
    assert_eq!(st_setup, 200, "rbac shard DDL setup failed: {st_setup} {b_setup}");
    let (st_mv_setup, b_mv_setup) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/query",
        &[("Authorization", "Bearer admin-key")],
        &format!(r#"{{"query":"{}"}}"#, mv_ddl.replace('"', "\\\"")),
    );
    assert_eq!(st_mv_setup, 200, "rbac shard MV setup failed: {st_mv_setup} {b_mv_setup}");

    let (st_non_admin, b_non_admin) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/internal/dremel/query",
        &[
            ("Authorization", "Bearer reader-key"),
            ("X-TrajectDB-Internal-Dremel", "1"),
        ],
        spoof_body,
    );
    assert_eq!(
        st_non_admin, 403,
        "loopback non-admin caller without --raft-peer-token MUST be refused on production listener: {st_non_admin} {b_non_admin}"
    );

    let (st_admin_ok, b_admin_ok) = http_request_with_headers(
        &a_rbac,
        "POST",
        "/api/v1/internal/dremel/query",
        &[
            ("Authorization", "Bearer admin-key"),
            ("X-TrajectDB-Internal-Dremel", "1"),
        ],
        spoof_body,
    );
    assert_eq!(
        st_admin_ok, 200,
        "loopback admin caller on /api/v1/internal/dremel/query should succeed: {st_admin_ok} {b_admin_ok}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_sum_if_mixed_empty_and_all_empty_shards_match_single_node() {
    let dir = make_temp_dir("coord_sum_if_mixed_empty_parity");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t (\
        trace_id String, \
        id Int64, \
        k Int64, \
        x Float64, \
        g String\
    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Insert 18 rows across 18 distinct trace_ids so all 3 shards receive rows,
    // while narrow predicates (e.g. `id = 1`, `id < 3`, `k > 5`) match rows on only a strict
    // subset of shards (leaving at least one shard empty for the filtered aggregate).
    let mut values_sql = Vec::new();
    let groups = ["g1", "g2", "g3"];
    for i in 0..18i64 {
        let tid = format!("{:032x}", 0x20000 + i * 7919);
        let id = i + 1;
        // Only id == 1 has k == 10 (k > 5), guaranteeing 2 shards match 0 rows for `k > 5` and `id = 1`.
        let k = if id == 1 { 10 } else { (i % 5) + 1 };
        let x = ((i % 4) as f64) + 0.5;
        let g = groups[(i as usize) % groups.len()];
        values_sql.push(format!("('{tid}', {id}, {k}, {x}, '{g}')"));
    }
    let insert_sql = format!(
        "INSERT INTO t (trace_id, id, k, x, g) VALUES {}",
        values_sql.join(", ")
    );
    run_sql_ok(&coord, &insert_sql);
    run_sql_ok(&single, &insert_sql);

    // Confirm all 3 shards hold rows and at least 1 shard has 0 matches for the mixed predicates.
    let mut non_empty_shards = 0usize;
    let mut zero_match_k_gt_5 = 0usize;
    let mut zero_match_id_lt_3 = 0usize;
    for shard_addr in [&a0, &a1, &a2] {
        let total = extract_rows(&run_sql_ok(shard_addr, "SELECT count(*) FROM t"), "total")[0][0]
            .as_i64()
            .unwrap_or(0);
        if total > 0 {
            non_empty_shards += 1;
        }
        let m1 = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) FROM t WHERE k > 5"),
            "m1",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if m1 == 0 {
            zero_match_k_gt_5 += 1;
        }
        let m2 = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) FROM t WHERE id < 3"),
            "m2",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if m2 == 0 {
            zero_match_id_lt_3 += 1;
        }
    }
    assert_eq!(non_empty_shards, 3, "all 3 shards must hold rows");
    assert!(
        zero_match_k_gt_5 >= 1 && zero_match_id_lt_3 >= 1,
        "at least 1 shard must have 0 matches for mixed-empty predicates"
    );

    // 1. All-empty shards: bare declared Int64 column -> Int(0); non-column expression or Float64 -> Float(0.0).
    let all_empty_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT sum(k) FILTER (WHERE k > 999) AS szf, \
                sumIf(k, k > 999) AS sif, \
                sumIf(k * 2, k > 999) AS sife, \
                sumIf(x, k > 999) AS siff \
         FROM t",
        1e-9,
        "all_empty_sum_if",
    );
    assert_eq!(all_empty_rows[0][0], JsonValue::Int(0));
    assert_eq!(all_empty_rows[0][1], JsonValue::Int(0));
    assert_eq!(all_empty_rows[0][2], JsonValue::Float(0.0));
    assert_eq!(all_empty_rows[0][3], JsonValue::Float(0.0));

    // 2. Mixed empty + non-empty shards with computed integer expressions: must stay Int(N), never Float(N).
    let mixed_rows = assert_rows_parity(
        &coord,
        &single,
        "SELECT sumIf(k * 2, k > 5) AS s_mul, \
                sum(k + 0) FILTER (WHERE id < 3) AS s_add, \
                sumIf(k, k > 5) AS s_col \
         FROM t",
        1e-9,
        "mixed_empty_sum_if_expr",
    );
    assert_eq!(mixed_rows[0][0], JsonValue::Int(20));
    assert_eq!(mixed_rows[0][1], JsonValue::Int(12));
    assert_eq!(mixed_rows[0][2], JsonValue::Int(10));

    // 3. Grouped mixed empty/non-empty + all-empty shards + PostExpr on empty SUM_IF.
    for (label, sql) in [
        (
            "grouped_sum_if_mixed_and_empty",
            "SELECT g, \
                    sum(k) FILTER (WHERE k > 999) AS szf, \
                    sumIf(k * 2, k > 5) AS s_mul, \
                    sum(k + 0) FILTER (WHERE id < 3) AS s_add, \
                    sumIf(k * 2, k > 999) AS s_empty_expr \
             FROM t GROUP BY g ORDER BY g",
        ),
        (
            "post_expr_empty_sum_if",
            "SELECT sumIf(k, k > 999) + 1 AS p1 FROM t",
        ),
    ] {
        assert_rows_parity(&coord, &single, sql, 1e-9, label);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_arg_min_max_skips_nan_keys_across_shards() {
    let dir = make_temp_dir("coord_arg_minmax_nan");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone(), a2.clone()], &[]);
    let (_ref_node, single) = spawn_shard(&dir, "single");

    let ddl = "CREATE TABLE t_arg_nan (        trace_id String,         id Int64,         grp String,         label String,         score Float64    ) ENGINE = MergeTree() ORDER BY id";
    run_sql_ok(&coord, ddl);
    run_sql_ok(&single, ddl);

    // Co-locate `real_high` (100.0) and `nan_poison` (NaN) on the SAME shard via the same
    // trace_id, while placing other finite rows for `g1` across distinct trace_ids on other
    // shards. If a shard pairs MAX(score)=100.0 with ARGMAX(label, score)='nan_poison',
    // the coordinator would merge `nan_poison` as the winner for `g1`!
    let tid_shared_g1 = format!("{:032x}", 0x50001u64);
    let mut values_sql = vec![
        format!("('{tid_shared_g1}', 1, 'g1', 'real_high', 100.0)"),
        format!("('{tid_shared_g1}', 2, 'g1', 'nan_poison', 'nan')"),
    ];
    // Spread additional `g1`, `g_one_shard_nan`, and `g_all_nan` rows across many trace_ids
    // so all 3 shards receive rows.
    for i in 0..9i64 {
        let tid = format!("{:032x}", 0x50010 + i * 7919);
        let id = 10 + i;
        let score = 10.0 + (i as f64) * 5.0; // 10.0 .. 50.0 (all < 100.0)
        let label = if i == 0 {
            "low_other".to_string()
        } else {
            format!("mid_{i}")
        };
        values_sql.push(format!("('{tid}', {id}, 'g1', '{label}', {score})"));
    }
    // `g_all_nan`: only NaN ordering keys across all 3 shards -> must return NULL.
    for i in 0..6i64 {
        let tid = format!("{:032x}", 0x60010 + i * 7919);
        let id = 100 + i;
        values_sql.push(format!(
            "('{tid}', {id}, 'g_all_nan', 'nan_only_{i}', 'nan')"
        ));
    }
    // `g_mixed_shards`: finite rows on some shards and pure-NaN rows on distinct trace_ids.
    let tid_mix_fin = format!("{:032x}", 0x70001u64);
    values_sql.push(format!(
        "('{tid_mix_fin}', 200, 'g_mixed_shards', 'fin_min', 7.5)"
    ));
    values_sql.push(format!(
        "('{tid_mix_fin}', 201, 'g_mixed_shards', 'fin_max', 42.5)"
    ));
    for i in 0..6i64 {
        let tid = format!("{:032x}", 0x70010 + i * 7919);
        let id = 210 + i;
        values_sql.push(format!(
            "('{tid}', {id}, 'g_mixed_shards', 'mix_nan_{i}', 'nan')"
        ));
    }

    let insert_sql = format!(
        "INSERT INTO t_arg_nan (trace_id, id, grp, label, score) VALUES {}",
        values_sql.join(", ")
    );
    run_sql_ok(&coord, &insert_sql);
    run_sql_ok(&single, &insert_sql);

    // Confirm all 3 shards hold rows and that one shard holds BOTH `real_high` and `nan_poison`.
    let mut non_empty_shards = 0usize;
    let mut saw_colocated_shard = false;
    for shard_addr in [&a0, &a1, &a2] {
        let total = extract_rows(
            &run_sql_ok(shard_addr, "SELECT count(*) FROM t_arg_nan"),
            "total",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if total > 0 {
            non_empty_shards += 1;
        }
        let coloc = extract_rows(
            &run_sql_ok(
                shard_addr,
                "SELECT count(*) FROM t_arg_nan WHERE label IN ('real_high', 'nan_poison')",
            ),
            "coloc",
        )[0][0]
            .as_i64()
            .unwrap_or(0);
        if coloc == 2 {
            saw_colocated_shard = true;
        }
    }
    assert_eq!(non_empty_shards, 3, "all 3 shards must hold rows");
    assert!(
        saw_colocated_shard,
        "one shard must co-locate both real_high (100.0) and nan_poison (NaN)"
    );

    // 1. Grouped argMax/argMin/max/min across shards must match single-node and never pick NaN rows.
    let grouped = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMax(label, score), argMin(label, score), max(score), min(score)          FROM t_arg_nan GROUP BY grp ORDER BY grp",
        1e-9,
        "grouped_arg_min_max_nan",
    );
    assert_eq!(
        grouped,
        vec![
            vec![
                JsonValue::String("g1".into()),
                JsonValue::String("real_high".into()),
                JsonValue::String("low_other".into()),
                JsonValue::Float(100.0),
                JsonValue::Float(10.0),
            ],
            vec![
                JsonValue::String("g_all_nan".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
            vec![
                JsonValue::String("g_mixed_shards".into()),
                JsonValue::String("fin_max".into()),
                JsonValue::String("fin_min".into()),
                JsonValue::Float(42.5),
                JsonValue::Float(7.5),
            ],
        ]
    );

    // 2. Global (ungrouped) argMax/argMin for mixed group and all-NaN group.
    let global_g1 = assert_rows_parity(
        &coord,
        &single,
        "SELECT argMax(label, score), argMin(label, score) FROM t_arg_nan WHERE grp = 'g1'",
        1e-9,
        "global_g1_arg_min_max_nan",
    );
    assert_eq!(
        global_g1,
        vec![vec![
            JsonValue::String("real_high".into()),
            JsonValue::String("low_other".into()),
        ]]
    );
    let global_nan = assert_rows_parity(
        &coord,
        &single,
        "SELECT argMax(label, score), argMin(label, score) FROM t_arg_nan WHERE grp = 'g_all_nan'",
        1e-9,
        "global_all_nan_arg_min_max",
    );
    assert_eq!(global_nan, vec![vec![JsonValue::Null, JsonValue::Null]]);

    // 3. Conditional argMaxIf/argMinIf across shards.
    let cond = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMaxIf(label, score, id > 0), argMinIf(label, score, id > 0)          FROM t_arg_nan GROUP BY grp ORDER BY grp",
        1e-9,
        "grouped_arg_min_max_if_nan",
    );
    assert_eq!(cond[0][1], JsonValue::String("real_high".into()));
    assert_eq!(cond[0][2], JsonValue::String("low_other".into()));
    assert_eq!(cond[1][1], JsonValue::Null);
    assert_eq!(cond[1][2], JsonValue::Null);

    // 4. Derived-table argMax/argMin over distributed query.
    let derived = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMax(label, score), argMin(label, score)          FROM (SELECT grp, label, score FROM t_arg_nan)          GROUP BY grp ORDER BY grp",
        1e-9,
        "derived_table_arg_min_max_nan",
    );
    assert_eq!(derived[0][1], JsonValue::String("real_high".into()));
    assert_eq!(derived[0][2], JsonValue::String("low_other".into()));
    assert_eq!(derived[1][1], JsonValue::Null);
    assert_eq!(derived[1][2], JsonValue::Null);

    // 5. All four State/Merge forms (min, max, argMin, argMax + *IfState) over 3-shard distributed query.
    let state_merge = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, maxMerge(s_max), minMerge(s_min), argMaxMerge(s_amax), argMinMerge(s_amin) FROM (              SELECT grp, maxState(score) AS s_max, minState(score) AS s_min, argMaxState(label, score) AS s_amax, argMinState(label, score) AS s_amin              FROM t_arg_nan GROUP BY grp          ) GROUP BY grp ORDER BY grp",
        1e-9,
        "state_merge_all_four_minmax_arg_nan",
    );
    assert_eq!(state_merge[0][1], JsonValue::Float(100.0));
    assert_eq!(state_merge[0][2], JsonValue::Float(10.0));
    assert_eq!(state_merge[0][3], JsonValue::String("real_high".into()));
    assert_eq!(state_merge[0][4], JsonValue::String("low_other".into()));
    assert_eq!(state_merge[1][1], JsonValue::Null);
    assert_eq!(state_merge[1][2], JsonValue::Null);
    assert_eq!(state_merge[1][3], JsonValue::Null);
    assert_eq!(state_merge[1][4], JsonValue::Null);
    assert_eq!(state_merge[2][1], JsonValue::Float(42.5));
    assert_eq!(state_merge[2][2], JsonValue::Float(7.5));
    assert_eq!(state_merge[2][3], JsonValue::String("fin_max".into()));
    assert_eq!(state_merge[2][4], JsonValue::String("fin_min".into()));

    // Global merge across groups where group g1 has [10.0, 100.0, NaN] and g_mixed_shards has [7.5, 42.5]:
    // maxState must skip NaN so real max 100.0 is never lost in favor of 42.5.
    let global_sm = assert_rows_parity(
        &coord,
        &single,
        "SELECT maxMerge(s_max), minMerge(s_min), argMaxMerge(s_amax), argMinMerge(s_amin), maxIfMerge(s_max_if), minIfMerge(s_min_if) FROM (              SELECT grp, maxState(score) AS s_max, minState(score) AS s_min, argMaxState(label, score) AS s_amax, argMinState(label, score) AS s_amin, maxIfState(score, id > 0) AS s_max_if, minIfState(score, id > 0) AS s_min_if              FROM t_arg_nan GROUP BY grp          )",
        1e-9,
        "global_state_merge_all_four_minmax_arg_nan",
    );
    assert_eq!(
        global_sm,
        vec![vec![
            JsonValue::Float(100.0),
            JsonValue::Float(7.5),
            JsonValue::String("real_high".into()),
            JsonValue::String("fin_min".into()),
            JsonValue::Float(100.0),
            JsonValue::Float(7.5),
        ]]
    );

    // 6. Cluster argMaxMerge/argMinMerge when winning key is +Infinity / -Infinity (serialized as JSON null):
    //    must preserve the winning row value instead of dropping it to NULL.
    let inf_ddl = "CREATE TABLE t_arg_inf (trace_id String, id Int64, grp String, label String, score Float64) ENGINE = MergeTree ORDER BY id";
    run_sql_ok(&coord, inf_ddl);
    run_sql_ok(&single, inf_ddl);
    let inf_ins = "INSERT INTO t_arg_inf (trace_id, id, grp, label, score) VALUES ('00000000000000000000000000000101', 1, 'g_pos', 'pos_inf_winner', 'inf'), ('00000000000000000000000000000102', 2, 'g_pos', 'nan_loser', 'nan'), ('00000000000000000000000000000103', 3, 'g_neg', 'neg_inf_winner', '-inf'), ('00000000000000000000000000000104', 4, 'g_neg', 'nan_loser2', 'nan')";
    run_sql_ok(&coord, inf_ins);
    run_sql_ok(&single, inf_ins);
    let inf_sm = assert_rows_parity(
        &coord,
        &single,
        "SELECT grp, argMaxMerge(s_amax), argMinMerge(s_amin) FROM (              SELECT grp, argMaxState(label, score) AS s_amax, argMinState(label, score) AS s_amin              FROM t_arg_inf GROUP BY grp          ) GROUP BY grp ORDER BY grp",
        1e-9,
        "cluster_arg_extreme_merge_infinite_key",
    );
    assert_eq!(
        inf_sm,
        vec![
            vec![
                JsonValue::String("g_neg".into()),
                JsonValue::String("neg_inf_winner".into()),
                JsonValue::String("neg_inf_winner".into()),
            ],
            vec![
                JsonValue::String("g_pos".into()),
                JsonValue::String("pos_inf_winner".into()),
                JsonValue::String("pos_inf_winner".into()),
            ],
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}
