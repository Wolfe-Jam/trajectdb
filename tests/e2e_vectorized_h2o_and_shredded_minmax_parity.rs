//! End-to-end strict parity & regression tests for:
//! 1. Vectorized `MIN`/`MAX`/`SUM`/`AVG` on shredded numeric span attributes (including ungrouped
//!    SIMD, Dict/DictRle SoA GROUP BY with spilling, mixed string/numeric fallback, and NaN parity).
//! 2. Vectorized `MEDIAN`, `STDDEV_SAMP`/`STDDEV_POP`/`VAR_SAMP`/`VAR_POP`, and
//!    `CORR`/`COVAR_POP`/`COVAR_SAMP` in `.ctseg` `CustomFastAgg` across 4 flushed segments +
//!    memtable, including Bool columns, 1-row/constant/all-NULL groups.
//! 3. Vectorized streaming 2-table `LEFT OUTER JOIN` aggregation across 4 flushed `.ctseg`
//!    segments + memtable (unique & duplicate right keys, empty right table, NULL keys, String
//!    keys, GROUP BY, ON/WHERE residuals, anti-join, and exact `Int` fallback for `SUM(int expr)`
//!    with `> 2^53` integers).
//! 4. Vectorized streaming partitioned Top-K `ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...) <= K`
//!    across 4 flushed `.ctseg` segments + memtable (Tier-1 Int64/Float64 fast path, Tier-2
//!    multi-column/payload/residual path, canonical `(seg_order, tile_idx, row_in_tile)` scan-order
//!    tie-breaking matching generic stable `sort_by`, and clean generic fallback when outer `WHERE`
//!    contains a subquery or session/metadata function).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{AuthenticatedPrincipal, DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::{
    execute_statement_with_ctx, vectorized_perf_path_hits, with_replicated_apply_legacy_for_test,
    QueryExecutionContext,
};
use trajectdb::query::parser::parse_query;
use trajectdb::security::RoleDef;

static TEST_CTR: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let n = TEST_CTR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_vec_h2o_minmax_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

/// Strict type-exact comparison: `Int` NEVER matches `Float`, integers must match bit-for-bit,
/// and floats must match within relative tolerance `tol` (with NaN == NaN).
fn assert_json_exact(actual: &JsonValue, expected: &JsonValue, tol: f64, ctx: &str) {
    match (actual, expected) {
        (JsonValue::Null, JsonValue::Null) => {}
        (JsonValue::Bool(a), JsonValue::Bool(b)) => assert_eq!(a, b, "{ctx}"),
        (JsonValue::Int(a), JsonValue::Int(b)) => assert_eq!(a, b, "{ctx}"),
        (JsonValue::String(a), JsonValue::String(b)) => assert_eq!(a, b, "{ctx}"),
        (JsonValue::Float(a), JsonValue::Float(b)) => {
            if a.is_nan() && b.is_nan() {
                return;
            }
            assert!(
                !a.is_nan() && !b.is_nan(),
                "{ctx}: NaN mismatch actual={a:?} expected={b:?}"
            );
            let scale = a.abs().max(b.abs()).max(1.0);
            assert!(
                (a - b).abs() <= tol * scale,
                "{ctx}: float mismatch actual={a:?} expected={b:?}"
            );
        }
        _ => panic!("{ctx}: strict type/value mismatch actual={actual:?} expected={expected:?}"),
    }
}

fn assert_rows_parity(
    actual: &[Vec<JsonValue>],
    expected: &[Vec<JsonValue>],
    tol: f64,
    label: &str,
) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{label}: row count mismatch (actual={}, expected={})",
        actual.len(),
        expected.len()
    );
    for (ri, (ar, er)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(ar.len(), er.len(), "{label} row {ri}: column count mismatch");
        for (ci, (av, ev)) in ar.iter().zip(er.iter()).enumerate() {
            assert_json_exact(av, ev, tol, &format!("{label} row {ri} col {ci}"));
        }
    }
}

#[test]
fn test_shredded_numeric_attr_minmax_fast_and_mixed_parity() {
    let g = make_temp_dir("shredded_minmax");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    // Exercise spill guard with strictly numeric shredded attributes active.
    cfg.query_spill_threshold_bytes = Some(64 * 1024);
    let db = TrajectDb::open(cfg).unwrap();

    let models = ["gpt-4o", "claude-3", "gemini-2", "empty-attr"];
    let big_base: i64 = 9_007_199_254_740_993; // 2^53 + 1

    // Segment 0: 800 rows (600 non-null >= 512 shredding threshold) of strictly numeric Floats &
    // Ints + mixed attribute (Ints here).
    let mut seg0 = Vec::new();
    for i in 0..800usize {
        let m = models[i % models.len()];
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: m.into(),
            kind: SpanKind::Llm,
            status: if i % 5 == 0 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            start_ns: ts,
            end_ns: ts + 10_000_000,
            cost_usd: (i as f64) * 0.001,
            ..Span::default()
        };
        if m != "empty-attr" {
            let fval = -50.5 + (i as f64) * 0.75;
            sp.attributes
                .insert("score_f".into(), JsonValue::Float(fval));
            sp.attributes
                .insert("score_i".into(), JsonValue::Int(big_base - (i as i64) * 3));
            sp.attributes
                .insert("mixed_v".into(), JsonValue::Int((i % 20) as i64));
        }
        seg0.push(sp);
    }
    db.ingest_spans(seg0).unwrap();
    db.flush().unwrap();

    // Segment 1: 800 rows (600 non-null >= 512) of strictly numeric Floats (including NaN in
    // `nan_f`) & Ints + String in `mixed_v`.
    let mut seg1 = Vec::new();
    for i in 800..1600usize {
        let m = models[i % models.len()];
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: m.into(),
            kind: SpanKind::Llm,
            status: if i % 5 == 0 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            start_ns: ts,
            end_ns: ts + 10_000_000,
            cost_usd: (i as f64) * 0.001,
            ..Span::default()
        };
        if m != "empty-attr" {
            let fval = -100.25 + (i as f64) * 0.5;
            sp.attributes
                .insert("score_f".into(), JsonValue::Float(fval));
            sp.attributes
                .insert("score_i".into(), JsonValue::Int(big_base + (i as i64) * 5));
            if i == 801 {
                sp.attributes
                    .insert("mixed_v".into(), JsonValue::String("zzz".into()));
            } else {
                sp.attributes
                    .insert("mixed_v".into(), JsonValue::Float((i % 30) as f64 + 0.5));
            }
            let nv = if i == 804 { f64::NAN } else { (i as f64) - 800.0 };
            sp.attributes.insert("nan_f".into(), JsonValue::Float(nv));
        }
        seg1.push(sp);
    }
    db.ingest_spans(seg1).unwrap();
    db.flush().unwrap();

    // Memtable rows to verify segment + memtable merge parity (including live in-memory `NaN`
    // that is never JSON-stringified, so CTE and vectorized paths both observe exact `NaN`).
    let mut mem = Vec::new();
    for i in 1600..1620usize {
        let m = models[i % models.len()];
        let ts = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000;
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: m.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: ts,
            end_ns: ts + 10_000_000,
            cost_usd: (i as f64) * 0.001,
            ..Span::default()
        };
        if m != "empty-attr" {
            sp.attributes
                .insert("score_f".into(), JsonValue::Float(999.5 - (i as f64)));
            sp.attributes
                .insert("score_i".into(), JsonValue::Int(-(i as i64)));
            sp.attributes
                .insert("mixed_v".into(), JsonValue::Int(-10));
            let mem_nv = if i == 1604 { f64::NAN } else { (i as f64) - 1600.0 };
            sp.attributes
                .insert("mem_nan_f".into(), JsonValue::Float(mem_nv));
        }
        mem.push(sp);
    }
    db.ingest_spans(mem).unwrap();

    // Note: generic CTE queries over flushed segments read JSON-decoded attributes (RFC 8259
    // encodes non-finite floats as `null`), whereas `nan_f` in flushed `SA02` preserves IEEE-754
    // `NaN` (verified below directly against the canonical row-by-row vectorized legacy path!).
    let queries = [
        (
            "ungrouped_strict_numeric_attrs",
            "SELECT COUNT(*), SUM(cost_usd), MIN(attributes.score_f), MAX(attributes.score_f), \
             SUM(attributes.score_f), AVG(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i), \
             MIN(attributes.mem_nan_f), MAX(attributes.mem_nan_f) FROM spans",
            "WITH s AS (SELECT cost_usd, attributes.score_f AS score_f, \
             attributes.score_i AS score_i, attributes.mem_nan_f AS mem_nan_f FROM spans) \
             SELECT COUNT(*), SUM(cost_usd), MIN(score_f), MAX(score_f), \
             SUM(score_f), AVG(score_f), \
             MIN(score_i), MAX(score_i), \
             MIN(mem_nan_f), MAX(mem_nan_f) FROM s",
        ),
        (
            "ungrouped_mixed_type_attrs",
            "SELECT COUNT(*), MIN(attributes.mixed_v), MAX(attributes.mixed_v) FROM spans",
            "WITH s AS (SELECT attributes.mixed_v AS mixed_v FROM spans) \
             SELECT COUNT(*), MIN(mixed_v), MAX(mixed_v) FROM s",
        ),
        (
            "ungrouped_filtered",
            "SELECT COUNT(*), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i) \
             FROM spans WHERE status = 'ERROR'",
            "WITH s AS (SELECT attributes.score_f AS score_f, attributes.score_i AS score_i \
             FROM spans WHERE status = 'ERROR') \
             SELECT COUNT(*), MIN(score_f), MAX(score_f), \
             MIN(score_i), MAX(score_i) FROM s",
        ),
        (
            "grouped_model_strict_numeric_soa",
            "SELECT model, COUNT(*), SUM(cost_usd), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i), \
             MIN(attributes.mem_nan_f), MAX(attributes.mem_nan_f) \
             FROM spans GROUP BY model ORDER BY model",
            "WITH s AS (SELECT model, cost_usd, attributes.score_f AS score_f, \
             attributes.score_i AS score_i, attributes.mem_nan_f AS mem_nan_f FROM spans) \
             SELECT model, COUNT(*), SUM(cost_usd), MIN(score_f), MAX(score_f), \
             MIN(score_i), MAX(score_i), \
             MIN(mem_nan_f), MAX(mem_nan_f) \
             FROM s GROUP BY model ORDER BY model",
        ),
        (
            "grouped_model_filtered_strict_numeric",
            "SELECT model, COUNT(*), MIN(attributes.score_f), MAX(attributes.score_f), \
             MIN(attributes.score_i), MAX(attributes.score_i) \
             FROM spans WHERE status = 'OK' GROUP BY model ORDER BY model",
            "WITH s AS (SELECT model, attributes.score_f AS score_f, \
             attributes.score_i AS score_i FROM spans WHERE status = 'OK') \
             SELECT model, COUNT(*), MIN(score_f), MAX(score_f), \
             MIN(score_i), MAX(score_i) \
             FROM s GROUP BY model ORDER BY model",
        ),
        (
            "grouped_model_mixed_type",
            "SELECT model, MIN(attributes.mixed_v), MAX(attributes.mixed_v) \
             FROM spans GROUP BY model ORDER BY model",
            "WITH s AS (SELECT model, attributes.mixed_v AS mixed_v FROM spans) \
             SELECT model, MIN(mixed_v), MAX(mixed_v) \
             FROM s GROUP BY model ORDER BY model",
        ),
    ];

    for (label, fast_sql, generic_sql) in queries {
        let before = vectorized_perf_path_hits();
        let fast_res = db.query(fast_sql).unwrap();
        let after = vectorized_perf_path_hits();
        let gen_res = db.query(generic_sql).unwrap();
        assert!(
            fast_res.segments_scanned >= 2,
            "{label}: expected vectorized span scan across flushed segments, got {}",
            fast_res.segments_scanned
        );
        if label.starts_with("ungrouped_") && !label.contains("mixed") {
            assert!(
                after.span_attr_simd_hits > before.span_attr_simd_hits,
                "{label}: expected ungrouped shredded attribute SIMD path to engage"
            );
        } else if label.starts_with("grouped_model_") && !label.contains("mixed") {
            assert!(
                after.span_attr_soa_hits > before.span_attr_soa_hits,
                "{label}: expected grouped strictly numeric shredded attribute SoA path to engage"
            );
        }
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
    }

    // Flushed `SA02` IEEE-754 `NaN` parity (both ungrouped SIMD and grouped Dict SoA) AND
    // replicated-apply legacy gate: fast path MUST match canonical row-by-row vectorized legacy
    // path bit-for-bit on `nan_f`, and replicated-apply mode MUST stand down SIMD/SoA!
    let sa02_nan_queries = [
        (
            "ungrouped_sa02_nan_simd_vs_legacy",
            "SELECT COUNT(*), MIN(attributes.nan_f), MAX(attributes.nan_f), \
             MIN(attributes.score_f), MAX(attributes.score_f) FROM spans",
            true,
        ),
        (
            "grouped_sa02_nan_soa_vs_legacy",
            "SELECT model, COUNT(*), MIN(attributes.nan_f), MAX(attributes.nan_f), \
             MIN(attributes.score_f), MAX(attributes.score_f) \
             FROM spans GROUP BY model ORDER BY model",
            false,
        ),
    ];
    for (label, sql, expect_simd) in sa02_nan_queries {
        let b_fast = vectorized_perf_path_hits();
        let fast_res = db.query(sql).unwrap();
        let a_fast = vectorized_perf_path_hits();
        if expect_simd {
            assert!(a_fast.span_attr_simd_hits > b_fast.span_attr_simd_hits, "{label}");
        } else {
            assert!(a_fast.span_attr_soa_hits > b_fast.span_attr_soa_hits, "{label}");
        }

        let b_leg = vectorized_perf_path_hits();
        let legacy_res = with_replicated_apply_legacy_for_test(true, || db.query(sql).unwrap());
        let a_leg = vectorized_perf_path_hits();
        assert_eq!(
            a_leg.span_attr_simd_hits, b_leg.span_attr_simd_hits,
            "{label}: shredded attribute SIMD path must not engage in replicated-apply mode"
        );
        assert_eq!(
            a_leg.span_attr_soa_hits, b_leg.span_attr_soa_hits,
            "{label}: shredded attribute SoA path must not engage in replicated-apply mode"
        );
        assert_rows_parity(&fast_res.rows, &legacy_res.rows, 1e-9, label);
    }

    // Replicated-apply legacy gate parity against generic CTE for finite/memtable queries.
    for (label, fast_sql, generic_sql) in [queries[0], queries[3]] {
        let before = vectorized_perf_path_hits();
        let legacy_res =
            with_replicated_apply_legacy_for_test(true, || db.query(fast_sql).unwrap());
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.span_attr_simd_hits, before.span_attr_simd_hits,
            "{label}: shredded attribute SIMD path must not engage in replicated-apply mode"
        );
        assert_eq!(
            after.span_attr_soa_hits, before.span_attr_soa_hits,
            "{label}: shredded attribute SoA path must not engage in replicated-apply mode"
        );
        let gen_res = db.query(generic_sql).unwrap();
        assert_rows_parity(
            &legacy_res.rows,
            &gen_res.rows,
            1e-9,
            &format!("{label}_replicated_apply_fallback"),
        );
    }
}

#[test]
fn test_custom_table_vectorized_median_stddev_corr_parity() {
    let g = make_temp_dir("ct_stats");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE h2o_x (\
            id2 String, id4 Int64, id5 Int64, v1 Nullable(Int64), v2 Nullable(Int64), v3 Nullable(Float64), flag Nullable(Bool)\
         ) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();

    // Flush 4 distinct `.ctseg` segments + leave live memtable rows to exercise multi-segment
    // columnar scanning, 128-row L1-chunked flat-array GROUP BY, and cross-segment parallel merge!
    for seg in 0..5usize {
        let mut vals = Vec::new();
        for i in 0..250usize {
            let row_id = seg * 250 + i;
            let id2 = format!("id{:03}", (row_id % 7) + 1);
            let id4 = ((row_id / 3) % 5) as i64 + 1;
            let id5 = ((row_id / 5) % 4) as i64 + 1;
            let v1 = ((row_id * 17 + 3) % 11) as i64 - 5;
            let v2 = ((row_id * 29 + 7) % 19) as i64 - 9;
            let v3 = ((row_id * 37 % 1000) as f64) * 0.125 - 25.0;
            let flag = if row_id % 2 == 0 { "true" } else { "false" };
            if row_id % 13 == 0 {
                vals.push(format!("('{id2}', {id4}, {id5}, NULL, {v2}, NULL, {flag})"));
            } else {
                vals.push(format!("('{id2}', {id4}, {id5}, {v1}, {v2}, {v3}, {flag})"));
            }
        }
        // Edge-case groups:
        // - id4=90, id5=90: 1 single row (STDDEV_SAMP/VAR_SAMP/CORR => NULL, MEDIAN => value, STDDEV_POP => 0)
        // - id4=91, id5=91: constant values (CORR => NULL because sxx == 0, STDDEV_SAMP => 0)
        // - id4=92, id5=92: all NULL values (MEDIAN/STDDEV_SAMP/CORR => NULL)
        if seg == 0 {
            vals.push("('single', 90, 90, 42, 100, 12.5, true)".into());
            vals.push("('const', 91, 91, 7, 7, 3.5, false)".into());
            vals.push("('const', 91, 91, 7, 7, 3.5, true)".into());
            vals.push("('const', 91, 91, 7, 7, 3.5, false)".into());
            vals.push("('allnull', 92, 92, NULL, NULL, NULL, NULL)".into());
        }
        let sql = format!(
            "INSERT INTO h2o_x (id2, id4, id5, v1, v2, v3, flag) VALUES {}",
            vals.join(",")
        );
        db.query(&sql).unwrap();
        if seg < 4 {
            db.custom_tables().flush_table("h2o_x").unwrap();
        }
    }

    let queries = [
        (
            "g6_median_stddev_samp_2d",
            "SELECT id4, id5, MEDIAN(v3) AS median_v3, STDDEV_SAMP(v3) AS sd_v3 \
             FROM h2o_x GROUP BY id4, id5 ORDER BY id4, id5",
            "WITH t AS (SELECT * FROM h2o_x) \
             SELECT id4, id5, MEDIAN(v3) AS median_v3, STDDEV_SAMP(v3) AS sd_v3 \
             FROM t GROUP BY id4, id5 ORDER BY id4, id5",
        ),
        (
            "g9_pow_corr_2d",
            "SELECT id2, id4, POW(CORR(v1, v2), 2) AS r2 \
             FROM h2o_x GROUP BY id2, id4 ORDER BY id2, id4",
            "WITH t AS (SELECT * FROM h2o_x) \
             SELECT id2, id4, POW(CORR(v1, v2), 2) AS r2 \
             FROM t GROUP BY id2, id4 ORDER BY id2, id4",
        ),
        (
            "ungrouped_all_stats_and_bool",
            "SELECT MEDIAN(v3), STDDEV_SAMP(v3), STDDEV_POP(v3), VAR_SAMP(v3), VAR_POP(v3), \
             CORR(v1, v2), COVAR_SAMP(v1, v2), COVAR_POP(v1, v2), CORR(v1, v1), \
             MEDIAN(flag), STDDEV_SAMP(flag), CORR(flag, v1) FROM h2o_x",
            "WITH t AS (SELECT * FROM h2o_x) \
             SELECT MEDIAN(v3), STDDEV_SAMP(v3), STDDEV_POP(v3), VAR_SAMP(v3), VAR_POP(v3), \
             CORR(v1, v2), COVAR_SAMP(v1, v2), COVAR_POP(v1, v2), CORR(v1, v1), \
             MEDIAN(flag), STDDEV_SAMP(flag), CORR(flag, v1) FROM t",
        ),
        (
            "filtered_median_corr",
            "SELECT id4, MEDIAN(v3), STDDEV_SAMP(v3), CORR(v1, v2) \
             FROM h2o_x WHERE id4 <= 5 GROUP BY id4 ORDER BY id4",
            "WITH t AS (SELECT * FROM h2o_x WHERE id4 <= 5) \
             SELECT id4, MEDIAN(v3), STDDEV_SAMP(v3), CORR(v1, v2) \
             FROM t GROUP BY id4 ORDER BY id4",
        ),
    ];

    for (label, fast_sql, gen_sql) in queries {
        let before = vectorized_perf_path_hits();
        let fast_res = db.query(fast_sql).unwrap();
        let after = vectorized_perf_path_hits();
        let gen_res = db.query(gen_sql).unwrap();
        let after_gen = vectorized_perf_path_hits();
        // Fast path (`try_custom_table_fast_agg`) scans flushed `.ctseg` segments (`>= 1`) and
        // increments `ct_fast_stats_hits`, whereas the CTE query runs on the generic row path.
        assert!(
            fast_res.segments_scanned >= 1,
            "{label}: expected try_custom_table_fast_agg to scan flushed segments, got {}",
            fast_res.segments_scanned
        );
        assert_eq!(
            after.ct_fast_stats_hits,
            before.ct_fast_stats_hits + 1,
            "{label}: expected vectorized MEDIAN/STDDEV/CORR fast-agg path to engage"
        );
        assert_eq!(
            after_gen.ct_fast_stats_hits, after.ct_fast_stats_hits,
            "{label}: expected CTE comparison query to run on generic row path"
        );
        assert_eq!(
            gen_res.segments_scanned, 0,
            "{label}: expected CTE comparison query to run on generic row path"
        );
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
    }

    // Replicated-apply legacy gate: MEDIAN/STDDEV/CORR fast-agg must fall back cleanly.
    let before = vectorized_perf_path_hits();
    let legacy_res =
        with_replicated_apply_legacy_for_test(true, || db.query(queries[0].1).unwrap());
    let after = vectorized_perf_path_hits();
    assert_eq!(
        after.ct_fast_stats_hits, before.ct_fast_stats_hits,
        "ct_fast_stats must not engage during replicated apply"
    );
    let gen_res = db.query(queries[0].2).unwrap();
    assert_rows_parity(&legacy_res.rows, &gen_res.rows, 1e-9, "g6_legacy_fallback");

    // `AS OF` time-travel on a custom table must bail cleanly out of `try_custom_table_fast_agg`
    // and return the generic Iceberg-only error for MEDIAN / STDDEV_SAMP / CORR.
    for (label, sql) in [
        (
            "ct_fast_stats_median_as_of_errors",
            "SELECT MEDIAN(v3) FROM h2o_x AS OF SNAPSHOT 1",
        ),
        (
            "ct_fast_stats_stddev_as_of_errors",
            "SELECT id4, STDDEV_SAMP(v3) FROM h2o_x AS OF VERSION 'v1' GROUP BY id4",
        ),
        (
            "ct_fast_stats_corr_as_of_errors",
            "SELECT CORR(v1, v2) FROM h2o_x AS OF SNAPSHOT 1",
        ),
    ] {
        let before = vectorized_perf_path_hits();
        let err = db.query(sql).unwrap_err();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_fast_stats_hits, before.ct_fast_stats_hits,
            "{label}: AS OF query must not hit custom-table fast-agg path"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("only supported on Apache Iceberg v2 external tables"),
            "{label}: unexpected error: {msg}"
        );
    }
}

#[test]
fn test_custom_table_vectorized_left_join_agg_parity() {
    let g = make_temp_dir("ct_left_join");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE jx (\
            id2 Int64, id5 String, grp String, v1 Float64, iv1 Int64, big_i Int64, \
            t0 Int64, t1 Int64, ovf Int64\
         ) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jmedium (id2 Int64, id5 String, v2 Float64, iv2 Int64) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jdup (id2 Int64, v2 Float64) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jempty (id2 Int64, v2 Float64) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();

    // Populate `jx` across 4 flushed `.ctseg` segments + live memtable, including unmatched keys,
    // NULL keys, >2^53 integers, nanosecond timestamps, and i64::MAX values for exact per-node
    // wrapping Int64-before-Float promotion parity.
    let big_base: i64 = 9_007_199_254_740_993; // 2^53 + 1
    let ts_base: i64 = 1_700_000_000_000_000_000;
    for seg in 0..5usize {
        let mut vals = Vec::new();
        for i in 0..120usize {
            let r = seg * 120 + i;
            let grp = format!("g{}", r % 4);
            let v1 = (r as f64) * 0.5 + 1.0;
            let iv1 = (r as i64) * 3;
            let big_i = if r < 4 { big_base + (r as i64) } else { r as i64 };
            let t0 = ts_base + (r as i64) * 10_000;
            let t1 = t0 + 1_234 + (r as i64 % 7);
            let ovf = if r % 11 == 0 { i64::MAX } else { (r % 5) as i64 + 1 };
            if r % 19 == 0 {
                vals.push(format!(
                    "(NULL, NULL, '{grp}', {v1}, {iv1}, {big_i}, {t0}, {t1}, {ovf})"
                ));
            } else {
                // Keys 1..=60 where jmedium only has 1..=40 -> 1/3 unmatched!
                let k = (r % 60) as i64 + 1;
                vals.push(format!(
                    "({k}, 'k{k}', '{grp}', {v1}, {iv1}, {big_i}, {t0}, {t1}, {ovf})"
                ));
            }
        }
        db.query(&format!(
            "INSERT INTO jx (id2, id5, grp, v1, iv1, big_i, t0, t1, ovf) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
        if seg < 4 {
            db.custom_tables().flush_table("jx").unwrap();
        }
    }

    // `jmedium`: unique keys 1..=40 flushed across 2 segments + a NULL key row.
    {
        let mut vals1 = Vec::new();
        for k in 1..=20i64 {
            vals1.push(format!("({k}, 'k{k}', {:.3}, {})", (k as f64) * 2.5, k * 10));
        }
        db.query(&format!(
            "INSERT INTO jmedium (id2, id5, v2, iv2) VALUES {}",
            vals1.join(",")
        ))
        .unwrap();
        db.custom_tables().flush_table("jmedium").unwrap();

        let mut vals2 = Vec::new();
        for k in 21..=40i64 {
            vals2.push(format!("({k}, 'k{k}', {:.3}, {})", (k as f64) * 2.5, k * 10));
        }
        vals2.push("(NULL, NULL, 9999.0, 9999)".into());
        db.query(&format!(
            "INSERT INTO jmedium (id2, id5, v2, iv2) VALUES {}",
            vals2.join(",")
        ))
        .unwrap();
        db.custom_tables().flush_table("jmedium").unwrap();
    }

    // `jdup`: duplicate keys (each key in 1..=20 appears 2 or 3 times) + NULL key.
    {
        let mut vals = Vec::new();
        for k in 1..=20i64 {
            let reps = if k % 2 == 0 { 3 } else { 2 };
            for j in 0..reps {
                vals.push(format!("({k}, {:.3})", (k as f64) + (j as f64) * 0.1));
            }
        }
        vals.push("(NULL, 500.0)".into());
        db.query(&format!("INSERT INTO jdup (id2, v2) VALUES {}", vals.join(",")))
            .unwrap();
        db.custom_tables().flush_table("jdup").unwrap();
    }

    // Vectorized fast-path cases (`segments_scanned == 2`).
    let fast_queries = [
        (
            "j3_ungrouped_int_left_join",
            "SELECT COUNT(*) AS cnt, COUNT(r.v2) AS matched_cnt, \
             SUM(x.v1) AS sum_v1, SUM(r.v2) AS sum_v2, \
             SUM(x.iv1) AS sum_iv1, SUM(r.iv2) AS sum_iv2, \
             SUM(x.big_i) AS sum_big_i, \
             MIN(r.v2) AS min_v2, MAX(r.v2) AS max_v2 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT COUNT(*) AS cnt, COUNT(r.v2) AS matched_cnt, \
             SUM(x.v1) AS sum_v1, SUM(r.v2) AS sum_v2, \
             SUM(x.iv1) AS sum_iv1, SUM(r.iv2) AS sum_iv2, \
             SUM(x.big_i) AS sum_big_i, \
             MIN(r.v2) AS min_v2, MAX(r.v2) AS max_v2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_str_key_grouped",
            "SELECT x.grp, COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, \
             SUM(x.v1) AS sv1, AVG(r.v2) AS av2 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id5 = r.id5 \
             GROUP BY x.grp ORDER BY x.grp",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.grp, COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, \
             SUM(x.v1) AS sv1, AVG(r.v2) AS av2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id5 = r.id5 \
             GROUP BY x.grp ORDER BY x.grp",
        ),
        (
            "left_join_duplicate_right_keys",
            "SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM jx AS x LEFT JOIN jdup AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jdup) \
             SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_empty_right_table",
            "SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM jx AS x LEFT JOIN jempty AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jempty) \
             SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_anti_where_right_is_null",
            "SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             WHERE r.v2 IS NULL",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             WHERE r.v2 IS NULL",
        ),
        (
            "left_join_on_right_filter_keeps_unmatched_left",
            "SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 AND r.v2 > 50.0",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT COUNT(*) AS cnt, COUNT(r.v2) AS rcnt, SUM(x.v1) AS sv1, SUM(r.v2) AS sv2 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 AND r.v2 > 50.0",
        ),
        (
            "left_join_mixed_int_float_exact_subtrees",
            "SELECT SUM((x.big_i + 1) / 1) AS s_big, \
                    SUM((x.t1 - x.t0) / 1000.0) AS s_ts_us, \
                    SUM(x.v1 + x.ovf * x.ovf) AS s_ovf \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT SUM((x.big_i + 1) / 1) AS s_big, \
                    SUM((x.t1 - x.t0) / 1000.0) AS s_ts_us, \
                    SUM(x.v1 + x.ovf * x.ovf) AS s_ovf \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_same_named_cols_order_by_right_qualified",
            "SELECT x.id5, r.id5, COUNT(*) AS cnt \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.id5, r.id5 ORDER BY r.id5 DESC, x.id5 ASC",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.id5, r.id5, COUNT(*) AS cnt \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.id5, r.id5 ORDER BY r.id5 DESC, x.id5 ASC",
        ),
        (
            "left_join_unordered_group_by_deterministic_key_order",
            "SELECT x.grp, COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.grp",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.grp, COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.grp",
        ),
        (
            "left_join_tied_order_by_agg_limit_deterministic_key_order",
            "SELECT x.grp, COUNT(x.v1) AS cnt, SUM(x.v1) AS sv1 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.grp ORDER BY cnt DESC LIMIT 2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.grp, COUNT(x.v1) AS cnt, SUM(x.v1) AS sv1 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.grp ORDER BY cnt DESC LIMIT 2",
        ),
        (
            "left_join_tied_order_by_many_groups_select_nth_unstable_parity",
            "SELECT x.id2, COUNT(x.v1) AS cnt, SUM(x.v1) AS sv1 \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.id2 ORDER BY cnt DESC LIMIT 3",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.id2, COUNT(x.v1) AS cnt, SUM(x.v1) AS sv1 \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.id2 ORDER BY cnt DESC LIMIT 3",
        ),
    ];

    for (label, fast_sql, gen_sql) in fast_queries {
        let before = vectorized_perf_path_hits();
        let fast_res = db.query(fast_sql).unwrap();
        let after = vectorized_perf_path_hits();
        let gen_res = db.query(gen_sql).unwrap();
        let after_gen = vectorized_perf_path_hits();
        assert_eq!(
            fast_res.segments_scanned, 2,
            "{label}: expected try_execute_vectorized_ctseg_left_join_agg to engage"
        );
        assert_eq!(
            after.ct_left_join_agg_hits,
            before.ct_left_join_agg_hits + 1,
            "{label}: expected try_execute_vectorized_ctseg_left_join_agg counter to increment"
        );
        assert_eq!(
            after_gen.ct_left_join_agg_hits, after.ct_left_join_agg_hits,
            "{label}: expected CTE control query to run on generic row path"
        );
        // Use exact bit/ULP tolerance for `s_big` / `s_ts_us` / `s_ovf` mixed Int/Float parity.
        let tol = if label == "left_join_mixed_int_float_exact_subtrees" {
            1e-12
        } else {
            1e-9
        };
        assert_rows_parity(&fast_res.rows, &gen_res.rows, tol, label);
    }

    // Pure integer expressions inside `SUM(...)` and unprojected qualified `ORDER BY r.id5` must
    // bail cleanly out of the fast path to generic SQL with exact type/order parity.
    let fallback_queries = [
        (
            "left_join_sum_int_add_expr_exact_int",
            "SELECT SUM(x.iv1 + r.iv2), SUM(x.big_i + r.iv2), SUM(x.iv1 * 2) \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT SUM(x.iv1 + r.iv2), SUM(x.big_i + r.iv2), SUM(x.iv1 * 2) \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_avg_int_add_expr",
            "SELECT AVG(x.iv1 + r.iv2) FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT AVG(x.iv1 + r.iv2) FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2",
        ),
        (
            "left_join_order_by_unprojected_right_col_same_name",
            "SELECT x.id5, COUNT(*) AS cnt \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.id5, r.id5 ORDER BY r.id5 DESC, x.id5 ASC",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.id5, COUNT(*) AS cnt \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.id5, r.id5 ORDER BY r.id5 DESC, x.id5 ASC",
        ),
        (
            "left_join_order_by_other_side_same_agg_expr",
            "SELECT x.grp, SUM(x.id2) \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.grp ORDER BY SUM(r.id2) DESC LIMIT 2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.grp, SUM(x.id2) \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.grp ORDER BY SUM(r.id2) DESC LIMIT 2",
        ),
        (
            "left_join_order_by_positional_ordinal_with_literal_projection",
            "SELECT x.grp, SUM(x.id2), 1 AS one \
             FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
             GROUP BY x.grp ORDER BY 1 DESC LIMIT 2",
            "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
             SELECT x.grp, SUM(x.id2), 1 AS one \
             FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
             GROUP BY x.grp ORDER BY 1 DESC LIMIT 2",
        ),
    ];
    for (label, sql, gen_sql) in fallback_queries {
        let before = vectorized_perf_path_hits();
        let res = db.query(sql).unwrap();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_left_join_agg_hits, before.ct_left_join_agg_hits,
            "{label}: expected fallback to generic path"
        );
        let gen_res = db.query(gen_sql).unwrap();
        assert_rows_parity(&res.rows, &gen_res.rows, 1e-9, label);
        if label.contains("sum_int") {
            for (ci, val) in res.rows[0].iter().enumerate().take(3) {
                assert!(
                    matches!(val, JsonValue::Int(_)),
                    "{label} col {ci}: expected exact JsonValue::Int, got {val:?}",
                );
            }
        }
    }

    // `AS OF` time-travel on either side of a custom-table LEFT JOIN must bail cleanly out of
    // `try_execute_vectorized_ctseg_left_join_agg` to the generic path:
    // - Left-side `AS OF` returns the generic Iceberg-only error.
    // - Right-side `AS OF` bails cleanly (`ct_left_join_agg_hits` unchanged) and matches generic.
    {
        let left_as_of = "SELECT x.grp, COUNT(*) AS cnt \
            FROM jx AS OF VERSION 'v1' AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
            GROUP BY x.grp";
        let before = vectorized_perf_path_hits();
        let err = db.query(left_as_of).unwrap_err();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_left_join_agg_hits, before.ct_left_join_agg_hits,
            "left_join_left_as_of_time_travel_errors: AS OF query must not hit LEFT JOIN fast path"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("only supported on Apache Iceberg v2 external tables"),
            "left_join_left_as_of_time_travel_errors: unexpected error: {msg}"
        );
    }
    {
        let right_as_of = "SELECT x.grp, COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
            FROM jx AS x LEFT JOIN jmedium AS OF SNAPSHOT 1 AS r ON x.id2 = r.id2 \
            GROUP BY x.grp ORDER BY x.grp";
        let right_as_of_gen = "WITH lx AS (SELECT * FROM jx) \
            SELECT x.grp, COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
            FROM lx AS x LEFT JOIN jmedium AS OF SNAPSHOT 1 AS r ON x.id2 = r.id2 \
            GROUP BY x.grp ORDER BY x.grp";
        let before = vectorized_perf_path_hits();
        let res = db.query(right_as_of);
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_left_join_agg_hits, before.ct_left_join_agg_hits,
            "left_join_right_as_of_time_travel: AS OF query must not hit LEFT JOIN fast path"
        );
        let gen_res = db.query(right_as_of_gen);
        match (res, gen_res) {
            (Ok(r), Ok(g)) => {
                assert_rows_parity(&r.rows, &g.rows, 1e-9, "left_join_right_as_of_parity");
            }
            (Err(e1), Err(e2)) => {
                assert_eq!(
                    e1.to_string(),
                    e2.to_string(),
                    "left_join_right_as_of_error_parity"
                );
            }
            (r, g) => panic!("left_join_right_as_of mismatch: fast={r:?} generic={g:?}"),
        }
    }

    // Wide UInt64 `SUM` (> i64::MAX, <= u64::MAX), numeric wide-sum `ORDER BY`, and exact
    // `AVG(2^53+1, 2^53+2)` rounding MUST preserve full integer precision on the LEFT JOIN fast
    // path (matching generic SQL bit-for-bit).
    db.query("CREATE TABLE jw_l (g String) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("CREATE TABLE jw_r (g String, u UInt64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    let mid_lo = 4_749_999_999_999_999_999u64;
    let mid_hi = 4_750_000_000_000_000_001u64;
    let big_lo = 5_000_000_000_000_000_002u64;
    let big_hi = 5_000_000_000_000_000_004u64;
    let two53 = 1u64 << 53;
    db.query("INSERT INTO jw_l (g) VALUES ('mid'), ('huge'), ('rnd'), ('none')")
        .unwrap();
    db.query(&format!(
        "INSERT INTO jw_r (g, u) VALUES \
         ('mid', {mid_lo}), ('mid', {mid_hi}), \
         ('huge', {big_lo}), ('huge', {big_hi}), \
         ('rnd', {}), ('rnd', {})",
        two53 + 1,
        two53 + 2
    ))
    .unwrap();
    db.custom_tables().flush_table("jw_l").unwrap();
    db.custom_tables().flush_table("jw_r").unwrap();

    for (label, fast_sql, gen_sql) in [
        (
            "left_join_wide_uint64_sum_order_by_and_exact_avg",
            "SELECT l.g, SUM(r.u) AS s, AVG(r.u) AS a \
             FROM jw_l AS l LEFT JOIN jw_r AS r ON l.g = r.g \
             GROUP BY l.g ORDER BY s DESC",
            "WITH ll AS (SELECT * FROM jw_l), lr AS (SELECT * FROM jw_r) \
             SELECT l.g, SUM(r.u) AS s, AVG(r.u) AS a \
             FROM ll AS l LEFT JOIN lr AS r ON l.g = r.g \
             GROUP BY l.g ORDER BY s DESC",
        ),
        (
            "left_join_wide_uint64_sum_subquery_coalesce_order_by",
            "SELECT * FROM (SELECT l.g, SUM(r.u) AS s FROM jw_l AS l LEFT JOIN jw_r AS r ON l.g = r.g GROUP BY l.g) sub \
             ORDER BY COALESCE(s, 5) DESC LIMIT 1",
            "WITH ll AS (SELECT * FROM jw_l), lr AS (SELECT * FROM jw_r) \
             SELECT * FROM (SELECT l.g, SUM(r.u) AS s FROM ll AS l LEFT JOIN lr AS r ON l.g = r.g GROUP BY l.g) sub \
             ORDER BY COALESCE(s, 5) DESC LIMIT 1",
        ),
    ] {
        let before = vectorized_perf_path_hits();
        let fast_res = db.query(fast_sql).unwrap();
        let after = vectorized_perf_path_hits();
        let gen_res = db.query(gen_sql).unwrap();
        let after_gen = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_left_join_agg_hits,
            before.ct_left_join_agg_hits + 1,
            "{label}: expected LEFT JOIN fast path to engage on wide UInt64 sum"
        );
        assert_eq!(
            after_gen.ct_left_join_agg_hits, after.ct_left_join_agg_hits,
            "{label}: expected CTE control to stay on generic path"
        );
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 0.0, label);
        assert_eq!(
            fast_res.rows[0][0],
            JsonValue::String("huge".into()),
            "{label}: wide UInt64 sum must sort numerically above 'mid'"
        );
        assert_eq!(
            fast_res.rows[0][1],
            JsonValue::String("10000000000000000006".into()),
            "{label}: wide UInt64 sum must stay exact decimal String"
        );
    }

    // Grouped LEFT JOIN under an explicit low spill threshold must stand down from the in-memory
    // fast path once the group working set crosses the spill threshold so external spill runs.
    {
        let spill_dir = g.0.join("lj_spill_work");
        std::fs::create_dir_all(&spill_dir).unwrap();
        let qctx = QueryExecutionContext::new(None, 16 * 1024 * 1024, None)
            .with_spill(spill_dir, 4096);
        let sql = "SELECT x.id2, COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
                   FROM jx AS x LEFT JOIN jmedium AS r ON x.id2 = r.id2 \
                   GROUP BY x.id2 ORDER BY x.id2 ASC";
        let before = vectorized_perf_path_hits();
        let sp_res =
            execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "", &qctx).unwrap();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_left_join_agg_hits, before.ct_left_join_agg_hits,
            "left_join_low_spill_threshold: grouped LEFT JOIN must bail to spilled aggregation"
        );
        assert!(
            qctx.exec_stats.agg_spill_flushes() >= 1,
            "left_join_low_spill_threshold: expected external GROUP BY spill flushes >= 1, got {}",
            qctx.exec_stats.agg_spill_flushes()
        );
        let gen_res = db
            .query(
                "WITH lx AS (SELECT * FROM jx), lr AS (SELECT * FROM jmedium) \
                 SELECT x.id2, COUNT(*) AS cnt, SUM(x.v1) AS sv1 \
                 FROM lx AS x LEFT JOIN lr AS r ON x.id2 = r.id2 \
                 GROUP BY x.id2 ORDER BY x.id2 ASC",
            )
            .unwrap();
        assert_rows_parity(&sp_res.rows, &gen_res.rows, 1e-9, "left_join_low_spill_parity");
    }
}

#[test]
fn test_custom_table_vectorized_row_number_topk_parity() {
    let g = make_temp_dir("ct_rn_topk");
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE h2o_rn (id1 String, id4 Int64, id6 Nullable(Int64), v1 Int64, v3 Nullable(Float64), tag String) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query("CREATE TABLE aux_ids (id6 Int64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("INSERT INTO aux_ids (id6) VALUES (1),(2),(3),(5),(8),(13)")
        .unwrap();
    db.custom_tables().flush_table("aux_ids").unwrap();

    // Flush 4 distinct `.ctseg` segments + live memtable so EVERY partition key spans multiple
    // segments/tiles (directly verifying shared-hasher shard routing across tiles!).
    for seg in 0..5usize {
        let mut vals = Vec::new();
        for i in 0..200usize {
            let r = seg * 200 + i;
            let id1 = format!("s{}", r % 4);
            let id4 = (r % 5) as i64 + 1;
            let id6_s = if r % 31 == 0 {
                "NULL".to_string()
            } else {
                format!("{}", (r % 40) + 1)
            };
            let v1 = (r % 17) as i64;
            let v3_s = if r % 19 == 0 {
                "NULL".to_string()
            } else {
                // Deliberate ties across segments with distinct `tag` payload values
                format!("{:.3}", ((r * 23) % 25) as f64 * 0.5 - 5.0)
            };
            // Deliberately reverse-sorted payload tags (`z9999` down to `z9000`) so any
            // lexicographical payload tie-break disagrees with generic stable scan-order `sort_by`!
            let tag = format!("z{:04}_seg{seg}_r{r:04}", 9999 - r);
            vals.push(format!("('{id1}', {id4}, {id6_s}, {v1}, {v3_s}, '{tag}')"));
        }
        if seg == 0 {
            vals.push("('solo', 99, 999, 1, 77.25, 'solo_row')".into());
        }
        db.query(&format!(
            "INSERT INTO h2o_rn (id1, id4, id6, v1, v3, tag) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
        if seg < 4 {
            db.custom_tables().flush_table("h2o_rn").unwrap();
        }
    }

    let fast_queries = [
        (
            "g8_tier1_desc_not_null",
            "SELECT id6, v3 AS largest2_v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY id6, largest2_v3 DESC",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 AS largest2_v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY id6, largest2_v3 DESC",
            2usize,
        ),
        (
            "tier1_desc_with_nulls",
            "SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn) t \
             WHERE rn <= 2 ORDER BY id6, rn",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 2 ORDER BY id6, rn",
            2usize,
        ),
        (
            "tier1_asc_nulls_last",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 ASC NULLS LAST) AS rn \
              FROM h2o_rn) t \
             WHERE rn = 1 ORDER BY id6",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 ASC NULLS LAST) AS rn \
              FROM base) t \
             WHERE rn = 1 ORDER BY id6",
            1usize,
        ),
        (
            "tier1_impossible_rn_le_0",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn) t \
             WHERE rn <= 0",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 0",
            0usize,
        ),
        (
            "tier2_multi_part_multi_order_payload_and_residual",
            "SELECT id1, id4, v3, v1, rn FROM \
             (SELECT id1, id4, v3, v1, ROW_NUMBER() OVER (PARTITION BY id1, id4 ORDER BY v3 DESC, v1 ASC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 3 AND v1 >= 2 ORDER BY id1, id4, rn",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id1, id4, v3, v1, rn FROM \
             (SELECT id1, id4, v3, v1, ROW_NUMBER() OVER (PARTITION BY id1, id4 ORDER BY v3 DESC, v1 ASC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 3 AND v1 >= 2 ORDER BY id1, id4, rn",
            3usize,
        ),
        (
            "tier2_exact_rn_eq_2",
            "SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn = 2 ORDER BY id6",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn = 2 ORDER BY id6",
            1usize,
        ),
        (
            "tier1_unordered_limit_scan_order",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 LIMIT 3",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 LIMIT 3",
            2usize,
        ),
        (
            "tier1_tied_order_by_v3_limit_scan_order",
            "SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY v3 DESC LIMIT 3",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY v3 DESC LIMIT 3",
            2usize,
        ),
        (
            "tier2_unordered_limit_scan_order",
            "SELECT id6, v3, tag, rn FROM \
             (SELECT id6, v3, tag, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 LIMIT 5",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, tag, rn FROM \
             (SELECT id6, v3, tag, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 LIMIT 5",
            2usize,
        ),
        (
            "tier2_tied_order_by_v3_limit_scan_order",
            "SELECT id6, v3, tag, rn FROM \
             (SELECT id6, v3, tag, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY v3 DESC LIMIT 5",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, tag, rn FROM \
             (SELECT id6, v3, tag, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY v3 DESC LIMIT 5",
            2usize,
        ),
        (
            "tier1_tied_order_by_rn_limit_scan_order",
            "SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY rn ASC LIMIT 5",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3, rn FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 ORDER BY rn ASC LIMIT 5",
            2usize,
        ),
    ];

    for (label, fast_sql, gen_sql, max_per_part) in fast_queries {
        let before = vectorized_perf_path_hits();
        let fast_res = db.query(fast_sql).unwrap();
        let after = vectorized_perf_path_hits();
        let gen_res = db.query(gen_sql).unwrap();
        let after_gen = vectorized_perf_path_hits();
        assert_eq!(
            fast_res.segments_scanned, 1,
            "{label}: expected try_execute_vectorized_ctseg_row_number_topk to engage"
        );
        assert_eq!(
            after.ct_row_number_topk_hits,
            before.ct_row_number_topk_hits + 1,
            "{label}: expected ct_row_number_topk_hits to increment"
        );
        assert_eq!(
            after_gen.ct_row_number_topk_hits, after.ct_row_number_topk_hits,
            "{label}: expected CTE control query to run on generic row path"
        );
        assert_rows_parity(&fast_res.rows, &gen_res.rows, 1e-9, label);
        // Verify no partition key was ever duplicated across tiles (> max_per_part rows).
        if max_per_part > 0 && !label.starts_with("tier2_multi") {
            let mut per_id6: HashMap<String, usize> = HashMap::new();
            for row in &fast_res.rows {
                *per_id6.entry(format!("{:?}", row[0])).or_insert(0) += 1;
            }
            for (k, cnt) in per_id6 {
                assert!(
                    cnt <= max_per_part,
                    "{label}: partition {k} emitted {cnt} > {max_per_part} rows across multi-segment tiles"
                );
            }
        }
    }

    // Tier 2 scan-order tie-breaking with tied `ORDER BY v3 DESC` keys and reverse-sorted `tag`
    // payloads: MUST match the generic CTE stable `sort_by` path identically across repeated runs!
    let tied_fast_sql = "SELECT id6, v3, tag, rn FROM \
        (SELECT id6, v3, tag, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
         FROM h2o_rn WHERE v3 IS NOT NULL) t \
        WHERE rn <= 2 ORDER BY id6, rn";
    let tied_gen_sql = "WITH base AS (SELECT * FROM h2o_rn) \
        SELECT id6, v3, tag, rn FROM \
        (SELECT id6, v3, tag, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
         FROM base WHERE v3 IS NOT NULL) t \
        WHERE rn <= 2 ORDER BY id6, rn";
    let before_tied_gen = vectorized_perf_path_hits();
    let tied_gen = db.query(tied_gen_sql).unwrap();
    let after_tied_gen = vectorized_perf_path_hits();
    assert_eq!(
        after_tied_gen.ct_row_number_topk_hits, before_tied_gen.ct_row_number_topk_hits,
        "tier2_tied_scan_order CTE control query must run on generic row path"
    );
    for run in 0..5 {
        let before = vectorized_perf_path_hits();
        let cur = db.query(tied_fast_sql).unwrap();
        let after = vectorized_perf_path_hits();
        assert_eq!(cur.segments_scanned, 1);
        assert_eq!(after.ct_row_number_topk_hits, before.ct_row_number_topk_hits + 1);
        assert_rows_parity(
            &cur.rows,
            &tied_gen.rows,
            1e-9,
            &format!("tier2_tied_scan_order_parity_run_{run}"),
        );
    }

    // Outer `WHERE` with subqueries (`EXISTS`, `IN (SELECT ...)`) must bail cleanly to the
    // generic path and succeed with exact parity!
    let subq_queries = [
        (
            "topk_outer_where_exists_subquery",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 AND EXISTS (SELECT 1 FROM aux_ids) \
             ORDER BY id6, v3 DESC",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 AND EXISTS (SELECT 1 FROM aux_ids) \
             ORDER BY id6, v3 DESC",
        ),
        (
            "topk_outer_where_in_subquery",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM h2o_rn WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 AND id6 IN (SELECT id6 FROM aux_ids) \
             ORDER BY id6, v3 DESC",
            "WITH base AS (SELECT * FROM h2o_rn) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base WHERE v3 IS NOT NULL) t \
             WHERE rn <= 2 AND id6 IN (SELECT id6 FROM aux_ids) \
             ORDER BY id6, v3 DESC",
        ),
    ];
    for (label, sql, gen_sql) in subq_queries {
        let before = vectorized_perf_path_hits();
        let res = db.query(sql).unwrap();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_row_number_topk_hits, before.ct_row_number_topk_hits,
            "{label}: subquery residual must bail to generic path"
        );
        let gen_res = db.query(gen_sql).unwrap();
        assert_rows_parity(&res.rows, &gen_res.rows, 1e-9, label);
    }

    // Outer `WHERE` with session/server metadata functions (`currentUser()`, `currentDatabase()`,
    // `version()`) under non-default database & actor context must bail cleanly to generic SQL
    // so session `EvalContext` values are honored!
    db.query("CREATE DATABASE IF NOT EXISTS analytics_db")
        .unwrap();
    db.query(
        "CREATE TABLE analytics_db.rn_ctx (id6 Int64, v3 Float64) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query("INSERT INTO analytics_db.rn_ctx (id6, v3) VALUES (1, 10.0), (1, 20.0), (1, 5.0), (2, 8.0)")
        .unwrap();
    db.custom_tables().flush_all().unwrap();
    db.create_role(RoleDef {
        role_name: "rn_analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from([
            "h2o_rn".to_string(),
            "rn_ctx".to_string(),
            "analytics_db.rn_ctx".to_string(),
        ]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let principal = AuthenticatedPrincipal {
        actor: "alice@example.com".into(),
        resolved_role: Some("rn_analyst".into()),
        is_admin: false,
        is_superuser: false,
        can_write: false,
        tenant_scopes: vec!["acme".into()],
        unscoped_single_tenant: false,
        auth_method: "api_key",
        forwarding_credential: None,
    };
    let meta_queries = [
        (
            "topk_residual_currentUser",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM rn_ctx) t \
             WHERE rn <= 2 AND currentUser() = 'alice@example.com' \
             ORDER BY id6, v3 DESC",
            "WITH base AS (SELECT * FROM rn_ctx) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 2 AND currentUser() = 'alice@example.com' \
             ORDER BY id6, v3 DESC",
        ),
        (
            "topk_residual_currentDatabase",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM rn_ctx) t \
             WHERE rn <= 2 AND currentDatabase() = 'analytics_db' \
             ORDER BY id6, v3 DESC",
            "WITH base AS (SELECT * FROM rn_ctx) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 2 AND currentDatabase() = 'analytics_db' \
             ORDER BY id6, v3 DESC",
        ),
        (
            "topk_residual_version",
            "SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM rn_ctx) t \
             WHERE rn <= 2 AND version() = '24.8.1.1' \
             ORDER BY id6, v3 DESC",
            "WITH base AS (SELECT * FROM rn_ctx) \
             SELECT id6, v3 FROM \
             (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
              FROM base) t \
             WHERE rn <= 2 AND version() = '24.8.1.1' \
             ORDER BY id6, v3 DESC",
        ),
    ];
    for (label, sql, gen_sql) in meta_queries {
        let before = vectorized_perf_path_hits();
        let res = db
            .execute_sql_with_database_and_role(sql, Some("analytics_db"), &principal)
            .unwrap();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_row_number_topk_hits, before.ct_row_number_topk_hits,
            "{label}: session/meta residual must bail cleanly to generic path"
        );
        assert!(
            !res.rows.is_empty(),
            "{label}: expected non-empty rows honoring active session context"
        );
        let gen_res = db
            .execute_sql_with_database_and_role(gen_sql, Some("analytics_db"), &principal)
            .unwrap();
        assert_rows_parity(&res.rows, &gen_res.rows, 1e-9, label);
    }

    // Derived table with inner `ORDER BY` must bail cleanly to generic so inner ordering is
    // preserved under `LIMIT` (and `AS OF` time-travel must bail and raise the Iceberg-only error).
    {
        let inner_ob_fast = "SELECT id6, v3 FROM \
            (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
             FROM h2o_rn WHERE v3 IS NOT NULL ORDER BY v3 ASC) t \
            WHERE rn <= 2 LIMIT 3";
        let inner_ob_gen = "WITH base AS (SELECT * FROM h2o_rn) \
            SELECT id6, v3 FROM \
            (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
             FROM base WHERE v3 IS NOT NULL ORDER BY v3 ASC) t \
            WHERE rn <= 2 LIMIT 3";
        let before = vectorized_perf_path_hits();
        let res = db.query(inner_ob_fast).unwrap();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_row_number_topk_hits, before.ct_row_number_topk_hits,
            "topk_inner_order_by_must_bail"
        );
        let gen_res = db.query(inner_ob_gen).unwrap();
        assert_rows_parity(&res.rows, &gen_res.rows, 1e-9, "topk_inner_order_by_parity");
    }
    {
        let as_of_sql = "SELECT id6, v3 FROM \
            (SELECT id6, v3, ROW_NUMBER() OVER (PARTITION BY id6 ORDER BY v3 DESC) AS rn \
             FROM h2o_rn AS OF SNAPSHOT 1 WHERE v3 IS NOT NULL) t \
            WHERE rn <= 2 LIMIT 3";
        let before = vectorized_perf_path_hits();
        let err = db.query(as_of_sql).unwrap_err();
        let after = vectorized_perf_path_hits();
        assert_eq!(
            after.ct_row_number_topk_hits, before.ct_row_number_topk_hits,
            "topk_as_of_time_travel_must_bail"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("only supported on Apache Iceberg v2 external tables"),
            "topk_as_of_time_travel: unexpected error: {msg}"
        );
    }
}

fn open_no_cache_db(tag: &str) -> (TempDirGuard, TrajectDb) {
    let dir = make_temp_dir(tag);
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");
    (dir, db)
}

fn run_left_join_parity_case(
    db: &TrajectDb,
    label: &str,
    fast_sql: &str,
    cte_sql: &str,
    expect_fast: bool,
) -> Vec<Vec<JsonValue>> {
    let before = vectorized_perf_path_hits();
    let actual = db.query(fast_sql).unwrap_or_else(|e| panic!("{label}: fast_sql failed: {e}"));
    let after = vectorized_perf_path_hits();
    let expected = db.query(cte_sql).unwrap_or_else(|e| panic!("{label}: cte_sql failed: {e}"));
    if expect_fast {
        assert_eq!(
            after.ct_left_join_agg_hits,
            before.ct_left_join_agg_hits + 1,
            "{label}: expected LEFT JOIN aggregate fast path hit"
        );
    } else {
        assert_eq!(
            after.ct_left_join_agg_hits,
            before.ct_left_join_agg_hits,
            "{label}: expected LEFT JOIN aggregate fast path fallback"
        );
    }
    assert_rows_parity(&actual.rows, &expected.rows, 1e-9, label);
    actual.rows
}

fn setup_left_join_numeric_tables(db: &TrajectDb) {
    db.query("CREATE TABLE l (id Int64, v1 Float64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query(
        "CREATE TABLE r (id Int64, v2 Float64, f2 Float32, d2 Decimal(10, 2), flag Bool) \
         ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query("INSERT INTO l VALUES (1, 60.0), (2, 70.0), (3, 80.0)")
        .unwrap();
    db.query(
        "INSERT INTO r VALUES (1, 100.0, 100.0, 100.00, true), (2, 200.0, 200.0, 200.00, false)",
    )
    .unwrap();
}

#[test]
fn left_join_float_where_int() {
    let (_dir, db) = open_no_cache_db("lj_float_where_int");
    setup_left_join_numeric_tables(&db);

    let cases: &[(&str, &str, i64, f64)] = &[
        ("r_v2_gt_50", "r.v2 > 50", 2, 130.0),
        ("50_lt_r_v2", "50 < r.v2", 2, 130.0),
        ("r_v2_gt_quoted_50", "r.v2 > '50'", 2, 130.0),
        ("r_v2_gt_neg1", "r.v2 > -1", 2, 130.0),
        ("r_f2_gt_50", "r.f2 > 50", 2, 130.0),
        ("r_d2_gt_50", "r.d2 > 50", 2, 130.0),
        ("r_v2_eq_100", "r.v2 = 100", 1, 60.0),
        ("not_r_v2_gt_150", "NOT (r.v2 > 150)", 1, 60.0),
        ("r_v2_gt_150_or_null", "r.v2 > 150 OR r.id IS NULL", 2, 150.0),
        ("l_v1_gt_quoted_65", "l.v1 > '65'", 2, 150.0),
    ];

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        for &(name, pred, exp_n, exp_s) in cases {
            let fast_sql = format!(
                "SELECT COUNT(*) AS n, SUM(l.v1) AS s \
                 FROM l AS l LEFT JOIN r AS r ON l.id = r.id WHERE {pred}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
                 SELECT COUNT(*) AS n, SUM(l.v1) AS s \
                 FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                true,
            );
            assert_rows_parity(
                &rows,
                &[vec![JsonValue::Int(exp_n), JsonValue::Float(exp_s)]],
                1e-9,
                &format!("{phase}_{name}_expected"),
            );
        }
    }
}

#[test]
fn left_join_date_timestamp_literal() {
    let (_dir, db) = open_no_cache_db("lj_date_ts_lit");
    db.query(
        "CREATE TABLE l (id Int64, d Date, d32 Date32, nd Nullable(Date), ld LowCardinality(Date), val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE r (id Int64, d Date, d32 Date32, nd Nullable(Date), ld LowCardinality(Date), val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "INSERT INTO l VALUES          (1, '2026-01-05', '2026-01-05', '2026-01-05', '2026-01-05', 10),          (2, '2026-01-04', '2026-01-04', '2026-01-04', '2026-01-04', 20)",
    )
    .unwrap();
    db.query(
        "INSERT INTO r VALUES          (1, '2026-01-05', '2026-01-05', '2026-01-05', '2026-01-05', 100),          (2, '2026-01-04', '2026-01-04', '2026-01-04', '2026-01-04', 200)",
    )
    .unwrap();

    // (name, predicate, expect_fast, expected_count, expected_sum_l_val)
    let where_cases: &[(&str, &str, bool, i64, Option<i64>)] = &[
        ("where_r_d_ge_ts", "r.d >= '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_r_d_eq_ts", "r.d = '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_r_d_lt_ts", "r.d < '2026-01-05 00:00:00'", true, 1, Some(20)),
        ("where_r_d_neq_ts", "r.d != '2026-01-05 00:00:00'", true, 1, Some(20)),
        ("where_ts_le_r_d", "'2026-01-05 00:00:00' <= r.d", true, 1, Some(10)),
        ("where_r_d_ge_t_midnight", "r.d >= '2026-01-05T00:00:00'", true, 1, Some(10)),
        ("where_r_d_eq_frac_zero", "r.d = '2026-01-05 00:00:00.000'", true, 1, Some(10)),
        ("where_r_d_ge_t_frac_zero", "r.d >= '2026-01-05T00:00:00.000000'", true, 1, Some(10)),
        ("where_r_d_ge_frac_nonzero", "r.d >= '2026-01-05 00:00:00.001'", true, 0, None),
        ("where_r_d_le_end_of_day_all", "r.d <= '2026-01-05 23:59:59'", true, 2, Some(30)),
        ("where_r_d_le_end_of_day_one", "r.d <= '2026-01-04 23:59:59'", true, 1, Some(20)),
        ("where_r_d_gt_noon_one", "r.d > '2026-01-04 12:00:00'", true, 1, Some(10)),
        ("where_r_d_gt_noon_none", "r.d > '2026-01-05 12:00:00'", true, 0, None),
        ("where_r_d_gt_t_noon_frac", "r.d > '2026-01-04T12:00:00.500'", true, 1, Some(10)),
        ("where_noon_lt_r_d", "'2026-01-04 12:00:00' < r.d", true, 1, Some(10)),
        ("where_r_d32_ge_ts", "r.d32 >= '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_r_nd_ge_ts", "r.nd >= '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_r_ld_ge_ts", "r.ld >= '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_l_d_ge_ts", "l.d >= '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_l_d_eq_ts", "l.d = '2026-01-05 00:00:00'", true, 1, Some(10)),
        ("where_l_d_ge_ts_or", "l.d >= '2026-01-05 00:00:00' OR l.id = 99", true, 1, Some(10)),
        ("where_not_l_d_lt_ts", "NOT (l.d < '2026-01-05 00:00:00')", true, 1, Some(10)),
        ("where_r_d_ge_plain_date", "r.d >= '2026-01-05'", true, 1, Some(10)),
        ("where_r_d_eq_plain_date", "r.d = '2026-01-05'", true, 1, Some(10)),
        ("where_r_d32_ge_plain_date", "r.d32 >= '2026-01-05'", true, 1, Some(10)),
        ("where_l_d_ge_plain_date", "l.d >= '2026-01-05'", true, 1, Some(10)),
        // Trailing UTC 'Z' and post-2262 non-midnight bounds stay on the fast path
        ("where_r_d_ge_iso_utc_z", "r.d >= '2026-01-05T00:00:00Z'", true, 1, Some(10)),
        ("where_r_d_eq_iso_utc_frac_z", "r.d = '2026-01-05T00:00:00.000Z'", true, 1, Some(10)),
        ("where_r_d_gt_iso_utc_noon_z", "r.d > '2026-01-04T12:00:00Z'", true, 1, Some(10)),
        ("where_r_d_gt_iso_utc_noon_none_z", "r.d > '2026-01-05T12:00:00Z'", true, 0, None),
        ("where_r_d_le_9999_eod", "r.d <= '9999-12-31 23:59:59'", true, 2, Some(30)),
        ("where_r_d_le_2299_eod", "r.d <= '2299-12-31 23:59:59'", true, 2, Some(30)),
        ("where_r_d_le_9999_eod_z", "r.d <= '9999-12-31T23:59:59Z'", true, 2, Some(30)),
        // Slow-path fallbacks: numeric TZ offset, double Z / bare date Z, leading/trailing spaces, hour 24, invalid date/time, non-date
        ("where_r_d_ge_tz_offset", "r.d >= '2026-01-05 00:00:00+02:00'", false, 1, Some(10)),
        ("where_r_d_lt_double_z", "r.d < '2026-01-05T00:00:00ZZ'", false, 2, Some(30)),
        ("where_r_d_lt_bare_date_z", "r.d < '2026-01-05Z'", false, 2, Some(30)),
        ("where_r_d_ge_leading_space", "r.d >= ' 2026-01-05'", false, 1, Some(10)),
        ("where_r_d_ge_trailing_space", "r.d >= '2026-01-05 '", false, 1, Some(10)),
        ("where_r_d_ge_hour24", "r.d >= '2026-01-05 24:00:00'", false, 0, None),
        ("where_r_d_lt_invalid_cal", "r.d < '2026-02-30'", false, 2, Some(30)),
        ("where_r_d_ge_invalid_time", "r.d >= '2026-01-05 12:60:00'", false, 0, None),
        ("where_r_d_lt_non_date", "r.d < 'not-a-date'", false, 2, Some(30)),
    ];

    let on_cases: &[(&str, &str, bool, i64)] = &[
        ("on_r_d_ge_ts", "r.d >= '2026-01-05 00:00:00'", true, 1),
        ("on_r_d_eq_ts", "r.d = '2026-01-05 00:00:00'", true, 1),
        ("on_r_d_ge_ts_or", "(r.d >= '2026-01-05 00:00:00' OR r.id = 99)", true, 1),
        ("on_not_r_d_lt_ts", "NOT (r.d < '2026-01-05 00:00:00')", true, 1),
        ("on_l_d_ge_ts", "l.d >= '2026-01-05 00:00:00'", true, 1),
        ("on_l_d_eq_ts", "l.d = '2026-01-05 00:00:00'", true, 1),
        ("on_l_d32_ge_ts", "l.d32 >= '2026-01-05 00:00:00'", true, 1),
        ("on_l_d_le_end_of_day", "l.d <= '2026-01-05 23:59:59'", true, 2),
        ("on_l_d_gt_noon", "l.d > '2026-01-04 12:00:00'", true, 1),
        ("on_l_d_ge_iso_utc_z", "l.d >= '2026-01-05T00:00:00Z'", true, 1),
        ("on_l_d_le_9999_eod", "l.d <= '9999-12-31 23:59:59'", true, 2),
        ("on_l_d_ge_tz_offset", "l.d >= '2026-01-05 00:00:00+02:00'", false, 1),
        ("on_l_d_ge_plain_date", "l.d >= '2026-01-05'", true, 1),
        ("on_r_d_ge_plain_date", "r.d >= '2026-01-05'", true, 1),
    ];

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        for &(name, pred, expect_fast, exp_cnt, exp_sum) in where_cases {
            let fast_sql = format!(
                "SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM l AS l LEFT JOIN r AS r ON l.id = r.id WHERE {pred}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)                  SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                expect_fast,
            );
            let exp_sum_val = match exp_sum {
                Some(v) => JsonValue::Int(v),
                None => JsonValue::Null,
            };
            assert_eq!(
                rows,
                vec![vec![JsonValue::Int(exp_cnt), exp_sum_val]],
                "{phase}_{name}_expected"
            );
        }
        for &(name, extra_on, expect_fast, exp_cnt) in on_cases {
            let fast_sql = format!(
                "SELECT COUNT(r.id) AS n                  FROM l AS l LEFT JOIN r AS r ON l.id = r.id AND {extra_on}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)                  SELECT COUNT(r.id) AS n                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id AND {extra_on}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                expect_fast,
            );
            assert_eq!(
                rows,
                vec![vec![JsonValue::Int(exp_cnt)]],
                "{phase}_{name}_expected"
            );
        }
    }
}

#[test]
fn left_join_date_stored_numeric_days() {
    use trajectdb::storage::custom_tables::CustomRow;

    let (_dir, db) = open_no_cache_db("lj_date_num_days");
    // 2026-01-04 = 20457 days since 1970-01-01, 2026-01-05 = 20458, 2026-01-06 = 20459.
    // Table pair 1: Date/Date32 stored as pure integer day counts (as native protocol writes).
    db.query(
        "CREATE TABLE l_int (id Int64, d Date, d32 Date32, val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE r_int (id Int64, d Date, d32 Date32, val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    let make_int_rows = |mult: i64| {
        [(1i64, 20458i64), (2, 20457), (3, 20459)]
            .into_iter()
            .map(|(id, days)| {
                let mut row = CustomRow::new();
                row.insert("id".into(), JsonValue::Int(id));
                row.insert("d".into(), JsonValue::Int(days));
                row.insert("d32".into(), JsonValue::Int(days));
                row.insert("val".into(), JsonValue::Int(id * mult));
                row
            })
            .collect::<Vec<_>>()
    };
    db.custom_tables()
        .insert_rows("l_int", make_int_rows(10))
        .unwrap();
    db.custom_tables()
        .insert_rows("r_int", make_int_rows(100))
        .unwrap();

    // Table pair 2: Pure-string Date & LowCardinality(Date) with few distinct values (dictionary-encoded on flush),
    // including a non-plain timestamp cell '2026-01-05 00:00:00' so CtTypedCol::DictStr / CtJoinTileCol::DictStr
    // fallback checks are directly exercised.
    db.query(
        "CREATE TABLE l_dict (id Int64, d Date, ld LowCardinality(Date), val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE r_dict (id Int64, d Date, ld LowCardinality(Date), val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    let make_dict_rows = |mult: i64| {
        let mut rows = Vec::new();
        for (id, d_str) in [
            (1i64, "2026-01-05 00:00:00"),
            (2, "2026-01-04"),
            (3, "2026-01-06"),
            (4, "2026-01-05 00:00:00"),
            (5, "2026-01-04"),
            (6, "2026-01-06"),
        ] {
            let mut row = CustomRow::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("d".into(), JsonValue::String(d_str.into()));
            row.insert("ld".into(), JsonValue::String(d_str.into()));
            row.insert("val".into(), JsonValue::Int(id * mult));
            rows.push(row);
        }
        rows
    };
    db.custom_tables()
        .insert_rows("l_dict", make_dict_rows(10))
        .unwrap();
    db.custom_tables()
        .insert_rows("r_dict", make_dict_rows(100))
        .unwrap();

    // Table pair 3: Pure-string high-cardinality Date (many distinct plain dates + one '2026-01-05 00:00:00')
    // so flushed segments stay plain-encoded (CtTypedCol::PlainStr / CtJoinTileCol::Bytes) and directly
    // exercise the non-plain cell scan.
    db.query(
        "CREATE TABLE l_plain (id Int64, d Date, val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE r_plain (id Int64, d Date, val Int64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    let make_plain_rows = |mult: i64| {
        let mut rows = Vec::new();
        // 300 distinct plain dates in 2025 + row 301 as timestamp-formatted string '2026-01-05 00:00:00'
        for i in 0..300i64 {
            let m = (i / 28) + 1;
            let day = (i % 28) + 1;
            let ds = format!("2025-{m:02}-{day:02}");
            let mut row = CustomRow::new();
            row.insert("id".into(), JsonValue::Int(i + 1));
            row.insert("d".into(), JsonValue::String(ds));
            row.insert("val".into(), JsonValue::Int(mult));
            rows.push(row);
        }
        let mut special = CustomRow::new();
        special.insert("id".into(), JsonValue::Int(301));
        special.insert("d".into(), JsonValue::String("2026-01-05 00:00:00".into()));
        special.insert("val".into(), JsonValue::Int(mult * 10));
        rows.push(special);
        rows
    };
    db.custom_tables()
        .insert_rows("l_plain", make_plain_rows(1))
        .unwrap();
    db.custom_tables()
        .insert_rows("r_plain", make_plain_rows(10))
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            for t in ["l_int", "r_int", "l_dict", "r_dict", "l_plain", "r_plain"] {
                db.custom_tables().flush_table(t).unwrap();
            }
        }

        // 1. Pure integer day counts (r.d >= '2026-01-05' -> ids 1 and 3: count=2, sum(l.val)=40)
        for (name, pred, exp_cnt, exp_sum) in [
            ("int_r_d_ge", "r.d >= '2026-01-05'", 2i64, 40i64),
            ("int_r_d32_ge", "r.d32 >= '2026-01-05'", 2, 40),
            ("int_r_d_le_eod", "r.d <= '2026-01-05 23:59:59'", 2, 30),
            ("int_r_d_gt_noon", "r.d > '2026-01-04 12:00:00'", 2, 40),
            ("int_not_l_d_lt", "NOT (l.d < '2026-01-05')", 2, 40),
        ] {
            let fast_sql = format!(
                "SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM l_int AS l LEFT JOIN r_int AS r ON l.id = r.id WHERE {pred}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l_int), lr AS (SELECT * FROM r_int)                  SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                false,
            );
            assert_eq!(
                rows,
                vec![vec![JsonValue::Int(exp_cnt), JsonValue::Int(exp_sum)]],
                "{phase}_{name}_expected"
            );
        }

        // Left-side ON residual with integer day counts
        let on_fast = "SELECT COUNT(r.id) AS n FROM l_int AS l LEFT JOIN r_int AS r ON l.id = r.id AND l.d >= '2026-01-05'";
        let on_cte = "WITH lx AS (SELECT * FROM l_int), lr AS (SELECT * FROM r_int) SELECT COUNT(r.id) AS n FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id AND l.d >= '2026-01-05'";
        let rows = run_left_join_parity_case(&db, &format!("{phase}_int_on_l_d_ge"), on_fast, on_cte, false);
        assert_eq!(rows, vec![vec![JsonValue::Int(2)]], "{phase}_int_on_l_d_ge_expected");

        // 2. Pure-string dictionary-encoded Date / LowCardinality(Date) with '2026-01-05 00:00:00':
        //    '=' and '<=' would mis-compare under raw byte order if fast path did not fall back.
        for (name, pred, exp_cnt, exp_sum) in [
            ("dict_r_d_eq", "r.d = '2026-01-05'", 2i64, 50i64),
            ("dict_r_ld_eq", "r.ld = '2026-01-05'", 2, 50),
            ("dict_r_ld_le", "r.ld <= '2026-01-05'", 4, 120),
            ("dict_r_ld_ge", "r.ld >= '2026-01-05'", 4, 140),
            ("dict_not_l_ld_gt", "NOT (l.ld > '2026-01-05')", 4, 120),
        ] {
            let fast_sql = format!(
                "SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM l_dict AS l LEFT JOIN r_dict AS r ON l.id = r.id WHERE {pred}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l_dict), lr AS (SELECT * FROM r_dict)                  SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                false,
            );
            assert_eq!(
                rows,
                vec![vec![JsonValue::Int(exp_cnt), JsonValue::Int(exp_sum)]],
                "{phase}_{name}_expected"
            );
        }

        // 3. Pure-string high-cardinality plain Date with one '2026-01-05 00:00:00' cell:
        //    '=' would find 0 rows under raw byte order if fast path did not fall back.
        for (name, pred, exp_cnt, exp_sum) in [
            ("plain_r_d_eq", "r.d = '2026-01-05'", 1i64, 10i64),
            ("plain_r_d_ge", "r.d >= '2026-01-05'", 1, 10),
            ("plain_not_l_d_lt", "NOT (l.d < '2026-01-05')", 1, 10),
        ] {
            let fast_sql = format!(
                "SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM l_plain AS l LEFT JOIN r_plain AS r ON l.id = r.id WHERE {pred}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l_plain), lr AS (SELECT * FROM r_plain)                  SELECT COUNT(*) AS n, SUM(l.val) AS s                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                false,
            );
            assert_eq!(
                rows,
                vec![vec![JsonValue::Int(exp_cnt), JsonValue::Int(exp_sum)]],
                "{phase}_{name}_expected"
            );
        }
    }
}

#[test]
fn left_join_int64_above_2p53_float_literal() {
    let (_dir, db) = open_no_cache_db("lj_int64_float_lit");
    db.query(
        "CREATE TABLE l (id Int64, n Int64, nn Nullable(Int64), f Float64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "CREATE TABLE r (id Int64, n Int64, nn Nullable(Int64), f Float64)          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "INSERT INTO l VALUES          (1, 9007199254740993, 9007199254740993, 100.0),          (2, 9007199254740992, NULL, 'NaN'),          (3, -9007199254740993, -9007199254740993, 10.0)",
    )
    .unwrap();
    db.query(
        "INSERT INTO r VALUES          (1, 9007199254740993, 9007199254740993, 100.0),          (2, 9007199254740992, NULL, 'NaN'),          (3, -9007199254740993, -9007199254740993, 10.0)",
    )
    .unwrap();

    let where_cases: &[(&str, &str, i64)] = &[
        ("where_r_n_gt_2p53", "r.n > 9007199254740992.0", 1),
        ("where_2p53_lt_r_n", "9007199254740992.0 < r.n", 1),
        ("where_r_n_eq_2p53", "r.n = 9007199254740992.0", 1),
        ("where_r_n_lt_neg_2p53", "r.n < -9007199254740992.0", 1),
        ("where_l_n_gt_2p53", "l.n > 9007199254740992.0", 1),
        ("where_l_n_gt_2p53_or", "l.n > 9007199254740992.0 OR l.id = 99", 1),
        ("where_not_l_n_le_2p53", "NOT (l.n <= 9007199254740992.0)", 1),
        ("where_r_n_gt_quoted_2p53", "r.n > '9007199254740992.0'", 1),
        ("where_r_nn_gt_2p53", "r.nn > 9007199254740992.0", 1),
        ("where_r_f_gt_50_nan_excluded", "r.f > 50.0", 1),
        ("where_r_f_neq_50_nan_included", "r.f != 50.0", 3),
    ];

    let on_cases: &[(&str, &str, i64)] = &[
        ("on_r_n_gt_2p53", "r.n > 9007199254740992.0", 1),
        ("on_r_n_gt_2p53_or", "(r.n > 9007199254740992.0 OR r.id = 99)", 1),
        ("on_not_r_n_le_2p53", "NOT (r.n <= 9007199254740992.0)", 1),
        ("on_l_n_gt_2p53", "l.n > 9007199254740992.0", 1),
        ("on_2p53_lt_l_n", "9007199254740992.0 < l.n", 1),
        ("on_l_n_lt_neg_2p53", "l.n < -9007199254740992.0", 1),
    ];

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        for &(name, pred, exp) in where_cases {
            let fast_sql = format!(
                "SELECT COUNT(*) AS n                  FROM l AS l LEFT JOIN r AS r ON l.id = r.id WHERE {pred}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)                  SELECT COUNT(*) AS n                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                true,
            );
            assert_eq!(rows, vec![vec![JsonValue::Int(exp)]], "{phase}_{name}_expected");
        }
        for &(name, extra_on, exp) in on_cases {
            let fast_sql = format!(
                "SELECT COUNT(r.id) AS n                  FROM l AS l LEFT JOIN r AS r ON l.id = r.id AND {extra_on}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)                  SELECT COUNT(r.id) AS n                  FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id AND {extra_on}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                true,
            );
            assert_eq!(rows, vec![vec![JsonValue::Int(exp)]], "{phase}_{name}_expected");
        }
    }
}

#[test]
fn left_join_float_on_int() {
    let (_dir, db) = open_no_cache_db("lj_float_on_int");
    setup_left_join_numeric_tables(&db);

    let cases: &[(&str, &str, i64, f64)] = &[
        ("on_l_v1_gt_50", "l.v1 > 50", 2, 210.0),
        ("on_l_v1_gt_65", "l.v1 > 65", 1, 210.0),
        ("on_r_v2_gt_quoted_150", "r.v2 > '150'", 1, 210.0),
    ];

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        for &(name, extra_on, exp_n, exp_s) in cases {
            let fast_sql = format!(
                "SELECT COUNT(r.v2) AS n, SUM(l.v1) AS s \
                 FROM l AS l LEFT JOIN r AS r ON l.id = r.id AND {extra_on}"
            );
            let cte_sql = format!(
                "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
                 SELECT COUNT(r.v2) AS n, SUM(l.v1) AS s \
                 FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id AND {extra_on}"
            );
            let rows = run_left_join_parity_case(
                &db,
                &format!("{phase}_{name}"),
                &fast_sql,
                &cte_sql,
                true,
            );
            assert_rows_parity(
                &rows,
                &[vec![JsonValue::Int(exp_n), JsonValue::Float(exp_s)]],
                1e-9,
                &format!("{phase}_{name}_expected"),
            );
        }
    }
}

#[test]
fn left_join_float_grouped() {
    let (_dir, db) = open_no_cache_db("lj_float_grouped");
    setup_left_join_numeric_tables(&db);

    let fast_sql = "SELECT l.id, COUNT(*) AS n \
                    FROM l AS l LEFT JOIN r AS r ON l.id = r.id \
                    WHERE r.v2 > 50 GROUP BY l.id ORDER BY l.id";
    let cte_sql = "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
                   SELECT l.id, COUNT(*) AS n \
                   FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id \
                   WHERE r.v2 > 50 GROUP BY l.id ORDER BY l.id";

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        let rows = run_left_join_parity_case(&db, &format!("{phase}_grouped"), fast_sql, cte_sql, true);
        assert_eq!(
            rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(1)],
                vec![JsonValue::Int(2), JsonValue::Int(1)],
            ],
            "{phase}_grouped_expected"
        );
    }
}

#[test]
fn left_join_literal_edges() {
    let (_dir, db) = open_no_cache_db("lj_literal_edges");
    db.query("CREATE TABLE l (id Int64, v1 Float64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query(
        "CREATE TABLE r (id Int64, v2 Float64, flag Bool) ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query("INSERT INTO l VALUES (1, 60.0), (2, 70.0), (3, 80.0)")
        .unwrap();
    db.query(
        "INSERT INTO r VALUES (1, 9007199254740992.0, true), (2, 'NaN', false)",
    )
    .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        // Exact float vs int64 above 2^53 (must not convert literal 2^53+1 to f64).
        let rows_2p53 = run_left_join_parity_case(
            &db,
            &format!("{phase}_float_lt_2p53_plus_1"),
            "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id \
             WHERE r.v2 < 9007199254740993",
            "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
             SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id \
             WHERE r.v2 < 9007199254740993",
            true,
        );
        assert_rows_parity(
            &rows_2p53,
            &[vec![JsonValue::Int(1), JsonValue::Float(60.0)]],
            1e-9,
            &format!("{phase}_float_lt_2p53_plus_1_expected"),
        );

        // NaN compared against integer literal: `!=` is true (matches NaN and 2^53), `>` is false for NaN.
        let rows_nan_neq = run_left_join_parity_case(
            &db,
            &format!("{phase}_nan_neq_int"),
            "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id \
             WHERE r.v2 != 50",
            "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
             SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id \
             WHERE r.v2 != 50",
            true,
        );
        assert_rows_parity(
            &rows_nan_neq,
            &[vec![JsonValue::Int(2), JsonValue::Float(130.0)]],
            1e-9,
            &format!("{phase}_nan_neq_int_expected"),
        );

        let rows_nan_gt = run_left_join_parity_case(
            &db,
            &format!("{phase}_nan_gt_int"),
            "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id \
             WHERE r.v2 > 50",
            "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
             SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id \
             WHERE r.v2 > 50",
            true,
        );
        assert_rows_parity(
            &rows_nan_gt,
            &[vec![JsonValue::Int(1), JsonValue::Float(60.0)]],
            1e-9,
            &format!("{phase}_nan_gt_int_expected"),
        );

        // Bool column compared with text literal falls back to row path.
        let rows_bool_str = run_left_join_parity_case(
            &db,
            &format!("{phase}_bool_eq_str"),
            "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id \
             WHERE r.flag = 'true'",
            "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r) \
             SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id \
             WHERE r.flag = 'true'",
            false,
        );
        assert_rows_parity(
            &rows_bool_str,
            &[vec![JsonValue::Int(1), JsonValue::Float(60.0)]],
            1e-9,
            &format!("{phase}_bool_eq_str_expected"),
        );
    }
}

#[test]
fn left_join_wide_decimal() {
    let (_dir, db) = open_no_cache_db("lj_wide_decimal");
    db.query("CREATE TABLE l (id Int64, v1 Float64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("CREATE TABLE r_int (id Int64, d Decimal(38, 2)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("CREATE TABLE r_txt (id Int64, d Decimal(38, 2)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("CREATE TABLE l_txt (id Int64, d Decimal(38, 2)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("CREATE TABLE r_v (id Int64, v2 Float64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();

    db.query("INSERT INTO l VALUES (1, 60.0)").unwrap();
    db.query("INSERT INTO r_int VALUES (1, 9007199254740993)").unwrap();
    db.query("INSERT INTO r_txt VALUES (1, '12345678901234567.25')")
        .unwrap();
    db.query("INSERT INTO l_txt VALUES (1, '12345678901234567.25')")
        .unwrap();
    db.query("INSERT INTO r_v VALUES (1, 100.0)").unwrap();

    for tbl in ["l", "r_int", "r_txt", "l_txt", "r_v"] {
        db.custom_tables().flush_table(tbl).unwrap();
    }

    // Whole Decimal > 2^53 stored as Int64 block stays on fast path and compares without f64 loss.
    let rows_int = run_left_join_parity_case(
        &db,
        "wide_decimal_int64_block",
        "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r_int AS r ON l.id = r.id \
         WHERE r.d > 9007199254740992",
        "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r_int) \
         SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id \
         WHERE r.d > 9007199254740992",
        true,
    );
    assert_rows_parity(
        &rows_int,
        &[vec![JsonValue::Int(1), JsonValue::Float(60.0)]],
        1e-9,
        "wide_decimal_int64_block_expected",
    );

    // Text-stored wide Decimal on right table falls back cleanly for both integer and float literals.
    for (lbl, pred) in [
        ("wide_decimal_right_text_gt_int", "r.d > 50"),
        ("wide_decimal_right_text_gt_float", "r.d > 50.5"),
    ] {
        let fast_sql = format!(
            "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r_txt AS r ON l.id = r.id WHERE {pred}"
        );
        let cte_sql = format!(
            "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r_txt) \
             SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id WHERE {pred}"
        );
        let rows = run_left_join_parity_case(&db, lbl, &fast_sql, &cte_sql, false);
        assert_rows_parity(
            &rows,
            &[vec![JsonValue::Int(1), JsonValue::Float(60.0)]],
            1e-9,
            &format!("{lbl}_expected"),
        );
    }

    // Text-stored wide Decimal on left table in ON clause falls back cleanly.
    let rows_left_txt = run_left_join_parity_case(
        &db,
        "wide_decimal_left_text_on_gt_int",
        "SELECT COUNT(r.v2) AS n FROM l_txt AS l LEFT JOIN r_v AS r ON l.id = r.id AND l.d > 50",
        "WITH lx AS (SELECT * FROM l_txt), lr AS (SELECT * FROM r_v) \
         SELECT COUNT(r.v2) AS n FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id AND l.d > 50",
        false,
    );
    assert_eq!(rows_left_txt, vec![vec![JsonValue::Int(1)]]);
}

#[test]
fn left_join_all_null_number() {
    let (_dir, db) = open_no_cache_db("lj_all_null_num");
    db.query("CREATE TABLE l (id Int64, v1 Float64, ni Nullable(Int64)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query(
        "CREATE TABLE r (id Int64, nf Nullable(Float64), ni Nullable(Int64))          ENGINE = MergeTree() ORDER BY tuple()",
    )
    .unwrap();
    db.query("INSERT INTO l VALUES (1, 60.0, NULL), (2, 70.0, NULL)")
        .unwrap();
    db.query("INSERT INTO r VALUES (1, NULL, NULL), (2, NULL, NULL)")
        .unwrap();

    // Memtable all-NULL Nullable(Float64) and Nullable(Int64) stay on the fast path.
    let rows_mem_f = run_left_join_parity_case(
        &db,
        "memtable_all_null_float_where_int",
        "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id          WHERE r.nf > 50",
        "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)          SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id          WHERE r.nf > 50",
        true,
    );
    assert_eq!(rows_mem_f, vec![vec![JsonValue::Int(0), JsonValue::Null]]);

    db.custom_tables().flush_table("l").unwrap();
    db.custom_tables().flush_table("r").unwrap();

    // Flushed all-NULL Nullable(Int64) is encoded as an all-NULL string block on both right
    // (`DictStr`/`PlainStr`) and left (`DictStr`/`Bytes`); the text guard keeps it on the fast path.
    let rows_flushed_ri = run_left_join_parity_case(
        &db,
        "flushed_all_null_right_int_where_int",
        "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id          WHERE r.ni > 50",
        "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)          SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id          WHERE r.ni > 50",
        true,
    );
    assert_eq!(rows_flushed_ri, vec![vec![JsonValue::Int(0), JsonValue::Null]]);

    let rows_flushed_li = run_left_join_parity_case(
        &db,
        "flushed_all_null_left_int_on_int",
        "SELECT COUNT(r.id) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r          ON l.id = r.id AND l.ni > 50",
        "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)          SELECT COUNT(r.id) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r          ON l.id = r.id AND l.ni > 50",
        true,
    );
    assert_eq!(
        rows_flushed_li,
        vec![vec![JsonValue::Int(0), JsonValue::Float(130.0)]]
    );

    // Flushed all-NULL Nullable(Float64) is declined upstream by `CtBlockView::parse_cached`
    // (IEEE float string-block coercion guard) and still returns exact 0/NULL parity.
    let rows_flushed_f = run_left_join_parity_case(
        &db,
        "flushed_all_null_float_where_int",
        "SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM l AS l LEFT JOIN r AS r ON l.id = r.id          WHERE r.nf > 50",
        "WITH lx AS (SELECT * FROM l), lr AS (SELECT * FROM r)          SELECT COUNT(*) AS n, SUM(l.v1) AS s FROM lx AS l LEFT JOIN lr AS r ON l.id = r.id          WHERE r.nf > 50",
        false,
    );
    assert_eq!(rows_flushed_f, vec![vec![JsonValue::Int(0), JsonValue::Null]]);
}
