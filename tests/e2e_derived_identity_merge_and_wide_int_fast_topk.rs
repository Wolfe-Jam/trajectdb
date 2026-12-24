//! End-to-end tests verifying fast-path preservation for:
//! 1. Dotted JSON access through an identity bare column in a derived table merges into the inner
//!    query without materializing the full inner table in RAM.
//! 2. Multi-column `ORDER BY ... LIMIT` with a `UInt64`/`Int128`/`UInt128` tie-breaker column
//!    stays on the columnar fast path when stored segment blocks fit in 64-bit integers.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_fastpath_shapes_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn e2e_derived_bare_column_dotted_path_merges_without_materializing_inner_table() {
    let dir = make_temp_dir("derived_identity_merge");
    let mut cfg = DbConfig::new(&dir);
    // Tight 2 MiB query memory limit: materializing 600 rows x ~8 KiB (~4.8 MiB) in an unmerged
    // derived table exceeds this cap, whereas merging into the base table pushes down filters
    // (reading only 10 rows / ~80 KiB) and avoids double-materializing derived results.
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE TABLE ev (id Int64, payload String) ENGINE = MergeTree ORDER BY id")
        .expect("create ev");
    db.query("CREATE TABLE ev_small (id Int64, payload String) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_small");

    let pad = "x".repeat(8 * 1024);
    for batch in 0..6usize {
        let mut vals = Vec::with_capacity(100);
        for i in 0..100usize {
            let id = (batch * 100 + i + 1) as i64;
            let status = if id % 120 == 0 || id == 5 { "error" } else { "ok" };
            vals.push(format!(
                "({id}, '{{\"status\":\"{status}\",\"pad\":\"{pad}\"}}')"
            ));
        }
        let joined = vals.join(", ");
        db.query(&format!("INSERT INTO ev VALUES {joined}"))
            .expect("insert ev batch");
        if batch < 2 {
            // 200 rows x 8 KiB (~1.6 MiB): direct/merged scan fits under 2 MiB, while unmerged
            // derived table materializes inner rows + outer row maps (~3.2 MiB) and exceeds 2 MiB.
            db.query(&format!("INSERT INTO ev_small VALUES {joined}"))
                .expect("insert ev_small batch");
        }
    }
    db.flush().expect("flush tables");

    // Shape 1a (exact bare-column dotted WHERE): merges into `ev_small` directly (`segments_scanned >= 1`)
    // instead of materializing an intermediate derived table (`segments_scanned == 0`).
    let res_exact = db
        .query("SELECT count() AS c FROM (SELECT id, payload FROM ev_small) s WHERE payload.status = 'error'")
        .expect("identity derived-table dotted access must merge and stay under 2 MiB cap");
    assert_eq!(res_exact.rows, vec![vec![JsonValue::Int(2)]]);
    assert!(
        res_exact.segments_scanned >= 1,
        "identity derived-table dotted access must merge into flushed segment (segments_scanned={})",
        res_exact.segments_scanned
    );
    let direct_exact = db
        .query("SELECT count() AS c FROM ev_small WHERE payload.status = 'error'")
        .expect("direct ev_small query");
    assert_eq!(direct_exact.rows, vec![vec![JsonValue::Int(2)]]);

    // Negative control 1a: renamed derived column `payload AS p` stays unmerged (`segments_scanned == 0`
    // on outer derived-table scan) while still returning the exact count on the 200-row table.
    let unmerged_exact = db
        .query("SELECT count() AS c FROM (SELECT id, payload AS p FROM ev_small) s WHERE p.status = 'error'")
        .expect("renamed derived column on 200-row table fits in 2 MiB");
    assert_eq!(unmerged_exact.rows, vec![vec![JsonValue::Int(2)]]);
    assert_eq!(
        unmerged_exact.segments_scanned, 0,
        "renamed derived column `payload AS p` must remain unmerged (segments_scanned={})",
        unmerged_exact.segments_scanned
    );

    // Shape 1b (600-row table with selective outer filter): merging pushes `id <= 10` down into
    // `ev` (~80 KiB scanned), whereas unmerged materializes all 600 rows (~4.8 MiB) -> exceeds 2 MiB.
    let res_pushdown = db
        .query("SELECT count() AS c FROM (SELECT id, payload FROM ev) s WHERE id <= 10 AND payload.status = 'error'")
        .expect("identity derived-table dotted access must merge and push down id <= 10");
    assert_eq!(res_pushdown.rows, vec![vec![JsonValue::Int(1)]]);
    let direct_pushdown = db
        .query("SELECT count() AS c FROM ev WHERE id <= 10 AND payload.status = 'error'")
        .expect("direct ev query");
    assert_eq!(direct_pushdown.rows, vec![vec![JsonValue::Int(1)]]);

    let unmerged_pushdown = db.query(
        "SELECT count() AS c FROM (SELECT id, payload AS p FROM ev) s WHERE id <= 10 AND p.status = 'error'",
    );
    assert!(
        unmerged_pushdown.is_err(),
        "renamed derived column should materialize all 600 rows and exceed 2 MiB cap, got {unmerged_pushdown:?}"
    );

    // Positive control: a genuinely renamed alias (`payload AS p`) still evaluates accurately on
    // a small slice where materialization fits in memory.
    let renamed = db
        .query("SELECT count() AS c FROM (SELECT id, payload AS p FROM ev WHERE id <= 80) s WHERE p.status = 'error'")
        .expect("renamed derived alias query");
    assert_eq!(renamed.rows, vec![vec![JsonValue::Int(1)]]);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_multi_col_topk_uint64_tiebreaker_stays_on_columnar_path_when_int64_fits() {
    let dir = make_temp_dir("wide_tiebreaker_fast_topk");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    // Two identical tables differing ONLY in `id` type (`Int64` baseline vs `UInt64` tie-breaker),
    // both holding 200,000 rows in a single flushed segment (so `tight_thresh` starts empty and
    // every surviving row must be scanned by the Top-K engine) with `id` fitting in signed 64 bits.
    db.query("CREATE TABLE ev_i64 (ts Int64, id Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_i64");
    db.query("CREATE TABLE ev_u64 (ts Int64, id UInt64) ENGINE = MergeTree ORDER BY id")
        .expect("create ev_u64");

    let total_rows = 200_000usize;
    let batch_size = 5_000usize;
    for b in 0..(total_rows / batch_size) {
        let mut vals = Vec::with_capacity(batch_size);
        for j in 0..batch_size {
            let row_id = (b * batch_size + j + 1) as i64;
            let ts = (row_id.wrapping_mul(2654435761)) & 0xFFFF_FFFF;
            vals.push(format!("({ts}, {row_id})"));
        }
        let values_sql = vals.join(",");
        db.query(&format!("INSERT INTO ev_i64 VALUES {values_sql}"))
            .expect("insert ev_i64");
        db.query(&format!("INSERT INTO ev_u64 VALUES {values_sql}"))
            .expect("insert ev_u64");
    }
    db.query("OPTIMIZE TABLE ev_i64 FINAL").expect("optimize ev_i64");
    db.query("OPTIMIZE TABLE ev_u64 FINAL").expect("optimize ev_u64");

    // Warm up caches on both tables once.
    let baseline_res = db
        .query("SELECT ts, id FROM ev_i64 ORDER BY ts DESC, id DESC LIMIT 50")
        .expect("warm i64");
    let wide_res = db
        .query("SELECT ts, id FROM ev_u64 ORDER BY ts DESC, id DESC LIMIT 50")
        .expect("warm u64");
    assert_eq!(
        wide_res.rows, baseline_res.rows,
        "UInt64 tie-breaker Top-K must return exact same rows as Int64 baseline"
    );

    // Measure 10 iterations of each: when UInt64 stays on the columnar fast path (instead of
    // falling back to row-map construction for all 240,000 rows), its latency matches the Int64
    // columnar fast path within a small factor instead of regressing 5x-30x.
    let t_i64_start = Instant::now();
    for _ in 0..10 {
        let r = db
            .query("SELECT ts, id FROM ev_i64 ORDER BY ts DESC, id DESC LIMIT 50")
            .expect("bench i64");
        assert_eq!(r.rows.len(), 50);
    }
    let i64_us = t_i64_start.elapsed().as_micros().max(1);

    let t_u64_start = Instant::now();
    for _ in 0..10 {
        let r = db
            .query("SELECT ts, id FROM ev_u64 ORDER BY ts DESC, id DESC LIMIT 50")
            .expect("bench u64");
        assert_eq!(r.rows.len(), 50);
    }
    let u64_us = t_u64_start.elapsed().as_micros().max(1);

    assert!(
        u64_us <= i64_us.saturating_mul(3),
        "UInt64 tie-breaker multi-col Top-K regressed off the columnar fast path: u64={}us vs i64={}us ({:.1}x slower)",
        u64_us,
        i64_us,
        u64_us as f64 / i64_us as f64
    );

    // Positive control: adding a true >i64::MAX UInt64 row in a new segment still sorts accurately.
    db.query("INSERT INTO ev_u64 VALUES (4294967295, 18446744073709551610), (4294967295, 5)")
        .expect("insert wide u64 tie");
    db.flush().expect("flush wide u64 tie");
    let wide_top = db
        .query("SELECT ts, id FROM ev_u64 ORDER BY ts DESC, id DESC LIMIT 2")
        .expect("wide top 2");
    assert_eq!(
        wide_top.rows[0][1].to_canonical_string(),
        "18446744073709551610",
        "wide UInt64 tie-breaker above i64::MAX must still sort numerically first"
    );
    assert_eq!(wide_top.rows[1][1], JsonValue::Int(5));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
