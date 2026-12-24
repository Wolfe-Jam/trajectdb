//! End-to-end tests for multi-segment ungrouped `COUNT(DISTINCT Int64)` phase-2 radix
//! deduplication deadline/cancellation responsiveness and hash-distribution resilience.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_radix_pass2_cancel_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Generate `count` distinct `i64` values whose unkeyed Fibonacci multiplicative hash
/// `((x * 0x9E3779B97F4A7C15) ^ ((x * 0x9E3779B97F4A7C15) >> 32))` has top 8 bits = 0 and low
/// `shift` bits = 0 (which collapse into one partition and one slot under an unkeyed hash).
fn generate_unkeyed_colliding_i64s(count: usize, shift: u32) -> Vec<i64> {
    const INV_FIB: u64 = 0xF1DE_83E1_9937_733D;
    let mut out = Vec::with_capacity(count);
    for k in 1..=(count as u64) {
        let h = k << shift;
        let y = h ^ (h >> 32);
        let x = y.wrapping_mul(INV_FIB) as i64;
        out.push(x);
    }
    out
}

#[test]
fn e2e_radix_pass2_colliding_keys_do_not_stall_and_deadline_is_enforced() {
    let dir = make_temp_dir("colliding_and_deadline");
    {
        let mut build_cfg = DbConfig::new(&dir);
        build_cfg.max_query_ms = Some(30_000);
        let db = TrajectDb::open(build_cfg).expect("open db for setup");

        db.query("CREATE TABLE t_dist_i64 (i Int64) ENGINE = MergeTree ORDER BY i")
            .expect("create t_dist_i64");

        // Insert 280,000 distinct keys split across 2 flushed segments (memtable empty -> triggers
        // multi-segment radix ungrouped COUNT(DISTINCT Int64) path). With unkeyed Fibonacci hashing
        // (`FlatI64Set` capacity 2^19 = 524,288, shift = 19) and no pass-2 deadline check, all
        // 280,000 keys collide into partition 0 / slot 0 (~39B probes -> multi-second overrun past
        // the 250 ms deadline).
        let keys = generate_unkeyed_colliding_i64s(280_000, 19);
        for seg_slice in keys.chunks(140_000) {
            for batch in seg_slice.chunks(5_000) {
                let vals: Vec<String> = batch.iter().map(|v| format!("({v})")).collect();
                db.query(&format!("INSERT INTO t_dist_i64 VALUES {}", vals.join(",")))
                    .expect("insert distinct batch");
            }
            db.flush().expect("flush segment");
        }
    }

    let mut cfg = DbConfig::new(&dir);
    cfg.max_query_ms = Some(250);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("reopen db with 250ms deadline");

    // 1. With a 250 ms query deadline and probe-bounded pass-2 cancellation/deadline checks,
    //    even 280,000 keys colliding under the deterministic Fibonacci hash abort promptly with
    //    `Timeout` (or finish well within budget) instead of overrunning past the deadline.
    let t0 = Instant::now();
    let res = db.query("SELECT count(DISTINCT i) AS c FROM t_dist_i64");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(5_000),
        "radix pass-2 overran deadline/expected latency: elapsed={elapsed:?}, res={res:?}"
    );
    match res {
        Ok(qr) => assert_eq!(qr.rows, vec![vec![JsonValue::Int(280_000)]]),
        Err(DbError::Timeout(_)) => {}
        Err(other) => panic!("unexpected error on colliding keys with 250ms deadline: {other:?}"),
    }

    drop(db);

    // 2. Explicit tiny deadline (`max_query_ms = 1`) over a large 2-segment dataset aborts
    //    promptly with Timeout (or finishes in <50 ms) without overrunning pass 2.
    let dir2 = make_temp_dir("tight_deadline");
    let mut build_cfg = DbConfig::new(&dir2);
    build_cfg.max_query_ms = Some(30_000);
    {
        let db2 = TrajectDb::open(build_cfg).expect("open db2");
        db2.query("CREATE TABLE t_big (i Int64) ENGINE = MergeTree ORDER BY i")
            .expect("create t_big");
        for seg in 0..2usize {
            let base = (seg as i64) * 200_000;
            for b in 0..40i64 {
                let start = base + b * 5_000;
                let vals: Vec<String> = (start..start + 5_000).map(|v| format!("({v})")).collect();
                db2.query(&format!("INSERT INTO t_big VALUES {}", vals.join(",")))
                    .expect("insert t_big batch");
            }
            db2.flush().expect("flush t_big seg");
        }
        // Positive control: generous deadline returns exact distinct count.
        let ok = db2
            .query("SELECT count(DISTINCT i) FROM t_big")
            .expect("positive control exact count");
        assert_eq!(ok.rows, vec![vec![JsonValue::Int(400_000)]]);
    }

    // Reopen with a 1 ms deadline and verify Timeout returns promptly.
    let mut tight_cfg = DbConfig::new(&dir2);
    tight_cfg.max_query_ms = Some(1);
    tight_cfg.enable_query_cache = false;
    let db2_tight = TrajectDb::open(tight_cfg).expect("reopen tight");
    let t1 = Instant::now();
    let err = db2_tight.query("SELECT count(DISTINCT i) FROM t_big");
    let elapsed_tight = t1.elapsed();
    assert!(
        matches!(err, Err(DbError::Timeout(_))) || elapsed_tight < Duration::from_millis(50),
        "expected Timeout or sub-50ms finish, got err={err:?} elapsed={elapsed_tight:?}"
    );

    drop(db2_tight);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}
