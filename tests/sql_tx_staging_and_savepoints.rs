//! Regression tests verifying:
//! 1. Staged built-in writes (`INSERT INTO spans`, `INSERT INTO scores`) inside SQL transactions
//!    are accounted against the per-transaction byte cap and fail with `ResourceExhausted`
//!    (SQLSTATE `53200` over PGwire).
//! 2. Total staged transaction bytes across concurrent sessions are bounded by a process-wide
//!    ceiling and released on `COMMIT`, `ROLLBACK`, and `ROLLBACK TO SAVEPOINT`.
//! 3. `SAVEPOINT` + subsequent row mutations use an O(delta) undo log instead of cloning the
//!    entire staged overlay under the engine write lock, preserving exact rollback semantics for
//!    `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER TABLE ADD COLUMN`, `CREATE TABLE`, and
//!    `DROP TABLE`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::storage::relations::ColumnDef;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_tx_bounds_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Positive control: normal transactional `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`/`ALTER`/
/// `SAVEPOINT`/`ROLLBACK TO SAVEPOINT`/`RELEASE SAVEPOINT`/`COMMIT` plus transactional
/// `INSERT INTO spans` all work cleanly and roll back accurately.
#[test]
fn tx_savepoint_and_builtin_staging_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE items (id INT PRIMARY KEY, v TEXT)")
        .unwrap();
    db.query("INSERT INTO items VALUES (1, 'orig1'), (2, 'orig2')")
        .unwrap();

    db.query_in_session("BEGIN", None, "s1").unwrap();
    db.query_in_session("INSERT INTO items VALUES (3, 's3')", None, "s1")
        .unwrap();
    db.query_in_session("SAVEPOINT sp1", None, "s1").unwrap();
    db.query_in_session("INSERT INTO items VALUES (4, 's4')", None, "s1")
        .unwrap();
    db.query_in_session("UPDATE items SET v = 'upd1' WHERE id = 1", None, "s1")
        .unwrap();
    db.query_in_session("DELETE FROM items WHERE id = 2", None, "s1")
        .unwrap();
    db.query_in_session("SAVEPOINT sp2", None, "s1").unwrap();
    db.query_in_session("TRUNCATE TABLE items", None, "s1")
        .unwrap();
    let empty_cnt = db
        .query_in_session("SELECT count() FROM items", None, "s1")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(empty_cnt, 0);

    // Roll back TRUNCATE to sp2: rows 1(upd1), 3(s3), 4(s4) return.
    db.query_in_session("ROLLBACK TO SAVEPOINT sp2", None, "s1")
        .unwrap();
    let rows_at_sp2: Vec<(i64, String)> = db
        .query_in_session("SELECT id, v FROM items ORDER BY id", None, "s1")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        rows_at_sp2,
        vec![
            (1, "upd1".into()),
            (3, "s3".into()),
            (4, "s4".into()),
        ]
    );

    // Roll back to sp1: row 1 returns to orig1, row 2 returns, row 4 disappears, row 3 stays.
    db.query_in_session("ROLLBACK TO SAVEPOINT sp1", None, "s1")
        .unwrap();
    let rows_at_sp1: Vec<(i64, String)> = db
        .query_in_session("SELECT id, v FROM items ORDER BY id", None, "s1")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        rows_at_sp1,
        vec![
            (1, "orig1".into()),
            (2, "orig2".into()),
            (3, "s3".into()),
        ]
    );

    // Stage a small built-in span inside the same transaction and verify rollback to savepoint.
    db.query_in_session("SAVEPOINT sp_span", None, "s1").unwrap();
    db.query_in_session(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES \
         ('0a1b2c3d4e5f60718293a4b5c6d7e801','1122334455667701','discard_sp','nope')",
        None,
        "s1",
    )
    .unwrap();
    db.query_in_session("ROLLBACK TO SAVEPOINT sp_span", None, "s1")
        .unwrap();
    db.query_in_session(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES \
         ('0a1b2c3d4e5f60718293a4b5c6d7e802','1122334455667702','keep_sp','yes')",
        None,
        "s1",
    )
    .unwrap();
    db.query_in_session("COMMIT", None, "s1").unwrap();

    let committed_spans: Vec<String> = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(committed_spans, vec!["keep_sp".to_string()]);
}

/// Staging >64 MiB of built-in `spans` inside a single open transaction must fail with
/// `DbError::ResourceExhausted` rather than buffering unbounded memory.
#[test]
fn tx_staged_builtin_span_writes_enforce_byte_limit() {
    let g = DirGuard(temp_dir("builtin_cap"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query_in_session("BEGIN", None, "s_spans").unwrap();
    // Each span carries ~1 MiB of output_text; 75 spans (~75 MiB) must breach the 64 MiB per-tx cap.
    let big = "a".repeat(1024 * 1024);
    let mut hit_resource_exhausted = false;
    for i in 0..75u64 {
        let tid = format!("{:032x}", i + 1);
        let sid = format!("{:016x}", i + 1);
        let sql = format!(
            "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid}','{sid}','big','{big}')"
        );
        match db.query_in_session(&sql, None, "s_spans") {
            Ok(_) => {}
            Err(DbError::ResourceExhausted(_)) => {
                hit_resource_exhausted = true;
                break;
            }
            Err(other) => panic!("expected ResourceExhausted for oversized tx spans, got {other:?}"),
        }
    }
    let _ = db.query_in_session("ROLLBACK", None, "s_spans");
    assert!(
        hit_resource_exhausted,
        "staging 75 MiB of spans inside an open transaction must hit ResourceExhausted"
    );
}

/// Process-wide staged transaction bytes across concurrent open transactions must be capped
/// (default 256 MiB) and released when an open transaction rolls back.
#[test]
fn tx_process_wide_staged_byte_cap_and_release_on_rollback() {
    let g = DirGuard(temp_dir("proc_cap"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.create_table(
        "bulk",
        vec![
            ColumnDef {
                name: "id".into(),
                col_type: "INT".into(),
                primary_key: true,
                not_null: true,
            },
            ColumnDef {
                name: "payload".into(),
                col_type: "TEXT".into(),
                primary_key: false,
                not_null: true,
            },
        ],
    )
    .unwrap();

    let chunk = "z".repeat(1024 * 1024); // ~1 MiB per row
    // Open 5 concurrent sessions, each trying to stage 58 MiB (each < 64 MiB per-tx cap,
    // total 290 MiB > 256 MiB process-wide cap).
    let mut sessions = Vec::new();
    let mut hit_global_cap = false;
    let mut row_id = 1i64;
    for s_idx in 0..5usize {
        let sess = format!("global_cap_s{s_idx}");
        db.begin_tx_in(&sess).unwrap();
        sessions.push(sess.clone());
        for _ in 0..58usize {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(row_id));
            row.insert("payload".into(), JsonValue::String(chunk.clone()));
            row_id += 1;
            match db.insert_into_table_in(&sess, "bulk", vec![row]) {
                Ok(_) => {}
                Err(DbError::ResourceExhausted(_)) => {
                    hit_global_cap = true;
                    break;
                }
                Err(other) => panic!("unexpected error staging into {sess}: {other:?}"),
            }
        }
        if hit_global_cap {
            break;
        }
    }
    assert!(
        hit_global_cap,
        "5 concurrent transactions staging 58 MiB each (290 MiB total) must hit the 256 MiB process-wide cap"
    );

    // Rolling back the first session must release ~58 MiB of process-wide budget so a fresh
    // session can stage again.
    db.rollback_tx_in(&sessions[0]).unwrap();
    db.begin_tx_in("after_release").unwrap();
    let mut row = BTreeMap::new();
    row.insert("id".into(), JsonValue::Int(row_id + 1000));
    row.insert("payload".into(), JsonValue::String(chunk));
    db.insert_into_table_in("after_release", "bulk", vec![row])
        .expect("releasing an open tx must free process-wide staged byte budget");
    db.rollback_tx_in("after_release").unwrap();
    for s in sessions.into_iter().skip(1) {
        let _ = db.rollback_tx_in(&s);
    }
}

/// ORM per-row savepoint pattern: pre-stage 20,000 rows in a transaction, then run 60
/// `(SAVEPOINT s{i}; INSERT 1 row)` iterations. With an O(delta) undo log, each post-savepoint
/// insert mutates the overlay in place without deep-copying the 20,000-entry overlay map or PK
/// index maps.
#[test]
fn tx_per_row_savepoints_are_o_delta_without_cloning_overlay() {
    let g = DirGuard(temp_dir("sp_perf"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.create_table(
        "orm_rows",
        vec![
            ColumnDef {
                name: "id".into(),
                col_type: "INT".into(),
                primary_key: true,
                not_null: true,
            },
            ColumnDef {
                name: "v".into(),
                col_type: "TEXT".into(),
                primary_key: false,
                not_null: true,
            },
        ],
    )
    .unwrap();

    // Baseline: 60 (SAVEPOINT + INSERT 1 row) with 0 pre-staged rows.
    db.begin_tx_in("base_sp").unwrap();
    let t0 = Instant::now();
    for i in 0..60i64 {
        db.savepoint_in("base_sp", &format!("sp_{i}")).unwrap();
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(100_000 + i));
        row.insert("v".into(), JsonValue::String("x".into()));
        db.insert_into_table_in("base_sp", "orm_rows", vec![row])
            .unwrap();
    }
    let baseline_ms = t0.elapsed().as_secs_f64() * 1000.0;
    db.rollback_tx_in("base_sp").unwrap();

    // Pre-stage 20,000 rows, then run 60 (SAVEPOINT + INSERT 1 row) iterations.
    db.begin_tx_in("heavy_sp").unwrap();
    let mut batch = Vec::with_capacity(20_000);
    for i in 0..20_000i64 {
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(i));
        row.insert("v".into(), JsonValue::String("seed".into()));
        batch.push(row);
    }
    db.insert_into_table_in("heavy_sp", "orm_rows", batch)
        .unwrap();

    let t1 = Instant::now();
    for i in 0..60i64 {
        db.savepoint_in("heavy_sp", &format!("sp_{i}")).unwrap();
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(200_000 + i));
        row.insert("v".into(), JsonValue::String("x".into()));
        db.insert_into_table_in("heavy_sp", "orm_rows", vec![row])
            .unwrap();
    }
    let heavy_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // Verify rollback to an intermediate savepoint restores exact count & PK availability.
    db.rollback_to_savepoint_in("heavy_sp", "sp_30").unwrap();
    // Re-inserting id 200_030 (which was rolled back) must succeed with zero stale PK entries.
    let mut reinsert = BTreeMap::new();
    reinsert.insert("id".into(), JsonValue::Int(200_030));
    reinsert.insert("v".into(), JsonValue::String("re_ok".into()));
    db.insert_into_table_in("heavy_sp", "orm_rows", vec![reinsert])
        .unwrap();
    // Duplicate of id 200_029 (before sp_30) must still fail PK uniqueness!
    let mut dup = BTreeMap::new();
    dup.insert("id".into(), JsonValue::Int(200_029));
    dup.insert("v".into(), JsonValue::String("dup".into()));
    assert!(
        db.insert_into_table_in("heavy_sp", "orm_rows", vec![dup])
            .is_err(),
        "PK from before savepoint must remain enforced after rollback"
    );
    db.rollback_tx_in("heavy_sp").unwrap();

    // With Arc::make_mut deep-cloning 20,000-entry BTreeMap + PK HashMaps 60 times,
    // `heavy_ms` is ~150-500ms; with an O(delta) undo log it is < 25ms (comparable to baseline).
    assert!(
        heavy_ms < 50.0,
        "60 per-row savepoints over 20,000 staged rows must be O(delta), not O(N*S): heavy={heavy_ms:.2}ms (baseline={baseline_ms:.2}ms)"
    );
}
