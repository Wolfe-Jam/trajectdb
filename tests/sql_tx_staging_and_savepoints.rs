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

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ,
    FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, FLIGHT_SQL_CMD_STATEMENT_UPDATE,
};
use trajectdb::storage::relations::ColumnDef;

static COUNTER: AtomicU64 = AtomicU64::new(1);
static PROC_CAP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    for i in 0..60i64 {
        db.savepoint_in("base_sp", &format!("sp_{i}")).unwrap();
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(100_000 + i));
        row.insert("v".into(), JsonValue::String("x".into()));
        db.insert_into_table_in("base_sp", "orm_rows", vec![row])
            .unwrap();
    }
    let baseline_undo_len = db.tx_undo_log_len_in("base_sp").unwrap();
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
    // Before any savepoint is created, the undo log must remain completely empty.
    assert_eq!(db.tx_undo_log_len_in("heavy_sp"), Some(0));

    for i in 0..60i64 {
        db.savepoint_in("heavy_sp", &format!("sp_{i}")).unwrap();
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(200_000 + i));
        row.insert("v".into(), JsonValue::String("x".into()));
        db.insert_into_table_in("heavy_sp", "orm_rows", vec![row])
            .unwrap();
    }
    let heavy_undo_len = db.tx_undo_log_len_in("heavy_sp").unwrap();
    // Structural O(delta) invariant: 60 single-row inserts over 20,000 pre-staged rows record
    // exactly 60 O(1) undo entries (independent of N), matching the 0-row baseline (1 initial
    // table-overlay creation entry + 60 single-row insert entries = 61).
    assert_eq!(
        baseline_undo_len, 61,
        "0-row baseline must record 1 overlay creation + 60 O(1) insert undo entries"
    );
    assert_eq!(
        heavy_undo_len, 60,
        "undo log growth over 20,000 pre-staged rows must be exactly 1 O(1) entry per insert"
    );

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
}

/// Failed multi-op `mutate_user_table_in` batches inside a transaction must roll back earlier ops
/// in the same batch atomically and release their reserved staged bytes; `TransactionState` undo
/// entries also preserve exact overlay key casing for mixed-case tables.
#[test]
fn tx_failed_multi_op_mutate_rolls_back_atomically_and_preserves_overlay_case() {
    use trajectdb::storage::relations::TransactionState;

    // 1. Direct mixed-case overlay key rollback check on TransactionState::stage_insert.
    let mut tx = TransactionState::new(1);
    let cols = vec![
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
    ];
    let ov = trajectdb::storage::relations::StagedTableOverlay::new_created(
        trajectdb::storage::relations::UserTable::new("MixedCaseTbl".into(), cols),
    );
    tx.insert_overlay("MixedCaseTbl".into(), ov);
    tx.savepoint("sp_case").unwrap();
    let mut r = BTreeMap::new();
    r.insert("id".into(), JsonValue::Int(1));
    r.insert("v".into(), JsonValue::String("a".into()));
    tx.stage_insert("MixedCaseTbl", None, "MixedCaseTbl", vec![r])
        .unwrap();
    assert_eq!(tx.overlays["MixedCaseTbl"].inserted_rows.len(), 1);
    tx.rollback_to_savepoint("sp_case").unwrap();
    assert_eq!(
        tx.overlays["MixedCaseTbl"].inserted_rows.len(),
        0,
        "ROLLBACK TO SAVEPOINT must undo inserts on mixed-case overlay keys"
    );

    // 2. Multi-op `mutate_user_table_in` (DELETE + INSERT with duplicate PK failure) must leave
    //    both the transaction's overlay and staged-byte accounting completely unchanged.
    let g = DirGuard(temp_dir("mutate_atom"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.create_table(
        "mt",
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
    db.query("INSERT INTO mt VALUES (1, 'keep1'), (2, 'keep2')")
        .unwrap();

    db.begin_tx_in("s_mut").unwrap();
    let err = db.mutate_user_table_in("s_mut", "mt", |tbl| {
        // Delete row 2 and append two rows that share duplicate PK id = 99 (triggers InsertRows failure).
        tbl.rows.retain(|r| r.get("id").and_then(|v| v.as_i64()) != Some(2));
        for _ in 0..2 {
            let mut nr = BTreeMap::new();
            nr.insert("id".into(), JsonValue::Int(99));
            nr.insert("v".into(), JsonValue::String("dup".into()));
            tbl.rows.push(nr);
        }
        Ok(3)
    });
    assert!(err.is_err(), "duplicate PK insert in multi-op mutate must fail");

    // Row 2 must still be visible inside the transaction (partial DeleteRows rolled back).
    let vis = db
        .query_in_session("SELECT id FROM mt ORDER BY id", None, "s_mut")
        .unwrap();
    let ids: Vec<i64> = vis.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(ids, vec![1, 2]);
    db.rollback_tx_in("s_mut").unwrap();
}

/// Verifies:
/// 1. Staging limits are skipped inside replicated apply (so committed leader/migration entries
///    never halt followers), while still releasing 100% of tracked bytes on rollback/drop.
/// 2. Sparse inserts count filled-in `NULL` columns and `ALTER TABLE ADD COLUMN` inside a
///    transaction counts newly materialized `NULL` cells against staged byte limits.
/// 3. Timed-out transactions with a TTL deadline are reaped automatically and release their
///    share of the process-wide staged byte limit.
#[test]
fn tx_replicated_apply_skips_caps_counts_nulls_alter_and_reaps_ttl() {
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = DirGuard(temp_dir("tx_limits_full"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 1. Wide table (500 nullable columns): each sparse row with only `id` materializes 500
    //    `NULL` cells (~27.5 KiB), so 2,600 sparse rows (~71.5 MiB) exceed the 64 MiB per-tx cap
    //    with `DbError::ResourceExhausted`.
    let mut wide_cols = vec![ColumnDef {
        name: "id".into(),
        col_type: "INT".into(),
        primary_key: true,
        not_null: true,
    }];
    for i in 0..500 {
        wide_cols.push(ColumnDef {
            name: format!("col_{i:03}"),
            col_type: "TEXT".into(),
            primary_key: false,
            not_null: false,
        });
    }
    db.create_table("wide_t", wide_cols).unwrap();

    db.begin_tx_in("s_wide").unwrap();
    let mut wide_hit_cap = false;
    for batch_idx in 0..15i64 {
        let sparse_rows: Vec<BTreeMap<String, JsonValue>> = (0..200i64)
            .map(|j| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(batch_idx * 200 + j + 1));
                r
            })
            .collect();
        match db.insert_into_table_in("s_wide", "wide_t", sparse_rows) {
            Ok(_) => {}
            Err(DbError::ResourceExhausted(_)) => {
                wide_hit_cap = true;
                break;
            }
            Err(other) => panic!("unexpected error on sparse wide insert: {other:?}"),
        }
    }
    assert!(
        wide_hit_cap,
        "sparse inserts filling 500 NULL columns per row must be counted and hit ResourceExhausted"
    );
    db.rollback_tx_in("s_wide").unwrap();

    // 2. Narrow table + ALTER TABLE ADD COLUMN inside tx must charge staged bytes for all staged
    //    rows (~1.2 MiB per ALTER over 20,000 staged rows -> breaches 64 MiB within 60 ALTERs).
    db.create_table(
        "narrow_t",
        vec![ColumnDef {
            name: "id".into(),
            col_type: "INT".into(),
            primary_key: true,
            not_null: true,
        }],
    )
    .unwrap();
    db.begin_tx_in("s_alt").unwrap();
    let seed_rows: Vec<BTreeMap<String, JsonValue>> = (1..=20_000i64)
        .map(|id| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r
        })
        .collect();
    db.insert_into_table_in("s_alt", "narrow_t", seed_rows)
        .unwrap();
    let mut alt_failed = false;
    for i in 0..70 {
        match db.alter_table_add_column_in(
            "s_alt",
            "narrow_t",
            ColumnDef {
                name: format!("extra_col_{i:02}"),
                col_type: "TEXT".into(),
                primary_key: false,
                not_null: false,
            },
        ) {
            Ok(_) => {}
            Err(DbError::ResourceExhausted(_)) => {
                alt_failed = true;
                break;
            }
            Err(other) => panic!("unexpected error on ALTER TABLE ADD COLUMN: {other:?}"),
        }
    }
    assert!(
        alt_failed,
        "repeated ALTER TABLE ADD COLUMN over staged rows must be counted against tx staged byte limit"
    );
    db.rollback_tx_in("s_alt").unwrap();

    // 3. Replicated apply context must NEVER fail staging byte or savepoint caps (even past
    //    64 MiB and past 64 active savepoints on a relational migration transaction).
    {
        db.create_table(
            "rep_bulk",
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
        db.query_in_session_replicated_apply("BEGIN", None, "s_rep")
            .unwrap();
        for sp in 0..70usize {
            db.query_in_session_replicated_apply(&format!("SAVEPOINT sp_rep_{sp}"), None, "s_rep")
                .expect("replicated apply must never fail savepoint depth limit");
        }
        let big = "r".repeat(1024 * 1024);
        for i in 1..=68i64 {
            let sql = format!("INSERT INTO rep_bulk (id, payload) VALUES ({i}, '{big}')");
            db.query_in_session_replicated_apply(&sql, None, "s_rep")
                .expect("replicated apply must never fail per-tx or process staged byte limits");
        }
        db.query_in_session_replicated_apply("COMMIT", None, "s_rep")
            .unwrap();
        let cnt = db.query("SELECT count() FROM rep_bulk").unwrap();
        assert_eq!(cnt.rows[0][0].as_i64(), Some(68));
    }

    // 4. Timed-out TTL transaction (e.g. abandoned Flight tx) releases its share of the
    //    process-wide 256 MiB limit automatically once its deadline passes.
    db.create_table(
        "ttl_bulk",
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
    let chunk = "q".repeat(1024 * 1024);
    let mut next_id = 1i64;
    let mut held_sessions = Vec::new();
    for s_idx in 0..4usize {
        let sess = format!("ttl_hold_{s_idx}");
        db.begin_tx_in(&sess).unwrap();
        held_sessions.push(sess.clone());
        let rows: Vec<BTreeMap<String, JsonValue>> = (0..58)
            .map(|_| {
                let id = next_id;
                next_id += 1;
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("payload".into(), JsonValue::String(chunk.clone()));
                r
            })
            .collect();
        db.insert_into_table_in(&sess, "ttl_bulk", rows).unwrap();
    }

    // Stage 20 MiB in a short-TTL transaction (total ~252 MiB / 256 MiB).
    db.begin_tx_in("s_flight_ttl").unwrap();
    db.set_tx_ttl_in("s_flight_ttl", std::time::Duration::from_millis(120))
        .unwrap();
    let ttl_rows: Vec<BTreeMap<String, JsonValue>> = (0..20)
        .map(|_| {
            let id = next_id;
            next_id += 1;
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("payload".into(), JsonValue::String(chunk.clone()));
            r
        })
        .collect();
    db.insert_into_table_in("s_flight_ttl", "ttl_bulk", ttl_rows)
        .unwrap();

    // Immediately (before expiry), staging 10 MiB in another tx exceeds the 256 MiB process cap.
    db.begin_tx_in("s_other").unwrap();
    let other_rows: Vec<BTreeMap<String, JsonValue>> = (0..10)
        .map(|_| {
            let id = next_id;
            next_id += 1;
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("payload".into(), JsonValue::String(chunk.clone()));
            r
        })
        .collect();
    let before_exp = db.insert_into_table_in("s_other", "ttl_bulk", other_rows.clone());
    assert!(
        matches!(before_exp, Err(DbError::ResourceExhausted(_))),
        "before TTL expiry, abandoned tx should hold process-wide budget, got {before_exp:?}"
    );

    // Wait past TTL and retry — expired tx is reaped and its process-wide bytes are reclaimed.
    std::thread::sleep(std::time::Duration::from_millis(160));
    db.insert_into_table_in("s_other", "ttl_bulk", other_rows)
        .expect("after TTL expiry, abandoned tx must be reaped and release process-wide budget");
    assert!(
        !db.in_transaction_in("s_flight_ttl"),
        "expired TTL transaction should be rolled back and removed"
    );

    db.rollback_tx_in("s_other").unwrap();
    for s in held_sessions {
        db.rollback_tx_in(&s).unwrap();
    }
}

/// An expired transaction session must leave an expired-session marker so EVERY subsequent
/// statement (`INSERT`, `UPDATE`, `DELETE`, `SELECT`, `SAVEPOINT`, `BEGIN`, `INSERT INTO spans`)
/// and `COMMIT` fails explicitly until `ROLLBACK` — never silently falling through to autocommit
/// or reporting `COMMIT` OK after rows were dropped. Writes on any `flight-tx-*` session without
/// an active transaction must also be refused.
#[test]
fn tx_expired_session_refuses_writes_and_commit_until_rollback_and_flight_session_guard() {
    let g = DirGuard(temp_dir("tx_expire_tombstone"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE exp_tbl (id INT PRIMARY KEY, v TEXT)")
        .unwrap();
    db.query("INSERT INTO exp_tbl VALUES (1, 'seed')").unwrap();

    // 1. Open a Flight-style transaction session with TTL, stage a row, and let it expire.
    let sid = "flight-tx-777";
    db.begin_tx_in_with_ttl(sid, false, Duration::from_millis(20))
        .unwrap();
    db.query_in_session("INSERT INTO exp_tbl VALUES (2, 'staged')", None, sid)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(45));

    // Every subsequent statement AND COMMIT must fail with an explicit expired-tx error.
    for sql in [
        "INSERT INTO exp_tbl VALUES (3, 'post_expire')",
        "UPDATE exp_tbl SET v = 'mutated' WHERE id = 1",
        "DELETE FROM exp_tbl WHERE id = 1",
        "SELECT id FROM exp_tbl",
        "SAVEPOINT sp_after_exp",
        "BEGIN",
        "COMMIT",
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES \
         ('0a1b2c3d4e5f60718293a4b5c6d7e899','1122334455667799','exp_span','nope')",
    ] {
        let res = db.query_in_session(sql, None, sid);
        assert!(
            res.is_err(),
            "statement `{sql}` on expired session must fail explicitly, got {res:?}"
        );
    }
    // Direct engine mutators (`insert_into_table_in`, `mutate_user_table_in`, `commit_tx_in`) must
    // also fail instead of falling through to autocommit or answering `COMMIT` OK.
    let mut row = BTreeMap::new();
    row.insert("id".into(), JsonValue::Int(4));
    row.insert("v".into(), JsonValue::String("direct_ins".into()));
    assert!(db.insert_into_table_in(sid, "exp_tbl", vec![row]).is_err());
    assert!(
        db.mutate_user_table_in(sid, "exp_tbl", |tbl| {
            tbl.rows.clear();
            Ok(1)
        })
        .is_err()
    );
    assert!(db.commit_tx_in(sid).is_err());

    // 2. Normal (non-flight) session right at expiry: `COMMIT` directly after expiry must ALSO
    //    fail (never answer `Ok(0)` after staged rows were dropped).
    let norm_sid = "pg_expire_sess";
    db.query_in_session("BEGIN", None, norm_sid).unwrap();
    db.set_tx_ttl_in(norm_sid, std::time::Duration::from_millis(20))
        .unwrap();
    db.query_in_session("INSERT INTO exp_tbl VALUES (10, 'lost_on_exp')", None, norm_sid)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(45));
    assert!(
        db.query_in_session("COMMIT", None, norm_sid).is_err(),
        "COMMIT on expired normal session must fail instead of returning OK after dropping rows"
    );
    assert!(
        db.query_in_session("INSERT INTO exp_tbl VALUES (11, 'no_autocommit')", None, norm_sid)
            .is_err(),
        "INSERT after expired COMMIT must still fail until ROLLBACK"
    );
    // Explicit ROLLBACK resets the session cleanly.
    db.query_in_session("ROLLBACK", None, norm_sid).unwrap();
    db.query_in_session("BEGIN", None, norm_sid).unwrap();
    db.query_in_session("INSERT INTO exp_tbl VALUES (12, 'after_rollback')", None, norm_sid)
        .unwrap();
    db.query_in_session("COMMIT", None, norm_sid).unwrap();

    // 3. Any write or COMMIT on an inactive `flight-tx-*` session (never started or already rolled
    //    back) must be refused instead of autocommitting.
    db.query_in_session("ROLLBACK", None, sid).unwrap();
    for ghost_sid in [sid, "flight-tx-999999"] {
        assert!(
            db.query_in_session("INSERT INTO exp_tbl VALUES (20, 'ghost')", None, ghost_sid)
                .is_err(),
            "INSERT on inactive flight-tx session {ghost_sid} must fail"
        );
        assert!(
            db.query_in_session("UPDATE exp_tbl SET v = 'ghost' WHERE id = 1", None, ghost_sid)
                .is_err(),
            "UPDATE on inactive flight-tx session {ghost_sid} must fail"
        );
        assert!(
            db.query_in_session("DELETE FROM exp_tbl WHERE id = 1", None, ghost_sid)
                .is_err(),
            "DELETE on inactive flight-tx session {ghost_sid} must fail"
        );
        assert!(
            db.query_in_session("COMMIT", None, ghost_sid).is_err(),
            "COMMIT on inactive flight-tx session {ghost_sid} must fail"
        );
    }

    // Verify exact committed state: only seed row 1 (unmodified) and post-ROLLBACK row 12 exist,
    // and zero spans were autocommitted.
    let rows = db
        .query("SELECT id, v FROM exp_tbl ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 2, "got {rows:?}");
    assert_eq!(rows[0][0].as_i64(), Some(1));
    assert_eq!(rows[0][1].as_str(), Some("seed"));
    assert_eq!(rows[1][0].as_i64(), Some(12));
    assert_eq!(rows[1][1].as_str(), Some("after_rollback"));
    let span_cnt = db.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(span_cnt, 0);
}

/// Staged span byte estimation must account for `input_messages` tool calls and structured message
/// parts via `Span::input_messages_bytes()` so large tool-call payloads are counted against the per-tx
/// staging cap.
#[test]
fn tx_staged_span_counts_tool_calls_and_message_parts_bytes() {
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::sync::Arc;
    use trajectdb::model::span::{ChatMessage, Span, ToolCall};
    use trajectdb::storage::relations::{estimate_span_bytes, TransactionState};

    let four_mb = 4 * 1024 * 1024;
    let mut tool_span = Span::default();
    let mut msg_with_tool = ChatMessage::new("assistant", "");
    msg_with_tool.tool_calls.push(ToolCall {
        id: "call_1".into(),
        name: "run_query".into(),
        arguments: "x".repeat(four_mb),
    });
    tool_span.input_messages.push(msg_with_tool);

    let est_tool = estimate_span_bytes(&tool_span);
    assert!(
        est_tool >= four_mb,
        "4 MiB tool-call span must estimate >= 4 MiB, got {est_tool}"
    );

    let mut parts_span = Span::default();
    let mut msg_with_parts = ChatMessage::new("user", "");
    let mut part_obj = BTreeMap::new();
    part_obj.insert("type".into(), JsonValue::String("text".into()));
    part_obj.insert("content".into(), JsonValue::String("y".repeat(four_mb)));
    msg_with_parts.parts = Some(Arc::from(vec![JsonValue::Object(part_obj)]));
    parts_span.input_messages.push(msg_with_parts);

    let est_parts = estimate_span_bytes(&parts_span);
    assert!(
        est_parts >= four_mb,
        "4 MiB structured message-parts span must estimate >= 4 MiB, got {est_parts}"
    );

    // Staging 17 x 4 MiB tool-call spans (~68 MiB) must breach the 64 MiB per-tx cap.
    let mut tx = TransactionState::new(1);
    let mut hit_cap = false;
    for _ in 0..17 {
        match tx.reserve_staged_bytes(est_tool) {
            Ok(()) => {}
            Err(DbError::ResourceExhausted(_)) => {
                hit_cap = true;
                break;
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert!(
        hit_cap,
        "17 x 4 MiB tool-call spans (~68 MiB) must hit ResourceExhausted against 64 MiB tx cap"
    );
}

/// An `INSERT INTO spans` or relational/custom-table `INSERT` that starts while a transaction
/// is still active and finishes preparing rows after the transaction's TTL expires must fail
/// explicitly (`SQLSTATE 25P02`) and store zero rows outside the transaction.
#[test]
fn tx_mid_statement_expiry_refuses_spans_relational_and_custom_table_writes() {
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = DirGuard(temp_dir("mid_stmt_exp"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE seed_t (id INT PRIMARY KEY, v TEXT)")
        .unwrap();
    db.query("CREATE TABLE rel_mid (id INT PRIMARY KEY, v TEXT)")
        .unwrap();
    db.query("CREATE TABLE ct_mid (id Int64, v String) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    // Calibrate a compact expression whose evaluation takes ~40ms across 16 rows while SQL
    // parsing stays well under 2ms, so `ensure_tx_session_usable` runs while the tx is active
    // and row preparation crosses the 8ms TTL deadline reliably.
    let probe_lit = "abcdefghij".repeat(400); // 4 KiB literal
    let probe_sql = format!("SELECT length(REPLACE_REGEXP_ALL('{probe_lit}', '[aeiou]', 'X'))");
    let probe_t0 = Instant::now();
    let _ = db.query(&probe_sql).unwrap();
    let one_eval_us = probe_t0.elapsed().as_micros().max(50) as usize;
    let repeat_cnt = ((400usize * 5_000) / one_eval_us).clamp(200, 3_000);
    let lit = "abcdefghij".repeat(repeat_cnt);
    let slow_expr = format!("REPLACE_REGEXP_ALL('{lit}', '[aeiou]', 'X')");

    // 1. `INSERT INTO spans` starting before TTL and finishing row prep after TTL.
    let span_tuples: Vec<String> = (1..=16u64)
        .map(|i| {
            format!(
                "('{:032x}','{:016x}','mid_span_{i}',{slow_expr})",
                0xaa00 + i,
                0xbb00 + i
            )
        })
        .collect();
    let span_sql = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES {}",
        span_tuples.join(",")
    );
    let s_spans = "mid_exp_spans";
    db.begin_tx_in(s_spans).unwrap();
    db.query_in_session("INSERT INTO seed_t VALUES (1, 'staged_before_exp')", None, s_spans)
        .unwrap();
    db.set_tx_ttl_in(s_spans, Duration::from_millis(8)).unwrap();
    let res_spans = db.query_in_session(&span_sql, None, s_spans);
    let err_spans = res_spans.expect_err("mid-statement expired INSERT INTO spans must fail");
    assert!(
        err_spans.to_string().contains("25P02"),
        "expected SQLSTATE 25P02 on mid-statement expired span insert, got: {err_spans}"
    );
    assert_eq!(
        db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "zero spans may be stored outside an expired transaction"
    );
    assert_eq!(
        db.query("SELECT count() FROM seed_t").unwrap().rows[0][0].as_i64(),
        Some(0),
        "earlier staged relational writes must also be rolled back on expiry"
    );
    db.query_in_session("ROLLBACK", None, s_spans).unwrap();

    // 2. Relational user-table `INSERT` crossing TTL mid-statement.
    let rel_tuples: Vec<String> = (1..=16u64)
        .map(|i| format!("({i}, {slow_expr})"))
        .collect();
    let rel_sql = format!(
        "INSERT INTO rel_mid (id, v) VALUES {}",
        rel_tuples.join(",")
    );
    let s_rel = "mid_exp_rel";
    db.begin_tx_in(s_rel).unwrap();
    db.set_tx_ttl_in(s_rel, Duration::from_millis(8)).unwrap();
    let err_rel = db
        .query_in_session(&rel_sql, None, s_rel)
        .expect_err("mid-statement expired relational INSERT must fail");
    assert!(
        err_rel.to_string().contains("25P02"),
        "expected SQLSTATE 25P02 on mid-statement expired relational insert, got: {err_rel}"
    );
    assert_eq!(
        db.query("SELECT count() FROM rel_mid").unwrap().rows[0][0].as_i64(),
        Some(0)
    );
    db.query_in_session("ROLLBACK", None, s_rel).unwrap();

    // 3. Custom `.ctseg` table `INSERT` inside active and expired transactions.
    let ct_tuples: Vec<String> = (1..=16u64)
        .map(|i| format!("({i}, {slow_expr})"))
        .collect();
    let ct_sql = format!("INSERT INTO ct_mid (id, v) VALUES {}", ct_tuples.join(","));
    let s_ct = "mid_exp_ct";
    db.begin_tx_in(s_ct).unwrap();
    db.set_tx_ttl_in(s_ct, Duration::from_millis(20)).unwrap();
    // While active, custom table insert is refused (0A000); after TTL expiry, refused (25P02).
    assert!(
        db.query_in_session(&ct_sql, None, s_ct).is_err(),
        "custom table INSERT inside active tx must fail"
    );
    std::thread::sleep(Duration::from_millis(35));
    let err_ct = db
        .query_in_session(&ct_sql, None, s_ct)
        .expect_err("custom table INSERT on expired tx must fail");
    assert!(
        err_ct.to_string().contains("25P02"),
        "expected SQLSTATE 25P02 on expired custom table insert, got: {err_ct}"
    );
    assert_eq!(
        db.query("SELECT count() FROM ct_mid").unwrap().rows[0][0].as_i64(),
        Some(0),
        "zero custom-table rows may be stored under active or expired tx"
    );
    db.query_in_session("ROLLBACK", None, s_ct).unwrap();
}

/// `COMMIT AND CHAIN` and `ROLLBACK AND CHAIN` must copy the transaction's TTL into the newly
/// chained transaction, and explicit/prepared `BEGIN` or expired `ROLLBACK AND CHAIN` on a
/// `flight-tx-*` session must be refused.
#[test]
fn tx_chain_preserves_ttl_and_flight_session_refuses_explicit_begin() {
    let g = DirGuard(temp_dir("chain_ttl"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE ch_t (id INT PRIMARY KEY, v TEXT)")
        .unwrap();

    // 1. COMMIT AND CHAIN inherits TTL deadline.
    let s1 = "chain_commit_ttl";
    db.begin_tx_in_with_ttl(s1, false, Duration::from_millis(40))
        .unwrap();
    db.query_in_session("INSERT INTO ch_t VALUES (1, 'c1')", None, s1)
        .unwrap();
    db.query_in_session("COMMIT AND CHAIN", None, s1).unwrap();
    assert!(db.in_transaction_in(s1));
    std::thread::sleep(Duration::from_millis(65));
    let err1 = db
        .query_in_session("INSERT INTO ch_t VALUES (2, 'after_exp')", None, s1)
        .expect_err("COMMIT AND CHAIN must preserve TTL so chained tx still expires");
    assert!(err1.to_string().contains("25P02"), "got {err1}");
    db.query_in_session("ROLLBACK", None, s1).unwrap();

    // 2. ROLLBACK AND CHAIN inherits TTL deadline.
    let s2 = "chain_rb_ttl";
    db.begin_tx_in_with_ttl(s2, false, Duration::from_millis(40))
        .unwrap();
    db.query_in_session("INSERT INTO ch_t VALUES (3, 'rb1')", None, s2)
        .unwrap();
    db.query_in_session("ROLLBACK AND CHAIN", None, s2).unwrap();
    assert!(db.in_transaction_in(s2));
    std::thread::sleep(Duration::from_millis(65));
    let err2 = db
        .query_in_session("INSERT INTO ch_t VALUES (4, 'after_exp')", None, s2)
        .expect_err("ROLLBACK AND CHAIN must preserve TTL so chained tx still expires");
    assert!(err2.to_string().contains("25P02"), "got {err2}");
    db.query_in_session("ROLLBACK", None, s2).unwrap();

    // 3. Explicit BEGIN and prepared BEGIN on `flight-tx-*` sessions are refused; expired
    //    `flight-tx-*` refuses `ROLLBACK AND CHAIN` while accepting plain `ROLLBACK`.
    db.query("PREPARE p_begin_tx AS BEGIN").unwrap();
    assert!(
        db.query_in_session("BEGIN", None, "flight-tx-9001").is_err(),
        "explicit BEGIN on flight-tx- session must fail"
    );
    assert!(
        db.query_in_session("EXECUTE p_begin_tx", None, "flight-tx-9001")
            .is_err(),
        "prepared BEGIN on flight-tx- session must fail"
    );
    assert!(!db.in_transaction_in("flight-tx-9001"));

    let fsid = "flight-tx-9002";
    db.begin_tx_in_with_ttl(fsid, false, Duration::from_millis(20))
        .unwrap();
    std::thread::sleep(Duration::from_millis(45));
    assert!(
        db.query_in_session("ROLLBACK AND CHAIN", None, fsid)
            .is_err(),
        "ROLLBACK AND CHAIN on expired flight-tx- session must fail"
    );
    assert!(!db.in_transaction_in(fsid));
    db.query_in_session("ROLLBACK", None, fsid).unwrap();
    assert_eq!(
        db.query("SELECT id FROM ch_t ORDER BY id").unwrap().rows.len(),
        1
    );
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_write(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let l = payload.len();
    let hdr = [
        ((l >> 16) & 0xff) as u8,
        ((l >> 8) & 0xff) as u8,
        (l & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    s.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
}

fn h2_read(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let l = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let mut buf = vec![0u8; l];
    if l > 0 {
        s.read_exact(&mut buf).ok()?;
    }
    Some((
        hdr[3],
        hdr[4],
        u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]),
        buf,
    ))
}

fn hpack_int(out: &mut Vec<u8>, bits: u8, mask: u8, mut v: usize) {
    let maxp = (1usize << bits) - 1;
    if v < maxp {
        out.push(mask | (v as u8));
    } else {
        out.push(mask | (maxp as u8));
        v -= maxp;
        while v >= 128 {
            out.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
}

fn hpack_lit(out: &mut Vec<u8>, k: &str, v: &str) {
    out.push(0x00);
    hpack_int(out, 7, 0, k.len());
    out.extend_from_slice(k.as_bytes());
    hpack_int(out, 7, 0, v.len());
    out.extend_from_slice(v.as_bytes());
}

fn hpack_dec_int(d: &[u8], p: &mut usize, bits: u8) -> Option<usize> {
    let mask = ((1u16 << bits) - 1) as u8;
    let mut v = (d.get(*p)? & mask) as usize;
    *p += 1;
    if v < mask as usize {
        return Some(v);
    }
    let mut sh = 0u32;
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v += ((b & 0x7f) as usize) << sh;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh += 7;
    }
}

fn hpack_dec_str(d: &[u8], p: &mut usize) -> Option<String> {
    let l = hpack_dec_int(d, p, 7)?;
    let s = String::from_utf8(d.get(*p..*p + l)?.to_vec()).ok()?;
    *p += l;
    Some(s)
}

fn pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.write_string(1, type_url);
    w.write_bytes(2, value);
    w.into_bytes()
}

fn flight_grpc_call(addr: &str, path: &str, proto: &[u8]) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect flight grpc");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write(&mut s, 0x4, 0, 0, &[]);

    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(&mut hdrs, ":path", path);
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    h2_write(&mut s, 0x1, 0x4, 1, &hdrs);

    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0);
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(proto);
    h2_write(&mut s, 0x0, 0x1, 1, &frame);
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Some((ft, fl, sid, pl)) = h2_read(&mut s) {
        if ft == 0x4 && (fl & 0x1) == 0 {
            h2_write(&mut s, 0x4, 0x1, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ft == 0x1 {
            let mut pos = 0usize;
            while pos < pl.len() {
                let b = pl[pos];
                if (b & 0x80) != 0 {
                    let _ = hpack_dec_int(&pl, &mut pos, 7);
                } else {
                    let bits = if (b & 0x40) != 0 {
                        6
                    } else if (b & 0x20) != 0 {
                        5
                    } else {
                        4
                    };
                    let idx = hpack_dec_int(&pl, &mut pos, bits).unwrap_or(0);
                    if bits == 5 {
                        continue;
                    }
                    let k = if idx == 0 {
                        hpack_dec_str(&pl, &mut pos).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let v = hpack_dec_str(&pl, &mut pos).unwrap_or_default();
                    if !k.is_empty() {
                        resp_hdrs.insert(k.to_ascii_lowercase(), v);
                    }
                }
            }
            if (fl & 0x1) != 0 {
                break;
            }
        } else if sid == 1 && ft == 0x0 {
            resp_data.extend_from_slice(&pl);
            if (fl & 0x1) != 0 {
                break;
            }
        }
    }
    let st = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    let msg = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut p = 0usize;
    while p + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[p + 1..p + 5].try_into().unwrap()) as usize;
        p += 5;
        if p + mlen <= resp_data.len() {
            msgs.push(resp_data[p..p + mlen].to_vec());
        }
        p += mlen;
    }
    (st, msg, msgs)
}

/// Real Arrow Flight SQL gRPC E2E test verifying:
/// 1. Repeating `UPDATE` statements inside a Flight transaction hits `GRPC_RESOURCE_EXHAUSTED` (8),
///    then `EndTransaction(ROLLBACK)` succeeds cleanly and a fresh transaction can `UPDATE` and
///    `EndTransaction(COMMIT)`.
/// 2. After a Flight transaction expires, `EndTransaction(COMMIT)` returns an error with `25P02`,
///    while the owner's `EndTransaction(ROLLBACK)` returns `GRPC_OK` and clears the expired mark.
/// 3. Explicit `BEGIN` inside a Flight transaction session is refused.
#[test]
fn flight_sql_tx_resource_exhausted_rollback_recovery_and_expired_end_tx() {
    let _proc_lock = PROC_CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = DirGuard(temp_dir("flight_tx_e2e"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE fl_upd (id INT PRIMARY KEY, v TEXT)")
        .unwrap();
    // Seed 75 rows with a 512 KiB payload so `UPDATE ... SET v = CONCAT(v, v)` over Flight SQL
    // uses a tiny wire frame while staging ~1 MiB per update in TransactionState.
    let half_mb = "m".repeat(512 * 1024);
    let seed_rows: Vec<BTreeMap<String, JsonValue>> = (1..=75i64)
        .map(|i| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("v".into(), JsonValue::String(format!("s{i}_{half_mb}")));
            r
        })
        .collect();
    db.insert_into_table("fl_upd", seed_rows).unwrap();

    let flight = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let begin_tx = || -> Vec<u8> {
        let mut act = ProtoWriter::new();
        act.write_string(1, "BeginTransaction");
        act.write_bytes(2, &pb_any(FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, &[]));
        let (st, msg, msgs) = flight_grpc_call(
            &flight.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &act.into_bytes(),
        );
        assert_eq!(st, 0, "Flight BeginTransaction failed: {msg}");
        let mut r = ProtoReader::new(&msgs[0]);
        let mut body = Vec::new();
        while let Some((f, wt)) = r.read_tag().unwrap() {
            if f == 1 && wt == WireType::LengthDelimited {
                body = r.read_bytes().unwrap().to_vec();
            } else {
                r.skip(wt).unwrap();
            }
        }
        let mut ra = ProtoReader::new(&body);
        let mut any_val = Vec::new();
        while let Some((f, wt)) = ra.read_tag().unwrap() {
            if f == 2 && wt == WireType::LengthDelimited {
                any_val = ra.read_bytes().unwrap().to_vec();
            } else {
                ra.skip(wt).unwrap();
            }
        }
        let mut rt = ProtoReader::new(&any_val);
        while let Some((f, wt)) = rt.read_tag().unwrap() {
            if f == 1 && wt == WireType::LengthDelimited {
                return rt.read_bytes().unwrap().to_vec();
            }
            rt.skip(wt).unwrap();
        }
        Vec::new()
    };

    let end_tx = |tx: &[u8], action: u64| -> (u32, String) {
        let mut req = ProtoWriter::new();
        req.write_bytes(1, tx);
        req.write_varint(2, action);
        let mut act = ProtoWriter::new();
        act.write_string(1, "EndTransaction");
        act.write_bytes(
            2,
            &pb_any(FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, &req.into_bytes()),
        );
        let (st, msg, _) = flight_grpc_call(
            &flight.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &act.into_bytes(),
        );
        (st, msg)
    };

    let flight_update = |sql: &str, tx: &[u8]| -> (u32, String) {
        let mut cmd = ProtoWriter::new();
        cmd.write_string(1, sql);
        cmd.write_bytes(2, tx);
        let mut fd = ProtoWriter::new();
        fd.write_varint(1, 2); // CMD
        fd.write_bytes(2, &pb_any(FLIGHT_SQL_CMD_STATEMENT_UPDATE, &cmd.into_bytes()));
        let mut msg = ProtoWriter::new();
        msg.write_bytes(1, &fd.into_bytes());
        let (st, m, _) = flight_grpc_call(
            &flight.addr,
            "/arrow.flight.protocol.FlightService/DoPut",
            &msg.into_bytes(),
        );
        (st, m)
    };

    // 1. Repeat Flight UPDATEs (~1 MiB each) until GRPC_RESOURCE_EXHAUSTED (8), then ROLLBACK
    //    and start a new transaction cleanly.
    let tx1 = begin_tx();
    let mut hit_exhausted = false;
    for i in 1..=75i64 {
        let sql = format!("UPDATE fl_upd SET v = CONCAT(v, v) WHERE id = {i}");
        let (st, msg) = flight_update(&sql, &tx1);
        if st == 8 {
            hit_exhausted = true;
            break;
        }
        assert_eq!(st, 0, "unexpected Flight UPDATE failure at row {i}: st={st} msg={msg}");
    }
    assert!(
        hit_exhausted,
        "repeating 1 MiB UPDATEs over Flight SQL must hit GRPC_RESOURCE_EXHAUSTED (8)"
    );

    let (rb_st, rb_msg) = end_tx(&tx1, 2);
    assert_eq!(rb_st, 0, "Flight ROLLBACK after RESOURCE_EXHAUSTED failed: {rb_msg}");
    assert!(
        db.query("SELECT v FROM fl_upd WHERE id = 1").unwrap().rows[0][0]
            .as_str()
            .is_some_and(|s| s.starts_with("s1_") && s.len() < 600_000),
        "rolled-back 1 MiB UPDATE must not persist"
    );

    // Start again with a fresh transaction, UPDATE, and COMMIT cleanly.
    let tx2 = begin_tx();
    let (u2_st, u2_msg) = flight_update(
        "UPDATE fl_upd SET v = 'recovered_after_rollback' WHERE id = 1",
        &tx2,
    );
    assert_eq!(u2_st, 0, "fresh Flight tx UPDATE failed: {u2_msg}");
    let (c2_st, c2_msg) = end_tx(&tx2, 1);
    assert_eq!(c2_st, 0, "fresh Flight tx COMMIT failed: {c2_msg}");
    assert_eq!(
        db.query("SELECT v FROM fl_upd WHERE id = 1").unwrap().rows[0][0].as_str(),
        Some("recovered_after_rollback")
    );

    // 2. Expired Flight transaction: EndTransaction(COMMIT) returns 25P02, then owner's
    //    EndTransaction(ROLLBACK) returns GRPC_OK and clears the expired mark.
    let tx3 = begin_tx();
    let tx3_id = u64::from_be_bytes(tx3[tx3.len() - 40..tx3.len() - 32].try_into().unwrap());
    let tx3_sid = format!("flight-tx-{tx3_id}");
    assert!(db.in_transaction_in(&tx3_sid));
    let (u3_st, u3_msg) = flight_update("UPDATE fl_upd SET v = 'will_expire' WHERE id = 2", &tx3);
    assert_eq!(u3_st, 0, "staging update before expiry failed: {u3_msg}");
    db.set_tx_ttl_in(&tx3_sid, Duration::from_millis(15)).unwrap();
    std::thread::sleep(Duration::from_millis(35));

    let (exp_c_st, exp_c_msg) = end_tx(&tx3, 1);
    assert_ne!(exp_c_st, 0, "EndTransaction(COMMIT) after expiry must fail");
    assert!(
        exp_c_msg.contains("25P02"),
        "EndTransaction(COMMIT) after expiry must report 25P02, got st={exp_c_st} msg={exp_c_msg}"
    );
    let (exp_rb_st, exp_rb_msg) = end_tx(&tx3, 2);
    assert_eq!(
        exp_rb_st, 0,
        "owner EndTransaction(ROLLBACK) after expiry must return OK and clear mark, got: {exp_rb_msg}"
    );
    let (dup_rb_st, _) = end_tx(&tx3, 2);
    assert_ne!(
        dup_rb_st, 0,
        "second EndTransaction(ROLLBACK) after mark is cleared must report not found"
    );
    assert!(
        db.query("SELECT v FROM fl_upd WHERE id = 2").unwrap().rows[0][0]
            .as_str()
            .is_some_and(|s| s.starts_with("s2_") && s.len() < 600_000),
        "expired Flight tx UPDATE must not persist"
    );

    // 3. Explicit BEGIN inside a Flight transaction session is refused.
    let tx4 = begin_tx();
    let (begin_st, _) = flight_update("BEGIN", &tx4);
    assert_ne!(begin_st, 0, "explicit BEGIN inside Flight tx must fail");
    let (rb4_st, rb4_msg) = end_tx(&tx4, 2);
    assert_eq!(rb4_st, 0, "cleanup ROLLBACK failed: {rb4_msg}");
}
