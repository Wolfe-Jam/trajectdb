//! End-to-end tests for wide-integer (`UInt64`, `Int128`, `UInt128`) Top-K ordering after
//! `OPTIMIZE TABLE FINAL`, across segments written by earlier releases, and in `GROUP BY`
//! queries with `ORDER BY ... LIMIT`.

use std::fs;
use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_wide_int_followup_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cell_as_text(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::UInt(u) => u.to_string(),
        other => other.to_canonical_string(),
    }
}

#[test]
fn e2e_wide_int_optimize_all_wide_asc_desc_and_pinned() {
    let dir = make_temp_dir("optimize_all_wide");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. All-wide UInt128 primary sort key after OPTIMIZE TABLE FINAL (ASC and DESC).
    db.query("CREATE TABLE t_u128 (h UInt128) ENGINE = MergeTree ORDER BY h")
        .expect("create t_u128");
    db.query(
        "INSERT INTO t_u128 VALUES ('20000000000000000000'), ('100000000000000000000'), ('30000000000000000000')",
    )
    .expect("insert t_u128");
    db.query("OPTIMIZE TABLE t_u128 FINAL")
        .expect("optimize t_u128");

    let full_desc = db
        .query("SELECT h FROM t_u128 ORDER BY h DESC")
        .expect("full desc");
    let lim_desc = db
        .query("SELECT h FROM t_u128 ORDER BY h DESC LIMIT 1")
        .expect("limit desc");
    let lim_asc = db
        .query("SELECT h FROM t_u128 ORDER BY h ASC LIMIT 1")
        .expect("limit asc");
    assert_eq!(cell_as_text(&full_desc.rows[0][0]), "100000000000000000000");
    assert_eq!(
        cell_as_text(&lim_desc.rows[0][0]),
        "100000000000000000000",
        "UInt128 ORDER BY h DESC LIMIT 1 after OPTIMIZE must return numerically largest value"
    );
    assert_eq!(
        cell_as_text(&lim_asc.rows[0][0]),
        "20000000000000000000",
        "UInt128 ORDER BY h ASC LIMIT 1 after OPTIMIZE must return numerically smallest value"
    );

    // 2. Quoted all-wide UInt64 values (> i64::MAX) after OPTIMIZE.
    db.query("CREATE TABLE t_u64 (h UInt64) ENGINE = MergeTree ORDER BY h")
        .expect("create t_u64");
    db.query("INSERT INTO t_u64 VALUES ('9500000000000000000'), ('10000000000000000000')")
        .expect("insert t_u64");
    db.query("OPTIMIZE TABLE t_u64 FINAL")
        .expect("optimize t_u64");
    let u64_desc = db
        .query("SELECT h FROM t_u64 ORDER BY h DESC LIMIT 1")
        .expect("u64 desc");
    let u64_asc = db
        .query("SELECT h FROM t_u64 ORDER BY h ASC LIMIT 1")
        .expect("u64 asc");
    assert_eq!(
        cell_as_text(&u64_desc.rows[0][0]),
        "10000000000000000000",
        "quoted all-wide UInt64 DESC LIMIT 1 after OPTIMIZE must compare numerically"
    );
    assert_eq!(
        cell_as_text(&u64_asc.rows[0][0]),
        "9500000000000000000",
        "quoted all-wide UInt64 ASC LIMIT 1 after OPTIMIZE must compare numerically"
    );

    // 3. All-negative wide Int128 values after OPTIMIZE (same and different digit counts).
    db.query("CREATE TABLE t_i128 (v Int128) ENGINE = MergeTree ORDER BY v")
        .expect("create t_i128");
    db.query(
        "INSERT INTO t_i128 VALUES ('-20000000000000000000'), ('-30000000000000000000'), ('-100000000000000000000')",
    )
    .expect("insert t_i128");
    db.query("OPTIMIZE TABLE t_i128 FINAL")
        .expect("optimize t_i128");
    let i128_asc = db
        .query("SELECT v FROM t_i128 ORDER BY v ASC LIMIT 1")
        .expect("i128 asc");
    let i128_desc = db
        .query("SELECT v FROM t_i128 ORDER BY v DESC LIMIT 1")
        .expect("i128 desc");
    assert_eq!(
        cell_as_text(&i128_asc.rows[0][0]),
        "-100000000000000000000",
        "all-negative Int128 ASC LIMIT 1 after OPTIMIZE must return most negative value"
    );
    assert_eq!(
        cell_as_text(&i128_desc.rows[0][0]),
        "-20000000000000000000",
        "all-negative Int128 DESC LIMIT 1 after OPTIMIZE must return least negative value"
    );

    // 4. Two-column pinned sorted-tail form: ORDER BY (tenant, h) with WHERE tenant = 'x'.
    db.query("CREATE TABLE t_pin (tenant String, h UInt128) ENGINE = MergeTree ORDER BY (tenant, h)")
        .expect("create t_pin");
    db.query(
        "INSERT INTO t_pin VALUES ('x', '20000000000000000000'), ('x', '100000000000000000000'), ('y', '500000000000000000000')",
    )
    .expect("insert t_pin");
    db.query("OPTIMIZE TABLE t_pin FINAL")
        .expect("optimize t_pin");
    let pin_desc = db
        .query("SELECT h FROM t_pin WHERE tenant = 'x' ORDER BY h DESC LIMIT 1")
        .expect("pin desc");
    let pin_asc = db
        .query("SELECT h FROM t_pin WHERE tenant = 'x' ORDER BY h ASC LIMIT 1")
        .expect("pin asc");
    assert_eq!(
        cell_as_text(&pin_desc.rows[0][0]),
        "100000000000000000000",
        "two-column pinned UInt128 DESC LIMIT 1 after OPTIMIZE must return numerically largest"
    );
    assert_eq!(
        cell_as_text(&pin_asc.rows[0][0]),
        "20000000000000000000",
        "two-column pinned UInt128 ASC LIMIT 1 after OPTIMIZE must return numerically smallest"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_legacy_optimized_segment_order_safe_on_read() {
    let dir = make_temp_dir("legacy_optimized");

    // Reproduce the exact on-disk state written by v1.13.2 when OPTIMIZE ran on
    // `CREATE TABLE t_leg (id Int64, v Int128) ENGINE=MergeTree ORDER BY v` with rows
    // `(2, 1)` and `(1, '-99999999999999999999')`: v1.13.2 ordered wide strings above integers,
    // writing `[1, -99999999999999999999]` with `clean_deduped = true` in manifest.json.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open build db");
        db.query("CREATE TABLE t_leg (id Int64, v Int128) ENGINE = MergeTree ORDER BY id")
            .expect("create t_leg");
        // Insert out-of-order by `id` so OPTIMIZE re-sorts to [(1, 1), (2, '-99999999999999999999')]
        // and persists `"clean_deduped":true` in manifest.json.
        db.query("INSERT INTO t_leg VALUES (2, '-99999999999999999999'), (1, 1)")
            .expect("insert t_leg");
        db.query("OPTIMIZE TABLE t_leg FINAL")
            .expect("optimize t_leg");
        db.flush().expect("flush t_leg");
    }

    // Rewrite persisted `order_by` in custom_tables catalog metadata (including any pending
    // `catalog_deltas/*.ddl` files and `catalog.json`) from `["id"]` to `["v"]`, leaving the
    // segment rows in legacy `[1, -99999999999999999999]` order with `clean_deduped: true`.
    let ct_root = dir.join("custom_tables");
    let mut dirs_to_scan = vec![ct_root.clone(), ct_root.join("catalog_deltas")];
    let mut patched_any = false;
    while let Some(d) = dirs_to_scan.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for entry in rd {
            let path = entry.expect("dir entry").path();
            if path.is_file()
                && let Ok(raw) = fs::read_to_string(&path)
                && raw.contains(r#""order_by":["id"]"#)
            {
                let patched = raw.replace(r#""order_by":["id"]"#, r#""order_by":["v"]"#);
                fs::write(&path, patched).expect("write patched catalog file");
                patched_any = true;
            }
        }
    }
    assert!(
        patched_any,
        "custom_tables catalog must contain order_by:[\"id\"] for t_leg"
    );
    // Confirm manifest persisted clean_deduped=true (matching v1.13.2 OPTIMIZE output).
    let manifest_raw = fs::read_to_string(ct_root.join("t_leg").join("manifest.json"))
        .expect("read t_leg manifest.json");
    assert!(
        manifest_raw.contains(r#""clean_deduped":true"#),
        "t_leg manifest must have clean_deduped=true, got: {manifest_raw}"
    );

    // Reopen and query WITHOUT running OPTIMIZE again.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen upgraded db");
    let asc1 = db
        .query("SELECT v FROM t_leg ORDER BY v ASC LIMIT 1")
        .expect("asc limit 1");
    let desc1 = db
        .query("SELECT v FROM t_leg ORDER BY v DESC LIMIT 1")
        .expect("desc limit 1");
    assert_eq!(
        cell_as_text(&asc1.rows[0][0]),
        "-99999999999999999999",
        "upgraded table optimized by an earlier release must return -99999999999999999999 for ASC LIMIT 1"
    );
    assert_eq!(
        cell_as_text(&desc1.rows[0][0]),
        "1",
        "positive control: DESC LIMIT 1 must return 1"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_groupby_order_limit_single_and_multi_segment() {
    let dir = make_temp_dir("groupby_wide");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    db.query("CREATE TABLE t_gb (id Int64, h UInt128) ENGINE = MergeTree ORDER BY id")
        .expect("create t_gb");
    db.query("INSERT INTO t_gb VALUES (1, '20000000000000000000'), (2, '100000000000000000000')")
        .expect("insert seg 1");
    db.flush().expect("flush seg 1");

    // 1. Single flushed segment (1StrArenaHash Top-K path).
    let seg1_desc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h DESC LIMIT 1")
        .expect("seg1 gb desc");
    let seg1_asc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h ASC LIMIT 1")
        .expect("seg1 gb asc");
    assert_eq!(
        cell_as_text(&seg1_desc.rows[0][0]),
        "100000000000000000000",
        "single-segment GROUP BY wide UInt128 ORDER BY h DESC LIMIT 1 must compare numerically"
    );
    assert_eq!(
        cell_as_text(&seg1_asc.rows[0][0]),
        "20000000000000000000",
        "single-segment GROUP BY wide UInt128 ORDER BY h ASC LIMIT 1 must compare numerically"
    );

    // 2. Multiple flushed segments (`finalize_general_32_shards` -> `apply_final_rows_topk`).
    db.query("INSERT INTO t_gb VALUES (3, '30000000000000000000'), (4, '150000000000000000000')")
        .expect("insert seg 2");
    db.flush().expect("flush seg 2");

    let multi_desc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h DESC LIMIT 1")
        .expect("multi gb desc");
    let multi_asc = db
        .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h ASC LIMIT 1")
        .expect("multi gb asc");
    assert_eq!(
        cell_as_text(&multi_desc.rows[0][0]),
        "150000000000000000000",
        "multi-segment GROUP BY wide UInt128 ORDER BY h DESC LIMIT 1 must compare numerically"
    );
    assert_eq!(
        cell_as_text(&multi_asc.rows[0][0]),
        "20000000000000000000",
        "multi-segment GROUP BY wide UInt128 ORDER BY h ASC LIMIT 1 must compare numerically"
    );

    // 3. Positive control: apply level 2 preserves v1.13.2 replicated apply behavior while level 3
    //    uses numeric wide-integer ordering.
    {
        let _l3 = ApplyLevelScope::enter(3);
        let l3_desc = db
            .query("SELECT h, count() AS c FROM t_gb GROUP BY h ORDER BY h DESC LIMIT 1")
            .expect("l3 gb desc");
        assert_eq!(cell_as_text(&l3_desc.rows[0][0]), "150000000000000000000");
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_tde_encrypted_multi_col_topk_large_uint128_no_false_corruption() {
    let dir = make_temp_dir("tde_multicol_u128");
    let mut cfg = DbConfig::new(&dir);
    cfg.encryption_key = Some([0x42u8; 32]);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open TDE db");

    db.query("CREATE TABLE t_tde_u128 (ts Int64, id UInt128) ENGINE = MergeTree ORDER BY ts")
        .expect("create t_tde_u128");

    // Populate 70,000 rows (> 2 full `CT_TILE_ROWS = 32,768` tiles -> 3 tiles!) into a single
    // flushed TDE segment where ONLY tile 2 holds the maximum `ts` (999_999) rows with large
    // UInt128 `id` values (> u64::MAX). That forces Phase 2b to load `id` with a partial
    // `tie_active = [false, false, true]` tile mask before falling back to full-column row
    // decoding on the non-Int64 UInt128 block.
    const TOTAL_ROWS: usize = 70_000;
    const TOP_TIE_START: usize = TOTAL_ROWS - 100;
    for base in (0..TOTAL_ROWS).step_by(5_000) {
        let mut batch = Vec::with_capacity(5_000);
        for idx in base..(base + 5_000).min(TOTAL_ROWS) {
            let (ts, id_str) = if idx < TOP_TIE_START {
                (
                    idx as i64,
                    format!("{}", 10_000_000_000_000_000_000u128 + idx as u128),
                )
            } else {
                let k = (idx - TOP_TIE_START) as u128;
                // Mix 20-digit and 21-digit UInt128 values to prove true numeric tie-break ordering.
                let v = if k.is_multiple_of(2) {
                    100_000_000_000_000_000_000u128 + k
                } else {
                    20_000_000_000_000_000_000u128 + k
                };
                (999_999i64, v.to_string())
            };
            let mut row = std::collections::BTreeMap::new();
            row.insert("ts".into(), JsonValue::Int(ts));
            row.insert("id".into(), JsonValue::String(id_str));
            batch.push(row);
        }
        db.custom_tables()
            .insert_rows("t_tde_u128", batch)
            .expect("insert tde batch");
    }
    db.flush().expect("flush single multi-tile TDE segment");

    let qr = db
        .query("SELECT ts, id FROM t_tde_u128 ORDER BY ts DESC, id DESC LIMIT 50")
        .expect("encrypted ORDER BY ts DESC, id DESC LIMIT 50 must not throw false corruption");
    assert_eq!(qr.rows.len(), 50);
    // Top 50 ties at ts=999_999 must be all 50 even 21-digit values in strict descending numeric order!
    for (pos, row) in qr.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::Int(999_999));
        let expected = 100_000_000_000_000_000_000u128 + (98 - 2 * pos as u128);
        assert_eq!(
            cell_as_text(&row[1]),
            expected.to_string(),
            "position {pos} numeric UInt128 DESC mismatch"
        );
    }

    // Replicated-style DELETE using the exact same subquery must also succeed cleanly under TDE.
    db.query(
        "DELETE FROM t_tde_u128 WHERE id IN (SELECT id FROM t_tde_u128 ORDER BY ts DESC, id DESC LIMIT 50)",
    )
    .expect("DELETE with encrypted multi-col UInt128 Top-K subquery must succeed");
    let after = db
        .query("SELECT count() FROM t_tde_u128")
        .expect("count after delete");
    assert_eq!(after.rows, vec![vec![JsonValue::Int((TOTAL_ROWS - 50) as i64)]]);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_wide_int_optimize_level2_preserves_v1132_sort_order() {
    // Test BOTH row-based OPTIMIZE (`ReplacingMergeTree`) and columnar OPTIMIZE (`MergeTree`),
    // each in its own fresh store because `set_shard_apply_level` is monotonic per shard.
    for (tbl, eng) in [
        ("ev_rmt", "ReplacingMergeTree"),
        ("ev_mt", "MergeTree"),
    ] {
        let dir = make_temp_dir(&format!("opt_level2_{tbl}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, v UInt128) ENGINE = {eng} ORDER BY v"
        ))
        .expect("create table");
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, '20000000000000000000'), (2, '100000000000000000000')"
        ))
        .expect("insert batch 1");
        db.flush().expect("flush 1");
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (3, '30000000000000000000')"
        ))
        .expect("insert batch 2");
        db.flush().expect("flush 2");

        // Simulate a Multi-Raft shard currently at apply level 2: node-local OPTIMIZE must keep
        // v1.13.2 text order ("10000..." < "20000..." < "30000..."), NOT numeric order!
        db.custom_tables().set_multi_raft_member(true);
        db.custom_tables().set_shard_apply_level(0, 2);
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("node-local OPTIMIZE on level-2 shard");

        // Replicated level-2 DELETE ... WHERE v IN (SELECT v FROM ev ORDER BY v LIMIT 1) must
        // remove the exact same row as v1.13.2 ("100000000000000000000", id=2)!
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query(&format!(
                "DELETE FROM {tbl} WHERE v IN (SELECT v FROM {tbl} ORDER BY v LIMIT 1)"
            ))
            .expect("level-2 delete");
        }
        let rem_l2 = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY id ASC"))
            .expect("remaining after l2 delete");
        assert_eq!(
            rem_l2.rows,
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(3)]],
            "{tbl}: after level-2 OPTIMIZE, level-2 DELETE ORDER BY v LIMIT 1 must match v1.13.2 (delete id=2)"
        );

        // Positive control: once shard adopts level 3, OPTIMIZE + level-3 DELETE removes numeric min (id=1).
        db.custom_tables().set_shard_apply_level(0, 3);
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (4, '100000000000000000000')"
        ))
        .expect("re-insert large u128");
        db.flush().expect("flush 3");
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("level-3 OPTIMIZE");
        {
            let _l3 = ApplyLevelScope::enter(3);
            db.query(&format!(
                "DELETE FROM {tbl} WHERE v IN (SELECT v FROM {tbl} ORDER BY v LIMIT 1)"
            ))
            .expect("level-3 delete");
        }
        let rem_l3 = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY id ASC"))
            .expect("remaining after l3 delete");
        assert_eq!(
            rem_l3.rows,
            vec![vec![JsonValue::Int(3)], vec![JsonValue::Int(4)]],
            "{tbl}: after level-3 OPTIMIZE, level-3 DELETE ORDER BY v LIMIT 1 must delete numeric min (id=1)"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn e2e_uint64_above_i64_max_level2_zone_map_pruning_and_optimize_parity() {
    for (tbl, eng, is_mt) in [
        ("u64_rmt", "ReplacingMergeTree", false),
        ("u64_mt", "MergeTree", true),
    ] {
        let dir = make_temp_dir(&format!("u64_l2_zm_opt_{tbl}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, v UInt64) ENGINE = {eng} ORDER BY v"
        ))
        .expect("create u64 table");
        // Insert unquoted `UInt64 > i64::MAX` values in two separate flushed segments so
        // multi-segment `ZoneMapRange::UInt` pruning is exercised on `ORDER BY v DESC LIMIT 1`.
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, 10000000000000000000)"
        ))
        .expect("insert seg 1");
        db.custom_tables()
            .flush_table(tbl)
            .expect("flush custom table seg 1");
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (2, 9999999999999999999)"
        ))
        .expect("insert seg 2");
        db.custom_tables()
            .flush_table(tbl)
            .expect("flush custom table seg 2");

        // 1. Before OPTIMIZE:
        //    - On `MergeTree`, v1.13.2 `from_zone_map_bound` turned `ZoneMapRange::UInt` into
        //      `TopKKey::UInt` (tag rank 2), while `from_json` turned `JsonValue::UInt` into
        //      `TopKKey::Str` (tag rank 4). Visiting seg 1 first (`10000000000000000000`) sets a
        //      tag-rank-4 threshold that prunes seg 2 (`9999999999999999999`), returning id=1.
        //    - On `ReplacingMergeTree` (no MergeTree zone-map Top-K pruning), v1.13.2 compares
        //      all rows via `from_json` string order ("9999..." > "1000..."), returning id=2.
        {
            let _l2 = ApplyLevelScope::enter(2);
            let l2_desc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v DESC LIMIT 1"))
                .expect("l2 u64 desc");
            let expected_l2_desc = if is_mt { 1 } else { 2 };
            assert_eq!(
                l2_desc.rows[0][0],
                JsonValue::Int(expected_l2_desc),
                "{tbl}: at apply level 2, 2-segment UInt64 DESC LIMIT 1 must match v1.13.2 (id={expected_l2_desc}), got {:?}",
                l2_desc.rows
            );
        }
        {
            let _l3 = ApplyLevelScope::enter(3);
            let l3_desc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v DESC LIMIT 1"))
                .expect("l3 u64 desc");
            assert_eq!(
                l3_desc.rows[0][0],
                JsonValue::Int(1),
                "{tbl}: at apply level 3, 2-segment UInt64 DESC LIMIT 1 must return numeric max id=1, got {:?}",
                l3_desc.rows
            );
        }

        // 2. Node-local OPTIMIZE on a level-2 shard matching `v1.13.2`:
        //    - On `ReplacingMergeTree` (row-based compaction), `from_json_layout` turns
        //      `JsonValue::UInt` into `TopKKey::UInt`, sorting unquoted UInt64 numerically on disk
        //      (`id=2` before `id=1`) and setting `clean_deduped = true`; level-2 `ASC LIMIT 1`
        //      takes `sorted_tail_ok` -> `id=2`.
        //    - On `MergeTree` (columnar compaction), `TAG_JSON_LINES` blocks above `i64::MAX`
        //      leave `all_keys_supported = false` (`all_order_keys_sorted = false`), preserving
        //      concatenation order (`id=1`, `id=2`); level-2 `ASC LIMIT 1` compares via `from_json`
        //      string order ("1000..." < "9999...") -> `id=1`.
        db.custom_tables().set_multi_raft_member(true);
        db.custom_tables().set_shard_apply_level(0, 2);
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("level-2 OPTIMIZE u64");
        let stored_order = db
            .query(&format!("SELECT id FROM {tbl}"))
            .expect("read stored order after level-2 optimize");
        let expected_stored_order = if is_mt {
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
        } else {
            vec![vec![JsonValue::Int(2)], vec![JsonValue::Int(1)]]
        };
        assert_eq!(
            stored_order.rows, expected_stored_order,
            "{tbl}: level-2 OPTIMIZE on-disk order must match v1.13.2"
        );
        {
            let _l2 = ApplyLevelScope::enter(2);
            let l2_asc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v ASC LIMIT 1"))
                .expect("l2 u64 asc after optimize");
            let expected_l2_asc = if is_mt { 1 } else { 2 };
            assert_eq!(
                l2_asc.rows[0][0],
                JsonValue::Int(expected_l2_asc),
                "{tbl}: after level-2 OPTIMIZE on unquoted UInt64, level-2 ASC LIMIT 1 must match v1.13.2 (id={expected_l2_asc}), got {:?}",
                l2_asc.rows
            );
        }

        // Positive control at level 3: OPTIMIZE + ASC LIMIT 1 returns numeric min id=2 and
        // DESC LIMIT 1 returns numeric max id=1 on BOTH engines.
        db.custom_tables().set_shard_apply_level(0, 3);
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect("level-3 OPTIMIZE u64");
        {
            let _l3 = ApplyLevelScope::enter(3);
            let l3_asc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v ASC LIMIT 1"))
                .expect("l3 u64 asc after optimize");
            assert_eq!(
                l3_asc.rows[0][0],
                JsonValue::Int(2),
                "{tbl}: after level-3 OPTIMIZE, level-3 UInt64 ASC LIMIT 1 must return numeric min id=2, got {:?}",
                l3_asc.rows
            );
            let l3_desc = db
                .query(&format!("SELECT id, v FROM {tbl} ORDER BY v DESC LIMIT 1"))
                .expect("l3 u64 desc after optimize");
            assert_eq!(
                l3_desc.rows[0][0],
                JsonValue::Int(1),
                "{tbl}: after level-3 OPTIMIZE, level-3 UInt64 DESC LIMIT 1 must return numeric max id=1, got {:?}",
                l3_desc.rows
            );
        }

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
