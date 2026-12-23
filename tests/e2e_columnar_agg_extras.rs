//! Columnar FD group-key elimination, unordered Top-K, and dictionary pre-aggregation End-to-End Parity & Regression Tests:
//! 1. Functional-Dependency `GROUP BY` Key Elimination (`Q35` + general pure infallible exprs).
//! 2. 2-Phase `GROUP BY ... LIMIT K` (No `ORDER BY`, No `HAVING`) Exact Key-Selection Pushdown (`Q17` + multi-agg).
//! 3. Lex-Sorted `DictStrFdbp` `ORDER BY col ASC/DESC [NULLS FIRST|LAST] LIMIT K [OFFSET O]` (`Q25`).
//! 4. Per-Segment `(int_col, dict_code)` Local Pre-Aggregation & Fused `<> ''` Bulk Unpack (`Q10`/`Q11`/`Q12`/`Q14`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::storage::custom_tables::ct_sota_fast_path_hits;
use trajectdb::{DbConfig, TrajectDb};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_colagg_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_db(tag: &str) -> (TrajectDb, TempDirGuard) {
    let guard = TempDirGuard::new(tag);
    let mut cfg = DbConfig::new(guard.path());
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open TrajectDb");
    (db, guard)
}

fn flush_table(db: &TrajectDb, table: &str) {
    db.custom_tables()
        .flush_table(table)
        .unwrap_or_else(|e| panic!("flush_table({table}) failed: {e}"));
}

fn assert_sql_parity_with_cte(db: &TrajectDb, table: &str, fast_sql: &str, cte_sql: &str) {
    let fast_res = db
        .query(fast_sql)
        .unwrap_or_else(|e| panic!("fast SQL failed: `{fast_sql}`: {e}"));
    let ref_res = db
        .query(cte_sql)
        .unwrap_or_else(|e| panic!("reference CTE SQL failed: `{cte_sql}`: {e}"));
    assert_eq!(
        fast_res.rows, ref_res.rows,
        "parity mismatch on `{table}`:\n  fast: {fast_sql}\n  ref:  {cte_sql}"
    );
}

/// 1. Functional-Dependency `GROUP BY` Key Elimination (`Q35` + general pure infallible exprs).
#[test]
fn test_colagg_fd_group_by_key_elimination() {
    let (db, _dir) = open_db("fd_gb");
    db.query(
        "CREATE TABLE fd_events (
            x Nullable(Int32),
            y Int32,
            v Int64
        ) ENGINE = MergeTree() ORDER BY y",
    )
    .unwrap();

    // Insert 4 distinct flushed segments with NULLs, negatives, zero, and duplicates.
    for seg in 0..4i64 {
        let mut rows = Vec::new();
        for i in 0..120i64 {
            let mut r = BTreeMap::new();
            let x_val = match (i + seg) % 12 {
                0 => JsonValue::Null,
                1 => JsonValue::Int(-100),
                2 => JsonValue::Int(-1),
                3 => JsonValue::Int(0),
                4 | 5 => JsonValue::Int(42),
                6..=8 => JsonValue::Int(1000 + (i % 5)),
                _ => JsonValue::Int(500 + (i % 7)),
            };
            r.insert("x".into(), x_val);
            r.insert("y".into(), JsonValue::Int(((i * 3 + seg) % 5) - 2));
            r.insert("v".into(), JsonValue::Int((i + 1) * (seg + 1)));
            rows.push(r);
        }
        db.custom_tables().insert_rows("fd_events", rows).unwrap();
        flush_table(&db, "fd_events");
    }

    let queries = [
        // Exact Q35 shape on Nullable(Int32) with NULLs & negatives + ORDER BY COUNT(*) DESC LIMIT 5
        (
            "SELECT x, x - 1, x - 2, x - 3, COUNT(*) AS c FROM fd_events GROUP BY x, x - 1, x - 2, x - 3 ORDER BY c DESC, x ASC LIMIT 5",
            "WITH s AS (SELECT x, y, v FROM fd_events) SELECT x, x - 1, x - 2, x - 3, COUNT(*) AS c FROM s GROUP BY x, x - 1, x - 2, x - 3 ORDER BY c DESC, x ASC LIMIT 5",
        ),
        // ORDER BY eliminated FD expression + OFFSET & LIMIT
        (
            "SELECT x, x - 1 AS xm1, COUNT(*) AS c FROM fd_events GROUP BY x, x - 1 ORDER BY xm1 ASC, c DESC LIMIT 6 OFFSET 2",
            "WITH s AS (SELECT x, y, v FROM fd_events) SELECT x, x - 1 AS xm1, COUNT(*) AS c FROM s GROUP BY x, x - 1 ORDER BY xm1 ASC, c DESC LIMIT 6 OFFSET 2",
        ),
        // General pure infallible FD expressions: multiplication, unary neg, ABS, CAST
        (
            "SELECT x, x * 2, -x, ABS(x), CAST(x AS String), COUNT(*) AS c FROM fd_events GROUP BY x, x * 2, -x, ABS(x), CAST(x AS String) ORDER BY c DESC, x ASC LIMIT 8",
            "WITH s AS (SELECT x, y, v FROM fd_events) SELECT x, x * 2, -x, ABS(x), CAST(x AS String), COUNT(*) AS c FROM s GROUP BY x, x * 2, -x, ABS(x), CAST(x AS String) ORDER BY c DESC, x ASC LIMIT 8",
        ),
        // Multi-column bare keys + derived FD expression combining both bare keys + HAVING
        (
            "SELECT x, y, x + y, COUNT(*) AS c, SUM(v) AS sv FROM fd_events GROUP BY x, y, x + y HAVING c > 2 ORDER BY sv DESC, x ASC, y ASC LIMIT 10",
            "WITH s AS (SELECT x, y, v FROM fd_events) SELECT x, y, x + y, COUNT(*) AS c, SUM(v) AS sv FROM s GROUP BY x, y, x + y HAVING c > 2 ORDER BY sv DESC, x ASC, y ASC LIMIT 10",
        ),
        // HAVING referencing an eliminated FD expression directly
        (
            "SELECT x, x - 1, COUNT(*) AS c FROM fd_events GROUP BY x, x - 1 HAVING x - 1 > 0 ORDER BY c DESC, x ASC LIMIT 5",
            "WITH s AS (SELECT x, y, v FROM fd_events) SELECT x, x - 1, COUNT(*) AS c FROM s GROUP BY x, x - 1 HAVING x - 1 > 0 ORDER BY c DESC, x ASC LIMIT 5",
        ),
        // Safety guard: division by column that can be 0 MUST NOT be eliminated and must match general path!
        (
            "SELECT x, y, x / y AS q, COUNT(*) AS c FROM fd_events GROUP BY x, y, x / y ORDER BY c DESC, x ASC, y ASC LIMIT 10",
            "WITH s AS (SELECT x, y, v FROM fd_events) SELECT x, y, x / y AS q, COUNT(*) AS c FROM s GROUP BY x, y, x / y ORDER BY c DESC, x ASC, y ASC LIMIT 10",
        ),
    ];

    let hits_before = ct_sota_fast_path_hits();
    for (fast_sql, cte_sql) in queries {
        assert_sql_parity_with_cte(&db, "fd_events", fast_sql, cte_sql);
    }
    assert!(
        ct_sota_fast_path_hits() > hits_before,
        "FD group-by key elimination must engage on fd_events"
    );
}

/// 2. 2-Phase `GROUP BY ... LIMIT K` (No `ORDER BY`, No `HAVING`) Exact Key-Selection Pushdown.
#[test]
fn test_colagg_2phase_unordered_limit_exact_probe() {
    let (db, _dir) = open_db("q17_2phase");
    db.query(
        "CREATE TABLE multi_seg_hits (
            uid Nullable(Int64),
            phrase Nullable(String),
            metric Nullable(Int64),
            flag Int32
        ) ENGINE = MergeTree() ORDER BY flag",
    )
    .unwrap();

    // 4 flushed segments where early keys discovered in seg 0 ALSO appear in segs 1, 2, 3!
    for seg in 0..4i64 {
        let mut rows = Vec::new();
        for i in 0..200i64 {
            let mut r = BTreeMap::new();
            let key_id = i % 25;
            let uid = if key_id == 0 {
                JsonValue::Null
            } else {
                JsonValue::Int(1_000_000_000 + key_id * 17)
            };
            let phrase = if key_id % 5 == 1 {
                JsonValue::Null
            } else if key_id % 3 == 0 {
                JsonValue::String(String::new())
            } else {
                JsonValue::String(format!("term_{}", key_id % 7))
            };
            let metric = if (i + seg) % 9 == 0 {
                JsonValue::Null
            } else {
                JsonValue::Int((key_id + 1) * 10 + seg)
            };
            r.insert("uid".into(), uid);
            r.insert("phrase".into(), phrase);
            r.insert("metric".into(), metric);
            r.insert("flag".into(), JsonValue::Int(i % 2));
            rows.push(r);
        }
        db.custom_tables()
            .insert_rows("multi_seg_hits", rows)
            .unwrap();
        flush_table(&db, "multi_seg_hits");
    }

    // Build exact full ground-truth map for every `(uid, phrase)` across ALL 4 segments.
    let full_res = db
        .query(
            "WITH s AS (SELECT * FROM multi_seg_hits)
             SELECT uid, phrase, COUNT(*), COUNT(metric), SUM(metric), AVG(metric), MIN(metric), MAX(metric)
             FROM s GROUP BY uid, phrase",
        )
        .unwrap();
    let mut full_map: HashMap<String, Vec<JsonValue>> = HashMap::new();
    let key_str = |a: &JsonValue, b: &JsonValue| format!("{a:?}||{b:?}");
    for row in full_res.rows {
        full_map.insert(key_str(&row[0], &row[1]), row[2..].to_vec());
    }
    assert_eq!(full_map.len(), 25);

    // (a) Exact Q17 shape: `COUNT(*)` with `LIMIT 7` (no ORDER BY, no HAVING)
    let hits_before = ct_sota_fast_path_hits();
    let q17 = db
        .query("SELECT uid, phrase, COUNT(*) FROM multi_seg_hits GROUP BY uid, phrase LIMIT 7")
        .unwrap();
    assert!(
        ct_sota_fast_path_hits() > hits_before,
        "unordered 2-phase LIMIT probe must engage"
    );
    assert_eq!(q17.rows.len(), 7);
    let mut seen = std::collections::HashSet::new();
    for row in &q17.rows {
        let key = key_str(&row[0], &row[1]);
        assert!(seen.insert(key.clone()), "duplicate key returned: {key:?}");
        let expected = &full_map[&key][0];
        assert_eq!(
            &row[2], expected,
            "Q17 2-phase probe COUNT(*) mismatch for {key:?}"
        );
    }

    // (b) Multi-agg 2-phase probe: COUNT(*), COUNT(col), SUM, AVG, MIN, MAX with NULLs!
    let multi = db
        .query(
            "SELECT uid, phrase, COUNT(*), COUNT(metric), SUM(metric), AVG(metric), MIN(metric), MAX(metric)
             FROM multi_seg_hits GROUP BY uid, phrase LIMIT 10",
        )
        .unwrap();
    assert_eq!(multi.rows.len(), 10);
    for row in &multi.rows {
        let key = key_str(&row[0], &row[1]);
        assert_eq!(
            &row[2..],
            full_map[&key].as_slice(),
            "2-phase multi-agg mismatch for {key:?}"
        );
    }

    // (c) Reversed key order `(phrase, uid)` (int key at index 1) + WHERE filter!
    let full_filt = db
        .query(
            "WITH s AS (SELECT * FROM multi_seg_hits)
             SELECT phrase, uid, COUNT(*), SUM(metric)
             FROM s WHERE flag = 1 GROUP BY phrase, uid",
        )
        .unwrap();
    let mut filt_map: HashMap<String, Vec<JsonValue>> = HashMap::new();
    for row in full_filt.rows {
        filt_map.insert(key_str(&row[0], &row[1]), row[2..].to_vec());
    }
    let rev = db
        .query(
            "SELECT phrase, uid, COUNT(*), SUM(metric)
             FROM multi_seg_hits WHERE flag = 1 GROUP BY phrase, uid LIMIT 6",
        )
        .unwrap();
    assert_eq!(rev.rows.len(), 6);
    for row in &rev.rows {
        let key = key_str(&row[0], &row[1]);
        assert_eq!(
            &row[2..],
            filt_map[&key].as_slice(),
            "reversed-key filtered 2-phase mismatch for {key:?}"
        );
    }

    // (d) Fewer than `K` total distinct groups (`LIMIT 50` when only 25 exist)
    let under_k = db
        .query("SELECT uid, phrase, COUNT(*) FROM multi_seg_hits GROUP BY uid, phrase LIMIT 50")
        .unwrap();
    assert_eq!(under_k.rows.len(), 25);
    for row in &under_k.rows {
        let key = key_str(&row[0], &row[1]);
        assert_eq!(&row[2], &full_map[&key][0]);
    }
}

/// 3. Lex-Sorted `DictStrFdbp` `ORDER BY col ASC/DESC [NULLS FIRST|LAST] LIMIT K [OFFSET O]` (`Q25`).
#[test]
fn test_colagg_lex_dict_topk_parity() {
    let (db, _dir) = open_db("q25_lex_dict");
    db.query(
        "CREATE TABLE dict_phrases (
            id Int32,
            phrase Nullable(String)
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // 4 flushed low-cardinality segments -> guaranteed lex-sorted `COL_ENC_DICT_STR_FDBP = 12`!
    let seg_vocab: [&[Option<&str>]; 4] = [
        &[None, Some(""), Some(""), Some("!beta"), Some("delta"), Some("zeta")],
        &[Some(""), Some("!alpha"), Some("!beta"), Some("gamma"), Some("omega")],
        &[None, Some(""), Some("!alpha"), Some("epsilon"), Some("привет")],
        &[Some(""), Some("!001"), Some("!beta"), Some("omega"), Some("яблоко")],
    ];
    for (seg_idx, vocab) in seg_vocab.iter().enumerate() {
        let mut rows = Vec::new();
        for i in 0..256usize {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int((seg_idx * 1000 + i) as i64));
            let v = match vocab[i % vocab.len()] {
                Some(s) => JsonValue::String(s.to_string()),
                None => JsonValue::Null,
            };
            r.insert("phrase".into(), v);
            rows.push(r);
        }
        db.custom_tables().insert_rows("dict_phrases", rows).unwrap();
        flush_table(&db, "dict_phrases");
    }

    let queries = [
        // Q25 ASC with WHERE phrase <> ''
        (
            "SELECT phrase FROM dict_phrases WHERE phrase <> '' ORDER BY phrase ASC LIMIT 12",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s WHERE phrase <> '' ORDER BY phrase ASC LIMIT 12",
        ),
        // Q25 DESC with WHERE phrase <> ''
        (
            "SELECT phrase FROM dict_phrases WHERE phrase <> '' ORDER BY phrase DESC LIMIT 12",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s WHERE phrase <> '' ORDER BY phrase DESC LIMIT 12",
        ),
        // Unfiltered ASC & DESC (verifies NULLs & empty strings ordering!)
        (
            "SELECT phrase FROM dict_phrases ORDER BY phrase ASC LIMIT 15",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s ORDER BY phrase ASC LIMIT 15",
        ),
        (
            "SELECT phrase FROM dict_phrases ORDER BY phrase DESC LIMIT 15",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s ORDER BY phrase DESC LIMIT 15",
        ),
        // Explicit NULLS LAST on ASC & NULLS FIRST on DESC
        (
            "SELECT phrase FROM dict_phrases ORDER BY phrase ASC NULLS LAST LIMIT 15",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s ORDER BY phrase ASC NULLS LAST LIMIT 15",
        ),
        (
            "SELECT phrase FROM dict_phrases ORDER BY phrase DESC NULLS FIRST LIMIT 15",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s ORDER BY phrase DESC NULLS FIRST LIMIT 15",
        ),
        // OFFSET + LIMIT across duplicate boundaries
        (
            "SELECT phrase FROM dict_phrases WHERE phrase <> '' ORDER BY phrase ASC LIMIT 8 OFFSET 5",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s WHERE phrase <> '' ORDER BY phrase ASC LIMIT 8 OFFSET 5",
        ),
        (
            "SELECT phrase FROM dict_phrases WHERE phrase <> '' ORDER BY phrase DESC LIMIT 8 OFFSET 5",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase FROM s WHERE phrase <> '' ORDER BY phrase DESC LIMIT 8 OFFSET 5",
        ),
        // Extra constant projection alongside ordered dict column
        (
            "SELECT phrase, 'const_tag' AS tag FROM dict_phrases WHERE phrase <> '' ORDER BY phrase ASC LIMIT 10",
            "WITH s AS (SELECT phrase FROM dict_phrases) SELECT phrase, 'const_tag' AS tag FROM s WHERE phrase <> '' ORDER BY phrase ASC LIMIT 10",
        ),
    ];

    for (fast_sql, cte_sql) in queries {
        assert_sql_parity_with_cte(&db, "dict_phrases", fast_sql, cte_sql);
    }
}

/// 4. Per-Segment `(int_col, dict_code)` Local Pre-Aggregation & Fused `<> ''` Bulk Unpack
///    (`Q10`/`Q11`/`Q12`/`Q14`), exercising BOTH flat-tile (4 segs) AND multi-segment (20 segs) paths!
#[test]
fn test_colagg_dict_local_preagg_q10_q11_q12_q14() {
    let (db, _dir) = open_db("dict_preagg");

    for (table_name, num_segs) in [("hits_4seg", 4usize), ("hits_20seg", 20usize)] {
        db.query(&format!(
            "CREATE TABLE {table_name} (
                eid Nullable(Int16),
                phrase Nullable(String),
                phone Nullable(Int16),
                model Nullable(String),
                uid Nullable(Int64)
            ) ENGINE = MergeTree() ORDER BY phone"
        ))
        .unwrap();

        let phrases = [
            "", "", "", "", "", "", "rust", "clickbench", "trajectdb", "поиск", "alpha",
        ];
        let models = ["", "", "", "", "iPhone", "Pixel", "Galaxy", "OnePlus"];

        for seg in 0..num_segs {
            let mut rows = Vec::new();
            // Make one segment all-empty for `phrase` and `model` to test O(1) tile_minmax skip!
            let all_empty_seg = seg == 1;
            for i in 0..160usize {
                let mut r = BTreeMap::new();
                let eid = if i % 23 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Int(((i + seg) % 7) as i64 - 2)
                };
                let phrase = if all_empty_seg {
                    if i % 10 == 0 {
                        JsonValue::Null
                    } else {
                        JsonValue::String(String::new())
                    }
                } else if i % 19 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::String(phrases[(i + seg * 3) % phrases.len()].to_string())
                };
                let phone = if i % 29 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Int(((i + seg) % 5) as i64)
                };
                let model = if all_empty_seg {
                    JsonValue::String(String::new())
                } else if i % 31 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::String(models[(i + seg) % models.len()].to_string())
                };
                let uid = if i % 37 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Int(((i * 13 + seg * 7) % 40) as i64)
                };
                r.insert("eid".into(), eid);
                r.insert("phrase".into(), phrase);
                r.insert("phone".into(), phone);
                r.insert("model".into(), model);
                r.insert("uid".into(), uid);
                rows.push(r);
            }
            db.custom_tables().insert_rows(table_name, rows).unwrap();
            flush_table(&db, table_name);
        }

        let queries = [
            // Q14 filtered (`WHERE phrase <> ''`) — triggers packed `(int32, dict_code)` local pre-agg + bulk unpack!
            (
                format!("SELECT eid, phrase, COUNT(*) AS c FROM {table_name} WHERE phrase <> '' GROUP BY eid, phrase ORDER BY c DESC, eid ASC, phrase ASC LIMIT 12"),
                format!("WITH s AS (SELECT * FROM {table_name}) SELECT eid, phrase, COUNT(*) AS c FROM s WHERE phrase <> '' GROUP BY eid, phrase ORDER BY c DESC, eid ASC, phrase ASC LIMIT 12"),
            ),
            // Q14 unfiltered (tests Lane 0 empty strings + Lane 1 local pre-agg + NULLs!)
            (
                format!("SELECT eid, phrase, COUNT(*) AS c FROM {table_name} GROUP BY eid, phrase ORDER BY c DESC, eid ASC, phrase ASC LIMIT 15"),
                format!("WITH s AS (SELECT * FROM {table_name}) SELECT eid, phrase, COUNT(*) AS c FROM s GROUP BY eid, phrase ORDER BY c DESC, eid ASC, phrase ASC LIMIT 15"),
            ),
            // Q14 with general predicate (`WHERE uid > 10`)
            (
                format!("SELECT eid, phrase, COUNT(*) AS c FROM {table_name} WHERE uid > 10 GROUP BY eid, phrase ORDER BY c DESC, eid ASC, phrase ASC LIMIT 12"),
                format!("WITH s AS (SELECT * FROM {table_name}) SELECT eid, phrase, COUNT(*) AS c FROM s WHERE uid > 10 GROUP BY eid, phrase ORDER BY c DESC, eid ASC, phrase ASC LIMIT 12"),
            ),
            // Q12 filtered (`WHERE phrase <> ''`) — fused 128-row DictStrFdbp bulk unpack!
            (
                format!("SELECT phrase, COUNT(*) AS c FROM {table_name} WHERE phrase <> '' GROUP BY phrase ORDER BY c DESC, phrase ASC LIMIT 10"),
                format!("WITH s AS (SELECT * FROM {table_name}) SELECT phrase, COUNT(*) AS c FROM s WHERE phrase <> '' GROUP BY phrase ORDER BY c DESC, phrase ASC LIMIT 10"),
            ),
            // Q10 filtered (`WHERE model <> ''`) — fused 128-row DictStrFdbp bulk unpack + COUNT(DISTINCT uid)!
            (
                format!("SELECT model, COUNT(DISTINCT uid) AS u FROM {table_name} WHERE model <> '' GROUP BY model ORDER BY u DESC, model ASC LIMIT 10"),
                format!("WITH s AS (SELECT * FROM {table_name}) SELECT model, COUNT(DISTINCT uid) AS u FROM s WHERE model <> '' GROUP BY model ORDER BY u DESC, model ASC LIMIT 10"),
            ),
            // Q11 filtered (`WHERE model <> ''`) — fused 128-row DictStrFdbp bulk unpack + COUNT(DISTINCT uid)!
            (
                format!("SELECT phone, model, COUNT(DISTINCT uid) AS u FROM {table_name} WHERE model <> '' GROUP BY phone, model ORDER BY u DESC, phone ASC, model ASC LIMIT 10"),
                format!("WITH s AS (SELECT * FROM {table_name}) SELECT phone, model, COUNT(DISTINCT uid) AS u FROM s WHERE model <> '' GROUP BY phone, model ORDER BY u DESC, phone ASC, model ASC LIMIT 10"),
            ),
        ];

        let hits_before = ct_sota_fast_path_hits();
        for (fast_sql, cte_sql) in queries {
            assert_sql_parity_with_cte(&db, table_name, &fast_sql, &cte_sql);
        }
        assert!(
            ct_sota_fast_path_hits() > hits_before,
            "columnar pre-agg / dict fast paths must engage on {table_name}"
        );
    }
}

#[test]
fn topk_wide_integers_order_by_limit_memtable_segments_optimize() {
    let dir = TempDirGuard::new("tdb_topk_wide_ints");
    let db = TrajectDb::open(DbConfig::new(dir.0.clone())).unwrap();

    // 1. UInt64 sort-key and non-sort-key columns across memtable, single flush, multi-segment, and OPTIMIZE.
    db.query(
        "CREATE TABLE wide_u64 (id UInt64, grp Int64, hash_id UInt64) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO wide_u64 VALUES \
         (9223372036854775808, 1, 9223372036854775808), \
         (18446744073709551615, 1, 18446744073709551615), \
         (50, 2, 50)",
    )
    .unwrap();

    let assert_u64_stage = |stage: &str| {
        let full_desc = db
            .query("SELECT id FROM wide_u64 ORDER BY id DESC")
            .unwrap()
            .rows;
        let lim1_desc = db
            .query("SELECT id FROM wide_u64 ORDER BY id DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            lim1_desc,
            vec![full_desc[0].clone()],
            "{stage}: UInt64 sort-key DESC LIMIT 1 must match full ORDER BY"
        );
        assert_eq!(
            lim1_desc[0][0].to_canonical_string(),
            "18446744073709551615",
            "{stage}: UInt64 DESC LIMIT 1 must pick u64::MAX, got {:?}",
            lim1_desc
        );

        let full_asc = db
            .query("SELECT id FROM wide_u64 ORDER BY id ASC")
            .unwrap()
            .rows;
        let lim1_asc = db
            .query("SELECT id FROM wide_u64 ORDER BY id ASC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            lim1_asc,
            vec![full_asc[0].clone()],
            "{stage}: UInt64 sort-key ASC LIMIT 1 must match full ORDER BY"
        );

        // Non-sort-key UInt64 column
        let hash_desc = db
            .query("SELECT hash_id FROM wide_u64 ORDER BY hash_id DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            hash_desc[0][0].to_canonical_string(),
            "18446744073709551615",
            "{stage}: non-sort-key UInt64 DESC LIMIT 1 must pick u64::MAX, got {:?}",
            hash_desc
        );

        // Multi-column ORDER BY with UInt64 tie-breaker
        let multi_desc = db
            .query("SELECT grp, hash_id FROM wide_u64 ORDER BY grp ASC, hash_id DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            multi_desc[0][1].to_canonical_string(),
            "18446744073709551615",
            "{stage}: multi-column UInt64 DESC LIMIT 1 must pick u64::MAX, got {:?}",
            multi_desc
        );
    };

    assert_u64_stage("memtable");
    db.custom_tables().flush_table("wide_u64").unwrap();
    assert_u64_stage("single_segment");

    // Create a second segment with an even smaller and larger boundary mix to exercise segment pruning.
    db.query("INSERT INTO wide_u64 VALUES (10000000000000000000, 1, 10000000000000000000)")
        .unwrap();
    db.custom_tables().flush_table("wide_u64").unwrap();
    assert_u64_stage("multi_segment");

    // Multi-segment where seg0 has 9223372036854775808 and seg1 has 18446744073709551615.
    db.query("CREATE TABLE wide_u64_split (id UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO wide_u64_split VALUES (9223372036854775808)")
        .unwrap();
    db.custom_tables().flush_table("wide_u64_split").unwrap();
    db.query("INSERT INTO wide_u64_split VALUES (18446744073709551615)")
        .unwrap();
    db.custom_tables().flush_table("wide_u64_split").unwrap();
    let split_desc = db
        .query("SELECT id FROM wide_u64_split ORDER BY id DESC LIMIT 1")
        .unwrap()
        .rows;
    assert_eq!(
        split_desc[0][0].to_canonical_string(),
        "18446744073709551615",
        "split multi-segment UInt64 DESC LIMIT 1 must not prune segment holding u64::MAX"
    );

    db.query("OPTIMIZE TABLE wide_u64 FINAL").unwrap();
    assert_u64_stage("after_optimize");

    // 2. Int128 column (negative wide value vs small positive vs large positive)
    db.query("CREATE TABLE wide_i128 (id Int64, v Int128) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    db.query(
        "INSERT INTO wide_i128 VALUES \
         (1, '-99999999999999999999'), \
         (2, 1), \
         (3, '99999999999999999999')",
    )
    .unwrap();
    for stage in ["memtable", "flushed", "multi_segment", "optimized"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("wide_i128").unwrap();
        } else if stage == "multi_segment" {
            db.query("INSERT INTO wide_i128 VALUES (4, '-50000000000000000000')")
                .unwrap();
            db.custom_tables().flush_table("wide_i128").unwrap();
        } else if stage == "optimized" {
            db.query("OPTIMIZE TABLE wide_i128 FINAL").unwrap();
        }
        let asc1 = db
            .query("SELECT v FROM wide_i128 ORDER BY v ASC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            asc1[0][0],
            JsonValue::String("-99999999999999999999".into()),
            "{stage}: Int128 ASC LIMIT 1 must pick most-negative value, got {:?}",
            asc1
        );
        let desc1 = db
            .query("SELECT v FROM wide_i128 ORDER BY v DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            desc1[0][0],
            JsonValue::String("99999999999999999999".into()),
            "{stage}: Int128 DESC LIMIT 1 must pick largest positive value, got {:?}",
            desc1
        );
    }

    // 3. UInt128 column
    db.query("CREATE TABLE wide_u128 (id Int64, u UInt128) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO wide_u128 VALUES \
         (1, '90000000000000000000000000000000000000'), \
         (2, '340282366920938463463374607431768211455'), \
         (3, 1)",
    )
    .unwrap();
    for stage in ["memtable", "flushed", "optimized"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("wide_u128").unwrap();
        } else if stage == "optimized" {
            db.query("OPTIMIZE TABLE wide_u128 FINAL").unwrap();
        }
        let desc1 = db
            .query("SELECT u FROM wide_u128 ORDER BY u DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            desc1[0][0],
            JsonValue::String("340282366920938463463374607431768211455".into()),
            "{stage}: UInt128 DESC LIMIT 1 must pick u128::MAX, got {:?}",
            desc1
        );
        let asc1 = db
            .query("SELECT u FROM wide_u128 ORDER BY u ASC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(
            asc1[0][0],
            JsonValue::Int(1),
            "{stage}: UInt128 ASC LIMIT 1 must pick 1, got {:?}",
            asc1
        );
    }
}
