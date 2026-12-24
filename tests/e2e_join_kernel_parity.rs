//! Query-level parity for the vectorized join kernels:
//! 1. Lookups sized per partition: range-partitioned tables whose partitions hold a thin,
//!    sparse subset of a wide key range, with duplicate build keys, NULL join keys, a partition
//!    whose rows are all filtered out, and a row-level security policy on the build table.
//! 2. The positional lookup on dense dimension keys, against dimensions with holes, stored out
//!    of key order, with a NULL key, filtered by a row-level security policy, and empty.
//! 3. Dimension-only group-bys over two or three columns with NULL group values and a
//!    dictionary spread over two segments, sorted before materialization.
//!
//! Every query is checked against a result computed directly from the generated rows. Float
//! inputs are multiples of 0.25 with small magnitudes, so every SUM is exact in any order and
//! can be compared exactly.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::custom_tables::BulkColumnInput;
use trajectdb::{DbConfig, TrajectDb};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_join_kernel_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn null_bm(is_null: &[bool]) -> Option<Vec<u8>> {
    if !is_null.iter().any(|&n| n) {
        return None;
    }
    let mut bm = vec![0u8; is_null.len().div_ceil(8)];
    for (i, &n) in is_null.iter().enumerate() {
        if n {
            bm[i >> 3] |= 1u8 << (i & 7);
        }
    }
    Some(bm)
}

fn int_col(name: &str, vals: &[Option<i64>]) -> (String, BulkColumnInput) {
    let nulls: Vec<bool> = vals.iter().map(Option::is_none).collect();
    (
        name.into(),
        BulkColumnInput::Int64 {
            values: vals.iter().map(|v| v.unwrap_or(0)).collect(),
            null_bm: null_bm(&nulls),
        },
    )
}

fn f64_col(name: &str, vals: &[f64]) -> (String, BulkColumnInput) {
    (
        name.into(),
        BulkColumnInput::Float64 {
            values: vals.to_vec(),
            null_bm: None,
        },
    )
}

fn str_col(name: &str, vals: &[Option<String>]) -> (String, BulkColumnInput) {
    let nulls: Vec<bool> = vals.iter().map(Option::is_none).collect();
    (
        name.into(),
        BulkColumnInput::Str {
            values: vals.iter().map(|v| v.clone().unwrap_or_default()).collect(),
            null_bm: null_bm(&nulls),
        },
    )
}

fn run(db: &TrajectDb, sql: &str, role: Option<&str>) -> Vec<Vec<JsonValue>> {
    let res = match role {
        None => db.query(sql),
        Some(r) => db.query_as_role(sql, Some(r)),
    };
    res.unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

fn create_reader_role(db: &TrajectDb) {
    db.create_role(RoleDef {
        role_name: "reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
}

fn create_policy(db: &TrajectDb, name: &str, table: &str, col: &str, val: &str) {
    db.create_policy(RlsPolicy {
        policy_name: name.into(),
        table_name: table.into(),
        role_name: "reader".into(),
        filter_column: col.into(),
        filter_value: val.into(),
        created_ns: 1,
    })
    .unwrap();
}

fn f(v: f64) -> JsonValue {
    JsonValue::Float(v)
}

fn i(v: i64) -> JsonValue {
    JsonValue::Int(v)
}

/// Compare rows exactly, allowing an integral `Float` where an `Int` is expected and the reverse
/// (engines may type an integral SUM either way). Every value here is exact.
fn assert_rows(actual: &[Vec<JsonValue>], expected: &[Vec<JsonValue>], label: &str) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{label}: row count\nactual={actual:?}\nexpected={expected:?}"
    );
    for (ri, (a, e)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(a.len(), e.len(), "{label}: row {ri} width");
        for (ci, (av, ev)) in a.iter().zip(e).enumerate() {
            let same = match (av, ev) {
                (JsonValue::Float(x), JsonValue::Float(y)) => x.to_bits() == y.to_bits() || x == y,
                (JsonValue::Int(x), JsonValue::Float(y)) | (JsonValue::Float(y), JsonValue::Int(x)) => {
                    (*x as f64) == *y
                }
                _ => av == ev,
            };
            assert!(same, "{label}: row {ri} col {ci}: actual={av:?} expected={ev:?}");
        }
    }
}

// =============================================================================================
// 1. Range-partitioned tables with thin, sparse partitions
// =============================================================================================

#[derive(Clone)]
struct Hdr {
    key: Option<i64>,
    grp: i64,
    flag: &'static str,
    tenant: &'static str,
}

#[derive(Clone)]
struct Ln {
    key: Option<i64>,
    amt: f64,
    qty: f64,
}

const PARTS: i64 = 4;
const HDRS_PER_PART: i64 = 15_000;
/// Key stride inside a partition: each partition covers a range 64 times wider than its key
/// count, so a span-sized direct array would be mostly empty.
const KEY_STRIDE: i64 = 64;
const PART_WIDTH: i64 = 2_000_000;

/// Partition `p` of the build and probe tables. `messy` adds duplicate build keys, NULL keys on
/// both sides and probe keys with no build row. The last partition's build rows all carry flag
/// `X`, which every query filters out, so that partition is empty after the filter.
fn partition_rows(p: i64, messy: bool) -> (Vec<Hdr>, Vec<Ln>) {
    let base = 1 + p * PART_WIDTH;
    let mut hdrs = Vec::new();
    let mut lns = Vec::new();
    for idx in 0..HDRS_PER_PART {
        let key = base + idx * KEY_STRIDE;
        let flag = if p == PARTS - 1 {
            "X"
        } else if idx % 3 == 0 {
            "A"
        } else {
            "B"
        };
        let tenant = if idx % 4 == 0 { "t2" } else { "t1" };
        let null_key = messy && idx % 777 == 5;
        hdrs.push(Hdr {
            key: if null_key { None } else { Some(key) },
            grp: idx % 7,
            flag,
            tenant,
        });
        if messy && idx % 500 == 0 {
            // Duplicate build key with another group and tenant.
            hdrs.push(Hdr {
                key: Some(key),
                grp: (idx + 3) % 7,
                flag,
                tenant: if tenant == "t1" { "t2" } else { "t1" },
            });
        }
        for line in 0..2i64 {
            let amt = ((idx * 13 + line) % 97) as f64;
            let qty = if (idx + line) % 2 == 0 { 0.0 } else { 0.5 };
            let lkey = if messy && (idx * 2 + line) % 1_000 == 7 {
                None
            } else if messy && (idx * 2 + line) % 1_001 == 9 {
                Some(key + 1) // no build row has this key
            } else {
                Some(key)
            };
            lns.push(Ln { key: lkey, amt, qty });
        }
    }
    (hdrs, lns)
}

fn ingest_hdrs(db: &TrajectDb, table: &str, rows: &[Hdr]) {
    let keys: Vec<Option<i64>> = rows.iter().map(|r| r.key).collect();
    let grps: Vec<Option<i64>> = rows.iter().map(|r| Some(r.grp)).collect();
    let flags: Vec<Option<String>> = rows.iter().map(|r| Some(r.flag.to_string())).collect();
    let tenants: Vec<Option<String>> = rows.iter().map(|r| Some(r.tenant.to_string())).collect();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            table,
            rows.len(),
            vec![
                int_col("h_key", &keys),
                int_col("h_grp", &grps),
                str_col("h_flag", &flags),
                str_col("h_tenant", &tenants),
            ],
        )
        .unwrap();
}

fn ingest_lns(db: &TrajectDb, table: &str, rows: &[Ln]) {
    let keys: Vec<Option<i64>> = rows.iter().map(|r| r.key).collect();
    let amts: Vec<f64> = rows.iter().map(|r| r.amt).collect();
    let qtys: Vec<f64> = rows.iter().map(|r| r.qty).collect();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            table,
            rows.len(),
            vec![int_col("l_key", &keys), f64_col("l_amt", &amts), f64_col("l_qty", &qtys)],
        )
        .unwrap();
}

/// Builds `hdr{sfx}_cp` / `ln{sfx}_cp` (one segment per key range) and `hdr{sfx}_ov` /
/// `ln{sfx}_ov` (the same rows in two segments with overlapping ranges). Returns all rows.
fn build_partitioned_tables(db: &TrajectDb, sfx: &str, messy: bool) -> (Vec<Hdr>, Vec<Ln>) {
    for layout in ["cp", "ov"] {
        db.query(&format!(
            "CREATE TABLE hdr{sfx}_{layout} (h_key Nullable(Int64), h_grp Int64, h_flag String, h_tenant String) ENGINE = MergeTree() ORDER BY h_grp"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE ln{sfx}_{layout} (l_key Nullable(Int64), l_amt Float64, l_qty Float64) ENGINE = MergeTree ORDER BY tuple()"
        ))
        .unwrap();
    }
    let mut all_h = Vec::new();
    let mut all_l = Vec::new();
    for p in 0..PARTS {
        let (h, l) = partition_rows(p, messy);
        ingest_hdrs(db, &format!("hdr{sfx}_cp"), &h);
        ingest_lns(db, &format!("ln{sfx}_cp"), &l);
        all_h.extend(h);
        all_l.extend(l);
    }
    for parity in 0..2usize {
        let h: Vec<Hdr> = all_h.iter().enumerate().filter(|(n, _)| n % 2 == parity).map(|(_, r)| r.clone()).collect();
        let l: Vec<Ln> = all_l.iter().enumerate().filter(|(n, _)| n % 2 == parity).map(|(_, r)| r.clone()).collect();
        ingest_hdrs(db, &format!("hdr{sfx}_ov"), &h);
        ingest_lns(db, &format!("ln{sfx}_ov"), &l);
    }
    (all_h, all_l)
}

/// `(header, line)` pairs of the inner join on the key, optionally limited to tenant `t1`.
fn joined<'a>(hdrs: &'a [Hdr], lns: &'a [Ln], t1_only: bool) -> Vec<(&'a Hdr, &'a Ln)> {
    let mut by_key: HashMap<i64, Vec<&Hdr>> = HashMap::new();
    for h in hdrs {
        if let Some(k) = h.key
            && (!t1_only || h.tenant == "t1")
        {
            by_key.entry(k).or_default().push(h);
        }
    }
    let mut out = Vec::new();
    for l in lns {
        if let Some(k) = l.key
            && let Some(hs) = by_key.get(&k)
        {
            for h in hs {
                out.push((*h, l));
            }
        }
    }
    out
}

fn expected_top_keys(pairs: &[(&Hdr, &Ln)], limit: usize) -> Vec<Vec<JsonValue>> {
    let mut sums: BTreeMap<(i64, i64), f64> = BTreeMap::new();
    for (h, l) in pairs {
        if h.flag == "X" {
            continue;
        }
        *sums.entry((l.key.unwrap(), h.grp)).or_default() += l.amt * (1.0 - l.qty);
    }
    let mut rows: Vec<((i64, i64), f64)> = sums.into_iter().collect();
    rows.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.0.cmp(&b.0.0)).then(a.0.1.cmp(&b.0.1)));
    rows.truncate(limit);
    rows.into_iter().map(|((k, g), s)| vec![i(k), f(s), i(g)]).collect()
}

fn expected_by_group_name(pairs: &[(&Hdr, &Ln)]) -> Vec<Vec<JsonValue>> {
    let mut agg: BTreeMap<String, (f64, i64)> = BTreeMap::new();
    for (h, l) in pairs {
        if h.flag != "A" {
            continue;
        }
        let e = agg.entry(format!("g{}", h.grp)).or_default();
        e.0 += l.amt;
        e.1 += 1;
    }
    agg.into_iter().map(|(n, (s, c))| vec![JsonValue::String(n), f(s), i(c)]).collect()
}

fn expected_total(pairs: &[(&Hdr, &Ln)]) -> Vec<Vec<JsonValue>> {
    let (mut s, mut c) = (0.0f64, 0i64);
    for (h, l) in pairs {
        if h.flag == "X" {
            continue;
        }
        s += l.amt * l.qty;
        c += 1;
    }
    vec![vec![f(s), i(c)]]
}

fn check_partitioned(db: &TrajectDb, sfx: &str, hdrs: &[Hdr], lns: &[Ln]) {
    for (role, t1_only) in [(None, false), (Some("reader"), true)] {
        let pairs = joined(hdrs, lns, t1_only);
        for layout in ["cp", "ov"] {
            let h = format!("hdr{sfx}_{layout}");
            let l = format!("ln{sfx}_{layout}");
            let label = format!("{h} role={role:?}");
            let top = run(
                db,
                &format!(
                    "SELECT l_key, SUM(l_amt * (1 - l_qty)) AS rev, h_grp FROM {h}, {l} \
                     WHERE l_key = h_key AND h_flag <> 'X' GROUP BY l_key, h_grp \
                     ORDER BY rev DESC, l_key, h_grp LIMIT 25"
                ),
                role,
            );
            assert_rows(&top, &expected_top_keys(&pairs, 25), &format!("{label} top keys"));
            let by_name = run(
                db,
                &format!(
                    "SELECT g_name, SUM(l_amt) AS s, COUNT(*) AS c FROM grp_dim, {h}, {l} \
                     WHERE g_id = h_grp AND h_key = l_key AND h_flag = 'A' \
                     GROUP BY g_name ORDER BY g_name"
                ),
                role,
            );
            assert_rows(&by_name, &expected_by_group_name(&pairs), &format!("{label} by group"));
            let total = run(
                db,
                &format!(
                    "SELECT SUM(l_amt * l_qty) AS s, COUNT(*) AS c FROM {h}, {l} \
                     WHERE h_key = l_key AND h_flag <> 'X'"
                ),
                role,
            );
            assert_rows(&total, &expected_total(&pairs), &format!("{label} total"));
        }
    }
}

#[test]
fn join_over_thin_range_partitions_matches_direct_computation() {
    let dir = temp_dir("thin_partitions");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE grp_dim (g_id Int64, g_name String) ENGINE = MergeTree() ORDER BY g_id")
        .unwrap();
    let gids: Vec<Option<i64>> = (0..7).map(Some).collect();
    let gnames: Vec<Option<String>> = (0..7).map(|g| Some(format!("g{g}"))).collect();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            "grp_dim",
            7,
            vec![int_col("g_id", &gids), str_col("g_name", &gnames)],
        )
        .unwrap();
    create_reader_role(&db);

    // Unique keys, no NULLs.
    let (h, l) = build_partitioned_tables(&db, "_u", false);
    // Duplicate build keys, NULL keys on both sides, probe keys without a build row.
    let (hm, lm) = build_partitioned_tables(&db, "_m", true);
    for t in ["hdr_u_cp", "hdr_u_ov", "hdr_m_cp", "hdr_m_ov"] {
        create_policy(&db, &format!("p_{t}"), t, "h_tenant", "t1");
    }
    check_partitioned(&db, "_u", &h, &l);
    check_partitioned(&db, "_m", &hm, &lm);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =============================================================================================
// 2. Dense dimension keys
// =============================================================================================

const DIM_ROWS: i64 = 50_000;

fn dim_class(id: i64) -> String {
    format!("c{}", id % 5)
}

fn dim_tenant(id: i64) -> &'static str {
    if id % 3 == 0 { "t2" } else { "t1" }
}

/// Ingest dimension rows `(key, id)` in the given order: `key` is the stored join key (NULL
/// allowed) and `id` drives the other columns. The key column is Nullable only when a key is
/// NULL, and the table is ordered by `order_by`.
fn ingest_dim(db: &TrajectDb, table: &str, rows: &[(Option<i64>, i64)], order_by: &str) {
    let key_type = if rows.iter().any(|r| r.0.is_none()) {
        "Nullable(Int64)"
    } else {
        "Int64"
    };
    db.query(&format!(
        "CREATE TABLE {table} (p_id {key_type}, p_cls String, p_ten String) ENGINE = MergeTree() ORDER BY {order_by}"
    ))
    .unwrap();
    if rows.is_empty() {
        return;
    }
    let keys: Vec<Option<i64>> = rows.iter().map(|r| r.0).collect();
    let cls: Vec<Option<String>> = rows.iter().map(|r| Some(dim_class(r.1))).collect();
    let ten: Vec<Option<String>> = rows.iter().map(|r| Some(dim_tenant(r.1).to_string())).collect();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            table,
            rows.len(),
            vec![int_col("p_id", &keys), str_col("p_cls", &cls), str_col("p_ten", &ten)],
        )
        .unwrap();
}

fn expected_by_class(
    dim: &[(Option<i64>, i64)],
    fact: &[(Option<i64>, f64)],
    t1_only: bool,
) -> Vec<Vec<JsonValue>> {
    let mut cls_of: HashMap<i64, Vec<String>> = HashMap::new();
    for &(k, id) in dim {
        if let Some(k) = k
            && (!t1_only || dim_tenant(id) == "t1")
        {
            cls_of.entry(k).or_default().push(dim_class(id));
        }
    }
    let mut agg: BTreeMap<String, (f64, i64)> = BTreeMap::new();
    for &(fk, v) in fact {
        if let Some(fk) = fk
            && let Some(cs) = cls_of.get(&fk)
        {
            for c in cs {
                let e = agg.entry(c.clone()).or_default();
                e.0 += v;
                e.1 += 1;
            }
        }
    }
    agg.into_iter().map(|(c, (s, n))| vec![JsonValue::String(c), f(s), i(n)]).collect()
}

#[test]
fn join_on_dense_dimension_keys_matches_direct_computation() {
    let dir = temp_dir("dense_dimension");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    create_reader_role(&db);

    let dense: Vec<(Option<i64>, i64)> = (1..=DIM_ROWS).map(|id| (Some(id), id)).collect();
    let holes: Vec<(Option<i64>, i64)> =
        (1..=DIM_ROWS).filter(|id| id % 10 != 0).map(|id| (Some(id), id)).collect();
    let reversed: Vec<(Option<i64>, i64)> = (1..=DIM_ROWS).rev().map(|id| (Some(id), id)).collect();
    let with_null: Vec<(Option<i64>, i64)> = (1..=DIM_ROWS)
        .map(|id| (if id % 1_000 == 0 { None } else { Some(id) }, id))
        .collect();
    let empty: Vec<(Option<i64>, i64)> = Vec::new();
    // `(table, rows, ORDER BY)`: the dense and holed dimensions are stored in key order; the
    // reversed one is ordered by a non-key column so its descending key order is kept.
    #[allow(clippy::type_complexity)]
    let dims: Vec<(&str, &Vec<(Option<i64>, i64)>, &str)> = vec![
        ("dim_dense", &dense, "p_id"),
        ("dim_holes", &holes, "p_id"),
        ("dim_reversed", &reversed, "p_cls"),
        ("dim_null_key", &with_null, "p_cls"),
        ("dim_empty", &empty, "p_id"),
    ];
    for (t, rows, order_by) in &dims {
        ingest_dim(&db, t, rows, order_by);
    }
    create_policy(&db, "p_dim_dense", "dim_dense", "p_ten", "t1");

    db.query("CREATE TABLE dim_fact (f_part Nullable(Int64), f_v Float64) ENGINE = MergeTree ORDER BY tuple()")
        .unwrap();
    let fact: Vec<(Option<i64>, f64)> = (0..200_000i64)
        .map(|j| {
            let k = if j % 997 == 3 { None } else { Some((j * 7_919) % (DIM_ROWS + 50)) };
            (k, (j % 31) as f64 * 0.5)
        })
        .collect();
    let fk: Vec<Option<i64>> = fact.iter().map(|r| r.0).collect();
    let fv: Vec<f64> = fact.iter().map(|r| r.1).collect();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            "dim_fact",
            fact.len(),
            vec![int_col("f_part", &fk), f64_col("f_v", &fv)],
        )
        .unwrap();

    for (t, rows, _) in &dims {
        let sql = format!(
            "SELECT p_cls, SUM(f_v) AS s, COUNT(*) AS c FROM {t}, dim_fact \
             WHERE p_id = f_part GROUP BY p_cls ORDER BY p_cls"
        );
        assert_rows(&run(&db, &sql, None), &expected_by_class(rows, &fact, false), t);
    }
    // The policy removes every third dimension row, so the keys left are not dense.
    let sql = "SELECT p_cls, SUM(f_v) AS s, COUNT(*) AS c FROM dim_dense, dim_fact \
               WHERE p_id = f_part GROUP BY p_cls ORDER BY p_cls";
    assert_rows(
        &run(&db, sql, Some("reader")),
        &expected_by_class(&dense, &fact, true),
        "dim_dense as reader",
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =============================================================================================
// 3. Dimension-only group-bys with NULL group values
// =============================================================================================

const GDIM_ROWS: i64 = 3_000;

type GroupKey3 = (Option<String>, String, Option<i64>);

fn gdim_row(id: i64) -> (Option<String>, String, Option<i64>, i64) {
    let brand = if id % 7 == 0 { None } else { Some(format!("Brand#{}", id % 5)) };
    // Mixed lengths, an empty string and a non-ASCII value.
    let types = ["MED BOX", "SM CASE", "", "LG PACK", "émbal", "MED BAG"];
    let ty = types[(id % 6) as usize].to_string();
    let size = if id % 11 == 0 { None } else { Some(id % 9 - 4) };
    // 120 `(type, class)` combinations, enough for the sort to precompute its keys.
    let cls = id % 40;
    (brand, ty, size, cls)
}

/// `(f_g, f_s, f_amt)` fact rows.
fn gfact_rows() -> Vec<(i64, i64, f64)> {
    (0..60_000i64)
        .map(|j| (1 + (j * 31) % GDIM_ROWS, (j * 17) % 211, (j % 13) as f64 * 0.25))
        .collect()
}

fn opt_str(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::Null => None,
        JsonValue::String(s) => Some(s.clone()),
        other => panic!("expected a string or NULL, got {other:?}"),
    }
}

fn opt_int(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Null => None,
        JsonValue::Int(x) => Some(*x),
        JsonValue::Float(x) if x.fract() == 0.0 => Some(*x as i64),
        other => panic!("expected an integer or NULL, got {other:?}"),
    }
}

#[test]
fn dimension_group_by_with_null_groups_matches_direct_computation() {
    let dir = temp_dir("dimension_group_by");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE gdim (g_id Int64, g_brand Nullable(String), g_type String, g_size Nullable(Int64), g_cls Int64) ENGINE = MergeTree() ORDER BY g_id",
    )
    .unwrap();
    // Two segments, so the column's dictionary comes from two separately encoded parts that
    // hold the same strings.
    for (lo, hi) in [(1, GDIM_ROWS / 2), (GDIM_ROWS / 2 + 1, GDIM_ROWS)] {
        let ids: Vec<i64> = (lo..=hi).collect();
        let rows: Vec<_> = ids.iter().map(|&id| gdim_row(id)).collect();
        db.custom_tables()
            .ingest_columnar_segment_no_wal(
                "gdim",
                ids.len(),
                vec![
                    int_col("g_id", &ids.iter().map(|&v| Some(v)).collect::<Vec<_>>()),
                    str_col("g_brand", &rows.iter().map(|r| r.0.clone()).collect::<Vec<_>>()),
                    str_col("g_type", &rows.iter().map(|r| Some(r.1.clone())).collect::<Vec<_>>()),
                    int_col("g_size", &rows.iter().map(|r| r.2).collect::<Vec<_>>()),
                    int_col("g_cls", &rows.iter().map(|r| Some(r.3)).collect::<Vec<_>>()),
                ],
            )
            .unwrap();
    }
    db.query("CREATE TABLE gfact (f_g Int64, f_s Int64, f_amt Float64) ENGINE = MergeTree() ORDER BY f_s")
        .unwrap();
    let fact = gfact_rows();
    db.custom_tables()
        .ingest_columnar_segment_no_wal(
            "gfact",
            fact.len(),
            vec![
                int_col("f_g", &fact.iter().map(|r| Some(r.0)).collect::<Vec<_>>()),
                int_col("f_s", &fact.iter().map(|r| Some(r.1)).collect::<Vec<_>>()),
                f64_col("f_amt", &fact.iter().map(|r| r.2).collect::<Vec<_>>()),
            ],
        )
        .unwrap();

    // Direct computation.
    let mut distinct3: HashMap<GroupKey3, HashSet<i64>> = HashMap::new();
    let mut sum2: HashMap<(Option<String>, Option<i64>), f64> = HashMap::new();
    let mut distinct_cls: HashMap<(String, i64), HashSet<i64>> = HashMap::new();
    for &(g, s, amt) in &fact {
        let (brand, ty, size, cls) = gdim_row(g);
        distinct3.entry((brand.clone(), ty.clone(), size)).or_default().insert(s);
        *sum2.entry((brand, size)).or_default() += amt;
        distinct_cls.entry((ty, cls)).or_default().insert(s);
    }

    // Three group columns with NULLs, ordered by the count and then by every group column.
    // Compared as a multiset (the NULL placement of the ORDER BY is not under test here), and
    // the order must repeat exactly on a second run.
    let sql3 = "SELECT g_brand, g_type, g_size, COUNT(DISTINCT f_s) AS cnt FROM gfact, gdim \
                WHERE g_id = f_g GROUP BY g_brand, g_type, g_size \
                ORDER BY cnt DESC, g_brand, g_type, g_size";
    let got3 = run(&db, sql3, None);
    assert_eq!(got3, run(&db, sql3, None), "repeat run keeps the order");
    let mut got3_keys: Vec<(GroupKey3, i64)> = got3
        .iter()
        .map(|r| {
            let ty = opt_str(&r[1]).expect("g_type is never NULL");
            ((opt_str(&r[0]), ty, opt_int(&r[2])), opt_int(&r[3]).unwrap())
        })
        .collect();
    let mut want3: Vec<(GroupKey3, i64)> =
        distinct3.into_iter().map(|(k, v)| (k, v.len() as i64)).collect();
    got3_keys.sort();
    want3.sort();
    assert_eq!(got3_keys, want3, "three-column group-by with NULL groups");
    // Rows are non-increasing in the leading count.
    for w in got3.windows(2) {
        assert!(opt_int(&w[0][3]) >= opt_int(&w[1][3]), "ORDER BY cnt DESC");
    }

    // Two group columns with NULLs and a SUM.
    let sql2 = "SELECT g_brand, g_size, SUM(f_amt) AS s FROM gfact, gdim WHERE g_id = f_g \
                GROUP BY g_brand, g_size ORDER BY g_brand DESC, g_size";
    let got2 = run(&db, sql2, None);
    assert_eq!(got2, run(&db, sql2, None), "repeat run keeps the order");
    #[allow(clippy::type_complexity)]
    let mut got2_rows: Vec<((Option<String>, Option<i64>), u64)> = got2
        .iter()
        .map(|r| {
            let s = match &r[2] {
                JsonValue::Float(x) => *x,
                JsonValue::Int(x) => *x as f64,
                other => panic!("SUM must be numeric, got {other:?}"),
            };
            ((opt_str(&r[0]), opt_int(&r[1])), s.to_bits())
        })
        .collect();
    #[allow(clippy::type_complexity)]
    let mut want2: Vec<((Option<String>, Option<i64>), u64)> =
        sum2.into_iter().map(|(k, v)| (k, v.to_bits())).collect();
    got2_rows.sort();
    want2.sort();
    assert_eq!(got2_rows, want2, "two-column group-by with NULL groups");

    // No NULL in the ORDER BY columns: the full order is checked, including ties on the count.
    let sql_ord = "SELECT g_type, g_cls, COUNT(DISTINCT f_s) AS cnt FROM gfact, gdim \
                   WHERE g_id = f_g GROUP BY g_type, g_cls ORDER BY cnt DESC, g_type, g_cls";
    let mut want_ord: Vec<(String, i64, i64)> = distinct_cls
        .into_iter()
        .map(|((t, c), v)| (t, c, v.len() as i64))
        .collect();
    want_ord.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1)));
    let want_ord: Vec<Vec<JsonValue>> = want_ord
        .into_iter()
        .map(|(t, c, n)| vec![JsonValue::String(t), i(c), i(n)])
        .collect();
    assert_rows(&run(&db, sql_ord, None), &want_ord, "ordered group-by");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn left_join_count_right_low_cardinality_nullable_skips_nulls() {
    let dir = temp_dir("lj_lc_nullable");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE u_lc (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "CREATE TABLE o_lc (uid Int64, note LowCardinality(Nullable(String))) ENGINE = MergeTree ORDER BY uid",
    )
    .unwrap();
    db.query("CREATE TABLE o_null (uid Int64, note Nullable(String)) ENGINE = MergeTree ORDER BY uid")
        .unwrap();

    db.query("INSERT INTO u_lc VALUES (1), (2), (3)").unwrap();
    db.query("INSERT INTO o_lc VALUES (1, NULL), (2, 'ok'), (2, NULL)")
        .unwrap();
    db.query("INSERT INTO o_null VALUES (1, NULL), (2, 'ok'), (2, NULL)")
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("u_lc").unwrap();
            db.custom_tables().flush_table("o_lc").unwrap();
            db.custom_tables().flush_table("o_null").unwrap();
        }
        let expected = vec![
            vec![i(1), i(0)],
            vec![i(2), i(1)],
            vec![i(3), i(0)],
        ];
        // Positive control on plain Nullable(String).
        let ctrl = run(
            &db,
            "SELECT u_lc.id, COUNT(o_null.note) AS c FROM u_lc LEFT JOIN o_null ON u_lc.id = o_null.uid GROUP BY u_lc.id ORDER BY u_lc.id",
            None,
        );
        assert_rows(&ctrl, &expected, &format!("{phase} Nullable(String) control"));

        // Target: LowCardinality(Nullable(String)) must produce identical counts on both the
        // standalone vectorized LEFT JOIN COUNT fast path (no ORDER BY) and the ORDER BY path.
        let mut lc_fast = run(
            &db,
            "SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id",
            None,
        );
        lc_fast.sort_by_key(|r| r[0].as_i64().unwrap());
        assert_rows(&lc_fast, &expected, &format!("{phase} LowCardinality(Nullable(String)) fast"));

        let lc = run(
            &db,
            "SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id ORDER BY u_lc.id",
            None,
        );
        assert_rows(&lc, &expected, &format!("{phase} LowCardinality(Nullable(String)) ordered"));

        // Histogram wrapper form must also match.
        let hist = run(
            &db,
            "SELECT c, COUNT(*) FROM (SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id) GROUP BY c ORDER BY c",
            None,
        );
        assert_rows(
            &hist,
            &[vec![i(0), i(2)], vec![i(1), i(1)]],
            &format!("{phase} histogram wrapper"),
        );
    }

    // Level-2 vs level-3 determinism check on flushed segments:
    // At level 2, prior-release behavior treated LowCardinality(Nullable(String)) as non-nullable
    // inside `compute_ctseg_left_join_key_counts`; at level 3, NULLs are skipped.
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let mut l2_lc = run(
            &db,
            "SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id",
            None,
        );
        l2_lc.sort_by_key(|r| r[0].as_i64().unwrap());
        assert_rows(
            &l2_lc,
            &[vec![i(1), i(1)], vec![i(2), i(2)], vec![i(3), i(0)]],
            "level-2 LEFT JOIN COUNT(LowCardinality(Nullable(String))) preserves v1.13.2",
        );
        let l2_hist = run(
            &db,
            "SELECT c, COUNT(*) FROM (SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id) GROUP BY c ORDER BY c",
            None,
        );
        assert_rows(
            &l2_hist,
            &[vec![i(0), i(1)], vec![i(1), i(1)], vec![i(2), i(1)]],
            "level-2 LEFT JOIN histogram preserves v1.13.2",
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let mut l3_lc = run(
            &db,
            "SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id",
            None,
        );
        l3_lc.sort_by_key(|r| r[0].as_i64().unwrap());
        assert_rows(
            &l3_lc,
            &[vec![i(1), i(0)], vec![i(2), i(1)], vec![i(3), i(0)]],
            "level-3 LEFT JOIN COUNT(LowCardinality(Nullable(String))) skips NULLs",
        );
        let l3_hist = run(
            &db,
            "SELECT c, COUNT(*) FROM (SELECT u_lc.id, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id) GROUP BY c ORDER BY c",
            None,
        );
        assert_rows(
            &l3_hist,
            &[vec![i(0), i(2)], vec![i(1), i(1)]],
            "level-3 LEFT JOIN histogram skips NULLs",
        );
    }

    // Standalone single-node migrations (outside Multi-Raft) must also run at level 3 and skip
    // NULLs in LowCardinality(Nullable(String)).
    let mig_dir = dir.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(
        mig_dir.join("001_lc_left_join_count.sql"),
        "CREATE TABLE lc_mig_out (target_id Int64) ENGINE = MergeTree ORDER BY target_id;\n\
         INSERT INTO lc_mig_out VALUES (1), (2), (3);\n\
         DELETE FROM lc_mig_out WHERE target_id IN (SELECT uid_out FROM (SELECT u_lc.id AS uid_out, COUNT(o_lc.note) AS c FROM u_lc LEFT JOIN o_lc ON u_lc.id = o_lc.uid GROUP BY u_lc.id) AS sub WHERE sub.c = 0);\n",
    )
    .unwrap();
    let mig_records = db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert_eq!(mig_records.len(), 1, "expected 1 migration applied");
    let mig_rows = run(&db, "SELECT target_id FROM lc_mig_out ORDER BY target_id", None);
    assert_rows(
        &mig_rows,
        &[vec![i(2)]],
        "standalone migration LEFT JOIN COUNT(LowCardinality(Nullable(String))) skips NULLs",
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
