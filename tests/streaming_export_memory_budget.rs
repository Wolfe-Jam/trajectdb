//! Regression tests for incremental query memory-budget enforcement, bounded peak RSS (`VmHWM`)
//! under an address-space cap, and bounded-chunk streaming with response compression across
//! ClickHouse HTTP, REST SQL, Parquet, and Arrow Flight export paths.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;
use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
use trajectdb::query::parser::parse_query;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::decode_http_native_blocks;
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::{DbConfig, TrajectDb};

use super::clickhouse_native;

const HWM_CHILD_ENV: &str = "TDB_EXPORT_BUDGET_HWM_CHILD_DIR";
const HWM_2M_CHILD_ENV: &str = "TDB_EXPORT_BUDGET_2M_CHILD_DIR";
const HUGE_LIMIT_CHILD_ENV: &str = "TDB_EXPORT_BUDGET_HUGE_LIMIT_CHILD_DIR";

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_export_budget_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..pos]).unwrap_or("").trim();
        let hex_only = size_str.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(hex_only, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if sz == 0 {
            break;
        }
        if data.len() < sz {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

fn http_call_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, BTreeMap<String, String>, Vec<u8>, bool) {
    let mut stream = TcpStream::connect(addr).expect("connect http server");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response header terminator");
    let head_str = std::str::from_utf8(&raw[..sep]).unwrap();
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_raw = &raw[sep + 4..];
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let decoded = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    (status, headers, decoded, is_chunked)
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, BTreeMap<String, String>, Vec<u8>, bool) {
    http_call_with_headers(addr, method, path, &[], body)
}

fn populate_custom_table(
    db: &TrajectDb,
    table: &str,
    segments: usize,
    rows_per_seg: usize,
    payload_len: usize,
) {
    db.query(&format!(
        "CREATE TABLE {table} (id Int64, group_id Int64, label String, payload String) \
         ENGINE = MergeTree ORDER BY id"
    ))
    .expect("create custom table");
    let pad = "x".repeat(payload_len);
    for seg in 0..segments {
        let mut batch: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(rows_per_seg);
        for i in 0..rows_per_seg {
            let id = (seg * rows_per_seg + i) as i64;
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("group_id".into(), JsonValue::Int(id % 64));
            row.insert("label".into(), JsonValue::String(format!("row-{id:08}")));
            row.insert("payload".into(), JsonValue::String(format!("{id:08}:{pad}")));
            batch.push(row);
        }
        db.custom_tables()
            .insert_rows(table, batch)
            .expect("insert custom rows");
        db.custom_tables()
            .flush_table(table)
            .expect("flush custom table");
    }
}

fn populate_two_col_table(
    db: &TrajectDb,
    table: &str,
    segments: usize,
    rows_per_seg: usize,
    payload_len: usize,
) {
    db.query(&format!(
        "CREATE TABLE {table} (id Int64, payload String) ENGINE = MergeTree ORDER BY id"
    ))
    .expect("create two-col custom table");
    let pad = "p".repeat(payload_len);
    for seg in 0..segments {
        let mut batch: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(rows_per_seg);
        for i in 0..rows_per_seg {
            let id = (seg * rows_per_seg + i) as i64;
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("payload".into(), JsonValue::String(format!("{id:08}:{pad}")));
            batch.push(row);
        }
        db.custom_tables()
            .insert_rows(table, batch)
            .expect("insert two-col rows");
        db.custom_tables()
            .flush_table(table)
            .expect("flush two-col table");
    }
}

#[cfg(target_os = "linux")]
fn proc_status_kb(field: &str) -> Option<u64> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[test]
fn custom_table_export_enforces_memory_budget_across_all_wire_paths() {
    let dir = make_temp_dir("wire_paths");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        // 40,000 rows x ~170B payload across 4 segments (~40+ MB materialized as RowMaps).
        populate_custom_table(&db, "export_events", 4, 10_000, 160);
    }

    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 2 * 1024 * 1024; // 2 MiB budget
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Unordered full scan MUST fail with ResourceExhausted (not bypass the budget!).
    let err_plain = db
        .query("SELECT * FROM export_events")
        .expect_err("unordered full custom-table scan over 2 MiB budget must fail");
    assert!(
        matches!(err_plain, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err_plain:?}"
    );
    assert!(
        err_plain.to_string().contains("max_query_memory_bytes"),
        "unexpected error: {err_plain}"
    );

    // 2. Ordered full scan MUST fail cleanly and release all temporary reservations.
    let qctx = QueryExecutionContext::new(None, 2 * 1024 * 1024, None);
    let err_ord = execute_statement_with_ctx(
        &db,
        parse_query("SELECT * FROM export_events ORDER BY id").unwrap(),
        None,
        "budget_ord",
        &qctx,
    )
    .expect_err("ordered full custom-table scan over 2 MiB budget must fail");
    assert!(
        matches!(err_ord, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err_ord:?}"
    );
    assert_eq!(
        qctx.used_bytes.load(Ordering::Relaxed),
        0,
        "failed scan must release all reserved query memory"
    );

    // 3. Single-column typed fast path MUST also enforce max_query_memory_bytes.
    let tight_ctx = QueryExecutionContext::new(None, 512 * 1024, None);
    let err_single = execute_statement_with_ctx(
        &db,
        parse_query("SELECT id FROM export_events").unwrap(),
        None,
        "budget_single",
        &tight_ctx,
    )
    .expect_err("single-column typed scan over 512 KiB budget must fail");
    assert!(
        matches!(err_single, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted, got {err_single:?}"
    );
    assert_eq!(tight_ctx.used_bytes.load(Ordering::Relaxed), 0);

    // 4. Live HTTP server: ClickHouse HTTP, REST SQL, Parquet export, and Arrow Flight.
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    for fmt in [
        "TabSeparated",
        "Native",
        "JSONEachRow",
        "CSV",
        "JSON",
        "Pretty",
    ] {
        let sql = format!("SELECT * FROM export_events FORMAT {fmt}");
        let (_, hdrs, body_bytes, _) = http_call(&http.addr, "POST", "/", sql.as_bytes());
        let body = String::from_utf8_lossy(&body_bytes);
        assert_eq!(
            hdrs.get("x-clickhouse-exception-code").map(String::as_str),
            Some("241"),
            "ClickHouse HTTP {fmt} must return exception code 241, body={body}"
        );
        assert!(
            body.contains("Code: 241"),
            "ClickHouse HTTP {fmt} body missing Code: 241: {body}"
        );
    }

    let (st_rest, _, body_rest, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT * FROM export_events"}"#,
    );
    assert_eq!(
        st_rest,
        429,
        "REST /api/v1/query over budget must return HTTP 429, body={}",
        String::from_utf8_lossy(&body_rest)
    );

    let (st_pq, _, body_pq, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/export/parquet",
        br#"{"query":"SELECT * FROM export_events"}"#,
    );
    assert_eq!(
        st_pq,
        429,
        "Parquet export over budget must return HTTP 429, body={}",
        String::from_utf8_lossy(&body_pq)
    );

    let (st_fl, _, body_fl, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/flight/query",
        br#"{"query":"SELECT * FROM export_events"}"#,
    );
    assert_eq!(
        st_fl,
        429,
        "Flight HTTP export over budget must return HTTP 429, body={}",
        String::from_utf8_lossy(&body_fl)
    );

    // 5. Controls MUST continue to succeed cleanly under the same 2 MiB budget.
    let cnt = db.query("SELECT count() FROM export_events").unwrap();
    assert_eq!(cnt.rows[0][0].as_i64(), Some(40_000));

    let sum = db.query("SELECT sum(group_id) FROM export_events").unwrap();
    assert!(sum.rows[0][0].as_i64().unwrap_or(0) > 0);

    let lim = db
        .query("SELECT * FROM export_events LIMIT 10")
        .expect("LIMIT 10 control must fit in 2 MiB budget");
    assert_eq!(lim.rows.len(), 10);

    let (st_ch_ok, _, body_ch_ok, _) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id, label FROM export_events LIMIT 10 FORMAT TabSeparated",
    );
    assert_eq!(st_ch_ok, 200);
    assert_eq!(String::from_utf8_lossy(&body_ch_ok).lines().count(), 10);

    let (st_rest_ok, _, _, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT * FROM export_events LIMIT 10"}"#,
    );
    assert_eq!(st_rest_ok, 200);
}

#[test]
fn incremental_operators_enforce_memory_budget_past_predecode_lower_bound() {
    let dir = make_temp_dir("incremental_ops");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        // 1. Wide-payload single segment: 8,000 rows x 2 cols -> pre-decode lower bound is
        //    8,000 * (32 + 2*48) = ~0.98 MiB (< 4 MiB budget), while real row payloads are
        //    ~9.4 MiB (> 4 MiB budget) -> genuinely reaches incremental chunked-decode accounting.
        populate_two_col_table(&db, "wide_chunk_tbl", 1, 8_000, 1_024);
        // 2. Projection amplification source: 2,000 rows x 512 B (~2.47 MiB scan including
        //    BTreeMap leaf nodes fits in 3 MiB), while 6x concat projection (~6.12 MiB) genuinely
        //    trips projection accounting.
        populate_two_col_table(&db, "proj_src", 1, 2_000, 512);
        // 3. DISTINCT source: 2,000 distinct rows x 1,200 B (~3.79 MiB scan including BTreeMap
        //    leaf nodes fits in 4.30 MiB; projection releases scan down to ~2.46 MiB), while
        //    DISTINCT key HashSet (~2.57 MiB on top of ~2.46 MiB projected rows = ~5.02 MiB)
        //    genuinely trips DISTINCT accounting.
        populate_two_col_table(&db, "dist_src", 1, 2_000, 1_200);
        // 4. UNION ALL halves: each 2,000 rows x 1,200 B (~3.79 MiB scan including BTreeMap leaf
        //    nodes) fits individually in 4.30 MiB, while merge_set_op_results holds both projected
        //    branches simultaneously (2 x ~2.46 MiB = ~4.92 MiB > 4.30 MiB).
        populate_two_col_table(&db, "union_a", 1, 2_000, 1_200);
        populate_two_col_table(&db, "union_b", 1, 2_000, 1_200);
    }

    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_ms = None;
    let db = TrajectDb::open(cfg).unwrap();

    // (a) Incremental chunked-decode path (past pre-decode lower bound!)
    {
        let qctx = QueryExecutionContext::new(None, 4 * 1024 * 1024, None);
        let err = execute_statement_with_ctx(
            &db,
            parse_query("SELECT id, payload FROM wide_chunk_tbl").unwrap(),
            None,
            "inc_chunk",
            &qctx,
        )
        .expect_err("wide single-segment scan must trip incremental chunked-decode budget");
        assert!(matches!(err, DbError::ResourceExhausted(_)), "{err:?}");
        assert!(
            !err.to_string().contains("before decoding"),
            "must pass pre-decode lower bound and trip incremental decode, got: {err}"
        );
        assert_eq!(qctx.used_bytes.load(Ordering::Relaxed), 0);
    }

    // (b) Projection amplification path (scan fits; projection trips!)
    {
        let budget = 3 * 1024 * 1024;
        let ok_ctx = QueryExecutionContext::new(None, budget, None);
        let ctrl = execute_statement_with_ctx(
            &db,
            parse_query("SELECT id, payload FROM proj_src").unwrap(),
            None,
            "proj_ctrl",
            &ok_ctx,
        )
        .expect("plain scan of proj_src must fit in 3 MiB budget");
        assert_eq!(ctrl.rows.len(), 2_000);
        assert_eq!(ok_ctx.used_bytes.load(Ordering::Relaxed), 0);

        let proj_ctx = QueryExecutionContext::new(None, budget, None);
        let err = execute_statement_with_ctx(
            &db,
            parse_query(
                "SELECT id, concat(payload, payload, payload, payload, payload, payload) AS wide \
                 FROM proj_src",
            )
            .unwrap(),
            None,
            "proj_over",
            &proj_ctx,
        )
        .expect_err("amplifying projection over 3 MiB budget must fail in projection");
        assert!(matches!(err, DbError::ResourceExhausted(_)), "{err:?}");
        assert!(
            !err.to_string().contains("before decoding"),
            "must trip inside projection, got: {err}"
        );
        assert_eq!(proj_ctx.used_bytes.load(Ordering::Relaxed), 0);
    }

    // (c) DISTINCT hash-set growth path (scan + projection fit; DISTINCT trips!)
    {
        let budget = 4_400 * 1024;
        let ok_ctx = QueryExecutionContext::new(None, budget, None);
        let ctrl = execute_statement_with_ctx(
            &db,
            parse_query("SELECT id, payload FROM dist_src").unwrap(),
            None,
            "dist_ctrl",
            &ok_ctx,
        )
        .expect("plain scan of dist_src must fit in 4.30 MiB budget");
        assert_eq!(ctrl.rows.len(), 2_000);
        assert_eq!(ok_ctx.used_bytes.load(Ordering::Relaxed), 0);

        let dist_ctx = QueryExecutionContext::new(None, budget, None);
        let err = execute_statement_with_ctx(
            &db,
            parse_query("SELECT DISTINCT id, payload FROM dist_src").unwrap(),
            None,
            "dist_over",
            &dist_ctx,
        )
        .expect_err("DISTINCT over 4.30 MiB budget must fail in DISTINCT hash set");
        assert!(matches!(err, DbError::ResourceExhausted(_)), "{err:?}");
        assert!(
            !err.to_string().contains("before decoding"),
            "must trip inside DISTINCT, got: {err}"
        );
        assert_eq!(dist_ctx.used_bytes.load(Ordering::Relaxed), 0);
    }

    // (d) UNION ALL accumulation path (each branch fits individually; UNION ALL trips!)
    {
        let budget = 4_400 * 1024;
        for tbl in ["union_a", "union_b"] {
            let ok_ctx = QueryExecutionContext::new(None, budget, None);
            let ctrl = execute_statement_with_ctx(
                &db,
                parse_query(&format!("SELECT id, payload FROM {tbl}")).unwrap(),
                None,
                "union_ctrl",
                &ok_ctx,
            )
            .unwrap_or_else(|e| panic!("single branch {tbl} must fit in 4.30 MiB budget: {e}"));
            assert_eq!(ctrl.rows.len(), 2_000);
            assert_eq!(ok_ctx.used_bytes.load(Ordering::Relaxed), 0);
        }

        let u_ctx = QueryExecutionContext::new(None, budget, None);
        let err = execute_statement_with_ctx(
            &db,
            parse_query(
                "SELECT id, payload FROM union_a UNION ALL SELECT id, payload FROM union_b",
            )
            .unwrap(),
            None,
            "union_over",
            &u_ctx,
        )
        .expect_err("UNION ALL exceeding 4.30 MiB budget must fail in set-op merge");
        assert!(matches!(err, DbError::ResourceExhausted(_)), "{err:?}");
        assert!(
            !err.to_string().contains("before decoding"),
            "must trip inside UNION ALL merge, got: {err}"
        );
        assert_eq!(u_ctx.used_bytes.load(Ordering::Relaxed), 0);
    }
}

/// Isolated child runner invoked by [`custom_table_export_fails_early_with_bounded_memory_footprint`]
/// in a fresh OS process (under a 2.5 GiB virtual address-space cap on Linux) so `/proc/self/status`
/// `VmHWM` measures peak RSS growth cleanly without cross-test contamination.
#[test]
fn vmhwm_capped_export_child_runner() {
    let Ok(dir_str) = std::env::var(HWM_CHILD_ENV) else {
        return;
    };
    let mut cfg = DbConfig::new(PathBuf::from(dir_str));
    cfg.enable_query_cache = false;
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 8 * 1024 * 1024; // 8 MiB budget
    let db = TrajectDb::open(cfg).unwrap();

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 2;
    http_cfg.max_queue_depth = Some(32);
    http_cfg.max_connections = Some(64);
    let http = spawn_server_with_config(db, http_cfg).unwrap();

    // Warm up the HTTP worker + SQL parser with a 1-row control before recording baseline VmHWM.
    let (st_warm, _, _, _) = http_call(&http.addr, "POST", "/", b"SELECT 1 FORMAT TabSeparated");
    assert_eq!(st_warm, 200);

    #[cfg(target_os = "linux")]
    let hwm_before_kb = proc_status_kb("VmHWM:").expect("read VmHWM before export");

    // Exercise both unfiltered full exports AND a filtered scan (`WHERE group_id >= 0`) that must
    // open segments, evaluate predicates, and trip incremental chunked-decode accounting.
    for sql in [
        "SELECT * FROM big_export ORDER BY id FORMAT TabSeparated",
        "SELECT * FROM big_export FORMAT Native",
        "SELECT * FROM big_export FORMAT JSONEachRow",
        "SELECT * FROM big_export WHERE group_id >= 0 FORMAT TabSeparated",
    ] {
        let (_, hdrs, body_bytes, _) = http_call(&http.addr, "POST", "/", sql.as_bytes());
        assert_eq!(
            hdrs.get("x-clickhouse-exception-code").map(String::as_str),
            Some("241"),
            "export `{sql}` must fail with ClickHouse code 241, body={}",
            String::from_utf8_lossy(&body_bytes)
        );
    }

    let (st_rest, _, body_rest, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT * FROM big_export"}"#,
    );
    assert_eq!(
        st_rest,
        429,
        "REST export over 8 MiB budget must fail with 429, body={}",
        String::from_utf8_lossy(&body_rest)
    );

    #[cfg(target_os = "linux")]
    {
        let hwm_after_kb = proc_status_kb("VmHWM:").expect("read VmHWM after export");
        let peak_growth_kb = hwm_after_kb.saturating_sub(hwm_before_kb);
        // Peak RSS growth (`VmHWM`) must stay strictly within 4x the 8 MiB query budget (<= 32 MiB),
        // rather than materializing the full 200k-row (> 400 MiB) result set.
        assert!(
            peak_growth_kb <= 32 * 1024,
            "8 MiB capped export grew peak RSS (VmHWM) by {} MiB (before={} KiB, after={} KiB)",
            peak_growth_kb / 1024,
            hwm_before_kb,
            hwm_after_kb
        );
    }

    // Server stays alive and healthy under the address-space limit after rejecting oversized exports.
    let (st_cnt, _, body_cnt, _) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT count() FROM big_export FORMAT TabSeparated",
    );
    assert_eq!(st_cnt, 200);
    assert_eq!(String::from_utf8_lossy(&body_cnt).trim(), "200000");

    let (st_lim, _, body_lim, _) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id FROM big_export LIMIT 10 FORMAT TabSeparated",
    );
    assert_eq!(st_lim, 200);
    assert_eq!(String::from_utf8_lossy(&body_lim).lines().count(), 10);
}

#[test]
fn custom_table_export_fails_early_with_bounded_memory_footprint() {
    let dir = make_temp_dir("bounded_vmhwm");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        // 200,000 rows x 300B payload across 10 segments (20,000 rows/seg): each individual
        // segment's pre-decode lower bound (20,000 * 224 B = 4.48 MB) is BELOW the 8 MiB budget,
        // so workers enter real chunked decoding and trip incremental accounting while unfixed
        // materialization allocates > 400 MiB.
        populate_custom_table(&db, "big_export", 10, 20_000, 300);
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let child_test = "streaming_export_memory_budget::vmhwm_capped_export_child_runner";

    #[cfg(target_os = "linux")]
    let output = Command::new("sh")
        .arg("-c")
        .arg(r#"ulimit -v 2621440 && exec "$1" --exact "$2" --test-threads=1 --nocapture"#)
        .arg("_")
        .arg(&exe)
        .arg(child_test)
        .env("MALLOC_ARENA_MAX", "2")
        .env("RAYON_NUM_THREADS", "2")
        .env("RUST_MIN_STACK", "2097152")
        .env(HWM_CHILD_ENV, &dir.0)
        .output()
        .expect("spawn VmHWM child under 2.5 GiB address-space limit");

    #[cfg(not(target_os = "linux"))]
    let output = Command::new(&exe)
        .args(["--exact", child_test, "--test-threads=1", "--nocapture"])
        .env(HWM_CHILD_ENV, &dir.0)
        .output()
        .expect("spawn VmHWM child");

    assert!(
        output.status.success(),
        "capped child process failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn clickhouse_http_and_rest_stream_large_exports_losslessly_with_compression() {
    let dir = make_temp_dir("streaming_formats");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    // 2,500 rows (> 1,024 streaming threshold) fitting easily in the default 256 MiB budget.
    populate_custom_table(&db, "stream_tbl", 2, 1_250, 32);

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. TabSeparated streams chunked and returns all 2,500 rows.
    let (st, _, body, chunked) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id, label FROM stream_tbl ORDER BY id FORMAT TabSeparated",
    );
    assert_eq!(st, 200);
    assert!(chunked, "large TabSeparated export must use chunked streaming");
    let text = String::from_utf8(body).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2_500);
    assert_eq!(lines[0], "0\trow-00000000");
    assert_eq!(lines[2_499], "2499\trow-00002499");

    // 2. CSVWithNames streams chunked and preserves header + all 2,500 rows.
    let (st, _, body, chunked) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id, label FROM stream_tbl ORDER BY id FORMAT CSVWithNames",
    );
    assert_eq!(st, 200);
    assert!(chunked, "large CSVWithNames export must use chunked streaming");
    let csv_text = String::from_utf8(body).unwrap();
    let csv_lines: Vec<&str> = csv_text.lines().collect();
    assert_eq!(csv_lines.len(), 2_501);
    assert_eq!(csv_lines[0], "id,label");
    assert_eq!(csv_lines[2_500], "2499,\"row-00002499\"");

    // 3. Native streams multi-block chunked and decodes losslessly via decode_http_native_blocks.
    let (st, _, body, chunked) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id, label FROM stream_tbl ORDER BY id FORMAT Native",
    );
    assert_eq!(st, 200);
    assert!(chunked, "large Native export must use chunked multi-block streaming");
    let (cols, decoded_rows) = decode_http_native_blocks(&body).expect("decode streamed Native");
    assert_eq!(cols, vec!["id".to_string(), "label".to_string()]);
    assert_eq!(decoded_rows.len(), 2_500);
    assert_eq!(decoded_rows[0].get("id").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(
        decoded_rows[2_499].get("id").and_then(|v| v.as_i64()),
        Some(2_499)
    );

    // 4. JSON and JSONCompact stream chunked and parse as valid ClickHouse JSON.
    for fmt in ["JSON", "JSONCompact"] {
        let sql = format!("SELECT id, label FROM stream_tbl ORDER BY id FORMAT {fmt}");
        let (st, _, body, chunked) = http_call(&http.addr, "POST", "/", sql.as_bytes());
        assert_eq!(st, 200);
        assert!(chunked, "large {fmt} export must use chunked streaming");
        let parsed = json::parse(std::str::from_utf8(&body).unwrap()).expect("valid JSON");
        assert_eq!(parsed.get("rows").and_then(|v| v.as_i64()), Some(2_500));
        assert_eq!(
            parsed.get("data").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(2_500)
        );
    }

    // 5. REST /api/v1/query streams chunked and parses identically to buffered QueryResult JSON.
    let (st, _, body, chunked) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT id, label FROM stream_tbl ORDER BY id"}"#,
    );
    assert_eq!(st, 200);
    assert!(chunked, "large REST /api/v1/query must use chunked streaming");
    let parsed = json::parse(std::str::from_utf8(&body).unwrap()).expect("valid REST JSON");
    assert_eq!(parsed.get("row_count").and_then(|v| v.as_i64()), Some(2_500));
    assert_eq!(
        parsed.get("rows").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(2_500)
    );

    // 6. Streamed exports preserve `Accept-Encoding: gzip` and `Accept-Encoding: zstd` compression!
    let (st_gz, hdrs_gz, body_gz, chunked_gz) = http_call_with_headers(
        &http.addr,
        "POST",
        "/",
        &[("Accept-Encoding", "gzip")],
        b"SELECT id, label FROM stream_tbl ORDER BY id FORMAT TabSeparated",
    );
    assert_eq!(st_gz, 200);
    assert!(chunked_gz, "gzip TabSeparated export must remain chunked");
    assert_eq!(
        hdrs_gz.get("content-encoding").map(String::as_str),
        Some("gzip")
    );
    assert!(
        hdrs_gz
            .get("vary")
            .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding"))
    );
    let mut gunzipped = String::new();
    flate2::read::MultiGzDecoder::new(body_gz.as_slice())
        .read_to_string(&mut gunzipped)
        .expect("gunzip streamed TabSeparated");
    assert_eq!(gunzipped.lines().count(), 2_500);
    assert_eq!(gunzipped.lines().last(), Some("2499\trow-00002499"));

    let (st_zs, hdrs_zs, body_zs, chunked_zs) = http_call_with_headers(
        &http.addr,
        "POST",
        "/api/v1/query",
        &[("Accept-Encoding", "zstd")],
        br#"{"query":"SELECT id, label FROM stream_tbl ORDER BY id"}"#,
    );
    assert_eq!(st_zs, 200);
    assert!(chunked_zs, "zstd REST /api/v1/query export must remain chunked");
    assert_eq!(
        hdrs_zs.get("content-encoding").map(String::as_str),
        Some("zstd")
    );
    let unzstd = zstd::stream::decode_all(body_zs.as_slice()).expect("decode zstd REST JSON");
    let parsed_zs = json::parse(std::str::from_utf8(&unzstd).unwrap()).expect("valid zstd JSON");
    assert_eq!(
        parsed_zs.get("row_count").and_then(|v| v.as_i64()),
        Some(2_500)
    );

    // 7. Small query control stays buffered with exact X-ClickHouse-Summary.result_bytes.
    let (st, hdrs, body, chunked) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id, label FROM stream_tbl ORDER BY id LIMIT 5 FORMAT JSON",
    );
    assert_eq!(st, 200);
    assert!(!chunked, "small JSON query should remain buffered");
    let summary = json::parse(hdrs.get("x-clickhouse-summary").unwrap()).unwrap();
    assert_eq!(
        summary.get("result_bytes").and_then(|v| v.as_str()),
        Some(body.len().to_string().as_str())
    );
}

#[test]
fn huge_limit_child_runner() {
    let Ok(dir_str) = std::env::var(HUGE_LIMIT_CHILD_ENV) else {
        return;
    };
    let mut cfg = DbConfig::new(PathBuf::from(dir_str));
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 64 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    // Huge user-supplied LIMIT must NEVER pre-allocate an unbounded BinaryHeap or abort.
    // On dev, BinaryHeap::with_capacity(1_000_000_001) exceeds the 2.5 GiB address-space cap.
    let res_huge_lim = db
        .query("SELECT id FROM part_a ORDER BY id LIMIT 1000000000")
        .expect("huge LIMIT on small table must not OOM pre-allocating heap");
    assert_eq!(res_huge_lim.rows.len(), 2_500);
}

#[test]
fn huge_limit_does_not_preallocate_unbounded_heap() {
    let dir = make_temp_dir("huge_limit");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        populate_two_col_table(&db, "part_a", 1, 2_500, 128);
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let child_test = "streaming_export_memory_budget::huge_limit_child_runner";

    #[cfg(target_os = "linux")]
    let output = Command::new("sh")
        .arg("-c")
        .arg(r#"ulimit -v 2621440 && exec "$1" --exact "$2" --test-threads=1 --nocapture"#)
        .arg("_")
        .arg(&exe)
        .arg(child_test)
        .env("MALLOC_ARENA_MAX", "2")
        .env("RAYON_NUM_THREADS", "2")
        .env("RUST_MIN_STACK", "2097152")
        .env(HUGE_LIMIT_CHILD_ENV, &dir.0)
        .output()
        .expect("spawn huge-LIMIT child under 2.5 GiB address-space limit");

    #[cfg(not(target_os = "linux"))]
    let output = Command::new(&exe)
        .args(["--exact", child_test, "--test-threads=1", "--nocapture"])
        .env(HUGE_LIMIT_CHILD_ENV, &dir.0)
        .output()
        .expect("spawn huge-LIMIT child");

    assert!(
        output.status.success(),
        "huge LIMIT child process failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rls_custom_table_predecode_and_budget_do_not_leak_other_tenant_rows() {
    let dir = make_temp_dir("rls_budget_no_leak");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 256 * 1024; // 256 KiB budget
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE shared_ev (id Int64, project_id String, payload String) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let pad = "a".repeat(64);
    for seg in 0..4usize {
        let mut batch = Vec::with_capacity(5_000);
        for i in 0..5_000usize {
            let id = (seg * 5_000 + i) as i64;
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("project_id".into(), JsonValue::String("A".into()));
            row.insert("payload".into(), JsonValue::String(format!("{id:06}:{pad}")));
            batch.push(row);
        }
        db.custom_tables().insert_rows("shared_ev", batch).unwrap();
        db.custom_tables().flush_table("shared_ev").unwrap();
    }
    let mut batch_b = Vec::with_capacity(10);
    for id in 900_000..900_010i64 {
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(id));
        row.insert("project_id".into(), JsonValue::String("B".into()));
        row.insert("payload".into(), JsonValue::String(format!("b:{id}")));
        batch_b.push(row);
    }
    db.custom_tables().insert_rows("shared_ev", batch_b).unwrap();
    db.custom_tables().flush_table("shared_ev").unwrap();

    db.create_role(RoleDef {
        role_name: "role_b".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["shared_ev".to_string()]),
        api_key: Some("k_role_b_rls".into()),
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "role_b_only_shared_ev".into(),
        table_name: "shared_ev".into(),
        role_name: "role_b".into(),
        filter_column: "project_id".into(),
        filter_value: "B".into(),
        created_ns: 1,
    })
    .unwrap();

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 2;
    let http = spawn_server_with_config(db, http_cfg).unwrap();
    let auth = [("X-API-Key", "k_role_b_rls")];

    let assert_no_hidden_counts = |ctx: &str, hdrs: &BTreeMap<String, String>, body: &[u8]| {
        let body_s = String::from_utf8_lossy(body);
        // Strip the nondeterministic wall-clock `elapsed_ms` float before substring checks so
        // IEEE-754 decimal digits (e.g. `0.13845200000000002`) cannot falsely match `"20000"`.
        let check_body = match json::parse(&body_s) {
            Ok(JsonValue::Object(mut obj)) => {
                obj.remove("elapsed_ms");
                JsonValue::Object(obj).to_canonical_string()
            }
            _ => body_s.into_owned(),
        };
        assert!(
            !check_body.contains("20010") && !check_body.contains("20000"),
            "{ctx}: response body leaked hidden row count: {check_body}"
        );
        for (k, v) in hdrs {
            assert!(
                !v.contains("20010") && !v.contains("20000"),
                "{ctx}: response header {k} leaked hidden row count: {v}"
            );
        }
    };

    // Unfiltered SELECT as role_b must succeed (10 visible rows fit in 256 KiB) and leak nothing.
    let (st_rest, hdrs_rest, body_rest, _) = http_call_with_headers(
        &http.addr,
        "POST",
        "/api/v1/query",
        &auth,
        br#"{"query":"SELECT * FROM shared_ev"}"#,
    );
    assert_no_hidden_counts("REST SELECT *", &hdrs_rest, &body_rest);
    assert_eq!(
        st_rest,
        200,
        "role_b REST SELECT * must succeed, body={}",
        String::from_utf8_lossy(&body_rest)
    );
    let parsed = json::parse(std::str::from_utf8(&body_rest).unwrap()).expect("valid JSON");
    assert_eq!(parsed.get("row_count").and_then(|v| v.as_i64()), Some(10));

    let (st_ch, hdrs_ch, body_ch, _) = http_call_with_headers(
        &http.addr,
        "POST",
        "/",
        &auth,
        b"SELECT * FROM shared_ev FORMAT TabSeparated",
    );
    assert_no_hidden_counts("CH SELECT *", &hdrs_ch, &body_ch);
    assert_eq!(
        st_ch,
        200,
        "role_b CH HTTP SELECT * must succeed, body={}",
        String::from_utf8_lossy(&body_ch)
    );
    assert_eq!(String::from_utf8_lossy(&body_ch).lines().count(), 10);

    // User WHERE matching only tenant A rows must return 0 rows and leak nothing about A.
    let (st_rest_w, hdrs_rest_w, body_rest_w, _) = http_call_with_headers(
        &http.addr,
        "POST",
        "/api/v1/query",
        &auth,
        br#"{"query":"SELECT * FROM shared_ev WHERE id < 20000"}"#,
    );
    assert_no_hidden_counts("REST WHERE id < 20000", &hdrs_rest_w, &body_rest_w);
    assert_eq!(
        st_rest_w,
        200,
        "role_b REST WHERE matching only tenant A must return 200, body={}",
        String::from_utf8_lossy(&body_rest_w)
    );
    let parsed_w = json::parse(std::str::from_utf8(&body_rest_w).unwrap()).expect("valid JSON");
    assert_eq!(parsed_w.get("row_count").and_then(|v| v.as_i64()), Some(0));

    let (st_ch_w, hdrs_ch_w, body_ch_w, _) = http_call_with_headers(
        &http.addr,
        "POST",
        "/",
        &auth,
        b"SELECT * FROM shared_ev WHERE id < 20000 FORMAT TabSeparated",
    );
    assert_no_hidden_counts("CH WHERE id < 20000", &hdrs_ch_w, &body_ch_w);
    assert_eq!(
        st_ch_w,
        200,
        "role_b CH HTTP WHERE matching only tenant A must return 200, body={}",
        String::from_utf8_lossy(&body_ch_w)
    );
    assert_eq!(String::from_utf8_lossy(&body_ch_w).lines().count(), 0);
}

#[test]
fn rls_static_mv_and_user_table_do_not_charge_hidden_rows_or_disclose_budget_bytes() {
    let dir = make_temp_dir("rls_mv_ut_budget");

    // Populate user tables and static materialized views under default budget.
    {
        let mut init_cfg = DbConfig::new(&dir.0);
        init_cfg.enable_query_cache = false;
        let db = TrajectDb::open(init_cfg).unwrap();

        db.query("CREATE TABLE ut_shared (id INT, project_id TEXT, payload TEXT)")
            .unwrap();
        let pad_a = "a".repeat(512);
        let mut shared_rows = Vec::with_capacity(1_008);
        for id in 0..1_000i64 {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("project_id".into(), JsonValue::String("A".into()));
            row.insert("payload".into(), JsonValue::String(format!("{id:06}:{pad_a}")));
            shared_rows.push(row);
        }
        for id in 900_000..900_008i64 {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("project_id".into(), JsonValue::String("B".into()));
            row.insert("payload".into(), JsonValue::String(format!("b:{id}")));
            shared_rows.push(row);
        }
        db.insert_into_table("ut_shared", shared_rows).unwrap();
        db.query("CREATE MATERIALIZED VIEW mv_shared AS SELECT id, project_id, payload FROM ut_shared")
            .unwrap();

        // Second static MV where tenant B itself exceeds the 256 KiB budget, verifying
        // that over-budget errors are redacted (no total/max byte figures).
        db.query("CREATE TABLE ut_big_b (id INT, project_id TEXT, payload TEXT)")
            .unwrap();
        let pad_b = "b".repeat(512);
        let mut big_b_rows = Vec::with_capacity(1_000);
        for id in 0..500i64 {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("project_id".into(), JsonValue::String("A".into()));
            row.insert("payload".into(), JsonValue::String(format!("a:{id:04}:{pad_a}")));
            big_b_rows.push(row);
        }
        for id in 10_000..10_500i64 {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("project_id".into(), JsonValue::String("B".into()));
            row.insert("payload".into(), JsonValue::String(format!("b:{id:05}:{pad_b}")));
            big_b_rows.push(row);
        }
        db.insert_into_table("ut_big_b", big_b_rows).unwrap();
        db.query("CREATE MATERIALIZED VIEW mv_big_b AS SELECT id, project_id, payload FROM ut_big_b")
            .unwrap();

        let allowed = HashSet::from([
            "ut_shared".to_string(),
            "mv_shared".to_string(),
            "ut_big_b".to_string(),
            "mv_big_b".to_string(),
        ]);
        db.create_role(RoleDef {
            role_name: "role_b_wildcard".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: allowed.clone(),
            api_key: Some("k_role_b_mv_wild".into()),
            created_ns: 1,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "role_b_wild_all".into(),
            table_name: "*".into(),
            role_name: "role_b_wildcard".into(),
            filter_column: "project_id".into(),
            filter_value: "B".into(),
            created_ns: 1,
        })
        .unwrap();

        db.create_role(RoleDef {
            role_name: "role_b_named".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: allowed,
            api_key: Some("k_role_b_mv_named".into()),
            created_ns: 1,
        })
        .unwrap();
        for tbl in ["ut_shared", "mv_shared", "ut_big_b", "mv_big_b"] {
            db.create_policy(RlsPolicy {
                policy_name: format!("role_b_only_{tbl}"),
                table_name: tbl.into(),
                role_name: "role_b_named".into(),
                filter_column: "project_id".into(),
                filter_value: "B".into(),
                created_ns: 1,
            })
            .unwrap();
        }
    }

    // Reopen under a tight 256 KiB budget: all 1,008 rows exceed 256 KiB (~1.4 MiB),
    // while tenant B's 8 visible rows (~8 KiB) fit comfortably.
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 256 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    // Unscoped admin query over all 1,008 static MV rows must still enforce the 256 KiB budget.
    let admin_err = db
        .query("SELECT * FROM mv_shared")
        .expect_err("unscoped admin SELECT * FROM mv_shared must exceed 256 KiB budget");
    assert!(
        matches!(admin_err, DbError::ResourceExhausted(_)),
        "expected ResourceExhausted for admin MV scan, got: {admin_err:?}"
    );

    let assert_redacted = |ctx: &str, msg: &str| {
        assert!(
            msg.contains("query exceeded max_query_memory_bytes budget"),
            "{ctx}: expected budget error message, got: {msg}"
        );
        assert!(
            !msg.contains(" > ") && !msg.contains("262144") && !msg.contains("bytes)"),
            "{ctx}: RLS budget error must not include byte totals/limits: {msg}"
        );
    };

    for role in ["role_b_wildcard", "role_b_named"] {
        // Static MV read must succeed for tenant B without charging hidden tenant-A rows.
        let mv_res = db
            .query_as_role("SELECT * FROM mv_shared", Some(role))
            .unwrap_or_else(|e| panic!("{role}: SELECT * FROM mv_shared must succeed: {e}"));
        assert_eq!(mv_res.rows.len(), 8, "{role}: expected 8 visible MV rows");
        assert!(
            mv_res
                .rows
                .iter()
                .all(|r| r[1] == JsonValue::String("B".into())),
            "{role}: MV returned non-B row"
        );

        // Static MV with column aliases must also filter before charging.
        let alias_res = db
            .query_as_role(
                "SELECT id, project_id, payload FROM mv_shared AS m(id, project_id, payload)",
                Some(role),
            )
            .unwrap_or_else(|e| panic!("{role}: aliased MV read must succeed: {e}"));
        assert_eq!(alias_res.rows.len(), 8);

        // Static MV on JOIN right side must also filter before charging.
        let join_res = db
            .query_as_role(
                "SELECT a.id, m.project_id FROM ut_shared AS a JOIN mv_shared AS m ON a.id = m.id",
                Some(role),
            )
            .unwrap_or_else(|e| panic!("{role}: JOIN mv_shared must succeed: {e}"));
        assert_eq!(join_res.rows.len(), 8);

        // Sibling path: user table read must also filter before charging.
        let ut_res = db
            .query_as_role("SELECT * FROM ut_shared", Some(role))
            .unwrap_or_else(|e| panic!("{role}: SELECT * FROM ut_shared must succeed: {e}"));
        assert_eq!(ut_res.rows.len(), 8, "{role}: expected 8 visible user-table rows");

        // Over-budget visible MV scan must fail with a redacted ResourceExhausted error.
        let mv_err = db
            .query_as_role("SELECT * FROM mv_big_b", Some(role))
            .expect_err("visible 500-row MV scan must exceed 256 KiB budget");
        assert!(
            matches!(mv_err, DbError::ResourceExhausted(_)),
            "{role}: expected ResourceExhausted, got: {mv_err:?}"
        );
        assert_redacted(&format!("{role} mv_big_b"), &mv_err.to_string());

        // Over-budget visible user-table scan must also be redacted.
        let ut_err = db
            .query_as_role("SELECT * FROM ut_big_b", Some(role))
            .expect_err("visible 500-row user-table scan must exceed 256 KiB budget");
        assert!(
            matches!(ut_err, DbError::ResourceExhausted(_)),
            "{role}: expected ResourceExhausted, got: {ut_err:?}"
        );
        assert_redacted(&format!("{role} ut_big_b"), &ut_err.to_string());

        // Over-budget set operation must also be redacted.
        let union_err = db
            .query_as_role(
                "SELECT * FROM mv_big_b UNION ALL SELECT * FROM mv_shared",
                Some(role),
            )
            .expect_err("over-budget UNION ALL must fail");
        assert!(
            matches!(union_err, DbError::ResourceExhausted(_)),
            "{role}: expected ResourceExhausted for UNION ALL, got: {union_err:?}"
        );
        assert_redacted(&format!("{role} UNION ALL"), &union_err.to_string());
    }

    // Verify HTTP REST and ClickHouse HTTP endpoints as well for wildcard and named RLS roles.
    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 2;
    let http = spawn_server_with_config(db, http_cfg).unwrap();

    for (label, key) in [
        ("wildcard", "k_role_b_mv_wild"),
        ("named", "k_role_b_mv_named"),
    ] {
        let auth = [("X-API-Key", key)];

        let (st_ok, _, body_ok, _) = http_call_with_headers(
            &http.addr,
            "POST",
            "/api/v1/query",
            &auth,
            br#"{"query":"SELECT * FROM mv_shared"}"#,
        );
        assert_eq!(
            st_ok,
            200,
            "{label} REST SELECT * FROM mv_shared must succeed, body={}",
            String::from_utf8_lossy(&body_ok)
        );
        let parsed = json::parse(std::str::from_utf8(&body_ok).unwrap()).expect("valid JSON");
        assert_eq!(parsed.get("row_count").and_then(|v| v.as_i64()), Some(8));

        let (st_ch_ok, _, body_ch_ok, _) = http_call_with_headers(
            &http.addr,
            "POST",
            "/",
            &auth,
            b"SELECT * FROM mv_shared FORMAT TabSeparated",
        );
        assert_eq!(
            st_ch_ok,
            200,
            "{label} CH SELECT * FROM mv_shared must succeed, body={}",
            String::from_utf8_lossy(&body_ch_ok)
        );
        assert_eq!(String::from_utf8_lossy(&body_ch_ok).lines().count(), 8);

        let (st_over, _, body_over, _) = http_call_with_headers(
            &http.addr,
            "POST",
            "/api/v1/query",
            &auth,
            br#"{"query":"SELECT * FROM mv_big_b"}"#,
        );
        assert_eq!(
            st_over,
            429,
            "{label} REST over-budget MV must return 429, body={}",
            String::from_utf8_lossy(&body_over)
        );
        assert_redacted(
            &format!("{label} REST mv_big_b"),
            &String::from_utf8_lossy(&body_over),
        );

        let (_, hdrs_ch_over, body_ch_over, _) = http_call_with_headers(
            &http.addr,
            "POST",
            "/",
            &auth,
            b"SELECT * FROM mv_big_b FORMAT TabSeparated",
        );
        assert_eq!(
            hdrs_ch_over
                .get("x-clickhouse-exception-code")
                .map(String::as_str),
            Some("241"),
            "{label} CH over-budget MV must return code 241, body={}",
            String::from_utf8_lossy(&body_ch_over)
        );
        assert_redacted(
            &format!("{label} CH mv_big_b"),
            &String::from_utf8_lossy(&body_ch_over),
        );
    }
}

fn populate_two_million_row_table(db: &TrajectDb, table: &str) {
    use std::fmt::Write as _;

    db.query(&format!(
        "CREATE TABLE {table} (id Int64, group_id Int64, label String) \
         ENGINE = MergeTree ORDER BY id"
    ))
    .expect("create 2M custom table");

    const SEGMENTS: usize = 20;
    const ROWS_PER_SEG: usize = 100_000;
    let pad = "a".repeat(48);
    let mut ndjson = String::with_capacity(ROWS_PER_SEG * 112);
    for seg in 0..SEGMENTS {
        ndjson.clear();
        let base = seg * ROWS_PER_SEG;
        for i in 0..ROWS_PER_SEG {
            let id = (base + i) as i64;
            let group_id = id & 63;
            let _ = writeln!(
                ndjson,
                "{{\"id\":{id},\"group_id\":{group_id},\"label\":\"row-{id:08}:{pad}\"}}"
            );
        }
        let inserted = db
            .custom_tables()
            .insert_json_each_row_columnar(table, ndjson.as_bytes())
            .expect("columnar insert 2M segment");
        assert_eq!(
            inserted,
            Some(ROWS_PER_SEG),
            "expected direct columnar .ctseg fast path for 2M segment {seg}"
        );
    }
}

/// Isolated child runner invoked by
/// [`two_million_row_export_under_64mib_budget_fails_cleanly_with_bounded_vmhwm`] in a fresh OS
/// process (under a 2.5 GiB virtual address-space cap on Linux) so `/proc/self/status` `VmHWM`
/// measures 64 MiB budget enforcement on a 2,000,000-row table without seeding contamination.
#[test]
fn vmhwm_2m_64mib_acceptance_child_runner() {
    let Ok(dir_str) = std::env::var(HWM_2M_CHILD_ENV) else {
        return;
    };
    let mut cfg = DbConfig::new(PathBuf::from(dir_str));
    cfg.enable_query_cache = false;
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 64 * 1024 * 1024; // 64 MiB acceptance budget
    let db = TrajectDb::open(cfg).unwrap();

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 2;
    http_cfg.max_queue_depth = Some(32);
    http_cfg.max_connections = Some(64);
    let http = spawn_server_with_config(db, http_cfg).unwrap();

    // Warm up the HTTP worker + SQL parser before recording baseline VmHWM.
    let (st_warm, _, _, _) = http_call(&http.addr, "POST", "/", b"SELECT 1 FORMAT TabSeparated");
    assert_eq!(st_warm, 200);

    #[cfg(target_os = "linux")]
    let hwm_before_kb = proc_status_kb("VmHWM:").expect("read VmHWM before 2M export");

    // Stage 1: Unfiltered full-table 2M-row exports over ClickHouse HTTP and REST must fail
    // cleanly with Code 241 / HTTP 429 before decoding any segment data.
    for sql in [
        "SELECT * FROM export_2m ORDER BY id FORMAT TabSeparated",
        "SELECT * FROM export_2m FORMAT Native",
        "SELECT * FROM export_2m FORMAT JSONEachRow",
    ] {
        let (_, hdrs, body_bytes, _) = http_call(&http.addr, "POST", "/", sql.as_bytes());
        let body = String::from_utf8_lossy(&body_bytes);
        assert_eq!(
            hdrs.get("x-clickhouse-exception-code").map(String::as_str),
            Some("241"),
            "2M export `{sql}` must fail with ClickHouse code 241, body={body}"
        );
        assert!(
            body.contains("Code: 241"),
            "2M export `{sql}` body missing Code: 241: {body}"
        );
    }

    let (st_rest, _, body_rest, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT * FROM export_2m"}"#,
    );
    assert_eq!(
        st_rest,
        429,
        "REST 2M export under 64 MiB budget must fail with 429, body={}",
        String::from_utf8_lossy(&body_rest)
    );

    #[cfg(target_os = "linux")]
    {
        let hwm_after_unfiltered_kb =
            proc_status_kb("VmHWM:").expect("read VmHWM after unfiltered 2M exports");
        let unfiltered_growth_kb = hwm_after_unfiltered_kb.saturating_sub(hwm_before_kb);
        assert!(
            unfiltered_growth_kb <= 32 * 1024,
            "unfiltered 2M-row exports under 64 MiB budget grew VmHWM by {} MiB \
             (before={} KiB, after={} KiB)",
            unfiltered_growth_kb / 1024,
            hwm_before_kb,
            hwm_after_unfiltered_kb
        );
    }

    // Stage 2: Filtered full-table 2M-row exports (`WHERE group_id >= 0`) bypass the unfiltered
    // pre-check, open `.ctseg` segments, decode incrementally across bounded workers, and trip
    // the 64 MiB budget mid-scan with strictly bounded peak RSS (zero OOM).
    let (_, hdrs_filt, body_filt, _) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT * FROM export_2m WHERE group_id >= 0 FORMAT TabSeparated",
    );
    assert_eq!(
        hdrs_filt.get("x-clickhouse-exception-code").map(String::as_str),
        Some("241"),
        "filtered 2M ClickHouse export must fail with code 241, body={}",
        String::from_utf8_lossy(&body_filt)
    );

    let (st_rest_filt, _, body_rest_filt, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT * FROM export_2m WHERE group_id >= 0"}"#,
    );
    assert_eq!(
        st_rest_filt,
        429,
        "filtered 2M REST export under 64 MiB budget must fail with 429, body={}",
        String::from_utf8_lossy(&body_rest_filt)
    );

    #[cfg(target_os = "linux")]
    {
        let hwm_after_kb = proc_status_kb("VmHWM:").expect("read VmHWM after filtered 2M exports");
        let rss_after_kb = proc_status_kb("VmRSS:").unwrap_or(0);
        let peak_growth_kb = hwm_after_kb.saturating_sub(hwm_before_kb);
        assert!(
            peak_growth_kb <= 192 * 1024,
            "2M-row filtered export under 64 MiB budget grew peak RSS (VmHWM) by {} MiB \
             (before={} KiB, after={} KiB, VmRSS={} KiB)",
            peak_growth_kb / 1024,
            hwm_before_kb,
            hwm_after_kb,
            rss_after_kb
        );
    }

    // Stage 3: Server remains alive and serves bounded queries over all 2,000,000 rows cleanly.
    let (st_cnt, _, body_cnt, _) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT count() FROM export_2m FORMAT TabSeparated",
    );
    assert_eq!(st_cnt, 200);
    assert_eq!(String::from_utf8_lossy(&body_cnt).trim(), "2000000");

    let (st_lim, _, body_lim, _) = http_call(
        &http.addr,
        "POST",
        "/",
        b"SELECT id, label FROM export_2m LIMIT 10 FORMAT TabSeparated",
    );
    assert_eq!(st_lim, 200);
    assert_eq!(String::from_utf8_lossy(&body_lim).lines().count(), 10);

    let (st_rest_ok, _, body_rest_ok, _) = http_call(
        &http.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT id, label FROM export_2m LIMIT 10"}"#,
    );
    assert_eq!(st_rest_ok, 200);
    let parsed_ok = json::parse(std::str::from_utf8(&body_rest_ok).unwrap()).expect("valid JSON");
    assert_eq!(parsed_ok.get("row_count").and_then(|v| v.as_i64()), Some(10));
}

#[test]
fn two_million_row_export_under_64mib_budget_fails_cleanly_with_bounded_vmhwm() {
    let dir = make_temp_dir("acceptance_2m_64mib");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        populate_two_million_row_table(&db, "export_2m");
    }

    let exe = std::env::current_exe().expect("current test binary path");
    let child_test = "streaming_export_memory_budget::vmhwm_2m_64mib_acceptance_child_runner";

    #[cfg(target_os = "linux")]
    let output = Command::new("sh")
        .arg("-c")
        .arg(r#"ulimit -v 2621440 && exec "$1" --exact "$2" --test-threads=1 --nocapture"#)
        .arg("_")
        .arg(&exe)
        .arg(child_test)
        .env("MALLOC_ARENA_MAX", "2")
        .env("RAYON_NUM_THREADS", "2")
        .env("RUST_MIN_STACK", "2097152")
        .env(HWM_2M_CHILD_ENV, &dir.0)
        .output()
        .expect("spawn 2M-row VmHWM child under 2.5 GiB address-space limit");

    #[cfg(not(target_os = "linux"))]
    let output = Command::new(&exe)
        .args(["--exact", child_test, "--test-threads=1", "--nocapture"])
        .env(HWM_2M_CHILD_ENV, &dir.0)
        .output()
        .expect("spawn 2M-row VmHWM child");

    assert!(
        output.status.success(),
        "2M-row 64 MiB capped child process failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn seed_id_table(db: &TrajectDb, table: &str, count: usize) {
    db.query(&format!(
        "CREATE TABLE {table} (id Int64) ENGINE = MergeTree ORDER BY id"
    ))
    .expect("create id table");
    let mut batch = Vec::with_capacity(count);
    for i in 0..count {
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(i as i64));
        batch.push(row);
    }
    db.custom_tables().insert_rows(table, batch).unwrap();
    db.custom_tables().flush_table(table).unwrap();
}

#[test]
fn large_negotiated_native_decodes() {
    let dir = make_temp_dir("large_neg_native");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    seed_id_table(&db, "neg_tbl", 1_025);

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let sql = b"SELECT id FROM neg_tbl ORDER BY id";
    let expected_ids: Vec<i64> = (0..1_025i64).collect();

    struct Case<'a> {
        label: &'a str,
        method: &'a str,
        path: &'a str,
        body: &'a [u8],
        rev: u64,
        expected_method_byte: Option<u8>,
    }

    let cases = [
        Case {
            label: "rev=54460 uncompressed",
            method: "POST",
            path: "/?default_format=Native&client_protocol_version=54460",
            body: sql,
            rev: 54460,
            expected_method_byte: None,
        },
        Case {
            label: "rev=0 compress=1 (lz4)",
            method: "POST",
            path: "/?default_format=Native&compress=1",
            body: sql,
            rev: 0,
            expected_method_byte: Some(0x82),
        },
        Case {
            label: "rev=54460 compress=1 (lz4)",
            method: "POST",
            path: "/?default_format=Native&client_protocol_version=54460&compress=1",
            body: sql,
            rev: 54460,
            expected_method_byte: Some(0x82),
        },
        Case {
            label: "rev=54405 uncompressed",
            method: "POST",
            path: "/?default_format=Native&client_protocol_version=54405",
            body: sql,
            rev: 54405,
            expected_method_byte: None,
        },
        Case {
            label: "rev=54460 compress=1 zstd",
            method: "POST",
            path: "/?default_format=Native&client_protocol_version=54460&compress=1&network_compression_method=zstd",
            body: sql,
            rev: 54460,
            expected_method_byte: Some(0x90),
        },
        Case {
            label: "GET query rev=54460 compress=1",
            method: "GET",
            path: "/?query=SELECT%20id%20FROM%20neg_tbl%20ORDER%20BY%20id&default_format=Native&client_protocol_version=54460&compress=1",
            body: b"",
            rev: 54460,
            expected_method_byte: Some(0x82),
        },
    ];

    for case in cases {
        let (status, _hdrs, body, chunked) = http_call(&http.addr, case.method, case.path, case.body);
        assert_eq!(status, 200, "{}: status={status}", case.label);
        assert!(chunked, "{}: large negotiated Native must stay chunked", case.label);
        let raw_native = if let Some(expected_method) = case.expected_method_byte {
            let frames = clickhouse_native::split_and_decode_compressed_frames(&body)
                .unwrap_or_else(|e| panic!("{}: compressed frame decode failed: {e}", case.label));
            assert!(
                !frames.methods.is_empty(),
                "{}: expected at least one compressed frame",
                case.label
            );
            assert!(
                frames.methods.iter().all(|&m| m == expected_method),
                "{}: expected method byte 0x{expected_method:02x}, got {:?}",
                case.label,
                frames.methods
            );
            frames.payload
        } else {
            body
        };
        let decoded = clickhouse_native::decode_native_blocks_for_rev(&raw_native, case.rev)
            .unwrap_or_else(|e| panic!("{}: Native rev {} decode failed: {e}", case.label, case.rev));
        assert_eq!(decoded.columns, vec!["id".to_string()], "{}", case.label);
        assert_eq!(decoded.block_count, 2, "{}: expected 2 blocks (1024 + 1)", case.label);
        let got_ids: Vec<i64> = decoded
            .rows
            .iter()
            .map(|r| r[0].as_i64().expect("Int64 id"))
            .collect();
        assert_eq!(got_ids, expected_ids, "{}", case.label);
    }
}

#[test]
fn wide_negotiated_native_decodes() {
    let dir = make_temp_dir("wide_neg_native");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. 3 rows x 100 KiB payload (> 256 KiB byte streaming threshold, < 1,024 rows)
    db.query("CREATE TABLE neg_wide_3 (id Int64, payload String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let pad_100k = "a".repeat(100 * 1024);
    let mut wide3_expected = Vec::with_capacity(3);
    let mut batch3 = Vec::with_capacity(3);
    for i in 0..3i64 {
        let payload = format!("{i:04}:{pad_100k}");
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(i));
        row.insert("payload".into(), JsonValue::String(payload.clone()));
        batch3.push(row);
        wide3_expected.push((i, payload));
    }
    db.custom_tables().insert_rows("neg_wide_3", batch3).unwrap();
    db.custom_tables().flush_table("neg_wide_3").unwrap();

    // 2. 1,100 rows x 2 KiB payload (> 1,024 rows, and first 1,024-row block exceeds 1 MiB frame size)
    db.query("CREATE TABLE neg_wide_1100 (id Int64, payload String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let pad_2k = "b".repeat(2 * 1024);
    let mut wide1100_expected = Vec::with_capacity(1_100);
    let mut batch1100 = Vec::with_capacity(1_100);
    for i in 0..1_100i64 {
        let payload = format!("{i:04}:{pad_2k}");
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(i));
        row.insert("payload".into(), JsonValue::String(payload.clone()));
        batch1100.push(row);
        wide1100_expected.push((i, payload));
    }
    db.custom_tables()
        .insert_rows("neg_wide_1100", batch1100)
        .unwrap();
    db.custom_tables().flush_table("neg_wide_1100").unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let path = "/?default_format=Native&client_protocol_version=54460&compress=1";

    let (st3, _h3, body3, chunked3) = http_call(
        &http.addr,
        "POST",
        path,
        b"SELECT id, payload FROM neg_wide_3 ORDER BY id",
    );
    assert_eq!(st3, 200);
    assert!(chunked3, "3x100 KiB Native reply must stream chunked");
    let frames3 = clickhouse_native::split_and_decode_compressed_frames(&body3)
        .expect("decode 3x100 KiB compressed frames");
    let decoded3 = clickhouse_native::decode_native_blocks_for_rev(&frames3.payload, 54460)
        .expect("decode 3x100 KiB Native blocks");
    assert_eq!(
        decoded3.columns,
        vec!["id".to_string(), "payload".to_string()]
    );
    let got3: Vec<(i64, String)> = decoded3
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_i64().expect("Int64 id"),
                r[1].as_str().expect("String payload").to_string(),
            )
        })
        .collect();
    assert_eq!(got3, wide3_expected);

    let (st1100, _h1100, body1100, chunked1100) = http_call(
        &http.addr,
        "POST",
        path,
        b"SELECT id, payload FROM neg_wide_1100 ORDER BY id",
    );
    assert_eq!(st1100, 200);
    assert!(chunked1100, "1100x2 KiB Native reply must stream chunked");
    let frames1100 = clickhouse_native::split_and_decode_compressed_frames(&body1100)
        .expect("decode 1100x2 KiB compressed frames");
    let decoded1100 = clickhouse_native::decode_native_blocks_for_rev(&frames1100.payload, 54460)
        .expect("decode 1100x2 KiB Native blocks");
    assert_eq!(
        decoded1100.columns,
        vec!["id".to_string(), "payload".to_string()]
    );
    assert!(
        frames1100.methods.len() > decoded1100.block_count,
        "1100x2 KiB reply must emit more compressed frames ({}) than Native blocks ({})",
        frames1100.methods.len(),
        decoded1100.block_count
    );
    let got1100: Vec<(i64, String)> = decoded1100
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_i64().expect("Int64 id"),
                r[1].as_str().expect("String payload").to_string(),
            )
        })
        .collect();
    assert_eq!(got1100, wide1100_expected);
}

#[test]
fn negotiated_native_inside_gzip() {
    let dir = make_temp_dir("neg_native_gzip");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    seed_id_table(&db, "neg_gzip_tbl", 1_025);

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (status, hdrs, body, chunked) = http_call_with_headers(
        &http.addr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460&compress=1",
        &[("Accept-Encoding", "gzip")],
        b"SELECT id FROM neg_gzip_tbl ORDER BY id",
    );
    assert_eq!(status, 200);
    assert!(chunked, "gzip-wrapped large negotiated Native must stay chunked");
    assert_eq!(
        hdrs.get("content-encoding").map(String::as_str),
        Some("gzip")
    );
    let mut gunzipped = Vec::new();
    flate2::read::MultiGzDecoder::new(body.as_slice())
        .read_to_end(&mut gunzipped)
        .expect("gunzip streamed negotiated Native");
    let frames = clickhouse_native::split_and_decode_compressed_frames(&gunzipped)
        .expect("decode ClickHouse compressed frames inside gzip");
    assert!(!frames.methods.is_empty());
    let decoded = clickhouse_native::decode_native_blocks_for_rev(&frames.payload, 54460)
        .expect("decode Native blocks inside gzip");
    let got_ids: Vec<i64> = decoded
        .rows
        .iter()
        .map(|r| r[0].as_i64().expect("Int64 id"))
        .collect();
    let expected_ids: Vec<i64> = (0..1_025i64).collect();
    assert_eq!(got_ids, expected_ids);
}

#[test]
fn negotiated_native_controls() {
    let dir = make_temp_dir("neg_native_controls");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    seed_id_table(&db, "neg_ctrl_tbl", 1_025);

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. LIMIT 1024 stays buffered and decodes with negotiated revision + compression.
    let (st_buf, _h_buf, body_buf, chunked_buf) = http_call(
        &http.addr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460&compress=1",
        b"SELECT id FROM neg_ctrl_tbl ORDER BY id LIMIT 1024",
    );
    assert_eq!(st_buf, 200);
    assert!(!chunked_buf, "LIMIT 1024 negotiated Native must remain buffered");
    let frames_buf = clickhouse_native::split_and_decode_compressed_frames(&body_buf)
        .expect("decode buffered compressed frames");
    let decoded_buf = clickhouse_native::decode_native_blocks_for_rev(&frames_buf.payload, 54460)
        .expect("decode buffered Native rev 54460");
    let got_buf: Vec<i64> = decoded_buf
        .rows
        .iter()
        .map(|r| r[0].as_i64().expect("Int64 id"))
        .collect();
    assert_eq!(got_buf, (0..1_024i64).collect::<Vec<_>>());

    // 2. 1,025 rows with revision 50000 (< BlockInfo threshold) streams and decodes identically.
    let (st_50k, _h_50k, body_50k, chunked_50k) = http_call(
        &http.addr,
        "POST",
        "/?default_format=Native&client_protocol_version=50000",
        b"SELECT id FROM neg_ctrl_tbl ORDER BY id",
    );
    assert_eq!(st_50k, 200);
    assert!(chunked_50k, "1,025 rows with rev 50000 must stream chunked");
    let decoded_50k = clickhouse_native::decode_native_blocks_for_rev(&body_50k, 50000)
        .expect("decode streamed Native rev 50000");
    let got_50k: Vec<i64> = decoded_50k
        .rows
        .iter()
        .map(|r| r[0].as_i64().expect("Int64 id"))
        .collect();
    assert_eq!(got_50k, (0..1_025i64).collect::<Vec<_>>());
}
