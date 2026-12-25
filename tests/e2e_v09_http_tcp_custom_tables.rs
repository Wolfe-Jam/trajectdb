//! E2E Tests for TrajectDB v0.9 Protocol Bridge:
//! HTTP REST + ClickHouse HTTP (`POST /`) + ClickHouse Native TCP (`:9000` with live Python `clickhouse_driver`)
//! + PGwire (`:5432`) for:
//! 1. Custom Tables (`CREATE TABLE tracer_trace (...) ENGINE = ReplacingMergeTree(_peerdb_version)`)
//!    via ClickHouse HTTP `INSERT ... FORMAT JSONEachRow` AND real `clickhouse_driver` Native TCP `INSERT`,
//!    `SELECT ... FINAL`, LWW version updates, `_peerdb_is_deleted = 1` tombstones, and RBAC enforcement.
//! 2. Incremental Materialized Views (`CREATE MATERIALIZED VIEW ... ENGINE = AggregatingMergeTree AS SELECT ...`)
//!    auto-fed on span ingest and queried over both HTTP & Native TCP with `countMerge` / `sumMerge` / `avgMerge`.
//! 3. In-Memory Dictionaries (`CREATE DICTIONARY`) populated via `POST /api/v1/dictionaries/:name/rows`
//!    (and ClickHouse HTTP/TCP `INSERT`) and queried via `dictGet`, `dictGetOrDefault`, `dictHas` over HTTP & TCP.
//! 4. True Typed ClickHouse `FORMAT JSON` & `FORMAT JSONCompact` `meta` AND Native TCP `with_column_types=True`
//!    on empty 0-row `SELECT start_time, total_tokens, cost_usd, span_id FROM spans WHERE 1=0`.
//! 5. Lossless dashed UUID `trace_id` + arbitrary `ObservationSpan.id` roundtrip over HTTP REST
//!    (`GET /api/v1/traces/:id`, including in `StatelessS3` mode!), ClickHouse HTTP, ClickHouse Native TCP
//!    (`clickhouse_driver`), and PGwire — asserting zero `__trajectdb_raw_*` attribute leaks!

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::clickhouse_tcp::spawn_clickhouse_tcp_server;
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::{DbConfig, RlsPolicy, RoleDef, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v09_bridge_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(label: &str) -> Self {
        let dir = temp_dir(label);
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open trajectdb");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_role(name: &str, api_key: &str, is_superuser: bool, can_write: bool) -> RoleDef {
    RoleDef {
        role_name: name.to_string(),
        is_superuser,
        can_write,
        can_admin: is_superuser,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(api_key.to_string()),
        created_ns: 0,
    }
}

/// Minimal HTTP/1.1 client supporting Content-Length and chunked transfer encoding.
fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    let decoded = if is_chunked {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };
    (status, decoded)
}

fn decode_chunked(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((len_hex, after)) = rest.split_once("\r\n") {
        let len = usize::from_str_radix(len_hex.trim(), 16).unwrap_or(0);
        if len == 0 {
            break;
        }
        if after.len() >= len {
            out.push_str(&after[..len]);
            rest = after[len..].strip_prefix("\r\n").unwrap_or(&after[len..]);
        } else {
            out.push_str(after);
            break;
        }
    }
    out
}

/// Run a live Python `clickhouse-driver` script over Native TCP `:9000`.
/// Prefers `uv run --with clickhouse-driver --with lz4 --with clickhouse-cityhash python3`,
/// falls back to system `python3` if `clickhouse_driver` is preinstalled, and skips cleanly
/// (returning `false`) ONLY on minimal offline hosts where neither is available.
fn run_python_clickhouse_driver(py_script: &str) -> bool {
    let has_uv = Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let output = if has_uv {
        Command::new("uv")
            .args([
                "run",
                "--with",
                "clickhouse-driver",
                "--with",
                "lz4",
                "--with",
                "clickhouse-cityhash",
                "python3",
                "-c",
                py_script,
            ])
            .output()
            .expect("run uv python3 with clickhouse-driver")
    } else {
        let has_py_driver = Command::new("python3")
            .args(["-c", "import clickhouse_driver, lz4, clickhouse_cityhash"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_py_driver {
            // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
            crate::require::require_or_skip(
                crate::require::Capability::ClickHouseDriver,
                "neither `uv` nor `python3` with clickhouse_driver/lz4/clickhouse_cityhash found in PATH",
            );
            return false;
        }
        Command::new("python3")
            .args(["-c", py_script])
            .output()
            .expect("run python3 with clickhouse-driver")
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "live clickhouse_driver script failed!\nstatus={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
    true
}

// Minimal PGwire v3 simple-query helper (cleartext or open mode) for E2E verification.
fn pg_send_msg(stream: &mut TcpStream, tag: Option<u8>, payload: &[u8]) {
    if let Some(t) = tag {
        stream.write_all(&[t]).unwrap();
    }
    let len = (payload.len() + 4) as i32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect_and_query(addr: &str, sql: &str) -> (Vec<String>, Vec<Vec<Option<String>>>) {
    let mut stream = TcpStream::connect(addr).expect("pgwire connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // StartupMessage (protocol 3.0)
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0postgres\0database\0trajectdb\0\0");
    pg_send_msg(&mut stream, None, &startup);

    // Wait for ReadyForQuery ('Z')
    loop {
        let (tag, body) = pg_read_msg(&mut stream);
        match tag {
            b'R' => {
                // Auth request (0 = ok, 3 = cleartext)
                let code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                if code == 3 {
                    pg_send_msg(&mut stream, Some(b'p'), b"\0");
                }
            }
            b'Z' => break,
            b'E' => panic!("pgwire startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }

    // Simple Query ('Q')
    let mut q = sql.as_bytes().to_vec();
    q.push(0);
    pg_send_msg(&mut stream, Some(b'Q'), &q);

    let mut cols = Vec::new();
    let mut rows = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(&mut stream);
        match tag {
            b'T' => {
                let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                for _ in 0..ncols {
                    let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
                    cols.push(String::from_utf8_lossy(&body[pos..pos + nul]).into_owned());
                    pos += nul + 1 + 18;
                }
            }
            b'D' => {
                let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let flen = i32::from_be_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ]);
                    pos += 4;
                    if flen < 0 {
                        row.push(None);
                    } else {
                        let ulen = flen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).into_owned(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => panic!("pgwire query error: {}", String::from_utf8_lossy(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    (cols, rows)
}

// ============================================================================
// Test 1: Custom Table `tracer_trace` ReplacingMergeTree over HTTP + Native TCP
// ============================================================================

#[test]
fn test_01_custom_table_tracer_trace_http_and_native_tcp_lww_and_tombstone() {
    let tdb = TempDb::open("custom_table_http_tcp");
    tdb.db
        .create_role(make_role("writer", "sk-write-ct", false, true))
        .unwrap();
    tdb.db
        .create_role(make_role("reader", "sk-read-ct", false, false))
        .unwrap();
    tdb.db
        .create_role(make_role("admin", "sk-admin-ct", true, true))
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");

    // 1. CREATE TABLE tracer_trace (...) ENGINE = ReplacingMergeTree(_peerdb_version) over ClickHouse HTTP
    let ddl = "CREATE TABLE tracer_trace (\
        id UUID, \
        project_id UUID, \
        name Nullable(String), \
        metadata String DEFAULT '{}', \
        _peerdb_version Int64 DEFAULT 0, \
        _peerdb_is_deleted UInt64 DEFAULT 0\
    ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (project_id, id)";
    let (st, body) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-ct")],
        ddl,
    );
    assert_eq!(st, 200, "CREATE TABLE failed: {body}");

    // 2. Read-only role MUST be rejected (403) on ClickHouse HTTP custom table INSERT!
    let (st_ro, _) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-read-ct")],
        "INSERT INTO tracer_trace FORMAT JSONEachRow\n{\"id\":\"11111111-1111-1111-1111-111111111111\",\"project_id\":\"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\",\"name\":\"blocked\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}\n",
    );
    assert_eq!(st_ro, 403, "read-only role must get 403 on custom table INSERT");

    // 3. Unknown table MUST still return HTTP 400 with ClickHouse Code: 60!
    let (st_unk, body_unk) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-write-ct")],
        "INSERT INTO totally_missing_custom_table FORMAT JSONEachRow\n{\"id\":\"1\"}\n",
    );
    assert_eq!(st_unk, 400);
    assert!(body_unk.contains("Code: 60"), "expected Code: 60, got: {body_unk}");

    // 4. INSERT initial v1 rows into `tracer_trace` over ClickHouse HTTP JSONEachRow!
    let http_rows = concat!(
        "INSERT INTO tracer_trace FORMAT JSONEachRow\n",
        "{\"id\":\"11111111-1111-1111-1111-111111111111\",\"project_id\":\"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\",\"name\":\"trace_v1\",\"metadata\":\"{\\\"env\\\":\\\"prod\\\"}\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}\n",
        "{\"id\":\"22222222-2222-2222-2222-222222222222\",\"project_id\":\"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\",\"name\":\"to_delete\",\"metadata\":\"{}\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}\n"
    );
    let (st_ins, body_ins) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-write-ct")],
        http_rows,
    );
    assert_eq!(st_ins, 200, "HTTP custom table insert failed: {body_ins}");
    assert!(body_ins.contains("OK 2"), "unexpected insert body: {body_ins}");

    // 5. Over live Python `clickhouse_driver` Native TCP `:9000`:
    //    - Read back HTTP-inserted rows
    //    - Streaming native INSERT a new row + LWW v2 update of row 1 + tombstone (_peerdb_is_deleted=1) of row 2
    //    - Query `SELECT ... FROM tracer_trace FINAL` and verify exact LWW & tombstone behavior!
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from uuid import UUID
from clickhouse_driver import Client
from clickhouse_driver.errors import ServerException

c = Client(host='127.0.0.1', port={tcp_port}, user='writer', password='sk-write-ct', compression='lz4')
try:
    init_rows = c.execute("SELECT id, name, _peerdb_version FROM tracer_trace FINAL ORDER BY id ASC")
    assert len(init_rows) == 2, f'expected 2 initial rows, got {{init_rows}}'
    assert init_rows[0] == (UUID('11111111-1111-1111-1111-111111111111'), 'trace_v1', 1), f'bad row 0: {{init_rows[0]}}'

    # Native TCP streaming INSERT:
    # - update trace 1 to v2 ('trace_v2_tcp')
    # - tombstone trace 2 at v2 (_peerdb_is_deleted = 1)
    # - insert brand new trace 3 at v1
    written = c.execute(
        'INSERT INTO tracer_trace (id, project_id, name, metadata, _peerdb_version, _peerdb_is_deleted) VALUES',
        [
            (UUID('11111111-1111-1111-1111-111111111111'), UUID('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'), 'trace_v2_tcp', '{{"src":"tcp"}}', 2, 0),
            (UUID('22222222-2222-2222-2222-222222222222'), UUID('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'), 'to_delete', '{{}}', 2, 1),
            (UUID('33333333-3333-3333-3333-333333333333'), UUID('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'), 'trace_3_tcp', '{{"src":"tcp"}}', 1, 0),
        ],
    )
    assert written == 3, f'expected 3 written rows, got {{written}}'

    final_rows = c.execute("SELECT id, name, _peerdb_version FROM tracer_trace FINAL ORDER BY id ASC")
    assert final_rows == [
        (UUID('11111111-1111-1111-1111-111111111111'), 'trace_v2_tcp', 2),
        (UUID('33333333-3333-3333-3333-333333333333'), 'trace_3_tcp', 1),
    ], f'unexpected FINAL rows: {{final_rows}}'
finally:
    c.disconnect()

# Verify read-only role gets Code 497 over Native TCP too!
ro = Client(host='127.0.0.1', port={tcp_port}, user='reader', password='sk-read-ct')
try:
    try:
        ro.execute(
            'INSERT INTO tracer_trace (id, project_id, name, _peerdb_version, _peerdb_is_deleted) VALUES',
            [(UUID('44444444-4444-4444-4444-444444444444'), UUID('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'), 'nope', 1, 0)],
        )
        raise AssertionError('expected Code 497 for read-only TCP insert')
    except ServerException as e:
        assert e.code == 497, f'expected 497, got {{e.code}}: {{e}}'
finally:
    ro.disconnect()
print('CUSTOM_TABLE_TCP_OK')
"#
    );
    let ran_tcp = run_python_clickhouse_driver(&py_script);

    // 6. Verify HTTP SELECT ... FINAL sees identical LWW + tombstoned results!
    if ran_tcp {
        let (st_q, q_body) = http_req(
            &http.addr,
            "POST",
            "/",
            &[("X-API-Key", "sk-read-ct")],
            "SELECT id, name, _peerdb_version FROM tracer_trace FINAL ORDER BY id ASC FORMAT JSON",
        );
        assert_eq!(st_q, 200, "HTTP FINAL select failed: {q_body}");
        let parsed = json::parse(&q_body).unwrap();
        let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
        assert_eq!(data.len(), 2);
        assert_eq!(
            data[0].get("name").and_then(|v| v.as_str()),
            Some("trace_v2_tcp")
        );
        assert_eq!(
            data[1].get("name").and_then(|v| v.as_str()),
            Some("trace_3_tcp")
        );
    }

    tcp.stop();
    http.stop();
}

// ============================================================================
// Test 2: Incremental Materialized View (`AggregatingMergeTree`) over HTTP & TCP
// ============================================================================

#[test]
fn test_02_materialized_view_aggregating_merge_tree_http_and_tcp() {
    let tdb = TempDb::open("mv_http_tcp");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");

    // 1. CREATE MATERIALIZED VIEW ... ENGINE = AggregatingMergeTree over ClickHouse HTTP
    let mv_ddl = "CREATE MATERIALIZED VIEW mv_model_rollup \
        ENGINE = AggregatingMergeTree() \
        ORDER BY (model) AS \
        SELECT model, \
               countState() AS span_cnt, \
               sumState(input_tokens) AS sum_in_tokens, \
               avgState(cost_usd) AS avg_cost \
        FROM spans \
        GROUP BY model";
    let (st, body) = http_req(&http.addr, "POST", "/", &[], mv_ddl);
    assert_eq!(st, 200, "CREATE MATERIALIZED VIEW failed: {body}");

    // 2. Ingest spans via ClickHouse HTTP JSONEachRow (auto-feeds incremental MV!)
    let spans_ndjson = concat!(
        "INSERT INTO spans FORMAT JSONEachRow\n",
        "{\"trace_id\":\"10000000000000000000000000000001\",\"span_id\":\"0000000000000001\",\"agent_name\":\"a1\",\"name\":\"llm1\",\"model\":\"gpt-4o\",\"input_tokens\":100,\"output_tokens\":50,\"cost_usd\":0.10}\n",
        "{\"trace_id\":\"10000000000000000000000000000001\",\"span_id\":\"0000000000000002\",\"agent_name\":\"a1\",\"name\":\"llm2\",\"model\":\"gpt-4o\",\"input_tokens\":300,\"output_tokens\":150,\"cost_usd\":0.30}\n",
        "{\"trace_id\":\"10000000000000000000000000000002\",\"span_id\":\"0000000000000003\",\"agent_name\":\"a2\",\"name\":\"llm3\",\"model\":\"claude-3.5\",\"input_tokens\":250,\"output_tokens\":100,\"cost_usd\":0.25}\n"
    );
    let (st_in, body_in) = http_req(&http.addr, "POST", "/", &[], spans_ndjson);
    assert_eq!(st_in, 200, "span ingest failed: {body_in}");

    // 3. Query MV over ClickHouse HTTP with countMerge / sumMerge / avgMerge
    let mv_query = "SELECT model, countMerge(span_cnt) AS cnt, sumMerge(sum_in_tokens) AS tot_in, avgMerge(avg_cost) AS mean_cost \
                    FROM mv_model_rollup GROUP BY model ORDER BY model ASC FORMAT JSON";
    let (st_q, q_body) = http_req(&http.addr, "POST", "/", &[], mv_query);
    assert_eq!(st_q, 200, "MV HTTP query failed: {q_body}");
    let parsed = json::parse(&q_body).unwrap();
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 2, "expected 2 MV model groups, got: {q_body}");
    assert_eq!(
        data[0].get("model").and_then(|v| v.as_str()),
        Some("claude-3.5")
    );
    assert_eq!(data[0].get("cnt").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(data[0].get("tot_in").and_then(|v| v.as_f64()), Some(250.0));
    assert_eq!(
        data[1].get("model").and_then(|v| v.as_str()),
        Some("gpt-4o")
    );
    assert_eq!(data[1].get("cnt").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(data[1].get("tot_in").and_then(|v| v.as_f64()), Some(400.0));
    let mean_cost = data[1].get("mean_cost").and_then(|v| v.as_f64()).unwrap();
    assert!((mean_cost - 0.20).abs() < 1e-6, "bad mean_cost: {mean_cost}");

    // 4. Query same MV over live Python `clickhouse_driver` Native TCP `:9000`!
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port}, compression='lz4')
try:
    rows = c.execute(
        "SELECT model, countMerge(span_cnt) AS cnt, sumMerge(sum_in_tokens) AS tot_in, avgMerge(avg_cost) AS mean_cost "
        "FROM mv_model_rollup GROUP BY model ORDER BY model ASC"
    )
    assert len(rows) == 2, f'expected 2 MV rows, got {{rows}}'
    assert rows[0][0] == 'claude-3.5' and rows[0][1] == 1 and abs(rows[0][2] - 250.0) < 1e-6 and abs(rows[0][3] - 0.25) < 1e-6, f'bad row 0: {{rows[0]}}'
    assert rows[1][0] == 'gpt-4o' and rows[1][1] == 2 and abs(rows[1][2] - 400.0) < 1e-6 and abs(rows[1][3] - 0.20) < 1e-6, f'bad row 1: {{rows[1]}}'
finally:
    c.disconnect()
print('MV_TCP_OK')
"#
    );
    run_python_clickhouse_driver(&py_script);

    tcp.stop();
    http.stop();
}

// ============================================================================
// Test 3: Dictionaries (`CREATE DICTIONARY` + `/api/v1/dictionaries/:name/rows` + HTTP/TCP)
// ============================================================================

#[test]
fn test_03_dictionaries_rest_upsert_and_http_tcp_dict_functions() {
    let tdb = TempDb::open("dict_http_tcp");
    tdb.db
        .create_role(make_role("writer", "sk-write-dict", false, true))
        .unwrap();
    tdb.db
        .create_role(make_role("reader", "sk-read-dict", false, false))
        .unwrap();
    tdb.db
        .create_role(make_role("admin", "sk-admin-dict", true, true))
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");

    // 1. CREATE DICTIONARY over ClickHouse HTTP
    let dict_ddl = "CREATE DICTIONARY model_pricing_dict (\
        model String, \
        tier String DEFAULT 'standard', \
        price_per_1k Float64 DEFAULT 0.0\
    ) PRIMARY KEY model LAYOUT(HASHED()) LIFETIME(60)";
    let (st_ddl, body_ddl) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-dict")],
        dict_ddl,
    );
    assert_eq!(st_ddl, 200, "CREATE DICTIONARY failed: {body_ddl}");

    // 2. Read-only role MUST be blocked (403) on `POST /api/v1/dictionaries/:name/rows`!
    let (st_ro, _) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/model_pricing_dict/rows",
        &[("X-API-Key", "sk-read-dict")],
        r#"[{"model":"blocked","tier":"free","price_per_1k":0.0}]"#,
    );
    assert_eq!(st_ro, 403, "read-only role must get 403 on dictionary upsert");

    // 3. Populate via `POST /api/v1/dictionaries/:name/rows` (JSON array)
    let (st_up1, body_up1) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/model_pricing_dict/rows",
        &[("X-API-Key", "sk-write-dict")],
        r#"[{"model":"gpt-4o","tier":"flagship","price_per_1k":0.005}]"#,
    );
    assert_eq!(st_up1, 200, "REST dict JSON array upsert failed: {body_up1}");
    let up1_json = json::parse(&body_up1).unwrap();
    assert_eq!(up1_json.get("upserted").and_then(|v| v.as_u64()), Some(1));

    // 4. Populate another row via ClickHouse HTTP `INSERT INTO <dict_name> FORMAT JSONEachRow`!
    let (st_up2, body_up2) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-write-dict")],
        "INSERT INTO model_pricing_dict FORMAT JSONEachRow\n{\"model\":\"claude-3.5\",\"tier\":\"sonnet\",\"price_per_1k\":0.003}\n",
    );
    assert_eq!(st_up2, 200, "CH HTTP dict insert failed: {body_up2}");

    // 5. Ingest 3 spans (2 present in dictionary, 1 missing to test dictGetOrDefault / dictHas=0)
    let spans_ndjson = concat!(
        "INSERT INTO spans FORMAT JSONEachRow\n",
        "{\"trace_id\":\"20000000000000000000000000000001\",\"span_id\":\"0000000000000011\",\"name\":\"s1\",\"model\":\"gpt-4o\"}\n",
        "{\"trace_id\":\"20000000000000000000000000000001\",\"span_id\":\"0000000000000012\",\"name\":\"s2\",\"model\":\"claude-3.5\"}\n",
        "{\"trace_id\":\"20000000000000000000000000000001\",\"span_id\":\"0000000000000013\",\"name\":\"s3\",\"model\":\"llama-local\"}\n"
    );
    let (st_sp, body_sp) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-dict")],
        spans_ndjson,
    );
    assert_eq!(st_sp, 200, "span ingest failed: {body_sp}");

    // 6. Query dictGet / dictGetOrDefault / dictHas over ClickHouse HTTP
    let dict_sql = "SELECT model, \
        dictGet('model_pricing_dict', 'tier', model) AS tier, \
        dictGetOrDefault('model_pricing_dict', 'tier', model, 'unknown_tier') AS tier_or_def, \
        dictHas('model_pricing_dict', model) AS in_dict \
        FROM spans ORDER BY model ASC FORMAT JSON";
    let (st_q, q_body) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-dict")],
        dict_sql,
    );
    assert_eq!(st_q, 200, "dict HTTP query failed: {q_body}");
    let parsed = json::parse(&q_body).unwrap();
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 3, "expected 3 rows, got: {q_body}");
    // claude-3.5
    assert_eq!(data[0].get("tier").and_then(|v| v.as_str()), Some("sonnet"));
    assert_eq!(data[0].get("in_dict").and_then(|v| v.as_u64()), Some(1));
    // gpt-4o
    assert_eq!(data[1].get("tier").and_then(|v| v.as_str()), Some("flagship"));
    assert_eq!(data[1].get("in_dict").and_then(|v| v.as_u64()), Some(1));
    // llama-local (absent -> dictGetOrDefault returns 'unknown_tier', dictHas returns 0)
    assert_eq!(
        data[2].get("tier_or_def").and_then(|v| v.as_str()),
        Some("unknown_tier")
    );
    assert_eq!(data[2].get("in_dict").and_then(|v| v.as_u64()), Some(0));

    // 7. Also insert into dictionary over live Python `clickhouse_driver` Native TCP `:9000`
    //    AND verify dictGet / dictGetOrDefault / dictHas over Native TCP!
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port}, user='admin', password='sk-admin-dict')
try:
    # Insert llama-local via Native TCP streaming INSERT into dictionary!
    n = c.execute(
        'INSERT INTO model_pricing_dict (model, tier, price_per_1k) VALUES',
        [('llama-local', 'self_hosted', 0.0)],
    )
    assert n == 1, f'expected 1 dict row written via TCP, got {{n}}'

    rows = c.execute(
        "SELECT model, "
        "dictGet('model_pricing_dict', 'tier', model) AS tier, "
        "dictGetOrDefault('model_pricing_dict', 'tier', 'missing-model', 'fallback_tier') AS def_tier, "
        "dictHas('model_pricing_dict', model) AS has_it "
        "FROM spans ORDER BY model ASC"
    )
    assert len(rows) == 3, f'expected 3 rows, got {{rows}}'
    assert rows[0] == ('claude-3.5', 'sonnet', 'fallback_tier', 1), f'bad row 0: {{rows[0]}}'
    assert rows[1] == ('gpt-4o', 'flagship', 'fallback_tier', 1), f'bad row 1: {{rows[1]}}'
    assert rows[2] == ('llama-local', 'self_hosted', 'fallback_tier', 1), f'bad row 2: {{rows[2]}}'
finally:
    c.disconnect()
print('DICT_TCP_OK')
"#
    );
    run_python_clickhouse_driver(&py_script);

    tcp.stop();
    http.stop();
}

// ============================================================================
// Test 4: True Typed Empty 0-Row `meta` over HTTP JSON/JSONCompact AND Native TCP
// ============================================================================

#[test]
fn test_04_empty_zero_row_true_typed_clickhouse_meta_http_and_tcp() {
    let tdb = TempDb::open("empty_meta_types");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");

    let expected = [
        ("start_time", "DateTime64(9)"),
        ("total_tokens", "UInt64"),
        ("cost_usd", "Float64"),
        ("span_id", "String"),
    ];

    for fmt in ["JSON", "JSONCompact"] {
        let sql = format!(
            "SELECT start_time, total_tokens, cost_usd, span_id FROM spans WHERE 1=0 FORMAT {fmt}"
        );
        let (st, body) = http_req(&http.addr, "POST", "/", &[], &sql);
        assert_eq!(st, 200, "empty {fmt} query failed: {body}");
        let parsed = json::parse(&body).unwrap();
        assert_eq!(parsed.get("rows").and_then(|v| v.as_u64()), Some(0));
        let meta = parsed.get("meta").and_then(|v| v.as_array()).unwrap();
        assert_eq!(meta.len(), expected.len(), "unexpected meta for {fmt}: {body}");
        for ((exp_name, exp_ty), item) in expected.iter().zip(meta.iter()) {
            assert_eq!(item.get("name").and_then(|v| v.as_str()), Some(*exp_name));
            assert_eq!(
                item.get("type").and_then(|v| v.as_str()),
                Some(*exp_ty),
                "wrong meta type for column '{exp_name}' in {fmt}: {body}"
            );
        }
    }

    // Verify exact same 0-row schema types over Native TCP with live `clickhouse_driver`!
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port})
try:
    rows, cols = c.execute(
        'SELECT start_time, total_tokens, cost_usd, span_id FROM spans WHERE 1=0',
        with_column_types=True,
    )
    assert rows == [], f'expected 0 rows, got {{rows}}'
    assert cols == [
        ('start_time', 'DateTime64(9)'),
        ('total_tokens', 'UInt64'),
        ('cost_usd', 'Float64'),
        ('span_id', 'String'),
    ], f'unexpected TCP 0-row column types: {{cols}}'
finally:
    c.disconnect()
print('EMPTY_META_TCP_OK')
"#
    );
    run_python_clickhouse_driver(&py_script);

    tcp.stop();
    http.stop();
}

// ============================================================================
// Test 5: Lossless Dashed UUID `trace_id` + Arbitrary `ObservationSpan.id`
//         across HTTP REST (incl. Stateless S3), ClickHouse HTTP, Native TCP, & PGwire
// ============================================================================

#[test]
fn test_05_lossless_ids_roundtrip_rest_ch_http_tcp_pgwire_and_stateless_s3() {
    let dashed_trace_id = "550e8400-e29b-41d4-a716-446655440000";
    let arbitrary_span_id = "obs_span_futureagi_01J9XYZ999";
    let arbitrary_parent_id = "obs_parent_root_01J9XYZ000";

    // Part A: Full multi-protocol roundtrip (REST + ClickHouse HTTP + Native TCP + PGwire)
    let tdb = TempDb::open("lossless_ids_multi");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(tdb.db.clone(), pg_cfg).expect("spawn pgwire");

    // Ingest via REST `POST /api/v1/spans` with dashed UUID trace_id & arbitrary span/parent IDs
    let payload = format!(
        r#"{{
            "trace_id": "{dashed_trace_id}",
            "span_id": "{arbitrary_span_id}",
            "parent_span_id": "{arbitrary_parent_id}",
            "agent_name": "lossless_agent",
            "name": "gen_call",
            "kind": "LLM",
            "model": "gpt-4o",
            "input_tokens": 42,
            "output_tokens": 18,
            "cost_usd": 0.012,
            "attributes": {{"project_id": "proj_lossless", "env": "prod"}}
        }}"#
    );
    let (st_post, post_body) = http_req(&http.addr, "POST", "/api/v1/spans", &[], &payload);
    assert_eq!(st_post, 201, "POST /api/v1/spans failed: {post_body}");
    assert!(
        post_body.contains(dashed_trace_id) && post_body.contains(arbitrary_span_id),
        "POST /api/v1/spans response did not preserve lossless IDs: {post_body}"
    );

    // 1. REST `GET /api/v1/traces/:id` (accepting dashed UUID!)
    let (st_get, get_body) = http_req(
        &http.addr,
        "GET",
        &format!("/api/v1/traces/{dashed_trace_id}"),
        &[],
        "",
    );
    assert_eq!(st_get, 200, "GET /api/v1/traces/:id failed: {get_body}");
    assert!(
        !get_body.contains("__trajectdb_raw_"),
        "REST /api/v1/traces/:id leaked internal __trajectdb_raw_* key: {get_body}"
    );
    let rest_json = json::parse(&get_body).unwrap();
    assert_eq!(
        rest_json.get("trace_id").and_then(|v| v.as_str()),
        Some(dashed_trace_id)
    );
    let rest_spans = rest_json.get("spans").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rest_spans.len(), 1);
    assert_eq!(
        rest_spans[0].get("trace_id").and_then(|v| v.as_str()),
        Some(dashed_trace_id)
    );
    assert_eq!(
        rest_spans[0].get("span_id").and_then(|v| v.as_str()),
        Some(arbitrary_span_id)
    );
    assert_eq!(
        rest_spans[0].get("parent_span_id").and_then(|v| v.as_str()),
        Some(arbitrary_parent_id)
    );

    // 2. ClickHouse HTTP `SELECT trace_id, span_id, parent_span_id, attributes FROM spans FORMAT JSON`
    let (st_ch, ch_body) = http_req(
        &http.addr,
        "POST",
        "/",
        &[],
        "SELECT trace_id, span_id, parent_span_id, attributes FROM spans FORMAT JSON",
    );
    assert_eq!(st_ch, 200, "CH HTTP select failed: {ch_body}");
    assert!(
        !ch_body.contains("__trajectdb_raw_"),
        "ClickHouse HTTP leaked internal __trajectdb_raw_* key: {ch_body}"
    );
    let ch_json = json::parse(&ch_body).unwrap();
    let ch_row = &ch_json.get("data").and_then(|v| v.as_array()).unwrap()[0];
    assert_eq!(
        ch_row.get("trace_id").and_then(|v| v.as_str()),
        Some(dashed_trace_id)
    );
    assert_eq!(
        ch_row.get("span_id").and_then(|v| v.as_str()),
        Some(arbitrary_span_id)
    );
    assert_eq!(
        ch_row.get("parent_span_id").and_then(|v| v.as_str()),
        Some(arbitrary_parent_id)
    );

    // 3. ClickHouse Native TCP (`clickhouse_driver`) lossless IDs + zero __trajectdb_raw_* leak!
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port})
try:
    rows = c.execute('SELECT trace_id, span_id, parent_span_id, attributes FROM spans')
    assert len(rows) == 1, f'expected 1 row, got {{rows}}'
    tid, sid, pid, attrs = rows[0]
    assert tid == '{dashed_trace_id}', f'wrong TCP trace_id: {{tid}}'
    assert sid == '{arbitrary_span_id}', f'wrong TCP span_id: {{sid}}'
    assert pid == '{arbitrary_parent_id}', f'wrong TCP parent_span_id: {{pid}}'
    assert isinstance(attrs, dict), f'expected dict attrs, got {{type(attrs)}}: {{attrs}}'
    for k in attrs.keys():
        assert not k.startswith('__trajectdb_raw_'), f'TCP leaked internal key: {{k}}'
    assert attrs.get('env') == 'prod', f'missing user attr: {{attrs}}'
finally:
    c.disconnect()
print('LOSSLESS_TCP_OK')
"#
    );
    run_python_clickhouse_driver(&py_script);

    // 4. PGwire (`SELECT trace_id, span_id, parent_span_id, attributes FROM spans`)
    let (pg_cols, pg_rows) = pg_connect_and_query(
        &pg.addr,
        "SELECT trace_id, span_id, parent_span_id, attributes FROM spans",
    );
    assert_eq!(
        pg_cols,
        vec!["trace_id", "span_id", "parent_span_id", "attributes"]
    );
    assert_eq!(pg_rows.len(), 1);
    assert_eq!(pg_rows[0][0].as_deref(), Some(dashed_trace_id));
    assert_eq!(pg_rows[0][1].as_deref(), Some(arbitrary_span_id));
    assert_eq!(pg_rows[0][2].as_deref(), Some(arbitrary_parent_id));
    let pg_attrs = pg_rows[0][3].as_deref().unwrap_or("");
    assert!(
        !pg_attrs.contains("__trajectdb_raw_"),
        "PGwire leaked internal __trajectdb_raw_* key: {pg_attrs}"
    );
    assert!(pg_attrs.contains("\"env\":\"prod\""));

    pg.stop();
    tcp.stop();
    http.stop();

    // Part B: Verify `GET /api/v1/traces/:id` works in 100% Stateless S3 mode (`db.is_stateless_s3()`)!
    let s3_bucket_dir = temp_dir("stateless_s3_rest_bucket");
    let s3_cache_dir = temp_dir("stateless_s3_rest_cache");
    let store = Arc::new(LocalFsObjectStore::new(&s3_bucket_dir).unwrap());
    let mut s3_cfg = StatelessS3Config::new("v09-rest-test", &s3_cache_dir);
    s3_cfg.durability = StatelessDurability::Sync;

    let s3_db = TrajectDb::open_stateless_s3(store, s3_cfg, None).unwrap();
    assert!(s3_db.is_stateless_s3(), "expected stateless S3 mode");

    let mut s3_span = Span {
        agent_name: "stateless_agent".into(),
        name: "s3_call".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_100_000_000,
        status: SpanStatus::Ok,
        ..Default::default()
    };
    let (parsed_tid, raw_tid) = TraceId::parse_lossless(dashed_trace_id);
    let (parsed_sid, raw_sid) = SpanId::parse_lossless(arbitrary_span_id);
    s3_span.trace_id = parsed_tid;
    s3_span.span_id = parsed_sid;
    if let Some(rt) = raw_tid {
        s3_span.attributes.insert(
            trajectdb::model::ids::ATTR_RAW_TRACE_ID.into(),
            JsonValue::String(rt),
        );
    }
    if let Some(rs) = raw_sid {
        s3_span.attributes.insert(
            trajectdb::model::ids::ATTR_RAW_SPAN_ID.into(),
            JsonValue::String(rs),
        );
    }
    s3_span
        .attributes
        .insert("mode".into(), JsonValue::String("stateless".into()));
    s3_db.ingest_spans(vec![s3_span]).unwrap();

    let s3_http = spawn_server(s3_db, "127.0.0.1:0", 4).expect("spawn s3 http");
    let (st_s3, s3_body) = http_req(
        &s3_http.addr,
        "GET",
        &format!("/api/v1/traces/{dashed_trace_id}"),
        &[],
        "",
    );
    assert_eq!(
        st_s3, 200,
        "GET /api/v1/traces/:id in stateless S3 mode failed: {s3_body}"
    );
    assert!(
        !s3_body.contains("__trajectdb_raw_"),
        "Stateless S3 REST leaked internal raw ID attr: {s3_body}"
    );
    let s3_json = json::parse(&s3_body).unwrap();
    assert_eq!(
        s3_json.get("trace_id").and_then(|v| v.as_str()),
        Some(dashed_trace_id)
    );
    let s3_spans = s3_json.get("spans").and_then(|v| v.as_array()).unwrap();
    assert_eq!(s3_spans.len(), 1);
    assert_eq!(
        s3_spans[0].get("span_id").and_then(|v| v.as_str()),
        Some(arbitrary_span_id)
    );

    s3_http.stop();
    let _ = std::fs::remove_dir_all(&s3_bucket_dir);
    let _ = std::fs::remove_dir_all(&s3_cache_dir);
}

fn add_org_policy(db: &TrajectDb, table: &str, role: &str, org: &str) {
    db.create_policy(RlsPolicy {
        policy_name: format!("{table}_{role}_{org}"),
        table_name: table.into(),
        role_name: role.into(),
        filter_column: "org_id".into(),
        filter_value: org.into(),
        created_ns: 0,
    })
    .expect("create org policy");
}

#[test]
fn custom_write_scope_checks_and_returns_stored_values_atomically() {
    use std::collections::BTreeMap;
    use trajectdb::DbError;

    let tdb = TempDb::open("org_write_scope");
    let db = &tdb.db;
    db.query("CREATE TABLE events (org_id UInt64) ENGINE = MergeTree ORDER BY org_id")
        .expect("create events");
    db.query("CREATE TABLE narrow (org_id UInt8) ENGINE = MergeTree ORDER BY org_id")
        .expect("create narrow");
    db.query("CREATE TABLE fractional (org_id Float64) ENGINE = MergeTree ORDER BY org_id")
        .expect("create fractional");
    db.create_role(make_role("t42", "key-42", false, true))
        .expect("create writer");
    add_org_policy(db, "events", "t42", "42");
    add_org_policy(db, "narrow", "t42", "300");
    let row = |value| BTreeMap::from([("org_id".to_string(), value)]);
    for value in [
        JsonValue::Float(43.0),
        JsonValue::Float(43.9),
        JsonValue::Bool(true),
        JsonValue::String("  ".into()),
        JsonValue::Array(vec![JsonValue::Int(43)]),
        JsonValue::Object(BTreeMap::new()),
    ] {
        let mut rows = [row(value)];
        assert!(
            matches!(
                db.validate_custom_row_write_scope("events", &mut rows, Some("t42")),
                Err(DbError::PermissionDenied(_))
            ),
            "unexpected result for {rows:?}"
        );
    }
    let mut mixed = [
        row(JsonValue::String("42".into())),
        BTreeMap::new(),
        row(JsonValue::Int(43)),
    ];
    let original = mixed.clone();
    assert!(matches!(
        db.validate_custom_row_write_scope("events", &mut mixed, Some("t42")),
        Err(DbError::PermissionDenied(_))
    ));
    assert_eq!(mixed, original);

    let mut good = [
        row(JsonValue::Float(42.9)),
        row(JsonValue::String("042".into())),
        row(JsonValue::Null),
        BTreeMap::new(),
    ];
    db.validate_custom_row_write_scope("events", &mut good, Some("t42"))
        .expect("allowed stored values");
    for stored in good {
        assert_eq!(stored.get("org_id"), Some(&JsonValue::Int(42)));
    }
    // SELECT RLS uses the shortest round-trip representation (TRA-49).
    add_org_policy(db, "fractional", "t42", "42");
    let mut fractional = [row(JsonValue::Int(42))];
    db.validate_custom_row_write_scope("fractional", &mut fractional, Some("t42"))
        .expect("matching float policy");
    assert_eq!(fractional, [row(JsonValue::Float(42.0))]);
    db.insert_custom_rows("fractional", fractional.to_vec())
        .unwrap();
    let visible = db
        .query_as_role("SELECT org_id FROM fractional", Some("t42"))
        .unwrap();
    assert_eq!(visible.rows, vec![vec![JsonValue::Float(42.0)]]);
    // A close value that would round to 42.0000 is distinct.
    let mut near = [row(JsonValue::Float(42.00001))];
    assert!(matches!(
        db.validate_custom_row_write_scope("fractional", &mut near, Some("t42")),
        Err(DbError::PermissionDenied(_))
    ));

    // Neither a supplied value nor a stamp may turn the policy's 300 into 255.
    for input in [row(JsonValue::Int(300)), BTreeMap::new()] {
        assert!(matches!(
            db.validate_custom_row_write_scope("narrow", &mut [input], Some("t42")),
            Err(DbError::PermissionDenied(_))
        ));
    }
}

#[test]
fn clickhouse_http_custom_write_scope_uses_column_types() {
    let tdb = TempDb::open("http_org_write_scope");
    let db = &tdb.db;
    let tables = [("app_events", "UInt64"), ("text_events", "String")];
    for (table, ty) in tables {
        db.query(&format!(
            "CREATE TABLE {table} (org_id {ty}, msg String) ENGINE = MergeTree ORDER BY org_id"
        ))
        .expect("create shared table");
    }
    db.query(
        "CREATE DICTIONARY org_directory (id String, org_id UInt64 DEFAULT 0) \
         PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(60)",
    )
    .expect("create shared dictionary");
    for role in [
        make_role("admin", "key-admin", true, true),
        make_role("t42", "key-42", false, true),
        make_role("t43", "key-43", false, false),
        make_role("multi", "key-multi", false, true),
    ] {
        db.create_role(role).expect("create role");
    }
    for (table, _) in tables {
        for (role, org) in [("t42", "42"), ("t43", "43"), ("multi", "42"), ("multi", "44")] {
            add_org_policy(db, table, role, org);
        }
    }
    add_org_policy(db, "org_directory", "t42", "42");
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let select = |key: &str, sql: &str| {
        let (status, body) = http_req(&http.addr, "POST", "/", &[("X-API-Key", key)], sql);
        assert_eq!(status, 200, "{sql}: {body}");
        body
    };
    for (table, _) in tables {
        let path = format!("/?query=INSERT%20INTO%20{table}%20FORMAT%20JSONEachRow");
        let insert = |key: &str, row: &str, expected: u16| {
            let (status, body) = http_req(&http.addr, "POST", &path, &[("X-API-Key", key)], row);
            assert_eq!(status, expected, "{table} {row}: {body}");
            if expected == 403 {
                assert!(body.contains("Code: 497"), "{body}");
            }
        };
        for value in ["43.0", "4.3e1", "43.9", "true", "[43]", "{}", r#""  ""#, "43"] {
            insert("key-42", &format!(r#"{{"org_id":{value},"msg":"bad"}}"#), 403);
        }
        if table == "text_events" {
            insert("key-42", r#"{"org_id":" 42 "}"#, 403);
        }
        insert("key-multi", r#"{"msg":"missing"}"#, 403);
        insert("key-multi", r#"{"org_id":43.0}"#, 403);
        let count = format!("SELECT count() FROM {table}");
        assert_eq!(select("key-43", &count).trim(), "0");
        assert_eq!(
            select("key-admin", &format!("{count} WHERE org_id IN (1, 43)")).trim(),
            "0"
        );
        assert_eq!(select("key-admin", &count).trim(), "0");

        insert("key-42", r#"{"org_id":42,"msg":"ok"}"#, 200);
        insert("key-42", r#"{"org_id":"42","msg":"ok"}"#, 200);
        insert("key-42", r#"{"msg":"ok"}"#, 200);
        let visible = select("key-42", &format!("SELECT org_id, msg FROM {table}"));
        assert_eq!(visible.lines().collect::<Vec<_>>(), ["42\tok"; 3]);
        assert_eq!(select("key-43", &count).trim(), "0");
        assert_eq!(select("key-admin", &count).trim(), "3");
        insert("key-multi", r#"{"org_id":44,"msg":"allowed"}"#, 200);
    }
    // Dictionary UInt64 attributes do not truncate fractional numbers like custom UInt64.
    for (value, expected) in [("43.0", 403), ("42.9", 403), (r#""042""#, 200)] {
        let (status, body) = http_req(
            &http.addr,
            "POST",
            "/api/v1/dictionaries/org_directory/rows",
            &[("X-API-Key", "key-42")],
            &format!(r#"[{{"id":"entry","org_id":{value}}}]"#),
        );
        assert_eq!(status, expected, "dictionary {value}: {body}");
    }
    http.stop();
}

// ============================================================================
// Test 6: Cross-Tenant Custom Table & Dictionary Write RLS + Anti-Spoof Raw IDs
// ============================================================================

#[test]
fn test_06_cross_tenant_custom_table_and_dictionary_write_rls_and_raw_id_antispoof() {
    let tdb = TempDb::open("rls_custom_dict_antispoof");
    tdb.db
        .create_role(make_role("admin", "sk-admin-rls", true, true))
        .unwrap();
    tdb.db
        .create_role(make_role("tenant_a", "sk-tenant-a", false, true))
        .unwrap();
    tdb.db
        .create_role(make_role("tenant_b", "sk-tenant-b", false, true))
        .unwrap();
    tdb.db
        .create_policy(RlsPolicy {
            policy_name: "pol_a_spans".into(),
            table_name: "spans".into(),
            role_name: "tenant_a".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: 0,
        })
        .unwrap();
    tdb.db
        .create_policy(RlsPolicy {
            policy_name: "pol_b_spans".into(),
            table_name: "spans".into(),
            role_name: "tenant_b".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_b".into(),
            created_ns: 0,
        })
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");

    // 1. Tenant A creates its own custom table `tenant_a_events`
    let (st_ct, body_ct) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        "CREATE TABLE tenant_a_events (id String, project_id String, msg String) ENGINE = MergeTree() ORDER BY (id)",
    );
    assert_eq!(st_ct, 200, "tenant_a CREATE TABLE failed: {body_ct}");

    // Tenant A can insert its own project_id row
    let (st_ok_a, body_ok_a) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        "INSERT INTO tenant_a_events FORMAT JSONEachRow\n{\"id\":\"e1\",\"project_id\":\"proj_a\",\"msg\":\"hello\"}\n",
    );
    assert_eq!(st_ok_a, 200, "tenant_a insert into own table failed: {body_ok_a}");

    // Tenant B MUST be rejected (HTTP 403 / Code: 497) trying to write into Tenant A's table!
    let (st_cross_tbl, body_cross_tbl) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-b")],
        "INSERT INTO tenant_a_events FORMAT JSONEachRow\n{\"id\":\"e2\",\"project_id\":\"proj_b\",\"msg\":\"hijack\"}\n",
    );
    assert_eq!(
        st_cross_tbl, 403,
        "tenant_b MUST get 403 writing into tenant_a's custom table, got {st_cross_tbl}: {body_cross_tbl}"
    );
    assert!(
        body_cross_tbl.contains("Code: 497"),
        "expected ClickHouse Code: 497, got: {body_cross_tbl}"
    );

    // 2. Admin creates shared multi-tenant custom table `shared_traces`
    let (st_sh, body_sh) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-rls")],
        "CREATE TABLE shared_traces (id String, project_id String, note String) ENGINE = MergeTree() ORDER BY (project_id, id)",
    );
    assert_eq!(st_sh, 200, "admin CREATE shared_traces failed: {body_sh}");

    // Tenant A writing `project_id = 'proj_b'` into shared table MUST be rejected (403 / Code: 497)!
    let (st_bad_row, body_bad_row) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        "INSERT INTO shared_traces FORMAT JSONEachRow\n{\"id\":\"t_bad\",\"project_id\":\"proj_b\",\"note\":\"spoof\"}\n",
    );
    assert_eq!(
        st_bad_row, 403,
        "cross-tenant row write into shared custom table must be 403, got {st_bad_row}: {body_bad_row}"
    );
    assert!(
        body_bad_row.contains("Code: 497"),
        "expected Code: 497, got: {body_bad_row}"
    );

    // Tenant A writing its own `project_id = 'proj_a'` (with spoofed `__trajectdb_raw_span_id`) succeeds
    // AND strips the spoofed internal raw-ID field!
    let (st_good_row, body_good_row) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        "INSERT INTO shared_traces FORMAT JSONEachRow\n{\"id\":\"t_ok\",\"project_id\":\"proj_a\",\"note\":\"ok\",\"__trajectdb_raw_span_id\":\"spoofed_custom\"}\n",
    );
    assert_eq!(st_good_row, 200, "tenant_a valid shared row insert failed: {body_good_row}");
    let custom_rows = tdb.db.custom_tables().scan_rows("shared_traces", false).unwrap();
    assert_eq!(custom_rows.len(), 1);
    assert!(
        !custom_rows[0].contains_key("__trajectdb_raw_span_id"),
        "spoofed __trajectdb_raw_span_id leaked into custom table row!"
    );

    // 3. Tenant A creates its own dictionary `tenant_a_dict`; Tenant B MUST be rejected via REST & CH HTTP!
    let (st_dd, body_dd) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        "CREATE DICTIONARY tenant_a_dict (k String, v String DEFAULT '') PRIMARY KEY k LAYOUT(HASHED()) LIFETIME(60)",
    );
    assert_eq!(st_dd, 200, "tenant_a CREATE DICTIONARY failed: {body_dd}");

    let (st_da_ok, body_da_ok) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/tenant_a_dict/rows",
        &[("X-API-Key", "sk-tenant-a")],
        r#"[{"k":"k1","v":"from_a"}]"#,
    );
    assert_eq!(st_da_ok, 200, "tenant_a dict upsert failed: {body_da_ok}");

    let (st_db_rest, body_db_rest) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/tenant_a_dict/rows",
        &[("X-API-Key", "sk-tenant-b")],
        r#"[{"k":"k1","v":"hijack_from_b"}]"#,
    );
    assert_eq!(
        st_db_rest, 403,
        "tenant_b MUST get 403 on REST upsert into tenant_a_dict, got {st_db_rest}: {body_db_rest}"
    );

    let (st_db_ch, body_db_ch) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-b")],
        "INSERT INTO tenant_a_dict FORMAT JSONEachRow\n{\"k\":\"k2\",\"v\":\"hijack_ch\"}\n",
    );
    assert_eq!(
        st_db_ch, 403,
        "tenant_b MUST get 403 on CH HTTP INSERT into tenant_a_dict, got {st_db_ch}: {body_db_ch}"
    );
    assert!(body_db_ch.contains("Code: 497"), "expected Code: 497, got: {body_db_ch}");

    // 4. Shared multi-tenant dictionary `shared_trace_dict` rejects cross-tenant project_id rows!
    let (st_sd, body_sd) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-rls")],
        "CREATE DICTIONARY shared_trace_dict (id String, project_id String DEFAULT '', label String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(60)",
    );
    assert_eq!(st_sd, 200, "admin CREATE shared_trace_dict failed: {body_sd}");

    let (st_sd_bad, body_sd_bad) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/shared_trace_dict/rows",
        &[("X-API-Key", "sk-tenant-a")],
        r#"[{"id":"tr1","project_id":"proj_b","label":"cross_tenant"}]"#,
    );
    assert_eq!(
        st_sd_bad, 403,
        "tenant_a writing proj_b into shared_trace_dict must get 403, got {st_sd_bad}: {body_sd_bad}"
    );

    let (st_sd_ok, body_sd_ok) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/shared_trace_dict/rows",
        &[("X-API-Key", "sk-tenant-a")],
        r#"[{"id":"tr1","project_id":"proj_a","label":"valid_a"}]"#,
    );
    assert_eq!(st_sd_ok, 200, "tenant_a writing proj_a into shared_trace_dict failed: {body_sd_ok}");

    // Shared global admin dictionary (no tenant column) cannot be mutated by tenant-scoped role!
    let (st_gd, body_gd) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-admin-rls")],
        "CREATE DICTIONARY global_cfg_dict (k String, v String DEFAULT '') PRIMARY KEY k LAYOUT(HASHED()) LIFETIME(60)",
    );
    assert_eq!(st_gd, 200, "admin CREATE global_cfg_dict failed: {body_gd}");
    let (st_gd_bad, body_gd_bad) = http_req(
        &http.addr,
        "POST",
        "/api/v1/dictionaries/global_cfg_dict/rows",
        &[("X-API-Key", "sk-tenant-a")],
        r#"[{"k":"flag","v":"poisoned"}]"#,
    );
    assert_eq!(
        st_gd_bad, 403,
        "tenant_a MUST get 403 mutating global_cfg_dict, got {st_gd_bad}: {body_gd_bad}"
    );

    // 5. Anti-spoofing `__trajectdb_raw_*` on HTTP REST `POST /api/v1/spans` AND ClickHouse HTTP `INSERT INTO spans`
    let canon_tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let canon_sid_1 = "1111111111111111";
    let canon_sid_2 = "2222222222222222";
    let spoof_rest_payload = format!(
        r#"{{
            "trace_id": "{canon_tid}",
            "span_id": "{canon_sid_1}",
            "__trajectdb_raw_span_id": "spoofed_top_span",
            "__trajectdb_raw_trace_id": "spoofed_top_trace",
            "name": "rest_spoof_test",
            "attributes": {{
                "project_id": "proj_a",
                "__trajectdb_raw_span_id": "spoofed_attr_span",
                "__trajectdb_raw_trace_id": "spoofed_attr_trace",
                "__trajectdb_raw_parent_span_id": "spoofed_attr_parent",
                "safe_key": "safe_val"
            }}
        }}"#
    );
    let (st_sp1, body_sp1) = http_req(
        &http.addr,
        "POST",
        "/api/v1/spans",
        &[("X-API-Key", "sk-tenant-a")],
        &spoof_rest_payload,
    );
    assert_eq!(st_sp1, 201, "POST /api/v1/spans failed: {body_sp1}");
    assert!(
        !body_sp1.contains("spoofed_"),
        "REST ingest accepted spoofed raw ID: {body_sp1}"
    );

    let spoof_ch_payload = format!(
        "INSERT INTO spans FORMAT JSONEachRow\n{{\"trace_id\":\"{canon_tid}\",\"span_id\":\"{canon_sid_2}\",\"name\":\"ch_spoof_test\",\"attributes\":{{\"project_id\":\"proj_a\",\"__trajectdb_raw_span_id\":\"spoofed_ch_span\",\"__trajectdb_raw_trace_id\":\"spoofed_ch_trace\"}}}}\n"
    );
    let (st_sp2, body_sp2) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        &spoof_ch_payload,
    );
    assert_eq!(st_sp2, 200, "CH HTTP span ingest failed: {body_sp2}");

    let (st_ver, body_ver) = http_req(
        &http.addr,
        "POST",
        "/",
        &[("X-API-Key", "sk-tenant-a")],
        "SELECT trace_id, span_id, name, attributes FROM spans ORDER BY span_id ASC FORMAT JSON",
    );
    assert_eq!(st_ver, 200, "verify spoof select failed: {body_ver}");
    assert!(
        !body_ver.contains("spoofed_") && !body_ver.contains("__trajectdb_raw_"),
        "spoofed raw ID persisted or leaked: {body_ver}"
    );
    let parsed_ver = json::parse(&body_ver).unwrap();
    let rows_ver = parsed_ver.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows_ver.len(), 2);
    assert_eq!(rows_ver[0].get("trace_id").and_then(|v| v.as_str()), Some(canon_tid));
    assert_eq!(rows_ver[0].get("span_id").and_then(|v| v.as_str()), Some(canon_sid_1));
    assert_eq!(rows_ver[1].get("trace_id").and_then(|v| v.as_str()), Some(canon_tid));
    assert_eq!(rows_ver[1].get("span_id").and_then(|v| v.as_str()), Some(canon_sid_2));

    http.stop();
}

// ============================================================================
// Test 7: FutureAGI `ReplicatedReplacingMergeTree` + `AggregateFunction` +
//         `sumState(toInt64(...))` end-to-end over BOTH HTTP and Native TCP
// ============================================================================

#[test]
fn test_07_replicated_replacing_merge_tree_aggregate_function_and_sum_state_http_tcp() {
    let tdb = TempDb::open("replicated_aggfunc_http_tcp");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");

    // 1. FutureAGI `ReplicatedReplacingMergeTree('/clickhouse/...', '{replica}', _peerdb_version, _peerdb_is_deleted)`
    let repl_ddl = "CREATE TABLE replicated_traces (\
        id UUID, \
        project_id UUID, \
        name String, \
        _peerdb_version Int64 DEFAULT 0, \
        _peerdb_is_deleted UInt64 DEFAULT 0\
    ) ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{shard}/replicated_traces', '{replica}', _peerdb_version, _peerdb_is_deleted) \
    ORDER BY (project_id, id)";
    let (st_r, body_r) = http_req(&http.addr, "POST", "/", &[], repl_ddl);
    assert_eq!(st_r, 200, "CREATE ReplicatedReplacingMergeTree failed: {body_r}");

    // Insert v1 rows via ClickHouse HTTP JSONEachRow
    let repl_v1 = concat!(
        "INSERT INTO replicated_traces FORMAT JSONEachRow\n",
        "{\"id\":\"11111111-1111-1111-1111-111111111111\",\"project_id\":\"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\",\"name\":\"r_v1\",\"_peerdb_version\":10,\"_peerdb_is_deleted\":0}\n",
        "{\"id\":\"22222222-2222-2222-2222-222222222222\",\"project_id\":\"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\",\"name\":\"r_drop\",\"_peerdb_version\":10,\"_peerdb_is_deleted\":0}\n"
    );
    let (st_rv1, body_rv1) = http_req(&http.addr, "POST", "/", &[], repl_v1);
    assert_eq!(st_rv1, 200, "replicated_traces HTTP v1 insert failed: {body_rv1}");

    // 2. FutureAGI MV Target Table with `AggregateFunction(...)` + `ReplicatedAggregatingMergeTree`
    let target_ddl = "CREATE TABLE mv_tokens_target (\
        model String, \
        span_cnt AggregateFunction(count), \
        total_in AggregateFunction(sum, Int64)\
    ) ENGINE = ReplicatedAggregatingMergeTree('/clickhouse/tables/{shard}/mv_tokens_target', '{replica}') \
    ORDER BY (model)";
    let (st_t, body_t) = http_req(&http.addr, "POST", "/", &[], target_ddl);
    assert_eq!(st_t, 200, "CREATE AggregateFunction target table failed: {body_t}");

    // 3. FutureAGI MV using nested `sumState(toInt64(input_tokens))`
    let mv_ddl = "CREATE MATERIALIZED VIEW mv_tokens_agg TO mv_tokens_target AS \
        SELECT model, \
               countState() AS span_cnt, \
               sumState(toInt64(input_tokens)) AS total_in \
        FROM spans \
        GROUP BY model";
    let (st_mv, body_mv) = http_req(&http.addr, "POST", "/", &[], mv_ddl);
    assert_eq!(st_mv, 200, "CREATE MV with sumState(toInt64(...)) failed: {body_mv}");

    // Ingest 2 spans via ClickHouse HTTP
    let http_spans = concat!(
        "INSERT INTO spans FORMAT JSONEachRow\n",
        "{\"trace_id\":\"30000000000000000000000000000001\",\"span_id\":\"0000000000000101\",\"name\":\"s1\",\"model\":\"gpt-4o\",\"input_tokens\":120}\n",
        "{\"trace_id\":\"30000000000000000000000000000001\",\"span_id\":\"0000000000000102\",\"name\":\"s2\",\"model\":\"gpt-4o\",\"input_tokens\":280}\n"
    );
    let (st_hs, body_hs) = http_req(&http.addr, "POST", "/", &[], http_spans);
    assert_eq!(st_hs, 200, "HTTP span ingest failed: {body_hs}");

    // 4. Over live Python `clickhouse_driver` Native TCP `:9000`:
    //    - Update & tombstone `replicated_traces` (verifying ZooKeeper args were skipped so arg #3/#4 are version/is_deleted!)
    //    - Insert a 3rd span via Native TCP and query `mv_tokens_target` with `countMerge` / `sumMerge`!
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from uuid import UUID
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port}, compression='lz4')
try:
    # LWW update row 1 (version 20 > 10) + tombstone row 2 (version 20, _peerdb_is_deleted=1)
    w = c.execute(
        'INSERT INTO replicated_traces (id, project_id, name, _peerdb_version, _peerdb_is_deleted) VALUES',
        [
            (UUID('11111111-1111-1111-1111-111111111111'), UUID('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'), 'r_v2_tcp', 20, 0),
            (UUID('22222222-2222-2222-2222-222222222222'), UUID('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'), 'r_drop', 20, 1),
        ],
    )
    assert w == 2, f'expected 2 written rows, got {{w}}'

    final_rows = c.execute('SELECT id, name, _peerdb_version FROM replicated_traces FINAL ORDER BY id ASC')
    assert final_rows == [(UUID('11111111-1111-1111-1111-111111111111'), 'r_v2_tcp', 20)], f'bad FINAL rows: {{final_rows}}'

    # Also ingest a 3rd span over Native TCP into `spans` -> auto-feeds `mv_tokens_agg` -> `mv_tokens_target`!
    sp_w = c.execute(
        'INSERT INTO spans (trace_id, span_id, name, model, input_tokens) VALUES',
        [('30000000000000000000000000000002', '0000000000000103', 's3_tcp', 'gpt-4o', 100)],
    )
    assert sp_w == 1

    mv_rows = c.execute(
        'SELECT model, countMerge(span_cnt) AS cnt, sumMerge(total_in) AS tot_in '
        'FROM mv_tokens_target GROUP BY model ORDER BY model ASC'
    )
    assert len(mv_rows) == 1, f'expected 1 MV row, got {{mv_rows}}'
    assert mv_rows[0][0] == 'gpt-4o' and mv_rows[0][1] == 3 and abs(mv_rows[0][2] - 500.0) < 1e-6, f'bad MV row: {{mv_rows[0]}}'
finally:
    c.disconnect()
print('REPLICATED_AGGFUNC_TCP_OK')
"#
    );
    let ran_tcp = run_python_clickhouse_driver(&py_script);

    // 5. Verify identical FINAL & MV merge results over ClickHouse HTTP!
    if ran_tcp {
        let (st_fq, body_fq) = http_req(
            &http.addr,
            "POST",
            "/",
            &[],
            "SELECT id, name, _peerdb_version FROM replicated_traces FINAL ORDER BY id ASC FORMAT JSON",
        );
        assert_eq!(st_fq, 200, "HTTP FINAL select failed: {body_fq}");
        let fq_json = json::parse(&body_fq).unwrap();
        let fq_data = fq_json.get("data").and_then(|v| v.as_array()).unwrap();
        assert_eq!(fq_data.len(), 1);
        assert_eq!(fq_data[0].get("name").and_then(|v| v.as_str()), Some("r_v2_tcp"));

        let (st_mq, body_mq) = http_req(
            &http.addr,
            "POST",
            "/",
            &[],
            "SELECT model, countMerge(span_cnt) AS cnt, sumMerge(total_in) AS tot_in FROM mv_tokens_target GROUP BY model ORDER BY model ASC FORMAT JSON",
        );
        assert_eq!(st_mq, 200, "HTTP MV select failed: {body_mq}");
        let mq_json = json::parse(&body_mq).unwrap();
        let mq_data = mq_json.get("data").and_then(|v| v.as_array()).unwrap();
        assert_eq!(mq_data.len(), 1);
        assert_eq!(mq_data[0].get("model").and_then(|v| v.as_str()), Some("gpt-4o"));
        assert_eq!(mq_data[0].get("cnt").and_then(|v| v.as_u64()), Some(3));
        assert_eq!(mq_data[0].get("tot_in").and_then(|v| v.as_f64()), Some(500.0));
    }

    tcp.stop();
    http.stop();
}

#[test]
fn long_json_key_survives_restart() {
    let dir = temp_dir("long_json_key_restart");
    let big_key = "a".repeat(70_000);
    let row_json = format!(r#"{{"id":1,"j":{{"{big_key}":1}}}}"#);

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        db.query("CREATE TABLE t (id Int64, j JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
        let (st, body) = http_req(
            &http.addr,
            "POST",
            "/?query=INSERT%20INTO%20t%20FORMAT%20JSONEachRow",
            &[],
            &row_json,
        );
        assert_eq!(st, 200, "JSONEachRow insert failed: {body}");
        db.custom_tables().flush_all().unwrap();
        http.stop();
    }

    // Reopen after flush and verify the exact row, then OPTIMIZE and reopen again.
    let expected_j = {
        let mut m = std::collections::BTreeMap::new();
        m.insert(big_key.clone(), JsonValue::Int(1));
        JsonValue::Object(m)
    };
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db after flush");
        let qr = db.query("SELECT id, j FROM t ORDER BY id").unwrap();
        assert_eq!(qr.rows, vec![vec![JsonValue::Int(1), expected_j.clone()]]);
        db.query("OPTIMIZE TABLE t FINAL").unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db after OPTIMIZE");
        let qr = db.query("SELECT id, j FROM t ORDER BY id").unwrap();
        assert_eq!(qr.rows, vec![vec![JsonValue::Int(1), expected_j]]);
    }

    let _ = std::fs::remove_dir_all(&dir);
}
