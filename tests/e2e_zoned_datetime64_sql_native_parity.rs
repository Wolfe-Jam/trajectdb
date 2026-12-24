//! Regression tests for SQL INSERT vs ClickHouse Native TCP / HTTP `FORMAT Native` parity on
//! zoned `DateTime64(P, 'tz')` and `DateTime('tz')` columns.
//!
//! Per `docs/reference/data-types.md`:
//! - A zone name in a type declaration is metadata; calendar operations use UTC.
//! - Native TCP wire types for non-UTC zoned columns do not advertise an unapplied zone,
//!   so clients encode/decode UTC ticks identically to SQL INSERT, HTTP, and PGwire.
//! - Native-ingested `DateTime` / `DateTime64` cells remain stored internally as `Int64` UTC
//!   epoch nanoseconds (preserving `ReplacingMergeTree` keys and integer fast paths).
//! - HTTP `JSONEachRow` renders SQL-inserted and Native-inserted rows identically for
//!   `DateTime` and `DateTime64(P)` with `P < 9` (single-node and coordinator scatter-gather).
//! - Integer-typed wire columns (`UInt8..=UInt64`, `Int8..=Int64`) targeting `DateTime` /
//!   `DateTime64(P)` remain stored as supplied without automatic rescaling across SQL `INSERT`,
//!   single-node Native TCP, coordinator Native TCP, and HTTP `FORMAT Native` at both apply
//!   level 1 and apply level 2 (`APPLY_LEVEL_MAX = 2`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{APPLY_LEVEL_MAX, ApplyLevelScope};
use trajectdb::cluster::coordinator::{
    CoordinatorClickHouseHandler, CoordinatorConfig, parse_shard_spec,
    spawn_coordinator_with_config,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
    ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;
use trajectdb::server::clickhouse_tcp::{
    ClickHouseTcpConfig, read_ch_string, read_varint, spawn_clickhouse_tcp_server,
    spawn_clickhouse_tcp_server_with_handler, write_ch_string, write_varint,
};
use trajectdb::server::http::{HttpRequest, spawn_server};
use trajectdb::server::routes::handle_request;

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> DirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_zoned_dt64_parity_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    DirGuard(dir)
}

fn http_post(addr: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header terminator");
    let hdr = String::from_utf8_lossy(&raw[..end]);
    let status: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_bytes = &raw[end + 4..];
    let text = if hdr.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < body_bytes.len() {
            let Some(rn) = body_bytes[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let sz_str = String::from_utf8_lossy(&body_bytes[pos..pos + rn]);
            let sz = usize::from_str_radix(sz_str.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            pos += rn + 2;
            if sz == 0 {
                break;
            }
            let take = sz.min(body_bytes.len().saturating_sub(pos));
            out.extend_from_slice(&body_bytes[pos..pos + take]);
            pos += take + 2;
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    (status, text)
}

#[derive(Debug, PartialEq)]
enum WireVal {
    I32(i32),
    I64(i64),
    U32(u32),
    U64(u64),
    Str(String),
}

struct ChTcp {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    used_rev: u64,
}

impl ChTcp {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect ch tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let rev = 54405u64;
        write_varint(&mut writer, 0).unwrap();
        write_ch_string(&mut writer, "zoned-dt64-test").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, rev).unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "").unwrap();
        writer.flush().unwrap();

        assert_eq!(read_varint(&mut reader).unwrap(), 0, "expected Server::Hello");
        let _ = read_ch_string(&mut reader, 4096).unwrap();
        let _ = read_varint(&mut reader).unwrap();
        let _ = read_varint(&mut reader).unwrap();
        let srev = read_varint(&mut reader).unwrap();
        let used_rev = rev.min(srev);
        if used_rev >= 54058 {
            let _ = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54372 {
            let _ = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54401 {
            let _ = read_varint(&mut reader).unwrap();
        }
        Self {
            reader,
            writer,
            used_rev,
        }
    }

    fn send_query(&mut self, sql: &str) {
        write_varint(&mut self.writer, 1).unwrap();
        write_ch_string(&mut self.writer, "q").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "tester").unwrap();
        write_ch_string(&mut self.writer, "q").unwrap();
        write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
        self.writer.write_all(&[1u8]).unwrap();
        write_ch_string(&mut self.writer, "zoned").unwrap();
        write_ch_string(&mut self.writer, "zoned").unwrap();
        write_ch_string(&mut self.writer, "zoned-dt64-test").unwrap();
        write_varint(&mut self.writer, 24).unwrap();
        write_varint(&mut self.writer, 8).unwrap();
        write_varint(&mut self.writer, self.used_rev).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        if self.used_rev >= 54401 {
            write_varint(&mut self.writer, 0).unwrap();
        }
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_ch_string(&mut self.writer, sql).unwrap();
        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        self.writer.flush().unwrap();
    }

    fn read_block(&mut self) -> (Vec<(String, String)>, Vec<Vec<WireVal>>) {
        let _tmp = read_ch_string(&mut self.reader, 4096).unwrap();
        loop {
            let f = read_varint(&mut self.reader).unwrap();
            if f == 0 {
                break;
            }
            match f {
                1 => {
                    let mut b = [0u8; 1];
                    self.reader.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    self.reader.read_exact(&mut b).unwrap();
                }
                _ => break,
            }
        }
        let ncols = read_varint(&mut self.reader).unwrap() as usize;
        let nrows = read_varint(&mut self.reader).unwrap() as usize;
        let mut cols = Vec::with_capacity(ncols);
        let mut col_vals: Vec<Vec<WireVal>> = Vec::with_capacity(ncols);
        for _ in 0..ncols {
            let name = read_ch_string(&mut self.reader, 4096).unwrap();
            let ty = read_ch_string(&mut self.reader, 4096).unwrap();
            let mut vals = Vec::with_capacity(nrows);
            for _ in 0..nrows {
                let v = match ty.as_str() {
                    "Int32" => {
                        let mut b = [0u8; 4];
                        self.reader.read_exact(&mut b).unwrap();
                        WireVal::I32(i32::from_le_bytes(b))
                    }
                    "Int64" | "DateTime64(3)" | "DateTime64(3, 'UTC')" => {
                        let mut b = [0u8; 8];
                        self.reader.read_exact(&mut b).unwrap();
                        WireVal::I64(i64::from_le_bytes(b))
                    }
                    "UInt32" | "DateTime" => {
                        let mut b = [0u8; 4];
                        self.reader.read_exact(&mut b).unwrap();
                        WireVal::U32(u32::from_le_bytes(b))
                    }
                    "UInt64" => {
                        let mut b = [0u8; 8];
                        self.reader.read_exact(&mut b).unwrap();
                        WireVal::U64(u64::from_le_bytes(b))
                    }
                    _ => WireVal::Str(read_ch_string(&mut self.reader, 65536).unwrap()),
                };
                vals.push(v);
            }
            cols.push((name, ty));
            col_vals.push(vals);
        }
        let mut rows = Vec::with_capacity(nrows);
        for r in 0..nrows {
            let mut row = Vec::with_capacity(ncols);
            for c in &col_vals {
                let v = match &c[r] {
                    WireVal::I32(x) => WireVal::I32(*x),
                    WireVal::I64(x) => WireVal::I64(*x),
                    WireVal::U32(x) => WireVal::U32(*x),
                    WireVal::U64(x) => WireVal::U64(*x),
                    WireVal::Str(s) => WireVal::Str(s.clone()),
                };
                row.push(v);
            }
            rows.push(row);
        }
        (cols, rows)
    }

    fn drain_until_eos(&mut self) -> (Vec<(String, String)>, Vec<Vec<WireVal>>) {
        let mut schema = Vec::new();
        let mut all_rows = Vec::new();
        loop {
            match read_varint(&mut self.reader).unwrap() {
                1 => {
                    let (cols, rows) = self.read_block();
                    if schema.is_empty() && !cols.is_empty() {
                        schema = cols;
                    }
                    all_rows.extend(rows);
                }
                2 => {
                    let mut cbuf = [0u8; 4];
                    self.reader.read_exact(&mut cbuf).unwrap();
                    let code = i32::from_le_bytes(cbuf);
                    let _ = read_ch_string(&mut self.reader, 4096).unwrap();
                    let msg = read_ch_string(&mut self.reader, 8192).unwrap();
                    let _ = read_ch_string(&mut self.reader, 16384).unwrap();
                    let mut nested = [0u8; 1];
                    let _ = self.reader.read_exact(&mut nested);
                    panic!("ClickHouse Native TCP exception ({code}): {msg}");
                }
                3 => {
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    if self.used_rev >= 54420 {
                        let _ = read_varint(&mut self.reader).unwrap();
                        let _ = read_varint(&mut self.reader).unwrap();
                    }
                }
                5 => return (schema, all_rows),
                6 => {
                    // Server::ProfileInfo (rows, blocks, bytes, applied_limit, rows_before_limit, calc)
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let mut b = [0u8; 1];
                    self.reader.read_exact(&mut b).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    self.reader.read_exact(&mut b).unwrap();
                }
                7 | 14 => {
                    let _ = self.read_block();
                }
                other => panic!("unexpected server packet {other}"),
            }
        }
    }

    fn select(&mut self, sql: &str) -> (Vec<(String, String)>, Vec<Vec<WireVal>>) {
        self.send_query(sql);
        self.drain_until_eos()
    }

    fn insert_native_row(&mut self, id: i32, src: &str, wall_ms: i64, wall_s: u32) {
        self.send_query("INSERT INTO tz_parity (id, src, utc, ny, dt_ny) VALUES");
        // Read server's empty template block advertising column types.
        let pkt = read_varint(&mut self.reader).unwrap();
        assert_eq!(pkt, 1, "expected Server::Data schema block for INSERT");
        let (schema, _) = self.read_block();
        assert_eq!(
            schema,
            vec![
                ("id".into(), "Int32".into()),
                ("src".into(), "String".into()),
                ("utc".into(), "DateTime64(3, 'UTC')".into()),
                ("ny".into(), "DateTime64(3)".into()),
                ("dt_ny".into(), "DateTime".into()),
            ],
            "unexpected INSERT schema block wire types"
        );
        // Send data block (Client::Data = 2) with 1 row matching the server's advertised wire types.
        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 5).unwrap(); // ncols
        write_varint(&mut self.writer, 1).unwrap(); // nrows
        write_ch_string(&mut self.writer, "id").unwrap();
        write_ch_string(&mut self.writer, "Int32").unwrap();
        self.writer.write_all(&id.to_le_bytes()).unwrap();
        write_ch_string(&mut self.writer, "src").unwrap();
        write_ch_string(&mut self.writer, "String").unwrap();
        write_ch_string(&mut self.writer, src).unwrap();
        write_ch_string(&mut self.writer, "utc").unwrap();
        write_ch_string(&mut self.writer, "DateTime64(3, 'UTC')").unwrap();
        self.writer.write_all(&wall_ms.to_le_bytes()).unwrap();
        write_ch_string(&mut self.writer, "ny").unwrap();
        write_ch_string(&mut self.writer, "DateTime64(3)").unwrap();
        self.writer.write_all(&wall_ms.to_le_bytes()).unwrap();
        write_ch_string(&mut self.writer, "dt_ny").unwrap();
        write_ch_string(&mut self.writer, "DateTime").unwrap();
        self.writer.write_all(&wall_s.to_le_bytes()).unwrap();
        // End-of-stream empty data block.
        write_varint(&mut self.writer, 2).unwrap();
        write_ch_string(&mut self.writer, "").unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        self.writer.flush().unwrap();
        let _ = self.drain_until_eos();
    }
}

#[test]
fn test_zoned_datetime64_sql_and_native_tcp_insert_parity() {
    let dir = temp_dir("sql_native");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

    db.query(
        "CREATE TABLE tz_parity (\
            id Int32, \
            src String, \
            utc DateTime64(3, 'UTC'), \
            ny DateTime64(3, 'America/New_York'), \
            dt_ny DateTime('America/New_York')\
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // Row 1: SQL INSERT with naive wall-clock literals (stored/evaluated in UTC).
    db.query(
        "INSERT INTO tz_parity (id, src, utc, ny, dt_ny) VALUES \
         (1, 'sql', '2026-12-18 12:34:56.789', '2026-12-18 12:34:56.789', '2026-12-18 12:34:56')",
    )
    .unwrap();

    let wall_s: u32 = 1_797_597_296;
    let wall_ms: i64 = 1_797_597_296_789;
    let expected_ns: i64 = 1_797_597_296_789_000_000;

    let mut ch = ChTcp::connect(tcp_srv.addr());
    // Row 2: ClickHouse Native TCP INSERT of the exact same naive wall-clock UTC ticks.
    ch.insert_native_row(2, "native", wall_ms, wall_s);

    // 1. Native TCP SELECT returns matching wire types (non-UTC zone stripped per data-types.md)
    //    and identical wall-clock ticks across both rows (no 5-hour shift).
    let (cols, rows) = ch.select("SELECT id, src, utc, ny, dt_ny FROM tz_parity ORDER BY id");
    assert_eq!(
        cols,
        vec![
            ("id".into(), "Int32".into()),
            ("src".into(), "String".into()),
            ("utc".into(), "DateTime64(3, 'UTC')".into()),
            ("ny".into(), "DateTime64(3)".into()),
            ("dt_ny".into(), "DateTime".into()),
        ],
        "unexpected Native TCP column types"
    );
    assert_eq!(
        rows,
        vec![
            vec![
                WireVal::I32(1),
                WireVal::Str("sql".into()),
                WireVal::I64(wall_ms),
                WireVal::I64(wall_ms),
                WireVal::U32(wall_s),
            ],
            vec![
                WireVal::I32(2),
                WireVal::Str("native".into()),
                WireVal::I64(wall_ms),
                WireVal::I64(wall_ms),
                WireVal::U32(wall_s),
            ],
        ]
    );

    // 2. Identical toUnixTimestamp64Nano across SQL and Native rows for both utc and ny.
    let (_, ns_rows) = ch.select(
        "SELECT id, toUnixTimestamp64Nano(utc), toUnixTimestamp64Nano(ny), toUnixTimestamp(dt_ny) \
         FROM tz_parity ORDER BY id",
    );
    assert_eq!(
        ns_rows,
        vec![
            vec![
                WireVal::I32(1),
                WireVal::I64(expected_ns),
                WireVal::I64(expected_ns),
                WireVal::I64(i64::from(wall_s)),
            ],
            vec![
                WireVal::I32(2),
                WireVal::I64(expected_ns),
                WireVal::I64(expected_ns),
                WireVal::I64(i64::from(wall_s)),
            ],
        ]
    );

    // 3. Equality predicate with UTC toDateTime64 returns BOTH rows; non-UTC zone arg is rejected.
    let (_, eq_rows) = ch.select(
        "SELECT id, src FROM tz_parity \
         WHERE ny = toDateTime64('2026-12-18 12:34:56.789', 3, 'UTC') \
         ORDER BY id",
    );
    assert_eq!(
        eq_rows,
        vec![
            vec![WireVal::I32(1), WireVal::Str("sql".into())],
            vec![WireVal::I32(2), WireVal::Str("native".into())],
        ]
    );
    assert!(
        db.query(
            "SELECT id FROM tz_parity \
             WHERE ny = toDateTime64('2026-12-18 12:34:56.789', 3, 'America/New_York')"
        )
        .is_err(),
        "non-UTC timezone argument to toDateTime64 must return an error"
    );

    // 4. Declared zone metadata is preserved by toTypeName.
    let (_, tn_rows) =
        ch.select("SELECT toTypeName(utc), toTypeName(ny), toTypeName(dt_ny) FROM tz_parity LIMIT 1");
    assert_eq!(
        tn_rows,
        vec![vec![
            WireVal::Str("DateTime64(3, 'UTC')".into()),
            WireVal::Str("DateTime64(3, 'America/New_York')".into()),
            WireVal::Str("DateTime('America/New_York')".into()),
        ]]
    );

    // 5. Native-inserted rows remain stored internally as Int64 UTC epoch nanoseconds
    //    (preserving ReplacingMergeTree keys and integer fast paths).
    let raw_native = db
        .query("SELECT utc, ny, dt_ny FROM tz_parity WHERE id = 2")
        .unwrap();
    assert_eq!(raw_native.rows.len(), 1);
    assert_eq!(raw_native.rows[0][0], JsonValue::Int(expected_ns));
    assert_eq!(raw_native.rows[0][1], JsonValue::Int(expected_ns));
    assert_eq!(
        raw_native.rows[0][2],
        JsonValue::Int(i64::from(wall_s) * 1_000_000_000)
    );

    // 6. HTTP JSONEachRow renders BOTH rows in the exact same text representation.
    let (st, body) = http_post(
        &http_srv.addr,
        "SELECT id, src, utc, ny, dt_ny FROM tz_parity ORDER BY id FORMAT JSONEachRow",
    );
    assert_eq!(st, 200, "HTTP JSONEachRow failed: {body}");
    let parsed: Vec<JsonValue> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| json::parse(l).expect("valid JSONEachRow line"))
        .collect();
    assert_eq!(parsed.len(), 2, "expected 2 JSONEachRow lines: {body}");
    for row in &parsed {
        assert_eq!(
            row.get("utc").and_then(JsonValue::as_str),
            Some("2026-12-18 12:34:56.789")
        );
        assert_eq!(
            row.get("ny").and_then(JsonValue::as_str),
            Some("2026-12-18 12:34:56.789")
        );
        assert_eq!(
            row.get("dt_ny").and_then(JsonValue::as_str),
            Some("2026-12-18 12:34:56")
        );
    }

    tcp_srv.stop();
    http_srv.stop();
}

#[test]
fn test_http_native_raw_integers_and_typed_datetime_rmt_dedup() {
    let dir = temp_dir("http_native_raw");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

    db.query(
        "CREATE TABLE epoch_native (\
            id Int32, \
            ts_s DateTime('UTC'), \
            ts_ms DateTime64(3), \
            ts_us DateTime64(6), \
            ts_ns DateTime64(9)\
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    let s: u32 = 1_797_597_296;
    let ms: i64 = 1_797_597_296_789;
    let us: i64 = 1_797_597_296_789_123;
    let ns: i64 = 1_797_597_296_789_123_456;
    let raw_ns_in_ms: i64 = 1_797_597_296_789_000_000;

    let make_int_req = |id: i32, ts_ms_val: i64| {
        let mut blk = Vec::new();
        write_varint(&mut blk, 5).unwrap(); // ncols
        write_varint(&mut blk, 1).unwrap(); // nrows
        write_ch_string(&mut blk, "id").unwrap();
        write_ch_string(&mut blk, "Int32").unwrap();
        blk.extend_from_slice(&id.to_le_bytes());
        write_ch_string(&mut blk, "ts_s").unwrap();
        write_ch_string(&mut blk, "UInt32").unwrap();
        blk.extend_from_slice(&s.to_le_bytes());
        write_ch_string(&mut blk, "ts_ms").unwrap();
        write_ch_string(&mut blk, "Int64").unwrap();
        blk.extend_from_slice(&ts_ms_val.to_le_bytes());
        write_ch_string(&mut blk, "ts_us").unwrap();
        write_ch_string(&mut blk, "Int64").unwrap();
        blk.extend_from_slice(&us.to_le_bytes());
        write_ch_string(&mut blk, "ts_ns").unwrap();
        write_ch_string(&mut blk, "Int64").unwrap();
        blk.extend_from_slice(&ns.to_le_bytes());
        HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20epoch_native%20FORMAT%20Native".into(),
            headers: HashMap::new(),
            body: blk,
        }
    };

    // Single-node default (APPLY_LEVEL_MAX >= 2): integer-typed wire columns stay raw untouched,
    // including v1.12.0-style Int64 nanoseconds sent into DateTime64(3).
    const { assert!(APPLY_LEVEL_MAX >= 2) };
    let resp = handle_request(&db, &make_int_req(0, raw_ns_in_ms));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    // Apply level 1: integer-typed wire columns stay raw untouched.
    {
        let _lvl = ApplyLevelScope::enter(1);
        let resp = handle_request(&db, &make_int_req(1, ms));
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    }

    // Apply level 2: integer-typed wire columns stay raw untouched (no refusal on raw ns).
    {
        let _lvl = ApplyLevelScope::enter(2);
        let resp = handle_request(&db, &make_int_req(2, raw_ns_in_ms));
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    }

    // Wire columns typed as DateTime / DateTime64(P) decode directly to UTC epoch nanoseconds.
    let mut typed_blk = Vec::new();
    write_varint(&mut typed_blk, 5).unwrap();
    write_varint(&mut typed_blk, 1).unwrap();
    write_ch_string(&mut typed_blk, "id").unwrap();
    write_ch_string(&mut typed_blk, "Int32").unwrap();
    typed_blk.extend_from_slice(&3i32.to_le_bytes());
    write_ch_string(&mut typed_blk, "ts_s").unwrap();
    write_ch_string(&mut typed_blk, "DateTime('UTC')").unwrap();
    typed_blk.extend_from_slice(&s.to_le_bytes());
    write_ch_string(&mut typed_blk, "ts_ms").unwrap();
    write_ch_string(&mut typed_blk, "DateTime64(3)").unwrap();
    typed_blk.extend_from_slice(&ms.to_le_bytes());
    write_ch_string(&mut typed_blk, "ts_us").unwrap();
    write_ch_string(&mut typed_blk, "DateTime64(6)").unwrap();
    typed_blk.extend_from_slice(&us.to_le_bytes());
    write_ch_string(&mut typed_blk, "ts_ns").unwrap();
    write_ch_string(&mut typed_blk, "DateTime64(9)").unwrap();
    typed_blk.extend_from_slice(&ns.to_le_bytes());
    let typed_req = HttpRequest {
        method: "POST".into(),
        path: "/".into(),
        query: "query=INSERT%20INTO%20epoch_native%20FORMAT%20Native".into(),
        headers: HashMap::new(),
        body: typed_blk,
    };
    let resp = handle_request(&db, &typed_req);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    let r0 = db
        .query("SELECT ts_s, ts_ms, ts_us, ts_ns FROM epoch_native WHERE id = 0")
        .unwrap();
    assert_eq!(
        r0.rows,
        vec![vec![
            JsonValue::Int(i64::from(s)),
            JsonValue::Int(raw_ns_in_ms),
            JsonValue::Int(us),
            JsonValue::Int(ns),
        ]]
    );

    let r1 = db
        .query("SELECT ts_s, ts_ms, ts_us, ts_ns FROM epoch_native WHERE id = 1")
        .unwrap();
    assert_eq!(
        r1.rows,
        vec![vec![
            JsonValue::Int(i64::from(s)),
            JsonValue::Int(ms),
            JsonValue::Int(us),
            JsonValue::Int(ns),
        ]]
    );

    let r2 = db
        .query("SELECT ts_s, ts_ms, ts_us, ts_ns FROM epoch_native WHERE id = 2")
        .unwrap();
    assert_eq!(
        r2.rows,
        vec![vec![
            JsonValue::Int(i64::from(s)),
            JsonValue::Int(raw_ns_in_ms),
            JsonValue::Int(us),
            JsonValue::Int(ns),
        ]]
    );

    let r3 = db
        .query("SELECT ts_s, ts_ms, ts_us, ts_ns FROM epoch_native WHERE id = 3")
        .unwrap();
    assert_eq!(
        r3.rows,
        vec![vec![
            JsonValue::Int(i64::from(s) * 1_000_000_000),
            JsonValue::Int(ms * 1_000_000),
            JsonValue::Int(us * 1_000),
            JsonValue::Int(ns),
        ]]
    );

    // ReplacingMergeTree(ver) ORDER BY (id, ts): a pre-existing Int(ns) row (v1.12.0 layout)
    // deduplicates cleanly with a subsequent Native TCP insert carrying a higher version.
    db.query(
        "CREATE TABLE rmt_ts (\
            id Int32, \
            ts DateTime64(3, 'UTC'), \
            ver UInt64, \
            src String\
        ) ENGINE = ReplacingMergeTree(ver) ORDER BY (id, ts)",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO rmt_ts (id, ts, ver, src) VALUES (1, {}, 1, 'v1120')",
        ms * 1_000_000
    ))
    .unwrap();

    let mut ch = ChTcp::connect(tcp_srv.addr());
    ch.send_query("INSERT INTO rmt_ts (id, ts, ver, src) VALUES");
    let pkt = read_varint(&mut ch.reader).unwrap();
    assert_eq!(pkt, 1, "expected Server::Data schema block for rmt_ts INSERT");
    let _ = ch.read_block();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 4).unwrap();
    write_varint(&mut ch.writer, 1).unwrap();
    write_ch_string(&mut ch.writer, "id").unwrap();
    write_ch_string(&mut ch.writer, "Int32").unwrap();
    ch.writer.write_all(&1i32.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ts").unwrap();
    write_ch_string(&mut ch.writer, "DateTime64(3, 'UTC')").unwrap();
    ch.writer.write_all(&ms.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ver").unwrap();
    write_ch_string(&mut ch.writer, "UInt64").unwrap();
    ch.writer.write_all(&2u64.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "src").unwrap();
    write_ch_string(&mut ch.writer, "String").unwrap();
    write_ch_string(&mut ch.writer, "native_v2").unwrap();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    ch.writer.flush().unwrap();
    let _ = ch.drain_until_eos();

    let final_rows = db
        .query("SELECT id, ts, ver, src FROM rmt_ts FINAL ORDER BY id")
        .unwrap();
    assert_eq!(
        final_rows.rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::Int(ms * 1_000_000),
            JsonValue::Int(2),
            JsonValue::String("native_v2".into()),
        ]]
    );

    tcp_srv.stop();
}

#[test]
fn test_native_tcp_integer_wire_preserves_raw_values_and_rmt_dedup() {
    let dir = temp_dir("tcp_int_wire_raw");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

    // 1. Int64 nanoseconds sent over Native TCP into DateTime64(3) stay unchanged at
    //    APPLY_LEVEL_MAX = 2 (matches v1.12.0; no saturation and no InvalidArgument refusal).
    db.query(
        "CREATE TABLE tcp_int_ns (id Int32, ts DateTime64(3)) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    let raw_ns: i64 = 1_797_597_296_789_000_000;
    let mut ch = ChTcp::connect(tcp_srv.addr());
    ch.send_query("INSERT INTO tcp_int_ns (id, ts) VALUES");
    assert_eq!(read_varint(&mut ch.reader).unwrap(), 1);
    let _ = ch.read_block();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 2).unwrap();
    write_varint(&mut ch.writer, 1).unwrap();
    write_ch_string(&mut ch.writer, "id").unwrap();
    write_ch_string(&mut ch.writer, "Int32").unwrap();
    ch.writer.write_all(&1i32.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ts").unwrap();
    write_ch_string(&mut ch.writer, "Int64").unwrap();
    ch.writer.write_all(&raw_ns.to_le_bytes()).unwrap();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    ch.writer.flush().unwrap();
    let _ = ch.drain_until_eos();

    let stored = db.query("SELECT ts FROM tcp_int_ns WHERE id = 1").unwrap();
    assert_eq!(stored.rows, vec![vec![JsonValue::Int(raw_ns)]]);

    // 2. ReplacingMergeTree(ver) ORDER BY (id, ts): a v1.12.0-shaped UInt32 epoch-second row
    //    deduplicates cleanly when re-sent as UInt32 over Native TCP at APPLY_LEVEL_MAX = 2.
    db.query(
        "CREATE TABLE rmt_int_s (\
            id Int32, \
            ts DateTime('UTC'), \
            ver UInt64, \
            src String\
        ) ENGINE = ReplacingMergeTree(ver) ORDER BY (id, ts)",
    )
    .unwrap();
    let raw_s: u32 = 1_797_597_296;
    db.query(&format!(
        "INSERT INTO rmt_int_s (id, ts, ver, src) VALUES (1, {raw_s}, 1, 'v1120')"
    ))
    .unwrap();

    ch.send_query("INSERT INTO rmt_int_s (id, ts, ver, src) VALUES");
    assert_eq!(read_varint(&mut ch.reader).unwrap(), 1);
    let _ = ch.read_block();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 4).unwrap();
    write_varint(&mut ch.writer, 1).unwrap();
    write_ch_string(&mut ch.writer, "id").unwrap();
    write_ch_string(&mut ch.writer, "Int32").unwrap();
    ch.writer.write_all(&1i32.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ts").unwrap();
    write_ch_string(&mut ch.writer, "UInt32").unwrap();
    ch.writer.write_all(&raw_s.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ver").unwrap();
    write_ch_string(&mut ch.writer, "UInt64").unwrap();
    ch.writer.write_all(&2u64.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "src").unwrap();
    write_ch_string(&mut ch.writer, "String").unwrap();
    write_ch_string(&mut ch.writer, "native_u32").unwrap();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    ch.writer.flush().unwrap();
    let _ = ch.drain_until_eos();

    let final_rows = db
        .query("SELECT id, ts, ver, src FROM rmt_int_s FINAL ORDER BY id")
        .unwrap();
    assert_eq!(
        final_rows.rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::Int(i64::from(raw_s)),
            JsonValue::Int(2),
            JsonValue::String("native_u32".into()),
        ]]
    );

    tcp_srv.stop();
}

fn wait_until(timeout: Duration, desc: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for: {desc}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn run_cluster_tcp_http_native_parity(label: &str, preserve_downgrade: bool, expected_level: u32) {
    let dir = temp_dir(label);
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    let mut http_srvs = Vec::new();

    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.0.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 25;
        cfg.election_timeout_ms = 140;
        cfg.snapshot_threshold = 4096;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join(format!("db_{nid}")))).expect("open db"),
        );
        http_srvs.push(spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn shard http"));
        dbs.push(Arc::clone(&db));
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        let mut scfg = ShardRaftConfig::new(
            0,
            nid,
            node.addr().to_string(),
            peers,
            dir.0.join(format!("mr_{nid}")),
            db,
        );
        scfg.heartbeat_ms = 25;
        scfg.election_timeout_ms = 140;
        scfg.preserve_downgrade = preserve_downgrade;
        node.add_shard_with_config(scfg).expect("attach shard 0");
    }

    wait_until(
        Duration::from_secs(12),
        &format!("{label}: leader elected and all replicas at apply_level={expected_level}"),
        || {
            let has_leader = nodes.iter().any(|n| {
                n.shard_status(0)
                    .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
            });
            let all_level = nodes.iter().all(|n| {
                n.shard_status(0)
                    .is_ok_and(|s| s.apply_level == expected_level)
            });
            has_leader && all_level
        },
    );

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .enumerate()
            .map(|(idx, n)| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: http_srvs[idx].addr.clone(),
            })
            .collect(),
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(topology, None, "localhost"));
    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE tz_cluster (\
                id Int32, \
                src String, \
                utc DateTime64(3, 'UTC'), \
                ny DateTime64(3, 'America/New_York'), \
                dt_ny DateTime('America/New_York')\
            ) ENGINE = MergeTree() ORDER BY id"
                .into(),
            None,
            Duration::from_secs(6),
        )
        .expect("create tz_cluster");

    wait_until(
        Duration::from_secs(10),
        &format!("{label}: all replicas see tz_cluster"),
        || {
            dbs.iter().all(|db| {
                db.query("SELECT count() FROM tz_cluster")
                    .is_ok_and(|r| r.rows.first().and_then(|row| row.first()) == Some(&JsonValue::Int(0)))
            })
        },
    );

    let ring = parse_shard_spec(&format!("0=http://{}", http_srvs[0].addr)).expect("shard ring");
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router)),
    )
    .expect("spawn coordinator");
    let coord_tcp = spawn_clickhouse_tcp_server_with_handler(
        Arc::new(CoordinatorClickHouseHandler::new(coord.state().clone())),
        ClickHouseTcpConfig::new("127.0.0.1:0"),
    )
    .expect("spawn coordinator ch tcp");

    let wall_s: u32 = 1_797_597_296;
    let wall_ms: i64 = 1_797_597_296_789;
    let expected_ns: i64 = 1_797_597_296_789_000_000;
    let expected_s_ns: i64 = i64::from(wall_s) * 1_000_000_000;

    // Row 1: Coordinator Native TCP with typed DateTime / DateTime64 wire columns.
    let mut ch = ChTcp::connect(coord_tcp.addr());
    ch.send_query("INSERT INTO tz_cluster (id, src, utc, ny, dt_ny) VALUES");
    assert_eq!(read_varint(&mut ch.reader).unwrap(), 1);
    let (schema, _) = ch.read_block();
    assert_eq!(
        schema,
        vec![
            ("id".into(), "Int32".into()),
            ("src".into(), "String".into()),
            ("utc".into(), "DateTime64(3, 'UTC')".into()),
            ("ny".into(), "DateTime64(3)".into()),
            ("dt_ny".into(), "DateTime".into()),
        ],
        "{label}: unexpected coordinator INSERT schema wire types"
    );
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 5).unwrap();
    write_varint(&mut ch.writer, 1).unwrap();
    write_ch_string(&mut ch.writer, "id").unwrap();
    write_ch_string(&mut ch.writer, "Int32").unwrap();
    ch.writer.write_all(&1i32.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "src").unwrap();
    write_ch_string(&mut ch.writer, "String").unwrap();
    write_ch_string(&mut ch.writer, "coord_tcp_typed").unwrap();
    write_ch_string(&mut ch.writer, "utc").unwrap();
    write_ch_string(&mut ch.writer, "DateTime64(3, 'UTC')").unwrap();
    ch.writer.write_all(&wall_ms.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ny").unwrap();
    write_ch_string(&mut ch.writer, "DateTime64(3)").unwrap();
    ch.writer.write_all(&wall_ms.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "dt_ny").unwrap();
    write_ch_string(&mut ch.writer, "DateTime").unwrap();
    ch.writer.write_all(&wall_s.to_le_bytes()).unwrap();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    ch.writer.flush().unwrap();
    let _ = ch.drain_until_eos();

    // Row 2: Coordinator HTTP FORMAT Native (Multi-Raft replicated) with typed DateTime columns.
    let mut http_typed = Vec::new();
    write_varint(&mut http_typed, 5).unwrap();
    write_varint(&mut http_typed, 1).unwrap();
    write_ch_string(&mut http_typed, "id").unwrap();
    write_ch_string(&mut http_typed, "Int32").unwrap();
    http_typed.extend_from_slice(&2i32.to_le_bytes());
    write_ch_string(&mut http_typed, "src").unwrap();
    write_ch_string(&mut http_typed, "String").unwrap();
    write_ch_string(&mut http_typed, "coord_http_typed").unwrap();
    write_ch_string(&mut http_typed, "utc").unwrap();
    write_ch_string(&mut http_typed, "DateTime64(3, 'UTC')").unwrap();
    http_typed.extend_from_slice(&wall_ms.to_le_bytes());
    write_ch_string(&mut http_typed, "ny").unwrap();
    write_ch_string(&mut http_typed, "DateTime64(3)").unwrap();
    http_typed.extend_from_slice(&wall_ms.to_le_bytes());
    write_ch_string(&mut http_typed, "dt_ny").unwrap();
    write_ch_string(&mut http_typed, "DateTime").unwrap();
    http_typed.extend_from_slice(&wall_s.to_le_bytes());
    let receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            "query=INSERT%20INTO%20tz_cluster%20FORMAT%20Native".into(),
            &http_typed,
            BTreeMap::new(),
            None,
            Duration::from_secs(6),
        )
        .expect("propose HTTP FORMAT Native typed insert");
    assert_eq!(
        receipt.http_status,
        Some(200),
        "{label}: Multi-Raft HTTP FORMAT Native typed insert failed: {receipt:?}"
    );

    // Row 3: Coordinator Native TCP with integer-typed wire columns (raw ns Int64 into DateTime64(3)
    // and raw seconds UInt32 into DateTime).
    ch.send_query("INSERT INTO tz_cluster (id, src, utc, ny, dt_ny) VALUES");
    assert_eq!(read_varint(&mut ch.reader).unwrap(), 1);
    let _ = ch.read_block();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 5).unwrap();
    write_varint(&mut ch.writer, 1).unwrap();
    write_ch_string(&mut ch.writer, "id").unwrap();
    write_ch_string(&mut ch.writer, "Int32").unwrap();
    ch.writer.write_all(&3i32.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "src").unwrap();
    write_ch_string(&mut ch.writer, "String").unwrap();
    write_ch_string(&mut ch.writer, "coord_tcp_int").unwrap();
    write_ch_string(&mut ch.writer, "utc").unwrap();
    write_ch_string(&mut ch.writer, "Int64").unwrap();
    ch.writer.write_all(&expected_ns.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "ny").unwrap();
    write_ch_string(&mut ch.writer, "Int64").unwrap();
    ch.writer.write_all(&expected_ns.to_le_bytes()).unwrap();
    write_ch_string(&mut ch.writer, "dt_ny").unwrap();
    write_ch_string(&mut ch.writer, "UInt32").unwrap();
    ch.writer.write_all(&wall_s.to_le_bytes()).unwrap();
    write_varint(&mut ch.writer, 2).unwrap();
    write_ch_string(&mut ch.writer, "").unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    write_varint(&mut ch.writer, 0).unwrap();
    ch.writer.flush().unwrap();
    let _ = ch.drain_until_eos();

    // Row 4: Coordinator HTTP FORMAT Native (Multi-Raft replicated) with the exact same
    // integer-typed wire columns — must succeed and store identical raw integers as Row 3.
    let mut http_int = Vec::new();
    write_varint(&mut http_int, 5).unwrap();
    write_varint(&mut http_int, 1).unwrap();
    write_ch_string(&mut http_int, "id").unwrap();
    write_ch_string(&mut http_int, "Int32").unwrap();
    http_int.extend_from_slice(&4i32.to_le_bytes());
    write_ch_string(&mut http_int, "src").unwrap();
    write_ch_string(&mut http_int, "String").unwrap();
    write_ch_string(&mut http_int, "coord_http_int").unwrap();
    write_ch_string(&mut http_int, "utc").unwrap();
    write_ch_string(&mut http_int, "Int64").unwrap();
    http_int.extend_from_slice(&expected_ns.to_le_bytes());
    write_ch_string(&mut http_int, "ny").unwrap();
    write_ch_string(&mut http_int, "Int64").unwrap();
    http_int.extend_from_slice(&expected_ns.to_le_bytes());
    write_ch_string(&mut http_int, "dt_ny").unwrap();
    write_ch_string(&mut http_int, "UInt32").unwrap();
    http_int.extend_from_slice(&wall_s.to_le_bytes());
    let receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            "query=INSERT%20INTO%20tz_cluster%20FORMAT%20Native".into(),
            &http_int,
            BTreeMap::new(),
            None,
            Duration::from_secs(6),
        )
        .expect("propose HTTP FORMAT Native int insert");
    assert_eq!(
        receipt.http_status,
        Some(200),
        "{label}: Multi-Raft HTTP FORMAT Native int insert failed: {receipt:?}"
    );

    wait_until(
        Duration::from_secs(10),
        &format!("{label}: all replicas have all 4 rows"),
        || {
            dbs.iter().all(|db| {
                db.query("SELECT count() FROM tz_cluster")
                    .is_ok_and(|r| r.rows.first().and_then(|row| row.first()) == Some(&JsonValue::Int(4)))
            })
        },
    );

    // Every replica must hold identical rows:
    // - Rows 1 & 2 (typed wire DateTime/DateTime64): UTC epoch nanoseconds.
    // - Rows 3 & 4 (integer-typed wire Int64/UInt32): raw integers, matching TCP and HTTP.
    let expected_rows = vec![
        vec![
            JsonValue::Int(1),
            JsonValue::Int(expected_ns),
            JsonValue::Int(expected_ns),
            JsonValue::Int(expected_s_ns),
        ],
        vec![
            JsonValue::Int(2),
            JsonValue::Int(expected_ns),
            JsonValue::Int(expected_ns),
            JsonValue::Int(expected_s_ns),
        ],
        vec![
            JsonValue::Int(3),
            JsonValue::Int(expected_ns),
            JsonValue::Int(expected_ns),
            JsonValue::Int(i64::from(wall_s)),
        ],
        vec![
            JsonValue::Int(4),
            JsonValue::Int(expected_ns),
            JsonValue::Int(expected_ns),
            JsonValue::Int(i64::from(wall_s)),
        ],
    ];
    for (idx, db) in dbs.iter().enumerate() {
        let got = db
            .query("SELECT id, utc, ny, dt_ny FROM tz_cluster ORDER BY id")
            .unwrap();
        assert_eq!(
            got.rows, expected_rows,
            "{label}: replica {} row mismatch",
            idx + 1
        );
    }

    // Coordinator Native TCP SELECT returns stripped non-UTC wire types and identical ticks.
    let (cols, tcp_rows) =
        ch.select("SELECT id, utc, ny, dt_ny FROM tz_cluster WHERE id <= 2 ORDER BY id");
    assert_eq!(
        cols,
        vec![
            ("id".into(), "Int32".into()),
            ("utc".into(), "DateTime64(3, 'UTC')".into()),
            ("ny".into(), "DateTime64(3)".into()),
            ("dt_ny".into(), "DateTime".into()),
        ],
        "{label}: unexpected coordinator Native TCP SELECT wire types"
    );
    assert_eq!(
        tcp_rows,
        vec![
            vec![
                WireVal::I32(1),
                WireVal::I64(wall_ms),
                WireVal::I64(wall_ms),
                WireVal::U32(wall_s),
            ],
            vec![
                WireVal::I32(2),
                WireVal::I64(wall_ms),
                WireVal::I64(wall_ms),
                WireVal::U32(wall_s),
            ],
        ]
    );

    // Coordinator scatter-gather HTTP JSONEachRow renders both typed rows identically.
    let (st, body) = http_post(
        &coord.addr,
        "SELECT id, utc, ny, dt_ny FROM tz_cluster WHERE id <= 2 ORDER BY id FORMAT JSONEachRow",
    );
    assert_eq!(st, 200, "{label}: coordinator HTTP JSONEachRow failed: {body}");
    let parsed: Vec<JsonValue> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| json::parse(l).expect("valid JSONEachRow line"))
        .collect();
    assert_eq!(parsed.len(), 2, "{label}: expected 2 JSONEachRow lines: {body}");
    for row in &parsed {
        assert_eq!(
            row.get("utc").and_then(JsonValue::as_str),
            Some("2026-12-18 12:34:56.789")
        );
        assert_eq!(
            row.get("ny").and_then(JsonValue::as_str),
            Some("2026-12-18 12:34:56.789")
        );
        assert_eq!(
            row.get("dt_ny").and_then(JsonValue::as_str),
            Some("2026-12-18 12:34:56")
        );
    }

    coord_tcp.stop();
    coord.stop();
    for srv in http_srvs {
        srv.stop();
    }
    for node in nodes {
        node.stop();
    }
}

#[test]
fn test_cluster_coordinator_tcp_and_http_native_parity_at_levels_1_and_2() {
    run_cluster_tcp_http_native_parity("cluster_l1", true, 1);
    run_cluster_tcp_http_native_parity("cluster_l2", false, APPLY_LEVEL_MAX);
}
