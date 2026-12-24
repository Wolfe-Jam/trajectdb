//! E2E regression tests for:
//! 1. Cooperative deadline, `KILL QUERY`, per-query memory budget, `range()` cap, and `/healthz`
//!    responsiveness during heavy array/lambda expression evaluation.
//! 2. Documented cancellation error codes across REST, ClickHouse HTTP, ClickHouse Native TCP
//!    (including concurrent `Client::Cancel` packets), PGwire, and Arrow Flight SQL.
//! 3. `count(*)` / `count()` over derived tables containing `arrayJoin(...)` on `spans` and
//!    custom MergeTree tables across REST, ClickHouse HTTP, PGwire, and ClickHouse Native TCP.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::server::grpc::{
    FLIGHT_SQL_CMD_STATEMENT_QUERY, GrpcServerConfig, spawn_grpc_server,
};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::server::pgwire::{PgWireConfig, spawn_pgwire_server_with_config};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_qlim_{tag}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&str>,
    timeout: Duration,
) -> HttpResp {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(timeout)).unwrap();
    s.set_write_timeout(Some(timeout)).unwrap();
    let req = match body {
        Some(b) => {
            let ct = content_type.unwrap_or("application/json");
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            )
        }
        None => format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    };
    s.write_all(req.as_bytes()).expect("write http request");
    s.flush().unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read http response");
    let (head, raw_body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let decoded_body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = String::new();
        let mut rest = raw_body;
        while let Some((size_line, tail)) = rest.split_once("\r\n") {
            let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
            if size == 0 {
                break;
            }
            out.push_str(tail.get(..size).unwrap_or(tail));
            rest = tail.get(size + 2..).unwrap_or("");
        }
        out
    } else {
        raw_body.to_string()
    };
    HttpResp {
        status,
        headers,
        body: decoded_body,
    }
}

fn rest_query(addr: &str, sql: &str, timeout: Duration) -> HttpResp {
    let payload = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    http_request(
        addr,
        "POST",
        "/api/v1/query",
        Some("application/json"),
        Some(&payload),
        timeout,
    )
}

fn ch_http_query(addr: &str, sql: &str, timeout: Duration) -> HttpResp {
    http_request(
        addr,
        "POST",
        "/",
        Some("text/plain"),
        Some(sql),
        timeout,
    )
}

// ── ClickHouse Native TCP minimal client helpers ─────────────────────────────

fn ch_tcp_connect(addr: SocketAddr, timeout: Duration) -> TcpStream {
    let mut stream = TcpStream::connect(addr).expect("connect clickhouse tcp");
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();

    // Client::Hello (packet 0), rev = 54405
    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap();
    write_ch_string(&mut hello, "qlim-test-client").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 1).unwrap();
    write_varint(&mut hello, 54405).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    stream.write_all(&hello).unwrap();
    stream.flush().unwrap();

    // Server::Hello (packet 0)
    let pkt = read_varint(&mut stream).unwrap();
    assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
    let _srv_name = read_ch_string(&mut stream, 4096).unwrap();
    let _major = read_varint(&mut stream).unwrap();
    let _minor = read_varint(&mut stream).unwrap();
    let rev = read_varint(&mut stream).unwrap();
    let _tz = read_ch_string(&mut stream, 4096).unwrap();
    let _disp = read_ch_string(&mut stream, 4096).unwrap();
    if rev >= 54401 {
        let _patch = read_varint(&mut stream).unwrap();
    }
    stream
}

fn ch_tcp_send_query(stream: &mut TcpStream, qid: &str, sql: &str) {
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap(); // Client::Query
    write_ch_string(&mut q, qid).unwrap();
    q.push(0); // ClientInfo: query_kind = 0
    write_ch_string(&mut q, "").unwrap(); // end of settings
    write_varint(&mut q, 2).unwrap(); // Stage::Complete
    write_varint(&mut q, 0).unwrap(); // Compression::Disabled
    write_ch_string(&mut q, sql).unwrap();
    // Empty external tables Data block (packet 2)
    write_varint(&mut q, 2).unwrap();
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap(); // BlockInfo end
    write_varint(&mut q, 0).unwrap(); // 0 cols
    write_varint(&mut q, 0).unwrap(); // 0 rows
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();
}

/// Read all response packets for one ClickHouse Native TCP query until EndOfStream (5) or
/// Server::Exception (2). Returns `Ok(first_scalar_i64)` or `Err((code, message))`.
fn ch_tcp_read_single_i64_or_exception(stream: &mut TcpStream) -> Result<Option<i64>, (i32, String)> {
    let mut first_val: Option<i64> = None;
    loop {
        let ptype = read_varint(stream).expect("read ch tcp packet type");
        match ptype {
            1 => {
                // Server::Data
                let _tbl = read_ch_string(stream, 4096).unwrap();
                // BlockInfo
                loop {
                    let field = read_varint(stream).unwrap();
                    match field {
                        0 => break,
                        1 => {
                            let mut b = [0u8; 1];
                            stream.read_exact(&mut b).unwrap();
                        }
                        2 => {
                            let mut b = [0u8; 4];
                            stream.read_exact(&mut b).unwrap();
                        }
                        other => panic!("unexpected BlockInfo field {other}"),
                    }
                }
                let ncols = read_varint(stream).unwrap() as usize;
                let nrows = read_varint(stream).unwrap() as usize;
                for c in 0..ncols {
                    let _cname = read_ch_string(stream, 4096).unwrap();
                    let ctype = read_ch_string(stream, 4096).unwrap();
                    if nrows == 0 {
                        continue;
                    }
                    let inner_type = ctype
                        .strip_prefix("Nullable(")
                        .and_then(|s| s.strip_suffix(')'))
                        .inspect(|_| {
                            let mut nulls = vec![0u8; nrows];
                            stream.read_exact(&mut nulls).unwrap();
                        })
                        .unwrap_or(ctype.as_str());
                    match inner_type {
                        "UInt64" | "Int64" => {
                            for r in 0..nrows {
                                let mut b = [0u8; 8];
                                stream.read_exact(&mut b).unwrap();
                                if c == 0 && r == 0 && first_val.is_none() {
                                    first_val = Some(i64::from_le_bytes(b));
                                }
                            }
                        }
                        "Float64" => {
                            for r in 0..nrows {
                                let mut b = [0u8; 8];
                                stream.read_exact(&mut b).unwrap();
                                if c == 0 && r == 0 && first_val.is_none() {
                                    first_val = Some(f64::from_le_bytes(b) as i64);
                                }
                            }
                        }
                        "UInt8" | "Int8" | "Bool" => {
                            for r in 0..nrows {
                                let mut b = [0u8; 1];
                                stream.read_exact(&mut b).unwrap();
                                if c == 0 && r == 0 && first_val.is_none() {
                                    first_val = Some(b[0] as i64);
                                }
                            }
                        }
                        "UInt16" | "Int16" => {
                            for r in 0..nrows {
                                let mut b = [0u8; 2];
                                stream.read_exact(&mut b).unwrap();
                                if c == 0 && r == 0 && first_val.is_none() {
                                    first_val = Some(i16::from_le_bytes(b) as i64);
                                }
                            }
                        }
                        "UInt32" | "Int32" => {
                            for r in 0..nrows {
                                let mut b = [0u8; 4];
                                stream.read_exact(&mut b).unwrap();
                                if c == 0 && r == 0 && first_val.is_none() {
                                    first_val = Some(i32::from_le_bytes(b) as i64);
                                }
                            }
                        }
                        "String" => {
                            for _ in 0..nrows {
                                let _ = read_ch_string(stream, 1024 * 1024).unwrap();
                            }
                        }
                        other => panic!("unexpected CH column type in test: {other}"),
                    }
                }
            }
            2 => {
                // Server::Exception
                let mut code_b = [0u8; 4];
                stream.read_exact(&mut code_b).unwrap();
                let code = i32::from_le_bytes(code_b);
                let _name = read_ch_string(stream, 4096).unwrap();
                let msg = read_ch_string(stream, 65536).unwrap();
                let _stack = read_ch_string(stream, 65536).unwrap();
                let mut nested = [0u8; 1];
                stream.read_exact(&mut nested).unwrap();
                return Err((code, msg));
            }
            3 => {
                // Server::Progress (rev 54405: rows, bytes, total_rows)
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
            }
            5 => return Ok(first_val), // Server::EndOfStream
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let mut b1 = [0u8; 1];
                stream.read_exact(&mut b1).unwrap();
                let _ = read_varint(stream).unwrap();
                stream.read_exact(&mut b1).unwrap();
            }
            other => panic!("unexpected CH TCP packet type {other}"),
        }
    }
}

// ── PGwire minimal client helpers ────────────────────────────────────────────

fn pg_connect(addr: &str, timeout: Duration) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(timeout)).unwrap();
    s.set_write_timeout(Some(timeout)).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0postgres\0database\0default\0\0");
    let len = (body.len() + 4) as u32;
    s.write_all(&len.to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
    s.flush().unwrap();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut payload = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut payload).unwrap();
        }
        if tag == b'Z' {
            break;
        }
        assert_ne!(tag, b'E', "PG startup error: {}", String::from_utf8_lossy(&payload));
    }
    s
}

fn pg_query(s: &mut TcpStream, sql: &str) -> (Option<String>, Vec<Vec<String>>) {
    let mut msg = Vec::with_capacity(sql.len() + 6);
    msg.push(b'Q');
    msg.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    msg.extend_from_slice(sql.as_bytes());
    msg.push(0);
    s.write_all(&msg).unwrap();
    s.flush().unwrap();

    let mut err_code: Option<String> = None;
    let mut rows: Vec<Vec<String>> = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut body = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut body).unwrap();
        }
        match tag {
            b'D' => {
                let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(n);
                for _ in 0..n {
                    let flen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if flen < 0 {
                        row.push("NULL".into());
                    } else {
                        let u = flen as usize;
                        row.push(String::from_utf8_lossy(&body[pos..pos + u]).to_string());
                        pos += u;
                    }
                }
                rows.push(row);
            }
            b'E' => {
                let mut pos = 0usize;
                while pos < body.len() && body[pos] != 0 {
                    let f = body[pos];
                    pos += 1;
                    let z = body[pos..]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(body.len() - pos);
                    let v = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
                    pos += z + 1;
                    if f == b'C' {
                        err_code = Some(v);
                    }
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    (err_code, rows)
}

// ── Minimal HTTP/2 + Flight SQL helper ───────────────────────────────────────

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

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

fn flight_statement_get_info(addr: &str, sql: &str, timeout: Duration) -> (u32, String) {
    let mut cmd = ProtoWriter::new();
    cmd.write_string(1, sql);
    let mut any = ProtoWriter::new();
    any.write_string(1, FLIGHT_SQL_CMD_STATEMENT_QUERY);
    any.write_bytes(2, &cmd.into_bytes());
    let mut desc = ProtoWriter::new();
    desc.write_varint(1, 2); // DescriptorType::CMD
    desc.write_bytes(2, &any.into_bytes());
    let proto = desc.into_bytes();

    let mut s = TcpStream::connect(addr).expect("connect flight grpc");
    s.set_read_timeout(Some(timeout)).unwrap();
    s.set_write_timeout(Some(timeout)).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write(&mut s, 0x4, 0, 0, &[]);

    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(
        &mut hdrs,
        ":path",
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
    );
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    h2_write(&mut s, 0x1, 0x4, 1, &hdrs);

    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0);
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(&proto);
    h2_write(&mut s, 0x0, 0x1, 1, &frame);
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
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
        } else if sid == 1 && ft == 0x0 && (fl & 0x1) != 0 {
            break;
        }
    }
    let st = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(99);
    let msg = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    (st, msg)
}

fn wait_for_active_query_id(db: &TrajectDb, needle: &str, timeout: Duration) -> String {
    let start = Instant::now();
    while start.elapsed() < timeout {
        for p in db.list_active_queries() {
            if p.query.contains(needle) {
                return p.query_id;
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "timed out waiting for active query containing '{needle}'; active: {:?}",
        db.list_active_queries()
            .into_iter()
            .map(|p| (p.query_id, p.query))
            .collect::<Vec<_>>()
    );
}

fn wait_until_query_gone(db: &TrajectDb, qid: &str, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if !db.list_active_queries().iter().any(|p| p.query_id == qid) {
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("query '{qid}' remained in system.processes after {timeout:?}");
}

// ============================================================================
// 1. Array/lambda limits: deadline, KILL QUERY, memory budget, range() cap, /healthz
// ============================================================================

fn linux_proc_status_kb(field: &str) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(field) {
                return rest.split_whitespace().next()?.parse::<u64>().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = field;
        None
    }
}

#[test]
fn test_array_lambda_deadline_kill_memory_budget_and_healthz() {
    // 1A. --max-query-ms 1500 stops nested arrayMap/range near the deadline (504 / CH code 159)
    {
        let dir = TempDirGuard::new("array_deadline");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(1500);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 8;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let sql = "SELECT arraySum(arrayMap(x -> arraySum(range(100000)), range(10000)))";

        let t0 = Instant::now();
        let r_rest = rest_query(&srv.addr, sql, Duration::from_secs(10));
        let rest_elapsed = t0.elapsed();
        assert_eq!(
            r_rest.status, 504,
            "REST arrayMap deadline expected 504, got {}: {}",
            r_rest.status, r_rest.body
        );
        assert!(
            rest_elapsed < Duration::from_millis(3500),
            "REST arrayMap took {rest_elapsed:?} past 1500ms deadline"
        );

        let t1 = Instant::now();
        let r_ch = ch_http_query(&srv.addr, sql, Duration::from_secs(10));
        let ch_elapsed = t1.elapsed();
        assert_eq!(
            r_ch.status, 504,
            "ClickHouse HTTP arrayMap deadline expected 504, got {}: {}",
            r_ch.status, r_ch.body
        );
        assert_eq!(
            r_ch.headers.get("x-clickhouse-exception-code").map(String::as_str),
            Some("159"),
            "ClickHouse HTTP deadline expected exception code 159, headers={:?}",
            r_ch.headers
        );
        assert!(
            ch_elapsed < Duration::from_millis(3500),
            "ClickHouse HTTP arrayMap took {ch_elapsed:?} past 1500ms deadline"
        );

        srv.stop();
        drop(db);
    }

    // 1B. KILL QUERY stops nested arrayMap and removes it from system.processes within 2s
    {
        let dir = TempDirGuard::new("array_kill");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = None;
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let addr = srv.addr.clone();
        let heavy_sql = "SELECT /* kill_array_loop */ arraySum(arrayMap(y -> arraySum(arrayMap(x -> x + y, range(100000))), range(100000)))";
        let worker = thread::spawn(move || rest_query(&addr, heavy_sql, Duration::from_secs(15)));

        let qid = wait_for_active_query_id(&db, "kill_array_loop", Duration::from_secs(5));
        let killed_at = Instant::now();
        let kill_resp = rest_query(
            &srv.addr,
            &format!("KILL QUERY WHERE query_id = '{qid}'"),
            Duration::from_secs(5),
        );
        assert_eq!(
            kill_resp.status, 200,
            "KILL QUERY failed: {} {}",
            kill_resp.status, kill_resp.body
        );

        let resp = worker.join().expect("killed worker thread");
        let stop_elapsed = killed_at.elapsed();
        assert!(
            stop_elapsed < Duration::from_secs(2),
            "nested arrayMap took {stop_elapsed:?} to stop after KILL QUERY"
        );
        assert_eq!(
            resp.status, 499,
            "killed REST query expected 499, got {}: {}",
            resp.status, resp.body
        );
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));

        srv.stop();
        drop(db);
    }

    // 1C. Memory budget bounds arrayFlatten(arrayMap(...)) (429 / code 241) and range() cap fails
    //     before allocating huge Vecs
    {
        let dir = TempDirGuard::new("array_mem");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(10_000);
        cfg.max_query_memory_bytes = 8 * 1024 * 1024; // 8 MiB
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let oom_sql = "SELECT length(arrayFlatten(arrayMap(x -> range(100000), range(100000))))";
        let t0 = Instant::now();
        let r_rest = rest_query(&srv.addr, oom_sql, Duration::from_secs(10));
        assert_eq!(
            r_rest.status, 429,
            "arrayFlatten memory overflow expected 429, got {}: {}",
            r_rest.status, r_rest.body
        );
        assert!(
            r_rest.body.contains("max_query_memory_bytes"),
            "expected memory budget diagnostic, got: {}",
            r_rest.body
        );
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "arrayFlatten memory limit took {:?}",
            t0.elapsed()
        );

        let r_ch = ch_http_query(&srv.addr, oom_sql, Duration::from_secs(10));
        assert_eq!(
            r_ch.headers.get("x-clickhouse-exception-code").map(String::as_str),
            Some("241"),
            "ClickHouse HTTP memory overflow expected code 241, status={} headers={:?} body={}",
            r_ch.status,
            r_ch.headers,
            r_ch.body
        );

        // Oversized range() fails BEFORE allocating against the 16 MiB query memory budget
        // (HTTP 429 / CH code 241 MEMORY_LIMIT_EXCEEDED), without an artificial 500k element wall.
        let r_cap = rest_query(&srv.addr, "SELECT length(range(10000000))", Duration::from_secs(5));
        assert_eq!(
            r_cap.status, 429,
            "oversized range() expected 429 (MEMORY_LIMIT_EXCEEDED), got {}: {}",
            r_cap.status, r_cap.body
        );
        let r_cap_ch =
            ch_http_query(&srv.addr, "SELECT length(range(10000000))", Duration::from_secs(5));
        assert_eq!(
            r_cap_ch
                .headers
                .get("x-clickhouse-exception-code")
                .map(String::as_str),
            Some("241"),
            "ClickHouse HTTP oversized range() expected code 241, status={} headers={:?} body={}",
            r_cap_ch.status,
            r_cap_ch.headers,
            r_cap_ch.body
        );

        // Doubling string accumulator inside arrayFold must fail fast at the memory budget (no OOM)
        for fold_sql in [
            "SELECT length(arrayFold((acc, x) -> concat(acc, acc), range(64), 'x'))",
            "SELECT length(arrayFold((acc, x) -> acc || acc, range(64), 'x'))",
        ] {
            let tf = Instant::now();
            let r_fold = rest_query(&srv.addr, fold_sql, Duration::from_secs(5));
            assert_eq!(
                r_fold.status, 429,
                "doubling arrayFold expected 429, got {}: {} ({fold_sql})",
                r_fold.status, r_fold.body
            );
            assert!(
                tf.elapsed() < Duration::from_secs(2),
                "doubling arrayFold took {:?} ({fold_sql})",
                tf.elapsed()
            );
        }

        // arrayZip / arrayConcat / arraySort also obey memory budget without OOM
        let r_zip = rest_query(
            &srv.addr,
            "SELECT length(arrayZip(range(100000), range(100000), range(100000)))",
            Duration::from_secs(5),
        );
        assert_eq!(
            r_zip.status, 429,
            "oversized arrayZip expected 429 under 8 MiB budget, got {}: {}",
            r_zip.status, r_zip.body
        );

        srv.stop();
        drop(db);
    }

    // 1D. 4 concurrent heavy array queries MUST NEVER make /healthz or SELECT 1 return 503
    //     even on a compact 4-worker HTTP server!
    {
        let dir = TempDirGuard::new("array_healthz");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(2000);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let heavy_sql = "SELECT arraySum(arrayMap(x -> arraySum(range(100000)), range(10000)))";
        let barrier = Arc::new(Barrier::new(5));
        let done_flag = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let addr = srv.addr.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                let started = Instant::now();
                let resp = rest_query(&addr, heavy_sql, Duration::from_secs(10));
                (resp.status, resp.body, started.elapsed())
            }));
        }

        barrier.wait();
        thread::sleep(Duration::from_millis(80));

        // Probe /healthz and SELECT 1 repeatedly while the 4 concurrent heavy queries are running
        let mut probes_ok = 0usize;
        for _ in 0..6 {
            let h = http_request(&srv.addr, "GET", "/healthz", None, None, Duration::from_secs(3));
            assert_eq!(
                h.status, 200,
                "/healthz must stay 200 during 4 concurrent heavy array queries, got {}: {}",
                h.status, h.body
            );
            let s1 = rest_query(&srv.addr, "SELECT 1", Duration::from_secs(3));
            assert_eq!(
                s1.status, 200,
                "SELECT 1 must stay 200 during 4 concurrent heavy array queries, got {}: {}",
                s1.status, s1.body
            );
            probes_ok += 1;
            if done_flag.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }
        assert!(probes_ok >= 3);

        for h in handles {
            let (status, body, elapsed) = h.join().expect("heavy query thread");
            assert!(
                status == 504 || status == 503,
                "heavy concurrent query expected 504 (deadline) or 503 (governor headroom), got {status}: {body}"
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "heavy concurrent query stalled for {elapsed:?}"
            );
        }
        done_flag.store(true, Ordering::Release);

        srv.stop();
        drop(db);
    }

    // 1E. Ordinary multi-thousand-row scans calling range(64) / arrayMap MUST release per-row
    //     eval memory and never hit spurious 429 under a tight memory budget!
    {
        let dir = TempDirGuard::new("array_per_row_release");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(15_000);
        cfg.max_query_memory_bytes = 2 * 1024 * 1024; // 2 MiB (3000 * 64 * 32B = ~6 MiB if leaked!)
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE t_scan (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        for batch in 0..30 {
            let vals: Vec<String> = (0..100)
                .map(|i| format!("({})", batch * 100 + i + 1))
                .collect();
            db.query(&format!("INSERT INTO t_scan VALUES {}", vals.join(",")))
                .unwrap();
        }
        db.custom_tables().flush_table("t_scan").unwrap();

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let r_where = rest_query(
            &srv.addr,
            "SELECT count(*) FROM t_scan WHERE arrayElement(range(64), 1) = 0",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_where.status, 200,
            "per-row WHERE range(64) scan hit spurious error {}: {}",
            r_where.status, r_where.body
        );
        assert!(
            r_where.body.contains("3000"),
            "expected 3000 matching rows, got: {}",
            r_where.body
        );

        let r_proj = rest_query(
            &srv.addr,
            "SELECT id, arraySum(arrayMap(x -> x + id, range(64))) AS s FROM t_scan",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_proj.status, 200,
            "per-row projection arrayMap(range(64)) scan hit spurious error {}: {}",
            r_proj.status, r_proj.body
        );

        srv.stop();
        drop(db);
    }

    // 1F. 4 concurrent arraySum / arrayExists / arrayCount queries on a 4-worker HTTP server
    //     must also route to the heavy lane and keep /healthz returning 200!
    {
        let dir = TempDirGuard::new("array_heavy_variants");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(1500);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let queries = [
            "SELECT arraySum(x -> arraySum(range(100000)), range(10000))",
            "SELECT arrayCount(x -> arrayExists(y -> y = -1, range(100000)), range(10000))",
            "SELECT arrayExists(x -> arraySum(range(100000)) < 0, range(10000))",
            "SELECT arraySum(x -> arrayCount(y -> y >= 0, range(100000)), range(10000))",
        ];
        let barrier = Arc::new(Barrier::new(5));
        let mut handles = Vec::new();
        for sql in queries {
            let addr = srv.addr.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                rest_query(&addr, sql, Duration::from_secs(10))
            }));
        }
        barrier.wait();
        thread::sleep(Duration::from_millis(80));
        for _ in 0..4 {
            let h = http_request(&srv.addr, "GET", "/healthz", None, None, Duration::from_secs(3));
            assert_eq!(
                h.status, 200,
                "/healthz must stay 200 during concurrent arraySum/arrayExists/arrayCount queries, got {}: {}",
                h.status, h.body
            );
            thread::sleep(Duration::from_millis(100));
        }
        for h in handles {
            let r = h.join().expect("heavy variant thread");
            assert!(
                r.status == 504 || r.status == 503,
                "expected 504 or 503 for heavy variant query, got {}: {}",
                r.status, r.body
            );
        }
        srv.stop();
        drop(db);
    }

    // 1G. Pre-allocation string/array builders, deep nested array constructors (>16 depth), and
    //     retained projection/aggregate cells must enforce max_query_memory_bytes (429 / CH 241)
    //     while still releasing ephemeral per-row scratch.
    {
        let dir = TempDirGuard::new("prealloc_deep_retained");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(15_000);
        cfg.max_query_memory_bytes = 4 * 1024 * 1024; // 4 MiB
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE t_ret (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let vals: Vec<String> = (1..=400).map(|i| format!("({i})")).collect();
        db.query(&format!("INSERT INTO t_ret VALUES {}", vals.join(",")))
            .unwrap();
        db.custom_tables().flush_table("t_ret").unwrap();

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        // Ephemeral per-row scratch and inputs below the 4 MiB budget must still succeed.
        let r_ok = rest_query(
            &srv.addr,
            "SELECT count(*) FROM t_ret WHERE arrayElement(range(1000), 1) = 0",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_ok.status, 200,
            "ephemeral per-row range(1000) filter failed: {} {}",
            r_ok.status, r_ok.body
        );
        let r_concat_ok = rest_query(
            &srv.addr,
            "SELECT length(arrayStringConcat(range(80000), ','))",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_concat_ok.status, 200,
            "80k arrayStringConcat control should fit in 4 MiB budget: {} {}",
            r_concat_ok.status, r_concat_ok.body
        );

        let hwm_before_kb = linux_proc_status_kb("VmHWM:");
        let oom_cases = [
            (
                "replaceAll_exponential",
                "SELECT arrayFold((acc, x) -> replaceAll(acc, 'x', acc), range(5), 'xx')",
            ),
            (
                "replace_empty_pattern",
                "SELECT arrayFold((acc, x) -> replace(acc, '', acc), range(5), 'xx')",
            ),
            (
                "regexp_replace_exponential",
                "SELECT arrayFold((acc, x) -> regexp_replace(acc, 'x', acc, 'g'), range(5), 'xx')",
            ),
            (
                "arrayStringConcat_huge_sep",
                "SELECT arrayStringConcat(range(2000), arrayStringConcat(range(2000), 'xxxx'))",
            ),
            (
                "deep_nested_array_fold",
                "SELECT arrayFold((acc, x) -> [acc, acc], range(40), [1])",
            ),
            (
                "damerau_levenshtein_oversized",
                "SELECT damerauLevenshteinDistance(arrayStringConcat(range(2000), 'a'), arrayStringConcat(range(2000), 'b'))",
            ),
            (
                "splitByChar_oversized",
                "SELECT length(splitByChar(',', arrayStringConcat(range(80000), ',')))",
            ),
            (
                "splitByString_oversized",
                "SELECT length(splitByString(',', arrayStringConcat(range(80000), ',')))",
            ),
            (
                "tokens_oversized",
                "SELECT length(tokens(arrayStringConcat(range(80000), ' ')))",
            ),
            (
                "retained_projection_cells",
                "SELECT range(2000) FROM t_ret",
            ),
            (
                "retained_groupArray",
                "SELECT groupArray(range(2000)) FROM t_ret",
            ),
            (
                "retained_string_agg",
                "SELECT string_agg(arrayStringConcat(range(4000), 'x'), ',') FROM t_ret",
            ),
        ];

        for (label, sql) in oom_cases {
            let r_rest = rest_query(&srv.addr, sql, Duration::from_secs(10));
            assert_eq!(
                r_rest.status, 429,
                "REST {label} expected 429 under 4 MiB budget, got {}: {}",
                r_rest.status, r_rest.body
            );
            let r_ch = ch_http_query(&srv.addr, sql, Duration::from_secs(10));
            assert_eq!(
                r_ch.headers
                    .get("x-clickhouse-exception-code")
                    .map(String::as_str),
                Some("241"),
                "CH HTTP {label} expected code 241 under 4 MiB budget, status={} headers={:?} body={}",
                r_ch.status,
                r_ch.headers,
                r_ch.body
            );
        }
        if let (Some(before), Some(after)) = (hwm_before_kb, linux_proc_status_kb("VmHWM:")) {
            let growth_kb = after.saturating_sub(before);
            assert!(
                growth_kb < 64 * 1024,
                "tight 4 MiB rejection battery grew Linux peak RSS (VmHWM) by {growth_kb} KiB (before={before}, after={after})"
            );
        }

        // Ordinary UPDATE over large text rows (>= 256 B) must release per-row eval memory cleanly.
        db.query("CREATE TABLE t_upd_e2e (id Int64, body String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let big_pad = "UPPER_TEXT_".repeat(64); // 704 bytes
        let mut upd_rows = Vec::with_capacity(4_000);
        for i in 0..4_000i64 {
            let mut row = std::collections::BTreeMap::new();
            row.insert("id".to_string(), JsonValue::Int(i));
            row.insert("body".to_string(), JsonValue::String(format!("{big_pad}{i}")));
            upd_rows.push(row);
        }
        db.custom_tables().insert_rows("t_upd_e2e", upd_rows).unwrap();
        db.custom_tables().flush_table("t_upd_e2e").unwrap();
        let r_upd = rest_query(
            &srv.addr,
            "UPDATE t_upd_e2e SET body = lower(body)",
            Duration::from_secs(15),
        );
        assert_eq!(
            r_upd.status, 200,
            "UPDATE over 4,000 large text rows under 4 MiB budget hit spurious error {}: {}",
            r_upd.status, r_upd.body
        );

        // Follow-up query must succeed cleanly (zero leaked memory, healthy server).
        let r_after = rest_query(&srv.addr, "SELECT 1", Duration::from_secs(5));
        assert_eq!(r_after.status, 200, "server unhealthy after OOM rejections: {}", r_after.body);

        srv.stop();
        drop(db);
    }

    // 1H. Under a roomy 64 MiB query memory budget, range(600000) (~19.2 MiB) succeeds cleanly
    //     without any artificial 500,000 element cap.
    {
        let dir = TempDirGuard::new("range_over_500k_within_budget");
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(15_000);
        cfg.max_query_memory_bytes = 64 * 1024 * 1024; // 64 MiB
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 2;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let r_big = rest_query(&srv.addr, "SELECT length(range(600000))", Duration::from_secs(10));
        assert_eq!(
            r_big.status, 200,
            "range(600000) should succeed under 64 MiB budget, got {}: {}",
            r_big.status, r_big.body
        );
        assert!(
            r_big.body.contains("600000"),
            "expected length 600000, got: {}",
            r_big.body
        );

        srv.stop();
        drop(db);
    }
}

// ============================================================================
// 2. Documented cancellation codes across every protocol + native Client::Cancel
// ============================================================================

#[test]
fn test_cancellation_codes_across_all_protocols_and_native_cancel_packet() {
    let dir = TempDirGuard::new("cancel_protocols");
    let mut cfg = DbConfig::new(dir.path());
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 256 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 8;
    let http_srv = spawn_server_with_config(db.clone(), hcfg).unwrap();
    let ch_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let flight_srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let long_sql = |tag: &str| {
        format!(
            "SELECT /* {tag} */ arraySum(arrayMap(y -> arraySum(arrayMap(x -> x + y, range(100000))), range(100000)))"
        )
    };

    // Protocol 1: REST /api/v1/query + KILL QUERY -> HTTP 499 (NOT generic 400) + cancelled class
    {
        let tag = "cancel_rest_proto";
        let sql = long_sql(tag);
        let addr = http_srv.addr.clone();
        let h = thread::spawn(move || rest_query(&addr, &sql, Duration::from_secs(15)));

        let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
        let killed_at = Instant::now();
        db.query(&format!("KILL QUERY WHERE query_id = '{qid}'")).unwrap();

        let resp = h.join().expect("rest cancel thread");
        assert!(
            killed_at.elapsed() < Duration::from_secs(2),
            "REST query took {:?} to stop after KILL QUERY",
            killed_at.elapsed()
        );
        assert_eq!(
            resp.status, 499,
            "REST cancelled query must return 499 (not 400), got {}: {}",
            resp.status, resp.body
        );
        assert_eq!(
            resp.headers.get("x-trajectdb-error-class").map(String::as_str),
            Some("cancelled"),
            "REST cancelled query missing cancelled error class: {:?}",
            resp.headers
        );
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));
    }

    // Protocol 2: ClickHouse HTTP POST / + KILL QUERY -> code 394 (QUERY_WAS_CANCELLED)
    {
        let tag = "cancel_ch_http_proto";
        let sql = long_sql(tag);
        let addr = http_srv.addr.clone();
        let h = thread::spawn(move || ch_http_query(&addr, &sql, Duration::from_secs(15)));

        let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
        let killed_at = Instant::now();
        db.query(&format!("KILL QUERY WHERE query_id = '{qid}'")).unwrap();

        let resp = h.join().expect("ch http cancel thread");
        assert!(
            killed_at.elapsed() < Duration::from_secs(2),
            "CH HTTP query took {:?} to stop after KILL QUERY",
            killed_at.elapsed()
        );
        assert_eq!(
            resp.headers.get("x-clickhouse-exception-code").map(String::as_str),
            Some("394"),
            "CH HTTP cancelled query expected code 394, status={} headers={:?} body={}",
            resp.status,
            resp.headers,
            resp.body
        );
        assert!(
            resp.body.contains("Code: 394"),
            "CH HTTP cancelled body must include Code: 394, got: {}",
            resp.body
        );
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));
    }

    // Protocol 3: ClickHouse Native TCP + KILL QUERY -> Server::Exception code 394
    {
        let tag = "cancel_ch_tcp_kill";
        let sql = long_sql(tag);
        let addr = ch_srv.addr();
        let h = thread::spawn(move || {
            let mut s = ch_tcp_connect(addr, Duration::from_secs(15));
            ch_tcp_send_query(&mut s, "q-kill", &sql);
            ch_tcp_read_single_i64_or_exception(&mut s)
        });

        let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
        let killed_at = Instant::now();
        db.query(&format!("KILL QUERY WHERE query_id = '{qid}'")).unwrap();

        let res = h.join().expect("ch tcp kill thread");
        assert!(
            killed_at.elapsed() < Duration::from_secs(2),
            "CH Native TCP query took {:?} to stop after KILL QUERY",
            killed_at.elapsed()
        );
        match res {
            Err((code, msg)) => {
                assert_eq!(
                    code, 394,
                    "CH Native TCP cancelled query expected code 394 (not 36), got {code}: {msg}"
                );
            }
            Ok(v) => panic!("expected Server::Exception 394, got Ok({v:?})"),
        }
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));
    }

    // Protocol 4: ClickHouse Native TCP + live Client::Cancel (packet 3) -> stops within 2s with code 394
    //             and leaves the TCP session usable for subsequent queries!
    {
        let tag = "cancel_ch_tcp_packet";
        let sql = long_sql(tag);
        let mut s = ch_tcp_connect(ch_srv.addr(), Duration::from_secs(10));
        ch_tcp_send_query(&mut s, "q-native-cancel", &sql);

        let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
        let cancelled_at = Instant::now();
        // Send ClickHouse Client::Cancel packet (varint 3, single byte, no payload)
        s.write_all(&[3u8]).expect("write Client::Cancel packet");
        s.flush().unwrap();

        let res = ch_tcp_read_single_i64_or_exception(&mut s);
        assert!(
            cancelled_at.elapsed() < Duration::from_secs(2),
            "CH Native TCP query took {:?} to stop after Client::Cancel packet",
            cancelled_at.elapsed()
        );
        match res {
            Err((code, msg)) => {
                assert_eq!(
                    code, 394,
                    "CH Native TCP Client::Cancel expected code 394, got {code}: {msg}"
                );
            }
            Ok(v) => panic!("expected Server::Exception 394 after Client::Cancel, got Ok({v:?})"),
        }
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));

        // Follow-up queries on the SAME Native TCP connection must succeed cleanly after cancel.
        ch_tcp_send_query(&mut s, "q-after-cancel", "SELECT 1");
        let after = ch_tcp_read_single_i64_or_exception(&mut s)
            .expect("follow-up SELECT 1 after Client::Cancel must succeed");
        assert_eq!(after, Some(1));

        ch_tcp_send_query(&mut s, "q-after-cancel-expr", "SELECT 2 + 2");
        let after_expr = ch_tcp_read_single_i64_or_exception(&mut s)
            .expect("follow-up SELECT 2 + 2 after Client::Cancel must succeed");
        assert_eq!(after_expr, Some(4));
    }

    // Protocol 5: PGwire + KILL QUERY -> SQLSTATE 57014
    {
        let tag = "cancel_pgwire_proto";
        let sql = long_sql(tag);
        let addr = pg_srv.addr.clone();
        let h = thread::spawn(move || {
            let mut conn = pg_connect(&addr, Duration::from_secs(15));
            pg_query(&mut conn, &sql)
        });

        let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
        let killed_at = Instant::now();
        db.query(&format!("KILL QUERY WHERE query_id = '{qid}'")).unwrap();

        let (sqlstate, _) = h.join().expect("pgwire cancel thread");
        assert!(
            killed_at.elapsed() < Duration::from_secs(2),
            "PGwire query took {:?} to stop after KILL QUERY",
            killed_at.elapsed()
        );
        assert_eq!(
            sqlstate.as_deref(),
            Some("57014"),
            "PGwire cancelled query expected SQLSTATE 57014, got {sqlstate:?}"
        );
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));
    }

    // Protocol 6: Arrow Flight SQL (GetFlightInfo) + KILL QUERY -> gRPC CANCELLED (1), NOT INVALID_ARGUMENT (3)
    {
        let tag = "cancel_flight_proto";
        let sql = long_sql(tag);
        let addr = flight_srv.addr.clone();
        let h = thread::spawn(move || flight_statement_get_info(&addr, &sql, Duration::from_secs(15)));

        let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
        let killed_at = Instant::now();
        db.query(&format!("KILL QUERY WHERE query_id = '{qid}'")).unwrap();

        let (grpc_status, grpc_msg) = h.join().expect("flight cancel thread");
        assert!(
            killed_at.elapsed() < Duration::from_secs(2),
            "Flight SQL query took {:?} to stop after KILL QUERY",
            killed_at.elapsed()
        );
        assert_eq!(
            grpc_status, 1,
            "Flight SQL cancelled query expected gRPC CANCELLED (1), got {grpc_status}: {grpc_msg}"
        );
        wait_until_query_gone(&db, &qid, Duration::from_secs(2));
    }

    flight_srv.stop();
    pg_srv.stop();
    ch_srv.stop();
    http_srv.stop();
    drop(db);
}

// ============================================================================
// 3. count(*) / count() over derived table with arrayJoin on spans & custom table
//    across REST, ClickHouse HTTP, PGwire, and ClickHouse Native TCP
// ============================================================================

#[test]
fn test_count_star_over_arrayjoin_derived_table_all_protocols() {
    let dir = TempDirGuard::new("arrayjoin_count");
    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();

    // Seed 3 rows into `spans`
    let spans: Vec<Span> = (1..=3)
        .map(|i| Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("span_{i}"),
            start_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
            end_ns: 1_700_000_000_000_500_000 + i * 1_000_000,
            ..Span::default()
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // Seed 3 rows into a custom MergeTree table `items`
    db.query("CREATE TABLE items (id Int64, name String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO items VALUES (1, 'a'), (2, 'b'), (3, 'c')")
        .unwrap();
    db.custom_tables().flush_table("items").unwrap();

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4;
    let http_srv = spawn_server_with_config(db.clone(), hcfg).unwrap();
    let ch_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();

    let mut pg_conn = pg_connect(&pg_srv.addr, Duration::from_secs(10));
    let mut ch_conn = ch_tcp_connect(ch_srv.addr(), Duration::from_secs(10));

    for (tbl, id_col) in [("spans", "name"), ("items", "id")] {
        let cases: Vec<(String, i64)> = vec![
            (
                format!("SELECT count(*) FROM (SELECT arrayJoin([1, 2, 3]) AS x FROM {tbl}) AS t"),
                9,
            ),
            (
                format!("SELECT count() FROM (SELECT arrayJoin([1, 2, 3]) AS x FROM {tbl}) AS t"),
                9,
            ),
            (
                format!("SELECT count(x) FROM (SELECT arrayJoin([1, 2, 3]) AS x FROM {tbl}) AS t"),
                9,
            ),
            (
                format!("SELECT count(*) FROM {tbl} ARRAY JOIN [1, 2, 3] AS x"),
                9,
            ),
            (
                format!(
                    "SELECT count(*) FROM (SELECT {id_col}, arrayJoin(range(5)) AS x FROM {tbl}) AS t"
                ),
                15,
            ),
            (
                format!("SELECT sum(x) FROM (SELECT arrayJoin([1, 2, 3]) AS x FROM {tbl}) AS t"),
                18,
            ),
            (
                format!("SELECT count(*) FROM (SELECT arrayJoin([]) AS x FROM {tbl}) AS t"),
                0,
            ),
        ];

        for (idx, (sql, expected)) in cases.iter().enumerate() {
            // 1. REST /api/v1/query
            let r_rest = rest_query(&http_srv.addr, sql, Duration::from_secs(5));
            assert_eq!(r_rest.status, 200, "REST failed for `{sql}`: {}", r_rest.body);
            let parsed = json::parse(&r_rest.body).unwrap();
            let rest_row = &parsed.get("rows").unwrap().as_array().unwrap()[0];
            let rest_val = match rest_row {
                JsonValue::Object(m) => m.values().next().and_then(JsonValue::as_i64),
                JsonValue::Array(a) => a.first().and_then(JsonValue::as_i64),
                _ => None,
            };
            assert_eq!(
                rest_val,
                Some(*expected),
                "REST wrong count for `{sql}` (body={})",
                r_rest.body
            );

            // 2. ClickHouse HTTP POST /
            let r_ch = ch_http_query(&http_srv.addr, sql, Duration::from_secs(5));
            assert_eq!(r_ch.status, 200, "CH HTTP failed for `{sql}`: {}", r_ch.body);
            let ch_http_val: i64 = r_ch.body.trim().parse().unwrap_or_else(|e| {
                panic!("CH HTTP non-integer body '{}' for `{sql}`: {e}", r_ch.body)
            });
            assert_eq!(ch_http_val, *expected, "CH HTTP wrong count for `{sql}`");

            // 3. PGwire
            let (pg_err, pg_rows) = pg_query(&mut pg_conn, sql);
            assert_eq!(pg_err, None, "PGwire failed for `{sql}`: {pg_err:?}");
            let pg_val: i64 = pg_rows[0][0].trim().parse().unwrap_or_else(|e| {
                panic!("PGwire non-integer cell '{}' for `{sql}`: {e}", pg_rows[0][0])
            });
            assert_eq!(pg_val, *expected, "PGwire wrong count for `{sql}`");

            // 4. ClickHouse Native TCP
            ch_tcp_send_query(&mut ch_conn, &format!("q-aj-{tbl}-{idx}"), sql);
            let tcp_val = ch_tcp_read_single_i64_or_exception(&mut ch_conn)
                .unwrap_or_else(|(c, m)| panic!("CH TCP error {c} for `{sql}`: {m}"));
            assert_eq!(tcp_val, Some(*expected), "CH Native TCP wrong count for `{sql}`");
        }
    }

    pg_srv.stop();
    ch_srv.stop();
    http_srv.stop();
    drop(db);
}

// ============================================================================
// 4. Single-table custom-table aggregates: --max-query-ms, KILL QUERY across
//    all protocols, and fast filtered count(*) control
// ============================================================================

#[test]
fn test_custom_table_aggregate_deadline_kill_and_cheap_control() {
    const PARTS: usize = 20;
    const ROWS_PER_PART: usize = 10_000;
    const TOTAL_ROWS: i64 = (PARTS * ROWS_PER_PART) as i64;
    const EXPECTED_GRP3: i64 = TOTAL_ROWS / 10;

    let dir = TempDirGuard::new("ct_agg_limits");

    // Seed custom MergeTree table `p(id Int64, grp Int64, v Float64, s String)` across 20 flushed
    // parts once, then run deadline tests (max_query_ms = 1000) and reopen with max_query_ms = None
    // for KILL QUERY tests across REST, ClickHouse HTTP, PGwire, and ClickHouse Native TCP.
    let lambda_agg_sql =
        "SELECT sum(arraySum(arrayMap(x -> x * v, range(300)))) FROM p";
    let regex_agg_sql = "SELECT countIf(match(concat(s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s), '(a|b|c|d|e|f|g|h|0|1|2|3|4|5|6|7|8|9)+_(a|b|c|d|e|f)+[0-9]+(x|y|w)+z')) FROM p";
    let cheap_control_sql = "SELECT count(*) FROM p WHERE grp = 3";

    // 4A. Under --max-query-ms 1000: both lambda and regex custom-table aggregates abort promptly
    //     near the 1s deadline (HTTP 504 / CH code 159), while cheap filtered count(*) returns fast.
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(1000);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();

        db.query(
            "CREATE TABLE p (id Int64, grp Int64, v Float64, s String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        let base_s = format!("{}nm", "abcdef0123456789xy_".repeat(8));
        for part in 0..PARTS {
            let mut batch = Vec::with_capacity(ROWS_PER_PART);
            for j in 0..ROWS_PER_PART {
                let id = (part * ROWS_PER_PART + j) as i64;
                let mut row = std::collections::BTreeMap::new();
                row.insert("id".to_string(), JsonValue::Int(id));
                row.insert("grp".to_string(), JsonValue::Int(id % 10));
                row.insert("v".to_string(), JsonValue::Float((id % 97) as f64 + 0.5));
                row.insert("s".to_string(), JsonValue::String(base_s.to_string()));
                batch.push(row);
            }
            db.custom_tables().insert_rows("p", batch).unwrap();
            db.custom_tables().flush_table("p").unwrap();
        }

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 8;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        // Cheap control query must succeed rapidly with the exact filtered count under the same deadline.
        let t_ctrl = Instant::now();
        let r_ctrl = rest_query(&srv.addr, cheap_control_sql, Duration::from_secs(5));
        let ctrl_elapsed = t_ctrl.elapsed();
        assert_eq!(
            r_ctrl.status, 200,
            "cheap filtered count(*) control failed: {} {}",
            r_ctrl.status, r_ctrl.body
        );
        assert!(
            ctrl_elapsed < Duration::from_millis(750),
            "cheap filtered count(*) control took too long: {ctrl_elapsed:?}"
        );
        let parsed_ctrl = json::parse(&r_ctrl.body).unwrap();
        let ctrl_row = &parsed_ctrl.get("rows").unwrap().as_array().unwrap()[0];
        let ctrl_cnt = match ctrl_row {
            JsonValue::Object(m) => m.values().next().and_then(JsonValue::as_i64),
            JsonValue::Array(a) => a.first().and_then(JsonValue::as_i64),
            _ => None,
        };
        assert_eq!(
            ctrl_cnt,
            Some(EXPECTED_GRP3),
            "cheap filtered count(*) returned wrong count: {}",
            r_ctrl.body
        );

        // Heavy lambda and regex aggregates over custom table `p` must abort promptly at ~1s (REST + CH HTTP).
        for (label, sql) in [("lambda_agg", lambda_agg_sql), ("regex_agg", regex_agg_sql)] {
            let t0 = Instant::now();
            let r_rest = rest_query(&srv.addr, sql, Duration::from_secs(15));
            let rest_elapsed = t0.elapsed();
            assert_eq!(
                r_rest.status, 504,
                "REST {label} expected 504 under 1000ms deadline, got {}: {}",
                r_rest.status, r_rest.body
            );
            assert!(
                rest_elapsed < Duration::from_secs(3),
                "REST {label} took {rest_elapsed:?} past 1000ms deadline"
            );

            let t1 = Instant::now();
            let r_ch = ch_http_query(&srv.addr, sql, Duration::from_secs(15));
            let ch_elapsed = t1.elapsed();
            assert_eq!(
                r_ch.status, 504,
                "CH HTTP {label} expected 504 under 1000ms deadline, got {}: {}",
                r_ch.status, r_ch.body
            );
            assert_eq!(
                r_ch.headers
                    .get("x-clickhouse-exception-code")
                    .map(String::as_str),
                Some("159"),
                "CH HTTP {label} expected exception code 159, headers={:?}",
                r_ch.headers
            );
            assert!(
                ch_elapsed < Duration::from_secs(3),
                "CH HTTP {label} took {ch_elapsed:?} past 1000ms deadline"
            );
        }

        srv.stop();
        drop(db);
    }

    // 4B. Reopen with max_query_ms = None: KILL QUERY must promptly stop running custom-table
    //     aggregates across REST, ClickHouse HTTP, PGwire, and ClickHouse Native TCP with
    //     QueryCancelled codes (499 / 394 / 57014 / 394) without running to completion.
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = None;
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 8;
        let http_srv = spawn_server_with_config(db.clone(), hcfg).unwrap();
        let ch_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
        let pg_srv =
            spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();

        // 1. REST + KILL QUERY on custom-table lambda aggregate -> 499 cancelled
        {
            let tag = "kill_ct_lambda_rest";
            let sql = format!(
                "SELECT /* {tag} */ sum(arraySum(arrayMap(x -> x * v, range(300)))) FROM p"
            );
            let addr = http_srv.addr.clone();
            let h = thread::spawn(move || rest_query(&addr, &sql, Duration::from_secs(20)));

            let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
            thread::sleep(Duration::from_millis(150));
            let killed_at = Instant::now();
            db.query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
                .unwrap();

            let resp = h.join().expect("rest ct lambda kill thread");
            let stop_elapsed = killed_at.elapsed();
            assert!(
                stop_elapsed < Duration::from_millis(2500),
                "REST custom-table lambda agg took {stop_elapsed:?} to stop after KILL QUERY"
            );
            assert_eq!(
                resp.status, 499,
                "REST killed custom-table agg expected 499, got {}: {}",
                resp.status, resp.body
            );
            assert_eq!(
                resp.headers
                    .get("x-trajectdb-error-class")
                    .map(String::as_str),
                Some("cancelled"),
                "REST killed custom-table agg missing cancelled error class: {:?}",
                resp.headers
            );
            wait_until_query_gone(&db, &qid, Duration::from_secs(2));
        }

        // 2. ClickHouse HTTP + KILL QUERY on custom-table regex aggregate -> code 394
        {
            let tag = "kill_ct_regex_ch_http";
            let sql = format!(
                "SELECT /* {tag} */ countIf(match(concat(s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s), '(a|b|c|d|e|f|g|h|0|1|2|3|4|5|6|7|8|9)+_(a|b|c|d|e|f)+[0-9]+(x|y|w)+z')) FROM p"
            );
            let addr = http_srv.addr.clone();
            let h = thread::spawn(move || ch_http_query(&addr, &sql, Duration::from_secs(20)));

            let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
            thread::sleep(Duration::from_millis(150));
            let killed_at = Instant::now();
            db.query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
                .unwrap();

            let resp = h.join().expect("ch http ct regex kill thread");
            let stop_elapsed = killed_at.elapsed();
            assert!(
                stop_elapsed < Duration::from_millis(2500),
                "CH HTTP custom-table regex agg took {stop_elapsed:?} to stop after KILL QUERY"
            );
            assert_eq!(
                resp.headers
                    .get("x-clickhouse-exception-code")
                    .map(String::as_str),
                Some("394"),
                "CH HTTP killed custom-table regex agg expected code 394, status={} headers={:?} body={}",
                resp.status,
                resp.headers,
                resp.body
            );
            assert!(
                resp.body.contains("Code: 394"),
                "CH HTTP killed custom-table regex agg body missing Code: 394: {}",
                resp.body
            );
            wait_until_query_gone(&db, &qid, Duration::from_secs(2));
        }

        // 3. PGwire + KILL QUERY on custom-table lambda aggregate -> SQLSTATE 57014
        {
            let tag = "kill_ct_lambda_pgwire";
            let sql = format!(
                "SELECT /* {tag} */ sum(arraySum(arrayMap(x -> x * v, range(300)))) FROM p"
            );
            let addr = pg_srv.addr.clone();
            let h = thread::spawn(move || {
                let mut conn = pg_connect(&addr, Duration::from_secs(20));
                pg_query(&mut conn, &sql)
            });

            let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
            thread::sleep(Duration::from_millis(150));
            let killed_at = Instant::now();
            db.query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
                .unwrap();

            let (sqlstate, _) = h.join().expect("pgwire ct lambda kill thread");
            let stop_elapsed = killed_at.elapsed();
            assert!(
                stop_elapsed < Duration::from_millis(2500),
                "PGwire custom-table lambda agg took {stop_elapsed:?} to stop after KILL QUERY"
            );
            assert_eq!(
                sqlstate.as_deref(),
                Some("57014"),
                "PGwire killed custom-table agg expected SQLSTATE 57014, got {sqlstate:?}"
            );
            wait_until_query_gone(&db, &qid, Duration::from_secs(2));
        }

        // 4. ClickHouse Native TCP + KILL QUERY on custom-table lambda aggregate -> code 394
        {
            let tag = "kill_ct_lambda_ch_tcp";
            let sql = format!(
                "SELECT /* {tag} */ sum(arraySum(arrayMap(x -> x * v, range(300)))) FROM p"
            );
            let addr = ch_srv.addr();
            let h = thread::spawn(move || {
                let mut conn = ch_tcp_connect(addr, Duration::from_secs(20));
                ch_tcp_send_query(&mut conn, "q-ct-kill", &sql);
                ch_tcp_read_single_i64_or_exception(&mut conn)
            });

            let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
            thread::sleep(Duration::from_millis(150));
            let killed_at = Instant::now();
            db.query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
                .unwrap();

            let res = h.join().expect("ch tcp ct lambda kill thread");
            let stop_elapsed = killed_at.elapsed();
            assert!(
                stop_elapsed < Duration::from_millis(2500),
                "CH Native TCP custom-table lambda agg took {stop_elapsed:?} to stop after KILL QUERY"
            );
            match res {
                Err((code, msg)) => {
                    assert_eq!(
                        code, 394,
                        "CH Native TCP killed custom-table agg expected code 394, got {code}: {msg}"
                    );
                }
                Ok(v) => panic!("expected Server::Exception 394, got Ok({v:?})"),
            }
            wait_until_query_gone(&db, &qid, Duration::from_secs(2));
        }

        pg_srv.stop();
        ch_srv.stop();
        http_srv.stop();
        drop(db);
    }
}

// ============================================================================
// 5. Custom-table FINAL & high-cardinality GROUP BY memory budgeting + cancel
// ============================================================================

#[test]
fn test_custom_table_final_and_groupby_memory_budget_and_cancel() {
    let dir = TempDirGuard::new("ct_final_gb_budget_cancel");

    // 5A. Tight 4 MiB per-query memory budget: small FINAL succeeds, large ReplacingMergeTree
    //     FINAL and high-cardinality MergeTree GROUP BY abort with 429 / CH code 241 with bounded
    //     Linux peak RSS (VmHWM), and follow-up queries succeed cleanly (zero leaked bytes).
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(15_000);
        cfg.max_query_memory_bytes = 4 * 1024 * 1024; // 4 MiB
        let db = TrajectDb::open(cfg).unwrap();

        db.query(
            "CREATE TABLE r_small (k Int64, ver Int64, val Int64) \
             ENGINE = ReplacingMergeTree(ver) ORDER BY k",
        )
        .unwrap();
        let mut small_rows = Vec::with_capacity(200);
        for i in 0..200i64 {
            let mut row = std::collections::BTreeMap::new();
            row.insert("k".to_string(), JsonValue::Int(i % 100));
            row.insert("ver".to_string(), JsonValue::Int(i / 100 + 1));
            row.insert("val".to_string(), JsonValue::Int(i));
            small_rows.push(row);
        }
        db.custom_tables().insert_rows("r_small", small_rows).unwrap();
        db.custom_tables().flush_table("r_small").unwrap();

        db.query(
            "CREATE TABLE r_big (k Int64, ver Int64, val Int64, payload String) \
             ENGINE = ReplacingMergeTree(ver) ORDER BY k",
        )
        .unwrap();
        let pad = "p".repeat(256);
        for part in 0..6i64 {
            let mut batch = Vec::with_capacity(10_000);
            for j in 0..10_000i64 {
                let idx = part * 10_000 + j;
                let mut row = std::collections::BTreeMap::new();
                row.insert("k".to_string(), JsonValue::Int(idx % 30_000));
                row.insert("ver".to_string(), JsonValue::Int(idx / 30_000 + 1));
                row.insert("val".to_string(), JsonValue::Int(idx));
                row.insert("payload".to_string(), JsonValue::String(pad.clone()));
                batch.push(row);
            }
            db.custom_tables().insert_rows("r_big", batch).unwrap();
            db.custom_tables().flush_table("r_big").unwrap();
        }

        db.query("CREATE TABLE g_big (k Int64, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        for part in 0..6i64 {
            let mut batch = Vec::with_capacity(30_000);
            for j in 0..30_000i64 {
                let id = part * 30_000 + j;
                let mut row = std::collections::BTreeMap::new();
                row.insert("k".to_string(), JsonValue::Int(id));
                row.insert("v".to_string(), JsonValue::Int(id % 100));
                batch.push(row);
            }
            db.custom_tables().insert_rows("g_big", batch).unwrap();
            db.custom_tables().flush_table("g_big").unwrap();
        }

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        let r_small_ok = rest_query(
            &srv.addr,
            "SELECT count(), sum(val) FROM r_small FINAL",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_small_ok.status, 200,
            "small FINAL should succeed under 8 MiB budget, got {}: {}",
            r_small_ok.status, r_small_ok.body
        );

        let hwm_before_kb = linux_proc_status_kb("VmHWM:");
        for (label, sql) in [
            ("final_agg", "SELECT count(), sum(val) FROM r_big FINAL"),
            (
                "final_topk",
                "SELECT k, val, payload FROM r_big FINAL ORDER BY val DESC, k LIMIT 3",
            ),
            ("high_card_groupby", "SELECT k, count() FROM g_big GROUP BY k"),
        ] {
            let r_rest = rest_query(&srv.addr, sql, Duration::from_secs(15));
            assert_eq!(
                r_rest.status, 429,
                "REST {label} expected 429 under 4 MiB budget, got {}: {}",
                r_rest.status, r_rest.body
            );
            let r_ch = ch_http_query(&srv.addr, sql, Duration::from_secs(15));
            assert_eq!(
                r_ch.headers
                    .get("x-clickhouse-exception-code")
                    .map(String::as_str),
                Some("241"),
                "CH HTTP {label} expected code 241 under 4 MiB budget, status={} headers={:?} body={}",
                r_ch.status,
                r_ch.headers,
                r_ch.body
            );
        }
        if let (Some(before), Some(after)) = (hwm_before_kb, linux_proc_status_kb("VmHWM:")) {
            let growth_kb = after.saturating_sub(before);
            assert!(
                growth_kb < 64 * 1024,
                "4 MiB FINAL/GROUP BY rejection battery grew Linux peak RSS (VmHWM) by {growth_kb} KiB (before={before}, after={after})"
            );
        }

        // Follow-up control queries must succeed cleanly (no leaked query memory).
        let r_ctrl1 = rest_query(
            &srv.addr,
            "SELECT count(), sum(val) FROM r_small FINAL",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_ctrl1.status, 200,
            "follow-up small FINAL failed after OOM rejections: {} {}",
            r_ctrl1.status, r_ctrl1.body
        );
        let r_ctrl2 = rest_query(
            &srv.addr,
            "SELECT count(*) FROM g_big",
            Duration::from_secs(10),
        );
        assert_eq!(
            r_ctrl2.status, 200,
            "follow-up count(*) failed after OOM rejections: {} {}",
            r_ctrl2.status, r_ctrl2.body
        );

        srv.stop();
        drop(db);
    }

    // 5B. Reopen with max_query_ms = 600ms: heavy custom-table FINAL & GROUP BY abort promptly
    //     with 504 / CH code 159.
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(600);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        for (label, sql) in [
            (
                "final_deadline",
                "SELECT count(), sum(arraySum(arrayMap(x -> x + val, range(300)))) FROM r_big FINAL",
            ),
            (
                "groupby_deadline",
                "SELECT k % 1000 AS b, sum(arraySum(arrayMap(x -> x + val, range(300)))) FROM r_big GROUP BY k % 1000",
            ),
        ] {
            let t0 = Instant::now();
            let r_rest = rest_query(&srv.addr, sql, Duration::from_secs(15));
            assert_eq!(
                r_rest.status, 504,
                "REST {label} expected 504 under 600ms deadline, got {}: {}",
                r_rest.status, r_rest.body
            );
            assert!(
                t0.elapsed() < Duration::from_secs(3),
                "REST {label} took {:?} past 600ms deadline",
                t0.elapsed()
            );

            let t1 = Instant::now();
            let r_ch = ch_http_query(&srv.addr, sql, Duration::from_secs(15));
            assert_eq!(
                r_ch.headers
                    .get("x-clickhouse-exception-code")
                    .map(String::as_str),
                Some("159"),
                "CH HTTP {label} expected code 159, status={} headers={:?} body={}",
                r_ch.status,
                r_ch.headers,
                r_ch.body
            );
            assert!(
                t1.elapsed() < Duration::from_secs(3),
                "CH HTTP {label} took {:?} past 600ms deadline",
                t1.elapsed()
            );
        }

        srv.stop();
        drop(db);
    }

    // 5C. Reopen with max_query_ms = None: KILL QUERY stops running custom-table FINAL & GROUP BY
    //     promptly with QueryCancelled codes (REST 499 / CH HTTP 394).
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = None;
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        // REST + KILL QUERY on FINAL -> 499 cancelled
        {
            let tag = "kill_ct_final_rest";
            let sql = format!(
                "SELECT /* {tag} */ count(), sum(arraySum(arrayMap(x -> x + val, range(300)))) FROM r_big FINAL"
            );
            let addr = srv.addr.clone();
            let h = thread::spawn(move || rest_query(&addr, &sql, Duration::from_secs(20)));
            let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
            thread::sleep(Duration::from_millis(120));
            let killed_at = Instant::now();
            db.query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
                .unwrap();
            let resp = h.join().expect("rest ct final kill thread");
            assert!(
                killed_at.elapsed() < Duration::from_millis(2500),
                "REST custom-table FINAL took {:?} to stop after KILL QUERY",
                killed_at.elapsed()
            );
            assert_eq!(
                resp.status, 499,
                "REST killed custom-table FINAL expected 499, got {}: {}",
                resp.status, resp.body
            );
            assert_eq!(
                resp.headers
                    .get("x-trajectdb-error-class")
                    .map(String::as_str),
                Some("cancelled"),
                "REST killed custom-table FINAL missing cancelled class: {:?}",
                resp.headers
            );
            wait_until_query_gone(&db, &qid, Duration::from_secs(2));
        }

        // ClickHouse HTTP + KILL QUERY on custom-table GROUP BY -> code 394
        {
            let tag = "kill_ct_groupby_ch_http";
            let sql = format!(
                "SELECT /* {tag} */ k % 1000 AS b, sum(arraySum(arrayMap(x -> x + val, range(300)))) FROM r_big GROUP BY k % 1000"
            );
            let addr = srv.addr.clone();
            let h = thread::spawn(move || ch_http_query(&addr, &sql, Duration::from_secs(20)));
            let qid = wait_for_active_query_id(&db, tag, Duration::from_secs(5));
            thread::sleep(Duration::from_millis(120));
            let killed_at = Instant::now();
            db.query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
                .unwrap();
            let resp = h.join().expect("ch http ct groupby kill thread");
            assert!(
                killed_at.elapsed() < Duration::from_millis(2500),
                "CH HTTP custom-table GROUP BY took {:?} to stop after KILL QUERY",
                killed_at.elapsed()
            );
            assert_eq!(
                resp.headers
                    .get("x-clickhouse-exception-code")
                    .map(String::as_str),
                Some("394"),
                "CH HTTP killed custom-table GROUP BY expected code 394, status={} headers={:?} body={}",
                resp.status,
                resp.headers,
                resp.body
            );
            wait_until_query_gone(&db, &qid, Duration::from_secs(2));
        }

        srv.stop();
        drop(db);
    }

    // 5D. 1,000,000-row scale sanity under default 256 MiB query memory budget:
    //     1M-row ReplacingMergeTree FINAL and 1M-row MergeTree full scan / GROUP BY / Top-K
    //     must all succeed cleanly with ZERO false 429s!
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.max_query_ms = Some(30_000);
        cfg.max_query_memory_bytes = 256 * 1024 * 1024;
        let db = TrajectDb::open(cfg).unwrap();

        db.query(
            "CREATE TABLE r_1m (k Int64, ver Int64, val Int64) \
             ENGINE = ReplacingMergeTree(ver) ORDER BY k",
        )
        .unwrap();
        for part in 0..10i64 {
            let mut batch = Vec::with_capacity(100_000);
            for j in 0..100_000i64 {
                let idx = part * 100_000 + j;
                let mut row = std::collections::BTreeMap::new();
                row.insert("k".to_string(), JsonValue::Int(idx));
                row.insert("ver".to_string(), JsonValue::Int(1));
                row.insert("val".to_string(), JsonValue::Int(idx % 1000));
                batch.push(row);
            }
            db.custom_tables().insert_rows("r_1m", batch).unwrap();
            db.custom_tables().flush_table("r_1m").unwrap();
        }

        db.query("CREATE TABLE m_1m (k Int64, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        for part in 0..10i64 {
            let mut batch = Vec::with_capacity(100_000);
            for j in 0..100_000i64 {
                let idx = part * 100_000 + j;
                let mut row = std::collections::BTreeMap::new();
                row.insert("k".to_string(), JsonValue::Int(idx));
                row.insert("v".to_string(), JsonValue::Int(idx % 1000));
                batch.push(row);
            }
            db.custom_tables().insert_rows("m_1m", batch).unwrap();
            db.custom_tables().flush_table("m_1m").unwrap();
        }

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

        // 1M unique-key ReplacingMergeTree FINAL (worst case: zero duplicates dropped!)
        let r_final_1m = rest_query(
            &srv.addr,
            "SELECT count(), sum(val) FROM r_1m FINAL",
            Duration::from_secs(30),
        );
        assert_eq!(
            r_final_1m.status, 200,
            "1M-row ReplacingMergeTree FINAL must succeed under default 256 MiB budget, got {}: {}",
            r_final_1m.status, r_final_1m.body
        );
        assert!(
            r_final_1m.body.contains("1000000"),
            "expected 1000000 FINAL rows, got: {}",
            r_final_1m.body
        );

        let r_final_topk = rest_query(
            &srv.addr,
            "SELECT k, val FROM r_1m FINAL ORDER BY val DESC, k DESC LIMIT 5",
            Duration::from_secs(30),
        );
        assert_eq!(
            r_final_topk.status, 200,
            "1M-row FINAL ORDER BY LIMIT must succeed under default 256 MiB budget, got {}: {}",
            r_final_topk.status, r_final_topk.body
        );

        // 1M-row full custom-table scan materialization (`WHERE v + 0 >= 0` bypasses metadata shortcut)
        let r_full_1m = rest_query(
            &srv.addr,
            "SELECT count(*) FROM m_1m WHERE v + 0 >= 0",
            Duration::from_secs(30),
        );
        assert_eq!(
            r_full_1m.status, 200,
            "1M-row full custom-table scan must succeed under default 256 MiB budget, got {}: {}",
            r_full_1m.status, r_full_1m.body
        );
        assert!(
            r_full_1m.body.contains("1000000"),
            "expected 1000000 full-scan rows, got: {}",
            r_full_1m.body
        );

        // 1M-row MergeTree GROUP BY under default 256 MiB budget
        let r_gb_1m = rest_query(
            &srv.addr,
            "SELECT k % 1000 AS bucket, count(), sum(v) FROM m_1m GROUP BY k % 1000",
            Duration::from_secs(30),
        );
        assert_eq!(
            r_gb_1m.status, 200,
            "1M-row MergeTree GROUP BY must succeed under default 256 MiB budget, got {}: {}",
            r_gb_1m.status, r_gb_1m.body
        );

        srv.stop();
        drop(db);
    }
}

#[test]
fn multi_seg_unfiltered_int_group_by_polls_query_limits_cooperatively() {
    let dir = TempDirGuard::new("multi_seg_int_gb_limits");

    // 1. Low-cardinality (12,288 distinct keys < DIRECT_L2_LIMIT = 16,384) 2-segment tables on
    //    both non-nullable (2 x 2.0M = 4.0M rows) and nullable (2 x 1.5M = 3.0M rows) Int64
    //    columns (`ORDER BY ()` keeps rows unsorted so each row probes the 512 KiB L2/L3 map):
    //    - `active_segs.len() == 2` enters the unfiltered `seg_workers >= 2` fast loops in
    //      `execute_multi_seg_shape_a_1int`.
    //    - Staying in `Worker1IntState::Direct` avoids Phase 2 radix merge, so scan loop time
    //      dominates `full_elapsed`. Without in-loop cooperative polling, Phase 1 scans every row
    //      before the post-Phase-1 check and fails `abort_elapsed * 2 < full_elapsed`.
    // 2. High-cardinality (20,000 keys > DIRECT_L2_LIMIT) 2 x 200,000 rows (0.4M rows) for Pass-2
    //    Top-K cooperative cancel and deadline coverage (7.4M rows total).
    const SEGS: usize = 2;
    const DIRECT_ROWS_PER_SEG: usize = 2_000_000;
    const NULL_ROWS_PER_SEG: usize = 1_500_000;
    const DIRECT_GROUPS: u64 = 12_288;
    const TOPK_ROWS_PER_SEG: usize = 200_000;
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.enable_query_cache = false;
        cfg.audit_fsync = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE t_uf_direct (g Int64) ENGINE = MergeTree ORDER BY ()")
            .unwrap();
        db.query("CREATE TABLE t_uf_direct_null (g Nullable(Int64)) ENGINE = MergeTree ORDER BY ()")
            .unwrap();
        db.query("CREATE TABLE t_uf_int (g Int64) ENGINE = MergeTree ORDER BY ()")
            .unwrap();
        for s in 0..SEGS {
            let mut x: u64 =
                0x9E37_79B9_7F4A_7C15u64 ^ (s as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mut vals = Vec::with_capacity(DIRECT_ROWS_PER_SEG);
            for _ in 0..DIRECT_ROWS_PER_SEG {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                vals.push((x % DIRECT_GROUPS) as i64);
            }
            let mut nbm = vec![0u8; NULL_ROWS_PER_SEG.div_ceil(8)];
            nbm[0] |= 1; // Ensure null bitmap is present so the nullable unfiltered loop runs.
            db.custom_tables()
                .ingest_columnar_segment_no_wal(
                    "t_uf_direct_null",
                    NULL_ROWS_PER_SEG,
                    vec![(
                        "g".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                            values: vals[..NULL_ROWS_PER_SEG].to_vec(),
                            null_bm: Some(nbm),
                        },
                    )],
                )
                .unwrap();
            db.custom_tables()
                .ingest_columnar_segment_no_wal(
                    "t_uf_direct",
                    DIRECT_ROWS_PER_SEG,
                    vec![(
                        "g".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                            values: vals,
                            null_bm: None,
                        },
                    )],
                )
                .unwrap();

            let mut topk_vals = Vec::with_capacity(TOPK_ROWS_PER_SEG);
            for _ in 0..TOPK_ROWS_PER_SEG {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                topk_vals.push((x % 20_000) as i64);
            }
            db.custom_tables()
                .ingest_columnar_segment_no_wal(
                    "t_uf_int",
                    TOPK_ROWS_PER_SEG,
                    vec![(
                        "g".to_string(),
                        trajectdb::storage::custom_tables::BulkColumnInput::Int64 {
                            values: topk_vals,
                            null_bm: None,
                        },
                    )],
                )
                .unwrap();
        }
        drop(db);

        for (tbl, expected_groups) in [
            ("t_uf_direct", DIRECT_GROUPS as usize),
            ("t_uf_direct_null", DIRECT_GROUPS as usize + 1),
        ] {
            let q = format!("SELECT g, count() FROM {tbl} GROUP BY g");
            let mut ctrl_cfg = DbConfig::new(dir.path());
            ctrl_cfg.enable_query_cache = false;
            ctrl_cfg.audit_fsync = false;
            let db_ctrl = TrajectDb::open(ctrl_cfg).unwrap();
            db_ctrl
                .custom_tables()
                .set_block_cache_bytes(256 * 1024 * 1024);
            let warm = db_ctrl.query(&q).expect("warm-up scan must succeed");
            assert_eq!(warm.rows.len(), expected_groups);
            let t_full = Instant::now();
            let res = db_ctrl
                .query(&q)
                .expect("full multi-segment integer GROUP BY control must succeed");
            let full_elapsed = t_full.elapsed();
            assert_eq!(res.rows.len(), expected_groups);

            const MAX_ATTEMPTS: usize = 10;
            let delay =
                (full_elapsed / 6).clamp(Duration::from_millis(2), Duration::from_millis(4));
            let mut last_abort = Duration::ZERO;
            let mut aborted_early = false;
            for _ in 0..MAX_ATTEMPTS {
                let cancel = Arc::new(AtomicBool::new(false));
                let cancel_bg = Arc::clone(&cancel);
                let trigger = std::thread::spawn(move || {
                    let fire_start = Instant::now();
                    while fire_start.elapsed() < delay {
                        std::thread::yield_now();
                    }
                    cancel_bg.store(true, Ordering::Release);
                });
                let t_abort = Instant::now();
                let err = db_ctrl
                    .query_with_cancel(&q, None, "", Some(cancel))
                    .expect_err(
                        "mid-flight cancel must abort unfiltered multi-segment integer GROUP BY",
                    );
                let abort_elapsed = t_abort.elapsed();
                trigger.join().unwrap();
                assert!(
                    matches!(err, trajectdb::error::DbError::QueryCancelled(_)),
                    "{tbl}: expected QueryCancelled error, got {err:?}"
                );
                last_abort = abort_elapsed;
                if abort_elapsed * 2 < full_elapsed {
                    aborted_early = true;
                    break;
                }
            }
            assert!(
                aborted_early,
                "{tbl}: unfiltered integer GROUP BY did not abort inside scan loop in {MAX_ATTEMPTS} attempts: last_abort={last_abort:?}, full={full_elapsed:?}, delay={delay:?}"
            );
            drop(db_ctrl);

            let mut tight_cfg = DbConfig::new(dir.path());
            tight_cfg.enable_query_cache = false;
            tight_cfg.audit_fsync = false;
            tight_cfg.max_query_ms = Some(1);
            let db_tight = TrajectDb::open(tight_cfg).unwrap();
            let err = db_tight.query(&q).expect_err(
                "1 ms deadline must time out unfiltered multi-segment integer GROUP BY",
            );
            assert!(
                matches!(err, trajectdb::error::DbError::Timeout(_)),
                "{tbl}: expected Timeout error, got {err:?}"
            );
            drop(db_tight);
        }

        // Positive controls + cooperative cancel & deadline on Pass-2 Top-K form.
        let mut ctrl_cfg = DbConfig::new(dir.path());
        ctrl_cfg.enable_query_cache = false;
        ctrl_cfg.audit_fsync = false;
        let db_ctrl = TrajectDb::open(ctrl_cfg).unwrap();
        let res_topk = db_ctrl
            .query("SELECT g, count() FROM t_uf_int GROUP BY g ORDER BY count() DESC LIMIT 10")
            .expect("full multi-segment integer Top-K GROUP BY control must succeed");
        assert_eq!(res_topk.rows.len(), 10);

        for sql in [
            "SELECT g, count() FROM t_uf_int GROUP BY g",
            "SELECT g, count() FROM t_uf_int GROUP BY g ORDER BY count() DESC LIMIT 10",
        ] {
            let cancel = Arc::new(AtomicBool::new(true));
            let err = db_ctrl
                .query_with_cancel(sql, None, "", Some(cancel))
                .expect_err("cancelled multi-segment integer GROUP BY must abort");
            assert!(
                matches!(err, trajectdb::error::DbError::QueryCancelled(_)),
                "expected QueryCancelled for `{sql}`, got {err:?}"
            );
        }
        drop(db_ctrl);

        let mut tight_cfg = DbConfig::new(dir.path());
        tight_cfg.enable_query_cache = false;
        tight_cfg.audit_fsync = false;
        tight_cfg.max_query_ms = Some(1);
        let db_tight = TrajectDb::open(tight_cfg).unwrap();
        let err = db_tight
            .query("SELECT g, count() FROM t_uf_int GROUP BY g ORDER BY count() DESC LIMIT 10")
            .expect_err("1 ms deadline must time out Top-K multi-segment integer GROUP BY");
        assert!(
            matches!(err, trajectdb::error::DbError::Timeout(_)),
            "expected Timeout error on Top-K form, got {err:?}"
        );
        drop(db_tight);
    }
}
