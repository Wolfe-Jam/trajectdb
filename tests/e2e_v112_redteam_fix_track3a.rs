//! Comprehensive Adversarial Red-Team Regression Suite for Track 3A Wire, Auth & Reader Fixes
//! covering ALL 15 verified findings:
//!  1. RT3-P0-1: PGwire binary array bounded recursion depth (max 8) + strict `22P02` on malformed binary params
//!  2. RT3-P0-2: ClickHouse HTTP `FORMAT Native` & TCP 4-byte 0-col/1M-row bomb + 64× row-map amplification cap
//!  3. RT3-P0-3: ClickHouse HTTP `INSERT INTO spans` Native/JSONEachRow & OTLP/HTTP `allowed_tables` RBAC gate
//!  4. RT3-P0-4: ZSTD streaming `window_log_max(23)` / `window_log_max(16)` capping 10-byte `windowLog=27` bombs
//!  5. RT3-P0-5: ClickHouse HTTP parameter quote-breakout & `replace_current_database_calls` backslash desync
//!  6. RT3-P0-6: OIDC JWKS slowloris hard deadline + lock-free TTL fast path + off-lock network I/O
//!  7. RT3-P1-7: `__trajectdb_raw_*` anti-spoofing inside JSON-stringified `metadata`/`resource_attrs`/`attributes_extra`
//!  8. RT3-P1-8 + RT5-P0-4: PGwire `db.is_read_only()`, comment-stripped `BEGIN READ ONLY`, & real `RELEASE SAVEPOINT`
//!  9. RT3-P1-9: `pg_catalog.pg_matviews` legacy MV owner & explicit `allowed_tables` filtering
//! 10. RT3-P1-10: PGwire UTF-8 slice panics (`+€a`, `SET\u{00A0}`), `i64::MIN` overflows, & non-finite `NaN`/`Infinity` float params
//! 11. RT3-P1-11: OIDC JWKS SSRF IPv6 transition/translation prefixes (`64:ff9b::/96`, `::ffff:0:0/96`, `2002::/16`, etc.)
//! 12. RT3-P1-12: OIDC `configure()` vs in-flight JWKS refresh generation race + mixed-`kty` JWKS parsing
//! 13. RT3-P1-13: HTTP chained decompression cumulative cap (max 2 layers) & pre-decompression rate-limit ordering
//! 14. RT2-P0-1 + RT5-P1-9: Read-only MCP (`-32003`), trailing-slash dict/export REST (`403`), TCP dict insert (`497`), & unified `VERSION()` (`24.8.1.1`)
//! 15. RT2-P0-2: Multi-shard reader `X-TrajectDB-Target-Shard` dispatch, `X-TrajectDB-Served-Shard`, & fail-closed `400`/`404`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{sign_jwt_hs256, JwkKey, OidcConfig, OidcVerifier};
use trajectdb::server::clickhouse_tcp::{
    clickhouse_cityhash128, decode_clickhouse_compressed_frame, decode_http_native_blocks,
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    CH_ERR_ACCESS_DENIED, CH_ERR_MEMORY_LIMIT_EXCEEDED, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::{
    spawn_server_with_config, start_multi_shard_reader, HttpServerConfig,
};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::{DbConfig, RoleDef, Span, SpanId, TraceId, TrajectDb};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v112_rt3a_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

// ============================================================================
// HTTP Helpers
// ============================================================================

struct RawHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn send_raw_http(
    addr: &str,
    method: &str,
    target: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResp {
    let mut s = TcpStream::connect(addr).expect("connect http");
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();

    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResp {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

// ============================================================================
// PGwire Helpers
// ============================================================================

fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect(
    addr: &str,
    user: &str,
    cleartext_password: Option<&str>,
) -> (TcpStream, BTreeMap<String, String>) {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes());
    for (k, v) in [("user", user), ("database", "trajectdb")] {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let total_len = (payload.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    let mut server_params = BTreeMap::new();
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => {
                let auth_code = u32::from_be_bytes(body[0..4].try_into().unwrap());
                if auth_code == 3 {
                    let pw = cleartext_password.expect("server requested cleartext password");
                    let mut pw_buf = pw.as_bytes().to_vec();
                    pw_buf.push(0);
                    pg_write_msg(&mut s, b'p', &pw_buf);
                    s.flush().unwrap();
                }
            }
            b'S' => {
                let mut parts = body.split(|&b| b == 0);
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    server_params.insert(
                        String::from_utf8_lossy(k).to_string(),
                        String::from_utf8_lossy(v).to_string(),
                    );
                }
            }
            b'K' => {}
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    (s, server_params)
}

struct PgResp {
    rows: Vec<Vec<Option<Vec<u8>>>>,
    command_tag: String,
    ready_status: u8,
    error_code: Option<String>,
    error_msg: Option<String>,
}

fn pg_parse_data_row(body: &[u8]) -> Vec<Option<Vec<u8>>> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(n);
    for _ in 0..n {
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let ulen = len as usize;
            row.push(Some(body[pos..pos + ulen].to_vec()));
            pos += ulen;
        }
    }
    row
}

fn pg_extract_err(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
    }
    (code, msg)
}

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgResp {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();
    let mut resp = PgResp {
        rows: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                let (c, m) = pg_extract_err(&body);
                resp.error_code = Some(c);
                resp.error_msg = Some(m);
            }
            b'Z' => {
                resp.ready_status = body[0];
                break;
            }
            _ => {}
        }
    }
    resp
}

fn pg_ext_query(
    stream: &mut TcpStream,
    sql: &str,
    param_oids: &[u32],
    param_fmts: &[i16],
    param_vals: &[Option<&[u8]>],
    result_fmts: &[i16],
) -> PgResp {
    let mut parse = Vec::new();
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
    for &oid in param_oids {
        parse.extend_from_slice(&oid.to_be_bytes());
    }
    pg_write_msg(stream, b'P', &parse);

    let mut bind = Vec::new();
    bind.push(0);
    bind.push(0);
    bind.extend_from_slice(&(param_fmts.len() as u16).to_be_bytes());
    for &f in param_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    bind.extend_from_slice(&(param_vals.len() as u16).to_be_bytes());
    for pv in param_vals {
        match pv {
            None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                bind.extend_from_slice(bytes);
            }
        }
    }
    bind.extend_from_slice(&(result_fmts.len() as u16).to_be_bytes());
    for &rf in result_fmts {
        bind.extend_from_slice(&rf.to_be_bytes());
    }
    pg_write_msg(stream, b'B', &bind);

    let mut exec = Vec::new();
    exec.push(0);
    exec.extend_from_slice(&0u32.to_be_bytes());
    pg_write_msg(stream, b'E', &exec);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut resp = PgResp {
        rows: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                let (c, m) = pg_extract_err(&body);
                resp.error_code = Some(c);
                resp.error_msg = Some(m);
            }
            b'Z' => {
                resp.ready_status = body[0];
                break;
            }
            _ => {}
        }
    }
    resp
}

fn cell_str(cell: &Option<Vec<u8>>) -> Option<String> {
    cell.as_ref().map(|b| String::from_utf8_lossy(b).to_string())
}

// ============================================================================
// ClickHouse Native TCP Helpers
// ============================================================================

fn ch_tcp_connect(addr: std::net::SocketAddr) -> (TcpStream, u64) {
    let mut s = TcpStream::connect(addr).expect("connect ch tcp");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap(); // CLIENT_HELLO
    write_ch_string(&mut hello, "rt3a-test").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 8).unwrap();
    write_varint(&mut hello, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    s.write_all(&hello).unwrap();
    s.flush().unwrap();

    let ptype = read_varint(&mut s).unwrap();
    assert_eq!(ptype, 0, "expected SERVER_HELLO");
    let _srv_name = read_ch_string(&mut s, 256).unwrap();
    let _maj = read_varint(&mut s).unwrap();
    let _min = read_varint(&mut s).unwrap();
    let rev = read_varint(&mut s).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(&mut s, 256).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(&mut s, 256).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut s).unwrap();
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        s.write_all(&add).unwrap();
        s.flush().unwrap();
    }
    (s, rev)
}

fn ch_tcp_write_query(s: &mut TcpStream, rev: u64, sql: &str, compression: u64) {
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut q, "rt3a-q").unwrap();
    q.push(0); // client_info query_kind = 0
    write_ch_string(&mut q, "").unwrap(); // end settings
    if rev >= 54441 {
        write_ch_string(&mut q, "").unwrap(); // interserver secret
    }
    write_varint(&mut q, 2).unwrap(); // stage = Complete
    write_varint(&mut q, compression).unwrap();
    write_ch_string(&mut q, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut q, "").unwrap(); // end parameters
    }
    // Empty external tables Client::Data block (uncompressed)
    write_varint(&mut q, 2).unwrap(); // CLIENT_DATA
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 1).unwrap();
    q.push(0);
    write_varint(&mut q, 2).unwrap();
    q.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    s.write_all(&q).unwrap();
    s.flush().unwrap();
}

fn ch_read_exception(s: &mut TcpStream) -> (i32, String) {
    let mut cbuf = [0u8; 4];
    s.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let _name = read_ch_string(s, 4096).unwrap();
    let msg = read_ch_string(s, 65536).unwrap();
    let _trace = read_ch_string(s, 65536).unwrap();
    let mut nested = [0u8; 1];
    s.read_exact(&mut nested).unwrap();
    (code, msg)
}

// ============================================================================
// TEST 1: RT3-P0-1 — PGwire Deeply Nested Binary Array (No Crash, Clean `22P02`)
//         + Strict Malformed Binary Parameter Rejection
// ============================================================================

#[test]
fn test_rt3_p0_1_pgwire_binary_array_recursion_depth_and_malformed_22p02() {
    let dir = temp_dir("pg_bin_arr_depth");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect(&pg.addr, "trajectdb", None);

    // Build a 24-level nested binary array (`elem_oid = OID_INT4_ARRAY = 1007` recursively!).
    // Previously caused unbounded mutual recursion & process stack overflow crash!
    let mut nested_payload: Vec<u8> = 42i32.to_be_bytes().to_vec();
    for depth in 0..24 {
        let elem_oid: u32 = if depth == 0 { 23 } else { 1007 }; // INT4 leaf, INT4_ARRAY outer
        let mut wrap = Vec::with_capacity(24 + nested_payload.len());
        wrap.extend_from_slice(&1i32.to_be_bytes()); // ndim = 1
        wrap.extend_from_slice(&0i32.to_be_bytes()); // has_null = 0
        wrap.extend_from_slice(&elem_oid.to_be_bytes());
        wrap.extend_from_slice(&1i32.to_be_bytes()); // dim = 1
        wrap.extend_from_slice(&1i32.to_be_bytes()); // lbound = 1
        wrap.extend_from_slice(&(nested_payload.len() as i32).to_be_bytes());
        wrap.extend_from_slice(&nested_payload);
        nested_payload = wrap;
    }

    let r_bomb = pg_ext_query(&mut s, "SELECT $1", &[1007], &[1], &[Some(&nested_payload)], &[0]);
    assert_eq!(
        r_bomb.error_code.as_deref(),
        Some("22P02"),
        "deeply nested binary array must fail cleanly with SQLSTATE 22P02, got: {:?} {:?}",
        r_bomb.error_code,
        r_bomb.error_msg
    );

    // Server process and session remain completely healthy after rejecting the recursion bomb!
    let r_alive = pg_simple(&mut s, "SELECT 1");
    assert!(r_alive.error_code.is_none());
    assert_eq!(cell_str(&r_alive.rows[0][0]).as_deref(), Some("1"));

    // Wrong-length binary scalar params (`fmt == 1`) MUST return `22P02` (never fall through to text!)
    let r_bad_int4 = pg_ext_query(&mut s, "SELECT $1", &[23], &[1], &[Some(&[1u8, 2u8])], &[0]);
    assert_eq!(r_bad_int4.error_code.as_deref(), Some("22P02"));

    let r_bad_uuid = pg_ext_query(&mut s, "SELECT $1", &[2950], &[1], &[Some(&[0u8; 4])], &[0]);
    assert_eq!(r_bad_uuid.error_code.as_deref(), Some("22P02"));

    let r_bad_arr = pg_ext_query(&mut s, "SELECT $1", &[1007], &[1], &[Some(&[0u8; 5])], &[0]);
    assert_eq!(r_bad_arr.error_code.as_deref(), Some("22P02"));

    // Valid shallow binary INT4 array still works cleanly
    let mut valid_arr = Vec::new();
    valid_arr.extend_from_slice(&1i32.to_be_bytes());
    valid_arr.extend_from_slice(&0i32.to_be_bytes());
    valid_arr.extend_from_slice(&23u32.to_be_bytes());
    valid_arr.extend_from_slice(&2i32.to_be_bytes());
    valid_arr.extend_from_slice(&1i32.to_be_bytes());
    valid_arr.extend_from_slice(&4i32.to_be_bytes());
    valid_arr.extend_from_slice(&10i32.to_be_bytes());
    valid_arr.extend_from_slice(&4i32.to_be_bytes());
    valid_arr.extend_from_slice(&20i32.to_be_bytes());
    let r_ok = pg_ext_query(&mut s, "SELECT $1", &[1007], &[1], &[Some(&valid_arr)], &[0]);
    assert!(
        r_ok.error_code.is_none(),
        "valid binary array should succeed: {:?}",
        r_ok.error_msg
    );

    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2: RT3-P0-2 — ClickHouse HTTP `FORMAT Native` & TCP Native Block OOM
//         (4-Byte 0-Col/1M-Row Bomb + 64× Row-Map Amplification Cap)
// ============================================================================

#[test]
fn test_rt3_p0_2_clickhouse_native_zero_col_bomb_and_64x_rowmap_amplification() {
    // 1. 4-byte 0-column / 1,000,000-row bomb: `[num_cols=0, num_rows=1_000_000 (varint)]`
    let mut zero_col_bomb = Vec::new();
    write_varint(&mut zero_col_bomb, 0).unwrap();
    write_varint(&mut zero_col_bomb, 1_000_000).unwrap();
    assert_eq!(zero_col_bomb.len(), 4);
    let err = decode_http_native_blocks(&zero_col_bomb)
        .expect_err("0-column 1M-row Native block MUST be rejected");
    assert!(
        err.to_string().contains("0 columns"),
        "unexpected error for 0-col bomb: {err}"
    );

    // 2. 64 concatenated blocks × 64 columns (256B column names) × 256 rows of 1-byte UInt8:
    //    ~2 MiB wire payload that amplifies to >330 MiB of BTreeMap/String row-map clones!
    let mut single_block = Vec::new();
    let n_cols = 64usize;
    let n_rows = 256usize;
    write_varint(&mut single_block, n_cols as u64).unwrap();
    write_varint(&mut single_block, n_rows as u64).unwrap();
    for c in 0..n_cols {
        let col_name = format!("c{c:02}_{}", "x".repeat(252)); // 256 bytes!
        assert_eq!(col_name.len(), 256);
        write_ch_string(&mut single_block, &col_name).unwrap();
        write_ch_string(&mut single_block, "UInt8").unwrap();
        single_block.extend(std::iter::repeat_n(1u8, n_rows));
    }
    let mut amp_payload = Vec::with_capacity(single_block.len() * 64);
    for _ in 0..64 {
        amp_payload.extend_from_slice(&single_block);
    }
    assert!(amp_payload.len() < 3 * 1024 * 1024, "wire bomb must be tiny (~2 MiB)");

    let err_amp = decode_http_native_blocks(&amp_payload)
        .expect_err("64x concatenated wide-column Native block amplification MUST exceed 64 MiB cap");
    assert!(
        err_amp.to_string().contains("64 MiB") || err_amp.to_string().contains("exceeds budget"),
        "unexpected amplification error: {err_amp}"
    );

    // Verify live ClickHouse HTTP endpoint returns 413 / CH code 241 for the amplification bomb
    // and 400 for the 4-byte 0-col/1M-row bomb!
    let dir = temp_dir("ch_native_oom");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    let r_zero = send_raw_http(
        &srv.addr,
        "POST",
        "/?query=INSERT%20INTO%20spans%20FORMAT%20Native",
        &[],
        &zero_col_bomb,
    );
    assert_eq!(r_zero.status, 400, "0-col 1M-row bomb must return 400");

    let r_amp = send_raw_http(
        &srv.addr,
        "POST",
        "/?query=INSERT%20INTO%20spans%20FORMAT%20Native",
        &[],
        &amp_payload,
    );
    assert_eq!(
        r_amp.status, 413,
        "64x Native amplification bomb must return 413, got {} ({})",
        r_amp.status,
        String::from_utf8_lossy(&r_amp.body)
    );
    assert_eq!(
        r_amp
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("241")
    );

    // 3. Also verify ClickHouse Native TCP streaming INSERT rejects multi-block amplification!
    let ch = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let (mut cs, rev) = ch_tcp_connect(ch.addr());
    ch_tcp_write_query(&mut cs, rev, "INSERT INTO spans (name) VALUES", 0);
    // Read sample Server::Data block
    let ptype = read_varint(&mut cs).unwrap();
    assert_eq!(ptype, 1);
    let _tbl = read_ch_string(&mut cs, 256).unwrap();
    // Skip BlockInfo + sample block (1 col, 0 rows)
    let _ = read_varint(&mut cs).unwrap();
    let mut b1 = [0u8; 1];
    cs.read_exact(&mut b1).unwrap();
    let _ = read_varint(&mut cs).unwrap();
    let mut b4 = [0u8; 4];
    cs.read_exact(&mut b4).unwrap();
    let _ = read_varint(&mut cs).unwrap();
    let scols = read_varint(&mut cs).unwrap();
    let _srows = read_varint(&mut cs).unwrap();
    for _ in 0..scols {
        let _ = read_ch_string(&mut cs, 256).unwrap();
        let _ = read_ch_string(&mut cs, 256).unwrap();
        if rev >= 54454 {
            cs.read_exact(&mut b1).unwrap();
        }
    }

    // Stream amplified blocks over TCP until server emits Server::Exception (2) with code 241!
    let mut tcp_blk = Vec::new();
    write_varint(&mut tcp_blk, 2).unwrap(); // CLIENT_DATA
    write_ch_string(&mut tcp_blk, "").unwrap();
    write_varint(&mut tcp_blk, 1).unwrap();
    tcp_blk.push(0);
    write_varint(&mut tcp_blk, 2).unwrap();
    tcp_blk.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut tcp_blk, 0).unwrap();
    write_varint(&mut tcp_blk, n_cols as u64).unwrap();
    write_varint(&mut tcp_blk, n_rows as u64).unwrap();
    for c in 0..n_cols {
        let col_name = format!("c{c:02}_{}", "x".repeat(252));
        write_ch_string(&mut tcp_blk, &col_name).unwrap();
        write_ch_string(&mut tcp_blk, "UInt8").unwrap();
        if rev >= 54454 {
            tcp_blk.push(0);
        }
        tcp_blk.extend(std::iter::repeat_n(1u8, n_rows));
    }

    let mut got_mem_limit = false;
    for _ in 0..32 {
        if cs.write_all(&tcp_blk).is_err() {
            break;
        }
        let _ = cs.flush();
        let sp = match read_varint(&mut cs) {
            Ok(v) => v,
            Err(_) => break,
        };
        if sp == 14 {
            // ProfileEvents 0-row block with the sample column header
            let _ = read_ch_string(&mut cs, 256).unwrap();
            let _ = read_varint(&mut cs).unwrap();
            cs.read_exact(&mut b1).unwrap();
            let _ = read_varint(&mut cs).unwrap();
            cs.read_exact(&mut b4).unwrap();
            let _ = read_varint(&mut cs).unwrap();
            let pe_cols = read_varint(&mut cs).unwrap();
            let _ = read_varint(&mut cs).unwrap();
            for _ in 0..pe_cols {
                let _ = read_ch_string(&mut cs, 256).unwrap();
                let _ = read_ch_string(&mut cs, 256).unwrap();
                if rev >= 54454 {
                    cs.read_exact(&mut b1).unwrap();
                }
            }
        } else if sp == 2 {
            let (code, _msg) = ch_read_exception(&mut cs);
            assert_eq!(code, CH_ERR_MEMORY_LIMIT_EXCEEDED);
            got_mem_limit = true;
            break;
        }
    }
    assert!(
        got_mem_limit,
        "ClickHouse TCP streaming INSERT MUST reject multi-block row-map amplification with code 241"
    );

    drop(cs);
    ch.stop();
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 3: RT3-P0-3 — ClickHouse HTTP `INSERT INTO spans` Native/JSONEachRow
//         & OTLP/HTTP `allowed_tables` RBAC Gate
// ============================================================================

#[test]
fn test_rt3_p0_3_clickhouse_http_and_otlp_span_write_rbac_allowed_tables() {
    let dir = temp_dir("rbac_spans_allowed_tables");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let admin_key = "adm_rt3a_secret_key";
    let scores_only_key = "scores_only_writer_key";
    let spans_writer_key = "spans_allowed_writer_key";
    db.set_api_key(vec![admin_key.into()]).unwrap();
    db.create_role(RoleDef {
        role_name: "scores_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["scores".to_string()]),
        api_key: Some(scores_only_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "spans_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: Some(spans_writer_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. ClickHouse HTTP `INSERT INTO spans FORMAT Native` with `scores_writer` -> 403 / CH code 497
    //    (even with garbage payload, proving RBAC check runs BEFORE Native decoding!)
    let r_native = send_raw_http(
        &srv.addr,
        "POST",
        "/?query=INSERT%20INTO%20spans%20FORMAT%20Native",
        &[("X-ClickHouse-Key", scores_only_key)],
        b"\xff\xff\xff\xff",
    );
    assert_eq!(r_native.status, 403);
    assert_eq!(
        r_native
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    // 2. ClickHouse HTTP `INSERT INTO spans FORMAT JSONEachRow` with `scores_writer` -> 403 / CH code 497
    let r_json = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", scores_only_key)],
        b"INSERT INTO spans FORMAT JSONEachRow\n{\"name\":\"should_fail\"}\n",
    );
    assert_eq!(r_json.status, 403);
    assert_eq!(
        r_json
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    // 3. OTLP/HTTP `POST /v1/traces` with `scores_writer` -> 403 (BEFORE parsing OTLP body!)
    let r_otlp = send_raw_http(
        &srv.addr,
        "POST",
        "/v1/traces",
        &[
            ("X-API-Key", scores_only_key),
            ("Content-Type", "application/json"),
        ],
        b"{not even valid json",
    );
    assert_eq!(r_otlp.status, 403);

    // 4. REST `POST /api/v1/spans` with `scores_writer` -> 403
    let r_rest = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/spans",
        &[
            ("X-API-Key", scores_only_key),
            ("Content-Type", "application/json"),
        ],
        b"{\"name\":\"blocked_rest_span\"}",
    );
    assert_eq!(r_rest.status, 403);

    // Verify 0 spans ingested by blocked role
    let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0].as_i64(), Some(0));

    // 5. Role granted `allowed_tables = ('spans')` succeeds cleanly on JSONEachRow & OTLP/HTTP!
    let r_ok_ch = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", spans_writer_key)],
        b"INSERT INTO spans FORMAT JSONEachRow\n{\"name\":\"allowed_ch_span\"}\n",
    );
    assert_eq!(
        r_ok_ch.status,
        200,
        "allowed spans_writer failed: {}",
        String::from_utf8_lossy(&r_ok_ch.body)
    );
    let otlp_ok_body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"1112131415161718","name":"allowed_otlp_span","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}]}]}]}"#;
    let r_ok_otlp = send_raw_http(
        &srv.addr,
        "POST",
        "/v1/traces",
        &[
            ("X-API-Key", spans_writer_key),
            ("Content-Type", "application/json"),
        ],
        otlp_ok_body.as_bytes(),
    );
    assert_eq!(r_ok_otlp.status, 200);

    let cnt2 = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt2.rows[0][0].as_i64(), Some(2));

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4: RT3-P0-4 — Unbounded ZSTD `windowLog=27` (128 MiB) 10-Byte Bomb Capped
// ============================================================================

#[test]
fn test_rt3_p0_4_zstd_window_log_27_10byte_bomb_capped_http_and_clickhouse() {
    // RFC 8878 ZSTD frame declaring windowLog=27 (128 MiB):
    // Magic [28 B5 2F FD], FHD=0x00, Window_Descriptor = (17 << 3) = 0x88,
    // Last Raw Block (size 1): [0x09, 0x00, 0x00], payload [b'A'] => 10 bytes total!
    let zstd_win27_1byte: [u8; 10] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x09, 0x00, 0x00, b'A'];
    // Empty (0-byte) frame with windowLog=27 => 9 bytes total!
    let zstd_win27_0byte: [u8; 9] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x01, 0x00, 0x00];

    // 1. Live HTTP `Content-Encoding: zstd` rejects 10-byte `windowLog=27` cleanly with 400!
    let dir = temp_dir("zstd_win27");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let r_http = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "zstd"),
        ],
        &zstd_win27_1byte,
    );
    assert_eq!(
        r_http.status,
        400,
        "10-byte ZSTD windowLog=27 bomb must be rejected with 400, got {} ({})",
        r_http.status,
        String::from_utf8_lossy(&r_http.body)
    );
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);

    // 2. ClickHouse ZSTD (`0x90`) compressed frame helper rejects BOTH `uncompressed_size = 1`
    //    (window_log_max(23)) AND `uncompressed_size = 0` (window_log_max(16))!
    let wrap_ch_zstd = |zstd_bytes: &[u8], uncomp_sz: u32| -> Vec<u8> {
        let mut body = Vec::with_capacity(9 + zstd_bytes.len());
        body.push(0x90); // COMPRESSION_METHOD_ZSTD
        body.extend_from_slice(&((9 + zstd_bytes.len()) as u32).to_le_bytes());
        body.extend_from_slice(&uncomp_sz.to_le_bytes());
        body.extend_from_slice(zstd_bytes);
        let (h0, h1) = clickhouse_cityhash128(&body);
        let mut frame = Vec::with_capacity(16 + body.len());
        frame.extend_from_slice(&h0.to_le_bytes());
        frame.extend_from_slice(&h1.to_le_bytes());
        frame.extend_from_slice(&body);
        frame
    };

    let ch_frame_1 = wrap_ch_zstd(&zstd_win27_1byte, 1);
    let err1 = decode_clickhouse_compressed_frame(&ch_frame_1, 64 * 1024 * 1024)
        .expect_err("ClickHouse ZSTD windowLog=27 frame (uncomp=1) MUST be rejected");
    assert!(
        err1.to_string().contains("ZSTD decode failed"),
        "unexpected error: {err1}"
    );

    let ch_frame_0 = wrap_ch_zstd(&zstd_win27_0byte, 0);
    let err0 = decode_clickhouse_compressed_frame(&ch_frame_0, 64 * 1024 * 1024)
        .expect_err("ClickHouse ZSTD windowLog=27 frame (uncomp=0) MUST be rejected");
    assert!(
        err0.to_string().contains("ZSTD decode failed"),
        "unexpected error: {err0}"
    );
}

// ============================================================================
// TEST 5: RT3-P0-5 — ClickHouse HTTP Parameter Quote-Breakout & Backslash Desync
// ============================================================================

#[test]
fn test_rt3_p0_5_clickhouse_http_param_quote_breakout_and_backslash_desync() {
    let dir = temp_dir("ch_param_breakout");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // Create non-default database so `replace_current_database_calls` is active!
    let r_db = send_raw_http(&srv.addr, "POST", "/", &[], b"CREATE DATABASE tenant_db");
    assert_eq!(r_db.status, 200);

    // 1. Exact RT3-P0-5 exploit: `param_a=\` + `param_b=a'database()` under `?database=tenant_db`!
    //    Previously caused quote breakout because `replace_current_database_calls` ran AFTER
    //    substitution and treated `\` as escaping the closing quote of `'\'`!
    let r_exp = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=tenant_db&param_a=%5C&param_b=a%27database()",
        &[],
        b"SELECT {a:String} AS a, {b:String} AS b FORMAT JSONCompactEachRow",
    );
    assert_eq!(
        r_exp.status,
        200,
        "param query failed: {}",
        String::from_utf8_lossy(&r_exp.body)
    );
    let row = json::parse(std::str::from_utf8(&r_exp.body).unwrap().trim()).unwrap();
    let arr = row.as_array().unwrap();
    assert_eq!(arr[0].as_str(), Some("\\"));
    assert_eq!(arr[1].as_str(), Some("a'database()"));

    // 2. Raw SQL on ClickHouse HTTP (`POST /?database=tenant_db`) uses ClickHouse backslash escaping
    //    (`'\\'` -> `\`, `\'` -> `'`, matching `SqlDialect::ClickHouse` — `TRA-21`), and MUST NOT
    //    rewrite `database()` inside a ClickHouse-escaped string literal!
    let r_raw = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=tenant_db",
        &[],
        b"SELECT '\\\\' AS a, 'a\\'database()' AS b FORMAT JSONCompactEachRow",
    );
    assert_eq!(
        r_raw.status,
        200,
        "raw backslash query failed: {}",
        String::from_utf8_lossy(&r_raw.body)
    );
    let j_raw = json::parse(std::str::from_utf8(&r_raw.body).unwrap().trim()).unwrap();
    let arr_raw = j_raw.as_array().unwrap();
    assert_eq!(arr_raw[0].as_str(), Some("\\"));
    assert_eq!(arr_raw[1].as_str(), Some("a'database()"));

    // 3. Escaped `'\\'` followed by `'a\'b'` and `'hello {x:String}'` MUST NOT desync or substitute
    //    `{x:String}` inside the literal on ClickHouse HTTP, AND plain `'\'` followed by
    //    `'hello {x:String}'` MUST NOT desync `database()` on Standard `/api/v1/query`!
    let r_nosub = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=tenant_db&param_x=INJECTED",
        &[],
        b"SELECT '\\\\' AS a, 'a\\'b' AS b, 'hello {x:String}' AS c FORMAT JSONCompactEachRow",
    );
    assert_eq!(r_nosub.status, 200);
    let j_nosub = json::parse(std::str::from_utf8(&r_nosub.body).unwrap().trim()).unwrap();
    let arr_nosub = j_nosub.as_array().unwrap();
    assert_eq!(arr_nosub[0].as_str(), Some("\\"));
    assert_eq!(arr_nosub[1].as_str(), Some("a'b"));
    assert_eq!(arr_nosub[2].as_str(), Some("hello {x:String}"));

    // 3b. Standard SQL `/api/v1/query?database=tenant_db` with plain `'\'` followed by
    //     `'a''database()'` MUST keep `standard_conforming_strings = on` and NOT desync!
    let r_std_nosub = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query?database=tenant_db",
        &[("Content-Type", "application/json")],
        br#"{"query":"SELECT '\\' AS a, 'a''database()' AS b, database() AS c"}"#,
    );
    assert_eq!(
        r_std_nosub.status,
        200,
        "Standard /api/v1/query backslash desync check failed: {}",
        String::from_utf8_lossy(&r_std_nosub.body)
    );
    let j_std = json::parse(std::str::from_utf8(&r_std_nosub.body).unwrap().trim()).unwrap();
    let std_row = j_std
        .get("rows")
        .and_then(|v| v.as_array())
        .and_then(|r| r.first())
        .unwrap();
    if let Some(arr) = std_row.as_array() {
        assert_eq!(arr[0].as_str(), Some("\\"));
        assert_eq!(arr[1].as_str(), Some("a'database()"));
        assert_eq!(arr[2].as_str(), Some("tenant_db"));
    } else {
        assert_eq!(std_row.get("a").and_then(|v| v.as_str()), Some("\\"));
        assert_eq!(std_row.get("b").and_then(|v| v.as_str()), Some("a'database()"));
        assert_eq!(std_row.get("c").and_then(|v| v.as_str()), Some("tenant_db"));
    }

    // 4. ClickHouse `\'`-escaped string immediately after identifier (`prev_is_ident == true`: `SELECT'it\'s'`)
    //    must insert separator before `E'...'` and never desync with `lexer.rs`!
    let r_ident = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=tenant_db",
        &[],
        b"SELECT'it\\'s' AS a FORMAT JSONCompactEachRow",
    );
    assert_eq!(
        r_ident.status,
        200,
        "SELECT'it\\'s' failed: {}",
        String::from_utf8_lossy(&r_ident.body)
    );
    let j_ident = json::parse(std::str::from_utf8(&r_ident.body).unwrap().trim()).unwrap();
    let arr_ident = j_ident.as_array().unwrap();
    assert_eq!(arr_ident[0].as_str(), Some("it's"));

    // 5. `E'...'` escape string followed by real `database()` call replaces ONLY the outside `database()`!
    let r_esc = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=tenant_db",
        &[],
        b"SELECT E'a\\'database()' AS a, database() AS b FORMAT JSONCompactEachRow",
    );
    assert_eq!(r_esc.status, 200);
    let j_esc = json::parse(std::str::from_utf8(&r_esc.body).unwrap().trim()).unwrap();
    let arr_esc = j_esc.as_array().unwrap();
    assert_eq!(arr_esc[0].as_str(), Some("a'database()"));
    assert_eq!(arr_esc[1].as_str(), Some("tenant_db"));

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 6: RT3-P0-6 + RT3-P1-11 + RT3-P1-12 — OIDC JWKS Slowloris Concurrency,
//         IPv6 SSRF Transition Prefixes, `configure()` Generation Race & Mixed `kty`
// ============================================================================

fn build_jwks_json(keys: &[(&str, &[u8])]) -> String {
    let arr: Vec<JsonValue> = keys
        .iter()
        .map(|(kid, secret)| {
            let jwk = JwkKey::hs256(Some((*kid).into()), secret);
            let mut m = BTreeMap::new();
            m.insert("kty".into(), JsonValue::String(jwk.kty));
            m.insert("kid".into(), JsonValue::String(jwk.kid.unwrap()));
            m.insert("alg".into(), JsonValue::String("HS256".into()));
            m.insert("use".into(), JsonValue::String("sig".into()));
            m.insert("k".into(), JsonValue::String(jwk.k.unwrap()));
            JsonValue::Object(m)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert("keys".into(), JsonValue::Array(arr));
    JsonValue::Object(root).to_canonical_string()
}

fn make_oidc_claims(sub: &str, exp: i64) -> BTreeMap<String, JsonValue> {
    let mut c = BTreeMap::new();
    c.insert("iss".into(), JsonValue::String("https://idp.rt3a.example".into()));
    c.insert("aud".into(), JsonValue::String("trajectdb".into()));
    c.insert("sub".into(), JsonValue::String(sub.into()));
    c.insert("role".into(), JsonValue::String("analyst".into()));
    c.insert("exp".into(), JsonValue::Int(exp));
    c
}

#[test]
fn test_rt3_p0_6_p1_11_p1_12_oidc_jwks_slowloris_ssrf_and_generation_race() {
    // --- A. RT3-P1-11: IPv6 Transition/Translation SSRF Prefixes Blocked ---
    for blocked_v6 in [
        "https://[64:ff9b::a9fe:a9fe]/jwks.json",     // NAT64 well-known 64:ff9b::/96
        "https://[64:ff9b:1::a9fe:a9fe]/jwks.json",   // NAT64 local-use 64:ff9b:1::/48
        "https://[::ffff:0:169.254.169.254]/jwks.json", // IPv4-translated ::ffff:0:0:0/96
        "https://[::169.254.169.254]/jwks.json",      // IPv4-compatible ::/96
        "https://[2002:a9fe:a9fe::1]/jwks.json",      // 6to4 2002::/16
        "https://[2001::1]/jwks.json",                // Teredo 2001::/32
        "https://[2001:db8::1]/jwks.json",            // Documentation 2001:db8::/32
        "https://[100::1]/jwks.json",                 // Discard 100::/64
        "https://[fec0::1]/jwks.json",                // Deprecated site-local fec0::/10
    ] {
        let mut cfg = OidcConfig::new("https://idp.rt3a.example", "trajectdb");
        cfg.jwks_uri = Some(blocked_v6.into());
        let verifier = OidcVerifier::new(Some(cfg));
        let err = verifier
            .refresh_jwks_from_uri()
            .expect_err(&format!("SSRF guard MUST block {blocked_v6}"))
            .to_string();
        assert!(
            err.contains("SSRF"),
            "expected SSRF block for {blocked_v6}, got: {err}"
        );
    }

    // --- B. RT3-P0-6: Slowloris Hard Deadline + Non-Blocking Concurrent Valid JWTs ---
    let secret_k1 = b"rt3a-oidc-k1-valid-secret-32byte";
    let body_k1 = build_jwks_json(&[("k1", secret_k1)]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let jwks_addr = listener.local_addr().unwrap();
    let req_num = Arc::new(AtomicUsize::new(0));
    let slow_entered = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::new(AtomicBool::new(false));

    let req_num_s = req_num.clone();
    let slow_entered_s = slow_entered.clone();
    let stop_s = stop_srv.clone();
    let body_k1_s = body_k1.clone();
    let srv_handle = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_s.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let n = req_num_s.fetch_add(1, Ordering::SeqCst);
                    let mut req_buf = [0u8; 512];
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.read(&mut req_buf);
                    if n == 0 {
                        // Fast bootstrap response
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body_k1_s.len(),
                            body_k1_s
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    } else {
                        // Slowloris drip: 1 byte every 150ms for up to 10 seconds!
                        slow_entered_s.store(true, Ordering::Release);
                        let hdr = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
                        let _ = stream.write_all(hdr);
                        let _ = stream.flush();
                        for _ in 0..60 {
                            if stop_s.load(Ordering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(150));
                            if stream.write_all(b" ").is_err() {
                                break;
                            }
                            let _ = stream.flush();
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut cfg = OidcConfig::new("https://idp.rt3a.example", "trajectdb");
    cfg.jwks_uri = Some(format!("http://{jwks_addr}/.well-known/jwks.json"));
    let verifier = Arc::new(OidcVerifier::new(Some(cfg)).with_allow_loopback_jwks(true));
    verifier.set_jwks_http_timeout_secs(1);

    let claims = make_oidc_claims("alice@rt3a.io", 1_950_000_000);
    let jwt_k1 = sign_jwt_hs256(Some("k1"), &claims, secret_k1);
    assert!(verifier.verify_jwt_at(&jwt_k1, 1_800_000_000).is_ok());

    // Spawn attacker thread triggering unknown-`kid` slowloris refresh!
    let v_att = verifier.clone();
    let jwt_unknown = sign_jwt_hs256(Some("attacker-slowloris-kid"), &claims, b"wrong");
    let att_start = Instant::now();
    let att_handle = thread::spawn(move || v_att.verify_jwt_at(&jwt_unknown, 1_800_000_000));

    // Wait until attacker is actively blocked inside the slowloris read
    let wait_start = Instant::now();
    while !slow_entered.load(Ordering::Acquire) && wait_start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(slow_entered.load(Ordering::Acquire), "slowloris fetch must be active");

    // Concurrent valid JWT verifications MUST succeed IMMEDIATELY (< 150ms) without blocking on refresh_state!
    let valid_start = Instant::now();
    for _ in 0..50 {
        let verified = verifier.verify_jwt_at(&jwt_k1, 1_800_000_000).unwrap();
        assert_eq!(verified.sub, "alice@rt3a.io");
    }
    assert!(
        valid_start.elapsed() < Duration::from_millis(200),
        "valid JWT verifications must NOT block on in-flight slowloris refresh (took {:?})",
        valid_start.elapsed()
    );

    // Slowloris thread itself MUST abort cleanly around the 1s hard deadline (not 9+ seconds!)
    let att_res = att_handle.join().unwrap();
    assert!(att_res.is_err());
    assert!(
        att_start.elapsed() < Duration::from_secs(3),
        "hard deadline must abort slowloris drip promptly (took {:?})",
        att_start.elapsed()
    );

    stop_srv.store(true, Ordering::Release);
    srv_handle.join().unwrap();

    // --- C. RT3-P1-12: `configure()` vs In-Flight JWKS Refresh Generation Race + Mixed `kty` ---
    let secret_stale = b"stale-idp-key-must-be-discarded!";
    let secret_fresh = b"fresh-configured-key-32-bytes!!!";
    let stale_body = build_jwks_json(&[("stale_kid", secret_stale)]);

    let race_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let race_addr = race_listener.local_addr().unwrap();
    let race_started = Arc::new(AtomicBool::new(false));
    let race_started_s = race_started.clone();
    let race_srv = thread::spawn(move || {
        let (mut s, _) = race_listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf);
        race_started_s.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(350));
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            stale_body.len(),
            stale_body
        );
        let _ = s.write_all(resp.as_bytes());
        let _ = s.flush();
    });

    let mut cfg_old = OidcConfig::new("https://idp.rt3a.example", "trajectdb");
    cfg_old.jwks_uri = Some(format!("http://{race_addr}/jwks.json"));
    let v_race = Arc::new(OidcVerifier::new(Some(cfg_old)).with_allow_loopback_jwks(true));
    let v_bg = v_race.clone();
    let bg_refresh = thread::spawn(move || v_bg.refresh_jwks_from_uri());

    while !race_started.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(5));
    }

    // Reconfigure OIDC while `bg_refresh` is mid-flight!
    let mut cfg_new = OidcConfig::new("https://idp.rt3a.example", "trajectdb");
    cfg_new
        .jwks
        .push(JwkKey::hs256(Some("fresh_kid".into()), secret_fresh));
    v_race.configure(cfg_new).unwrap();

    let refresh_res = bg_refresh.join().unwrap();
    race_srv.join().unwrap();
    assert!(
        refresh_res.is_err(),
        "in-flight refresh MUST discard stale keys after configure() bumps config_generation"
    );

    let jwt_fresh = sign_jwt_hs256(Some("fresh_kid"), &claims, secret_fresh);
    let jwt_stale = sign_jwt_hs256(Some("stale_kid"), &claims, secret_stale);
    assert!(v_race.verify_jwt_at(&jwt_fresh, 1_800_000_000).is_ok());
    assert!(
        v_race.verify_jwt_at(&jwt_stale, 1_800_000_000).is_err(),
        "stale keys from pre-configure() refresh MUST NOT be installed!"
    );

    // Mixed-`kty` JWKS parsing: skips EC/OKP when valid oct/RSA exists, rejects zero usable keys & rejects weak RSA!
    let valid_oct = JwkKey::hs256(Some("ok-oct".into()), secret_fresh);
    let mixed_jwks = format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"AA","y":"BB","kid":"ec1"}},{{"kty":"OKP","crv":"Ed25519","x":"CC","kid":"okp1"}},{{"kty":"oct","kid":"ok-oct","alg":"HS256","k":"{}"}}]}}"#,
        valid_oct.k.unwrap()
    );
    let parsed_mixed = JwkKey::parse_jwks_json(&mixed_jwks).unwrap();
    assert_eq!(parsed_mixed.len(), 1);
    assert_eq!(parsed_mixed[0].kid.as_deref(), Some("ok-oct"));

    let only_ec = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"BB","kid":"ec1"}]}"#;
    assert!(JwkKey::parse_jwks_json(only_ec).is_err());

    // Weak 512-bit RSA key inside mixed JWKS MUST STILL BE REJECTED!
    let weak_rsa = r#"{"keys":[{"kty":"oct","kid":"ok","k":"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY"},{"kty":"RSA","kid":"weak","n":"AQAB","e":"AQAB"}]}"#;
    assert!(JwkKey::parse_jwks_json(weak_rsa).is_err());
}

// ============================================================================
// TEST 7: RT3-P1-7 — `__trajectdb_raw_*` Anti-Spoofing via JSON String Columns
// ============================================================================

#[test]
fn test_rt3_p1_7_span_raw_id_anti_spoofing_via_json_string_columns() {
    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let payload = format!(
        r#"{{
            "trace_id": "{tid}",
            "span_id": "{sid}",
            "name": "spoof_test",
            "metadata": "{{\"__trajectdb_raw_span_id\":\"forged_span_meta\",\"__trajectdb_raw_trace_id\":\"forged_trace_meta\",\"safe_meta\":\"kept\"}}",
            "resource_attrs": "{{\"__trajectdb_raw_trace_id\":\"forged_trace_res\",\"safe_res\":\"kept\"}}",
            "attributes_extra": "{{\"__trajectdb_raw_parent_span_id\":\"forged_parent_extra\",\"safe_extra\":\"kept\"}}",
            "attributes": {{"__trajectdb_raw_span_id":"forged_direct","legit":"ok"}}
        }}"#
    );

    // 1. `Span::from_json`
    let v1 = json::parse(&payload).unwrap();
    let sp1 = Span::from_json(&v1).unwrap();
    assert_eq!(sp1.display_span_id().as_ref(), sid.as_str());
    assert_eq!(sp1.display_trace_id().as_ref(), tid.as_str());
    assert!(!sp1.attributes.contains_key("__trajectdb_raw_span_id"));
    assert!(!sp1.attributes.contains_key("__trajectdb_raw_trace_id"));
    assert!(!sp1.attributes.contains_key("__trajectdb_raw_parent_span_id"));
    assert_eq!(sp1.attributes.get("safe_meta").and_then(|x| x.as_str()), Some("kept"));
    assert_eq!(sp1.attributes.get("safe_res").and_then(|x| x.as_str()), Some("kept"));
    assert_eq!(sp1.attributes.get("safe_extra").and_then(|x| x.as_str()), Some("kept"));

    // 2. `Span::from_json_owned_fast(..., true)` (exercises `merge_object_or_json_str_small_only`!)
    let mut v2 = json::parse(&payload).unwrap();
    let sp2 = Span::from_json_owned_fast(&mut v2, true).unwrap();
    assert_eq!(sp2.display_span_id().as_ref(), sid.as_str());
    assert_eq!(sp2.display_trace_id().as_ref(), tid.as_str());
    assert!(!sp2.attributes.contains_key("__trajectdb_raw_span_id"));
    assert!(!sp2.attributes.contains_key("__trajectdb_raw_trace_id"));
    assert!(!sp2.attributes.contains_key("__trajectdb_raw_parent_span_id"));
    assert_eq!(sp2.attributes.get("safe_extra").and_then(|x| x.as_str()), Some("kept"));

    // 3. Legitimate non-canonical top-level ID still works losslessly (cannot be overridden by metadata)
    let legit_noncanon = json::parse(
        r#"{
            "trace_id": "trace-custom-uuid-legit",
            "span_id": "span-custom-legit",
            "name": "legit_raw",
            "metadata": "{\"__trajectdb_raw_span_id\":\"forged_override\"}"
        }"#,
    )
    .unwrap();
    let sp3 = Span::from_json(&legit_noncanon).unwrap();
    assert_eq!(sp3.display_span_id().as_ref(), "span-custom-legit");
    assert_eq!(sp3.display_trace_id().as_ref(), "trace-custom-uuid-legit");
}

// ============================================================================
// TEST 8: RT3-P1-8 + RT5-P0-4 + RT3-P1-9 + RT3-P1-10 — PGwire Read-Only Replica,
//         Comment-Stripped `BEGIN READ ONLY`, Real `RELEASE SAVEPOINT`,
//         `pg_matviews` Owner Filter, & UTF-8 / `NaN` / `i64::MIN` Hardening
// ============================================================================

#[test]
fn test_rt3_p1_8_p1_9_p1_10_pgwire_readonly_savepoints_matviews_and_utf8_panics() {
    // --- A. Read-Only Replica PGwire (`RT3-P1-8`) ---
    let dir_ro = temp_dir("pg_readonly");
    {
        let db_w = TrajectDb::open(DbConfig::new(&dir_ro)).unwrap();
        db_w.query("CREATE TABLE items (id INT, label TEXT)").unwrap();
    }
    let db_ro = TrajectDb::open(DbConfig::new(&dir_ro).with_read_only(true)).unwrap();
    let pg_ro = spawn_pgwire_server_with_config(db_ro, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s_ro, startup_params) = pg_connect(&pg_ro.addr, "trajectdb", None);
    assert_eq!(
        startup_params.get("transaction_read_only").map(String::as_str),
        Some("on"),
        "read-only replica MUST emit transaction_read_only=on in startup ParameterStatus"
    );
    assert_eq!(
        startup_params
            .get("default_transaction_read_only")
            .map(String::as_str),
        Some("on"),
        "read-only replica MUST emit default_transaction_read_only=on in startup ParameterStatus"
    );

    for bad_ro_sql in [
        "BEGIN READ WRITE",
        "START TRANSACTION READ WRITE",
        "SET TRANSACTION READ WRITE",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        "SET default_transaction_read_only = off",
        "INSERT INTO items (id, label) VALUES (1, 'no')",
    ] {
        let r = pg_simple(&mut s_ro, bad_ro_sql);
        assert_eq!(
            r.error_code.as_deref(),
            Some("25006"),
            "read-only replica MUST reject `{bad_ro_sql}` with 25006, got {:?} {:?}",
            r.error_code,
            r.error_msg
        );
    }
    // Read queries still succeed!
    let r_sel = pg_simple(&mut s_ro, "SELECT 1");
    assert!(r_sel.error_code.is_none());
    drop(s_ro);
    pg_ro.stop();
    let _ = std::fs::remove_dir_all(&dir_ro);

    // --- B. Writable DB: `BEGIN READ ONLY` comment-stripped guard, `RELEASE SAVEPOINT`, `pg_matviews`, UTF-8/NaN ---
    let dir = temp_dir("pg_rw_hardening");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let admin_pw = "pg_admin_pw_rt3a";
    let role_a_pw = "pg_role_a_pw_rt3a";
    let role_b_pw = "pg_role_b_pw_rt3a";
    db.set_api_key(vec![admin_pw.into()]).unwrap();
    db.query("CREATE TABLE orders (id INT, amount DOUBLE)").unwrap();
    db.query("CREATE MATERIALIZED VIEW admin_secret_mv AS SELECT COUNT(*) AS cnt FROM spans")
        .unwrap();
    db.create_role(RoleDef {
        role_name: "role_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(role_a_pw.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "role_b".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(role_b_pw.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW role_a_private_mv AS SELECT COUNT(*) AS cnt FROM spans",
        Some("role_a"),
    )
    .unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db, pg_cfg).unwrap();

    // B1. Connect as admin: test comment-bypassable `BEGIN READ ONLY` + `COPY`/`WITH`/`EXPLAIN ANALYZE` + mid-tx `SET TRANSACTION READ WRITE`
    let (mut s, _) = pg_connect(&pg.addr, "admin", Some(admin_pw));
    for bypass_sql in [
        "/* lead */ INSERT INTO orders (id, amount) VALUES (1, 9.5)",
        "-- line comment\nUPDATE orders SET amount = 1.0",
        "COPY orders FROM STDIN",
        "WITH cte AS (SELECT 1) INSERT INTO orders (id, amount) VALUES (2, 1.0)",
        "EXPLAIN ANALYZE DELETE FROM orders",
        "SET TRANSACTION READ WRITE",
    ] {
        assert_eq!(pg_simple(&mut s, "BEGIN READ ONLY").command_tag, "BEGIN");
        let r_blk = pg_simple(&mut s, bypass_sql);
        assert_eq!(
            r_blk.error_code.as_deref(),
            Some("25006"),
            "BEGIN READ ONLY MUST reject `{bypass_sql}` with 25006, got {:?} {:?}",
            r_blk.error_code,
            r_blk.error_msg
        );
        assert_eq!(r_blk.ready_status, b'E');
        assert_eq!(pg_simple(&mut s, "ROLLBACK").command_tag, "ROLLBACK");
    }

    // B2. Real `RELEASE SAVEPOINT`: pops `sp1` and nested `sp2`, and returns `3B001` on unknown/released savepoint!
    assert_eq!(pg_simple(&mut s, "BEGIN").command_tag, "BEGIN");
    assert_eq!(pg_simple(&mut s, "SAVEPOINT sp1").command_tag, "SAVEPOINT");
    assert_eq!(pg_simple(&mut s, "SAVEPOINT sp2").command_tag, "SAVEPOINT");
    assert_eq!(
        pg_simple(&mut s, "RELEASE SAVEPOINT sp1").command_tag,
        "RELEASE"
    );
    // Both `sp2` (nested) and `sp1` MUST now be popped -> 3B001!
    let r_sp2 = pg_simple(&mut s, "ROLLBACK TO SAVEPOINT sp2");
    assert_eq!(r_sp2.error_code.as_deref(), Some("3B001"));
    assert_eq!(pg_simple(&mut s, "ROLLBACK").command_tag, "ROLLBACK");

    assert_eq!(pg_simple(&mut s, "BEGIN").command_tag, "BEGIN");
    let r_missing_rel = pg_simple(&mut s, "RELEASE SAVEPOINT no_such_sp");
    assert_eq!(r_missing_rel.error_code.as_deref(), Some("3B001"));
    assert_eq!(pg_simple(&mut s, "ROLLBACK").command_tag, "ROLLBACK");

    // B3. UTF-8 slice & non-finite float param panics (`RT3-P1-10`)
    // `SET\u{00A0}application_name = 'ok'` (Unicode NBSP after SET) must NOT panic!
    let r_nbsp = pg_simple(&mut s, "SET\u{00A0}application_name = 'unicode_ws_ok'");
    assert!(
        r_nbsp.error_code.is_none(),
        "SET with Unicode NBSP must not error/panic: {:?}",
        r_nbsp.error_msg
    );
    assert_eq!(r_nbsp.command_tag, "SET");

    // Non-finite text `OID_FLOAT8` (`NaN`, `Infinity`, `-Infinity`) must return `22P02` (never unquoted ident!)
    for bad_f in [b"NaN".as_slice(), b"Infinity".as_slice(), b"-Infinity".as_slice()] {
        let r_nf = pg_ext_query(&mut s, "SELECT $1", &[701], &[0], &[Some(bad_f)], &[0]);
        assert_eq!(
            r_nf.error_code.as_deref(),
            Some("22P02"),
            "non-finite float {:?} must fail with 22P02",
            String::from_utf8_lossy(bad_f)
        );
    }

    // Binary timestamp with 4-byte non-ASCII tz `+€a` and `i64::MIN` in result encoding must NOT panic!
    let r_tz = pg_ext_query(
        &mut s,
        "SELECT '2026-01-01T00:00:00+€a'::text AS bad_tz, -9223372036854775808 AS min_i64",
        &[],
        &[],
        &[],
        &[1, 1],
    );
    assert!(r_tz.error_code.is_none(), "non-ASCII tz / i64::MIN must not panic");

    // B4. `pg_catalog.pg_matviews` legacy MV owner filtering (`RT3-P1-9`)
    // Admin sees BOTH `admin_secret_mv` and `role_a_private_mv`!
    let r_mv_admin = pg_simple(&mut s, "SELECT matviewname FROM pg_catalog.pg_matviews");
    let admin_mvs: HashSet<String> = r_mv_admin
        .rows
        .iter()
        .filter_map(|r| cell_str(&r[0]))
        .collect();
    assert!(admin_mvs.contains("admin_secret_mv"));
    assert!(admin_mvs.contains("role_a_private_mv"));
    drop(s);

    // `role_a` sees `role_a_private_mv` ONLY (NOT `admin_secret_mv`)!
    let (mut s_a, _) = pg_connect(&pg.addr, "role_a", Some(role_a_pw));
    let r_mv_a = pg_simple(&mut s_a, "SELECT matviewname FROM pg_catalog.pg_matviews");
    let a_mvs: HashSet<String> = r_mv_a
        .rows
        .iter()
        .filter_map(|r| cell_str(&r[0]))
        .collect();
    assert!(a_mvs.contains("role_a_private_mv"));
    assert!(
        !a_mvs.contains("admin_secret_mv"),
        "role_a MUST NOT see admin legacy MV: {a_mvs:?}"
    );
    drop(s_a);

    // `role_b` (unprivileged with empty `allowed_tables`) sees NEITHER `admin_secret_mv` NOR `role_a_private_mv`!
    let (mut s_b, _) = pg_connect(&pg.addr, "role_b", Some(role_b_pw));
    let r_mv_b = pg_simple(&mut s_b, "SELECT matviewname FROM pg_catalog.pg_matviews");
    let b_mvs: HashSet<String> = r_mv_b
        .rows
        .iter()
        .filter_map(|r| cell_str(&r[0]))
        .collect();
    assert!(
        !b_mvs.contains("admin_secret_mv") && !b_mvs.contains("role_a_private_mv"),
        "role_b MUST NOT see admin or role_a legacy MVs: {b_mvs:?}"
    );
    drop(s_b);

    pg.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 9: RT3-P1-13 — HTTP Chained Decompression Cumulative Cap (Max 2 Layers)
//         & Pre-Decompression Rate-Limit Ordering
// ============================================================================

#[test]
fn test_rt3_p1_13_http_chained_decompression_cap_and_pre_decomp_rate_limit() {
    let dir = temp_dir("http_decomp_rl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), cfg).unwrap();

    // 1. >2 chained Content-Encoding layers rejected with 400!
    let r3 = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Encoding", "gzip, gzip, gzip")],
        b"tiny",
    );
    assert_eq!(r3.status, 400, "3 chained Content-Encoding layers must return 400");

    // 2. Cumulative 64 MiB budget across 2 chained layers (`gzip, gzip`):
    //    Each individual layer expands to ~36 MiB (< 64 MiB), but together ~72 MiB (> 64 MiB cumulative) -> 413!
    //    Craft inner plaintext = 36 MiB zeros, gzip once, then pad with gzip-valid concatenated stream to 36 MiB,
    //    then gzip outer layer! Wait: an even simpler & faster 2-layer cumulative bomb:
    //    Inner layer (gzipped) decompresses to 36 MiB of zeros, AND outer layer wraps that compressed bytes
    //    plus trailing zeros? Wait: outer must decompress to valid gzip for inner!
    //    Gzip supports multi-member streams (`MultiGzDecoder`)! Wait: gzipped 36 MiB of zeros is only ~36 KiB,
    //    so layer 1 outputs 36 KiB (not 36 MiB) and layer 2 outputs 36 MiB (cumulative = 36.036 MiB < 64 MiB).
    //    To make Layer 1 output 36 MiB AND Layer 2 output 36 MiB:
    //    Put 36 MiB of UNCOMPRESSED (level 0 / stored) gzip blocks wrapping 36 MiB of zeros ->
    //    Layer 1 (fast gzip) compresses those 36 MiB of stored-gzip zeros down to ~40 KiB!
    //    When server decodes `gzip, gzip`:
    //      - Outer gzip expands 40 KiB -> 36 MiB (stored-gzip stream of zeros)  [cumulative = 36 MiB]
    //      - Inner gzip expands 36 MiB -> 36 MiB (zeros)                        [cumulative = 72 MiB > 64 MiB => 413!]
    let zeros_36m = vec![0u8; 36 * 1024 * 1024];
    let mut inner_stored = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
    inner_stored.write_all(&zeros_36m).unwrap();
    let layer1_stored_gz = inner_stored.finish().unwrap();
    assert!(layer1_stored_gz.len() >= 36 * 1024 * 1024);
    assert!(layer1_stored_gz.len() < 40 * 1024 * 1024);
    let outer_gz = gzip_compress(&layer1_stored_gz);
    assert!(
        outer_gz.len() < 1024 * 1024,
        "outer compressed bomb should be small (< 1 MiB), got {}",
        outer_gz.len()
    );

    let r_cum = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip, gzip"),
        ],
        &outer_gz,
    );
    assert_eq!(
        r_cum.status,
        413,
        "2-layer cumulative 72 MiB decompression MUST return 413, got {} ({})",
        r_cum.status,
        String::from_utf8_lossy(&r_cum.body)
    );
    srv.stop();

    // 3. Pre-decompression per-IP rate limiting:
    //    With `rate_limit_rps = Some(1)` (burst = 4), after 4 requests the 5th request carrying
    //    an unsupported/corrupt `Content-Encoding: br` MUST receive `429` (NOT `415`), proving
    //    rate limiting fires BEFORE body decompression!
    let mut rl_cfg = HttpServerConfig::new("127.0.0.1:0");
    rl_cfg.workers = 4;
    rl_cfg.rate_limit_rps = Some(1);
    let srv_rl = spawn_server_with_config(db, rl_cfg).unwrap();

    for _ in 0..4 {
        let r = send_raw_http(&srv_rl.addr, "GET", "/api/v1/stats", &[], &[]);
        assert_eq!(r.status, 200);
    }
    let r_limited = send_raw_http(
        &srv_rl.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Encoding", "br")],
        b"uncompressed_ignored",
    );
    assert_eq!(
        r_limited.status,
        429,
        "rate limit MUST fire BEFORE Content-Encoding decompression (expected 429, not 415), got {}",
        r_limited.status
    );

    srv_rl.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 10: RT2-P0-1 + RT5-P1-9 — Read-Only MCP (`-32003`), Trailing-Slash Dict &
//          Export REST (`403`), ClickHouse TCP Dict Insert (`497`), & Unified `VERSION()`
// ============================================================================

#[test]
fn test_rt2_p0_1_rt5_p1_9_readonly_mcp_rest_ch_tcp_and_unified_version() {
    let dir = temp_dir("ro_mcp_rest_tcp_ver");
    {
        let db_w = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db_w.query(
            "CREATE DICTIONARY ro_dict (id UInt64, val String) PRIMARY KEY id LAYOUT(HASHED())",
        )
        .unwrap();
    }

    let db_ro = TrajectDb::open(DbConfig::new(&dir).with_read_only(true)).unwrap();
    let srv = spawn_server_with_config(db_ro.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let ch = spawn_clickhouse_tcp_server("127.0.0.1:0", db_ro.clone()).unwrap();

    // 1. Mutating `POST /mcp` tools MUST return JSON-RPC error `-32003` on read-only replica!
    let mutating_mcp_calls = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"manage_geo_residency","arguments":{"action":"set","tenant_id":"t1","home_region":"us-east-1"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"manage_branch","arguments":{"action":"create","name":"b1"}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"manage_continuous_alert","arguments":{"action":"create","name":"a1","metric":"latency_ms","condition":"GT","threshold":100}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"manage_rollup_view","arguments":{"action":"create","name":"r1","bucket_secs":60,"group_by":["model"],"metrics":["COUNT"]}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"update_training_priorities","arguments":{"updates":[{"sample_id":"s1","priority":1.0}]}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"content":"hello","user_id":"u1"}}}"#,
    ];
    for payload in mutating_mcp_calls {
        let r = send_raw_http(
            &srv.addr,
            "POST",
            "/mcp",
            &[("Content-Type", "application/json")],
            payload.as_bytes(),
        );
        assert_eq!(r.status, 200);
        let j = json::parse(std::str::from_utf8(&r.body).unwrap()).unwrap();
        assert_eq!(
            j.get("error").and_then(|e| e.get("code")).and_then(|c| c.as_i64()),
            Some(-32003),
            "mutating MCP call must return JSON-RPC -32003 on read-only replica, got: {}",
            String::from_utf8_lossy(&r.body)
        );
    }

    // Read-only MCP tool (`manage_branch` action=`list`) still succeeds cleanly!
    let r_mcp_read = send_raw_http(
        &srv.addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"manage_branch","arguments":{"action":"list"}}}"#,
    );
    assert_eq!(r_mcp_read.status, 200);
    let j_read = json::parse(std::str::from_utf8(&r_mcp_read.body).unwrap()).unwrap();
    assert!(j_read.get("error").is_none());

    // 2. Trailing-slash dictionary rows + Iceberg export + DLPack export -> HTTP 403!
    let r_dict_slash = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/dictionaries/ro_dict/rows/",
        &[("Content-Type", "application/json")],
        br#"[{"id":1,"val":"x"}]"#,
    );
    assert_eq!(r_dict_slash.status, 403);

    let r_ice = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/iceberg/export",
        &[("Content-Type", "application/json")],
        br#"{"path":"ice_out","query":"SELECT * FROM spans"}"#,
    );
    assert_eq!(r_ice.status, 403);

    let r_dl = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/training/dlpack/export",
        &[("Content-Type", "application/json")],
        br#"{"path":"dl_out"}"#,
    );
    assert_eq!(r_dl.status, 403);

    // 3. ClickHouse Native TCP `INSERT INTO ro_dict` -> ClickHouse error code 497!
    let (mut cs, rev) = ch_tcp_connect(ch.addr());
    ch_tcp_write_query(&mut cs, rev, "INSERT INTO ro_dict (id, val) VALUES", 0);
    let ptype = read_varint(&mut cs).unwrap();
    assert_eq!(ptype, 2, "expected Server::Exception for read-only TCP dict insert");
    let (code, msg) = ch_read_exception(&mut cs);
    assert_eq!(code, CH_ERR_ACCESS_DENIED, "expected CH code 497, got {code}: {msg}");

    // 4. Unified `VERSION()` == `"24.8.1.1"` across ClickHouse HTTP, ClickHouse TCP, and core SQL!
    let r_ver_http = send_raw_http(&srv.addr, "POST", "/", &[], b"SELECT version()");
    assert_eq!(r_ver_http.status, 200);
    assert_eq!(String::from_utf8_lossy(&r_ver_http.body), "24.8.1.1\n");

    let r_ver_sql = db_ro.query("SELECT VERSION()").unwrap();
    assert_eq!(r_ver_sql.rows[0][0].as_str(), Some("24.8.1.1"));

    ch_tcp_write_query(&mut cs, rev, "SELECT version()", 0);
    let mut tcp_version: Option<String> = None;
    loop {
        let sp = read_varint(&mut cs).unwrap();
        match sp {
            1 => {
                // Server::Data
                let _tbl = read_ch_string(&mut cs, 256).unwrap();
                // BlockInfo
                loop {
                    let f = read_varint(&mut cs).unwrap();
                    if f == 0 {
                        break;
                    } else if f == 1 {
                        let mut b = [0u8; 1];
                        cs.read_exact(&mut b).unwrap();
                    } else if f == 2 {
                        let mut b = [0u8; 4];
                        cs.read_exact(&mut b).unwrap();
                    }
                }
                let ncols = read_varint(&mut cs).unwrap();
                let nrows = read_varint(&mut cs).unwrap();
                for _ in 0..ncols {
                    let _cname = read_ch_string(&mut cs, 256).unwrap();
                    let _ctype = read_ch_string(&mut cs, 256).unwrap();
                    if rev >= 54454 {
                        let mut b = [0u8; 1];
                        cs.read_exact(&mut b).unwrap();
                    }
                    for _ in 0..nrows {
                        tcp_version = Some(read_ch_string(&mut cs, 256).unwrap());
                    }
                }
            }
            3 => {
                for _ in 0..5 {
                    let _ = read_varint(&mut cs).unwrap();
                }
                if rev >= 54460 {
                    let _ = read_varint(&mut cs).unwrap();
                }
            }
            6 => {
                let _ = read_varint(&mut cs).unwrap();
                let _ = read_varint(&mut cs).unwrap();
                let _ = read_varint(&mut cs).unwrap();
                let mut b = [0u8; 1];
                cs.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut cs).unwrap();
                cs.read_exact(&mut b).unwrap();
            }
            5 => break,
            other => panic!("unexpected packet {other} reading SELECT version()"),
        }
    }
    assert_eq!(tcp_version.as_deref(), Some("24.8.1.1"));

    drop(cs);
    ch.stop();
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 11: RT2-P0-2 — Multi-Shard Reader `X-TrajectDB-Target-Shard` Dispatch
//          + `X-TrajectDB-Served-Shard` + Fail-Closed 400/404
// ============================================================================

#[test]
fn test_rt2_p0_2_multi_shard_reader_target_shard_dispatch_and_fail_closed() {
    let dir0 = temp_dir("ms_shard0");
    let dir1 = temp_dir("ms_shard1");

    {
        let db0 = TrajectDb::open(DbConfig::new(&dir0)).unwrap();
        let s0 = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "only_on_shard_0".into(),
            model: "shard0-model".into(),
            ..Default::default()
        };
        db0.ingest_spans(vec![s0]).unwrap();
        db0.flush().unwrap();

        let db1 = TrajectDb::open(DbConfig::new(&dir1)).unwrap();
        let s1 = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "only_on_shard_1".into(),
            model: "shard1-model".into(),
            ..Default::default()
        };
        db1.ingest_spans(vec![s1]).unwrap();
        db1.flush().unwrap();
    }

    let r0 = Arc::new(TrajectDb::open(DbConfig::new(&dir0).with_read_only(true)).unwrap());
    let r1 = Arc::new(TrajectDb::open(DbConfig::new(&dir1).with_read_only(true)).unwrap());
    let mut shard_map = HashMap::new();
    shard_map.insert(0usize, r0);
    shard_map.insert(1usize, r1);

    let srv = start_multi_shard_reader(shard_map, "127.0.0.1:0", 4).unwrap();

    // 1. Target shard 0 -> returns ONLY shard 0 data + `X-TrajectDB-Served-Shard: 0`
    let resp0 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-TrajectDB-Target-Shard", "0")],
        b"SELECT name FROM spans FORMAT TabSeparated",
    );
    assert_eq!(resp0.status, 200);
    assert_eq!(
        resp0
            .headers
            .get("x-trajectdb-served-shard")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(String::from_utf8_lossy(&resp0.body), "only_on_shard_0\n");

    // 2. Target shard 1 -> returns ONLY shard 1 data + `X-TrajectDB-Served-Shard: 1`
    let resp1 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-TrajectDB-Target-Shard", "1")],
        b"SELECT name FROM spans FORMAT TabSeparated",
    );
    assert_eq!(resp1.status, 200);
    assert_eq!(
        resp1
            .headers
            .get("x-trajectdb-served-shard")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(String::from_utf8_lossy(&resp1.body), "only_on_shard_1\n");

    // 3. Missing `X-TrajectDB-Target-Shard` when >1 shard mounted -> FAIL CLOSED 400!
    let r_missing = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT name FROM spans FORMAT TabSeparated",
    );
    assert_eq!(r_missing.status, 400);

    // 4. Malformed `X-TrajectDB-Target-Shard` -> FAIL CLOSED 400!
    for bad in ["abc", "-1", ""] {
        let r_bad = send_raw_http(
            &srv.addr,
            "POST",
            "/",
            &[("X-TrajectDB-Target-Shard", bad)],
            b"SELECT 1",
        );
        assert_eq!(r_bad.status, 400, "invalid shard '{bad}' must return 400");
    }

    // 5. Unmounted shard ID -> FAIL CLOSED 404!
    let r_unmounted = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-TrajectDB-Target-Shard", "99")],
        b"SELECT 1",
    );
    assert_eq!(r_unmounted.status, 404);

    // 6. Health probe works without shard header
    let r_health = send_raw_http(&srv.addr, "GET", "/healthz", &[], &[]);
    assert_eq!(r_health.status, 200);

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir0);
    let _ = std::fs::remove_dir_all(&dir1);
}

#[test]
fn tra129_pgwire_enforces_session_and_transaction_read_only_for_simple_and_extended() {
    let dir = temp_dir("tra129");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let trace_id = TraceId::new_random();
    db.ingest_span(Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: "retained".into(),
        start_ns: 1_797_019_200_000_000_000,
        end_ns: 1_797_019_200_001_000_000,
        ..Span::default()
    })
    .unwrap();
    db.set_api_key(vec!["local_admin".into()]).unwrap();
    db.create_role(RoleDef {
        role_name: "writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("local_writer".into()),
        created_ns: now_unix_nanos(),
    }).unwrap();
    db.query_as_role("CREATE TABLE a (id Int64) ENGINE = MergeTree ORDER BY id", Some("writer")).unwrap();
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), cfg).unwrap();
    for extended in [false, true] {
        let run = |s: &mut TcpStream, sql: &str| {
            if extended {
                pg_ext_query(s, sql, &[], &[], &[], &[])
            } else {
                pg_simple(s, sql)
            }
        };
        let check_denied = |s: &mut TcpStream, sql: &str, ready| {
            let r = run(s, sql);
            assert_eq!(r.error_code.as_deref(), Some("25006"), "{sql} {:?}", r.error_msg);
            assert_eq!(r.ready_status, ready, "{sql}");
        };
        let (mut w, _) = pg_connect(&pg.addr, "writer", Some("local_writer"));
        assert_eq!(run(&mut w, "BEGIN READ ONLY").ready_status, b'T');
        check_denied(&mut w, "RENAME TABLE a TO b", b'E');
        assert_eq!(run(&mut w, "ROLLBACK").ready_status, b'I');
        assert_eq!(run(&mut w, "SET default_transaction_read_only = on").command_tag, "SET");
        check_denied(&mut w, "INSERT INTO a VALUES (1)", b'I');
        check_denied(&mut w, "RENAME TABLE a TO b", b'I');
        assert_eq!(run(&mut w, "SELECT count(*) FROM a").rows, vec![vec![Some(vec![b'0'])]]);
        assert_eq!(run(&mut w, "SELECT * FROM b").error_code.as_deref(), Some("42P01"));
        assert_eq!(run(&mut w, "RESET default_transaction_read_only").command_tag, "RESET");
        for sql in ["RENAME TABLE a TO b", "RENAME TABLE b TO a"] {
            assert_eq!(run(&mut w, sql).error_code, None, "{sql}");
        }
        let (mut admin, _) = pg_connect(&pg.addr, "admin", Some("local_admin"));
        for sql in [
            format!("PURGE TRACE '{}'", trace_id.to_hex()),
            format!("BACKUP TO '{}/copy'", dir.display()),
            "APPLY RETENTION".to_string(),
            "SYSTEM STOP MERGES".to_string(),
            format!("ARCHIVE TO TAPE '{}/out.ttape'", dir.display()),
            format!("RESTORE FROM TAPE '{}/out.ttape'", dir.display()),
        ] {
            assert_eq!(run(&mut admin, "START TRANSACTION READ ONLY").ready_status, b'T');
            check_denied(&mut admin, &sql, b'E');
            assert_eq!(run(&mut admin, "ROLLBACK").ready_status, b'I');
        }
        for setting in ["SET TRANSACTION READ ONLY", "SET LOCAL transaction_read_only = true"] {
            assert_eq!(run(&mut admin, "BEGIN").ready_status, b'T');
            assert_eq!(run(&mut admin, setting).command_tag, "SET");
            assert_eq!(run(&mut admin, "RESET ALL").command_tag, "RESET");
            assert_eq!(run(&mut admin, "SHOW transaction_read_only").rows, vec![vec![Some(b"on".to_vec())]]);
            check_denied(&mut admin, "SYSTEM STOP MERGES", b'E');
            assert_eq!(run(&mut admin, "ROLLBACK").ready_status, b'I');
        }
        assert!(!db.merges_paused());
        assert!(!dir.join("copy").exists());
        assert!(!dir.join("out.ttape").exists());
        assert_eq!(run(&mut admin, "SELECT count(*) FROM spans").rows, vec![vec![Some(vec![b'1'])]]);
    }
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tra129_and_no_chain_transaction_end_keeps_default_read_only_enforced() {
    let dir = temp_dir("tra129_chain");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_api_key(vec!["local_admin".into()]).unwrap();
    db.create_role(RoleDef {
        role_name: "writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("local_writer".into()),
        created_ns: now_unix_nanos(),
    }).unwrap();
    db.query_as_role("CREATE TABLE a (id Int64) ENGINE = MergeTree ORDER BY id", Some("writer")).unwrap();
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), cfg).unwrap();
    for extended in [false, true] {
        let run = |s: &mut TcpStream, sql: &str| {
            if extended {
                pg_ext_query(s, sql, &[], &[], &[], &[])
            } else {
                pg_simple(s, sql)
            }
        };
        let (mut w, _) = pg_connect(&pg.addr, "writer", Some("local_writer"));
        assert_eq!(run(&mut w, "SET default_transaction_read_only = on").command_tag, "SET");
        // Each spelling must end the block on the wire too ('I'), so the following
        // autocommit statements fall under default_transaction_read_only.
        for end in [
            "ROLLBACK AND NO CHAIN",
            "ROLLBACK WORK AND NO CHAIN",
            "ABORT AND NO CHAIN",
            "COMMIT AND NO CHAIN",
            "COMMIT TRANSACTION AND NO CHAIN",
            "END AND NO CHAIN",
        ] {
            assert_eq!(run(&mut w, "BEGIN").ready_status, b'T', "{end}");
            let r = run(&mut w, end);
            assert_eq!(r.error_code, None, "{end} {:?}", r.error_msg);
            assert_eq!(r.ready_status, b'I', "{end} must leave the transaction block");
            for sql in ["INSERT INTO a VALUES (1)", "RENAME TABLE a TO b"] {
                let r = run(&mut w, sql);
                assert_eq!(r.error_code.as_deref(), Some("25006"), "{end}; {sql} {:?}", r.error_msg);
                assert_eq!(r.ready_status, b'I', "{end}; {sql}");
            }
        }
        // AND CHAIN keeps a read-only transaction open with the same access mode.
        assert_eq!(run(&mut w, "BEGIN").ready_status, b'T');
        assert_eq!(run(&mut w, "ROLLBACK AND CHAIN").ready_status, b'T');
        let r = run(&mut w, "RENAME TABLE a TO b");
        assert_eq!(r.error_code.as_deref(), Some("25006"), "{:?}", r.error_msg);
        assert_eq!(r.ready_status, b'E');
        assert_eq!(run(&mut w, "ROLLBACK").ready_status, b'I');
        assert_eq!(run(&mut w, "RESET default_transaction_read_only").command_tag, "RESET");
        assert_eq!(run(&mut w, "SELECT count(*) FROM a").rows, vec![vec![Some(vec![b'0'])]]);
        assert_eq!(run(&mut w, "SELECT * FROM b").error_code.as_deref(), Some("42P01"));
    }
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tra129_engine_begin_under_default_read_only_opens_read_only_transaction() {
    let dir = temp_dir("tra129_explain_begin");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.set_api_key(vec!["local_admin".into()]).unwrap();
    db.create_role(RoleDef {
        role_name: "writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("local_writer".into()),
        created_ns: now_unix_nanos(),
    }).unwrap();
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), cfg).unwrap();
    for extended in [false, true] {
        let run = |s: &mut TcpStream, sql: &str| {
            if extended {
                pg_ext_query(s, sql, &[], &[], &[], &[])
            } else {
                pg_simple(s, sql)
            }
        };
        let (mut w, _) = pg_connect(&pg.addr, "writer", Some("local_writer"));
        assert_eq!(run(&mut w, "SET default_transaction_read_only = on").command_tag, "SET");
        // PGwire does not treat this as BEGIN; the engine opens the transaction. It must still
        // be read-only under the session default, so the next message cannot write.
        let r = run(&mut w, "EXPLAIN ANALYZE BEGIN");
        assert_eq!(r.error_code, None, "EXPLAIN ANALYZE BEGIN {:?}", r.error_msg);
        assert_eq!(r.ready_status, b'T');
        let r = run(&mut w, "CREATE TABLE t2 (id INTEGER)");
        assert_eq!(r.error_code.as_deref(), Some("25006"), "{:?}", r.error_msg);
        assert_eq!(r.ready_status, b'E');
        assert_eq!(run(&mut w, "COMMIT").ready_status, b'I');
        assert_eq!(run(&mut w, "SELECT * FROM t2").error_code.as_deref(), Some("42P01"));
    }
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_pgwire_savepoint_depth_and_staged_bytes_bounded() {
    let dir = temp_dir("pgwire_savepoint_bounds");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE sp_items (id INT PRIMARY KEY, payload TEXT)")
        .unwrap();
    db.create_role(RoleDef {
        role_name: "sp_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["sp_items".into()]),
        api_key: Some("sp_writer_pw".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), cfg).unwrap();

    let (mut w, _) = pg_connect(&pg.addr, "sp_writer", Some("sp_writer_pw"));

    // Positive control: normal SAVEPOINT, ROLLBACK TO SAVEPOINT, RELEASE SAVEPOINT, COMMIT works.
    assert_eq!(pg_simple(&mut w, "BEGIN").command_tag, "BEGIN");
    assert_eq!(
        pg_simple(&mut w, "INSERT INTO sp_items (id, payload) VALUES (1, 'keep_a')")
            .error_code,
        None
    );
    assert_eq!(pg_simple(&mut w, "SAVEPOINT sp1").command_tag, "SAVEPOINT");
    assert_eq!(
        pg_simple(&mut w, "INSERT INTO sp_items (id, payload) VALUES (2, 'discard_b')")
            .error_code,
        None
    );
    assert_eq!(
        pg_simple(&mut w, "ROLLBACK TO SAVEPOINT sp1").command_tag,
        "ROLLBACK"
    );
    assert_eq!(
        pg_simple(&mut w, "RELEASE SAVEPOINT sp1").command_tag,
        "RELEASE"
    );
    assert_eq!(pg_simple(&mut w, "COMMIT").command_tag, "COMMIT");
    let committed = pg_simple(&mut w, "SELECT id FROM sp_items ORDER BY id");
    assert_eq!(committed.rows.len(), 1, "positive control must commit 1 row");

    // 1. Savepoint depth must be bounded: 100 nested savepoints in one transaction must hit limit.
    assert_eq!(pg_simple(&mut w, "BEGIN").command_tag, "BEGIN");
    assert_eq!(
        pg_simple(&mut w, "INSERT INTO sp_items (id, payload) VALUES (10, 'staged')")
            .error_code,
        None
    );
    let mut rejected_at: Option<usize> = None;
    for i in 1..=100usize {
        let r = pg_simple(&mut w, &format!("SAVEPOINT sp_depth_{i}"));
        if r.error_code.is_some() {
            rejected_at = Some(i);
            break;
        }
    }
    assert!(
        rejected_at.is_some(),
        "creating 100 un-released savepoints must be rejected by the savepoint depth limit"
    );
    assert_eq!(pg_simple(&mut w, "ROLLBACK").command_tag, "ROLLBACK");

    // 2. Staged transaction bytes must be bounded (64 MiB cap): staging 72 MiB in one tx must error.
    let big_str = "x".repeat(1024 * 1024);
    db.begin_tx_in("tx_cap_sess").unwrap();
    let mut cap_hit = false;
    for i in 0..72i64 {
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(1000 + i));
        row.insert("payload".into(), JsonValue::String(big_str.clone()));
        if db
            .insert_into_table_in("tx_cap_sess", "sp_items", vec![row])
            .is_err()
        {
            cap_hit = true;
            break;
        }
    }
    let _ = db.rollback_tx_in("tx_cap_sess");
    assert!(
        cap_hit,
        "staging 72 MiB of relational rows in a single transaction must hit the staged-byte limit"
    );

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}
