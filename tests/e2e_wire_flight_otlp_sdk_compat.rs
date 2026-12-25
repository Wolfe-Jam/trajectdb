//! End-to-end compatibility regression tests covering PGwire, ClickHouse HTTP,
//! OTLP/timestamp bounds, arbitrary trace/span ID preservation, and Arrow/Parquet typing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use arrow_array::cast::AsArray;
use arrow_array::{Array, RecordBatch, RecordBatchReader};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{write_message, EncodedData, IpcWriteOptions};
use arrow_schema::{DataType, SchemaRef, TimeUnit};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::{
    decode_clickhouse_compressed_frame, read_ch_string, read_varint, spawn_clickhouse_tcp_server,
    write_ch_string, write_varint, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_HEADER_PARTITIONS, FLIGHT_SQL_CMD_STATEMENT_QUERY,
};
use trajectdb::server::http::{spawn_server_with_config, HttpRequest, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_wire_sdk_compat_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// PGwire wire-protocol helpers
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

fn pg_connect(addr: &str) -> TcpStream {
    pg_connect_as(addr, "trajectdb", None)
}

fn pg_connect_as(addr: &str, user: &str, password: Option<&str>) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();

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

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => {
                if body.len() >= 4 {
                    let auth_type = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    if auth_type == 3 {
                        let pw = password.unwrap_or("");
                        let mut p = pw.as_bytes().to_vec();
                        p.push(0);
                        pg_write_msg(&mut s, b'p', &p);
                        s.flush().unwrap();
                    }
                }
            }
            b'S' | b'K' => {}
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

#[derive(Debug)]
struct PgResp {
    cols: Vec<(String, u32, i16)>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
    command_tag: String,
    error_code: Option<String>,
    error_msg: Option<String>,
}

fn pg_parse_row_desc(body: &[u8]) -> Vec<(String, u32, i16)> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let z = body[pos..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        let typ_oid = u32::from_be_bytes(body[pos + 6..pos + 10].try_into().unwrap());
        let fmt = i16::from_be_bytes(body[pos + 16..pos + 18].try_into().unwrap());
        pos += 18;
        out.push((name, typ_oid, fmt));
    }
    out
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

fn pg_extract_err_field(body: &[u8], target: u8) -> String {
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..].iter().position(|&b| b == 0).unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == target {
            return val;
        }
    }
    String::new()
}

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgResp {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();
    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                resp.error_code = Some(pg_extract_err_field(&body, b'C'));
                resp.error_msg = Some(pg_extract_err_field(&body, b'M'));
            }
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_describe_stmt(stream: &mut TcpStream, name: &str, sql: &str) -> (Vec<u32>, Vec<(String, u32, i16)>) {
    let mut parse = Vec::new();
    parse.extend_from_slice(name.as_bytes());
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);
    let mut desc = vec![b'S'];
    desc.extend_from_slice(name.as_bytes());
    desc.push(0);
    pg_write_msg(stream, b'D', &desc);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    let mut params = Vec::new();
    let mut cols = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b't' => {
                let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                params = body[2..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(n)
                    .map(|c| u32::from_be_bytes(*c))
                    .collect();
            }
            b'T' => cols = pg_parse_row_desc(&body),
            b'E' => panic!("Describe error: {}", String::from_utf8_lossy(&body)),
            b'Z' => return (params, cols),
            _ => {}
        }
    }
}

fn pg_exec_one_param(
    stream: &mut TcpStream,
    stmt: &str,
    param_fmt: i16,
    param: Option<&[u8]>,
) -> PgResp {
    let mut bind = vec![0]; // unnamed portal
    bind.extend_from_slice(stmt.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&1u16.to_be_bytes());
    bind.extend_from_slice(&param_fmt.to_be_bytes());
    bind.extend_from_slice(&1u16.to_be_bytes());
    match param {
        Some(bytes) => {
            bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
            bind.extend_from_slice(bytes);
        }
        None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
    }
    bind.extend_from_slice(&0u16.to_be_bytes()); // text result format
    pg_write_msg(stream, b'B', &bind);
    pg_write_msg(stream, b'E', &[0; 5]);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                resp.error_code = Some(pg_extract_err_field(&body, b'C'));
                resp.error_msg = Some(pg_extract_err_field(&body, b'M'));
            }
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_cell_str(cell: &Option<Vec<u8>>) -> Option<String> {
    cell.as_ref().map(|b| String::from_utf8_lossy(b).to_string())
}

// ============================================================================
// HTTP helpers
// ============================================================================

fn send_http(addr: &str, method: &str, target: &str, body: &[u8]) -> (u16, BTreeMap<String, String>, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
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
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let mut raw_body = raw[split + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < raw_body.len() {
            let Some(rel_crlf) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let len_str = std::str::from_utf8(&raw_body[pos..pos + rel_crlf])
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .trim();
            let chunk_len = usize::from_str_radix(len_str, 16).unwrap();
            pos += rel_crlf + 2;
            if chunk_len == 0 {
                break;
            }
            decoded.extend_from_slice(&raw_body[pos..pos + chunk_len]);
            pos += chunk_len + 2;
        }
        raw_body = decoded;
    }
    (status, headers, raw_body)
}

fn call_inproc(db: &TrajectDb, method: &str, full_path: &str, body: &str) -> (u16, String) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let (path, query) = match full_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_path.to_string(), String::new()),
    };
    let resp = handle_request(
        db,
        &HttpRequest {
            method: method.into(),
            path,
            query,
            headers,
            body: body.as_bytes().to_vec(),
        },
    );
    (resp.status, String::from_utf8_lossy(&resp.body).to_string())
}

// ============================================================================
// 1. PGwire COPY ... FROM STDIN (Simple + Extended + CopyFail)
// ============================================================================

#[test]
fn pgwire_copy_from_stdin_simple_extended_and_fail() {
    let dir = TempDir::new("pg_copy_stdin");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE copy_items (id Int64, label String, score Float64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    // Simple Query COPY FROM STDIN (TSV with \N and escape sequences)
    let mut q = b"COPY copy_items (id, label, score) FROM STDIN".to_vec();
    q.push(0);
    pg_write_msg(&mut s, b'Q', &q);
    s.flush().unwrap();
    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'G', "expected CopyInResponse 'G', got {:?}", tag as char);
    assert_eq!(body[0], 0, "expected text format 0");
    assert_eq!(u16::from_be_bytes(body[1..3].try_into().unwrap()), 3);

    pg_write_msg(&mut s, b'd', b"1\thello\\tworld\t1.5\n2\t\\N\t2.25\n");
    pg_write_msg(&mut s, b'd', b"3\tthird\t3.0\n");
    pg_write_msg(&mut s, b'c', &[]);
    s.flush().unwrap();

    let mut cmd_tag = String::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'C' => cmd_tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).to_string(),
            b'E' => panic!("COPY failed unexpectedly: {}", String::from_utf8_lossy(&b)),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(cmd_tag, "COPY 3");

    // Extended Query COPY FROM STDIN WITH (FORMAT csv, HEADER true) using Flush('H') + CopyData + CopyDone + Sync('S')
    let mut parse = b"copy_csv\0COPY copy_items (id, label, score) FROM STDIN WITH (FORMAT csv, HEADER true)\0".to_vec();
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'P', &parse);
    let mut bind = vec![0];
    bind.extend_from_slice(b"copy_csv\0");
    bind.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    pg_write_msg(&mut s, b'B', &bind);
    pg_write_msg(&mut s, b'E', &[0; 5]);
    pg_write_msg(&mut s, b'H', &[]);
    s.flush().unwrap();

    loop {
        let (t, _b) = pg_read_msg(&mut s);
        if t == b'G' {
            break;
        }
        assert!(matches!(t, b'1' | b'2'), "unexpected pre-CopyIn msg {:?}", t as char);
    }
    pg_write_msg(&mut s, b'd', b"id,label,score\n4,\"quoted,label\",4.5\n");
    pg_write_msg(&mut s, b'c', &[]);
    pg_write_msg(&mut s, b'S', &[]);
    s.flush().unwrap();

    let mut csv_tag = String::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'C' => csv_tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).to_string(),
            b'E' => panic!("Extended COPY failed: {}", String::from_utf8_lossy(&b)),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(csv_tag, "COPY 1");

    // CopyFail aborts cleanly without inserting rows
    let mut q2 = b"COPY copy_items (id, label, score) FROM STDIN".to_vec();
    q2.push(0);
    pg_write_msg(&mut s, b'Q', &q2);
    s.flush().unwrap();
    assert_eq!(pg_read_msg(&mut s).0, b'G');
    pg_write_msg(&mut s, b'd', b"99\taborted\t9.9\n");
    pg_write_msg(&mut s, b'f', b"client cancelled\0");
    s.flush().unwrap();
    let mut saw_err = false;
    loop {
        let (t, _b) = pg_read_msg(&mut s);
        if t == b'E' {
            saw_err = true;
        }
        if t == b'Z' {
            break;
        }
    }
    assert!(saw_err, "CopyFail must yield ErrorResponse");

    // Verify exact committed rows
    let qr = db.query("SELECT id, label, score FROM copy_items ORDER BY id").unwrap();
    assert_eq!(qr.rows.len(), 4);
    assert_eq!(qr.rows[0][0], JsonValue::Int(1));
    assert_eq!(qr.rows[0][1], JsonValue::String("hello\tworld".into()));
    assert_eq!(qr.rows[1][0], JsonValue::Int(2));
    assert_eq!(qr.rows[3][0], JsonValue::Int(4));
    assert_eq!(qr.rows[3][1], JsonValue::String("quoted,label".into()));

    // Server-side file COPY FROM path remains restricted by explicit allowlist
    let blocked = pg_simple(&mut s, "COPY copy_items FROM '/etc/passwd'");
    assert!(blocked.error_code.is_some(), "server-side arbitrary file COPY must still be rejected");
    let blocked_msg = blocked.error_msg.as_deref().unwrap_or("").to_ascii_lowercase();
    assert!(
        blocked_msg.contains("allow") || blocked_msg.contains("permit") || blocked_msg.contains("forbidden") || blocked_msg.contains("outside") || blocked_msg.contains("disabled"),
        "expected allowlist/path restriction error for COPY FROM '/etc/passwd', got: {blocked_msg:?}"
    );

    // Legacy relational table (`CREATE TABLE copy_repro (id INT PRIMARY KEY, label TEXT)`) COPY FROM STDIN
    let cr = pg_simple(&mut s, "CREATE TABLE copy_repro (id INT PRIMARY KEY, label TEXT)");
    assert!(cr.error_code.is_none(), "CREATE TABLE copy_repro failed: {:?}", cr.error_msg);
    let ins = pg_simple(&mut s, "INSERT INTO copy_repro VALUES (99, 'positive-control')");
    assert!(ins.error_code.is_none(), "INSERT copy_repro failed: {:?}", ins.error_msg);
    let mut q_leg = b"COPY copy_repro FROM STDIN;".to_vec();
    q_leg.push(0);
    pg_write_msg(&mut s, b'Q', &q_leg);
    s.flush().unwrap();
    assert_eq!(pg_read_msg(&mut s).0, b'G', "legacy table must enter CopyIn");
    pg_write_msg(&mut s, b'd', b"1\tone\n2\ttwo\n");
    pg_write_msg(&mut s, b'c', &[]);
    s.flush().unwrap();
    let mut leg_tag = String::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'C' => leg_tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).to_string(),
            b'E' => panic!("legacy COPY failed: {}", String::from_utf8_lossy(&b)),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(leg_tag, "COPY 2");
    let after_leg = pg_simple(&mut s, "SELECT count(*), min(id), max(id) FROM copy_repro");
    assert!(after_leg.error_code.is_none());
    assert_eq!(pg_cell_str(&after_leg.rows[0][0]).as_deref(), Some("3"));
    assert_eq!(pg_cell_str(&after_leg.rows[0][1]).as_deref(), Some("1"));
    assert_eq!(pg_cell_str(&after_leg.rows[0][2]).as_deref(), Some("99"));

    // Session `default_transaction_read_only = on` in autocommit must refuse COPY FROM STDIN with 25006
    let set_ro = pg_simple(&mut s, "SET default_transaction_read_only = on");
    assert!(set_ro.error_code.is_none(), "SET default_transaction_read_only failed: {:?}", set_ro.error_msg);
    let ro_copy = pg_simple(&mut s, "COPY copy_repro FROM STDIN");
    assert_eq!(ro_copy.error_code.as_deref(), Some("25006"), "read-only session must refuse COPY FROM STDIN: {:?}", ro_copy.error_msg);
    let _ = pg_simple(&mut s, "SET default_transaction_read_only = off");

    drop(srv);

    // RBAC security checks on COPY FROM STDIN: write_exceptions (REVOKE WRITE), legacy RLS, custom-table ownership
    let dir_sec = TempDir::new("pg_copy_sec");
    let db_sec = TrajectDb::open(DbConfig::new(&dir_sec.0)).unwrap();
    db_sec.set_api_key(vec!["adm_copy_sec_key".into()]).unwrap();
    db_sec.query("CREATE TABLE leg_rls (id INT PRIMARY KEY, tenant_id TEXT)").unwrap();
    let make_writer = |name: &str, pw: &str| RoleDef {
        role_name: name.into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(pw.into()),
        created_ns: now_unix_nanos(),
    };
    db_sec.create_role(make_writer("writer_a", "pw_a")).unwrap();
    db_sec
        .create_policy(RlsPolicy {
            policy_name: "p_tenant_a".into(),
            table_name: "leg_rls".into(),
            role_name: "writer_a".into(),
            filter_column: "tenant_id".into(),
            filter_value: "a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    db_sec.create_role(make_writer("writer_revoked", "pw_r")).unwrap();
    db_sec.query("REVOKE WRITE ON leg_rls FROM writer_revoked").unwrap();
    db_sec.create_role(make_writer("owner_a", "pw_oa")).unwrap();
    db_sec.create_role(make_writer("owner_b", "pw_ob")).unwrap();
    db_sec
        .query_as_role(
            "CREATE TABLE owned_ct (id Int64, v String) ENGINE = MergeTree() ORDER BY id",
            Some("owner_a"),
        )
        .unwrap();

    let mut cfg_sec = PgWireConfig::new("127.0.0.1:0");
    cfg_sec.auth_mode = PgAuthMode::Cleartext;
    let srv_sec = spawn_pgwire_server_with_config(db_sec.clone(), cfg_sec).unwrap();
    // 1. REVOKE WRITE (write_exceptions) must be refused with 42501 BEFORE CopyIn
    let mut s_rev = pg_connect_as(&srv_sec.addr, "writer_revoked", Some("pw_r"));
    let rev_resp = pg_simple(&mut s_rev, "COPY leg_rls FROM STDIN");
    assert_eq!(rev_resp.error_code.as_deref(), Some("42501"), "revoked write must fail 42501: {:?}", rev_resp.error_msg);

    // 2. Legacy table RLS must reject rows violating tenant_id = 'a'
    let mut s_rls = pg_connect_as(&srv_sec.addr, "writer_a", Some("pw_a"));
    let mut q_rls = b"COPY leg_rls FROM STDIN".to_vec();
    q_rls.push(0);
    pg_write_msg(&mut s_rls, b'Q', &q_rls);
    s_rls.flush().unwrap();
    assert_eq!(pg_read_msg(&mut s_rls).0, b'G');
    pg_write_msg(&mut s_rls, b'd', b"1\tb\n");
    pg_write_msg(&mut s_rls, b'c', &[]);
    s_rls.flush().unwrap();
    let mut rls_err_code = None;
    loop {
        let (t, b) = pg_read_msg(&mut s_rls);
        if t == b'E' {
            rls_err_code = Some(pg_extract_err_field(&b, b'C'));
        }
        if t == b'Z' {
            break;
        }
    }
    assert_eq!(rls_err_code.as_deref(), Some("42501"), "RLS violation on legacy COPY must fail 42501");
    assert_eq!(db_sec.query("SELECT count(*) FROM leg_rls").unwrap().rows[0][0], JsonValue::Int(0));

    // 3. Custom table owner check must refuse another non-admin role with 42501
    let mut s_ob = pg_connect_as(&srv_sec.addr, "owner_b", Some("pw_ob"));
    let own_resp = pg_simple(&mut s_ob, "COPY owned_ct FROM STDIN");
    assert_eq!(own_resp.error_code.as_deref(), Some("42501"), "non-owner COPY on owned custom table must fail 42501: {:?}", own_resp.error_msg);

    drop(srv_sec);
}

// ============================================================================
// 2. PGwire Catalog: SQLAlchemy hstore, Qualified JOIN OIDs, pgjdbc getColumns
// ============================================================================

#[test]
fn pgwire_catalog_reflection_hstore_qualified_oids_and_pgjdbc_get_columns() {
    let dir = TempDir::new("pg_catalog_reflect");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE orders (id Int64, amount Float64, note String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    // Single-table psycopg TypeInfo hstore lookup using to_regtype(...) and ::regtype
    // (on base this fell through eval_catalog_where_tri and returned 35 duplicate rows).
    let to_regtype_hstore = pg_simple(
        &mut s,
        "SELECT t.typname, t.oid FROM pg_type t WHERE t.oid = to_regtype('hstore') ORDER BY t.oid",
    );
    assert!(
        to_regtype_hstore.error_code.is_none(),
        "to_regtype('hstore') error: {:?}",
        to_regtype_hstore.error_msg
    );
    assert!(
        to_regtype_hstore.rows.is_empty(),
        "to_regtype('hstore') must return 0 rows, got {}",
        to_regtype_hstore.rows.len()
    );

    let cast_regtype_hstore = pg_simple(
        &mut s,
        "SELECT t.typname, t.oid FROM pg_catalog.pg_type t WHERE t.oid = 'hstore'::regtype ORDER BY t.oid",
    );
    assert!(cast_regtype_hstore.error_code.is_none(), "cast regtype error: {:?}", cast_regtype_hstore.error_msg);
    assert!(cast_regtype_hstore.rows.is_empty());

    let to_regtype_int8 = pg_simple(
        &mut s,
        "SELECT t.typname, t.oid FROM pg_type t WHERE t.oid = to_regtype('int8') ORDER BY t.oid",
    );
    assert!(to_regtype_int8.error_code.is_none(), "to_regtype('int8') error: {:?}", to_regtype_int8.error_msg);
    assert_eq!(to_regtype_int8.rows.len(), 1);
    assert_eq!(pg_cell_str(&to_regtype_int8.rows[0][0]).as_deref(), Some("int8"));
    assert_eq!(pg_cell_str(&to_regtype_int8.rows[0][1]).as_deref(), Some("20"));

    // User tables and CTEs with bare `pg_*` names must NEVER be shadowed by virtual catalogs!
    db.query("CREATE TABLE pg_user (id Int64, uname String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO pg_user VALUES (1, 'alice')").unwrap();
    let user_tbl_sql = db.query("SELECT id, uname FROM pg_user").unwrap();
    assert_eq!(user_tbl_sql.rows, vec![vec![JsonValue::Int(1), JsonValue::String("alice".into())]]);
    let user_tbl_pg = pg_simple(&mut s, "SELECT id, uname FROM pg_user");
    assert!(user_tbl_pg.error_code.is_none(), "bare user table pg_user error: {:?}", user_tbl_pg.error_msg);
    assert_eq!(user_tbl_pg.rows.len(), 1);
    assert_eq!(pg_cell_str(&user_tbl_pg.rows[0][1]).as_deref(), Some("alice"));
    let cte_pg = db.query("WITH pg_type AS (SELECT 42 AS custom_col) SELECT custom_col FROM pg_type").unwrap();
    assert_eq!(cte_pg.rows, vec![vec![JsonValue::Int(42)]]);

    // Qualified catalog JOIN OIDs on both legacy `oid_focus` table and built-in `spans` table
    db.query("CREATE TABLE oid_focus (id INT PRIMARY KEY, label TEXT)").unwrap();
    db.query("INSERT INTO oid_focus VALUES (1, 'ok')").unwrap();
    for (rel_name, expected_cols) in [
        ("oid_focus", vec![("id", "int8"), ("label", "text")]),
        ("spans", vec![("trace_id", "text"), ("span_id", "text")]),
    ] {
        let rel_oid_resp = pg_simple(
            &mut s,
            &format!("SELECT oid FROM pg_catalog.pg_class WHERE relname = '{rel_name}'"),
        );
        assert!(rel_oid_resp.error_code.is_none(), "pg_class oid error for {rel_name}: {:?}", rel_oid_resp.error_msg);
        assert_eq!(rel_oid_resp.rows.len(), 1);
        let expected_oid = pg_cell_str(&rel_oid_resp.rows[0][0]).expect("non-null pg_class.oid");
        assert_ne!(expected_oid, "0");

        let join_resp = pg_simple(
            &mut s,
            &format!(
                "SELECT c.oid, n.nspname, c.relname, a.attrelid, a.attname, a.attnum, \
                        t.oid AS type_oid, t.typname \
                 FROM pg_catalog.pg_class c \
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid \
                 JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
                 WHERE c.relname = '{rel_name}' AND a.attnum > 0 \
                 ORDER BY a.attnum"
            ),
        );
        assert!(join_resp.error_code.is_none(), "qualified JOIN error for {rel_name}: {:?}", join_resp.error_msg);
        assert!(join_resp.rows.len() >= expected_cols.len(), "expected columns for {rel_name}");
        for row in &join_resp.rows {
            assert_eq!(pg_cell_str(&row[0]).as_deref(), Some(expected_oid.as_str()), "c.oid must match unqualified oid for {rel_name}");
            assert_eq!(pg_cell_str(&row[3]).as_deref(), Some(expected_oid.as_str()), "a.attrelid must match oid for {rel_name}");
            let type_oid = pg_cell_str(&row[6]).expect("non-null t.oid");
            assert!(!type_oid.is_empty() && type_oid != "0");
            assert!(pg_cell_str(&row[7]).is_some_and(|tn| !tn.is_empty()), "t.typname must be populated");
        }
        for (col_name, exp_typ) in expected_cols {
            let found = join_resp.rows.iter().find(|r| pg_cell_str(&r[4]).as_deref() == Some(col_name));
            let row = found.unwrap_or_else(|| panic!("missing column {col_name} in {rel_name} catalog join"));
            assert_eq!(pg_cell_str(&row[7]).as_deref(), Some(exp_typ), "typname mismatch for {rel_name}.{col_name}");
        }
    }

    // Exact nested pgjdbc DatabaseMetaData.getColumns query + getTables ::regclass control
    db.query("CREATE TABLE bi_orders (id Int64, code String, amount Float64, active Bool) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let pgjdbc_nested = pg_simple(
        &mut s,
        "SELECT * FROM (\
            SELECT n.nspname, c.relname, a.attname, a.atttypid, \
                   a.attnotnull OR (t.typtype = 'd' AND t.typnotnull) AS attnotnull, \
                   a.atttypmod, a.attlen, t.typtypmod, \
                   row_number() OVER (PARTITION BY a.attrelid ORDER BY a.attnum) AS attnum, \
                   nullif(a.attidentity, '') AS attidentity, \
                   nullif(a.attgenerated, '') AS attgenerated, \
                   pg_catalog.pg_get_expr(def.adbin, def.adrelid) AS adsrc, \
                   dsc.description, t.typbasetype, t.typtype \
            FROM pg_catalog.pg_namespace n \
            JOIN pg_catalog.pg_class c ON (c.relnamespace = n.oid) \
            JOIN pg_catalog.pg_attribute a ON (a.attrelid = c.oid) \
            JOIN pg_catalog.pg_type t ON (a.atttypid = t.oid) \
            LEFT JOIN pg_catalog.pg_attrdef def ON (a.attrelid = def.adrelid AND a.attnum = def.adnum) \
            LEFT JOIN pg_catalog.pg_description dsc ON (c.oid = dsc.objoid AND a.attnum = dsc.objsubid AND dsc.classoid = 'pg_catalog.pg_class'::regclass) \
            WHERE n.nspname LIKE 'public' AND c.relname LIKE 'bi_orders'\
         ) c WHERE true AND attname LIKE '%' ORDER BY nspname, c.relname, attnum",
    );
    assert!(
        pgjdbc_nested.error_code.is_none(),
        "nested pgjdbc getColumns failed: {:?}",
        pgjdbc_nested.error_msg
    );
    assert!(
        pgjdbc_nested.cols.iter().any(|(n, _, _)| n.eq_ignore_ascii_case("adsrc")),
        "pgjdbc getColumns must include adsrc column, got cols: {:?}",
        pgjdbc_nested.cols
    );
    assert_eq!(pgjdbc_nested.rows.len(), 4);
    let att_idx = pgjdbc_nested
        .cols
        .iter()
        .position(|(n, _, _)| n.eq_ignore_ascii_case("attname"))
        .unwrap();
    let attnames: Vec<_> = pgjdbc_nested
        .rows
        .iter()
        .map(|r| pg_cell_str(&r[att_idx]).unwrap())
        .collect();
    assert_eq!(attnames, vec!["id", "code", "amount", "active"]);

    // JDBC getTables control with ::regclass cast
    let pgjdbc_tables = pg_simple(
        &mut s,
        "SELECT c.relname, n.nspname, d.description \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_catalog.pg_description d ON (c.oid = d.objoid AND d.objsubid = 0 AND d.classoid = 'pg_catalog.pg_class'::regclass) \
         WHERE n.nspname = 'public' AND c.relname = 'bi_orders'",
    );
    assert!(pgjdbc_tables.error_code.is_none(), "pgjdbc getTables error: {:?}", pgjdbc_tables.error_msg);
    assert_eq!(pgjdbc_tables.rows.len(), 1);
    assert_eq!(pg_cell_str(&pgjdbc_tables.rows[0][0]).as_deref(), Some("bi_orders"));

    drop(srv);
}

// ============================================================================
// 3. PGwire DateTime64(9) text output precision (<= 6 fractional digits)
// ============================================================================

#[test]
fn pgwire_datetime64_ns_text_wire_truncates_to_microseconds() {
    let dir = TempDir::new("pg_dt64_us");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE ts_events (id Int64, ts DateTime64(9)) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ts_events VALUES \
         (1, '1969-12-31 23:59:59.123456789'), \
         (2, '1970-01-01 00:00:00.123456000'), \
         (3, '2026-01-02 03:04:05.123456789')",
    )
    .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    let resp = pg_simple(&mut s, "SELECT id, ts, toUnixTimestamp64Nano(ts) FROM ts_events ORDER BY id");
    assert!(resp.error_code.is_none(), "dt64 query error: {:?}", resp.error_msg);
    assert_eq!(resp.rows.len(), 3);
    for (i, expected_prefix) in [
        "1969-12-31 23:59:59.123456",
        "1970-01-01 00:00:00.123456",
        "2026-01-02 03:04:05.123456",
    ]
    .iter()
    .enumerate()
    {
        let wire_ts = pg_cell_str(&resp.rows[i][1]).expect("non-null ts");
        if let Some((_, frac)) = wire_ts.split_once('.') {
            let frac_digits = frac.chars().take_while(|c| c.is_ascii_digit()).count();
            assert!(
                frac_digits <= 6,
                "PGwire text timestamp '{}' has {} fractional digits (> 6)",
                wire_ts,
                frac_digits
            );
        }
        assert!(
            wire_ts.starts_with(expected_prefix),
            "expected '{}' to start with '{}'",
            wire_ts,
            expected_prefix
        );
    }
    // Nanosecond projection remains exact
    assert_eq!(pg_cell_str(&resp.rows[1][2]).as_deref(), Some("123456000"));

    // Integer-stored DateTime64(9) cells must use nanosecond scale (not seconds/dates) and
    // format as microsecond-truncated PostgreSQL timestamptz wire text in text mode
    db.query("INSERT INTO ts_events VALUES (4, -876543211)").unwrap();
    let int_ts = pg_simple(&mut s, "SELECT ts FROM ts_events WHERE id = 4");
    assert!(int_ts.error_code.is_none(), "int dt64 query error: {:?}", int_ts.error_msg);
    assert_eq!(
        pg_cell_str(&int_ts.rows[0][0]).as_deref(),
        Some("1969-12-31 23:59:59.123456+00"),
        "integer DateTime64(9) cell must format using nanosecond scale truncated to microseconds"
    );

    drop(srv);
}

// ============================================================================
// 4. PGwire array params, = ANY($1), typed Describe, and 42804 mismatch
// ============================================================================

#[test]
fn pgwire_array_params_quantified_any_and_typed_describe() {
    let dir = TempDir::new("pg_array_params");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE nums (id Int32, val Int64, label String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO nums VALUES (1, 10, 'one'), (2, 20, 'two'), (3, 30, 'three')")
        .unwrap();
    let srv = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&srv.addr);

    // ParameterDescription OID inference for arrays, ANY, arithmetic, BETWEEN, LIMIT
    let (p1, _) = pg_describe_stmt(&mut s, "st_cast_arr", "SELECT $1::int4[]");
    assert_eq!(p1, vec![1007], "$1::int4[] must describe as OID 1007 (int4[])");

    let (p2, _) = pg_describe_stmt(&mut s, "st_pgcat_arr", "SELECT $1::pg_catalog.text[]");
    assert_eq!(p2, vec![1009], "$1::pg_catalog.text[] must describe as OID 1009 (text[])");

    let (p3, _) = pg_describe_stmt(&mut s, "st_any", "SELECT id FROM nums WHERE id = ANY($1) ORDER BY id");
    assert_eq!(p3, vec![1007], "id = ANY($1) must describe as OID 1007 (int4[])");

    let (p4, _) = pg_describe_stmt(&mut s, "st_arith", "SELECT id + $1 FROM nums");
    assert_eq!(p4, vec![23], "id + $1 must describe as OID 23 (int4)");

    let (p5, _) = pg_describe_stmt(&mut s, "st_between", "SELECT id FROM nums WHERE id BETWEEN -10 AND $1");
    assert_eq!(p5, vec![23], "id BETWEEN -10 AND $1 must describe as OID 23 (int4)");

    let (p6, _) = pg_describe_stmt(&mut s, "st_limit", "SELECT id FROM nums LIMIT $1 + 1");
    assert_eq!(p6, vec![20], "LIMIT $1 + 1 must describe as OID 20 (int8)");

    // Execute = ANY($1) with text PG array "{1,3}"
    let text_any = pg_exec_one_param(&mut s, "st_any", 0, Some(b"{1,3}"));
    assert!(text_any.error_code.is_none(), "text ANY error: {:?}", text_any.error_msg);
    let ids: Vec<_> = text_any.rows.iter().map(|r| pg_cell_str(&r[0]).unwrap()).collect();
    assert_eq!(ids, vec!["1", "3"]);

    // Execute = ANY($1) with binary PG int4[] ([1, 3])
    let mut bin_int4_arr = Vec::new();
    bin_int4_arr.extend_from_slice(&1i32.to_be_bytes()); // ndim = 1
    bin_int4_arr.extend_from_slice(&0i32.to_be_bytes()); // has_null = 0
    bin_int4_arr.extend_from_slice(&23u32.to_be_bytes()); // elem OID = int4
    bin_int4_arr.extend_from_slice(&2i32.to_be_bytes()); // dim = 2
    bin_int4_arr.extend_from_slice(&1i32.to_be_bytes()); // lbound = 1
    bin_int4_arr.extend_from_slice(&4i32.to_be_bytes());
    bin_int4_arr.extend_from_slice(&1i32.to_be_bytes());
    bin_int4_arr.extend_from_slice(&4i32.to_be_bytes());
    bin_int4_arr.extend_from_slice(&3i32.to_be_bytes());
    let bin_any = pg_exec_one_param(&mut s, "st_any", 1, Some(&bin_int4_arr));
    assert!(bin_any.error_code.is_none(), "binary ANY error: {:?}", bin_any.error_msg);
    let bin_ids: Vec<_> = bin_any.rows.iter().map(|r| pg_cell_str(&r[0]).unwrap()).collect();
    assert_eq!(bin_ids, vec!["1", "3"]);

    // Binary array element OID mismatch (int8 element inside int4[] parameter) -> SQLSTATE 42804
    let mut wrong_elem_arr = Vec::new();
    wrong_elem_arr.extend_from_slice(&1i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&0i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&20u32.to_be_bytes()); // int8 != int4
    wrong_elem_arr.extend_from_slice(&1i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&1i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&8i32.to_be_bytes());
    wrong_elem_arr.extend_from_slice(&1i64.to_be_bytes());
    let bad_any = pg_exec_one_param(&mut s, "st_any", 1, Some(&wrong_elem_arr));
    assert_eq!(bad_any.error_code.as_deref(), Some("42804"));

    // Literal PG array cast
    let lit_cast = pg_simple(&mut s, "SELECT '{1,2}'::int8[]");
    assert!(lit_cast.error_code.is_none(), "literal array cast error: {:?}", lit_cast.error_msg);
    assert_eq!(lit_cast.rows.len(), 1);

    // Execute $1::int4[], $1::text[], and id + $1 (not just Describe!)
    let exec_int4_arr = pg_exec_one_param(&mut s, "st_cast_arr", 0, Some(b"{10,20}"));
    assert!(exec_int4_arr.error_code.is_none(), "exec $1::int4[] error: {:?}", exec_int4_arr.error_msg);
    assert_eq!(pg_cell_str(&exec_int4_arr.rows[0][0]).as_deref(), Some("{10,20}"));

    let exec_text_arr = pg_exec_one_param(&mut s, "st_pgcat_arr", 0, Some(b"{alpha,beta}"));
    assert!(exec_text_arr.error_code.is_none(), "exec $1::text[] error: {:?}", exec_text_arr.error_msg);
    assert_eq!(pg_cell_str(&exec_text_arr.rows[0][0]).as_deref(), Some("{\"alpha\",\"beta\"}"));

    let exec_arith = pg_exec_one_param(&mut s, "st_arith", 0, Some(b"10"));
    assert!(exec_arith.error_code.is_none(), "exec id + $1 error: {:?}", exec_arith.error_msg);
    let mut plus_vals: Vec<i64> = exec_arith
        .rows
        .iter()
        .map(|r| pg_cell_str(&r[0]).unwrap().parse::<i64>().unwrap())
        .collect();
    plus_vals.sort();
    assert_eq!(plus_vals, vec![11, 12, 13]);

    // Float64 column comparison with arithmetic (`WHERE score > $1 * 2`) preserves float8 OID (701)
    db.query("CREATE TABLE scores_f (id Int32, score Float64) ENGINE = MergeTree() ORDER BY id").unwrap();
    db.query("INSERT INTO scores_f VALUES (1, 1.5), (2, 3.5)").unwrap();
    let (p_flt, _) = pg_describe_stmt(&mut s, "st_flt_mul", "SELECT id FROM scores_f WHERE score > $1 * 2");
    assert_eq!(p_flt, vec![701], "WHERE score > $1 * 2 must preserve float8 OID 701");
    let exec_flt = pg_exec_one_param(&mut s, "st_flt_mul", 0, Some(b"1.0"));
    assert!(exec_flt.error_code.is_none(), "exec float8 mul error: {:?}", exec_flt.error_msg);
    assert_eq!(exec_flt.rows.len(), 1);
    assert_eq!(pg_cell_str(&exec_flt.rows[0][0]).as_deref(), Some("2"));

    // ClickHouse aggregate `<op> any(expr)` is NOT hijacked as quantified comparison
    db.query("CREATE TABLE re_pats_chk (hay String, pat String) ENGINE = MergeTree() ORDER BY hay").unwrap();
    db.query("INSERT INTO re_pats_chk VALUES ('foo', E'\\\\bfoo')").unwrap();
    let agg_err = db
        .query("SELECT any(hay) ~ any(pat) FROM re_pats_chk")
        .expect_err("ClickHouse any(hay) ~ any(pat) must evaluate as aggregate ~ and fail invalid escape");
    assert!(
        agg_err.to_string().contains("unsupported regex escape"),
        "unexpected aggregate any() error: {agg_err}"
    );

    // Level-1 replicated apply preserves legacy CAST('{1,2}' AS Array(Int64)) behavior
    let l1_arr = {
        let _scope = ApplyLevelScope::enter(1);
        db.query("SELECT CAST('{1,2}' AS Array(Int64))").unwrap()
    };
    assert_eq!(l1_arr.rows[0][0], JsonValue::Array(vec![JsonValue::String("{1,2}".into())]));

    drop(srv);
}

// ============================================================================
// 5. ClickHouse HTTP Grafana Handshake + system.settings readonly
// ============================================================================

#[test]
fn clickhouse_http_grafana_native_handshake_and_system_settings_readonly() {
    let dir = TempDir::new("ch_http_grafana");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let hello_sql = "SELECT displayName(), version(), revision(), serverTimezone(), toUInt8(getSetting('readonly'))";
    // Uncompressed Native with client_protocol_version=54460
    let (status, _hdrs, body) = send_http(
        &addr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460",
        hello_sql.as_bytes(),
    );
    assert_eq!(status, 200, "Native server-hello failed: {}", String::from_utf8_lossy(&body));
    verify_grafana_native_hello_block(&body);

    // Compressed (?compress=1) Native with client_protocol_version=54460
    let (status_c, _hdrs_c, body_c) = send_http(
        &addr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460&compress=1",
        hello_sql.as_bytes(),
    );
    assert_eq!(status_c, 200, "Compressed Native server-hello failed");
    let decompressed =
        decode_clickhouse_compressed_frame(&body_c, 1024 * 1024).expect("decode CH compressed frame");
    verify_grafana_native_hello_block(&decompressed);

    // clickhouse-connect: system.settings readonly column must be integer 0/1, not null
    let (s_ro, _, b_ro) = send_http(
        &addr,
        "POST",
        "/?default_format=JSON",
        b"SELECT name, value, readonly FROM system.settings WHERE name = 'readonly'",
    );
    assert_eq!(s_ro, 200, "system.settings query failed: {}", String::from_utf8_lossy(&b_ro));
    let parsed = json::parse(&String::from_utf8_lossy(&b_ro)).unwrap();
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].get("readonly").and_then(|v| v.as_i64()), Some(0));

    drop(srv);
}

fn verify_grafana_native_hello_block(bytes: &[u8]) {
    let mut cur = Cursor::new(bytes);
    // BlockInfo (rev >= 51903): field1=1, is_overflows=0, field2=2, bucket_num=-1, end=0
    assert_eq!(read_varint(&mut cur).unwrap(), 1);
    let mut b1 = [0u8; 1];
    cur.read_exact(&mut b1).unwrap();
    assert_eq!(b1[0], 0);
    assert_eq!(read_varint(&mut cur).unwrap(), 2);
    let mut b4 = [0u8; 4];
    cur.read_exact(&mut b4).unwrap();
    assert_eq!(i32::from_le_bytes(b4), -1);
    assert_eq!(read_varint(&mut cur).unwrap(), 0);

    let ncols = read_varint(&mut cur).unwrap();
    let nrows = read_varint(&mut cur).unwrap();
    assert_eq!(ncols, 5);
    assert_eq!(nrows, 1);

    let mut types = Vec::new();
    for i in 0..5 {
        let _name = read_ch_string(&mut cur, 1024 * 1024).unwrap();
        let ty = read_ch_string(&mut cur, 1024 * 1024).unwrap();
        // has_custom_serialization byte (rev >= 54454)
        let mut hcs = [0u8; 1];
        cur.read_exact(&mut hcs).unwrap();
        assert_eq!(hcs[0], 0);
        match ty.as_str() {
            "String" => {
                let val = read_ch_string(&mut cur, 1024 * 1024).unwrap();
                assert!(!val.is_empty(), "col {i} string value must be non-empty");
            }
            "UInt32" => {
                let mut u = [0u8; 4];
                cur.read_exact(&mut u).unwrap();
                assert!(u32::from_le_bytes(u) >= 54454);
            }
            "UInt8" => {
                let mut u = [0u8; 1];
                cur.read_exact(&mut u).unwrap();
                assert_eq!(u[0], 0);
            }
            other => panic!("unexpected Native type '{other}' for col {i}"),
        }
        types.push(ty);
    }
    assert_eq!(types, vec!["String", "String", "UInt32", "String", "UInt8"]);
}

// ============================================================================
// 6. ClickHouse HTTP JSONEachRow UInt64 max preservation
// ============================================================================

#[test]
fn clickhouse_http_json_each_row_preserves_uint64_max() {
    const { assert!(APPLY_LEVEL_MAX >= 2, "APPLY_LEVEL_MAX must be at least 2") };
    let dir = TempDir::new("ch_u64_max");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE u64_items (id Int64, big UInt64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let payload = concat!(
        "{\"id\":1,\"big\":18446744073709551615}\n",
        "{\"id\":2,\"big\":9223372036854775807}\n",
        "{\"id\":3,\"big\":0}\n",
    );
    let (status, _, body) = send_http(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20u64_items%20FORMAT%20JSONEachRow",
        payload.as_bytes(),
    );
    assert_eq!(status, 200, "JSONEachRow UInt64 insert failed: {}", String::from_utf8_lossy(&body));

    let qr = db.query("SELECT id, toString(big) FROM u64_items ORDER BY id").unwrap();
    assert_eq!(qr.rows.len(), 3);
    assert_eq!(qr.rows[0][1].as_str(), Some("18446744073709551615"));
    assert_eq!(qr.rows[1][1].as_str(), Some("9223372036854775807"));
    assert_eq!(qr.rows[2][1].as_str(), Some("0"));

    // Out-of-range UInt64 (> u64::MAX) must be rejected at level 2
    let (bad_s, _, _) = send_http(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20u64_items%20FORMAT%20JSONEachRow",
        b"{\"id\":4,\"big\":18446744073709551616}\n",
    );
    assert_ne!(bad_s, 200, "out-of-range UInt64 must be rejected");

    drop(srv);

    // ClickHouse Native TCP wire-protocol UInt64 max (`18446744073709551615`), i64::MAX, and 0
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let (mut stream, rev) = ch_native_connect(tcp_srv.addr());

    // Insert 3 rows via Native TCP Data block into a fresh UInt64 table
    db.query("CREATE TABLE u64_native (id UInt64, big UInt64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    ch_native_insert_u64_pairs(
        &mut stream,
        rev,
        "u64_native",
        &[
            (1, u64::MAX),
            (2, i64::MAX as u64),
            (3, 0),
        ],
    );
    // Read back via SQL AND via ClickHouse Native TCP SELECT
    let sql_nat = db
        .query("SELECT id, toString(big) FROM u64_native ORDER BY id")
        .unwrap();
    assert_eq!(sql_nat.rows.len(), 3);
    assert_eq!(sql_nat.rows[0][1].as_str(), Some("18446744073709551615"));
    assert_eq!(sql_nat.rows[1][1].as_str(), Some("9223372036854775807"));
    assert_eq!(sql_nat.rows[2][1].as_str(), Some("0"));

    let native_back = ch_native_select_u64_pairs(
        &mut stream,
        rev,
        "SELECT id, big FROM u64_native ORDER BY id",
    );
    assert_eq!(
        native_back,
        vec![(1, u64::MAX), (2, i64::MAX as u64), (3, 0)]
    );
    tcp_srv.stop();
}

fn ch_native_connect(addr: SocketAddr) -> (TcpStream, u64) {
    let mut stream = TcpStream::connect(addr).expect("connect ch native");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 0).unwrap();
    write_ch_string(&mut pkt, "compat-native-test").unwrap();
    write_varint(&mut pkt, 24).unwrap();
    write_varint(&mut pkt, 8).unwrap();
    write_varint(&mut pkt, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    stream.write_all(&pkt).unwrap();
    stream.flush().unwrap();
    assert_eq!(read_varint(&mut stream).unwrap(), 0, "expected ServerHello");
    let _sname = read_ch_string(&mut stream, 4096).unwrap();
    let _maj = read_varint(&mut stream).unwrap();
    let _min = read_varint(&mut stream).unwrap();
    let rev = read_varint(&mut stream).unwrap();
    if rev >= 54058 {
        let _ = read_ch_string(&mut stream, 4096).unwrap();
    }
    if rev >= 54372 {
        let _ = read_ch_string(&mut stream, 4096).unwrap();
    }
    if rev >= 54401 {
        let _ = read_varint(&mut stream).unwrap();
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        stream.write_all(&add).unwrap();
        stream.flush().unwrap();
    }
    (stream, rev)
}

fn ch_native_skip_block(stream: &mut TcpStream, rev: u64) {
    let _tbl = read_ch_string(stream, 4096).unwrap();
    if rev >= 51903 {
        loop {
            let f = read_varint(stream).unwrap();
            if f == 0 {
                break;
            } else if f == 1 {
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).unwrap();
            } else if f == 2 {
                let mut b = [0u8; 4];
                stream.read_exact(&mut b).unwrap();
            }
        }
    }
    let ncols = read_varint(stream).unwrap() as usize;
    let nrows = read_varint(stream).unwrap() as usize;
    for _ in 0..ncols {
        let _cn = read_ch_string(stream, 4096).unwrap();
        let ty = read_ch_string(stream, 4096).unwrap();
        if rev >= 54454 {
            let mut b = [0u8; 1];
            stream.read_exact(&mut b).unwrap();
        }
        if nrows > 0 {
            if ty == "UInt64" || ty == "Int64" {
                let mut buf = vec![0u8; nrows * 8];
                stream.read_exact(&mut buf).unwrap();
            } else if ty == "DateTime" || ty == "UInt32" || ty == "Int32" {
                let mut buf = vec![0u8; nrows * 4];
                stream.read_exact(&mut buf).unwrap();
            } else if ty.starts_with("Enum8") || ty == "UInt8" || ty == "Int8" {
                let mut buf = vec![0u8; nrows];
                stream.read_exact(&mut buf).unwrap();
            } else if ty == "String" {
                for _ in 0..nrows {
                    let _ = read_ch_string(stream, 1024 * 1024).unwrap();
                }
            } else {
                panic!("unexpected column type in skip_block: {ty}");
            }
        }
    }
}

fn ch_native_insert_u64_pairs(
    stream: &mut TcpStream,
    rev: u64,
    table: &str,
    rows: &[(u64, u64)],
) {
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap(); // Client::Query
    write_ch_string(&mut q, "q-u64-ins").unwrap();
    q.push(0); // ClientInfo query_kind = 0
    write_ch_string(&mut q, "").unwrap(); // settings end
    if rev >= 54441 {
        write_ch_string(&mut q, "").unwrap();
    }
    write_varint(&mut q, 2).unwrap(); // Complete
    write_varint(&mut q, 0).unwrap(); // uncompressed
    write_ch_string(&mut q, &format!("INSERT INTO {table} (id, big) VALUES")).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut q, "").unwrap();
    }
    // Empty external-tables terminal block
    write_varint(&mut q, 2).unwrap();
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();

    // Receive sample header block (Server::Data = 1)
    assert_eq!(read_varint(stream).unwrap(), 1, "expected Server::Data sample block");
    ch_native_skip_block(stream, rev);

    // Send Data block with (id UInt64, big UInt64) + empty terminal block
    let mut d = Vec::new();
    write_varint(&mut d, 2).unwrap();
    write_ch_string(&mut d, "").unwrap();
    write_varint(&mut d, 1).unwrap();
    d.push(0);
    write_varint(&mut d, 2).unwrap();
    d.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut d, 0).unwrap();
    write_varint(&mut d, 2).unwrap(); // 2 cols
    write_varint(&mut d, rows.len() as u64).unwrap();
    write_ch_string(&mut d, "id").unwrap();
    write_ch_string(&mut d, "UInt64").unwrap();
    if rev >= 54454 {
        d.push(0);
    }
    for (id, _) in rows {
        d.extend_from_slice(&id.to_le_bytes());
    }
    write_ch_string(&mut d, "big").unwrap();
    write_ch_string(&mut d, "UInt64").unwrap();
    if rev >= 54454 {
        d.push(0);
    }
    for (_, big) in rows {
        d.extend_from_slice(&big.to_le_bytes());
    }
    // Empty terminal block
    write_varint(&mut d, 2).unwrap();
    write_ch_string(&mut d, "").unwrap();
    write_varint(&mut d, 0).unwrap();
    write_varint(&mut d, 0).unwrap();
    write_varint(&mut d, 0).unwrap();
    stream.write_all(&d).unwrap();
    stream.flush().unwrap();

    loop {
        let ptype = read_varint(stream).unwrap();
        match ptype {
            5 => break, // EndOfStream
            3 => {
                // Server::Progress
                let _ = read_varint(stream).unwrap(); // rows
                let _ = read_varint(stream).unwrap(); // bytes
                if rev >= 51554 {
                    let _ = read_varint(stream).unwrap(); // total_rows
                }
                if rev >= 54420 {
                    let _ = read_varint(stream).unwrap(); // written_rows
                    let _ = read_varint(stream).unwrap(); // written_bytes
                }
                if rev >= 54460 {
                    let _ = read_varint(stream).unwrap(); // elapsed_ns
                }
            }
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).unwrap();
                let _ = read_varint(stream).unwrap();
                stream.read_exact(&mut b).unwrap();
            }
            1 | 7 | 14 => ch_native_skip_block(stream, rev),
            2 => {
                let code = {
                    let mut b = [0u8; 4];
                    stream.read_exact(&mut b).unwrap();
                    i32::from_le_bytes(b)
                };
                let name = read_ch_string(stream, 4096).unwrap();
                let msg = read_ch_string(stream, 16384).unwrap();
                panic!("Native TCP INSERT failed: code={code} {name}: {msg}");
            }
            other => panic!("unexpected packet type during INSERT: {other}"),
        }
    }
}

fn ch_native_select_u64_pairs(
    stream: &mut TcpStream,
    rev: u64,
    sql: &str,
) -> Vec<(u64, u64)> {
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap();
    write_ch_string(&mut q, "q-u64-sel").unwrap();
    q.push(0);
    write_ch_string(&mut q, "").unwrap();
    if rev >= 54441 {
        write_ch_string(&mut q, "").unwrap();
    }
    write_varint(&mut q, 2).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_ch_string(&mut q, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut q, "").unwrap();
    }
    write_varint(&mut q, 2).unwrap();
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();

    let mut out = Vec::new();
    loop {
        let ptype = read_varint(stream).unwrap();
        match ptype {
            5 => break,
            3 => {
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                if rev >= 51554 {
                    let _ = read_varint(stream).unwrap();
                }
                if rev >= 54420 {
                    let _ = read_varint(stream).unwrap();
                    let _ = read_varint(stream).unwrap();
                }
                if rev >= 54460 {
                    let _ = read_varint(stream).unwrap();
                }
            }
            6 => {
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let _ = read_varint(stream).unwrap();
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).unwrap();
                let _ = read_varint(stream).unwrap();
                stream.read_exact(&mut b).unwrap();
            }
            7 | 14 => ch_native_skip_block(stream, rev),
            1 => {
                let _tbl = read_ch_string(stream, 4096).unwrap();
                if rev >= 51903 {
                    loop {
                        let f = read_varint(stream).unwrap();
                        if f == 0 {
                            break;
                        } else if f == 1 {
                            let mut b = [0u8; 1];
                            stream.read_exact(&mut b).unwrap();
                        } else if f == 2 {
                            let mut b = [0u8; 4];
                            stream.read_exact(&mut b).unwrap();
                        }
                    }
                }
                let ncols = read_varint(stream).unwrap() as usize;
                let nrows = read_varint(stream).unwrap() as usize;
                if ncols == 0 {
                    continue;
                }
                assert_eq!(ncols, 2);
                let mut col0 = Vec::with_capacity(nrows);
                let mut col1 = Vec::with_capacity(nrows);
                for ci in 0..2 {
                    let _cn = read_ch_string(stream, 4096).unwrap();
                    let ty = read_ch_string(stream, 4096).unwrap();
                    assert_eq!(ty, "UInt64", "expected UInt64 native column type");
                    if rev >= 54454 {
                        let mut b = [0u8; 1];
                        stream.read_exact(&mut b).unwrap();
                    }
                    for _ in 0..nrows {
                        let mut b = [0u8; 8];
                        stream.read_exact(&mut b).unwrap();
                        let v = u64::from_le_bytes(b);
                        if ci == 0 {
                            col0.push(v);
                        } else {
                            col1.push(v);
                        }
                    }
                }
                for (a, b) in col0.into_iter().zip(col1) {
                    out.push((a, b));
                }
            }
            2 => {
                let code = {
                    let mut b = [0u8; 4];
                    stream.read_exact(&mut b).unwrap();
                    i32::from_le_bytes(b)
                };
                let name = read_ch_string(stream, 4096).unwrap();
                let msg = read_ch_string(stream, 16384).unwrap();
                panic!("Native TCP SELECT failed: code={code} {name}: {msg}");
            }
            other => panic!("unexpected packet type during SELECT: {other}"),
        }
    }
    out
}

// ============================================================================
// 7. OTLP & Span uint64 timestamps > i64::MAX rejected at ingress, trusted replay preserved
// ============================================================================

#[test]
fn otlp_and_span_uint64_timestamps_reject_above_i64_max_but_preserve_trusted_replay() {
    let dir = TempDir::new("otlp_ts_bounds");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    let over_i64 = (i64::MAX as u64) + 1; // 9223372036854775808
    let max_i64 = i64::MAX as u64;

    // 1. OTLP/HTTP JSON: start_ns > i64::MAX, end_ns-only > i64::MAX, and event timestamp > i64::MAX rejected
    let bad_otlp_json = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"bad-ts",
            "startTimeUnixNano":"{over_i64}","endTimeUnixNano":"9223372036854775931"
        }}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (st_bad_otlp, _) = call_inproc(&db, "POST", "/v1/traces", &bad_otlp_json);
    assert_eq!(st_bad_otlp, 400, "OTLP/HTTP start > i64::MAX must return 400");

    let bad_otlp_end = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"bad-end-only",
            "startTimeUnixNano":"{max_i64}","endTimeUnixNano":"{over_i64}"
        }}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (st_bad_end, _) = call_inproc(&db, "POST", "/v1/traces", &bad_otlp_end);
    assert_eq!(st_bad_end, 400, "OTLP/HTTP end-only > i64::MAX must return 400");

    let bad_otlp_ev = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{}","spanId":"{}","name":"bad-ev",
            "startTimeUnixNano":"1700000000000000001","endTimeUnixNano":"1700000000000000002",
            "events":[{{"name":"ev-overflow","timeUnixNano":"9223372036854776264"}}]
        }}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (st_bad_ev, _) = call_inproc(&db, "POST", "/v1/traces", &bad_otlp_ev);
    assert_eq!(st_bad_ev, 400, "OTLP/HTTP event timestamp > i64::MAX must return 400");

    // 2. OTLP/HTTP JSON == i64::MAX control + event timestamp round-trip via SQL AND REST
    let ok_tid = TraceId::new_random().to_hex();
    let ok_sid = SpanId::new_random().to_hex();
    let ok_otlp_json = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
            "traceId":"{ok_tid}","spanId":"{ok_sid}","name":"ok-ts",
            "startTimeUnixNano":"1700000000000000001","endTimeUnixNano":"{max_i64}",
            "events":[{{"name":"ev-ok","timeUnixNano":"{max_i64}"}}]
        }}]}}]}}]}}"#,
    );
    let (st_ok_otlp, body_ok_otlp) = call_inproc(&db, "POST", "/v1/traces", &ok_otlp_json);
    assert_eq!(st_ok_otlp, 200, "OTLP/HTTP i64::MAX control failed: {body_ok_otlp}");
    let qr_otlp = db
        .query(&format!("SELECT start_ns, end_ns, events FROM spans WHERE trace_id = '{ok_tid}'"))
        .unwrap();
    assert_eq!(qr_otlp.rows.len(), 1);
    assert_eq!(qr_otlp.rows[0][0], JsonValue::Int(1_700_000_000_000_000_001));
    assert_eq!(qr_otlp.rows[0][1], JsonValue::Int(i64::MAX));
    let (st_rest_read, body_rest_read) = call_inproc(&db, "GET", &format!("/api/v1/traces/{ok_tid}"), "");
    assert_eq!(st_rest_read, 200, "REST trace readback failed: {body_rest_read}");
    assert!(body_rest_read.contains("9223372036854775807"), "REST readback missing i64::MAX: {body_rest_read}");
    assert!(!body_rest_read.contains("-9223372036854775808"), "REST readback wrapped negative: {body_rest_read}");

    // 3. Official OTLP/gRPC TraceService/Export over HTTP/2 rejects > i64::MAX (span + event) and accepts i64::MAX
    let grpc_srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let build_otlp_export = |tid: TraceId, sid: SpanId, name: &str, st: u64, en: u64, ev_ts: Option<u64>| {
        let mut sp = ProtoWriter::new();
        sp.write_bytes(1, &tid.0);
        sp.write_bytes(2, &sid.0);
        sp.write_string(5, name);
        sp.write_fixed64(7, st);
        sp.write_fixed64(8, en);
        if let Some(et) = ev_ts {
            let mut ev = ProtoWriter::new();
            ev.write_fixed64(1, et);
            ev.write_string(2, "pb-event");
            sp.write_message(11, &ev.buf);
        }
        let mut scope = ProtoWriter::new();
        scope.write_message(2, &sp.buf);
        let mut res = ProtoWriter::new();
        res.write_message(2, &scope.buf);
        let mut req = ProtoWriter::new();
        req.write_message(1, &res.buf);
        req.into_bytes()
    };
    let bad_pb = build_otlp_export(TraceId::new_random(), SpanId::new_random(), "bad-pb", over_i64, over_i64 + 123, Some(over_i64 + 456));
    let (gst_bad, _, _) = grpc_call_h2(
        &grpc_srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &bad_pb,
        &[],
    );
    assert_ne!(gst_bad, 0, "OTLP/gRPC Export > i64::MAX must fail");

    let bad_pb_ev = build_otlp_export(TraceId::new_random(), SpanId::new_random(), "bad-pb-ev", 1_700_000_000_000_000_001, 1_700_000_000_000_000_002, Some(over_i64 + 456));
    let (gst_bad_ev, _, _) = grpc_call_h2(
        &grpc_srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &bad_pb_ev,
        &[],
    );
    assert_ne!(gst_bad_ev, 0, "OTLP/gRPC Export event > i64::MAX must fail");

    let pb_ok_tid = TraceId::new_random();
    let ok_pb = build_otlp_export(pb_ok_tid, SpanId::new_random(), "ok-pb", 1_700_000_000_000_000_001, max_i64, Some(max_i64));
    let (gst_ok, gmsg_ok, _) = grpc_call_h2(
        &grpc_srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &ok_pb,
        &[],
    );
    assert_eq!(gst_ok, 0, "OTLP/gRPC Export i64::MAX control failed: {gmsg_ok}");
    let qr_pb = db
        .query(&format!("SELECT start_ns, end_ns FROM spans WHERE trace_id = '{}'", pb_ok_tid.to_hex()))
        .unwrap();
    assert_eq!(qr_pb.rows, vec![vec![JsonValue::Int(1_700_000_000_000_000_001), JsonValue::Int(i64::MAX)]]);
    drop(grpc_srv);

    // 4. REST /api/v1/spans end_ns-only > i64::MAX rejected, i64::MAX control round-trips
    let rest_bad_end = format!(
        r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"rest-bad-end","start_ns":{max_i64},"end_ns":"{over_i64}"}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (rest_status, _) = call_inproc(&db, "POST", "/api/v1/spans", &rest_bad_end);
    assert_eq!(rest_status, 400, "REST span end_ns > i64::MAX must return 400");

    let rest_ok_tid = TraceId::new_random().to_hex();
    let rest_ok_body = format!(
        r#"{{"spans":[{{"trace_id":"{rest_ok_tid}","span_id":"{}","name":"rest-ok-max","start_ns":{max_i64},"end_ns":{max_i64}}}]}}"#,
        SpanId::new_random().to_hex(),
    );
    let (st_rok, _) = call_inproc(&db, "POST", "/api/v1/spans", &rest_ok_body);
    assert!(st_rok == 200 || st_rok == 201);
    let qr_rok = db
        .query(&format!("SELECT start_ns, end_ns FROM spans WHERE trace_id = '{rest_ok_tid}'"))
        .unwrap();
    assert_eq!(qr_rok.rows, vec![vec![JsonValue::Int(i64::MAX), JsonValue::Int(i64::MAX)]]);

    // 5. Level-1 replicated apply parity: negative native start_ns rejected, camelCase OTLP precedence
    // preserved, and >= 128 KiB parallel JSONEachRow inherits level-1 apply scope.
    {
        let _scope = ApplyLevelScope::enter(1);
        let neg_body = format!(
            r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"neg","start_ns":-5,"end_ns":10}}]}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        );
        let (st_neg, _) = call_inproc(&db, "POST", "/api/v1/spans", &neg_body);
        assert_eq!(st_neg, 400, "level-1 replay must still reject negative native start_ns like dev");

        let camel_tid = TraceId::new_random().to_hex();
        let camel_null_otlp = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                "traceId":"{camel_tid}","spanId":"{}","name":"camel-null",
                "startTimeUnixNano":"100","endTimeUnixNano":null,"end_time_unix_nano":"500"
            }}]}}]}}]}}"#,
            SpanId::new_random().to_hex(),
        );
        assert_eq!(db.ingest_otlp_json(&camel_null_otlp).unwrap(), 1);
        let qr_c = db
            .query(&format!("SELECT start_ns, end_ns FROM spans WHERE trace_id = '{camel_tid}'"))
            .unwrap();
        assert_eq!(qr_c.rows[0][1], JsonValue::Int(100), "level-1 OTLP camelCase null must match dev");

        // >= 128 KiB parallel JSONEachRow spans with > i64::MAX must still apply at level 1
        let pad = "x".repeat(4096);
        let mut ndjson = String::with_capacity(140 * 1024);
        for i in 0..36 {
            ndjson.push_str(&format!(
                "{{\"trace_id\":\"{:032x}\",\"span_id\":\"{:016x}\",\"name\":\"p{i}\",\"start_ns\":\"{over_i64}\",\"end_ns\":\"{over_i64}\",\"input_text\":\"{pad}\"}}\n",
                1000 + i,
                2000 + i
            ));
        }
        assert!(ndjson.len() >= 128 * 1024);
        let (st_par, body_par) = call_inproc(
            &db,
            "POST",
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &ndjson,
        );
        assert_eq!(st_par, 200, "level-1 parallel >=128 KiB JSONEachRow must apply: {body_par}");
    }
}

// ============================================================================
// 8. DateTime64 post-2262 range validation & level-1 parity
// ============================================================================

#[test]
fn datetime64_rejects_post_2262_overflow_at_level2_and_preserves_level1() {
    let dir = TempDir::new("dt64_range");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE dt_bounds (id Int64, ts DateTime64(9)) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    // Valid extremes accepted; display text and toUnixTimestamp64Nano must agree
    db.query("INSERT INTO dt_bounds VALUES (1, '2262-04-11 23:47:16.854775807'), (2, '1969-12-31 23:59:59.999999999')")
        .unwrap();
    let qr = db.query("SELECT id, ts, toUnixTimestamp64Nano(ts) FROM dt_bounds ORDER BY id").unwrap();
    assert_eq!(qr.rows.len(), 2);
    assert_eq!(qr.rows[0][1].as_str(), Some("2262-04-11 23:47:16.854775807"));
    assert_eq!(qr.rows[0][2], JsonValue::Int(i64::MAX));
    assert_eq!(qr.rows[1][1].as_str(), Some("1969-12-31 23:59:59.999999999"));
    assert_eq!(qr.rows[1][2], JsonValue::Int(-1));

    // Past-2262 overflow rejected with a clear range error (no row added) on INSERT and UPDATE
    let ins_err = db
        .query("INSERT INTO dt_bounds VALUES (3, '2262-04-11 23:47:16.854775808')")
        .expect_err("post-2262 DateTime64(9) INSERT must fail at level 2");
    assert!(
        ins_err.to_string().to_ascii_lowercase().contains("range"),
        "expected range error, got: {ins_err}"
    );
    assert_eq!(db.query("SELECT count(*) FROM dt_bounds").unwrap().rows[0][0], JsonValue::Int(2));
    let upd_err = db
        .query("UPDATE dt_bounds SET ts = '2262-04-11 23:47:16.854775808' WHERE id = 1")
        .expect_err("post-2262 DateTime64(9) UPDATE must fail at level 2");
    assert!(upd_err.to_string().to_ascii_lowercase().contains("range"));

    // Malformed TZ suffix containing transient-error keywords must be rejected WITHOUT echoing user input
    let tz_err = db
        .query("INSERT INTO dt_bounds VALUES (9, '2263-01-01 00:00:00+00:read-only replica')")
        .expect_err("malformed TZ offset must fail");
    assert!(
        !tz_err.to_string().contains("read-only replica"),
        "error must never echo raw user input: {tz_err}"
    );

    // Level-1 replicated apply retains legacy behavior (both write and saturating value_to_unix_ns)
    let level1_res = {
        let _scope = ApplyLevelScope::enter(1);
        db.query("INSERT INTO dt_bounds VALUES (4, '2262-04-11 23:47:16.854775808')")
    };
    assert!(level1_res.is_ok(), "level-1 replay must keep legacy parity: {:?}", level1_res.err());
    let l1_num = {
        let _scope = ApplyLevelScope::enter(1);
        db.query("SELECT toUnixTimestamp64Nano('2262-04-11 23:47:16.854775808')").unwrap()
    };
    assert_eq!(l1_num.rows[0][0], JsonValue::Int(i64::MAX), "level-1 value_to_unix_ns must saturate like dev");
}

// ============================================================================
// 9. Arbitrary trace/span IDs preserved across annotations, hybrid, and vectors
// ============================================================================

#[test]
fn arbitrary_trace_and_span_ids_preserved_across_annotations_hybrid_and_vectors() {
    let dir = TempDir::new("raw_ids_e2e");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    let raw_trace = "run-42-trace";
    let raw_span_a = "run-42-span-a";
    let raw_span_b = "run-42-span-b";

    // Ingest two spans with arbitrary non-hex trace/span IDs
    let ingest_body = format!(
        r#"{{"spans":[
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_a}","name":"planner","input_text":"alpha quantum retrieval","output_text":"alpha result","start_ns":1700000000000000000,"end_ns":1700000001000000000}},
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_b}","name":"executor","input_text":"beta synthesis","output_text":"beta result","start_ns":1700000002000000000,"end_ns":1700000003000000000}}
        ]}}"#
    );
    let (st_ing, body_ing) = call_inproc(&db, "POST", "/api/v1/spans", &ingest_body);
    assert!(st_ing == 200 || st_ing == 201, "ingest failed ({st_ing}): {body_ing}");

    // Annotations POST + GET preserve raw IDs and keep rationale free of internal metadata
    let ann_body = format!(
        r#"{{"trace_id":"{raw_trace}","span_id":"{raw_span_a}","name":"quality","value_num":0.95,"rationale":"clean note"}}"#
    );
    let (st_ann, body_ann) = call_inproc(&db, "POST", "/api/v1/annotations", &ann_body);
    assert!(st_ann == 200 || st_ann == 201, "annotation POST failed ({st_ann}): {body_ann}");
    let ann_post = json::parse(&body_ann).unwrap();
    assert_eq!(ann_post.get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(ann_post.get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    let (st_list, body_list) = call_inproc(
        &db,
        "GET",
        &format!("/api/v1/annotations?trace_id={raw_trace}"),
        "",
    );
    assert_eq!(st_list, 200, "annotation GET failed: {body_list}");
    let ann_list = json::parse(&body_list).unwrap();
    let anns = ann_list.as_array().expect("annotations array");
    assert_eq!(anns.len(), 1);
    assert_eq!(anns[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(anns[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));
    let rat = anns[0]
        .get("rationale")
        .or_else(|| anns[0].get("comment"))
        .and_then(|v| v.as_str())
        .unwrap();
    assert_eq!(rat, "clean note");
    assert!(!rat.contains("__meta__"));

    // SQL query on annotations returns exact raw IDs, and JOIN spans->annotations matches!
    let sql_ann = db
        .query(&format!("SELECT trace_id, span_id FROM annotations WHERE trace_id = '{raw_trace}'"))
        .unwrap();
    assert_eq!(sql_ann.rows.len(), 1);
    assert_eq!(sql_ann.rows[0][0].as_str(), Some(raw_trace));
    assert_eq!(sql_ann.rows[0][1].as_str(), Some(raw_span_a));

    let sql_join = db
        .query("SELECT s.trace_id, a.name FROM spans s JOIN annotations a ON s.trace_id = a.trace_id ORDER BY s.span_id")
        .unwrap();
    assert!(!sql_join.rows.is_empty(), "JOIN spans to annotations by raw trace_id must return rows");
    assert_eq!(sql_join.rows[0][0].as_str(), Some(raw_trace));
    assert_eq!(sql_join.rows[0][1].as_str(), Some("quality"));

    // Legacy annotation stored without raw_trace_id metadata must still be returned by GET ?trace_id=<raw>
    let legacy_raw_trace = "legacy-run-99-trace";
    let (legacy_tid, _) = TraceId::parse_lossless(legacy_raw_trace);
    let legacy_score = EvalScore {
        score_id: "sc-legacy-no-raw-meta".into(),
        trace_id: legacy_tid,
        span_id: None,
        name: "legacy_label".into(),
        value_num: Some(1.0),
        value_cat: Some("good".into()),
        value_bool: None,
        source: ScoreSource::Human,
        evaluator_version: "tester".into(),
        rationale: "legacy plain rationale".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 1_700_000_005_000_000_000,
        version_ns: 1_700_000_005_000_000_000,
    };
    db.ingest_scores_as_role(vec![legacy_score], None).unwrap();
    let (st_leg_get, body_leg_get) = call_inproc(
        &db,
        "GET",
        &format!("/api/v1/annotations?trace_id={legacy_raw_trace}"),
        "",
    );
    assert_eq!(st_leg_get, 200, "legacy annotation GET failed: {body_leg_get}");
    let leg_arr = json::parse(&body_leg_get).unwrap();
    assert_eq!(
        leg_arr.as_array().map(<[_]>::len),
        Some(1),
        "legacy annotation without raw metadata must still match GET ?trace_id={legacy_raw_trace}: {body_leg_get}"
    );

    // Hybrid search preserves exact raw trace_id & span_id
    let (st_hyb, body_hyb) = call_inproc(
        &db,
        "POST",
        "/api/v1/search/hybrid",
        r#"{"query":"quantum retrieval","limit":5}"#,
    );
    assert_eq!(st_hyb, 200, "hybrid search failed: {body_hyb}");
    let hyb = json::parse(&body_hyb).unwrap();
    let hyb_hits = hyb.as_array().expect("hybrid hits array");
    assert!(!hyb_hits.is_empty(), "expected hybrid search hit");
    assert_eq!(hyb_hits[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(hyb_hits[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    // Vector build + search preserves exact raw trace_id & span_id (including after reopen!)
    let build_body = format!(
        r#"{{"items":[
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_a}","vector":[1.0,0.0,0.0,0.0]}},
            {{"trace_id":"{raw_trace}","span_id":"{raw_span_b}","vector":[0.0,1.0,0.0,0.0]}}
        ]}}"#
    );
    let (st_vb, body_vb) = call_inproc(&db, "POST", "/api/v1/vectors/build", &build_body);
    assert_eq!(st_vb, 200, "vectors/build failed: {body_vb}");

    let (st_vs, body_vs) = call_inproc(
        &db,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":2}"#,
    );
    assert_eq!(st_vs, 200, "vectors/search failed: {body_vs}");
    let vs = json::parse(&body_vs).unwrap();
    let vhits = vs.get("hits").and_then(|v| v.as_array()).unwrap();
    assert!(!vhits.is_empty());
    assert_eq!(vhits[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(vhits[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    // Reopen DB from disk and verify .tivf persisted raw IDs survive restart
    db.flush().unwrap();
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (st_vs2, body_vs2) = call_inproc(
        &db2,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":2}"#,
    );
    assert_eq!(st_vs2, 200, "vectors/search after reopen failed: {body_vs2}");
    let vs2 = json::parse(&body_vs2).unwrap();
    let vhits2 = vs2.get("hits").and_then(|v| v.as_array()).unwrap();
    assert_eq!(vhits2[0].get("trace_id").and_then(|v| v.as_str()), Some(raw_trace));
    assert_eq!(vhits2[0].get("span_id").and_then(|v| v.as_str()), Some(raw_span_a));

    // Multi-round IVF probe test (no spans in DB; tenant-filtered search forces probe expansion
    // across multiple clusters — first-round hits must STILL retain their exact raw trace/span IDs!)
    let dir_ivf = TempDir::new("ivf_multi_round_raw_ids");
    let db_ivf = TrajectDb::open(DbConfig::new(&dir_ivf.0)).unwrap();
    let mut items = Vec::new();
    // 1 target item in tenant "t-rare" at [1,0,0,0] + 40 items in tenant "t-other" spread across quadrants
    items.push(
        r#"{"trace_id":"rare-raw-trace","span_id":"rare-raw-span","tenant_id":"t-rare","vector":[1.0,0.0,0.0,0.0]}"#
            .to_string(),
    );
    for i in 0..40 {
        let angle = (i as f32) * 0.15;
        items.push(format!(
            r#"{{"trace_id":"other-trace-{i}","span_id":"other-span-{i}","tenant_id":"t-other","vector":[{:.4},{:.4},{:.4},0.1]}}"#,
            angle.cos(),
            angle.sin(),
            ((i % 5) as f32) * 0.2
        ));
    }
    let multi_build = format!(r#"{{"items":[{}],"nlist":8}}"#, items.join(","));
    let (st_mb, body_mb) = call_inproc(&db_ivf, "POST", "/api/v1/vectors/build", &multi_build);
    assert_eq!(st_mb, 200, "multi-cluster IVF build failed: {body_mb}");
    // Request k=3 with tenant_id="t-rare" (only 1 item exists in "t-rare", forcing full probe expansion!)
    let (st_ms, body_ms) = call_inproc(
        &db_ivf,
        "POST",
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":3,"nprobe":1,"tenant_id":"t-rare"}"#,
    );
    assert_eq!(st_ms, 200, "multi-round IVF search failed: {body_ms}");
    let ms = json::parse(&body_ms).unwrap();
    let mhits = ms.get("hits").and_then(|v| v.as_array()).unwrap();
    assert_eq!(mhits.len(), 1);
    assert_eq!(mhits[0].get("trace_id").and_then(|v| v.as_str()), Some("rare-raw-trace"));
    assert_eq!(mhits[0].get("span_id").and_then(|v| v.as_str()), Some("rare-raw-span"));
}

// ============================================================================
// 10. Arrow IPC & Parquet typed Map, Tuple, DateTime64, and all-NULL columns
// ============================================================================

#[test]
fn arrow_ipc_and_parquet_export_typed_map_tuple_and_all_null_columns() {
    let dir = TempDir::new("arrow_typed_export");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query(
        "CREATE TABLE typed_export (\
            id Int64, \
            tags Map(String, Int64), \
            pair Tuple(Int64, String), \
            opt_num Nullable(Int64), \
            opt_ts Nullable(DateTime64(3)), \
            opt_map Nullable(Map(String, String)), \
            ts_d1 DateTime64(1)\
         ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO typed_export VALUES \
         (1, map('k', 7), tuple(9, 'ok'), NULL, NULL, NULL, '2026-01-01 00:00:00.5')",
    )
    .unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // HTTP Arrow IPC streaming export (/api/v1/arrow/query)
    let (st_ipc, _, ipc_bytes) = send_http(
        &addr,
        "POST",
        "/api/v1/arrow/query",
        br#"{"sql":"SELECT id, tags, pair, opt_num, opt_ts, opt_map, ts_d1 FROM typed_export"}"#,
    );
    assert_eq!(st_ipc, 200, "Arrow IPC export failed: {}", String::from_utf8_lossy(&ipc_bytes));
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_bytes), None).expect("parse Arrow IPC");
    let schema = reader.schema();
    assert_eq!(schema.field(0).data_type(), &DataType::Int64);
    assert!(matches!(schema.field(1).data_type(), DataType::Map(_, _)), "tags must be Arrow Map, got {:?}", schema.field(1).data_type());
    assert!(matches!(schema.field(2).data_type(), DataType::Struct(_)), "pair must be Arrow Struct, got {:?}", schema.field(2).data_type());
    assert_eq!(schema.field(3).data_type(), &DataType::Int64, "all-NULL Nullable(Int64) must stay Int64");
    assert!(matches!(schema.field(4).data_type(), DataType::Timestamp(TimeUnit::Millisecond, _)), "all-NULL Nullable(DateTime64(3)) must stay Timestamp(ms)");
    assert!(matches!(schema.field(5).data_type(), DataType::Map(_, _)), "all-NULL Nullable(Map) must stay Map");
    assert!(matches!(schema.field(6).data_type(), DataType::Timestamp(TimeUnit::Millisecond, _)), "DateTime64(1) must map to Timestamp(ms)");

    let batches: Vec<_> = reader.map(|b| b.unwrap()).collect();
    assert_eq!(batches.len(), 1);
    let b = &batches[0];
    assert_eq!(b.num_rows(), 1);
    assert!(b.column(3).is_null(0));
    assert!(b.column(4).is_null(0));
    assert!(b.column(5).is_null(0));
    // Verify DateTime64(1) tick scaling: 2026-01-01 00:00:00.5 UTC == 1_767_225_600_500 ms
    let ts_d1_arr = b.column(6).as_primitive::<arrow_array::types::TimestampMillisecondType>();
    assert_eq!(ts_d1_arr.value(0), 1_767_225_600_500);

    // HTTP Parquet export (/api/v1/export/parquet)
    let (st_pq, _, pq_bytes) = send_http(
        &addr,
        "POST",
        "/api/v1/export/parquet",
        br#"{"sql":"SELECT id, tags, pair, opt_num, opt_ts, opt_map, ts_d1 FROM typed_export"}"#,
    );
    assert_eq!(st_pq, 200, "Parquet export failed: {}", String::from_utf8_lossy(&pq_bytes));
    let pq_reader = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(pq_bytes))
        .expect("parse Parquet")
        .build()
        .unwrap();
    let pq_schema = pq_reader.schema();
    assert!(matches!(pq_schema.field(1).data_type(), DataType::Map(_, _)));
    assert!(matches!(pq_schema.field(2).data_type(), DataType::Struct(_)));
    assert_eq!(pq_schema.field(3).data_type(), &DataType::Int64);
    let pq_batches: Vec<_> = pq_reader.map(|b| b.unwrap()).collect();
    assert_eq!(pq_batches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);

    // Non-default database declared_arrow_type_hints_with_db resolves exact declared column types
    db.query("CREATE DATABASE db_alpha").unwrap();
    db.query("CREATE DATABASE db_beta").unwrap();
    db.query("CREATE TABLE db_alpha.alpha_t (val Int64) ENGINE = MergeTree() ORDER BY val").unwrap();
    db.query("CREATE TABLE db_beta.beta_t (val Map(String, Int64)) ENGINE = MergeTree() ORDER BY val").unwrap();
    let res_a = db.query("SELECT val FROM db_alpha.alpha_t").unwrap();
    let res_b = db.query("SELECT val FROM db_beta.beta_t").unwrap();
    let hints_a = res_a.declared_arrow_type_hints_with_db(&db, Some("SELECT val FROM db_alpha.alpha_t"));
    let hints_b = res_b.declared_arrow_type_hints_with_db(&db, Some("SELECT val FROM db_beta.beta_t"));
    assert_eq!(hints_a[0].as_deref(), Some("Int64"));
    assert_eq!(hints_b[0].as_deref(), Some("Map(String, Int64)"));

    // Nested DateTime64(3) inside Array, Map, and Tuple must scale integer millisecond ticks with
    // precision 3 (NOT precision 9 / nanoseconds!)
    db.query(
        "CREATE TABLE nested_dt (\
            id Int64, \
            arr_ts Array(DateTime64(3)), \
            map_ts Map(String, DateTime64(3)), \
            tup_ts Tuple(Int64, DateTime64(3))\
         ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO nested_dt VALUES (1, [1700000000123000000], map('t', 1700000000456000000), tuple(7, 1700000000789000000))",
    )
    .unwrap();
    let (st_ndt, _, ndt_ipc) = send_http(
        &addr,
        "POST",
        "/api/v1/arrow/query",
        br#"{"sql":"SELECT id, arr_ts, map_ts, tup_ts FROM nested_dt"}"#,
    );
    assert_eq!(st_ndt, 200, "nested DateTime64 Arrow IPC failed: {}", String::from_utf8_lossy(&ndt_ipc));
    let ndt_reader = ArrowIpcStreamReader::try_new(Cursor::new(ndt_ipc), None).unwrap();
    let ndt_batches: Vec<_> = ndt_reader.map(|b| b.unwrap()).collect();
    assert_eq!(ndt_batches.len(), 1);
    let list_arr = ndt_batches[0].column(1).as_list::<i32>();
    let list_ts = list_arr
        .values()
        .as_primitive::<arrow_array::types::TimestampMillisecondType>();
    assert_eq!(list_ts.value(0), 1_700_000_000_123, "Array(DateTime64(3)) tick scaled wrongly");
    let map_arr = ndt_batches[0].column(2).as_map();
    let map_ts = map_arr
        .values()
        .as_primitive::<arrow_array::types::TimestampMillisecondType>();
    assert_eq!(map_ts.value(0), 1_700_000_000_456, "Map(String, DateTime64(3)) tick scaled wrongly");
    let struct_arr = ndt_batches[0].column(3).as_struct();
    let tup_ts = struct_arr
        .column(1)
        .as_primitive::<arrow_array::types::TimestampMillisecondType>();
    assert_eq!(tup_ts.value(0), 1_700_000_000_789, "Tuple(Int64, DateTime64(3)) tick scaled wrongly");

    // Arrow Flight SQL (gRPC): typed Map/Tuple/all-NULL + duplicate column labels + partition snapshot contract
    let grpc_srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let run_flight_query = |sql: &str, extra_hdrs: &[(&str, &str)]| {
        let mut qmsg = ProtoWriter::new();
        qmsg.write_string(1, sql);
        let any = pb_any_msg(FLIGHT_SQL_CMD_STATEMENT_QUERY, &qmsg.into_bytes());
        let desc = pb_descriptor_cmd_msg(&any);
        let (st_fi, msg_fi, msgs_fi) = grpc_call_h2(
            &grpc_srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &desc,
            extra_hdrs,
        );
        assert_eq!(st_fi, 0, "Flight GetFlightInfo failed for `{sql}`: {msg_fi}");
        let tickets = decode_flight_info_tickets(&msgs_fi[0]);
        assert!(!tickets.is_empty());
        let mut tk = ProtoWriter::new();
        tk.write_bytes(1, &tickets[0]);
        let (st_dg, msg_dg, msgs_dg) = grpc_call_h2(
            &grpc_srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &tk.into_bytes(),
            &[],
        );
        (st_dg, msg_dg, msgs_dg, tickets)
    };

    // Flight SQL Map/Tuple/all-NULL typed schema
    let (st_f1, msg_f1, msgs_f1, _) = run_flight_query(
        "SELECT id, tags, pair, opt_num, opt_ts, opt_map FROM typed_export",
        &[],
    );
    assert_eq!(st_f1, 0, "Flight SQL typed_export DoGet failed: {msg_f1}");
    let (fschema, fbatches) = decode_flight_stream(&msgs_f1);
    assert!(matches!(fschema.field(1).data_type(), DataType::Map(_, _)));
    assert!(matches!(fschema.field(2).data_type(), DataType::Struct(_)));
    assert_eq!(fschema.field(3).data_type(), &DataType::Int64);
    assert!(matches!(fschema.field(4).data_type(), DataType::Timestamp(TimeUnit::Millisecond, _)));
    assert!(matches!(fschema.field(5).data_type(), DataType::Map(_, _)));
    assert_eq!(fbatches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);

    // Flight SQL duplicate column labels (`SELECT a.id, b.id ...`) remain accepted like v1.12.0
    let (st_dup, msg_dup, msgs_dup, _) = run_flight_query(
        "SELECT a.id, b.id FROM typed_export a JOIN typed_export b ON a.id = b.id",
        &[],
    );
    assert_eq!(st_dup, 0, "Flight SQL duplicate column labels must succeed: {msg_dup}");
    let (dup_schema, dup_batches) = decode_flight_stream(&msgs_dup);
    assert_eq!(dup_schema.fields().len(), 2);
    assert_eq!(dup_batches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);

    // Flight SQL unpartitioned & x-trajectdb-partitions: 1 live re-execution vs x-trajectdb-partitions: 2 snapshot ABORTED
    db.query("CREATE TABLE fl_snap (id Int64) ENGINE = MergeTree() ORDER BY id").unwrap();
    db.query("INSERT INTO fl_snap VALUES (1)").unwrap();
    let plan_flight = |hdrs: &[(&str, &str)]| {
        let mut qmsg = ProtoWriter::new();
        qmsg.write_string(1, "SELECT count(*) AS n FROM fl_snap");
        let any = pb_any_msg(FLIGHT_SQL_CMD_STATEMENT_QUERY, &qmsg.into_bytes());
        let desc = pb_descriptor_cmd_msg(&any);
        let (st_fi, msg_fi, msgs_fi) = grpc_call_h2(
            &grpc_srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &desc,
            hdrs,
        );
        assert_eq!(st_fi, 0, "plan_flight failed: {msg_fi}");
        decode_flight_info_tickets(&msgs_fi[0])
    };
    let unpart_tickets = plan_flight(&[]);
    let p1_tickets = plan_flight(&[(FLIGHT_HEADER_PARTITIONS, "1")]);
    let p2_tickets = plan_flight(&[(FLIGHT_HEADER_PARTITIONS, "2")]);
    assert_eq!(p2_tickets.len(), 2);
    // Mutate table between GetFlightInfo and DoGet
    db.query("INSERT INTO fl_snap VALUES (2)").unwrap();

    // Unpartitioned and header=1 re-run live and return count=2 (v1.12.0 compat)
    for tk_bytes in [&unpart_tickets[0], &p1_tickets[0]] {
        let mut tk = ProtoWriter::new();
        tk.write_bytes(1, tk_bytes);
        let (st_dg, msg_dg, msgs_dg) = grpc_call_h2(
            &grpc_srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &tk.into_bytes(),
            &[],
        );
        assert_eq!(st_dg, 0, "unpartitioned/header=1 DoGet must re-run live: {msg_dg}");
        let (_, bs) = decode_flight_stream(&msgs_dg);
        let cnt = bs[0].column(0).as_primitive::<arrow_array::types::Int64Type>().value(0);
        assert_eq!(cnt, 2, "live DoGet must observe post-write row count 2");
    }
    // Partitioned (N=2) is snapshot-bound and fails with ABORTED (10) after mutation
    let mut tk2 = ProtoWriter::new();
    tk2.write_bytes(1, &p2_tickets[0]);
    let (st_p2, _, _) = grpc_call_h2(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk2.into_bytes(),
        &[],
    );
    assert_eq!(st_p2, 10, "partitioned N=2 DoGet after write must return ABORTED (10)");

    drop(grpc_srv);
    drop(srv);
}

// ============================================================================
// Minimal HTTP/2 + gRPC helpers for OTLP/gRPC & Flight SQL tests
// ============================================================================

const H2_PREF: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn write_h2(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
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

fn read_h2(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let mut body = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut body).ok()?;
    }
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    Some((hdr[3], hdr[4], sid, body))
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
    hpack_int(out, 7, 0x00, k.len());
    out.extend_from_slice(k.as_bytes());
    hpack_int(out, 7, 0x00, v.len());
    out.extend_from_slice(v.as_bytes());
}

fn hpack_dec_int(d: &[u8], pos: &mut usize, bits: u8) -> Option<usize> {
    let mask = ((1u16 << bits) - 1) as u8;
    let mut v = (d.get(*pos)? & mask) as usize;
    *pos += 1;
    if v < mask as usize {
        return Some(v);
    }
    let mut shift = 0u32;
    loop {
        let b = *d.get(*pos)?;
        *pos += 1;
        v += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        shift += 7;
    }
}

fn hpack_dec_str(d: &[u8], pos: &mut usize) -> Option<String> {
    let len = hpack_dec_int(d, pos, 7)?;
    let s = String::from_utf8(d.get(*pos..*pos + len)?.to_vec()).ok()?;
    *pos += len;
    Some(s)
}

fn decode_h2_hdrs(d: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < d.len() {
        let b = d[pos];
        if (b & 0x80) != 0 {
            let _ = hpack_dec_int(d, &mut pos, 7);
        } else if (b & 0x40) != 0 {
            let idx = hpack_dec_int(d, &mut pos, 6).unwrap_or(0);
            let k = if idx == 0 { hpack_dec_str(d, &mut pos).unwrap_or_default() } else { String::new() };
            let v = hpack_dec_str(d, &mut pos).unwrap_or_default();
            if !k.is_empty() {
                out.insert(k.to_ascii_lowercase(), v);
            }
        } else if (b & 0x20) != 0 {
            let _ = hpack_dec_int(d, &mut pos, 5);
        } else {
            let idx = hpack_dec_int(d, &mut pos, 4).unwrap_or(0);
            let k = if idx == 0 { hpack_dec_str(d, &mut pos).unwrap_or_default() } else { String::new() };
            let v = hpack_dec_str(d, &mut pos).unwrap_or_default();
            if !k.is_empty() {
                out.insert(k.to_ascii_lowercase(), v);
            }
        }
    }
}

fn grpc_call_h2(
    addr: &str,
    path: &str,
    proto: &[u8],
    extra_hdrs: &[(&str, &str)],
) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREF).unwrap();
    write_h2(&mut s, 0x4, 0, 0, &[]);
    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(&mut hdrs, ":path", path);
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    for (k, v) in extra_hdrs {
        hpack_lit(&mut hdrs, k, v);
    }
    write_h2(&mut s, 0x1, 0x4, 1, &hdrs);
    let mut packed = Vec::with_capacity(5 + proto.len());
    packed.push(0);
    packed.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    packed.extend_from_slice(proto);
    write_h2(&mut s, 0x0, 0x1, 1, &packed);
    s.flush().unwrap();

    let mut rh = HashMap::new();
    let mut rdata = Vec::new();
    while let Some((ft, fl, sid, body)) = read_h2(&mut s) {
        if ft == 0x4 && (fl & 0x1) == 0 {
            write_h2(&mut s, 0x4, 0x1, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ft == 0x1 {
            decode_h2_hdrs(&body, &mut rh);
            if (fl & 0x1) != 0 {
                break;
            }
        } else if sid == 1 && ft == 0x0 {
            rdata.extend_from_slice(&body);
            if (fl & 0x1) != 0 {
                break;
            }
        }
    }
    let st = rh.get("grpc-status").and_then(|v| v.parse().ok()).unwrap_or(99);
    let msg = rh.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= rdata.len() {
        let mlen = u32::from_be_bytes(rdata[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + mlen > rdata.len() {
            break;
        }
        msgs.push(rdata[pos + 5..pos + 5 + mlen].to_vec());
        pos += 5 + mlen;
    }
    (st, msg, msgs)
}

fn pb_any_msg(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !value.is_empty() {
        pw.write_bytes(2, value);
    }
    pw.into_bytes()
}

fn pb_descriptor_cmd_msg(cmd: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_varint(1, 2);
    pw.write_bytes(2, cmd);
    pw.into_bytes()
}

fn decode_flight_info_tickets(info_msg: &[u8]) -> Vec<Vec<u8>> {
    let mut r = ProtoReader::new(info_msg);
    let mut tickets = Vec::new();
    while let Some((f, w)) = r.read_tag().unwrap() {
        if f == 3 && w == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Some((ef, ew)) = er.read_tag().unwrap() {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let tb = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tb);
                    while let Some((tf, tw)) = tr.read_tag().unwrap() {
                        if tf == 1 && tw == WireType::LengthDelimited {
                            tickets.push(tr.read_bytes().unwrap().to_vec());
                        } else {
                            tr.skip(tw).unwrap();
                        }
                    }
                } else {
                    er.skip(ew).unwrap();
                }
            }
        } else {
            r.skip(w).unwrap();
        }
    }
    tickets
}

fn decode_flight_stream(flight_msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let opts = IpcWriteOptions::default();
    let mut ipc = Vec::new();
    for msg in flight_msgs {
        let mut r = ProtoReader::new(msg);
        let mut data_header = Vec::new();
        let mut data_body = Vec::new();
        while let Some((f, w)) = r.read_tag().unwrap() {
            match (f, w) {
                (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(w).unwrap(),
            }
        }
        write_message(
            &mut ipc,
            EncodedData {
                ipc_message: data_header,
                arrow_data: data_body,
            },
            &opts,
        )
        .unwrap();
    }
    ipc.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc), None).unwrap();
    let schema = reader.schema();
    let batches = reader.map(|b| b.unwrap()).collect();
    (schema, batches)
}

// ============================================================================
// 11. Round 3 regression coverage: COPY tx/precedence, level-1 gates,
//     user pg_catalog DBs, ClickHouse any() in subqueries, $1::timestamp(3),
//     JOIN Arrow types, Tuple JSON objects, Multi-Raft coordinator span bounds
//     + JSONEachRow u64::MAX, and exact pgjdbc/SQLAlchemy/clickhouse-go queries
// ============================================================================

fn pg_cell_text(cell: &Option<Vec<u8>>) -> Option<String> {
    cell.as_deref()
        .map(|b| String::from_utf8_lossy(b).to_string())
}

#[test]
fn pgwire_copy_tx_refusal_and_table_resolution_precedence() {
    let dir = TempDir::new("pg_copy_tx_prec");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // Create a legacy relational table `shared_t` AND a pre-existing custom table `shared_t` in
    // `default` (registered via the storage API to simulate a pre-level-3 dual-table store),
    // plus a separate legacy-only table `legacy_only`.
    db.query("CREATE TABLE legacy_only (id INT, note TEXT)").unwrap();
    db.query("CREATE TABLE shared_t (id INT, note TEXT)").unwrap();
    db.custom_tables()
        .create_table(
            trajectdb::storage::custom_tables::CustomTableSchema::new(
                "shared_t",
                vec![
                    trajectdb::storage::custom_tables::CustomColDef::new(
                        "id",
                        trajectdb::storage::custom_tables::CustomColType::Int64,
                    ),
                    trajectdb::storage::custom_tables::CustomColDef::new(
                        "note",
                        trajectdb::storage::custom_tables::CustomColType::String,
                    ),
                ],
                trajectdb::storage::custom_tables::CustomTableEngine::MergeTree,
                vec!["id".to_string()],
            ),
            false,
        )
        .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);

    // 1. Inside an explicit BEGIN block, COPY FROM STDIN into a custom table or spans MUST be
    //    refused with 0A000 before entering CopyIn mode so ROLLBACK never retains rows.
    let r_beg = pg_simple(&mut s, "BEGIN");
    assert!(r_beg.error_code.is_none());
    let r_ct_tx = pg_simple(&mut s, "COPY shared_t (id, note) FROM STDIN");
    assert_eq!(
        r_ct_tx.error_code.as_deref(),
        Some("0A000"),
        "COPY into custom table inside BEGIN must fail with 0A000, got {:?}",
        r_ct_tx
    );
    let _ = pg_simple(&mut s, "ROLLBACK");

    let r_beg2 = pg_simple(&mut s, "BEGIN");
    assert!(r_beg2.error_code.is_none());
    let r_sp_tx = pg_simple(&mut s, "COPY spans (trace_id, span_id, name) FROM STDIN");
    assert_eq!(
        r_sp_tx.error_code.as_deref(),
        Some("0A000"),
        "COPY into spans inside BEGIN must fail with 0A000, got {:?}",
        r_sp_tx
    );
    let _ = pg_simple(&mut s, "ROLLBACK");

    // 2. Explicit non-default database qualifier MUST NOT fall back to a legacy default table.
    let r_other = pg_simple(&mut s, "COPY otherdb.legacy_only (id, note) FROM STDIN");
    assert_eq!(
        r_other.error_code.as_deref(),
        Some("42P01"),
        "COPY otherdb.legacy_only must fail with 42P01 instead of writing into default legacy table"
    );

    // 3. When both custom `shared_t` and legacy `shared_t` exist in default, COPY resolves custom
    //    table FIRST (matching SQL INSERT).
    let q = b"COPY shared_t (id, note) FROM STDIN\0";
    pg_write_msg(&mut s, b'Q', q);
    let (tag, _) = pg_read_msg(&mut s);
    assert_eq!(tag, b'G', "expected CopyInResponse");
    pg_write_msg(&mut s, b'd', b"77\tfrom_copy\n");
    pg_write_msg(&mut s, b'c', &[]);
    let mut saw_done = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'C' {
            saw_done = String::from_utf8_lossy(&b).contains("COPY 1");
        } else if t == b'E' {
            panic!("unexpected copy error: {}", pg_extract_err_field(&b, b'M'));
        } else if t == b'Z' {
            break;
        }
    }
    assert!(saw_done);
    let ct_rows = db
        .custom_tables()
        .read_rows_filtered("shared_t", &[], None, None)
        .expect("custom shared_t rows");
    assert_eq!(ct_rows.len(), 1, "COPY must target custom table first like INSERT");
    assert_eq!(ct_rows[0].get("id"), Some(&JsonValue::Int(77)));
}

#[test]
fn level1_sql_gates_user_pg_catalog_db_and_collate_alias_compat() {
    let dir = TempDir::new("l1_gates_pg_db");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // User database named `pg_catalog` with a real physical table `pg_type` must NOT be shadowed
    // by the virtual catalog.
    db.query("CREATE DATABASE pg_catalog").unwrap();
    db.query(
        "CREATE TABLE pg_catalog.pg_type (oid Int64, typname String) ENGINE = MergeTree() ORDER BY oid",
    )
    .unwrap();
    db.query("INSERT INTO pg_catalog.pg_type (oid, typname) VALUES (99999, 'user_owned_row')")
        .unwrap();
    let user_rows = db
        .query("SELECT oid, typname FROM pg_catalog.pg_type")
        .unwrap();
    assert_eq!(user_rows.rows.len(), 1);
    assert_eq!(user_rows.rows[0][0], JsonValue::Int(99999));
    assert_eq!(
        user_rows.rows[0][1],
        JsonValue::String("user_owned_row".into())
    );

    // Unknown `pg_catalog.*` and `information_schema.*` names must return NotFound (no catch-all).
    assert!(
        db.query("SELECT * FROM pg_catalog.definitely_not_a_catalog_view")
            .is_err()
    );
    assert!(
        db.query("SELECT * FROM information_schema.definitely_not_a_view")
            .is_err()
    );

    // `SELECT x collate FROM t` must treat `collate` as the column alias, NOT consume `FROM`.
    db.query("CREATE TABLE col_alias_t (x Int64) ENGINE = MergeTree() ORDER BY x")
        .unwrap();
    db.query("INSERT INTO col_alias_t VALUES (42)").unwrap();
    let alias_res = db.query("SELECT x collate FROM col_alias_t").unwrap();
    assert_eq!(alias_res.columns, vec!["collate".to_string()]);
    assert_eq!(alias_res.rows, vec![vec![JsonValue::Int(42)]]);

    // ClickHouse `any()` inside a nested subquery HAVING inside WHERE, and with a scalar Cast
    // operand, must NOT be hijacked into PG quantified array comparison.
    db.query("CREATE TABLE outer_t (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE inner_u (k Int64, v Int64) ENGINE = MergeTree() ORDER BY k")
        .unwrap();
    db.query("INSERT INTO outer_t VALUES (1), (2)").unwrap();
    db.query("INSERT INTO inner_u VALUES (1, 10), (1, 20), (2, 5)")
        .unwrap();
    let sub_any = db
        .query(
            "SELECT id FROM outer_t WHERE id IN (SELECT k FROM inner_u GROUP BY k HAVING max(v) > any(v))",
        )
        .unwrap();
    assert_eq!(
        sub_any.rows,
        vec![vec![JsonValue::Int(1)]],
        "nested subquery HAVING max(v) > any(v) must preserve ClickHouse any() aggregate"
    );
    let cast_any = db
        .query("SELECT max(v) > any(CAST(v AS Int64)) FROM inner_u")
        .unwrap();
    assert_eq!(cast_any.rows.len(), 1);
    assert_ne!(cast_any.rows[0][0], JsonValue::Null);

    // PGwire Describe on `$1::timestamp(3)` must announce OID 1114 (timestamp), not 25 (text).
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);
    let (param_oids, _) = pg_describe_stmt(&mut s, "ts3_stmt", "SELECT $1::timestamp(3)");
    assert_eq!(
        param_oids,
        vec![1114u32],
        "$1::timestamp(3) must describe as timestamp OID 1114"
    );

    // Level-1 replicated-apply parity checks:
    // - CAST('[1,2]' AS Array(Int64)) parses JSON array text to [1, 2]
    // - x::Int64[], pg_catalog.lower('A'), getSetting('readonly'), to_regtype('int4') refused
    // - toTypeName(toUInt8(1)) and toTypeName(revision()) return dev UInt64 / Int64
    let _l1 = ApplyLevelScope::enter(1);
    let l1_cast = db
        .query("SELECT CAST('[1,2]' AS Array(Int64)) AS arr")
        .unwrap();
    assert_eq!(
        l1_cast.rows[0][0],
        JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2)]),
        "level-1 Array CAST must keep dev JSON-array parsing"
    );
    assert!(
        db.query("SELECT '[1,2]'::Int64[]").is_err(),
        "level-1 must refuse T[] array cast syntax"
    );
    assert!(
        db.query("SELECT pg_catalog.lower('A')").is_err(),
        "level-1 must refuse pg_catalog.fn() prefix"
    );
    assert!(
        db.query("SELECT getSetting('readonly')").is_err(),
        "level-1 must refuse getSetting()"
    );
    assert!(
        db.query("SELECT to_regtype('int4')").is_err(),
        "level-1 must refuse to_regtype()"
    );
    let l1_tn = db
        .query("SELECT toTypeName(toUInt8(1)), toTypeName(revision())")
        .unwrap();
    assert_eq!(l1_tn.rows[0][0], JsonValue::String("UInt64".into()));
    assert_eq!(l1_tn.rows[0][1], JsonValue::String("Int64".into()));

    // Level-1 annotation POST keeps level-1 canonical behavior (no raw metadata).
    let ann_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/annotations".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: br#"{"trace_id":"l1-raw-trace","name":"quality","score":1.0}"#.to_vec(),
    };
    let ann_resp = handle_request(&db, &ann_req);
    assert_eq!(ann_resp.status, 201);
    let ann_v = json::parse(&String::from_utf8_lossy(&ann_resp.body)).unwrap();
    let l1_tid = ann_v.get("trace_id").and_then(|v| v.as_str()).unwrap();
    assert_eq!(
        l1_tid.len(),
        32,
        "level-1 annotation POST must keep canonical 32-hex trace_id without raw metadata"
    );
    drop(_l1);

    // Direct / level-2 vectors/build with empty trace_id/span_id stores deterministic ZERO IDs.
    let vbuild_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/vectors/build".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: br#"{"items":[{"trace_id":"","span_id":"","tenant_id":"t0","vector":[1.0,0.0,0.0,0.0]}]}"#.to_vec(),
    };
    let vbuild_resp = handle_request(&db, &vbuild_req);
    assert_eq!(vbuild_resp.status, 200);
    let vsearch_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/vectors/search".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: br#"{"vector":[1.0,0.0,0.0,0.0],"k":1}"#.to_vec(),
    };
    let vsearch_resp = handle_request(&db, &vsearch_req);
    assert_eq!(vsearch_resp.status, 200);
    let vs = json::parse(&String::from_utf8_lossy(&vsearch_resp.body)).unwrap();
    let hit0 = &vs.get("hits").unwrap().as_array().unwrap()[0];
    assert_eq!(
        hit0.get("trace_id").and_then(|v| v.as_str()),
        Some("00000000000000000000000000000000")
    );
    assert_eq!(
        hit0.get("span_id").and_then(|v| v.as_str()),
        Some("0000000000000000")
    );
}

#[test]
fn arrow_parquet_join_qualified_types_and_tuple_object_preservation() {
    let dir = TempDir::new("arrow_join_tuple_obj");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query("CREATE TABLE join_a (k Int64, flag Bool) ENGINE = MergeTree() ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE join_b (k Int64, flag Int64) ENGINE = MergeTree() ORDER BY k")
        .unwrap();
    db.query("INSERT INTO join_a VALUES (1, false)").unwrap();
    db.query("INSERT INTO join_b VALUES (1, 5)").unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // JOIN projection where `a.flag` is Bool and `b.flag` is Int64 must keep each table's type!
    let (st_join, _, arrow_bytes) = send_http(
        &addr,
        "POST",
        "/api/v1/arrow/query",
        br#"{"sql":"SELECT a.k AS k, a.flag AS a_flag, b.flag AS b_flag FROM join_a a JOIN join_b b ON a.k = b.k"}"#,
    );
    assert_eq!(st_join, 200, "JOIN Arrow IPC failed: {}", String::from_utf8_lossy(&arrow_bytes));
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(arrow_bytes), None).unwrap();
    let schema = reader.schema();
    assert_eq!(schema.field(1).data_type(), &DataType::Boolean);
    assert_eq!(schema.field(2).data_type(), &DataType::Int64);
    let batches: Vec<RecordBatch> = reader.map(|b| b.unwrap()).collect();
    assert!(!batches[0].column(1).as_boolean().value(0));
    assert_eq!(
        batches[0]
            .column(2)
            .as_primitive::<arrow_array::types::Int64Type>()
            .value(0),
        5
    );

    // Tuple column containing an arbitrary JSON object whose keys don't match `_1, _2` must NOT
    // be exported as an all-NULL struct — it must fall back to Utf8 JSON text preserving keys!
    db.query(
        "CREATE TABLE tup_obj_t (id Int64, payload Tuple(Int64, String)) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    let mut obj = BTreeMap::new();
    obj.insert("foo".to_string(), JsonValue::Int(123));
    obj.insert("bar".to_string(), JsonValue::String("keep_me".into()));
    let mut row = BTreeMap::new();
    row.insert("id".to_string(), JsonValue::Int(1));
    row.insert("payload".to_string(), JsonValue::Object(obj));
    db.custom_tables().insert_rows("tup_obj_t", vec![row]).unwrap();

    let (st_tup, _, tarrow) = send_http(
        &addr,
        "POST",
        "/api/v1/arrow/query",
        br#"{"sql":"SELECT id, payload FROM tup_obj_t"}"#,
    );
    assert_eq!(st_tup, 200, "Tuple object Arrow IPC failed: {}", String::from_utf8_lossy(&tarrow));
    let treader = ArrowIpcStreamReader::try_new(Cursor::new(tarrow), None).unwrap();
    assert_eq!(
        treader.schema().field(1).data_type(),
        &DataType::Utf8,
        "arbitrary JSON object in Tuple column must fall back to Utf8 instead of all-NULL Struct"
    );
    let tbatches: Vec<RecordBatch> = treader.map(|b| b.unwrap()).collect();
    let payload_txt = tbatches[0].column(1).as_string::<i32>().value(0);
    assert!(payload_txt.contains("keep_me") && payload_txt.contains("123"));
}

#[test]
fn pgjdbc_and_sqlalchemy_exact_reflection_queries_over_pgwire() {
    let dir = TempDir::new("pgjdbc_sa_exact");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query(
        "CREATE TABLE bi_orders (id Int64, note Nullable(String), status String DEFAULT 'open') ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE reflection_repro (id Int64, label String) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);

    // 1. Exact pgjdbc DatabaseMetaData.getColumns query asserting attnotnull and adsrc!
    let pgjdbc_cols_sql = "SELECT * FROM (\
        SELECT n.nspname, c.relname, a.attname, a.atttypid, a.attnotnull, a.attnum, \
               pg_catalog.pg_get_expr(def.adbin, def.adrelid) AS adsrc, \
               t.typname \
        FROM pg_catalog.pg_namespace n \
        JOIN pg_catalog.pg_class c ON (c.relnamespace = n.oid) \
        JOIN pg_catalog.pg_attribute a ON (a.attrelid = c.oid) \
        JOIN pg_catalog.pg_type t ON (a.atttypid = t.oid) \
        LEFT JOIN pg_catalog.pg_attrdef def ON (a.attrelid = def.adrelid AND a.attnum = def.adnum) \
        WHERE c.relname = 'bi_orders' AND n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped \
        ORDER BY a.attnum\
    ) c";
    let r_cols = pg_simple(&mut s, pgjdbc_cols_sql);
    assert!(
        r_cols.error_code.is_none(),
        "pgjdbc getColumns failed: {:?}",
        r_cols
    );
    assert_eq!(r_cols.rows.len(), 3);
    // id: NOT NULL (attnotnull = true), no default
    assert_eq!(pg_cell_text(&r_cols.rows[0][2]).as_deref(), Some("id"));
    assert_eq!(pg_cell_text(&r_cols.rows[0][4]).as_deref(), Some("t"));
    // note: Nullable (attnotnull = false)
    assert_eq!(pg_cell_text(&r_cols.rows[1][2]).as_deref(), Some("note"));
    assert_eq!(pg_cell_text(&r_cols.rows[1][4]).as_deref(), Some("f"));
    // status: NOT NULL, adsrc = 'open'
    assert_eq!(pg_cell_text(&r_cols.rows[2][2]).as_deref(), Some("status"));
    assert_eq!(pg_cell_text(&r_cols.rows[2][4]).as_deref(), Some("t"));
    assert!(
        pg_cell_text(&r_cols.rows[2][6])
            .as_deref()
            .is_some_and(|v| v.contains("open")),
        "expected default expression 'open' in adsrc, got {:?}",
        pg_cell_text(&r_cols.rows[2][6])
    );

    // 2. Exact pgjdbc multi-table DatabaseMetaData.getTables query!
    let pgjdbc_tables_sql = "SELECT NULL AS TABLE_CAT, n.nspname AS TABLE_SCHEM, c.relname AS TABLE_NAME, \
        CASE n.nspname ~ '^pg_' OR n.nspname = 'information_schema' \
            WHEN true THEN 'SYSTEM TABLE' ELSE 'TABLE' END AS TABLE_TYPE \
        FROM pg_catalog.pg_namespace n, pg_catalog.pg_class c \
        WHERE c.relnamespace = n.oid AND n.nspname = 'public' AND c.relkind IN ('r','v','m') \
        ORDER BY TABLE_NAME";
    let r_tbls = pg_simple(&mut s, pgjdbc_tables_sql);
    assert!(
        r_tbls.error_code.is_none(),
        "pgjdbc getTables failed: {:?}",
        r_tbls
    );
    let names: Vec<String> = r_tbls
        .rows
        .iter()
        .filter_map(|r| pg_cell_text(&r[2]))
        .collect();
    assert!(names.contains(&"bi_orders".to_string()));
    assert!(names.contains(&"reflection_repro".to_string()));

    // 3. Exact SQLAlchemy 2 get_table_names + get_columns queries!
    let sa_tables_sql = "SELECT pg_class.relname FROM pg_class \
        JOIN pg_namespace ON pg_namespace.oid = pg_class.relnamespace \
        WHERE pg_class.relkind = ANY (ARRAY['r', 'p']) \
        AND pg_namespace.nspname = 'public'";
    let r_sa_tbls = pg_simple(&mut s, sa_tables_sql);
    assert!(
        r_sa_tbls.error_code.is_none(),
        "SQLAlchemy get_table_names failed: {:?}",
        r_sa_tbls
    );
    let sa_names: Vec<String> = r_sa_tbls
        .rows
        .iter()
        .filter_map(|r| pg_cell_text(&r[0]))
        .collect();
    assert!(sa_names.contains(&"reflection_repro".to_string()));

    let sa_cols_sql = "SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), \
        a.attnotnull, pg_catalog.pg_get_expr(d.adbin, d.adrelid) \
        FROM pg_catalog.pg_attribute a \
        JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
        LEFT JOIN pg_catalog.pg_attrdef d ON a.attrelid = d.adrelid AND a.attnum = d.adnum \
        WHERE n.nspname = 'public' AND c.relname = 'reflection_repro' AND a.attnum > 0 \
        ORDER BY a.attnum";
    let r_sa_cols = pg_simple(&mut s, sa_cols_sql);
    assert!(
        r_sa_cols.error_code.is_none(),
        "SQLAlchemy get_columns failed: {:?}",
        r_sa_cols
    );
    let sa_col_names: Vec<String> = r_sa_cols
        .rows
        .iter()
        .filter_map(|r| pg_cell_text(&r[0]))
        .collect();
    assert_eq!(sa_col_names, vec!["id".to_string(), "label".to_string()]);
}

#[test]
fn multiraft_coordinator_rejects_oversized_span_ts_and_preserves_u64_max_json_each_row() {
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{
        parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    // 1. Public `TrajectDb::ingest_spans_dedup` must reject timestamps > i64::MAX.
    let dir_local = TempDir::new("dedup_i64_max");
    let db_local = TrajectDb::open(DbConfig::new(&dir_local.0)).unwrap();
    let bad_span = trajectdb::Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "bad_dedup".into(),
        start_ns: (i64::MAX as u64) + 1,
        ..Default::default()
    };
    assert!(
        db_local.ingest_spans_dedup(vec![bad_span]).is_err(),
        "public ingest_spans_dedup must reject start_ns > i64::MAX"
    );

    // 2. Direct Multi-Raft coordinator (open auth AND admin-key-only) must reject
    //    `start_ns = 9223372036854775808` before acknowledgement and never store it negative,
    //    and preserve `u64::MAX` on HTTP JSONEachRow custom-table inserts!
    let dir = TempDir::new("mr_coord_ts_u64");
    let mut cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", dir.0.join("mr_1"));
    cfg.heartbeat_ms = 25;
    cfg.election_timeout_ms = 120;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.0.join("db_1"))).unwrap());
    node.add_shard(0, HashMap::new(), Arc::clone(&db), None)
        .unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if node
            .shard_status(0)
            .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(node
        .shard_status(0)
        .is_ok_and(|s| s.role == RaftRole::Leader));

    let sh_http = spawn_server_with_config(
        (*db).clone(),
        HttpServerConfig::new("127.0.0.1:0"),
    )
    .unwrap();
    let mut topo = HashMap::new();
    topo.insert(
        0u32,
        vec![ShardReplicaEndpoint {
            node_id: 1,
            shard_id: 0,
            raft_addr: node.addr().to_string(),
            http_addr: sh_http.addr.clone(),
        }],
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(topo, None, "localhost"));
    let ring = parse_shard_spec(&format!("0=http://{}", sh_http.addr)).unwrap();

    // Test both open-auth and admin-key-only Multi-Raft coordinators
    for admin_key in [None, Some("coord-admin-secret")] {
        let mut ccfg =
            CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router));
        if let Some(k) = admin_key {
            let keys = vec![k.to_string()];
            ccfg = ccfg.with_api_keys(&keys).with_admin_api_keys(&keys);
        }
        let coord = spawn_coordinator_with_config(ring.clone(), ccfg).unwrap();
        let headers: Vec<(&str, &str)> = match admin_key {
            Some(k) => vec![("X-API-Key", k)],
            None => Vec::new(),
        };
        let (status, body) = http_raw_post(
            &coord.addr,
            "/api/v1/spans",
            &headers,
            br#"{"trace_id":"11111111111111111111111111111111","span_id":"2222222222222222","name":"bad_ts","start_ns":9223372036854775808,"end_ns":9223372036854775808}"#,
        );
        assert_eq!(
            status, 400,
            "Multi-Raft coordinator (admin_key={admin_key:?}) must reject start_ns > i64::MAX before ack, got {status}: {body}"
        );
    }
    let span_cnt = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(span_cnt.rows[0][0], JsonValue::Int(0));

    // Also verify Multi-Raft coordinator HTTP JSONEachRow preserves `u64::MAX`!
    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE mr_u64 (id UInt64) ENGINE = MergeTree() ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router)),
    )
    .unwrap();
    let (st_ins, body_ins) = http_raw_post(
        &coord.addr,
        "/?query=INSERT%20INTO%20mr_u64%20FORMAT%20JSONEachRow",
        &[],
        br#"{"id":18446744073709551615}"#,
    );
    assert_eq!(st_ins, 200, "coord JSONEachRow u64::MAX failed: {body_ins}");
    let qres = db.query("SELECT toString(id) FROM mr_u64").unwrap();
    assert_eq!(
        qres.rows,
        vec![vec![JsonValue::String("18446744073709551615".into())]]
    );
}

fn http_raw_post(addr: &str, path: &str, extra_headers: &[(&str, &str)], body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let txt = String::from_utf8_lossy(&resp).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = txt
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_part)
}

fn pg_connect_with_db(addr: &str, user: &str, database: &str, password: Option<&str>) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes());
    for (k, v) in [("user", user), ("database", database)] {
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

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => {
                if body.len() >= 4 {
                    let auth_type = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    if auth_type == 3 {
                        let pw = password.unwrap_or("");
                        let mut p = pw.as_bytes().to_vec();
                        p.push(0);
                        pg_write_msg(&mut s, b'p', &p);
                        s.flush().unwrap();
                    }
                }
            }
            b'S' | b'K' => {}
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

// ============================================================================
// 12. Round 4 regression tests: COPY active_database & Describe('P'),
//     pg_roles non-superuser + psql 15 \du (pg_auth_members), branch event
//     reopen > i64::MAX, coordinator scores JSONEachRow numeric value,
//     O(d) nested any() parse, Describe('S') int_col + $1(float8)/GREATEST,
//     Arrow DateTime64(3) epoch-ns scaling, and dictGetUInt8/32 non-truncation
// ============================================================================

#[test]
fn pgwire_copy_active_database_and_extended_describe_portal() {
    let dir = TempDir::new("pg_copy_active_db_desc_p");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query("CREATE TABLE copy_legacy_repro (id INT, label TEXT)")
        .unwrap();
    db.query("CREATE DATABASE copy_custom_db").unwrap();
    db.query(
        "CREATE TABLE copy_custom_db.scoped_ct (id Int64, label String) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();

    // 1. Connect with startup dbname=postgres (NOT trajectdb/default): COPY must still resolve
    //    default legacy table identically to SQL INSERT.
    let mut s = pg_connect_with_db(&pg.addr, "trajectdb", "postgres", None);
    pg_write_msg(
        &mut s,
        b'Q',
        b"COPY copy_legacy_repro (id, label) FROM STDIN\0",
    );
    let (tag, _) = pg_read_msg(&mut s);
    assert_eq!(tag, b'G', "expected CopyInResponse with startup dbname=postgres");
    pg_write_msg(&mut s, b'd', b"1\talpha\n2\tbeta\n");
    pg_write_msg(&mut s, b'c', &[]);
    let mut saw_copy_2 = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'C' {
            saw_copy_2 = String::from_utf8_lossy(&b).contains("COPY 2");
        } else if t == b'E' {
            panic!("unexpected copy error: {}", pg_extract_err_field(&b, b'M'));
        } else if t == b'Z' {
            break;
        }
    }
    assert!(saw_copy_2);
    let leg_rows = db.query("SELECT id, label FROM copy_legacy_repro ORDER BY id").unwrap();
    assert_eq!(leg_rows.rows.len(), 2);

    // 2. USE copy_custom_db + Extended Query Parse -> Bind -> Describe('P') -> Execute -> Sync
    //    (exact libpq PQsendQueryParams / psycopg cur.copy flow).
    let r_use = pg_simple(&mut s, "USE copy_custom_db");
    assert!(r_use.error_code.is_none(), "USE failed: {:?}", r_use);

    let mut parse = Vec::new();
    parse.extend_from_slice(b"copy_stmt\0");
    parse.extend_from_slice(b"COPY scoped_ct (id, label) FROM STDIN\0");
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'P', &parse);

    let mut bind = Vec::new();
    bind.extend_from_slice(b"copy_portal\0");
    bind.extend_from_slice(b"copy_stmt\0");
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'B', &bind);

    pg_write_msg(&mut s, b'D', b"Pcopy_portal\0");
    let mut exec = Vec::new();
    exec.extend_from_slice(b"copy_portal\0");
    exec.extend_from_slice(&0i32.to_be_bytes());
    pg_write_msg(&mut s, b'E', &exec);
    pg_write_msg(&mut s, b'H', &[]); // Flush so server sends ParseComplete, BindComplete, NoData, CopyInResponse
    s.flush().unwrap();

    let mut saw_no_data = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'1' | b'2' => {}
            b'n' => saw_no_data = true,
            b'G' => break,
            b'E' => panic!(
                "Describe('P')/Execute on COPY FROM STDIN must not error: {}",
                pg_extract_err_field(&b, b'M')
            ),
            _ => {}
        }
    }
    assert!(saw_no_data, "Describe('P') must return NoData ('n') for COPY FROM STDIN");

    pg_write_msg(&mut s, b'd', b"99\tfrom_ext_desc_p\n");
    pg_write_msg(&mut s, b'c', &[]);
    pg_write_msg(&mut s, b'S', &[]);
    s.flush().unwrap();

    let mut saw_ext_done = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'C' {
            saw_ext_done = String::from_utf8_lossy(&b).contains("COPY 1");
        } else if t == b'E' {
            panic!("extended COPY error: {}", pg_extract_err_field(&b, b'M'));
        } else if t == b'Z' {
            break;
        }
    }
    assert!(saw_ext_done);
    let scoped_res = db
        .query("SELECT id, label FROM copy_custom_db.scoped_ct")
        .unwrap();
    assert_eq!(
        scoped_res.rows,
        vec![vec![
            JsonValue::Int(99),
            JsonValue::String("from_ext_desc_p".into())
        ]]
    );
}

#[test]
fn pgwire_delegated_pg_roles_non_superuser_and_psql15_du_query() {
    let dir = TempDir::new("pg_roles_du");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.set_api_key(vec!["adm_du_key".into()]).unwrap();
    db.create_role(RoleDef {
        role_name: "analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("secret".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let mut cfg_pg = PgWireConfig::new("127.0.0.1:0");
    cfg_pg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), cfg_pg).unwrap();
    let mut s = pg_connect_with_db(&pg.addr, "analyst", "trajectdb", Some("secret"));

    // Delegated JOIN against pg_roles & pg_auth_members (exact psql 15 \du shape) must
    // succeed and report rolsuper = false ('f') for non-superuser `analyst`.
    let du_sql = "SELECT r.rolname, r.rolsuper, r.rolinherit, r.rolcreaterole, r.rolcreatedb, \
        r.rolcanlogin, r.rolconnlimit, r.rolvaliduntil, r.rolreplication, r.rolbypassrls, \
        b.rolname AS member_of \
        FROM pg_catalog.pg_roles r \
        LEFT JOIN pg_catalog.pg_auth_members m ON m.member = r.oid \
        LEFT JOIN pg_catalog.pg_roles b ON m.roleid = b.oid \
        WHERE r.rolname !~ '^pg_' \
        ORDER BY r.rolname";
    let res = pg_simple(&mut s, du_sql);
    assert!(
        res.error_code.is_none(),
        "psql 15 \\du query failed: {:?}",
        res
    );
    let by_role: HashMap<String, Option<String>> = res
        .rows
        .iter()
        .filter_map(|r| Some((pg_cell_text(&r[0])?, pg_cell_text(&r[1]))))
        .collect();
    assert_eq!(
        by_role.get("analyst").and_then(|v| v.as_deref()),
        Some("f"),
        "non-superuser role must report rolsuper = false in delegated pg_roles JOIN, got {:?}",
        by_role
    );
    assert_eq!(
        by_role.get("trajectdb").and_then(|v| v.as_deref()),
        Some("t"),
        "trajectdb superuser row must be present with rolsuper = true, got {:?}",
        by_role
    );
}

#[test]
fn branch_catalog_reopen_preserves_legacy_event_ts_above_i64_max() {
    let dir = TempDir::new("branch_event_ts_reopen");
    let huge_ts = (i64::MAX as u64) + 555;
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_branch("exp_ev", Some("main"), "default", "test")
            .unwrap();
        let mut sp = trajectdb::Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "branched_legacy_ev".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_001_000,
            ..Default::default()
        };
        sp.events.push(trajectdb::model::span::SpanEvent {
            name: "legacy_evt".into(),
            timestamp_ns: huge_ts,
            attributes: BTreeMap::new(),
        });
        db.write_spans_to_branch("exp_ev", "default", vec![sp])
            .unwrap();
    }

    // Reopen DB with the newly persisted lossless branch catalog JSON.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0))
            .expect("TrajectDb::open must succeed on branch catalog with event ts > i64::MAX");
        let resolved = db
            .branches
            .resolve_branch_view("exp_ev", "default", &[], &[])
            .unwrap();
        assert_eq!(resolved.spans.len(), 1);
        assert_eq!(resolved.spans[0].events[0].timestamp_ns, huge_ts);
    }

    // Also simulate a pre-upgrade legacy catalog JSON where `timestamp_ns` was saved as a
    // wrapped negative Int (`huge_ts as i64`) and verify TrajectDb::open succeeds!
    let cat_path = dir.0.join("branches").join("catalog.json");
    let raw_cat = std::fs::read_to_string(&cat_path).unwrap();
    let legacy_cat = raw_cat.replace(
        &format!("\"{huge_ts}\""),
        &(huge_ts as i64).to_string(),
    );
    assert_ne!(raw_cat, legacy_cat, "expected huge_ts string in catalog.json");
    std::fs::write(&cat_path, legacy_cat).unwrap();

    let db_legacy = TrajectDb::open(DbConfig::new(&dir.0))
        .expect("TrajectDb::open must succeed on legacy negative Int event ts in catalog.json");
    let resolved2 = db_legacy
        .branches
        .resolve_branch_view("exp_ev", "default", &[], &[])
        .unwrap();
    assert_eq!(resolved2.spans.len(), 1);
    assert_eq!(resolved2.spans[0].events[0].timestamp_ns, huge_ts);
}

#[test]
fn parser_deep_nested_any_is_linear_and_pgwire_describe_float8_and_greatest() {
    // 1. 40-deep nested `SELECT 1 = any(1 = any(...))` must parse in linear O(d) time (< 500ms).
    let mut expr = "x".to_string();
    for _ in 0..40 {
        expr = format!("1 = any({expr})");
    }
    let deep_sql = format!("SELECT {expr} FROM t");
    let t0 = std::time::Instant::now();
    let parsed = trajectdb::query::parser::parse_query(&deep_sql);
    let elapsed = t0.elapsed();
    assert!(
        parsed.is_ok(),
        "40-deep nested any() should parse cleanly: {:?}",
        parsed.err()
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "40-deep nested any() took {elapsed:?} (must be linear O(d), not exponential)"
    );

    // 2. PGwire Describe('S') -> Bind -> Execute on `SELECT id + $1` with client-declared float8
    //    param (`1.5`) and `SELECT id + GREATEST(1.5, 2.5)` must succeed without type mismatch!
    let dir = TempDir::new("pg_desc_float_arith");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE num_arith (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO num_arith VALUES (10)").unwrap();

    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);

    // Case A: `SELECT id + $1 FROM num_arith` with client-declared OID 701 (float8) and val "1.5"
    let mut parse = Vec::new();
    parse.extend_from_slice(b"f8_stmt\0");
    parse.extend_from_slice(b"SELECT id + $1 FROM num_arith\0");
    parse.extend_from_slice(&1u16.to_be_bytes());
    parse.extend_from_slice(&701u32.to_be_bytes()); // OID_FLOAT8
    pg_write_msg(&mut s, b'P', &parse);
    pg_write_msg(&mut s, b'D', b"Sf8_stmt\0");
    pg_write_msg(&mut s, b'S', &[]);
    s.flush().unwrap();
    let mut f8_col_oids = Vec::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'T' {
            f8_col_oids = pg_parse_row_desc(&b).into_iter().map(|(_, oid, _)| oid).collect();
        } else if t == b'E' {
            panic!("Describe('S') float8 failed: {}", pg_extract_err_field(&b, b'M'));
        } else if t == b'Z' {
            break;
        }
    }
    assert_eq!(f8_col_oids, vec![701u32], "id + $1::float8 must describe as OID 701 (float8)");
    let r_f8 = pg_exec_one_param(&mut s, "f8_stmt", 0, Some(b"1.5"));
    assert!(r_f8.error_code.is_none(), "Execute float8 failed: {:?}", r_f8);
    assert_eq!(pg_cell_text(&r_f8.rows[0][0]).as_deref(), Some("11.5"));

    // Case B: `SELECT id + GREATEST(1.5, 2.5) FROM num_arith` via Describe('S') -> Bind -> Execute
    let (_, cols_g) = pg_describe_stmt(&mut s, "gr_stmt", "SELECT id + GREATEST(1.5, 2.5) FROM num_arith");
    assert_eq!(cols_g.len(), 1);
    let mut bind = Vec::new();
    bind.push(0);
    bind.extend_from_slice(b"gr_stmt\0");
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'B', &bind);
    let mut exec = vec![0];
    exec.extend_from_slice(&0i32.to_be_bytes());
    pg_write_msg(&mut s, b'E', &exec);
    pg_write_msg(&mut s, b'S', &[]);
    s.flush().unwrap();
    let mut got_row = None;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'D' {
            got_row = Some(pg_parse_data_row(&b));
        } else if t == b'E' {
            panic!(
                "Execute on id + GREATEST(1.5, 2.5) failed: {}",
                pg_extract_err_field(&b, b'M')
            );
        } else if t == b'Z' {
            break;
        }
    }
    assert_eq!(
        got_row.as_ref().and_then(|r| pg_cell_text(&r[0])).as_deref(),
        Some("12.5")
    );
}

#[test]
fn arrow_datetime64_int_ns_scaling_dict_get_non_truncation_and_coord_scores_num() {
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{
        parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    let dir = TempDir::new("arrow_dt64_dict_scores");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // 1. Stored epoch-nanosecond integer in DateTime64(3) (exact Native TCP storage representation)
    //    must scale to 1_704_067_200_123 ms (2024-01-01T00:00:00.123Z) in Arrow IPC!
    db.query("CREATE TABLE dt64_ns_t (id Int64, ts DateTime64(3)) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let mut row = BTreeMap::new();
    row.insert("id".to_string(), JsonValue::Int(1));
    row.insert("ts".to_string(), JsonValue::Int(1_704_067_200_123_000_000));
    db.custom_tables().insert_rows("dt64_ns_t", vec![row]).unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st_ipc, _, ipc_bytes) = send_http(
        &srv.addr,
        "POST",
        "/api/v1/arrow/query",
        br#"{"sql":"SELECT id, ts FROM dt64_ns_t"}"#,
    );
    assert_eq!(st_ipc, 200, "Arrow IPC failed: {}", String::from_utf8_lossy(&ipc_bytes));
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_bytes), None).unwrap();
    assert!(matches!(
        reader.schema().field(1).data_type(),
        DataType::Timestamp(TimeUnit::Millisecond, _)
    ));
    let batches: Vec<RecordBatch> = reader.map(|b| b.unwrap()).collect();
    let ms_val = batches[0]
        .column(1)
        .as_primitive::<arrow_array::types::TimestampMillisecondType>()
        .value(0);
    assert_eq!(
        ms_val, 1_704_067_200_123,
        "epoch-ns Int in DateTime64(3) must export as exact 1704067200123 ms"
    );

    // 2. dictGetUInt8 / dictGetUInt32 on UInt64 dictionary attributes > 255 / u32::MAX must NOT
    //    truncate in ClickHouse HTTP FORMAT Native!
    db.query("CREATE TABLE dict_src (k UInt64, a UInt64, b UInt64) ENGINE = MergeTree() ORDER BY k")
        .unwrap();
    db.query("INSERT INTO dict_src VALUES (1, 300, 5000000000)").unwrap();
    db.query(
        "CREATE DICTIONARY d_nt (k UInt64, a UInt64 DEFAULT 0, b UInt64 DEFAULT 0) \
         PRIMARY KEY k SOURCE(TRAJECTDB(TABLE 'dict_src')) LAYOUT(HASHED()) LIFETIME(0)",
    )
    .unwrap();
    let (st_nat, _, nat_bytes) = send_http(
        &srv.addr,
        "POST",
        "/?query=SELECT%20dictGetUInt8(%27d_nt%27,%20%27a%27,%201)%20AS%20v8,%20dictGetUInt32(%27d_nt%27,%20%27b%27,%201)%20AS%20v32%20FORMAT%20Native",
        b"",
    );
    assert_eq!(st_nat, 200, "HTTP Native dictGet failed: {}", String::from_utf8_lossy(&nat_bytes));
    let mut cur = Cursor::new(nat_bytes.as_slice());
    let ncols = read_varint(&mut cur).unwrap();
    let nrows = read_varint(&mut cur).unwrap();
    assert_eq!((ncols, nrows), (2, 1));
    let c0_name = read_ch_string(&mut cur, 1024).unwrap();
    let c0_type = read_ch_string(&mut cur, 1024).unwrap();
    let mut b0 = [0u8; 8];
    cur.read_exact(&mut b0).unwrap();
    let v8 = u64::from_le_bytes(b0);
    let c1_name = read_ch_string(&mut cur, 1024).unwrap();
    let c1_type = read_ch_string(&mut cur, 1024).unwrap();
    let mut b1 = [0u8; 8];
    cur.read_exact(&mut b1).unwrap();
    let v32 = u64::from_le_bytes(b1);
    assert_eq!((c0_name.as_str(), c0_type.as_str(), v8), ("v8", "UInt64", 300));
    assert_eq!(
        (c1_name.as_str(), c1_type.as_str(), v32),
        ("v32", "UInt64", 5_000_000_000)
    );

    // 3. Coordinator `INSERT INTO scores FORMAT JSONEachRow` with numeric `value: 10000000000000000000`
    //    must store numeric `value_num` (NOT categorical `value_cat`)!
    let dir_c = TempDir::new("coord_scores_big_num");
    let mut cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", dir_c.0.join("mr_1"));
    cfg.heartbeat_ms = 25;
    cfg.election_timeout_ms = 120;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let db_c = Arc::new(TrajectDb::open(DbConfig::new(dir_c.0.join("db_1"))).unwrap());
    node.add_shard(0, HashMap::new(), Arc::clone(&db_c), None)
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if node
            .shard_status(0)
            .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let sh_http_c = spawn_server_with_config(
        (*db_c).clone(),
        HttpServerConfig::new("127.0.0.1:0"),
    )
    .unwrap();
    let mut topo = HashMap::new();
    topo.insert(
        0u32,
        vec![ShardReplicaEndpoint {
            node_id: 1,
            shard_id: 0,
            raft_addr: node.addr().to_string(),
            http_addr: sh_http_c.addr.clone(),
        }],
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(topo, None, "localhost"));
    let ring = parse_shard_spec(&format!("0=http://{}", sh_http_c.addr)).unwrap();
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .unwrap();
    let (st_sc, body_sc) = http_raw_post(
        &coord.addr,
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &[],
        br#"{"trace_id":"11111111111111111111111111111111","name":"big_metric","value":10000000000000000000}"#,
    );
    assert_eq!(st_sc, 200, "coord scores JSONEachRow failed: {body_sc}");
    let sc_res = db_c
        .query("SELECT value_num, value_cat FROM scores WHERE name = 'big_metric'")
        .unwrap();
    assert_eq!(sc_res.rows.len(), 1);
    assert!(
        matches!(sc_res.rows[0][0], JsonValue::Float(f) if f > 9e18),
        "expected numeric value_num, got {:?}",
        sc_res.rows[0]
    );
    assert_eq!(
        sc_res.rows[0][1],
        JsonValue::Null,
        "numeric score value must not be coerced to categorical value_cat"
    );

    // 4. Coordinator custom-table JSONEachRow with UInt64 + Dynamic sibling columns must preserve
    //    u64::MAX in `u` WITHOUT rewriting large integers in `dyn_col` into JSON strings!
    db_c.query(
        "CREATE TABLE coord_mixed_u64 (id Int64, u UInt64, dyn_col Dynamic) \
         ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    let (st_cm, body_cm) = http_raw_post(
        &coord.addr,
        "/?query=INSERT%20INTO%20coord_mixed_u64%20FORMAT%20JSONEachRow",
        &[],
        br#"{"id":1,"u":18446744073709551615,"dyn_col":10000000000000000000}"#,
    );
    assert_eq!(st_cm, 200, "coord mixed u64 JSONEachRow failed: {body_cm}");
    let cm_res = db_c
        .query("SELECT toString(u), dyn_col FROM coord_mixed_u64 WHERE id = 1")
        .unwrap();
    assert_eq!(cm_res.rows.len(), 1);
    assert_eq!(
        cm_res.rows[0][0],
        JsonValue::String("18446744073709551615".into()),
        "coordinator UInt64 column must preserve exact u64::MAX"
    );
    assert!(
        !matches!(cm_res.rows[0][1], JsonValue::String(_)),
        "coordinator Dynamic sibling column must stay numeric, not String: {:?}",
        cm_res.rows[0][1]
    );
}

// ============================================================================
// 13. Round 5 regression tests: COPY pipelined Sync + text escapes + options +
//     tx refusal, OPERATOR level-1 gate & deep chain safety, SpanEvent level-1
//     parity, column-scoped u64 JSONEachRow, and ::regclass RBAC visibility.
// ============================================================================

#[test]
fn pgwire_copy_pipelined_sync_single_rfq_text_escapes_unsupported_opts_and_tx_refusal() {
    let dir = TempDir::new("pg_copy_r5");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE copy_r5_ct (id Int64, label String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE copy_r5_leg (id INT PRIMARY KEY, label TEXT)")
        .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);

    // 1. Extended-protocol pipelined Parse+Bind+Describe('P')+Execute+Sync followed by
    //    CopyData+CopyDone+Sync (libpq PQsendQueryParams + PQputCopyEnd / tokio-postgres) MUST
    //    produce CommandComplete and EXACTLY ONE ReadyForQuery ('Z')!
    let mut parse = Vec::new();
    parse.extend_from_slice(b"c_pipe\0");
    parse.extend_from_slice(b"COPY copy_r5_ct (id, label) FROM STDIN\0");
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'P', &parse);

    let mut bind = Vec::new();
    bind.extend_from_slice(b"p_pipe\0");
    bind.extend_from_slice(b"c_pipe\0");
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(&mut s, b'B', &bind);

    pg_write_msg(&mut s, b'D', b"Pp_pipe\0");
    let mut exec = Vec::new();
    exec.extend_from_slice(b"p_pipe\0");
    exec.extend_from_slice(&0i32.to_be_bytes());
    pg_write_msg(&mut s, b'E', &exec);
    pg_write_msg(&mut s, b'S', &[]); // Pipelined Sync (must be ignored during CopyIn!)
    s.flush().unwrap();

    // Wait for CopyInResponse ('G')
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'G' {
            break;
        } else if t == b'E' {
            panic!("extended pipelined COPY failed: {}", pg_extract_err_field(&b, b'M'));
        }
    }

    pg_write_msg(&mut s, b'd', b"1\tpipelined_ok\n");
    pg_write_msg(&mut s, b'c', &[]);
    pg_write_msg(&mut s, b'S', &[]); // Trailing Sync after CopyDone
    s.flush().unwrap();

    let mut saw_complete = false;
    let mut rfq_count = 0usize;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'C' {
            saw_complete = String::from_utf8_lossy(&b).contains("COPY 1");
        } else if t == b'E' {
            panic!("COPY completion error: {}", pg_extract_err_field(&b, b'M'));
        } else if t == b'Z' {
            rfq_count += 1;
            break;
        }
    }
    assert!(saw_complete, "expected COPY 1 CommandComplete");
    assert_eq!(rfq_count, 1);

    // Immediately issue SELECT 1 — if a spurious second 'Z' had been emitted, pg_simple would
    // stop early on the extra 'Z' and return 0 rows!
    let probe = pg_simple(&mut s, "SELECT 1 AS ok");
    assert!(probe.error_code.is_none(), "post-COPY SELECT 1 failed: {:?}", probe);
    assert_eq!(
        probe.rows.len(),
        1,
        "extra ReadyForQuery would desync subsequent query on same connection"
    );

    // 2. Text-format COPY with octal (\101 -> 'A', \303\251 -> 'é'), hex (\x42 -> 'B'),
    //    escaped delimiter (\,) with DELIMITER ',', and backslash-newline (\ + \n)!
    let mut q_esc =
        b"COPY copy_r5_ct (id, label) FROM STDIN WITH (FORMAT text, DELIMITER ',')".to_vec();
    q_esc.push(0);
    pg_write_msg(&mut s, b'Q', &q_esc);
    s.flush().unwrap();
    let (t, _) = pg_read_msg(&mut s);
    assert_eq!(t, b'G', "expected CopyInResponse for escaped text COPY");
    pg_write_msg(
        &mut s,
        b'd',
        b"2,\\101\\x42\\303\\251\\,line1\\\nline2\n\\.\n",
    );
    pg_write_msg(&mut s, b'c', &[]);
    s.flush().unwrap();
    let mut esc_tag = String::new();
    loop {
        let (t, b) = pg_read_msg(&mut s);
        if t == b'C' {
            esc_tag = String::from_utf8_lossy(&b).trim_end_matches('\0').to_string();
        } else if t == b'E' {
            panic!("escaped text COPY failed: {}", pg_extract_err_field(&b, b'M'));
        } else if t == b'Z' {
            break;
        }
    }
    assert_eq!(esc_tag, "COPY 1");
    let esc_res = db
        .query("SELECT label FROM copy_r5_ct WHERE id = 2")
        .unwrap();
    assert_eq!(
        esc_res.rows,
        vec![vec![JsonValue::String("ABé,line1\nline2".into())]]
    );

    // 3. Unsupported COPY options (`FORCE_NULL`, `DEFAULT`) must be refused with SQLSTATE 0A000
    let r_fn = pg_simple(
        &mut s,
        "COPY copy_r5_ct (id, label) FROM STDIN WITH (FORMAT csv, FORCE_NULL (label))",
    );
    assert_eq!(
        r_fn.error_code.as_deref(),
        Some("0A000"),
        "FORCE_NULL must be rejected with 0A000: {:?}",
        r_fn
    );
    let r_def = pg_simple(
        &mut s,
        "COPY copy_r5_ct (id, label) FROM STDIN WITH (DEFAULT 'x')",
    );
    assert_eq!(
        r_def.error_code.as_deref(),
        Some("0A000"),
        "DEFAULT option must be rejected with 0A000: {:?}",
        r_def
    );

    // 4. COPY into a legacy table inside an explicit BEGIN block must also be refused with 0A000
    assert!(pg_simple(&mut s, "BEGIN").error_code.is_none());
    let r_leg_tx = pg_simple(&mut s, "COPY copy_r5_leg (id, label) FROM STDIN");
    assert_eq!(
        r_leg_tx.error_code.as_deref(),
        Some("0A000"),
        "COPY into legacy table inside BEGIN must return 0A000: {:?}",
        r_leg_tx
    );
    let _ = pg_simple(&mut s, "ROLLBACK");

    // 5. Single-column COPY empty lines and bare `\r` row terminators (text + CSV):
    //    - Text `'x\n\n'` -> 2 rows (`'x'`, `''`); `'\n'` -> 1 row (`''`); `'a\rb\r'` -> 2 rows (`'a'`, `'b'`)
    //    - CSV `'a\n\nb\n'` -> 3 rows (`'a'`, `NULL`, `'b'`); `'a\n\n'` -> 2 rows (`'a'`, `NULL`);
    //      `'a\n'` control -> 1 row (`'a'`)
    db.query("CREATE TABLE copy_1c (v Nullable(String)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    let run_copy_1c = |s: &mut TcpStream, sql: &str, payload: &[u8]| -> String {
        let mut q = sql.as_bytes().to_vec();
        q.push(0);
        pg_write_msg(s, b'Q', &q);
        s.flush().unwrap();
        let (t, b) = pg_read_msg(s);
        assert_eq!(
            t,
            b'G',
            "expected CopyInResponse for `{sql}`, got {} ({})",
            t as char,
            pg_extract_err_field(&b, b'M')
        );
        pg_write_msg(s, b'd', payload);
        pg_write_msg(s, b'c', &[]);
        s.flush().unwrap();
        let mut tag = String::new();
        loop {
            let (mt, mb) = pg_read_msg(s);
            if mt == b'C' {
                tag = String::from_utf8_lossy(&mb).trim_end_matches('\0').to_string();
            } else if mt == b'E' {
                panic!("COPY `{sql}` failed: {}", pg_extract_err_field(&mb, b'M'));
            } else if mt == b'Z' {
                break;
            }
        }
        tag
    };

    assert_eq!(
        run_copy_1c(&mut s, "COPY copy_1c (v) FROM STDIN", b"x\n\n"),
        "COPY 2"
    );
    let r_t1 = db.query("SELECT v FROM copy_1c").unwrap();
    assert_eq!(
        r_t1.rows,
        vec![
            vec![JsonValue::String("x".into())],
            vec![JsonValue::String(String::new())],
        ]
    );

    db.query("DROP TABLE copy_1c").unwrap();
    db.query("CREATE TABLE copy_1c (v Nullable(String)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    assert_eq!(
        run_copy_1c(&mut s, "COPY copy_1c (v) FROM STDIN", b"\n"),
        "COPY 1"
    );
    assert_eq!(
        db.query("SELECT v FROM copy_1c").unwrap().rows,
        vec![vec![JsonValue::String(String::new())]]
    );

    db.query("DROP TABLE copy_1c").unwrap();
    db.query("CREATE TABLE copy_1c (v Nullable(String)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    assert_eq!(
        run_copy_1c(&mut s, "COPY copy_1c (v) FROM STDIN", b"a\rb\r"),
        "COPY 2"
    );
    assert_eq!(
        db.query("SELECT v FROM copy_1c").unwrap().rows,
        vec![
            vec![JsonValue::String("a".into())],
            vec![JsonValue::String("b".into())],
        ]
    );

    db.query("DROP TABLE copy_1c").unwrap();
    db.query("CREATE TABLE copy_1c (v Nullable(String)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    assert_eq!(
        run_copy_1c(
            &mut s,
            "COPY copy_1c (v) FROM STDIN WITH (FORMAT csv)",
            b"a\n\nb\n",
        ),
        "COPY 3"
    );
    assert_eq!(
        db.query("SELECT v FROM copy_1c").unwrap().rows,
        vec![
            vec![JsonValue::String("a".into())],
            vec![JsonValue::Null],
            vec![JsonValue::String("b".into())],
        ]
    );

    db.query("DROP TABLE copy_1c").unwrap();
    db.query("CREATE TABLE copy_1c (v Nullable(String)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    assert_eq!(
        run_copy_1c(
            &mut s,
            "COPY copy_1c (v) FROM STDIN WITH (FORMAT csv)",
            b"a\n\n",
        ),
        "COPY 2"
    );
    assert_eq!(
        db.query("SELECT v FROM copy_1c").unwrap().rows,
        vec![vec![JsonValue::String("a".into())], vec![JsonValue::Null]]
    );

    db.query("DROP TABLE copy_1c").unwrap();
    db.query("CREATE TABLE copy_1c (v Nullable(String)) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    assert_eq!(
        run_copy_1c(
            &mut s,
            "COPY copy_1c (v) FROM STDIN WITH (FORMAT csv)",
            b"a\n",
        ),
        "COPY 1"
    );
    assert_eq!(
        db.query("SELECT v FROM copy_1c").unwrap().rows,
        vec![vec![JsonValue::String("a".into())]]
    );
}

#[test]
fn operator_syntax_level1_refusal_deep_chain_safety_and_span_event_level1_parity() {
    // 1. Level-1 replicated apply MUST refuse `OPERATOR(pg_catalog.=)` just like dev!
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        assert!(
            trajectdb::query::parser::parse_query(
                "DELETE FROM t WHERE a OPERATOR(pg_catalog.=) 1"
            )
            .is_err(),
            "level-1 apply must reject OPERATOR(pg_catalog.=) for rolling-upgrade parity"
        );
    }

    // 2. Level-2 accepts valid `a + 1 OPERATOR(pg_catalog.=) 2`
    assert!(
        trajectdb::query::parser::parse_query(
            "SELECT * FROM t WHERE a + 1 OPERATOR(pg_catalog.=) 2"
        )
        .is_ok()
    );

    // 3. Deep chained `SELECT 1 OPERATOR(=) 1 OPERATOR(=) 1 ...` (500 repeats) must reject
    //    cleanly without stack overflow!
    let mut deep = String::from("SELECT 1");
    for _ in 0..500 {
        deep.push_str(" OPERATOR(=) 1");
    }
    let t0 = std::time::Instant::now();
    let res = trajectdb::query::parser::parse_query(&deep);
    assert!(
        res.is_err(),
        "chained OPERATOR(=) must be rejected cleanly without recursing"
    );
    assert!(t0.elapsed() < Duration::from_millis(500));

    // 4. SpanEvent::from_json level-1 parity: negative Int -> 0 and untrimmed string -> 0
    let neg_ev = json::parse(r#"{"name":"ev_neg","timestamp_ns":-5}"#).unwrap();
    let parsed_neg = trajectdb::model::span::SpanEvent::from_json(&neg_ev).unwrap();
    assert_eq!(
        parsed_neg.timestamp_ns, 0,
        "SpanEvent::from_json must match dev by mapping negative Int to 0"
    );
    let untrimmed_ev = json::parse(r#"{"name":"ev_ws","timestamp_ns":" 42 "}"#).unwrap();
    let parsed_ws = trajectdb::model::span::SpanEvent::from_json(&untrimmed_ev).unwrap();
    assert_eq!(
        parsed_ws.timestamp_ns, 0,
        "SpanEvent::from_json must match dev by not trimming numeric strings"
    );
}

#[test]
fn u64_preservation_scoped_to_u64_columns_and_regclass_role_visibility() {
    let dir = TempDir::new("u64_scope_and_regclass_rbac");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // 1. Table with UInt64 + Dynamic + Json sibling columns: single-node HTTP JSONEachRow MUST
    //    preserve u64::MAX in `u` WITHOUT rewriting large integers in `dyn_col` or `json_col`
    //    into JSON strings!
    db.query(
        "CREATE TABLE mixed_u64_cols (id Int64, u UInt64, dyn_col Dynamic, json_col Json) \
         ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st, _, body) = send_http(
        &srv.addr,
        "POST",
        "/?query=INSERT%20INTO%20mixed_u64_cols%20FORMAT%20JSONEachRow",
        br#"{"id":1,"u":18446744073709551615,"dyn_col":10000000000000000000,"json_col":{"big":10000000000000000000}}"#,
    );
    assert_eq!(st, 200, "insert failed: {}", String::from_utf8_lossy(&body));
    let q = db
        .query("SELECT toString(u), dyn_col, json_col FROM mixed_u64_cols WHERE id = 1")
        .unwrap();
    assert_eq!(q.rows.len(), 1);
    assert_eq!(
        q.rows[0][0],
        JsonValue::String("18446744073709551615".into()),
        "UInt64 column must retain exact u64::MAX"
    );
    assert!(
        !matches!(q.rows[0][1], JsonValue::String(_)),
        "Dynamic sibling column must stay numeric, not String: {:?}",
        q.rows[0][1]
    );
    let json_cell = &q.rows[0][2];
    let nested_big = match json_cell {
        JsonValue::Object(m) => m.get("big").cloned(),
        JsonValue::String(s) => json::parse(s)
            .ok()
            .and_then(|v| v.get("big").cloned()),
        _ => None,
    };
    assert!(
        !matches!(nested_big, Some(JsonValue::String(_))),
        "Json sibling column's nested large integer must stay numeric, not String: {:?}",
        json_cell
    );

    // 2. ::regclass visibility: non-admin role MUST get NULL for a table hidden from it, while
    //    admin receives the positive OID!
    db.query("CREATE TABLE public_vis_tbl (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE secret_hidden_tbl (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.set_api_key(vec!["adm_regclass_key_99".into()]).unwrap();
    let limited_key = "tdb_limited_regclass_key_99";
    let limited = RoleDef {
        role_name: "limited_regclass_role".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["public_vis_tbl".into()]),
        api_key: Some(limited_key.into()),
        created_ns: now_unix_nanos(),
    };
    db.create_role(limited).unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();

    let mut s_lim = pg_connect_as(&pg.addr, "limited_regclass_role", Some(limited_key));
    let r_hidden = pg_simple(&mut s_lim, "SELECT 'secret_hidden_tbl'::regclass AS oid");
    assert!(r_hidden.error_code.is_none(), "regclass query failed: {:?}", r_hidden);
    assert_eq!(
        r_hidden.rows[0][0], None,
        "non-admin role must NOT resolve hidden table OID via ::regclass"
    );
    let r_vis = pg_simple(&mut s_lim, "SELECT 'public_vis_tbl'::regclass AS oid");
    assert!(r_vis.error_code.is_none());
    assert!(
        pg_cell_text(&r_vis.rows[0][0])
            .and_then(|t| t.parse::<i64>().ok())
            .is_some_and(|oid| oid > 0),
        "allowed table should resolve to positive OID for non-admin: {:?}",
        r_vis.rows
    );

    let r_admin = db
        .query("SELECT 'secret_hidden_tbl'::regclass AS oid")
        .unwrap();
    assert!(
        matches!(r_admin.rows[0][0], JsonValue::Int(oid) if oid > 0),
        "admin must resolve secret_hidden_tbl OID: {:?}",
        r_admin.rows
    );
}

#[test]
fn quantified_regex_delete_aborts_on_cancel_and_deadline_without_mutating_rows() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use trajectdb::error::DbError;

    let heavy_pat = format!("{}b", "a?".repeat(150));
    let matching_val = format!("{}b", "a".repeat(60_000));
    let n_rows = 20usize;

    // 1. Deadline abort mid-DELETE with `!~ ALL(...)` MUST return Timeout and leave ALL rows intact.
    let dir_dl = TempDir::new("qregex_dml_deadline");
    let mut cfg_dl = DbConfig::new(&dir_dl.0);
    cfg_dl.auto_sketch_embeddings = false;
    cfg_dl.max_query_ms = Some(60_000);
    {
        let db = TrajectDb::open(cfg_dl.clone()).unwrap();
        db.query("CREATE TABLE qregex_dl (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        let rows_dl: Vec<BTreeMap<String, JsonValue>> = (1..=n_rows as i64)
            .map(|id| {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::Int(id));
                m.insert("s".into(), JsonValue::String(matching_val.clone()));
                m
            })
            .collect();
        db.insert_custom_rows("qregex_dl", rows_dl).unwrap();
    }
    cfg_dl.max_query_ms = Some(150);
    {
        let db = TrajectDb::open(cfg_dl.clone()).unwrap();
        let err_dl = db
            .query(&format!(
                "DELETE FROM qregex_dl WHERE s !~ ALL(ARRAY['{heavy_pat}'])"
            ))
            .expect_err("DELETE with !~ ALL must abort when max_query_ms deadline trips");
        let err_dl_low = err_dl.to_string().to_ascii_lowercase();
        assert!(
            matches!(err_dl, DbError::Timeout(_))
                || err_dl_low.contains("deadline")
                || err_dl_low.contains("timeout"),
            "expected Timeout/deadline error on DELETE !~ ALL, got: {err_dl:?}"
        );
    }
    cfg_dl.max_query_ms = Some(60_000);
    {
        let db = TrajectDb::open(cfg_dl).unwrap();
        let cnt_dl = db.query("SELECT count() FROM qregex_dl").unwrap();
        assert_eq!(
            cnt_dl.rows[0][0],
            JsonValue::Int(n_rows as i64),
            "aborted DELETE !~ ALL must NOT delete any rows before returning Timeout"
        );
    }

    // 2. Cooperative cancellation mid-DELETE with `!~ ALL(...)` MUST return QueryCancelled and
    //    leave ALL rows intact, while the uncancelled control deletes only non-matching rows.
    let dir_c = TempDir::new("qregex_dml_cancel");
    let mut cfg_c = DbConfig::new(&dir_c.0);
    cfg_c.auto_sketch_embeddings = false;
    cfg_c.max_query_ms = None;
    let db_c = Arc::new(TrajectDb::open(cfg_c).unwrap());
    db_c.query("CREATE TABLE qregex_c (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let rows_c: Vec<BTreeMap<String, JsonValue>> = (1..=n_rows as i64)
        .map(|id| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::Int(id));
            m.insert("s".into(), JsonValue::String(matching_val.clone()));
            m
        })
        .collect();
    db_c.insert_custom_rows("qregex_c", rows_c).unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel);
    let db_bg = Arc::clone(&db_c);
    let sql_c = format!("DELETE FROM qregex_c WHERE s !~ ALL(ARRAY['{heavy_pat}'])");
    let handle = std::thread::spawn(move || {
        db_bg.query_with_cancel(&sql_c, None, "qregex_cancel_sess", Some(cancel_bg))
    });
    std::thread::sleep(Duration::from_millis(50));
    cancel.store(true, Ordering::Release);
    let err_c = handle
        .join()
        .expect("cancel worker panicked")
        .expect_err("DELETE with !~ ALL must abort when cancel flag trips");
    assert!(
        matches!(err_c, DbError::QueryCancelled(_))
            || err_c.to_string().to_ascii_lowercase().contains("cancel"),
        "expected QueryCancelled error on DELETE !~ ALL, got: {err_c:?}"
    );
    let cnt_c = db_c.query("SELECT count() FROM qregex_c").unwrap();
    assert_eq!(
        cnt_c.rows[0][0],
        JsonValue::Int(n_rows as i64),
        "cancelled DELETE !~ ALL must NOT delete any rows"
    );

    // 3. Positive control: uncancelled DELETE !~ ALL removes only non-matching rows.
    db_c.query("CREATE TABLE qregex_ctrl (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db_c.query("INSERT INTO qregex_ctrl VALUES (1, 'keep_one'), (2, 'drop_me'), (3, 'keep_two')")
        .unwrap();
    db_c.query("DELETE FROM qregex_ctrl WHERE s !~ ALL(ARRAY['keep'])")
        .unwrap();
    let ctrl_res = db_c
        .query("SELECT id FROM qregex_ctrl ORDER BY id")
        .unwrap();
    assert_eq!(
        ctrl_res.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(3)]]
    );
}


#[test]
fn bare_pg_user_relation_requires_table_grant_for_select_and_explain() {
    use std::collections::HashSet;

    let check_denied = |db: &TrajectDb, kind: &str| {
        let sel_err = db
            .query_as_role("SELECT * FROM pg_user", Some("reader"))
            .expect_err(&format!("{kind}: reader without grant on pg_user must fail SELECT"));
        let sel_msg = sel_err.to_string().to_ascii_lowercase();
        assert!(
            sel_msg.contains("permission denied") && sel_msg.contains("on table 'pg_user'"),
            "{kind}: expected table-grant permission denied on SELECT, got {sel_err:?}"
        );
        let exp_err = db
            .query_as_role("EXPLAIN SELECT * FROM pg_user", Some("reader"))
            .expect_err(&format!("{kind}: reader without grant on pg_user must fail EXPLAIN"));
        let exp_msg = exp_err.to_string().to_ascii_lowercase();
        assert!(
            exp_msg.contains("permission denied") && exp_msg.contains("on table 'pg_user'"),
            "{kind}: expected table-grant permission denied on EXPLAIN, got {exp_err:?}"
        );
    };

    let setup_db = |tag: &str| -> (std::path::PathBuf, TrajectDb) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_pg_user_guard_{tag}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        let allowed: HashSet<String> = ["spans".to_string(), "scores".to_string()]
            .into_iter()
            .collect();
        db.create_role(trajectdb::security::RoleDef {
            role_name: "reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: allowed,
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        (dir, db)
    };

    // 1. MergeTree custom table named `pg_user`
    {
        let (dir, db) = setup_db("mergetree");
        db.query("CREATE TABLE pg_user (id Int64, uname String) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        db.query("INSERT INTO pg_user VALUES (1, 'alice')").unwrap();
        check_denied(&db, "mergetree");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2. Relational user table named `pg_user`
    {
        let (dir, db) = setup_db("relational");
        db.query("CREATE TABLE pg_user (id INT PRIMARY KEY, uname TEXT)")
            .unwrap();
        db.query("INSERT INTO pg_user VALUES (1, 'alice')").unwrap();
        check_denied(&db, "relational");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 3. Incremental materialized view named `pg_user`
    {
        let (dir, db) = setup_db("inc_mv");
        db.query(
            "CREATE MATERIALIZED VIEW pg_user ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model, countState() AS cnt FROM spans GROUP BY model",
        )
        .unwrap();
        assert!(
            db.mv_catalog().get_mv("pg_user").unwrap().is_some(),
            "expected pg_user to register as an incremental materialized view"
        );
        check_denied(&db, "incremental_mv");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 4. Snapshot materialized view named `pg_user`
    {
        let (dir, db) = setup_db("snap_mv");
        db.query("CREATE MATERIALIZED VIEW pg_user AS SELECT 1 AS id")
            .unwrap();
        assert!(
            db.mv_catalog().get_mv("pg_user").unwrap().is_none(),
            "expected pg_user to register as a snapshot materialized view in eval_lsm"
        );
        check_denied(&db, "snapshot_mv");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
