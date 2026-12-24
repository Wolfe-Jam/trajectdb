//! Integration tests covering:
//! 1. Runtime `DROP ROLE admin` revoking the first bare `--api-keys-file` credential across HTTP,
//!    ClickHouse HTTP, PGwire SCRAM (all aliases), ClickHouse Native TCP, Arrow Flight SQL, and MCP.
//! 2. ClickHouse Native TCP, ClickHouse HTTP (with and without `session_id`), and stateless HTTP
//!    refusing `SET ROLE`, `RESET ROLE`, `EXPLAIN`, and `PREPARE`/`EXECUTE` wrappers instead of
//!    acknowledging them without effect, while preserving replicated migration replay.
//! 3. RLS-bound non-superuser `can_admin` roles being scoped or refused on whole-store trace
//!    deletion, `PURGE TRACE` (zero-row no-op without existence oracle), shard export/import/prune,
//!    WAL replication, SSE stream, query logs, and kill query, while keeping pre-upgrade blob access.
//! 4. `POST /api/v1/blobs` reporting deterministic FastCDC `chunk_count` independently across
//!    tenants for non-owner uploads.
//! 5. Branch catalog tenant scoping preserving the RLS column name (including rehydrate REST/MCP),
//!    isolating RLS values from the unscoped admin `default` namespace, preserving unambiguous
//!    pre-upgrade bare branches, and accepting multi-policy explicit `TENANT` values.
//! 6. `currentUser()` / `current_user()` (including wrapped expressions and `HAVING`) returning
//!    the authenticated caller's role in global aggregate queries without `GROUP BY`.
//! 7. Multi-Raft apply-level gating (level 1 vs level 2) and follower deterministic 403 recording.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::multi_raft::{
    MultiRaftCmd, ReplicatedPrincipal, ShardRaftConfig, ShardRaftGroup,
};
use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};
use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::crypto::blake3::{hmac_sha256, sha256};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::security::{pbkdf2_hmac_sha256, RlsPolicy, RoleDef};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, write_ch_string, write_varint, CH_ERR_ACCESS_DENIED,
    CH_ERR_AUTHENTICATION_FAILED,
};
use trajectdb::server::grpc::FLIGHT_SQL_CMD_STATEMENT_QUERY;
use trajectdb::server::http::{spawn_server, HttpRequest};
use trajectdb::server::routes::{authenticate_http_request, handle_request_with_principal};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let payload = body.unwrap_or("");
    let auth_hdr = bearer
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let ct_hdr = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}{ct_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let txt = String::from_utf8_lossy(&raw).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = txt
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

fn http_sql(addr: &str, bearer: Option<&str>, sql: &str) -> (u16, String) {
    let body = JsonValue::Object(std::collections::BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(sql.to_string()),
    )]))
    .to_canonical_string();
    http_req(addr, "POST", "/api/v1/query", bearer, Some(&body))
}

fn wait_ports(ports: &[u16], child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(ref mut c) = child.0
            && let Ok(Some(st)) = c.try_wait()
        {
            let mut err_buf = String::new();
            if let Some(ref mut se) = c.stderr {
                let _ = se.read_to_string(&mut err_buf);
            }
            panic!("trajectdb serve exited early ({st}): {err_buf}");
        }
        if ports
            .iter()
            .all(|p| TcpStream::connect(format!("127.0.0.1:{p}")).is_ok())
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for server ports {ports:?}");
}

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pg hdr");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pg body");
    }
    (hdr[0], body)
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    s.write_all(&[tag]).unwrap();
    s.write_all(&len.to_be_bytes()).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
    s.flush().unwrap();
}

fn parse_pg_error(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let field = body[i];
        i += 1;
        let end = body[i..].iter().position(|&b| b == 0).unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
        i += end + 1;
    }
    (code, msg)
}

fn pg_open_connect(port: u16, user: &str) -> TcpStream {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    if !user.is_empty() {
        startup.extend_from_slice(format!("user\0{user}\0").as_bytes());
    }
    startup.extend_from_slice(b"database\0default\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => assert_eq!(
                u32::from_be_bytes(body[0..4].try_into().unwrap()),
                0,
                "expected AuthenticationOk in open mode"
            ),
            b'Z' => return s,
            b'E' => panic!("PGwire open-mode startup error: {:?}", parse_pg_error(&body)),
            _ => {}
        }
    }
}

fn pg_scram_connect(port: u16, user: &str, password: &str) -> Result<TcpStream, (String, String)> {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    if !user.is_empty() {
        startup.extend_from_slice(format!("user\0{user}\0").as_bytes());
    }
    startup.extend_from_slice(b"database\0default\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R', "expected AuthenticationSASL");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    let c_nonce = "scramtestnonce0123456789";
    let c_first_bare = format!("n={user},r={c_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    let (tag, body) = pg_read_msg(&mut s);
    if tag == b'E' {
        return Err(parse_pg_error(&body));
    }
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 11);
    let server_first = std::str::from_utf8(&body[4..]).unwrap().to_string();
    let mut s_nonce = "";
    let mut s_salt_b64 = "";
    let mut s_iter = 4096u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            s_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            s_salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            s_iter = v.parse().unwrap();
        }
    }
    let salt = base64_decode(s_salt_b64).unwrap();
    let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, s_iter);
    let client_key = hmac_sha256(&salted_pw, b"Client Key");
    let stored_key = sha256(&client_key);
    let c_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{c_first_bare},{server_first},{c_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let c_final = format!("{c_final_no_proof},p={}", base64_encode(&proof));
    pg_write_msg(&mut s, b'p', c_final.as_bytes());

    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'Z' => return Ok(s),
            b'E' => return Err(parse_pg_error(&b)),
            _ => {}
        }
    }
}

fn pg_query(s: &mut TcpStream, sql: &str) -> Result<Vec<Vec<Option<String>>>, (String, String)> {
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    pg_write_msg(s, b'Q', &buf);
    let mut rows = Vec::new();
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(None);
                    } else {
                        let ulen = vlen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).to_string(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => err = Some(parse_pg_error(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

fn read_ch_column_strings(
    reader: &mut BufReader<TcpStream>,
    ctype: &str,
    nrows: usize,
) -> Vec<String> {
    if nrows == 0 {
        return Vec::new();
    }
    if let Some(inner) = ctype
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).unwrap();
        reader.read_exact(&mut hdr).unwrap();
        let key_type = u64::from_le_bytes(hdr) & 0xff;
        let key_width = match key_type {
            0 => 1usize,
            1 => 2,
            2 => 4,
            3 => 8,
            other => panic!("unexpected LowCardinality key_type {other}"),
        };
        reader.read_exact(&mut hdr).unwrap();
        let dict_len = u64::from_le_bytes(hdr) as usize;
        let dict_inner = inner
            .strip_prefix("Nullable(")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(inner);
        let dict = read_ch_column_strings(reader, dict_inner, dict_len);
        reader.read_exact(&mut hdr).unwrap();
        let keys_len = u64::from_le_bytes(hdr) as usize;
        let mut idx_buf = vec![0u8; keys_len * key_width];
        reader.read_exact(&mut idx_buf).unwrap();
        return (0..keys_len)
            .map(|i| {
                let off = i * key_width;
                let idx = match key_width {
                    1 => idx_buf[off] as usize,
                    2 => u16::from_le_bytes(idx_buf[off..off + 2].try_into().unwrap()) as usize,
                    4 => u32::from_le_bytes(idx_buf[off..off + 4].try_into().unwrap()) as usize,
                    _ => u64::from_le_bytes(idx_buf[off..off + 8].try_into().unwrap()) as usize,
                };
                dict.get(idx).cloned().unwrap_or_default()
            })
            .collect();
    }
    if let Some(inner) = ctype
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut nulls = vec![0u8; nrows];
        reader.read_exact(&mut nulls).unwrap();
        let vals = read_ch_column_strings(reader, inner, nrows);
        return vals
            .into_iter()
            .zip(nulls)
            .map(|(v, n)| if n != 0 { "NULL".into() } else { v })
            .collect();
    }
    match ctype {
        "String" => (0..nrows)
            .map(|_| read_ch_string(reader, 1024 * 1024).unwrap())
            .collect(),
        "Int64" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
                i64::from_le_bytes(b).to_string()
            })
            .collect(),
        "UInt64" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
                u64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Float64" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
                f64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Bool" | "UInt8" | "Int8" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
                b[0].to_string()
            })
            .collect(),
        "Int32" | "UInt32" | "Float32" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 4];
                reader.read_exact(&mut b).unwrap();
                i32::from_le_bytes(b).to_string()
            })
            .collect(),
        other => panic!("unsupported ClickHouse test column type {other}"),
    }
}

fn read_ch_exc(reader: &mut BufReader<TcpStream>) -> (i32, String) {
    let mut cbuf = [0u8; 4];
    reader.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let _name = read_ch_string(reader, 4096).unwrap();
    let msg = read_ch_string(reader, 65536).unwrap();
    let _stack = read_ch_string(reader, 65536).unwrap();
    let mut nested = [0u8; 1];
    reader.read_exact(&mut nested).unwrap();
    (code, msg)
}

fn ch_tcp_query(port: u16, password: &str, sql: &str) -> Result<Vec<Vec<String>>, (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut writer = BufWriter::new(stream.try_clone().unwrap());
    let mut reader = BufReader::new(stream);

    // Client::Hello (0)
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "test-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, 54428).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, password).unwrap();
    writer.flush().unwrap();

    let pkt = read_varint(&mut reader).unwrap();
    if pkt == 2 {
        return Err(read_ch_exc(&mut reader));
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _srv_name = read_ch_string(&mut reader, 4096).unwrap();
    let _maj = read_varint(&mut reader).unwrap();
    let _min = read_varint(&mut reader).unwrap();
    let used_rev = read_varint(&mut reader).unwrap();
    if used_rev >= 54058 {
        let _tz = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54372 {
        let _dn = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54401 {
        let _patch = read_varint(&mut reader).unwrap();
    }

    // Client::Query (1)
    write_varint(&mut writer, 1).unwrap();
    write_ch_string(&mut writer, "q-1").unwrap();
    // ClientInfo: query_kind=1 (InitialQuery)
    writer.write_all(&[1]).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "q-1").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1]).unwrap(); // TCP
    write_ch_string(&mut writer, "os").unwrap();
    write_ch_string(&mut writer, "host").unwrap();
    write_ch_string(&mut writer, "test-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    // Empty settings
    write_ch_string(&mut writer, "").unwrap();
    // Stage Complete (2), Compression Disable (0)
    write_varint(&mut writer, 2).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, sql).unwrap();
    // Empty Client::Data block (2)
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    let mut all_rows: Vec<Vec<String>> = Vec::new();
    loop {
        let spkt = read_varint(&mut reader).unwrap();
        match spkt {
            2 => return Err(read_ch_exc(&mut reader)),
            5 => return Ok(all_rows),
            1 => {
                let _tname = read_ch_string(&mut reader, 4096).unwrap();
                loop {
                    let field = read_varint(&mut reader).unwrap();
                    if field == 0 {
                        break;
                    }
                    match field {
                        1 => {
                            let mut b = [0u8; 1];
                            reader.read_exact(&mut b).unwrap();
                        }
                        2 => {
                            let mut b = [0u8; 4];
                            reader.read_exact(&mut b).unwrap();
                        }
                        _ => break,
                    }
                }
                let ncols = read_varint(&mut reader).unwrap() as usize;
                let nrows = read_varint(&mut reader).unwrap() as usize;
                let mut cols = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let _cname = read_ch_string(&mut reader, 4096).unwrap();
                    let ctype = read_ch_string(&mut reader, 4096).unwrap();
                    cols.push(read_ch_column_strings(&mut reader, &ctype, nrows));
                }
                for r in 0..nrows {
                    all_rows.push(cols.iter().map(|c| c[r].clone()).collect());
                }
            }
            3 => {
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                if used_rev >= 54420 {
                    let _ = read_varint(&mut reader).unwrap();
                    let _ = read_varint(&mut reader).unwrap();
                }
            }
            6 => {
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                reader.read_exact(&mut b).unwrap();
            }
            other => {
                return Err((-1, format!("unexpected packet {other}")));
            }
        }
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_SETTINGS: u8 = 0x04;
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

fn write_h2_frame(
    s: &mut TcpStream,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    s.write_all(&hdr)?;
    if !payload.is_empty() {
        s.write_all(payload)?;
    }
    Ok(())
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn read_h2_frame(s: &mut TcpStream) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    if s.read_exact(&mut hdr).is_err() {
        return Ok(None);
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload)?;
    }
    Ok(Some((ftype, flags, sid, payload)))
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (data[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn hpack_decode_string(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        return None;
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec()).ok()?;
    *pos += len;
    Some(s)
}

fn decode_h2_headers(data: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            let idx = hpack_decode_int(data, &mut pos, 7).unwrap_or(0);
            if idx == 8 {
                out.insert(":status".into(), "200".into());
            }
        } else if (b & 0x40) != 0 {
            let idx = hpack_decode_int(data, &mut pos, 6).unwrap_or(0);
            let name = if idx == 0 {
                hpack_decode_string(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let val = hpack_decode_string(data, &mut pos).unwrap_or_default();
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        } else if (b & 0x20) != 0 {
            let _ = hpack_decode_int(data, &mut pos, 5);
        } else {
            let idx = hpack_decode_int(data, &mut pos, 4).unwrap_or(0);
            let name = if idx == 0 {
                hpack_decode_string(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let val = hpack_decode_string(data, &mut pos).unwrap_or_default();
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        }
    }
}

fn flight_sql_get_flight_info(grpc_port: u16, api_key: Option<&str>, sql: &str) -> (u32, String) {
    let mut stmt = ProtoWriter::new();
    stmt.write_string(1, sql);
    let mut any = ProtoWriter::new();
    any.write_string(1, FLIGHT_SQL_CMD_STATEMENT_QUERY);
    any.write_bytes(2, &stmt.into_bytes());
    let mut desc = ProtoWriter::new();
    desc.write_varint(1, 2); // CMD
    desc.write_bytes(2, &any.into_bytes());
    let proto = desc.into_bytes();

    let mut msg = Vec::with_capacity(5 + proto.len());
    msg.push(0);
    msg.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    msg.extend_from_slice(&proto);

    let mut s = TcpStream::connect(format!("127.0.0.1:{grpc_port}")).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    write_h2_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(
        &mut hdrs,
        ":path",
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
    );
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    if let Some(k) = api_key {
        hpack_encode_literal(&mut hdrs, "authorization", &format!("Bearer {k}"));
    }
    write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
    write_h2_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &msg).unwrap();
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    while let Ok(Some((ftype, flags, sid, payload))) = read_h2_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            let _ = write_h2_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ftype == FRAME_HEADERS {
            decode_h2_headers(&payload, &mut resp_hdrs);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        } else if sid == 1 && ftype == FRAME_DATA && (flags & FLAG_END_STREAM) != 0 {
            break;
        }
    }
    let status = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(99);
    let message = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    (status, message)
}

fn spawn_serve(
    data_dir: &std::path::Path,
    keys_file: Option<&std::path::Path>,
) -> (ChildGuard, u16, u16, u16, u16) {
    let http_port = free_port();
    let pg_port = free_port();
    let ch_port = free_port();
    let grpc_port = free_port();
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut cmd = Command::new(bin);
    cmd.env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{http_port}"),
            "--pg-bind",
            &format!("127.0.0.1:{pg_port}"),
            "--clickhouse-tcp-port",
            &format!("{ch_port}"),
            "--grpc-bind",
            &format!("127.0.0.1:{grpc_port}"),
            "--workers",
            "4",
            "--scrub-interval-secs",
            "0",
        ]);
    if let Some(kf) = keys_file {
        cmd.args(["--api-keys-file", kf.to_str().unwrap()]);
    }
    let mut guard = ChildGuard(Some(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    ));
    wait_ports(&[http_port, pg_port, ch_port, grpc_port], &mut guard);
    (guard, http_port, pg_port, ch_port, grpc_port)
}

fn make_span(tid: TraceId, project: &str, name: &str, org: Option<&str>) -> Span {
    let t = now_ns();
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: t,
        end_ns: t + 1_000,
        output_text: format!("out-{project}-{name}"),
        ..Span::default()
    };
    sp.attributes
        .insert("project_id".into(), JsonValue::String(project.into()));
    if let Some(o) = org {
        sp.attributes
            .insert("org_id".into(), JsonValue::String(o.into()));
    }
    sp
}

// =============================================================================
// 1. Runtime DROP ROLE admin revokes first bare --api-keys-file key everywhere
// =============================================================================

#[test]
fn bare_admin_key_revoked_after_drop_role_admin() {
    for named in [false, true] {
        let dir = DirGuard::new(if named { "drop_named_adm" } else { "drop_bare_adm" });
        let keys_path = dir.0.join("keys.txt");
        let k1 = "first-admin-key-0123456789";
        let k2 = "ops-key-0123456789";
        let kb = "boss-key-0123456789";
        let first_line = if named {
            format!("admin:{k1}")
        } else {
            k1.to_string()
        };
        fs::write(&keys_path, format!("{first_line}\nops:{k2}\n")).unwrap();

        let (mut srv, http_port, pg_port, ch_port, grpc_port) =
            spawn_serve(&dir.0, Some(&keys_path));
        let addr = format!("127.0.0.1:{http_port}");

        // Before DROP ROLE admin: K1 authenticates on Flight SQL too and creates superuser boss.
        let (gst_pre, gmsg_pre) =
            flight_sql_get_flight_info(grpc_port, Some(k1), "SELECT currentUser() AS u");
        assert_eq!(
            gst_pre, 0,
            "Flight SQL must accept active admin key before drop (named={named}): {gmsg_pre}"
        );
        let (st, body) = http_sql(
            &addr,
            Some(k1),
            &format!("CREATE ROLE boss SUPERUSER API_KEY '{kb}'"),
        );
        assert_eq!(st, 200, "CREATE ROLE boss failed (named={named}): {body}");

        // As boss, drop admin role.
        let (st, body) = http_sql(&addr, Some(kb), "DROP ROLE admin");
        assert_eq!(st, 200, "DROP ROLE admin failed (named={named}): {body}");

        // HTTP /api/v1/query must reject K1 with 401.
        let (st, body) = http_sql(&addr, Some(k1), "SELECT currentUser() AS u");
        assert_eq!(
            st, 401,
            "HTTP must reject dropped admin key (named={named}): {body}"
        );
        let (st, body) = http_sql(
            &addr,
            Some(k1),
            "CREATE ROLE ghost SUPERUSER API_KEY 'ghost-key-0123456789'",
        );
        assert_eq!(
            st, 401,
            "dropped admin key must not create SUPERUSER role (named={named}): {body}"
        );

        // ClickHouse HTTP must reject K1 with 401.
        let (st, body) = http_req(
            &addr,
            "GET",
            "/?query=SELECT%20currentUser()",
            Some(k1),
            None,
        );
        assert_eq!(
            st, 401,
            "ClickHouse HTTP must reject dropped admin key (named={named}): {body}"
        );

        // MCP must reject K1 with 401.
        let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"sql":"SELECT currentUser()"}}}"#;
        let (st, body) = http_req(&addr, "POST", "/mcp", Some(k1), Some(mcp_body));
        assert_eq!(
            st, 401,
            "MCP must reject dropped admin key (named={named}): {body}"
        );

        // PGwire SCRAM must reject K1 with 28P01 across every alias.
        for alias in ["admin", "postgres", "root", "trajectdb", ""] {
            let (code, msg) = pg_scram_connect(pg_port, alias, k1).expect_err(&format!(
                "PGwire must reject dropped admin key under alias '{alias}' (named={named})"
            ));
            assert_eq!(
                code, "28P01",
                "expected 28P01 under alias '{alias}' (named={named}), got {code}: {msg}"
            );
        }

        // ClickHouse Native TCP must reject K1 with authentication error (Code 516).
        let (code, msg) = ch_tcp_query(ch_port, k1, "SELECT currentUser()")
            .expect_err("ClickHouse Native TCP must reject dropped admin key");
        assert_eq!(
            code, CH_ERR_AUTHENTICATION_FAILED,
            "expected CH auth error 516 (named={named}), got {code}: {msg}"
        );

        // Flight SQL gRPC must reject K1 with UNAUTHENTICATED (status 16) for both bare & named.
        let (gst, gmsg) =
            flight_sql_get_flight_info(grpc_port, Some(k1), "SELECT currentUser() AS u");
        assert_eq!(
            gst, 16,
            "Flight SQL must reject dropped admin key with GRPC_UNAUTHENTICATED (16) (named={named}), got {gst}: {gmsg}"
        );

        // Control: boss still authenticates across HTTP and Flight SQL, and ghost was never created.
        let (gst_boss, gmsg_boss) =
            flight_sql_get_flight_info(grpc_port, Some(kb), "SELECT currentUser() AS u");
        assert_eq!(
            gst_boss, 0,
            "boss Flight SQL control failed (named={named}): {gmsg_boss}"
        );
        let (st, body) = http_sql(&addr, Some(kb), "SHOW ROLES");
        assert_eq!(st, 200, "boss SHOW ROLES failed: {body}");
        assert!(
            !body.contains("\"ghost\""),
            "ghost role must not exist: {body}"
        );

        srv.stop();
    }
}

// =============================================================================
// 2. ClickHouse Native TCP and ClickHouse HTTP refuse SET ROLE / RESET ROLE
// =============================================================================

#[test]
fn clickhouse_native_and_http_refuse_set_role_and_reset_role() {
    for keyed in [true, false] {
        let dir = DirGuard::new(if keyed { "ch_setrole_keyed" } else { "ch_setrole_open" });
        let keys_path = dir.0.join("keys.txt");
        let admin_key = "ch-setrole-admin-0123456789";
        let kf = if keyed {
            fs::write(&keys_path, format!("admin:{admin_key}\n")).unwrap();
            Some(keys_path.as_path())
        } else {
            None
        };
        let (mut srv, http_port, pg_port, ch_port, _grpc_port) = spawn_serve(&dir.0, kf);
        let addr = format!("127.0.0.1:{http_port}");
        let auth = keyed.then_some(admin_key);
        let ch_pw = if keyed { admin_key } else { "" };

        assert_eq!(
            http_sql(
                &addr,
                auth,
                "CREATE TABLE t2 (id Int64, project_id String) ENGINE = MergeTree ORDER BY id"
            )
            .0,
            200
        );
        assert_eq!(http_sql(&addr, auth, "CREATE ROLE tenant_a").0, 200);
        assert_eq!(
            http_sql(&addr, auth, "GRANT SELECT ON spans TO tenant_a").0,
            200
        );
        assert_eq!(
            http_sql(
                &addr,
                auth,
                "CREATE POLICY pa ON spans FOR tenant_a USING (project_id = 'tenA')"
            )
            .0,
            200
        );

        // On ClickHouse Native TCP, SET ROLE (existing or unknown), RESET ROLE, EXPLAIN, and
        // PREPARE wrappers must return an exception rather than succeeding without switching roles.
        for stmt in [
            "SET ROLE tenant_a",
            "SET ROLE no_such_role_xyz",
            "RESET ROLE",
            "EXPLAIN ANALYZE SET ROLE tenant_a",
            "PREPARE p_sr AS SET ROLE tenant_a",
            "PREPARE p_rr AS RESET ROLE",
            "PREPARE p_ex AS EXPLAIN SET ROLE tenant_a",
        ] {
            let err = ch_tcp_query(ch_port, ch_pw, stmt).expect_err(&format!(
                "ClickHouse Native TCP must refuse `{stmt}` (keyed={keyed})"
            ));
            assert_ne!(
                err.0, 0,
                "expected non-zero ClickHouse error for `{stmt}`, got {err:?}"
            );
        }

        // Even if a SET ROLE statement is prepared on PGwire, EXECUTE on ClickHouse Native TCP
        // and ClickHouse HTTP must still refuse it instead of acknowledging without effect.
        if !keyed {
            let mut pg = pg_open_connect(pg_port, "admin");
            let _ = pg_query(&mut pg, "PREPARE pg_sr AS SET ROLE tenant_a").unwrap();
            let err = ch_tcp_query(ch_port, ch_pw, "EXECUTE pg_sr")
                .expect_err("ClickHouse Native TCP must refuse EXECUTE of prepared SET ROLE");
            assert_ne!(err.0, 0, "expected non-zero ClickHouse error, got {err:?}");
            let (st, body) = http_req(&addr, "POST", "/?session_id=s1", auth, Some("EXECUTE pg_sr"));
            assert!(
                st >= 400,
                "ClickHouse HTTP must refuse EXECUTE of prepared SET ROLE, got {st}: {body}"
            );
        }

        // On ClickHouse HTTP (with and without session_id), SET ROLE, RESET ROLE, and PREPARE must fail.
        for path in [
            "/?session_id=s1",
            "/",
        ] {
            for stmt in [
                "SET ROLE tenant_a",
                "SET ROLE no_such_role_xyz",
                "RESET ROLE",
                "PREPARE p_ch_sr AS SET ROLE tenant_a",
            ] {
                let (st, body) = http_req(&addr, "POST", path, auth, Some(stmt));
                assert!(
                    st >= 400,
                    "ClickHouse HTTP `{path}` must refuse `{stmt}` (keyed={keyed}), got {st}: {body}"
                );
            }
        }

        // Stateless HTTP /api/v1/query must also refuse SET ROLE / RESET ROLE.
        for stmt in ["SET ROLE tenant_a", "RESET ROLE"] {
            let (st, body) = http_sql(&addr, auth, stmt);
            assert_eq!(
                st, 400,
                "HTTP /api/v1/query must refuse `{stmt}` (keyed={keyed}), got {st}: {body}"
            );
        }

        // Non-superuser role receives ACCESS_DENIED (Code 497) on ClickHouse Native TCP.
        if keyed {
            let tk = "tenant-k-0123456789";
            assert_eq!(
                http_sql(
                    &addr,
                    auth,
                    &format!("CREATE ROLE tenant_k API_KEY '{tk}'")
                )
                .0,
                200
            );
            let (code, msg) = ch_tcp_query(ch_port, tk, "SET ROLE admin")
                .expect_err("non-superuser SET ROLE must be denied");
            assert_eq!(code, CH_ERR_ACCESS_DENIED, "got {code}: {msg}");
        }

        srv.stop();
    }
}

// =============================================================================
// 3. RLS-bound non-superuser can_admin role on whole-store routes & telemetry
// =============================================================================

#[test]
fn rls_bound_admin_role_enforces_tenant_scope_on_whole_store_routes() {
    let dir = DirGuard::new("rls_bound_admin");
    let su_key = "su-key-0123456789";
    let tadmin_key = "tadmin-key-0123456789";
    let uadmin_key = "uadmin-key-0123456789";
    let ta_key = "ta-key-0123456789";
    let tb_key = "tb-key-0123456789";

    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_role(RoleDef {
            role_name: "tadmin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_ns(),
        })
        .unwrap();
        db.set_role_api_key("tadmin", Some(tadmin_key)).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "tadmin_spans_rls".into(),
            table_name: "spans".into(),
            role_name: "tadmin".into(),
            filter_column: "project_id".into(),
            filter_value: "A".into(),
            created_ns: now_ns(),
        })
        .unwrap();

        db.create_role(RoleDef {
            role_name: "uadmin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_ns(),
        })
        .unwrap();
        db.set_role_api_key("uadmin", Some(uadmin_key)).unwrap();

        for (rname, rkey, proj) in [("ta", ta_key, "A"), ("tb", tb_key, "B")] {
            db.create_role(RoleDef {
                role_name: rname.into(),
                is_superuser: false,
                can_write: true,
                can_admin: false,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: None,
                created_ns: now_ns(),
            })
            .unwrap();
            db.set_role_api_key(rname, Some(rkey)).unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("pol_{rname}"),
                table_name: "spans".into(),
                role_name: rname.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: now_ns(),
            })
            .unwrap();
        }

        let mut sp_a = make_span(tid_a, "A", "span-a", None);
        sp_a.status = SpanStatus::Error;
        let mut sp_b = make_span(tid_b, "B", "span-b-secret", None);
        sp_b.status = SpanStatus::Error;
        db.ingest_spans(vec![sp_a, sp_b]).unwrap();
        // Simulate a blob uploaded by tadmin prior to upgrade (owned by `scope:admin`).
        let legacy_blob = db.put_blob_fastcdc(b"legacy-tadmin-pre-upgrade-blob").unwrap();
        db.media_acl()
            .grant_owners(&legacy_blob.blob_hash.to_hex(), &["scope:admin".to_string()])
            .unwrap();
        db.flush().unwrap();
    }

    let legacy_blob_hash = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.put_blob_fastcdc(b"legacy-tadmin-pre-upgrade-blob")
            .unwrap()
            .blob_hash
            .to_hex()
    };

    let keys_path = dir.0.join("keys.txt");
    fs::write(&keys_path, format!("admin:{su_key}\n")).unwrap();
    let (mut srv, http_port, pg_port, ch_port, _grpc_port) = spawn_serve(&dir.0, Some(&keys_path));
    let addr = format!("127.0.0.1:{http_port}");

    // Run a query as tenant B so B's SQL text is recorded in query_log.
    assert_eq!(
        http_sql(
            &addr,
            Some(tb_key),
            "SELECT count() FROM spans WHERE name != 'TENANT_B_QUERY_MARKER'"
        )
        .0,
        200
    );

    // Control: tadmin sees only tenant A rows via SQL.
    let (st, body) = http_sql(
        &addr,
        Some(tadmin_key),
        "SELECT project_id, count() FROM spans GROUP BY project_id",
    );
    assert_eq!(st, 200, "tadmin SQL read failed: {body}");
    assert!(body.contains("\"A\""), "expected tenant A row: {body}");
    assert!(!body.contains("\"B\""), "must not see tenant B row: {body}");

    // 1. Cross-tenant trace delete and shard/prune_traces MUST be rejected (403); PURGE TRACE
    //    MUST be a 0-row no-op indistinguishable from a nonexistent trace (no existence oracle).
    let (st, body) = http_req(
        &addr,
        "DELETE",
        &format!("/api/v1/traces/{}", tid_b.to_hex()),
        Some(tadmin_key),
        None,
    );
    assert_eq!(st, 403, "DELETE foreign trace must return 403: {body}");

    let missing_tid = TraceId::new_random();
    let (st_pb, body_pb) = http_sql(
        &addr,
        Some(tadmin_key),
        &format!("PURGE TRACE '{}'", tid_b.to_hex()),
    );
    let (st_pm, body_pm) = http_sql(
        &addr,
        Some(tadmin_key),
        &format!("PURGE TRACE '{}'", missing_tid.to_hex()),
    );
    assert_eq!(st_pb, 200, "PURGE TRACE foreign trace should be 0-row no-op: {body_pb}");
    assert_eq!(st_pm, 200, "PURGE TRACE missing trace failed: {body_pm}");
    assert_eq!(
        json::parse(&body_pb)
            .unwrap()
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("spans_purged"))
            .and_then(|v| v.as_i64()),
        Some(0),
        "PURGE TRACE foreign trace must purge 0 spans: {body_pb}"
    );
    assert_eq!(
        json::parse(&body_pm)
            .unwrap()
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("spans_purged"))
            .and_then(|v| v.as_i64()),
        Some(0),
    );

    let prune_body = format!(r#"{{"trace_ids":["{}"]}}"#, tid_b.to_hex());
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/internal/shard/prune_traces",
        Some(tadmin_key),
        Some(&prune_body),
    );
    assert_eq!(st, 403, "shard/prune_traces must return 403: {body}");

    // 2. Cross-tenant shard/import MUST be rejected (403).
    let import_span = make_span(TraceId::new_random(), "B", "imported-by-tadmin", None)
        .to_internal_json()
        .to_canonical_string();
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/internal/shard/import",
        Some(tadmin_key),
        Some(&format!("[{import_span}]")),
    );
    assert_eq!(st, 403, "shard/import must return 403: {body}");

    // 3. Whole-store reads (shard/export, export_scores, replication/wal, stream, admin/audit) -> 403.
    for path in [
        "/api/v1/internal/shard/export?offset=0&limit=100",
        "/api/v1/internal/shard/export_scores",
        "/api/v1/replication/wal?from_lsn=0&limit=100",
        "/api/v1/stream?channel=errs",
        "/api/v1/admin/queries",
        "/api/v1/audit/logs",
    ] {
        let (st, body) = http_req(&addr, "GET", path, Some(tadmin_key), None);
        assert_eq!(st, 403, "tadmin GET {path} must return 403: {body}");
    }

    // 3b. Foreign trace GET routes must return 404 (matching a missing trace, no existence oracle).
    for suffix in ["", "/spans", "/tree", "/cache", "/timeline"] {
        let foreign_path = format!("/api/v1/traces/{}{suffix}", tid_b.to_hex());
        let missing_path = format!("/api/v1/traces/{}{suffix}", missing_tid.to_hex());
        let (st_f, body_f) = http_req(&addr, "GET", &foreign_path, Some(tadmin_key), None);
        let (st_m, body_m) = http_req(&addr, "GET", &missing_path, Some(tadmin_key), None);
        assert_eq!(st_f, 404, "tadmin GET {foreign_path} must return 404: {body_f}");
        assert_eq!(st_m, 404, "tadmin GET {missing_path} must return 404: {body_m}");
    }

    // 3c. Pre-upgrade blob owned by `scope:admin` remains readable by tadmin after upgrade.
    let (st_blob, body_blob) = http_req(
        &addr,
        "GET",
        &format!("/api/v1/blobs/{legacy_blob_hash}"),
        Some(tadmin_key),
        None,
    );
    assert_eq!(
        st_blob, 200,
        "tadmin must retain read access to pre-upgrade scope:admin blobs: {body_blob}"
    );

    // 4. Whole-store telemetry SQL & KILL QUERY denied across HTTP, PGwire, and CH Native TCP.
    for sql in [
        "SHOW QUERIES",
        "SHOW PROCESSES",
        "SELECT query FROM system.query_log",
        "SELECT sql FROM query_log",
        "SELECT query FROM system.processes",
        "KILL QUERY WHERE query_id = 'nonexistent-qid'",
    ] {
        let (st, body) = http_sql(&addr, Some(tadmin_key), sql);
        assert_eq!(st, 403, "tadmin HTTP `{sql}` must return 403: {body}");
        let (code, msg) = ch_tcp_query(ch_port, tadmin_key, sql)
            .expect_err(&format!("tadmin CH TCP `{sql}` must be denied"));
        assert_eq!(code, CH_ERR_ACCESS_DENIED, "tadmin CH TCP `{sql}`: {code}: {msg}");
    }
    let mut pg_ta = pg_scram_connect(pg_port, "tadmin", tadmin_key).unwrap();
    let pg_err = pg_query(&mut pg_ta, "SELECT query FROM system.query_log").unwrap_err();
    assert_eq!(pg_err.0, "42501", "tadmin PGwire system.query_log: {pg_err:?}");

    // Control: tenant B's span count is untouched (still exactly 1).
    let (st, body) = http_sql(
        &addr,
        Some(tb_key),
        "SELECT count() AS c FROM spans",
    );
    assert_eq!(st, 200);
    let parsed = json::parse(&body).unwrap();
    assert_eq!(
        parsed
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("c"))
            .and_then(|v| v.as_i64()),
        Some(1),
        "tenant B row count must remain 1: {body}"
    );

    // Control: tadmin CAN delete its own tenant A trace.
    let (st, body) = http_req(
        &addr,
        "DELETE",
        &format!("/api/v1/traces/{}", tid_a.to_hex()),
        Some(tadmin_key),
        None,
    );
    assert_eq!(st, 200, "tadmin own-tenant trace delete must succeed: {body}");

    // Control: unscoped uadmin retains full whole-store admin access.
    for path in [
        "/api/v1/internal/shard/export?offset=0&limit=100",
        "/api/v1/internal/shard/export_scores",
        "/api/v1/replication/wal?from_lsn=0&limit=100",
        "/api/v1/stream?channel=errs&format=json",
        "/api/v1/admin/queries",
        "/api/v1/audit/logs",
    ] {
        let (st, body) = http_req(&addr, "GET", path, Some(uadmin_key), None);
        assert_eq!(st, 200, "unscoped uadmin GET {path} must succeed: {body}");
    }
    assert_eq!(
        http_sql(&addr, Some(uadmin_key), "SELECT query FROM system.query_log").0,
        200
    );

    srv.stop();
}

// =============================================================================
// 4. POST /api/v1/blobs reports identical chunk_count across tenants
// =============================================================================

#[test]
fn blob_upload_chunk_count_independent_across_tenants() {
    let dir = DirGuard::new("blob_chunk_count");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    for (rname, rkey, proj) in [
        ("ta", "blob-ta-key-0123456789", "pA"),
        ("tb", "blob-tb-key-0123456789", "pB"),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(rkey.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: "project_id".into(),
            filter_value: proj.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let addr = srv.addr.clone();

    // Deterministic 240 KiB pseudo-random payload (> 16 KiB FastCDC threshold -> multi-chunk).
    let mut payload = vec![0u8; 240_000];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut payload {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }
    let expected_chunks = trajectdb::storage::merkle_dag::fastcdc_chunk_count(&payload) as i64;
    assert!(
        expected_chunks > 1,
        "240 KiB random payload must split into > 1 FastCDC chunks, got {expected_chunks}"
    );
    let body = format!(r#"{{"data_b64":"{}"}}"#, base64_encode(&payload));

    // Tenant A first upload.
    let (st_a, resp_a) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-ta-key-0123456789"),
        Some(&body),
    );
    assert_eq!(st_a, 201, "tenant A upload failed: {resp_a}");
    let va = json::parse(&resp_a).unwrap();

    // Tenant B first upload of the exact same bytes MUST match field-for-field.
    let (st_b, resp_b) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-tb-key-0123456789"),
        Some(&body),
    );
    assert_eq!(st_b, 201, "tenant B upload failed: {resp_b}");
    let vb = json::parse(&resp_b).unwrap();

    assert_eq!(
        va, vb,
        "first upload reply for tenant B must match tenant A field-for-field"
    );
    assert_eq!(
        vb.get("chunk_count").and_then(|v| v.as_i64()),
        Some(expected_chunks)
    );
    assert_eq!(vb.get("deduped_chunks").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(
        vb.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(payload.len() as i64)
    );

    // Tenant B's own second upload (already owned) still reports physical dedup.
    let (st_b2, resp_b2) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-tb-key-0123456789"),
        Some(&body),
    );
    assert_eq!(st_b2, 201, "tenant B re-upload failed: {resp_b2}");
    let vb2 = json::parse(&resp_b2).unwrap();
    assert!(
        vb2.get("deduped_chunks").and_then(|v| v.as_i64()).unwrap_or(0) > 0,
        "tenant B own re-upload should report dedup: {resp_b2}"
    );

    // Empty blob (0 bytes) also matches field-for-field (chunk_count == 0).
    let empty_body = r#"{"data_b64":""}"#;
    let (_, ea) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-ta-key-0123456789"),
        Some(empty_body),
    );
    let (_, eb) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-tb-key-0123456789"),
        Some(empty_body),
    );
    assert_eq!(json::parse(&ea).unwrap(), json::parse(&eb).unwrap());

    srv.stop();
}

// =============================================================================
// 5. Branch tenant scope preserves RLS column and isolates `default`
// =============================================================================

#[test]
fn branch_tenant_scope_preserves_rls_column_and_isolates_default() {
    let dir = DirGuard::new("branch_rls_col_scope");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.create_role(RoleDef {
        role_name: "su".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("br-su-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();

    for (rname, rkey, col, val) in [
        ("ta", "br-ta-key-0123456789", "project_id", "t-A"),
        ("tb", "br-tb-key-0123456789", "project_id", "t-B"),
        ("tc", "br-tc-key-0123456789", "org_id", "t-A"),
        ("td", "br-td-key-0123456789", "project_id", "default"),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(rkey.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: col.into(),
            filter_value: val.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }

    let tid_a = TraceId::new_random();
    let tid_d = TraceId::new_random();
    let mut sp_a = make_span(tid_a, "t-A", "sa", Some("orgA"));
    sp_a.input_messages.push(ChatMessage {
        role: "user".into(),
        content: "hello from tenant A".into(),
        name: None,
        tool_call_id: None,
        tool_calls: Vec::new(),
        parts: None,
    });
    let mut sp_d = make_span(tid_d, "default", "sd", Some("orgD"));
    sp_d.input_messages.push(ChatMessage {
        role: "user".into(),
        content: "hello from default".into(),
        name: None,
        tool_call_id: None,
        tool_calls: Vec::new(),
        parts: None,
    });
    db.ingest_spans(vec![
        sp_a,
        make_span(TraceId::new_random(), "t-B", "sb", Some("orgB")),
        sp_d,
    ])
    .unwrap();
    db.flush().unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let addr = srv.addr.clone();

    // ta (project_id = 't-A') creates branch a1; su creates unscoped adm_unscoped.
    let (st, body) = http_sql(
        &addr,
        Some("br-ta-key-0123456789"),
        "CREATE BRANCH a1 DESCRIPTION 'A private branch'",
    );
    assert_eq!(st, 200, "ta CREATE BRANCH a1 failed: {body}");

    let (st, body) = http_sql(
        &addr,
        Some("br-su-key-0123456789"),
        "CREATE BRANCH adm_unscoped DESCRIPTION 'operator branch'",
    );
    assert_eq!(st, 200, "su CREATE BRANCH adm_unscoped failed: {body}");

    // tc (org_id = 't-A') must NOT see, diff, merge, or fork ta's branch a1.
    let (st, body) = http_sql(&addr, Some("br-tc-key-0123456789"), "SHOW BRANCHES");
    assert_eq!(st, 200);
    assert!(!body.contains("a1"), "tc SHOW BRANCHES must not list a1: {body}");

    let (st, body) = http_req(
        &addr,
        "GET",
        "/api/v1/branches",
        Some("br-tc-key-0123456789"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(json::parse(&body).unwrap().get("count").and_then(|v| v.as_i64()), Some(0));

    for sql in [
        "DIFF BRANCH main VS a1",
        "MERGE BRANCH a1 INTO main",
        "CREATE BRANCH tc_fork FROM a1",
    ] {
        let (st, body) = http_sql(&addr, Some("br-tc-key-0123456789"), sql);
        assert!(st >= 400, "tc `{sql}` must fail, got {st}: {body}");
    }
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/branches",
        Some("br-tc-key-0123456789"),
        Some(r#"{"name":"tc_rest","parent":"a1"}"#),
    );
    assert!(st >= 400, "tc REST fork of a1 must fail, got {st}: {body}");

    // ta's branch list remains strictly ['a1'].
    let (st, body) = http_req(
        &addr,
        "GET",
        "/api/v1/branches",
        Some("br-ta-key-0123456789"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(json::parse(&body).unwrap().get("count").and_then(|v| v.as_i64()), Some(1));

    // td (project_id = 'default') must NOT see, fork, or rehydrate unscoped admin branch adm_unscoped.
    let (st, body) = http_sql(&addr, Some("br-td-key-0123456789"), "SHOW BRANCHES");
    assert_eq!(st, 200);
    assert!(
        !body.contains("adm_unscoped"),
        "td SHOW BRANCHES must not list adm_unscoped: {body}"
    );
    let (st, body) = http_sql(
        &addr,
        Some("br-td-key-0123456789"),
        "CREATE BRANCH td_fork FROM adm_unscoped",
    );
    assert!(st >= 400, "td fork of adm_unscoped must fail, got {st}: {body}");

    // Compaction rehydrate (REST + MCP) must also enforce column-qualified branch namespaces.
    let rehyd_a1 = format!(r#"{{"trace_id":"{}","branch":"a1"}}"#, tid_a.to_hex());
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("br-ta-key-0123456789"),
        Some(&rehyd_a1),
    );
    assert_eq!(st, 200, "ta rehydrate on own branch a1 must succeed: {body}");
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("br-tc-key-0123456789"),
        Some(&rehyd_a1),
    );
    assert!(st >= 400, "tc rehydrate on ta branch a1 must fail, got {st}: {body}");

    let rehyd_adm = format!(r#"{{"trace_id":"{}","branch":"adm_unscoped"}}"#, tid_d.to_hex());
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("br-td-key-0123456789"),
        Some(&rehyd_adm),
    );
    assert!(st >= 400, "td REST rehydrate on adm_unscoped must fail, got {st}: {body}");

    let mcp_rehyd_adm = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"rehydrate_trajectory","arguments":{{"trace_id":"{}","branch":"adm_unscoped"}}}}}}"#,
        tid_d.to_hex()
    );
    let (st, body) = http_req(
        &addr,
        "POST",
        "/mcp",
        Some("br-td-key-0123456789"),
        Some(&mcp_rehyd_adm),
    );
    assert_eq!(st, 200, "MCP HTTP envelope expected 200: {body}");
    assert!(
        body.contains("\"isError\":true"),
        "td MCP rehydrate on adm_unscoped must return tool error: {body}"
    );

    // Control: tb (project_id = 't-B') gets 403 on explicit TENANT 't-A' and 'project_id=t-A'.
    for bad_t in ["t-A", "project_id=t-A"] {
        let (st, body) = http_sql(
            &addr,
            Some("br-tb-key-0123456789"),
            &format!("SHOW BRANCHES TENANT '{bad_t}'"),
        );
        assert_eq!(st, 403, "tb explicit TENANT '{bad_t}' must return 403: {body}");
    }

    srv.stop();
}

// =============================================================================
// 6. currentUser() / current_user() in global aggregates without GROUP BY
// =============================================================================

#[test]
fn current_user_in_global_aggregate_returns_authenticated_role() {
    let dir = DirGuard::new("current_user_global_agg");
    let keys_path = dir.0.join("keys.txt");
    let admin_key = "cu-admin-key-0123456789";
    let ops_key = "cu-ops-key-0123456789";
    fs::write(&keys_path, format!("admin:{admin_key}\nops:{ops_key}\n")).unwrap();

    let (mut srv, http_port, pg_port, ch_port, _grpc_port) = spawn_serve(&dir.0, Some(&keys_path));
    let addr = format!("127.0.0.1:{http_port}");

    assert_eq!(
        http_sql(
            &addr,
            Some(admin_key),
            "CREATE TABLE t1 (id Int64) ENGINE = MergeTree ORDER BY id"
        )
        .0,
        200
    );
    assert_eq!(
        http_sql(&addr, Some(admin_key), "INSERT INTO t1 VALUES (1), (2)").0,
        200
    );

    let cases = [
        ("SELECT currentUser() AS u, count() AS n FROM t1", "ops", "n", "2"),
        ("SELECT current_user() AS u, max(id) AS m FROM t1", "ops", "m", "2"),
        (
            "SELECT upper(currentUser()) AS u, count() AS n FROM t1",
            "OPS",
            "n",
            "2",
        ),
        (
            "SELECT currentUser() AS u, count() AS n FROM t1 HAVING currentUser() = 'ops'",
            "ops",
            "n",
            "2",
        ),
    ];

    let mut pg_ops = pg_scram_connect(pg_port, "ops", ops_key).unwrap();
    for (sql, exp_user, agg_col, exp_num) in cases {
        // HTTP /api/v1/query
        let (st, body) = http_sql(&addr, Some(ops_key), sql);
        assert_eq!(st, 200, "HTTP `{sql}` failed: {body}");
        let v = json::parse(&body).unwrap();
        let row = &v
            .get("rows")
            .and_then(|r| r.as_array())
            .unwrap()[0];
        assert_eq!(
            row.get("u").and_then(|x| x.as_str()),
            Some(exp_user),
            "HTTP `{sql}` wrong user: {body}"
        );
        assert_eq!(
            row.get(agg_col)
                .and_then(|x| x.as_i64())
                .map(|n| n.to_string())
                .as_deref(),
            Some(exp_num),
            "HTTP `{sql}` wrong agg: {body}"
        );

        // PGwire
        let pg_rows = pg_query(&mut pg_ops, sql).unwrap();
        assert_eq!(
            pg_rows[0][0].as_deref(),
            Some(exp_user),
            "PGwire `{sql}` wrong user: {pg_rows:?}"
        );
        assert_eq!(
            pg_rows[0][1].as_deref(),
            Some(exp_num),
            "PGwire `{sql}` wrong agg: {pg_rows:?}"
        );

        // ClickHouse Native TCP
        let ch_rows = ch_tcp_query(ch_port, ops_key, sql).unwrap();
        assert_eq!(
            ch_rows[0][0], exp_user,
            "ClickHouse TCP `{sql}` wrong user: {ch_rows:?}"
        );
        assert_eq!(
            ch_rows[0][1], exp_num,
            "ClickHouse TCP `{sql}` wrong agg: {ch_rows:?}"
        );
    }

    // HAVING negative control: currentUser() = 'default' must yield 0 rows for ops.
    let (st, body) = http_sql(
        &addr,
        Some(ops_key),
        "SELECT currentUser() AS u, count() AS n FROM t1 HAVING currentUser() = 'default'",
    );
    assert_eq!(st, 200, "HTTP HAVING negative control failed: {body}");
    assert_eq!(
        json::parse(&body)
            .unwrap()
            .get("rows")
            .and_then(|r| r.as_array())
            .unwrap()
            .len(),
        0,
        "HAVING currentUser() = 'default' must match 0 rows for ops: {body}"
    );

    srv.stop();
}

// =============================================================================
// 7. Pre-upgrade legacy bare branch compatibility & multi-policy TENANT inputs
// =============================================================================

#[test]
fn branch_legacy_catalog_compat_and_multi_policy_tenant() {
    let dir = DirGuard::new("branch_legacy_multi_pol");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.create_role(RoleDef {
        role_name: "r_legacy".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("leg-role-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_r_legacy".into(),
        table_name: "spans".into(),
        role_name: "r_legacy".into(),
        filter_column: "project_id".into(),
        filter_value: "legacy_proj".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Multi-policy role (tenant_id='multi_t' AND user_id='u1').
    db.create_role(RoleDef {
        role_name: "r_multi".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("multi-role-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_multi_t".into(),
        table_name: "spans".into(),
        role_name: "r_multi".into(),
        filter_column: "tenant_id".into(),
        filter_value: "multi_t".into(),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_multi_u".into(),
        table_name: "spans".into(),
        role_name: "r_multi".into(),
        filter_column: "user_id".into(),
        filter_value: "u1".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Simulate a pre-upgrade v1.12.0 branch stored under the bare key `legacy_proj`.
    db.create_branch("old_b", None, "legacy_proj", "pre-upgrade branch")
        .unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let addr = srv.addr.clone();

    // r_legacy sees, forks, diffs, merges, and drops its pre-upgrade bare branch.
    let (st, body) = http_sql(&addr, Some("leg-role-key-0123456789"), "SHOW BRANCHES");
    assert_eq!(st, 200, "r_legacy SHOW BRANCHES failed: {body}");
    assert!(body.contains("old_b"), "r_legacy must see pre-upgrade old_b: {body}");

    let (st, body) = http_sql(
        &addr,
        Some("leg-role-key-0123456789"),
        "CREATE BRANCH child_b FROM old_b",
    );
    assert_eq!(st, 200, "r_legacy fork from pre-upgrade old_b failed: {body}");

    let (st, body) = http_sql(
        &addr,
        Some("leg-role-key-0123456789"),
        "DIFF BRANCH old_b VS child_b",
    );
    assert_eq!(st, 200, "r_legacy DIFF old_b VS child_b failed: {body}");

    let (st, body) = http_sql(
        &addr,
        Some("leg-role-key-0123456789"),
        "MERGE BRANCH child_b INTO old_b",
    );
    assert_eq!(st, 200, "r_legacy MERGE child_b INTO old_b failed: {body}");

    let (st, body) = http_sql(&addr, Some("leg-role-key-0123456789"), "DROP BRANCH old_b");
    assert_eq!(st, 200, "r_legacy DROP pre-upgrade old_b failed: {body}");

    // Multi-policy role still accepts explicit TENANT 'multi_t' / 'u1' on SQL and REST.
    for t in ["multi_t", "u1", "tenant_id=multi_t;user_id=u1"] {
        let (st, body) = http_sql(
            &addr,
            Some("multi-role-key-0123456789"),
            &format!("SHOW BRANCHES TENANT '{t}'"),
        );
        assert_eq!(st, 200, "multi-policy SQL TENANT '{t}' must succeed: {body}");
        let (st, body) = http_req(
            &addr,
            "GET",
            &format!("/api/v1/branches?tenant={t}"),
            Some("multi-role-key-0123456789"),
            None,
        );
        assert_eq!(st, 200, "multi-policy REST tenant={t} must succeed: {body}");
    }
    let (st, body) = http_sql(
        &addr,
        Some("multi-role-key-0123456789"),
        "SHOW BRANCHES TENANT 'other_t'",
    );
    assert_eq!(st, 403, "multi-policy out-of-scope TENANT must return 403: {body}");

    srv.stop();
}

// =============================================================================
// 8. Apply-level gates (level 1 vs level 2) & Multi-Raft follower 403 recording
// =============================================================================

#[test]
fn apply_level_gates_and_multiraft_follower_deterministic_403() {
    let dir = DirGuard::new("apply_level_and_follower");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    let tadmin_key = "mr-tadmin-key-0123456789";
    let ta_key = "mr-ta-key-0123456789";

    db.create_role(RoleDef {
        role_name: "tadmin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(tadmin_key.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_tadmin".into(),
        table_name: "spans".into(),
        role_name: "tadmin".into(),
        filter_column: "project_id".into(),
        filter_value: "A".into(),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "ta".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(ta_key.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_ta".into(),
        table_name: "spans".into(),
        role_name: "ta".into(),
        filter_column: "project_id".into(),
        filter_value: "t-A".into(),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "ops".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("mr-ops-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.query("CREATE TABLE t_agg (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_agg VALUES (1), (2)").unwrap();

    // Replicated migration replay tolerates `SET ROLE <unknown>` without CLI-role dependency.
    assert!(
        db.query_in_session_replicated_apply("SET ROLE unknown_mig_role", None, "__admin_mig_1")
            .is_ok(),
        "replicated migration SET ROLE must preserve level-1 behavior"
    );

    let tadmin_principal = authenticate_http_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/admin/queries".into(),
            query: String::new(),
            headers: HashMap::from([(
                "authorization".into(),
                format!("Bearer {tadmin_key}"),
            )]),
            body: Vec::new(),
        },
    )
    .unwrap();

    // Level-1 apply preserves dev's admin route, branch tenant key, and fast-agg context behavior.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        let resp = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/admin/queries".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            tadmin_principal.clone(),
        );
        assert_eq!(resp.status, 200, "level-1 admin route must match dev");

        let meta_l1 = db
            .query_as_role("CREATE BRANCH b_lvl1", Some("ta"))
            .unwrap();
        assert_eq!(
            meta_l1.rows[0].get(1),
            Some(&JsonValue::String("t-A".into())),
            "level-1 CREATE BRANCH must keep bare tenant key: {:?}",
            meta_l1.rows
        );

        let agg_l1 = db
            .query_as_role_with_cache(
                "SELECT currentUser() AS u, count() AS n FROM t_agg",
                Some("ops"),
                false,
            )
            .unwrap();
        assert_eq!(
            agg_l1.rows[0][0],
            JsonValue::String("default".into()),
            "level-1 fast-agg must match dev: {:?}",
            agg_l1.rows
        );
    }

    // Level-2 apply enforces RLS-bound admin scoping, column-qualified branches, and fast-agg caller.
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let resp = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/admin/queries".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            tadmin_principal.clone(),
        );
        assert_eq!(resp.status, 403, "level-2 admin route must refuse RLS-bound admin");

        let meta_l2 = db
            .query_as_role("CREATE BRANCH b_lvl2", Some("ta"))
            .unwrap();
        assert_eq!(
            meta_l2.rows[0].get(1),
            Some(&JsonValue::String("project_id=t-A".into())),
            "level-2 CREATE BRANCH must use column-qualified tenant key: {:?}",
            meta_l2.rows
        );

        let agg_l2 = db
            .query_as_role_with_cache(
                "SELECT currentUser() AS u, count() AS n FROM t_agg",
                Some("ops"),
                false,
            )
            .unwrap();
        assert_eq!(
            agg_l2.rows[0][0],
            JsonValue::String("ops".into()),
            "level-2 fast-agg must return caller role: {:?}",
            agg_l2.rows
        );
    }

    // Multi-Raft follower applying a committed level-2 ApplyLocalHttpWrite from an RLS-bound
    // can_admin role records the 403 deterministically and advances without halting.
    let follower_dir = DirGuard::new("mr_follower_rls_admin");
    let follower_db = Arc::new(TrajectDb::open(DbConfig::new(&follower_dir.0)).unwrap());
    follower_db
        .create_role(RoleDef {
            role_name: "tadmin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(tadmin_key.into()),
            created_ns: now_ns(),
        })
        .unwrap();
    follower_db
        .create_policy(RlsPolicy {
            policy_name: "p_tadmin".into(),
            table_name: "spans".into(),
            role_name: "tadmin".into(),
            filter_column: "project_id".into(),
            filter_value: "A".into(),
            created_ns: now_ns(),
        })
        .unwrap();
    let follower = ShardRaftGroup::open(ShardRaftConfig::new(
        9,
        2,
        "127.0.0.1:0",
        HashMap::from([(1, "127.0.0.1:1".into())]),
        follower_dir.0.join("raft"),
        follower_db.clone(),
    ))
    .unwrap();
    let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 1,
        method: "POST".into(),
        path: "/api/v1/internal/shard/prune_traces".into(),
        query: String::new(),
        body_b64: base64_encode(br#"{"trace_ids":[]}"#),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: Some(ReplicatedPrincipal::from_principal(&tadmin_principal)),
    };
    let mut cmd_json = json::parse(&String::from_utf8(cmd.to_bytes()).unwrap()).unwrap();
    if let JsonValue::Object(ref mut m) = cmd_json {
        m.insert("apply_level".into(), JsonValue::Int(2));
    }
    let resp = follower
        .handle_append_entries(&AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![RaftLogEntry {
                index: 1,
                term: 1,
                command: cmd_json.to_canonical_string().into_bytes(),
            }],
            leader_commit: 1,
        })
        .unwrap();
    assert!(resp.success);
    assert_eq!(
        follower.last_applied_index(),
        1,
        "follower must advance past deterministic level-2 RLS-bound admin 403"
    );
    assert!(
        !follower_db.is_multi_raft_apply_halted(),
        "follower apply must not halt on deterministic level-2 RLS-bound admin 403"
    );

    // Multi-Raft follower applying a committed level-2 ExecuteDdl `PURGE TRACE` from an RLS-bound
    // can_admin role whose only policy is on `scores` (no span ownership policy) records the
    // deterministic PermissionDenied and advances without halting.
    follower_db
        .create_role(RoleDef {
            role_name: "score_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("mr-score-admin-0123456789".into()),
            created_ns: now_ns(),
        })
        .unwrap();
    follower_db
        .create_policy(RlsPolicy {
            policy_name: "p_score_admin".into(),
            table_name: "scores".into(),
            role_name: "score_admin".into(),
            filter_column: "project_id".into(),
            filter_value: "A".into(),
            created_ns: now_ns(),
        })
        .unwrap();
    let purge_ddl = MultiRaftCmd::ExecuteDdl {
        fencing_term: 1,
        sql: format!("PURGE TRACE '{}'", TraceId::new_random().to_hex()),
        caller_role: Some("score_admin".into()),
    };
    let mut ddl_json = json::parse(&String::from_utf8(purge_ddl.to_bytes()).unwrap()).unwrap();
    if let JsonValue::Object(ref mut m) = ddl_json {
        m.insert("apply_level".into(), JsonValue::Int(2));
    }
    let resp2 = follower
        .handle_append_entries(&AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 1,
            prev_log_term: 1,
            entries: vec![RaftLogEntry {
                index: 2,
                term: 1,
                command: ddl_json.to_canonical_string().into_bytes(),
            }],
            leader_commit: 2,
        })
        .unwrap();
    assert!(resp2.success);
    assert_eq!(
        follower.last_applied_index(),
        2,
        "follower must advance past deterministic level-2 ExecuteDdl PURGE TRACE refusal"
    );
    assert!(
        !follower_db.is_multi_raft_apply_halted(),
        "follower apply must not halt on deterministic level-2 ExecuteDdl PURGE TRACE refusal"
    );
}

// =============================================================================
// 9. Branch apply-level-1 literal '=', shard read visibility, OIDC determinism,
//    and >256-byte canonical RLS branch keys
// =============================================================================

#[test]
fn branch_level1_literal_equals_shard_visibility_oidc_determinism_and_long_keys() {
    // (a) Level-1 literal tenant string containing '=' preserves bare equality in
    //     segment pruning and base-span branch scans instead of parsing `col=val`.
    {
        let dir = DirGuard::new("br_lvl1_eq");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let literal_eq_tenant = "tenant_id=other";
        db.create_role(RoleDef {
            role_name: "r_eq".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("eq-key-0123456789".into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_eq".into(),
            table_name: "spans".into(),
            role_name: "r_eq".into(),
            filter_column: "project_id".into(),
            filter_value: literal_eq_tenant.into(),
            created_ns: now_ns(),
        })
        .unwrap();
        let tid = TraceId::new_random();
        let sp = make_span(tid, literal_eq_tenant, "eq_span", None);
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();

        let _lvl1 = ApplyLevelScope::enter(1);
        let meta = db.query_as_role("CREATE BRANCH b_eq", Some("r_eq")).unwrap();
        assert_eq!(
            meta.rows[0].get(1),
            Some(&JsonValue::String(literal_eq_tenant.into())),
            "level-1 branch key must preserve bare literal 'tenant_id=other': {:?}",
            meta.rows
        );
        // Base-span scan on b_eq under level 1 must match bare tenant_id == "tenant_id=other"
        // (whereas parsing '=' as `tenant_id = 'other'` would yield 0 spans).
        let base_spans = db
            .list_branch_spans("b_eq", literal_eq_tenant, None)
            .unwrap();
        assert_eq!(
            base_spans.len(),
            1,
            "level-1 base-span scan must match literal '=' tenant without parsing col=val"
        );
        assert_eq!(base_spans[0].trace_id, tid);
        let diff = db.diff_branches("main", "b_eq", literal_eq_tenant).unwrap();
        assert!(diff.added_spans.is_empty());
        assert!(diff.deleted_spans.is_empty());
    }

    // (b) Node-local OIDC policy does not suppress level-2 legacy_bare fallback for durable
    //     RBAC roles, whereas a conflicting durable RBAC role on another column does.
    {
        let dir = DirGuard::new("br_oidc_det");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_role(RoleDef {
            role_name: "ta".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("oidc-det-ta-0123456789".into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_ta".into(),
            table_name: "spans".into(),
            role_name: "ta".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: now_ns(),
        })
        .unwrap();
        // Pre-upgrade bare branch owned by "acme".
        db.create_branch("legacy_acme", None, "acme", "pre-upgrade")
            .unwrap();

        // Simulate a node-local OIDC policy on another column with the same value "acme".
        db.create_policy(RlsPolicy {
            policy_name: "oidc_rls_local1".into(),
            table_name: "spans".into(),
            role_name: "oidc_user_local1".into(),
            filter_column: "org_id".into(),
            filter_value: "acme".into(),
            created_ns: now_ns(),
        })
        .unwrap();

        let show = db.query_as_role("SHOW BRANCHES", Some("ta")).unwrap();
        assert!(
            show.rows
                .iter()
                .any(|r| r.first() == Some(&JsonValue::String("legacy_acme".into()))),
            "node-local oidc_rls_* policy must not hide ta's unambiguous legacy bare branch: {:?}",
            show.rows
        );

        // Adding a durable replicated RBAC policy on org_id='acme' makes bare 'acme' ambiguous.
        db.create_policy(RlsPolicy {
            policy_name: "pol_tc".into(),
            table_name: "spans".into(),
            role_name: "tc".into(),
            filter_column: "org_id".into(),
            filter_value: "acme".into(),
            created_ns: now_ns(),
        })
        .unwrap();
        let show_after = db.query_as_role("SHOW BRANCHES", Some("ta")).unwrap();
        assert!(
            !show_after
                .rows
                .iter()
                .any(|r| r.first() == Some(&JsonValue::String("legacy_acme".into()))),
            "durable cross-column RBAC collision must suppress legacy bare fallback: {:?}",
            show_after.rows
        );
    }

    // (c) Multi-Raft shard held at apply level 1 keeps direct reads aligned with level-1 writes
    //     even when two roles share the same bare value on different RLS columns, then switches
    //     to column-qualified isolation after AdoptApplyLevel(2).
    {
        let dir = DirGuard::new("br_shard_lvl1_vis");
        let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
        let ta_key = "sh1-ta-key-0123456789";
        let tc_key = "sh1-tc-key-0123456789";
        db.create_role(RoleDef {
            role_name: "ta".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(ta_key.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_ta".into(),
            table_name: "spans".into(),
            role_name: "ta".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "tc".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(tc_key.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_tc".into(),
            table_name: "spans".into(),
            role_name: "tc".into(),
            filter_column: "org_id".into(),
            filter_value: "acme".into(),
            created_ns: now_ns(),
        })
        .unwrap();

        let shard = ShardRaftGroup::open(ShardRaftConfig::new(
            11,
            1,
            "127.0.0.1:0",
            HashMap::from([(2, "127.0.0.1:1".into())]),
            dir.0.join("raft"),
            db.clone(),
        ))
        .unwrap();

        // Level-1 write creates branch under bare tenant key "acme".
        {
            let _lvl1 = ApplyLevelScope::enter(1);
            let meta = db.query_as_role("CREATE BRANCH b_l1", Some("ta")).unwrap();
            assert_eq!(meta.rows[0].get(1), Some(&JsonValue::String("acme".into())));
        }

        // Direct SQL + REST reads on this level-1 shard see b_l1 even though tc has org_id='acme'.
        let show = db.query_as_role("SHOW BRANCHES", Some("ta")).unwrap();
        assert!(
            show.rows
                .iter()
                .any(|r| r.first() == Some(&JsonValue::String("b_l1".into()))),
            "level-1 shard direct SHOW BRANCHES must see ta's level-1 branch b_l1: {:?}",
            show.rows
        );
        let sel = db
            .query_as_role("SELECT trace_id FROM spans BRANCH b_l1", Some("ta"))
            .unwrap();
        assert_eq!(sel.columns, vec!["trace_id".to_string()]);

        let ta_principal = authenticate_http_request(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/branches".into(),
                query: String::new(),
                headers: HashMap::from([("authorization".into(), format!("Bearer {ta_key}"))]),
                body: Vec::new(),
            },
        )
        .unwrap();
        let rest_list = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/branches".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            ta_principal,
        );
        assert_eq!(rest_list.status, 200);
        assert!(
            String::from_utf8_lossy(&rest_list.body).contains("b_l1"),
            "level-1 shard REST GET /api/v1/branches must see b_l1: {}",
            String::from_utf8_lossy(&rest_list.body)
        );

        // Adopt level 2 on the shard; subsequent writes/reads isolate ta vs tc by column.
        let mut adopt_json = json::parse(
            &String::from_utf8(MultiRaftCmd::AdoptApplyLevel { level: 2 }.to_bytes()).unwrap(),
        )
        .unwrap();
        if let JsonValue::Object(ref mut m) = adopt_json {
            m.insert("apply_level".into(), JsonValue::Int(2));
        }
        let adopt_cmd = adopt_json.to_canonical_string().into_bytes();
        let resp = shard
            .handle_append_entries(&AppendEntriesReq {
                term: 1,
                leader_id: 2,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: vec![RaftLogEntry {
                    index: 1,
                    term: 1,
                    command: adopt_cmd,
                }],
                leader_commit: 1,
            })
            .unwrap();
        assert!(resp.success);
        assert_eq!(shard.last_applied_index(), 1);

        let m_ta = db.query_as_role("CREATE BRANCH b_l2", Some("ta")).unwrap();
        assert_eq!(
            m_ta.rows[0].get(1),
            Some(&JsonValue::String("project_id=acme".into()))
        );
        let m_tc = db.query_as_role("CREATE BRANCH b_l2", Some("tc")).unwrap();
        assert_eq!(
            m_tc.rows[0].get(1),
            Some(&JsonValue::String("org_id=acme".into()))
        );
        drop(shard);
    }

    // (d) 250-byte bare policy value (valid in v1.12.0; >256 bytes once column-qualified)
    //     succeeds across CREATE/SHOW/DIFF/MERGE/DROP and stays isolated across columns.
    {
        let dir = DirGuard::new("br_long_key");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let long_val = "p".repeat(250);
        db.create_role(RoleDef {
            role_name: "r_long_p".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("long-p-key-0123456789".into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_long_p".into(),
            table_name: "spans".into(),
            role_name: "r_long_p".into(),
            filter_column: "project_id".into(),
            filter_value: long_val.clone(),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "r_long_o".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("long-o-key-0123456789".into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_long_o".into(),
            table_name: "spans".into(),
            role_name: "r_long_o".into(),
            filter_column: "org_id".into(),
            filter_value: long_val.clone(),
            created_ns: now_ns(),
        })
        .unwrap();

        let created = db
            .query_as_role("CREATE BRANCH long_b", Some("r_long_p"))
            .unwrap();
        let stored_key = created.rows[0]
            .get(1)
            .and_then(|v| v.as_str())
            .expect("branch tenant_id");
        assert!(
            stored_key.len() <= 256 && stored_key.starts_with("__rls_b3:"),
            "over-256-byte canonical scope must compact deterministically: {stored_key}"
        );

        let show_p = db
            .query_as_role(&format!("SHOW BRANCHES TENANT '{long_val}'"), Some("r_long_p"))
            .unwrap();
        assert!(
            show_p
                .rows
                .iter()
                .any(|r| r.first() == Some(&JsonValue::String("long_b".into()))),
            "r_long_p must see long_b with explicit 250-byte TENANT: {:?}",
            show_p.rows
        );

        // r_long_o (org_id = same 250-byte value) must not see r_long_p's long_b and can create
        // its own independent long_b.
        let show_o = db.query_as_role("SHOW BRANCHES", Some("r_long_o")).unwrap();
        assert!(
            !show_o
                .rows
                .iter()
                .any(|r| r.first() == Some(&JsonValue::String("long_b".into()))),
            "r_long_o must not see r_long_p's long_b: {:?}",
            show_o.rows
        );
        let created_o = db
            .query_as_role("CREATE BRANCH long_b", Some("r_long_o"))
            .unwrap();
        assert_ne!(
            created.rows[0].get(1),
            created_o.rows[0].get(1),
            "distinct columns with identical 250-byte values must hash to distinct keys"
        );

        assert!(db
            .query_as_role("DIFF BRANCH main VS long_b", Some("r_long_p"))
            .is_ok());
        assert!(db
            .query_as_role("MERGE BRANCH long_b INTO main", Some("r_long_p"))
            .is_ok());
        assert!(db
            .query_as_role("DROP BRANCH long_b", Some("r_long_p"))
            .is_ok());
    }

    // (e) Hashed-prefix `__rls_b3:` segment pinning shortcut is gated at level 2 so level-1
    //     CREATE BRANCH matches dev zonemap pruning for literal `__rls_b3:...` tenant names.
    {
        let dir = DirGuard::new("br_hashed_prefix_pin");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_span(tid, "other_tenant", "pin_span", None)])
            .unwrap();
        db.flush().unwrap();

        {
            let _lvl1 = ApplyLevelScope::enter(1);
            let m1 = db
                .create_branch("b_hash_l1", None, "__rls_b3:deadbeef", "level-1 pin check")
                .unwrap();
            assert!(
                m1.base_segment_ids.is_empty(),
                "level-1 CREATE BRANCH must use zonemap matching rather than hashed-prefix shortcut: {:?}",
                m1.base_segment_ids
            );
        }
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            let m2 = db
                .create_branch("b_hash_l2", None, "__rls_b3:deadbeef", "level-2 pin check")
                .unwrap();
            assert!(
                !m2.base_segment_ids.is_empty(),
                "level-2 CREATE BRANCH must conservatively pin segments for hashed __rls_b3: key"
            );
        }
    }
}

// =============================================================================
// 10. Level-2 PURGE TRACE halts Multi-Raft follower when cold segments detached
// =============================================================================

#[test]
fn level2_purge_trace_halts_follower_when_cold_segments_detached() {
    let dir = DirGuard::new("purge_cold_detached");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let base_ns: u64 = 1_760_000_000_000_000_000;
    let tid_cold = TraceId::new_random();
    let tadmin_key = "cold-tadmin-key-0123456789";

    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.cold_store = Some(Arc::clone(&store));
        let db = TrajectDb::open(cfg).unwrap();
        db.create_role(RoleDef {
            role_name: "tadmin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(tadmin_key.into()),
            created_ns: base_ns,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_tadmin_cold".into(),
            table_name: "spans".into(),
            role_name: "tadmin".into(),
            filter_column: "project_id".into(),
            filter_value: "A".into(),
            created_ns: base_ns,
        })
        .unwrap();
        let mut sp = make_span(tid_cold, "A", "cold_span", None);
        sp.start_ns = base_ns;
        sp.end_ns = base_ns + 1_000_000;
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_purge_test".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: base_ns,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(base_ns + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "segment must move to cold store: {ret:?}"
        );
    }

    // Reopen without cold_store so cold segments are detached and local get_trace_spans is empty.
    let follower_db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    assert!(follower_db.get_trace_spans(&tid_cold).unwrap().is_empty());

    // Direct non-replicated PURGE TRACE as RLS-bound tadmin must fail with InvalidArgument, not
    // return a 0-row no-op.
    let direct_err = follower_db
        .query_as_role(&format!("PURGE TRACE '{}'", tid_cold.to_hex()), Some("tadmin"))
        .expect_err("direct PURGE TRACE with detached cold segments must refuse");
    assert!(
        matches!(direct_err, DbError::InvalidArgument(ref m) if m.contains("cold segment")),
        "expected InvalidArgument mentioning cold segment, got: {direct_err:?}"
    );

    // Replicated Multi-Raft level-2 PURGE TRACE as RLS-bound tadmin must HALT follower apply.
    let tadmin_principal = authenticate_http_request(
        &follower_db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {tadmin_key}"))]),
            body: Vec::new(),
        },
    )
    .unwrap();
    let follower = ShardRaftGroup::open(ShardRaftConfig::new(
        12,
        2,
        "127.0.0.1:0",
        HashMap::from([(1, "127.0.0.1:1".into())]),
        dir.0.join("raft"),
        follower_db.clone(),
    ))
    .unwrap();
    let body_json = format!(r#"{{"sql":"PURGE TRACE '{}'"}}"#, tid_cold.to_hex());
    let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 1,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: base64_encode(body_json.as_bytes()),
        headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
        auth_token: None,
        principal: Some(ReplicatedPrincipal::from_principal(&tadmin_principal)),
    };
    let mut cmd_json = json::parse(&String::from_utf8(cmd.to_bytes()).unwrap()).unwrap();
    if let JsonValue::Object(ref mut m) = cmd_json {
        m.insert("apply_level".into(), JsonValue::Int(2));
    }
    let _ = follower.handle_append_entries(&AppendEntriesReq {
        term: 1,
        leader_id: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![RaftLogEntry {
            index: 1,
            term: 1,
            command: cmd_json.to_canonical_string().into_bytes(),
        }],
        leader_commit: 1,
    });
    assert!(
        follower_db.is_multi_raft_apply_halted(),
        "follower must halt on level-2 PURGE TRACE when cold segments are detached"
    );
    assert_eq!(
        follower.last_applied_index(),
        0,
        "halted follower must not advance past unapplied cold-detached PURGE TRACE"
    );
}

// =============================================================================
// 11. Apply-level parity for PREPARE SET ROLE refusal & EXECUTE dialect flag
// =============================================================================

#[test]
fn apply_level_gates_prepared_set_role_and_execute_dialect() {
    let dir = DirGuard::new("prep_exec_lvl_gate");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_role(RoleDef {
        role_name: "admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("pe-admin-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "tenant_a".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("pe-ta-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();

    // PREPARE ... AS SET ROLE on ClickHouse dialect: allowed at level 1 (dev parity), refused at
    // level 2.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        assert!(
            db.query_in_session_clickhouse_dialect(
                "PREPARE p_sr_l1 AS SET ROLE tenant_a",
                Some("admin"),
                "chtcp-lvl1",
            )
            .is_ok(),
            "level-1 PREPARE AS SET ROLE must preserve dev behavior"
        );
    }
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let err = db
            .query_in_session_clickhouse_dialect(
                "PREPARE p_sr_l2 AS SET ROLE tenant_a",
                Some("admin"),
                "chtcp-lvl2",
            )
            .expect_err("level-2 PREPARE AS SET ROLE on ClickHouse dialect must be refused");
        assert!(
            err.to_string().contains("SET ROLE"),
            "unexpected level-2 error: {err}"
        );
    }

    // EXECUTE dialect preservation: templates keep the originating PREPARE listener's dialect even
    // when executed from another listener, while level-1 forces SqlDialect::Standard.
    db.query_in_session_clickhouse_dialect(
        r"PREPARE p_ch_esc AS SELECT 'a\'b' AS s",
        Some("admin"),
        "chtcp-dial",
    )
    .unwrap();
    db.query_in_session_clickhouse_dialect(
        r"PREPARE p_ch_bs AS SELECT 'a\\b' AS s",
        Some("admin"),
        "chtcp-dial",
    )
    .unwrap();
    // Standard SQL template prepared on Standard listener keeps literal backslashes even when
    // executed from a ClickHouse listener.
    db.query_in_session(
        r"PREPARE p_std_bs AS SELECT 'a\\b' AS s",
        Some("admin"),
        "std-dial",
    )
    .unwrap();
    // SET ROLE prepared on a stateful Standard session is still refused when executed from a
    // ClickHouse listener even though the template's stored dialect is Standard.
    db.query_in_session(
        "PREPARE p_std_sr AS SET ROLE tenant_a",
        Some("admin"),
        "std-dial",
    )
    .unwrap();
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        assert!(
            db.query_in_session_clickhouse_dialect("EXECUTE p_ch_esc", Some("admin"), "chtcp-dial")
                .is_err(),
            "level-1 EXECUTE must keep dev's SqlDialect::Standard reparsing"
        );
    }
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        // ClickHouse-prepared templates keep ClickHouse escaping on both ClickHouse and Standard.
        let res_ch = db
            .query_in_session_clickhouse_dialect("EXECUTE p_ch_esc", Some("admin"), "chtcp-dial")
            .unwrap();
        assert_eq!(
            res_ch.rows,
            vec![vec![JsonValue::String("a'b".into())]],
            "level-2 ClickHouse EXECUTE must use stored ClickHouse dialect: {:?}",
            res_ch.rows
        );
        let res_ch_on_std = db
            .query_in_session("EXECUTE p_ch_esc", Some("admin"), "std-dial")
            .unwrap();
        assert_eq!(
            res_ch_on_std.rows,
            vec![vec![JsonValue::String("a'b".into())]],
            "ClickHouse-prepared template executed on Standard must keep ClickHouse dialect: {:?}",
            res_ch_on_std.rows
        );
        let res_ch_bs_on_std = db
            .query_in_session("EXECUTE p_ch_bs", Some("admin"), "std-dial")
            .unwrap();
        assert_eq!(
            res_ch_bs_on_std.rows,
            vec![vec![JsonValue::String(r"a\b".into())]],
            "ClickHouse-prepared backslash escape executed on Standard must keep ClickHouse dialect"
        );
        // Standard-prepared template executed on ClickHouse must keep Standard literal backslashes.
        let res_std_on_ch = db
            .query_in_session_clickhouse_dialect("EXECUTE p_std_bs", Some("admin"), "chtcp-dial")
            .unwrap();
        assert_eq!(
            res_std_on_ch.rows,
            vec![vec![JsonValue::String(r"a\\b".into())]],
            "Standard-prepared template executed on ClickHouse must keep Standard dialect: {:?}",
            res_std_on_ch.rows
        );
        // Standard-prepared SET ROLE executed on ClickHouse must still be refused with 0A000.
        let err_sr = db
            .query_in_session_clickhouse_dialect(
                "EXECUTE p_std_sr",
                Some("admin"),
                "ch-http-custom-sess",
            )
            .expect_err("Standard-prepared SET ROLE executed on ClickHouse must be refused");
        assert!(
            err_sr.to_string().contains("0A000"),
            "expected SQLSTATE 0A000, got: {err_sr}"
        );
    }
}

// =============================================================================
// 12. GET /api/v1/traces/{id}/timeline media-only trace preservation & RLS
// =============================================================================

#[test]
fn timeline_preserves_media_only_traces_for_unscoped_roles_and_blocks_rls_cross_tenant() {
    let dir = DirGuard::new("timeline_media_only");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    let media_adm_key = "tl-media-adm-0123456789";
    let media_reader_key = "tl-media-rdr-0123456789";
    let tadmin_a_key = "tl-tadmin-a-0123456789";

    // Unscoped non-superuser can_admin role WITHOUT `spans` in allowed_tables.
    db.create_role(RoleDef {
        role_name: "media_adm".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["media_assets".into(), "computer_actions".into()]),
        api_key: Some(media_adm_key.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    // Unscoped non-admin role WITHOUT `spans` in allowed_tables.
    db.create_role(RoleDef {
        role_name: "media_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["media_assets".into(), "computer_actions".into()]),
        api_key: Some(media_reader_key.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    // RLS-bound can_admin role scoped to project_id='A'.
    db.create_role(RoleDef {
        role_name: "tadmin_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(tadmin_a_key.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_tadmin_a".into(),
        table_name: "spans".into(),
        role_name: "tadmin_a".into(),
        filter_column: "project_id".into(),
        filter_value: "A".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Media/action-only trace with ZERO spans on main.
    let tid_media_only = TraceId::new_random();
    let adm_principal = authenticate_http_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/computer-use".into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {media_adm_key}"))]),
            body: Vec::new(),
        },
    )
    .unwrap();
    let cu_body = format!(
        r#"{{"action_id":"act-1","trace_id":"{}","user_id":"u1","step_index":0,"timestamp_ns":{},"action_type":"CLICK","x":10,"y":20,"succeeded":true}}"#,
        tid_media_only.to_hex(),
        now_ns()
    );
    let cu_resp = handle_request_with_principal(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/computer-use".into(),
            query: String::new(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: cu_body.into_bytes(),
        },
        adm_principal.clone(),
    );
    assert!(
        cu_resp.status == 200 || cu_resp.status == 201,
        "computer-use ingest failed: {} {}",
        cu_resp.status,
        String::from_utf8_lossy(&cu_resp.body)
    );

    // Tenant B trace with a span on main.
    let tid_b = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid_b, "B", "b_span", None)])
        .unwrap();

    // Unscoped non-superuser can_admin role (without `spans` grant) gets 200 on media-only trace.
    let tl_adm = handle_request_with_principal(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: format!("/api/v1/traces/{}/timeline", tid_media_only.to_hex()),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        adm_principal,
    );
    assert_eq!(
        tl_adm.status,
        200,
        "unscoped non-superuser admin must get 200 on media-only timeline: {}",
        String::from_utf8_lossy(&tl_adm.body)
    );

    // RLS-bound can_admin role (project_id='A') gets 404 on Tenant B's trace timeline AND on the
    // unowned media-only trace timeline.
    let tadmin_principal = authenticate_http_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: format!("/api/v1/traces/{}/timeline", tid_b.to_hex()),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {tadmin_a_key}"))]),
            body: Vec::new(),
        },
    )
    .unwrap();
    let tl_cross = handle_request_with_principal(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: format!("/api/v1/traces/{}/timeline", tid_b.to_hex()),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        tadmin_principal.clone(),
    );
    assert_eq!(
        tl_cross.status, 404,
        "RLS-bound admin must get 404 on another tenant's timeline"
    );
    let tl_rls_media = handle_request_with_principal(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: format!("/api/v1/traces/{}/timeline", tid_media_only.to_hex()),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        tadmin_principal,
    );
    assert_eq!(
        tl_rls_media.status, 404,
        "RLS-bound admin must get 404 on unowned media-only timeline"
    );

    // Control: non-admin role without admin privilege is refused at the HTTP router as before.
    let rdr_principal = authenticate_http_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: format!("/api/v1/traces/{}/timeline", tid_media_only.to_hex()),
            query: String::new(),
            headers: HashMap::from([(
                "authorization".into(),
                format!("Bearer {media_reader_key}"),
            )]),
            body: Vec::new(),
        },
    )
    .unwrap();
    let tl_rdr = handle_request_with_principal(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: format!("/api/v1/traces/{}/timeline", tid_media_only.to_hex()),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        rdr_principal,
    );
    assert_eq!(tl_rdr.status, 403);
}

// =============================================================================
// 13. Injective encoding for branch tenant keys containing ';', '=', and '%'
// =============================================================================

#[test]
fn branch_injective_encoding_prevents_semicolon_and_equals_collision() {
    let dir = DirGuard::new("br_injective_enc");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // Role X: single policy org_id = 'a;project_id=b'
    db.create_role(RoleDef {
        role_name: "rx".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("inj-rx-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_rx".into(),
        table_name: "spans".into(),
        role_name: "rx".into(),
        filter_column: "org_id".into(),
        filter_value: "a;project_id=b".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Role Y: two policies org_id = 'a' AND project_id = 'b'
    db.create_role(RoleDef {
        role_name: "ry".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("inj-ry-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_ry_org".into(),
        table_name: "spans".into(),
        role_name: "ry".into(),
        filter_column: "org_id".into(),
        filter_value: "a".into(),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_ry_proj".into(),
        table_name: "spans".into(),
        role_name: "ry".into(),
        filter_column: "project_id".into(),
        filter_value: "b".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Role Z: literal percent-escape string org_id = 'a%3Bproject_id%3Db'
    db.create_role(RoleDef {
        role_name: "rz".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("inj-rz-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_rz".into(),
        table_name: "spans".into(),
        role_name: "rz".into(),
        filter_column: "org_id".into(),
        filter_value: "a%3Bproject_id%3Db".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    let tid_x = TraceId::new_random();
    let tid_y = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid_x, "other", "span_x", Some("a;project_id=b")),
        make_span(tid_y, "b", "span_y", Some("a")),
    ])
    .unwrap();
    db.flush().unwrap();

    let mx = db.query_as_role("CREATE BRANCH shared", Some("rx")).unwrap();
    let my = db.query_as_role("CREATE BRANCH shared", Some("ry")).unwrap();
    let mz = db.query_as_role("CREATE BRANCH shared", Some("rz")).unwrap();
    let tx = mx.rows[0].get(1).and_then(|v| v.as_str()).unwrap().to_string();
    let ty = my.rows[0].get(1).and_then(|v| v.as_str()).unwrap().to_string();
    let tz = mz.rows[0].get(1).and_then(|v| v.as_str()).unwrap().to_string();
    assert_eq!(tx, "org_id=a%3Bproject_id%3Db");
    assert_eq!(ty, "org_id=a;project_id=b");
    assert_eq!(tz, "org_id=a%253Bproject_id%253Db");
    assert_ne!(tx, ty);
    assert_ne!(tx, tz);
    assert_ne!(ty, tz);

    db.query_as_role("CREATE BRANCH only_x", Some("rx")).unwrap();
    db.query_as_role("CREATE BRANCH only_y", Some("ry")).unwrap();

    let show_x = db.query_as_role("SHOW BRANCHES", Some("rx")).unwrap();
    let show_y = db.query_as_role("SHOW BRANCHES", Some("ry")).unwrap();
    assert!(
        show_x.rows.iter().any(|r| r.first() == Some(&JsonValue::String("only_x".into())))
            && !show_x.rows.iter().any(|r| r.first() == Some(&JsonValue::String("only_y".into()))),
        "rx must see only_x and never only_y: {:?}",
        show_x.rows
    );
    assert!(
        show_y.rows.iter().any(|r| r.first() == Some(&JsonValue::String("only_y".into())))
            && !show_y.rows.iter().any(|r| r.first() == Some(&JsonValue::String("only_x".into()))),
        "ry must see only_y and never only_x: {:?}",
        show_y.rows
    );

    // Base span reads & diff/merge on rx's branch see ONLY rx's span (never ry's span).
    let spans_x = db
        .list_branch_spans_for_role("shared", &tx, None, Some("rx"), &[])
        .unwrap();
    assert_eq!(spans_x.len(), 1);
    assert_eq!(spans_x[0].trace_id, tid_x);
    let spans_y = db
        .list_branch_spans_for_role("shared", &ty, None, Some("ry"), &[])
        .unwrap();
    assert_eq!(spans_y.len(), 1);
    assert_eq!(spans_y[0].trace_id, tid_y);

    // Diff on rx's branch succeeds without leaking ry's rows.
    let diff_x = db
        .query_as_role("DIFF BRANCH main VS shared", Some("rx"))
        .unwrap();
    assert!(!diff_x.columns.is_empty());
}

// =============================================================================
// 14. Non-admin RLS role with explicit query_log grant keeps v1.12.0 access
// =============================================================================

#[test]
fn non_admin_rls_role_with_explicit_query_log_grant_keeps_access() {
    let dir = DirGuard::new("explicit_ql_grant");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // Non-admin RLS-bound role WITH explicit query_log / system.query_log / system.processes grant.
    db.create_role(RoleDef {
        role_name: "ta_ql".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from([
            "spans".into(),
            "query_log".into(),
            "system.query_log".into(),
            "system.processes".into(),
        ]),
        api_key: Some("ql-ta-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_ta_ql".into(),
        table_name: "spans".into(),
        role_name: "ta_ql".into(),
        filter_column: "project_id".into(),
        filter_value: "A".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // RLS-bound can_admin role with wildcard '*' (relying on can_admin, NOT an explicit table grant).
    db.create_role(RoleDef {
        role_name: "tadmin_wild".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("ql-tadm-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_tadm_wild".into(),
        table_name: "spans".into(),
        role_name: "tadmin_wild".into(),
        filter_column: "project_id".into(),
        filter_value: "A".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Non-admin RLS role with explicit grant continues to succeed across SELECT, SHOW QUERIES,
    // EXPLAIN / EXPLAIN ANALYZE / EXPLAIN ESTIMATE, and CTE-shadowed query_log (v1.12.0 compat).
    for ok_sql in [
        "SHOW QUERIES",
        "SELECT count() FROM query_log",
        "SELECT count() FROM system.query_log",
        "SELECT count() FROM system.processes",
        "EXPLAIN SELECT count() FROM query_log",
        "EXPLAIN ANALYZE SELECT count() FROM query_log",
        "EXPLAIN ESTIMATE SELECT count() FROM query_log",
        "EXPLAIN SELECT count() FROM system.query_log",
        "EXPLAIN SELECT count() FROM system.processes",
        "WITH query_log AS (SELECT 1 AS x) SELECT * FROM query_log",
        "EXPLAIN WITH query_log AS (SELECT 1 AS x) SELECT * FROM query_log",
    ] {
        assert!(
            db.query_as_role(ok_sql, Some("ta_ql")).is_ok(),
            "non-admin RLS role with explicit grant must succeed on `{ok_sql}`: {:?}",
            db.query_as_role(ok_sql, Some("ta_ql"))
        );
    }

    // RLS-bound can_admin role without explicit grant is refused with PermissionDenied across
    // SELECT, SHOW, KILL, EXPLAIN variants, and CTE-shadowed query_log.
    for sql in [
        "SHOW QUERIES",
        "SELECT count() FROM query_log",
        "SELECT count() FROM system.query_log",
        "SELECT count() FROM system.processes",
        "EXPLAIN SELECT count() FROM query_log",
        "EXPLAIN ANALYZE SELECT count() FROM query_log",
        "EXPLAIN ESTIMATE SELECT count() FROM query_log",
        "EXPLAIN SELECT count() FROM system.query_log",
        "EXPLAIN SELECT count() FROM system.processes",
        "WITH query_log AS (SELECT 1 AS x) SELECT * FROM query_log",
        "EXPLAIN WITH query_log AS (SELECT 1 AS x) SELECT * FROM query_log",
        "SHOW PROCESSES",
        "KILL QUERY WHERE query_id = 'none'",
    ] {
        let err = db
            .query_as_role(sql, Some("tadmin_wild"))
            .expect_err(&format!("RLS-bound can_admin must be refused on `{sql}`"));
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "expected PermissionDenied on `{sql}`, got: {err:?}"
        );
    }
}

// =============================================================================
// 15. Fast-agg caller context propagates distinct active_actor & active_database
// =============================================================================

#[test]
fn fast_agg_propagates_distinct_active_actor_and_active_database() {
    let dir = DirGuard::new("fast_agg_actor_db");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let ops_key = "fa-ops-key-0123456789";

    db.create_role(RoleDef {
        role_name: "ops".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(ops_key.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.query("CREATE DATABASE analytics").unwrap();
    db.query("CREATE TABLE default.t1 (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO default.t1 VALUES (1), (2)").unwrap();

    // Principal whose authenticated actor ("alice@corp.io") differs from its resolved RBAC role
    // ("ops") and whose active database ("analytics") differs from "default".
    let mut alice_principal = authenticate_http_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {ops_key}"))]),
            body: Vec::new(),
        },
    )
    .unwrap();
    alice_principal.actor = "alice@corp.io".into();

    // Derived projection: currentUser() returns distinct active_actor ("alice@corp.io"), NOT "ops".
    let r1 = db
        .execute_sql_with_database_and_role(
            "SELECT currentUser() AS u, count() AS n FROM default.t1",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert_eq!(
        r1.rows,
        vec![vec![
            JsonValue::String("alice@corp.io".into()),
            JsonValue::Int(2)
        ]],
        "fast-agg currentUser() must return active_actor: {:?}",
        r1.rows
    );

    // Wrapped derived projection: upper(currentUser()) returns "ALICE@CORP.IO".
    let r2 = db
        .execute_sql_with_database_and_role(
            "SELECT upper(currentUser()) AS u, count() AS n FROM default.t1",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert_eq!(
        r2.rows,
        vec![vec![
            JsonValue::String("ALICE@CORP.IO".into()),
            JsonValue::Int(2)
        ]],
        "fast-agg upper(currentUser()) must return uppercased active_actor: {:?}",
        r2.rows
    );

    // HAVING: matches active_actor ("alice@corp.io"), rejects bare role ("ops").
    let r3 = db
        .execute_sql_with_database_and_role(
            "SELECT count() AS n FROM default.t1 HAVING currentUser() = 'alice@corp.io'",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert_eq!(r3.rows, vec![vec![JsonValue::Int(2)]]);
    let r3_neg = db
        .execute_sql_with_database_and_role(
            "SELECT count() AS n FROM default.t1 HAVING currentUser() = 'ops'",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert!(
        r3_neg.rows.is_empty(),
        "fast-agg HAVING currentUser() = 'ops' must return 0 rows when actor is alice@corp.io: {:?}",
        r3_neg.rows
    );

    // Non-default active_database: currentDatabase() returns "analytics" in both projection & HAVING.
    let r4 = db
        .execute_sql_with_database_and_role(
            "SELECT currentDatabase() AS db, count() AS n FROM default.t1",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert_eq!(
        r4.rows,
        vec![vec![
            JsonValue::String("analytics".into()),
            JsonValue::Int(2)
        ]],
        "fast-agg currentDatabase() must return active_database 'analytics': {:?}",
        r4.rows
    );
    let r4_hav = db
        .execute_sql_with_database_and_role(
            "SELECT count() AS n FROM default.t1 HAVING currentDatabase() = 'analytics'",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert_eq!(r4_hav.rows, vec![vec![JsonValue::Int(2)]]);
    let r4_neg = db
        .execute_sql_with_database_and_role(
            "SELECT count() AS n FROM default.t1 HAVING currentDatabase() = 'default'",
            Some("analytics"),
            &alice_principal,
        )
        .unwrap();
    assert!(
        r4_neg.rows.is_empty(),
        "fast-agg HAVING currentDatabase() = 'default' must return 0 rows in 'analytics': {:?}",
        r4_neg.rows
    );
}

#[test]
fn scoped_trace_purge_isolates_cross_tenant_branch_overlays_across_http_sql_and_raft() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    let dir = DirGuard::new("scoped_trace_purge_branch_rls");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    let key_a = "rls-br-admin-a-key-0123456789";
    let key_b = "rls-br-admin-b-key-0123456789";

    for (role, key, proj) in [
        ("admin_a", key_a, "tenant_a"),
        ("admin_b", key_b, "tenant_b"),
    ] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(key.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("p_{role}"),
            table_name: "spans".into(),
            role_name: role.into(),
            filter_column: "project_id".into(),
            filter_value: proj.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }

    let auth_as = |key: &str, method: &str, path: &str| {
        authenticate_http_request(
            &db,
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                query: String::new(),
                headers: HashMap::from([("authorization".into(), format!("Bearer {key}"))]),
                body: Vec::new(),
            },
        )
        .unwrap()
    };

    // Tenant A creates branch `alt` and writes trace `tid_shared` (span + overlay eval) and
    // eval-only trace `tid_eval_only` onto Tenant A's branch `alt`.
    db.query_as_role("CREATE BRANCH alt", Some("admin_a"))
        .unwrap();
    let branch_a_tenant = db
        .list_branches(None)
        .into_iter()
        .find(|b| b.name == "alt")
        .expect("branch alt must exist")
        .tenant_id;

    let tid_shared = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_eval_only = TraceId::new_random();
    let tid_own_a = TraceId::new_random();
    let sid_own_a = SpanId::new_random();
    let now = now_ns();

    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', 'tenant_a_branch_span', 'tenant a secret')",
            tid_shared.to_hex(),
            sid_a.to_hex()
        ),
        Some("admin_a"),
    )
    .unwrap();
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', 'tenant_a_own_del', 'tenant a own')",
            tid_own_a.to_hex(),
            sid_own_a.to_hex()
        ),
        Some("admin_a"),
    )
    .unwrap();

    let mk_eval = |id: &str, tid: TraceId, sid: Option<SpanId>| EvalScore {
        score_id: id.into(),
        trace_id: tid,
        span_id: sid,
        name: "qa".into(),
        value_num: Some(0.95),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v1".into(),
        rationale: "tenant a branch eval".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now,
        version_ns: now,
    };
    db.branches
        .write_evals_to_branch(
            "alt",
            &branch_a_tenant,
            vec![
                mk_eval("ev_shared_a", tid_shared, Some(sid_a)),
                mk_eval("ev_only_a", tid_eval_only, None),
                mk_eval("ev_own_a", tid_own_a, Some(sid_own_a)),
            ],
        )
        .unwrap();

    let assert_a_intact = |phase: &str| {
        let rows = db
            .query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_shared.to_hex()
                ),
                Some("admin_a"),
            )
            .unwrap()
            .rows;
        assert_eq!(
            rows.len(),
            1,
            "{phase}: Tenant A's branch overlay span must remain intact"
        );
        let meta = db.branches.get_branch("alt", &branch_a_tenant).unwrap();
        assert!(
            meta.overlay_evals
                .values()
                .any(|e| e.trace_id == tid_shared),
            "{phase}: Tenant A's branch overlay eval for tid_shared must remain intact"
        );
        assert!(
            meta.overlay_evals
                .values()
                .any(|e| e.trace_id == tid_eval_only),
            "{phase}: Tenant A's eval-only branch overlay must remain intact"
        );
    };

    // Tenant B also creates its own branch `alt` to verify caller-namespace branch erasure
    // stays completely isolated from Tenant A's branch namespace across all 3 table cases.
    db.query_as_role("CREATE BRANCH alt", Some("admin_b"))
        .unwrap();

    // Case 1 (Main none): NO main spans for `tid_shared` or `tid_eval_only`.
    // Tenant A's branch overlays must never change Tenant B's answer or be modified; Tenant B's
    // own branch rows (if present) ARE erased cleanly with OK + counts.
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', 'b_branch_case1', 'b case 1')",
            tid_shared.to_hex(),
            SpanId::new_random().to_hex(),
        ),
        Some("admin_b"),
    )
    .unwrap();
    {
        let path = format!("/api/v1/traces/{}", tid_shared.to_hex());
        let p_b = auth_as(key_b, "DELETE", &path);
        let resp = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "DELETE".into(),
                path,
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            p_b,
        );
        assert_eq!(
            resp.status, 200,
            "no-main/http: Tenant B HTTP DELETE must succeed (200) without being blocked by A's branch, got {}: {}",
            resp.status, String::from_utf8_lossy(&resp.body)
        );
        let body_json = json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        assert_eq!(
            body_json.get("spans_purged").and_then(|v| v.as_i64()),
            Some(1),
            "no-main/http: Tenant B must see its own erased branch span count: {body_json:?}"
        );
        assert!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_shared.to_hex()
                ),
                Some("admin_b"),
            )
            .unwrap()
            .rows
            .is_empty(),
            "no-main/http: Tenant B's own branch span must be erased"
        );
    }
    {
        let path = format!("/api/v1/traces/{}", tid_eval_only.to_hex());
        let p_b = auth_as(key_b, "DELETE", &path);
        let resp = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "DELETE".into(),
                path,
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            p_b,
        );
        assert_eq!(resp.status, 200);
        let body_json = json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        assert_eq!(body_json.get("spans_purged").and_then(|v| v.as_i64()), Some(0));

        let sql_res = db
            .query_as_role(
                &format!("PURGE TRACE '{}'", tid_eval_only.to_hex()),
                Some("admin_b"),
            )
            .unwrap();
        assert_eq!(
            sql_res.rows[0].get(1),
            Some(&JsonValue::Int(0)),
            "no-main/sql: Tenant B SQL PURGE TRACE returns 0 when B has no rows: {:?}",
            sql_res.rows
        );
    }
    assert_a_intact("after Case 1 (main none) Tenant B deletes");

    // Case 2 (Main all caller's): Tenant B ingests its OWN main spans (and a branch span) for
    // `tid_shared` and `tid_eval_only` while Tenant A still has its branch overlays.
    // Tenant B's main rows AND B's branch rows MUST be erased (OK with both counts), while
    // Tenant A's branch overlays remain completely unchanged!
    db.ingest_spans_as_role(
        vec![
            make_span(tid_shared, "tenant_b", "b_main_span", None),
            make_span(tid_eval_only, "tenant_b", "b_main_eval_span", None),
        ],
        Some("admin_b"),
    )
    .unwrap();
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', 'b_br_case2_http', 'b2h'), ('{}', '{}', 'b_br_case2_sql', 'b2s')",
            tid_shared.to_hex(),
            SpanId::new_random().to_hex(),
            tid_eval_only.to_hex(),
            SpanId::new_random().to_hex(),
        ),
        Some("admin_b"),
    )
    .unwrap();

    // Case 2a: HTTP DELETE erases B's main + B's branch (count == 2), A's branch untouched.
    {
        let path = format!("/api/v1/traces/{}", tid_shared.to_hex());
        let p_b = auth_as(key_b, "DELETE", &path);
        let resp = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "DELETE".into(),
                path,
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            p_b,
        );
        assert_eq!(
            resp.status, 200,
            "case2/http: Tenant B HTTP DELETE must erase B's own main+branch, got {}: {}",
            resp.status, String::from_utf8_lossy(&resp.body)
        );
        let body_json = json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        assert_eq!(
            body_json.get("spans_purged").and_then(|v| v.as_i64()),
            Some(2),
            "case2/http: expected main + branch span count == 2: {body_json:?}"
        );
        assert!(
            db.get_trace_spans(&tid_shared).unwrap().is_empty(),
            "case2/http: Tenant B's main span for tid_shared must be gone"
        );
        assert!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_shared.to_hex()
                ),
                Some("admin_b"),
            )
            .unwrap()
            .rows
            .is_empty(),
            "case2/http: Tenant B's branch span for tid_shared must be gone"
        );
    }

    // Case 2b: SQL PURGE TRACE erases B's main + B's branch (count == 2), A's branch untouched.
    {
        let sql_res = db
            .query_as_role(
                &format!("PURGE TRACE '{}'", tid_eval_only.to_hex()),
                Some("admin_b"),
            )
            .unwrap();
        assert_eq!(
            sql_res.rows[0].get(1),
            Some(&JsonValue::Int(2)),
            "case2/sql: expected main + branch span count == 2: {:?}",
            sql_res.rows
        );
        assert!(
            db.get_trace_spans(&tid_eval_only).unwrap().is_empty(),
            "case2/sql: Tenant B's main span for tid_eval_only must be gone"
        );
        assert!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_eval_only.to_hex()
                ),
                Some("admin_b"),
            )
            .unwrap()
            .rows
            .is_empty(),
            "case2/sql: Tenant B's branch span for tid_eval_only must be gone"
        );
    }
    assert_a_intact("after Case 2 (main all B's) Tenant B deletes");

    // Case 3 (Main has foreign rows): Tenant A owns main spans for `tid_foreign_http` and
    // `tid_foreign_sql`; BOTH Tenant A and Tenant B also have branch rows for those traces.
    // Tenant B's HTTP DELETE returns 403 and SQL PURGE TRACE returns 0 rows (v1.13.2 answers),
    // keeping A's main and A's branch intact while erasing B's own branch rows!
    let tid_foreign_http = TraceId::new_random();
    let tid_foreign_sql = TraceId::new_random();
    let tid_foreign_raft_only_a = TraceId::new_random();
    db.ingest_spans_as_role(
        vec![
            make_span(tid_foreign_http, "tenant_a", "a_main_foreign_http", None),
            make_span(tid_foreign_sql, "tenant_a", "a_main_foreign_sql", None),
            make_span(tid_foreign_raft_only_a, "tenant_a", "a_main_raft_only", None),
        ],
        Some("admin_a"),
    )
    .unwrap();
    for tid in [tid_foreign_http, tid_foreign_sql] {
        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', 'a_br_keep', 'a')",
                tid.to_hex(),
                SpanId::new_random().to_hex(),
            ),
            Some("admin_a"),
        )
        .unwrap();
        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', 'b_br_erase', 'b')",
                tid.to_hex(),
                SpanId::new_random().to_hex(),
            ),
            Some("admin_b"),
        )
        .unwrap();
    }
    {
        let path = format!("/api/v1/traces/{}", tid_foreign_http.to_hex());
        let p_b = auth_as(key_b, "DELETE", &path);
        let resp = handle_request_with_principal(
            &db,
            &HttpRequest {
                method: "DELETE".into(),
                path,
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            p_b,
        );
        assert_eq!(
            resp.status, 403,
            "case3/http: foreign main rows must return v1.13.2 HTTP 403, got {}: {}",
            resp.status, String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(
            db.get_trace_spans(&tid_foreign_http).unwrap().len(),
            1,
            "case3/http: foreign main span must remain intact"
        );
        assert_eq!(
            db.branches
                .get_branch("alt", &branch_a_tenant)
                .unwrap()
                .overlay_spans
                .values()
                .filter(|sp| sp.trace_id == tid_foreign_http)
                .count(),
            1,
            "case3/http: Tenant A's branch overlay span must remain intact"
        );
        assert_eq!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_foreign_http.to_hex()
                ),
                Some("admin_a"),
            )
            .unwrap()
            .rows
            .len(),
            2,
            "case3/http: Tenant A must see both its main span and its branch overlay span on alt"
        );
        assert!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_foreign_http.to_hex()
                ),
                Some("admin_b"),
            )
            .unwrap()
            .rows
            .is_empty(),
            "case3/http: Tenant B's own branch span must be erased even when main has foreign rows"
        );
    }
    {
        let sql_res = db
            .query_as_role(
                &format!("PURGE TRACE '{}'", tid_foreign_sql.to_hex()),
                Some("admin_b"),
            )
            .unwrap();
        assert_eq!(
            sql_res.rows[0].get(1),
            Some(&JsonValue::Int(0)),
            "case3/sql: foreign main rows must return v1.13.2 0-row SQL response"
        );
        assert_eq!(
            db.get_trace_spans(&tid_foreign_sql).unwrap().len(),
            1,
            "case3/sql: foreign main span must remain intact"
        );
        assert_eq!(
            db.branches
                .get_branch("alt", &branch_a_tenant)
                .unwrap()
                .overlay_spans
                .values()
                .filter(|sp| sp.trace_id == tid_foreign_sql)
                .count(),
            1,
            "case3/sql: Tenant A's branch overlay span must remain intact"
        );
        assert_eq!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_foreign_sql.to_hex()
                ),
                Some("admin_a"),
            )
            .unwrap()
            .rows
            .len(),
            2,
            "case3/sql: Tenant A must see both its main span and its branch overlay span on alt"
        );
        assert!(
            db.query_as_role(
                &format!(
                    "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                    tid_foreign_sql.to_hex()
                ),
                Some("admin_b"),
            )
            .unwrap()
            .rows
            .is_empty(),
            "case3/sql: Tenant B's own branch span must be erased even when main has foreign rows"
        );
    }

    // Multi-Raft leader pre-authorization:
    // (a) Main has foreign rows and caller has NO branch rows -> rejected before Raft log append.
    // (b) Main has caller's own rows while Tenant A has branch rows -> accepted and erases B's main
    //     without touching Tenant A's branch!
    let raft_dir = DirGuard::new("scoped_trace_purge_branch_raft");
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        11,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        &raft_dir.0,
        db.clone(),
    ))
    .unwrap();
    let _ = group.trigger_election().unwrap();
    let _ = group.apply_committed().unwrap();
    assert!(
        group.maybe_propose_apply_level_adoption().unwrap(),
        "single-node group must propose apply level 3 adoption"
    );
    let _ = group.apply_committed().unwrap();
    assert_eq!(
        group.apply_level(),
        trajectdb::cluster::apply_level::LEVEL_GDPR_BRANCH_OVERLAY_ERASURE,
        "cluster test must explicitly run at apply level 3"
    );
    let log_len_before = group.status().unwrap().log_len;
    let foreign_path = format!("/api/v1/traces/{}", tid_foreign_raft_only_a.to_hex());
    let p_b_foreign = auth_as(key_b, "DELETE", &foreign_path);
    let raft_err = group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "DELETE".into(),
                path: foreign_path,
                query: String::new(),
                body_b64: String::new(),
                headers: BTreeMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
                auth_token: Some(key_b.into()),
                principal: Some(ReplicatedPrincipal::from_principal(&p_b_foreign)),
            },
            None,
        )
        .expect_err("Multi-Raft leader pre-auth must refuse foreign main trace when caller has no branch rows");
    assert!(
        matches!(raft_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied from Multi-Raft leader pre-auth, got: {raft_err:?}"
    );
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before,
        "rejected foreign-main DELETE /api/v1/traces must not append to Raft log"
    );

    db.ingest_spans_as_role(
        vec![make_span(tid_shared, "tenant_b", "b_main_raft_own", None)],
        Some("admin_b"),
    )
    .unwrap();
    let own_path_b = format!("/api/v1/traces/{}", tid_shared.to_hex());
    let p_b_own = auth_as(key_b, "DELETE", &own_path_b);
    let _ = group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "DELETE".into(),
                path: own_path_b,
                query: String::new(),
                body_b64: String::new(),
                headers: BTreeMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
                auth_token: Some(key_b.into()),
                principal: Some(ReplicatedPrincipal::from_principal(&p_b_own)),
            },
            None,
        )
        .expect("Multi-Raft leader must allow Tenant B to purge its own main trace even when A has a branch row");
    let _ = group.apply_committed().unwrap();
    assert!(
        db.get_trace_spans(&tid_shared).unwrap().is_empty(),
        "Multi-Raft apply must erase Tenant B's main span"
    );
    drop(group);
    assert_a_intact("after Multi-Raft scoped trace purge");

    // Positive control: Tenant A CAN delete its own branch-only trace via HTTP DELETE.
    let own_path = format!("/api/v1/traces/{}", tid_own_a.to_hex());
    let p_a = auth_as(key_a, "DELETE", &own_path);
    let resp_a = handle_request_with_principal(
        &db,
        &HttpRequest {
            method: "DELETE".into(),
            path: own_path,
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
        p_a,
    );
    assert_eq!(
        resp_a.status, 200,
        "Tenant A own branch-only trace HTTP DELETE must succeed: {}",
        String::from_utf8_lossy(&resp_a.body)
    );
    assert!(
        db.query_as_role(
            &format!(
                "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                tid_own_a.to_hex()
            ),
            Some("admin_a"),
        )
        .unwrap()
        .rows
        .is_empty(),
        "Tenant A's own purged branch span must be removed"
    );
    let meta_after = db.branches.get_branch("alt", &branch_a_tenant).unwrap();
    assert!(
        !meta_after
            .overlay_evals
            .values()
            .any(|e| e.trace_id == tid_own_a),
        "Tenant A's own purged branch overlay eval must be removed"
    );
}

#[test]
fn scoped_admin_sql_purge_trace_erases_branch_only_overlay_and_respects_apply_level_3() {
    use trajectdb::cluster::apply_level::LEVEL_GDPR_BRANCH_OVERLAY_ERASURE;

    let dir = DirGuard::new("scoped_admin_branch_only_sql_purge");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());

    db.create_role(RoleDef {
        role_name: "admin_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("rls-branch-only-admin-a-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_admin_a".into(),
        table_name: "spans".into(),
        role_name: "admin_a".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    db.query_as_role("CREATE BRANCH alt", Some("admin_a"))
        .unwrap();

    let tid_direct = TraceId::new_random();
    let tid_level3 = TraceId::new_random();
    let tid_survivor = TraceId::new_random();

    for (tid, name) in [
        (tid_direct, "branch_only_direct"),
        (tid_level3, "branch_only_level3"),
        (tid_survivor, "branch_only_survivor"),
    ] {
        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, output_text) VALUES ('{}', '{}', '{name}', 'scoped branch row')",
                tid.to_hex(),
                SpanId::new_random().to_hex()
            ),
            Some("admin_a"),
        )
        .unwrap();
    }

    // Confirm zero main spans and 3 branch overlay spans before purging.
    assert!(
        db.query_as_role("SELECT trace_id FROM spans", Some("admin_a"))
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(
        db.query_as_role("SELECT trace_id FROM spans BRANCH 'alt'", Some("admin_a"))
            .unwrap()
            .rows
            .len(),
        3
    );

    // Level-2 replicated apply preserves v1.13.2 semantics (main-only lookup -> 0-row no-op,
    // branch overlay remains intact).
    {
        let _lvl2 = ApplyLevelScope::enter(LEVEL_GDPR_BRANCH_OVERLAY_ERASURE - 1);
        let l2_res = db
            .query_as_role(
                &format!("PURGE TRACE '{}'", tid_direct.to_hex()),
                Some("admin_a"),
            )
            .unwrap();
        assert_eq!(
            l2_res.rows[0].get(1),
            Some(&JsonValue::Int(0)),
            "level-2 replicated SQL PURGE TRACE on branch-only trace must preserve v1.13.2 0-row no-op"
        );
    }
    assert_eq!(
        db.query_as_role(
            &format!(
                "SELECT trace_id FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                tid_direct.to_hex()
            ),
            Some("admin_a"),
        )
        .unwrap()
        .rows
        .len(),
        1,
        "level-2 PURGE TRACE must leave branch overlay intact"
    );

    // Direct SQL PURGE TRACE by Tenant A's own scoped admin erases the branch-only span cleanly.
    let direct_res = db
        .query_as_role(
            &format!("PURGE TRACE '{}'", tid_direct.to_hex()),
            Some("admin_a"),
        )
        .unwrap();
    assert_eq!(
        direct_res.rows[0].get(1),
        Some(&JsonValue::Int(1)),
        "direct SQL PURGE TRACE by own scoped admin must erase branch-only span: {:?}",
        direct_res.rows
    );
    assert!(
        db.query_as_role(
            &format!(
                "SELECT trace_id FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                tid_direct.to_hex()
            ),
            Some("admin_a"),
        )
        .unwrap()
        .rows
        .is_empty(),
        "purged branch-only span must no longer be readable on branch alt"
    );

    // Level-3 replicated SQL PURGE TRACE by Tenant A's own scoped admin also erases the branch-only span.
    {
        let _lvl3 = ApplyLevelScope::enter(LEVEL_GDPR_BRANCH_OVERLAY_ERASURE);
        let l3_res = db
            .query_as_role(
                &format!("PURGE TRACE '{}'", tid_level3.to_hex()),
                Some("admin_a"),
            )
            .unwrap();
        assert_eq!(
            l3_res.rows[0].get(1),
            Some(&JsonValue::Int(1)),
            "level-3 replicated SQL PURGE TRACE by own scoped admin must erase branch-only span"
        );
    }

    // Merging branch `alt` into `main` must NOT materialize either purged trace, while merging the
    // surviving trace cleanly.
    db.query_as_role(
        "MERGE BRANCH alt INTO main WITH CONFLICT SOURCE_WINS",
        Some("admin_a"),
    )
    .unwrap();
    let main_rows = db
        .query_as_role("SELECT trace_id FROM spans", Some("admin_a"))
        .unwrap()
        .rows;
    assert_eq!(
        main_rows,
        vec![vec![JsonValue::String(tid_survivor.to_hex())]],
        "MERGE BRANCH must materialize only the surviving trace on main"
    );
}


#[test]
fn scoped_trace_purge_handles_operator_merged_default_branch_and_two_roles_of_one_tenant() {
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request_with_principal;
    use trajectdb::storage::branching::MergeConflictPolicy;

    let dir = DirGuard::new("scoped_trace_purge_default_and_two_roles");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());

    let key_b = "k-admin-b-ops-0123456789";
    db.create_role(RoleDef {
        role_name: "admin_b".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(key_b.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_b".into(),
        table_name: "spans".into(),
        role_name: "admin_b".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_b".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Part 1: Operator creates branch `ops` under `default` with Tenant B's spans and merges
    // `ops` into `main` (leaving `main_overlays["default"]` populated + `main` holding B's spans).
    // Tenant B's HTTP DELETE and SQL PURGE TRACE must erase B's main spans without being blocked
    // by `main_overlays["default"]`, and without modifying the `default` branch overlay.
    let tid_ops_http = TraceId::new_random();
    let tid_ops_sql = TraceId::new_random();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mk_b_span = |tid: TraceId, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("tenant_b".into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            user_id: "u_ops".into(),
            start_ns: now,
            end_ns: now + 100,
            attributes: attrs,
            ..Span::default()
        }
    };
    db.query("CREATE BRANCH ops").unwrap();
    db.write_spans_to_branch(
        "ops",
        "default",
        vec![
            mk_b_span(tid_ops_http, "ops_b_http"),
            mk_b_span(tid_ops_sql, "ops_b_sql"),
        ],
    )
    .unwrap();
    db.merge_branch("ops", "main", "default", MergeConflictPolicy::SourceWins)
        .unwrap();
    assert_eq!(db.get_trace_spans(&tid_ops_http).unwrap().len(), 1);
    assert_eq!(db.get_trace_spans(&tid_ops_sql).unwrap().len(), 1);

    let path_http = format!("/api/v1/traces/{}", tid_ops_http.to_hex());
    let req_http = HttpRequest {
        method: "DELETE".into(),
        path: path_http,
        query: String::new(),
        headers: HashMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
        body: Vec::new(),
    };
    let p_b = authenticate_http_request(&db, &req_http).unwrap();
    let resp = handle_request_with_principal(&db, &req_http, p_b);
    assert_eq!(
        resp.status, 200,
        "operator-merged default branch must not block Tenant B HTTP DELETE: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(
        db.get_trace_spans(&tid_ops_http).unwrap().is_empty(),
        "Tenant B main span merged from default branch must be erased by HTTP DELETE"
    );

    let sql_res = db
        .query_as_role(
            &format!("PURGE TRACE '{}'", tid_ops_sql.to_hex()),
            Some("admin_b"),
        )
        .unwrap();
    assert_eq!(sql_res.rows[0].get(1), Some(&JsonValue::Int(1)));
    assert!(
        db.get_trace_spans(&tid_ops_sql).unwrap().is_empty(),
        "Tenant B main span merged from default branch must be erased by SQL PURGE TRACE"
    );
    // Operator's `ops` branch under `default` must remain untouched by scoped Tenant B.
    let ops_meta = db.branches.get_branch("ops", "default").unwrap();
    assert_eq!(
        ops_meta.overlay_spans.len(),
        2,
        "Tenant B must not modify operator `default` branch"
    );

    // Part 2: Two roles of ONE tenant (`tenant_a`).
    // (a) Same tenant scope: `writer_a` writes on branch `alt`; `admin_a` erases it via PURGE TRACE.
    for (role, is_admin) in [("admin_a", true), ("writer_a", false)] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: true,
            can_admin: is_admin,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("p_{role}"),
            table_name: "spans".into(),
            role_name: role.into(),
            filter_column: "project_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }
    db.query_as_role("CREATE BRANCH alt", Some("writer_a"))
        .unwrap();
    let tid_same_tenant = TraceId::new_random();
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'wa_span', 'tenant_a')",
            tid_same_tenant.to_hex(),
            SpanId::new_random().to_hex(),
        ),
        Some("writer_a"),
    )
    .unwrap();
    let purge_same = db
        .query_as_role(
            &format!("PURGE TRACE '{}'", tid_same_tenant.to_hex()),
            Some("admin_a"),
        )
        .unwrap();
    assert_eq!(
        purge_same.rows[0].get(1),
        Some(&JsonValue::Int(1)),
        "second role of same tenant sharing canonical namespace must erase branch overlay"
    );
    assert!(
        db.query_as_role(
            &format!(
                "SELECT name FROM spans BRANCH 'alt' WHERE trace_id = '{}'",
                tid_same_tenant.to_hex()
            ),
            Some("writer_a"),
        )
        .unwrap()
        .rows
        .is_empty()
    );

    // (b) Two sub-scoped roles of one tenant: `role_a_eng` (project_id=tenant_a, team=eng) and
    // `role_a_ops` (project_id=tenant_a, team=ops). `role_a_eng` holds a branch overlay for
    // `tid_sub`; `role_a_ops` holds `tid_sub` on `main`. `role_a_ops` purges its own `main` row
    // without being blocked by or touching `role_a_eng`'s branch.
    for (role, team) in [("role_a_eng", "eng"), ("role_a_ops", "ops")] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("p_{role}_proj"),
            table_name: "spans".into(),
            role_name: role.into(),
            filter_column: "project_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("p_{role}_team"),
            table_name: "spans".into(),
            role_name: role.into(),
            filter_column: "team".into(),
            filter_value: team.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }
    db.query_as_role("CREATE BRANCH sub_br", Some("role_a_eng"))
        .unwrap();
    let tid_sub = TraceId::new_random();
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'sub_br' (trace_id, span_id, name, project_id, team) VALUES ('{}', '{}', 'eng_br', 'tenant_a', 'eng')",
            tid_sub.to_hex(),
            SpanId::new_random().to_hex(),
        ),
        Some("role_a_eng"),
    )
    .unwrap();
    db.query_as_role(
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id, team) VALUES ('{}', '{}', 'ops_main', 'tenant_a', 'ops')",
            tid_sub.to_hex(),
            SpanId::new_random().to_hex(),
        ),
        Some("role_a_ops"),
    )
    .unwrap();
    let ops_purge = db
        .query_as_role(
            &format!("PURGE TRACE '{}'", tid_sub.to_hex()),
            Some("role_a_ops"),
        )
        .unwrap();
    assert_eq!(ops_purge.rows[0].get(1), Some(&JsonValue::Int(1)));
    assert!(
        db.get_trace_spans(&tid_sub).unwrap().is_empty(),
        "role_a_ops must erase its own main row"
    );
    assert_eq!(
        db.query_as_role(
            &format!(
                "SELECT name FROM spans BRANCH 'sub_br' WHERE trace_id = '{}'",
                tid_sub.to_hex()
            ),
            Some("role_a_eng"),
        )
        .unwrap()
        .rows
        .len(),
        1,
        "role_a_eng's branch overlay must remain intact when role_a_ops purges its main row"
    );
}

#[test]
fn normal_memory_and_voice_writes_not_blocked_by_other_tenant_branch_overlay() {
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request_with_principal;

    let dir = DirGuard::new("memory_voice_writes_with_other_tenant_branch");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());

    let key_b = "k-writer-b-mem-voice-012345";
    db.create_role(RoleDef {
        role_name: "admin_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "writer_b".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(key_b.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    for (role, proj) in [("admin_a", "tenant_a"), ("writer_b", "tenant_b")] {
        db.create_policy(RlsPolicy {
            policy_name: format!("p_{role}"),
            table_name: "*".into(),
            role_name: role.into(),
            filter_column: "project_id".into(),
            filter_value: proj.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }

    // Tenant A writes trace `tid_with_b_main` and `tid_no_main` onto Tenant A's branch `alt`.
    db.query_as_role("CREATE BRANCH alt", Some("admin_a"))
        .unwrap();
    let tid_with_b_main = TraceId::new_random();
    let tid_no_main = TraceId::new_random();
    for tid in [tid_with_b_main, tid_no_main] {
        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'a_br', 'tenant_a')",
                tid.to_hex(),
                SpanId::new_random().to_hex(),
            ),
            Some("admin_a"),
        )
        .unwrap();
    }
    // Tenant B writes its own main span for `tid_with_b_main`.
    db.query_as_role(
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'b_main', 'tenant_b')",
            tid_with_b_main.to_hex(),
            SpanId::new_random().to_hex(),
        ),
        Some("writer_b"),
    )
    .unwrap();

    for (idx, tid) in [tid_with_b_main, tid_no_main].into_iter().enumerate() {
        let tid_hex = tid.to_hex();
        let mem_body = format!(
            r#"{{"memory_id":"mem-b-{idx}","user_id":"ub","content":"tenant b memory","source_trace_id":"{tid_hex}","attributes":{{"project_id":"tenant_b"}}}}"#
        );
        let mem_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/memories".into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
            body: mem_body.into_bytes(),
        };
        let p_b = authenticate_http_request(&db, &mem_req).unwrap();
        let mem_resp = handle_request_with_principal(&db, &mem_req, p_b);
        assert!(
            matches!(mem_resp.status, 200 | 201),
            "POST /api/v1/memories (case {idx}) must not be blocked by Tenant A's branch overlay, got {}: {}",
            mem_resp.status,
            String::from_utf8_lossy(&mem_resp.body)
        );

        let sess_id = format!("vs-b-{idx}");
        let sess_body = format!(
            r#"{{"session_id":"{sess_id}","trace_id":"{tid_hex}","user_id":"ub","attributes":{{"project_id":"tenant_b"}}}}"#
        );
        let sess_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/voice/sessions".into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
            body: sess_body.into_bytes(),
        };
        let p_b = authenticate_http_request(&db, &sess_req).unwrap();
        let sess_resp = handle_request_with_principal(&db, &sess_req, p_b);
        assert!(
            matches!(sess_resp.status, 200 | 201),
            "POST /api/v1/voice/sessions (case {idx}) must succeed, got {}: {}",
            sess_resp.status,
            String::from_utf8_lossy(&sess_resp.body)
        );

        let turn_body = format!(
            r#"{{"turn_id":"vt-b-{idx}","session_id":"{sess_id}","trace_id":"{tid_hex}","user_id":"ub","spoken_text":"hello from tenant b","attributes":{{"project_id":"tenant_b"}}}}"#
        );
        let turn_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/voice/turns".into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
            body: turn_body.into_bytes(),
        };
        let p_b = authenticate_http_request(&db, &turn_req).unwrap();
        let turn_resp = handle_request_with_principal(&db, &turn_req, p_b);
        assert!(
            matches!(turn_resp.status, 200 | 201),
            "POST /api/v1/voice/turns (case {idx}) must not be blocked by Tenant A's branch overlay, got {}: {}",
            turn_resp.status,
            String::from_utf8_lossy(&turn_resp.body)
        );
    }
}

#[test]
fn scoped_admin_delete_user_erases_only_own_tenant_branch_overlays() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    let dir = DirGuard::new("scoped_admin_delete_user_branch_rls");
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let sid_b = SpanId::new_random();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let branch_a_tenant = "project_id=tenant_a";
    let branch_b_tenant = "project_id=tenant_b";

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        for (role, proj) in [("admin_a", "tenant_a"), ("admin_b", "tenant_b")] {
            db.create_role(RoleDef {
                role_name: role.into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: None,
                created_ns: now_ns(),
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("p_{role}"),
                table_name: "spans".into(),
                role_name: role.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: now_ns(),
            })
            .unwrap();
        }

        db.query_as_role("CREATE BRANCH alt", Some("admin_a"))
            .unwrap();
        db.query_as_role("CREATE BRANCH alt", Some("admin_b"))
            .unwrap();

        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id, project_id) VALUES ('{}', '{}', 'a_alice', 'alice', 'tenant_a')",
                tid_a.to_hex(),
                sid_a.to_hex(),
            ),
            Some("admin_a"),
        )
        .unwrap();
        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id, project_id) VALUES ('{}', '{}', 'b_alice', 'alice', 'tenant_b')",
                tid_b.to_hex(),
                sid_b.to_hex(),
            ),
            Some("admin_b"),
        )
        .unwrap();
        let mk_eval = |id: &str, tid: TraceId, sid: SpanId| EvalScore {
            score_id: id.into(),
            trace_id: tid,
            span_id: Some(sid),
            name: "qa".into(),
            value_num: Some(0.9),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: "v1".into(),
            rationale: "branch eval".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        };
        db.branches
            .write_evals_to_branch("alt", branch_a_tenant, vec![mk_eval("ea", tid_a, sid_a)])
            .unwrap();
        db.branches
            .write_evals_to_branch("alt", branch_b_tenant, vec![mk_eval("eb", tid_b, sid_b)])
            .unwrap();

        // Tenant B's admin runs DELETE USER 'alice'.
        db.query_as_role("DELETE USER 'alice'", Some("admin_b"))
            .unwrap();

        assert!(
            db.query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("admin_b"))
                .unwrap()
                .rows
                .is_empty(),
            "Tenant B's branch span for alice must be erased"
        );
        assert!(
            db.branches
                .get_branch("alt", branch_b_tenant)
                .unwrap()
                .overlay_evals
                .is_empty(),
            "Tenant B's branch eval for alice must be erased"
        );
        assert_eq!(
            db.query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("admin_a"))
                .unwrap()
                .rows
                .len(),
            1,
            "Tenant A's branch span for alice must remain untouched when Tenant B deletes alice"
        );
        assert_eq!(
            db.branches
                .get_branch("alt", branch_a_tenant)
                .unwrap()
                .overlay_evals
                .len(),
            1,
            "Tenant A's branch eval for alice must remain untouched"
        );
    }

    // Reopen from disk to confirm WAL replay also honors the scoped tenant marker.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_eq!(
            db.query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("admin_a"))
                .unwrap()
                .rows
                .len(),
            1,
            "reopen must preserve Tenant A's branch span for alice"
        );
        assert_eq!(
            db.branches
                .get_branch("alt", branch_a_tenant)
                .unwrap()
                .overlay_evals
                .len(),
            1,
            "reopen must preserve Tenant A's branch eval for alice"
        );
    }
}

#[test]
fn rls_bound_roles_without_spans_policy_or_table_grant_never_erase_foreign_branches() {
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request_with_principal;

    let dir = DirGuard::new("rls_bound_fail_closed_branch_scope");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());

    // Tenant A owns branch `alt` containing `tid_obs`, `tid_traces_only`, and user `alice`.
    db.create_role(RoleDef {
        role_name: "admin_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_a".into(),
        table_name: "spans".into(),
        role_name: "admin_a".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: now_ns(),
    })
    .unwrap();
    db.query_as_role("CREATE BRANCH alt", Some("admin_a"))
        .unwrap();
    let tid_obs = TraceId::new_random();
    let tid_traces_only = TraceId::new_random();
    let tid_alice = TraceId::new_random();
    for (tid, uid, nm) in [
        (tid_obs, "u1", "a_obs_br"),
        (tid_traces_only, "u2", "a_traces_br"),
        (tid_alice, "alice", "a_alice_br"),
    ] {
        db.query_as_role(
            &format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id, project_id) VALUES ('{}', '{}', '{nm}', '{uid}', 'tenant_a')",
                tid.to_hex(),
                SpanId::new_random().to_hex(),
            ),
            Some("admin_a"),
        )
        .unwrap();
    }

    // Subtest 1: `admin_obs` is `can_admin = true` with an RLS policy on `observations`
    // (NOT `spans` or `*`), so `resolve_branch_tenant_scope_full` returns `Ok(None)`.
    // It MUST NOT fail open to `allowed_tenants: None` and erase Tenant A's branches!
    let key_obs = "k-admin-obs-fail-closed-0123";
    db.create_role(RoleDef {
        role_name: "admin_obs".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(key_obs.into()),
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_obs".into(),
        table_name: "observations".into(),
        role_name: "admin_obs".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_b".into(),
        created_ns: now_ns(),
    })
    .unwrap();

    // Ingest Tenant B's own main span for `tid_obs`.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut b_attrs = BTreeMap::new();
    b_attrs.insert("project_id".into(), JsonValue::String("tenant_b".into()));
    db.ingest_spans(vec![Span {
        trace_id: tid_obs,
        span_id: SpanId::new_random(),
        name: "b_main_obs".into(),
        user_id: "u_b".into(),
        start_ns: now,
        end_ns: now + 10,
        attributes: b_attrs.clone(),
        ..Span::default()
    }])
    .unwrap();

    db.query_as_role(
        &format!("PURGE TRACE '{}'", tid_obs.to_hex()),
        Some("admin_obs"),
    )
    .unwrap();
    let obs_req = HttpRequest {
        method: "DELETE".into(),
        path: format!("/api/v1/traces/{}", tid_obs.to_hex()),
        query: String::new(),
        headers: HashMap::from([("authorization".into(), format!("Bearer {key_obs}"))]),
        body: Vec::new(),
    };
    let p_obs = authenticate_http_request(&db, &obs_req).unwrap();
    let resp_obs = handle_request_with_principal(&db, &obs_req, p_obs);
    assert_eq!(resp_obs.status, 200);
    db.query_as_role("DELETE USER 'alice'", Some("admin_obs"))
        .unwrap();

    // Subtest 2: `admin_traces_only` has `allowed_tables = ["traces"]` (lacks `spans`), so
    // `resolve_branch_tenant_scope_full` returns `Err(PermissionDenied)`. It MUST fail closed
    // (`Some(&[])`) and NEVER erase Tenant A's branches!
    db.create_role(RoleDef {
        role_name: "admin_traces_only".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["traces".to_string()]),
        api_key: None,
        created_ns: now_ns(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_traces_only".into(),
        role_name: "admin_traces_only".into(),
        table_name: "traces".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_b".into(),
        created_ns: now,
    })
    .unwrap();
    db.ingest_spans(vec![Span {
        trace_id: tid_traces_only,
        span_id: SpanId::new_random(),
        name: "b_main_traces_only".into(),
        user_id: "u_b2".into(),
        start_ns: now,
        end_ns: now + 10,
        attributes: b_attrs,
        ..Span::default()
    }])
    .unwrap();

    db.query_as_role(
        &format!("PURGE TRACE '{}'", tid_traces_only.to_hex()),
        Some("admin_traces_only"),
    )
    .unwrap();
    db.query_as_role("DELETE USER 'alice'", Some("admin_traces_only"))
        .unwrap();

    // All 3 of Tenant A's branch rows MUST remain 100% intact!
    let a_rows = db
        .query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("admin_a"))
        .unwrap()
        .rows;
    assert_eq!(
        a_rows.len(),
        3,
        "RLS-bound roles with observations-only policy or traces-only grant must never erase foreign branches: {a_rows:?}"
    );
}

#[test]
fn spanless_trace_delete_erases_linked_records_and_trace_id_rls_policy_parses_flexible() {
    let dir = DirGuard::new("spanless_delete_and_flexible_trace_rls");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    let now = now_ns();
    let key_a = "k_spanless_a_001";
    let key_b = "k_spanless_b_001";
    let key_conv = "k_conv_trace_rls_001";

    for (role, proj, key) in [
        ("admin_a", "tenant_a", key_a),
        ("admin_b", "tenant_b", key_b),
    ] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(key.into()),
            created_ns: now,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("p_{role}"),
            table_name: "spans".into(),
            role_name: role.into(),
            filter_column: "project_id".into(),
            filter_value: proj.into(),
            created_ns: now,
        })
        .unwrap();
    }
    db.create_role(RoleDef {
        role_name: "conv_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(key_conv.into()),
        created_ns: now,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "p_conv_trace".into(),
        table_name: "spans".into(),
        role_name: "conv_admin".into(),
        filter_column: "trace_id".into(),
        filter_value: "conversation-1".into(),
        created_ns: now,
    })
    .unwrap();

    // 1. Spanless trace: Tenant B stores a memory, voice session + turn, and eval score with NO
    //    main spans while Tenant A has a branch overlay for the same trace ID.
    let tid_spanless = TraceId::new_random();
    let tid_hex = tid_spanless.to_hex();
    db.query_as_role("CREATE BRANCH alt", Some("admin_a"))
        .unwrap();
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{tid_hex}', '{}', 'a_br_spanless', 'tenant_a')",
            SpanId::new_random().to_hex(),
        ),
        Some("admin_a"),
    )
    .unwrap();

    let send_as_b = |method: &str, path: &str, body: Vec<u8>| {
        let req = HttpRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers: HashMap::from([("authorization".into(), format!("Bearer {key_b}"))]),
            body,
        };
        let p = authenticate_http_request(&db, &req).unwrap();
        handle_request_with_principal(&db, &req, p)
    };
    let mem_resp = send_as_b(
        "POST",
        "/api/v1/memories",
        format!(
            r#"{{"memory_id":"mem-spanless","user_id":"ub","content":"linked memory","source_trace_id":"{tid_hex}","attributes":{{"project_id":"tenant_b"}}}}"#
        )
        .into_bytes(),
    );
    assert!(matches!(mem_resp.status, 200 | 201), "{}: {}", mem_resp.status, String::from_utf8_lossy(&mem_resp.body));
    let sess_resp = send_as_b(
        "POST",
        "/api/v1/voice/sessions",
        format!(
            r#"{{"session_id":"vs-spanless","trace_id":"{tid_hex}","user_id":"ub","attributes":{{"project_id":"tenant_b"}}}}"#
        )
        .into_bytes(),
    );
    assert!(matches!(sess_resp.status, 200 | 201), "{}: {}", sess_resp.status, String::from_utf8_lossy(&sess_resp.body));
    let turn_resp = send_as_b(
        "POST",
        "/api/v1/voice/turns",
        format!(
            r#"{{"turn_id":"vt-spanless","session_id":"vs-spanless","trace_id":"{tid_hex}","user_id":"ub","spoken_text":"hello spanless","attributes":{{"project_id":"tenant_b"}}}}"#
        )
        .into_bytes(),
    );
    assert!(matches!(turn_resp.status, 200 | 201), "{}: {}", turn_resp.status, String::from_utf8_lossy(&turn_resp.body));
    db.put_score(trajectdb::model::eval::EvalScore {
        score_id: "sc-spanless".into(),
        trace_id: tid_spanless,
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: None,
        source: trajectdb::model::eval::ScoreSource::Api,
        evaluator_version: "1".into(),
        rationale: r#"{"project_id":"tenant_b"}"#.into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now,
        version_ns: now,
    })
    .unwrap();
    assert!(db.get_trace_spans(&tid_spanless).unwrap().is_empty());

    let del_resp = send_as_b("DELETE", &format!("/api/v1/traces/{tid_hex}"), Vec::new());
    assert_eq!(
        del_resp.status,
        200,
        "spanless trace DELETE must succeed: {}",
        String::from_utf8_lossy(&del_resp.body)
    );
    assert!(
        db.query(&format!(
            "SELECT memory_id FROM memories WHERE source_trace_id = '{tid_hex}'"
        ))
        .unwrap()
        .rows
        .is_empty(),
        "spanless trace DELETE must erase linked memory"
    );
    assert!(
        db.query(&format!(
            "SELECT turn_id FROM voice_turns WHERE trace_id = '{tid_hex}'"
        ))
        .unwrap()
        .rows
        .is_empty(),
        "spanless trace DELETE must erase linked voice turn"
    );
    assert!(
        db.export_scores_for_trace(&tid_spanless).unwrap().is_empty(),
        "spanless trace DELETE must erase linked eval score"
    );
    assert_eq!(
        db.branches
            .get_branch("alt", "project_id=tenant_a")
            .unwrap()
            .overlay_spans
            .len(),
        1,
        "Tenant A's branch overlay must remain untouched"
    );

    // 2. Non-hex RLS policy `trace_id = 'conversation-1'` works via SQL PURGE TRACE.
    let (conv_tid, _) = TraceId::parse_lossless("conversation-1");
    let (other_conv_tid, _) = TraceId::parse_lossless("conversation-2");
    let mk_raw_span = |tid: TraceId, raw: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            trajectdb::model::ids::ATTR_RAW_TRACE_ID.into(),
            JsonValue::String(raw.into()),
        );
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            start_ns: now,
            end_ns: now + 10,
            attributes: attrs,
            ..Span::default()
        }
    };
    db.ingest_spans(vec![
        mk_raw_span(conv_tid, "conversation-1", "conv_main"),
        mk_raw_span(other_conv_tid, "conversation-2", "conv2_main"),
    ])
    .unwrap();
    db.query_as_role("CREATE BRANCH alt", Some("conv_admin"))
        .unwrap();
    db.branches
        .write_span_to_branch(
            "alt",
            "trace_id=conversation-1",
            mk_raw_span(conv_tid, "conversation-1", "conv_br"),
        )
        .unwrap();
    let purge_other = db
        .query_as_role("PURGE TRACE 'conversation-2'", Some("conv_admin"))
        .unwrap();
    assert_eq!(
        purge_other.rows[0][1],
        JsonValue::Int(0),
        "role with trace_id = 'conversation-1' policy must not purge conversation-2"
    );
    assert_eq!(db.get_trace_spans(&other_conv_tid).unwrap().len(), 1);
    let purge_conv = db
        .query_as_role("PURGE TRACE 'conversation-1'", Some("conv_admin"))
        .unwrap();
    assert_eq!(
        purge_conv.rows[0][1],
        JsonValue::Int(2),
        "role with trace_id = 'conversation-1' policy must purge both main and branch span"
    );
    assert!(db.get_trace_spans(&conv_tid).unwrap().is_empty());
    assert!(
        db.query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("conv_admin"))
            .unwrap()
            .rows
            .is_empty()
    );

    // 3. Foreign-main 403 emits an explicit audit entry recording erased branch row counts.
    let tid_foreign = TraceId::new_random();
    let tid_foreign_hex = tid_foreign.to_hex();
    db.query_as_role(
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES ('{tid_foreign_hex}', '{}', 'a_main_for_audit', 'tenant_a')",
            SpanId::new_random().to_hex(),
        ),
        Some("admin_a"),
    )
    .unwrap();
    db.query_as_role("CREATE BRANCH alt", Some("admin_b"))
        .unwrap();
    db.query_as_role(
        &format!(
            "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{tid_foreign_hex}', '{}', 'b_br_for_audit', 'tenant_b')",
            SpanId::new_random().to_hex(),
        ),
        Some("admin_b"),
    )
    .unwrap();
    let audit_before = db
        .audit_logger()
        .query_logs(100, Some("trace.purge.branch_overlay"))
        .unwrap()
        .len();
    let resp_403 = send_as_b("DELETE", &format!("/api/v1/traces/{tid_foreign_hex}"), Vec::new());
    assert_eq!(resp_403.status, 403);
    let audit_after = db
        .audit_logger()
        .query_logs(100, Some("trace.purge.branch_overlay"))
        .unwrap();
    assert_eq!(
        audit_after.len(),
        audit_before + 1,
        "foreign-main branch erasure must record a dedicated audit entry"
    );
    let last_entry = audit_after.last().unwrap();
    assert_eq!(last_entry.resource, tid_foreign_hex);
    assert!(
        last_entry.outcome.contains("branch_spans_purged=1"),
        "audit entry outcome must record erased branch span count, got: {}",
        last_entry.outcome
    );
}
