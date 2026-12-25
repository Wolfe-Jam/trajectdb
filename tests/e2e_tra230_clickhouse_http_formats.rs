//! TRA-230: ClickHouse HTTP must reject unknown FORMAT names with error 73 (UNKNOWN_FORMAT)
//! and implement documented formats (such as JSONStringsEachRow) on both single-node and
//! cluster coordinator endpoints.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;
use trajectdb::server::clickhouse_tcp::decode_http_native_blocks;
use trajectdb::server::http::{HttpServerConfig, spawn_server, spawn_server_with_config};

use super::clickhouse_native;

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra230_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    out
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let raw_body = &raw[split + 4..];
    let decoded_body = if resp_headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };
    HttpResp {
        status,
        headers: resp_headers,
        body: decoded_body,
    }
}

#[test]
fn test_single_node_clickhouse_http_formats_and_unknown_rejection() {
    let dir = make_temp_dir("single");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let http = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).expect("http");
    let addr = http.addr.clone();

    // 1. Documented JSONStringsEachRow
    let r = http_call(
        &addr,
        "POST",
        "/",
        &[],
        b"SELECT 1 AS a, 'x' AS b FORMAT JSONStringsEachRow",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers.get("x-clickhouse-format").map(String::as_str),
        Some("JSONStringsEachRow")
    );
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "{\"a\":\"1\",\"b\":\"x\"}\n"
    );

    // 2. Unknown formats rejected with code 73 (trailing FORMAT, ?default_format=, header)
    let r = http_call(
        &addr,
        "POST",
        "/",
        &[],
        b"SELECT 1 AS a, 'x' AS b FORMAT NoSuchFormat",
    );
    assert!(r.status >= 400 && r.status < 500, "status={}", r.status);
    assert_eq!(
        r.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("73")
    );
    assert!(
        String::from_utf8_lossy(&r.body).contains("NoSuchFormat"),
        "body={}",
        String::from_utf8_lossy(&r.body)
    );

    let r = http_call(
        &addr,
        "POST",
        "/?default_format=NoSuchFormat",
        &[],
        b"SELECT 1 AS a, 'x' AS b",
    );
    assert!(r.status >= 400 && r.status < 500, "status={}", r.status);
    assert_eq!(
        r.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("73")
    );
    assert!(String::from_utf8_lossy(&r.body).contains("NoSuchFormat"));

    let r = http_call(
        &addr,
        "POST",
        "/",
        &[("X-ClickHouse-Format", "NoSuchFormat")],
        b"SELECT 1 AS a, 'x' AS b",
    );
    assert!(r.status >= 400 && r.status < 500, "status={}", r.status);
    assert_eq!(
        r.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("73")
    );
    assert!(String::from_utf8_lossy(&r.body).contains("NoSuchFormat"));

    for unsupported in [
        "RowBinary",
        "Parquet",
        "CSVWithNamesAndTypes",
        "PrettyCompact",
    ] {
        let sql = format!("SELECT 1 AS a, 'x' AS b FORMAT {unsupported}");
        let r = http_call(&addr, "POST", "/", &[], sql.as_bytes());
        assert!(
            r.status >= 400 && r.status < 500,
            "{unsupported}: status={}",
            r.status
        );
        assert_eq!(
            r.headers
                .get("x-clickhouse-exception-code")
                .map(String::as_str),
            Some("73"),
            "{unsupported}"
        );
    }

    // 5. Positive controls
    for sql in [
        "SELECT 1 AS a, 'x' AS b FORMAT TabSeparated",
        "SELECT 1 AS a, 'x' AS b FORMAT TSV",
        "SELECT 1 AS a, 'x' AS b",
    ] {
        let r = http_call(&addr, "POST", "/", &[], sql.as_bytes());
        assert_eq!(r.status, 200, "{sql}");
        assert_eq!(String::from_utf8_lossy(&r.body), "1\tx\n", "{sql}");
    }

    for sql in [
        "SELECT 1 AS a, 'x' AS b FORMAT JSONEachRow",
        "SELECT 1 AS a, 'x' AS b format jsoneachrow",
    ] {
        let r = http_call(&addr, "POST", "/", &[], sql.as_bytes());
        assert_eq!(r.status, 200, "{sql}");
        let obj = json::parse(std::str::from_utf8(&r.body).unwrap().trim()).unwrap();
        assert_eq!(obj.get("a").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(obj.get("b").and_then(|v| v.as_str()), Some("x"));
    }

    let ins = http_call(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
        &[],
        b"{\"trace_id\":\"00000000000000000000000000000001\",\"span_id\":\"0000000000000001\",\"name\":\"fmt-test\",\"kind\":\"llm\",\"status\":\"ok\",\"start_time_ns\":1000,\"end_time_ns\":2000}\n",
    );
    assert_eq!(ins.status, 200);
    let cnt = http_call(&addr, "POST", "/", &[], b"SELECT count() AS c FROM spans");
    assert_eq!(cnt.status, 200);
    assert_eq!(String::from_utf8_lossy(&cnt.body), "1\n");
}

#[test]
fn test_coordinator_clickhouse_http_formats_and_unknown_rejection() {
    let dir = make_temp_dir("coord");
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let sdir = dir.0.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard");
        let h = spawn_server(db, "127.0.0.1:0", 2).expect("spawn shard");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");
    let caddr = coord.addr.clone();

    // Seed spans via coordinator
    let ins = http_call(
        &caddr,
        "POST",
        "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
        &[],
        b"{\"trace_id\":\"00000000000000000000000000000001\",\"span_id\":\"0000000000000001\",\"name\":\"s1\",\"kind\":\"llm\",\"status\":\"ok\",\"start_time_ns\":1000,\"end_time_ns\":2000}\n{\"trace_id\":\"00000000000000000000000000000002\",\"span_id\":\"0000000000000002\",\"name\":\"s2\",\"kind\":\"llm\",\"status\":\"ok\",\"start_time_ns\":3000,\"end_time_ns\":4000}\n",
    );
    assert_eq!(ins.status, 200);

    // Unknown format rejected with code 73
    let r = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"SELECT count() AS c FROM spans FORMAT NoSuchFormat",
    );
    assert!(r.status >= 400 && r.status < 500, "status={}", r.status);
    assert_eq!(
        r.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("73")
    );

    // FORMAT Native decodes as a Native block with 1 column `c` and 1 row
    let r = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"SELECT count() AS c FROM spans FORMAT Native",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers.get("x-clickhouse-format").map(String::as_str),
        Some("Native")
    );
    let (cols, rows) = decode_http_native_blocks(&r.body).expect("decode Native block");
    assert_eq!(cols, vec!["c".to_string()]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("c").and_then(|v| v.as_i64()), Some(2));

    // FORMAT TabSeparatedWithNames
    let r = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"SELECT count() AS c FROM spans FORMAT TabSeparatedWithNames",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers.get("x-clickhouse-format").map(String::as_str),
        Some("TabSeparatedWithNames")
    );
    assert_eq!(String::from_utf8_lossy(&r.body), "c\n2\n");

    // FORMAT JSONStringsEachRow
    let r = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"SELECT count() AS c FROM spans FORMAT JSONStringsEachRow",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers.get("x-clickhouse-format").map(String::as_str),
        Some("JSONStringsEachRow")
    );
    assert_eq!(String::from_utf8_lossy(&r.body), "{\"c\":\"2\"}\n");

    // Coordinator positive controls: FORMAT JSON & FORMAT CSVWithNames
    let r = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"SELECT count() AS c FROM spans FORMAT JSON",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers.get("x-clickhouse-format").map(String::as_str),
        Some("JSON")
    );
    let parsed = json::parse(std::str::from_utf8(&r.body).unwrap()).unwrap();
    assert!(matches!(parsed.get("data"), Some(JsonValue::Array(_))));

    let r = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"SELECT count() AS c FROM spans FORMAT CSVWithNames",
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.headers.get("x-clickhouse-format").map(String::as_str),
        Some("CSVWithNames")
    );
    let csv_str = String::from_utf8_lossy(&r.body);
    assert!(csv_str.starts_with("\"c\"\n") || csv_str.starts_with("c\n"), "csv={csv_str}");
}

#[test]
fn test_coordinator_large_negotiated_native_decodes() {
    let dir = make_temp_dir("coord_neg_native");
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let sdir = dir.0.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard");
        let h = spawn_server(db, "127.0.0.1:0", 2).expect("spawn shard");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");
    let caddr = coord.addr.clone();

    let mut expected_names = HashSet::with_capacity(1_100);
    for chunk_start in (0..1_100usize).step_by(550) {
        let mut ndjson = String::new();
        for i in chunk_start..(chunk_start + 550) {
            let name = format!("span-{i:04}");
            expected_names.insert(name.clone());
            ndjson.push_str(&format!(
                "{{\"trace_id\":\"{:032x}\",\"span_id\":\"{:016x}\",\"name\":\"{name}\",\"kind\":\"llm\",\"status\":\"ok\",\"start_time_ns\":{},\"end_time_ns\":{}}}\n",
                i + 1,
                i + 1,
                1000 + i * 10,
                2000 + i * 10
            ));
        }
        let ins = http_call(
            &caddr,
            "POST",
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &[],
            ndjson.as_bytes(),
        );
        assert_eq!(ins.status, 200, "batch insert failed: {}", String::from_utf8_lossy(&ins.body));
    }

    let r = http_call(
        &caddr,
        "POST",
        "/?default_format=Native&client_protocol_version=54460&compress=1",
        &[],
        b"SELECT name FROM spans",
    );
    assert_eq!(r.status, 200, "coordinator negotiated Native failed: {}", String::from_utf8_lossy(&r.body));
    let frames = clickhouse_native::split_and_decode_compressed_frames(&r.body)
        .expect("decode coordinator compressed Native frames");
    assert!(!frames.methods.is_empty());
    let decoded = clickhouse_native::decode_native_blocks_for_rev(&frames.payload, 54460)
        .expect("decode coordinator Native rev 54460 blocks");
    assert_eq!(decoded.columns, vec!["name".to_string()]);
    assert_eq!(decoded.rows.len(), 1_100);
    let got_names: HashSet<String> = decoded
        .rows
        .iter()
        .map(|row| row[0].as_str().expect("String span name").to_string())
        .collect();
    assert_eq!(got_names, expected_names);
}
