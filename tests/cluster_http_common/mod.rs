//! Shared process/HTTP helpers for coordinator-over-shards end-to-end tests.
//! Included from individual test files with `mod cluster_http_common;`.
#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct ChildGuard(pub Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn free_port() -> u16 {
    crate::ports::reserve_port()
}

pub fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Raw HTTP/1.1 request. Returns `(status, lowercase header block, de-chunked body bytes)`.
pub fn http_raw(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header terminator in response ({} bytes)", raw.len()));
    let headers = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status: u16 = headers
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let payload = &raw[split + 4..];
    let body_out = if headers.contains("transfer-encoding: chunked") {
        dechunk(payload)
    } else {
        payload.to_vec()
    };
    (status, headers, body_out)
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..pos]).unwrap_or("0");
        let size = usize::from_str_radix(size_str.split(';').next().unwrap().trim(), 16)
            .unwrap_or(0);
        data = &data[pos + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

pub fn http_request(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let (st, _, b) = http_raw(addr, method, path, &[], body.as_bytes());
    (st, String::from_utf8_lossy(&b).into_owned())
}

pub fn wait_ready(addr: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                if s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {addr} /health");
}

pub fn spawn_shard(dir: &std::path::Path, name: &str) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--bind",
            &addr,
            "--data",
            dir.join(name).to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shard");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

/// `shard_addrs[i]` becomes shard id `i`. `extra` are additional coordinator CLI args.
pub fn spawn_coordinator(shard_addrs: &[String], extra: &[&str]) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let spec = shard_addrs
        .iter()
        .enumerate()
        .map(|(i, a)| format!("{i}=http://{a}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut args: Vec<String> = vec![
        "coordinator".into(),
        "--bind".into(),
        addr.clone(),
        "--shards".into(),
        spec,
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

/// Rows of a `/api/v1/query` JSON response as `Vec<Vec<JsonValue-as-string>>`, using column
/// order from `columns`. Handles both object rows and positional array rows.
pub fn query_rows(body: &str) -> Vec<Vec<String>> {
    use trajectdb::codec::json;
    let v = json::parse(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("no columns: {body}"))
        .iter()
        .map(|c| c.as_str().unwrap_or("").to_string())
        .collect();
    let rows = v
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("no rows: {body}"));
    rows.iter()
        .map(|r| {
            if let Some(arr) = r.as_array() {
                arr.iter().map(cell_str).collect()
            } else {
                cols.iter()
                    .map(|c| r.get(c).map(cell_str).unwrap_or_default())
                    .collect()
            }
        })
        .collect()
}

fn cell_str(v: &trajectdb::codec::json::JsonValue) -> String {
    match v.as_str() {
        Some(s) => s.to_string(),
        None => v.to_canonical_string(),
    }
}

pub fn json_field_u64(body: &str, key: &str) -> Option<u64> {
    trajectdb::codec::json::parse(body)
        .ok()?
        .get(key)
        .and_then(|v| v.as_u64())
}
