//! End-to-End Tests for Pure-Rust Native GCS ObjectStore (`gs://`) &
//! High-Throughput Multi-Shard Bulk Converter (`trajectdb bulk-convert`).
//!
//! 100% deterministic offline tests — zero external network calls, zero customer PII.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::storage::bulk_convert::{
    bulk_convert, discover_export_files, parse_cutoff_ts, BulkConvertConfig,
};
use trajectdb::storage::gcs_store::{
    coalesce_byte_ranges, parse_gcs_uri, GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore,
};
use trajectdb::storage::object_store::{
    ByteRange, ObjectStore, DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};
use trajectdb::{DbConfig, TrajectDb};

// ── Deterministic Local Mock GCS JSON API v1 Server ──────────────────────────────────────────────

struct ResumableSession {
    bucket: String,
    object: String,
    if_gen_match_zero: bool,
    buf: Vec<u8>,
}

type MockObjectMap = BTreeMap<(String, String), (u64, Vec<u8>)>;
type ParsedHttpReq = (String, String, HashMap<String, String>, Vec<u8>);

struct MockGcsState {
    expected_tokens: Mutex<HashSet<String>>,
    /// `(bucket, object_name) -> (generation, bytes)`
    objects: Mutex<MockObjectMap>,
    sessions: Mutex<HashMap<String, ResumableSession>>,
    next_gen: AtomicU64,
    next_session: AtomicU64,
    list_page_size: AtomicUsize,
    range_get_count: AtomicUsize,
    cas_put_count: AtomicUsize,
    cas_412_count: AtomicUsize,
    resumable_chunk_puts: AtomicUsize,
    fail_resumable_put_once_at: AtomicUsize,
    auth_failures: AtomicUsize,
}

impl MockGcsState {
    fn new(valid_tokens: &[&str]) -> Self {
        let mut set = HashSet::new();
        for &t in valid_tokens {
            set.insert(t.to_string());
        }
        Self {
            expected_tokens: Mutex::new(set),
            objects: Mutex::new(BTreeMap::new()),
            sessions: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
            next_session: AtomicU64::new(1),
            list_page_size: AtomicUsize::new(1000),
            range_get_count: AtomicUsize::new(0),
            cas_put_count: AtomicUsize::new(0),
            cas_412_count: AtomicUsize::new(0),
            resumable_chunk_puts: AtomicUsize::new(0),
            fail_resumable_put_once_at: AtomicUsize::new(0),
            auth_failures: AtomicUsize::new(0),
        }
    }

    fn set_valid_tokens(&self, tokens: &[&str]) {
        let mut g = self.expected_tokens.lock().unwrap();
        g.clear();
        for &t in tokens {
            g.insert(t.to_string());
        }
    }
}

struct MockGcsServer {
    port: u16,
    state: Arc<MockGcsState>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockGcsServer {
    fn start(valid_tokens: &[&str]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock GCS listener");
        let port = listener.local_addr().unwrap().port();
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock GCS listener");
        let state = Arc::new(MockGcsState::new(valid_tokens));
        let stop = Arc::new(AtomicBool::new(false));

        let st_srv = Arc::clone(&state);
        let stop_srv = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
                        let st = Arc::clone(&st_srv);
                        thread::spawn(move || {
                            handle_gcs_conn(sock, &st);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for MockGcsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(format!("127.0.0.1:{}", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            m.insert(percent_decode(k), percent_decode(v));
        } else {
            m.insert(percent_decode(pair), String::new());
        }
    }
    m
}

fn read_full_http_request(sock: &mut TcpStream) -> Option<ParsedHttpReq> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = sock.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&raw[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(he) = header_end
            && raw.len() >= he + content_len
        {
            break;
        }
    }
    let he = header_end?;
    let head = String::from_utf8_lossy(&raw[..he - 4]).to_string();
    let body = raw[he..raw.len().min(he + content_len)].to_vec();
    let first = head.lines().next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some((method, target, headers, body))
}

fn send_http(sock: &mut TcpStream, status: &str, extra_headers: &[(&str, String)], body: &[u8]) {
    let mut resp = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let _ = sock.write_all(resp.as_bytes());
    if !body.is_empty() {
        let _ = sock.write_all(body);
    }
    let _ = sock.flush();
}

fn handle_gcs_conn(mut sock: TcpStream, state: &MockGcsState) {
    let Some((method, target, headers, body)) = read_full_http_request(&mut sock) else {
        return;
    };

    // Enforce Bearer Authorization header on every request.
    let auth_ok = headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|tok| state.expected_tokens.lock().unwrap().contains(tok));
    if !auth_ok {
        state.auth_failures.fetch_add(1, Ordering::SeqCst);
        send_http(&mut sock, "401 Unauthorized", &[], b"{\"error\":\"unauthorized\"}");
        return;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };
    let qmap = parse_query_map(query);

    // 1. Upload endpoint: `/upload/storage/v1/b/{bucket}/o`
    if let Some(rest) = path.strip_prefix("/upload/storage/v1/b/")
        && let Some((bucket_enc, tail)) = rest.split_once('/')
        && tail == "o"
    {
        let bucket = percent_decode(bucket_enc);
        let upload_type = qmap.get("uploadType").map(String::as_str).unwrap_or("");
        let if_gen_zero = qmap.get("ifGenerationMatch").map(String::as_str) == Some("0");

        if method == "POST" && upload_type == "media" {
            let Some(name) = qmap.get("name").cloned() else {
                send_http(&mut sock, "400 Bad Request", &[], b"missing name");
                return;
            };
            if if_gen_zero {
                state.cas_put_count.fetch_add(1, Ordering::SeqCst);
            }
            let mut objs = state.objects.lock().unwrap();
            if if_gen_zero && objs.contains_key(&(bucket.clone(), name.clone())) {
                state.cas_412_count.fetch_add(1, Ordering::SeqCst);
                send_http(
                    &mut sock,
                    "412 Precondition Failed",
                    &[],
                    b"{\"error\":{\"code\":412,\"message\":\"At least one of the pre-conditions you specified did not hold.\"}}",
                );
                return;
            }
            let gen_id = state.next_gen.fetch_add(1, Ordering::SeqCst);
            let sz = body.len();
            objs.insert((bucket, name.clone()), (gen_id, body));
            let resp_body = format!(
                "{{\"name\":\"{}\",\"size\":\"{sz}\",\"generation\":\"{gen_id}\"}}",
                name.replace('"', "\\\"")
            );
            send_http(&mut sock, "200 OK", &[], resp_body.as_bytes());
            return;
        }

        if method == "POST" && upload_type == "resumable" {
            let Some(name) = qmap.get("name").cloned() else {
                send_http(&mut sock, "400 Bad Request", &[], b"missing name");
                return;
            };
            if if_gen_zero {
                state.cas_put_count.fetch_add(1, Ordering::SeqCst);
                let objs = state.objects.lock().unwrap();
                if objs.contains_key(&(bucket.clone(), name.clone())) {
                    state.cas_412_count.fetch_add(1, Ordering::SeqCst);
                    send_http(&mut sock, "412 Precondition Failed", &[], b"{}");
                    return;
                }
            }
            let sid = format!("sess_{}", state.next_session.fetch_add(1, Ordering::SeqCst));
            state.sessions.lock().unwrap().insert(
                sid.clone(),
                ResumableSession {
                    bucket: bucket.clone(),
                    object: name,
                    if_gen_match_zero: if_gen_zero,
                    buf: Vec::new(),
                },
            );
            let loc = format!("/upload/storage/v1/b/{bucket_enc}/o?uploadType=resumable&upload_id={sid}");
            send_http(&mut sock, "200 OK", &[("Location", loc)], &[]);
            return;
        }

        if method == "PUT"
            && let Some(sid) = qmap.get("upload_id")
        {
            let content_range = headers.get("content-range").cloned().unwrap_or_default();
            let Some(range_part) = content_range.strip_prefix("bytes ") else {
                send_http(&mut sock, "400 Bad Request", &[], b"bad content-range");
                return;
            };
            let Some((span_part, total_str)) = range_part.split_once('/') else {
                send_http(&mut sock, "400 Bad Request", &[], b"bad content-range");
                return;
            };
            let total: usize = total_str.parse().unwrap_or(0);

            // Handle GCS resumable progress probe (`Content-Range: bytes */<total>` with empty body)
            if span_part == "*" && total > 0 && body.is_empty() {
                let sessions = state.sessions.lock().unwrap();
                let Some(sess) = sessions.get(sid) else {
                    send_http(&mut sock, "404 Not Found", &[], b"unknown upload_id");
                    return;
                };
                if sess.buf.is_empty() {
                    send_http(&mut sock, "308 Resume Incomplete", &[], &[]);
                } else {
                    let rng = format!("bytes=0-{}", sess.buf.len() - 1);
                    send_http(
                        &mut sock,
                        "308 Resume Incomplete",
                        &[("Range", rng)],
                        &[],
                    );
                }
                return;
            }

            let put_seq = state.resumable_chunk_puts.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_at = state.fail_resumable_put_once_at.load(Ordering::SeqCst);
            if fail_at > 0
                && put_seq == fail_at
                && state
                    .fail_resumable_put_once_at
                    .compare_exchange(fail_at, 0, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                send_http(
                    &mut sock,
                    "503 Service Unavailable",
                    &[],
                    b"{\"error\":\"transient backend error\"}",
                );
                return;
            }

            let is_final = if span_part == "*" {
                true
            } else {
                let (_, end_s) = span_part.split_once('-').unwrap_or(("0", "0"));
                let end_incl: usize = end_s.parse().unwrap_or(0);
                end_incl + 1 >= total
            };

            let mut sessions = state.sessions.lock().unwrap();
            let Some(sess) = sessions.get_mut(sid) else {
                send_http(&mut sock, "404 Not Found", &[], b"unknown upload_id");
                return;
            };
            sess.buf.extend_from_slice(&body);
            if !is_final {
                let rng = format!("bytes=0-{}", sess.buf.len() - 1);
                send_http(
                    &mut sock,
                    "308 Resume Incomplete",
                    &[("Range", rng)],
                    &[],
                );
                return;
            }
            let finished = sessions.remove(sid).unwrap();
            drop(sessions);

            let mut objs = state.objects.lock().unwrap();
            if finished.if_gen_match_zero
                && objs.contains_key(&(finished.bucket.clone(), finished.object.clone()))
            {
                state.cas_412_count.fetch_add(1, Ordering::SeqCst);
                send_http(&mut sock, "412 Precondition Failed", &[], b"{}");
                return;
            }
            let gen_id = state.next_gen.fetch_add(1, Ordering::SeqCst);
            let sz = finished.buf.len();
            let name = finished.object.clone();
            objs.insert((finished.bucket, finished.object), (gen_id, finished.buf));
            let resp_body = format!(
                "{{\"name\":\"{}\",\"size\":\"{sz}\",\"generation\":\"{gen_id}\"}}",
                name.replace('"', "\\\"")
            );
            send_http(&mut sock, "200 OK", &[], resp_body.as_bytes());
            return;
        }
    }

    // 2. Objects endpoint: `/storage/v1/b/{bucket}/o` (LIST) or `/storage/v1/b/{bucket}/o/{object}` (GET/HEAD/DELETE)
    if let Some(rest) = path.strip_prefix("/storage/v1/b/")
        && let Some((bucket_enc, tail)) = rest.split_once('/')
    {
        let bucket = percent_decode(bucket_enc);
        if tail == "o" && method == "GET" {
            let prefix = qmap.get("prefix").cloned().unwrap_or_default();
            let start_idx: usize = qmap
                .get("pageToken")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let page_size = state.list_page_size.load(Ordering::Relaxed).max(1);
            let objs = state.objects.lock().unwrap();
            let matching: Vec<String> = objs
                .keys()
                .filter(|(b, k)| b == &bucket && k.starts_with(&prefix))
                .map(|(_, k)| k.clone())
                .collect();
            drop(objs);

            let end_idx = (start_idx + page_size).min(matching.len());
            let slice = if start_idx < matching.len() {
                &matching[start_idx..end_idx]
            } else {
                &[]
            };
            let mut m = BTreeMap::new();
            m.insert("kind".into(), JsonValue::String("storage#objects".into()));
            m.insert(
                "items".into(),
                JsonValue::Array(
                    slice
                        .iter()
                        .map(|k| {
                            let mut im = BTreeMap::new();
                            im.insert("name".into(), JsonValue::String(k.clone()));
                            JsonValue::Object(im)
                        })
                        .collect(),
                ),
            );
            if end_idx < matching.len() {
                m.insert(
                    "nextPageToken".into(),
                    JsonValue::String(end_idx.to_string()),
                );
            }
            let resp_bytes = JsonValue::Object(m).to_canonical_string().into_bytes();
            send_http(&mut sock, "200 OK", &[], &resp_bytes);
            return;
        }

        if let Some(obj_enc) = tail.strip_prefix("o/") {
            let name = percent_decode(obj_enc);
            match method.as_str() {
                "GET" => {
                    let objs = state.objects.lock().unwrap();
                    let Some((gen_id, data)) = objs.get(&(bucket, name.clone())).cloned() else {
                        send_http(&mut sock, "404 Not Found", &[], b"{\"error\":\"not found\"}");
                        return;
                    };
                    drop(objs);

                    let alt_media = qmap.get("alt").map(String::as_str) == Some("media");
                    if !alt_media {
                        let mut m = BTreeMap::new();
                        m.insert("name".into(), JsonValue::String(name));
                        m.insert("size".into(), JsonValue::String(data.len().to_string()));
                        m.insert("generation".into(), JsonValue::String(gen_id.to_string()));
                        m.insert("etag".into(), JsonValue::String(format!("etag-{gen_id}")));
                        m.insert(
                            "contentType".into(),
                            JsonValue::String("application/octet-stream".into()),
                        );
                        let resp_bytes = JsonValue::Object(m).to_canonical_string().into_bytes();
                        send_http(&mut sock, "200 OK", &[], &resp_bytes);
                        return;
                    }

                    if let Some(rng) = headers.get("range") {
                        state.range_get_count.fetch_add(1, Ordering::SeqCst);
                        let bounds = rng.strip_prefix("bytes=").unwrap_or("0-0");
                        let (s_str, e_str) = bounds.split_once('-').unwrap_or(("0", "0"));
                        let s: usize = s_str.parse().unwrap_or(0);
                        let e: usize = e_str.parse().unwrap_or(0);
                        if s >= data.len() || e < s || e >= data.len() {
                            send_http(&mut sock, "416 Range Not Satisfiable", &[], &[]);
                            return;
                        }
                        let slice = &data[s..=e];
                        let cr = format!("bytes {s}-{e}/{}", data.len());
                        send_http(
                            &mut sock,
                            "206 Partial Content",
                            &[("Content-Range", cr)],
                            slice,
                        );
                    } else {
                        send_http(&mut sock, "200 OK", &[], &data);
                    }
                    return;
                }
                "DELETE" => {
                    let mut objs = state.objects.lock().unwrap();
                    if objs.remove(&(bucket, name)).is_some() {
                        send_http(&mut sock, "204 No Content", &[], &[]);
                    } else {
                        send_http(&mut sock, "404 Not Found", &[], &[]);
                    }
                    return;
                }
                _ => {}
            }
        }
    }

    send_http(&mut sock, "404 Not Found", &[], b"unhandled mock GCS route");
}

// ── Deterministic Local Mock GCE Metadata Token Server ───────────────────────────────────────────

struct MockMetadataServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    saw_google_flavor: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockMetadataServer {
    fn start(token_sequence: Vec<(String, u64)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock metadata listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let saw_google_flavor = Arc::new(AtomicBool::new(false));
        let tokens = Arc::new(Mutex::new(token_sequence));
        let stop = Arc::new(AtomicBool::new(false));

        let hits_c = Arc::clone(&hits);
        let flavor_c = Arc::clone(&saw_google_flavor);
        let toks_c = Arc::clone(&tokens);
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Some((_, _, headers, _)) = read_full_http_request(&mut sock) {
                            if headers.get("metadata-flavor").map(String::as_str) == Some("Google") {
                                flavor_c.store(true, Ordering::SeqCst);
                                let idx = hits_c.fetch_add(1, Ordering::SeqCst);
                                let seq = toks_c.lock().unwrap();
                                let (tok, exp) = &seq[idx.min(seq.len() - 1)];
                                let body = format!(
                                    "{{\"access_token\":\"{tok}\",\"expires_in\":{exp},\"token_type\":\"Bearer\"}}"
                                );
                                send_http(&mut sock, "200 OK", &[], body.as_bytes());
                            } else {
                                send_http(
                                    &mut sock,
                                    "403 Forbidden",
                                    &[],
                                    b"missing Metadata-Flavor: Google",
                                );
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            hits,
            saw_google_flavor,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        format!(
            "http://127.0.0.1:{}/computeMetadata/v1/instance/service-accounts/default/token",
            self.port
        )
    }
}

impl Drop for MockMetadataServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(format!("127.0.0.1:{}", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_v104_{prefix}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_zst_jsonl(path: &Path, lines: &[String]) {
    let f = File::create(path).unwrap();
    let mut enc = zstd::stream::write::Encoder::new(f, 3).unwrap();
    for l in lines {
        enc.write_all(l.as_bytes()).unwrap();
        enc.write_all(b"\n").unwrap();
    }
    enc.finish().unwrap();
}

// ── Test 1: Pure-Rust Native GCS ObjectStore End-to-End ──────────────────────────────────────────

#[test]
fn test_gcs_http_object_store_full_api_auth_cas_ranges_and_resumable() {
    let uri = parse_gcs_uri("gs://example-bucket/petabyte/shard_0").unwrap();
    assert_eq!(uri.bucket, "example-bucket");
    assert_eq!(uri.prefix.as_deref(), Some("petabyte/shard_0"));

    let mock = MockGcsServer::start(&["tok-static-1"]);
    mock.state.list_page_size.store(2, Ordering::SeqCst);

    let store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("example-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::BearerToken("tok-static-1".into()))
            .with_resumable_threshold(4096)
            .with_resumable_chunk_size(4096),
    )
    .unwrap();

    // 1. Simple PUT + HEAD + EXISTS + GET
    let payload: Vec<u8> = (0..180_000u32)
        .map(|i| (i.wrapping_mul(37).wrapping_add(13) & 0xFF) as u8)
        .collect();
    // Upload via resumable (> 4096 threshold) first to verify chunked resumable upload!
    store
        .put("shard_0/segments/seg_00000001.tseg", &payload)
        .unwrap();
    assert!(
        mock.state.resumable_chunk_puts.load(Ordering::SeqCst) >= 40,
        "expected resumable chunked PUTs for 180 KiB payload with 4 KiB chunk size"
    );
    assert!(store.exists("shard_0/segments/seg_00000001.tseg").unwrap());
    assert!(!store.exists("shard_0/segments/nonexistent.tseg").unwrap());
    assert!(store.head("shard_0/segments/nonexistent.tseg").unwrap().is_none());

    let meta = store
        .head("shard_0/segments/seg_00000001.tseg")
        .unwrap()
        .expect("head metadata");
    assert_eq!(meta.name, "shard_0/segments/seg_00000001.tseg");
    assert_eq!(meta.size, payload.len() as u64);
    assert!(meta.generation.is_some());
    assert!(meta.etag.is_some());

    let fetched = store.get("shard_0/segments/seg_00000001.tseg").unwrap();
    assert_eq!(fetched, payload);

    // 2. Simple media upload (<= 4096 bytes)
    let small = b"small-segment-footer-bytes";
    store.put("shard_0/segments/small.tidx", small).unwrap();
    assert_eq!(store.get("shard_0/segments/small.tidx").unwrap(), small);

    // 3. Single get_range (HTTP 206 Partial Content)
    let single_rng = store
        .get_range("shard_0/segments/seg_00000001.tseg", 128, 383)
        .unwrap();
    assert_eq!(single_rng.as_slice(), &payload[128..=383]);

    // 4. Coalesced multi-range get_ranges via coalesce_byte_ranges (8 scrambled ranges -> 2 HTTP GETs!)
    let ranges = vec![
        ByteRange::new(150_500, 128),
        ByteRange::new(1_000, 64),
        ByteRange::new(150_000, 256),
        ByteRange::new(0, 128),
        ByteRange::new(152_000, 512),
        ByteRange::new(2_500, 300),
        ByteRange::new(4_000, 1024),
        ByteRange::new(154_000, 64),
    ];
    let plan = coalesce_byte_ranges(
        &ranges,
        DEFAULT_COALESCE_MAX_GAP_BYTES,
        DEFAULT_COALESCE_MAX_MERGED_BYTES,
    )
    .unwrap();
    assert_eq!(plan.len(), 2, "expected 2 coalesced clusters");

    let before_range_gets = mock.state.range_get_count.load(Ordering::SeqCst);
    let (chunks, stats) = store
        .get_ranges_with_stats(
            "shard_0/segments/seg_00000001.tseg",
            &ranges,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_MERGED_BYTES,
        )
        .unwrap();
    let after_range_gets = mock.state.range_get_count.load(Ordering::SeqCst);
    assert_eq!(stats.original_range_requests, 8);
    assert_eq!(stats.coalesced_get_calls, 2);
    assert_eq!(after_range_gets - before_range_gets, 2);
    for (idx, r) in ranges.iter().enumerate() {
        let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
        assert_eq!(chunks[idx].as_slice(), expected, "range idx {idx} mismatch");
    }

    // Also verify default `get_ranges` wrapper matches identically.
    let chunks_simple = store
        .get_ranges("shard_0/segments/seg_00000001.tseg", &ranges)
        .unwrap();
    assert_eq!(chunks_simple, chunks);

    // 5. Atomic CAS `put_if_absent` using `ifGenerationMatch=0` -> 200 vs 412 Precondition Failed!
    let cas_key = "shard_0/manifests/v0000000000000001.json";
    assert!(
        store.put_if_absent(cas_key, b"{\"epoch\":1}").unwrap(),
        "first ifGenerationMatch=0 must succeed (HTTP 200 -> Ok(true))"
    );
    assert!(
        !store
            .put_if_absent(cas_key, b"{\"epoch\":1,\"overwrite\":true}")
            .unwrap(),
        "second ifGenerationMatch=0 must return Ok(false) on HTTP 412"
    );
    assert_eq!(store.get(cas_key).unwrap(), b"{\"epoch\":1}");
    assert_eq!(mock.state.cas_412_count.load(Ordering::SeqCst), 1);

    // Resumable CAS `put_if_absent` (> 4096 bytes) -> 200 vs 412!
    let big_cas = vec![0xABu8; 9_000];
    assert!(
        store
            .put_if_absent("shard_0/manifests/big_cas.bin", &big_cas)
            .unwrap()
    );
    assert!(
        !store
            .put_if_absent("shard_0/manifests/big_cas.bin", &vec![0xCDu8; 9_000])
            .unwrap()
    );
    assert_eq!(store.get("shard_0/manifests/big_cas.bin").unwrap(), big_cas);

    // 6. Paginated LIST (page_size=2 forces multiple `nextPageToken` pages!) & DELETE
    store.put("shard_1/segments/seg_0001.tseg", b"other-shard").unwrap();
    let mut listed = store.list("shard_0/").unwrap();
    listed.sort();
    assert_eq!(
        listed,
        vec![
            "shard_0/manifests/big_cas.bin",
            "shard_0/manifests/v0000000000000001.json",
            "shard_0/segments/seg_00000001.tseg",
            "shard_0/segments/small.tidx",
        ]
    );
    store.delete("shard_0/segments/small.tidx").unwrap();
    assert!(!store.exists("shard_0/segments/small.tidx").unwrap());
    // Idempotent second delete on 404
    store.delete("shard_0/segments/small.tidx").unwrap();

    // 7. Reject wrong Bearer token cleanly
    let bad_store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("example-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::BearerToken("wrong-token".into())),
    )
    .unwrap();
    assert!(bad_store.get(cas_key).is_err());

    // 8. GCE Metadata Server Auth (with Metadata-Flavor: Google, caching, and 401 auto-refresh!)
    let meta_srv = MockMetadataServer::start(vec![
        ("tok-meta-1".to_string(), 3600),
        ("tok-meta-2".to_string(), 3600),
    ]);
    mock.state.set_valid_tokens(&["tok-meta-1"]);

    let meta_store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("example-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::MetadataServer {
                endpoint: meta_srv.endpoint(),
            }),
    )
    .unwrap();

    assert_eq!(meta_store.get(cas_key).unwrap(), b"{\"epoch\":1}");
    assert!(meta_store.exists(cas_key).unwrap());
    assert!(
        meta_srv.saw_google_flavor.load(Ordering::SeqCst),
        "metadata client must send 'Metadata-Flavor: Google'"
    );
    assert_eq!(
        meta_srv.hits.load(Ordering::SeqCst),
        1,
        "metadata OAuth token must be cached across requests"
    );

    // Rotate active token on GCS so cached `tok-meta-1` receives 401 -> must auto-refresh to `tok-meta-2`!
    mock.state.set_valid_tokens(&["tok-meta-2"]);
    assert_eq!(meta_store.get(cas_key).unwrap(), b"{\"epoch\":1}");
    assert_eq!(
        meta_srv.hits.load(Ordering::SeqCst),
        2,
        "stale token 401 must trigger automatic metadata server refresh"
    );
}

// ── Test 2: Multi-Shard Elephant-Skew Bulk Convert + Cutoff + Companion Tables + GCS Publish ────

#[test]
fn test_bulk_convert_elephant_skew_4_shards_cutoff_companion_and_gcs_publish() {
    let root = temp_test_dir("bulk_convert");
    let input_dir = root.join("exports");
    let out_dir = root.join("native_shards");
    let stateless_dir = root.join("stateless_pod_0");
    fs::create_dir_all(&input_dir).unwrap();

    let cutoff_iso = "2026-12-01T12:00:00Z";
    let cutoff_ns = parse_cutoff_ts(cutoff_iso).unwrap();

    let mut span_lines: Vec<String> = Vec::new();
    let mut trace_lines: Vec<String> = Vec::new();
    let mut session_lines: Vec<String> = Vec::new();
    let mut end_user_lines: Vec<String> = Vec::new();
    let mut eval_lines: Vec<String> = Vec::new();
    let mut cell_lines: Vec<String> = Vec::new();
    let mut usage_lines: Vec<String> = Vec::new();
    let mut traj_item_lines: Vec<String> = Vec::new();
    let mut score_lines: Vec<String> = Vec::new();

    // Ground truth accumulators (strictly for pre-cutoff records!)
    let mut expected_spans_kept = 0u64;
    let mut expected_spans_dropped = 0u64;
    let mut expected_total_input_tokens = 0i64;
    let mut expected_total_cost = 0.0f64;
    let mut expected_needle_spans = 0u64;
    let mut expected_trace_projects: HashMap<String, String> = HashMap::new();
    let mut sample_elephant_trace_hex: Option<String> = None;

    // Helper to synthesize deterministic UUIDs & span rows (ZERO PII)
    let make_uuid = |tag: u32, idx: u32| -> String {
        format!("{tag:08x}-0000-4000-8000-{idx:012x}")
    };

    // Build skewed customer distribution:
    // - Elephant (`project_elephant_001`): 100 traces × 4 spans = 400 spans (50%)
    // - 4 Large (`project_large_001..004`): 4 × 35 traces × 2 spans = 280 spans (35%)
    // - 10 Small (`project_small_001..010`): 10 × 6 traces × 2 spans = 120 spans (15%)
    // Total kept = 800 spans!
    let mut trace_seq = 1u32;
    let mut span_seq = 1u32;

    let tiers: Vec<(String, u32, u32)> = {
        let mut v = Vec::new();
        v.push(("project_elephant_001".to_string(), 100, 4));
        for i in 1..=4 {
            v.push((format!("project_large_{i:03}"), 35, 2));
        }
        for i in 1..=10 {
            v.push((format!("project_small_{i:03}"), 6, 2));
        }
        v
    };

    // Shared realistic multi-turn system prompt (~1.5 KiB) to exercise Merkle-DAG prefix dedup
    // and 4 MiB solid-block Zstd(3) compression across realistic LLM trajectories.
    let shared_sys_prompt = "You are a deterministic benchmark AI agent evaluating multi-step tool trajectories. ".repeat(20);

    for (proj_idx, (project_id, n_traces, spans_per_trace)) in tiers.iter().enumerate() {
        let proj_uuid = make_uuid(0xAAAA, (proj_idx + 1) as u32);
        let sess_uuid = make_uuid(0xBBBB, (proj_idx + 1) as u32);
        let user_uuid = make_uuid(0xCCCC, (proj_idx + 1) as u32);

        // Pre-cutoff session & end_user rows
        session_lines.push(format!(
            "{{\"project_id\":\"{proj_uuid}\",\"trace_session_id\":\"{sess_uuid}\",\"external_session_id\":\"ext_sess_{proj_idx}\",\"first_seen\":\"2026-12-01 10:00:00.000000\",\"is_deleted\":0}}"
        ));
        end_user_lines.push(format!(
            "{{\"project_id\":\"{proj_uuid}\",\"end_user_id\":\"{user_uuid}\",\"organization_id\":\"{proj_uuid}\",\"user_id\":\"synthetic_user_{proj_idx}\",\"first_seen\":\"2026-12-01 09:00:00.000000\",\"is_deleted\":0}}"
        ));

        for t in 0..*n_traces {
            let tid_uuid = make_uuid(0x1000 + proj_idx as u32, trace_seq);
            let tid_hex = TraceId::parse_flexible(&tid_uuid).unwrap().to_hex();
            if project_id == "project_elephant_001" && sample_elephant_trace_hex.is_none() {
                sample_elephant_trace_hex = Some(tid_hex.clone());
            }
            trace_seq += 1;
            expected_trace_projects.insert(tid_hex.clone(), project_id.clone());

            trace_lines.push(format!(
                "{{\"id\":\"{tid_uuid}\",\"project_id\":\"{project_id}\",\"name\":\"trace_{trace_seq}\",\"created_at\":\"2026-12-01 11:00:00.000000\",\"is_deleted\":0,\"_version\":1}}"
            ));

            if t < 5 {
                let eval_uuid = make_uuid(0x2000 + proj_idx as u32, trace_seq);
                let cfg_uuid = make_uuid(0x3000, 1);
                eval_lines.push(format!(
                    "{{\"id\":\"{eval_uuid}\",\"project_id\":\"{project_id}\",\"trace_id\":\"{tid_uuid}\",\"custom_eval_config_id\":\"{cfg_uuid}\",\"output_float\":0.92,\"status\":\"completed\",\"created_at\":\"2026-12-01 11:30:00.000000\",\"updated_at\":\"2026-12-01 11:30:00.000000\",\"_peerdb_synced_at\":\"2026-12-01 11:30:00.000000\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}}"
                ));
            }

            for s in 0..*spans_per_trace {
                let sid_hex = format!("{:016x}", span_seq as u64);
                span_seq += 1;
                let start_ns = cutoff_ns - ((trace_seq as u64) * 1_000_000) - ((s as u64) * 10_000);
                let end_ns = start_ns + 50_000_000;
                let in_tok: i64 = 100 + ((span_seq % 50) as i64);
                let cost = 0.0025;
                let has_needle = span_seq.is_multiple_of(40);
                let out_txt = if has_needle {
                    expected_needle_spans += 1;
                    format!("Synthetic agent response with quantum_needle_marker step {s} of trace {trace_seq}")
                } else {
                    format!("Routine synthetic LLM output for step {s} of trace {trace_seq}")
                };
                expected_spans_kept += 1;
                expected_total_input_tokens += in_tok;
                expected_total_cost += cost;

                span_lines.push(format!(
                    "{{\"trace_id\":\"{tid_uuid}\",\"span_id\":\"{sid_hex}\",\"project_id\":\"{project_id}\",\"session_id\":\"{sess_uuid}\",\"user_id\":\"{user_uuid}\",\"name\":\"llm_call_{s}\",\"kind\":\"LLM\",\"provider\":\"synthetic-ai\",\"model\":\"synth-sonnet-4\",\"start_ns\":{start_ns},\"end_ns\":{end_ns},\"status\":\"OK\",\"input_tokens\":{in_tok},\"output_tokens\":64,\"cost_usd\":{cost},\"input_messages\":[{{\"role\":\"system\",\"content\":\"{shared_sys_prompt}\"}},{{\"role\":\"user\",\"content\":\"Solve synthetic task {trace_seq} turn {s} with structured JSON verification output.\"}}],\"output_text\":\"{out_txt}\",\"attributes\":{{\"project_id\":\"{project_id}\",\"environment\":\"staging\",\"tier\":\"{}\"}}}}",
                    if project_id == "project_elephant_001" { "elephant" } else { "standard" }
                ));
            }
        }
    }

    // Add 80 POST-CUTOFF spans (strictly > cutoff_ns), including some containing the search needle!
    for post in 0..80u32 {
        let tid_uuid = make_uuid(0x9999, post + 1);
        let sid_hex = format!("ffff{:012x}", post + 1);
        let proj = if post < 40 {
            "project_elephant_001"
        } else {
            "project_small_001"
        };
        let post_start_ns = cutoff_ns + 1_000_000 + (post as u64) * 1_000_000;
        let post_end_ns = post_start_ns + 10_000_000;
        expected_spans_dropped += 1;
        span_lines.push(format!(
            "{{\"trace_id\":\"{tid_uuid}\",\"span_id\":\"{sid_hex}\",\"project_id\":\"{proj}\",\"name\":\"post_cutoff_{post}\",\"kind\":\"LLM\",\"model\":\"synth-sonnet-4\",\"start_ns\":{post_start_ns},\"end_ns\":{post_end_ns},\"status\":\"OK\",\"input_tokens\":999,\"output_tokens\":999,\"cost_usd\":9.99,\"output_text\":\"post cutoff quantum_needle_marker must never appear\",\"attributes\":{{\"project_id\":\"{proj}\"}}}}"
        ));
    }

    // Add companion rows for model_hub_cell, usage_apicalllog, trajectory_items (+ post-cutoff rows for EVERY companion table!)
    for idx in 1..=20u32 {
        let ds_id = make_uuid(0x4000, 1);
        let col_id = make_uuid(0x4001, 1);
        let row_id = make_uuid(0x4002, idx);
        let cell_id = make_uuid(0x4003, idx);
        cell_lines.push(format!(
            "{{\"id\":\"{cell_id}\",\"dataset_id\":\"{ds_id}\",\"column_id\":\"{col_id}\",\"row_id\":\"{row_id}\",\"value\":\"cell_{idx}\",\"created_at\":\"2026-12-01 11:00:00.000000\",\"updated_at\":\"2026-12-01 11:00:00.000000\",\"_peerdb_synced_at\":\"2026-12-01 11:00:00.000000\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}}"
        ));
        let org_id = make_uuid(0x5000, (idx % 3) + 1);
        let log_id = make_uuid(0x5001, idx);
        usage_lines.push(format!(
            "{{\"id\":{idx},\"log_id\":\"{log_id}\",\"organization_id\":\"{org_id}\",\"cost\":0.01,\"status\":\"completed\",\"created_at\":\"2026-12-01 11:15:00.000000\",\"updated_at\":\"2026-12-01 11:15:00.000000\",\"_peerdb_synced_at\":\"2026-12-01 11:15:00.000000\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}}"
        ));
        let proj_id = make_uuid(0xAAAA, 1);
        let hash = format!("{idx:032x}");
        traj_item_lines.push(format!(
            "{{\"project_id\":\"{proj_id}\",\"scope_id\":\"scope_{idx}\",\"item_hash\":\"{hash}\",\"item_type\":\"message\",\"role\":\"assistant\",\"content\":\"synthetic trajectory item {idx}\",\"persisted_at\":\"2026-12-01 11:20:00.000000\",\"_version\":1}}"
        ));
        let sc_tid = make_uuid(0x1000, idx);
        let sc_id = make_uuid(0x6000, idx);
        score_lines.push(format!(
            "{{\"score_id\":\"{sc_id}\",\"project_id\":\"project_elephant_001\",\"trace_id\":\"{sc_tid}\",\"name\":\"groundedness\",\"value_num\":0.91,\"pass\":true,\"source\":\"llm_judge\",\"created_at\":\"2026-12-01 11:25:00.000000\"}}"
        ));
    }
    // 2 post-cutoff rows per companion table
    for post in 1..=2u32 {
        trace_lines.push(format!(
            "{{\"id\":\"{}\",\"project_id\":\"project_elephant_001\",\"name\":\"post_trace_{post}\",\"created_at\":\"2026-12-01 13:00:00.000000\",\"is_deleted\":0,\"_version\":1}}",
            make_uuid(0xD001, post)
        ));
        session_lines.push(format!(
            "{{\"project_id\":\"{}\",\"trace_session_id\":\"{}\",\"external_session_id\":\"post_sess_{post}\",\"first_seen\":\"2026-12-01 13:00:00.000000\",\"is_deleted\":0}}",
            make_uuid(0xAAAA, 1),
            make_uuid(0xD002, post)
        ));
        end_user_lines.push(format!(
            "{{\"project_id\":\"{}\",\"end_user_id\":\"{}\",\"organization_id\":\"{}\",\"user_id\":\"post_user_{post}\",\"first_seen\":\"2026-12-01 13:00:00.000000\",\"is_deleted\":0}}",
            make_uuid(0xAAAA, 1),
            make_uuid(0xD003, post),
            make_uuid(0xAAAA, 1)
        ));
        eval_lines.push(format!(
            "{{\"id\":\"{}\",\"project_id\":\"project_elephant_001\",\"trace_id\":\"{}\",\"custom_eval_config_id\":\"{}\",\"output_float\":0.1,\"status\":\"completed\",\"created_at\":\"2026-12-01 13:00:00.000000\",\"updated_at\":\"2026-12-01 13:00:00.000000\",\"_peerdb_synced_at\":\"2026-12-01 13:00:00.000000\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}}",
            make_uuid(0xD004, post),
            make_uuid(0xD001, post),
            make_uuid(0x3000, 1)
        ));
        cell_lines.push(format!(
            "{{\"id\":\"{}\",\"dataset_id\":\"{}\",\"column_id\":\"{}\",\"row_id\":\"{}\",\"value\":\"post_cell_{post}\",\"created_at\":\"2026-12-01 13:00:00.000000\",\"updated_at\":\"2026-12-01 13:00:00.000000\",\"_peerdb_synced_at\":\"2026-12-01 13:00:00.000000\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}}",
            make_uuid(0xD005, post),
            make_uuid(0x4000, 1),
            make_uuid(0x4001, 1),
            make_uuid(0xD006, post)
        ));
        usage_lines.push(format!(
            "{{\"id\":{},\"log_id\":\"{}\",\"organization_id\":\"{}\",\"cost\":9.99,\"status\":\"completed\",\"created_at\":\"2026-12-01 13:00:00.000000\",\"updated_at\":\"2026-12-01 13:00:00.000000\",\"_peerdb_synced_at\":\"2026-12-01 13:00:00.000000\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}}",
            9000 + post,
            make_uuid(0xD007, post),
            make_uuid(0x5000, 1)
        ));
        traj_item_lines.push(format!(
            "{{\"project_id\":\"{}\",\"scope_id\":\"post_scope_{post}\",\"item_hash\":\"{:032x}\",\"item_type\":\"message\",\"role\":\"assistant\",\"content\":\"post item\",\"persisted_at\":\"2026-12-01 13:00:00.000000\",\"_version\":1}}",
            make_uuid(0xAAAA, 1),
            9000 + post
        ));
        score_lines.push(format!(
            "{{\"score_id\":\"{}\",\"project_id\":\"project_elephant_001\",\"trace_id\":\"{}\",\"name\":\"groundedness\",\"value_num\":0.11,\"pass\":false,\"source\":\"llm_judge\",\"created_at\":\"2026-12-01 13:00:00.000000\"}}",
            make_uuid(0xD008, post),
            make_uuid(0xD001, post)
        ));
    }

    // Write compressed `.jsonl.zst` files (split spans into 2 files to test multi-file streaming!)
    let mid = span_lines.len() / 2;
    write_zst_jsonl(&input_dir.join("spans_w1.jsonl.zst"), &span_lines[..mid]);
    write_zst_jsonl(&input_dir.join("spans_w2.jsonl.zst"), &span_lines[mid..]);
    write_zst_jsonl(&input_dir.join("traces.jsonl.zst"), &trace_lines);
    write_zst_jsonl(&input_dir.join("trace_sessions.jsonl.zst"), &session_lines);
    write_zst_jsonl(&input_dir.join("end_users.jsonl.zst"), &end_user_lines);
    write_zst_jsonl(&input_dir.join("tracer_eval_logger.jsonl.zst"), &eval_lines);
    write_zst_jsonl(&input_dir.join("model_hub_cell.jsonl.zst"), &cell_lines);
    write_zst_jsonl(&input_dir.join("usage_apicalllog.jsonl.zst"), &usage_lines);
    write_zst_jsonl(&input_dir.join("trajectory_items.jsonl.zst"), &traj_item_lines);
    write_zst_jsonl(&input_dir.join("scores.jsonl.zst"), &score_lines);

    // Auto-discover all files from input_dir
    let (span_files, companion_files) = discover_export_files(&input_dir).unwrap();
    assert_eq!(span_files.len(), 2);
    assert_eq!(companion_files.len(), 8);

    // Start local mock GCS server to verify live parallel GCS publish + atomic CAS manifests!
    let mock_gcs = MockGcsServer::start(&["tok-bulk-e2e"]);
    let gcs_store: Arc<dyn ObjectStore> = Arc::new(
        GcsHttpObjectStore::new(
            GcsHttpConfig::new("bulk-test-bucket")
                .with_endpoint(mock_gcs.endpoint())
                .with_auth(GcsAuthSource::BearerToken("tok-bulk-e2e".into())),
        )
        .unwrap(),
    );

    let cfg = BulkConvertConfig {
        span_files,
        companion_files,
        num_shards: 4,
        out_dir: Some(out_dir.clone()),
        object_store: Some((Arc::clone(&gcs_store), "petabyte-e2e".to_string())),
        cutoff_ts: Some(cutoff_iso.to_string()),
        workers: 4,
        verify_integrity: true,
        ..BulkConvertConfig::default()
    };

    let report = bulk_convert(&cfg).expect("bulk_convert must succeed");

    // The breakdown reads each segment's header and footer from the files the writers produced.
    // Walk every shard before any is reopened and compare its segment files with that shard's
    // breakdown. A `.ctseg` frame is its 64-byte header, its column directory and its 8-byte
    // footer; a `.tseg` frame is its 8-byte header, its footer directory and its 20-byte
    // trailer. So, per shard, the bytes moved out of `table_segments` must total at least 72 per
    // `.ctseg` file, and the bytes moved out of `column_segments` at least 28 per `.tseg` file.
    // This fails if the frames of all of a shard's files of one kind are misread as 0; a
    // single misread file can hide behind the directory bytes of the others. `segment_frames`
    // alone cannot show either, because it holds the frames of both kinds of segment.
    {
        let (mut all_ctseg_files, mut all_tseg_files) = (0u64, 0u64);
        assert_eq!(report.shards.len(), cfg.num_shards);
        for sw in &report.shards {
            let shard_dir = out_dir.join(format!("shard_{}", sw.shard_id));
            let bd = &sw.storage_breakdown;
            let (ctseg_files, ctseg_bytes) = count_and_size_files_with_ext(&shard_dir, "ctseg");
            assert!(
                bd.table_segments + 72 * ctseg_files <= ctseg_bytes,
                "shard {}: .ctseg headers and footers must count in segment_frames: \
                 {ctseg_files} files of {ctseg_bytes} bytes, breakdown {bd:?}",
                sw.shard_id
            );
            let (tseg_files, tseg_bytes) = count_and_size_files_with_ext(&shard_dir, "tseg");
            assert!(
                bd.column_segments + 28 * tseg_files <= tseg_bytes,
                "shard {}: .tseg headers and trailers must count in segment_frames: \
                 {tseg_files} files of {tseg_bytes} bytes, breakdown {bd:?}",
                sw.shard_id
            );
            all_ctseg_files += ctseg_files;
            all_tseg_files += tseg_files;
        }
        assert!(all_ctseg_files > 0, "expected .ctseg files in the converted shards");
        assert!(all_tseg_files > 0, "expected .tseg files in the converted shards");
    }

    // 1. Validate structured report counts, skew top-10, compression, and cutoff exclusion
    assert_eq!(report.spans_converted, expected_spans_kept);
    assert_eq!(report.spans_dropped_after_cutoff, expected_spans_dropped);
    assert!(report.raw_bytes > 0);
    assert!(report.compressed_bytes > 0);
    // The per-component storage breakdown accounts for every byte, per shard and in total.
    assert_eq!(report.storage_breakdown.total(), report.compressed_bytes);
    for sw in &report.shards {
        assert_eq!(
            sw.storage_breakdown.total(),
            sw.compressed_bytes,
            "shard {} breakdown must sum to its compressed_bytes",
            sw.shard_id
        );
    }
    {
        let rj = report.to_json();
        let bd = rj.get("storage_breakdown").expect("report JSON storage_breakdown");
        assert_eq!(
            bd.get("total_bytes").and_then(|v| v.as_u64()),
            Some(report.compressed_bytes)
        );
        let per_shard = rj
            .get("shard_storage_breakdown")
            .and_then(|v| v.as_array())
            .expect("report JSON shard_storage_breakdown");
        assert_eq!(per_shard.len(), report.shards.len());
        // The cutoff manifest keeps its previous shape.
        let manifest = report.cutoff_manifest_json();
        assert!(manifest.get("storage_breakdown").is_none());
    }
    assert!(report.ratio > 1.0, "expected compression ratio > 1.0, got {}", report.ratio);
    assert!(report.spans_per_sec > 0.0);
    assert_eq!(report.cutoff_ts.as_deref(), Some(cutoff_iso));
    assert_eq!(report.cutoff_ts_ns, Some(cutoff_ns));
    assert!(report.max_ts_ns.unwrap() <= cutoff_ns);
    assert_eq!(report.per_shard_counts.len(), 4);
    assert_eq!(
        report.per_shard_counts.iter().sum::<u64>(),
        expected_spans_kept
    );
    assert_eq!(report.per_project_top10[0].project_id, "project_elephant_001");
    assert_eq!(report.per_project_top10[0].spans, 400);
    assert!((report.per_project_top10[0].share_pct - 50.0).abs() < 0.01);

    // Companion cutoff stats verified for all 7 custom tables + native Eval LSM `scores`
    assert_eq!(
        report.companion_tables["traces"].target_table, "traces",
        "traces.jsonl.zst must load directly into physical table 'traces' (matching migration 015)"
    );
    for tbl in [
        "traces",
        "trace_sessions",
        "end_users",
        "tracer_eval_logger",
        "model_hub_cell",
        "usage_apicalllog",
        "trajectory_items",
        "scores",
    ] {
        let st = report
            .companion_tables
            .get(tbl)
            .unwrap_or_else(|| panic!("missing companion stats for {tbl}"));
        assert_eq!(
            st.rows_dropped_after_cutoff, 2,
            "companion table {tbl} must drop exactly 2 post-cutoff rows"
        );
        assert!(st.rows_kept > 0, "companion table {tbl} must keep pre-cutoff rows");
    }

    // 2. Verify `cutoff_manifest.json` both locally AND in mock GCS!
    let local_manifest_path = out_dir.join("cutoff_manifest.json");
    assert!(local_manifest_path.exists());
    let local_manifest = json::parse(&fs::read_to_string(&local_manifest_path).unwrap()).unwrap();
    assert_eq!(
        local_manifest.get("spans_converted").and_then(|v| v.as_u64()),
        Some(expected_spans_kept)
    );
    assert_eq!(
        local_manifest
            .get("spans_dropped_after_cutoff")
            .and_then(|v| v.as_u64()),
        Some(expected_spans_dropped)
    );
    assert_eq!(
        local_manifest.get("cutoff_ts_ns").and_then(|v| v.as_u64()),
        Some(cutoff_ns)
    );
    assert_eq!(
        local_manifest
            .get("shards")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(4)
    );
    let gcs_manifest_bytes = gcs_store
        .get("petabyte-e2e/cutoff_manifest.json")
        .expect("cutoff_manifest.json published to GCS");
    assert_eq!(
        gcs_manifest_bytes,
        fs::read(&local_manifest_path).unwrap()
    );
    assert!(
        mock_gcs.state.cas_put_count.load(Ordering::SeqCst) >= 4,
        "expected atomic ifGenerationMatch=0 CAS manifest commit on every shard"
    );

    // 3. Open EVERY local shard with `TrajectDb::open`, verify integrity, shard balance,
    //    single-shard trace co-location, exact sums, full-text SEARCH_TEXT, and companion tables!
    let ring = ConsistentHashRing::for_shard_count(4);
    let mut sum_spans = 0i64;
    let mut sum_tokens = 0i64;
    let mut sum_cost = 0.0f64;
    let mut sum_needle_hits = 0u64;
    let mut elephant_per_shard = [0i64; 4];
    let mut trace_to_shards: HashMap<String, HashSet<usize>> = HashMap::new();
    let mut companion_totals: HashMap<String, i64> = HashMap::new();
    let mut total_ctseg_files = 0usize;

    let companion_target_names: Vec<String> = report
        .companion_tables
        .values()
        .map(|s| s.target_table.clone())
        .collect();

    for (shard_id, ele_slot) in elephant_per_shard.iter_mut().enumerate() {
        let shard_dir = out_dir.join(format!("shard_{shard_id}"));
        let db = TrajectDb::open(DbConfig::new(&shard_dir)).expect("open converted shard");

        // Integrity scrub MUST find 0 corruptions!
        let scrub = db.verify_integrity().expect("verify_integrity");
        assert!(
            scrub.corruptions_found.is_empty(),
            "shard_{shard_id} corruptions: {:?}",
            scrub.corruptions_found
        );

        // Exact span count & sums
        let q_cnt = db
            .query("SELECT COUNT(*), SUM(input_tokens), SUM(cost_usd), MAX(start_ns) FROM spans")
            .unwrap();
        let shard_cnt = q_cnt.rows[0][0].as_i64().unwrap();
        let shard_toks = q_cnt.rows[0][1].as_i64().unwrap();
        let shard_cost = q_cnt.rows[0][2].as_f64().unwrap();
        let shard_max_ts = q_cnt.rows[0][3].as_i64().unwrap() as u64;
        assert!(
            shard_max_ts <= cutoff_ns,
            "shard_{shard_id} leaked post-cutoff span ts {shard_max_ts} > {cutoff_ns}"
        );
        sum_spans += shard_cnt;
        sum_tokens += shard_toks;
        sum_cost += shard_cost;

        // Elephant customer count on this shard
        let q_ele = db
            .query("SELECT COUNT(*) FROM spans WHERE attributes->'project_id' = 'project_elephant_001'")
            .unwrap();
        *ele_slot = q_ele.rows[0][0].as_i64().unwrap();

        // Single-shard trace co-location + Coordinator ConsistentHashRing parity!
        let q_traces = db.query("SELECT trace_id FROM spans").unwrap();
        for row in &q_traces.rows {
            let tid_str = row[0].as_str().unwrap().to_string();
            let canon = TraceId::parse_flexible(&tid_str).unwrap().to_hex();
            trace_to_shards.entry(canon.clone()).or_default().insert(shard_id);
            let proj = expected_trace_projects.get(&canon).map(String::as_str);
            let ring_sid = ring
                .route_span(Some(&canon), proj)
                .unwrap()
                .shard_id as usize;
            assert_eq!(
                shard_id, ring_sid,
                "trace {canon} landed on shard_{shard_id}, expected Coordinator shard_{ring_sid}"
            );
        }

        // Full-text SEARCH_TEXT exact match check (post-cutoff matches must be excluded!)
        let q_ft = db
            .query("SELECT COUNT(*) FROM spans WHERE SEARCH_TEXT('quantum_needle_marker')")
            .unwrap();
        sum_needle_hits += q_ft.rows[0][0].as_i64().unwrap() as u64;

        // Companion table counts across all 4 shards
        for tgt in &companion_target_names {
            let q_c = db
                .query(&format!("SELECT COUNT(*) FROM {tgt}"))
                .unwrap_or_else(|e| panic!("shard_{shard_id} query {tgt} failed: {e}"));
            let c = q_c.rows[0][0].as_i64().unwrap();
            *companion_totals.entry(tgt.clone()).or_insert(0) += c;
        }

        // Confirm `.ctseg` files exist under `custom_tables/`
        total_ctseg_files += count_files_with_ext(&shard_dir.join("custom_tables"), "ctseg");
    }

    assert_eq!(sum_spans as u64, expected_spans_kept);
    assert_eq!(sum_tokens, expected_total_input_tokens);
    assert!(
        (sum_cost - expected_total_cost).abs() < 1e-6,
        "cost mismatch: got {sum_cost}, expected {expected_total_cost}"
    );
    assert_eq!(
        sum_needle_hits, expected_needle_spans,
        "SEARCH_TEXT hit count mismatch (got {sum_needle_hits}, expected {expected_needle_spans})"
    );
    assert!(total_ctseg_files > 0, "expected V2 Zstd .ctseg files on disk");
    // `segment_frames` holds the frames of every `.tseg` and `.ctseg` file, so this is only a
    // lower bound. The walk right after `bulk_convert` returns checks each kind of segment file
    // against its own component.
    assert!(
        report.storage_breakdown.segment_frames >= 72,
        "expected segment header and footer bytes in segment_frames, got {:?}",
        report.storage_breakdown
    );
    assert!(report.storage_breakdown.table_segments > 0);

    // Elephant customer (400 spans across 100 traces) MUST spread across ALL 4 shards!
    assert_eq!(elephant_per_shard.iter().sum::<i64>(), 400);
    for (sid, &cnt) in elephant_per_shard.iter().enumerate() {
        assert!(
            (48..=160).contains(&cnt),
            "elephant project spans skewed on shard_{sid}: {elephant_per_shard:?}"
        );
    }

    // EVERY SINGLE trace MUST reside on EXACTLY 1 shard!
    assert_eq!(trace_to_shards.len(), expected_trace_projects.len());
    for (tid, shards_set) in &trace_to_shards {
        assert_eq!(
            shards_set.len(),
            1,
            "trace {tid} was split across multiple shards: {shards_set:?}"
        );
    }

    // Companion table exact kept row counts across all 4 shards
    for st in report.companion_tables.values() {
        assert_eq!(
            companion_totals.get(&st.target_table).copied().unwrap_or(0) as u64,
            st.rows_kept,
            "companion table {} total mismatch across shards",
            st.target_table
        );
    }

    // 4. Boot a brand-new STATELESS pod from an EMPTY local dir directly against GCS `petabyte-e2e/shard_0`!
    let mut cfg_stateless = DbConfig::new(&stateless_dir);
    cfg_stateless.cold_store = Some(Arc::clone(&gcs_store));
    cfg_stateless.object_store_primary = true;
    cfg_stateless.object_store_prefix = "petabyte-e2e/shard_0".to_string();
    let db_stateless = TrajectDb::open(cfg_stateless).expect("stateless GCS shard_0 boot");
    let q_s0 = db_stateless.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        q_s0.rows[0][0].as_i64().unwrap() as u64,
        report.per_shard_counts[0],
        "stateless GCS shard_0 must match converted shard_0 span count"
    );

    // Verify Merkle-DAG prompt hydration works directly from GCS `.tpak` packfiles + `.tseg` range GETs!
    let sample_tid_hex = sample_elephant_trace_hex.unwrap();
    let sample_shard = ring
        .route_span(Some(&sample_tid_hex), Some("project_elephant_001"))
        .unwrap()
        .shard_id as usize;
    let stateless_sample_dir = root.join("stateless_sample_shard");
    let mut cfg_sample = DbConfig::new(&stateless_sample_dir);
    cfg_sample.cold_store = Some(Arc::clone(&gcs_store));
    cfg_sample.object_store_primary = true;
    cfg_sample.object_store_prefix = format!("petabyte-e2e/shard_{sample_shard}");
    let db_sample = TrajectDb::open(cfg_sample).unwrap();
    let sample_tid = TraceId::parse_flexible(&sample_tid_hex).unwrap();
    let hydrated = db_sample.get_trace_spans_hydrated(&sample_tid).unwrap();
    assert_eq!(hydrated.len(), 4, "all 4 spans of elephant trace must hydrate from 1 GCS shard");
    assert_eq!(hydrated[0].input_messages.len(), 2);
    assert!(hydrated[0].input_messages[0].content.contains("deterministic benchmark AI agent"));

    let _ = fs::remove_dir_all(&root);
}

fn count_files_with_ext(dir: &Path, ext: &str) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut count = 0usize;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                count += count_files_with_ext(&p, ext);
            } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
                count += 1;
            }
        }
    }
    count
}

/// Number and total byte size of the regular files with extension `ext` under `dir`, searched
/// recursively, the way the bulk-convert storage breakdown walks a shard directory.
fn count_and_size_files_with_ext(dir: &Path, ext: &str) -> (u64, u64) {
    let (mut count, mut bytes) = (0u64, 0u64);
    let rd = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in rd {
        let p = entry.expect("read_dir entry").path();
        if p.is_dir() {
            let (n, b) = count_and_size_files_with_ext(&p, ext);
            count += n;
            bytes += b;
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext) {
            count += 1;
            bytes += fs::metadata(&p)
                .unwrap_or_else(|e| panic!("stat {}: {e}", p.display()))
                .len();
        }
    }
    (count, bytes)
}

// ── Test 3: `trajectdb bulk-convert` CLI Binary End-to-End ───────────────────────────────────────

#[test]
fn test_cli_bulk_convert_end_to_end_binary() {
    let root = temp_test_dir("cli_bulk");
    let in_dir = root.join("in");
    let out_dir = root.join("out");
    let rep_file = root.join("summary.json");
    fs::create_dir_all(&in_dir).unwrap();

    let cutoff = "2026-12-01T12:00:00Z";
    let cutoff_ns = parse_cutoff_ts(cutoff).unwrap();
    let mut lines = Vec::new();
    for i in 0..40u32 {
        let tid = format!("22222222-0000-4000-8000-{i:012x}");
        let sid = format!("{:016x}", i + 1);
        let ts = if i < 32 {
            cutoff_ns - ((i as u64) + 1) * 1_000_000
        } else {
            cutoff_ns + ((i as u64) + 1) * 1_000_000
        };
        lines.push(format!(
            "{{\"trace_id\":\"{tid}\",\"span_id\":\"{sid}\",\"project_id\":\"proj_cli_elephant\",\"name\":\"cli_span_{i}\",\"kind\":\"LLM\",\"model\":\"synth-fast\",\"start_ns\":{ts},\"end_ns\":{},\"input_tokens\":50,\"output_tokens\":25,\"output_text\":\"cli_search_token_{i}\",\"attributes\":{{\"project_id\":\"proj_cli_elephant\"}}}}",
            ts + 5_000_000
        ));
    }
    write_zst_jsonl(&in_dir.join("spans.jsonl.zst"), &lines);

    let mock_gcs = MockGcsServer::start(&["tok-cli-1"]);
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let output = Command::new(bin)
        .args([
            "bulk-convert",
            "--input-dir",
            in_dir.to_str().unwrap(),
            "--shards",
            "4",
            "--cutoff-ts",
            cutoff,
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--gcs-out",
            "gs://cli-bucket/cli-prefix",
            "--gcs-endpoint",
            &mock_gcs.endpoint(),
            "--gcs-access-token",
            "tok-cli-1",
            "--report-out",
            rep_file.to_str().unwrap(),
        ])
        .output()
        .expect("run trajectdb bulk-convert");

    assert!(
        output.status.success(),
        "trajectdb bulk-convert failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let rep = json::parse(stdout_str.trim()).expect("stdout must be valid JSON summary");
    assert_eq!(rep.get("spans_converted").and_then(|v| v.as_u64()), Some(32));
    assert_eq!(
        rep.get("spans_dropped_after_cutoff").and_then(|v| v.as_u64()),
        Some(8)
    );
    assert_eq!(
        rep.get("cutoff_ts").and_then(|v| v.as_str()),
        Some(cutoff)
    );
    assert!(out_dir.join("cutoff_manifest.json").exists());
    assert!(rep_file.exists());

    // Confirm mock GCS received the published cutoff manifest + shard CAS manifests!
    let objs = mock_gcs.state.objects.lock().unwrap();
    assert!(objs.contains_key(&(
        "cli-bucket".to_string(),
        "cli-prefix/cutoff_manifest.json".to_string()
    )));
    assert!(
        objs.keys()
            .any(|(b, k)| b == "cli-bucket" && k.starts_with("cli-prefix/shard_") && k.contains("/manifests/v")),
        "expected shard CAS manifest objects in mock GCS"
    );

    let _ = fs::remove_dir_all(&root);
}

// ── Test 4: Resumable Chunk Transient Retry (HTTP 503 + Range Probe) & `--publish-only` ──────────

#[test]
fn test_gcs_resumable_transient_retry_and_publish_only_cli() {
    // 1. Resumable upload recovers cleanly from transient HTTP 503 on chunk #2!
    let mock = MockGcsServer::start(&["tok-retry-1"]);
    mock.state.fail_resumable_put_once_at.store(2, Ordering::SeqCst);

    let store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("retry-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::BearerToken("tok-retry-1".into()))
            .with_resumable_threshold(4096)
            .with_resumable_chunk_size(4096),
    )
    .unwrap();

    let payload: Vec<u8> = (0..18_000u32)
        .map(|i| (i.wrapping_mul(29) & 0xFF) as u8)
        .collect();
    store
        .put("shard_0/merkle/packs/pack_000001.tpak", &payload)
        .expect("resumable upload must retry transient 503 chunk and succeed");
    assert_eq!(
        store.get("shard_0/merkle/packs/pack_000001.tpak").unwrap(),
        payload
    );
    // 5 chunks + 1 failed attempt on chunk #2 = 6 chunk PUTs
    assert_eq!(mock.state.resumable_chunk_puts.load(Ordering::SeqCst), 6);

    // 2. Local-only convert -> `--publish-only` uploads all 4 shards + cutoff_manifest.json cleanly!
    let root = temp_test_dir("publish_only");
    let in_dir = root.join("in");
    let out_dir = root.join("out");
    fs::create_dir_all(&in_dir).unwrap();
    let mut lines = Vec::new();
    for i in 0..24u32 {
        let tid = format!("33333333-0000-4000-8000-{i:012x}");
        let sid = format!("{:016x}", i + 1);
        lines.push(format!(
            "{{\"trace_id\":\"{tid}\",\"span_id\":\"{sid}\",\"project_id\":\"proj_pub\",\"name\":\"span_{i}\",\"kind\":\"LLM\",\"model\":\"synth\",\"start_ns\":1764590000000000000,\"end_ns\":1764590001000000000,\"output_text\":\"hello_{i}\",\"attributes\":{{\"project_id\":\"proj_pub\"}}}}"
        ));
    }
    write_zst_jsonl(&in_dir.join("spans.jsonl.zst"), &lines);

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let conv_out = Command::new(bin)
        .args([
            "bulk-convert",
            "--input-dir",
            in_dir.to_str().unwrap(),
            "--shards",
            "4",
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("local bulk-convert");
    assert!(conv_out.status.success());

    let pub_out = Command::new(bin)
        .args([
            "bulk-convert",
            "--publish-only",
            "--shards",
            "4",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--gcs-out",
            "gs://retry-bucket/published-only",
            "--gcs-endpoint",
            &mock.endpoint(),
            "--gcs-access-token",
            "tok-retry-1",
        ])
        .output()
        .expect("publish-only bulk-convert");
    assert!(
        pub_out.status.success(),
        "publish-only failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&pub_out.stdout),
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let rep = json::parse(String::from_utf8_lossy(&pub_out.stdout).trim()).unwrap();
    assert_eq!(rep.get("mode").and_then(|v| v.as_str()), Some("publish_only"));
    assert!(
        rep.get("total_objects_uploaded")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 8
    );

    let objs = mock.state.objects.lock().unwrap();
    assert!(objs.contains_key(&(
        "retry-bucket".to_string(),
        "published-only/cutoff_manifest.json".to_string()
    )));
    for sid in 0..4 {
        let pfx = format!("published-only/shard_{sid}/manifests/");
        assert!(
            objs.keys().any(|(b, k)| b == "retry-bucket" && k.starts_with(&pfx)),
            "missing CAS manifest for shard_{sid} in GCS"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

// ── Cross-Bucket & Fault-Recovery Bulk-Publish Watermark Reset Tests ─────────────────────────────

struct FaultingInMemoryObjectStore {
    inner: trajectdb::storage::object_store::InMemoryObjectStore,
    /// Remaining initial `list()` calls to fail per `.../merkle/packs/` prefix.
    fail_merkle_list_remaining: Mutex<HashMap<String, usize>>,
    fail_all_merkle_lists: AtomicBool,
    failed_merkle_lists: AtomicUsize,
    fail_tidx_put_and_exists: AtomicBool,
}

impl FaultingInMemoryObjectStore {
    fn new() -> Self {
        Self {
            inner: trajectdb::storage::object_store::InMemoryObjectStore::new(),
            fail_merkle_list_remaining: Mutex::new(HashMap::new()),
            fail_all_merkle_lists: AtomicBool::new(false),
            failed_merkle_lists: AtomicUsize::new(0),
            fail_tidx_put_and_exists: AtomicBool::new(false),
        }
    }

    fn fail_first_merkle_list_per_shard(&self, base_prefix: &str, num_shards: usize) {
        let mut map = self.fail_merkle_list_remaining.lock().unwrap();
        for sid in 0..num_shards {
            map.insert(format!("{base_prefix}/shard_{sid}/merkle/packs/"), 1);
        }
    }

    fn is_merkle_tidx_key(key: &str) -> bool {
        key.contains("/merkle/packs/") && key.ends_with(".tidx")
    }
}

impl ObjectStore for FaultingInMemoryObjectStore {
    fn uri_root(&self) -> trajectdb::error::Result<Option<String>> {
        self.inner.uri_root()
    }

    fn put(&self, key: &str, data: &[u8]) -> trajectdb::error::Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::error::Result<bool> {
        if self.fail_tidx_put_and_exists.load(Ordering::Acquire) && Self::is_merkle_tidx_key(key) {
            return Err(trajectdb::error::DbError::Io(std::io::Error::other(format!(
                "injected tidx put_if_none_match failure for {key}"
            ))));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> trajectdb::error::Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> trajectdb::error::Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> trajectdb::error::Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::error::Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> trajectdb::error::Result<bool> {
        if self.fail_tidx_put_and_exists.load(Ordering::Acquire) && Self::is_merkle_tidx_key(key) {
            return Err(trajectdb::error::DbError::Io(std::io::Error::other(format!(
                "injected tidx exists failure for {key}"
            ))));
        }
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> trajectdb::error::Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> trajectdb::error::Result<Vec<String>> {
        if prefix.ends_with("/merkle/packs/") {
            if self.fail_all_merkle_lists.load(Ordering::Acquire) {
                self.failed_merkle_lists.fetch_add(1, Ordering::Relaxed);
                return Err(trajectdb::error::DbError::Io(std::io::Error::other(format!(
                    "injected persistent merkle packs list failure for {prefix}"
                ))));
            }
            let mut map = self.fail_merkle_list_remaining.lock().unwrap();
            if let Some(rem) = map.get_mut(prefix)
                && *rem > 0
            {
                *rem -= 1;
                drop(map);
                self.failed_merkle_lists.fetch_add(1, Ordering::Relaxed);
                return Err(trajectdb::error::DbError::Io(std::io::Error::other(format!(
                    "injected transient merkle packs list failure for {prefix}"
                ))));
            }
        }
        self.inner.list(prefix)
    }
}

struct ConvertedFourShardFixture {
    root: PathBuf,
    out_dir: PathBuf,
    prefix: String,
    shards_with_spans: Vec<usize>,
    /// `(shard_id, trace_id, expected_output_text)` for all 24 spans.
    spans_by_shard: Vec<(usize, TraceId, String)>,
}

fn prepare_converted_24_span_fixture_published_to_a(tag: &str) -> ConvertedFourShardFixture {
    let root = temp_test_dir(tag);
    let in_dir = root.join("in");
    let out_dir = root.join("out");
    fs::create_dir_all(&in_dir).unwrap();

    let ring = ConsistentHashRing::for_shard_count(4);
    let mut spans_by_shard: Vec<(usize, TraceId, String)> = Vec::with_capacity(24);
    let mut lines: Vec<String> = Vec::with_capacity(24);
    for i in 0..24usize {
        let tid_hex = format!("44444444000040008000{:012x}", i + 1);
        let sid_hex = format!("{:016x}", i + 101);
        let tid = TraceId::parse_flexible(&tid_hex).unwrap();
        let shard_id = ring
            .route_span(Some(&tid_hex), Some("proj_bulk_republish"))
            .unwrap()
            .shard_id as usize;
        // Distinct ~2 KB output text per span so every span is stored in Merkle packs.
        let filler = format!("segment_{i:02}_data_0123456789abcdef_");
        let mut output_text = String::with_capacity(2100);
        output_text.push_str(&format!("UNIQUE_OUTPUT_HEADER_{i:02}:"));
        while output_text.len() < 2048 {
            output_text.push_str(&filler);
        }
        output_text.push_str(&format!(":TAIL_{i:02}"));

        let ts: u64 = 1_700_000_000_000_000_000 + (i as u64) * 10_000_000;
        let line = format!(
            "{{\"trace_id\":\"{tid_hex}\",\"span_id\":\"{sid_hex}\",\"project_id\":\"proj_bulk_republish\",\"name\":\"repub_span_{i:02}\",\"kind\":\"LLM\",\"model\":\"synth-2k\",\"start_ns\":{ts},\"end_ns\":{},\"input_tokens\":64,\"output_tokens\":512,\"output_text\":{},\"attributes\":{{\"project_id\":\"proj_bulk_republish\"}}}}",
            ts + 1_000_000,
            JsonValue::String(output_text.clone()).to_canonical_string()
        );
        lines.push(line);
        spans_by_shard.push((shard_id, tid, output_text));
    }
    write_zst_jsonl(&in_dir.join("spans.jsonl.zst"), &lines);

    let report = bulk_convert(&BulkConvertConfig {
        span_files: vec![in_dir.join("spans.jsonl.zst")],
        companion_files: Vec::new(),
        num_shards: 4,
        out_dir: Some(out_dir.clone()),
        object_store: None,
        scratch_dir: None,
        cutoff_ts: None,
        workers: 2,
        ..BulkConvertConfig::default()
    })
    .expect("bulk_convert 24 spans across 4 shards");
    assert_eq!(report.spans_converted, 24);

    let shards_with_spans: Vec<usize> = report
        .per_shard_counts
        .iter()
        .enumerate()
        .filter_map(|(sid, &cnt)| (cnt > 0).then_some(sid))
        .collect();
    assert!(
        !shards_with_spans.is_empty(),
        "expected at least one shard with spans"
    );

    // Publish converted folder to bucket A first, leaving persisted remote watermarks in shard dirs.
    let prefix = "trajectdb".to_string();
    let store_a: Arc<dyn ObjectStore> =
        Arc::new(trajectdb::storage::object_store::InMemoryObjectStore::new());
    trajectdb::storage::bulk_convert::publish_existing_shards(
        &out_dir,
        4,
        Arc::clone(&store_a),
        &prefix,
        None,
    )
    .expect("initial publish to bucket A");

    for &sid in &shards_with_spans {
        let wm_file = out_dir
            .join(format!("shard_{sid}"))
            .join("remote_published_watermark.meta");
        assert!(
            wm_file.exists(),
            "publish to bucket A should persist remote watermark in shard_{sid}"
        );
    }

    ConvertedFourShardFixture {
        root,
        out_dir,
        prefix,
        shards_with_spans,
        spans_by_shard,
    }
}

fn assert_bucket_b_publish_complete(
    fixture: &ConvertedFourShardFixture,
    store_b: &Arc<dyn ObjectStore>,
    prior_tidx_by_shard: &HashMap<usize, HashSet<String>>,
    verify_tag: &str,
) {
    // 1. Each shard with spans must have a new `.tidx` in B.
    for &sid in &fixture.shards_with_spans {
        let packs_prefix = format!("{}/shard_{sid}/merkle/packs/", fixture.prefix);
        let keys = store_b.list(&packs_prefix).expect("list B merkle packs");
        let prior = prior_tidx_by_shard.get(&sid);
        let new_tidx: Vec<&String> = keys
            .iter()
            .filter(|k| k.ends_with(".tidx") && !prior.is_some_and(|p| p.contains(*k)))
            .collect();
        assert!(
            !new_tidx.is_empty(),
            "[{verify_tag}] shard_{sid} must have a new .tidx in bucket B; listed keys={keys:?}"
        );
    }

    // 2. Fresh stateless databases opened on bucket B must hydrate all 24 distinct ~2 KB outputs.
    let mut opened_dbs: HashMap<usize, TrajectDb> = HashMap::new();
    for &sid in &fixture.shards_with_spans {
        let fresh_dir = fixture
            .root
            .join(format!("fresh_b_{verify_tag}_shard_{sid}"));
        let mut cfg = DbConfig::new(&fresh_dir);
        cfg.cold_store = Some(Arc::clone(store_b));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = format!("{}/shard_{sid}", fixture.prefix);
        let db = TrajectDb::open(cfg).expect("open fresh db on bucket B");
        opened_dbs.insert(sid, db);
    }

    let mut hydrated_count = 0usize;
    for (sid, tid, expected_output) in &fixture.spans_by_shard {
        let db = opened_dbs
            .get(sid)
            .unwrap_or_else(|| panic!("missing fresh db for shard_{sid}"));
        let spans = db
            .get_trace_spans_hydrated(tid)
            .unwrap_or_else(|e| panic!("[{verify_tag}] hydrate {tid} on shard_{sid} failed: {e}"));
        assert_eq!(
            spans.len(),
            1,
            "[{verify_tag}] expected 1 span for trace {tid} on shard_{sid}"
        );
        assert_eq!(
            &spans[0].output_text, expected_output,
            "[{verify_tag}] hydrated output_text mismatch for trace {tid} on shard_{sid}"
        );
        hydrated_count += 1;
    }
    assert_eq!(hydrated_count, 24);
}

#[test]
fn e2e_bulk_publish_to_second_bucket_with_existing_tpak_uploads_all_payloads() {
    let fixture = prepare_converted_24_span_fixture_published_to_a("bulk_repub_existing_tpak");

    // Bucket B already holds an empty `pack_00000001.tpak` in every shard under the same prefix.
    let raw_b = Arc::new(FaultingInMemoryObjectStore::new());
    for sid in 0..4usize {
        let key = format!("{}/shard_{sid}/merkle/packs/pack_00000001.tpak", fixture.prefix);
        raw_b.put(&key, &[]).expect("seed empty pack_00000001.tpak");
    }
    let store_b: Arc<dyn ObjectStore> = raw_b.clone();

    trajectdb::storage::bulk_convert::publish_existing_shards(
        &fixture.out_dir,
        4,
        Arc::clone(&store_b),
        &fixture.prefix,
        None,
    )
    .expect("publish to bucket B with pre-existing pack_00000001.tpak");

    assert_bucket_b_publish_complete(&fixture, &store_b, &HashMap::new(), "existing_tpak");
    let _ = fs::remove_dir_all(&fixture.root);
}

#[test]
fn e2e_bulk_publish_to_second_bucket_handles_transient_and_persistent_merkle_list_failures() {
    let fixture = prepare_converted_24_span_fixture_published_to_a("bulk_repub_list_faults");

    // Case 1: B is empty and the first LIST of `merkle/packs/` fails in each shard -> succeeds completely.
    let raw_b = Arc::new(FaultingInMemoryObjectStore::new());
    raw_b.fail_first_merkle_list_per_shard(&fixture.prefix, 4);
    let store_b: Arc<dyn ObjectStore> = raw_b.clone();

    trajectdb::storage::bulk_convert::publish_existing_shards(
        &fixture.out_dir,
        4,
        Arc::clone(&store_b),
        &fixture.prefix,
        None,
    )
    .expect("publish to bucket B should recover after first merkle/packs LIST fails");
    assert!(
        raw_b.failed_merkle_lists.load(Ordering::Relaxed) >= fixture.shards_with_spans.len(),
        "expected injected first LIST failure per populated shard"
    );
    assert_bucket_b_publish_complete(&fixture, &store_b, &HashMap::new(), "transient_list_fail");

    // Case 2: Every LIST of `merkle/packs/` fails -> publish returns an error and B has no manifest.
    let raw_b_fail = Arc::new(FaultingInMemoryObjectStore::new());
    raw_b_fail
        .fail_all_merkle_lists
        .store(true, Ordering::Release);
    let store_b_fail: Arc<dyn ObjectStore> = raw_b_fail.clone();

    let err = trajectdb::storage::bulk_convert::publish_existing_shards(
        &fixture.out_dir,
        4,
        Arc::clone(&store_b_fail),
        &fixture.prefix,
        None,
    )
    .expect_err("persistent merkle/packs LIST failures must fail publish_existing_shards");
    assert!(
        !err.to_string().is_empty(),
        "expected descriptive error on persistent LIST failure"
    );

    raw_b_fail
        .fail_all_merkle_lists
        .store(false, Ordering::Release);
    let all_keys = store_b_fail
        .list(&fixture.prefix)
        .expect("list B after persistent LIST failure");
    assert!(
        !all_keys
            .iter()
            .any(|k| k.contains("/manifests/") || k.ends_with("cutoff_manifest.json")),
        "failed publish must leave no manifest in B, found: {all_keys:?}"
    );

    let _ = fs::remove_dir_all(&fixture.root);
}

#[test]
fn e2e_bulk_publish_to_second_bucket_recovers_after_aborted_tidx_put_and_exists_fault() {
    let fixture = prepare_converted_24_span_fixture_published_to_a("bulk_repub_tidx_fault");

    let raw_b = Arc::new(FaultingInMemoryObjectStore::new());
    raw_b
        .fail_tidx_put_and_exists
        .store(true, Ordering::Release);
    let store_b: Arc<dyn ObjectStore> = raw_b.clone();

    // First run to B: every `put_if_none_match` and `exists` on `merkle/packs/*.tidx` fails.
    let err = trajectdb::storage::bulk_convert::publish_existing_shards(
        &fixture.out_dir,
        4,
        Arc::clone(&store_b),
        &fixture.prefix,
        None,
    )
    .expect_err("first run with tidx put+exists faults must return an error");
    assert!(!err.to_string().is_empty());

    // Confirm B lists `pack_00000001.tpak` and NO `.tidx` in every shard with spans.
    for &sid in &fixture.shards_with_spans {
        let packs_prefix = format!("{}/shard_{sid}/merkle/packs/", fixture.prefix);
        let keys = store_b
            .list(&packs_prefix)
            .expect("list B packs after aborted run");
        assert!(
            keys.iter().any(|k| k.ends_with("/pack_00000001.tpak")),
            "shard_{sid} must retain uncommitted pack_00000001.tpak when tidx exists also failed: {keys:?}"
        );
        assert!(
            !keys.iter().any(|k| k.ends_with(".tidx")),
            "shard_{sid} must have no .tidx after tidx put failures: {keys:?}"
        );
    }

    // Second run to B without faults: must publish all payloads cleanly and hydrate all 24 texts.
    raw_b
        .fail_tidx_put_and_exists
        .store(false, Ordering::Release);
    trajectdb::storage::bulk_convert::publish_existing_shards(
        &fixture.out_dir,
        4,
        Arc::clone(&store_b),
        &fixture.prefix,
        None,
    )
    .expect("retry publish to B without faults");

    assert_bucket_b_publish_complete(&fixture, &store_b, &HashMap::new(), "after_tidx_retry");
    let _ = fs::remove_dir_all(&fixture.root);
}
