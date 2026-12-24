//! Regression tests for GCS conditional create (`ifGenerationMatch=0`) keep-alive safety:
//! 1. When a pooled keep-alive socket closes without response bytes AFTER the conditional
//!    POST request has been written and applied by GCS, `GcsHttpObjectStore::put_if_none_match`
//!    must NOT silently resend the POST on a fresh connection (which would turn a lost 200
//!    into a false HTTP 412 / `Ok(false)`). It must return an ambiguous `Err`.
//! 2. An incremental `IcebergRefreshSchedule` targeting that GCS object store must recover
//!    cleanly via exact byte readback instead of reporting a conflict and duplicating rows on
//!    the next tick.
//! 3. Positive control: a genuine conflict where different bytes already exist at the key still
//!    returns `Ok(false)` / conflict.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use trajectdb::codec::json;
use trajectdb::model::span::Span;
use trajectdb::storage::gcs_store::{GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore};
use trajectdb::storage::iceberg::IcebergRefreshSchedule;
use trajectdb::storage::object_store::ObjectStore;
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_gcs_cond_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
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
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

struct FakeGcsState {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    drop_after_apply_substr: Mutex<Option<String>>,
    dropped_once: AtomicBool,
    conditional_posts_matching: AtomicUsize,
    stop: AtomicBool,
}

struct FakeGcsServer {
    endpoint: String,
    state: Arc<FakeGcsState>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FakeGcsServer {
    fn start(drop_after_apply_substr: Option<&str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(FakeGcsState {
            objects: Mutex::new(HashMap::new()),
            drop_after_apply_substr: Mutex::new(drop_after_apply_substr.map(str::to_string)),
            dropped_once: AtomicBool::new(false),
            conditional_posts_matching: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        });
        let st = Arc::clone(&state);
        let handle = thread::spawn(move || {
            while !st.stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st2 = Arc::clone(&st);
                        thread::spawn(move || handle_conn(stream, st2));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            endpoint: format!("http://{addr}"),
            state,
            handle: Some(handle),
        }
    }
}

impl Drop for FakeGcsServer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) -> bool {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).is_ok()
        && stream.write_all(body).is_ok()
        && stream.flush().is_ok()
}

fn handle_conn(stream: TcpStream, state: Arc<FakeGcsState>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;

    loop {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            break;
        }
        let method = parts[0].to_string();
        let target = parts[1].to_string();
        let mut content_len = 0usize;
        let mut range_hdr: Option<String> = None;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("range") {
                    range_hdr = Some(v.trim().to_string());
                }
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            break;
        }

        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        if method == "POST" && path.starts_with("/upload/storage/v1/b/") {
            let name = parse_query_param(query, "name").unwrap_or_default();
            let if_gen_zero = parse_query_param(query, "ifGenerationMatch").as_deref() == Some("0");
            let match_drop = state
                .drop_after_apply_substr
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|sub| name.contains(sub));
            if if_gen_zero && match_drop {
                state.conditional_posts_matching.fetch_add(1, Ordering::AcqRel);
            }
            let mut objs = state.objects.lock().unwrap();
            if if_gen_zero && objs.contains_key(&name) {
                drop(objs);
                if !write_response(&mut writer, "412 Precondition Failed", "text/plain", b"exists") {
                    break;
                }
                continue;
            }
            objs.insert(name.clone(), body);
            drop(objs);

            if if_gen_zero
                && match_drop
                && !state.dropped_once.swap(true, Ordering::AcqRel)
            {
                // GCS applied the conditional create, then the pooled TCP socket died
                // before any HTTP response bytes reached the client!
                let _ = writer.shutdown(std::net::Shutdown::Both);
                break;
            }
            let ok_body = format!(r#"{{"name":"{name}"}}"#);
            if !write_response(&mut writer, "200 OK", "application/json", ok_body.as_bytes()) {
                break;
            }
        } else if method == "GET" && path.contains("/o/") {
            let enc_key = path.split("/o/").nth(1).unwrap_or("");
            let key = percent_decode(enc_key);
            let objs = state.objects.lock().unwrap();
            let Some(data) = objs.get(&key).cloned() else {
                drop(objs);
                if !write_response(&mut writer, "404 Not Found", "text/plain", b"not found") {
                    break;
                }
                continue;
            };
            drop(objs);
            if parse_query_param(query, "alt").as_deref() == Some("media") {
                if let Some(rh) = range_hdr
                    && let Some(spec) = rh.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                {
                    let start: usize = s.parse().unwrap_or(0);
                    let end: usize = e.parse().unwrap_or(data.len().saturating_sub(1)).min(data.len().saturating_sub(1));
                    let slice = if start <= end && start < data.len() {
                        &data[start..=end]
                    } else {
                        &[]
                    };
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        data.len(),
                        slice.len()
                    );
                    if writer.write_all(head.as_bytes()).is_err()
                        || writer.write_all(slice).is_err()
                        || writer.flush().is_err()
                    {
                        break;
                    }
                    continue;
                }
                if !write_response(&mut writer, "200 OK", "application/octet-stream", &data) {
                    break;
                }
            } else {
                let meta = format!(r#"{{"name":"{key}","size":"{}"}}"#, data.len());
                if !write_response(&mut writer, "200 OK", "application/json", meta.as_bytes()) {
                    break;
                }
            }
        } else if method == "GET" && path.ends_with("/o") {
            let prefix = parse_query_param(query, "prefix").unwrap_or_default();
            let objs = state.objects.lock().unwrap();
            let mut items: Vec<String> = objs
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .map(|k| format!(r#"{{"name":"{k}"}}"#))
                .collect();
            items.sort();
            drop(objs);
            let resp = format!(r#"{{"items":[{}]}}"#, items.join(","));
            if !write_response(&mut writer, "200 OK", "application/json", resp.as_bytes()) {
                break;
            }
        } else if method == "DELETE" && path.contains("/o/") {
            let enc_key = path.split("/o/").nth(1).unwrap_or("");
            let key = percent_decode(enc_key);
            state.objects.lock().unwrap().remove(&key);
            if !write_response(&mut writer, "204 No Content", "text/plain", b"") {
                break;
            }
        } else {
            if !write_response(&mut writer, "404 Not Found", "text/plain", b"unknown") {
                break;
            }
        }
    }
}

fn make_span(i: u64) -> Span {
    let start_ns = 1_765_700_000_000_000_000u64 + i * 1_000;
    let end_ns = start_ns + 500;
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"iceberg_sp_{i}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{end_ns}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    Span::from_json(&json::parse(&raw).unwrap()).unwrap()
}

#[test]
fn gcs_conditional_create_does_not_double_send_on_pooled_eof_and_iceberg_does_not_duplicate() {
    // 1. Direct GcsHttpObjectStore::put_if_none_match test on warm pooled connection.
    {
        let srv = FakeGcsServer::start(Some("cond/target.bin"));
        let cfg = GcsHttpConfig::new("test-bucket")
            .with_endpoint(&srv.endpoint)
            .with_auth(GcsAuthSource::BearerToken("test-token".into()));
        let store = GcsHttpObjectStore::new(cfg).expect("create gcs store");

        // Warm the keep-alive connection pool with a prior unconditional PUT.
        store.put("warm/keepalive.bin", b"warm").expect("warm put");
        assert!(store.exists("warm/keepalive.bin").unwrap());

        // Conditional create on the warm pooled socket: server applies it and drops the socket
        // without response bytes. Must NOT silently resend (which would get 412 -> Ok(false)).
        let res = store.put_if_none_match("cond/target.bin", b"payload-v1");
        assert_eq!(
            srv.state.conditional_posts_matching.load(Ordering::Acquire),
            1,
            "conditional POST must be sent exactly once, never silently resent on pooled EOF"
        );
        assert!(
            res.is_err(),
            "lost response on single-shot conditional create must return Err (ambiguous), not {:?}",
            res
        );

        // Positive control: a second conditional create with DIFFERENT bytes genuinely conflicts -> Ok(false).
        let conflict = store
            .put_if_none_match("cond/target.bin", b"different-writer-bytes")
            .expect("conflict must return Ok(false)");
        assert!(!conflict, "genuine conflict must return Ok(false)");
    }

    // 2. End-to-end incremental IcebergRefreshSchedule over the fake keep-alive GCS store.
    {
        let tmp = TempDir::new("iceberg_sched");
        let srv = FakeGcsServer::start(Some("metadata/v1.metadata.json"));
        let gcs_cfg = GcsHttpConfig::new("test-bucket")
            .with_endpoint(&srv.endpoint)
            .with_auth(GcsAuthSource::BearerToken("test-token".into()));
        let store = Arc::new(GcsHttpObjectStore::new(gcs_cfg).expect("create gcs store"));

        let mut db_cfg = DbConfig::new(tmp.0.join("db"));
        db_cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        let db = TrajectDb::open(db_cfg).expect("open db with GCS cold store");

        for i in 1..=3u64 {
            db.ingest_span(make_span(i)).unwrap();
        }
        db.flush().unwrap();

        let mut sched = IcebergRefreshSchedule::new(
            "sched-gcs-cond",
            "spans_lake",
            "lake/spans_tbl",
            true,
            "SELECT trace_id, span_id, name FROM spans",
            60,
        )
        .expect("build schedule");
        sched.incremental = true;
        db.add_iceberg_refresh_schedule(sched)
            .expect("register schedule");

        // Tick 1: metadata/v1.metadata.json POST goes on a warm pooled connection (warmed by
        // the 3 preceding artifact PUTs), GCS stores it and drops the socket before replying.
        // Tick 1 MUST succeed (not return conflict) and record watermark/fingerprints!
        let st1 = db
            .run_iceberg_refresh_schedule_now("sched-gcs-cond")
            .expect("tick 1 must recover from lost metadata PUT response instead of failing with conflict");
        assert_eq!(st1.last_error, None);
        assert_eq!(st1.total_rows_exported, 3);
        assert_eq!(
            srv.state.conditional_posts_matching.load(Ordering::Acquire),
            1,
            "metadata conditional POST must not be resent on pooled EOF"
        );

        // Tick 2 with 1 new span: must export ONLY the 1 new span (total 4, ZERO duplicates!).
        db.ingest_span(make_span(4)).unwrap();
        db.flush().unwrap();
        let st2 = db
            .run_iceberg_refresh_schedule_now("sched-gcs-cond")
            .expect("tick 2 must succeed");
        assert_eq!(st2.last_error, None);
        assert_eq!(
            st2.last_rows_exported, 1,
            "tick 2 must export only the 1 new span, not duplicate tick 1's 3 rows"
        );
        assert_eq!(st2.total_rows_exported, 4);
    }
}
