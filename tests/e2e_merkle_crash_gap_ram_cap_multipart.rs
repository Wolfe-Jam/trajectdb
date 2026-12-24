//! End-to-end storage tests for remote Merkle durability and upload resilience:
//! 1. An accepted blob written before crash/reopen is NOT skipped when new text arrives before
//!    the first flush.
//! 2. Pending remote upload buffers stay bounded in RAM when S3 PUTs fail or are slow, yet all
//!    blobs still reach the bucket once S3 recovers.
//! 3. Conditional `S3HttpObjectStore::put_if_none_match` uses S3 multipart upload above 5 MiB
//!    with `If-None-Match: *` on `CompleteMultipartUpload` (including 412 conflict refusal).
//! 4. Failed `.tidx` uploads clean up uncommitted `.tpak` objects (and lost-reply readback
//!    errors do not falsely skip or orphan packs).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{
    InMemoryObjectStore, ObjectStore, S3HttpConfig, S3HttpObjectStore,
};
use trajectdb::storage::wal::SyncMode;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_merkle_resilience_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct FaultableRemoteStore {
    inner: InMemoryObjectStore,
    fail_all_puts: AtomicBool,
    fail_tidx_puts: AtomicBool,
}

impl FaultableRemoteStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            fail_all_puts: AtomicBool::new(false),
            fail_tidx_puts: AtomicBool::new(false),
        }
    }
}

impl ObjectStore for FaultableRemoteStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.fail_all_puts.load(Ordering::Acquire) {
            return Err(DbError::Storage("injected S3 outage".into()));
        }
        if self.fail_tidx_puts.load(Ordering::Acquire) && key.ends_with(".tidx") {
            return Err(DbError::Storage("injected tidx PUT failure".into()));
        }
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.fail_all_puts.load(Ordering::Acquire) {
            return Err(DbError::Storage("injected S3 outage".into()));
        }
        if self.fail_tidx_puts.load(Ordering::Acquire) && key.ends_with(".tidx") {
            return Err(DbError::Storage("injected tidx conditional PUT failure".into()));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn e2e_accepted_blob_before_crash_is_published_even_when_new_span_arrives_first() {
    let dir = make_temp_dir("crash_gap");
    let reader_dir = make_temp_dir("crash_gap_reader");
    let remote = Arc::new(FaultableRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();

    let open_db = |p: &PathBuf| {
        let mut cfg = DbConfig::new(p);
        cfg.object_store_primary = true;
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.block_cache_bytes = 0;
        let db = TrajectDb::open(cfg).expect("open db");
        db.attach_cold_object_store(Arc::clone(&store))
            .expect("attach remote store");
        db
    };

    // 1. With remote PUTs failing, store blob A (locally fsynced and acknowledged to client),
    //    then simulate a crash/restart before any remote publish succeeds.
    remote.fail_all_puts.store(true, Ordering::Release);
    let blob_a = b"accepted-blob-A-before-crash-must-reach-s3-0123456789".to_vec();
    let hash_a = {
        let db = open_db(&dir);
        let info = db.put_blob_fastcdc(&blob_a).expect("put blob_a locally");
        info.blob_hash
    };

    // 2. Reopen writer, restore S3 PUTs, and ingest a span with NEW text BEFORE the first flush!
    remote.fail_all_puts.store(false, Ordering::Release);
    let blob_b = b"post-restart-new-payload-B-arriving-before-first-flush".to_vec();
    let hash_b = {
        let db = open_db(&dir);
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "post-restart-span".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            output_text: "fresh-output-text-creating-pending-ram-chunk-before-flush".into(),
            ..Default::default()
        };
        db.ingest_span(sp).expect("ingest span");
        let b = db.put_blob_fastcdc(&blob_b).expect("put blob_b").blob_hash;
        db.flush().expect("flush after restart");
        b
    };

    // 3. A cold reader with empty local disk MUST read BOTH blob A (pre-crash) and blob B!
    {
        let reader = open_db(&reader_dir);
        let got_a = reader
            .get_blob_fastcdc(&hash_a, 1024 * 1024)
            .expect("read blob_a from cold reader");
        assert_eq!(
            got_a,
            Some(blob_a),
            "accepted blob A written before restart must reach object store even when new text arrived before first flush"
        );
        let got_b = reader
            .get_blob_fastcdc(&hash_b, 1024 * 1024)
            .expect("read blob_b from cold reader");
        assert_eq!(got_b, Some(blob_b));
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

#[test]
fn e2e_failed_tidx_upload_does_not_leave_orphan_tpak_in_bucket() {
    let dir = make_temp_dir("orphan_tpak");
    let reader_dir = make_temp_dir("orphan_tpak_reader");
    let remote = Arc::new(FaultableRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();
    let prefix = "shard_orphan_test/s0";

    let mut writer = MerkleDagStore::open(&dir).expect("open writer");
    writer.attach_remote_store(Arc::clone(&store), prefix);
    let data = b"orphan-pack-cleanup-payload-data-0123456789".to_vec();
    let hash = writer.intern_blob(&data).expect("intern blob");

    // Inject `.tidx` PUT failure while `.tpak` PUT succeeds.
    remote.fail_tidx_puts.store(true, Ordering::Release);
    assert!(
        writer.publish_remote_packs().is_err(),
        "publish must fail when .tidx upload fails"
    );

    // Recover S3 and publish again.
    remote.fail_tidx_puts.store(false, Ordering::Release);
    assert!(writer.publish_remote_packs().expect("retry publish") >= 1);
    drop(writer);

    // Every `.tpak` in the bucket must have a matching `.tidx` (zero unreferenced half-packs!).
    let keys = store.list(&format!("{prefix}/merkle/packs/")).unwrap();
    let tpaks: Vec<&String> = keys.iter().filter(|k| k.ends_with(".tpak")).collect();
    let tidxs: Vec<&String> = keys.iter().filter(|k| k.ends_with(".tidx")).collect();
    assert!(!tpaks.is_empty());
    assert_eq!(
        tpaks.len(),
        tidxs.len(),
        "must not leave orphan .tpak files without matching .tidx (keys={keys:?})"
    );

    // Positive control: cold reader reads the blob cleanly.
    let mut reader = MerkleDagStore::open(&reader_dir).expect("open reader");
    reader.attach_remote_store(Arc::clone(&store), prefix);
    assert_eq!(reader.read_blob(hash).expect("read blob"), data);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

#[test]
fn e2e_s3_put_if_none_match_uses_conditional_multipart_above_5mib() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock S3");
    let port = listener.local_addr().unwrap().port();

    let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    type MultipartPartsMap = HashMap<String, HashMap<usize, Vec<u8>>>;
    let multipart_parts: Arc<Mutex<MultipartPartsMap>> =
        Arc::new(Mutex::new(HashMap::new()));
    let create_mp_calls = Arc::new(AtomicUsize::new(0));
    let upload_part_calls = Arc::new(AtomicUsize::new(0));
    let complete_if_none_match_calls = Arc::new(AtomicUsize::new(0));
    let abort_mp_calls = Arc::new(AtomicUsize::new(0));
    let shutdown = Arc::new(AtomicBool::new(false));

    let objs_s = Arc::clone(&objects);
    let mp_s = Arc::clone(&multipart_parts);
    let create_s = Arc::clone(&create_mp_calls);
    let part_s = Arc::clone(&upload_part_calls);
    let comp_inm_s = Arc::clone(&complete_if_none_match_calls);
    let abort_s = Arc::clone(&abort_mp_calls);
    let shut_s = Arc::clone(&shutdown);

    let server = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !shut_s.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            let header_end = loop {
                match stream.read(&mut buf) {
                    Ok(0) => break None,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                    Err(_) => break None,
                }
            };
            let Some(hend) = header_end else {
                continue;
            };
            let head_str = String::from_utf8_lossy(&raw[..hend]).to_string();
            let mut lines = head_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut rl_parts = req_line.split_whitespace();
            let method = rl_parts.next().unwrap_or("");
            let target = rl_parts.next().unwrap_or("/");
            let mut content_len = 0usize;
            let mut if_none_match = None::<String>;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "content-length" {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if kl == "if-none-match" {
                        if_none_match = Some(v.trim().to_string());
                    }
                }
            }
            while raw.len() < hend + content_len {
                let Ok(n) = stream.read(&mut buf) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body = raw[hend..hend + content_len].to_vec();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let key = path.trim_start_matches('/').to_string();

            let (status, extra_hdr, resp_body) = if method == "POST" && query.contains("uploads=") {
                create_s.fetch_add(1, Ordering::SeqCst);
                mp_s.lock().unwrap().insert(key.clone(), HashMap::new());
                (
                    "200 OK",
                    String::new(),
                    "<InitiateMultipartUploadResult><UploadId>uid-1</UploadId></InitiateMultipartUploadResult>".to_string(),
                )
            } else if method == "PUT" && query.contains("partNumber=") {
                part_s.fetch_add(1, Ordering::SeqCst);
                let pnum: usize = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("partNumber="))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1);
                mp_s.lock()
                    .unwrap()
                    .entry(key.clone())
                    .or_default()
                    .insert(pnum, body);
                (
                    "200 OK",
                    format!("ETag: \"part-{pnum}\"\r\n"),
                    String::new(),
                )
            } else if method == "POST" && query.contains("uploadId=") {
                if if_none_match.as_deref() == Some("*") {
                    comp_inm_s.fetch_add(1, Ordering::SeqCst);
                }
                let mut objs = objs_s.lock().unwrap();
                if if_none_match.as_deref() == Some("*") && objs.contains_key(&key) {
                    (
                        "412 Precondition Failed",
                        String::new(),
                        "<Error><Code>PreconditionFailed</Code></Error>".to_string(),
                    )
                } else {
                    let parts = mp_s.lock().unwrap().remove(&key).unwrap_or_default();
                    let mut pnums: Vec<usize> = parts.keys().copied().collect();
                    pnums.sort_unstable();
                    let mut assembled = Vec::new();
                    for p in pnums {
                        assembled.extend_from_slice(&parts[&p]);
                    }
                    objs.insert(key, assembled);
                    (
                        "200 OK",
                        String::new(),
                        "<CompleteMultipartUploadResult></CompleteMultipartUploadResult>".to_string(),
                    )
                }
            } else if method == "DELETE" && query.contains("uploadId=") {
                abort_s.fetch_add(1, Ordering::SeqCst);
                mp_s.lock().unwrap().remove(&key);
                ("204 No Content", String::new(), String::new())
            } else if method == "PUT" {
                let mut objs = objs_s.lock().unwrap();
                if if_none_match.as_deref() == Some("*") && objs.contains_key(&key) {
                    ("412 Precondition Failed", String::new(), String::new())
                } else {
                    objs.insert(key, body);
                    ("200 OK", String::new(), String::new())
                }
            } else if method == "GET" {
                let objs = objs_s.lock().unwrap();
                if let Some(data) = objs.get(&key) {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(data);
                    continue;
                } else {
                    ("404 Not Found", String::new(), String::new())
                }
            } else {
                ("404 Not Found", String::new(), String::new())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let cfg = S3HttpConfig {
        bucket: "test-bucket".into(),
        endpoint_host: "127.0.0.1".into(),
        endpoint_port: port,
        region: "us-east-1".into(),
        use_tls: false,
        access_key: "test".into(),
        secret_key: "test".into(),
        session_token: None,
        timeout_secs: 10,
        tls_config: None,
    };
    let s3 = S3HttpObjectStore::new(cfg);

    // Payload > 5 MiB (6 MiB) must use multipart upload (2 parts) with If-None-Match: * on complete.
    let big_payload: Vec<u8> = (0..(6 * 1024 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let created = s3
        .put_if_none_match("merkle/packs/pack_00000001.tpak", &big_payload)
        .expect("conditional multipart PUT > 5 MiB must succeed");
    assert!(created, "first conditional multipart upload must return Ok(true)");
    assert_eq!(
        create_mp_calls.load(Ordering::SeqCst),
        1,
        "put_if_none_match > 5 MiB must initiate S3 multipart upload"
    );
    assert_eq!(
        upload_part_calls.load(Ordering::SeqCst),
        2,
        "6 MiB payload must upload as two 5 MiB / 1 MiB parts"
    );
    assert_eq!(
        complete_if_none_match_calls.load(Ordering::SeqCst),
        1,
        "CompleteMultipartUpload must carry If-None-Match: *"
    );
    assert_eq!(
        s3.get("merkle/packs/pack_00000001.tpak").unwrap(),
        big_payload
    );

    // Second conditional multipart upload to the SAME key must receive 412, abort the upload,
    // return Ok(false), and preserve the original bytes.
    let alt_payload = vec![0xAAu8; 6 * 1024 * 1024];
    let second = s3
        .put_if_none_match("merkle/packs/pack_00000001.tpak", &alt_payload)
        .expect("conflicting conditional multipart PUT must return Ok(false)");
    assert!(!second, "existing key must return Ok(false)");
    assert_eq!(
        abort_mp_calls.load(Ordering::SeqCst),
        1,
        "412 on CompleteMultipartUpload must abort the incomplete multipart upload"
    );
    assert_eq!(
        s3.get("merkle/packs/pack_00000001.tpak").unwrap(),
        big_payload,
        "original sealed pack bytes must remain unchanged after 412 conflict"
    );

    shutdown.store(true, Ordering::Release);
    let _ = server.join();
}

#[test]
fn e2e_pending_blob_survives_restore_from_tape_when_new_span_arrives_first() {
    let writer_dir = make_temp_dir("tape_writer");
    let clone_dir = make_temp_dir("tape_clone");
    let reader_dir = make_temp_dir("tape_reader");
    let clone_tape = clone_dir.join("backups").join("seed.ttape");
    let writer_tape = writer_dir.join("backups").join("seed.ttape");
    fs::create_dir_all(clone_tape.parent().unwrap()).expect("create clone backups dir");
    fs::create_dir_all(writer_tape.parent().unwrap()).expect("create writer backups dir");

    let remote = Arc::new(FaultableRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();
    let open_db = |p: &PathBuf| {
        let mut cfg = DbConfig::new(p);
        cfg.object_store_primary = true;
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.block_cache_bytes = 0;
        let db = TrajectDb::open(cfg).expect("open db");
        db.attach_cold_object_store(Arc::clone(&store))
            .expect("attach remote store");
        db
    };

    // Helper: recursively copy directory contents so `clone_dir` shares the exact same pack
    // prefix as `writer_dir` and can archive an extended pack that RESTORE FROM TAPE writes.
    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
        fs::create_dir_all(dst).expect("mkdir dst");
        for entry in fs::read_dir(src).expect("read_dir src") {
            let entry = entry.expect("dir entry");
            let ty = entry.file_type().expect("file_type");
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path);
            } else if ty.is_file() {
                fs::copy(entry.path(), dst_path).expect("copy file");
            }
        }
    }

    // 1. Store blob A on the object-store-primary writer (locally durable, NOT yet published to S3).
    let blob_a = b"pending-blob-A-before-restore-from-tape-must-reach-s3-0123456789".to_vec();
    let db = open_db(&writer_dir);
    let hash_a = db.put_blob_fastcdc(&blob_a).expect("put blob_a").blob_hash;

    // 2. Build a valid tape archive from a snapshot of `writer_dir` plus an extra archived span
    //    so `chunks/pack_000001.pak` in the tape strictly extends `writer_dir`'s live pack
    //    (causing `RESTORE FROM TAPE` to write chunk files and reopen `db.merkle`).
    copy_dir_recursive(&writer_dir, &clone_dir);
    {
        let clone_db = TrajectDb::open(DbConfig::new(&clone_dir)).expect("open clone db");
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "tape-seed-span".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            output_text: "tape-archived-payload-content-extending-pack-000001".into(),
            ..Default::default()
        };
        clone_db.ingest_span(sp).expect("ingest clone span");
        clone_db.flush().expect("flush clone db");
        clone_db
            .query(&format!("ARCHIVE TO TAPE '{}'", clone_tape.display()))
            .expect("archive to tape");
    }
    fs::copy(&clone_tape, &writer_tape).expect("copy tape into writer backups dir");

    // 3. Run RESTORE FROM TAPE on the live writer while blob A is still unpublished in object
    //    storage, then ingest a span with NEW text BEFORE the first flush!
    db.query(&format!("RESTORE FROM TAPE '{}'", writer_tape.display()))
        .expect("restore from tape");
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "post-restore-span".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: 1_700_000_010_000_000_000,
        end_ns: 1_700_000_011_000_000_000,
        output_text: "fresh-post-restore-text-before-first-flush".into(),
        ..Default::default()
    };
    db.ingest_span(sp).expect("ingest post-restore span");
    db.flush().expect("flush after restore");
    drop(db);

    // 4. Cold reader must read blob A from object storage.
    {
        let reader = open_db(&reader_dir);
        let got = reader
            .get_blob_fastcdc(&hash_a, 1024 * 1024)
            .expect("read blob_a from cold reader");
        assert_eq!(
            got,
            Some(blob_a),
            "pending blob written before RESTORE FROM TAPE must reach object store even when new text arrives before first flush"
        );
    }

    let _ = fs::remove_dir_all(&clone_dir);
    let _ = fs::remove_dir_all(&writer_dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

#[cfg(target_os = "linux")]
fn current_rss_bytes() -> Option<usize> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[test]
fn e2e_pending_remote_uploads_stay_bounded_in_ram_during_outage_and_publish_on_recovery() {
    let dir = make_temp_dir("ram_cap");
    let reader_dir = make_temp_dir("ram_cap_reader");
    let remote = Arc::new(FaultableRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();
    let prefix = "shard_ram_cap_test/s0";

    remote.fail_all_puts.store(true, Ordering::Release);
    let mut writer = MerkleDagStore::open(&dir).expect("open writer");
    writer.attach_remote_store(Arc::clone(&store), prefix);

    #[cfg(target_os = "linux")]
    let rss_before = current_rss_bytes().unwrap_or(0);

    // Intern 200 distinct 1 MiB incompressible blobs (~200 MiB > 64 MiB pending RAM cap)
    // while S3 is down. Local disk stores all 200 MiB across rotated 64 MiB packs; RAM upload
    // buffers must spill above 64 MiB instead of growing unboundedly.
    let mut sample_hashes = Vec::new();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for idx in 0..200usize {
        let mut buf = vec![0u8; 1024 * 1024];
        for chunk in buf.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        let h = writer.intern_blob(&buf).expect("intern 1 MiB blob");
        assert!(
            writer.pending_remote_ram_bytes() <= 64 * 1024 * 1024,
            "pending remote RAM buffer exceeded 64 MiB cap at idx={idx}: {} bytes",
            writer.pending_remote_ram_bytes()
        );
        if idx == 0 || idx == 100 || idx == 199 {
            sample_hashes.push((h, buf));
        }
        if idx % 32 == 31 {
            let _ = writer.publish_remote_packs();
        }
    }
    writer.sync_local_only().expect("sync local packs");
    assert_eq!(
        writer.pending_remote_ram_bytes(),
        0,
        "after spilling past 64 MiB, pending remote RAM buffer must drop to 0 bytes"
    );

    #[cfg(target_os = "linux")]
    {
        let rss_after = current_rss_bytes().unwrap_or(0);
        let rss_growth = rss_after.saturating_sub(rss_before);
        assert!(
            rss_growth < 160 * 1024 * 1024,
            "pending remote upload buffers must stay capped in RAM during S3 outage (rss_growth={} MiB for 200 MiB of blobs)",
            rss_growth / (1024 * 1024)
        );
    }

    // Recover S3 and drain all bounded windows; cold reader must recover first, middle, and last blobs.
    remote.fail_all_puts.store(false, Ordering::Release);
    let mut rounds = 0usize;
    while writer.has_pending_remote_writes() && rounds < 32 {
        writer.publish_remote_packs().expect("publish recovered window");
        rounds += 1;
    }
    assert!(
        !writer.has_pending_remote_writes(),
        "all spilled local packs must drain cleanly once S3 recovers"
    );
    drop(writer);

    let mut reader = MerkleDagStore::open(&reader_dir).expect("open reader");
    reader.attach_remote_store(Arc::clone(&store), prefix);
    for (h, expected) in &sample_hashes {
        assert_eq!(reader.read_blob(*h).expect("read recovered blob"), *expected);
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

/// ObjectStore wrapper simulating an ambiguous `.tidx` conditional PUT where attempt 1 commits
/// the `.tidx` remotely but returns a transient network error, and subsequent `.tidx` read-back
/// `get()` calls fail transiently so `put_if_none_match_with_retry` returns `Err(...)`.
struct AmbiguousTidxCommitStore {
    inner: InMemoryObjectStore,
    tidx_commits_then_errors: AtomicBool,
    fail_tidx_gets: AtomicBool,
    fail_tidx_exists: AtomicBool,
    tpak_deletes: AtomicUsize,
}

impl AmbiguousTidxCommitStore {
    fn new(fail_tidx_exists: bool) -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            tidx_commits_then_errors: AtomicBool::new(true),
            fail_tidx_gets: AtomicBool::new(true),
            fail_tidx_exists: AtomicBool::new(fail_tidx_exists),
            tpak_deletes: AtomicUsize::new(0),
        }
    }
}

impl ObjectStore for AmbiguousTidxCommitStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if key.ends_with(".tidx") && self.tidx_commits_then_errors.swap(false, Ordering::AcqRel) {
            // Commit the `.tidx` in remote storage, then simulate a lost HTTP 200 response.
            let _ = self.inner.put_if_none_match(key, data)?;
            return Err(DbError::Storage(
                "simulated lost HTTP response after tidx commit".into(),
            ));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if key.ends_with(".tidx") && self.fail_tidx_gets.load(Ordering::Acquire) {
            return Err(DbError::Storage("simulated transient tidx GET error".into()));
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        if key.ends_with(".tidx") && self.fail_tidx_exists.load(Ordering::Acquire) {
            return Err(DbError::Storage(
                "simulated transient tidx HEAD/exists error".into(),
            ));
        }
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        if key.ends_with(".tpak") {
            self.tpak_deletes.fetch_add(1, Ordering::AcqRel);
        }
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn e2e_ambiguous_tidx_error_after_commit_never_deletes_live_tpak() {
    for fail_exists in [false, true] {
        let dir = make_temp_dir(&format!("ambig_tidx_{fail_exists}"));
        let reader_dir = make_temp_dir(&format!("ambig_tidx_reader_{fail_exists}"));
        let remote = Arc::new(AmbiguousTidxCommitStore::new(fail_exists));
        let store: Arc<dyn ObjectStore> = remote.clone();
        let prefix = "shard_ambig_tidx/s0";

        let blob = b"live-tpak-payload-must-survive-ambiguous-tidx-error-0123456789".to_vec();
        let hash = {
            let mut writer = MerkleDagStore::open(&dir).expect("open writer");
            writer.attach_remote_store(Arc::clone(&store), prefix);
            let h = writer.intern_blob(&blob).expect("intern blob");
            writer.sync_local_only().expect("sync local");
            let err = writer.publish_remote_packs();
            assert!(
                err.is_err(),
                "expected ambiguous tidx read-back error to surface, got {err:?}"
            );
            h
        };

        assert_eq!(
            remote.tpak_deletes.load(Ordering::Acquire),
            0,
            "committed .tidx (fail_exists={fail_exists}) must NEVER trigger deletion of its live .tpak"
        );

        // Once transient GET/HEAD errors clear, a cold reader MUST read back the committed pack!
        remote.fail_tidx_gets.store(false, Ordering::Release);
        remote.fail_tidx_exists.store(false, Ordering::Release);
        let mut reader = MerkleDagStore::open(&reader_dir).expect("open cold reader");
        reader.attach_remote_store(Arc::clone(&store), prefix);
        assert_eq!(
            reader
                .read_blob(hash)
                .expect("cold reader must read live pack after ambiguous tidx error"),
            blob
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&reader_dir);
    }
}
