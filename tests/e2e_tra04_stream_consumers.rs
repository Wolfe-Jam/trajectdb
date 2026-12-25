//! TRA-4 standalone regression suite:
//! 1. Drives the REAL shipped `CARGO_BIN_EXE_trajectdb serve --allow-private-stream-brokers` binary
//!    against local TCP Kafka & NATS JetStream mock brokers (fails if `spawn_stream_consumers`
//!    wiring in `src/bin/trajectdb.rs` is removed!).
//! 2. Verifies per-span explicit ID preservation:
//!    - Binary OTLP protobuf keeps exact wire `trace_id`, `span_id`, `parent_span_id` (intact edges).
//!    - JSON `"id"` keeps exact wire ID.
//!    - Multi-span JSON arrays with mixed explicit + omitted IDs keep explicit IDs and derive
//!      deterministic BLAKE3 IDs only for omitted spans.
//! 3. Real `SIGKILL` between WAL fsync and Kafka `OffsetCommit`, followed by restart and full
//!    re-delivery, asserting exact row count with zero duplicates.
//! 4. Verifies `--allow-private-stream-brokers` is runtime-only (NOT persisted on registered
//!    sources), link-local/cloud-metadata endpoints stay permanently blocked even with the flag on,
//!    and Kafka `OffsetFetch` errors fail closed instead of silently resetting to `EARLIEST`.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::streaming::kafka_nats::{
    KAFKA_API_FIND_COORDINATOR, KafkaClientConfig, KafkaCoordinator, KafkaProduceRecord,
    KafkaWireClient, KafkaWireReader, KafkaWireWriter, PayloadFormat, StreamSourceCatalog,
    StreamSourceDef, StreamSourceKind, encode_record_batch_v2_with_codec,
};
use trajectdb::streaming::{
    NetworkEndpointPolicy, resolve_and_validate_socket_addrs,
    validate_endpoint_host_syntax_and_policy,
};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra04_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn send_http(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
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

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            if String::from_utf8_lossy(&buf).contains("200") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("trajectdb serve at {addr} did not become ready");
}

fn sql_query_json(addr: &str, sql: &str) -> JsonValue {
    let body = format!(
        r#"{{"sql":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let (st, resp) = send_http(addr, "POST", "/api/v1/query", body.as_bytes());
    assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {resp}");
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON `{resp}`: {e}"))
}

fn sql_count_spans(addr: &str) -> i64 {
    let j = sql_query_json(addr, "SELECT COUNT(*) AS c FROM spans");
    let r0 = &j.get("rows").unwrap().as_array().unwrap()[0];
    if let Some(arr) = r0.as_array() {
        arr[0].as_i64().unwrap()
    } else {
        r0.get("c").unwrap().as_i64().unwrap()
    }
}

/// Build a binary OTLP `ExportTraceServiceRequest` protobuf containing a parent+child span pair.
fn encode_otlp_parent_child_protobuf(
    trace_id: TraceId,
    root_sid: SpanId,
    child_sid: SpanId,
) -> Vec<u8> {
    let mut sp_root = ProtoWriter::new();
    sp_root.write_bytes(1, &trace_id.0);
    sp_root.write_bytes(2, &root_sid.0);
    sp_root.write_string(5, "otlp_proto_root");
    sp_root.write_fixed64(7, 1_700_000_000_000_000_001);
    sp_root.write_fixed64(8, 1_700_000_000_000_001_000);

    let mut sp_child = ProtoWriter::new();
    sp_child.write_bytes(1, &trace_id.0);
    sp_child.write_bytes(2, &child_sid.0);
    sp_child.write_bytes(4, &root_sid.0); // parent_span_id!
    sp_child.write_string(5, "otlp_proto_child");
    sp_child.write_fixed64(7, 1_700_000_000_000_000_100);
    sp_child.write_fixed64(8, 1_700_000_000_000_000_900);

    let mut scope_spans = ProtoWriter::new();
    scope_spans.write_message(2, &sp_root.into_bytes());
    scope_spans.write_message(2, &sp_child.into_bytes());

    let mut res_spans = ProtoWriter::new();
    res_spans.write_message(2, &scope_spans.into_bytes());

    let mut req = ProtoWriter::new();
    req.write_message(1, &res_spans.into_bytes());
    req.into_bytes()
}

type PartBatchMap = HashMap<i32, Vec<(i64, Vec<u8>, i64)>>;

struct MockKafkaState {
    topic: String,
    /// partition -> list of `(base_offset, encoded_record_batch_v2, end_offset_exclusive)`
    part_batches: Mutex<PartBatchMap>,
    committed: Mutex<HashMap<i32, i64>>,
    fail_offset_commit: AtomicBool,
    commit_pending: AtomicBool,
    fail_offset_fetch: AtomicBool,
    stop: AtomicBool,
}

fn spawn_multi_part_mock_kafka(state: Arc<MockKafkaState>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let handle = thread::spawn(move || {
        while !state.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                    loop {
                        let mut len_buf = [0u8; 4];
                        if sock.read_exact(&mut len_buf).is_err() {
                            break;
                        }
                        let frame_len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; frame_len];
                        if sock.read_exact(&mut body).is_err() {
                            break;
                        }
                        let mut r = KafkaWireReader::new(&body);
                        let api_key = r.read_i16().unwrap();
                        let _api_ver = r.read_i16().unwrap();
                        let corr_id = r.read_i32().unwrap();
                        let _client_id = r.read_nullable_string().unwrap();

                        let mut w = KafkaWireWriter::new();
                        w.write_i32(corr_id);
                        match api_key {
                            KAFKA_API_FIND_COORDINATOR => {
                                // FindCoordinator v0
                                let _group = r.read_string().unwrap();
                                w.write_i16(0);
                                w.write_i32(1);
                                w.write_string("127.0.0.1").unwrap();
                                w.write_i32(local_port);
                            }
                            9 => {
                                // OffsetFetch v1
                                let _group = r.read_string().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                let err_code: i16 = if state.fail_offset_fetch.load(Ordering::Acquire) {
                                    15 // COORDINATOR_NOT_AVAILABLE
                                } else {
                                    0
                                };
                                let cur = state
                                    .committed
                                    .lock()
                                    .unwrap()
                                    .get(&pidx)
                                    .copied()
                                    .unwrap_or(-1);
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i64(cur);
                                w.write_nullable_string(None).unwrap();
                                w.write_i16(err_code);
                            }
                            2 => {
                                // ListOffsets v1
                                let _rep = r.read_i32().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i16(0);
                                w.write_i64(-1);
                                w.write_i64(0);
                            }
                            1 => {
                                // Fetch v4
                                let _rep = r.read_i32().unwrap();
                                let _mw = r.read_i32().unwrap();
                                let _mb = r.read_i32().unwrap();
                                let _maxb = r.read_i32().unwrap();
                                let _iso = r.read_i8().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                let fetch_off = r.read_i64().unwrap();

                                let mut rec_bytes = Vec::new();
                                let mut hwm = 0i64;
                                if let Some(batches) =
                                    state.part_batches.lock().unwrap().get(&pidx)
                                {
                                    for (base_off, b, end_off) in batches {
                                        hwm = hwm.max(*end_off);
                                        if *base_off >= fetch_off {
                                            rec_bytes.extend_from_slice(b);
                                        }
                                    }
                                }
                                w.write_i32(0);
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i16(0);
                                w.write_i64(hwm);
                                w.write_i64(hwm);
                                w.write_i32(0);
                                w.write_nullable_bytes(if rec_bytes.is_empty() {
                                    None
                                } else {
                                    Some(&rec_bytes)
                                })
                                .unwrap();
                            }
                            8 => {
                                // OffsetCommit v2
                                let _group = r.read_string().unwrap();
                                let _gen = r.read_i32().unwrap();
                                let _mem = r.read_string().unwrap();
                                let _ret = r.read_i64().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                let off = r.read_i64().unwrap();

                                let err_code: i16 =
                                    if state.fail_offset_commit.load(Ordering::Acquire) {
                                        if pidx == 1 {
                                            // Block after receipt of OffsetCommit and before
                                            // applying it until the child has been killed.
                                            state.commit_pending.store(true, Ordering::Release);
                                            let end = Instant::now() + Duration::from_secs(15);
                                            while state.fail_offset_commit.load(Ordering::Acquire)
                                                && Instant::now() < end
                                            {
                                                thread::sleep(Duration::from_millis(10));
                                            }
                                            state.commit_pending.store(false, Ordering::Release);
                                        }
                                        15
                                    } else {
                                        state.committed.lock().unwrap().insert(pidx, off);
                                        0
                                    };
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i16(err_code);
                            }
                            _ => break,
                        }
                        let resp_bytes = w.into_bytes();
                        let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                        framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                        framed.extend_from_slice(&resp_bytes);
                        if sock.write_all(&framed).is_err() {
                            break;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, handle)
}

#[test]
fn tra04_shipped_serve_kafka_otlp_protobuf_mixed_ids_json_id_and_sigkill_replay() {
    let dir = TempDirGuard::new("kafka_serve");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // Wire IDs that MUST be preserved verbatim (never overwritten by BLAKE3!)
    let otlp_tid = TraceId::new_random();
    let otlp_root_sid = SpanId::new_random();
    let otlp_child_sid = SpanId::new_random();
    let otlp_proto_bytes = encode_otlp_parent_child_protobuf(otlp_tid, otlp_root_sid, otlp_child_sid);

    let json_id_tid = TraceId::new_random();
    let json_id_sid = SpanId::new_random();
    let json_id_payload = format!(
        r#"{{"trace_id":"{}","id":"{}","name":"json_id_span","start_ns":1700000000000000200,"end_ns":1700000000000000300}}"#,
        json_id_tid.to_hex(),
        json_id_sid.to_hex()
    );

    let mixed_explicit_tid = TraceId::new_random();
    let mixed_explicit_sid = SpanId::new_random();
    // Multi-span JSON message where span 0 has explicit IDs and span 1 omits BOTH trace_id & span_id!
    let mixed_array_payload = format!(
        r#"[{{"trace_id":"{}","span_id":"{}","name":"mixed_explicit","start_ns":1700000000000000400,"end_ns":1700000000000000500}},{{"name":"mixed_omitted","start_ns":1700000000000000600,"end_ns":1700000000000000700}}]"#,
        mixed_explicit_tid.to_hex(),
        mixed_explicit_sid.to_hex()
    );

    let mk_rec = |payload: &[u8]| KafkaProduceRecord {
        key: None,
        value: Some(payload.to_vec()),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    // Partition 0: OTLP protobuf (2 spans) + JSON "id" (1 span), Gzip-compressed (codec=1)
    let p0_batch = encode_record_batch_v2_with_codec(
        0,
        &[mk_rec(&otlp_proto_bytes), mk_rec(json_id_payload.as_bytes())],
        1,
    )
    .unwrap();
    // Partition 1: mixed multi-span JSON array (2 spans: 1 explicit, 1 omitted), uncompressed (codec=0)
    let p1_batch = encode_record_batch_v2_with_codec(
        0,
        &[mk_rec(mixed_array_payload.as_bytes())],
        0,
    )
    .unwrap();

    let mut part_batches = HashMap::new();
    part_batches.insert(0i32, vec![(0i64, p0_batch, 2i64)]);
    part_batches.insert(1i32, vec![(0i64, p1_batch, 1i64)]);
    let kafka_state = Arc::new(MockKafkaState {
        topic: "tra04-events".into(),
        part_batches: Mutex::new(part_batches),
        committed: Mutex::new(HashMap::new()),
        // Fail OffsetCommit during Phase 1 to guarantee crash happens strictly between sync_wal
        // and broker OffsetCommit!
        fail_offset_commit: AtomicBool::new(true),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let (kafka_addr, kafka_thread) = spawn_multi_part_mock_kafka(Arc::clone(&kafka_state));

    let spawn_serve = |port: u16, allow_private: bool| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{port}");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &addr,
        ]);
        if allow_private {
            cmd.arg("--allow-private-stream-brokers");
        }
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve");
        wait_ready(&addr);
        (ChildGuard(child), addr)
    };

    // ---- Phase 1: Ingest via real `trajectdb serve`, fail OffsetCommit, then SIGKILL! ----
    {
        let (mut srv, http_addr) = spawn_serve(free_port(), true);
        // Cloud metadata endpoints MUST be rejected 403 even WITH --allow-private-stream-brokers!
        for bad_broker in ["169.254.169.254:9092", "metadata.google.internal:9092"] {
            let bad_body = format!(
                r#"{{"source_id":"bad_meta","tenant_id":"t1","kind":{{"type":"kafka","brokers":["{bad_broker}"],"topic":"t"}}}}"#
            );
            let (st, resp) = send_http(
                &http_addr,
                "POST",
                "/api/v1/streaming/sources",
                bad_body.as_bytes(),
            );
            assert_eq!(st, 403, "metadata broker {bad_broker} must return 403, got {st}: {resp}");
        }

        // Register real multi-partition [0, 1] Kafka source via HTTP!
        let reg_body = format!(
            r#"{{"source_id":"kafka_tra04","tenant_id":"t_tra04","payload_format":"auto","kind":{{"type":"kafka","brokers":["{kafka_addr}"],"topic":"tra04-events","partitions":[0,1],"consumer_group":"cg-tra04"}}}}"#
        );
        let (st, resp) = send_http(
            &http_addr,
            "POST",
            "/api/v1/streaming/sources",
            reg_body.as_bytes(),
        );
        assert_eq!(st, 201, "register kafka source failed ({st}): {resp}");

        // Wait until background `spawn_stream_consumers` in `trajectdb serve` ingests all 5 spans!
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if kafka_state.commit_pending.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            sql_count_spans(&http_addr),
            5,
            "shipped `trajectdb serve` must consume all 5 spans from partitions [0, 1]"
        );
        assert!(
            kafka_state.committed.lock().unwrap().is_empty(),
            "OffsetCommit was intentionally failing in Phase 1"
        );
        assert!(kafka_state.commit_pending.load(Ordering::Acquire));
        // The broker has the request but has not applied the offset.
        srv.0.kill().unwrap();
        let _ = srv.0.wait();
    }

    // ---- Phase 2: Restart `trajectdb serve` with OffsetCommit succeeding -> full replay dedup! ----
    kafka_state.fail_offset_commit.store(false, Ordering::Release);
    {
        let (_srv, http_addr) = spawn_serve(free_port(), true);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let c = kafka_state.committed.lock().unwrap();
            if c.get(&0).copied().unwrap_or(-1) >= 2 && c.get(&1).copied().unwrap_or(-1) >= 1 {
                break;
            }
            drop(c);
            thread::sleep(Duration::from_millis(50));
        }
        {
            let c = kafka_state.committed.lock().unwrap();
            assert_eq!(c.get(&0).copied(), Some(2), "partition 0 must commit next_offset=2");
            assert_eq!(c.get(&1).copied(), Some(1), "partition 1 must commit next_offset=1");
        }

        // Exact dedup across SIGKILL replay: STILL exactly 5 spans (zero duplicates on omitted-ID span too!)
        assert_eq!(
            sql_count_spans(&http_addr),
            5,
            "SIGKILL replay must produce EXACTLY 5 spans with 0 duplicates!"
        );

        // Verify exact OTLP protobuf trace_id, span_id, parent_span_id AND JSON "id" preserved!
        let q = sql_query_json(
            &http_addr,
            "SELECT name, trace_id, span_id, parent_span_id FROM spans ORDER BY start_ns ASC",
        );
        let rows = q.get("rows").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 5, "rows={rows:?}");
        let mut by_name: HashMap<String, (String, String, Option<String>)> = HashMap::new();
        for r in rows {
            let (nm, tid, sid, pid) = if let Some(arr) = r.as_array() {
                (
                    arr[0].as_str().unwrap().to_string(),
                    arr[1].as_str().unwrap().to_string(),
                    arr[2].as_str().unwrap().to_string(),
                    arr[3].as_str().map(str::to_string),
                )
            } else {
                (
                    r.get("name").unwrap().as_str().unwrap().to_string(),
                    r.get("trace_id").unwrap().as_str().unwrap().to_string(),
                    r.get("span_id").unwrap().as_str().unwrap().to_string(),
                    r.get("parent_span_id").and_then(|v| v.as_str()).map(str::to_string),
                )
            };
            by_name.insert(nm, (tid, sid, pid));
        }
        assert_eq!(
            by_name.get("otlp_proto_root"),
            Some(&(otlp_tid.to_hex(), otlp_root_sid.to_hex(), None)),
            "OTLP protobuf root span IDs were overwritten!"
        );
        assert_eq!(
            by_name.get("otlp_proto_child"),
            Some(&(
                otlp_tid.to_hex(),
                otlp_child_sid.to_hex(),
                Some(otlp_root_sid.to_hex()),
            )),
            "OTLP protobuf child span IDs or parent_span_id link broke!"
        );
        assert_eq!(
            by_name.get("json_id_span"),
            Some(&(json_id_tid.to_hex(), json_id_sid.to_hex(), None)),
            "JSON `id` field was overwritten!"
        );
        assert_eq!(
            by_name.get("mixed_explicit"),
            Some(&(mixed_explicit_tid.to_hex(), mixed_explicit_sid.to_hex(), None)),
            "Mixed-array explicit span IDs were overwritten!"
        );
        assert!(
            by_name.contains_key("mixed_omitted"),
            "Mixed-array omitted-ID span missing!"
        );
    }

    // ---- Phase 3: Restart WITHOUT `--allow-private-stream-brokers` -> opt-in MUST NOT persist! ----
    let extra_payload = r#"{"name":"must_not_be_consumed_without_flag","start_ns":1700000000000000900,"end_ns":1700000000000001000}"#;
    let extra_batch =
        encode_record_batch_v2_with_codec(2, &[mk_rec(extra_payload.as_bytes())], 0).unwrap();
    kafka_state
        .part_batches
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .push((2, extra_batch, 3));

    {
        let (_srv, http_addr) = spawn_serve(free_port(), false);
        let (st, src_body) = send_http(&http_addr, "GET", "/api/v1/streaming/sources", b"");
        assert_eq!(st, 200, "{src_body}");
        assert!(
            src_body.contains("\"allow_private_endpoints_for_test\":false"),
            "persisted source MUST NOT save allow_private_endpoints_for_test=true: {src_body}"
        );
        thread::sleep(Duration::from_millis(500));
        assert_eq!(
            sql_count_spans(&http_addr),
            5,
            "without --allow-private-stream-brokers, localhost Kafka broker MUST NOT be polled!"
        );
    }

    kafka_state.stop.store(true, Ordering::Release);
    kafka_thread.join().unwrap();
}

#[test]
fn tra04_shipped_serve_nats_otlp_protobuf_and_ack() {
    let dir = TempDirGuard::new("nats_serve");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let otlp_tid = TraceId::new_random();
    let otlp_root = SpanId::new_random();
    let otlp_child = SpanId::new_random();
    let otlp_bytes = encode_otlp_parent_child_protobuf(otlp_tid, otlp_root, otlp_child);

    let ack_count = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let nats_addr = listener.local_addr().unwrap().to_string();

    let ack_c = Arc::clone(&ack_count);
    let del_c = Arc::clone(&delivered);
    let stop_c = Arc::clone(&stop);
    let payload_for_nats = otlp_bytes.clone();
    let nats_thread = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut w = sock.try_clone().unwrap();
                    let mut r = BufReader::new(sock);
                    let _ = w.write_all(b"INFO {\"server_id\":\"mock-nats\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true}\r\n");
                    let _ = w.flush();
                    let mut sub_sid = String::from("1");
                    let mut line = String::new();
                    loop {
                        if stop_c.load(Ordering::Acquire) {
                            break;
                        }
                        line.clear();
                        match r.read_line(&mut line) {
                            Ok(0) => break,
                            Err(ref e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                        if trimmed.starts_with("CONNECT ") {
                            continue;
                        } else if trimmed == "PING" {
                            let _ = w.write_all(b"PONG\r\n");
                            let _ = w.flush();
                        } else if trimmed.starts_with("SUB ") {
                            let parts: Vec<&str> = trimmed.split_whitespace().collect();
                            if parts.len() >= 3 {
                                sub_sid = parts.last().unwrap().to_string();
                            }
                        } else if trimmed.starts_with("PUB ") {
                            let parts: Vec<&str> = trimmed.split_whitespace().collect();
                            let subj = parts[1];
                            let nbytes: usize = parts.last().unwrap().parse().unwrap_or(0);
                            let mut body = vec![0u8; nbytes + 2];
                            if r.read_exact(&mut body).is_err() {
                                break;
                            }
                            if subj.starts_with("$JS.ACK.") {
                                if body[..nbytes].starts_with(b"+ACK") {
                                    ack_c.fetch_add(1, Ordering::AcqRel);
                                }
                            } else if subj.starts_with("$JS.API.CONSUMER.MSG.NEXT.") {
                                if !del_c.swap(true, Ordering::AcqRel) {
                                    let reply = "$JS.ACK.TRACES.c1.1.1.1.1700000000000000000.0";
                                    let hdr = format!(
                                        "MSG traces.otlp {sub_sid} {reply} {}\r\n",
                                        payload_for_nats.len()
                                    );
                                    let _ = w.write_all(hdr.as_bytes());
                                    let _ = w.write_all(&payload_for_nats);
                                    let _ = w.write_all(b"\r\n");
                                    // Signal batch end (408 Request Timeout) as JetStream does
                                    // when fewer than `batch` messages are queued.
                                    let status = b"NATS/1.0 408 Request Timeout\r\n\r\n";
                                    let end_hdr = format!(
                                        "HMSG _INBOX.resp {sub_sid} {} {}\r\n",
                                        status.len(),
                                        status.len()
                                    );
                                    let _ = w.write_all(end_hdr.as_bytes());
                                    let _ = w.write_all(status);
                                    let _ = w.write_all(b"\r\n");
                                    let _ = w.flush();
                                } else {
                                    // Signal no more messages (404 No Messages)
                                    let status = b"NATS/1.0 404 No Messages\r\n\r\n";
                                    let hdr = format!(
                                        "HMSG _INBOX.resp {sub_sid} {} {}\r\n",
                                        status.len(),
                                        status.len()
                                    );
                                    let _ = w.write_all(hdr.as_bytes());
                                    let _ = w.write_all(status);
                                    let _ = w.write_all(b"\r\n");
                                    let _ = w.flush();
                                }
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let http_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let _srv = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--allow-private-stream-brokers",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve for nats"),
    );
    wait_ready(&http_addr);

    let reg_body = format!(
        r#"{{"source_id":"nats_tra04","tenant_id":"t_nats","payload_format":"auto","kind":{{"type":"nats_jetstream","addr":"{nats_addr}","stream":"TRACES","consumer":"c1"}}}}"#
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/api/v1/streaming/sources",
        reg_body.as_bytes(),
    );
    assert_eq!(st, 201, "register nats source failed ({st}): {resp}");

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if sql_count_spans(&http_addr) >= 2 && ack_count.load(Ordering::Acquire) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(sql_count_spans(&http_addr), 2, "NATS serve consumer must ingest both OTLP protobuf spans");
    assert_eq!(ack_count.load(Ordering::Acquire), 1, "NATS serve consumer must send +ACK after WAL ingest");

    let q = sql_query_json(
        &http_addr,
        "SELECT name, trace_id, span_id, parent_span_id FROM spans ORDER BY start_ns ASC",
    );
    let rows = q.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let get_col = |r: &JsonValue, idx: usize, key: &str| -> Option<String> {
        if let Some(arr) = r.as_array() {
            arr[idx].as_str().map(str::to_string)
        } else {
            r.get(key).and_then(|v| v.as_str()).map(str::to_string)
        }
    };
    assert_eq!(get_col(&rows[0], 1, "trace_id").as_deref(), Some(otlp_tid.to_hex().as_str()));
    assert_eq!(get_col(&rows[0], 2, "span_id").as_deref(), Some(otlp_root.to_hex().as_str()));
    assert_eq!(get_col(&rows[1], 1, "trace_id").as_deref(), Some(otlp_tid.to_hex().as_str()));
    assert_eq!(get_col(&rows[1], 2, "span_id").as_deref(), Some(otlp_child.to_hex().as_str()));
    assert_eq!(
        get_col(&rows[1], 3, "parent_span_id").as_deref(),
        Some(otlp_root.to_hex().as_str())
    );

    stop.store(true, Ordering::Release);
    nats_thread.join().unwrap();
}

#[test]
fn tra04_ssrf_metadata_permanently_blocked_and_offset_fetch_error_hard_fails() {
    // 1. Link-local & cloud metadata endpoints remain permanently blocked EVEN with
    //    `allow_private_endpoints_for_test: true` at BOTH syntax and DNS-resolution time!
    let priv_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    for forbidden in [
        "169.254.169.254",
        "169.254.0.1",
        "100.100.100.200",
        "[fe80::1]",
        "[fd00:ec2::254]",
        "[::ffff:169.254.169.254]",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data.ec2.internal",
    ] {
        assert!(
            validate_endpoint_host_syntax_and_policy(forbidden, 9092, &priv_policy).is_err(),
            "permanently blocked endpoint `{forbidden}` MUST fail validation even when private brokers allowed"
        );
        assert!(
            resolve_and_validate_socket_addrs(forbidden, 9092, &priv_policy).is_err(),
            "permanently blocked endpoint `{forbidden}` MUST fail connect-time resolve even when private brokers allowed"
        );
    }
    // Loopback/RFC1918 IS permitted when private brokers are allowed
    assert!(validate_endpoint_host_syntax_and_policy("127.0.0.1", 9092, &priv_policy).is_ok());
    assert!(validate_endpoint_host_syntax_and_policy("10.0.0.5", 9092, &priv_policy).is_ok());

    // 2. Kafka OffsetFetch broker error MUST propagate as Err (NOT silently fall back to EARLIEST!)
    let state = Arc::new(MockKafkaState {
        topic: "err-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(true),
        stop: AtomicBool::new(false),
    });
    let (addr, thr) = spawn_multi_part_mock_kafka(Arc::clone(&state));
    let mut cat = StreamSourceCatalog::new();
    cat.register_source(StreamSourceDef {
        source_id: "of_err".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr],
            topic: "err-topic".into(),
            partitions: vec![0],
            consumer_group: "cg-err".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();
    let res = cat.poll_kafka_with_ingest("of_err", 0, 65536, None, true, None, None, |_| Ok(()));
    assert!(
        res.is_err(),
        "Kafka OffsetFetch error MUST hard-fail instead of silently falling back to EARLIEST, got: {res:?}"
    );
    state.stop.store(true, Ordering::Release);
    thr.join().unwrap();
}

#[test]
fn tra04_quickstart_consumes_and_multiraft_refuses_and_surfaces_last_error() {
    // 1. `trajectdb quickstart --no-seed --allow-private-stream-brokers` MUST actually consume
    //    from registered Kafka sources (never return 201 with zero polling!) and surface `last_error`
    //    on `GET /api/v1/streaming/sources` for failing sources.
    let dir = TempDirGuard::new("quickstart");
    let http_port = free_port();
    let pg_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let pg_addr = format!("127.0.0.1:{pg_port}");

    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let span_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"qs-kafka-span","kind":"LLM","start_ns":1700000000000000000}}"#
    );
    let rec_batch = encode_record_batch_v2_with_codec(
        0,
        &[KafkaProduceRecord {
            key: None,
            value: Some(span_json.into_bytes()),
            timestamp_ms: None,
            headers: Vec::new(),
        }],
        0,
    )
    .unwrap();
    let mut part_batches = HashMap::new();
    part_batches.insert(0i32, vec![(0i64, rec_batch, 1i64)]);
    let k_state = Arc::new(MockKafkaState {
        topic: "qs-topic".into(),
        part_batches: Mutex::new(part_batches),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let (k_addr, k_thr) = spawn_multi_part_mock_kafka(Arc::clone(&k_state));

    let _qs = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "quickstart",
                "--no-seed",
                "--allow-private-stream-brokers",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--pg-bind",
                &pg_addr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb quickstart"),
    );
    wait_ready(&http_addr);

    let reg_body = format!(
        r#"{{"source_id":"qs_k","tenant_id":"t_qs","payload_format":"auto","kind":{{"type":"kafka","brokers":["{k_addr}"],"topic":"qs-topic","partitions":[0],"consumer_group":"qs-cg"}}}}"#
    );
    let (st_reg, b_reg) = send_http(&http_addr, "POST", "/api/v1/streaming/sources", reg_body.as_bytes());
    assert_eq!(st_reg, 201, "quickstart stream source register failed: {b_reg}");

    // Poll until quickstart background consumer ingests the Kafka span!
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let j = sql_query_json(&http_addr, "SELECT COUNT(*) AS c FROM spans WHERE name = 'qs-kafka-span'");
        let cnt = j
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|r| r.get("c").or_else(|| r.as_array().and_then(|arr| arr.first())))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if cnt == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "trajectdb quickstart returned 201 for stream source but NEVER consumed span (count={cnt})"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // Register a broken source pointing at an unused local port and verify `GET /api/v1/streaming/sources`
    // surfaces a non-null `last_error` (health visibility instead of stderr-only!).
    let dead_port = free_port();
    let bad_reg = format!(
        r#"{{"source_id":"orders:eu[0]","tenant_id":"t_qs","payload_format":"auto","kind":{{"type":"kafka","brokers":["127.0.0.1:{dead_port}"],"topic":"dead-topic","partitions":[0],"consumer_group":"dead-cg","timeout_ms":500}}}}"#
    );
    let (st_bad, b_bad) = send_http(&http_addr, "POST", "/api/v1/streaming/sources", bad_reg.as_bytes());
    assert_eq!(st_bad, 201, "register dead source failed: {b_bad}");

    let err_deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_last_error = false;
    while Instant::now() < err_deadline {
        let (st_l, b_l) = send_http(&http_addr, "GET", "/api/v1/streaming/sources", b"");
        if st_l == 200
            && let Ok(jv) = json::parse(&b_l)
            && let Some(arr) = jv.get("sources").and_then(|v| v.as_array())
            && arr.iter().any(|s| {
                s.get("source_id").and_then(|v| v.as_str()) == Some("orders:eu[0]")
                    && s.get("last_error").and_then(|v| v.as_str()).is_some_and(|e| !e.is_empty())
            })
        {
            saw_last_error = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        saw_last_error,
        "GET /api/v1/streaming/sources MUST surface non-empty last_error for failing source"
    );

    k_state.stop.store(true, Ordering::Release);
    k_thr.join().unwrap();

    // 2. Multi-Raft replica guard MUST refuse local stream source registration AND suppress polling
    //    so stream consumers NEVER silently write outside Raft!
    let mr_dir = TempDirGuard::new("multiraft_guard");
    let db_mr = trajectdb::engine::TrajectDb::open(trajectdb::engine::DbConfig::new(&mr_dir.0)).unwrap();
    db_mr.set_allow_private_stream_brokers(true);
    let def = StreamSourceDef {
            source_id: "mr_blocked".into(),
            tenant_id: "t1".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec!["127.0.0.1:9092".into()],
                topic: "t".into(),
                partitions: vec![0],
                consumer_group: "cg".into(),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 1000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
    };
    db_mr.register_stream_source(def.clone()).unwrap();
    assert_eq!(db_mr.list_stream_sources(None).unwrap().len(), 1);
    db_mr.set_multi_raft_replica_guard(true);
    let mr_err = db_mr.register_stream_source(def)
        .expect_err("Multi-Raft replica MUST refuse local stream source registration");
    assert!(
        mr_err.to_string().to_ascii_lowercase().contains("multi-raft"),
        "expected Multi-Raft refusal error, got: {mr_err}"
    );
    let http = trajectdb::server::routes::handle_request(
        &db_mr,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/streaming/sources".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: bad_reg.into_bytes(),
        },
    );
    assert_eq!(http.status, 503);
    let mr_summary = db_mr.poll_stream_sources_once().unwrap();
    assert_eq!(mr_summary.sources_polled, 0);
    assert_eq!(mr_summary.spans_ingested, 0);
}

#[test]
fn stream_commit_waits_for_publication_even_with_async_ingest() {
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
    use trajectdb::TrajectDb;

    let dir = TempDirGuard::new("broker_async");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |name: &str| {
        let mut config = StatelessS3Config::new("test-stream", dir.0.join(name))
            .with_durability(StatelessDurability::Async)
            .with_manifest_poll_ttl_ms(0);
        config.flush_interval_ms = 60_000;
        TrajectDb::open_stateless_s3(Arc::clone(&store), config, None).unwrap()
    };
    let writer = open("writer");
    let records = [br#"{"name":"persisted"}"#.to_vec(), b"{".to_vec()]
        .map(|value| KafkaProduceRecord {
            key: None,
            value: Some(value),
            timestamp_ms: None,
            headers: Vec::new(),
        });
    let batch = encode_record_batch_v2_with_codec(0, &records, 0).unwrap();
    let state = Arc::new(MockKafkaState {
        topic: "durable".into(),
        part_batches: Mutex::new(HashMap::from([(0, vec![(0, batch, 2)])])),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let (addr, worker) = spawn_multi_part_mock_kafka(Arc::clone(&state));
    writer.set_allow_private_stream_brokers(true);
    writer.register_stream_source(StreamSourceDef {
        source_id: "mixed".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr],
            topic: "durable".into(),
            partitions: vec![0],
            consumer_group: "local".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: false,
        },
        enabled: true,
        created_ns: 1,
    }).unwrap();
    let outcome = writer.poll_stream_sources_once().unwrap();
    state.stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert_eq!(state.committed.lock().unwrap().get(&0), Some(&2));
    let source = writer.list_stream_sources(None).unwrap().remove(0);
    assert_eq!(source.get("skipped_count").and_then(JsonValue::as_u64), Some(1));
    // Keep the writer alive without flushing it. A fresh cache can see only
    // spans already committed to the shared object store and manifest.
    let reader = open("reader");
    let rows = reader.query("SELECT name FROM spans").unwrap().rows;
    assert_eq!(rows, vec![vec![JsonValue::String("persisted".into())]]);
}

/// Real brokers, not mocks: runs `tests/support/stream_brokers.py` against the shipped
/// `trajectdb serve`, a fresh KRaft Kafka broker and a fresh JetStream `nats-server`, covering
/// all five Kafka codecs, bad records, a SIGKILL restart and a kill before the broker commit.
/// Needs an unpacked Apache Kafka distribution, `nats-server`, `JAVA_HOME`, and a Python with
/// `nats-py` and `confluent-kafka`:
///
/// ```text
/// TRAJECTDB_TEST_KAFKA_HOME=/opt/kafka TRAJECTDB_TEST_NATS_SERVER=/usr/local/bin/nats-server \
///   TRAJECTDB_TEST_PYTHON=python3 cargo test --locked --test suite_platform \
///   tra04_real_kafka_and_nats_brokers -- --ignored
/// ```
#[test]
#[ignore = "requires real Kafka and NATS brokers; see tests/support/stream_brokers.py"]
fn tra04_real_kafka_and_nats_brokers_drive_the_shipped_serve_binary() {
    let kafka = std::env::var("TRAJECTDB_TEST_KAFKA_HOME")
        .expect("set TRAJECTDB_TEST_KAFKA_HOME to an unpacked Apache Kafka distribution");
    let nats = std::env::var("TRAJECTDB_TEST_NATS_SERVER")
        .expect("set TRAJECTDB_TEST_NATS_SERVER to a nats-server binary");
    let python = std::env::var("TRAJECTDB_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = Command::new(python)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/stream_brokers.py"
        ))
        .arg("--binary")
        .arg(env!("CARGO_BIN_EXE_trajectdb"))
        .arg("--kafka")
        .arg(kafka)
        .arg("--nats")
        .arg(nats)
        .status()
        .expect("spawn Python for tests/support/stream_brokers.py");
    assert!(status.success(), "stream_brokers.py failed: {status}");
}

#[test]
fn kafka_consumer_discovers_coordinator_before_offset_fetch_and_commit() {
    use trajectdb::{DbConfig, TrajectDb};

    struct GatedCoordinatorState {
        topic: String,
        part_batches: Mutex<PartBatchMap>,
        committed: Mutex<HashMap<i32, i64>>,
        fetched_offsets: Mutex<Vec<i64>>,
        find_coordinator_called: AtomicBool,
        find_coordinator_count: AtomicUsize,
        stop: AtomicBool,
    }

    let mk_single_batch = |offset: i64, name: &str, start_ns: u64| -> (i64, Vec<u8>, i64) {
        let payload = format!(
            r#"{{"name":"{name}","start_ns":{start_ns},"end_ns":{}}}"#,
            start_ns + 100
        );
        let batch = encode_record_batch_v2_with_codec(
            offset,
            &[KafkaProduceRecord {
                key: None,
                value: Some(payload.into_bytes()),
                timestamp_ms: None,
                headers: Vec::new(),
            }],
            0,
        )
        .unwrap();
        (offset, batch, offset + 1)
    };

    let state = Arc::new(GatedCoordinatorState {
        topic: "coord-single-topic".into(),
        part_batches: Mutex::new(HashMap::from([(
            0i32,
            vec![
                mk_single_batch(0, "coord_span_0", 1_700_000_000_000_000_100),
                mk_single_batch(1, "coord_span_1", 1_700_000_000_000_000_300),
            ],
        )])),
        committed: Mutex::new(HashMap::new()),
        fetched_offsets: Mutex::new(Vec::new()),
        find_coordinator_called: AtomicBool::new(false),
        find_coordinator_count: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let st_bg = Arc::clone(&state);
    let broker_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !st_bg.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&st_bg);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    st.find_coordinator_called.store(true, Ordering::Release);
                                    st.find_coordinator_count.fetch_add(1, Ordering::AcqRel);
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(local_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let (cur, err_code) =
                                        if !st.find_coordinator_called.load(Ordering::Acquire) {
                                            (-1, 16i16)
                                        } else {
                                            let cur = st
                                                .committed
                                                .lock()
                                                .unwrap()
                                                .get(&pidx)
                                                .copied()
                                                .unwrap_or(-1);
                                            (cur, 0i16)
                                        };
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(err_code);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    st.fetched_offsets.lock().unwrap().push(fetch_off);

                                    let mut rec_bytes = Vec::new();
                                    let mut hwm = 0i64;
                                    if let Some(batches) =
                                        st.part_batches.lock().unwrap().get(&pidx)
                                    {
                                        for (base_off, b, end_off) in batches {
                                            hwm = hwm.max(*end_off);
                                            if *base_off >= fetch_off {
                                                rec_bytes.extend_from_slice(b);
                                            }
                                        }
                                    }
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(hwm);
                                    w.write_i64(hwm);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if rec_bytes.is_empty() {
                                        None
                                    } else {
                                        Some(&rec_bytes)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    let err_code =
                                        if !st.find_coordinator_called.load(Ordering::Acquire) {
                                            16i16
                                        } else {
                                            st.committed.lock().unwrap().insert(pidx, off);
                                            0i16
                                        };
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(err_code);
                                }
                                _ => break,
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let make_def = |broker_addr: &str| StreamSourceDef {
        source_id: "coord_single_src".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![broker_addr.to_string()],
            topic: "coord-single-topic".into(),
            partitions: vec![0],
            consumer_group: "cg-coord-single".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    };

    let dir = TempDirGuard::new("coord_single");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(make_def(&addr)).unwrap();

        let summary = db.poll_stream_sources_once().unwrap();
        assert!(summary.errors.is_empty(), "poll errors: {:?}", summary.errors);
        assert_eq!(summary.spans_ingested, 2);
        assert!(state.find_coordinator_count.load(Ordering::Acquire) >= 1);
        assert_eq!(state.committed.lock().unwrap().get(&0), Some(&2));

        let sources = db.list_stream_sources(None).unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(sources[0].get("last_error"), Some(&JsonValue::Null));
        let p0 = &sources[0].get("partition_status").unwrap().as_array().unwrap()[0];
        assert_eq!(p0.get("stalled").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(p0.get("last_error"), Some(&JsonValue::Null));
        assert_eq!(p0.get("next_offset").and_then(JsonValue::as_i64), Some(2));
    }

    // Produce a third record and reopen with cleared local stream state so the fresh consumer
    // must discover the coordinator, fetch the broker-committed offset (2), and resume without
    // re-reading offsets 0..2.
    state
        .part_batches
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .push(mk_single_batch(2, "coord_span_2", 1_700_000_000_000_000_500));
    let _ = fs::remove_file(dir.0.join("streaming").join("stream_sources.tsof"));
    state.find_coordinator_called.store(false, Ordering::Release);
    state.fetched_offsets.lock().unwrap().clear();

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db2.set_allow_private_stream_brokers(true);
    db2.register_stream_source(make_def(&addr)).unwrap();

    let summary2 = db2.poll_stream_sources_once().unwrap();
    assert!(summary2.errors.is_empty(), "reopen poll errors: {:?}", summary2.errors);
    assert_eq!(summary2.spans_ingested, 1);
    assert_eq!(state.fetched_offsets.lock().unwrap().as_slice(), &[2]);
    assert_eq!(state.committed.lock().unwrap().get(&0), Some(&3));
    let sources2 = db2.list_stream_sources(None).unwrap();
    assert_eq!(sources2[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(sources2[0].get("last_error"), Some(&JsonValue::Null));
    let cnt2 = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt2.rows[0][0], JsonValue::Int(3));

    // Poll again WITH an existing local checkpoint (skips OffsetFetch) and verify FindCoordinator
    // is still invoked before OffsetCommit.
    state
        .part_batches
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .push(mk_single_batch(3, "coord_span_3", 1_700_000_000_000_000_700));
    state.find_coordinator_called.store(false, Ordering::Release);
    state.fetched_offsets.lock().unwrap().clear();

    let summary3 = db2.poll_stream_sources_once().unwrap();
    assert!(summary3.errors.is_empty(), "checkpointed poll errors: {:?}", summary3.errors);
    assert_eq!(summary3.spans_ingested, 1);
    assert!(state.find_coordinator_called.load(Ordering::Acquire));
    assert_eq!(state.fetched_offsets.lock().unwrap().as_slice(), &[3]);
    assert_eq!(state.committed.lock().unwrap().get(&0), Some(&4));
    let sources3 = db2.list_stream_sources(None).unwrap();
    assert_eq!(sources3[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(sources3[0].get("last_error"), Some(&JsonValue::Null));
    let cnt3 = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt3.rows[0][0], JsonValue::Int(4));

    state.stop.store(true, Ordering::Release);
    broker_thread.join().unwrap();
}

#[test]
fn kafka_consumer_routes_offsets_to_remote_coordinator_and_retries_load_in_progress() {
    use trajectdb::{DbConfig, TrajectDb};

    let topic = "remote-coord-topic".to_string();
    let rec0 = KafkaProduceRecord {
        key: None,
        value: Some(
            br#"{"name":"remote_span_0","start_ns":1700000000000001000,"end_ns":1700000000000001100}"#
                .to_vec(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let rec1 = KafkaProduceRecord {
        key: None,
        value: Some(
            br#"{"name":"remote_span_1","start_ns":1700000000000001200,"end_ns":1700000000000001300}"#
                .to_vec(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let batch_bytes = encode_record_batch_v2_with_codec(0, &[rec0, rec1], 0).unwrap();

    // Broker #2: group coordinator (returns COORDINATOR_LOAD_IN_PROGRESS=14 once on OffsetFetch
    // and once on OffsetCommit, then succeeds on retry).
    let coord_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    coord_listener.set_nonblocking(true).unwrap();
    let coord_addr = coord_listener.local_addr().unwrap();
    let coord_port = i32::from(coord_addr.port());

    let coord_committed = Arc::new(Mutex::new(HashMap::<i32, i64>::new()));
    let coord_fetch_calls = Arc::new(AtomicUsize::new(0));
    let coord_commit_calls = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let coord_topic = topic.clone();
    let coord_committed_bg = Arc::clone(&coord_committed);
    let coord_fetch_bg = Arc::clone(&coord_fetch_calls);
    let coord_commit_bg = Arc::clone(&coord_commit_calls);
    let stop_coord = Arc::clone(&stop);
    let coord_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_coord.load(Ordering::Acquire) {
            match coord_listener.accept() {
                Ok((mut sock, _)) => {
                    let topic_c = coord_topic.clone();
                    let committed_c = Arc::clone(&coord_committed_bg);
                    let fetch_c = Arc::clone(&coord_fetch_bg);
                    let commit_c = Arc::clone(&coord_commit_bg);
                    let stop_c = Arc::clone(&stop_coord);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(2);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(coord_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let attempt = fetch_c.fetch_add(1, Ordering::AcqRel);
                                    let (cur, err_code) = if attempt == 0 {
                                        (-1, 14i16)
                                    } else {
                                        let cur = committed_c
                                            .lock()
                                            .unwrap()
                                            .get(&pidx)
                                            .copied()
                                            .unwrap_or(-1);
                                        (cur, 0i16)
                                    };
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(err_code);
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    let attempt = commit_c.fetch_add(1, Ordering::AcqRel);
                                    let err_code = if attempt == 0 {
                                        14i16
                                    } else {
                                        committed_c.lock().unwrap().insert(pidx, off);
                                        0i16
                                    };
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(err_code);
                                }
                                _ => break,
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Broker #1: bootstrap/data broker (returns NOT_COORDINATOR=16 on OffsetFetch/OffsetCommit,
    // serves Fetch/ListOffsets, and directs FindCoordinator to Broker #2 after one transient 15).
    let boot_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    boot_listener.set_nonblocking(true).unwrap();
    let boot_addr = boot_listener.local_addr().unwrap().to_string();

    let boot_find_calls = Arc::new(AtomicUsize::new(0));
    let boot_offset_calls = Arc::new(AtomicUsize::new(0));
    let boot_find_bg = Arc::clone(&boot_find_calls);
    let boot_offset_bg = Arc::clone(&boot_offset_calls);
    let stop_boot = Arc::clone(&stop);
    let boot_topic = topic.clone();
    let boot_batch = batch_bytes.clone();
    let boot_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_boot.load(Ordering::Acquire) {
            match boot_listener.accept() {
                Ok((mut sock, _)) => {
                    let topic_c = boot_topic.clone();
                    let batch_c = boot_batch.clone();
                    let find_c = Arc::clone(&boot_find_bg);
                    let off_c = Arc::clone(&boot_offset_bg);
                    let stop_c = Arc::clone(&stop_boot);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    let call_idx = find_c.fetch_add(1, Ordering::AcqRel);
                                    if call_idx == 0 {
                                        w.write_i16(15);
                                        w.write_i32(-1);
                                        w.write_string("").unwrap();
                                        w.write_i32(-1);
                                    } else {
                                        w.write_i16(0);
                                        w.write_i32(2);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(coord_port);
                                    }
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    off_c.fetch_add(1, Ordering::AcqRel);
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(16);
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let _off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    off_c.fetch_add(1, Ordering::AcqRel);
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(16);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(2);
                                    w.write_i64(2);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if fetch_off == 0 {
                                        Some(&batch_c)
                                    } else {
                                        None
                                    })
                                    .unwrap();
                                }
                                _ => break,
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let dir = TempDirGuard::new("coord_two_broker");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(StreamSourceDef {
        source_id: "remote_coord_src".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![boot_addr.clone()],
            topic,
            partitions: vec![0],
            consumer_group: "cg-remote-coord".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();

    let summary = db.poll_stream_sources_once().unwrap();
    assert!(summary.errors.is_empty(), "remote coord poll errors: {:?}", summary.errors);
    assert_eq!(summary.spans_ingested, 2);
    assert_eq!(
        boot_offset_calls.load(Ordering::Acquire),
        0,
        "OffsetFetch/OffsetCommit must route to coordinator broker #2, never bootstrap broker #1"
    );
    assert!(boot_find_calls.load(Ordering::Acquire) >= 3);
    assert_eq!(coord_fetch_calls.load(Ordering::Acquire), 2);
    assert_eq!(coord_commit_calls.load(Ordering::Acquire), 2);
    assert_eq!(coord_committed.lock().unwrap().get(&0), Some(&2));

    let sources = db.list_stream_sources(None).unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(sources[0].get("last_error"), Some(&JsonValue::Null));

    let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(2));

    // Verify direct KafkaWireClient::find_coordinator RPC against bootstrap broker #1.
    let mut direct_client = KafkaWireClient::connect(
        &KafkaClientConfig {
            broker: boot_addr,
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let coord = direct_client.find_coordinator("cg-remote-coord").unwrap();
    assert_eq!(
        coord,
        KafkaCoordinator {
            node_id: 2,
            host: "127.0.0.1".into(),
            port: coord_port,
        }
    );

    stop.store(true, Ordering::Release);
    boot_thread.join().unwrap();
    coord_thread.join().unwrap();
}

#[test]
fn kafka_find_coordinator_unreachable_host_falls_back_to_bootstrap() {
    use trajectdb::{DbConfig, TrajectDb};

    // Simulate a Kafka proxy / port-forward setup where `FindCoordinator` returns an advertised
    // host:port that is unreachable from TrajectDB (here a closed localhost port). The consumer
    // must fall back cleanly to the bootstrap connection (`brokers[0]`) and complete OffsetFetch,
    // Fetch, ingest, and OffsetCommit rather than aborting all ingest.
    let unreachable_port = i32::from(free_port());
    let payload = r#"{"name":"fallback_coord_span","start_ns":1700000000000000100,"end_ns":1700000000000000200}"#;
    let batch = encode_record_batch_v2_with_codec(
        0,
        &[KafkaProduceRecord {
            key: None,
            value: Some(payload.as_bytes().to_vec()),
            timestamp_ms: None,
            headers: Vec::new(),
        }],
        0,
    )
    .unwrap();

    let topic = "fallback-coord-topic".to_string();
    let committed = Arc::new(Mutex::new(HashMap::<i32, i64>::new()));
    let find_calls = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let boot_addr = listener.local_addr().unwrap().to_string();

    let t_bg = topic.clone();
    let b_bg = batch.clone();
    let comm_bg = Arc::clone(&committed);
    let find_bg = Arc::clone(&find_calls);
    let stop_bg = Arc::clone(&stop);
    let broker_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let t_c = t_bg.clone();
                    let b_c = b_bg.clone();
                    let comm_c = Arc::clone(&comm_bg);
                    let find_c = Arc::clone(&find_bg);
                    let stop_c = Arc::clone(&stop_bg);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    find_c.fetch_add(1, Ordering::AcqRel);
                                    w.write_i16(0);
                                    w.write_i32(99);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(unreachable_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let cur = comm_c
                                        .lock()
                                        .unwrap()
                                        .get(&pidx)
                                        .copied()
                                        .unwrap_or(-1);
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(1);
                                    w.write_i64(1);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if fetch_off == 0 {
                                        Some(&b_c)
                                    } else {
                                        None
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    comm_c.lock().unwrap().insert(pidx, off);
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let dir = TempDirGuard::new("coord_unreachable_fallback");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(StreamSourceDef {
        source_id: "fallback_coord_src".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![boot_addr],
            topic,
            partitions: vec![0],
            consumer_group: "cg-fallback".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();

    let summary = db.poll_stream_sources_once().unwrap();
    assert!(
        summary.errors.is_empty(),
        "unreachable advertised coordinator must fall back to bootstrap without error: {:?}",
        summary.errors
    );
    assert_eq!(summary.spans_ingested, 1);
    assert!(find_calls.load(Ordering::Acquire) >= 1);
    assert_eq!(committed.lock().unwrap().get(&0), Some(&1));

    let cnt = db.query("SELECT COUNT(*) FROM spans WHERE name = 'fallback_coord_span'").unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(1));

    stop.store(true, Ordering::Release);
    broker_thread.join().unwrap();
}

fn spawn_serve_shard_private_brokers(dir: &std::path::Path, name: &str) -> (ChildGuard, String) {
    let data = dir.join(name);
    fs::create_dir_all(&data).unwrap();
    let addr = format!("127.0.0.1:{}", free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--bind",
            &addr,
            "--allow-private-stream-brokers",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve shard");
    wait_ready(&addr);
    (ChildGuard(child), addr)
}

fn spawn_static_coordinator(shards: &[String]) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let spec = shards
        .iter()
        .enumerate()
        .map(|(i, a)| format!("{i}=http://{a}"))
        .collect::<Vec<_>>()
        .join(",");
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["coordinator", "--bind", &addr, "--shards", &spec])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    wait_ready(&addr);
    (ChildGuard(child), addr)
}

fn spawn_concurrent_mock_kafka(state: Arc<MockKafkaState>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !state.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&state);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        while !st.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(local_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let cur = st
                                        .committed
                                        .lock()
                                        .unwrap()
                                        .get(&pidx)
                                        .copied()
                                        .unwrap_or(-1);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();

                                    let mut rec_bytes = Vec::new();
                                    let mut hwm = 0i64;
                                    if let Some(batches) =
                                        st.part_batches.lock().unwrap().get(&pidx)
                                    {
                                        for (base_off, b, end_off) in batches {
                                            hwm = hwm.max(*end_off);
                                            if *base_off >= fetch_off {
                                                rec_bytes.extend_from_slice(b);
                                            }
                                        }
                                    }
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(hwm);
                                    w.write_i64(hwm);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if rec_bytes.is_empty() {
                                        None
                                    } else {
                                        Some(&rec_bytes)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    st.committed.lock().unwrap().insert(pidx, off);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => {}
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                            let _ = sock.flush();
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (addr, handle)
}

fn push_single_span_kafka_messages(
    state: &MockKafkaState,
    start_offset: i64,
    count: usize,
    prefix: &str,
) {
    let chunk_size = 100usize;
    let mut off = start_offset;
    let mut created = 0usize;
    let mut guard = state.part_batches.lock().unwrap();
    let list = guard.entry(0).or_default();
    while created < count {
        let take = (count - created).min(chunk_size);
        let mut recs = Vec::with_capacity(take);
        for i in 0..take {
            let seq = created + i;
            let tid = TraceId::new_random().to_hex();
            let sid = SpanId::new_random().to_hex();
            let payload = format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{prefix}_{seq}"}}"#
            );
            recs.push(KafkaProduceRecord {
                key: None,
                value: Some(payload.into_bytes()),
                timestamp_ms: Some(1_700_000_000_000 + off),
                headers: Vec::new(),
            });
        }
        let batch = encode_record_batch_v2_with_codec(off, &recs, 0).unwrap();
        let end_off = off + take as i64;
        list.push((off, batch, end_off));
        off = end_off;
        created += take;
    }
}

fn wait_source_next_offset(addr: &str, source_id: &str, expected: i64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (st, body) = send_http(addr, "GET", "/api/v1/streaming/sources", b"");
        if st == 200
            && let Ok(v) = json::parse(&body)
            && let Some(arr) = v.get("sources").and_then(JsonValue::as_array)
            && let Some(src) = arr
                .iter()
                .find(|s| s.get("source_id").and_then(JsonValue::as_str) == Some(source_id))
            && let Some(parts) = src.get("partition_status").and_then(JsonValue::as_array)
            && parts.iter().any(|p| {
                p.get("partition").and_then(JsonValue::as_i64) == Some(0)
                    && p.get("next_offset").and_then(JsonValue::as_i64) == Some(expected)
            })
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let (st, body) = send_http(addr, "GET", "/api/v1/streaming/sources", b"");
    panic!(
        "timed out waiting for source {source_id} on {addr} to reach next_offset={expected}; last ({st}): {body}"
    );
}

#[test]
fn two_shard_coordinator_refuses_stream_sources() {
    let dir = TempDirGuard::new("coord_refuses_sources");
    let (_s0, a0) = spawn_serve_shard_private_brokers(&dir.0, "s0");
    let (_s1, a1) = spawn_serve_shard_private_brokers(&dir.0, "s1");
    let (_coord, coord_addr) = spawn_static_coordinator(&[a0.clone(), a1.clone()]);

    let kafka_state = Arc::new(MockKafkaState {
        topic: "cluster-refuse-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&kafka_state, 0, 1_000, "refused_span");
    let (kafka_addr, kafka_thread) = spawn_concurrent_mock_kafka(Arc::clone(&kafka_state));

    let kafka_body = format!(
        r#"{{"source_id":"k_cluster","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{kafka_addr}"],"topic":"cluster-refuse-topic","partitions":[0],"consumer_group":"cg-refuse"}}}}"#
    );
    let (st_k, resp_k) = send_http(
        &coord_addr,
        "POST",
        "/api/v1/streaming/sources",
        kafka_body.as_bytes(),
    );
    assert_eq!(
        st_k, 501,
        "multi-shard coordinator must refuse Kafka source registration with 501, got {st_k}: {resp_k}"
    );
    assert!(
        resp_k.contains("/v1/traces") && resp_k.contains("refused"),
        "501 body must explain refusal and ingest API: {resp_k}"
    );

    let nats_port = free_port();
    let nats_body = format!(
        r#"{{"source_id":"n_cluster","tenant_id":"t1","payload_format":"auto","kind":{{"type":"nats_jetstream","addr":"127.0.0.1:{nats_port}","stream":"TRACES","consumer":"c1"}}}}"#
    );
    let (st_n, resp_n) = send_http(
        &coord_addr,
        "POST",
        "/api/v1/streaming/sources",
        nats_body.as_bytes(),
    );
    assert_eq!(
        st_n, 501,
        "multi-shard coordinator must refuse NATS source registration with 501, got {st_n}: {resp_n}"
    );

    thread::sleep(Duration::from_millis(500));
    for shard_addr in [&a0, &a1] {
        let (st, body) = send_http(shard_addr, "GET", "/api/v1/streaming/sources", b"");
        assert_eq!(st, 200, "GET sources on shard {shard_addr} failed: {body}");
        let v = json::parse(&body).unwrap();
        assert_eq!(v.get("count").and_then(JsonValue::as_i64), Some(0));
        assert!(v.get("sources").and_then(JsonValue::as_array).unwrap().is_empty());
        assert_eq!(sql_count_spans(shard_addr), 0);
    }
    assert_eq!(sql_count_spans(&coord_addr), 0);

    kafka_state.stop.store(true, Ordering::Release);
    kafka_thread.join().unwrap();
}

#[test]
fn leftover_stream_sources_are_listed_and_stopped_across_shards() {
    let dir = TempDirGuard::new("leftover_sources");
    let (_s0, a0) = spawn_serve_shard_private_brokers(&dir.0, "s0");
    let (_s1, a1) = spawn_serve_shard_private_brokers(&dir.0, "s1");
    let (_coord, coord_addr) = spawn_static_coordinator(&[a0.clone(), a1.clone()]);

    let kafka_state = Arc::new(MockKafkaState {
        topic: "cluster-leftover-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&kafka_state, 0, 1, "warmup");
    let (kafka_addr, kafka_thread) = spawn_concurrent_mock_kafka(Arc::clone(&kafka_state));

    let reg_body = format!(
        r#"{{"source_id":"k_leftover","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{kafka_addr}"],"topic":"cluster-leftover-topic","partitions":[0],"consumer_group":"cg-leftover"}}}}"#
    );

    // Register directly on shard 0 and wait for warm-up checkpoint.
    let (st0, b0) = send_http(&a0, "POST", "/api/v1/streaming/sources", reg_body.as_bytes());
    assert_eq!(st0, 201, "direct register on shard 0 failed: {b0}");
    wait_source_next_offset(&a0, "k_leftover", 1);

    // Clear broker committed offsets so shard 1 also starts at offset 0 and builds its own checkpoint.
    kafka_state.committed.lock().unwrap().clear();
    let (st1, b1) = send_http(&a1, "POST", "/api/v1/streaming/sources", reg_body.as_bytes());
    assert_eq!(st1, 201, "direct register on shard 1 failed: {b1}");
    wait_source_next_offset(&a1, "k_leftover", 1);

    // Publish 1,000 single-span messages: both shards consume all 1,000, so coordinator counts 2,000 new.
    push_single_span_kafka_messages(&kafka_state, 1, 1_000, "steady");
    wait_source_next_offset(&a0, "k_leftover", 1_001);
    wait_source_next_offset(&a1, "k_leftover", 1_001);
    assert_eq!(sql_count_spans(&a0), 1_001);
    assert_eq!(sql_count_spans(&a1), 1_001);
    assert_eq!(sql_count_spans(&coord_addr), 2_002);

    // Coordinator GET /api/v1/streaming/sources lists both shards with shard_id and summed count.
    let (st_list, list_body) = send_http(&coord_addr, "GET", "/api/v1/streaming/sources", b"");
    assert_eq!(st_list, 200, "coordinator GET sources failed: {list_body}");
    let list_json = json::parse(&list_body).unwrap();
    assert_eq!(
        list_json.get("count").and_then(JsonValue::as_i64),
        Some(2),
        "expected both shard entries in coordinator list: {list_body}"
    );
    let listed = list_json.get("sources").and_then(JsonValue::as_array).unwrap();
    assert_eq!(listed.len(), 2, "expected 2 entries: {list_body}");
    let shard_ids: Vec<i64> = listed
        .iter()
        .map(|s| s.get("shard_id").and_then(JsonValue::as_i64).unwrap_or(-1))
        .collect();
    assert_eq!(shard_ids, vec![0, 1], "entries must carry shard_id in order: {list_body}");

    // Delete on shard 0 directly, then delete through coordinator: must still visit shard 1 and return 200.
    let (st_d0, b_d0) = send_http(&a0, "DELETE", "/api/v1/streaming/sources/k_leftover", b"");
    assert_eq!(st_d0, 200, "direct delete on shard 0 failed: {b_d0}");

    let (st_dc, b_dc) = send_http(
        &coord_addr,
        "DELETE",
        "/api/v1/streaming/sources/k_leftover",
        b"",
    );
    assert_eq!(
        st_dc, 200,
        "coordinator DELETE must reach shard 1 after shard 0 returns 404: {b_dc}"
    );
    let del_json = json::parse(&b_dc).unwrap();
    assert_eq!(del_json.get("dropped").and_then(JsonValue::as_bool), Some(true));

    // Confirm no sources remain and publishing 100 more messages stores zero new rows.
    let (st_empty, empty_body) = send_http(&coord_addr, "GET", "/api/v1/streaming/sources", b"");
    assert_eq!(st_empty, 200, "{empty_body}");
    assert_eq!(
        json::parse(&empty_body)
            .unwrap()
            .get("count")
            .and_then(JsonValue::as_i64),
        Some(0)
    );
    thread::sleep(Duration::from_secs(1));
    push_single_span_kafka_messages(&kafka_state, 1_001, 100, "after_delete");
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        sql_count_spans(&coord_addr),
        2_002,
        "no shard may consume new messages after coordinator DELETE"
    );

    kafka_state.stop.store(true, Ordering::Release);
    kafka_thread.join().unwrap();
}

#[test]
fn stream_source_pause_and_single_shard_still_work() {
    let dir = TempDirGuard::new("pause_and_single_shard");

    // Part A: single-shard coordinator still registers, consumes, lists, and deletes sources.
    let (_single_s0, single_a0) = spawn_serve_shard_private_brokers(&dir.0, "single_s0");
    let (_single_c, single_coord) = spawn_static_coordinator(std::slice::from_ref(&single_a0));

    let single_kafka = Arc::new(MockKafkaState {
        topic: "single-shard-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&single_kafka, 0, 5, "single_span");
    let (single_kafka_addr, single_kafka_thread) =
        spawn_concurrent_mock_kafka(Arc::clone(&single_kafka));

    let single_reg = format!(
        r#"{{"source_id":"k_single","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{single_kafka_addr}"],"topic":"single-shard-topic","partitions":[0],"consumer_group":"cg-single"}}}}"#
    );
    let (st_reg, b_reg) = send_http(
        &single_coord,
        "POST",
        "/api/v1/streaming/sources",
        single_reg.as_bytes(),
    );
    assert_eq!(st_reg, 201, "single-shard coordinator must register source: {b_reg}");
    wait_source_next_offset(&single_coord, "k_single", 5);
    assert_eq!(sql_count_spans(&single_coord), 5);
    let (st_del, b_del) = send_http(
        &single_coord,
        "DELETE",
        "/api/v1/streaming/sources/k_single",
        b"",
    );
    assert_eq!(st_del, 200, "single-shard DELETE failed: {b_del}");
    single_kafka.stop.store(true, Ordering::Release);
    single_kafka_thread.join().unwrap();

    // Part B: two-shard coordinator still allows pausing a leftover source with enabled:false.
    let (_s0, a0) = spawn_serve_shard_private_brokers(&dir.0, "two_s0");
    let (_s1, a1) = spawn_serve_shard_private_brokers(&dir.0, "two_s1");
    let (_two_c, two_coord) = spawn_static_coordinator(&[a0.clone(), a1.clone()]);

    let pause_kafka = Arc::new(MockKafkaState {
        topic: "pause-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&pause_kafka, 0, 2, "before_pause");
    let (pause_kafka_addr, pause_kafka_thread) =
        spawn_concurrent_mock_kafka(Arc::clone(&pause_kafka));

    let enabled_body = format!(
        r#"{{"source_id":"k_pause","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{pause_kafka_addr}"],"topic":"pause-topic","partitions":[0],"consumer_group":"cg-pause"}}}}"#
    );
    let paused_body = format!(
        r#"{{"source_id":"k_pause","tenant_id":"t1","enabled":false,"payload_format":"auto","kind":{{"type":"kafka","brokers":["{pause_kafka_addr}"],"topic":"pause-topic","partitions":[0],"consumer_group":"cg-pause"}}}}"#
    );

    let (st0, b0) = send_http(&a0, "POST", "/api/v1/streaming/sources", enabled_body.as_bytes());
    assert_eq!(st0, 201, "{b0}");
    wait_source_next_offset(&a0, "k_pause", 2);
    pause_kafka.committed.lock().unwrap().clear();
    let (st1, b1) = send_http(&a1, "POST", "/api/v1/streaming/sources", enabled_body.as_bytes());
    assert_eq!(st1, 201, "{b1}");
    wait_source_next_offset(&a1, "k_pause", 2);

    // Pause through the two-shard coordinator using enabled:false.
    let (st_p, b_p) = send_http(
        &two_coord,
        "POST",
        "/api/v1/streaming/sources",
        paused_body.as_bytes(),
    );
    assert_eq!(
        st_p, 201,
        "pausing with enabled:false through two-shard coordinator must succeed: {b_p}"
    );

    let count_before = sql_count_spans(&two_coord);
    thread::sleep(Duration::from_secs(1));
    push_single_span_kafka_messages(&pause_kafka, 2, 50, "after_pause");
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        sql_count_spans(&two_coord),
        count_before,
        "paused sources must not consume new messages"
    );

    pause_kafka.stop.store(true, Ordering::Release);
    pause_kafka_thread.join().unwrap();
}
