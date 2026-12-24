//! End-to-end verification that online shard rebalance refuses `--stateless-s3` shards cleanly
//! before cutover without losing spans or scores, across both homogeneous current-version clusters
//! and mixed-version clusters where a legacy shard returns an empty page on `/shard/export`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!(
        "tdb_stateless_rebal_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_bytes.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write headers");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).expect("write body");
    }
    stream.flush().expect("flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response separator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("parse HTTP status");
    let body_str = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, body_str)
}

fn sql_scalar_u64(addr: &str, sql: &str) -> u64 {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(m).to_canonical_string();
    let (st, resp) = http_req(addr, "POST", "/api/v1/query", &[], Some(body.as_bytes()));
    assert_eq!(st, 200, "SQL `{sql}` failed HTTP {st}: {resp}");
    let v = json::parse(&resp).expect("parse SQL json");
    let cols = v
        .get("columns")
        .and_then(|c| c.as_array())
        .expect("columns");
    let col0 = cols[0].as_str().expect("col0");
    let row0 = &v.get("rows").and_then(|r| r.as_array()).expect("rows")[0];
    let cell = row0
        .as_object()
        .and_then(|o| o.get(col0))
        .or_else(|| row0.as_array().and_then(|a| a.first()))
        .expect("scalar cell");
    cell.as_u64()
        .or_else(|| cell.as_f64().map(|f| f.round() as u64))
        .expect("numeric scalar")
}

fn deterministic_trace_id(i: u64) -> String {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&0x5333_5245_4241_4c00u64.to_be_bytes());
    bytes[8..].copy_from_slice(&(i + 1).to_be_bytes());
    TraceId(bytes).to_hex()
}

fn open_stateless_shard(dir: &TempDir, prefix: &str, api_keys: Vec<String>) -> TrajectDb {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new(prefix, dir.0.join(prefix)).with_manifest_poll_ttl_ms(0);
    let mut db_cfg =
        DbConfig::new(dir.0.join(format!("{prefix}_local"))).with_stateless_s3(store, s3_cfg);
    db_cfg.api_keys = api_keys;
    TrajectDb::open(db_cfg).expect("open stateless s3 shard")
}

struct LegacyStatelessStub {
    addr: String,
    stop: Arc<AtomicBool>,
    export_calls: Arc<AtomicUsize>,
    doctor_calls: Arc<AtomicUsize>,
    prune_calls: Arc<AtomicUsize>,
    import_calls: Arc<AtomicUsize>,
    flush_calls: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for LegacyStatelessStub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Mock shard replicating a legacy stateless S3 release whose `GET /api/v1/internal/shard/export`
/// returns HTTP 200 with an empty span page while `GET /api/v1/admin/doctor` reports
/// `"stateless_s3": true`.
fn spawn_legacy_stateless_s3_stub() -> LegacyStatelessStub {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind legacy stub");
    let addr = listener.local_addr().expect("stub addr").to_string();
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    let export_calls = Arc::new(AtomicUsize::new(0));
    let doctor_calls = Arc::new(AtomicUsize::new(0));
    let prune_calls = Arc::new(AtomicUsize::new(0));
    let import_calls = Arc::new(AtomicUsize::new(0));
    let flush_calls = Arc::new(AtomicUsize::new(0));
    let exp_t = export_calls.clone();
    let doc_t = doctor_calls.clone();
    let pru_t = prune_calls.clone();
    let imp_t = import_calls.clone();
    let flu_t = flush_calls.clone();

    let handle = thread::spawn(move || {
        while !stop_t.load(Ordering::Acquire) {
            let Ok((mut s, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(p + 4);
                        }
                    }
                }
            };
            let Some(head_end) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..head_end]);
            let req_line = head.lines().next().unwrap_or("");
            let path = req_line.split_whitespace().nth(1).unwrap_or("/");
            let (code, reply) = if path.starts_with("/healthz") || path.starts_with("/health") {
                (200u16, r#"{"status":"ok","engine":"trajectdb"}"#)
            } else if path.starts_with("/api/v1/internal/shard/export?")
                || path == "/api/v1/internal/shard/export"
            {
                exp_t.fetch_add(1, Ordering::AcqRel);
                (200u16, r#"{"count":0,"spans":[]}"#)
            } else if path.starts_with("/api/v1/admin/doctor") {
                doc_t.fetch_add(1, Ordering::AcqRel);
                (
                    200u16,
                    r#"{"version":"1.13.2","stateless_s3":true,"databases":["default"]}"#,
                )
            } else if path.starts_with("/api/v1/internal/shard/prune_traces") {
                pru_t.fetch_add(1, Ordering::AcqRel);
                (200u16, r#"{"pruned_traces":0,"pruned_scores":0,"pruned_aux":0}"#)
            } else if path.starts_with("/api/v1/internal/shard/import") {
                imp_t.fetch_add(1, Ordering::AcqRel);
                (200u16, r#"{"ingested":0}"#)
            } else if path.starts_with("/api/v1/admin/flush") {
                flu_t.fetch_add(1, Ordering::AcqRel);
                (200u16, r#"{"status":"flushed"}"#)
            } else {
                (200u16, r#"{"ok":true}"#)
            };
            let resp = format!(
                "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    LegacyStatelessStub {
        addr,
        stop,
        export_calls,
        doctor_calls,
        prune_calls,
        import_calls,
        flush_calls,
        handle: Some(handle),
    }
}

#[test]
fn stateless_s3_direct_shard_export_and_prune_return_501_and_preserve_auth() {
    let dir = temp_dir("direct_http");
    let admin_key = "stateless-admin-key";
    let db = open_stateless_shard(&dir, "direct-shard", vec![admin_key.into()]);
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn stateless shard");
    let auth_hdr = [("Authorization", "Bearer stateless-admin-key")];

    let tid = deterministic_trace_id(7);
    let ingest_body = format!(
        r#"[{{"trace_id":"{tid}","span_id":"0000000000000001","name":"root","kind":"INTERNAL","start_ns":1760000000000000000,"end_ns":1760000000000001000}}]"#
    );
    let (st, resp) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/spans/batch",
        &auth_hdr,
        Some(ingest_body.as_bytes()),
    );
    assert!((200..300).contains(&st), "ingest failed HTTP {st}: {resp}");

    // Direct engine export fails closed on stateless S3.
    let eng_err = db
        .export_hydrated_spans_page(0, 100)
        .expect_err("engine export must reject stateless S3");
    assert!(
        eng_err.to_string().contains("stateless S3"),
        "unexpected engine error: {eng_err}"
    );

    // Unauthenticated call still fails with 401 before checking storage mode.
    let (st_unauth, _) = http_req(&srv.addr, "GET", "/api/v1/internal/shard/export", &[], None);
    assert_eq!(st_unauth, 401);

    // Authorized admin call receives HTTP 501 with clear error message.
    let (st_exp, body_exp) = http_req(
        &srv.addr,
        "GET",
        "/api/v1/internal/shard/export?offset=0&limit=10",
        &auth_hdr,
        None,
    );
    assert_eq!(
        st_exp, 501,
        "expected 501 from shard/export, got {st_exp}: {body_exp}"
    );
    assert!(
        body_exp.contains("stateless S3"),
        "expected clear stateless S3 message: {body_exp}"
    );

    // Direct prune_traces on a stateless S3 shard also returns 501 and deletes zero spans.
    let prune_body = format!(r#"{{"trace_ids":["{tid}"],"prune_scores":true}}"#);
    let (st_prune, body_prune) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/internal/shard/prune_traces",
        &auth_hdr,
        Some(prune_body.as_bytes()),
    );
    assert_eq!(
        st_prune, 501,
        "expected 501 from shard/prune_traces, got {st_prune}: {body_prune}"
    );

    // Ingested span remains intact and readable.
    let (st_get, body_get) = http_req(
        &srv.addr,
        "GET",
        &format!("/api/v1/traces/{tid}"),
        &auth_hdr,
        None,
    );
    assert_eq!(st_get, 200, "trace must remain readable: {body_get}");
    assert!(body_get.contains(&tid));
}

#[test]
fn stateless_s3_cluster_rebalance_refused_preserving_all_200_traces_and_100_scores() {
    let dir = temp_dir("cluster_200");
    let db0 = open_stateless_shard(&dir, "shard-0", Vec::new());
    let db1 = open_stateless_shard(&dir, "shard-1", Vec::new());
    let db2 = open_stateless_shard(&dir, "shard-2", Vec::new());
    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).expect("spawn shard 0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).expect("spawn shard 1");
    let srv2 = spawn_server(db2, "127.0.0.1:0", 2).expect("spawn shard 2");

    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coordinator");

    // Ingest 200 traces (1 span each) and scores on 100 of them through the coordinator.
    let mut trace_ids = Vec::with_capacity(200);
    let mut span_batch = Vec::with_capacity(200);
    for i in 0..200u64 {
        let tid = deterministic_trace_id(i);
        trace_ids.push(tid.clone());
        span_batch.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"op-{i}","kind":"INTERNAL","start_ns":{},"end_ns":{}}}"#,
            i + 1,
            1_760_000_000_000_000_000u64 + i * 1_000,
            1_760_000_000_000_000_500u64 + i * 1_000,
        ));
    }
    let spans_payload = format!("[{}]", span_batch.join(","));
    let (st_ing, body_ing) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(spans_payload.as_bytes()),
    );
    assert!((200..300).contains(&st_ing), "span ingest failed HTTP {st_ing}: {body_ing}");

    let mut score_batch = Vec::with_capacity(100);
    for (i, tid) in trace_ids.iter().take(100).enumerate() {
        score_batch.push(format!(
            r#"{{"score_id":"sc-{i}","trace_id":"{tid}","name":"accuracy","value_num":0.9,"source":"HEURISTIC"}}"#
        ));
    }
    let scores_payload = format!("[{}]", score_batch.join(","));
    let (st_sc, body_sc) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/scores",
        &[],
        Some(scores_payload.as_bytes()),
    );
    assert!((200..300).contains(&st_sc), "score ingest failed HTTP {st_sc}: {body_sc}");

    // Confirm both shards hold traces and coordinator sees all 200 traces & 100 scores.
    assert_eq!(sql_scalar_u64(&coord.addr, "SELECT COUNT(*) FROM spans"), 200);
    assert_eq!(sql_scalar_u64(&coord.addr, "SELECT COUNT(*) FROM scores"), 100);
    let s0_before = sql_scalar_u64(&srv0.addr, "SELECT COUNT(*) FROM spans");
    let s1_before = sql_scalar_u64(&srv1.addr, "SELECT COUNT(*) FROM spans");
    assert_eq!(s0_before + s1_before, 200);
    assert!(s0_before > 0 && s1_before > 0, "expected traces on both shards");

    // Attempt rebalance with both prune_source=true and prune_source=false.
    for prune_source in [true, false] {
        let rebal_body = format!(
            r#"{{"shard_id":2,"endpoints":["http://{}"],"prune_source":{prune_source}}}"#,
            srv2.addr
        );
        let (st_r, body_r) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(rebal_body.as_bytes()),
        );
        assert_eq!(
            st_r, 501,
            "rebalance (prune_source={prune_source}) must be refused with 501, got {st_r}: {body_r}"
        );

        // No migration state or ring cutover occurred.
        let (st_stat, body_stat) =
            http_req(&coord.addr, "GET", "/api/v1/cluster/rebalance/status", &[], None);
        assert_eq!(st_stat, 200, "rebalance status failed: {body_stat}");
        assert!(
            body_stat.contains(r#""phase":"IDLE""#),
            "rebalance status must stay IDLE after refusal (prune_source={prune_source}): {body_stat}"
        );
        let (st_topo, body_topo) =
            http_req(&coord.addr, "GET", "/api/v1/cluster/topology", &[], None);
        assert_eq!(st_topo, 200, "topology failed: {body_topo}");
        assert!(
            !body_topo.contains(&srv2.addr),
            "target shard must not be added to cluster topology: {body_topo}"
        );

        // Zero spans or scores deleted; all 200 traces still readable through the coordinator.
        assert_eq!(sql_scalar_u64(&coord.addr, "SELECT COUNT(*) FROM spans"), 200);
        assert_eq!(sql_scalar_u64(&coord.addr, "SELECT COUNT(*) FROM scores"), 100);
        assert_eq!(sql_scalar_u64(&srv0.addr, "SELECT COUNT(*) FROM spans"), s0_before);
        assert_eq!(sql_scalar_u64(&srv1.addr, "SELECT COUNT(*) FROM spans"), s1_before);
        assert_eq!(sql_scalar_u64(&srv2.addr, "SELECT COUNT(*) FROM spans"), 0);
        for tid in &trace_ids {
            let (st_t, body_t) = http_req(
                &coord.addr,
                "GET",
                &format!("/api/v1/traces/{tid}"),
                &[],
                None,
            );
            assert_eq!(
                st_t, 200,
                "trace {tid} must remain readable after refused rebalance (prune_source={prune_source}): {body_t}"
            );
        }
    }
}

#[test]
fn mixed_version_legacy_stateless_s3_second_source_and_target_refused_before_state_change() {
    let dir = temp_dir("mixed_version");
    let db0 = TrajectDb::open(DbConfig::new(dir.0.join("local0"))).expect("open local0");
    let db_local1 = TrajectDb::open(DbConfig::new(dir.0.join("local1"))).expect("open local1");
    let db_target = TrajectDb::open(DbConfig::new(dir.0.join("target"))).expect("open target");
    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).expect("spawn local0");
    let srv_local1 = spawn_server(db_local1, "127.0.0.1:0", 2).expect("spawn local1");
    let srv_target = spawn_server(db_target, "127.0.0.1:0", 2).expect("spawn target");

    // Part A: Shard 0 is a normal local shard, Shard 1 (second source!) is a legacy stateless S3
    // shard that returns 200 [] on /shard/export and stateless_s3=true on /api/v1/admin/doctor.
    let legacy_src1 = spawn_legacy_stateless_s3_stub();
    let spec_a = format!("0=http://{},1=http://{}", srv0.addr, legacy_src1.addr);
    let coord_a = spawn_coordinator_with_config(
        parse_shard_spec(&spec_a).expect("parse ring A"),
        CoordinatorConfig::new("127.0.0.1:0"),
    )
    .expect("spawn coord A");

    for prune_source in [true, false] {
        let rebal_body = format!(
            r#"{{"shard_id":2,"endpoints":["http://{}"],"prune_source":{prune_source}}}"#,
            srv_target.addr
        );
        let (st, body) = http_req(
            &coord_a.addr,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(rebal_body.as_bytes()),
        );
        assert_eq!(
            st, 501,
            "legacy stateless S3 second source must be refused with 501 (prune_source={prune_source}), got {st}: {body}"
        );
        assert!(
            body.contains("source shard 1") && body.contains("stateless"),
            "error should identify source shard 1 stateless S3 mode: {body}"
        );
        let (st_stat, body_stat) =
            http_req(&coord_a.addr, "GET", "/api/v1/cluster/rebalance/status", &[], None);
        assert_eq!(st_stat, 200);
        assert!(
            body_stat.contains(r#""phase":"IDLE""#),
            "coordinator migration state must remain untouched: {body_stat}"
        );
        let (st_topo, body_topo) =
            http_req(&coord_a.addr, "GET", "/api/v1/cluster/topology", &[], None);
        assert_eq!(st_topo, 200);
        assert!(!body_topo.contains(&srv_target.addr));
    }
    assert!(
        legacy_src1.export_calls.load(Ordering::Acquire) >= 2,
        "coordinator must probe /shard/export on source shard 1"
    );
    assert!(
        legacy_src1.doctor_calls.load(Ordering::Acquire) >= 2,
        "coordinator must probe /api/v1/admin/doctor on source shard 1"
    );
    assert_eq!(legacy_src1.prune_calls.load(Ordering::Acquire), 0);
    assert_eq!(legacy_src1.import_calls.load(Ordering::Acquire), 0);
    assert_eq!(legacy_src1.flush_calls.load(Ordering::Acquire), 0);

    // Part B: Both source shards are normal local shards, target shard 2 is a legacy stateless S3
    // shard returning 200 [] on /shard/export and stateless_s3=true on /api/v1/admin/doctor.
    let legacy_target = spawn_legacy_stateless_s3_stub();
    let spec_b = format!("0=http://{},1=http://{}", srv0.addr, srv_local1.addr);
    let coord_b = spawn_coordinator_with_config(
        parse_shard_spec(&spec_b).expect("parse ring B"),
        CoordinatorConfig::new("127.0.0.1:0"),
    )
    .expect("spawn coord B");

    let rebal_body_b = format!(
        r#"{{"shard_id":2,"endpoints":["http://{}"],"prune_source":true}}"#,
        legacy_target.addr
    );
    let (st_b, body_b) = http_req(
        &coord_b.addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(rebal_body_b.as_bytes()),
    );
    assert_eq!(
        st_b, 501,
        "legacy stateless S3 target must be refused with 501, got {st_b}: {body_b}"
    );
    assert!(
        body_b.contains("target shard 2") && body_b.contains("stateless"),
        "error should identify target shard 2 stateless S3 mode: {body_b}"
    );
    let (_, body_stat_b) =
        http_req(&coord_b.addr, "GET", "/api/v1/cluster/rebalance/status", &[], None);
    assert!(
        body_stat_b.contains(r#""phase":"IDLE""#),
        "migration state must stay IDLE when target is stateless S3: {body_stat_b}"
    );
    assert!(legacy_target.doctor_calls.load(Ordering::Acquire) >= 1);
    assert_eq!(legacy_target.import_calls.load(Ordering::Acquire), 0);
    assert_eq!(legacy_target.flush_calls.load(Ordering::Acquire), 0);
}

#[test]
fn automatic_split_refuses_stateless_s3_shards() {
    let dir = temp_dir("auto_split_stateless");
    let db0 = open_stateless_shard(&dir, "auto-s0", Vec::new());
    let db1 = open_stateless_shard(&dir, "auto-s1", Vec::new());
    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).expect("spawn auto s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).expect("spawn auto s1");

    let seed = parse_shard_spec(&format!("0=http://{}", srv0.addr)).expect("seed ring");
    let state_dir = dir.0.join("coord_state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(state_dir);
    let spare_url = format!("http://{}", srv1.addr);
    let (cfg, ring) = cfg
        .configure_automatic_split(seed, Some(&spare_url), Some(10), None)
        .expect("configure automatic split");
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    let tid = deterministic_trace_id(999);
    let ingest_body = format!(
        r#"[{{"trace_id":"{tid}","span_id":"0000000000000001","name":"op","kind":"INTERNAL","start_ns":1760000000000000000,"end_ns":1760000000000001000}}]"#
    );
    let (st_ing, body_ing) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(ingest_body.as_bytes()),
    );
    assert!((200..300).contains(&st_ing), "ingest failed HTTP {st_ing}: {body_ing}");

    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":["{spare_url}"],"prune_source":true}}"#
    );
    let (st_r, body_r) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(rebal_body.as_bytes()),
    );
    assert!(
        st_r >= 400,
        "automatic split must refuse stateless S3 shards, got {st_r}: {body_r}"
    );
    assert!(
        body_r.contains("stateless"),
        "expected stateless S3 refusal message, got: {body_r}"
    );
    assert_eq!(sql_scalar_u64(&coord.addr, "SELECT COUNT(*) FROM spans"), 1);
}
