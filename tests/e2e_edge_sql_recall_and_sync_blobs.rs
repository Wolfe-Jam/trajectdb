//! E2E regressions for Edge SQL grouped `ORDER BY`, Edge text recall past many invalidated
//! versions, and `POST /api/v1/edge/sync` blob/Merkle payload resolution & atomicity.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, c_char};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, TrajectEdgeDb};
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str, traject_edge_last_error,
    traject_edge_open,
};
use trajectdb::model::ids::TraceId;
use trajectdb::model::span::Span;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_pack_{tag}_{}_{seq}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open temp db");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(120)))
        .expect("write timeout");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("http write");
    stream.flush().expect("http flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("http read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

fn http_get_status(addr: &str, path: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("http write");
    stream.flush().expect("http flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("http read");
    let text = String::from_utf8_lossy(&raw);
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

fn c_abi_call(
    handle: *mut trajectdb::edge_abi::TrajectEdgeHandle,
    op_json: &str,
) -> Result<JsonValue, String> {
    let ptr = unsafe {
        traject_edge_exec_json(handle, op_json.as_ptr() as *const c_char, op_json.len())
    };
    if ptr.is_null() {
        let err = unsafe {
            let e = traject_edge_last_error();
            if e.is_null() {
                "unknown error".to_string()
            } else {
                CStr::from_ptr(e).to_string_lossy().into_owned()
            }
        };
        return Err(err);
    }
    let out = unsafe { CStr::from_ptr(ptr).to_str().unwrap().to_string() };
    unsafe { traject_edge_free_str(ptr) };
    Ok(json::parse(&out).expect("valid C ABI JSON output"))
}

fn delta_to_push_json(delta: &trajectdb::edge::EdgeSyncDelta) -> JsonValue {
    let mut val = delta.to_json();
    if let JsonValue::Object(ref mut m) = val {
        m.insert("mode".into(), JsonValue::String("push".into()));
    }
    val
}

#[test]
fn edge_sql_grouped_orderby_aliased_aggregates_and_c_abi() {
    let mut db = TrajectEdgeDb::new();
    let handle = traject_edge_open();
    assert!(!handle.is_null());

    // Alphabetical group order would be "alpha" (1 row, 50ms), "mid" (2 rows, 300ms),
    // "zeta" (4 rows, 100ms).
    let fixtures: &[(&str, f64)] = &[
        ("alpha", 50.0),
        ("mid", 300.0),
        ("mid", 300.0),
        ("zeta", 100.0),
        ("zeta", 100.0),
        ("zeta", 100.0),
        ("zeta", 100.0),
    ];
    for (i, &(model, latency_ms)) in fixtures.iter().enumerate() {
        db.ingest_span(EdgeSpan {
            span_id: format!("sp-ord-{i}"),
            trace_id: "tr-ord".into(),
            name: "llm_call".into(),
            kind: "llm".into(),
            model: Some(model.into()),
            latency_ms,
            timestamp_ms: 10_000 + i as u64,
            ..Default::default()
        })
        .unwrap();

        let ingest_op = format!(
            r#"{{"op":"ingest_span","span":{{"span_id":"sp-ord-{i}","trace_id":"tr-ord","name":"llm_call","kind":"llm","model":"{model}","latency_ms":{latency_ms},"timestamp_ms":{}}}}}"#,
            10_000 + i as u64
        );
        c_abi_call(handle, &ingest_op).expect("c abi ingest_span");
    }

    let checks: &[(&str, &str)] = &[
        (
            "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY COUNT(*) DESC LIMIT 1",
            "zeta",
        ),
        (
            "SELECT model, AVG(latency_ms) AS avg_ms FROM spans GROUP BY model ORDER BY AVG(latency_ms) DESC LIMIT 1",
            "mid",
        ),
        (
            "SELECT model AS m, COUNT(*) AS n FROM spans GROUP BY model ORDER BY model DESC LIMIT 1",
            "zeta",
        ),
        (
            "SELECT model FROM spans GROUP BY model ORDER BY COUNT(*) DESC LIMIT 1",
            "zeta",
        ),
    ];

    for &(sql, expected_model) in checks {
        let qr = db.query_sql(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
        assert_eq!(qr.rows.len(), 1, "SQL: {sql}");
        assert_eq!(
            qr.rows[0][0].as_str(),
            Some(expected_model),
            "Rust query_sql mismatch for: {sql}"
        );

        let mut req = BTreeMap::new();
        req.insert("op".into(), JsonValue::String("query_sql".into()));
        req.insert("sql".into(), JsonValue::String(sql.into()));
        let abi_res = c_abi_call(handle, &JsonValue::Object(req).to_canonical_string())
            .unwrap_or_else(|e| panic!("C ABI query_sql failed ({sql}): {e}"));
        let first_cell = abi_res
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|rows| rows.first())
            .and_then(|r| r.as_array())
            .and_then(|cols| cols.first())
            .and_then(|c| c.as_str());
        assert_eq!(
            first_cell,
            Some(expected_model),
            "C ABI query_sql mismatch for: {sql}"
        );
    }

    // Unresolvable non-grouped ORDER BY key must fail explicitly rather than silently preserving
    // group-key order.
    let bad_sql =
        "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY latency_ms DESC LIMIT 1";
    assert!(db.query_sql(bad_sql).is_err(), "expected error for: {bad_sql}");
    let mut bad_req = BTreeMap::new();
    bad_req.insert("op".into(), JsonValue::String("query_sql".into()));
    bad_req.insert("sql".into(), JsonValue::String(bad_sql.into()));
    assert!(
        c_abi_call(handle, &JsonValue::Object(bad_req).to_canonical_string()).is_err(),
        "C ABI must reject unresolvable grouped ORDER BY"
    );

    unsafe { traject_edge_close(handle) };
}

#[test]
fn edge_text_recall_retains_valid_and_as_of_memories_past_invalidated_history() {
    for stale_count in [32usize, 40, 220] {
        let mut db = TrajectEdgeDb::new();
        for i in 0..stale_count {
            let id = format!("mem-stale-{i:04}");
            let t0 = (i as u64) * 1_000;
            db.remember(
                &id,
                "user-recall",
                "quantum calibration parameter",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                t0,
                0.5,
            )
            .unwrap();
            db.invalidate_memory(&id, t0 + 1_000).unwrap();
        }
        let active_t = (stale_count as u64) * 1_000;
        db.remember(
            "mem-current",
            "user-recall",
            "quantum calibration parameter active revision with longer descriptive tail",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            active_t,
            0.9,
        )
        .unwrap();

        let current = db.recall_memory(
            "user-recall",
            "quantum calibration parameter",
            None,
            None,
            5,
        );
        assert_eq!(
            current.len(),
            1,
            "stale_count={stale_count}: current memory dropped from text recall"
        );
        assert_eq!(current[0].id, "mem-current");

        let mid = stale_count / 2;
        let as_of = (mid as u64) * 1_000 + 500;
        let historical = db.recall_memory(
            "user-recall",
            "quantum calibration parameter",
            None,
            Some(as_of),
            5,
        );
        assert_eq!(
            historical.len(),
            1,
            "stale_count={stale_count}: historical as_of_ms memory dropped from text recall"
        );
        assert_eq!(historical[0].id, format!("mem-stale-{mid:04}"));

        // Control: empty query & vector-only recall remain intact.
        assert_eq!(
            db.recall_memory("user-recall", "", None, None, 5)[0].id,
            "mem-current"
        );
        assert_eq!(
            db.recall_memory("user-recall", "", Some(&[0.0, 1.0, 0.0, 0.0]), None, 5)[0].id,
            "mem-current"
        );
    }
}

fn build_rich_edge_fixture() -> (TrajectEdgeDb, String, String) {
    let mut edge = TrajectEdgeDb::new();
    let trace_id = "11223344556677889900aabbccddeeff".to_string();

    // Span 1: Multi-turn LLM conversation + output_text + attrs.
    let mut llm_attrs = BTreeMap::new();
    llm_attrs.insert("env".into(), JsonValue::String("edge-prod".into()));
    edge.ingest_messages(
        &trace_id,
        &[
            ("system".into(), "You are a concise robotics planner.".into()),
            ("user".into(), "Compute safe waypoint alpha-7.".into()),
        ],
        EdgeSpanMeta {
            span_id: Some("1000000000000001".into()),
            name: Some("plan_turn".into()),
            kind: Some("llm".into()),
            model: Some("gpt-5-mini".into()),
            status: Some("ok".into()),
            timestamp_ms: 1_765_000_000_000,
            latency_ms: 42.5,
            input_tokens: 120,
            output_tokens: 45,
            cost_usd: 0.0025,
            output_text: Some("Waypoint alpha-7 verified safe.".into()),
            attrs: llm_attrs,
            ..Default::default()
        },
    )
    .unwrap();

    // Span 2: Tool error span with tool_args, tool_result, error_message, output_text.
    edge.ingest_span(EdgeSpan {
        span_id: "1000000000000002".into(),
        trace_id: trace_id.clone(),
        parent_span_id: Some("1000000000000001".into()),
        name: "gripper_exec".into(),
        kind: "tool".into(),
        tool_name: Some("gripper_close".into()),
        tool_args: Some(r#"{"force_n":14.5,"jaw":"left"}"#.into()),
        tool_result: Some(r#"{"slip_detected":true}"#.into()),
        status: "error".into(),
        error_message: Some("torque threshold exceeded on left jaw".into()),
        timestamp_ms: 1_765_000_001_000,
        latency_ms: 18.0,
        output_text: Some("aborted grip sequence safely".into()),
        ..Default::default()
    })
    .unwrap();

    // Span 3: Multi-chunk (> 96 KiB) output_text to exercise FastCDC `blobs` recipes.
    let big_output = (0..3_000)
        .map(|i| format!("chunk-line-{i:04}-telemetry-payload-value;"))
        .collect::<String>();
    edge.ingest_span(EdgeSpan {
        span_id: "1000000000000003".into(),
        trace_id: trace_id.clone(),
        name: "telemetry_dump".into(),
        kind: "llm".into(),
        model: Some("gpt-5-mini".into()),
        status: "ok".into(),
        timestamp_ms: 1_765_000_002_000,
        latency_ms: 75.0,
        output_text: Some(big_output.clone()),
        ..Default::default()
    })
    .unwrap();

    // Memory stored via content_blob.
    edge.remember(
        "mem-edge-sync-1",
        "pilot-1",
        "Always check torque threshold before closing left jaw",
        None,
        1_765_000_000_500,
        0.95,
    )
    .unwrap();

    (edge, trace_id, big_output)
}

#[test]
fn edge_sync_delta_push_resolves_span_and_memory_blobs_equivalently_to_ndjson() {
    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    assert!(
        !delta.blobs.is_empty(),
        "fixture must exercise multi-chunk FastCDC blob recipes"
    );
    let push_body = delta_to_push_json(&delta).to_canonical_string();

    // 1. Push via POST /api/v1/edge/sync.
    let sync_tdb = TempDb::open("sync_delta");
    let http = spawn_server(sync_tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let (status, resp) = http_post_json(&http.addr, "/api/v1/edge/sync", &push_body);
    http.stop();
    assert_eq!(status, 200, "edge sync push failed: {resp}");
    let resp_json = json::parse(&resp).expect("sync response json");
    assert_eq!(resp_json.get("ingested_spans").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(resp_json.get("ingested_memories").and_then(|v| v.as_u64()), Some(1));

    // 2. Control: push direct NDJSON export to a separate server.
    let ndjson_tdb = TempDb::open("ndjson_ctrl");
    let ndjson_http = spawn_server(ndjson_tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let ndjson_lines: Vec<String> = edge.export_spans_ndjson().lines().map(str::to_string).collect();
    let ctrl_body = format!(r#"{{"mode":"push","spans":[{}]}}"#, ndjson_lines.join(","));
    let (ctrl_st, ctrl_resp) = http_post_json(&ndjson_http.addr, "/api/v1/edge/sync", &ctrl_body);
    ndjson_http.stop();
    assert_eq!(ctrl_st, 200, "control ndjson push failed: {ctrl_resp}");

    // 3. Compare hydrated spans between delta sync and direct NDJSON export.
    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut synced_spans = sync_tdb.db.get_trace_spans_hydrated(&tid).unwrap();
    let mut ctrl_spans = ndjson_tdb.db.get_trace_spans_hydrated(&tid).unwrap();
    synced_spans.sort_by_key(|s| s.span_id.to_hex());
    ctrl_spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(synced_spans.len(), 3);
    assert_eq!(ctrl_spans.len(), 3);

    for (got, want) in synced_spans.iter().zip(&ctrl_spans) {
        assert_eq!(got.span_id, want.span_id);
        assert_eq!(got.output_text, want.output_text, "output_text mismatch for {}", got.name);
        assert_eq!(
            got.status_message, want.status_message,
            "status_message mismatch for {}",
            got.name
        );
        assert_eq!(got.tool_args, want.tool_args, "tool_args mismatch for {}", got.name);
        assert_eq!(got.tool_result, want.tool_result, "tool_result mismatch for {}", got.name);
        assert_eq!(
            got.input_messages.len(),
            want.input_messages.len(),
            "input_messages len mismatch for {}",
            got.name
        );
        for (gm, wm) in got.input_messages.iter().zip(&want.input_messages) {
            assert_eq!(gm.role, wm.role);
            assert_eq!(gm.content, wm.content);
        }
        assert_eq!(got.attributes.get("env"), want.attributes.get("env"));
    }

    // Spot-check exact payloads including multi-chunk output and SQL `input` projection.
    assert_eq!(synced_spans[0].output_text, "Waypoint alpha-7 verified safe.");
    assert_eq!(synced_spans[0].input_messages.len(), 2);
    assert_eq!(synced_spans[0].input_messages[0].role, "system");
    assert_eq!(synced_spans[0].input_messages[1].content, "Compute safe waypoint alpha-7.");
    assert_eq!(
        synced_spans[1].status_message,
        "torque threshold exceeded on left jaw"
    );
    assert_eq!(synced_spans[1].tool_args, r#"{"force_n":14.5,"jaw":"left"}"#);
    assert_eq!(synced_spans[1].tool_result, r#"{"slip_detected":true}"#);
    assert_eq!(synced_spans[2].output_text, big_output);

    let sql_qr = sync_tdb
        .db
        .query("SELECT input, output_text FROM spans WHERE name = 'plan_turn'")
        .unwrap();
    assert_eq!(sql_qr.rows.len(), 1);
    assert!(
        sql_qr.rows[0][0]
            .as_str()
            .is_some_and(|s| s.contains("Compute safe waypoint alpha-7.")),
        "SQL input column must contain reconstructed prompt: {:?}",
        sql_qr.rows[0][0]
    );
    assert_eq!(
        sql_qr.rows[0][1].as_str(),
        Some("Waypoint alpha-7 verified safe.")
    );

    // 4. Verify synced memory content was resolved from `content_blob`.
    let mems = sync_tdb
        .db
        .recall_memories("torque threshold", Some("pilot-1"), None, 5)
        .unwrap();
    assert_eq!(mems.len(), 1, "synced memory must be recalled");
    assert_eq!(mems[0].1.memory_id, "mem-edge-sync-1");
    assert_eq!(
        mems[0].1.content,
        "Always check torque threshold before closing left jaw"
    );
}

#[test]
fn edge_sync_delta_push_rejects_missing_blobs_atomically_and_recovers_on_retry() {
    let (edge, trace_id, _) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let full_push = delta_to_push_json(&delta);

    let tdb = TempDb::open("sync_atomic_missing");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    // Case A: Push with spans + memories referencing missing chunks -> must reject atomically!
    let mut missing_chunks = full_push.clone();
    if let JsonValue::Object(ref mut m) = missing_chunks {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
    }
    let (st, resp) = http_post_json(
        &http.addr,
        "/api/v1/edge/sync",
        &missing_chunks.to_canonical_string(),
    );
    assert!(
        (400..500).contains(&st),
        "expected 4xx for missing blobs, got status={st} body={resp}"
    );
    assert_eq!(
        tdb.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "atomic rejection must persist 0 spans"
    );
    assert!(
        tdb.db
            .recall_memories("torque", Some("pilot-1"), None, 5)
            .unwrap()
            .is_empty(),
        "atomic rejection must persist 0 memories"
    );

    // Case B: Push with all chunks EXCEPT missing merkle_nodes for `prompt_head_hash` -> 4xx & 0 spans!
    let mut missing_nodes = full_push.clone();
    if let JsonValue::Object(ref mut m) = missing_nodes {
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
    }
    let (st_n, resp_n) = http_post_json(
        &http.addr,
        "/api/v1/edge/sync",
        &missing_nodes.to_canonical_string(),
    );
    assert!(
        (400..500).contains(&st_n),
        "expected 4xx for missing prompt_head_hash Merkle node, got status={st_n} body={resp_n}"
    );
    assert_eq!(
        tdb.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "missing prompt_head_hash must not partially commit spans"
    );

    // Case C: Retry with complete delta succeeds and persists every resolved field.
    let (st_ok, resp_ok) = http_post_json(
        &http.addr,
        "/api/v1/edge/sync",
        &full_push.to_canonical_string(),
    );
    http.stop();
    assert_eq!(st_ok, 200, "retry with full delta must succeed: {resp_ok}");
    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let spans = tdb.db.get_trace_spans_hydrated(&tid).unwrap();
    assert_eq!(spans.len(), 3);
    assert!(spans.iter().any(|s| s.output_text == "Waypoint alpha-7 verified safe."));
    assert!(spans
        .iter()
        .any(|s| s.status_message == "torque threshold exceeded on left jaw"));
}

#[test]
fn edge_sync_delta_push_resolves_stored_chunks_and_upgrades_partial_span() {
    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let full_push = delta_to_push_json(&delta);

    let tdb = TempDb::open("sync_stored_and_upgrade");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    // Seed an earlier partial/empty span with the same (trace_id, span_id) as span 2.
    let partial_span = Span::from_json(&json::parse(&format!(
        r#"{{"trace_id":"{trace_id}","span_id":"1000000000000002","name":"gripper_exec","kind":"tool","status":"error","start_ns":1765000001000000000}}"#
    )).unwrap()).unwrap();
    tdb.db.ingest_spans(vec![partial_span]).unwrap();

    // Page 1: Push ONLY chunks, blob recipes, and merkle_nodes (no spans or memories).
    let mut page1 = full_push.clone();
    if let JsonValue::Object(ref mut m) = page1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let (st1, resp1) = http_post_json(&http.addr, "/api/v1/edge/sync", &page1.to_canonical_string());
    assert_eq!(st1, 200, "page 1 (chunks+blobs+merkle_nodes) failed: {resp1}");

    // Page 2: Push ONLY spans and memories referencing blobs & Merkle nodes already stored by Page 1.
    let mut page2 = full_push.clone();
    if let JsonValue::Object(ref mut m) = page2 {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
    }
    let (st2, resp2) = http_post_json(&http.addr, "/api/v1/edge/sync", &page2.to_canonical_string());
    assert_eq!(st2, 200, "page 2 (stored-chunk resolution) failed: {resp2}");

    // Idempotent retry of Page 2 must not duplicate spans.
    let (st3, resp3) = http_post_json(&http.addr, "/api/v1/edge/sync", &page2.to_canonical_string());
    http.stop();
    assert_eq!(st3, 200, "page 2 retry failed: {resp3}");

    assert_eq!(
        tdb.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3),
        "partial span upgrade + retry must leave exactly 3 spans"
    );
    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut spans = tdb.db.get_trace_spans_hydrated(&tid).unwrap();
    spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(spans.len(), 3);
    assert_eq!(spans[0].input_messages.len(), 2);
    assert_eq!(spans[0].output_text, "Waypoint alpha-7 verified safe.");
    // Earlier partial/empty span 2 must now hold the full resolved payload!
    assert_eq!(spans[1].status_message, "torque threshold exceeded on left jaw");
    assert_eq!(spans[1].tool_args, r#"{"force_n":14.5,"jaw":"left"}"#);
    assert_eq!(spans[1].tool_result, r#"{"slip_detected":true}"#);
    assert_eq!(spans[1].output_text, "aborted grip sequence safely");
    // Multi-chunk blob recipe stored on Page 1 resolved on Page 2!
    assert_eq!(spans[2].output_text, big_output);

    let mems = tdb
        .db
        .recall_memories("torque threshold", Some("pilot-1"), None, 5)
        .unwrap();
    assert_eq!(mems.len(), 1);
    assert_eq!(
        mems[0].1.content,
        "Always check torque threshold before closing left jaw"
    );
}

#[test]
fn edge_sync_spans_only_page_rejects_unresolved_refs_atomically() {
    let (edge, _, _) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let mut spans_only = delta_to_push_json(&delta);
    if let JsonValue::Object(ref mut m) = spans_only {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }

    let tdb = TempDb::open("sync_spans_only_unresolved");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let (st, resp) = http_post_json(
        &http.addr,
        "/api/v1/edge/sync",
        &spans_only.to_canonical_string(),
    );
    http.stop();
    assert_eq!(
        st, 400,
        "spans-only page with unresolved blob/Merkle refs must return 400, got {st}: {resp}"
    );
    assert_eq!(
        tdb.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "spans-only rejection must store 0 spans"
    );
}

#[test]
fn edge_sync_large_multichunk_blob_over_4mib_and_multiturn_conversation() {
    // Part A: Multi-chunk blob > 4 MiB (~4.5 MiB) across Page 1 (chunks+blobs) and Page 2 (spans).
    let mut edge_big = TrajectEdgeDb::new();
    let big_trace = "22334455667788990011aabbccddeeff";
    let huge_output: String = (0..110_000)
        .map(|i| format!("large-blob-row-{i:06}-telemetry-segment;"))
        .collect();
    assert!(
        huge_output.len() > 4 * 1024 * 1024,
        "fixture must exceed 4 MiB single-chunk cap"
    );
    edge_big
        .ingest_span(EdgeSpan {
            span_id: "2000000000000001".into(),
            trace_id: big_trace.into(),
            name: "huge_blob_span".into(),
            kind: "llm".into(),
            status: "ok".into(),
            timestamp_ms: 1_765_010_000_000,
            output_text: Some(huge_output.clone()),
            ..Default::default()
        })
        .unwrap();
    let big_delta = edge_big.build_sync_delta(&HashSet::new(), 0);
    assert!(!big_delta.has_more, "fixture fits in one sync page");
    assert!(!big_delta.blobs.is_empty(), "must produce multi-chunk recipe");
    let big_push = delta_to_push_json(&big_delta);

    let tdb = TempDb::open("sync_big_and_multiturn");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    // Page 1: chunks + blobs only.
    let mut p1 = big_push.clone();
    if let JsonValue::Object(ref mut m) = p1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let (st1, r1) = http_post_json(&http.addr, "/api/v1/edge/sync", &p1.to_canonical_string());
    assert_eq!(st1, 200, "Page 1 (>4 MiB blob recipe) failed: {r1}");

    // Page 2: spans only (must resolve >4 MiB blob from stored TEDG-BLOB recipe + chunks).
    let mut p2 = big_push;
    if let JsonValue::Object(ref mut m) = p2 {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
    }
    let (st2, r2) = http_post_json(&http.addr, "/api/v1/edge/sync", &p2.to_canonical_string());
    assert_eq!(st2, 200, "Page 2 (>4 MiB blob span) failed: {r2}");

    let big_spans = tdb
        .db
        .get_trace_spans_hydrated(&TraceId::parse_flexible(big_trace).unwrap())
        .unwrap();
    assert_eq!(big_spans.len(), 1);
    assert_eq!(big_spans[0].output_text.len(), huge_output.len());
    assert_eq!(big_spans[0].output_text, huge_output);

    // Part B: 40-turn conversation where each turn is ~80 KiB (unique ~3.2 MiB, quadratic sum
    // ~65.6 MiB > 64 MiB). Must succeed without hitting the 64 MiB unique-blob cap!
    let mut edge_conv = TrajectEdgeDb::new();
    let conv_trace = "33445566778899001122aabbccddeeff";
    let pad = "a".repeat(80 * 1024);
    let mut turns: Vec<(String, String)> = Vec::with_capacity(40);
    for t in 0..40usize {
        let role = if t % 2 == 0 { "user" } else { "assistant" };
        turns.push((role.to_string(), format!("turn-{t:02}-{pad}")));
        edge_conv
            .ingest_messages(
                conv_trace,
                &turns,
                EdgeSpanMeta {
                    span_id: Some(format!("30000000000000{:02x}", t + 1)),
                    name: Some(format!("conv_turn_{t:02}")),
                    kind: Some("llm".into()),
                    status: Some("ok".into()),
                    timestamp_ms: 1_765_020_000_000 + t as u64,
                    output_text: Some(format!("reply-{t:02}")),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    // Paginated sync respects the 64 MiB soft materialized-bytes page budget (splitting the
    // 65.6 MiB conversation across pages) and succeeds end-to-end with zero 413s.
    let known_conv: HashSet<String> = HashSet::new();
    let mut cursor_conv = 0usize;
    let mut pages_pushed = 0usize;
    loop {
        let conv_delta = edge_conv.build_sync_delta_page(&known_conv, cursor_conv);
        let next_cursor = conv_delta.next_cursor;
        let has_more = conv_delta.has_more;
        let conv_push = delta_to_push_json(&conv_delta);
        let (st_c, resp_c) = http_post_json(
            &http.addr,
            "/api/v1/edge/sync",
            &conv_push.to_canonical_string(),
        );
        assert_eq!(
            st_c, 200,
            "valid 40-turn conversation page {pages_pushed} must not hit false 413: {resp_c}"
        );
        pages_pushed += 1;
        if !has_more {
            break;
        }
        cursor_conv = next_cursor.expect("has_more implies next_cursor");
        assert!(pages_pushed <= 8, "40-turn conversation must finish within a few pages");
    }
    assert!(
        pages_pushed >= 2,
        "65.6 MiB materialized conversation should paginate under 64 MiB soft page budget"
    );
    http.stop();
    let conv_spans = tdb
        .db
        .get_trace_spans_hydrated(&TraceId::parse_flexible(conv_trace).unwrap())
        .unwrap();
    assert_eq!(conv_spans.len(), 40);
    let last_span = conv_spans
        .iter()
        .find(|s| s.name == "conv_turn_39")
        .expect("final turn span");
    assert_eq!(last_span.input_messages.len(), 40);
    assert!(last_span.input_messages[0].content.starts_with("turn-00-"));
    assert!(last_span.input_messages[39].content.starts_with("turn-39-"));
}

#[test]
fn edge_sync_repair_preserves_newer_server_version_and_non_empty_content() {
    let trace_id = "44556677889900112233aabbccddeeff";
    let mut edge = TrajectEdgeDb::new();
    for (sid, name, out_txt, err_txt) in [
        ("4000000000000001", "newer_ver", "stale edge output", Some("stale edge err")),
        ("4000000000000002", "non_empty", "stale edge output 2", None),
        ("4000000000000003", "empty_row", "repaired edge output 3", Some("repaired err 3")),
    ] {
        edge.ingest_span(EdgeSpan {
            span_id: sid.into(),
            trace_id: trace_id.into(),
            name: name.into(),
            kind: "llm".into(),
            status: "ok".into(),
            error_message: err_txt.map(str::to_string),
            timestamp_ms: 1_765_030_000_000,
            output_text: Some(out_txt.into()),
            ..Default::default()
        })
        .unwrap();
    }
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let push_body = delta_to_push_json(&delta).to_canonical_string();

    let tdb = TempDb::open("sync_repair_lww_safety");
    // Seed:
    // - S1 at _version=5 with newer server content (empty status_message)
    // - S2 at _version=0 with non-empty server output_text
    // - S3 at _version=0 with empty payload (partial row from an earlier unpatched push)
    let seed_rows = [
        format!(
            r#"{{"trace_id":"{trace_id}","span_id":"4000000000000001","name":"newer_ver","kind":"llm","status":"ok","start_ns":1765030000000000000,"output_text":"newer server content","attributes":{{"_version":5}}}}"#
        ),
        format!(
            r#"{{"trace_id":"{trace_id}","span_id":"4000000000000002","name":"non_empty","kind":"llm","status":"ok","start_ns":1765030000000000000,"output_text":"server edited output"}}"#
        ),
        format!(
            r#"{{"trace_id":"{trace_id}","span_id":"4000000000000003","name":"empty_row","kind":"llm","status":"ok","start_ns":1765030000000000000}}"#
        ),
    ];
    let seeded: Vec<Span> = seed_rows
        .iter()
        .map(|j| Span::from_json(&json::parse(j).unwrap()).unwrap())
        .collect();
    tdb.db.ingest_spans(seeded).unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let (st, resp) = http_post_json(&http.addr, "/api/v1/edge/sync", &push_body);
    http.stop();
    assert_eq!(st, 200, "edge sync push failed: {resp}");

    let tid = TraceId::parse_flexible(trace_id).unwrap();
    let mut spans = tdb.db.get_trace_spans_hydrated(&tid).unwrap();
    spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(spans.len(), 3, "must keep exactly 3 spans without duplicates");

    // S1: newer _version=5 row must NOT be overwritten by stale unversioned edge push.
    assert_eq!(spans[0].lww_version(), 5);
    assert_eq!(spans[0].output_text, "newer server content");
    assert_eq!(spans[0].status_message, "");

    // S2: non-empty server row at _version=0 must NOT be clobbered.
    assert_eq!(spans[1].lww_version(), 0);
    assert_eq!(spans[1].output_text, "server edited output");

    // S3: empty-payload row at _version=0 IS repaired IN PLACE without synthesizing _version=1!
    assert_eq!(spans[2].lww_version(), 0);
    assert_eq!(spans[2].output_text, "repaired edge output 3");
    assert_eq!(spans[2].status_message, "repaired err 3");

    // Verify a legitimate server update at _version=1 still cleanly beats repaired S3!
    let v1_span = Span::from_json(
        &json::parse(&format!(
            r#"{{"trace_id":"{trace_id}","span_id":"4000000000000003","name":"empty_row","kind":"llm","status":"ok","start_ns":1765030000000000000,"output_text":"server v1 update","attributes":{{"_version":1}}}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    tdb.db.ingest_spans_dedup_as_role(vec![v1_span], None).unwrap();
    let after_v1 = tdb.db.get_trace_spans_hydrated(&tid).unwrap();
    let s3_after = after_v1
        .iter()
        .find(|s| s.span_id.to_hex() == "4000000000000003")
        .expect("s3 after v1");
    assert_eq!(s3_after.lww_version(), 1);
    assert_eq!(s3_after.output_text, "server v1 update");
}

#[test]
fn edge_sync_sharded_coordinator_resolves_cross_shard_blobs_atomically_and_repairs() {
    let s0 = TempDb::open("coord_edge_s0");
    let s1 = TempDb::open("coord_edge_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 4).expect("spawn shard 0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 4).expect("spawn shard 1");

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring.clone(), "127.0.0.1:0").expect("spawn coordinator");

    let (mut edge, trace_id, big_output) = build_rich_edge_fixture();
    // Add a second trace so spans land on both shards.
    let trace_b = "55667788990011223344aabbccddeeff";
    edge.ingest_span(EdgeSpan {
        span_id: "5000000000000001".into(),
        trace_id: trace_b.into(),
        name: "second_trace_span".into(),
        kind: "llm".into(),
        status: "ok".into(),
        timestamp_ms: 1_765_040_000_000,
        output_text: Some("cross-shard second trace output".into()),
        ..Default::default()
    })
    .unwrap();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let mut full_push = delta_to_push_json(&delta);
    if let JsonValue::Object(ref mut m) = full_push {
        m.insert("user_id".into(), JsonValue::String("pilot-coord".into()));
    }

    // 1. Missing blob behind coordinator -> 400 and ZERO partial commits on either shard!
    let mut missing = full_push.clone();
    if let JsonValue::Object(ref mut m) = missing {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
    }
    let (st_miss, resp_miss) = http_post_json(
        &coord.addr,
        "/api/v1/edge/sync",
        &missing.to_canonical_string(),
    );
    assert_eq!(st_miss, 400, "missing blob via coordinator must 400: {resp_miss}");
    assert_eq!(
        s0.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "shard 0 must have 0 spans after refused push"
    );
    assert_eq!(
        s1.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "shard 1 must have 0 spans after refused push"
    );

    // 2. Seed an earlier partial/empty span on whichever shard owns `trace_id` to prove
    // coordinator retry repairs earlier empty rows too!
    let owner_sid = ring.route(&trace_id).unwrap().shard_id;
    let owner_db = if owner_sid == 0 { &s0.db } else { &s1.db };
    let partial = Span::from_json(
        &json::parse(&format!(
            r#"{{"trace_id":"{trace_id}","span_id":"1000000000000002","name":"gripper_exec","kind":"tool","status":"error","start_ns":1765000001000000000}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    owner_db.ingest_spans(vec![partial]).unwrap();

    // 3. Two-page sync behind coordinator:
    //    Page 1: chunks + blobs + merkle_nodes only (distributed across shards by hash).
    let mut page1 = full_push.clone();
    if let JsonValue::Object(ref mut m) = page1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let (st1, r1) = http_post_json(&coord.addr, "/api/v1/edge/sync", &page1.to_canonical_string());
    assert_eq!(st1, 200, "coordinator page 1 failed: {r1}");

    //    Page 2: spans + memories only (resolving cross-shard chunks, TEDG-BLOB recipes, and
    //    TEDG-META Merkle nodes across shards, AND repairing the earlier empty span!).
    let mut page2 = full_push.clone();
    if let JsonValue::Object(ref mut m) = page2 {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
    }
    let (st2, r2) = http_post_json(&coord.addr, "/api/v1/edge/sync", &page2.to_canonical_string());
    assert_eq!(st2, 200, "coordinator page 2 cross-shard resolution failed: {r2}");

    // Verify all 4 spans exist across the 2 shards with full payloads and repaired span 2!
    let c0 = s0.db.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    let c1 = s1.db.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(c0 + c1, 4, "expected 4 total spans across shards: {c0}+{c1}");

    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut t1_spans = owner_db.get_trace_spans_hydrated(&tid).unwrap();
    t1_spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(t1_spans.len(), 3);
    assert_eq!(t1_spans[0].input_messages.len(), 2);
    assert_eq!(t1_spans[0].output_text, "Waypoint alpha-7 verified safe.");
    assert_eq!(t1_spans[1].lww_version(), 0);
    assert_eq!(
        t1_spans[1].status_message,
        "torque threshold exceeded on left jaw"
    );
    assert_eq!(t1_spans[1].tool_args, r#"{"force_n":14.5,"jaw":"left"}"#);
    assert_eq!(t1_spans[1].tool_result, r#"{"slip_detected":true}"#);
    assert_eq!(t1_spans[2].output_text, big_output);

    let mem_sid = ring.route("pilot-1").unwrap().shard_id;
    let mem_db = if mem_sid == 0 { &s0.db } else { &s1.db };
    let mems = mem_db
        .recall_memories("torque threshold", Some("pilot-1"), None, 5)
        .unwrap();
    assert_eq!(mems.len(), 1);
    assert_eq!(
        mems[0].1.content,
        "Always check torque threshold before closing left jaw"
    );

    coord.stop();
    h0.stop();
    h1.stop();
}

#[test]
fn test_edge_sync_rejects_forged_merkle_node_hash_and_allows_long_shared_prefix() {
    let tdb = TempDb::open("edge_sync_forged_and_prefix");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    // 1. A Merkle node whose hash does not match BLAKE3("TEDG-NODE\0" || parent || role || content)
    //    must be rejected with HTTP 400 so another tenant cannot poison predictable node keys.
    let content = b"system prompt content";
    let content_hash = trajectdb::crypto::blake3::hash(content);
    let content_hex = trajectdb::model::ids::Hash256(content_hash).to_hex();
    let forged_hash = trajectdb::model::ids::Hash256([0xABu8; 32]).to_hex();
    let forged_push = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{content_hex}","data_b64":"{b64}"}}],"blobs":[],"merkle_nodes":[{{"hash":"{forged_hash}","role":"system","content_blob":"{content_hex}"}}],"spans":[],"memories":[]}}"#,
        b64 = trajectdb::codec::base64::base64_encode(content),
    );
    let (st_forged, body_forged) = http_post_json(&http.addr, "/api/v1/edge/sync", &forged_push);
    assert_eq!(st_forged, 400, "forged Merkle node hash must return 400: {body_forged}");
    assert!(
        body_forged.contains("hash does not match"),
        "expected hash mismatch error, got: {body_forged}"
    );

    // 2. 81 LLM spans sharing a long 80 KiB prefix turn must succeed without quadratic 413.
    let mut turns_chunks = Vec::new();
    let mut turns_nodes = Vec::new();
    let mut spans = Vec::new();
    let mut prev_hash: Option<[u8; 32]> = None;
    let trace_id = TraceId::new_random().to_hex();
    let big_body = "x".repeat(80 * 1024);
    for i in 0..81usize {
        let content_str = format!("turn-{i:02}-{big_body}");
        let cbytes = content_str.as_bytes();
        let chash = trajectdb::crypto::blake3::hash(cbytes);
        let chex = trajectdb::model::ids::Hash256(chash).to_hex();
        let cb64 = trajectdb::codec::base64::base64_encode(cbytes);
        turns_chunks.push(format!(r#"{{"hash":"{chex}","data_b64":"{cb64}"}}"#));

        let mut h = trajectdb::crypto::blake3::Blake3Hasher::new();
        h.update(b"TEDG-NODE\0");
        if let Some(p) = prev_hash {
            h.update(&[1u8]);
            h.update(&p);
        } else {
            h.update(&[0u8]);
        }
        let role = if i == 0 { "system" } else { "user" };
        h.update(&(role.len() as u32).to_le_bytes());
        h.update(role.as_bytes());
        h.update(&(cbytes.len() as u32).to_le_bytes());
        h.update(cbytes);
        let nhash = h.finalize();
        let nhex = trajectdb::model::ids::Hash256(nhash).to_hex();
        let parent_json = prev_hash
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        turns_nodes.push(format!(
            r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{chex}"{parent_json}}}"#
        ));
        prev_hash = Some(nhash);

        let sid = format!("{:016x}", 0x2000_0000_0000_0000u64 + i as u64);
        spans.push(format!(
            r#"{{"trace_id":"{trace_id}","span_id":"{sid}","name":"llm_{i}","kind":"llm","status":"ok","start_ns":{},"prompt_head_hash":"{nhex}","output_text":"ok"}}"#,
            1_765_000_000_000_000_000i64 + (i as i64) * 1_000_000
        ));
    }
    let long_push = format!(
        r#"{{"mode":"push","chunks":[{}],"blobs":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
        turns_chunks.join(","),
        turns_nodes.join(","),
        spans.join(","),
    );
    let (st_long, body_long) = http_post_json(&http.addr, "/api/v1/edge/sync", &long_push);
    assert_eq!(st_long, 200, "81-span shared-prefix push must succeed without 413: {body_long}");

    http.stop();
}

fn http_post_json_auth(addr: &str, path: &str, body: &str, token: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .expect("write timeout");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("http write");
    stream.flush().expect("http flush");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("http read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

fn make_merkle_node_hash(parent: Option<[u8; 32]>, role: &str, content: &[u8]) -> [u8; 32] {
    let mut h = trajectdb::crypto::blake3::Blake3Hasher::new();
    h.update(b"TEDG-NODE\0");
    if let Some(p) = parent {
        h.update(&[1u8]);
        h.update(&p);
    } else {
        h.update(&[0u8]);
    }
    h.update(&(role.len() as u32).to_le_bytes());
    h.update(role.as_bytes());
    h.update(&(content.len() as u32).to_le_bytes());
    h.update(content);
    h.finalize()
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_edge_sync_{tag}_{}_{seq}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

fn wait_until(timeout: Duration, what: &str, mut cond: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {what}");
}

/// Regression test for shared-prefix byte amplification (7 x 4 MiB LZ4 nodes x 10,000 spans) and
/// empty-turn amplification (40,000 empty nodes x 10,000 spans) on both single node and level-2
/// Multi-Raft coordinator validate path, plus 1-turn empty-content control.
#[test]
fn edge_sync_rejects_amplified_prefix_and_empty_turn_chains_bounded() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::apply_level::{
        APPLY_LEVEL_STATE_FILE, LEVEL_EDGE_SYNC_BLOB_RESOLUTION, encode_apply_level_state,
    };
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
        ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    let tdb = TempDb::open("edge_sync_amp_bounds");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    // Coordinator with level-2 Multi-Raft router attached (blob resolution active).
    let mr_dir = make_temp_dir("amp_mr");
    let raft_dir = mr_dir.join("mr");
    let persist_dir = raft_dir.join("multi_raft").join("shard_0");
    std::fs::create_dir_all(&persist_dir).unwrap();
    std::fs::write(
        persist_dir.join(APPLY_LEVEL_STATE_FILE),
        encode_apply_level_state(LEVEL_EDGE_SYNC_BLOB_RESOLUTION),
    )
    .unwrap();
    let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", raft_dir.clone());
    ncfg.heartbeat_ms = 25;
    ncfg.election_timeout_ms = 140;
    let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn raft node");
    let mr_db = Arc::new(TrajectDb::open(DbConfig::new(mr_dir.join("db"))).expect("open mr db"));
    let mr_http = spawn_server((*mr_db).clone(), "127.0.0.1:0", 2).expect("spawn mr http");
    let mut scfg = ShardRaftConfig::new(
        0,
        1,
        node.addr().to_string(),
        HashMap::new(),
        raft_dir,
        mr_db.clone(),
    );
    scfg.heartbeat_ms = 25;
    scfg.election_timeout_ms = 140;
    scfg.apply_level_max_override = Some(LEVEL_EDGE_SYNC_BLOB_RESOLUTION);
    node.manager()
        .open_and_add_shard(scfg)
        .expect("add level-2 shard 0");
    wait_until(Duration::from_secs(10), "level-2 leader elected", || {
        node.shard_status(0).is_ok_and(|s| {
            s.role == RaftRole::Leader && s.apply_level >= LEVEL_EDGE_SYNC_BLOB_RESOLUTION
        })
    });
    let mut topo = HashMap::new();
    topo.insert(
        0,
        vec![ShardReplicaEndpoint {
            node_id: 1,
            shard_id: 0,
            raft_addr: node.addr().to_string(),
            http_addr: format!("http://{}", mr_http.addr),
        }],
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(topo, None, "localhost"));
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", mr_http.addr)]);
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .expect("spawn coord");

    // 1. 7 x 4 MiB LZ4-compressed nodes + 10,000 spans pointing at tip -> 413 on both targets.
    let mut chunks = Vec::with_capacity(7);
    let mut nodes = Vec::with_capacity(7);
    let mut prev: Option<[u8; 32]> = None;
    let raw_len = 4 * 1024 * 1024;
    for i in 0..7u8 {
        let content = vec![b'a' + i; raw_len];
        let chash = trajectdb::crypto::blake3::hash(&content);
        let chex = trajectdb::model::ids::Hash256(chash).to_hex();
        let comp = trajectdb::codec::lz4::compress(&content);
        let lz4_b64 = trajectdb::codec::base64::base64_encode(&comp);
        chunks.push(format!(
            r#"{{"hash":"{chex}","encoding":"lz4","lz4_b64":"{lz4_b64}","raw_len":{raw_len}}}"#
        ));
        let nhash = make_merkle_node_hash(prev, "user", &content);
        let nhex = trajectdb::model::ids::Hash256(nhash).to_hex();
        let pjson = prev
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        nodes.push(format!(
            r#"{{"hash":"{nhex}","role":"user","content_blob":"{chex}"{pjson}}}"#
        ));
        prev = Some(nhash);
    }
    let tip_hex = trajectdb::model::ids::Hash256(prev.unwrap()).to_hex();
    let tid = TraceId::new_random().to_hex();
    let spans: Vec<String> = (0..10_000u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"s{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{tip_hex}","output_text":"ok"}}"#,
                0x3000_0000_0000_0000u64 + i
            )
        })
        .collect();
    let byte_amp_body = format!(
        r#"{{"mode":"push","chunks":[{}],"blobs":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
        chunks.join(","),
        nodes.join(","),
        spans.join(","),
    );
    let coord_edge_sync_with_retry = |body: &str| -> (u16, String) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut backoff_ms = 50u64;
        loop {
            let (st, resp) = http_post_json(&coord.addr, "/api/v1/edge/sync", body);
            if st == 503
                && resp.contains("shard 0 leader unavailable; retry edge sync push")
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(400);
                continue;
            }
            return (st, resp);
        }
    };

    let (st_node_amp, r_node_amp) = http_post_json(&http.addr, "/api/v1/edge/sync", &byte_amp_body);
    assert_eq!(
        st_node_amp, 200,
        "O(unique nodes) direct interning must handle 7x4MiB shared prefix across 10k spans on node without OOM/413: {r_node_amp}"
    );
    let (st_coord_amp, r_coord_amp) = coord_edge_sync_with_retry(&byte_amp_body);
    assert_eq!(
        st_coord_amp, 200,
        "O(unique nodes) direct interning must handle 7x4MiB shared prefix across 10k spans on coord without OOM/413: {r_coord_amp}"
    );

    // 2. 40,000 empty-turn Merkle nodes + 10,000 spans pointing at tip -> handled in O(unique nodes).
    let empty_hash = trajectdb::crypto::blake3::hash(b"");
    let empty_hex = trajectdb::model::ids::Hash256(empty_hash).to_hex();
    let mut empty_nodes = Vec::with_capacity(40_000);
    let mut eprev: Option<[u8; 32]> = None;
    for _ in 0..40_000usize {
        let nhash = make_merkle_node_hash(eprev, "", b"");
        let nhex = trajectdb::model::ids::Hash256(nhash).to_hex();
        let pjson = eprev
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        empty_nodes.push(format!(
            r#"{{"hash":"{nhex}","content_blob":"{empty_hex}"{pjson}}}"#
        ));
        eprev = Some(nhash);
    }
    let etip_hex = trajectdb::model::ids::Hash256(eprev.unwrap()).to_hex();
    let espans: Vec<String> = (0..10_000u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"e{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{etip_hex}","output_text":"ok"}}"#,
                0x4000_0000_0000_0000u64 + i
            )
        })
        .collect();
    let empty_amp_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{empty_hex}","data_b64":""}}],"blobs":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
        empty_nodes.join(","),
        espans.join(","),
    );
    let (st_node_empty, r_node_empty) =
        http_post_json(&http.addr, "/api/v1/edge/sync", &empty_amp_body);
    assert_eq!(
        st_node_empty, 200,
        "O(unique nodes) direct interning must handle 40k empty-turn chain across 10k spans on node: {r_node_empty}"
    );
    let (st_coord_empty, r_coord_empty) = coord_edge_sync_with_retry(&empty_amp_body);
    assert_eq!(
        st_coord_empty, 200,
        "O(unique nodes) direct interning must handle 40k empty-turn chain across 10k spans on coord: {r_coord_empty}"
    );

    // 3. Control: 1-turn empty-content span must still succeed with 200.
    let one_hash = make_merkle_node_hash(None, "user", b"");
    let one_hex = trajectdb::model::ids::Hash256(one_hash).to_hex();
    let ctrl_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{empty_hex}","data_b64":""}}],"blobs":[],"merkle_nodes":[{{"hash":"{one_hex}","role":"user","content_blob":"{empty_hex}"}}],"spans":[{{"trace_id":"{tid}","span_id":"4000000000009999","name":"empty_ctrl","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{one_hex}","output_text":"ok"}}],"memories":[]}}"#
    );
    let (st_ctrl, r_ctrl) = http_post_json(&http.addr, "/api/v1/edge/sync", &ctrl_body);
    assert_eq!(st_ctrl, 200, "1-turn empty-content control must 200: {r_ctrl}");

    coord.stop();
    mr_http.stop();
    node.stop();
    http.stop();
    let _ = std::fs::remove_dir_all(&mr_dir);
}

/// Multi-Raft level 1 behind a coordinator must refuse a delta page with blob-only memories
/// atomically with zero spans committed on any shard group (matching earlier-release parity).
#[test]
fn edge_sync_multiraft_level1_coordinator_rejects_memory_blob_page_atomically() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
        ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    let dir = make_temp_dir("mr_lvl1_atomic");
    let mut nodes = Vec::new();
    let mut dbs = Vec::new();
    let mut topo = HashMap::new();
    let mut ring = ConsistentHashRing::new(128);
    let mut http_handles = Vec::new();
    for sid in 0..2u32 {
        let nid = (sid + 1) as u64;
        let raft_dir = dir.join(format!("mr_{sid}"));
        let mut cfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", raft_dir.clone());
        cfg.heartbeat_ms = 25;
        cfg.election_timeout_ms = 140;
        let n = MultiRaftClusterNode::spawn(cfg).expect("spawn raft node");
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{sid}")))).expect("open db"),
        );
        let h = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn http");
        let mut scfg = ShardRaftConfig::new(
            sid,
            nid,
            n.addr().to_string(),
            HashMap::new(),
            raft_dir,
            db.clone(),
        );
        scfg.heartbeat_ms = 25;
        scfg.election_timeout_ms = 140;
        scfg.apply_level_max_override = Some(1);
        n.manager()
            .open_and_add_shard(scfg)
            .expect("add level-1 shard");
        topo.insert(
            sid,
            vec![ShardReplicaEndpoint {
                node_id: nid,
                shard_id: sid,
                raft_addr: n.addr().to_string(),
                http_addr: format!("http://{}", h.addr),
            }],
        );
        ring.add_shard(sid, vec![format!("http://{}", h.addr)]);
        dbs.push(db);
        http_handles.push(h);
        nodes.push(n);
    }
    for sid in 0..2u32 {
        wait_until(Duration::from_secs(10), "level-1 shard leader elected", || {
            nodes[sid as usize]
                .shard_status(sid)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.apply_level == 1)
        });
    }
    let router = Arc::new(ShardLeaderRouter::with_replicas(topo, None, "localhost"));
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .expect("spawn coordinator");

    let (edge, _, _) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let body = delta_to_push_json(&delta).to_canonical_string();
    let (st, resp) = http_post_json(&coord.addr, "/api/v1/edge/sync", &body);
    assert!(
        !(200..300).contains(&st),
        "level-1 Multi-Raft must refuse blob-only memory page: {st} {resp}"
    );
    assert!(
        !resp.contains("\"partial_commit\":true"),
        "must not partially commit on level-1 Multi-Raft: {resp}"
    );
    for (sid, db) in dbs.iter().enumerate() {
        let cnt = db.query("SELECT count() FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 0, "shard {sid} must have 0 spans after refused page");
    }

    coord.stop();
    for h in http_handles {
        h.stop();
    }
    for n in nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two non-admin tenants sharing the exact same system prompt must both succeed on 2-page sync;
/// the second tenant gets read ACL to the hash-verified derived Merkle node metadata.
#[test]
fn edge_sync_shared_system_prompt_grants_acl_to_second_tenant() {
    let dir = make_temp_dir("shared_prompt_acl");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_key".into()];
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).expect("open db");
    for q in [
        "CREATE ROLE tenant_a API_KEY 'key_a'",
        "GRANT WRITE ON spans TO tenant_a",
        "GRANT WRITE ON blobs TO tenant_a",
        "CREATE POLICY pa ON spans FOR tenant_a USING (user_id = 'alice')",
        "CREATE ROLE tenant_b API_KEY 'key_b'",
        "GRANT WRITE ON spans TO tenant_b",
        "GRANT WRITE ON blobs TO tenant_b",
        "CREATE POLICY pb ON spans FOR tenant_b USING (user_id = 'bob')",
    ] {
        db.query(q).expect(q);
    }
    let http = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let shared_sys = "You are a shared enterprise assistant.";
    let make_two_pages = |trace_id: &str, span_id: &str, user_msg: &str| {
        let mut edge = TrajectEdgeDb::new();
        edge.ingest_messages(
            trace_id,
            &[
                ("system".into(), shared_sys.into()),
                ("user".into(), user_msg.into()),
            ],
            EdgeSpanMeta {
                span_id: Some(span_id.into()),
                name: Some("turn".into()),
                kind: Some("llm".into()),
                status: Some("ok".into()),
                timestamp_ms: 1_765_000_000_000,
                output_text: Some("reply".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let delta = edge.build_sync_delta(&HashSet::new(), 0);
        let full = delta_to_push_json(&delta);
        let mut p1 = full.clone();
        if let JsonValue::Object(ref mut m) = p1 {
            m.insert("spans".into(), JsonValue::Array(Vec::new()));
            m.insert("memories".into(), JsonValue::Array(Vec::new()));
        }
        let mut p2 = full;
        if let JsonValue::Object(ref mut m) = p2 {
            m.insert("chunks".into(), JsonValue::Array(Vec::new()));
            m.insert("blobs".into(), JsonValue::Array(Vec::new()));
            m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
        }
        (p1.to_canonical_string(), p2.to_canonical_string())
    };

    let (a1, a2) = make_two_pages("aaaa1111222233334444555566667777", "a000000000000001", "hi from alice");
    let trace_b = "bbbb1111222233334444555566667777";
    let (b1, b2) = make_two_pages(trace_b, "b000000000000001", "hi from bob");

    let (sa1, ra1) = http_post_json_auth(&http.addr, "/api/v1/edge/sync", &a1, "key_a");
    assert_eq!(sa1, 200, "alice p1: {ra1}");
    let (sa2, ra2) = http_post_json_auth(&http.addr, "/api/v1/edge/sync", &a2, "key_a");
    assert_eq!(sa2, 200, "alice p2: {ra2}");

    let (sb1, rb1) = http_post_json_auth(&http.addr, "/api/v1/edge/sync", &b1, "key_b");
    assert_eq!(sb1, 200, "bob p1: {rb1}");
    let (sb2, rb2) = http_post_json_auth(&http.addr, "/api/v1/edge/sync", &b2, "key_b");
    assert_eq!(sb2, 200, "bob p2 must succeed with shared system prompt: {rb2}");

    let tid_b = TraceId::parse_flexible(trace_b).unwrap();
    let bob_spans = db.get_trace_spans_hydrated(&tid_b).unwrap();
    assert_eq!(bob_spans.len(), 1);
    assert_eq!(bob_spans[0].input_messages.len(), 2);
    assert_eq!(bob_spans[0].input_messages[0].content, shared_sys);

    http.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Client-supplied `derived_chunks` with well-formed forged `TEDG-META\0` and `TEDG-BLOB\0`
/// payloads must be rejected with 400 on both single nodes and plain coordinators so callers
/// cannot pre-populate derived Merkle node or blob recipe keys.
#[test]
fn edge_sync_rejects_client_derived_chunks_squatting() {
    let s0 = TempDb::open("squat_s0");
    let s1 = TempDb::open("squat_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");

    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let node_hex = delta.merkle_nodes[0].hash.clone();
    let node_bytes = trajectdb::model::ids::Hash256::from_hex(&node_hex).unwrap().0;
    let node_key_hex = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hmac_sha256(
        b"TEDG-NODE-KEY\0",
        &node_bytes,
    ))
    .to_hex();
    let mut legacy_node_preimage = [0u8; 14 + 32];
    legacy_node_preimage[..14].copy_from_slice(b"TEDG-NODE-KEY\0");
    legacy_node_preimage[14..].copy_from_slice(&node_bytes);
    let legacy_node_key_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&legacy_node_preimage))
            .to_hex();

    // Well-formed forged TEDG-META payload (matches decode_edge_merkle_node_meta exactly:
    // magic + node_hash + has_parent(1) + forged parent + forged content_blob + role_len + role).
    let mut forged_meta_bytes = Vec::new();
    forged_meta_bytes.extend_from_slice(b"TEDG-META\0");
    forged_meta_bytes.extend_from_slice(&node_bytes);
    forged_meta_bytes.push(1u8);
    forged_meta_bytes.extend_from_slice(&[0xAAu8; 32]);
    forged_meta_bytes.extend_from_slice(&[0xBBu8; 32]);
    forged_meta_bytes.extend_from_slice(&(4u32).to_le_bytes());
    forged_meta_bytes.extend_from_slice(b"user");
    let forged_meta_b64 = trajectdb::codec::base64::base64_encode(&forged_meta_bytes);

    // Well-formed forged TEDG-BLOB recipe payload for the victim's multi-chunk output blob
    // (matches decode_edge_blob_recipe exactly: magic + blob_hash + count(2) + 2 forged chunks).
    let multi_blob = delta
        .blobs
        .iter()
        .find(|b| b.chunk_hashes.len() > 1)
        .expect("fixture must include a multi-chunk blob recipe");
    let blob_bytes = trajectdb::model::ids::Hash256::from_hex(&multi_blob.hash)
        .unwrap()
        .0;
    let blob_key_hex = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hmac_sha256(
        b"TEDG-BLOB-KEY\0",
        &blob_bytes,
    ))
    .to_hex();
    let mut legacy_blob_preimage = [0u8; 14 + 32];
    legacy_blob_preimage[..14].copy_from_slice(b"TEDG-BLOB-KEY\0");
    legacy_blob_preimage[14..].copy_from_slice(&blob_bytes);
    let legacy_blob_key_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&legacy_blob_preimage))
            .to_hex();
    let mut forged_recipe_bytes = Vec::new();
    forged_recipe_bytes.extend_from_slice(b"TEDG-BLOB\0");
    forged_recipe_bytes.extend_from_slice(&blob_bytes);
    forged_recipe_bytes.extend_from_slice(&(2u32).to_le_bytes());
    forged_recipe_bytes.extend_from_slice(&[0xCCu8; 32]);
    forged_recipe_bytes.extend_from_slice(&[0xDDu8; 32]);
    let forged_recipe_b64 = trajectdb::codec::base64::base64_encode(&forged_recipe_bytes);

    let forged_meta_push = format!(
        r#"{{"mode":"push","derived_chunks":[{{"hash":"{node_key_hex}","data_b64":"{forged_meta_b64}"}}],"spans":[],"memories":[]}}"#
    );
    let forged_recipe_push = format!(
        r#"{{"mode":"push","derived_chunks":[{{"hash":"{blob_key_hex}","data_b64":"{forged_recipe_b64}"}}],"spans":[],"memories":[]}}"#
    );
    let forged_both_push = format!(
        r#"{{"mode":"push","derived_chunks":[{{"hash":"{node_key_hex}","data_b64":"{forged_meta_b64}"}},{{"hash":"{blob_key_hex}","data_b64":"{forged_recipe_b64}"}}],"spans":[],"memories":[]}}"#
    );

    for (label, payload) in [
        ("forged TEDG-META", &forged_meta_push),
        ("forged TEDG-BLOB", &forged_recipe_push),
        ("forged both", &forged_both_push),
    ] {
        let (st_node, r_node) = http_post_json(&h0.addr, "/api/v1/edge/sync", payload);
        assert_eq!(st_node, 400, "node must reject {label}: {r_node}");
        assert!(
            r_node.contains("derived_chunks"),
            "node must specifically reject client derived_chunks for {label}: {r_node}"
        );
        let (st_coord, r_coord) = http_post_json(&coord.addr, "/api/v1/edge/sync", payload);
        assert_eq!(st_coord, 400, "coord must reject {label}: {r_coord}");
        assert!(
            r_coord.contains("derived_chunks"),
            "coord must specifically reject client derived_chunks for {label}: {r_coord}"
        );
    }

    // Ordinary-chunk squatting attempt:
    // (a) Pushing the 46-byte `prefix || hash` preimage as an ordinary BLAKE3 chunk succeeds as
    //     an unrelated content chunk (does not collide with the HMAC-SHA256 derived metadata key).
    let preimage_node_b64 = trajectdb::codec::base64::base64_encode(&legacy_node_preimage);
    let preimage_blob_b64 = trajectdb::codec::base64::base64_encode(&legacy_blob_preimage);
    let ordinary_preimage_push = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{legacy_node_key_hex}","data_b64":"{preimage_node_b64}"}},{{"hash":"{legacy_blob_key_hex}","data_b64":"{preimage_blob_b64}"}}],"spans":[],"memories":[]}}"#
    );
    let (st_ord_node, r_ord_node) =
        http_post_json(&h0.addr, "/api/v1/edge/sync", &ordinary_preimage_push);
    assert_eq!(st_ord_node, 200, "ordinary content chunk push on node: {r_ord_node}");
    let (st_ord_coord, r_ord_coord) =
        http_post_json(&coord.addr, "/api/v1/edge/sync", &ordinary_preimage_push);
    assert_eq!(st_ord_coord, 200, "ordinary content chunk push on coord: {r_ord_coord}");

    // (b) Pushing an ordinary chunk under the actual HMAC-SHA256 derived key must fail BLAKE3
    //     verification with 400 on both node and coordinator.
    let squat_hmac_push = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{node_key_hex}","data_b64":"{preimage_node_b64}"}}],"spans":[],"memories":[]}}"#
    );
    let (st_sq_node, r_sq_node) = http_post_json(&h0.addr, "/api/v1/edge/sync", &squat_hmac_push);
    assert_eq!(st_sq_node, 400, "ordinary chunk at HMAC derived key must fail on node: {r_sq_node}");
    let (st_sq_coord, r_sq_coord) =
        http_post_json(&coord.addr, "/api/v1/edge/sync", &squat_hmac_push);
    assert_eq!(st_sq_coord, 400, "ordinary chunk at HMAC derived key must fail on coord: {r_sq_coord}");

    // Confirm neither forged derived key was persisted on either shard.
    for key_hex in [&node_key_hex, &blob_key_hex] {
        let media_path = format!("/api/v1/media/{key_hex}");
        assert_eq!(http_get_status(&h0.addr, &media_path), 404);
        assert_eq!(http_get_status(&h1.addr, &media_path), 404);
    }

    // Victim's normal 2-page sync succeeds with full payloads.
    let full = delta_to_push_json(&delta);
    let mut p1 = full.clone();
    if let JsonValue::Object(ref mut m) = p1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let mut p2 = full;
    if let JsonValue::Object(ref mut m) = p2 {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
    }
    let (sp1, rp1) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p1.to_canonical_string());
    assert_eq!(sp1, 200, "victim p1: {rp1}");
    let (sp2, rp2) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p2.to_canonical_string());
    assert_eq!(sp2, 200, "victim p2: {rp2}");

    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut got = s0.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got.is_empty() {
        got = s1.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    got.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].input_messages.len(), 2);
    assert_eq!(got[2].output_text, big_output);

    coord.stop();
    h0.stop();
    h1.stop();
}

/// Multi-Raft level 2 behind a coordinator must resolve cross-shard recipes and Merkle prompts
/// end to end when every shard group runs at `LEVEL_EDGE_SYNC_BLOB_RESOLUTION`.
#[test]
fn edge_sync_multiraft_level2_coordinator_resolves_cross_shard_delta() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::apply_level::{
        APPLY_LEVEL_STATE_FILE, LEVEL_EDGE_SYNC_BLOB_RESOLUTION, encode_apply_level_state,
    };
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
        ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    let dir = make_temp_dir("mr_lvl2_resolve");
    let mut nodes = Vec::new();
    let mut dbs = Vec::new();
    let mut topo = HashMap::new();
    let mut ring = ConsistentHashRing::new(128);
    let mut http_handles = Vec::new();
    for sid in 0..2u32 {
        let nid = (sid + 1) as u64;
        let raft_dir = dir.join(format!("mr_{sid}"));
        let persist_dir = raft_dir.join("multi_raft").join(format!("shard_{sid}"));
        std::fs::create_dir_all(&persist_dir).unwrap();
        std::fs::write(
            persist_dir.join(APPLY_LEVEL_STATE_FILE),
            encode_apply_level_state(LEVEL_EDGE_SYNC_BLOB_RESOLUTION),
        )
        .unwrap();
        let mut ncfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", raft_dir.clone());
        ncfg.heartbeat_ms = 25;
        ncfg.election_timeout_ms = 140;
        let n = MultiRaftClusterNode::spawn(ncfg).expect("spawn raft node");
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{sid}")))).expect("open db"),
        );
        let h = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn http");
        let mut scfg = ShardRaftConfig::new(
            sid,
            nid,
            n.addr().to_string(),
            HashMap::new(),
            raft_dir,
            db.clone(),
        );
        scfg.heartbeat_ms = 25;
        scfg.election_timeout_ms = 140;
        scfg.apply_level_max_override = Some(LEVEL_EDGE_SYNC_BLOB_RESOLUTION);
        n.manager()
            .open_and_add_shard(scfg)
            .expect("open level-2 shard");
        topo.insert(
            sid,
            vec![ShardReplicaEndpoint {
                node_id: nid,
                shard_id: sid,
                raft_addr: n.addr().to_string(),
                http_addr: format!("http://{}", h.addr),
            }],
        );
        ring.add_shard(sid, vec![format!("http://{}", h.addr)]);
        dbs.push(db);
        http_handles.push(h);
        nodes.push(n);
    }
    for sid in 0..2u32 {
        wait_until(Duration::from_secs(10), "level-2 leader elected", || {
            nodes[sid as usize]
                .shard_status(sid)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.apply_level >= LEVEL_EDGE_SYNC_BLOB_RESOLUTION)
        });
    }
    let router = Arc::new(ShardLeaderRouter::with_replicas(topo, None, "localhost"));
    let coord = spawn_coordinator_with_config(
        ring.clone(),
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .expect("spawn coordinator");

    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let body = delta_to_push_json(&delta).to_canonical_string();
    let (st, resp) = http_post_json(&coord.addr, "/api/v1/edge/sync", &body);
    assert_eq!(st, 200, "level-2 Multi-Raft push failed: {resp}");

    let owner_sid = ring.route(&trace_id).unwrap().shard_id as usize;
    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut spans = dbs[owner_sid].get_trace_spans_hydrated(&tid).unwrap();
    spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(spans.len(), 3);
    assert_eq!(spans[0].input_messages.len(), 2);
    assert_eq!(spans[0].output_text, "Waypoint alpha-7 verified safe.");
    assert_eq!(spans[2].output_text, big_output);

    coord.stop();
    for h in http_handles {
        h.stop();
    }
    for n in nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// SDK-natural sync of 9,000 distinct 30 KiB outputs (~264 MiB unique) via both paginated
/// `build_sync_delta_page` AND a single raw 9,000-span HTTP push (older-SDK compatibility), plus
/// a single 33 MiB span, must all succeed with 200 on a single node.
#[test]
fn edge_sync_large_many_unique_blobs_and_33mib_single_span_succeed() {
    let tdb = TempDb::open("edge_sync_large_paged");
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");

    let mut edge = TrajectEdgeDb::new();
    let tid_str = "77889900112233445566aabbccddeeff";
    let pad = "p".repeat(30 * 1024);
    for i in 0..9_000usize {
        edge.ingest_span(EdgeSpan {
            span_id: format!("{:016x}", 0x7000_0000_0000_0000u64 + i as u64),
            trace_id: tid_str.into(),
            name: format!("s{i}"),
            kind: "llm".into(),
            status: "ok".into(),
            timestamp_ms: 1_765_000_000_000 + i as u64,
            output_text: Some(format!("out-{i:05}-{pad}")),
            ..Default::default()
        })
        .unwrap();
    }
    // 1. SDK-natural `build_sync_delta_page` loop: paginates cleanly and every page returns 200.
    let known = HashSet::new();
    let mut cursor = 0usize;
    let mut pages = 0usize;
    let mut all_chunks = Vec::new();
    let mut all_blobs = Vec::new();
    let mut all_spans = Vec::new();
    loop {
        let page = edge.build_sync_delta_page(&known, cursor);
        let j = delta_to_push_json(&page);
        if let Some(arr) = j.get("chunks").and_then(|v| v.as_array()) {
            all_chunks.extend(arr.iter().cloned());
        }
        if let Some(arr) = j.get("blobs").and_then(|v| v.as_array()) {
            all_blobs.extend(arr.iter().cloned());
        }
        if let Some(arr) = j.get("spans").and_then(|v| v.as_array()) {
            all_spans.extend(arr.iter().cloned());
        }
        let body = j.to_canonical_string();
        let (st, resp) = http_post_json(&http.addr, "/api/v1/edge/sync", &body);
        assert_eq!(st, 200, "page {pages} at cursor {cursor} failed: {resp}");
        pages += 1;
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor.expect("has_more requires next_cursor");
    }
    assert!(pages > 1, "9,000 x 30 KiB outputs must paginate into multiple pages");
    assert_eq!(
        tdb.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(9_000)
    );

    // 2. Single raw HTTP spans-only push with all 9,000 distinct 30 KiB outputs (~264 MiB unique)
    //    on a fresh node (simulating an unmodified earlier SDK).
    let tdb_raw = TempDb::open("edge_sync_large_raw9k");
    let http_raw = spawn_server(tdb_raw.db.clone(), "127.0.0.1:0", 2).expect("spawn raw http");
    for chunk_slice in all_chunks.chunks(2_000) {
        let mut obj = BTreeMap::new();
        obj.insert("mode".into(), JsonValue::String("push".into()));
        obj.insert("chunks".into(), JsonValue::Array(chunk_slice.to_vec()));
        let (st, resp) = http_post_json(
            &http_raw.addr,
            "/api/v1/edge/sync",
            &JsonValue::Object(obj).to_canonical_string(),
        );
        assert_eq!(st, 200, "raw9k chunk batch failed: {resp}");
    }
    for blob_slice in all_blobs.chunks(4_000) {
        let mut obj = BTreeMap::new();
        obj.insert("mode".into(), JsonValue::String("push".into()));
        obj.insert("blobs".into(), JsonValue::Array(blob_slice.to_vec()));
        let (st, resp) = http_post_json(
            &http_raw.addr,
            "/api/v1/edge/sync",
            &JsonValue::Object(obj).to_canonical_string(),
        );
        assert_eq!(st, 200, "raw9k blob recipe batch failed: {resp}");
    }
    let mut spans_obj = BTreeMap::new();
    spans_obj.insert("mode".into(), JsonValue::String("push".into()));
    spans_obj.insert("spans".into(), JsonValue::Array(all_spans));
    let (st_raw, resp_raw) = http_post_json(
        &http_raw.addr,
        "/api/v1/edge/sync",
        &JsonValue::Object(spans_obj).to_canonical_string(),
    );
    assert_eq!(
        st_raw, 200,
        "single raw 9,000 x 30 KiB (~264 MiB unique) spans push must return 200: {resp_raw}"
    );
    assert_eq!(
        tdb_raw.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(9_000)
    );
    http_raw.stop();

    // 3. Single 33 MiB span output pushed via chunked blob recipe.
    let big_33 = vec![b'Z'; 33 * 1024 * 1024];
    let bhash = trajectdb::crypto::blake3::hash(&big_33);
    let bhex = trajectdb::model::ids::Hash256(bhash).to_hex();
    let chunk_sz = 4 * 1024 * 1024;
    let mut part_hexes = Vec::new();
    let mut offset = 0usize;
    while offset < big_33.len() {
        let end = (offset + chunk_sz).min(big_33.len());
        let slice = &big_33[offset..end];
        let ch = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(slice)).to_hex();
        let comp = trajectdb::codec::lz4::compress(slice);
        let cb64 = trajectdb::codec::base64::base64_encode(&comp);
        let pbody = format!(
            r#"{{"mode":"push","chunks":[{{"hash":"{ch}","encoding":"lz4","lz4_b64":"{cb64}","raw_len":{}}}],"spans":[],"memories":[]}}"#,
            slice.len()
        );
        let (cst, cresp) = http_post_json(&http.addr, "/api/v1/edge/sync", &pbody);
        assert_eq!(cst, 200, "33 MiB chunk upload failed: {cresp}");
        part_hexes.push(format!(r#""{ch}""#));
        offset = end;
    }
    let tid2 = "88990011223344556677aabbccddeeff";
    let span_body = format!(
        r#"{{"mode":"push","chunks":[],"blobs":[{{"hash":"{bhex}","chunk_hashes":[{}]}}],"merkle_nodes":[],"spans":[{{"trace_id":"{tid2}","span_id":"8000000000000001","name":"big33","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{bhex}"}}],"memories":[]}}"#,
        part_hexes.join(",")
    );
    let (sst, sresp) = http_post_json(&http.addr, "/api/v1/edge/sync", &span_body);
    assert_eq!(sst, 200, "33 MiB single span must return 200: {sresp}");
    let got = tdb
        .db
        .get_trace_spans_hydrated(&TraceId::parse_flexible(tid2).unwrap())
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].output_text.len(), 33 * 1024 * 1024);

    http.stop();
}

/// 100 traces x 50 LLM spans with growing full-history prompts (5,000 spans, 127,500 materialized
/// turns) must succeed via both paginated `build_sync_delta_page` AND a single raw HTTP push on
/// both a single node and a level-1 Multi-Raft coordinator.
#[test]
fn edge_sync_quadratic_conversation_history_100_traces_x_50_turns_succeeds() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    let mut edge = TrajectEdgeDb::new();
    for t in 0..100usize {
        let trace_id = format!("cc{:030x}", t + 1);
        let mut history: Vec<(String, String)> = Vec::with_capacity(50);
        for k in 0..50usize {
            let role = if k % 2 == 0 { "user" } else { "assistant" };
            // First turn is trace-specific (100 distinct Merkle chains = 5,000 unique nodes);
            // later turns share 49 turn chunks so all 149 chunks + 5,000 nodes + 5,000 spans fit
            // inside one single push for direct raw-HTTP testing against both node and level-1 coord.
            let msg = if k == 0 {
                format!("trace {t} initial prompt context")
            } else {
                format!("shared conversation turn {k} message content")
            };
            history.push((role.into(), msg));
            edge.ingest_messages(
                &trace_id,
                &history,
                EdgeSpanMeta {
                    span_id: Some(format!("{:016x}", ((t as u64 + 1) << 16) + k as u64 + 1)),
                    name: Some(format!("turn_{k}")),
                    kind: Some("llm".into()),
                    status: Some("ok".into()),
                    timestamp_ms: 1_765_100_000_000 + (t * 50 + k) as u64,
                    output_text: Some(format!("ok-{k}")),
                    ..Default::default()
                },
            )
            .unwrap();
        }
    }

    // 1. Paginated SDK sync via `build_sync_delta_page`.
    let tdb_paged = TempDb::open("edge_sync_deep_history_paged");
    let http_paged = spawn_server(tdb_paged.db.clone(), "127.0.0.1:0", 2).expect("spawn paged");
    let known = HashSet::new();
    let mut cursor = 0usize;
    let mut pages = 0usize;
    let mut all_chunks = Vec::new();
    let mut all_nodes = Vec::new();
    let mut all_spans = Vec::new();
    loop {
        let page = edge.build_sync_delta_page(&known, cursor);
        let j = delta_to_push_json(&page);
        if let Some(arr) = j.get("chunks").and_then(|v| v.as_array()) {
            all_chunks.extend(arr.iter().cloned());
        }
        if let Some(arr) = j.get("merkle_nodes").and_then(|v| v.as_array()) {
            all_nodes.extend(arr.iter().cloned());
        }
        if let Some(arr) = j.get("spans").and_then(|v| v.as_array()) {
            all_spans.extend(arr.iter().cloned());
        }
        let (st, resp) = http_post_json(&http_paged.addr, "/api/v1/edge/sync", &j.to_canonical_string());
        assert_eq!(st, 200, "deep history page {pages} failed: {resp}");
        pages += 1;
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor.expect("next_cursor");
    }
    assert!(pages > 1, "127,500 turns must paginate across multiple SDK pages");
    assert_eq!(
        tdb_paged.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(5_000)
    );
    let tid0 = TraceId::parse_flexible(&format!("cc{:030x}", 1)).unwrap();
    let mut t0_spans = tdb_paged.db.get_trace_spans_hydrated(&tid0).unwrap();
    t0_spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(t0_spans.len(), 50);
    assert_eq!(t0_spans[49].input_messages.len(), 50);
    http_paged.stop();

    // 2. Single raw HTTP push containing ALL chunks + merkle_nodes + 5,000 spans (127,500 turns),
    //    sent to both a single node and a level-1 Multi-Raft coordinator.
    let mut combined_push = BTreeMap::new();
    combined_push.insert("mode".into(), JsonValue::String("push".into()));
    combined_push.insert("chunks".into(), JsonValue::Array(all_chunks));
    combined_push.insert("merkle_nodes".into(), JsonValue::Array(all_nodes));
    combined_push.insert("spans".into(), JsonValue::Array(all_spans));
    let raw_body = JsonValue::Object(combined_push).to_canonical_string();

    let tdb_raw = TempDb::open("edge_sync_deep_history_raw");
    let http_raw = spawn_server(tdb_raw.db.clone(), "127.0.0.1:0", 2).expect("spawn raw");
    let (st_node, r_node) = http_post_json(&http_raw.addr, "/api/v1/edge/sync", &raw_body);
    assert_eq!(st_node, 200, "127,500-turn single push must 200 on node: {r_node}");
    assert_eq!(
        tdb_raw.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(5_000)
    );
    let tid99 = TraceId::parse_flexible(&format!("cc{:030x}", 100)).unwrap();
    let mut t99_spans = tdb_raw.db.get_trace_spans_hydrated(&tid99).unwrap();
    t99_spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(t99_spans.len(), 50);
    assert_eq!(t99_spans[49].input_messages.len(), 50);
    http_raw.stop();

    // Level-1 Multi-Raft coordinator must also accept the 127,500-turn page with 200.
    let mr_dir = make_temp_dir("deep_history_mr_lvl1");
    let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", mr_dir.join("mr"));
    ncfg.heartbeat_ms = 25;
    ncfg.election_timeout_ms = 140;
    let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn raft node");
    let mr_db = Arc::new(TrajectDb::open(DbConfig::new(mr_dir.join("db"))).expect("open mr db"));
    let mr_http = spawn_server((*mr_db).clone(), "127.0.0.1:0", 2).expect("spawn mr http");
    node.add_shard(0, HashMap::new(), mr_db.clone(), None)
        .expect("add shard 0");
    wait_until(Duration::from_secs(10), "leader elected", || {
        node.shard_status(0)
            .is_ok_and(|s| s.role == RaftRole::Leader)
    });
    let mut topo = HashMap::new();
    topo.insert(
        0,
        vec![ShardReplicaEndpoint {
            node_id: 1,
            shard_id: 0,
            raft_addr: node.addr().to_string(),
            http_addr: format!("http://{}", mr_http.addr),
        }],
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(topo, None, "localhost"));
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", mr_http.addr)]);
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .expect("spawn coord");
    let (st_mr, r_mr) = http_post_json(&coord.addr, "/api/v1/edge/sync", &raw_body);
    assert_eq!(
        st_mr, 200,
        "level-1 Multi-Raft coordinator must accept 127,500-turn page: {r_mr}"
    );

    coord.stop();
    mr_http.stop();
    node.stop();
    let _ = std::fs::remove_dir_all(&mr_dir);
}

/// Coordinator placing a Merkle node whose multi-chunk `content_blob` recipe came from an earlier
/// push must route the node to the shard holding the stored `TEDG-BLOB` recipe (even when that
/// differs from `ring.route(content_blob)`), succeeding across all 3 pages with zero 400s.
#[test]
fn edge_sync_coordinator_merkle_node_referencing_earlier_multi_chunk_recipe() {
    let s0 = TempDb::open("n2_s0");
    let s1 = TempDb::open("n2_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring.clone(), "127.0.0.1:0").expect("spawn coord");

    // Find two chunks c1, c2 that route to the SAME shard `parts_sid`, while their combined
    // multi-chunk blob hash `B = blake3(c1 || c2)` routes to the OTHER shard!
    let (c1, c2, h1_hex, h2_hex, blob_hex, full_bytes) = (0u64..10_000)
        .find_map(|salt| {
            let p1 = format!("part1-salt-{salt}-{}", "A".repeat(64)).into_bytes();
            let p2 = format!("part2-salt-{salt}-{}", "B".repeat(64)).into_bytes();
            let k1 = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&p1)).to_hex();
            let k2 = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&p2)).to_hex();
            let sid1 = ring.route(&k1)?.shard_id;
            let sid2 = ring.route(&k2)?.shard_id;
            if sid1 != sid2 {
                return None;
            }
            let mut combined = Vec::with_capacity(p1.len() + p2.len());
            combined.extend_from_slice(&p1);
            combined.extend_from_slice(&p2);
            let bh =
                trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&combined)).to_hex();
            let b_sid = ring.route(&bh)?.shard_id;
            if b_sid == sid1 {
                return None;
            }
            Some((p1, p2, k1, k2, bh, combined))
        })
        .expect("find same-shard parts with cross-shard combined blob hash");

    // Page 1: store chunks + multi-chunk recipe (placed on `parts_sid`, NOT `ring.route(B)`).
    let p1_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{h1_hex}","data_b64":"{}"}},{{"hash":"{h2_hex}","data_b64":"{}"}}],"blobs":[{{"hash":"{blob_hex}","chunk_hashes":["{h1_hex}","{h2_hex}"]}}],"merkle_nodes":[],"spans":[],"memories":[]}}"#,
        trajectdb::codec::base64::base64_encode(&c1),
        trajectdb::codec::base64::base64_encode(&c2),
    );
    let (st1, r1) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p1_body);
    assert_eq!(st1, 200, "p1 chunks+recipe failed: {r1}");

    // Page 2: push Merkle node referencing stored multi-chunk recipe `blob_hex`.
    let node_hash = make_merkle_node_hash(None, "user", &full_bytes);
    let node_hex = trajectdb::model::ids::Hash256(node_hash).to_hex();
    let p2_body = format!(
        r#"{{"mode":"push","chunks":[],"blobs":[],"merkle_nodes":[{{"hash":"{node_hex}","role":"user","content_blob":"{blob_hex}"}}],"spans":[],"memories":[]}}"#
    );
    let (st2, r2) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p2_body);
    assert_eq!(st2, 200, "p2 merkle node referencing stored recipe failed: {r2}");
    assert!(!r2.contains("\"partial_commit\":true"), "unexpected partial commit: {r2}");

    // Page 3: push span referencing the persisted Merkle node and verify full hydration.
    let trace_id = "dd112233445566778899aabbccddeeff";
    let p3_body = format!(
        r#"{{"mode":"push","chunks":[],"blobs":[],"merkle_nodes":[],"spans":[{{"trace_id":"{trace_id}","span_id":"d000000000000001","name":"n2_span","kind":"llm","status":"ok","start_ns":1765200000000000000,"prompt_head_hash":"{node_hex}","output_text":"done"}}],"memories":[]}}"#
    );
    let (st3, r3) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p3_body);
    assert_eq!(st3, 200, "p3 span failed: {r3}");

    let tid = TraceId::parse_flexible(trace_id).unwrap();
    let mut got = s0.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got.is_empty() {
        got = s1.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].input_messages.len(), 1);
    assert_eq!(got[0].input_messages[0].role, "user");
    assert_eq!(
        got[0].input_messages[0].content,
        String::from_utf8(full_bytes).unwrap()
    );

    coord.stop();
    h0.stop();
    h1.stop();
}

/// Rolling upgrade Order B (coordinator first, then shards one by one):
/// Stage 1: upgraded coordinator + 2 v1.12.0 shards -> Page 1 and Page 2 succeed without 400 or
///          derived_chunks; blob-only memories return atomic 400.
/// Stage 2: upgraded coordinator + [upgraded shard 0, v1.12.0 shard 1] (mixed) -> Page 1 and
///          Page 2 succeed across both shards with zero 400 or partial_commit.
/// Stage 3: upgraded coordinator + [upgraded shard 0, upgraded shard 1] -> full cross-shard
///          resolution activates automatically and repairs earlier empty-payload spans in place.
#[test]
fn edge_sync_order_b_rolling_upgrade_v112_mixed_and_upgraded_shards() {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let spawn_v112_mock_shard = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_bg = stop.clone();
        let seen_bg = seen.clone();
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut content_len = 0usize;
                        let mut header_end = None;
                        while let Ok(n) = stream.read(&mut tmp) {
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none()
                                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let hdr = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr.lines() {
                                    if let Some(v) = line
                                        .strip_prefix("Content-Length:")
                                        .or_else(|| line.strip_prefix("content-length:"))
                                    {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(he) = header_end
                                && buf.len() >= he + content_len
                            {
                                break;
                            }
                        }
                        let Some(he) = header_end else { continue };
                        let req_line = String::from_utf8_lossy(&buf[..he])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        if req_line.starts_with("GET /health") {
                            // v1.12.0 `/health` has NO `X-TrajectDB-Edge-Sync-Resolution` header.
                            let body = r#"{"status":"ok","engine":"trajectdb"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-TrajectDB-Read-Only-Support: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            continue;
                        }
                        let body_str = String::from_utf8_lossy(&buf[he..]).into_owned();
                        seen_bg.lock().unwrap().push(body_str.clone());
                        let parsed = json::parse(&body_str).unwrap_or(JsonValue::Null);
                        let n_chunks = parsed
                            .get("chunks")
                            .and_then(|v| v.as_array())
                            .map_or(0, |a| a.len());
                        let n_spans = parsed
                            .get("spans")
                            .and_then(|v| v.as_array())
                            .map_or(0, |a| a.len());
                        let resp_body = format!(
                            r#"{{"ok":true,"ingested_spans":{n_spans},"ingested_memories":0,"ingested_chunks":{n_chunks},"deduped_chunks":0}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, stop, seen, handle)
    };

    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let full = delta_to_push_json(&delta);
    let mut page1 = full.clone();
    if let JsonValue::Object(ref mut m) = page1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let mut page2_spans_only = full.clone();
    if let JsonValue::Object(ref mut m) = page2_spans_only {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let mut page2_with_mems = full;
    if let JsonValue::Object(ref mut m) = page2_with_mems {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
    }

    // Stage 1: Upgraded coordinator + 2 v1.12.0 shards.
    let (v0_addr, v0_stop, v0_seen, v0_thr) = spawn_v112_mock_shard();
    let (v1_addr, v1_stop, v1_seen, v1_thr) = spawn_v112_mock_shard();
    let mut ring1 = ConsistentHashRing::new(128);
    ring1.add_shard(0, vec![format!("http://{v0_addr}")]);
    ring1.add_shard(1, vec![format!("http://{v1_addr}")]);
    let coord1 = spawn_coordinator(ring1, "127.0.0.1:0").expect("spawn coord1");

    let (s1_p1, r1_p1) =
        http_post_json(&coord1.addr, "/api/v1/edge/sync", &page1.to_canonical_string());
    assert_eq!(s1_p1, 200, "stage 1 page 1 failed: {r1_p1}");
    let (s1_p2, r1_p2) = http_post_json(
        &coord1.addr,
        "/api/v1/edge/sync",
        &page2_spans_only.to_canonical_string(),
    );
    assert_eq!(s1_p2, 200, "stage 1 page 2 must 200 on v1.12.0 shards: {r1_p2}");
    assert!(!r1_p2.contains("\"partial_commit\":true"));
    let (s1_mem, r1_mem) = http_post_json(
        &coord1.addr,
        "/api/v1/edge/sync",
        &page2_with_mems.to_canonical_string(),
    );
    assert_eq!(s1_mem, 400, "stage 1 blob-only memories must 400 atomically: {r1_mem}");
    assert!(!r1_mem.contains("\"partial_commit\":true"));
    for body in v0_seen.lock().unwrap().iter().chain(v1_seen.lock().unwrap().iter()) {
        assert!(!body.contains("derived_chunks"), "must never emit derived_chunks: {body}");
    }
    coord1.stop();
    v0_stop.store(true, Ordering::Relaxed);
    let _ = v0_thr.join();

    // Stage 2 (MIXED): Upgraded coordinator + [real upgraded shard 0, v1.12.0 shard 1].
    let s0 = TempDb::open("order_b_s0");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn upgraded s0");
    let mut ring2 = ConsistentHashRing::new(128);
    ring2.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring2.add_shard(1, vec![format!("http://{v1_addr}")]);
    let coord2 = spawn_coordinator(ring2.clone(), "127.0.0.1:0").expect("spawn coord2");

    // Push Page 1 and Page 2 (spans targeting BOTH shards) while mixed.
    let (s2_p1, r2_p1) =
        http_post_json(&coord2.addr, "/api/v1/edge/sync", &page1.to_canonical_string());
    assert_eq!(s2_p1, 200, "stage 2 mixed page 1 failed: {r2_p1}");
    let (s2_p2, r2_p2) = http_post_json(
        &coord2.addr,
        "/api/v1/edge/sync",
        &page2_spans_only.to_canonical_string(),
    );
    assert_eq!(s2_p2, 200, "stage 2 mixed page 2 must 200 with zero 400: {r2_p2}");
    assert!(!r2_p2.contains("\"partial_commit\":true"));

    // Also push an extra span whose trace routes specifically to upgraded shard 0, with an
    // output_blob reference, verifying shard 0 stores it in compat mode without 400.
    let s0_trace = (1u64..1_000)
        .map(|i| format!("ee{i:030x}"))
        .find(|t| ring2.route(t).is_some_and(|sg| sg.shard_id == 0))
        .expect("find trace routing to shard 0");
    let sample_blob = delta.spans[0]
        .output_blob
        .clone()
        .expect("fixture span 0 must have output_blob");
    let mixed_s0_span = format!(
        r#"{{"mode":"push","spans":[{{"trace_id":"{s0_trace}","span_id":"e000000000000001","name":"mixed_s0","kind":"llm","status":"ok","start_ns":1765300000000000000,"output_blob":"{sample_blob}"}}]}}"#
    );
    let (sm, rm) = http_post_json(&coord2.addr, "/api/v1/edge/sync", &mixed_s0_span);
    assert_eq!(sm, 200, "mixed span on upgraded shard 0 must 200: {rm}");
    // In mixed compat mode, client-supplied derived_chunks must also be stripped cleanly
    // rather than causing a partial commit against the upgraded shard.
    let mixed_derived = format!(
        r#"{{"mode":"push","derived_chunks":[{{"hash":"{sample_blob}","data_b64":"AA=="}}],"spans":[{{"trace_id":"{s0_trace}","span_id":"e000000000000002","name":"mixed_dc","kind":"llm","status":"ok","start_ns":1765300000000000001,"output_text":"ok"}}],"memories":[]}}"#
    );
    let (sdm, rdm) = http_post_json(&coord2.addr, "/api/v1/edge/sync", &mixed_derived);
    assert_eq!(sdm, 200, "mixed compat mode must strip derived_chunks without partial commit: {rdm}");
    assert!(!rdm.contains("\"partial_commit\":true"));
    coord2.stop();
    v1_stop.store(true, Ordering::Relaxed);
    let _ = v1_thr.join();

    // Stage 3 (COMPLETE): Upgraded coordinator + [upgraded shard 0, upgraded shard 1].
    let s1 = TempDb::open("order_b_s1");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn upgraded s1");
    let mut ring3 = ConsistentHashRing::new(128);
    ring3.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring3.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord3 = spawn_coordinator(ring3, "127.0.0.1:0").expect("spawn coord3");

    let (s3_p1, r3_p1) =
        http_post_json(&coord3.addr, "/api/v1/edge/sync", &page1.to_canonical_string());
    assert_eq!(s3_p1, 200, "stage 3 page 1 failed: {r3_p1}");
    let (s3_p2, r3_p2) = http_post_json(
        &coord3.addr,
        "/api/v1/edge/sync",
        &page2_with_mems.to_canonical_string(),
    );
    assert_eq!(s3_p2, 200, "stage 3 page 2 with memories failed: {r3_p2}");

    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut got = s0.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got.is_empty() {
        got = s1.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    got.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].input_messages.len(), 2);
    assert_eq!(got[2].output_text, big_output);

    // Re-pushing the earlier mixed-stage empty span on shard 0 repairs it in place at _version=0.
    let (sr, rr) = http_post_json(&coord3.addr, "/api/v1/edge/sync", &mixed_s0_span);
    assert_eq!(sr, 200, "stage 3 repair push failed: {rr}");
    let mut repaired = s0
        .db
        .get_trace_spans_hydrated(&TraceId::parse_flexible(&s0_trace).unwrap())
        .unwrap();
    repaired.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(repaired.len(), 2);
    assert_eq!(repaired[0].lww_version(), 0);
    assert_eq!(repaired[0].output_text, "Waypoint alpha-7 verified safe.");
    assert_eq!(repaired[1].output_text, "ok");

    coord3.stop();
    h0.stop();
    h1.stop();
}

/// Plain 2-shard coordinator must split oversized resolved memories (> 32 MiB) into sub-batches,
/// accept a single 31 MiB resolved span, and reject a single span escaping > 32 MiB atomically.
#[test]
fn edge_sync_coordinator_splits_large_memories_and_guards_oversized_single_span() {
    let s0 = TempDb::open("coord_b2_s0");
    let s1 = TempDb::open("coord_b2_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");

    // 1. 4,096 memories totaling ~40 MiB referencing stored LZ4 chunk (all same user -> 1 shard).
    let mem_content = vec![b'm'; 10 * 1024];
    let mhash = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&mem_content)).to_hex();
    let mcomp = trajectdb::codec::lz4::compress(&mem_content);
    let mb64 = trajectdb::codec::base64::base64_encode(&mcomp);
    let p1 = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{mhash}","encoding":"lz4","lz4_b64":"{mb64}","raw_len":{}}}],"spans":[],"memories":[]}}"#,
        mem_content.len()
    );
    let (sp1, rp1) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p1);
    assert_eq!(sp1, 200, "mem chunk p1: {rp1}");
    let mems: Vec<String> = (0..4_096usize)
        .map(|i| {
            format!(
                r#"{{"id":"mem-{i:04}","user_id":"heavy-user","content_blob":"{mhash}","ingested_at_ms":1765000000000,"importance":0.5}}"#
            )
        })
        .collect();
    let p2 = format!(
        r#"{{"mode":"push","chunks":[],"spans":[],"memories":[{}]}}"#,
        mems.join(",")
    );
    let (sp2, rp2) = http_post_json(&coord.addr, "/api/v1/edge/sync", &p2);
    assert_eq!(sp2, 200, "40 MiB memories page must split and succeed: {rp2}");
    let m0 = s0.db.query("SELECT count() FROM memories").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    let m1 = s1.db.query("SELECT count() FROM memories").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(m0 + m1, 4_096, "all 4,096 memories must be persisted across shards");

    // 2. Single 31 MiB plain ASCII resolved span across 2 shards must succeed with 200.
    let plain_31 = vec![b'a'; 31 * 1024 * 1024];
    let p31_hash = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&plain_31)).to_hex();
    let mut p31_parts = Vec::new();
    let mut off = 0usize;
    while off < plain_31.len() {
        let end = (off + 4 * 1024 * 1024).min(plain_31.len());
        let slice = &plain_31[off..end];
        let ph = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(slice)).to_hex();
        let comp = trajectdb::codec::lz4::compress(slice);
        let b64 = trajectdb::codec::base64::base64_encode(&comp);
        let body = format!(
            r#"{{"mode":"push","chunks":[{{"hash":"{ph}","encoding":"lz4","lz4_b64":"{b64}","raw_len":{}}}],"spans":[],"memories":[]}}"#,
            slice.len()
        );
        let (st, r) = http_post_json(&coord.addr, "/api/v1/edge/sync", &body);
        assert_eq!(st, 200, "31 MiB chunk upload: {r}");
        p31_parts.push(format!(r#""{ph}""#));
        off = end;
    }
    let tid31 = "98001122334455667788aabbccddeeff";
    let ok_31_span = format!(
        r#"{{"mode":"push","chunks":[],"blobs":[{{"hash":"{p31_hash}","chunk_hashes":[{}]}}],"merkle_nodes":[],"spans":[{{"trace_id":"{tid31}","span_id":"9000000000000031","name":"plain31","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{p31_hash}"}}],"memories":[]}}"#,
        p31_parts.join(",")
    );
    let (s31, r31) = http_post_json(&coord.addr, "/api/v1/edge/sync", &ok_31_span);
    assert_eq!(s31, 200, "31 MiB plain resolved span must 200 on coordinator: {r31}");
    let tid31_id = TraceId::parse_flexible(tid31).unwrap();
    let mut got31 = s0.db.get_trace_spans_hydrated(&tid31_id).unwrap_or_default();
    if got31.is_empty() {
        got31 = s1.db.get_trace_spans_hydrated(&tid31_id).unwrap_or_default();
    }
    assert_eq!(got31.len(), 1);
    assert_eq!(got31[0].output_text.len(), 31 * 1024 * 1024);

    // 3. Single 6 MiB control-char span (which would escape to ~36 MiB JSON if inlined) succeeds
    //    with 200 because the coordinator preserves compact blob references across shards.
    let ctrl_raw = vec![0x01u8; 6 * 1024 * 1024];
    let chash = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&ctrl_raw)).to_hex();
    let c0 = &ctrl_raw[..4 * 1024 * 1024];
    let c1 = &ctrl_raw[4 * 1024 * 1024..];
    let h_c0 = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(c0)).to_hex();
    let h_c1 = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(c1)).to_hex();
    for part in [c0, c1] {
        let ph = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(part)).to_hex();
        let comp = trajectdb::codec::lz4::compress(part);
        let b64 = trajectdb::codec::base64::base64_encode(&comp);
        let body = format!(
            r#"{{"mode":"push","chunks":[{{"hash":"{ph}","encoding":"lz4","lz4_b64":"{b64}","raw_len":{}}}],"spans":[],"memories":[]}}"#,
            part.len()
        );
        let (st, r) = http_post_json(&coord.addr, "/api/v1/edge/sync", &body);
        assert_eq!(st, 200, "ctrl chunk upload: {r}");
    }
    let ctrl_tid = "99001122334455667788aabbccddeeff";
    let ctrl_span = format!(
        r#"{{"mode":"push","chunks":[],"blobs":[{{"hash":"{chash}","chunk_hashes":["{h_c0}","{h_c1}"]}}],"merkle_nodes":[],"spans":[{{"trace_id":"{ctrl_tid}","span_id":"9000000000000001","name":"esc","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{chash}"}}],"memories":[]}}"#
    );
    let (sb, rb) = http_post_json(&coord.addr, "/api/v1/edge/sync", &ctrl_span);
    assert_eq!(sb, 200, "reference-preserving coordinator must accept 6 MiB control-char span: {rb}");
    let ctrl_tid_id = TraceId::parse_flexible(ctrl_tid).unwrap();
    let mut got_ctrl = s0.db.get_trace_spans_hydrated(&ctrl_tid_id).unwrap_or_default();
    if got_ctrl.is_empty() {
        got_ctrl = s1.db.get_trace_spans_hydrated(&ctrl_tid_id).unwrap_or_default();
    }
    assert_eq!(got_ctrl.len(), 1);
    assert_eq!(got_ctrl[0].output_text.len(), 6 * 1024 * 1024);

    coord.stop();
    h0.stop();
    h1.stop();
}

/// Equal-version repair of an empty-payload span must preserve all existing non-empty metadata
/// fields (model, tokens, cost, custom attributes) while filling missing payload text.
#[test]
fn edge_sync_equal_version_repair_preserves_existing_metadata_and_attrs() {
    let trace_id = "aa112233445566778899bbccddeeff00";
    let span_id = "a100000000000001";
    let tdb = TempDb::open("repair_preserve_meta");
    let seeded = Span::from_json(
        &json::parse(&format!(
            r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"meta_row","kind":"llm","status":"ok","model":"gpt-4o","input_tokens":120,"cost_usd":0.01,"start_ns":1765030000000000000,"attributes":{{"customer":"acme"}}}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    tdb.db.ingest_spans(vec![seeded]).unwrap();

    let mut edge = TrajectEdgeDb::new();
    edge.ingest_span(EdgeSpan {
        span_id: span_id.into(),
        trace_id: trace_id.into(),
        name: "meta_row".into(),
        kind: "llm".into(),
        status: "ok".into(),
        timestamp_ms: 1_765_030_000_000,
        output_text: Some("filled from edge blob".into()),
        ..Default::default()
    })
    .unwrap();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let body = delta_to_push_json(&delta).to_canonical_string();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let (st, resp) = http_post_json(&http.addr, "/api/v1/edge/sync", &body);
    http.stop();
    assert_eq!(st, 200, "repair push failed: {resp}");

    let spans = tdb
        .db
        .get_trace_spans_hydrated(&TraceId::parse_flexible(trace_id).unwrap())
        .unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].lww_version(), 0);
    assert_eq!(spans[0].model, "gpt-4o");
    assert_eq!(spans[0].input_tokens, 120);
    assert!((spans[0].cost_usd - 0.01).abs() < 1e-9);
    assert_eq!(
        spans[0].attributes.get("customer").and_then(|v| v.as_str()),
        Some("acme")
    );
    assert_eq!(spans[0].output_text, "filled from edge blob");
}

/// Rolling upgrade Order A (shards upgraded ahead of a `v1.12.0` Raft-control-plane coordinator):
/// Stage 1: A `v1.12.0` coordinator stamps `x-trajectdb-topology-epoch` without
///          `X-TrajectDB-Edge-Sync-Resolution: 1` and splits chunks/spans across 2 upgraded shards
///          while copying `blobs`/`merkle_nodes` to both. Both shards stay in `v1.12.0` compat
///          mode and return 200 with zero 400s or partial commits (while a direct single-node push
///          without `x-trajectdb-topology-epoch` referencing a missing blob still returns 400).
/// Stage 2: Once the coordinator is upgraded and stamps `X-TrajectDB-Edge-Sync-Resolution: 1`,
///          cross-shard resolution activates and re-pushing repairs the Stage 1 empty-payload
///          spans in place at `_version = 0`.
#[test]
fn edge_sync_order_a_rolling_upgrade_v112_raft_coordinator_with_upgraded_shards() {
    use trajectdb::cluster::route_classes::split_edge_sync_push;

    let http_post_json_hdrs = |addr: &str, path: &str, body: &str, extra_hdrs: &[(&str, &str)]| -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("http connect");
        stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut hdr_block = String::new();
        for (k, v) in extra_hdrs {
            hdr_block.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{hdr_block}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw);
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body_part = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or("");
        (status, body_part.to_string())
    };

    let s0 = TempDb::open("order_a_s0");
    let s1 = TempDb::open("order_a_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn upgraded s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn upgraded s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);

    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let full = delta_to_push_json(&delta);
    let mut page1 = full.clone();
    if let JsonValue::Object(ref mut m) = page1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let mut page2_spans = full.clone();
    if let JsonValue::Object(ref mut m) = page2_spans {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }

    let route_key = |k: &str| ring.route(k).map(|sg| sg.shard_id);
    let span_key = |sp: &JsonValue| {
        sp.get("trace_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    // Stage 1: Simulate exact v1.12.0 Raft-control-plane coordinator split (`split_edge_sync_push`
    // + `x-trajectdb-topology-epoch: 1`, without `X-TrajectDB-Edge-Sync-Resolution: 1`).
    for (page_label, page_val) in [("page1", &page1), ("page2", &page2_spans)] {
        let parts = split_edge_sync_push(page_val, span_key, route_key).expect("split push");
        assert!(!parts.is_empty(), "{page_label} must route to shards");
        for (sid, part) in parts {
            let addr = if sid == 0 { &h0.addr } else { &h1.addr };
            let (st, resp) = http_post_json_hdrs(
                addr,
                "/api/v1/edge/sync",
                &part.to_canonical_string(),
                &[("x-trajectdb-topology-epoch", "1")],
            );
            assert_eq!(
                st, 200,
                "Order A Stage 1 {page_label} on upgraded shard {sid} must return 200: {resp}"
            );
        }
    }

    // Control: Direct single-node push (NO `x-trajectdb-topology-epoch`) with a missing blob on an
    // upgraded shard MUST still return 400.
    let direct_missing = format!(
        r#"{{"mode":"push","spans":[{{"trace_id":"{trace_id}","span_id":"f000000000000001","name":"missing","kind":"llm","status":"ok","start_ns":1765400000000000000,"output_blob":"{}"}}]}}"#,
        "ab".repeat(32)
    );
    let (st_direct, resp_direct) = http_post_json(&h0.addr, "/api/v1/edge/sync", &direct_missing);
    assert_eq!(
        st_direct, 400,
        "direct single-node push with missing blob must still return 400: {resp_direct}"
    );
    // Upgraded coordinator header with topology epoch must ALSO enforce strict resolution.
    let (st_upgraded_hdr, resp_upgraded_hdr) = http_post_json_hdrs(
        &h0.addr,
        "/api/v1/edge/sync",
        &direct_missing,
        &[
            ("x-trajectdb-topology-epoch", "1"),
            ("X-TrajectDB-Edge-Sync-Resolution", "1"),
        ],
    );
    assert_eq!(
        st_upgraded_hdr, 400,
        "upgraded coordinator header must enforce strict shard verification: {resp_upgraded_hdr}"
    );

    // Stage 2: Upgraded coordinator in front of the same 2 shards repairs Stage 1 spans in place.
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn upgraded coord");
    let (st_s2, resp_s2) =
        http_post_json(&coord.addr, "/api/v1/edge/sync", &full.to_canonical_string());
    assert_eq!(st_s2, 200, "Order A Stage 2 upgraded coordinator sync failed: {resp_s2}");

    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut got = s0.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got.is_empty() {
        got = s1.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    got.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].lww_version(), 0);
    assert_eq!(got[0].input_messages.len(), 2);
    assert_eq!(got[2].lww_version(), 0);
    assert_eq!(got[2].output_text, big_output);

    coord.stop();
    h0.stop();
    h1.stop();
}

/// Oversized single-span prompt chain and high-count distinct-output page:
/// - A single 600-turn span (~65.7 MiB resolved, > 64 MiB) succeeds with 200 on both a single
///   node and a 2-shard coordinator.
/// - A v1.12.0-style spans page of 10,000 spans referencing distinct compressible 60 KiB outputs
///   (~586 MiB resolved, > 512 MiB) succeeds with 200 on both a single node and a 2-shard
///   coordinator.
#[test]
fn edge_sync_large_span_and_high_count_page_succeed() {
    let single = TempDb::open("large_page_single");
    let h_single = spawn_server(single.db.clone(), "127.0.0.1:0", 2).expect("spawn single");
    let s0 = TempDb::open("large_page_s0");
    let s1 = TempDb::open("large_page_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");

    // (a) 600-turn agent history averaging ~112 KiB/turn (~65.7 MiB resolved for one span).
    let turn_len = 112 * 1024;
    let mut chunk_entries = Vec::with_capacity(600);
    let mut node_entries = Vec::with_capacity(600);
    let mut prev: Option<[u8; 32]> = None;
    for i in 0..600usize {
        let mut raw = vec![b'a' + (i % 26) as u8; turn_len];
        let tag = format!("turn-{i:04}:");
        raw[..tag.len()].copy_from_slice(tag.as_bytes());
        let chash = trajectdb::crypto::blake3::hash(&raw);
        let chex = trajectdb::model::ids::Hash256(chash).to_hex();
        let comp = trajectdb::codec::lz4::compress(&raw);
        let lz4_b64 = trajectdb::codec::base64::base64_encode(&comp);
        chunk_entries.push(format!(
            r#"{{"hash":"{chex}","encoding":"lz4","lz4_b64":"{lz4_b64}","raw_len":{turn_len}}}"#
        ));
        let nhash = make_merkle_node_hash(prev, "user", &raw);
        let nhex = trajectdb::model::ids::Hash256(nhash).to_hex();
        let pjson = prev
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        node_entries.push(format!(
            r#"{{"hash":"{nhex}","role":"user","content_blob":"{chex}"{pjson}}}"#
        ));
        prev = Some(nhash);
    }
    let tip600_hex = trajectdb::model::ids::Hash256(prev.unwrap()).to_hex();
    // Upload chunks in 250-chunk pages (each ~28 MiB raw <= 32 MiB chunk batch cap).
    for target in [&h_single.addr, &coord.addr] {
        for batch in chunk_entries.chunks(250) {
            let body = format!(
                r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
                batch.join(",")
            );
            let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &body);
            assert_eq!(st, 200, "600-turn chunk batch failed on {target}: {resp}");
        }
        let tid600 = "a6000000000000000000000000000600";
        let span_body = format!(
            r#"{{"mode":"push","chunks":[],"blobs":[],"merkle_nodes":[{}],"spans":[{{"trace_id":"{tid600}","span_id":"a600000000000600","name":"long600","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{tip600_hex}","output_text":"done"}}],"memories":[]}}"#,
            node_entries.join(",")
        );
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &span_body);
        assert_eq!(st, 200, "65.7 MiB single span must 200 on {target}: {resp}");
    }
    let tid600_id = TraceId::parse_flexible("a6000000000000000000000000000600").unwrap();
    let got_single = single.db.get_trace_spans_hydrated(&tid600_id).unwrap();
    assert_eq!(got_single.len(), 1);
    assert_eq!(got_single[0].input_messages.len(), 600);
    assert!(got_single[0].input_messages[599].content.starts_with("turn-0599:"));
    let mut got_coord = s0.db.get_trace_spans_hydrated(&tid600_id).unwrap_or_default();
    if got_coord.is_empty() {
        got_coord = s1.db.get_trace_spans_hydrated(&tid600_id).unwrap_or_default();
    }
    assert_eq!(got_coord.len(), 1);
    assert_eq!(got_coord[0].input_messages.len(), 600);

    // (b) v1.12.0-style spans page: 10,000 spans with distinct 60 KiB outputs (~586 MiB resolved).
    let out_len = 60 * 1024;
    let mut out_hashes = Vec::with_capacity(10_000);
    let mut cur_chunks = Vec::with_capacity(500);
    for i in 0..10_000usize {
        let mut raw = vec![b'x'; out_len];
        let tag = format!("distinct-out-{i:05}:");
        raw[..tag.len()].copy_from_slice(tag.as_bytes());
        let h = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
        let comp = trajectdb::codec::lz4::compress(&raw);
        let lz4_b64 = trajectdb::codec::base64::base64_encode(&comp);
        cur_chunks.push(format!(
            r#"{{"hash":"{h}","encoding":"lz4","lz4_b64":"{lz4_b64}","raw_len":{out_len}}}"#
        ));
        out_hashes.push(h);
        if cur_chunks.len() == 500 {
            let body = format!(
                r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
                cur_chunks.join(",")
            );
            for target in [&h_single.addr, &coord.addr] {
                let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &body);
                assert_eq!(st, 200, "60 KiB chunk batch failed on {target}: {resp}");
            }
            cur_chunks.clear();
        }
    }
    let tid10k = "a6000000000000000000000000010000";
    let spans10k: Vec<String> = out_hashes
        .iter()
        .enumerate()
        .map(|(i, h)| {
            format!(
                r#"{{"trace_id":"{tid10k}","span_id":"{:016x}","name":"o{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{h}"}}"#,
                0xa600_0000_0001_0000u64 + i as u64
            )
        })
        .collect();
    let spans_page = format!(
        r#"{{"mode":"push","chunks":[],"spans":[{}],"memories":[]}}"#,
        spans10k.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &spans_page);
        assert_eq!(st, 200, "10k x 60 KiB (~586 MiB) v1.12.0 spans page must 200 on {target}: {resp}");
    }
    let c_single = single
        .db
        .query(&format!("SELECT count() FROM spans WHERE trace_id = '{tid10k}'"))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(c_single, 10_000);
    let c0 = s0
        .db
        .query(&format!("SELECT count() FROM spans WHERE trace_id = '{tid10k}'"))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let c1 = s1
        .db
        .query(&format!("SELECT count() FROM spans WHERE trace_id = '{tid10k}'"))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(c0 + c1, 10_000);

    coord.stop();
    h0.stop();
    h1.stop();
    h_single.stop();
}

/// Deep full-history conversation chains:
/// - 1 trace of 1,000 full-history LLM spans with 1 KiB turns (500,500 turns, ~575 MB naive)
///   succeeds with 200 on both a single node and a 2-shard coordinator.
/// - 20 traces x 500 steps (10,000 spans, 2,505,000 turns) succeeds with 200 on both a single
///   node and a 2-shard coordinator.
#[test]
fn edge_sync_deep_prompt_chain_1000_turns_and_20_traces_x_500_turns_succeed() {
    let single = TempDb::open("deep_chain_single");
    let h_single = spawn_server(single.db.clone(), "127.0.0.1:0", 2).expect("spawn single");
    let s0 = TempDb::open("deep_chain_s0");
    let s1 = TempDb::open("deep_chain_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");

    // (a) 1 trace x 1,000 full-history turns (1 KiB each) = 500,500 turns, ~575 MB naive.
    let tid_1k = "b1000000000000000000000000001000";
    let mut chunks_1k = Vec::with_capacity(1_000);
    let mut nodes_1k = Vec::with_capacity(1_000);
    let mut spans_1k = Vec::with_capacity(1_000);
    let mut prev: Option<[u8; 32]> = None;
    for i in 0..1_000usize {
        let mut raw = vec![b'm'; 1024];
        let tag = format!("t1k-{i:04}:");
        raw[..tag.len()].copy_from_slice(tag.as_bytes());
        let ch = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
        let b64 = trajectdb::codec::base64::base64_encode(&raw);
        chunks_1k.push(format!(r#"{{"hash":"{ch}","data_b64":"{b64}"}}"#));
        let nh = make_merkle_node_hash(prev, "user", &raw);
        let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
        let pjson = prev
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        nodes_1k.push(format!(
            r#"{{"hash":"{nhex}","role":"user","content_blob":"{ch}"{pjson}}}"#
        ));
        spans_1k.push(format!(
            r#"{{"trace_id":"{tid_1k}","span_id":"{:016x}","name":"s{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{nhex}","output_text":"ok"}}"#,
            0xb100_0000_0000_0000u64 + i as u64
        ));
        prev = Some(nh);
    }
    let body_1k = format!(
        r#"{{"mode":"push","chunks":[{}],"blobs":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
        chunks_1k.join(","),
        nodes_1k.join(","),
        spans_1k.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &body_1k);
        assert_eq!(st, 200, "1,000-turn full-history trace (500,500 turns) must 200 on {target}: {resp}");
    }

    // (b) 20 traces x 500 steps = 10,000 spans, 2,505,000 turns.
    let shared_turn = vec![b'q'; 256];
    let shared_ch =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&shared_turn)).to_hex();
    let shared_b64 = trajectdb::codec::base64::base64_encode(&shared_turn);
    let mut nodes_20x500 = Vec::with_capacity(10_000);
    let mut spans_20x500 = Vec::with_capacity(10_000);
    for t in 0..20usize {
        let tid = format!("b20000000000000000000000000000{t:02x}");
        let mut p: Option<[u8; 32]> = None;
        for step in 0..500usize {
            let role = format!("r{t}");
            let nh = make_merkle_node_hash(p, &role, &shared_turn);
            let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
            let pjson = p
                .map(|ph| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(ph).to_hex()))
                .unwrap_or_default();
            nodes_20x500.push(format!(
                r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{shared_ch}"{pjson}}}"#
            ));
            spans_20x500.push(format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"t{t}_s{step}","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{nhex}","output_text":"ok"}}"#,
                0xb200_0000_0000_0000u64 + (t * 500 + step) as u64
            ));
            p = Some(nh);
        }
    }
    let body_20x500 = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{shared_ch}","data_b64":"{shared_b64}"}}],"blobs":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
        nodes_20x500.join(","),
        spans_20x500.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &body_20x500);
        assert_eq!(st, 200, "20 traces x 500 steps (2.5M turns) must 200 on {target}: {resp}");
    }

    coord.stop();
    h0.stop();
    h1.stop();
    h_single.stop();
}

/// Multi-Raft Order A rolling-upgrade apply-level boundary:
/// - While Multi-Raft shard groups remain at apply level 1 (e.g. `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1`),
///   a v1.12.0 coordinator without a Raft control plane (no `x-trajectdb-topology-epoch` and no
///   `X-TrajectDB-Edge-Sync-Resolution` header) succeeds with 200 across both shard groups.
/// - Once a Multi-Raft group adopts apply level 2 without a Raft control plane, a v1.12.0 split
///   push without the epoch or resolution header returns 400 on the spans shard (confirming that
///   deployments without a Raft control plane must upgrade the coordinator before level 2), while
///   either a Raft control plane (`x-trajectdb-topology-epoch: 1`) or an upgraded coordinator
///   succeeds with 200.
#[test]
fn edge_sync_order_a_multiraft_level1_and_level2_boundary() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::apply_level::{
        APPLY_LEVEL_STATE_FILE, LEVEL_EDGE_SYNC_BLOB_RESOLUTION, encode_apply_level_state,
    };
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardLeaderRouter,
        ShardRaftConfig, ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::cluster::route_classes::split_edge_sync_push;

    let spawn_two_shard_mr = |tag: &str, level: u32| {
        let root = make_temp_dir(tag);
        let raft_dir = root.join("mr");
        for sid in [0u32, 1u32] {
            let pdir = raft_dir.join("multi_raft").join(format!("shard_{sid}"));
            std::fs::create_dir_all(&pdir).unwrap();
            std::fs::write(
                pdir.join(APPLY_LEVEL_STATE_FILE),
                encode_apply_level_state(level),
            )
            .unwrap();
        }
        let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", raft_dir.clone());
        ncfg.heartbeat_ms = 25;
        ncfg.election_timeout_ms = 140;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn mr node");
        let db0 = Arc::new(TrajectDb::open(DbConfig::new(root.join("db0"))).unwrap());
        let db1 = Arc::new(TrajectDb::open(DbConfig::new(root.join("db1"))).unwrap());
        let h0 = spawn_server((*db0).clone(), "127.0.0.1:0", 2).unwrap();
        let h1 = spawn_server((*db1).clone(), "127.0.0.1:0", 2).unwrap();
        for (sid, db) in [(0u32, db0.clone()), (1u32, db1.clone())] {
            let mut scfg = ShardRaftConfig::new(
                sid,
                1,
                node.addr().to_string(),
                HashMap::new(),
                raft_dir.clone(),
                db,
            );
            scfg.heartbeat_ms = 25;
            scfg.election_timeout_ms = 140;
            scfg.apply_level_max_override = Some(level);
            node.manager().open_and_add_shard(scfg).unwrap();
        }
        for sid in [0u32, 1u32] {
            wait_until(Duration::from_secs(10), "mr shard leader", || {
                node.shard_status(sid)
                    .is_ok_and(|s| s.role == RaftRole::Leader && s.apply_level == level)
            });
        }
        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
        ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
        let mut topo = HashMap::new();
        topo.insert(
            0,
            vec![ShardReplicaEndpoint {
                node_id: 1,
                shard_id: 0,
                raft_addr: node.addr().to_string(),
                http_addr: format!("http://{}", h0.addr),
            }],
        );
        topo.insert(
            1,
            vec![ShardReplicaEndpoint {
                node_id: 1,
                shard_id: 1,
                raft_addr: node.addr().to_string(),
                http_addr: format!("http://{}", h1.addr),
            }],
        );
        (root, node, db0, db1, h0, h1, ring, topo)
    };

    let (edge, trace_id, big_output) = build_rich_edge_fixture();
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let full = delta_to_push_json(&delta);
    let mut page1 = full.clone();
    if let JsonValue::Object(ref mut m) = page1 {
        m.insert("spans".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let mut page2_spans = full.clone();
    if let JsonValue::Object(ref mut m) = page2_spans {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
        m.insert("blobs".into(), JsonValue::Array(Vec::new()));
        m.insert("merkle_nodes".into(), JsonValue::Array(Vec::new()));
        m.insert("memories".into(), JsonValue::Array(Vec::new()));
    }
    let span_key = |sp: &JsonValue| {
        sp.get("trace_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    let propose_http = |node: &Arc<MultiRaftClusterNode>, sid: u32, cmd: MultiRaftCmd| {
        let g = node.shard_group(sid).expect("shard group");
        let (idx, term, applied) = g.propose_cmd_local(cmd, None).unwrap().unwrap();
        g.wait_for_commit(idx, term, applied, Duration::from_secs(10))
            .unwrap()
    };

    // 1. Multi-Raft at apply level 1 (no Raft control plane header): v1.12.0 split succeeds (200).
    let (r1, n1, _db10, _db11, h10, h11, ring1, _topo1) = spawn_two_shard_mr("order_a_mr_l1", 1);
    let route1 = |k: &str| ring1.route(k).map(|sg| sg.shard_id);
    for page_val in [&page1, &page2_spans] {
        let parts = split_edge_sync_push(page_val, span_key, route1).unwrap();
        for (sid, part) in parts {
            let mut headers = std::collections::BTreeMap::new();
            headers.insert("content-type".into(), "application/json".into());
            let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
                method: "POST".into(),
                path: "/api/v1/edge/sync".into(),
                query: String::new(),
                headers,
                body_b64: trajectdb::codec::base64::base64_encode(
                    part.to_canonical_string().as_bytes(),
                ),
                fencing_term: 0,
                auth_token: None,
                principal: None,
            };
            let receipt = propose_http(&n1, sid, cmd);
            assert_eq!(receipt.http_status, Some(200));
        }
    }
    h10.stop();
    h11.stop();
    n1.stop();
    let _ = std::fs::remove_dir_all(&r1);

    // 2. Multi-Raft at apply level 2:
    //    (a) v1.12.0 split WITHOUT `x-trajectdb-topology-epoch` fails with 400 on the spans shard
    //        (documenting why coordinator must upgrade before level 2 unless Raft control plane).
    //    (b) v1.12.0 split WITH Raft control plane `x-trajectdb-topology-epoch: 1` returns 200.
    //    (c) Upgraded coordinator returns 200 and hydrates full payloads.
    let (r2, n2, db20, db21, h20, h21, ring2, topo2) =
        spawn_two_shard_mr("order_a_mr_l2", LEVEL_EDGE_SYNC_BLOB_RESOLUTION);
    let route2 = |k: &str| ring2.route(k).map(|sg| sg.shard_id);
    let p2_parts = split_edge_sync_push(&page2_spans, span_key, route2).unwrap();
    for (sid, part) in &p2_parts {
        let mut h_no_epoch = std::collections::BTreeMap::new();
        h_no_epoch.insert("content-type".into(), "application/json".into());
        let cmd_no_epoch = MultiRaftCmd::ApplyLocalHttpWrite {
            method: "POST".into(),
            path: "/api/v1/edge/sync".into(),
            query: String::new(),
            headers: h_no_epoch,
            body_b64: trajectdb::codec::base64::base64_encode(
                part.to_canonical_string().as_bytes(),
            ),
            fencing_term: 0,
            auth_token: None,
            principal: None,
        };
        let rec_no_epoch = propose_http(&n2, *sid, cmd_no_epoch);
        assert_eq!(
            rec_no_epoch.http_status,
            Some(400),
            "level-2 group without epoch header must reject unresolved split push with 400"
        );

        let mut h_with_epoch = std::collections::BTreeMap::new();
        h_with_epoch.insert("content-type".into(), "application/json".into());
        h_with_epoch.insert("x-trajectdb-topology-epoch".into(), "1".into());
        let cmd_with_epoch = MultiRaftCmd::ApplyLocalHttpWrite {
            method: "POST".into(),
            path: "/api/v1/edge/sync".into(),
            query: String::new(),
            headers: h_with_epoch,
            body_b64: trajectdb::codec::base64::base64_encode(
                part.to_canonical_string().as_bytes(),
            ),
            fencing_term: 0,
            auth_token: None,
            principal: None,
        };
        let rec_with_epoch = propose_http(&n2, *sid, cmd_with_epoch);
        assert_eq!(
            rec_with_epoch.http_status,
            Some(200),
            "level-2 group with Raft-control-plane epoch header must accept Order A compat push"
        );
    }

    let router2 = Arc::new(ShardLeaderRouter::with_replicas(topo2, None, "localhost"));
    let coord2 = spawn_coordinator_with_config(
        ring2,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router2),
    )
    .expect("spawn upgraded mr coord");
    let (st_up, r_up) =
        http_post_json(&coord2.addr, "/api/v1/edge/sync", &full.to_canonical_string());
    assert_eq!(st_up, 200, "upgraded Multi-Raft coordinator must 200 and repair: {r_up}");
    let tid = TraceId::parse_flexible(&trace_id).unwrap();
    let mut got = db20.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got.is_empty() {
        got = db21.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    got.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].input_messages.len(), 2);
    assert_eq!(got[2].output_text, big_output);

    coord2.stop();
    h20.stop();
    h21.stop();
    n2.stop();
    let _ = std::fs::remove_dir_all(&r2);
}

/// Edge-sync resource bounds against amplification within a 32 MiB request:
/// - Multiple 256 MiB multi-part recipes reusing 2 × 4 MiB chunks are rejected with 413 once
///   large-chunk recipe verification exceeds 512 MiB instead of hashing quadratically.
/// - Many spans referencing a large inline `error_blob`, `attrs_blob`, or memory `content_blob`
///   are rejected with 413 once total inline materialization exceeds 512 MiB on both a single node
///   and a 2-shard coordinator (atomically, with zero spans or memories committed).
/// - Many Merkle nodes referencing a multi-megabyte single chunk are rejected with 413 once
///   large-chunk Merkle verification exceeds 256 MiB.
#[test]
fn edge_sync_rejects_recipe_and_inline_materialization_amplification_bombs() {
    let single = TempDb::open("amp_guard_single");
    let h_single = spawn_server(single.db.clone(), "127.0.0.1:0", 2).expect("spawn single");
    let s0 = TempDb::open("amp_guard_s0");
    let s1 = TempDb::open("amp_guard_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");

    // Build two compressible 4 MiB chunks (raw 4 MiB each, LZ4 ~16 KiB each).
    let chunk_size = 4 * 1024 * 1024;
    let raw_a = vec![b'A'; chunk_size];
    let raw_b = vec![b'B'; chunk_size];
    let hash_a = trajectdb::crypto::blake3::hash(&raw_a);
    let hash_b = trajectdb::crypto::blake3::hash(&raw_b);
    let hex_a = trajectdb::model::ids::Hash256(hash_a).to_hex();
    let hex_b = trajectdb::model::ids::Hash256(hash_b).to_hex();
    let comp_a = trajectdb::codec::lz4::compress(&raw_a);
    let comp_b = trajectdb::codec::lz4::compress(&raw_b);
    let b64_a = trajectdb::codec::base64::base64_encode(&comp_a);
    let b64_b = trajectdb::codec::base64::base64_encode(&comp_b);
    let chunk_a_json = format!(
        r#"{{"hash":"{hex_a}","encoding":"lz4","lz4_b64":"{b64_a}","raw_len":{chunk_size}}}"#
    );
    let chunk_b_json = format!(
        r#"{{"hash":"{hex_b}","encoding":"lz4","lz4_b64":"{b64_b}","raw_len":{chunk_size}}}"#
    );

    // (1) Multi-part recipe CPU amplification: 3 distinct 64-part recipes (3 × 256 MiB = 768 MiB)
    //     over the same 2 × 4 MiB chunks -> rejected cleanly with 413 on node & coordinator.
    let mut recipe_entries = Vec::new();
    for mask in 1u8..=3u8 {
        let mut hasher = trajectdb::crypto::blake3::Blake3Hasher::new();
        let mut parts_json = Vec::with_capacity(64);
        for bit in 0..64usize {
            let use_b = bit < 8 && ((mask >> bit) & 1) == 1;
            if use_b {
                hasher.update(&raw_b);
                parts_json.push(format!(r#""{hex_b}""#));
            } else {
                hasher.update(&raw_a);
                parts_json.push(format!(r#""{hex_a}""#));
            }
        }
        let rhex = trajectdb::model::ids::Hash256(hasher.finalize()).to_hex();
        recipe_entries.push(format!(
            r#"{{"hash":"{rhex}","chunk_hashes":[{}]}}"#,
            parts_json.join(",")
        ));
    }
    let recipe_bomb = format!(
        r#"{{"mode":"push","chunks":[{chunk_a_json},{chunk_b_json}],"blobs":[{}],"spans":[],"memories":[]}}"#,
        recipe_entries.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &recipe_bomb);
        assert_eq!(st, 413, "multi-part recipe amplification bomb must 413 on {target}: {resp}");
    }

    // (2) Inline `error_blob` RAM amplification: 135 spans referencing a single 4 MiB blob
    //     (540 MiB > 512 MiB) -> 413 atomically on node & coordinator.
    let err_spans: Vec<String> = (0..135u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"c1000000000000000000000000000001","span_id":"{:016x}","name":"e{i}","kind":"llm","status":"error","start_ns":1765000000000000000,"error_blob":"{hex_a}"}}"#,
                0xc100_0000_0000_0000u64 + i
            )
        })
        .collect();
    let err_bomb = format!(
        r#"{{"mode":"push","chunks":[{chunk_a_json}],"spans":[{}],"memories":[]}}"#,
        err_spans.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &err_bomb);
        assert_eq!(st, 413, "error_blob amplification bomb must 413 on {target}: {resp}");
    }

    // (3) Inline `attrs_blob` RAM amplification: 135 spans referencing a single ~4 MiB JSON object
    //     (540 MiB > 512 MiB) -> 413 atomically on node & coordinator.
    let mut attrs_raw = Vec::with_capacity(chunk_size);
    attrs_raw.extend_from_slice(br#"{"payload":""#);
    attrs_raw.resize(chunk_size - 2, b'z');
    attrs_raw.extend_from_slice(br#""}"#);
    let attrs_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&attrs_raw)).to_hex();
    let attrs_comp = trajectdb::codec::lz4::compress(&attrs_raw);
    let attrs_b64 = trajectdb::codec::base64::base64_encode(&attrs_comp);
    let attrs_chunk_json = format!(
        r#"{{"hash":"{attrs_hex}","encoding":"lz4","lz4_b64":"{attrs_b64}","raw_len":{}}}"#,
        attrs_raw.len()
    );
    let attrs_spans: Vec<String> = (0..135u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"c2000000000000000000000000000002","span_id":"{:016x}","name":"a{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"attrs_blob":"{attrs_hex}"}}"#,
                0xc200_0000_0000_0000u64 + i
            )
        })
        .collect();
    let attrs_bomb = format!(
        r#"{{"mode":"push","chunks":[{attrs_chunk_json}],"spans":[{}],"memories":[]}}"#,
        attrs_spans.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &attrs_bomb);
        assert_eq!(st, 413, "attrs_blob amplification bomb must 413 on {target}: {resp}");
    }

    // (4) Inline memory `content_blob` RAM amplification: 135 memories referencing a 4 MiB blob
    //     (540 MiB > 512 MiB) -> 413 atomically on node & coordinator.
    let mem_entries: Vec<String> = (0..135u64)
        .map(|i| {
            format!(
                r#"{{"id":"mem_amp_{i}","user_id":"u1","content_blob":"{hex_a}","ingested_at_ms":1765000000000}}"#
            )
        })
        .collect();
    let mem_bomb = format!(
        r#"{{"mode":"push","chunks":[{chunk_a_json}],"spans":[],"memories":[{}]}}"#,
        mem_entries.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &mem_bomb);
        assert_eq!(st, 413, "memory content_blob amplification bomb must 413 on {target}: {resp}");
    }

    // (5) Merkle node verification amplification: 70 Merkle nodes referencing a 4 MiB blob
    //     (280 MiB > 256 MiB) -> 413 atomically on node & coordinator.
    let mut node_bomb_entries = Vec::with_capacity(70);
    for i in 0..70usize {
        let role = format!("r{i}");
        let nh = make_merkle_node_hash(None, &role, &raw_a);
        let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
        node_bomb_entries.push(format!(
            r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{hex_a}"}}"#
        ));
    }
    let merkle_bomb = format!(
        r#"{{"mode":"push","chunks":[{chunk_a_json}],"merkle_nodes":[{}],"spans":[],"memories":[]}}"#,
        node_bomb_entries.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &merkle_bomb);
        assert_eq!(st, 413, "merkle_nodes amplification bomb must 413 on {target}: {resp}");
    }

    // (6a) Positive control (v1.12.0 back-compat): 10,000 distinct Merkle nodes sharing ONE 55 KiB
    //      FastCDC multi-chunk recipe (~537 MiB total hashed, <= 4 GiB cap) must return 200 on
    //      BOTH single node and coordinator (zero spans added).
    let mut sdk55_chunks_json = Vec::new();
    let mut sdk55_part_hexes = Vec::new();
    let mut sdk55_full = Vec::with_capacity(55 * 1024);
    for pi in 0..7usize {
        let len = if pi < 6 { 8 * 1024 } else { 7 * 1024 };
        let mut p = vec![b'k'; len];
        let tag = format!("k{pi:02}:");
        p[..tag.len()].copy_from_slice(tag.as_bytes());
        let ph = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&p)).to_hex();
        let pb64 = trajectdb::codec::base64::base64_encode(&trajectdb::codec::lz4::compress(&p));
        sdk55_chunks_json.push(format!(
            r#"{{"hash":"{ph}","encoding":"lz4","lz4_b64":"{pb64}","raw_len":{}}}"#,
            p.len()
        ));
        sdk55_part_hexes.push(format!(r#""{ph}""#));
        sdk55_full.extend_from_slice(&p);
    }
    let sdk55_recipe_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&sdk55_full)).to_hex();
    let mut sdk55_nodes = Vec::with_capacity(10_000);
    for i in 0..10_000usize {
        let role = format!("s{i}");
        let nh = make_merkle_node_hash(None, &role, &sdk55_full);
        let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
        sdk55_nodes.push(format!(
            r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{sdk55_recipe_hex}"}}"#
        ));
    }
    let sdk55_ok_push = format!(
        r#"{{"mode":"push","chunks":[{}],"blobs":[{{"hash":"{sdk55_recipe_hex}","chunk_hashes":[{}]}}],"merkle_nodes":[{}],"spans":[],"memories":[]}}"#,
        sdk55_chunks_json.join(","),
        sdk55_part_hexes.join(","),
        sdk55_nodes.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &sdk55_ok_push);
        assert_eq!(
            st, 200,
            "10,000 distinct nodes sharing one 55 KiB multi-chunk recipe (~537 MiB <= 4 GiB) must 200 on {target}: {resp}"
        );
    }

    // (6b) Multi-chunk Merkle node CPU amplification: 1,050 distinct Merkle nodes sharing ONE
    //      4 MiB FastCDC-sized multi-chunk recipe (512 × 8 KiB chunks -> 4.2 GiB > 4 GiB cap) ->
    //      atomic 413 on BOTH single node AND coordinator (rejected in pre-flight before hashing).
    let mut mc_chunks_json = Vec::new();
    let mut mc_part_hexes = Vec::new();
    let mut mc_full = Vec::with_capacity(4 * 1024 * 1024);
    for pi in 0..512usize {
        let mut p = vec![b'm'; 8 * 1024];
        let tag = format!("p{pi:03}:");
        p[..tag.len()].copy_from_slice(tag.as_bytes());
        let ph = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&p)).to_hex();
        let pb64 = trajectdb::codec::base64::base64_encode(&trajectdb::codec::lz4::compress(&p));
        mc_chunks_json.push(format!(
            r#"{{"hash":"{ph}","encoding":"lz4","lz4_b64":"{pb64}","raw_len":{}}}"#,
            p.len()
        ));
        mc_part_hexes.push(format!(r#""{ph}""#));
        mc_full.extend_from_slice(&p);
    }
    let mc_recipe_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&mc_full)).to_hex();
    let mut mc_nodes = Vec::with_capacity(1_050);
    for i in 0..1_050usize {
        let role = format!("mc{i}");
        let nh = make_merkle_node_hash(None, &role, &mc_full);
        let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
        mc_nodes.push(format!(
            r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{mc_recipe_hex}"}}"#
        ));
    }
    let mc_merkle_bomb = format!(
        r#"{{"mode":"push","chunks":[{}],"blobs":[{{"hash":"{mc_recipe_hex}","chunk_hashes":[{}]}}],"merkle_nodes":[{}],"spans":[],"memories":[]}}"#,
        mc_chunks_json.join(","),
        mc_part_hexes.join(","),
        mc_nodes.join(",")
    );
    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &mc_merkle_bomb);
        assert_eq!(
            st, 413,
            "multi-chunk merkle_nodes CPU amplification bomb (4.2 GiB > 4 GiB) must 413 on {target}: {resp}"
        );
    }

    // Verify atomic rejection: zero spans committed on single node or coordinator shards.
    assert_eq!(
        single.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0)
    );
    assert_eq!(
        s0.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0)
    );
    assert_eq!(
        s1.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0)
    );

    coord.stop();
    h0.stop();
    h1.stop();
    h_single.stop();
}

/// High-count `merkle_nodes` page (> 50,000 manifest probe limit, within the 100,000-item SDK page
/// bound): pushes 55,000 unique Merkle nodes in a single request and verifies HTTP 200 and full
/// span hydration on a single node, a 2-shard coordinator, and a 2-shard level-2 Multi-Raft
/// coordinator whose shard replicas enforce the production HTTP write guard (`set_multi_raft_replica_guard(true)`).
#[test]
fn edge_sync_accepts_high_count_45k_merkle_nodes_page() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::apply_level::{
        APPLY_LEVEL_STATE_FILE, LEVEL_EDGE_SYNC_BLOB_RESOLUTION, encode_apply_level_state,
    };
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
        ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;

    let single = TempDb::open("high_nodes_single");
    let h_single = spawn_server(single.db.clone(), "127.0.0.1:0", 2).expect("spawn single");
    let s0 = TempDb::open("high_nodes_s0");
    let s1 = TempDb::open("high_nodes_s1");
    let h0 = spawn_server(s0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
    let h1 = spawn_server(s1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coord");

    // 55,000 unique Merkle nodes reusing one small content chunk (550 chains × 100 turns, ~12 MiB
    // JSON — exceeds MAX_EDGE_SYNC_MANIFEST_HASHES = 50,000 on a single shard to verify batching).
    let raw = b"shared-turn-content";
    let ch_hex = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(raw)).to_hex();
    let ch_b64 = trajectdb::codec::base64::base64_encode(raw);
    let mut node_entries = Vec::with_capacity(55_000);
    let mut last_tip_hex = String::new();
    for chain_idx in 0..550usize {
        let role = format!("c{chain_idx}");
        let mut prev: Option<[u8; 32]> = None;
        for _ in 0..100usize {
            let nh = make_merkle_node_hash(prev, &role, raw);
            let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
            let pjson = prev
                .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
                .unwrap_or_default();
            node_entries.push(format!(
                r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{ch_hex}"{pjson}}}"#
            ));
            prev = Some(nh);
        }
        if chain_idx == 549 {
            last_tip_hex = trajectdb::model::ids::Hash256(prev.unwrap()).to_hex();
        }
    }
    let page_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{ch_hex}","data_b64":"{ch_b64}"}}],"merkle_nodes":[{}],"spans":[],"memories":[]}}"#,
        node_entries.join(",")
    );
    let tid_hex = "d5000000000000000000000000045000";
    let follow_up_span = format!(
        r#"{{"mode":"push","chunks":[],"spans":[{{"trace_id":"{tid_hex}","span_id":"d500000000045000","name":"tip55k","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{last_tip_hex}","output_text":"ok"}}],"memories":[]}}"#
    );

    for target in [&h_single.addr, &coord.addr] {
        let (st, resp) = http_post_json(target, "/api/v1/edge/sync", &page_body);
        assert_eq!(st, 200, "55,000 merkle_nodes page must 200 on {target}: {resp}");
        let (st2, resp2) = http_post_json(target, "/api/v1/edge/sync", &follow_up_span);
        assert_eq!(st2, 200, "follow-up span referencing 55k-node tip must 200 on {target}: {resp2}");
    }
    let tid = TraceId::parse_flexible(tid_hex).unwrap();
    let got_single = single.db.get_trace_spans_hydrated(&tid).unwrap();
    assert_eq!(got_single.len(), 1);
    assert_eq!(got_single[0].input_messages.len(), 100);
    let mut got_coord = s0.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got_coord.is_empty() {
        got_coord = s1.db.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    assert_eq!(got_coord.len(), 1);
    assert_eq!(got_coord[0].input_messages.len(), 100);

    // Also verify a 2-shard level-2 Multi-Raft coordinator with the production replica HTTP write
    // guard ENABLED on both replicas splits the 55,000-node page cleanly and probes manifests
    // without triggering 503.
    let mr_root = make_temp_dir("high_nodes_mr");
    let raft_dir = mr_root.join("mr");
    for sid in [0u32, 1u32] {
        let pdir = raft_dir.join("multi_raft").join(format!("shard_{sid}"));
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::write(
            pdir.join(APPLY_LEVEL_STATE_FILE),
            encode_apply_level_state(LEVEL_EDGE_SYNC_BLOB_RESOLUTION),
        )
        .unwrap();
    }
    let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", raft_dir.clone());
    ncfg.heartbeat_ms = 25;
    ncfg.election_timeout_ms = 140;
    let mr_node = MultiRaftClusterNode::spawn(ncfg).expect("spawn mr node");
    let mr_db0 = Arc::new(TrajectDb::open(DbConfig::new(mr_root.join("db0"))).unwrap());
    let mr_db1 = Arc::new(TrajectDb::open(DbConfig::new(mr_root.join("db1"))).unwrap());
    mr_db0.set_multi_raft_replica_guard(true);
    mr_db1.set_multi_raft_replica_guard(true);
    let mr_h0 = spawn_server((*mr_db0).clone(), "127.0.0.1:0", 2).unwrap();
    let mr_h1 = spawn_server((*mr_db1).clone(), "127.0.0.1:0", 2).unwrap();

    // Verify production replica write guard semantics directly on replica HTTP listener:
    // direct `mode: "push"` MUST still fail closed with 503, while read-only `mode: "manifest"`
    // returns 200.
    let (st_direct_push, _) = http_post_json(
        &mr_h0.addr,
        "/api/v1/edge/sync",
        r#"{"mode":"push","chunks":[],"spans":[],"memories":[]}"#,
    );
    assert_eq!(
        st_direct_push, 503,
        "direct edge/sync push to Multi-Raft replica HTTP listener must fail closed with 503"
    );
    let (st_direct_manifest, resp_direct_manifest) = http_post_json(
        &mr_h0.addr,
        "/api/v1/edge/sync",
        &format!(r#"{{"mode":"manifest","chunk_hashes":["{ch_hex}"]}}"#),
    );
    assert_eq!(
        st_direct_manifest, 200,
        "read-only edge/sync manifest probe on Multi-Raft replica must return 200: {resp_direct_manifest}"
    );

    for (sid, db) in [(0u32, mr_db0.clone()), (1u32, mr_db1.clone())] {
        let mut scfg = ShardRaftConfig::new(
            sid,
            1,
            mr_node.addr().to_string(),
            HashMap::new(),
            raft_dir.clone(),
            db,
        );
        scfg.heartbeat_ms = 25;
        scfg.election_timeout_ms = 140;
        scfg.apply_level_max_override = Some(LEVEL_EDGE_SYNC_BLOB_RESOLUTION);
        mr_node.manager().open_and_add_shard(scfg).unwrap();
    }
    for sid in [0u32, 1u32] {
        wait_until(Duration::from_secs(10), "mr shard leader", || {
            mr_node
                .shard_status(sid)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.apply_level == LEVEL_EDGE_SYNC_BLOB_RESOLUTION)
        });
    }
    let mut mr_ring = ConsistentHashRing::new(128);
    mr_ring.add_shard(0, vec![format!("http://{}", mr_h0.addr)]);
    mr_ring.add_shard(1, vec![format!("http://{}", mr_h1.addr)]);
    let mut mr_topo = HashMap::new();
    mr_topo.insert(
        0,
        vec![ShardReplicaEndpoint {
            node_id: 1,
            shard_id: 0,
            raft_addr: mr_node.addr().to_string(),
            http_addr: format!("http://{}", mr_h0.addr),
        }],
    );
    mr_topo.insert(
        1,
        vec![ShardReplicaEndpoint {
            node_id: 1,
            shard_id: 1,
            raft_addr: mr_node.addr().to_string(),
            http_addr: format!("http://{}", mr_h1.addr),
        }],
    );
    let mr_router = Arc::new(ShardLeaderRouter::with_replicas(mr_topo, None, "localhost"));
    let mr_coord = spawn_coordinator_with_config(
        mr_ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(mr_router),
    )
    .expect("spawn mr coord");
    let (st_mr, resp_mr) = http_post_json(&mr_coord.addr, "/api/v1/edge/sync", &page_body);
    assert_eq!(st_mr, 200, "55,000 merkle_nodes page must 200 on guarded Multi-Raft coordinator: {resp_mr}");
    let (st_mr2, resp_mr2) = http_post_json(&mr_coord.addr, "/api/v1/edge/sync", &follow_up_span);
    assert_eq!(st_mr2, 200, "follow-up span must 200 on guarded Multi-Raft coordinator: {resp_mr2}");
    let mut got_mr = mr_db0.get_trace_spans_hydrated(&tid).unwrap_or_default();
    if got_mr.is_empty() {
        got_mr = mr_db1.get_trace_spans_hydrated(&tid).unwrap_or_default();
    }
    assert_eq!(
        got_mr.len(),
        1,
        "level-2 Multi-Raft coordinator must store the follow-up span"
    );
    assert_eq!(
        got_mr[0].input_messages.len(),
        100,
        "level-2 Multi-Raft coordinator must hydrate all 100 prompt turns (not compat fallback)"
    );

    mr_coord.stop();
    mr_h0.stop();
    mr_h1.stop();
    mr_node.stop();
    let _ = std::fs::remove_dir_all(&mr_root);

    coord.stop();
    h0.stop();
    h1.stop();
    h_single.stop();
}

/// Coordinator cross-shard chunk copy budget, standalone stateless-S3 amplification guard, and
/// high-volume v1.12.0-style SDK pages:
/// - A small coordinator push referencing stored 4 MiB high-entropy chunks across 6 shards
///   exceeding the 256 MiB aggregate cross-shard copy budget fails atomically with 413 (zero
///   spans committed on any shard).
/// - A push referencing > 512 MiB of distinct stored > 64 KiB single-chunk `output_blob` blobs
///   fails atomically with 413 on both single nodes and coordinators (zero spans committed).
/// - A 17,000-recipe FastCDC-sized page (~595 MiB logical, <= 8 KiB chunks) and a 10,000-span
///   page sharing a 55 KiB FastCDC `attrs_blob` (~550 MiB expanded) both succeed with 200 (and
///   an RLS-violating `attrs_blob` is still rejected atomically with 403).
/// - A standalone stateless-S3 server rejects a 135 × 4 MiB `output_blob` amplification push
///   atomically with 413 while accepting both normal stateless-S3 pushes and a 640-turn growing
///   conversation (205,120 total materialized turns) with 200 + full hydration.
/// - Combining `--stateless-s3` with Multi-Raft is refused by both `ShardRaftGroup::open` and
///   `trajectdb serve`.
#[test]
fn edge_sync_coordinator_copy_budget_stateless_guard_and_high_volume_sdk_pages() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

    // 1. Coordinator cross-shard chunk copy budget bomb across 6 shards.
    let mut shard_dbs = Vec::with_capacity(6);
    let mut shard_servers = Vec::with_capacity(6);
    let mut ring = ConsistentHashRing::new(128);
    for sid in 0..6u32 {
        let tdb = TempDb::open(&format!("coord_copy_s{sid}"));
        let srv = spawn_server(tdb.db.clone(), "127.0.0.1:0", 2).expect("spawn shard");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        shard_dbs.push(tdb);
        shard_servers.push(srv);
    }
    let coord = spawn_coordinator(ring.clone(), "127.0.0.1:0").expect("spawn 6-shard coord");

    // Pick 6 trace IDs, one routing to each shard 0..6.
    let mut trace_per_shard: Vec<String> = vec![String::new(); 6];
    for probe in 1u64..10_000 {
        let tid = format!("e600000000000000{:016x}", probe);
        if let Some(sg) = ring.route(&tid)
            && trace_per_shard[sg.shard_id as usize].is_empty()
        {
            trace_per_shard[sg.shard_id as usize] = tid;
            if trace_per_shard.iter().all(|s| !s.is_empty()) {
                break;
            }
        }
    }
    assert!(trace_per_shard.iter().all(|s| !s.is_empty()));

    // Upload 28 × 4 MiB high-entropy printable-ASCII chunks (~112 MiB raw total) in 4-chunk
    // batches (<= 16 MiB raw per batch).
    let chunk_size = 4 * 1024 * 1024;
    let mut stored_hexes = Vec::with_capacity(28);
    let mut batch_chunks = Vec::new();
    for idx in 0..28u64 {
        let mut raw = vec![0u8; chunk_size];
        let mut st = 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(idx + 1);
        for b in &mut raw {
            st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            *b = 33 + (z % 90) as u8; // printable ASCII '!'..'z'
        }
        let hhex = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
        let b64 = trajectdb::codec::base64::base64_encode(&raw);
        batch_chunks.push(format!(r#"{{"hash":"{hhex}","data_b64":"{b64}"}}"#));
        stored_hexes.push(hhex);
        if batch_chunks.len() == 4 || idx == 27 {
            let body = format!(
                r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
                batch_chunks.join(",")
            );
            let (st_up, resp_up) = http_post_json(&coord.addr, "/api/v1/edge/sync", &body);
            assert_eq!(st_up, 200, "uploading stored chunk batch failed: {resp_up}");
            batch_chunks.clear();
        }
    }
    // Single ~28 KiB push with 6 × 28 = 168 spans referencing all 28 chunks on every shard ->
    // 28 chunks × 5 remote shards × 4 MiB = 560 MiB raw > 512 MiB large-chunk copy cap -> atomic 413!
    let mut bomb_spans = Vec::with_capacity(168);
    for (sid, tid) in trace_per_shard.iter().enumerate() {
        for (ci, ch) in stored_hexes.iter().enumerate() {
            bomb_spans.push(format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"x{sid}_{ci}","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{ch}"}}"#,
                0xe600_0000_0000_0000u64 + (sid * 100 + ci) as u64
            ));
        }
    }
    let coord_bomb = format!(
        r#"{{"mode":"push","chunks":[],"spans":[{}],"memories":[]}}"#,
        bomb_spans.join(",")
    );
    let (st_cb, resp_cb) = http_post_json(&coord.addr, "/api/v1/edge/sync", &coord_bomb);
    assert_eq!(
        st_cb, 413,
        "coordinator cross-shard copy amplification bomb must fail atomically with 413: {resp_cb}"
    );
    for (sid, tdb) in shard_dbs.iter().enumerate() {
        assert_eq!(
            tdb.db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_i64(),
            Some(0),
            "shard {sid} must commit zero spans on atomic 413"
        );
    }
    coord.stop();
    for srv in shard_servers {
        srv.stop();
    }

    // 2. High-volume valid v1.12.0 SDK pages:
    //    (a) 17,000 FastCDC-sized multi-chunk recipes (~595 MiB logical, <= 8 KiB chunks)
    //    (b) 10,000 spans sharing one 55 KiB FastCDC multi-chunk `attrs_blob` (~550 MiB expanded)
    let single = TempDb::open("high_vol_sdk_single");
    let h_single = spawn_server(single.db.clone(), "127.0.0.1:0", 2).expect("spawn single");

    let mut sdk_chunks = Vec::with_capacity(18);
    let mut sdk_chunk_bytes = Vec::with_capacity(18);
    let mut sdk_chunk_hexes = Vec::with_capacity(18);
    for i in 0..18usize {
        let mut raw = vec![b'a' + (i as u8); 7 * 1024]; // 7 KiB <= 8 KiB FastCDC max chunk
        let tag = format!("fc-{i:02}:");
        raw[..tag.len()].copy_from_slice(tag.as_bytes());
        let hhex = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
        let comp = trajectdb::codec::lz4::compress(&raw);
        let b64 = trajectdb::codec::base64::base64_encode(&comp);
        sdk_chunks.push(format!(
            r#"{{"hash":"{hhex}","encoding":"lz4","lz4_b64":"{b64}","raw_len":{}}}"#,
            raw.len()
        ));
        sdk_chunk_bytes.push(raw);
        sdk_chunk_hexes.push(hhex);
    }
    let (st_sc, resp_sc) = http_post_json(
        &h_single.addr,
        "/api/v1/edge/sync",
        &format!(
            r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
            sdk_chunks.join(",")
        ),
    );
    assert_eq!(st_sc, 200, "FastCDC base chunks upload failed: {resp_sc}");

    // 17,000 distinct 5-part recipes (each 35 KiB -> ~595 MiB total, within the 3 GiB SDK cap).
    let mut recipe_objs = Vec::with_capacity(17_000);
    for idx in 0..17_000usize {
        let p0 = idx % 18;
        let p1 = (idx / 18) % 18;
        let p2 = (idx / 324) % 18;
        let p3 = (idx / 5_832) % 18;
        let p4 = (idx + 7) % 18;
        let mut hasher = trajectdb::crypto::blake3::Blake3Hasher::new();
        for p in [p0, p1, p2, p3, p4] {
            hasher.update(&sdk_chunk_bytes[p]);
        }
        let rhex = trajectdb::model::ids::Hash256(hasher.finalize()).to_hex();
        recipe_objs.push(format!(
            r#"{{"hash":"{rhex}","chunk_hashes":["{}","{}","{}","{}","{}"]}}"#,
            sdk_chunk_hexes[p0],
            sdk_chunk_hexes[p1],
            sdk_chunk_hexes[p2],
            sdk_chunk_hexes[p3],
            sdk_chunk_hexes[p4]
        ));
    }
    let (st_rec, resp_rec) = http_post_json(
        &h_single.addr,
        "/api/v1/edge/sync",
        &format!(
            r#"{{"mode":"push","chunks":[],"blobs":[{}],"spans":[],"memories":[]}}"#,
            recipe_objs.join(",")
        ),
    );
    assert_eq!(
        st_rec, 200,
        "17,000 FastCDC-sized multi-chunk recipes (~595 MiB) must succeed with 200: {resp_rec}"
    );

    // 10,000 spans sharing one 55 KiB FastCDC multi-chunk `attrs_blob` (~550 MiB expanded,
    // streamed in bounded 16 MiB batches without returning 413).
    let mut attrs_55k = Vec::with_capacity(55 * 1024);
    attrs_55k.extend_from_slice(br#"{"env":"prod","blob":""#);
    attrs_55k.resize(55 * 1024 - 2, b'k');
    attrs_55k.extend_from_slice(br#""}"#);
    let attrs_55k_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&attrs_55k)).to_hex();
    let mut attrs_parts_json = Vec::new();
    let mut attrs_part_hexes = Vec::new();
    for part in attrs_55k.chunks(7 * 1024) {
        let ph = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(part)).to_hex();
        let pcomp = trajectdb::codec::lz4::compress(part);
        let pb64 = trajectdb::codec::base64::base64_encode(&pcomp);
        attrs_parts_json.push(format!(
            r#"{{"hash":"{ph}","encoding":"lz4","lz4_b64":"{pb64}","raw_len":{}}}"#,
            part.len()
        ));
        attrs_part_hexes.push(format!(r#""{ph}""#));
    }
    let tid_55k = "e7000000000000000000000000055000";
    let spans_55k: Vec<String> = (0..10_000u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{tid_55k}","span_id":"{:016x}","name":"a{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"attrs_blob":"{attrs_55k_hex}"}}"#,
                0xe700_0000_0000_0000u64 + i
            )
        })
        .collect();
    let body_55k = format!(
        r#"{{"mode":"push","chunks":[{}],"blobs":[{{"hash":"{attrs_55k_hex}","chunk_hashes":[{}]}}],"spans":[{}],"memories":[]}}"#,
        attrs_parts_json.join(","),
        attrs_part_hexes.join(","),
        spans_55k.join(",")
    );
    let (st_55k, resp_55k) = http_post_json(&h_single.addr, "/api/v1/edge/sync", &body_55k);
    assert_eq!(
        st_55k, 200,
        "10,000 spans sharing one 55 KiB FastCDC attrs_blob (~550 MiB) must succeed with 200: {resp_55k}"
    );
    let tid_55k_id = TraceId::parse_flexible(tid_55k).unwrap();
    let got_55k = single.db.get_trace_spans(&tid_55k_id).unwrap();
    assert_eq!(got_55k.len(), 10_000);
    assert_eq!(
        got_55k[0].attributes.get("env").and_then(|v| v.as_str()),
        Some("prod")
    );
    assert_eq!(
        got_55k[9_999].attributes.get("env").and_then(|v| v.as_str()),
        Some("prod")
    );

    // 2b-rls. An RLS-violating `attrs_blob` must still be rejected atomically with 403 in Phase 2
    //         before committing any span (even though full `attrs_blob` hydration streams in Phase 4).
    let rls_db = TempDb::open("attrs_blob_rls_preview");
    rls_db
        .db
        .query("CREATE ROLE tenant_a WRITE API_KEY 'sk_tenant_a_edge'")
        .unwrap();
    rls_db.db.query("GRANT ALL ON spans TO tenant_a").unwrap();
    rls_db.db.query("GRANT ALL ON blobs TO tenant_a").unwrap();
    rls_db
        .db
        .query("CREATE POLICY p_ta ON spans FOR tenant_a USING (project_id = 'proj_a')")
        .unwrap();
    let rls_srv = spawn_server(rls_db.db.clone(), "127.0.0.1:0", 2).expect("spawn rls srv");
    let bad_attrs = br#"{"project_id":"proj_b","payload":"secret"}"#;
    let bad_attrs_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(bad_attrs)).to_hex();
    let bad_attrs_b64 = trajectdb::codec::base64::base64_encode(bad_attrs);
    let bad_rls_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{bad_attrs_hex}","data_b64":"{bad_attrs_b64}"}}],"spans":[{{"trace_id":"e7000000000000000000000000099999","span_id":"e700000000099999","name":"rls_bad","kind":"llm","status":"ok","start_ns":1765000000000000000,"attrs_blob":"{bad_attrs_hex}"}}],"memories":[]}}"#
    );
    let (st_rls, resp_rls) = http_post_json_auth(
        &rls_srv.addr,
        "/api/v1/edge/sync",
        &bad_rls_body,
        "sk_tenant_a_edge",
    );
    assert_eq!(
        st_rls, 403,
        "RLS-violating attrs_blob must be rejected atomically with 403: {resp_rls}"
    );
    assert_eq!(
        rls_db
            .db
            .query("SELECT count() FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "RLS-violating attrs_blob must commit zero spans"
    );
    rls_srv.stop();

    // 2c. Stored single-chunk `output_blob` read/hash budget (unconditional on local nodes &
    //     coordinators): 135 distinct 4 MiB stored chunks (540 MiB > 512 MiB large-chunk cap)
    //     referenced via `output_blob` must fail atomically with 413 (zero spans committed).
    let mut c_ring = ConsistentHashRing::new(128);
    c_ring.add_shard(0, vec![format!("http://{}", h_single.addr)]);
    let single_coord = spawn_coordinator(c_ring, "127.0.0.1:0").expect("spawn 1-shard coord");
    let mut big_out_hexes = Vec::with_capacity(135);
    let mut up_batch = Vec::new();
    for idx in 0..135u32 {
        let mut raw = vec![b'B'; 4 * 1024 * 1024];
        raw[0..4].copy_from_slice(&idx.to_le_bytes());
        let hhex = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
        let b64 = trajectdb::codec::base64::base64_encode(&trajectdb::codec::lz4::compress(&raw));
        up_batch.push(format!(
            r#"{{"hash":"{hhex}","encoding":"lz4","lz4_b64":"{b64}","raw_len":{}}}"#,
            raw.len()
        ));
        big_out_hexes.push(hhex);
        if up_batch.len() == 8 || idx == 134 {
            let (st_u, resp_u) = http_post_json(
                &h_single.addr,
                "/api/v1/edge/sync",
                &format!(
                    r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
                    up_batch.join(",")
                ),
            );
            assert_eq!(st_u, 200, "uploading 4 MiB stored output chunk batch failed: {resp_u}");
            up_batch.clear();
        }
    }
    let tid_big_out = "e7000000000000000000000000054000";
    let big_out_spans: Vec<String> = big_out_hexes
        .iter()
        .enumerate()
        .map(|(i, h)| {
            format!(
                r#"{{"trace_id":"{tid_big_out}","span_id":"{:016x}","name":"bo{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{h}"}}"#,
                0xe710_0000_0000_0000u64 + i as u64
            )
        })
        .collect();
    let big_out_body = format!(
        r#"{{"mode":"push","chunks":[],"spans":[{}],"memories":[]}}"#,
        big_out_spans.join(",")
    );
    for target in [&h_single.addr, &single_coord.addr] {
        let (st_bo, resp_bo) = http_post_json(target, "/api/v1/edge/sync", &big_out_body);
        assert_eq!(
            st_bo, 413,
            "135 distinct stored 4 MiB output_blobs (540 MiB > 512 MiB) must fail atomically with 413 on {target}: {resp_bo}"
        );
    }
    assert_eq!(
        single
            .db
            .get_trace_spans(&TraceId::parse_flexible(tid_big_out).unwrap())
            .unwrap()
            .len(),
        0,
        "atomic 413 on stored single-chunk output_blob read cap must commit zero spans"
    );
    single_coord.stop();
    h_single.stop();

    // 3. Standalone stateless-S3 server rejects 135 × 4 MiB output_blob bomb atomically with 413,
    //    accepts normal stateless-S3 edge sync with 200 + hydrated payload, AND accepts a
    //    640-turn growing conversation (205,120 total materialized turns) via bounded streaming.
    let s3_root = make_temp_dir("stateless_s3_edge_guard");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("edge-sync-stateless", s3_root.join("scratch"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let s3_db = TrajectDb::open_stateless_s3(store, s3_cfg, None).expect("open stateless s3 db");
    let s3_srv = spawn_server(s3_db.clone(), "127.0.0.1:0", 2).expect("spawn stateless s3 srv");

    let big_4m = vec![b'S'; 4 * 1024 * 1024];
    let big_4m_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&big_4m)).to_hex();
    let big_4m_b64 =
        trajectdb::codec::base64::base64_encode(&trajectdb::codec::lz4::compress(&big_4m));
    let s3_bomb_spans: Vec<String> = (0..135u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"e8000000000000000000000000000001","span_id":"{:016x}","name":"s{i}","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{big_4m_hex}"}}"#,
                0xe800_0000_0000_0000u64 + i
            )
        })
        .collect();
    let s3_bomb = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{big_4m_hex}","encoding":"lz4","lz4_b64":"{big_4m_b64}","raw_len":{}}}],"spans":[{}],"memories":[]}}"#,
        big_4m.len(),
        s3_bomb_spans.join(",")
    );
    let (st_s3b, resp_s3b) = http_post_json(&s3_srv.addr, "/api/v1/edge/sync", &s3_bomb);
    assert_eq!(
        st_s3b, 413,
        "standalone stateless-S3 must reject 135x4MiB output_blob bomb atomically with 413: {resp_s3b}"
    );

    let small_out = b"stateless-hydrated-output";
    let small_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(small_out)).to_hex();
    let small_b64 = trajectdb::codec::base64::base64_encode(small_out);
    let s3_ok = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{small_hex}","data_b64":"{small_b64}"}}],"spans":[{{"trace_id":"e8000000000000000000000000000002","span_id":"e800000000000002","name":"ok","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{small_hex}"}}],"memories":[]}}"#
    );
    let (st_s3ok, resp_s3ok) = http_post_json(&s3_srv.addr, "/api/v1/edge/sync", &s3_ok);
    assert_eq!(st_s3ok, 200, "normal stateless-S3 edge sync must 200: {resp_s3ok}");
    let qr = s3_db
        .query("SELECT output_text FROM spans WHERE trace_id = 'e8000000000000000000000000000002'")
        .unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_str(), Some("stateless-hydrated-output"));

    // 640-turn growing conversation (640 * 641 / 2 = 205,120 total materialized turns across
    // 640 spans) on standalone stateless-S3 must succeed with 200 via bounded streaming batches.
    let turn_raw = b"turn-body";
    let turn_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(turn_raw)).to_hex();
    let turn_b64 = trajectdb::codec::base64::base64_encode(turn_raw);
    let mut conv_nodes = Vec::with_capacity(640);
    let mut conv_spans = Vec::with_capacity(640);
    let mut prev: Option<[u8; 32]> = None;
    let conv_tid = "e8000000000000000000000000000640";
    for i in 0..640usize {
        let role = if i % 2 == 0 { "user" } else { "assistant" };
        let nh = make_merkle_node_hash(prev, role, turn_raw);
        let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
        let pjson = prev
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        conv_nodes.push(format!(
            r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{turn_hex}"{pjson}}}"#
        ));
        conv_spans.push(format!(
            r#"{{"trace_id":"{conv_tid}","span_id":"{:016x}","name":"turn_{i}","kind":"llm","status":"ok","start_ns":{},"prompt_head_hash":"{nhex}","output_text":"reply_{i}"}}"#,
            0xe864_0000_0000_0000u64 + i as u64,
            1_765_000_000_000_000_000u64 + i as u64 * 1_000_000
        ));
        prev = Some(nh);
    }
    let conv_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{turn_hex}","data_b64":"{turn_b64}"}}],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
        conv_nodes.join(","),
        conv_spans.join(",")
    );
    let (st_conv, resp_conv) = http_post_json(&s3_srv.addr, "/api/v1/edge/sync", &conv_body);
    assert_eq!(
        st_conv, 200,
        "640-turn growing conversation (205,120 turns) on standalone stateless-S3 must 200: {resp_conv}"
    );
    let conv_got = s3_db
        .get_trace_spans(&TraceId::parse_flexible(conv_tid).unwrap())
        .unwrap();
    assert_eq!(conv_got.len(), 640);
    let tip_span = conv_got
        .iter()
        .find(|s| s.name == "turn_639")
        .expect("tip span turn_639 present");
    assert_eq!(
        tip_span.input_messages.len(),
        640,
        "tip span on standalone stateless-S3 must hydrate all 640 prompt turns"
    );

    // 3b. Standalone stateless-S3 single-span amplification bomb: 5,000-node chain sharing ONE
    //     64 KiB SDK-sized chunk (~320 MiB > 256 MiB production per-span cap) must fail
    //     atomically with 413 without allocating gigabytes or committing any span.
    let bomb_64k = vec![b'P'; 64 * 1024];
    let bomb_64k_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&bomb_64k)).to_hex();
    let bomb_64k_b64 =
        trajectdb::codec::base64::base64_encode(&trajectdb::codec::lz4::compress(&bomb_64k));
    // Push 5,000 nodes across 10 small pages (each ~32 MiB Merkle hash << 4 GiB cap), then push
    // a single span referencing the 5,000-node tip on standalone stateless-S3 -> atomic 413!
    let mut prev_5k: Option<[u8; 32]> = None;
    let mut batch_nodes = Vec::with_capacity(500);
    for i in 0..5_000usize {
        let role = if i % 2 == 0 { "user" } else { "assistant" };
        let nh = make_merkle_node_hash(prev_5k, role, &bomb_64k);
        let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
        let pjson = prev_5k
            .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
            .unwrap_or_default();
        batch_nodes.push(format!(
            r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{bomb_64k_hex}"{pjson}}}"#
        ));
        prev_5k = Some(nh);
        if batch_nodes.len() == 500 {
            let chunk_part = if i < 500 {
                format!(
                    r#"{{"hash":"{bomb_64k_hex}","encoding":"lz4","lz4_b64":"{bomb_64k_b64}","raw_len":{}}}"#,
                    bomb_64k.len()
                )
            } else {
                String::new()
            };
            let (st_n, resp_n) = http_post_json(
                &s3_srv.addr,
                "/api/v1/edge/sync",
                &format!(
                    r#"{{"mode":"push","chunks":[{chunk_part}],"merkle_nodes":[{}],"spans":[],"memories":[]}}"#,
                    batch_nodes.join(",")
                ),
            );
            assert_eq!(st_n, 200, "seeding 5k-node batch failed: {resp_n}");
            batch_nodes.clear();
        }
    }
    let tip_5k_hex = trajectdb::model::ids::Hash256(prev_5k.unwrap()).to_hex();
    let tid_5k_bomb = "e8000000000000000000000000005000";
    let (st_5kb, resp_5kb) = http_post_json(
        &s3_srv.addr,
        "/api/v1/edge/sync",
        &format!(
            r#"{{"mode":"push","chunks":[],"spans":[{{"trace_id":"{tid_5k_bomb}","span_id":"e800000000005000","name":"bomb5k","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{tip_5k_hex}","output_text":"boom"}}],"memories":[]}}"#
        ),
    );
    assert_eq!(
        st_5kb, 413,
        "standalone stateless-S3 single-span 5,000 x 64 KiB chain (320 MiB > 256 MiB) must fail atomically with 413: {resp_5kb}"
    );
    assert_eq!(
        s3_db
            .get_trace_spans(&TraceId::parse_flexible(tid_5k_bomb).unwrap())
            .unwrap()
            .len(),
        0,
        "atomic 413 on stateless-S3 single-span amplification bomb must commit zero spans"
    );

    // 3c. SDK incremental pager alignment (`all_req` full-chain bytes across already-synced
    //     remote ancestors) + coordinator incremental re-push manifest deduplication:
    //     Verify `TrajectEdgeDb::build_sync_page` still counts remote ancestors' chain bytes
    //     when extending already-synced conversations so pages stay under the 64 MiB soft budget,
    //     and verify a 2-shard coordinator does not re-copy/re-charge already-present chunks on
    //     subsequent pushes extending the same chain.
    {
        use trajectdb::edge::{EdgeSpanMeta, TrajectEdgeDb};
        let mut edb = TrajectEdgeDb::new();
        let big_turn = "X".repeat(64 * 1024);
        // Seed 5 conversations of 256 turns each (~16 MiB chain each -> 5 conversations = ~80 MiB > 64 MiB).
        for c in 0..5usize {
            let mut msgs: Vec<(String, String)> = Vec::with_capacity(256);
            for t in 0..256usize {
                msgs.push((
                    if t % 2 == 0 { "user" } else { "assistant" }.into(),
                    format!("c{c}-t{t}-{big_turn}"),
                ));
            }
            edb.ingest_messages(
                &format!("inc_tr_{c}"),
                &msgs,
                EdgeSpanMeta {
                    span_id: Some(format!("f10000000000000{c}")),
                    timestamp_ms: 1_765_000_000_000 + c as u64,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        // Snapshot the remote manifest after initial sync, then append 1 turn to each of the 5
        // conversations (each extension is only 64 KiB new, but its full chain is ~16 MiB).
        let remote_manifest = edb.sync_manifest();
        for c in 0..5usize {
            let mut msgs: Vec<(String, String)> = Vec::with_capacity(257);
            for t in 0..257usize {
                msgs.push((
                    if t % 2 == 0 { "user" } else { "assistant" }.into(),
                    format!("c{c}-t{t}-{big_turn}"),
                ));
            }
            edb.ingest_messages(
                &format!("inc_tr_{c}"),
                &msgs,
                EdgeSpanMeta {
                    span_id: Some(format!("f20000000000000{c}")),
                    timestamp_ms: 1_765_000_100_000 + c as u64,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let inc_page = edb.build_sync_page(&remote_manifest, 0);
        assert!(
            inc_page.has_more,
            "5 incremental spans extending 5 already-synced ~16 MiB chains (~80 MiB total > 64 MiB) must paginate even though remote already has the ancestors"
        );
        assert!(
            inc_page.spans.len() < 5,
            "first incremental page must hold < 5 spans when full chains exceed 64 MiB (got {})",
            inc_page.spans.len()
        );
    }
    {
        // (a) Coordinator first-copy of a valid ~200 MiB multi-shard SDK blob (3,200 unique
        //     incompressible 64 KiB chunks = 200 MiB raw / ~267 MiB wire spread across shards
        //     0..3, referenced by a span on shard 3 -> exceeds the old 256 MiB wire cap on FIRST
        //     push, now succeeds with 200 while streaming through the 32 MiB bounded cache) AND
        // (b) Coordinator incremental manifest dedup across 4 shards: Push 1 copies 35 × 4 MiB
        //     chunks from shard 0 to shards 1, 2, 3 (3 × 140 = 420 MiB raw <= 512 MiB large-chunk
        //     cap); Push 2 extends that chain with 15 NEW × 4 MiB chunks (3 × 60 = 180 MiB new;
        //     would be 600 MiB > 512 MiB without manifest dedup) -> 200 and all 50 turns hydrated!
        let d0 = TempDb::open("coord_inc_dedup_s0");
        let d1 = TempDb::open("coord_inc_dedup_s1");
        let d2 = TempDb::open("coord_inc_dedup_s2");
        let d3 = TempDb::open("coord_inc_dedup_s3");
        let h0 = spawn_server(d0.db.clone(), "127.0.0.1:0", 2).expect("spawn s0");
        let h1 = spawn_server(d1.db.clone(), "127.0.0.1:0", 2).expect("spawn s1");
        let h2 = spawn_server(d2.db.clone(), "127.0.0.1:0", 2).expect("spawn s2");
        let h3 = spawn_server(d3.db.clone(), "127.0.0.1:0", 2).expect("spawn s3");
        let mut r4 = ConsistentHashRing::new(128);
        r4.add_shard(0, vec![format!("http://{}", h0.addr)]);
        r4.add_shard(1, vec![format!("http://{}", h1.addr)]);
        r4.add_shard(2, vec![format!("http://{}", h2.addr)]);
        r4.add_shard(3, vec![format!("http://{}", h3.addr)]);
        let c4 = spawn_coordinator(r4.clone(), "127.0.0.1:0").expect("spawn 4-shard coord");

        // Find one trace ID routing to each of shards 1, 2, 3.
        let mut tids_by_shard = [String::new(), String::new(), String::new(), String::new()];
        for probe in 1u64..100_000 {
            let cand = format!("f300000000000000{:016x}", probe);
            if let Some(sg) = r4.route(&cand) {
                let s = sg.shard_id as usize;
                if tids_by_shard[s].is_empty() {
                    tids_by_shard[s] = cand;
                }
                if tids_by_shard.iter().all(|t| !t.is_empty()) {
                    break;
                }
            }
        }
        assert!(tids_by_shard.iter().all(|t| !t.is_empty()));

        // (a) First-copy 200 MiB multi-shard SDK-sized (64 KiB) blob: 3,200 unique incompressible
        //     64 KiB chunks hosted on shards 0, 1, 2 -> span on shard 3 copies all 200 MiB raw
        //     (~267 MiB wire) on first push and succeeds with 200!
        let mut sdk_blob_hasher = trajectdb::crypto::blake3::Blake3Hasher::new();
        let mut sdk_part_hexes = Vec::with_capacity(3_200);
        let mut upload_batch = Vec::with_capacity(256);
        let mut attempt_64k = 0u64;
        while sdk_part_hexes.len() < 3_200 {
            attempt_64k += 1;
            let mut raw = vec![0u8; 64 * 1024];
            let mut st = 0x5555_0000_0000_0000u64
                .wrapping_add(attempt_64k.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            for b in &mut raw {
                st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = st;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                *b = 33 + (z % 90) as u8;
            }
            let hhex =
                trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
            if r4.route(&hhex).map(|sg| sg.shard_id) == Some(3) {
                continue;
            }
            sdk_blob_hasher.update(&raw);
            let b64 = trajectdb::codec::base64::base64_encode(&raw);
            upload_batch.push(format!(r#"{{"hash":"{hhex}","data_b64":"{b64}"}}"#));
            sdk_part_hexes.push(format!(r#""{hhex}""#));
            if upload_batch.len() == 256 || sdk_part_hexes.len() == 3_200 {
                let (st_u, resp_u) = http_post_json(
                    &c4.addr,
                    "/api/v1/edge/sync",
                    &format!(
                        r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
                        upload_batch.join(",")
                    ),
                );
                assert_eq!(st_u, 200, "200 MiB SDK chunk upload batch failed: {resp_u}");
                upload_batch.clear();
            }
        }
        let big200_hash =
            trajectdb::model::ids::Hash256(sdk_blob_hasher.finalize()).to_hex();
        let tid_200 = &tids_by_shard[3];
        let (st_200, resp_200) = http_post_json(
            &c4.addr,
            "/api/v1/edge/sync",
            &format!(
                r#"{{"mode":"push","chunks":[],"blobs":[{{"hash":"{big200_hash}","chunk_hashes":[{}]}}],"spans":[{{"trace_id":"{tid_200}","span_id":"f300000000000200","name":"first_copy_200m","kind":"llm","status":"ok","start_ns":1765000000000000000,"output_blob":"{big200_hash}"}}],"memories":[]}}"#,
                sdk_part_hexes.join(",")
            ),
        );
        assert_eq!(
            st_200, 200,
            "first-copy of 200 MiB multi-shard SDK blob (~267 MiB wire) must 200: {resp_200}"
        );
        let got_200 = d3
            .db
            .get_trace_spans_hydrated(&TraceId::parse_flexible(tid_200).unwrap())
            .unwrap();
        let sp_200 = got_200
            .iter()
            .find(|s| s.name == "first_copy_200m")
            .expect("first_copy_200m span present on shard 3");
        assert_eq!(
            sp_200.output_text.len(),
            200 * 1024 * 1024,
            "200 MiB multi-shard SDK blob must hydrate in full on shard 3"
        );

        // (b) Incremental manifest dedup across 4 shards: 35 + 15 × 4 MiB chunks on shard 0,
        //     referenced by spans on shards 1, 2, 3 (Push 1 = 3 × 140 = 420 MiB <= 512 MiB;
        //     Push 2 = 3 × 60 = 180 MiB new, 600 MiB > 512 MiB without dedup -> 200!).
        let gen_chunks_on_s0 = |seed_base: u64, count: usize| -> Vec<(String, Vec<u8>)> {
            let mut out = Vec::with_capacity(count);
            let mut attempt = 0u64;
            while out.len() < count {
                attempt += 1;
                let mut raw = vec![0u8; 4 * 1024 * 1024];
                let mut st = seed_base.wrapping_add(attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                for b in &mut raw {
                    st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = st;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    z ^= z >> 31;
                    *b = 33 + (z % 90) as u8;
                }
                let hhex =
                    trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&raw)).to_hex();
                if r4.route(&hhex).map(|sg| sg.shard_id) == Some(0) {
                    out.push((hhex, raw));
                }
            }
            out
        };
        let upload_chunks = |chunks: &[(String, Vec<u8>)]| {
            let mut batch = Vec::new();
            for (idx, (hhex, raw)) in chunks.iter().enumerate() {
                let b64 = trajectdb::codec::base64::base64_encode(raw);
                batch.push(format!(r#"{{"hash":"{hhex}","data_b64":"{b64}"}}"#));
                if batch.len() == 4 || idx + 1 == chunks.len() {
                    let (st, resp) = http_post_json(
                        &c4.addr,
                        "/api/v1/edge/sync",
                        &format!(
                            r#"{{"mode":"push","chunks":[{}],"spans":[],"memories":[]}}"#,
                            batch.join(",")
                        ),
                    );
                    assert_eq!(st, 200, "chunk upload failed: {resp}");
                    batch.clear();
                }
            }
        };

        let ch_wave1 = gen_chunks_on_s0(0x1111_0000_0000_0000, 35);
        let ch_wave2 = gen_chunks_on_s0(0x2222_0000_0000_0000, 15);
        upload_chunks(&ch_wave1);
        upload_chunks(&ch_wave2);

        let mut prev_c: Option<[u8; 32]> = None;
        let mut nodes_w1 = Vec::with_capacity(35);
        for (i, (hhex, raw)) in ch_wave1.iter().enumerate() {
            let role = format!("w1_{i}");
            let nh = make_merkle_node_hash(prev_c, &role, raw);
            let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
            let pjson = prev_c
                .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
                .unwrap_or_default();
            nodes_w1.push(format!(
                r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{hhex}"{pjson}}}"#
            ));
            prev_c = Some(nh);
        }
        let tip_w1 = trajectdb::model::ids::Hash256(prev_c.unwrap()).to_hex();
        let w1_spans: Vec<String> = [1usize, 2, 3]
            .iter()
            .map(|&s| {
                format!(
                    r#"{{"trace_id":"{}","span_id":"f30000000000001{s}","name":"w1_{s}","kind":"llm","status":"ok","start_ns":1765000000000000000,"prompt_head_hash":"{tip_w1}","output_text":"ok1"}}"#,
                    tids_by_shard[s]
                )
            })
            .collect();
        let (st_w1, resp_w1) = http_post_json(
            &c4.addr,
            "/api/v1/edge/sync",
            &format!(
                r#"{{"mode":"push","chunks":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
                nodes_w1.join(","),
                w1_spans.join(",")
            ),
        );
        assert_eq!(st_w1, 200, "coordinator wave 1 push (420 MiB raw <= 512 MiB) must 200: {resp_w1}");

        let mut nodes_w2 = Vec::with_capacity(15);
        for (i, (hhex, raw)) in ch_wave2.iter().enumerate() {
            let role = format!("w2_{i}");
            let nh = make_merkle_node_hash(prev_c, &role, raw);
            let nhex = trajectdb::model::ids::Hash256(nh).to_hex();
            let pjson = prev_c
                .map(|p| format!(r#","parent":"{}""#, trajectdb::model::ids::Hash256(p).to_hex()))
                .unwrap_or_default();
            nodes_w2.push(format!(
                r#"{{"hash":"{nhex}","role":"{role}","content_blob":"{hhex}"{pjson}}}"#
            ));
            prev_c = Some(nh);
        }
        let tip_w2 = trajectdb::model::ids::Hash256(prev_c.unwrap()).to_hex();
        let w2_spans: Vec<String> = [1usize, 2, 3]
            .iter()
            .map(|&s| {
                format!(
                    r#"{{"trace_id":"{}","span_id":"f30000000000002{s}","name":"w2_{s}","kind":"llm","status":"ok","start_ns":1765000001000000000,"prompt_head_hash":"{tip_w2}","output_text":"ok2"}}"#,
                    tids_by_shard[s]
                )
            })
            .collect();
        let (st_w2, resp_w2) = http_post_json(
            &c4.addr,
            "/api/v1/edge/sync",
            &format!(
                r#"{{"mode":"push","chunks":[],"merkle_nodes":[{}],"spans":[{}],"memories":[]}}"#,
                nodes_w2.join(","),
                w2_spans.join(",")
            ),
        );
        assert_eq!(
            st_w2, 200,
            "coordinator wave 2 extending wave 1 (180 MiB new; 600 MiB > 512 MiB without dedup) must 200: {resp_w2}"
        );
        for (s, db_ref) in [(1usize, &d1.db), (2, &d2.db), (3, &d3.db)] {
            let got_inc = db_ref
                .get_trace_spans_hydrated(&TraceId::parse_flexible(&tids_by_shard[s]).unwrap())
                .unwrap();
            let sp_w2 = got_inc
                .iter()
                .find(|sp| sp.name == format!("w2_{s}"))
                .expect("w2 span present");
            assert_eq!(
                sp_w2.input_messages.len(),
                50,
                "wave 2 span on shard {s} must hydrate all 50 turns across wave 1 + wave 2"
            );
        }

        c4.stop();
        h0.stop();
        h1.stop();
        h2.stop();
        h3.stop();
    }

    // 4. Combining stateless-S3 with Multi-Raft must fail closed in ShardRaftGroup::open
    //    AND in `trajectdb serve --stateless-s3 --multi-raft-*`.
    let mr_err = trajectdb::cluster::multi_raft::ShardRaftGroup::open(
        trajectdb::cluster::multi_raft::ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            std::collections::HashMap::new(),
            s3_root.join("mr_reject"),
            Arc::new(s3_db.clone()),
        ),
    )
    .err()
    .expect("ShardRaftGroup::open must reject stateless-S3 TrajectDb");
    assert!(
        matches!(mr_err, trajectdb::DbError::InvalidArgument(_)),
        "expected InvalidArgument rejecting stateless-S3 Multi-Raft replica, got {mr_err:?}"
    );

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let obj_dir = s3_root.join("obj_store");
    std::fs::create_dir_all(&obj_dir).unwrap();
    let cli_out = std::process::Command::new(bin)
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--stateless-s3",
            "--object-store-dir",
            obj_dir.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run trajectdb serve --stateless-s3 --multi-raft-*");
    assert!(
        !cli_out.status.success(),
        "trajectdb serve must refuse combining --stateless-s3 with --multi-raft-*"
    );
    let cli_stderr = String::from_utf8_lossy(&cli_out.stderr);
    assert!(
        cli_stderr.contains("--stateless-s3") && cli_stderr.contains("Multi-Raft"),
        "expected clear --stateless-s3 + Multi-Raft refusal, got: {cli_stderr}"
    );

    s3_srv.stop();
    drop(s3_db);
    let _ = std::fs::remove_dir_all(&s3_root);
}
