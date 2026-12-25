//! End-to-End Verification Suite for TrajectDB v0.8.0:
//! 1. CLI Multi-Raft, Stateless-S3 & WAL-fsync flag help + security/validation checks
//! 2. Live 4-process CLI binary Multi-Raft cluster (3 `trajectdb serve` replicas + 1 `trajectdb coordinator`):
//!    quorum-replicated ingest across all 3 OS processes, active leader `SIGKILL`, automatic
//!    re-election in higher term, transparent Coordinator failover, 0 lost/duplicate spans!
//! 3. Live Resumable ClickHouse -> TrajectDB Migration + Crash/Resume + Shadow-Diff Parity:
//!    real mock ClickHouse HTTP server + real TrajectDB HTTP server, FutureAGI column mapping,
//!    SQLite WAL checkpoint journal, injected mid-migration failure + pre-checkpoint SIGKILL
//!    replay dedup + `--resume` + `--shadow-diff` positive & negative parity verification!

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanKind, TrajectDb};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v08_cli_mig_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn http_request(addr: &str, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?,
        Duration::from_secs(2),
    )
    .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let payload = body.unwrap_or(&[]);
    let ct = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{ct}Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write headers: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code in '{head}'"))?;
    Ok((status, raw[split + 4..].to_vec()))
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {desc}");
}

fn query_span_count(http_addr: &str) -> Option<i64> {
    let body = br#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#;
    let (code, resp) = http_request(http_addr, "POST", "/api/v1/query", Some(body)).ok()?;
    if code != 200 {
        return None;
    }
    let s = std::str::from_utf8(&resp).ok()?;
    let v = json::parse(s).ok()?;
    let rows = v.get("rows")?.as_array()?;
    let first = rows.first()?;
    first
        .get("cnt")
        .or_else(|| first.get("COUNT(*)"))
        .and_then(|x| x.as_i64())
}

fn query_raft_status(raft_addr: &str, shard_id: u32) -> Option<JsonValue> {
    let path = format!("/raft/group/{shard_id}/status");
    let (code, resp) = http_request(raft_addr, "GET", &path, None).ok()?;
    if code != 200 {
        return None;
    }
    let s = std::str::from_utf8(&resp).ok()?;
    json::parse(s).ok()
}

// ── Test 1: CLI Help, Multi-Raft / Stateless-S3 / WAL Flags & Fail-Closed Security Validation ─────

#[test]
fn test_01_cli_help_and_multiraft_flag_validation() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Top-level `--help` documents all new v0.8 flags
    let top_help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run trajectdb --help");
    assert!(top_help.status.success(), "trajectdb --help must exit 0");
    let top_out = String::from_utf8_lossy(&top_help.stdout);
    for needle in [
        "--multi-raft-shard-id",
        "--multi-raft-node-id",
        "--multi-raft-bind",
        "--multi-raft-peers",
        "--multi-raft-shards",
        "--stateless-s3",
        "--wal-fsync-every",
    ] {
        assert!(
            top_out.contains(needle),
            "trajectdb --help missing expected flag {needle}:\n{top_out}"
        );
    }

    // 2. `trajectdb serve --help` exits 0 and documents Multi-Raft, Stateless-S3 & WAL fsync flags
    let serve_help = Command::new(bin)
        .args(["serve", "--help"])
        .output()
        .expect("run trajectdb serve --help");
    assert!(serve_help.status.success(), "trajectdb serve --help must exit 0");
    let serve_out = String::from_utf8_lossy(&serve_help.stdout);
    for needle in [
        "--multi-raft-shard-id",
        "--multi-raft-node-id",
        "--multi-raft-bind",
        "--multi-raft-peers",
        "--stateless-s3",
        "--wal-fsync-every",
    ] {
        assert!(
            serve_out.contains(needle),
            "trajectdb serve --help missing {needle}:\n{serve_out}"
        );
    }

    // 3. `trajectdb coordinator --help` exits 0 and documents `--multi-raft-shards`
    let coord_help = Command::new(bin)
        .args(["coordinator", "--help"])
        .output()
        .expect("run trajectdb coordinator --help");
    assert!(
        coord_help.status.success(),
        "trajectdb coordinator --help must exit 0"
    );
    let coord_out = String::from_utf8_lossy(&coord_help.stdout);
    assert!(
        coord_out.contains("--multi-raft-shards"),
        "trajectdb coordinator --help missing --multi-raft-shards:\n{coord_out}"
    );

    // 4. Fail-closed checks: `--stateless-s3` without object store MUST fail loudly
    let bad_s3 = Command::new(bin)
        .args(["serve", "--bind", "127.0.0.1:0", "--stateless-s3"])
        .output()
        .expect("run serve --stateless-s3 without object store");
    assert!(
        !bad_s3.status.success(),
        "serve --stateless-s3 without object store must fail"
    );
    let bad_s3_err = String::from_utf8_lossy(&bad_s3.stderr);
    assert!(
        bad_s3_err.contains("--stateless-s3"),
        "unexpected stderr: {bad_s3_err}"
    );

    // 5. Fail-closed checks: non-loopback plaintext `--multi-raft-shards` without TLS MUST fail
    let bad_mr_tls = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            "127.0.0.1:0",
            "--multi-raft-shards",
            "0=1@http://10.0.0.10:4318|10.0.0.10:7200+2@http://10.0.0.11:4318|10.0.0.11:7200",
        ])
        .output()
        .expect("run coordinator with non-loopback plaintext multi-raft-shards");
    assert!(
        !bad_mr_tls.status.success(),
        "coordinator must refuse non-loopback plaintext --multi-raft-shards without TLS"
    );
    let bad_mr_err = String::from_utf8_lossy(&bad_mr_tls.stderr);
    assert!(
        bad_mr_err.contains("--multi-raft-shards"),
        "unexpected stderr: {bad_mr_err}"
    );

    // 6. Malformed `--multi-raft-shards` spec MUST be rejected cleanly
    let bad_mr_parse = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            "127.0.0.1:0",
            "--multi-raft-shards",
            "0=not_a_valid_replica",
        ])
        .output()
        .expect("run coordinator with malformed --multi-raft-shards");
    assert!(
        !bad_mr_parse.status.success(),
        "coordinator must reject malformed --multi-raft-shards"
    );
}

// ── Test 2: Live 4-Process CLI Binary Multi-Raft Quorum Cluster + Leader Kill Failover ───────────

#[test]
fn test_02_live_cli_three_node_multi_raft_cluster_and_leader_failover() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("live_cli_multiraft");

    let http_ports = [free_local_port(), free_local_port(), free_local_port()];
    let raft_ports = [free_local_port(), free_local_port(), free_local_port()];
    let coord_port = free_local_port();

    let http_addrs: Vec<String> = http_ports
        .iter()
        .map(|p| format!("127.0.0.1:{p}"))
        .collect();
    let raft_addrs: Vec<String> = raft_ports
        .iter()
        .map(|p| format!("127.0.0.1:{p}"))
        .collect();
    let coord_addr = format!("127.0.0.1:{coord_port}");

    let peers_spec = format!(
        "1={},2={},3={}",
        raft_addrs[0], raft_addrs[1], raft_addrs[2]
    );
    let multi_raft_shards_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0],
        raft_addrs[0],
        http_addrs[1],
        raft_addrs[1],
        http_addrs[2],
        raft_addrs[2]
    );

    // Spawn 3 real `trajectdb serve` CLI processes forming Multi-Raft Shard 0!
    let mut shard_procs: Vec<ChildGuard> = Vec::new();
    for idx in 0..3usize {
        let node_id = (idx + 1) as u64;
        let data_dir = dir.join(format!("shard0_node_{node_id}"));
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--node-id",
                &format!("cli-shard0-node-{node_id}"),
                "--bind",
                &http_addrs[idx],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &node_id.to_string(),
                "--multi-raft-bind",
                &raft_addrs[idx],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "30",
                "--multi-raft-election-timeout-ms",
                "180",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve multi-raft replica");
        shard_procs.push(ChildGuard::new(child));
    }

    // Spawn 1 real `trajectdb coordinator` CLI process wired via `--multi-raft-shards`!
    let coord_child = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--workers",
            "8",
            "--drain-secs",
            "0",
            "--multi-raft-shards",
            &multi_raft_shards_spec,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb coordinator");
    let _coord_proc = ChildGuard::new(coord_child);

    // Wait for all 3 shard HTTP servers + coordinator to come online
    wait_until(
        Duration::from_secs(10),
        "all 3 CLI shard HTTP servers and coordinator respond /health",
        || {
            http_addrs
                .iter()
                .all(|a| http_request(a, "GET", "/health", None).is_ok_and(|(c, _)| c == 200))
                && http_request(&coord_addr, "GET", "/health", None).is_ok_and(|(c, _)| c == 200)
        },
    );

    // Wait for Shard 0 Multi-Raft group to elect an initial leader with committed no-op
    let mut old_leader_idx: Option<usize> = None;
    let mut old_leader_id: u64 = 0;
    let mut old_term: u64 = 0;
    wait_until(
        Duration::from_secs(10),
        "Shard 0 CLI Multi-Raft group elects initial leader",
        || {
            for (idx, raddr) in raft_addrs.iter().enumerate() {
                if let Some(st) = query_raft_status(raddr, 0)
                    && st.get("role").and_then(|v| v.as_str()) == Some("LEADER")
                    && st.get("commit_index").and_then(|v| v.as_u64()).unwrap_or(0) >= 1
                {
                    old_leader_idx = Some(idx);
                    old_leader_id = st.get("node_id").and_then(|v| v.as_u64()).unwrap_or(0);
                    old_term = st.get("current_term").and_then(|v| v.as_u64()).unwrap_or(0);
                    return true;
                }
            }
            false
        },
    );
    let leader1_idx = old_leader_idx.expect("initial leader index");
    assert!(old_leader_id >= 1 && old_term >= 1);

    // Helper to build a JSON batch of N spans
    let make_batch = |prefix: &str, count: usize| -> Vec<u8> {
        let mut arr = Vec::with_capacity(count);
        for i in 0..count {
            let sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("{prefix}_{i}"),
                kind: SpanKind::Llm,
                model: "claude-3-7-sonnet".into(),
                user_id: format!("cli_user_{}", i % 3),
                input_tokens: 100 + i as u64,
                output_tokens: 40 + i as u64,
                cost_usd: 0.0025,
                output_text: format!("cli multi-raft quorum payload {prefix} #{i}"),
                ..Span::default()
            };
            arr.push(sp.to_json());
        }
        JsonValue::Array(arr).to_canonical_string().into_bytes()
    };

    // 1. Ingest Batch 1 (12 spans) through the CLI Coordinator -> quorum committed on all 3 shards!
    let batch1 = make_batch("pre_failover", 12);
    let (st1, body1) =
        http_request(&coord_addr, "POST", "/api/v1/spans/batch", Some(&batch1)).expect("POST batch1");
    assert_eq!(
        st1,
        201,
        "Coordinator batch 1 ingest failed: {}",
        String::from_utf8_lossy(&body1)
    );

    // Confirm ALL 3 CLI shard OS processes have applied all 12 spans!
    wait_until(
        Duration::from_secs(8),
        "all 3 CLI shard processes replicate batch 1 (12 spans)",
        || {
            http_addrs
                .iter()
                .all(|a| query_span_count(a) == Some(12))
        },
    );

    // 2. SIGKILL the active leader CLI shard process mid-flight!
    shard_procs[leader1_idx].kill_and_wait();

    // 3. Wait for one of the 2 surviving CLI shard processes to win election in a strictly higher term!
    let mut new_leader_id = 0u64;
    let mut new_term = 0u64;
    wait_until(
        Duration::from_secs(10),
        "surviving 2 CLI shard processes elect a new Multi-Raft leader in higher term",
        || {
            for (idx, raddr) in raft_addrs.iter().enumerate() {
                if idx == leader1_idx {
                    continue;
                }
                if let Some(st) = query_raft_status(raddr, 0)
                    && st.get("role").and_then(|v| v.as_str()) == Some("LEADER")
                {
                    let nid = st.get("node_id").and_then(|v| v.as_u64()).unwrap_or(0);
                    let term = st.get("current_term").and_then(|v| v.as_u64()).unwrap_or(0);
                    if nid != old_leader_id && term > old_term {
                        new_leader_id = nid;
                        new_term = term;
                        return true;
                    }
                }
            }
            false
        },
    );
    assert_ne!(new_leader_id, old_leader_id);
    assert!(new_term > old_term);

    // 4. Ingest Batch 2 (12 more spans) through the EXACT SAME CLI Coordinator -> automatic failover!
    let batch2 = make_batch("post_failover", 12);
    let (st2, body2) =
        http_request(&coord_addr, "POST", "/api/v1/spans/batch", Some(&batch2)).expect("POST batch2");
    assert_eq!(
        st2,
        201,
        "Coordinator post-failover batch 2 ingest failed: {}",
        String::from_utf8_lossy(&body2)
    );

    // 5. Verify BOTH surviving CLI shard processes AND Coordinator SQL query report exact 24 spans!
    wait_until(
        Duration::from_secs(8),
        "both surviving CLI shards apply all 24 pre+post failover spans",
        || {
            http_addrs
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != leader1_idx)
                .all(|(_, a)| query_span_count(a) == Some(24))
        },
    );
    let coord_cnt = query_span_count(&coord_addr);
    assert_eq!(
        coord_cnt,
        Some(24),
        "Coordinator SELECT COUNT(*) after failover must return exact 24 spans"
    );

    drop(_coord_proc);
    drop(shard_procs);
    let _ = fs::remove_dir_all(&dir);
}

// ── Mock ClickHouse HTTP Server for Deliverable 2 E2E Verification ───────────────────────────────

#[derive(Clone)]
struct MockChSpan {
    partition: String,
    id: String,
    trace_id: String,
    parent_span_id: String,
    project_id: String,
    end_user_id: String,
    trace_session_id: String,
    name: String,
    model: String,
    status: String,
    start_time: String,
    start_ns: u64,
    latency_ms: f64,
    prompt_tokens: u64,
    completion_tokens: u64,
    cost: f64,
    input: String,
    output: String,
    env_attr: String,
    tier_num: i64,
    flagged: bool,
    version: u64,
    peerdb_version: Option<u64>,
}

impl MockChSpan {
    fn to_json_each_row(&self) -> String {
        let mut attrs_s = BTreeMap::new();
        attrs_s.insert("env".into(), JsonValue::String(self.env_attr.clone()));
        attrs_s.insert("region".into(), JsonValue::String("us-east-1".into()));

        let mut attrs_n = BTreeMap::new();
        attrs_n.insert("tier_num".into(), JsonValue::Int(self.tier_num));

        let mut attrs_b = BTreeMap::new();
        attrs_b.insert("flagged".into(), JsonValue::Bool(self.flagged));

        let mut extra = BTreeMap::new();
        extra.insert("source_system".into(), JsonValue::String("clickhouse_legacy".into()));

        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        if !self.parent_span_id.is_empty() {
            m.insert(
                "parent_span_id".into(),
                JsonValue::String(self.parent_span_id.clone()),
            );
        }
        m.insert("project_id".into(), JsonValue::String(self.project_id.clone()));
        m.insert("end_user_id".into(), JsonValue::String(self.end_user_id.clone()));
        m.insert(
            "trace_session_id".into(),
            JsonValue::String(self.trace_session_id.clone()),
        );
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("kind".into(), JsonValue::String("llm".into()));
        m.insert("provider".into(), JsonValue::String("futureagi-gateway".into()));
        m.insert("model".into(), JsonValue::String(self.model.clone()));
        m.insert("status".into(), JsonValue::String(self.status.clone()));
        let iso_start_time = format!("{}Z", self.start_time.replacen(' ', "T", 1));
        m.insert("start_time".into(), JsonValue::String(iso_start_time));
        m.insert("latency_ms".into(), JsonValue::Float(self.latency_ms));
        m.insert("prompt_tokens".into(), JsonValue::Int(self.prompt_tokens as i64));
        m.insert(
            "completion_tokens".into(),
            JsonValue::Int(self.completion_tokens as i64),
        );
        m.insert("cost".into(), JsonValue::Float(self.cost));
        m.insert("input".into(), JsonValue::String(self.input.clone()));
        m.insert("output".into(), JsonValue::String(self.output.clone()));
        m.insert("attrs_string".into(), JsonValue::Object(attrs_s));
        m.insert("attrs_number".into(), JsonValue::Object(attrs_n));
        m.insert("attrs_bool".into(), JsonValue::Object(attrs_b));
        m.insert(
            "attributes_extra".into(),
            JsonValue::String(JsonValue::Object(extra).to_canonical_string()),
        );
        m.insert("_version".into(), JsonValue::Int(self.version as i64));
        m.insert("is_deleted".into(), JsonValue::Int(0));
        if let Some(pv) = self.peerdb_version {
            m.insert("_peerdb_version".into(), JsonValue::Int(pv as i64));
            m.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
        }
        JsonValue::Object(m).to_canonical_string()
    }
}

#[derive(Clone)]
struct MockChScore {
    id: String,
    trace_id: String,
    span_id: String,
    project_id: String,
    name: String,
    value_num: f64,
    label: String,
    source: String,
    comment: String,
    created_at: String,
    updated_at: String,
    is_deleted: u8,
    version: u64,
}

impl MockChScore {
    fn to_json_each_row(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("span_id".into(), JsonValue::String(self.span_id.clone()));
        m.insert("tracer_project_id".into(), JsonValue::String(self.project_id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("value_num".into(), JsonValue::Float(self.value_num));
        m.insert("label".into(), JsonValue::String(self.label.clone()));
        m.insert("source".into(), JsonValue::String(self.source.clone()));
        m.insert("comment".into(), JsonValue::String(self.comment.clone()));
        m.insert("created_at".into(), JsonValue::String(self.created_at.clone()));
        if !self.updated_at.is_empty() {
            m.insert("updated_at".into(), JsonValue::String(self.updated_at.clone()));
        }
        m.insert("is_deleted".into(), JsonValue::Int(self.is_deleted as i64));
        m.insert("_version".into(), JsonValue::Int(self.version as i64));
        JsonValue::Object(m).to_canonical_string()
    }
}

struct MockClickHouseState {
    spans: Vec<MockChSpan>,
    scores: Vec<MockChScore>,
    fail_p2_keyset_page2: AtomicBool,
    p1_fetch_count: AtomicUsize,
    keyset_queries_seen: AtomicUsize,
    system_columns_queries_seen: AtomicUsize,
    safety_settings_violations: AtomicUsize,
}

fn extract_quoted_after(haystack: &str, prefix: &str) -> Option<String> {
    let idx = haystack.find(prefix)?;
    let rest = &haystack[idx + prefix.len()..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_string())
}

fn extract_keyset_tuple(haystack: &str) -> Option<(String, String)> {
    let utc_marker = "(start_time > toDateTime64('";
    if let Some(idx) = haystack.find(utc_marker) {
        let rest = &haystack[idx + utc_marker.len()..];
        let mid_sep = "', 9, 'UTC') OR (start_time = toDateTime64('";
        let ts_end = rest.find(mid_sep)?;
        let ts = rest[..ts_end].to_string();
        let after_mid = &rest[ts_end + mid_sep.len()..];
        let id_sep = "', 9, 'UTC') AND id > '";
        let ts2_end = after_mid.find(id_sep)?;
        if &after_mid[..ts2_end] != ts.as_str() {
            return None;
        }
        let after_id = &after_mid[ts2_end + id_sep.len()..];
        let id_end = after_id.find("'))")?;
        let id = after_id[..id_end].to_string();
        return Some((ts, id));
    }
    let marker = "(start_time, id) > ('";
    let idx = haystack.find(marker)?;
    let rest = &haystack[idx + marker.len()..];
    let ts_end = rest.find("', '")?;
    let ts = rest[..ts_end].to_string();
    let after_sep = &rest[ts_end + 4..];
    let id_end = after_sep.find('\'')?;
    let id = after_sep[..id_end].to_string();
    Some((ts, id))
}

fn extract_usize_after(haystack: &str, token: &str) -> Option<usize> {
    let idx = haystack.find(token)?;
    let rest = haystack[idx + token.len()..].trim_start();
    let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_str.parse::<usize>().ok()
}

fn is_span_ch_table_sql(sql: &str) -> bool {
    sql.contains("FROM `spans`")
        || sql.contains("FROM `observations`")
        || sql.contains("FROM `tracer_observation_span`")
}

fn is_score_ch_table_sql(sql: &str) -> bool {
    sql.contains("FROM `scores`")
        || sql.contains("FROM `annotations`")
        || sql.contains("FROM `tracer_eval_logger`")
        || sql.contains("FROM `tracer_eval_logger_v2`")
        || sql.contains("FROM `model_hub_score`")
}

fn score_matches_cutoff(created_at: &str, cutoff: Option<&str>) -> bool {
    let Some(cut) = cutoff else {
        return true;
    };
    let norm = |s: &str| {
        let trimmed = s.trim().trim_end_matches('Z').replace('T', " ");
        trimmed.split('.').next().unwrap_or(&trimmed).to_string()
    };
    norm(created_at) <= norm(cut)
}

fn handle_mock_clickhouse_query(
    state: &MockClickHouseState,
    query_string: &str,
    sql: &str,
) -> (u16, String) {
    // Enforce mandatory ClickHouse read-only, UTC ISO timestamp, & resource safety caps!
    if !query_string.contains("readonly=1")
        || !query_string.contains("date_time_output_format=iso")
        || !sql.contains("max_execution_time=")
        || !sql.contains("max_bytes_to_read=")
        || !sql.contains("date_time_output_format='iso'")
        || !sql.contains("FORMAT JSONEachRow")
    {
        state
            .safety_settings_violations
            .fetch_add(1, Ordering::SeqCst);
        return (400, "missing required ClickHouse safety settings".into());
    }

    // 1. system.parts partition discovery
    if sql.contains("FROM system.parts") {
        if sql.contains("table = 'spans'")
            || sql.contains("table = 'observations'")
            || sql.contains("table = 'tracer_observation_span'")
        {
            let p1 = state.spans.iter().filter(|s| s.partition == "20260301").count();
            let p2 = state.spans.iter().filter(|s| s.partition == "20260302").count();
            let body = format!(
                "{{\"partition_key\":\"20260301\",\"total_rows\":{p1}}}\n\
                 {{\"partition_key\":\"20260302\",\"total_rows\":{p2}}}\n"
            );
            return (200, body);
        }
        if sql.contains("table = 'scores'")
            || sql.contains("table = 'annotations'")
            || sql.contains("table = 'tracer_eval_logger'")
            || sql.contains("table = 'tracer_eval_logger_v2'")
            || sql.contains("table = 'model_hub_score'")
        {
            let total = state.scores.len();
            let body = format!("{{\"partition_key\":\"20260301\",\"total_rows\":{total}}}\n");
            return (200, body);
        }
        return (200, String::new());
    }

    // 1b. system.columns schema discovery (used by --shadow-diff & custom-table pagination)
    if sql.contains("FROM system.columns") {
        state
            .system_columns_queries_seen
            .fetch_add(1, Ordering::SeqCst);
        if sql.contains("table = 'spans'")
            || sql.contains("table = 'observations'")
            || sql.contains("table = 'tracer_observation_span'")
        {
            let cols = [
                ("id", "String"),
                ("trace_id", "String"),
                ("parent_span_id", "String"),
                ("project_id", "String"),
                ("end_user_id", "String"),
                ("trace_session_id", "String"),
                ("name", "String"),
                ("kind", "String"),
                ("provider", "String"),
                ("model", "String"),
                ("status", "String"),
                ("start_time", "DateTime64(9, 'UTC')"),
                ("latency_ms", "Float64"),
                ("prompt_tokens", "UInt64"),
                ("completion_tokens", "UInt64"),
                ("cost", "Float64"),
                ("input", "String"),
                ("output", "String"),
                ("attrs_string", "Map(String, String)"),
                ("attrs_number", "Map(String, Int64)"),
                ("attrs_bool", "Map(String, Bool)"),
                ("attributes_extra", "String"),
                ("_version", "UInt64"),
                ("is_deleted", "UInt8"),
                ("_peerdb_version", "Nullable(UInt64)"),
                ("_peerdb_is_deleted", "Nullable(UInt8)"),
            ];
            let lines: Vec<String> = cols
                .iter()
                .map(|(name, ty)| {
                    format!("{{\"name\":\"{name}\",\"type\":\"{ty}\",\"default_kind\":\"\"}}")
                })
                .collect();
            return (200, lines.join("\n") + "\n");
        }
        if sql.contains("table = 'scores'")
            || sql.contains("table = 'annotations'")
            || sql.contains("table = 'tracer_eval_logger'")
            || sql.contains("table = 'tracer_eval_logger_v2'")
            || sql.contains("table = 'model_hub_score'")
        {
            let cols = [
                ("id", "String"),
                ("trace_id", "String"),
                ("span_id", "String"),
                ("tracer_project_id", "String"),
                ("name", "String"),
                ("value_num", "Float64"),
                ("label", "String"),
                ("source", "String"),
                ("comment", "String"),
                ("created_at", "DateTime64(9, 'UTC')"),
                ("is_deleted", "UInt8"),
                ("_version", "UInt64"),
            ];
            let lines: Vec<String> = cols
                .iter()
                .map(|(name, ty)| {
                    format!("{{\"name\":\"{name}\",\"type\":\"{ty}\",\"default_kind\":\"\"}}")
                })
                .collect();
            return (200, lines.join("\n") + "\n");
        }
        return (200, String::new());
    }

    // Every non-system table query MUST use `FINAL` and MUST NOT use drifting `OFFSET`!
    if !sql.contains(" FINAL ") || sql.contains(" OFFSET ") {
        state
            .safety_settings_violations
            .fetch_add(1, Ordering::SeqCst);
        return (
            400,
            format!("table query must use FINAL and keyset pagination (no OFFSET): {sql}"),
        );
    }

    // 2. Shadow-diff aggregates on span tables
    if sql.contains("AS total_rows FROM ") && is_span_ch_table_sql(sql) {
        return (
            200,
            format!("{{\"total_rows\":{}}}\n", state.spans.len()),
        );
    }
    if sql.contains("AS error_count") && is_span_ch_table_sql(sql) {
        let errs = state.spans.iter().filter(|s| s.status == "ERROR").count();
        return (200, format!("{{\"error_count\":{errs}}}\n"));
    }
    if sql.contains("AS distinct_traces") && is_span_ch_table_sql(sql) {
        let uniq: HashSet<&str> = state.spans.iter().map(|s| s.trace_id.as_str()).collect();
        return (200, format!("{{\"distinct_traces\":{}}}\n", uniq.len()));
    }
    if sql.contains("GROUP BY model") && is_span_ch_table_sql(sql) {
        let mut by_model: BTreeMap<&str, (usize, f64, u64, u64)> = BTreeMap::new();
        for sp in &state.spans {
            let e = by_model.entry(sp.model.as_str()).or_insert((0, 0.0, 0, 0));
            e.0 += 1;
            e.1 += sp.cost;
            e.2 += sp.prompt_tokens;
            e.3 += sp.completion_tokens;
        }
        let mut lines = Vec::new();
        for (model, (cnt, cost, in_t, out_t)) in by_model {
            lines.push(format!(
                "{{\"model\":\"{model}\",\"cnt\":{cnt},\"total_cost\":{cost:.8},\"total_input_tokens\":{in_t},\"total_output_tokens\":{out_t}}}"
            ));
        }
        return (200, lines.join("\n") + "\n");
    }

    // 3. Shadow-diff sample point lookup rows on span tables
    if sql.starts_with("SELECT id, trace_id, model, status, cost, prompt_tokens, completion_tokens")
        && is_span_ch_table_sql(sql)
    {
        let include_start_ns = sql.contains("AS start_ns");
        let limit = extract_usize_after(sql, "LIMIT").unwrap_or(20);
        let mut sorted: Vec<&MockChSpan> = state.spans.iter().collect();
        sorted.sort_by(|a, b| (&a.start_time, &a.id).cmp(&(&b.start_time, &b.id)));
        let mut lines = Vec::new();
        for sp in sorted.into_iter().take(limit) {
            if include_start_ns {
                lines.push(format!(
                    "{{\"id\":\"{}\",\"trace_id\":\"{}\",\"model\":\"{}\",\"status\":\"{}\",\"cost\":{:.8},\"prompt_tokens\":{},\"completion_tokens\":{},\"start_ns\":\"{}\"}}",
                    sp.id, sp.trace_id, sp.model, sp.status, sp.cost, sp.prompt_tokens, sp.completion_tokens, sp.start_ns
                ));
            } else {
                lines.push(format!(
                    "{{\"id\":\"{}\",\"trace_id\":\"{}\",\"model\":\"{}\",\"status\":\"{}\",\"cost\":{:.8},\"prompt_tokens\":{},\"completion_tokens\":{}}}",
                    sp.id, sp.trace_id, sp.model, sp.status, sp.cost, sp.prompt_tokens, sp.completion_tokens
                ));
            }
        }
        return (200, lines.join("\n") + "\n");
    }

    // 4. Keyset-paginated `FINAL` partition extraction on span tables
    if sql.starts_with("SELECT * FROM ") && is_span_ch_table_sql(sql) {
        let pk = extract_quoted_after(sql, "_partition_id = '");
        let limit = extract_usize_after(sql, "LIMIT").unwrap_or(2000);
        let cursor = extract_keyset_tuple(sql);
        if cursor.is_some() {
            state.keyset_queries_seen.fetch_add(1, Ordering::SeqCst);
        }
        if pk.as_deref() == Some("20260301") {
            state.p1_fetch_count.fetch_add(1, Ordering::SeqCst);
        }
        if pk.as_deref() == Some("20260302")
            && cursor.is_some()
            && state.fail_p2_keyset_page2.load(Ordering::Acquire)
        {
            return (503, "simulated ClickHouse mid-migration outage".into());
        }
        let mut matching: Vec<&MockChSpan> = state
            .spans
            .iter()
            .filter(|s| pk.as_deref().is_none_or(|p| s.partition == p))
            .collect();
        matching.sort_by(|a, b| (&a.start_time, &a.id).cmp(&(&b.start_time, &b.id)));
        let filtered: Vec<&MockChSpan> = matching
            .into_iter()
            .filter(|s| match cursor {
                Some((ref cts, ref cid)) => {
                    (s.start_time.as_str(), s.id.as_str()) > (cts.as_str(), cid.as_str())
                }
                None => true,
            })
            .take(limit)
            .collect();
        let mut out = String::new();
        for sp in filtered {
            out.push_str(&sp.to_json_each_row());
            out.push('\n');
        }
        return (200, out);
    }

    // 5. Score/eval/annotation table count & keyset extraction
    if sql.contains("AS total_rows FROM ") && is_score_ch_table_sql(sql) {
        let cutoff = extract_quoted_after(sql, "`created_at` <= toDateTime64('");
        let total = state
            .scores
            .iter()
            .filter(|sc| score_matches_cutoff(&sc.created_at, cutoff.as_deref()))
            .count();
        return (200, format!("{{\"total_rows\":{total}}}\n"));
    }
    if sql.starts_with("SELECT * FROM ") && is_score_ch_table_sql(sql) {
        let limit = extract_usize_after(sql, "LIMIT").unwrap_or(2000);
        let cursor_id = extract_quoted_after(sql, "id > '");
        let cutoff = extract_quoted_after(sql, "`created_at` <= toDateTime64('");
        let mut sorted: Vec<&MockChScore> = state
            .scores
            .iter()
            .filter(|sc| score_matches_cutoff(&sc.created_at, cutoff.as_deref()))
            .collect();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        let filtered: Vec<&MockChScore> = sorted
            .into_iter()
            .filter(|sc| match cursor_id {
                Some(ref cid) => sc.id.as_str() > cid.as_str(),
                None => true,
            })
            .take(limit)
            .collect();
        let mut out = String::new();
        for sc in filtered {
            out.push_str(&sc.to_json_each_row());
            out.push('\n');
        }
        return (200, out);
    }

    (404, format!("unhandled mock ClickHouse query: {sql}"))
}

fn spawn_mock_clickhouse_server(
    state: Arc<MockClickHouseState>,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock clickhouse");
    let addr = listener.local_addr().expect("mock ch addr").to_string();
    listener.set_nonblocking(true).expect("nonblocking");
    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();

    let handle = thread::spawn(move || {
        while !sd.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let st = state.clone();
                    thread::spawn(move || {
                        let mut reader = BufReader::new(stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            return;
                        }
                        let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                        let query_string = target.split_once('?').map(|(_, q)| q).unwrap_or("");

                        let mut content_len = 0usize;
                        loop {
                            let mut hline = String::new();
                            if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                                break;
                            }
                            if hline == "\r\n" || hline == "\n" {
                                break;
                            }
                            if let Some((k, v)) = hline.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                        let mut body_buf = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut body_buf);
                        }
                        let sql = String::from_utf8_lossy(&body_buf).to_string();
                        let (code, resp_body) =
                            handle_mock_clickhouse_query(&st, query_string, &sql);
                        let status_text = match code {
                            200 => "OK",
                            400 => "Bad Request",
                            404 => "Not Found",
                            _ => "Service Unavailable",
                        };
                        let resp = format!(
                            "HTTP/1.1 {code} {status_text}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let mut sock = reader.into_inner();
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (addr, shutdown, handle)
}

// ── Test 3: Live Resumable ClickHouse -> TrajectDB Migration + Crash/Resume + Shadow-Diff ────────

#[test]
fn test_03_live_resumable_clickhouse_migration_crash_resume_and_shadow_diff() {
    let dir = make_temp_dir("ch_migration");
    let ckpt_db = dir.join("migration_checkpoint.sqlite");
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy/migration/clickhouse_to_trajectdb.py");
    assert!(script_path.exists(), "migration script must exist");

    // Build 50 realistic FutureAGI ClickHouse spans across 2 partitions, 15 traces, 3 models
    let trace_ids: Vec<String> = (0..15)
        .map(|i| format!("{:032x}", 0x1000_0000_0000u128 + i as u128))
        .collect();
    let models = ["claude-3-7-sonnet", "gpt-4o", "gemini-2.5-pro"];
    let mut mock_spans = Vec::with_capacity(50);
    for idx in 0..50usize {
        let partition = if idx < 25 { "20260301" } else { "20260302" };
        let day = if idx < 25 { "01" } else { "02" };
        let tid = trace_ids[idx % trace_ids.len()].clone();
        let sid = format!("{:016x}", 0xA000_0000u64 + idx as u64);
        let parent_sid = if idx >= 15 {
            format!("{:016x}", 0xA000_0000u64 + (idx % 15) as u64)
        } else {
            String::new()
        };
        let status = if idx % 6 == 0 { "ERROR" } else { "OK" }; // 9 errors (0,6,12,18,24,30,36,42,48)
        let base_sec: u64 = if idx < 25 {
            1_772_359_200
        } else {
            1_772_445_600
        };
        let (start_time, start_ns) = if idx == 0 {
            // Exact DateTime64(9) timestamp whose bottom digits would be corrupted by IEEE-754 f64!
            (
                "2026-03-01 10:00:00.123456789".to_string(),
                1_772_359_200_123_456_789u64,
            )
        } else {
            let sec_offset = (idx % 60) as u64;
            let sub_ns = ((idx * 17_123_457) % 1_000_000_000) as u64;
            (
                format!("2026-03-{day} 10:00:{sec_offset:02}.{sub_ns:09}"),
                (base_sec + sec_offset) * 1_000_000_000 + sub_ns,
            )
        };
        mock_spans.push(MockChSpan {
            partition: partition.into(),
            id: sid,
            trace_id: tid,
            parent_span_id: parent_sid,
            project_id: format!("proj_{}", idx % 2),
            end_user_id: format!("end_user_{}", idx % 5),
            trace_session_id: format!("sess_{}", idx % 7),
            name: format!("futureagi_llm_step_{idx}"),
            model: models[idx % models.len()].into(),
            status: status.into(),
            start_time,
            start_ns,
            latency_ms: 125.5 + (idx as f64) * 3.25,
            prompt_tokens: 200 + (idx as u64) * 10,
            completion_tokens: 50 + (idx as u64) * 5,
            cost: 0.00125 * ((idx % 5) + 1) as f64,
            input: format!("User prompt #{idx}: summarize FutureAGI telemetry"),
            output: format!("Assistant response #{idx}: migration verified"),
            env_attr: if idx % 2 == 0 { "prod".into() } else { "staging".into() },
            tier_num: (idx % 4) as i64,
            flagged: idx % 5 == 0,
            version: 10 + idx as u64,
            peerdb_version: if idx % 2 == 0 { Some(100 + idx as u64) } else { None },
        });
    }

    // Build 6 FutureAGI eval scores (4 automated + 2 human annotations)
    let mut mock_scores = Vec::new();
    for (idx, sp) in mock_spans.iter().take(6).enumerate() {
        let is_human = idx >= 4;
        mock_scores.push(MockChScore {
            id: format!("score_{idx:03}"),
            trace_id: sp.trace_id.clone(),
            span_id: sp.id.clone(),
            project_id: sp.project_id.clone(),
            name: if is_human {
                "human_review".into()
            } else {
                "faithfulness".into()
            },
            value_num: 0.8 + (idx as f64) * 0.02,
            label: if is_human { "approved".into() } else { "pass".into() },
            source: if is_human { "human".into() } else { "llm_judge".into() },
            comment: format!("score rationale #{idx}"),
            created_at: "2026-03-01T10:00:00Z".into(),
            updated_at: String::new(),
            is_deleted: 0,
            version: 1,
        });
    }

    let expected_errors = mock_spans.iter().filter(|s| s.status == "ERROR").count() as i64;
    let ch_state = Arc::new(MockClickHouseState {
        spans: mock_spans,
        scores: mock_scores,
        fail_p2_keyset_page2: AtomicBool::new(true),
        p1_fetch_count: AtomicUsize::new(0),
        keyset_queries_seen: AtomicUsize::new(0),
        system_columns_queries_seen: AtomicUsize::new(0),
        safety_settings_violations: AtomicUsize::new(0),
    });
    let (ch_addr, ch_shutdown, ch_join) = spawn_mock_clickhouse_server(ch_state.clone());

    // Start real local TrajectDB HTTP server
    let mut db_cfg = DbConfig::new(dir.join("tdb_data"));
    db_cfg.auto_sketch_embeddings = false;
    db_cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(db_cfg).expect("open TrajectDb");
    let tdb_srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn TrajectDB HTTP");
    let ch_url = format!("http://{ch_addr}");
    let tdb_url = format!("http://{}", tdb_srv.addr);

    // ── RUN 1: Mid-migration failure using FutureAGI production table names & default safety caps ─
    let run1 = Command::new("python3")
        .arg(&script_path)
        .args([
            "--ch-url",
            &ch_url,
            "--tdb-url",
            &tdb_url,
            "--checkpoint-db",
            ckpt_db.to_str().unwrap(),
            "--tables",
            "tracer_observation_span,tracer_eval_logger_v2",
            "--batch-size",
            "10",
            "--workers",
            "1",
            "--max-retries",
            "1",
        ])
        .output()
        .expect("execute run1 migration");
    assert!(
        !run1.status.success(),
        "run1 must fail on simulated mid-migration 503 outage; stdout={}",
        String::from_utf8_lossy(&run1.stdout)
    );
    let partial_count = db
        .query("SELECT COUNT(*) FROM spans")
        .expect("partial count")
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        partial_count, 35,
        "Run 1 should have durably migrated 25 (p1) + 10 (p2 batch 0) = 35 spans before outage"
    );
    let p1_fetches_after_run1 = ch_state.p1_fetch_count.load(Ordering::SeqCst);
    assert_eq!(
        p1_fetches_after_run1, 3,
        "Partition 1 (25 rows / batch_size 10) should take exactly 3 ClickHouse keyset fetches"
    );

    // Simulate a SIGKILL right AFTER TrajectDB committed p2 batch 0, BEFORE SQLite updated status!
    // (Proves `--resume` replaying an in-progress keyset batch produces ZERO duplicate spans!)
    let mutate_ckpt = Command::new("python3")
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute(\"UPDATE checkpoints SET status='in_progress' WHERE table_name='tracer_observation_span' AND partition_key='20260302' AND batch_offset=0\"); \
             c.commit(); c.close()",
            ckpt_db.to_str().unwrap(),
        ])
        .output()
        .expect("simulate pre-commit crash in sqlite checkpoint");
    assert!(mutate_ckpt.status.success());

    // ── RUN 2: Heal ClickHouse & `--resume` -> skips completed p1, replays p2 batch 0 deduped, finishes rest!
    ch_state.fail_p2_keyset_page2.store(false, Ordering::Release);
    let run2 = Command::new("python3")
        .arg(&script_path)
        .args([
            "--ch-url",
            &ch_url,
            "--tdb-url",
            &tdb_url,
            "--checkpoint-db",
            ckpt_db.to_str().unwrap(),
            "--tables",
            "tracer_observation_span,tracer_eval_logger_v2",
            "--batch-size",
            "10",
            "--workers",
            "2",
            "--resume",
        ])
        .output()
        .expect("execute run2 --resume migration");
    assert!(
        run2.status.success(),
        "run2 --resume must succeed!\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run2.stdout),
        String::from_utf8_lossy(&run2.stderr)
    );
    let run2_json = json::parse(&String::from_utf8_lossy(&run2.stdout))
        .expect("parse run2 JSON summary");
    assert_eq!(run2_json.get("status").and_then(|v| v.as_str()), Some("ok"));
    assert!(
        run2_json
            .get("batches_skipped")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 3,
        "run2 --resume must skip completed Partition 1 batches: {}",
        run2_json.to_canonical_string()
    );
    assert_eq!(
        ch_state.p1_fetch_count.load(Ordering::SeqCst),
        p1_fetches_after_run1,
        "Partition 1 was already completed and must NOT be re-queried on --resume!"
    );
    assert!(
        ch_state.keyset_queries_seen.load(Ordering::SeqCst) >= 4,
        "Migration must paginate via UTC toDateTime64 keyset queries on (start_time, id)"
    );

    // Verify exact 50 spans (0 lost, 0 duplicates!) and exact 6 scores in TrajectDB!
    let total_spans = db
        .query("SELECT COUNT(*) FROM spans")
        .expect("total spans")
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total_spans, 50, "exact 50 spans expected (0 lost, 0 duplicates)");
    let total_scores = db
        .query("SELECT COUNT(*) FROM scores")
        .expect("total scores")
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total_scores, 6, "exact 6 scores/annotations expected");

    // Verify FutureAGI column mappings, EXACT nanosecond timestamp (zero f64 rounding!),
    // AND `_version`/`_peerdb_version`/`is_deleted` landed cleanly in TrajectDB!
    let mapped_check = db
        .query(
            "SELECT span_id, user_id, session_id, attributes->'project_id' AS proj, \
             attributes->'env' AS env_a, attributes->'tier_num' AS tier_a, \
             attributes->'source_system' AS src_sys, output_text, start_ns, \
             attributes->'_version' AS ver_a, attributes->'_peerdb_version' AS pver_a \
             FROM spans WHERE span_id = '00000000a0000000'",
        )
        .expect("query mapped span");
    assert_eq!(mapped_check.rows.len(), 1);
    assert_eq!(mapped_check.rows[0][1].as_str(), Some("end_user_0"));
    assert_eq!(mapped_check.rows[0][2].as_str(), Some("sess_0"));
    assert_eq!(mapped_check.rows[0][3].as_str(), Some("proj_0"));
    assert_eq!(mapped_check.rows[0][4].as_str(), Some("prod"));
    assert_eq!(mapped_check.rows[0][5].as_i64(), Some(0));
    assert_eq!(mapped_check.rows[0][6].as_str(), Some("clickhouse_legacy"));
    assert!(
        mapped_check.rows[0][7]
            .as_str()
            .unwrap_or("")
            .contains("Assistant response #0")
    );
    assert_eq!(
        mapped_check.rows[0][8].as_i64(),
        Some(1_772_359_200_123_456_789),
        "DateTime64(9) start_ns must be exact to the single nanosecond (zero float rounding!)"
    );
    assert_eq!(mapped_check.rows[0][9].as_i64(), Some(10));
    assert_eq!(mapped_check.rows[0][10].as_i64(), Some(100));

    // ── RUN 3: `--shadow-diff` Parity Verification (MUST report `parity_ok: true`, 0 diffs!) ─────
    let diff_out = Command::new("python3")
        .arg(&script_path)
        .args([
            "--ch-url",
            &ch_url,
            "--tdb-url",
            &tdb_url,
            "--tables",
            "tracer_observation_span,tracer_eval_logger_v2",
            "--shadow-diff",
            "--sample-size",
            "15",
        ])
        .output()
        .expect("execute --shadow-diff");
    assert!(
        diff_out.status.success(),
        "--shadow-diff must exit 0 when parity holds!\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&diff_out.stdout),
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json = json::parse(&String::from_utf8_lossy(&diff_out.stdout))
        .expect("parse --shadow-diff JSON report");
    assert_eq!(
        diff_json.get("parity_ok").and_then(|v| v.as_bool()),
        Some(true),
        "parity_ok must be true: {}",
        diff_json.to_canonical_string()
    );
    assert_eq!(
        diff_json
            .get("diffs")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(0)
    );
    let checks = diff_json.get("checks").expect("checks object");
    assert_eq!(
        checks
            .get("total_row_count")
            .and_then(|c| c.get("trajectdb"))
            .and_then(|v| v.as_i64()),
        Some(50)
    );
    assert_eq!(
        checks
            .get("error_count")
            .and_then(|c| c.get("trajectdb"))
            .and_then(|v| v.as_i64()),
        Some(expected_errors)
    );
    assert_eq!(
        checks
            .get("distinct_trace_count")
            .and_then(|c| c.get("trajectdb"))
            .and_then(|v| v.as_i64()),
        Some(15)
    );
    assert_eq!(
        checks
            .get("per_model")
            .and_then(|c| c.get("models_compared"))
            .and_then(|v| v.as_i64()),
        Some(3)
    );
    assert_eq!(
        checks
            .get("sample_point_lookups")
            .and_then(|c| c.get("matched"))
            .and_then(|v| v.as_i64()),
        Some(15)
    );
    assert_eq!(
        checks
            .get("scores_row_count")
            .and_then(|c| c.get("trajectdb"))
            .and_then(|v| v.as_i64()),
        Some(6)
    );
    assert!(
        ch_state.system_columns_queries_seen.load(Ordering::SeqCst) >= 1,
        "--shadow-diff must query system.columns to discover source timestamp columns cleanly"
    );
    assert_eq!(
        ch_state.safety_settings_violations.load(Ordering::SeqCst),
        0,
        "Every ClickHouse query must enforce FINAL (on data tables), keyset pagination (no OFFSET), readonly=1, date_time_output_format=iso, max_execution_time, max_bytes_to_read, JSONEachRow"
    );

    // ── RUN 4: Negative `--shadow-diff` Verification (inject 1 extra span -> MUST detect drift!) ─
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "drift_canary".into(),
        kind: SpanKind::Llm,
        model: "claude-3-7-sonnet".into(),
        ..Span::default()
    })
    .expect("ingest drift canary");
    let drift_out = Command::new("python3")
        .arg(&script_path)
        .args([
            "--ch-url",
            &ch_url,
            "--tdb-url",
            &tdb_url,
            "--tables",
            "tracer_observation_span",
            "--shadow-diff",
            "--sample-size",
            "5",
        ])
        .output()
        .expect("execute drift --shadow-diff");
    assert_eq!(
        drift_out.status.code(),
        Some(2),
        "shadow-diff must exit 2 when drift is detected"
    );
    let drift_json = json::parse(&String::from_utf8_lossy(&drift_out.stdout))
        .expect("parse drift JSON");
    assert_eq!(
        drift_json.get("parity_ok").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert!(
        drift_json
            .get("diffs")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty()),
        "drift report must detail exact diffs"
    );

    ch_shutdown.store(true, Ordering::Release);
    let _ = ch_join.join();
    tdb_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 4: Migrator Production Safety Contracts (Exact Ns, LWW/PeerDB, Score Scope, Defaults) ──

#[test]
fn test_04_migrator_lww_peerdb_exact_ns_and_futureagi_tables() {
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy/migration/clickhouse_to_trajectdb.py");
    let py = r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("mig", sys.argv[1])
mig = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mig)

# 1. Default safety caps bumped to 500MB / 60s
args = mig.build_arg_parser().parse_args(["--ch-url", "http://ch:8123", "--tdb-url", "http://tdb:4318"])
assert args.max_bytes_per_query == 500_000_000, args.max_bytes_per_query
assert args.max_execution_time == 60, args.max_execution_time

# 2. All FutureAGI ClickHouse table names accepted & classified cleanly
assert mig.table_kind("tracer_observation_span") == "spans"
assert mig.table_kind("tracer_eval_logger") == "scores"
assert mig.table_kind("tracer_eval_logger_v2") == "scores"
assert mig.table_kind("model_hub_score") == "scores"

# 3. Exact integer nanosecond timestamps (ZERO float precision loss!)
exact_ns = 1772359200123456789
assert mig.parse_timestamp_to_ns(exact_ns) == exact_ns
assert mig.parse_timestamp_to_ns(str(exact_ns)) == exact_ns
assert mig.parse_timestamp_to_ns("2026-03-01 10:00:00.123456789") == exact_ns
assert mig.parse_timestamp_to_ns("2026-03-01T10:00:00.123456789Z") == exact_ns
assert mig.parse_timestamp_to_ns("1772359200.123456789") == exact_ns

# 4. Span `_version`/`is_deleted` AND `_peerdb_version`/`_peerdb_is_deleted` preserved
sp = mig.map_clickhouse_span({
    "id": "00000000a0000009",
    "trace_id": "00000000000000000000000000000009",
    "start_time": "2026-03-01 10:00:00.123456789",
    "latency_ms": "12.345678",
    "_peerdb_version": 999,
    "_peerdb_is_deleted": 1,
})
assert sp["start_ns"] == exact_ns
assert sp["end_ns"] == exact_ns + 12345678
assert sp["_version"] == 999
assert sp["_peerdb_version"] == 999
assert sp["is_deleted"] is True
assert sp["_peerdb_is_deleted"] is True
assert sp["attributes"]["_version"] == 999
assert sp["attributes"]["_peerdb_version"] == 999
assert sp["attributes"]["is_deleted"] is True
assert sp["attributes"]["_peerdb_is_deleted"] is True

messages = [
    {"role": "user", "content": "first"},
    {"role": "user", "parts": [{"type": "text", "content": "next"}]},
    {"role": "tool", "content": None, "parts": [{"type": "tool_call_response", "id": "c1", "response": "ok"}]},
]
assert mig.map_clickhouse_span({"start_ns": exact_ns, "input": messages})["input_messages"] == messages

# 5. Score `project_id` (`tracer_project_id`), `is_deleted`, `_peerdb_version`, `_peerdb_is_deleted` preserved
sc = mig.map_clickhouse_score({
    "id": "sc_del_1",
    "trace_id": "00000000000000000000000000000009",
    "tracer_project_id": "proj_futureagi_99",
    "eval_type_id": "toxicity",
    "output_float": 0.12,
    "_peerdb_version": 77,
    "is_deleted": 1,
})
assert sc["project_id"] == "proj_futureagi_99"
assert sc["is_deleted"] is True
assert sc["_version"] == 77
assert sc["_peerdb_version"] == 77
assert sc["version_ns"] == 77
assert sc["name"] == "toxicity"
assert abs(sc["value_num"] - 0.12) < 1e-9

ann = mig.map_clickhouse_annotation({
    "trace_id": "00000000000000000000000000000009",
    "tracer_project_id": "proj_ann_1",
    "name": "human_label",
    "label": "good",
    "_peerdb_is_deleted": 1,
})
assert ann["project_id"] == "proj_ann_1"
assert ann["is_deleted"] is True
assert ann["_peerdb_is_deleted"] is True
print("OK")
"#;
    let out = Command::new("python3")
        .args(["-c", py, script_path.to_str().unwrap()])
        .output()
        .expect("run migrator safety contract checks");
    assert!(
        out.status.success(),
        "migrator safety contract check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ── Human Score & Annotation Migration Identity / Date / Replay / Coordinator E2E Tests ─────────

const HUMAN_CREATED_AT: &str = "2026-01-01T00:00:00Z";
const HUMAN_CREATED_NS: i64 = 1_767_225_600_000_000_000;
const HUMAN_TRACE_ID: &str = "00000000000000000000000000001234";
const HUMAN_SPAN_ID: &str = "0000000000005678";

fn sample_human_scores(is_deleted: u8, version: u64) -> Vec<MockChScore> {
    vec![
        MockChScore {
            id: "h1".into(),
            trace_id: HUMAN_TRACE_ID.into(),
            span_id: HUMAN_SPAN_ID.into(),
            project_id: "p1".into(),
            name: "human_quality".into(),
            value_num: 1.0,
            label: "good".into(),
            source: "human".into(),
            comment: "clear answer".into(),
            created_at: HUMAN_CREATED_AT.into(),
            updated_at: String::new(),
            is_deleted,
            version,
        },
        MockChScore {
            id: "h2".into(),
            trace_id: HUMAN_TRACE_ID.into(),
            span_id: HUMAN_SPAN_ID.into(),
            project_id: "p1".into(),
            name: "human_quality".into(),
            value_num: 0.5,
            label: "needs_review".into(),
            source: "annotation".into(),
            comment: "partial answer".into(),
            created_at: HUMAN_CREATED_AT.into(),
            updated_at: String::new(),
            is_deleted,
            version,
        },
    ]
}

fn spawn_score_mock_ch(
    scores: Vec<MockChScore>,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let state = Arc::new(MockClickHouseState {
        spans: Vec::new(),
        scores,
        fail_p2_keyset_page2: AtomicBool::new(false),
        p1_fetch_count: AtomicUsize::new(0),
        keyset_queries_seen: AtomicUsize::new(0),
        system_columns_queries_seen: AtomicUsize::new(0),
        safety_settings_violations: AtomicUsize::new(0),
    });
    spawn_mock_clickhouse_server(state)
}

fn open_test_db(path: &Path) -> TrajectDb {
    let mut cfg = DbConfig::new(path);
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    TrajectDb::open(cfg).expect("open TrajectDb")
}

fn mig_script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/migration/clickhouse_to_trajectdb.py")
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write http req");
    stream.flush().expect("flush http req");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read http resp");
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_str)
}

fn query_http_rows(addr: &str, sql: &str) -> Vec<JsonValue> {
    let body = JsonValue::Object(BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(sql.to_string()),
    )]))
    .to_canonical_string();
    let (status, resp) = http_post_json(addr, "/api/v1/query", &body);
    assert_eq!(status, 200, "SQL query failed ({status}): {resp}");
    let parsed = json::parse(&resp).expect("parse query response");
    parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .map(|rows| rows.to_vec())
        .unwrap_or_default()
}

#[test]
fn human_scores_keep_id_and_date() {
    let script = mig_script_path();
    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_keep_{table}"));
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(sample_human_scores(0, 1));
        let db = open_test_db(&dir.join("tdb"));
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

        let out = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--checkpoint-db",
                dir.join("ckpt.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run migrator");
        assert!(
            out.status.success(),
            "table={table} migration failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let qr = db
            .query(
                "SELECT score_id, created_ns, source, project_id, value_bool \
                 FROM scores ORDER BY score_id",
            )
            .expect("select scores");
        assert_eq!(qr.rows.len(), 2, "table={table}: expected 2 rows");
        assert_eq!(qr.rows[0][0].as_str(), Some("h1"), "table={table}");
        assert_eq!(qr.rows[0][1].as_i64(), Some(HUMAN_CREATED_NS), "table={table}");
        assert_eq!(qr.rows[0][2].as_str(), Some("HUMAN"), "table={table}");
        assert_eq!(qr.rows[0][3].as_str(), Some("p1"), "table={table}");
        assert_eq!(qr.rows[0][4].as_bool(), Some(true), "table={table}: label='good' -> true");
        assert_eq!(qr.rows[1][0].as_str(), Some("h2"), "table={table}");
        assert_eq!(qr.rows[1][1].as_i64(), Some(HUMAN_CREATED_NS), "table={table}");
        assert_eq!(qr.rows[1][2].as_str(), Some("HUMAN"), "table={table}");
        assert_eq!(qr.rows[1][3].as_str(), Some("p1"), "table={table}");

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn human_scores_replay_after_restart() {
    let script = mig_script_path();
    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_replay_{table}"));
        let data_dir = dir.join("tdb");
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(sample_human_scores(0, 1));

        // Run 1
        {
            let db = open_test_db(&data_dir);
            let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server 1");
            let out = Command::new("python3")
                .arg(&script)
                .args([
                    "--ch-url",
                    &format!("http://{ch_addr}"),
                    "--tdb-url",
                    &format!("http://{}", srv.addr),
                    "--checkpoint-db",
                    dir.join("ckpt1.sqlite").to_str().unwrap(),
                    "--tables",
                    table,
                    "--workers",
                    "1",
                ])
                .output()
                .expect("run 1");
            assert!(out.status.success(), "table={table} run1 failed");
            srv.stop();
        }

        // Reopen DB (clears in-memory idempotency receipts) and re-migrate with fresh checkpoint DB
        let db2 = open_test_db(&data_dir);
        let srv2 = spawn_server(db2.clone(), "127.0.0.1:0", 4).expect("spawn server 2");
        let out2 = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv2.addr),
                "--checkpoint-db",
                dir.join("ckpt2.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run 2");
        assert!(out2.status.success(), "table={table} run2 failed");

        let cnt = db2
            .query("SELECT COUNT(*) FROM scores")
            .expect("count scores")
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 2, "table={table}: replay after restart must keep exactly 2 rows");

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        srv2.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn human_scores_match_dual_writer() {
    let script = mig_script_path();
    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_dual_{table}"));
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(sample_human_scores(0, 1));
        let db = open_test_db(&dir.join("tdb"));
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

        // Dual writer posts h1 to /api/v1/scores with identical key fields before backfill
        let dual_body = format!(
            "[{{\"score_id\":\"h1\",\"trace_id\":\"{HUMAN_TRACE_ID}\",\"span_id\":\"{HUMAN_SPAN_ID}\",\
             \"name\":\"human_quality\",\"project_id\":\"p1\",\"source\":\"HUMAN\",\
             \"value_cat\":\"good\",\"value_bool\":true,\"value_num\":1.0,\
             \"created_ns\":{HUMAN_CREATED_NS},\"version_ns\":1,\"_version\":1}}]"
        );
        let (st, resp) = http_post_json(&srv.addr.to_string(), "/api/v1/scores", &dual_body);
        assert!(st == 200 || st == 201, "dual write failed ({st}): {resp}");

        let out = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--checkpoint-db",
                dir.join("ckpt.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run migrator");
        assert!(out.status.success(), "table={table} migration failed");

        let cnt = db
            .query("SELECT COUNT(*) FROM scores")
            .expect("count scores")
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 2, "table={table}: dual-written h1 must converge with migrated h1");

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn human_score_delete_removes_row() {
    let script = mig_script_path();
    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_delete_{table}"));
        let db = open_test_db(&dir.join("tdb"));
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

        // 1. Migrate live rows (is_deleted=0, _version=1)
        let (ch1_addr, ch1_sd, ch1_join) = spawn_score_mock_ch(sample_human_scores(0, 1));
        let out1 = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch1_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--checkpoint-db",
                dir.join("ckpt1.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run live migration");
        assert!(out1.status.success(), "table={table} live migration failed");
        ch1_sd.store(true, Ordering::Release);
        let _ = ch1_join.join();
        assert_eq!(
            db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(2)
        );

        // 2. Migrate tombstones (is_deleted=1, _version=2)
        let (ch2_addr, ch2_sd, ch2_join) = spawn_score_mock_ch(sample_human_scores(1, 2));
        let out2 = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch2_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--checkpoint-db",
                dir.join("ckpt2.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run delete migration");
        assert!(
            out2.status.success(),
            "table={table} delete migration failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out2.stdout),
            String::from_utf8_lossy(&out2.stderr)
        );
        ch2_sd.store(true, Ordering::Release);
        let _ = ch2_join.join();

        let remaining = db
            .query("SELECT COUNT(*) FROM scores")
            .expect("count after delete")
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(remaining, 0, "table={table}: tombstones must delete both live human rows");

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn human_scores_cutoff_shadow_diff() {
    let script = mig_script_path();
    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_cutoff_{table}"));
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(sample_human_scores(0, 1));
        let db = open_test_db(&dir.join("tdb"));
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

        let mig_out = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--checkpoint-db",
                dir.join("ckpt.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--cutoff-ts",
                "2026-01-02T00:00:00Z",
                "--workers",
                "1",
            ])
            .output()
            .expect("run cutoff migration");
        assert!(mig_out.status.success(), "table={table} cutoff migration failed");

        let diff_out = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--tables",
                table,
                "--cutoff-ts",
                "2026-01-02T00:00:00Z",
                "--shadow-diff",
            ])
            .output()
            .expect("run cutoff shadow-diff");
        assert!(
            diff_out.status.success(),
            "table={table}: --shadow-diff with --cutoff-ts must exit 0!\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&diff_out.stdout),
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let parsed = json::parse(&String::from_utf8_lossy(&diff_out.stdout)).expect("parse json");
        assert_eq!(parsed.get("parity_ok").and_then(|v| v.as_bool()), Some(true));

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn human_score_zero_trace_loads() {
    let script = mig_script_path();
    let zero_row = MockChScore {
        id: "hz1".into(),
        trace_id: "00000000000000000000000000000000".into(),
        span_id: String::new(),
        project_id: String::new(),
        name: "zero_trace_ann".into(),
        value_num: 1.0,
        label: "good".into(),
        source: "human".into(),
        comment: "zero trace fallback".into(),
        created_at: HUMAN_CREATED_AT.into(),
        updated_at: String::new(),
        is_deleted: 0,
        version: 1,
    };

    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_zero_trace_{table}"));
        let data_dir = dir.join("tdb");
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(vec![zero_row.clone()]);

        // Run 1
        {
            let db = open_test_db(&data_dir);
            let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server 1");
            let out = Command::new("python3")
                .arg(&script)
                .args([
                    "--ch-url",
                    &format!("http://{ch_addr}"),
                    "--tdb-url",
                    &format!("http://{}", srv.addr),
                    "--checkpoint-db",
                    dir.join("ckpt1.sqlite").to_str().unwrap(),
                    "--tables",
                    table,
                    "--workers",
                    "1",
                ])
                .output()
                .expect("run 1");
            assert!(
                out.status.success(),
                "table={table} run1 failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            srv.stop();
        }

        // Reopen DB and re-migrate with fresh checkpoint DB
        let db2 = open_test_db(&data_dir);
        let srv2 = spawn_server(db2.clone(), "127.0.0.1:0", 4).expect("spawn server 2");
        let out2 = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv2.addr),
                "--checkpoint-db",
                dir.join("ckpt2.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run 2");
        assert!(out2.status.success(), "table={table} run2 failed");

        let qr = db2
            .query("SELECT score_id, created_ns, source FROM scores ORDER BY score_id")
            .expect("select zero trace scores");
        assert_eq!(qr.rows.len(), 1, "table={table}: expected 1 deduplicated row");
        assert_eq!(qr.rows[0][0].as_str(), Some("hz1"), "table={table}");
        assert_eq!(qr.rows[0][1].as_i64(), Some(HUMAN_CREATED_NS), "table={table}");
        assert_eq!(qr.rows[0][2].as_str(), Some("HUMAN"), "table={table}");

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        srv2.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn human_score_version_order_matches_server_for_edit_and_delete() {
    let script = mig_script_path();
    for table in ["scores", "annotations"] {
        for send_before_migration in [true, false] {
            for is_delete in [false, true] {
                let tag = format!(
                    "ver_{table}_{}_{}",
                    if send_before_migration { "before" } else { "after" },
                    if is_delete { "del" } else { "edit" }
                );
                let dir = make_temp_dir(&tag);
                let db = open_test_db(&dir.join("tdb"));
                let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

                let src_row = MockChScore {
                    id: "h_ver".into(),
                    trace_id: HUMAN_TRACE_ID.into(),
                    span_id: HUMAN_SPAN_ID.into(),
                    project_id: "p1".into(),
                    name: "human_quality".into(),
                    value_num: 0.25,
                    label: "bad".into(),
                    source: "human".into(),
                    comment: "initial v8".into(),
                    created_at: HUMAN_CREATED_AT.into(),
                    updated_at: "2026-01-01T12:00:00Z".into(),
                    is_deleted: 0,
                    version: 8,
                };
                let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(vec![src_row]);

                let v9_body = if is_delete {
                    format!(
                        "[{{\"score_id\":\"h_ver\",\"trace_id\":\"{HUMAN_TRACE_ID}\",\"span_id\":\"{HUMAN_SPAN_ID}\",\
                         \"name\":\"human_quality\",\"project_id\":\"p1\",\"source\":\"HUMAN\",\
                         \"created_ns\":{HUMAN_CREATED_NS},\"_version\":9,\"is_deleted\":true}}]"
                    )
                } else {
                    format!(
                        "[{{\"score_id\":\"h_ver\",\"trace_id\":\"{HUMAN_TRACE_ID}\",\"span_id\":\"{HUMAN_SPAN_ID}\",\
                         \"name\":\"human_quality\",\"project_id\":\"p1\",\"source\":\"HUMAN\",\
                         \"value_cat\":\"good\",\"value_bool\":true,\"value_num\":0.95,\
                         \"rationale\":\"edited v9\",\"created_ns\":{HUMAN_CREATED_NS},\"_version\":9}}]"
                    )
                };

                let run_mig = || {
                    let out = Command::new("python3")
                        .arg(&script)
                        .args([
                            "--ch-url",
                            &format!("http://{ch_addr}"),
                            "--tdb-url",
                            &format!("http://{}", srv.addr),
                            "--checkpoint-db",
                            dir.join("ckpt.sqlite").to_str().unwrap(),
                            "--tables",
                            table,
                            "--workers",
                            "1",
                        ])
                        .output()
                        .expect("run migrator");
                    assert!(
                        out.status.success(),
                        "{tag} migration failed:\nstdout: {}\nstderr: {}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                };

                let send_v9 = || {
                    let (st, resp) =
                        http_post_json(&srv.addr.to_string(), "/api/v1/scores", &v9_body);
                    assert!(st == 200 || st == 201, "{tag} v9 write failed ({st}): {resp}");
                };

                if send_before_migration {
                    send_v9();
                    run_mig();
                } else {
                    run_mig();
                    // Verify migrated row itself stored version_ns = 8 (from _version, NOT updated_at)
                    let pre = db
                        .query("SELECT version_ns, value_cat FROM scores WHERE score_id = 'h_ver'")
                        .expect("select migrated v8");
                    assert_eq!(pre.rows.len(), 1, "{tag}: expected 1 migrated row");
                    assert_eq!(pre.rows[0][0].as_i64(), Some(8), "{tag}: migrated version_ns must be 8");
                    assert_eq!(pre.rows[0][1].as_str(), Some("bad"), "{tag}");
                    send_v9();
                }

                let qr = db
                    .query("SELECT score_id, value_cat, version_ns FROM scores WHERE score_id = 'h_ver'")
                    .expect("select final score");
                if is_delete {
                    assert_eq!(
                        qr.rows.len(),
                        0,
                        "{tag}: v9 delete MUST beat migrated v8 row even with updated_at"
                    );
                } else {
                    assert_eq!(qr.rows.len(), 1, "{tag}: expected edited row");
                    assert_eq!(
                        qr.rows[0][1].as_str(),
                        Some("good"),
                        "{tag}: v9 edit MUST beat migrated v8 row even with updated_at"
                    );
                    assert_eq!(qr.rows[0][2].as_i64(), Some(9), "{tag}: version_ns must be 9");
                }

                ch_sd.store(true, Ordering::Release);
                let _ = ch_join.join();
                srv.stop();
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
}

#[test]
fn human_scores_keep_id_and_date_and_replay_via_two_shard_coordinator() {
    let script = mig_script_path();

    // Pick two trace IDs that deterministically route to shard 0 and shard 1 on a 2-shard ring.
    let mut probe_ring = ConsistentHashRing::new(128);
    probe_ring.add_shard(0, vec!["http://127.0.0.1:1".into()]);
    probe_ring.add_shard(1, vec!["http://127.0.0.1:2".into()]);
    let mut tid_s0 = None;
    let mut tid_s1 = None;
    for candidate in 1u128..1000 {
        let hex = format!("{candidate:032x}");
        let shard = probe_ring.route(&hex).map(|g| g.shard_id);
        if shard == Some(0) && tid_s0.is_none() {
            tid_s0 = Some(hex);
        } else if shard == Some(1) && tid_s1.is_none() {
            tid_s1 = Some(hex);
        }
        if tid_s0.is_some() && tid_s1.is_some() {
            break;
        }
    }
    let tid_s0 = tid_s0.expect("find trace_id routing to shard 0");
    let tid_s1 = tid_s1.expect("find trace_id routing to shard 1");

    let mut two_shard_rows = sample_human_scores(0, 1);
    two_shard_rows[0].trace_id = tid_s0;
    two_shard_rows[0].updated_at = "2026-01-01T12:00:00Z".into();
    two_shard_rows[1].trace_id = tid_s1;
    two_shard_rows[1].updated_at = "2026-01-01T12:00:00Z".into();

    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("human_coord_{table}"));
        let s0_dir = dir.join("s0");
        let s1_dir = dir.join("s1");
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(two_shard_rows.clone());

        // Run 1 through two-shard coordinator
        {
            let db0 = open_test_db(&s0_dir);
            let db1 = open_test_db(&s1_dir);
            let h0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).expect("spawn shard 0");
            let h1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).expect("spawn shard 1");
            let mut ring = ConsistentHashRing::new(128);
            ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
            ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
            let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");

            let out1 = Command::new("python3")
                .arg(&script)
                .args([
                    "--ch-url",
                    &format!("http://{ch_addr}"),
                    "--tdb-url",
                    &format!("http://{}", coord.addr),
                    "--checkpoint-db",
                    dir.join("ckpt1.sqlite").to_str().unwrap(),
                    "--tables",
                    table,
                    "--workers",
                    "1",
                ])
                .output()
                .expect("coord run 1");
            assert!(
                out1.status.success(),
                "coord table={table} run1 failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out1.stdout),
                String::from_utf8_lossy(&out1.stderr)
            );

            // Confirm BOTH shards genuinely received their respective routed row!
            assert_eq!(
                db0.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
                Some(1),
                "coord table={table}: shard 0 must hold 1 row"
            );
            assert_eq!(
                db1.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
                Some(1),
                "coord table={table}: shard 1 must hold 1 row"
            );

            let rows = query_http_rows(
                &coord.addr.to_string(),
                "SELECT score_id, created_ns, version_ns, source, project_id FROM scores ORDER BY score_id",
            );
            assert_eq!(rows.len(), 2, "coord table={table}: expected 2 rows after run1");
            assert_eq!(rows[0].get("score_id").and_then(|v| v.as_str()), Some("h1"));
            assert_eq!(rows[0].get("created_ns").and_then(|v| v.as_i64()), Some(HUMAN_CREATED_NS));
            assert_eq!(rows[0].get("version_ns").and_then(|v| v.as_i64()), Some(1));
            assert_eq!(rows[0].get("source").and_then(|v| v.as_str()), Some("HUMAN"));
            assert_eq!(rows[0].get("project_id").and_then(|v| v.as_str()), Some("p1"));
            assert_eq!(rows[1].get("score_id").and_then(|v| v.as_str()), Some("h2"));
            assert_eq!(rows[1].get("created_ns").and_then(|v| v.as_i64()), Some(HUMAN_CREATED_NS));
            assert_eq!(rows[1].get("version_ns").and_then(|v| v.as_i64()), Some(1));
            assert_eq!(rows[1].get("source").and_then(|v| v.as_str()), Some("HUMAN"));
            assert_eq!(rows[1].get("project_id").and_then(|v| v.as_str()), Some("p1"));

            coord.stop();
            h0.stop();
            h1.stop();
        }

        // Restart both shards + coordinator and re-migrate with fresh checkpoint DB
        let db0 = open_test_db(&s0_dir);
        let db1 = open_test_db(&s1_dir);
        let h0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).expect("respawn shard 0");
        let h1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).expect("respawn shard 1");
        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
        ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
        let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("respawn coordinator");

        let out2 = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", coord.addr),
                "--checkpoint-db",
                dir.join("ckpt2.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("coord run 2");
        assert!(out2.status.success(), "coord table={table} run2 failed");

        assert_eq!(
            db0.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(1),
            "coord table={table}: shard 0 must still hold 1 row after replay"
        );
        assert_eq!(
            db1.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
            Some(1),
            "coord table={table}: shard 1 must still hold 1 row after replay"
        );

        let rows2 = query_http_rows(
            &coord.addr.to_string(),
            "SELECT score_id, created_ns, version_ns, source, project_id FROM scores ORDER BY score_id",
        );
        assert_eq!(
            rows2.len(),
            2,
            "coord table={table}: replay after restart must keep exactly 2 rows"
        );
        assert_eq!(rows2[0].get("score_id").and_then(|v| v.as_str()), Some("h1"));
        assert_eq!(rows2[0].get("version_ns").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(rows2[1].get("score_id").and_then(|v| v.as_str()), Some("h2"));
        assert_eq!(rows2[1].get("version_ns").and_then(|v| v.as_i64()), Some(1));

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        coord.stop();
        h0.stop();
        h1.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn empty_trace_scores_and_annotations_deleted_and_live_human() {
    let script = mig_script_path();
    let zero_trace = "00000000000000000000000000000000";
    for table in ["scores", "annotations"] {
        let dir = make_temp_dir(&format!("empty_trace_del_human_{table}"));
        let rows = vec![
            MockChScore {
                id: "a".into(),
                trace_id: HUMAN_TRACE_ID.into(),
                span_id: HUMAN_SPAN_ID.into(),
                project_id: "p1".into(),
                name: "human_quality".into(),
                value_num: 1.0,
                label: "good".into(),
                source: "human".into(),
                comment: "good a".into(),
                created_at: HUMAN_CREATED_AT.into(),
                updated_at: String::new(),
                is_deleted: 0,
                version: 1,
            },
            MockChScore {
                id: "d".into(),
                trace_id: zero_trace.into(),
                span_id: String::new(),
                project_id: "p1".into(),
                name: "human_quality".into(),
                value_num: 0.0,
                label: "bad".into(),
                source: "human".into(),
                comment: "deleted zero trace".into(),
                created_at: HUMAN_CREATED_AT.into(),
                updated_at: String::new(),
                is_deleted: 1,
                version: 2,
            },
            MockChScore {
                id: "e".into(),
                trace_id: String::new(),
                span_id: String::new(),
                project_id: "p1".into(),
                name: "human_quality".into(),
                value_num: 0.75,
                label: "good".into(),
                source: "human".into(),
                comment: "live empty trace".into(),
                created_at: HUMAN_CREATED_AT.into(),
                updated_at: String::new(),
                is_deleted: 0,
                version: 1,
            },
            MockChScore {
                id: "z".into(),
                trace_id: HUMAN_TRACE_ID.into(),
                span_id: HUMAN_SPAN_ID.into(),
                project_id: "p1".into(),
                name: "human_quality".into(),
                value_num: 0.5,
                label: "needs_review".into(),
                source: "human".into(),
                comment: "good z".into(),
                created_at: HUMAN_CREATED_AT.into(),
                updated_at: String::new(),
                is_deleted: 0,
                version: 1,
            },
        ];
        let (ch_addr, ch_sd, ch_join) = spawn_score_mock_ch(rows);
        let db = open_test_db(&dir.join("tdb"));
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

        let out = Command::new("python3")
            .arg(&script)
            .args([
                "--ch-url",
                &format!("http://{ch_addr}"),
                "--tdb-url",
                &format!("http://{}", srv.addr),
                "--checkpoint-db",
                dir.join("ckpt.sqlite").to_str().unwrap(),
                "--tables",
                table,
                "--workers",
                "1",
            ])
            .output()
            .expect("run migrator");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "table={table} expected exit 0:\nstdout: {stdout}\nstderr: {stderr}"
        );
        let report = json::parse(&stdout).expect("parse migration report JSON");
        assert_eq!(report.get("status").and_then(|v| v.as_str()), Some("ok"));
        assert_eq!(report.get("left_out_deleted").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(report.get("left_out_live").and_then(|v| v.as_i64()), Some(0));
        assert_eq!(report.get("rows_migrated").and_then(|v| v.as_i64()), Some(3));
        let tbl_rep = report
            .get("tables")
            .and_then(|t| t.get(table))
            .expect("table report");
        assert_eq!(tbl_rep.get("left_out_deleted").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(tbl_rep.get("left_out_live").and_then(|v| v.as_i64()), Some(0));
        assert_eq!(tbl_rep.get("rows_migrated").and_then(|v| v.as_i64()), Some(3));

        let qr = db
            .query("SELECT score_id, trace_id FROM scores ORDER BY score_id")
            .expect("select migrated scores");
        let ids: Vec<String> = qr
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(ids, vec!["a", "e", "z"], "table={table}: all but d must be stored");
        assert_eq!(
            qr.rows[1][1].as_str(),
            Some(zero_trace),
            "table={table}: live empty-trace human row must be stored with 32 zeros"
        );

        ch_sd.store(true, Ordering::Release);
        let _ = ch_join.join();
        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn empty_trace_machine_score_incomplete_resume_then_repair() {
    let script = mig_script_path();
    let dir = make_temp_dir("empty_trace_machine_repair");
    let db = open_test_db(&dir.join("tdb"));
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    let base_rows = vec![
        MockChScore {
            id: "a".into(),
            trace_id: HUMAN_TRACE_ID.into(),
            span_id: HUMAN_SPAN_ID.into(),
            project_id: "p1".into(),
            name: "faithfulness".into(),
            value_num: 0.9,
            label: String::new(),
            source: "llm_judge".into(),
            comment: "good a".into(),
            created_at: HUMAN_CREATED_AT.into(),
            updated_at: String::new(),
            is_deleted: 0,
            version: 1,
        },
        MockChScore {
            id: "m".into(),
            trace_id: String::new(),
            span_id: String::new(),
            project_id: "p1".into(),
            name: "faithfulness".into(),
            value_num: 0.4,
            label: String::new(),
            source: "llm_judge".into(),
            comment: "missing trace machine score".into(),
            created_at: HUMAN_CREATED_AT.into(),
            updated_at: String::new(),
            is_deleted: 0,
            version: 1,
        },
        MockChScore {
            id: "z".into(),
            trace_id: HUMAN_TRACE_ID.into(),
            span_id: HUMAN_SPAN_ID.into(),
            project_id: "p1".into(),
            name: "faithfulness".into(),
            value_num: 0.8,
            label: String::new(),
            source: "llm_judge".into(),
            comment: "good z".into(),
            created_at: HUMAN_CREATED_AT.into(),
            updated_at: String::new(),
            is_deleted: 0,
            version: 1,
        },
    ];
    let (ch1_addr, ch1_sd, ch1_join) = spawn_score_mock_ch(base_rows.clone());
    let ckpt1 = dir.join("ckpt1.sqlite");

    // Run 1: exit 2, status=incomplete, left_out_live=1
    let out1 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch1_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            ckpt1.to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run 1");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert_eq!(
        out1.status.code(),
        Some(2),
        "run 1 expected exit 2:\nstdout: {stdout1}\nstderr: {stderr1}"
    );
    let rep1 = json::parse(&stdout1).expect("parse run 1 report");
    assert_eq!(rep1.get("status").and_then(|v| v.as_str()), Some("incomplete"));
    assert_eq!(rep1.get("left_out_live").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(rep1.get("rows_migrated").and_then(|v| v.as_i64()), Some(2));

    // Run 2 (--resume): still exit 2, status=incomplete, left_out_live=1
    let out2 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch1_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            ckpt1.to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
            "--resume",
        ])
        .output()
        .expect("run 2 resume");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert_eq!(
        out2.status.code(),
        Some(2),
        "run 2 resume expected exit 2:\nstdout: {stdout2}\nstderr: {stderr2}"
    );
    let rep2 = json::parse(&stdout2).expect("parse run 2 report");
    assert_eq!(rep2.get("status").and_then(|v| v.as_str()), Some("incomplete"));
    assert_eq!(rep2.get("left_out_live").and_then(|v| v.as_i64()), Some(1));

    ch1_sd.store(true, Ordering::Release);
    let _ = ch1_join.join();

    // Repair `m` in source with a valid trace_id and run with a new --checkpoint-db
    let mut repaired_rows = base_rows;
    repaired_rows[1].trace_id = HUMAN_TRACE_ID.into();
    let (ch2_addr, ch2_sd, ch2_join) = spawn_score_mock_ch(repaired_rows);
    let ckpt2 = dir.join("ckpt2.sqlite");

    let out3 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch2_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            ckpt2.to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run 3 repaired");
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert_eq!(
        out3.status.code(),
        Some(0),
        "run 3 repaired expected exit 0:\nstdout: {stdout3}\nstderr: {stderr3}"
    );
    let rep3 = json::parse(&stdout3).expect("parse run 3 report");
    assert_eq!(rep3.get("status").and_then(|v| v.as_str()), Some("ok"));
    assert_eq!(rep3.get("left_out_live").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(rep3.get("rows_migrated").and_then(|v| v.as_i64()), Some(3));

    let qr = db
        .query("SELECT score_id FROM scores ORDER BY score_id")
        .expect("select repaired scores");
    let ids: Vec<String> = qr
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(ids, vec!["a", "m", "z"], "repaired row m must now be stored");

    ch2_sd.store(true, Ordering::Release);
    let _ = ch2_join.join();
    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deleted_zero_trace_human_score_still_live_in_target_incomplete() {
    let script = mig_script_path();
    let zero_trace = "00000000000000000000000000000000";
    let dir = make_temp_dir("deleted_zero_trace_live_target");
    let db = open_test_db(&dir.join("tdb"));
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    // Run 1: load live human rating `h` with all-zero trace_id
    let live_h = MockChScore {
        id: "h".into(),
        trace_id: zero_trace.into(),
        span_id: String::new(),
        project_id: "p1".into(),
        name: "human_quality".into(),
        value_num: 1.0,
        label: "good".into(),
        source: "human".into(),
        comment: "live zero trace".into(),
        created_at: HUMAN_CREATED_AT.into(),
        updated_at: String::new(),
        is_deleted: 0,
        version: 1,
    };
    let (ch1_addr, ch1_sd, ch1_join) = spawn_score_mock_ch(vec![live_h.clone()]);
    let out1 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch1_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            dir.join("ckpt1.sqlite").to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run 1 load h");
    assert_eq!(
        out1.status.code(),
        Some(0),
        "run 1 expected exit 0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    ch1_sd.store(true, Ordering::Release);
    let _ = ch1_join.join();

    // Confirm `h` is live in target
    let pre = db
        .query("SELECT score_id FROM scores WHERE score_id = 'h'")
        .expect("select live h");
    assert_eq!(pre.rows.len(), 1, "h must be live after run 1");

    // Run 2: delete `h` in source and run with a new --checkpoint-db -> exit 2, left_out_live=1
    let mut deleted_h = live_h;
    deleted_h.is_deleted = 1;
    deleted_h.version = 2;
    let (ch2_addr, ch2_sd, ch2_join) = spawn_score_mock_ch(vec![deleted_h]);
    let out2 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch2_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            dir.join("ckpt2.sqlite").to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run 2 deleted h");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert_eq!(
        out2.status.code(),
        Some(2),
        "run 2 expected exit 2:\nstdout: {stdout2}\nstderr: {stderr2}"
    );
    let rep2 = json::parse(&stdout2).expect("parse run 2 report");
    assert_eq!(rep2.get("status").and_then(|v| v.as_str()), Some("incomplete"));
    assert_eq!(rep2.get("left_out_live").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(rep2.get("left_out_deleted").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(rep2.get("rows_migrated").and_then(|v| v.as_i64()), Some(0));

    ch2_sd.store(true, Ordering::Release);
    let _ = ch2_join.join();
    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repaired_human_rating_after_zero_trace_load_does_not_duplicate() {
    let script = mig_script_path();
    let dir = make_temp_dir("repaired_human_zero_trace_no_dup");
    let db = open_test_db(&dir.join("tdb"));
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    // Run 1: load live human rating `e` with empty trace_id -> stored under 32 zeros
    let live_empty = MockChScore {
        id: "e".into(),
        trace_id: String::new(),
        span_id: String::new(),
        project_id: "p1".into(),
        name: "human_quality".into(),
        value_num: 0.75,
        label: "good".into(),
        source: "human".into(),
        comment: "initial empty trace".into(),
        created_at: HUMAN_CREATED_AT.into(),
        updated_at: String::new(),
        is_deleted: 0,
        version: 1,
    };
    let (ch1_addr, ch1_sd, ch1_join) = spawn_score_mock_ch(vec![live_empty.clone()]);
    let out1 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch1_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            dir.join("ckpt1.sqlite").to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run 1");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert_eq!(
        out1.status.code(),
        Some(0),
        "run 1 expected exit 0:\nstdout: {stdout1}\nstderr: {stderr1}"
    );
    let rep1 = json::parse(&stdout1).expect("parse run 1 report");
    assert_eq!(rep1.get("status").and_then(|v| v.as_str()), Some("ok"));
    assert_eq!(rep1.get("zero_trace_annotations").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(rep1.get("rows_migrated").and_then(|v| v.as_i64()), Some(1));
    ch1_sd.store(true, Ordering::Release);
    let _ = ch1_join.join();

    // Run 2: repair `e` with a real trace_id and run with a new --checkpoint-db -> MUST exit 2 & NOT duplicate!
    let mut repaired = live_empty;
    repaired.trace_id = HUMAN_TRACE_ID.into();
    repaired.version = 2;
    let (ch2_addr, ch2_sd, ch2_join) = spawn_score_mock_ch(vec![repaired]);
    let out2 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch2_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            dir.join("ckpt2.sqlite").to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run 2 repaired human");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert_eq!(
        out2.status.code(),
        Some(2),
        "run 2 expected exit 2:\nstdout: {stdout2}\nstderr: {stderr2}"
    );
    let rep2 = json::parse(&stdout2).expect("parse run 2 report");
    assert_eq!(rep2.get("status").and_then(|v| v.as_str()), Some("incomplete"));
    assert_eq!(rep2.get("left_out_live").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(rep2.get("rows_migrated").and_then(|v| v.as_i64()), Some(0));

    let qr = db
        .query("SELECT score_id, trace_id FROM scores WHERE score_id = 'e'")
        .expect("select e");
    assert_eq!(
        qr.rows.len(),
        1,
        "must NOT write a duplicate copy of e under the real trace"
    );
    assert_eq!(
        qr.rows[0][1].as_str(),
        Some("00000000000000000000000000000000")
    );

    ch2_sd.store(true, Ordering::Release);
    let _ = ch2_join.join();
    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

fn spawn_raw_score_mock_ch(
    rows: Vec<(String, String)>,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind raw score mock CH");
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();
    let handle = thread::spawn(move || {
        while !sd.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 65536];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let sql = raw.split("\r\n\r\n").nth(1).unwrap_or("").trim();
                    let body = if sql.contains("FROM system.parts") {
                        format!("{{\"partition_key\":\"20260301\",\"total_rows\":{}}}\n", rows.len())
                    } else if sql.contains("FROM system.columns") {
                        String::new()
                    } else if sql.starts_with("SELECT * FROM ") {
                        let cursor_id = extract_quoted_after(sql, "id > '");
                        let mut sorted = rows.clone();
                        sorted.sort_by(|a, b| a.0.cmp(&b.0));
                        let mut out = String::new();
                        for (id, line) in sorted {
                            if cursor_id.as_deref().is_none_or(|c| id.as_str() > c) {
                                out.push_str(&line);
                                out.push('\n');
                            }
                        }
                        out
                    } else {
                        String::new()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, shutdown, handle)
}

#[test]
fn empty_trace_boolean_only_and_valueless_human_ratings() {
    let script = mig_script_path();
    let dir = make_temp_dir("empty_trace_bool_only_human");
    let db = open_test_db(&dir.join("tdb"));
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    // 1. Boolean-only (output_bool) human ratings without trace -> preserved as value_bool true/false
    let bool_rows = vec![
        (
            "b_false".into(),
            format!(
                "{{\"id\":\"b_false\",\"trace_id\":\"\",\"name\":\"thumbs\",\"source\":\"human\",\"output_bool\":0,\"created_at\":\"{HUMAN_CREATED_AT}\",\"is_deleted\":0,\"_version\":1}}"
            ),
        ),
        (
            "b_true".into(),
            format!(
                "{{\"id\":\"b_true\",\"trace_id\":\"\",\"name\":\"thumbs\",\"source\":\"human\",\"output_bool\":1,\"created_at\":\"{HUMAN_CREATED_AT}\",\"is_deleted\":0,\"_version\":1}}"
            ),
        ),
    ];
    let (ch1_addr, ch1_sd, ch1_join) = spawn_raw_score_mock_ch(bool_rows);
    let out1 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch1_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            dir.join("ckpt_bool.sqlite").to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run bool-only");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert_eq!(
        out1.status.code(),
        Some(0),
        "bool-only expected exit 0:\nstdout: {stdout1}\nstderr: {stderr1}"
    );
    let rep1 = json::parse(&stdout1).expect("parse bool report");
    assert_eq!(rep1.get("status").and_then(|v| v.as_str()), Some("ok"));
    assert_eq!(rep1.get("rows_migrated").and_then(|v| v.as_i64()), Some(2));
    assert_eq!(rep1.get("zero_trace_annotations").and_then(|v| v.as_i64()), Some(2));
    let qr = db
        .query("SELECT score_id, value_bool FROM scores ORDER BY score_id")
        .expect("select bool scores");
    assert_eq!(qr.rows.len(), 2);
    assert_eq!(qr.rows[0][0].as_str(), Some("b_false"));
    assert_eq!(qr.rows[0][1].as_bool(), Some(false));
    assert_eq!(qr.rows[1][0].as_str(), Some("b_true"));
    assert_eq!(qr.rows[1][1].as_bool(), Some(true));
    ch1_sd.store(true, Ordering::Release);
    let _ = ch1_join.join();

    // 2. Value-less human rating without trace -> left out in left_out_live (exit 2), NOT stored empty
    let empty_rows = vec![(
        "b_empty".into(),
        format!(
            "{{\"id\":\"b_empty\",\"trace_id\":\"\",\"name\":\"thumbs\",\"source\":\"human\",\"comment\":\"no value\",\"created_at\":\"{HUMAN_CREATED_AT}\",\"is_deleted\":0,\"_version\":1}}"
        ),
    )];
    let (ch2_addr, ch2_sd, ch2_join) = spawn_raw_score_mock_ch(empty_rows);
    let out2 = Command::new("python3")
        .arg(&script)
        .args([
            "--ch-url",
            &format!("http://{ch2_addr}"),
            "--tdb-url",
            &format!("http://{}", srv.addr),
            "--checkpoint-db",
            dir.join("ckpt_empty.sqlite").to_str().unwrap(),
            "--tables",
            "scores",
            "--workers",
            "1",
        ])
        .output()
        .expect("run valueless");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert_eq!(
        out2.status.code(),
        Some(2),
        "valueless expected exit 2:\nstdout: {stdout2}\nstderr: {stderr2}"
    );
    let rep2 = json::parse(&stdout2).expect("parse valueless report");
    assert_eq!(rep2.get("status").and_then(|v| v.as_str()), Some("incomplete"));
    assert_eq!(rep2.get("left_out_live").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(rep2.get("rows_migrated").and_then(|v| v.as_i64()), Some(0));
    let qr2 = db
        .query("SELECT score_id FROM scores WHERE score_id = 'b_empty'")
        .expect("check b_empty absent");
    assert_eq!(qr2.rows.len(), 0, "valueless zero-trace rating must not be stored");

    ch2_sd.store(true, Ordering::Release);
    let _ = ch2_join.join();
    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
