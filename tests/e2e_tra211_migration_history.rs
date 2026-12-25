//! TRA-211: `trajectdb migrate` through a coordinator compares the history of every shard and
//! replica, refuses to read an unreachable replica as converged, and after each `up` waits until
//! every replica (including Multi-Raft voters the read ring does not list) records the checksum.
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::SpanId;

const EVENTS_SQL: &str = "CREATE TABLE app_events (id Int64) ENGINE = MergeTree ORDER BY id;";

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    for name in [
        "TRAJECTDB_API_KEY",
        "TRAJECTDB_API_KEYS_FILE",
        "TRAJECTDB_API_KEYS",
        "TRAJECTDB_URL",
        "TRAJECTDB_DATA_DIR",
        "TRAJECTDB_STATE_DIR",
        "TRAJECTDB_SHARDS",
        "TRAJECTDB_MULTI_RAFT_SHARDS",
    ] {
        cmd.env_remove(name);
    }
    cmd
}

fn free_addr() -> String {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string()
}

fn wait_until(timeout: Duration, what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(40));
    }
}

fn wait_healthy(url: &str) {
    wait_until(Duration::from_secs(30), url, || {
        cli()
            .args(["healthcheck", "--url", &format!("{url}/healthz")])
            .output()
            .unwrap()
            .status
            .success()
    });
}

/// Plain HTTP/1.1 GET returning the status code and body.
fn http_get(addr: &str, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

/// `GET /api/v1/admin/migrations` from a node or coordinator URL.
fn history(url: &str) -> JsonValue {
    let addr = url.strip_prefix("http://").unwrap();
    let (status, body) = http_get(addr, "/api/v1/admin/migrations")
        .unwrap_or_else(|| panic!("GET {url}/api/v1/admin/migrations failed"));
    assert_eq!(status, 200, "{url}: {body}");
    json::parse(&body).unwrap()
}

fn history_count(url: &str) -> Option<u64> {
    history(url).get("count").and_then(JsonValue::as_u64)
}

struct Cluster {
    dir: PathBuf,
    processes: Vec<Child>,
    endpoints: Vec<String>,
    coord: String,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for child in &mut self.processes {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Cluster {
    fn fixture() -> Self {
        let dir = std::env::temp_dir().join(format!("tra211-{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(dir.join("migrations")).unwrap();
        fs::write(dir.join("migrations/001_events.sql"), EVENTS_SQL).unwrap();
        Self {
            dir,
            processes: Vec::new(),
            endpoints: Vec::new(),
            coord: String::new(),
        }
    }

    /// Start `trajectdb <args>` on a free loopback port without waiting for it.
    fn spawn(&mut self, args: &[&str]) -> String {
        let addr = free_addr();
        self.processes.push(
            cli()
                .args(args)
                .args(["--bind", &addr, "--workers", "4", "--drain-secs", "0"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        format!("http://{addr}")
    }

    fn launch(&mut self, args: &[&str]) -> String {
        let url = self.spawn(args);
        wait_healthy(&url);
        url
    }

    fn start_coordinator(&mut self, topology: &[&str]) {
        let state = self.dir.join("state");
        let mut args = vec!["coordinator", "--state-dir", state.to_str().unwrap()];
        args.extend_from_slice(topology);
        self.coord = self.launch(&args);
    }

    /// Two storage nodes behind a coordinator, as one replica set (`0=a|b`) or two shards.
    fn new(replica_set: bool) -> Self {
        let mut c = Self::fixture();
        for i in 0..2 {
            let data = c.dir.join(format!("db{i}"));
            let url = c.launch(&["serve", "--data", data.to_str().unwrap()]);
            c.endpoints.push(url);
        }
        let sep = if replica_set { "|" } else { ",1=" };
        let spec = format!("0={}{sep}{}", c.endpoints[0], c.endpoints[1]);
        c.start_coordinator(&["--shards", &spec]);
        c
    }

    fn stop(&mut self, idx: usize) {
        let child = &mut self.processes[idx];
        let _ = child.kill();
        let _ = child.wait();
    }

    fn run(&self, url: &str, action: &str, as_json: bool) -> Output {
        let mut cmd = cli();
        cmd.args([
            "migrate",
            action,
            "--dir",
            self.dir.join("migrations").to_str().unwrap(),
            "--url",
            url,
        ]);
        if as_json {
            cmd.arg("--json");
        }
        cmd.output().unwrap()
    }

    /// `up` through the coordinator reaches every endpoint, and the cluster then reads as uniform.
    fn check_repaired(&self) {
        let up = self.run(&self.coord, "up", false);
        assert!(up.status.success(), "{up:?}");
        for ep in &self.endpoints {
            assert_eq!(history_count(ep), Some(1), "{ep}: {up:?}");
            let q = cli()
                .args(["query", "--url", ep, "SELECT count() FROM app_events"])
                .output()
                .unwrap();
            assert!(q.status.success(), "{ep}: {q:?}");
        }
        let up = self.run(&self.coord, "up", false);
        assert!(
            up.status.success() && String::from_utf8_lossy(&up.stdout).contains("Up to date"),
            "{up:?}"
        );
        let check = self.run(&self.coord, "validate", false);
        assert!(
            check.status.success() && String::from_utf8_lossy(&check.stdout).contains("VALID: 1"),
            "{check:?}"
        );
        let report = history(&self.coord);
        assert_eq!(
            report.get("drift_detected").and_then(JsonValue::as_bool),
            Some(false),
            "{report:?}"
        );
    }
}

#[test]
fn replica_gap_is_reported_by_replica_index_and_repaired() {
    let c = Cluster::new(true);
    let up = c.run(&c.endpoints[0], "up", false);
    assert!(up.status.success(), "{up:?}");

    let report = history(&c.coord);
    assert_eq!(
        report.get("drift_detected").and_then(JsonValue::as_bool),
        Some(true),
        "{report:?}"
    );
    assert_eq!(
        report.get("replicas_checked").and_then(JsonValue::as_u64),
        Some(2),
        "{report:?}"
    );

    let expected = "shard 0 replica 1";
    let status = c.run(&c.coord, "status", false);
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(
        status.status.success() && text.contains("001_events") && text.contains(expected),
        "{status:?}"
    );
    let status = c.run(&c.coord, "status", true);
    assert!(status.status.success(), "{status:?}");
    let report = json::parse(&String::from_utf8_lossy(&status.stdout)).unwrap();
    let missing_on = report
        .get("missing_on")
        .and_then(|m| m.get("001_events"))
        .map(JsonValue::to_canonical_string)
        .unwrap_or_default();
    assert!(missing_on.contains(expected), "{report:?}");
    assert_eq!(
        report.get("drifted_on").and_then(JsonValue::as_object).map(|m| m.len()),
        Some(0),
        "{report:?}"
    );

    for action in ["plan", "validate"] {
        let out = c.run(&c.coord, action, false);
        assert_eq!(out.status.code(), Some(1), "{action}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{action}: {out:?}"
        );
    }
    c.check_repaired();
}

#[test]
fn mismatched_checksum_never_repairs_other_nodes() {
    let c = Cluster::new(false);
    let file = c.dir.join("migrations/001_events.sql");
    fs::write(
        &file,
        "CREATE TABLE wrong (id Int64) ENGINE = MergeTree ORDER BY id;",
    )
    .unwrap();
    assert!(c.run(&c.endpoints[1], "up", false).status.success());
    fs::write(&file, EVENTS_SQL).unwrap();

    let status = c.run(&c.coord, "status", true);
    assert!(status.status.success(), "{status:?}");
    let report = json::parse(&String::from_utf8_lossy(&status.stdout)).unwrap();
    let drifted_on = report
        .get("drifted_on")
        .and_then(|m| m.get("001_events"))
        .map(JsonValue::to_canonical_string)
        .unwrap_or_default();
    assert!(drifted_on.contains("shard 1"), "{report:?}");

    let up = c.run(&c.coord, "up", false);
    assert!(!up.status.success(), "{up:?}");
    assert!(
        String::from_utf8_lossy(&up.stderr).contains("shard 1"),
        "{up:?}"
    );
    assert_eq!(history_count(&c.endpoints[0]), Some(0));
}

#[test]
fn unreachable_replica_is_never_read_as_converged() {
    let mut c = Cluster::new(true);
    c.stop(1);

    let report = history(&c.coord);
    assert_eq!(
        report.get("drift_detected").and_then(JsonValue::as_bool),
        Some(true),
        "{report:?}"
    );
    for action in ["status", "plan", "validate", "up"] {
        let out = c.run(&c.coord, action, false);
        assert_eq!(out.status.code(), Some(1), "{action}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unavailable from shard 0 replica 1"),
            "{action}: {out:?}"
        );
    }
    assert_eq!(history_count(&c.endpoints[0]), Some(0));
}

#[test]
fn multi_raft_checks_all_voters_even_with_one_read_endpoint() {
    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    // Start every voter before waiting on any of them.
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("raft{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    wait_until(Duration::from_secs(30), "a shard 0 Raft leader", || {
        raft.iter().any(|addr| {
            http_get(addr, "/raft/group/0/status")
                .filter(|(code, _)| *code == 200)
                .and_then(|(_, body)| json::parse(&body).ok())
                .is_some_and(|st| {
                    st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                        && st
                            .get("commit_index")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0)
                            >= 1
                })
        })
    });

    // The read ring lists one voter. The migration history check must still read all three.
    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}", c.endpoints[0]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let report = history(&c.coord);
    assert_eq!(
        report.get("replicas_checked").and_then(JsonValue::as_u64),
        Some(3),
        "{report:?}"
    );
    c.check_repaired();
}

/// Plain HTTP/1.1 POST returning the status code and body.
fn http_post(addr: &str, path: &str, content_type: &str, body: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, resp_body) = raw.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, resp_body.to_string()))
}

fn raft_group_status(raft_addr: &str, shard_id: u32) -> JsonValue {
    let (code, body) = http_get(raft_addr, &format!("/raft/group/{shard_id}/status"))
        .unwrap_or_else(|| panic!("GET {raft_addr}/raft/group/{shard_id}/status failed"));
    assert_eq!(code, 200, "{raft_addr}: {body}");
    json::parse(&body).unwrap()
}

fn wait_for_shard_leader(raft_addrs: &[String], shard_id: u32) -> String {
    let mut leader = String::new();
    wait_until(
        Duration::from_secs(30),
        &format!("shard {shard_id} Raft leader"),
        || {
            for addr in raft_addrs {
                if let Some((200, body)) = http_get(addr, &format!("/raft/group/{shard_id}/status"))
                    && let Ok(st) = json::parse(&body)
                    && st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                    && st
                        .get("commit_index")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0)
                        >= 1
                {
                    leader = addr.clone();
                    return true;
                }
            }
            false
        },
    );
    leader
}

fn assert_no_replica_apply_errors(raft_addrs: &[String], shard_id: u32) {
    for addr in raft_addrs {
        let st = raft_group_status(addr, shard_id);
        assert_eq!(
            st.get("apply_error_count").and_then(JsonValue::as_u64),
            Some(0),
            "shard {shard_id} voter {addr} recorded apply error: {st:?}"
        );
        assert!(
            st.get("last_apply_error").is_none(),
            "shard {shard_id} voter {addr} halted apply: {st:?}"
        );
    }
}

#[test]
fn sql_parse_errors_are_answered_before_raft_log() {
    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("parse_raft{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    let leader = wait_for_shard_leader(&raft, 0);
    // Wait until every voter has applied the initial entries so commit_index is stable.
    wait_until(Duration::from_secs(15), "shard 0 voters caught up", || {
        let ci = raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        ci >= 1
            && raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("last_applied")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= ci
            })
    });

    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}|{}|{}", c.endpoints[0], c.endpoints[1], c.endpoints[2]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let commit_before = raft_group_status(&leader, 0)
        .get("commit_index")
        .and_then(JsonValue::as_u64)
        .unwrap();

    // 1. Invalid SQL via coordinator `POST /api/v1/query` returns 400 before the log.
    let bad_body = r#"{"query":"'read-only replica'"}"#;
    let (code, resp) = http_post(&coord_addr, "/api/v1/query", "application/json", bad_body)
        .expect("POST /api/v1/query via coordinator");
    assert_eq!(code, 400, "coordinator /api/v1/query bad SQL: {resp}");
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "commit_index must not advance on /api/v1/query parse error"
    );
    assert_no_replica_apply_errors(&raft, 0);

    // 2. Direct `apply_local_http_write` to leader `/raft/group/0/propose` returns 400 before the log.
    let bad_b64 = trajectdb::codec::base64::base64_encode(bad_body.as_bytes());
    let propose_body = format!(
        r#"{{"op":"apply_local_http_write","method":"POST","path":"/api/v1/query","query":"","body_b64":"{bad_b64}","headers":{{"content-type":"application/json"}}}}"#
    );
    let (code, resp) = http_post(
        &leader,
        "/raft/group/0/propose",
        "application/json",
        &propose_body,
    )
    .expect("POST /raft/group/0/propose");
    assert_eq!(code, 400, "direct leader propose bad SQL: {resp}");
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "commit_index must not advance on direct propose parse error"
    );
    assert_no_replica_apply_errors(&raft, 0);

    // 3. ClickHouse HTTP `TRUNCATE TABLE t 'read-only replica'` via coordinator returns 400 before the log.
    let (code, resp) = http_post(
        &coord_addr,
        "/",
        "text/plain",
        "TRUNCATE TABLE t 'read-only replica'",
    )
    .expect("POST / ClickHouse HTTP bad TRUNCATE");
    assert_eq!(code, 400, "ClickHouse HTTP bad TRUNCATE: {resp}");
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "commit_index must not advance on ClickHouse HTTP bad TRUNCATE"
    );
    assert_no_replica_apply_errors(&raft, 0);

    // 4. Valid SQL and named-database rewrites continue to succeed.
    let (code, resp) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CREATE DATABASE analytics"}"#,
    )
    .expect("CREATE DATABASE analytics");
    assert_eq!(code, 200, "CREATE DATABASE analytics failed: {resp}");
    let (code, resp) = http_post(
        &coord_addr,
        "/api/v1/query?database=analytics",
        "application/json",
        r#"{"query":"CREATE TABLE db_items (db String DEFAULT currentDatabase()) ENGINE = MergeTree ORDER BY db"}"#,
    )
    .expect("CREATE TABLE with named-database rewrite");
    assert_eq!(code, 200, "named-database CREATE TABLE failed: {resp}");

    // 5. Subsequent span write succeeds and replicates to all three voters.
    let trace_id = "0102030405060708090a0b0c0d0e0f10";
    let span_id = "1112131415161718";
    let span_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"after-parse-err","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
    );
    let (code, resp) = http_post(&coord_addr, "/api/v1/spans", "application/json", &span_body)
        .expect("POST /api/v1/spans");
    assert!(
        code == 200 || code == 201,
        "span write after parse error failed ({code}): {resp}"
    );
    wait_until(
        Duration::from_secs(15),
        "all 3 voters store the span",
        || {
            raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("total_spans")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= 1
            })
        },
    );
    assert_no_replica_apply_errors(&raft, 0);
}

#[test]
fn clickhouse_bad_truncate_leaves_two_shard_logs_unchanged() {
    let mut c = Cluster::fixture();
    let mut shard_rafts: Vec<Vec<String>> = Vec::new();
    let mut shard_http: Vec<Vec<String>> = Vec::new();

    for shard_id in 0..2u32 {
        let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
        let mut urls = Vec::new();
        for (i, addr) in raft.iter().enumerate() {
            let data = c.dir.join(format!("s{shard_id}_r{i}"));
            let node_id = (i + 1).to_string();
            let sid = shard_id.to_string();
            let url = c.spawn(&[
                "serve",
                "--data",
                data.to_str().unwrap(),
                "--multi-raft-shard-id",
                &sid,
                "--multi-raft-node-id",
                &node_id,
                "--multi-raft-bind",
                addr,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "40",
                "--multi-raft-election-timeout-ms",
                "300",
            ]);
            urls.push(url);
        }
        shard_rafts.push(raft);
        shard_http.push(urls);
    }
    for urls in &shard_http {
        for url in urls {
            wait_healthy(url);
        }
    }
    let leaders: Vec<String> = (0..2u32)
        .map(|sid| wait_for_shard_leader(&shard_rafts[sid as usize], sid))
        .collect();
    for sid in 0..2u32 {
        let leader = &leaders[sid as usize];
        let voters = &shard_rafts[sid as usize];
        wait_until(
            Duration::from_secs(15),
            &format!("shard {sid} voters caught up"),
            || {
                let ci = raft_group_status(leader, sid)
                    .get("commit_index")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                ci >= 1
                    && voters.iter().all(|addr| {
                        raft_group_status(addr, sid)
                            .get("last_applied")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0)
                            >= ci
                    })
            },
        );
    }

    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{},1=1@{}|{}+2@{}|{}+3@{}|{}",
        shard_http[0][0],
        shard_rafts[0][0],
        shard_http[0][1],
        shard_rafts[0][1],
        shard_http[0][2],
        shard_rafts[0][2],
        shard_http[1][0],
        shard_rafts[1][0],
        shard_http[1][1],
        shard_rafts[1][1],
        shard_http[1][2],
        shard_rafts[1][2],
    );
    let reads = format!(
        "0={}|{}|{},1={}|{}|{}",
        shard_http[0][0],
        shard_http[0][1],
        shard_http[0][2],
        shard_http[1][0],
        shard_http[1][1],
        shard_http[1][2],
    );
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let commits_before: Vec<u64> = (0..2u32)
        .map(|sid| {
            raft_group_status(&leaders[sid as usize], sid)
                .get("commit_index")
                .and_then(JsonValue::as_u64)
                .unwrap()
        })
        .collect();

    let (code, resp) = http_post(
        &coord_addr,
        "/",
        "text/plain",
        "TRUNCATE TABLE t 'read-only replica'",
    )
    .expect("POST / ClickHouse HTTP bad TRUNCATE across two shards");
    assert_eq!(code, 400, "2-shard ClickHouse HTTP bad TRUNCATE: {resp}");

    for sid in 0..2u32 {
        assert_eq!(
            raft_group_status(&leaders[sid as usize], sid)
                .get("commit_index")
                .and_then(JsonValue::as_u64),
            Some(commits_before[sid as usize]),
            "shard {sid} commit_index must remain unchanged"
        );
        assert_no_replica_apply_errors(&shard_rafts[sid as usize], sid);
    }
}
