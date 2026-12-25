//! TRA-211: `trajectdb migrate` through a coordinator compares the history of every shard and
//! replica, refuses to read an unreachable replica as converged, and after each `up` waits until
//! every replica (including Multi-Raft voters the read ring does not list) records the checksum.
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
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
    format!("127.0.0.1:{}", crate::ports::reserve_port())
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
