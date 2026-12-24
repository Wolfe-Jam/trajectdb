//! Multi-process and Multi-Raft tests for TRA-197:
//! Custom-table INSERT idempotency across direct Multi-Raft quorum proposals,
//! failover retries, 800 ms attempt timeouts, dropped `Committed` replies, and
//! broadcast dimension tables.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra197_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

type HttpTestResponse = (u16, Vec<(String, String)>, Vec<u8>);

fn http_request_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpTestResponse, String> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?,
        Duration::from_secs(2),
    )
    .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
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
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code in '{head}'"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((status, headers, raw[split + 4..].to_vec()))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let low = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| *k == low)
        .map(|(_, v)| v.as_str())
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

fn query_count(http_addr: &str, sql: &str, auth_hdr: Option<(&str, &str)>) -> Option<i64> {
    let mut obj = std::collections::BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(obj).to_canonical_string().into_bytes();
    let mut hdrs = vec![("Content-Type", "application/json")];
    if let Some(ah) = auth_hdr {
        hdrs.push(ah);
    }
    let (code, _, resp) =
        http_request_with_headers(http_addr, "POST", "/api/v1/query", &hdrs, Some(&body)).ok()?;
    if code != 200 {
        eprintln!(
            "query_count({http_addr}, {sql}) -> HTTP {code}: {}",
            String::from_utf8_lossy(&resp)
        );
        return None;
    }
    let s = std::str::from_utf8(&resp).ok()?;
    let v = json::parse(s).ok()?;
    let rows = v.get("rows")?.as_array()?;
    let first = rows.first()?;
    let res = first
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_i64())
        .or_else(|| {
            first
                .get("COUNT()")
                .or_else(|| first.get("count()"))
                .or_else(|| first.get("cnt"))
                .or_else(|| first.get("COUNT(*)"))
                .or_else(|| first.as_object().and_then(|m| m.values().next()))
                .and_then(|x| x.as_i64())
        });
    if res.is_none() {
        eprintln!("query_count({http_addr}, {sql}) unparsed 200 body: {s}");
    }
    res
}

fn run_multiraft_custom_idempotency_e2e(use_policy_key: bool) {
    let label = if use_policy_key { "policy" } else { "noauth" };
    let dir = make_temp_dir(label);
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let keys_file = dir.join("api_keys.txt");
    if use_policy_key {
        fs::write(&keys_file, "admin:adm_key_197\ningestor:pol_key_197\n")
            .expect("write api keys file");
    }

    let (http_addrs, raft_addrs, coord_addr, _children) = crate::ports::retry_on_addr_in_use(
        4,
        "spawn 3-node multi-raft cluster + coordinator",
        |attempt| {
            let attempt_dir = dir.join(format!("attempt_{attempt}"));
            fs::create_dir_all(&attempt_dir).expect("create attempt dir");

            let mut reserved = crate::ports::reserve_bound_ports(7);
            let (coord_port, coord_listener) = reserved.pop().unwrap();
            let coord_addr = format!("127.0.0.1:{coord_port}");
            let mut http_listeners = Vec::with_capacity(3);
            let mut raft_listeners = Vec::with_capacity(3);
            let mut http_addrs = Vec::with_capacity(3);
            let mut raft_addrs = Vec::with_capacity(3);
            for _ in 0..3 {
                let (hp, hl) = reserved.pop().unwrap();
                let (rp, rl) = reserved.pop().unwrap();
                http_addrs.push(format!("127.0.0.1:{hp}"));
                raft_addrs.push(format!("127.0.0.1:{rp}"));
                http_listeners.push(Some(hl));
                raft_listeners.push(Some(rl));
            }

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

            let mut children = Vec::with_capacity(4);
            for idx in 0..3usize {
                let node_id = (idx + 1) as u64;
                let data_dir = attempt_dir.join(format!("shard0_node_{node_id}"));
                let mut cmd = Command::new(bin);
                cmd.args([
                    "serve",
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--node-id",
                    &format!("tra197-shard0-node-{node_id}"),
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
                ]);
                if use_policy_key {
                    cmd.args(["--api-keys-file", keys_file.to_str().unwrap()]);
                }
                drop(http_listeners[idx].take());
                drop(raft_listeners[idx].take());
                let stderr_path = attempt_dir.join(format!("shard0_node_{node_id}.stderr"));
                let child = crate::ports::ManagedChild::spawn(
                    format!("shard0-node-{node_id}"),
                    &mut cmd,
                    stderr_path,
                )
                .expect("spawn trajectdb serve");
                children.push(child);
            }

            let mut coord_cmd = Command::new(bin);
            coord_cmd.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &multi_raft_shards_spec,
            ]);
            if use_policy_key {
                coord_cmd.args(["--api-keys-file", keys_file.to_str().unwrap()]);
            }
            drop(coord_listener);
            let coord_stderr = attempt_dir.join("coordinator.stderr");
            let coord_child =
                crate::ports::ManagedChild::spawn("coordinator", &mut coord_cmd, coord_stderr)
                    .expect("spawn trajectdb coordinator");
            children.push(coord_child);

            crate::ports::wait_ready_or_addr_in_use(
                Duration::from_secs(20),
                "all 3 shard servers and coordinator respond /health",
                &mut children,
                || {
                    http_addrs.iter().all(|a| {
                        http_request_with_headers(a, "GET", "/health", &[], None)
                            .is_ok_and(|(c, _, _)| c == 200)
                    }) && http_request_with_headers(&coord_addr, "GET", "/health", &[], None)
                        .is_ok_and(|(c, _, _)| c == 200)
                },
            )?;
            Ok((http_addrs, raft_addrs, coord_addr, children))
        },
    );

    // Wait for Raft leader election on shard 0
    wait_until(Duration::from_secs(10), "raft leader elected", || {
        raft_addrs.iter().any(|ra| {
            http_request_with_headers(ra, "GET", "/raft/group/0/status", &[], None)
                .ok()
                .and_then(|(c, _, b)| {
                    if c != 200 {
                        return None;
                    }
                    json::parse(std::str::from_utf8(&b).ok()?).ok()
                })
                .and_then(|v| {
                    v.get("role")
                        .and_then(|r| r.as_str())
                        .map(|s| s.eq_ignore_ascii_case("LEADER"))
                })
                .unwrap_or(false)
        })
    });

    let admin_auth = use_policy_key.then_some(("Authorization", "Bearer adm_key_197"));
    let policy_auth = use_policy_key.then_some(("Authorization", "Bearer pol_key_197"));

    // Create delivery_log MergeTree table
    let mut create_hdrs = vec![("Content-Type", "application/json")];
    if let Some(ah) = admin_auth {
        create_hdrs.push(ah);
    }
    let create_body =
        br#"{"query":"CREATE TABLE delivery_log (batch_id UInt64) ENGINE = MergeTree() ORDER BY batch_id"}"#;
    let (code, _, resp) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &create_hdrs,
        Some(create_body),
    )
    .expect("create delivery_log");
    assert_eq!(
        code,
        200,
        "CREATE TABLE failed: {}",
        String::from_utf8_lossy(&resp)
    );

    // Ensure all 3 replicas see the table
    wait_until(
        Duration::from_secs(15),
        "all 3 replicas have delivery_log",
        || {
            http_addrs.iter().all(|a| {
                query_count(a, "SELECT count() FROM delivery_log", admin_auth) == Some(0)
            })
        },
    );

    // First keyed POST
    let mut post_hdrs = vec![("Idempotency-Key", "delivery-42")];
    if let Some(ah) = policy_auth {
        post_hdrs.push(ah);
    }
    let (c1, h1, b1) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        &post_hdrs,
        Some(br#"{"batch_id":42}"#),
    )
    .expect("first POST");
    assert_eq!(c1, 200, "first POST failed: {}", String::from_utf8_lossy(&b1));
    assert_eq!(String::from_utf8_lossy(&b1).trim(), "OK 1");
    assert!(
        header_value(&h1, "X-Idempotency-Replayed").is_none(),
        "first POST must not have X-Idempotency-Replayed header"
    );

    // Retry with same Idempotency-Key
    let (c2, h2, b2) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        &post_hdrs,
        Some(br#"{"batch_id":42}"#),
    )
    .expect("retry POST");
    assert_eq!(c2, 200, "retry POST failed: {}", String::from_utf8_lossy(&b2));
    assert_eq!(String::from_utf8_lossy(&b2).trim(), "OK 1");
    assert_eq!(
        header_value(&h2, "X-Idempotency-Replayed"),
        Some("true"),
        "second POST must return X-Idempotency-Replayed: true"
    );

    // Every replica must have count() == 1 for batch_id = 42
    wait_until(
        Duration::from_secs(5),
        "all 3 replicas have count() == 1 for batch_id = 42",
        || {
            http_addrs.iter().all(|a| {
                query_count(
                    a,
                    "SELECT count() FROM delivery_log WHERE batch_id = 42",
                    admin_auth,
                ) == Some(1)
            })
        },
    );

    // Positive control: different Idempotency-Key must write a new row
    let mut post_hdrs_43 = vec![("Idempotency-Key", "delivery-43")];
    if let Some(ah) = policy_auth {
        post_hdrs_43.push(ah);
    }
    let (c3, h3, b3) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        &post_hdrs_43,
        Some(br#"{"batch_id":43}"#),
    )
    .expect("POST delivery-43");
    assert_eq!(c3, 200);
    assert_eq!(String::from_utf8_lossy(&b3).trim(), "OK 1");
    assert!(header_value(&h3, "X-Idempotency-Replayed").is_none());

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas have total count() == 2",
        || {
            http_addrs.iter().all(|a| {
                query_count(a, "SELECT count() FROM delivery_log", admin_auth) == Some(2)
            })
        },
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra197_multiraft_custom_idempotency_no_auth() {
    run_multiraft_custom_idempotency_e2e(false);
}

#[test]
fn test_tra197_multiraft_custom_idempotency_policy_key() {
    run_multiraft_custom_idempotency_e2e(true);
}

#[test]
fn test_tra197_standalone_serve_idempotency_positive_control() {
    let dir = make_temp_dir("standalone");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.to_string();

    let (c, _, _) = http_request_with_headers(
        &addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        Some(br#"{"query":"CREATE TABLE delivery_log (batch_id UInt64) ENGINE = MergeTree() ORDER BY batch_id"}"#),
    )
    .expect("create table");
    assert_eq!(c, 200);

    let (c1, h1, b1) = http_request_with_headers(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        &[("Idempotency-Key", "delivery-42")],
        Some(br#"{"batch_id":42}"#),
    )
    .expect("first POST");
    assert_eq!(c1, 200);
    assert_eq!(String::from_utf8_lossy(&b1).trim(), "OK 1");
    assert!(header_value(&h1, "X-Idempotency-Replayed").is_none());

    let (c2, h2, b2) = http_request_with_headers(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        &[("Idempotency-Key", "delivery-42")],
        Some(br#"{"batch_id":42}"#),
    )
    .expect("second POST");
    assert_eq!(c2, 200);
    assert_eq!(String::from_utf8_lossy(&b2).trim(), "OK 1");
    assert_eq!(header_value(&h2, "X-Idempotency-Replayed"), Some("true"));
    assert_eq!(
        query_count(
            &addr,
            "SELECT count() FROM delivery_log WHERE batch_id = 42",
            None
        ),
        Some(1)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra197_broadcast_dimension_table_idempotency() {
    let dir = make_temp_dir("broadcast_dim");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 2 shards, 1 replica each (reserved bound ports + child liveness monitoring)
    let (s0_http, s1_http, coord_addr, _children) = crate::ports::retry_on_addr_in_use(
        4,
        "spawn 2 shards + broadcast coordinator",
        |attempt| {
            let attempt_dir = dir.join(format!("attempt_{attempt}"));
            fs::create_dir_all(&attempt_dir).expect("create attempt dir");

            let mut reserved = crate::ports::reserve_bound_ports(5);
            let (coord_port, coord_listener) = reserved.pop().unwrap();
            let (s1_raft_port, s1_raft_listener) = reserved.pop().unwrap();
            let (s1_http_port, s1_http_listener) = reserved.pop().unwrap();
            let (s0_raft_port, s0_raft_listener) = reserved.pop().unwrap();
            let (s0_http_port, s0_http_listener) = reserved.pop().unwrap();

            let s0_http = format!("127.0.0.1:{s0_http_port}");
            let s0_raft = format!("127.0.0.1:{s0_raft_port}");
            let s1_http = format!("127.0.0.1:{s1_http_port}");
            let s1_raft = format!("127.0.0.1:{s1_raft_port}");
            let coord_addr = format!("127.0.0.1:{coord_port}");

            let mut s0_cmd = Command::new(bin);
            s0_cmd.args([
                "serve",
                "--data",
                attempt_dir.join("s0").to_str().unwrap(),
                "--bind",
                &s0_http,
                "--workers",
                "2",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "1",
                "--multi-raft-bind",
                &s0_raft,
                "--multi-raft-peers",
                &format!("1={s0_raft}"),
            ]);
            drop(s0_http_listener);
            drop(s0_raft_listener);
            let s0 = crate::ports::ManagedChild::spawn(
                "shard-0",
                &mut s0_cmd,
                attempt_dir.join("s0.stderr"),
            )
            .expect("spawn s0");

            let mut s1_cmd = Command::new(bin);
            s1_cmd.args([
                "serve",
                "--data",
                attempt_dir.join("s1").to_str().unwrap(),
                "--bind",
                &s1_http,
                "--workers",
                "2",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "1",
                "--multi-raft-node-id",
                "1",
                "--multi-raft-bind",
                &s1_raft,
                "--multi-raft-peers",
                &format!("1={s1_raft}"),
            ]);
            drop(s1_http_listener);
            drop(s1_raft_listener);
            let s1 = crate::ports::ManagedChild::spawn(
                "shard-1",
                &mut s1_cmd,
                attempt_dir.join("s1.stderr"),
            )
            .expect("spawn s1");

            let mut coord_cmd = Command::new(bin);
            coord_cmd.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &format!("0=1@http://{s0_http}|{s0_raft},1=1@http://{s1_http}|{s1_raft}"),
                "--broadcast-dimension-tables",
                "end_users",
            ]);
            drop(coord_listener);
            let coord = crate::ports::ManagedChild::spawn(
                "coordinator",
                &mut coord_cmd,
                attempt_dir.join("coordinator.stderr"),
            )
            .expect("spawn coordinator");

            let mut children = vec![s0, s1, coord];
            crate::ports::wait_ready_or_addr_in_use(
                Duration::from_secs(20),
                "2 shards + coord ready",
                &mut children,
                || {
                    [&s0_http, &s1_http, &coord_addr].iter().all(|a| {
                        http_request_with_headers(a, "GET", "/health", &[], None)
                            .is_ok_and(|(c, _, _)| c == 200)
                    })
                },
            )?;
            Ok((s0_http, s1_http, coord_addr, children))
        },
    );

    // `end_users` is in default `broadcast_dimension_tables`
    let (c, _, b) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        Some(br#"{"query":"CREATE TABLE end_users (end_user_id String) ENGINE = MergeTree() ORDER BY end_user_id"}"#),
    )
    .expect("create end_users");
    assert_eq!(c, 200, "create end_users failed: {}", String::from_utf8_lossy(&b));

    let (c1, h1, _) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20end_users%20FORMAT%20JSONEachRow",
        &[("Idempotency-Key", "dim-u-1")],
        Some(br#"{"end_user_id":"u1"}"#),
    )
    .expect("first dim POST");
    assert_eq!(c1, 200);
    assert!(header_value(&h1, "X-Idempotency-Replayed").is_none());

    let (c2, h2, _) = http_request_with_headers(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20end_users%20FORMAT%20JSONEachRow",
        &[("Idempotency-Key", "dim-u-1")],
        Some(br#"{"end_user_id":"u1"}"#),
    )
    .expect("retry dim POST");
    assert_eq!(c2, 200);
    assert_eq!(header_value(&h2, "X-Idempotency-Replayed"), Some("true"));

    assert_eq!(
        query_count(&s0_http, "SELECT count() FROM end_users WHERE end_user_id = 'u1'", None),
        Some(1)
    );
    assert_eq!(
        query_count(&s1_http, "SELECT count() FROM end_users WHERE end_user_id = 'u1'", None),
        Some(1)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra197_propose_custom_rows_quorum_timeout_and_dropped_reply_dedup() {
    let dir = make_temp_dir("unit_3node");
    let mut dbs = Vec::new();
    let mut nodes = Vec::new();

    for i in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 25;
        cfg.election_timeout_ms = 140;
        cfg.snapshot_threshold = 4096;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }

    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open node db"));
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    // Wait for leader election
    wait_until(Duration::from_secs(8), "3-node leader elected", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        })
    });

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE batch_events (id UInt64) ENGINE = MergeTree() ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create batch_events");

    let mut rows_a = Vec::new();
    for id in 0..10u64 {
        let mut m = std::collections::BTreeMap::new();
        m.insert("id".into(), JsonValue::Int(id as i64));
        rows_a.push(JsonValue::Object(m));
    }
    let rows_a_json = JsonValue::Array(rows_a).to_canonical_string();

    // (a) Delay first propose past 800 ms so router times out and retries
    for n in &nodes {
        n.set_test_delay_next_propose_ms(1500);
    }
    let receipt_a = router
        .propose_custom_rows_quorum(
            0,
            "batch_events".into(),
            rows_a_json,
            None,
            Duration::from_secs(30),
        )
        .expect("propose_custom_rows_quorum delayed attempt must succeed");
    assert!(receipt_a.index > 0);

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas hold 10 rows after delayed propose",
        || {
            dbs.iter().all(|db| {
                db.query("SELECT count() AS cnt FROM batch_events")
                    .ok()
                    .and_then(|r| {
                        r.rows
                            .first()
                            .and_then(|row| row.first())
                            .and_then(|v| v.as_i64())
                    })
                    == Some(10)
            })
        },
    );

    // (b) Drop first Committed reply at transport after leader applied it
    let mut rows_b = Vec::new();
    for id in 100..110u64 {
        let mut m = std::collections::BTreeMap::new();
        m.insert("id".into(), JsonValue::Int(id as i64));
        rows_b.push(JsonValue::Object(m));
    }
    let rows_b_json = JsonValue::Array(rows_b).to_canonical_string();
    for n in &nodes {
        n.set_test_drop_next_propose_reply(true);
    }
    let receipt_b = router
        .propose_custom_rows_quorum(
            0,
            "batch_events".into(),
            rows_b_json,
            None,
            Duration::from_secs(30),
        )
        .expect("propose_custom_rows_quorum dropped reply must succeed");
    assert!(receipt_b.index > receipt_a.index);

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas hold exactly 20 rows (10 + 10) after dropped reply",
        || {
            dbs.iter().all(|db| {
                db.query("SELECT count() AS cnt FROM batch_events")
                    .ok()
                    .and_then(|r| {
                        r.rows
                            .first()
                            .and_then(|row| row.first())
                            .and_then(|v| v.as_i64())
                    })
                    == Some(20)
            })
        },
    );

    let _ = fs::remove_dir_all(&dir);
}

/// TRA-197: a follower that catches up through InstallSnapshot must keep the
/// op-id receipts, so a later retry of an already-applied keyed request is
/// skipped on that follower exactly as it is on the replicas that applied it
/// from the log. Without the receipts in the snapshot the follower inserts the
/// retried rows a second time and diverges from the other replicas.
#[test]
fn test_tra197_op_id_receipts_survive_install_snapshot_catchup() {
    let dir = make_temp_dir("snap_receipts");
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    let mut nodes = Vec::new();

    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open node db"),
        );
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    let mut leader_idx = None;
    wait_until(Duration::from_secs(10), "3-node leader elected", || {
        leader_idx = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        });
        leader_idx.is_some()
    });
    let lag_idx = (leader_idx.expect("leader index") + 1) % 3;

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE snap_dedup (id UInt64) ENGINE = MergeTree() ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create snap_dedup");

    let rows_json = |ids: std::ops::Range<u64>| -> String {
        JsonValue::Array(
            ids.map(|id| {
                let mut m = std::collections::BTreeMap::new();
                m.insert("id".into(), JsonValue::Int(id as i64));
                JsonValue::Object(m)
            })
            .collect(),
        )
        .to_canonical_string()
    };
    let count_rows = |db: &Arc<TrajectDb>| -> Option<i64> {
        db.query("SELECT count() AS cnt FROM snap_dedup")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
    };

    let op_a = "op:0:tra197-snapshot-receipt-a".to_string();
    let op_b = "op:0:tra197-snapshot-receipt-b".to_string();

    // Batch A is applied on every replica from the log.
    router
        .propose_custom_rows_quorum_with_op_id(
            0,
            "snap_dedup".into(),
            rows_json(0..10),
            None,
            Some(op_a.clone()),
            Duration::from_secs(10),
        )
        .expect("batch A");
    wait_until(Duration::from_secs(10), "all replicas hold batch A", || {
        dbs.iter().all(|db| count_rows(db) == Some(10))
    });

    // Follower F misses batch B and the log is compacted past it, so F must
    // catch up through InstallSnapshot.
    nodes[lag_idx].set_partitioned(true);
    router
        .propose_custom_rows_quorum_with_op_id(
            0,
            "snap_dedup".into(),
            rows_json(100..105),
            None,
            Some(op_b.clone()),
            Duration::from_secs(10),
        )
        .expect("batch B");
    wait_until(Duration::from_secs(10), "active replicas hold A + B", || {
        (0..3)
            .filter(|&i| i != lag_idx)
            .all(|i| count_rows(&dbs[i]) == Some(15))
    });
    let mut snap_idx = u64::MAX;
    for (i, node) in nodes.iter().enumerate() {
        if i == lag_idx {
            continue;
        }
        snap_idx = snap_idx.min(node.force_compact_snapshot(0).expect("compact"));
    }
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != lag_idx).collect();
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        Duration::from_secs(10),
    );
    nodes[lag_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[lag_idx],
        snap_idx,
        snap_idx,
        Duration::from_secs(15),
        "F installs the snapshot",
    );
    wait_until(Duration::from_secs(10), "F holds A + B after install", || {
        count_rows(&dbs[lag_idx]) == Some(15)
    });

    // Retry both keyed requests with the same op ids. Every replica, including
    // the one that only saw them through the snapshot, must skip them.
    let retry_a = router
        .propose_custom_rows_quorum_with_op_id(
            0,
            "snap_dedup".into(),
            rows_json(0..10),
            None,
            Some(op_a),
            Duration::from_secs(10),
        )
        .expect("retry A");
    let retry_b = router
        .propose_custom_rows_quorum_with_op_id(
            0,
            "snap_dedup".into(),
            rows_json(100..105),
            None,
            Some(op_b),
            Duration::from_secs(10),
        )
        .expect("retry B");
    let last_retry_idx = retry_a.index.max(retry_b.index);
    wait_until(
        Duration::from_secs(10),
        "every replica applied both retry entries",
        || {
            nodes
                .iter()
                .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= last_retry_idx))
        },
    );
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            count_rows(db),
            Some(15),
            "replica {i} (snapshot follower = {lag_idx}) re-applied a retried op id"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-197: while a keyed direct Multi-Raft custom insert is still being proposed, the
/// coordinator answers a second request with the same `Idempotency-Key` with 409 and
/// `Retry-After: 1` instead of proposing the batch a second time.
///
/// Every replica delays its next propose by 2 s, longer than the router's first-round attempt
/// (800 ms cap plus 500 ms of I/O slack). The request that registers the key first therefore
/// times out on all three replicas before its second round commits, so it stays in flight for
/// several seconds. Both requests start together; whichever registers second gets the 409.
#[test]
fn test_tra197_coordinator_409_retry_after_for_overlapping_same_key_insert() {
    let dir = make_temp_dir("inflight_409");
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    let mut nodes = Vec::new();

    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 25;
        cfg.election_timeout_ms = 140;
        cfg.snapshot_threshold = 4096;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open node db"),
        );
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(topology, None, "localhost"));

    wait_until(Duration::from_secs(10), "3-node leader elected", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        })
    });

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE delivery_log (batch_id UInt64) ENGINE = MergeTree() ORDER BY batch_id"
                .into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create delivery_log");
    let count_sql = |db: &Arc<TrajectDb>, sql: &str| -> Option<i64> {
        db.query(sql)
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
    };
    wait_until(Duration::from_secs(10), "all replicas have delivery_log", || {
        dbs.iter()
            .all(|db| count_sql(db, "SELECT count() AS cnt FROM delivery_log") == Some(0))
    });

    let ring = parse_shard_spec(&format!("0=http://{}", nodes[0].addr())).expect("shard ring");
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router)),
    )
    .expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    // Armed only now: any propose, including the CREATE TABLE above, consumes the one-shot delay.
    for n in &nodes {
        n.set_test_delay_next_propose_ms(2_000);
    }

    let insert_path = "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow";
    let start = Arc::new(Barrier::new(2));
    let posts: Vec<_> = (0..2)
        .map(|_| {
            let addr = coord_addr.clone();
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                http_request_with_headers(
                    &addr,
                    "POST",
                    insert_path,
                    &[("Idempotency-Key", "delivery-409")],
                    Some(br#"{"batch_id":409}"#),
                )
            })
        })
        .collect();
    let mut responses: Vec<HttpTestResponse> = posts
        .into_iter()
        .map(|h| {
            h.join()
                .expect("POST thread panicked")
                .expect("overlapping keyed POST")
        })
        .collect();
    responses.sort_by_key(|(code, _, _)| *code);
    let (ok_code, ok_hdrs, ok_body) = &responses[0];
    let (busy_code, busy_hdrs, busy_body) = &responses[1];

    assert_eq!(
        *busy_code,
        409,
        "the overlapping request with the same key must get 409, got {busy_code}: {}",
        String::from_utf8_lossy(busy_body)
    );
    assert_eq!(header_value(busy_hdrs, "Retry-After"), Some("1"));
    assert!(
        String::from_utf8_lossy(busy_body).contains("already in flight"),
        "409 body: {}",
        String::from_utf8_lossy(busy_body)
    );
    assert_eq!(
        *ok_code,
        200,
        "the request that registered the key first must commit: {}",
        String::from_utf8_lossy(ok_body)
    );
    assert_eq!(String::from_utf8_lossy(ok_body).trim(), "OK 1");
    assert!(
        header_value(ok_hdrs, "X-Idempotency-Replayed").is_none(),
        "the first write of the key is not a replay"
    );

    // Every delay was consumed by the first request's first round; clear them anyway so the
    // retry below takes no ambiguous attempt.
    for n in &nodes {
        n.set_test_delay_next_propose_ms(0);
    }

    // The finished request released the key: a retry now replays instead of getting 409.
    let (c3, h3, b3) = http_request_with_headers(
        &coord_addr,
        "POST",
        insert_path,
        &[("Idempotency-Key", "delivery-409")],
        Some(br#"{"batch_id":409}"#),
    )
    .expect("retry after completion");
    assert_eq!(c3, 200, "retry after completion: {}", String::from_utf8_lossy(&b3));
    assert_eq!(String::from_utf8_lossy(&b3).trim(), "OK 1");
    assert_eq!(header_value(&h3, "X-Idempotency-Replayed"), Some("true"));

    let batch_sql = "SELECT count() AS cnt FROM delivery_log WHERE batch_id = 409";
    wait_until(
        Duration::from_secs(10),
        "every replica holds batch 409 exactly once",
        || dbs.iter().all(|db| count_sql(db, batch_sql) == Some(1)),
    );

    drop(coord);
    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}
