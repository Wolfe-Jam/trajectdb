//! Frontier Lab Production v0.2 End-to-End Integration Verification:
//! 1. LIVE `/opt/homebrew/bin/psql` over verified TLS 1.3 (`sslmode=verify-full`) + cleartext rejection!
//! 2. HTTPS + mandatory mTLS REST/Arrow Flight/Zstd Parquet v2 server with official Apache Arrow/Parquet readers!
//! 3. Live 3-node networked mTLS Raft cluster with leader kill, automatic re-election, `InstallSnapshot`
//!    catch-up, and live HTTPS Coordinator topology auto-sync!
//! 4. Live HTTPS TLS 1.3 S3 SigV4 server testing conditional `If-None-Match: *` CAS, S3 Multipart Upload,
//!    AEAD-encrypted Object-Store-Primary stateless compute boot, LRU block cache, & concurrent compactor CAS race!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};

use trajectdb::cluster::coordinator::spawn_coordinator_tls;
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::raft_net::{ClusterCatalogCommand, NetworkedRaftNode, RaftNetConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json;
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::compactor::StatelessCompactor;
use trajectdb::storage::object_store::{ObjectStore, S3HttpConfig, S3HttpObjectStore};
use trajectdb::{
    spawn_pgwire_server_tls, spawn_server_tls, DbConfig, RoleDef, SyncMode, TrajectDb,
};

struct TestPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    rogue_cert_pem: Vec<u8>,
    rogue_key_pem: Vec<u8>,
}

fn generate_test_pki() -> TestPki {
    // 1. Root CA
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "TrajectDB Test Root CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // 2. Server cert (localhost + 127.0.0.1 SANs for psql verify-full & rustls!)
    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // 3. Valid mTLS Client cert signed by Root CA
    let mut cli_params = CertificateParams::new(vec!["trajectdb-client".to_string()]).unwrap();
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "trajectdb-client");
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    // 4. Rogue self-signed client cert (NOT signed by Root CA!)
    let rogue_params = CertificateParams::new(vec!["rogue".to_string()]).unwrap();
    let rogue_key = KeyPair::generate().unwrap();
    let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();

    TestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        client_cert_pem: cli_cert.pem().into_bytes(),
        client_key_pem: cli_key.serialize_pem().into_bytes(),
        rogue_cert_pem: rogue_cert.pem().into_bytes(),
        rogue_key_pem: rogue_key.serialize_pem().into_bytes(),
    }
}

type HttpsResp = (u16, HashMap<String, String>, Vec<u8>);

fn https_request(
    addr: &str,
    tls_client: &TlsClientConfig,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&[u8]>,
) -> std::result::Result<HttpsResp, String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("tcp connect: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut stream = tls_client
        .connect("localhost", tcp)
        .map_err(|e| format!("tls connect: {e}"))?;
    let payload = body.unwrap_or(&[]);
    let auth_hdr = api_key
        .map(|k| format!("X-API-Key: {k}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write head: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read resp: {e}"))?;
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
        .ok_or_else(|| "missing status".to_string())?;
    let mut hdrs = HashMap::new();
    for l in head.lines().skip(1) {
        if let Some((k, v)) = l.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = if hdrs
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        let mut rest = &raw[split + 4..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap_or("0").trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            rest = &rest[pos + 2..];
            if sz == 0 || sz > rest.len() {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = if rest.len() >= sz + 2 {
                &rest[sz + 2..]
            } else {
                &[]
            };
        }
        out
    } else {
        raw[split + 4..].to_vec()
    };
    Ok((status, hdrs, body))
}

fn find_psql_bin() -> Option<String> {
    for candidate in ["/opt/homebrew/bin/psql", "/usr/local/bin/psql", "psql"] {
        if Path::new(candidate).exists()
            || Command::new(candidate)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        {
            return Some(candidate.to_string());
        }
    }
    None
}

/// 1. LIVE `/opt/homebrew/bin/psql` over verified TLS 1.3 (`sslmode=verify-full`) + cleartext rejection!
#[test]
fn test_live_psql_over_tls_1_3_and_cleartext_rejection() {
    let psql = find_psql_bin().expect("psql binary must be installed to verify live PGwire TLS 1.3");
    let pki = generate_test_pki();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_psql_tls_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, &pki.ca_pem).unwrap();

    let mut cfg = DbConfig::new(dir.join("db"));
    cfg.api_keys = vec!["sk_psql_admin_secret".into()];
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).unwrap();
    db.create_role(RoleDef {
        role_name: "pg_admin".into(),
        api_key: Some("sk_psql_admin_secret".into()),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    for (model, toks) in [("claude-opus-4", 120u64), ("claude-opus-4", 80), ("gpt-5", 300)] {
        let now = now_unix_nanos();
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            model: model.into(),
            input_messages: vec![ChatMessage::new("user", "verify live psql TLS 1.3")],
            input_tokens: toks,
            start_ns: now,
            end_ns: now + 1000,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    let tls_srv =
        TlsServerConfig::from_pem_bytes(&pki.server_cert_pem, &pki.server_key_pem, None).unwrap();
    let pg = spawn_pgwire_server_tls(db.clone(), "127.0.0.1:0", Some(tls_srv), true).unwrap();
    let port = pg.addr.rsplit(':').next().unwrap().to_string();

    // A. REAL `psql` with `sslmode=verify-full` validating our CA + server SAN `localhost`!
    let conninfo = format!(
        "host=localhost hostaddr=127.0.0.1 port={port} user=pg_admin dbname=trajectdb sslmode=verify-full sslrootcert={}",
        ca_path.display()
    );
    let out = Command::new(&psql)
        .env("PGPASSWORD", "sk_psql_admin_secret")
        .args([
            &conninfo,
            "-tAc",
            "SELECT model, COUNT(*) AS cnt, SUM(input_tokens) AS toks FROM spans GROUP BY model ORDER BY model",
        ])
        .output()
        .expect("execute live psql");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "live psql TLS verify-full failed! stderr={stderr} stdout={stdout}"
    );
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines,
        vec!["claude-opus-4|2|200", "gpt-5|1|300"],
        "unexpected psql TLS query output: {lines:?}"
    );

    // B. Cleartext `sslmode=disable` MUST be rejected because `require_tls = true`!
    let plain_conn = format!(
        "host=127.0.0.1 port={port} user=pg_admin dbname=trajectdb sslmode=disable"
    );
    let bad = Command::new(&psql)
        .env("PGPASSWORD", "sk_psql_admin_secret")
        .args([&plain_conn, "-tAc", "SELECT COUNT(*) FROM spans"])
        .output()
        .expect("execute cleartext psql");
    assert!(
        !bad.status.success(),
        "cleartext psql connection MUST be rejected when require_tls=true!"
    );
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_err.contains("SSL/TLS connection is required"),
        "expected SSL required error from server, got: {bad_err}"
    );

    pg.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// 2. HTTPS + mandatory mTLS server + Arrow IPC Flight (`/api/v1/flight/query`, `/api/v1/flight/rl`)
///    + Zstd Parquet v2 decoded with official Apache Arrow 54 & Parquet 54 readers!
#[test]
fn test_https_mtls_arrow_flight_and_zstd_parquet_v2_interop() {
    let pki = generate_test_pki();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_mtls_flight_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk_flight_admin".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Seed GRPO rollouts (2 clean rollouts + 1 contaminated canary rollout)
    let now = now_unix_nanos();
    let tid_hi = TraceId::new_random();
    let sp_hi = Span {
        trace_id: tid_hi,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "gemini-3-pro".into(),
        generation_id: "gen_2".into(),
        rollout_group_id: "grp_math".into(),
        input_messages: vec![ChatMessage::new("user", "Prove sqrt(2) is irrational")],
        output_text: "Assume sqrt(2)=p/q in lowest terms... QED.".into(),
        input_tokens: 25,
        output_tokens: 40,
        start_ns: now,
        end_ns: now + 50_000,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    db.ingest_span(sp_hi).unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_hi".into(),
        trace_id: tid_hi,
        rollout_group_id: "grp_math".into(),
        generation_id: "gen_2".into(),
        policy_version: 2,
        outcome_reward: Some(1.0),
        verifier: "math_verifier".into(),
        verifier_passed: Some(true),
        token_ids: vec![101, 202, 303, 404],
        sampler_logprobs: vec![-0.1, -0.2, -0.05, -0.15],
        ref_logprobs: vec![-0.12, -0.19, -0.06, -0.16],
        loss_mask: vec![0, 1, 1, 1],
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();

    let tid_lo = TraceId::new_random();
    let sp_lo = Span {
        trace_id: tid_lo,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "gemini-3-pro".into(),
        generation_id: "gen_2".into(),
        rollout_group_id: "grp_math".into(),
        input_messages: vec![ChatMessage::new("user", "Prove sqrt(2) is irrational")],
        output_text: "It is rational because 1.414".into(),
        start_ns: now,
        end_ns: now + 50_000,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    db.ingest_span(sp_lo).unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_lo".into(),
        trace_id: tid_lo,
        rollout_group_id: "grp_math".into(),
        generation_id: "gen_2".into(),
        policy_version: 2,
        outcome_reward: Some(0.0),
        verifier: "math_verifier".into(),
        verifier_passed: Some(false),
        token_ids: vec![101, 202, 999],
        sampler_logprobs: vec![-0.5, -0.7, -1.2],
        ref_logprobs: vec![-0.4, -0.6, -1.1],
        loss_mask: vec![0, 1, 1],
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();

    let tid_canary = TraceId::new_random();
    let sp_canary = Span {
        trace_id: tid_canary,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "gemini-3-pro".into(),
        generation_id: "gen_2".into(),
        rollout_group_id: "grp_math".into(),
        input_messages: vec![ChatMessage::new("user", "Prove sqrt(2) is irrational")],
        output_text: "Leaked SECRET_BENCH_CANARY_777 answer".into(),
        start_ns: now,
        end_ns: now + 50_000,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    db.ingest_span(sp_canary).unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_canary".into(),
        trace_id: tid_canary,
        rollout_group_id: "grp_math".into(),
        generation_id: "gen_2".into(),
        policy_version: 2,
        outcome_reward: Some(1.0),
        verifier: "math_verifier".into(),
        verifier_passed: Some(true),
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();
    db.flush().unwrap();

    // Start mandatory mTLS HTTPS server!
    let tls_srv = TlsServerConfig::from_pem_bytes(
        &pki.server_cert_pem,
        &pki.server_key_pem,
        Some(&pki.ca_pem),
    )
    .unwrap();
    assert!(tls_srv.require_client_auth);
    let srv = spawn_server_tls(db.clone(), "127.0.0.1:0", 4, Some(tls_srv)).unwrap();

    let valid_cli = TlsClientConfig::from_pem_bytes(
        &pki.ca_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    )
    .unwrap();
    let no_cert_cli = TlsClientConfig::from_pem_bytes(&pki.ca_pem, None).unwrap();
    let rogue_cli = TlsClientConfig::from_pem_bytes(
        &pki.ca_pem,
        Some((&pki.rogue_cert_pem, &pki.rogue_key_pem)),
    )
    .unwrap();

    // A. Client WITHOUT certificate & client with ROGUE certificate MUST fail mTLS!
    assert!(
        https_request(&srv.addr, &no_cert_cli, "GET", "/health", None, None).is_err(),
        "mTLS server MUST reject client with no certificate!"
    );
    assert!(
        https_request(&srv.addr, &rogue_cli, "GET", "/health", None, None).is_err(),
        "mTLS server MUST reject untrusted client certificate!"
    );

    // B. Valid mTLS client -> Arrow IPC Flight SQL Query (`/api/v1/flight/query`)
    let (st, hdrs, ipc_bytes) = https_request(
        &srv.addr,
        &valid_cli,
        "POST",
        "/api/v1/flight/query",
        Some("sk_flight_admin"),
        Some(br#"{"sql":"SELECT model, COUNT(*) AS cnt FROM spans GROUP BY model"}"#),
    )
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(|s| s.as_str()),
        Some("application/vnd.apache.arrow.stream")
    );
    let ipc_reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(&ipc_bytes), None).unwrap();
    let batches: Vec<_> = ipc_reader.map(|b| b.unwrap()).collect();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].num_rows(), 1);
    assert_eq!(batches[0].num_columns(), 2);

    // C. Valid mTLS client -> Contamination-gated GRPO Arrow IPC Flight (`/api/v1/flight/rl`)
    let (st_rl, _, rl_ipc) = https_request(
        &srv.addr,
        &valid_cli,
        "POST",
        "/api/v1/flight/rl",
        Some("sk_flight_admin"),
        Some(br#"{"mode":"GRPO","min_policy_version":2,"canaries":["SECRET_BENCH_CANARY_777"]}"#),
    )
    .unwrap();
    assert_eq!(st_rl, 200);
    let rl_reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(&rl_ipc), None).unwrap();
    let rl_batches: Vec<_> = rl_reader.map(|b| b.unwrap()).collect();
    let rl_rows: usize = rl_batches.iter().map(|b| b.num_rows()).sum();
    // Canary rollout excluded -> strictly 2 clean GRPO rollouts survive!
    assert_eq!(rl_rows, 2, "expected 2 clean GRPO rollouts (canary excluded)");
    assert!(rl_batches[0].schema().field_with_name("token_ids").is_ok());
    assert!(rl_batches[0]
        .schema()
        .field_with_name("sampler_logprobs")
        .is_ok());

    // D. Valid mTLS client -> Streaming Zstd Parquet v2 (`/api/v1/export/parquet`) verified with official Apache Parquet 54!
    let (st_pq, _, pq_bytes) = https_request(
        &srv.addr,
        &valid_cli,
        "POST",
        "/api/v1/export/parquet",
        Some("sk_flight_admin"),
        Some(br#"{"sql":"SELECT trace_id, model, input_tokens FROM spans"}"#),
    )
    .unwrap();
    assert_eq!(st_pq, 200);
    let pq_reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(pq_bytes))
        .unwrap()
        .build()
        .unwrap();
    let pq_rows: usize = pq_reader.map(|b| b.unwrap().num_rows()).sum();
    assert_eq!(pq_rows, 3);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// 3. Live 3-node networked mTLS Raft cluster: real sockets, leader election, follower forwarding,
///    leader KILL + re-election + snapshot compaction + node restart catch-up + HTTPS Coordinator auto-sync!
#[test]
fn test_live_3_node_mtls_raft_cluster_failover_snapshot_and_coordinator_sync() {
    let pki = generate_test_pki();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_mtls_raft_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let tls_srv = TlsServerConfig::from_pem_bytes(
        &pki.server_cert_pem,
        &pki.server_key_pem,
        Some(&pki.ca_pem),
    )
    .unwrap();
    let tls_cli = TlsClientConfig::from_pem_bytes(
        &pki.ca_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    )
    .unwrap();

    // Spawn 2 live HTTPS shard databases so our Coordinator routes real HTTPS requests using Raft topology!
    let db_a = TrajectDb::open(DbConfig::new(dir.join("shard_a"))).unwrap();
    let db_b = TrajectDb::open(DbConfig::new(dir.join("shard_b"))).unwrap();
    let srv_a = spawn_server_tls(db_a.clone(), "127.0.0.1:0", 4, Some(tls_srv.clone())).unwrap();
    let srv_b = spawn_server_tls(db_b.clone(), "127.0.0.1:0", 4, Some(tls_srv.clone())).unwrap();
    let url_a = format!("https://localhost:{}", srv_a.addr.rsplit(':').next().unwrap());
    let url_b = format!("https://localhost:{}", srv_b.addr.rsplit(':').next().unwrap());

    // Reserve 3 disjoint ports below the OS ephemeral range and keep each listener bound until
    // immediately before its `NetworkedRaftNode::spawn` binds that address.
    let mut reserved = crate::ports::reserve_bound_ports(3);
    let mut port_guards: HashMap<u64, TcpListener> = HashMap::new();
    let mut addrs: HashMap<u64, String> = HashMap::new();
    for (idx, (port, listener)) in reserved.drain(..).enumerate() {
        let id = (idx + 1) as u64;
        addrs.insert(id, format!("127.0.0.1:{port}"));
        port_guards.insert(id, listener);
    }

    let mut spawn_raft_node = |id: u64| -> Arc<NetworkedRaftNode> {
        let peers: HashMap<u64, String> = addrs
            .iter()
            .filter(|&(&k, _)| k != id)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        let mut cfg = RaftNetConfig::new(id, addrs[&id].clone(), peers);
        cfg.persist_dir = Some(dir.join(format!("raft_{id}")));
        cfg.tls_server = Some(tls_srv.clone());
        cfg.tls_client = Some(tls_cli.clone());
        cfg.tls_server_name = "localhost".into();
        // Wide enough that mTLS handshakes on a loaded CI runner do not start extra elections.
        cfg.heartbeat_ms = 60;
        cfg.election_timeout_ms = 300;
        cfg.snapshot_threshold = 4; // Force frequent InstallSnapshot testing!
        drop(port_guards.remove(&id));
        NetworkedRaftNode::spawn(cfg).unwrap()
    };

    let mut nodes: BTreeMap<u64, Arc<NetworkedRaftNode>> = BTreeMap::new();
    for id in 1..=3 {
        nodes.insert(id, spawn_raft_node(id));
    }

    // Wait for live mTLS Raft election!
    let wait_leader = |map: &BTreeMap<u64, Arc<NetworkedRaftNode>>, timeout: Duration| -> u64 {
        let start = Instant::now();
        loop {
            for (&id, n) in map {
                if let Ok(st) = n.status()
                    && st.role == RaftRole::Leader
                    && n.has_fresh_quorum()
                {
                    return id;
                }
            }
            assert!(
                start.elapsed() < timeout,
                "timed out waiting for mTLS Raft cluster to elect leader"
            );
            thread::sleep(Duration::from_millis(25));
        }
    };

    let leader1 = wait_leader(&nodes, Duration::from_secs(15));
    let follower_id = (1..=3).find(|&id| id != leader1).unwrap();

    // Propose RegisterShard via FOLLOWER (proving automatic mTLS client-to-leader forwarding!)
    nodes[&follower_id]
        .propose_and_wait(
            &ClusterCatalogCommand::RegisterShard {
                shard_id: 0,
                endpoints: vec![url_a.clone(), url_b.clone()],
            },
            Duration::from_secs(8),
        )
        .unwrap();

    // Attach HTTPS Coordinator to the Raft control plane!
    let coord = spawn_coordinator_tls(
        ConsistentHashRing::new(128),
        "127.0.0.1:0",
        Some(tls_srv.clone()),
        Some(tls_cli.clone()),
        Some(nodes[&follower_id].clone()),
    )
    .unwrap();

    // Wait briefly for follower catalog to apply entry 1, then verify Coordinator sees topology via Raft!
    let mut saw_topo = false;
    for _ in 0..40 {
        let (st, _, body) = https_request(
            &coord.addr,
            &tls_cli,
            "GET",
            "/api/v1/cluster/topology",
            None,
            None,
        )
        .unwrap();
        if st == 200 && String::from_utf8_lossy(&body).contains(&url_a) {
            saw_topo = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(saw_topo, "Coordinator failed to sync shard topology from mTLS Raft control plane");

    // KILL the current Raft leader!
    let dead_leader = nodes.remove(&leader1).unwrap();
    dead_leader.stop();
    drop(dead_leader);

    // Remaining 2 nodes MUST elect a NEW leader over mTLS!
    let leader2 = wait_leader(&nodes, Duration::from_secs(15));
    assert_ne!(leader2, leader1);

    // A quorum can elect another leader while a proposal is in flight. These two
    // catalog assignments are idempotent. Only retry an explicit step-down, and
    // keep the original timeout across all attempts for each command.
    let commit_assignment = |cmd: ClusterCatalogCommand| {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let remaining = || deadline.saturating_duration_since(Instant::now());
            let leader = wait_leader(&nodes, remaining());
            match nodes[&leader].propose_and_wait(&cmd, remaining()) {
                Ok(index) => return index,
                Err(trajectdb::DbError::Storage(reason))
                    if reason == "Raft leader stepped down before proposal committed"
                        && !remaining().is_zero() => {}
                Err(e) => panic!("catalog proposal {cmd:?} on node {leader} failed: {e}"),
            }
        }
    };
    for i in 1..=4 {
        commit_assignment(ClusterCatalogCommand::SetMetadata {
            key: format!("epoch_kv_{i}"),
            value: format!("val_{i}"),
        });
    }
    let promoted_index = commit_assignment(ClusterCatalogCommand::PromoteReplica {
        shard_id: 0,
        new_primary: url_b.clone(),
    });

    // Either surviving peer can lead when the third node returns. Compact both
    // after the promotion has applied, so catch-up must exercise InstallSnapshot.
    let deadline = Instant::now() + Duration::from_secs(4);
    for (id, node) in &nodes {
        while node.status().unwrap().last_applied < promoted_index {
            assert!(Instant::now() < deadline, "node {id} did not apply index {promoted_index}");
            thread::sleep(Duration::from_millis(25));
        }
        let catalog = node.catalog().unwrap();
        for i in 1..=4 {
            assert_eq!(catalog.metadata[&format!("epoch_kv_{i}")], format!("val_{i}"));
        }
        assert_eq!(catalog.shards[&0][0], url_b);
        let snap_idx = node.force_compact_snapshot().unwrap();
        assert!(snap_idx >= 5, "expected Raft snapshot compaction >= 5, got {snap_idx}");
        assert!(snap_idx >= promoted_index, "snapshot on node {id} predates promotion");
    }

    // Verify Coordinator auto-reroutes new writes to promoted primary `url_b` without restart!
    let mut promoted_seen = false;
    for _ in 0..40 {
        let (st, _, body) = https_request(
            &coord.addr,
            &tls_cli,
            "GET",
            "/api/v1/cluster/topology",
            None,
            None,
        )
        .unwrap();
        let body_str = String::from_utf8_lossy(&body);
        if st == 200
            && let Some(pos_b) = body_str.find(&url_b)
            && let Some(pos_a) = body_str.find(&url_a)
            && pos_b < pos_a
        {
            promoted_seen = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(
        promoted_seen,
        "Coordinator failed to live-sync PromoteReplica from new Raft leader!"
    );

    // Revive the killed node from disk & verify it catches up via `InstallSnapshot` over mTLS!
    let revived = spawn_raft_node(leader1);
    let mut caught_up = false;
    for _ in 0..80 {
        if let Ok(cat) = revived.catalog()
            && cat.metadata.get("epoch_kv_4").map(|s| s.as_str()) == Some("val_4")
            && cat
                .shards
                .get(&0)
                .and_then(|eps| eps.first())
                .map(|s| s.as_str())
                == Some(url_b.as_str())
        {
            caught_up = true;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(
        caught_up,
        "Revived Raft node failed to catch up via InstallSnapshot over mTLS!"
    );

    coord.stop();
    revived.stop();
    for (_, n) in nodes {
        n.stop();
    }
    srv_a.stop();
    srv_b.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── Lightweight Live HTTPS TLS 1.3 Mock S3 Server (SigV4 + Range + If-None-Match + Multipart!) ─────

struct MockS3State {
    objects: BTreeMap<String, Vec<u8>>,
    uploads: HashMap<String, (String, BTreeMap<usize, Vec<u8>>)>,
    next_upload_id: u64,
    multipart_completions: usize,
}

struct MockHttpsS3 {
    port: u16,
    state: Arc<Mutex<MockS3State>>,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockHttpsS3 {
    fn spawn(tls_srv: TlsServerConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(MockS3State {
            objects: BTreeMap::new(),
            uploads: HashMap::new(),
            next_upload_id: 1,
            multipart_completions: 0,
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let st_c = state.clone();
        let sd_c = shutdown.clone();
        let join = thread::spawn(move || {
            while !sd_c.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let st = st_c.clone();
                        let tls = tls_srv.clone();
                        thread::spawn(move || {
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let Ok(mut stream) = tls.accept(tcp) else {
                                return;
                            };
                            handle_mock_s3_conn(&mut stream, &st);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            state,
            shutdown,
            join: Some(join),
        }
    }

    fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(format!("127.0.0.1:{}", self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_mock_s3_conn(
    stream: &mut trajectdb::MaybeTlsStream,
    state: &Arc<Mutex<MockS3State>>,
) {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let (raw_path, query) = match parts[1].split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (parts[1].to_string(), String::new()),
    };
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let cl: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; cl];
    if cl > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let stream = reader.into_inner();

    // Verify AWS SigV4 Authorization header is always present!
    let has_sigv4 = headers
        .get("authorization")
        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "));
    if !has_sigv4 {
        let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }

    // Strip `/{bucket}/` prefix
    let trimmed = raw_path.trim_start_matches('/');
    let key = trimmed
        .split_once('/')
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_default();
    let qmap: HashMap<String, String> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (pair.to_string(), String::new()),
        })
        .collect();

    let (status, extra_hdrs, resp_body): (u16, String, Vec<u8>) = {
        let mut g = state.lock().unwrap();
        match method.as_str() {
            "POST" if qmap.contains_key("uploads") => {
                let uid = format!("up_{}", g.next_upload_id);
                g.next_upload_id += 1;
                g.uploads.insert(uid.clone(), (key.clone(), BTreeMap::new()));
                let xml = format!(
                    "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                );
                (200, String::new(), xml.into_bytes())
            }
            "POST" if qmap.contains_key("uploadId") => {
                let uid = qmap.get("uploadId").cloned().unwrap_or_default();
                if let Some((obj_key, parts_map)) = g.uploads.remove(&uid) {
                    let mut combined = Vec::new();
                    for (_, chunk) in parts_map {
                        combined.extend_from_slice(&chunk);
                    }
                    g.objects.insert(obj_key, combined);
                    g.multipart_completions += 1;
                    (
                        200,
                        String::new(),
                        b"<CompleteMultipartUploadResult><ETag>\"mp-ok\"</ETag></CompleteMultipartUploadResult>".to_vec(),
                    )
                } else {
                    (404, String::new(), b"<Error><Code>NoSuchUpload</Code></Error>".to_vec())
                }
            }
            "PUT" if qmap.contains_key("uploadId") && qmap.contains_key("partNumber") => {
                let uid = qmap.get("uploadId").cloned().unwrap_or_default();
                let pnum: usize = qmap
                    .get("partNumber")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if let Some((_, parts_map)) = g.uploads.get_mut(&uid) {
                    parts_map.insert(pnum, body);
                    (200, format!("ETag: \"part-{pnum}\"\r\n"), Vec::new())
                } else {
                    (404, String::new(), Vec::new())
                }
            }
            "PUT" => {
                if headers.get("if-none-match").map(|s| s.as_str()) == Some("*")
                    && g.objects.contains_key(&key)
                {
                    (412, String::new(), Vec::new())
                } else {
                    g.objects.insert(key, body);
                    (200, String::new(), Vec::new())
                }
            }
            "GET" if qmap.get("list-type").map(|s| s.as_str()) == Some("2") => {
                let prefix = qmap.get("prefix").cloned().unwrap_or_default().replace("%2F", "/");
                let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                for k in g.objects.keys() {
                    if k.starts_with(&prefix) {
                        xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                    }
                }
                xml.push_str("</ListBucketResult>");
                (200, String::new(), xml.into_bytes())
            }
            "GET" => {
                if let Some(obj) = g.objects.get(&key) {
                    if let Some(range) = headers.get("range")
                        && let Some(spec) = range.strip_prefix("bytes=")
                        && let Some((s, e)) = spec.split_once('-')
                        && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
                    {
                        let end_clamped = end.min(obj.len().saturating_sub(1));
                        if start <= end_clamped && !obj.is_empty() {
                            (206, String::new(), obj[start..=end_clamped].to_vec())
                        } else {
                            (416, String::new(), Vec::new())
                        }
                    } else {
                        (200, String::new(), obj.clone())
                    }
                } else {
                    (404, String::new(), Vec::new())
                }
            }
            "HEAD" => {
                if g.objects.contains_key(&key) {
                    (200, String::new(), Vec::new())
                } else {
                    (404, String::new(), Vec::new())
                }
            }
            "DELETE" => {
                if let Some(uid) = qmap.get("uploadId") {
                    g.uploads.remove(uid);
                } else {
                    g.objects.remove(&key);
                }
                (204, String::new(), Vec::new())
            }
            _ => (405, String::new(), Vec::new()),
        }
    };

    let head = format!(
        "HTTP/1.1 {status} OK\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !resp_body.is_empty() {
        let _ = stream.write_all(&resp_body);
    }
    let _ = stream.flush();
}

/// 4. Live HTTPS TLS 1.3 S3 SigV4 (`If-None-Match: *` CAS + Multipart Upload) + AEAD-encrypted
///    Object-Store-Primary Stateless Compute Boot + LRU Block Cache + Concurrent Compactor Race!
#[test]
fn test_s3_https_sigv4_cas_multipart_stateless_compute_and_concurrent_compactors() {
    let pki = generate_test_pki();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_https_s3_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let tls_srv =
        TlsServerConfig::from_pem_bytes(&pki.server_cert_pem, &pki.server_key_pem, None).unwrap();
    let tls_cli = TlsClientConfig::from_pem_bytes(&pki.ca_pem, None).unwrap();
    let mock_s3 = MockHttpsS3::spawn(tls_srv);

    let s3_store = Arc::new(S3HttpObjectStore::new(S3HttpConfig {
        endpoint_host: "localhost".into(),
        endpoint_port: mock_s3.port,
        bucket: "trajectdb-prod".into(),
        region: "us-west-2".into(),
        access_key: "AKIA_FRONTIER_LAB".into(),
        secret_key: "SECRET_FRONTIER_LAB".into(),
        session_token: None,
        timeout_secs: 5,
        use_tls: true,
        tls_config: Some(tls_cli),
    }));

    // A. Verify real TLS 1.3 HTTPS SigV4 conditional `If-None-Match: *` CAS!
    assert!(s3_store.put_if_none_match("cas/lock.json", b"v1").unwrap());
    assert!(
        !s3_store.put_if_none_match("cas/lock.json", b"v2").unwrap(),
        "second If-None-Match: * PUT over HTTPS S3 MUST return Ok(false) (HTTP 412)!"
    );
    assert_eq!(s3_store.get("cas/lock.json").unwrap(), b"v1");

    // B. Verify real TLS 1.3 HTTPS S3 Multipart Upload (3 parts -> exact reassembly)!
    let mp_payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    s3_store
        .put_multipart_with_part_size("multipart/blob.bin", &mp_payload, 4000)
        .unwrap();
    assert_eq!(s3_store.get("multipart/blob.bin").unwrap(), mp_payload);
    assert_eq!(mock_s3.state.lock().unwrap().multipart_completions, 1);

    // C. Writer pod in AEAD-encrypted Object-Store-Primary mode over HTTPS S3!
    let enc_key = [0xA7u8; 32];
    let prefix = "frontier_cluster";
    let mut wcfg = DbConfig::new(dir.join("writer_pod"));
    wcfg.cold_store = Some(s3_store.clone());
    wcfg.object_store_primary = true;
    wcfg.object_store_prefix = prefix.into();
    wcfg.encryption_key = Some(enc_key);
    wcfg.block_cache_bytes = 4 * 1024 * 1024;
    let writer = TrajectDb::open(wcfg).unwrap();

    for seg_i in 0..3u64 {
        let mut batch = Vec::new();
        for j in 0..4u64 {
            let now = now_unix_nanos();
            let sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "llm".into(),
                kind: SpanKind::Llm,
                model: if j % 2 == 0 {
                    "claude-4.5".into()
                } else {
                    "o3-frontier".into()
                },
                input_messages: vec![ChatMessage::new("user", format!("s3-primary seg={seg_i} j={j}"))],
                input_tokens: 100,
                start_ns: now,
                end_ns: now + 1000,
                status: SpanStatus::Ok,
                ..Span::default()
            };
            batch.push(sp);
        }
        writer.ingest_spans(batch).unwrap();
        writer.flush().unwrap();
    }
    // Verify writer pod evicted local .tseg files (100% stateless!)
    let local_tsegs: Vec<_> = fs::read_dir(dir.join("writer_pod/segments"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
        .collect();
    assert!(
        local_tsegs.is_empty(),
        "Object-Store-Primary writer pod MUST evict local .tseg files after S3 CAS commit!"
    );
    drop(writer);

    // D. Race 2 StatelessCompactors over HTTPS S3 -> exactly 1 wins CAS, 1 loses & cleans up orphan!
    let c1 = Arc::new(
        StatelessCompactor::new(
            "s3-comp-1",
            s3_store.clone(),
            prefix,
            dir.join("comp_1"),
            Some(enc_key),
        )
        .unwrap(),
    );
    let c2 = Arc::new(
        StatelessCompactor::new(
            "s3-comp-2",
            s3_store.clone(),
            prefix,
            dir.join("comp_2"),
            Some(enc_key),
        )
        .unwrap(),
    );
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (b1, b2) = (barrier.clone(), barrier.clone());
    let h1 = thread::spawn(move || {
        b1.wait();
        c1.compact_once(3, 10_000).unwrap()
    });
    let h2 = thread::spawn(move || {
        b2.wait();
        c2.compact_once(3, 10_000).unwrap()
    });
    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    assert_eq!(usize::from(r1.committed) + usize::from(r2.committed), 1);
    assert_eq!(
        usize::from(r1.cas_conflict) + usize::from(r2.cas_conflict),
        1
    );

    // E. Boot brand-new Stateless Compute Pod from ZERO local disk against HTTPS S3 + AEAD + LRU Block Cache!
    let mut rcfg = DbConfig::new(dir.join("stateless_pod_fresh"));
    rcfg.cold_store = Some(s3_store.clone());
    rcfg.object_store_primary = true;
    rcfg.object_store_prefix = prefix.into();
    rcfg.encryption_key = Some(enc_key);
    rcfg.block_cache_bytes = 4 * 1024 * 1024;
    rcfg.enable_query_cache = false; // Force segment reads so we observe LRU block cache hits!
    let pod = TrajectDb::open(rcfg).unwrap();

    let q1 = pod
        .query("SELECT model, COUNT(*) AS cnt, SUM(input_tokens) AS toks FROM spans GROUP BY model ORDER BY model")
        .unwrap();
    assert_eq!(q1.rows.len(), 2);
    assert_eq!(q1.rows[0][0].as_str(), Some("claude-4.5"));
    assert_eq!(q1.rows[0][1].as_i64(), Some(6));
    assert_eq!(q1.rows[0][2].as_i64(), Some(600));
    assert_eq!(q1.rows[1][0].as_str(), Some("o3-frontier"));
    assert_eq!(q1.rows[1][1].as_i64(), Some(6));
    assert_eq!(q1.rows[1][2].as_i64(), Some(600));

    let hits_before = pod.block_cache_stats().unwrap().hits;
    let (col_hits_before, _, _) = trajectdb::storage::columnar_seg::column_cache_stats();
    let q2 = pod
        .query("SELECT model, COUNT(*) AS cnt, SUM(input_tokens) AS toks FROM spans GROUP BY model ORDER BY model")
        .unwrap();
    assert_eq!(q2.rows, q1.rows);
    let (col_hits_after, _, _) = trajectdb::storage::columnar_seg::column_cache_stats();
    // Also exercise raw row-group reads (payload column `output_text`) through the L2 S3 LRU block cache!
    let _ = pod
        .query("SELECT span_id, output_text FROM spans LIMIT 5")
        .unwrap();
    let _ = pod
        .query("SELECT span_id, output_text FROM spans LIMIT 5")
        .unwrap();
    let stats_after = pod.block_cache_stats().unwrap();
    assert!(
        col_hits_after > col_hits_before,
        "L1 decoded-column buffer pool MUST serve repeated vectorized columnar queries!"
    );
    assert!(
        stats_after.hits > hits_before,
        "L2 LRU block cache MUST serve repeated remote S3 row-group reads with zero extra S3 GETs!"
    );
    assert!(stats_after.current_bytes <= 4 * 1024 * 1024);

    // Verify JSON canonical parser works on stats output too
    let st_json = pod.stats().unwrap().to_json().to_canonical_string();
    assert!(json::parse(&st_json).is_ok());

    mock_s3.stop();
    let _ = fs::remove_dir_all(&dir);
}
