//! End-to-end regression tests covering:
//! 1. `SHRED ENCRYPTION KEY` with unflushed encrypted custom-table rows: WAL replay on restart,
//!    clean `POST /api/v1/admin/flush` and `OPTIMIZE TABLE ... FINAL`, SIGTERM and `kill -9`
//!    recovery, plus fail-closed checks on missing master or un-retired named keys.
//! 2. Coordinator broadcast `CREATE`/`SHRED ENCRYPTION KEY` and `PROVE ERASURE`, plus
//!    `--coord-query-cache` invalidation and zero stale encrypted-column plaintext after
//!    out-of-band shard-direct `SHRED ENCRYPTION KEY`.
//! 3. Score write RLS enforcement under active span RLS: rejecting non-admin score writes
//!    targeting not-yet-ingested or invisible `trace_id` / `span_id` across REST, ClickHouse HTTP,
//!    engine API, mixed batches, and distributed coordinator paths.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use trajectdb::cluster::coordinator::{
    CoordinatorApiKeyPolicy, CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::{KeyRing, derive_key_from_secret};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::spawn_server;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_shred_rls_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    let has_ct = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    if !has_ct {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write req headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write req body");
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read resp");
    let raw = String::from_utf8_lossy(&resp);
    let status: u16 = raw
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let resp_body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

fn sql_http(addr: &str, sql: &str, headers: &[(&str, &str)]) -> (u16, String) {
    let mut obj = BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(obj).to_canonical_string();
    http_req(addr, "POST", "/api/v1/query", headers, body.as_bytes())
}

fn health_ok(addr: &str) -> bool {
    if let Ok(mut s) = TcpStream::connect(addr) {
        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
        let req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        if s.write_all(req.as_bytes()).is_ok() {
            let mut buf = String::new();
            if s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                return true;
            }
        }
    }
    false
}

fn spawn_kms_shard_managed(
    label: &str,
    data_dir: &Path,
    stderr_dir: &Path,
    kms_key_hex: &str,
) -> (String, crate::ports::ManagedChild) {
    crate::ports::retry_on_addr_in_use(4, label, |attempt| {
        let (port, listener) = crate::ports::reserve_bound_port();
        let bind = format!("127.0.0.1:{port}");
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &bind,
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
        ])
        .env("TRAJECTDB_KMS_KEY_HEX", kms_key_hex);
        let stderr_path = stderr_dir.join(format!("{label}_attempt_{attempt}.stderr"));
        drop(listener);
        let child = crate::ports::ManagedChild::spawn(label, &mut cmd, stderr_path)
            .expect("spawn serve with kms key");
        let mut children = vec![child];
        crate::ports::wait_ready_or_addr_in_use(
            Duration::from_secs(15),
            &format!("{label} ({bind}) /health"),
            &mut children,
            || health_ok(&bind),
        )?;
        Ok((bind, children.pop().unwrap()))
    })
}

fn spawn_kms_cluster_with_coordinator(
    base_dir: &Path,
    num_shards: usize,
    kms_key_hex: &str,
) -> (Vec<String>, String, Vec<crate::ports::ManagedChild>) {
    crate::ports::retry_on_addr_in_use(4, "spawn kms shard(s) + coordinator", |attempt| {
        let attempt_dir = base_dir.join(format!("attempt_{attempt}"));
        fs::create_dir_all(&attempt_dir).expect("create attempt dir");

        let mut reserved = crate::ports::reserve_bound_ports(num_shards + 1);
        let (coord_port, coord_listener) = reserved.pop().unwrap();
        let coord_addr = format!("127.0.0.1:{coord_port}");

        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let mut children: Vec<crate::ports::ManagedChild> = Vec::with_capacity(num_shards + 1);
        let mut shard_addrs: Vec<String> = Vec::with_capacity(num_shards);

        for (idx, (port, listener)) in reserved.into_iter().enumerate() {
            let bind = format!("127.0.0.1:{port}");
            let shard_data = attempt_dir.join(format!("s{idx}"));
            let mut cmd = Command::new(bin);
            cmd.args([
                "serve",
                "--data",
                shard_data.to_str().unwrap(),
                "--bind",
                &bind,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ])
            .env("TRAJECTDB_KMS_KEY_HEX", kms_key_hex);
            let stderr_path = attempt_dir.join(format!("s{idx}.stderr"));
            drop(listener);
            let child =
                crate::ports::ManagedChild::spawn(format!("shard-{idx}"), &mut cmd, stderr_path)
                    .expect("spawn serve with kms key");
            children.push(child);
            shard_addrs.push(bind);
        }

        crate::ports::wait_ready_or_addr_in_use(
            Duration::from_secs(15),
            "kms shards /health",
            &mut children,
            || shard_addrs.iter().all(|a| health_ok(a)),
        )?;

        let shards_spec = shard_addrs
            .iter()
            .enumerate()
            .map(|(i, a)| format!("{i}=http://{a}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut coord_cmd = Command::new(bin);
        coord_cmd.args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--shards",
            &shards_spec,
            "--coord-query-cache",
            "--workers",
            "4",
            "--drain-secs",
            "0",
        ]);
        let coord_stderr = attempt_dir.join("coordinator.stderr");
        drop(coord_listener);
        let coord_child =
            crate::ports::ManagedChild::spawn("coordinator", &mut coord_cmd, coord_stderr)
                .expect("spawn coordinator");
        children.push(coord_child);

        crate::ports::wait_ready_or_addr_in_use(
            Duration::from_secs(15),
            &format!("coordinator ({coord_addr}) /health"),
            &mut children,
            || health_ok(&coord_addr),
        )?;

        Ok((shard_addrs, coord_addr, children))
    })
}

fn stop_sigterm(mut guard: crate::ports::ManagedChild) {
    #[cfg(unix)]
    guard.stop_gracefully(Duration::from_secs(10));
    #[cfg(not(unix))]
    guard.stop_now();
}

fn stop_sigkill(mut guard: crate::ports::ManagedChild) {
    guard.stop_now();
}

fn parse_metric_u64(metrics: &str, name: &str) -> u64 {
    for line in metrics.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            let trimmed = rest.trim();
            if let Ok(v) = trimmed.parse::<u64>() {
                return v;
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                return f as u64;
            }
        }
    }
    0
}

fn parse_rows(body: &str) -> Vec<JsonValue> {
    let v = json::parse(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    v.get("rows")
        .and_then(|r| r.as_array())
        .map(|s| s.to_vec())
        .unwrap_or_else(|| panic!("missing rows in response: {body}"))
}

// =============================================================================
// 1. SHRED ENCRYPTION KEY with unflushed rows: flush, OPTIMIZE, SIGTERM & kill -9
// =============================================================================

#[test]
fn shred_encryption_key_unflushed_rows_flush_optimize_and_restart() {
    let dir = TempDirGuard::new("shred_restart");
    let data_dir = dir.path().join("data");
    let logs_dir = dir.path().join("logs");
    let kms_hex = "11".repeat(32);

    let (addr, shard) = spawn_kms_shard_managed("shard-1", &data_dir, &logs_dir, &kms_hex);

    let (st, body) = sql_http(&addr, "CREATE ENCRYPTION KEY pii", &[]);
    assert_eq!(st, 200, "CREATE ENCRYPTION KEY pii failed: {body}");
    let (st, body) = sql_http(&addr, "CREATE ENCRYPTION KEY aux", &[]);
    assert_eq!(st, 200, "CREATE ENCRYPTION KEY aux failed: {body}");
    let (st, body) = sql_http(
        &addr,
        "CREATE TABLE enc_t (id UInt64, ssn String ENCRYPTED WITH KEY pii, email String ENCRYPTED WITH KEY aux, note String) ENGINE = MergeTree ORDER BY id",
        &[],
    );
    assert_eq!(st, 200, "CREATE TABLE enc_t failed: {body}");

    // Insert 100 unflushed rows directly into memtable + custom-table WAL.
    let mut vals = Vec::with_capacity(100);
    for i in 1..=100u64 {
        vals.push(format!(
            "({i}, '123-45-{i:04}', 'user{i}@corp.test', 'note_{i}')"
        ));
    }
    let insert_sql = format!("INSERT INTO enc_t VALUES {}", vals.join(", "));
    let (st, body) = sql_http(&addr, &insert_sql, &[]);
    assert_eq!(st, 200, "INSERT 100 rows failed: {body}");

    // Shred `pii` while all 100 rows are unflushed.
    let (st, body) = sql_http(&addr, "SHRED ENCRYPTION KEY pii", &[]);
    assert_eq!(st, 200, "SHRED ENCRYPTION KEY pii failed: {body}");

    // Admin flush and OPTIMIZE TABLE FINAL must both succeed cleanly (no 500 Data corruption).
    let (st, body) = http_req(&addr, "POST", "/api/v1/admin/flush", &[], b"{}");
    assert_eq!(st, 200, "POST /api/v1/admin/flush failed after shred: {body}");
    let (st, body) = sql_http(&addr, "OPTIMIZE TABLE enc_t FINAL", &[]);
    assert_eq!(st, 200, "OPTIMIZE TABLE enc_t FINAL failed after shred: {body}");

    // Non-shredded columns (`id`, `email`, `note`) remain intact; `ssn` returns 403.
    let (st, body) = sql_http(&addr, "SELECT id, email, note FROM enc_t ORDER BY id", &[]);
    assert_eq!(st, 200, "SELECT non-shredded cols failed: {body}");
    assert_eq!(parse_rows(&body).len(), 100);

    let (st, body) = sql_http(&addr, "SELECT ssn FROM enc_t LIMIT 1", &[]);
    assert_eq!(st, 403, "SELECT shredded col must return 403: {body}");
    assert!(
        body.contains("pii"),
        "403 error should mention shredded key 'pii': {body}"
    );

    // Graceful SIGTERM -> restart -> node MUST start cleanly and preserve unencrypted columns.
    stop_sigterm(shard);
    let (addr, shard2) = spawn_kms_shard_managed("shard-2", &data_dir, &logs_dir, &kms_hex);

    let (st, body) = sql_http(
        &addr,
        "SELECT id, email, note FROM enc_t WHERE id = 42",
        &[],
    );
    assert_eq!(st, 200, "SELECT after SIGTERM restart failed: {body}");
    let rows = parse_rows(&body);
    assert_eq!(rows.len(), 1);
    assert!(body.contains("user42@corp.test") && body.contains("note_42"));

    let (st, body) = sql_http(&addr, "SELECT count(*) FROM enc_t", &[]);
    assert_eq!(st, 200, "SELECT count(*) after SIGTERM restart failed: {body}");
    assert!(body.contains("100"), "expected 100 rows: {body}");

    let (st, body) = sql_http(&addr, "SELECT * FROM enc_t LIMIT 1", &[]);
    assert_eq!(st, 403, "SELECT * must still return 403 after restart: {body}");

    // Also test a second table with unflushed rows -> SHRED -> immediate kill -9 -> restart.
    let (st, body) = sql_http(
        &addr,
        "CREATE TABLE enc_kill9 (id UInt64, secret String ENCRYPTED WITH KEY aux, note String) ENGINE = MergeTree ORDER BY id",
        &[],
    );
    assert_eq!(st, 200, "CREATE TABLE enc_kill9 failed: {body}");
    let (st, body) = sql_http(
        &addr,
        "INSERT INTO enc_kill9 VALUES (1, 'sec_1', 'keep_1'), (2, 'sec_2', 'keep_2')",
        &[],
    );
    assert_eq!(st, 200, "INSERT enc_kill9 failed: {body}");
    let (st, body) = sql_http(&addr, "SHRED ENCRYPTION KEY aux", &[]);
    assert_eq!(st, 200, "SHRED ENCRYPTION KEY aux failed: {body}");

    stop_sigkill(shard2);
    let (addr, _shard3) = spawn_kms_shard_managed("shard-3", &data_dir, &logs_dir, &kms_hex);

    let (st, body) = sql_http(&addr, "SELECT id, note FROM enc_kill9 ORDER BY id", &[]);
    assert_eq!(st, 200, "SELECT enc_kill9 after kill -9 restart failed: {body}");
    assert_eq!(parse_rows(&body).len(), 2);
    assert!(body.contains("keep_1") && body.contains("keep_2"));

    let (st, body) = sql_http(&addr, "SELECT secret FROM enc_kill9", &[]);
    assert_eq!(st, 403, "SELECT shredded secret must return 403 after kill -9: {body}");

    let (st, body) = sql_http(&addr, "OPTIMIZE TABLE enc_t FINAL", &[]);
    assert_eq!(st, 200, "OPTIMIZE TABLE enc_t FINAL after second shred failed: {body}");
    let (st, body) = sql_http(&addr, "SELECT id, note FROM enc_t ORDER BY id", &[]);
    assert_eq!(st, 200, "SELECT enc_t non-shredded after second shred failed: {body}");
    assert_eq!(parse_rows(&body).len(), 100);
}

// =============================================================================
// 2. Direct WAL replay with retired key + fail-closed checks on missing master key
// =============================================================================

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).expect("copy file");
        }
    }
}

#[test]
fn shred_encryption_key_wal_replay_recovers_and_fails_closed_without_master_key() {
    let dir = TempDirGuard::new("shred_wal_replay");
    let ct_backup = TempDirGuard::new("shred_wal_ct_backup");
    let unretired_dir = TempDirGuard::new("shred_wal_unretired");
    let master_key = derive_key_from_secret("wal-replay-shred-master");

    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).expect("open db");

        db.query("CREATE ENCRYPTION KEY pii").unwrap();
        db.query("CREATE ENCRYPTION KEY live_k").unwrap();
        db.query(
            "CREATE TABLE enc_wal (
                id UInt64,
                ssn String ENCRYPTED WITH KEY pii,
                email String ENCRYPTED WITH KEY live_k,
                note String
            ) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();

        let mut vals = Vec::with_capacity(50);
        for i in 1..=50u64 {
            vals.push(format!("({i}, '999-00-{i:04}', 'u{i}@ex.io', 'memo_{i}')"));
        }
        db.query(&format!("INSERT INTO enc_wal VALUES {}", vals.join(", ")))
            .unwrap();

        // Snapshot `custom_tables/` BEFORE shredding so we can simulate a crash right after
        // kms/shredded_keys.tae2 + kms/named_keys.tae2 were updated but before WAL truncation.
        let ct_dir = dir.path().join("custom_tables");
        assert!(
            ct_dir.join("enc_wal.wal").exists(),
            "custom-table WAL must exist before shred"
        );
        copy_dir_recursive(&ct_dir, ct_backup.path());

        db.query("SHRED ENCRYPTION KEY pii").unwrap();
    }

    // Restore pre-shred `custom_tables/` (unflushed WAL + catalog with flushed_through_seq = 1)
    // alongside the post-shred `kms/` directory (retired `pii` in shredded_keys.tae2, removed
    // from named_keys.tae2).
    let ct_dir = dir.path().join("custom_tables");
    fs::remove_dir_all(&ct_dir).expect("remove post-shred custom_tables");
    copy_dir_recursive(ct_backup.path(), &ct_dir);

    // 2A. Fail-closed check: opening with NO master key or WRONG master key MUST fail!
    let wrong_master = derive_key_from_secret("wrong-master-key");
    {
        let cfg_no_key = DbConfig::new(dir.path());
        assert!(
            TrajectDb::open(cfg_no_key).is_err(),
            "opening encrypted database with no master key must fail closed"
        );
        let mut cfg_wrong_key = DbConfig::new(dir.path());
        cfg_wrong_key.key_ring = Some(KeyRing::new(1, wrong_master));
        assert!(
            TrajectDb::open(cfg_wrong_key).is_err(),
            "opening encrypted database with wrong master key must fail closed"
        );
    }

    // 2B. Fail-closed check: when `pii` is missing from `named_keys.tae2` AND NOT recorded in
    // `kms/shredded_keys.tae2`, WAL replay MUST still fail closed!
    {
        copy_dir_recursive(dir.path(), unretired_dir.path());
        let ledger = unretired_dir
            .path()
            .join("kms")
            .join("shredded_keys.tae2");
        assert!(ledger.exists(), "sealed retirement ledger must exist");
        fs::remove_file(&ledger).expect("remove retirement ledger in unretired copy");
        let mut cfg_unretired = DbConfig::new(unretired_dir.path());
        cfg_unretired.key_ring = Some(KeyRing::new(1, master_key));
        assert!(
            TrajectDb::open(cfg_unretired).is_err(),
            "un-retired missing named key during WAL replay MUST fail closed"
        );
    }

    // 2C. Opening with the valid master key + retirement ledger MUST replay WAL cleanly!
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg)
            .expect("TrajectDb::open must replay custom-table WAL with retired named key cleanly");

        let plain = db
            .query("SELECT id, email, note FROM enc_wal ORDER BY id")
            .expect("non-shredded columns must survive WAL replay");
        assert_eq!(plain.rows.len(), 50);
        assert_eq!(plain.rows[0][1].as_str(), Some("u1@ex.io"));
        assert_eq!(plain.rows[0][2].as_str(), Some("memo_1"));
        assert_eq!(plain.rows[49][1].as_str(), Some("u50@ex.io"));
        assert_eq!(plain.rows[49][2].as_str(), Some("memo_50"));

        let ssn_err = db
            .query("SELECT ssn FROM enc_wal")
            .expect_err("shredded column must still fail closed after WAL replay");
        assert!(
            matches!(ssn_err, DbError::PermissionDenied(ref m) if m.contains("pii")),
            "expected PermissionDenied mentioning 'pii', got: {ssn_err:?}"
        );

        // Flush + OPTIMIZE TABLE FINAL must succeed and truncate WAL cleanly.
        db.custom_tables()
            .flush_table("enc_wal")
            .expect("flush_table after retired-key WAL replay must succeed");
        db.query("OPTIMIZE TABLE enc_wal FINAL")
            .expect("OPTIMIZE TABLE FINAL after retired-key WAL replay must succeed");

        let after_opt = db
            .query("SELECT id, email, note FROM enc_wal ORDER BY id")
            .expect("query after OPTIMIZE");
        assert_eq!(after_opt.rows.len(), 50);
        assert!(matches!(
            db.query("SELECT ssn FROM enc_wal"),
            Err(DbError::PermissionDenied(_))
        ));
    }

    // 2C. Second restart after flush/optimize also opens cleanly and preserves all 50 rows.
    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).expect("reopen after flush/optimize");
        assert_eq!(
            db.query("SELECT id, email, note FROM enc_wal ORDER BY id")
                .unwrap()
                .rows
                .len(),
            50
        );
        assert!(matches!(
            db.query("SELECT * FROM enc_wal"),
            Err(DbError::PermissionDenied(_))
        ));
    }
}

// =============================================================================
// 3. Coordinator broadcast CREATE/SHRED ENCRYPTION KEY + PROVE ERASURE + cache
// =============================================================================

#[test]
fn coordinator_broadcast_shred_and_coord_query_cache_invalidation() {
    let dir = TempDirGuard::new("coord_shred_broadcast");
    let kms_hex = "22".repeat(32);

    let (shard_addrs, coord_addr, _children) =
        spawn_kms_cluster_with_coordinator(dir.path(), 2, &kms_hex);
    let s0_addr = shard_addrs[0].clone();
    let s1_addr = shard_addrs[1].clone();

    // Broadcast CREATE ENCRYPTION KEY + CREATE TABLE through the coordinator.
    let (st, body) = sql_http(&coord_addr, "CREATE ENCRYPTION KEY pii", &[]);
    assert_eq!(st, 200, "coordinator CREATE ENCRYPTION KEY failed: {body}");
    let (st, body) = sql_http(
        &coord_addr,
        "CREATE TABLE enc_dist (id UInt64, ssn String ENCRYPTED WITH KEY pii, note String) ENGINE = MergeTree ORDER BY id",
        &[],
    );
    assert_eq!(st, 200, "coordinator CREATE TABLE enc_dist failed: {body}");

    // Seed rows on both shards.
    let (st, body) = sql_http(
        &s0_addr,
        "INSERT INTO enc_dist VALUES (1, '111-11-1111', 'shard0_note')",
        &[],
    );
    assert_eq!(st, 200, "insert shard0 failed: {body}");
    let (st, body) = sql_http(
        &s1_addr,
        "INSERT INTO enc_dist VALUES (2, '222-22-2222', 'shard1_note')",
        &[],
    );
    assert_eq!(st, 200, "insert shard1 failed: {body}");

    // Query encrypted column through coordinator twice before shredding.
    for _ in 0..2 {
        let (st, body) = sql_http(&coord_addr, "SELECT id, ssn, note FROM enc_dist ORDER BY id", &[]);
        assert_eq!(st, 200, "pre-shred encrypted SELECT failed: {body}");
        assert!(body.contains("111-11-1111") && body.contains("222-22-2222"));
    }

    // Broadcast SHRED ENCRYPTION KEY through the coordinator (must return 200, NOT 400).
    let (st, body) = sql_http(&coord_addr, "SHRED ENCRYPTION KEY pii", &[]);
    assert_eq!(st, 200, "coordinator SHRED ENCRYPTION KEY failed: {body}");

    // Immediately at t=0 (no manual SYSTEM DROP QUERY CACHE), encrypted reads MUST fail 403.
    let (st, body) = sql_http(&coord_addr, "SELECT id, ssn, note FROM enc_dist ORDER BY id", &[]);
    assert_eq!(
        st, 403,
        "coordinator must immediately return 403 after SHRED ENCRYPTION KEY: {body}"
    );
    assert!(
        !body.contains("111-11-1111") && !body.contains("222-22-2222"),
        "shredded plaintext must never appear in response: {body}"
    );

    // Unencrypted columns remain readable through the coordinator.
    let (st, body) = sql_http(&coord_addr, "SELECT id, note FROM enc_dist ORDER BY id", &[]);
    assert_eq!(st, 200, "unencrypted SELECT after SHRED failed: {body}");
    assert_eq!(parse_rows(&body).len(), 2);
    assert!(body.contains("shard0_note") && body.contains("shard1_note"));

    // PROVE ERASURE through coordinator succeeds and returns per-shard erasure receipts.
    let (st, body) = sql_http(&coord_addr, "PROVE ERASURE 'pii'", &[]);
    assert_eq!(st, 200, "coordinator PROVE ERASURE failed: {body}");
    assert_eq!(
        parse_rows(&body).len(),
        2,
        "expected one erasure proof per shard: {body}"
    );
}

// =============================================================================
// 4. Out-of-band shard-direct SHRED with active --coord-query-cache -> 403 at t=0
// =============================================================================

#[test]
fn coordinator_query_cache_never_serves_stale_plaintext_after_shard_direct_shred() {
    let dir = TempDirGuard::new("coord_cache_oob_shred");
    let kms_hex = "33".repeat(32);

    let (shard_addrs, coord_addr, _children) =
        spawn_kms_cluster_with_coordinator(dir.path(), 2, &kms_hex);
    let s0_addr = shard_addrs[0].clone();
    let s1_addr = shard_addrs[1].clone();

    // Create key + table on both shards directly (simulating out-of-band operator workflow).
    for shard in [&s0_addr, &s1_addr] {
        let (st, b) = sql_http(shard, "CREATE ENCRYPTION KEY pii_oob", &[]);
        assert_eq!(st, 200, "shard CREATE ENCRYPTION KEY failed: {b}");
        let (st, b) = sql_http(
            shard,
            "CREATE TABLE enc_oob (id UInt64, ssn String ENCRYPTED WITH KEY pii_oob, note String) ENGINE = MergeTree ORDER BY id",
            &[],
        );
        assert_eq!(st, 200, "shard CREATE TABLE enc_oob failed: {b}");
    }
    assert_eq!(
        sql_http(
            &s0_addr,
            "INSERT INTO enc_oob VALUES (1, '555-01-0001', 'alpha')",
            &[]
        )
        .0,
        200
    );
    assert_eq!(
        sql_http(
            &s1_addr,
            "INSERT INTO enc_oob VALUES (2, '555-01-0002', 'beta')",
            &[]
        )
        .0,
        200
    );

    // Warm the coordinator query cache with an unencrypted query and confirm cache hits work.
    for _ in 0..3 {
        let (st, body) = sql_http(&coord_addr, "SELECT id, note FROM enc_oob ORDER BY id", &[]);
        assert_eq!(st, 200, "unencrypted warm query failed: {body}");
    }
    let (st_m, metrics) = http_req(&coord_addr, "GET", "/metrics", &[], &[]);
    assert_eq!(st_m, 200);
    assert!(
        parse_metric_u64(&metrics, "trajectdb_coordinator_query_cache_hits_total") >= 1,
        "expected active --coord-query-cache to cache unencrypted queries; metrics:\n{metrics}"
    );

    // Run encrypted queries through the coordinator multiple times BEFORE out-of-band SHRED.
    let enc_queries = [
        "SELECT id, ssn FROM enc_oob ORDER BY id",
        "SELECT * FROM enc_oob ORDER BY id",
        "SELECT id FROM enc_oob WHERE ssn = '555-01-0001'",
    ];
    for q in enc_queries {
        for _ in 0..2 {
            let (st, body) = sql_http(&coord_addr, q, &[]);
            assert_eq!(st, 200, "pre-shred query '{q}' failed: {body}");
        }
    }

    // Shred `pii_oob` DIRECTLY on the shards (completely bypassing the coordinator; NO cache drop!).
    for shard in [&s0_addr, &s1_addr] {
        let (st, b) = sql_http(shard, "SHRED ENCRYPTION KEY pii_oob", &[]);
        assert_eq!(st, 200, "shard-direct SHRED failed: {b}");
    }

    // Immediately at t=0, EVERY encrypted query through the coordinator MUST return 403!
    for q in enc_queries {
        let (st, body) = sql_http(&coord_addr, q, &[]);
        assert_eq!(
            st, 403,
            "coordinator with --coord-query-cache must return 403 immediately after shard-direct SHRED for '{q}', got {st}: {body}"
        );
        assert!(
            !body.contains("555-01-0001") && !body.contains("555-01-0002"),
            "coordinator leaked cached plaintext after shard-direct SHRED for '{q}': {body}"
        );
    }

    // Unencrypted columns still return 200 cleanly.
    let (st, body) = sql_http(&coord_addr, "SELECT id, note FROM enc_oob ORDER BY id", &[]);
    assert_eq!(st, 200, "unencrypted SELECT after shard-direct SHRED failed: {body}");
    assert_eq!(parse_rows(&body).len(), 2);
}

// =============================================================================
// 5. Score RLS rejects unknown/not-yet-ingested traces & spans (single-node)
// =============================================================================

#[test]
fn score_rls_rejects_unknown_and_uningested_traces_and_spans_across_write_paths() {
    let dir = TempDirGuard::new("score_rls_unknown");
    let mut cfg = DbConfig::new(dir.path());
    cfg.api_keys = vec!["sk_admin_score_rls".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    for q in [
        "CREATE ROLE tenant_a WRITE API_KEY 'sk_ta_score_rls'",
        "CREATE ROLE tenant_b WRITE API_KEY 'sk_tb_score_rls'",
        "GRANT ALL ON spans TO tenant_a",
        "GRANT ALL ON scores TO tenant_a",
        "GRANT ALL ON spans TO tenant_b",
        "GRANT ALL ON scores TO tenant_b",
        "CREATE POLICY p_ta_spans ON spans FOR tenant_a USING (project_id = 'tenant_a')",
        "CREATE POLICY p_tb_spans ON spans FOR tenant_b USING (project_id = 'tenant_b')",
    ] {
        db.query(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");
    let addr = srv.addr.clone();
    let admin_hdr = [("X-API-Key", "sk_admin_score_rls")];
    let ta_hdr = [("X-API-Key", "sk_ta_score_rls")];
    let tb_hdr = [("X-API-Key", "sk_tb_score_rls")];
    let tb_ch = [("X-ClickHouse-Key", "sk_tb_score_rls")];

    let future_tid = TraceId::new_random();
    let future_sid = SpanId::new_random();
    let unknown_sid = SpanId::new_random();

    // 1. Tenant B attempts to pre-poison a not-yet-ingested trace_id via REST (trace-level & span-level).
    let tb_trace_score = format!(
        r#"{{"score_id":"poison_trace","trace_id":"{}","name":"safety","value_num":0.01}}"#,
        future_tid.to_hex()
    );
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/scores",
        &tb_hdr,
        tb_trace_score.as_bytes(),
    );
    assert_eq!(
        st, 403,
        "tenant_b trace-level score on uningested trace_id MUST be rejected 403, got {st}: {body}"
    );

    let tb_span_score = format!(
        r#"{{"score_id":"poison_span","trace_id":"{}","span_id":"{}","name":"safety","value_num":0.01}}"#,
        future_tid.to_hex(),
        future_sid.to_hex()
    );
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/scores",
        &tb_hdr,
        tb_span_score.as_bytes(),
    );
    assert_eq!(
        st, 403,
        "tenant_b span-level score on uningested trace_id MUST be rejected 403, got {st}: {body}"
    );

    // 2. Tenant B attempts via ClickHouse HTTP INSERT INTO scores FORMAT JSONEachRow -> 403.
    let tb_ch_insert = format!(
        "INSERT INTO scores FORMAT JSONEachRow {{\"score_id\":\"poison_ch\",\"trace_id\":\"{}\",\"name\":\"safety\",\"value_num\":0.01}}",
        future_tid.to_hex()
    );
    let (st, body) = http_req(&addr, "POST", "/", &tb_ch, tb_ch_insert.as_bytes());
    assert_eq!(
        st, 403,
        "tenant_b ClickHouse INSERT INTO scores on uningested trace_id MUST be rejected 403, got {st}: {body}"
    );

    // 3. Direct Rust engine API ingest_scores_as_role -> PermissionDenied.
    let err = db
        .ingest_scores_as_role(
            vec![EvalScore {
                score_id: "poison_api".into(),
                trace_id: future_tid,
                span_id: None,
                name: "safety".into(),
                value_num: Some(0.01),
                value_bool: Some(false),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_780_000_000_000_000_000,
                version_ns: 1,
            }],
            Some("tenant_b"),
        )
        .expect_err("ingest_scores_as_role on uningested trace must return PermissionDenied");
    assert!(
        matches!(err, DbError::PermissionDenied(_)),
        "expected PermissionDenied, got: {err:?}"
    );

    // 4. Tenant A now ingests its span on `future_tid`: ZERO pre-poisoned scores may appear!
    let mut a_attrs = BTreeMap::new();
    a_attrs.insert("project_id".into(), JsonValue::String("tenant_a".into()));
    db.ingest_spans(vec![Span {
        trace_id: future_tid,
        span_id: future_sid,
        name: "tenant_a_root".into(),
        start_ns: 1_780_000_000_000_000_000,
        end_ns: 1_780_000_000_010_000_000,
        attributes: a_attrs,
        ..Span::default()
    }])
    .expect("ingest tenant_a span");

    let ta_scores = db
        .query_as_role(
            &format!(
                "SELECT score_id FROM scores WHERE trace_id = '{}'",
                future_tid.to_hex()
            ),
            Some("tenant_a"),
        )
        .expect("tenant_a query scores");
    assert!(
        ta_scores.rows.is_empty(),
        "tenant_a must see ZERO pre-poisoned scores on future_tid, got: {:?}",
        ta_scores.rows
    );

    // 5. Tenant A scoring its OWN trace (trace-level & valid span-level) MUST succeed!
    let ta_ok_batch = format!(
        r#"[
            {{"score_id":"ta_trace_ok","trace_id":"{}","name":"quality","value_num":0.95}},
            {{"score_id":"ta_span_ok","trace_id":"{}","span_id":"{}","name":"groundedness","value_num":0.99}}
        ]"#,
        future_tid.to_hex(),
        future_tid.to_hex(),
        future_sid.to_hex()
    );
    let (st, body) = http_req(&addr, "POST", "/api/v1/scores", &ta_hdr, ta_ok_batch.as_bytes());
    assert_eq!(st, 201, "tenant_a own-trace/own-span batch failed: {body}");

    // 6. Tenant A scoring an unknown/uningested span_id on its own trace MUST be rejected 403!
    let ta_bad_span = format!(
        r#"{{"score_id":"ta_bad_span","trace_id":"{}","span_id":"{}","name":"quality","value_num":0.5}}"#,
        future_tid.to_hex(),
        unknown_sid.to_hex()
    );
    let (st, body) = http_req(&addr, "POST", "/api/v1/scores", &ta_hdr, ta_bad_span.as_bytes());
    assert_eq!(
        st, 403,
        "tenant_a score targeting unknown span_id MUST be rejected 403, got {st}: {body}"
    );

    // 7. Mixed batch (one valid own-trace score + one uningested trace score) MUST fail atomically
    //    with 403 and ZERO partial writes persisted!
    let never_tid = TraceId::new_random();
    let mixed_batch = format!(
        r#"[
            {{"score_id":"mixed_valid_must_rollback","trace_id":"{}","name":"quality","value_num":0.88}},
            {{"score_id":"mixed_invalid_unseen","trace_id":"{}","name":"quality","value_num":0.12}}
        ]"#,
        future_tid.to_hex(),
        never_tid.to_hex()
    );
    let (st, body) = http_req(&addr, "POST", "/api/v1/scores", &ta_hdr, mixed_batch.as_bytes());
    assert_eq!(
        st, 403,
        "mixed batch containing uningested trace_id MUST be rejected 403, got {st}: {body}"
    );
    let after_mixed = db
        .query("SELECT score_id FROM scores WHERE score_id LIKE 'mixed_%'")
        .unwrap();
    assert!(
        after_mixed.rows.is_empty(),
        "rejected mixed batch must leave ZERO partial writes, got: {:?}",
        after_mixed.rows
    );

    // 8. Admin / superuser can still write a score on an uningested trace_id!
    let admin_unseen = format!(
        r#"{{"score_id":"admin_unseen_ok","trace_id":"{}","name":"backfill","value_num":1.0}}"#,
        never_tid.to_hex()
    );
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/scores",
        &admin_hdr,
        admin_unseen.as_bytes(),
    );
    assert_eq!(st, 201, "admin score write on unseen trace must succeed: {body}");

    srv.stop();
}

// =============================================================================
// 6. Distributed Coordinator score RLS rejects unknown/uningested trace & span
// =============================================================================

#[test]
fn score_rls_rejects_unknown_trace_and_span_through_coordinator() {
    let dir0 = TempDirGuard::new("coord_score_rls_s0");
    let dir1 = TempDirGuard::new("coord_score_rls_s1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).expect("open s1");

    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn s1");
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");

    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "sk-coord-adm", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("tenant_a", "sk-coord-a", false, true, BTreeMap::new())
            .with_scope("project_id", "tenant_a"),
        CoordinatorApiKeyPolicy::new("tenant_b", "sk-coord-b", false, true, BTreeMap::new())
            .with_scope("project_id", "tenant_b"),
    ];
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coord");
    let coord_addr = coord.addr.to_string();

    let future_tid = TraceId::new_random().to_hex();
    let future_sid = SpanId::new_random().to_hex();
    let unknown_sid = SpanId::new_random().to_hex();

    // Tenant B targeting a not-yet-ingested trace through coordinator -> 403!
    let tb_body = format!(
        r#"{{"score_id":"coord_poison","trace_id":"{future_tid}","name":"safety","value_num":0.0}}"#
    );
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("X-API-Key", "sk-coord-b")],
        tb_body.as_bytes(),
    );
    assert_eq!(
        st, 403,
        "coordinator must reject tenant_b score on uningested trace with 403, got {st}: {body}"
    );

    // Tenant A ingests its span on `future_tid`.
    let sp_body = format!(
        r#"[{{"trace_id":"{future_tid}","span_id":"{future_sid}","name":"a_span","attributes":{{"project_id":"tenant_a"}}}}]"#
    );
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("X-API-Key", "sk-coord-adm")],
        sp_body.as_bytes(),
    );
    assert!((200..=299).contains(&st), "seed span failed ({st}): {body}");

    // Tenant A scores own trace + own span -> 201!
    let ta_ok = format!(
        r#"{{"score_id":"coord_ta_ok","trace_id":"{future_tid}","span_id":"{future_sid}","name":"quality","value_num":0.95}}"#
    );
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("X-API-Key", "sk-coord-a")],
        ta_ok.as_bytes(),
    );
    assert!(
        (200..=299).contains(&st),
        "tenant_a own-span score through coordinator must succeed, got {st}: {body}"
    );

    // Tenant A targeting unknown span_id on its own trace -> 403!
    let ta_bad_span = format!(
        r#"{{"score_id":"coord_ta_bad_span","trace_id":"{future_tid}","span_id":"{unknown_sid}","name":"quality","value_num":0.5}}"#
    );
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("X-API-Key", "sk-coord-a")],
        ta_bad_span.as_bytes(),
    );
    assert_eq!(
        st, 403,
        "coordinator must reject tenant_a score targeting unknown span_id with 403, got {st}: {body}"
    );

    coord.stop();
    srv0.stop();
    srv1.stop();
}

// =============================================================================
// 7. Parallel star-join leaf dimension with encrypted column must never cache
// =============================================================================

fn http_req_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    let has_ct = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    if !has_ct {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write req headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write req body");
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read resp");
    let raw = String::from_utf8_lossy(&resp);
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let resp_hdrs = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (status, resp_hdrs, resp_body.to_string())
}

#[test]
fn coordinator_star_join_parallel_leaf_encrypted_col_never_cached() {
    let dir = TempDirGuard::new("coord_star_join_enc");
    let kms_hex = "44".repeat(32);

    let (shard_addrs, coord_addr, _children) =
        spawn_kms_cluster_with_coordinator(dir.path(), 1, &kms_hex);
    let s0_addr = shard_addrs[0].clone();

    for q in [
        "CREATE ENCRYPTION KEY pii_join",
        "CREATE TABLE fact_ev (id UInt64, d1_id UInt64, d2_id UInt64) ENGINE = MergeTree ORDER BY id",
        "CREATE TABLE dim_one (id UInt64, label String) ENGINE = MergeTree ORDER BY id",
        "CREATE TABLE dim_two (id UInt64, ssn String ENCRYPTED WITH KEY pii_join) ENGINE = MergeTree ORDER BY id",
    ] {
        let (st, b) = sql_http(&s0_addr, q, &[]);
        assert_eq!(st, 200, "DDL failed ({q}): {b}");
    }
    let d1_vals = (1..=10u64)
        .map(|i| format!("({i}, 'lbl_{i}')"))
        .collect::<Vec<_>>()
        .join(", ");
    let d2_vals = (1..=10u64)
        .map(|i| format!("({i}, '777-88-{i:04}')"))
        .collect::<Vec<_>>()
        .join(", ");
    let f_vals = (1..=200u64)
        .map(|i| format!("({i}, {}, {})", (i % 10) + 1, ((i * 3) % 10) + 1))
        .collect::<Vec<_>>()
        .join(", ");
    for ins in [
        format!("INSERT INTO dim_one VALUES {d1_vals}"),
        format!("INSERT INTO dim_two VALUES {d2_vals}"),
        format!("INSERT INTO fact_ev VALUES {f_vals}"),
    ] {
        let (st, b) = sql_http(&s0_addr, &ins, &[]);
        assert_eq!(st, 200, "INSERT failed: {b}");
    }
    let (st, b) = http_req(&s0_addr, "POST", "/api/v1/admin/flush", &[], b"{}");
    assert_eq!(st, 200, "flush failed: {b}");

    // Confirm unencrypted query gets cached by the coordinator.
    for _ in 0..3 {
        let (st, b) = sql_http(&coord_addr, "SELECT id, label FROM dim_one ORDER BY id", &[]);
        assert_eq!(st, 200, "warm query failed: {b}");
    }
    let (st_m, metrics) = http_req(&coord_addr, "GET", "/metrics", &[], &[]);
    assert_eq!(st_m, 200);
    assert!(
        parse_metric_u64(&metrics, "trajectdb_coordinator_query_cache_hits_total") >= 1,
        "expected coordinator query cache hit on unencrypted query; metrics:\n{metrics}"
    );

    let join_sql = "SELECT fact_ev.id, dim_one.label, dim_two.ssn FROM fact_ev JOIN dim_one ON fact_ev.d1_id = dim_one.id JOIN dim_two ON fact_ev.d2_id = dim_two.id ORDER BY fact_ev.id LIMIT 5";

    // Assert shard HTTP response carries X-TrajectDB-No-Coord-Cache: 1 for the parallel star join.
    let mut q_obj = BTreeMap::new();
    q_obj.insert("query".into(), JsonValue::String(join_sql.to_string()));
    let q_body = JsonValue::Object(q_obj).to_canonical_string();
    let (st, hdrs, body) = http_req_with_headers(
        &s0_addr,
        "POST",
        "/api/v1/query",
        &[],
        q_body.as_bytes(),
    );
    assert_eq!(st, 200, "shard star join failed: {body}");
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "x-trajectdb-no-coord-cache" && v == "1"),
        "shard star join must emit X-TrajectDB-No-Coord-Cache: 1, got headers: {hdrs:?}"
    );

    // Run twice through coordinator before shredding.
    for _ in 0..2 {
        let (st, b) = sql_http(&coord_addr, join_sql, &[]);
        assert_eq!(st, 200, "pre-shred coordinator star join failed: {b}");
        assert!(b.contains("777-88-"), "expected decrypted ssn before shred: {b}");
    }

    // Shred directly on shard (bypassing coordinator).
    let (st, b) = sql_http(&s0_addr, "SHRED ENCRYPTION KEY pii_join", &[]);
    assert_eq!(st, 200, "shard-direct SHRED failed: {b}");

    // Immediately at t=0, coordinator must return 403 and zero leaked plaintext.
    let (st, b) = sql_http(&coord_addr, join_sql, &[]);
    assert_eq!(
        st, 403,
        "coordinator must not serve cached star-join plaintext after shred, got {st}: {b}"
    );
    assert!(
        !b.contains("777-88-"),
        "shredded star-join plaintext leaked: {b}"
    );
}

// =============================================================================
// 8. Session-level and nil-UUID scores remain allowed under span RLS
// =============================================================================

#[test]
fn score_rls_allows_session_level_and_nil_uuid_scores_single_node_and_coord() {
    let dir = TempDirGuard::new("score_rls_session");
    let mut cfg = DbConfig::new(dir.path().join("single"));
    cfg.api_keys = vec!["sk_adm_sess".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    for q in [
        "CREATE ROLE ta WRITE API_KEY 'sk_ta_sess'",
        "GRANT ALL ON spans TO ta",
        "GRANT ALL ON scores TO ta",
        "CREATE POLICY p_ta_spans ON spans FOR ta USING (project_id = 'ta')",
    ] {
        db.query(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");
    let s_addr = srv.addr.clone();
    let ta_hdr = [("X-API-Key", "sk_ta_sess")];
    let ta_ch = [("X-ClickHouse-Key", "sk_ta_sess")];

    // (a) REST with nil-UUID trace_id + session_id -> 201
    let nil_rest = r#"{"score_id":"sess_nil_rest","trace_id":"00000000-0000-0000-0000-000000000000","session_id":"sess_1","name":"quality","value_num":0.8}"#;
    let (st, b) = http_req(&s_addr, "POST", "/api/v1/scores", &ta_hdr, nil_rest.as_bytes());
    assert_eq!(st, 201, "single-node nil-UUID + session_id REST failed: {b}");

    // (b) ClickHouse HTTP with nil-UUID trace_id + session_id -> 200
    let nil_ch = "INSERT INTO scores FORMAT JSONEachRow {\"score_id\":\"sess_nil_ch\",\"trace_id\":\"00000000-0000-0000-0000-000000000000\",\"session_id\":\"sess_2\",\"name\":\"quality\",\"value_num\":0.85}";
    let (st, b) = http_req(&s_addr, "POST", "/", &ta_ch, nil_ch.as_bytes());
    assert_eq!(st, 200, "single-node nil-UUID + session_id CH failed: {b}");

    // (c) REST with omitted trace_id + session_id -> 201
    let omit_rest = r#"{"score_id":"sess_omit_rest","session_id":"sess_3","name":"quality","value_num":0.9}"#;
    let (st, b) = http_req(&s_addr, "POST", "/api/v1/scores", &ta_hdr, omit_rest.as_bytes());
    assert_eq!(st, 201, "single-node omitted trace_id + session_id REST failed: {b}");

    // Verify all 3 session-level scores were persisted (span-only linked RLS hides spanless
    // scores on read by design; admin query confirms all 3 rows were written cleanly).
    let res = db
        .query("SELECT score_id FROM scores WHERE score_id LIKE 'sess_%' ORDER BY score_id")
        .unwrap();
    assert_eq!(res.rows.len(), 3, "expected all 3 session scores persisted: {:?}", res.rows);

    // Same through coordinator.
    let c0_db = TrajectDb::open(DbConfig::new(dir.path().join("c0"))).expect("open c0");
    let c1_db = TrajectDb::open(DbConfig::new(dir.path().join("c1"))).expect("open c1");
    let cs0 = spawn_server(c0_db, "127.0.0.1:0", 4).expect("spawn cs0");
    let cs1 = spawn_server(c1_db, "127.0.0.1:0", 4).expect("spawn cs1");
    let spec = format!("0=http://{},1=http://{}", cs0.addr, cs1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");
    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "sk-c-adm", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("ta", "sk-c-ta", false, true, BTreeMap::new())
            .with_scope("project_id", "ta"),
    ];
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies),
    )
    .expect("spawn coord");
    let c_addr = coord.addr.to_string();
    let c_ta = [("X-API-Key", "sk-c-ta")];
    let c_ta_ch = [("X-ClickHouse-Key", "sk-c-ta")];

    for (label, body) in [
        ("nil_rest", r#"{"score_id":"c_sess_nil","trace_id":"00000000-0000-0000-0000-000000000000","session_id":"cs_1","name":"quality","value_num":0.8}"#),
        ("omit_rest", r#"{"score_id":"c_sess_omit","session_id":"cs_2","name":"quality","value_num":0.9}"#),
    ] {
        let (st, b) = http_req(&c_addr, "POST", "/api/v1/scores", &c_ta, body.as_bytes());
        assert!((200..=299).contains(&st), "coord {label} failed ({st}): {b}");
    }
    let c_ch = "INSERT INTO scores FORMAT JSONEachRow {\"score_id\":\"c_sess_ch\",\"trace_id\":\"00000000-0000-0000-0000-000000000000\",\"session_id\":\"cs_3\",\"name\":\"quality\",\"value_num\":0.85}";
    let (st, b) = http_req(&c_addr, "POST", "/", &c_ta_ch, c_ch.as_bytes());
    assert_eq!(st, 200, "coord nil-UUID + session_id CH failed: {b}");

    // Nil-UUID without session_id must still be rejected 403.
    let bad_nil = r#"{"score_id":"c_bad_nil","trace_id":"00000000-0000-0000-0000-000000000000","name":"quality","value_num":0.5}"#;
    let (st, b) = http_req(&c_addr, "POST", "/api/v1/scores", &c_ta, bad_nil.as_bytes());
    assert_eq!(st, 403, "nil-UUID without session_id must be rejected 403: {b}");

    coord.stop();
    cs0.stop();
    cs1.stop();
    srv.stop();
}

// =============================================================================
// 9. Coordinator span visibility uses exact span_id IN (...) on 40-span traces
// =============================================================================

#[test]
fn score_rls_coordinator_large_trace_40_spans_and_annotations() {
    let dir0 = TempDirGuard::new("coord_40_spans_s0");
    let dir1 = TempDirGuard::new("coord_40_spans_s1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).expect("open s1");
    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn s1");
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");
    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "sk-40-adm", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("ta", "sk-40-ta", false, true, BTreeMap::new())
            .with_scope("project_id", "ta"),
        CoordinatorApiKeyPolicy::new("tb", "sk-40-tb", false, true, BTreeMap::new())
            .with_scope("project_id", "tb"),
    ];
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies),
    )
    .expect("spawn coord");
    let c_addr = coord.addr.to_string();

    let tid = TraceId::new_random().to_hex();
    let sids: Vec<String> = (0..40).map(|_| SpanId::new_random().to_hex()).collect();
    let spans_json: Vec<String> = sids
        .iter()
        .enumerate()
        .map(|(i, sid)| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s_{i}","attributes":{{"project_id":"ta"}}}}"#
            )
        })
        .collect();
    let sp_body = format!("[{}]", spans_json.join(","));
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("X-API-Key", "sk-40-adm")],
        sp_body.as_bytes(),
    );
    assert!((200..=299).contains(&st), "seed 40 spans failed ({st}): {b}");

    // Individual scores on all 40 spans must all succeed (no false 403 from 16-row sampling).
    for (i, sid) in sids.iter().enumerate() {
        let sc = format!(
            r#"{{"score_id":"s40_ind_{i}","trace_id":"{tid}","span_id":"{sid}","name":"q","value_num":0.95}}"#
        );
        let (st, b) = http_req(
            &c_addr,
            "POST",
            "/api/v1/scores",
            &[("X-API-Key", "sk-40-ta")],
            sc.as_bytes(),
        );
        assert!(
            (200..=299).contains(&st),
            "own span #{i} ({sid}) score failed ({st}): {b}"
        );
    }

    // One 40-row batch must succeed.
    let batch_items: Vec<String> = sids
        .iter()
        .enumerate()
        .map(|(i, sid)| {
            format!(
                r#"{{"score_id":"s40_bat_{i}","trace_id":"{tid}","span_id":"{sid}","name":"qb","value_num":0.9}}"#
            )
        })
        .collect();
    let batch_body = format!("[{}]", batch_items.join(","));
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/scores",
        &[("X-API-Key", "sk-40-ta")],
        batch_body.as_bytes(),
    );
    assert!((200..=299).contains(&st), "40-row batch failed ({st}): {b}");

    // Annotations on all 40 spans must succeed.
    for (i, sid) in sids.iter().enumerate() {
        let ann = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","label":"ok_{i}","annotator":"u1"}}"#
        );
        let (st, b) = http_req(
            &c_addr,
            "POST",
            "/api/v1/annotations",
            &[("X-API-Key", "sk-40-ta")],
            ann.as_bytes(),
        );
        assert!(
            (200..=299).contains(&st),
            "annotation #{i} ({sid}) failed ({st}): {b}"
        );
    }

    // Foreign tenant scoring any of those spans must still return 403.
    let tb_sc = format!(
        r#"{{"score_id":"s40_tb","trace_id":"{tid}","span_id":"{}","name":"q","value_num":0.0}}"#,
        sids[35]
    );
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/scores",
        &[("X-API-Key", "sk-40-tb")],
        tb_sc.as_bytes(),
    );
    assert_eq!(st, 403, "foreign tenant score on span #35 must be 403: {b}");

    coord.stop();
    srv0.stop();
    srv1.stop();
}

// =============================================================================
// 10. OPTIMIZE after SHRED refuses when retired column is in ORDER BY key
// =============================================================================

#[test]
fn optimize_after_shred_refuses_when_retired_col_in_order_by() {
    let dir = TempDirGuard::new("opt_shred_orderby");
    let master_key = derive_key_from_secret("opt-orderby-master");
    let mut cfg = DbConfig::new(dir.path());
    cfg.key_ring = Some(KeyRing::new(1, master_key));
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ENCRYPTION KEY pii_ob").unwrap();
    for (tbl, ddl, ins) in [
        (
            "rmt_ob",
            "CREATE TABLE rmt_ob (id UInt64, ssn String ENCRYPTED WITH KEY pii_ob, note String) ENGINE = ReplacingMergeTree ORDER BY (id, ssn)",
            "INSERT INTO rmt_ob VALUES (1, 'A', 'n1'), (1, 'B', 'n2')",
        ),
        (
            "cmt_ob",
            "CREATE TABLE cmt_ob (id UInt64, ssn String ENCRYPTED WITH KEY pii_ob, sign Int8, note String) ENGINE = CollapsingMergeTree(sign) ORDER BY (id, ssn)",
            "INSERT INTO cmt_ob VALUES (1, 'A', 1, 'n1'), (1, 'B', 1, 'n2')",
        ),
        (
            "smt_ob",
            "CREATE TABLE smt_ob (id UInt64, ssn String ENCRYPTED WITH KEY pii_ob, v UInt64, note String) ENGINE = SummingMergeTree(v) ORDER BY (id, ssn)",
            "INSERT INTO smt_ob VALUES (1, 'A', 10, 'n1'), (1, 'B', 20, 'n2')",
        ),
    ] {
        db.query(ddl).unwrap_or_else(|e| panic!("{tbl} CREATE: {e}"));
        db.query(ins).unwrap_or_else(|e| panic!("{tbl} INSERT: {e}"));
        db.custom_tables()
            .flush_table(tbl)
            .unwrap_or_else(|e| panic!("{tbl} flush: {e}"));
    }

    let snapshot_segs = |tbl: &str| -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = fs::read_dir(dir.path().join("custom_tables").join(tbl))
            .unwrap_or_else(|e| panic!("read_dir {tbl}: {e}"))
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".ctseg") {
                    Some((name, e.metadata().ok()?.len()))
                } else {
                    None
                }
            })
            .collect();
        out.sort();
        out
    };
    let mut segs_before = BTreeMap::new();
    for tbl in ["rmt_ob", "cmt_ob", "smt_ob"] {
        let s = snapshot_segs(tbl);
        assert!(!s.is_empty(), "{tbl}: expected flushed .ctseg segment");
        segs_before.insert(tbl, s);
    }

    db.query("SHRED ENCRYPTION KEY pii_ob").unwrap();

    for tbl in ["rmt_ob", "cmt_ob", "smt_ob"] {
        let err = db
            .query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .expect_err("OPTIMIZE must refuse when retired column is part of merge key ORDER BY");
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "{tbl}: expected PermissionDenied, got {err:?}"
        );
        assert_eq!(
            snapshot_segs(tbl),
            segs_before[tbl],
            "{tbl}: refused OPTIMIZE must leave .ctseg segments untouched"
        );
    }
}

// =============================================================================
// 11. Mixed-tenant trace: own visible span score allowed; foreign/trace denied
// =============================================================================

#[test]
fn score_rls_allows_own_span_on_mixed_tenant_trace_single_node_and_coord() {
    let dir = TempDirGuard::new("score_rls_mixed");
    let mut cfg = DbConfig::new(dir.path().join("single"));
    cfg.api_keys = vec!["sk_mx_adm".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    for q in [
        "CREATE ROLE ta WRITE API_KEY 'sk_mx_ta'",
        "CREATE ROLE tb WRITE API_KEY 'sk_mx_tb'",
        "GRANT ALL ON spans TO ta",
        "GRANT ALL ON scores TO ta",
        "GRANT ALL ON spans TO tb",
        "GRANT ALL ON scores TO tb",
        "CREATE POLICY p_ta_spans ON spans FOR ta USING (project_id = 'ta')",
        "CREATE POLICY p_tb_spans ON spans FOR tb USING (project_id = 'tb')",
    ] {
        db.query(q).unwrap();
    }
    let tid = TraceId::new_random();
    let s1 = SpanId::new_random();
    let s2 = SpanId::new_random();
    let mut a_attrs = BTreeMap::new();
    a_attrs.insert("project_id".into(), JsonValue::String("ta".into()));
    let mut b_attrs = BTreeMap::new();
    b_attrs.insert("project_id".into(), JsonValue::String("tb".into()));
    db.ingest_spans(vec![
        Span {
            trace_id: tid,
            span_id: s1,
            name: "s_a".into(),
            start_ns: 1_780_000_000_000_000_000,
            end_ns: 1_780_000_000_010_000_000,
            attributes: a_attrs,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: s2,
            name: "s_b".into(),
            start_ns: 1_780_000_000_010_000_000,
            end_ns: 1_780_000_000_020_000_000,
            attributes: b_attrs,
            ..Span::default()
        },
    ])
    .unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");
    let s_addr = srv.addr.clone();
    let ta_hdr = [("X-API-Key", "sk_mx_ta")];
    let tb_hdr = [("X-API-Key", "sk_mx_tb")];

    let own_s1 = format!(
        r#"{{"score_id":"mx_ta_s1","trace_id":"{}","span_id":"{}","name":"q","value_num":1.0}}"#,
        tid.to_hex(),
        s1.to_hex()
    );
    let (st, b) = http_req(&s_addr, "POST", "/api/v1/scores", &ta_hdr, own_s1.as_bytes());
    assert_eq!(st, 201, "ta own span s1 on mixed trace must be 201: {b}");
    let (st, b) = http_req(&s_addr, "POST", "/api/v1/scores", &tb_hdr, own_s1.as_bytes());
    assert_eq!(st, 403, "tb scoring ta span s1 must be 403: {b}");

    let ta_s2 = format!(
        r#"{{"score_id":"mx_ta_s2","trace_id":"{}","span_id":"{}","name":"q","value_num":1.0}}"#,
        tid.to_hex(),
        s2.to_hex()
    );
    let (st, b) = http_req(&s_addr, "POST", "/api/v1/scores", &ta_hdr, ta_s2.as_bytes());
    assert_eq!(st, 403, "ta scoring tb span s2 must be 403: {b}");

    let ta_trace = format!(
        r#"{{"score_id":"mx_ta_tr","trace_id":"{}","name":"q","value_num":1.0}}"#,
        tid.to_hex()
    );
    let (st, b) = http_req(&s_addr, "POST", "/api/v1/scores", &ta_hdr, ta_trace.as_bytes());
    assert_eq!(st, 403, "ta trace-level score on mixed trace must be 403: {b}");

    // Same through coordinator.
    let c0_db = TrajectDb::open(DbConfig::new(dir.path().join("c0"))).expect("open c0");
    let c1_db = TrajectDb::open(DbConfig::new(dir.path().join("c1"))).expect("open c1");
    let cs0 = spawn_server(c0_db, "127.0.0.1:0", 4).expect("spawn cs0");
    let cs1 = spawn_server(c1_db, "127.0.0.1:0", 4).expect("spawn cs1");
    let spec = format!("0=http://{},1=http://{}", cs0.addr, cs1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");
    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "sk-cm-adm", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("ta", "sk-cm-ta", false, true, BTreeMap::new())
            .with_scope("project_id", "ta"),
        CoordinatorApiKeyPolicy::new("tb", "sk-cm-tb", false, true, BTreeMap::new())
            .with_scope("project_id", "tb"),
    ];
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies),
    )
    .expect("spawn coord");
    let c_addr = coord.addr.to_string();
    let sp_body = format!(
        r#"[
            {{"trace_id":"{}","span_id":"{}","name":"s_a","attributes":{{"project_id":"ta"}}}},
            {{"trace_id":"{}","span_id":"{}","name":"s_b","attributes":{{"project_id":"tb"}}}}
        ]"#,
        tid.to_hex(),
        s1.to_hex(),
        tid.to_hex(),
        s2.to_hex()
    );
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("X-API-Key", "sk-cm-adm")],
        sp_body.as_bytes(),
    );
    assert!((200..=299).contains(&st), "seed mixed spans failed ({st}): {b}");

    let (st, b) = http_req(&c_addr, "POST", "/api/v1/scores", &[("X-API-Key", "sk-cm-ta")], own_s1.as_bytes());
    assert!((200..=299).contains(&st), "coord ta own span s1 must succeed ({st}): {b}");
    let (st, b) = http_req(&c_addr, "POST", "/api/v1/scores", &[("X-API-Key", "sk-cm-tb")], own_s1.as_bytes());
    assert_eq!(st, 403, "coord tb scoring ta span s1 must be 403: {b}");
    let (st, b) = http_req(&c_addr, "POST", "/api/v1/scores", &[("X-API-Key", "sk-cm-ta")], ta_trace.as_bytes());
    assert_eq!(st, 403, "coord ta trace-level score on mixed trace must be 403: {b}");

    coord.stop();
    cs0.stop();
    cs1.stop();
    srv.stop();
}

// =============================================================================
// 12. Un-retired purged memtable still refuses flush (guards against silent drop)
// =============================================================================

#[test]
fn unretired_purged_memtable_still_refuses_flush() {
    let dir = TempDirGuard::new("unretired_purge_guard");
    let master_key = derive_key_from_secret("unretired-purge-master");
    let mut cfg = DbConfig::new(dir.path());
    cfg.key_ring = Some(KeyRing::new(1, master_key));
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ENCRYPTION KEY pii_guard").unwrap();
    db.query(
        "CREATE TABLE guard_t (id UInt64, ssn String ENCRYPTED WITH KEY pii_guard, note String) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO guard_t VALUES (1, '123-45-6789', 'keep')")
        .unwrap();
    // Purge memtable directly WITHOUT retiring the key in the durable ledger.
    db.custom_tables().purge_memtables_for_key("pii_guard");
    assert!(
        matches!(
            db.custom_tables().flush_table("guard_t"),
            Err(DbError::Corruption(_))
        ),
        "purged-but-not-retired memtable must still refuse flush with Corruption"
    );
}

// =============================================================================
// 13. Coordinator keyed-write routing keeps nil trace_id on deterministic shard
// =============================================================================

#[test]
fn coordinator_keyed_write_nil_trace_id_routes_deterministically_to_nil_shard() {
    use trajectdb::cluster::sharding::canonical_shard_key;
    use trajectdb::model::eval::derive_session_trace_id;

    let dir = TempDirGuard::new("coord_nil_trace_route");
    let mut dbs = Vec::new();
    let mut srvs = Vec::new();
    let mut spec_parts = Vec::new();
    for sid in 0..4usize {
        let db = TrajectDb::open(DbConfig::new(dir.path().join(format!("s{sid}"))))
            .unwrap_or_else(|e| panic!("open shard {sid}: {e}"));
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4)
            .unwrap_or_else(|e| panic!("spawn shard {sid}: {e}"));
        spec_parts.push(format!("{sid}=http://{}", srv.addr));
        dbs.push(db);
        srvs.push(srv);
    }
    let spec = spec_parts.join(",");
    let ring = parse_shard_spec(&spec).expect("parse 4-shard ring");

    let nil_tid = "00000000-0000-0000-0000-000000000000";
    let expected_nil_shard = ring
        .route(&canonical_shard_key(nil_tid))
        .expect("route nil trace_id")
        .shard_id as usize;

    // Pick a session_id whose derived trace_id hashes to a DIFFERENT shard than the nil trace_id,
    // so falling back to session-derived routing would immediately misroute the write.
    let mut diff_session = None;
    for i in 0..1000usize {
        let cand = format!("nil-route-sess-{i}");
        let sess_shard = ring
            .route(&derive_session_trace_id(&cand).to_hex())
            .expect("route session")
            .shard_id as usize;
        if sess_shard != expected_nil_shard {
            diff_session = Some(cand);
            break;
        }
    }
    let diff_session = diff_session.expect("find session_id routing to a distinct shard");

    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coordinator");
    let c_addr = coord.addr.to_string();

    // Send 8 nil-trace annotations (4 without session_id, 4 with diff_session) and 8 nil-trace
    // RL signals (4 without session_id, 4 with diff_session). Every write must land on
    // expected_nil_shard — never on a random shard or diff_session's shard.
    for i in 0..4usize {
        let ann_plain = format!(
            r#"{{"trace_id":"{nil_tid}","label":"nil_plain_{i}","annotator":"u1"}}"#
        );
        let (st, b) = http_req(&c_addr, "POST", "/api/v1/annotations", &[], ann_plain.as_bytes());
        assert!(
            (200..=299).contains(&st),
            "nil-trace annotation #{i} failed ({st}): {b}"
        );

        let ann_sess = format!(
            r#"{{"trace_id":"{nil_tid}","session_id":"{diff_session}","label":"nil_sess_{i}","annotator":"u1"}}"#
        );
        let (st, b) = http_req(&c_addr, "POST", "/api/v1/annotations", &[], ann_sess.as_bytes());
        assert!(
            (200..=299).contains(&st),
            "nil-trace+session annotation #{i} failed ({st}): {b}"
        );

        let sig_plain = format!(
            r#"{{"signal_id":"nil_sig_plain_{i}","trace_id":"{nil_tid}","outcome_reward":1.0}}"#
        );
        let (st, b) = http_req(&c_addr, "POST", "/api/v1/rl/signals", &[], sig_plain.as_bytes());
        assert!(
            (200..=299).contains(&st),
            "nil-trace rl/signal #{i} failed ({st}): {b}"
        );

        let sig_sess = format!(
            r#"{{"signal_id":"nil_sig_sess_{i}","trace_id":"{nil_tid}","session_id":"{diff_session}","outcome_reward":1.0}}"#
        );
        let (st, b) = http_req(&c_addr, "POST", "/api/v1/rl/signals", &[], sig_sess.as_bytes());
        assert!(
            (200..=299).contains(&st),
            "nil-trace+session rl/signal #{i} failed ({st}): {b}"
        );
    }

    for (sid, db) in dbs.iter().enumerate() {
        let ann_rows = db
            .query("SELECT score_id FROM scores")
            .unwrap()
            .rows
            .len();
        let sig_rows = db
            .query("SELECT signal_id FROM rl_signals")
            .unwrap()
            .rows
            .len();
        if sid == expected_nil_shard {
            assert_eq!(
                ann_rows, 8,
                "expected all 8 nil-trace annotations on shard {expected_nil_shard}, found {ann_rows}"
            );
            assert_eq!(
                sig_rows, 8,
                "expected all 8 nil-trace rl_signals on shard {expected_nil_shard}, found {sig_rows}"
            );
        } else {
            assert_eq!(
                ann_rows, 0,
                "non-owner shard {sid} must have 0 nil-trace annotations, found {ann_rows}"
            );
            assert_eq!(
                sig_rows, 0,
                "non-owner shard {sid} must have 0 nil-trace rl_signals, found {sig_rows}"
            );
        }
    }

    coord.stop();
    for srv in srvs {
        srv.stop();
    }
}

// =============================================================================
// 14. Coordinator span probe pins Standard SQL dialect regardless of caller header
// =============================================================================

#[test]
fn coordinator_span_probe_pins_standard_dialect_against_clickhouse_header() {
    let dir0 = TempDirGuard::new("coord_probe_dialect_s0");
    let dir1 = TempDirGuard::new("coord_probe_dialect_s1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).expect("open s1");
    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn s1");
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");
    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "sk-dial-adm", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("ta", "sk-dial-ta", false, true, BTreeMap::new())
            .with_scope("project_id", "ta"),
        CoordinatorApiKeyPolicy::new("tb", "sk-dial-tb", false, true, BTreeMap::new())
            .with_scope("project_id", "tb"),
    ];
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies),
    )
    .expect("spawn coord");
    let c_addr = coord.addr.to_string();

    // Seed one span for ta and one span for tb on a trace.
    let tid = TraceId::new_random().to_hex();
    let s_ta = SpanId::new_random().to_hex();
    let s_tb = SpanId::new_random().to_hex();
    let sp_body = format!(
        r#"[
            {{"trace_id":"{tid}","span_id":"{s_ta}","name":"s_a","attributes":{{"project_id":"ta"}}}},
            {{"trace_id":"{tid}","span_id":"{s_tb}","name":"s_b","attributes":{{"project_id":"tb"}}}}
        ]"#
    );
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("X-API-Key", "sk-dial-adm")],
        sp_body.as_bytes(),
    );
    assert!((200..=299).contains(&st), "seed spans failed ({st}): {b}");

    // Forwarding X-TrajectDB-Sql-Dialect: clickhouse with a backslash-quote span_id must be
    // rejected 403 (never parsed as a ClickHouse escape in the internal probe).
    let raw_span_body = format!(
        r#"{{"score_id":"dial_probe_1","trace_id":"{tid}","span_id":"\\' OR 1=1 --","name":"q","value_num":0.5}}"#
    );
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/scores",
        &[
            ("X-API-Key", "sk-dial-ta"),
            ("X-TrajectDB-Sql-Dialect", "clickhouse"),
        ],
        raw_span_body.as_bytes(),
    );
    assert_eq!(
        st, 403,
        "non-existent span_id with clickhouse dialect header must be rejected 403: {b}"
    );

    // Valid own span with X-TrajectDB-Sql-Dialect: clickhouse still succeeds.
    let ok_body = format!(
        r#"{{"score_id":"dial_probe_ok","trace_id":"{tid}","span_id":"{s_ta}","name":"q","value_num":1.0}}"#
    );
    let (st, b) = http_req(
        &c_addr,
        "POST",
        "/api/v1/scores",
        &[
            ("X-API-Key", "sk-dial-ta"),
            ("X-TrajectDB-Sql-Dialect", "clickhouse"),
        ],
        ok_body.as_bytes(),
    );
    assert!(
        (200..=299).contains(&st),
        "own span with clickhouse dialect header must succeed ({st}): {b}"
    );

    coord.stop();
    srv0.stop();
    srv1.stop();
}


// =============================================================================
// 15. Projected OPTIMIZE / compaction after SHRED preserves undeclared __extra columns
// =============================================================================

#[test]
fn optimize_after_shred_preserves_undeclared_extra_columns() {
    let dir = TempDirGuard::new("opt_after_shred_extra_cols");
    let open_db = || {
        let mut cfg = DbConfig::new(dir.path());
        cfg.key_ring = Some(KeyRing::new(1, [0x77; 32]));
        TrajectDb::open(cfg).expect("open db")
    };

    {
        let db = open_db();
        db.query("CREATE ENCRYPTION KEY 'pii'").expect("create key");
        db.query(
            "CREATE TABLE t_extra (id UInt64, ssn String ENCRYPTED WITH KEY 'pii', note String) \
             ENGINE = MergeTree ORDER BY id",
        )
        .expect("create table");

        // Segment 1: flushed row carrying undeclared extra column `tag = 'x'`.
        let mut r1 = BTreeMap::new();
        r1.insert("id".to_string(), JsonValue::Int(1));
        r1.insert("ssn".to_string(), JsonValue::String("111-11-1111".to_string()));
        r1.insert("note".to_string(), JsonValue::String("n1".to_string()));
        r1.insert("tag".to_string(), JsonValue::String("x".to_string()));
        db.custom_tables()
            .insert_rows("t_extra", vec![r1])
            .expect("insert r1");
        db.custom_tables().flush_table("t_extra").expect("flush 1");

        // Segment 2: second flushed segment carrying undeclared extra column `tag = 'y'`.
        let mut r2 = BTreeMap::new();
        r2.insert("id".to_string(), JsonValue::Int(2));
        r2.insert("ssn".to_string(), JsonValue::String("222-22-2222".to_string()));
        r2.insert("note".to_string(), JsonValue::String("n2".to_string()));
        r2.insert("tag".to_string(), JsonValue::String("y".to_string()));
        db.custom_tables()
            .insert_rows("t_extra", vec![r2])
            .expect("insert r2");
        db.custom_tables().flush_table("t_extra").expect("flush 2");

        // Unflushed memtable row carrying undeclared extra column `tag = 'z'` (flushed by SHRED
        // into segment 3 before OPTIMIZE TABLE FINAL merges all three segments).
        let mut r3 = BTreeMap::new();
        r3.insert("id".to_string(), JsonValue::Int(3));
        r3.insert("ssn".to_string(), JsonValue::String("333-33-3333".to_string()));
        r3.insert("note".to_string(), JsonValue::String("n3".to_string()));
        r3.insert("tag".to_string(), JsonValue::String("z".to_string()));
        db.custom_tables()
            .insert_rows("t_extra", vec![r3])
            .expect("insert r3");

        // Shred key 'pii', then run OPTIMIZE TABLE FINAL so compaction reads all segments under
        // the retired-column projection while preserving EXTRA_COL_ID.
        db.query("SHRED ENCRYPTION KEY 'pii'").expect("shred pii");

        db.query("OPTIMIZE TABLE t_extra FINAL")
            .expect("OPTIMIZE TABLE FINAL after SHRED must succeed");

        // Promote the undeclared `tag` column via ALTER TABLE ADD COLUMN and verify every row
        // survived compaction intact while the shredded `ssn` column still fails closed.
        db.query("ALTER TABLE t_extra ADD COLUMN tag String")
            .expect("add column tag");
        let res = db
            .query("SELECT id, note, tag FROM t_extra ORDER BY id")
            .expect("select surviving columns");
        assert_eq!(
            res.rows,
            vec![
                vec![
                    JsonValue::Int(1),
                    JsonValue::String("n1".to_string()),
                    JsonValue::String("x".to_string()),
                ],
                vec![
                    JsonValue::Int(2),
                    JsonValue::String("n2".to_string()),
                    JsonValue::String("y".to_string()),
                ],
                vec![
                    JsonValue::Int(3),
                    JsonValue::String("n3".to_string()),
                    JsonValue::String("z".to_string()),
                ],
            ],
            "undeclared __extra column `tag` must survive projected compaction after SHRED"
        );
        let ssn_err = db
            .query("SELECT ssn FROM t_extra")
            .expect_err("shredded column must still fail closed");
        assert!(
            matches!(ssn_err, trajectdb::error::DbError::PermissionDenied(_)),
            "expected PermissionDenied for shredded column, got {ssn_err:?}"
        );
    }

    // Reopen and verify the compacted segment persisted `tag` durably on disk.
    {
        let db = open_db();
        let res = db
            .query("SELECT id, note, tag FROM t_extra ORDER BY id")
            .expect("select after reopen");
        assert_eq!(res.rows.len(), 3);
        assert_eq!(res.rows[0][2].as_str(), Some("x"));
        assert_eq!(res.rows[1][2].as_str(), Some("y"));
        assert_eq!(res.rows[2][2].as_str(), Some("z"));
        assert!(db.query("SELECT ssn FROM t_extra").is_err());
    }
}


#[test]
fn coordinator_hides_scan_counters() {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir0 = TempDirGuard::new("coord_scan_counters_s0");
    let dir1 = TempDirGuard::new("coord_scan_counters_s1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).expect("open s1");

    let seed_shard = |db: &TrajectDb, tag: u8| {
        let mut sp_acme = Span::from_json(
            &json::parse(&format!(
                r#"{{"trace_id":"{0:02x}000000000000000000000000000001","span_id":"{0:02x}00000000000001","name":"a","user_id":"acme@acme.test","attributes":{{"project_id":"acme"}}}}"#,
                tag
            ))
            .unwrap(),
        )
        .unwrap();
        sp_acme.cost_usd = 1.0;
        let mut sp_globex = Span::from_json(
            &json::parse(&format!(
                r#"{{"trace_id":"{0:02x}000000000000000000000000000002","span_id":"{0:02x}00000000000002","name":"g","user_id":"alice@globex.com","attributes":{{"project_id":"globex"}}}}"#,
                tag
            ))
            .unwrap(),
        )
        .unwrap();
        sp_globex.cost_usd = 9.0;
        db.ingest_spans(vec![sp_acme, sp_globex]).unwrap();
        db.flush().unwrap();

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'sk-su'").unwrap();
        for sql in [
            "CREATE ROLE tenant_reader API_KEY 'sk-acme'",
            "GRANT SELECT ON * TO tenant_reader",
            "CREATE POLICY tenant_spans ON spans FOR tenant_reader USING (project_id = 'acme')",
        ] {
            db.query_as_role(sql, Some("owner_su")).unwrap();
        }
        db.create_role(RoleDef {
            role_name: "ops".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some("sk-ops".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    };
    seed_shard(&db0, 0x11);
    seed_shard(&db1, 0x22);

    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn s1");
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_query_cache(true);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coord");
    let coord_addr = coord.addr.to_string();

    let present = "SELECT count(*) FROM spans WHERE user_id = 'alice@globex.com'";
    let absent = "SELECT count(*) FROM spans WHERE user_id = 'nobody@x.test'";

    // Warm coordinator cache with superuser first so scoped role verifies cache isolation too.
    let (st_warm, body_warm) = sql_http(&coord_addr, present, &[("X-API-Key", "sk-su")]);
    assert_eq!(st_warm, 200, "coord warm failed: {body_warm}");
    assert_eq!(
        json::parse(&body_warm)
            .unwrap()
            .get("segments_scanned")
            .and_then(JsonValue::as_i64),
        Some(2),
        "coord warm scanned: {body_warm}"
    );

    // Policy-bound role sees 0/0 from coordinator on both queries (first run and cached repeat).
    for (label, sql) in [
        ("present", present),
        ("present repeat", present),
        ("absent", absent),
        ("absent repeat", absent),
    ] {
        let (st, body) = sql_http(&coord_addr, sql, &[("X-API-Key", "sk-acme")]);
        assert_eq!(st, 200, "coord {label} failed: {body}");
        let v = json::parse(&body).expect("parse coord json");
        let cnt = v
            .get("rows")
            .and_then(JsonValue::as_array)
            .and_then(|r| r.first())
            .and_then(JsonValue::as_object)
            .and_then(|o| o.values().next())
            .and_then(JsonValue::as_i64);
        assert_eq!(cnt, Some(0), "coord {label} count: {body}");
        assert_eq!(
            v.get("segments_scanned").and_then(JsonValue::as_i64),
            Some(0),
            "coord {label} scanned: {body}"
        );
        assert_eq!(
            v.get("segments_pruned").and_then(JsonValue::as_i64),
            Some(0),
            "coord {label} pruned: {body}"
        );
    }

    // Positive controls: superuser and unscoped admin still receive summed shard counters (2, then 0).
    for (label, key) in [("owner_su", "sk-su"), ("ops", "sk-ops")] {
        let (st_p, body_p) = sql_http(&coord_addr, present, &[("X-API-Key", key)]);
        assert_eq!(st_p, 200, "{label} present: {body_p}");
        let vp = json::parse(&body_p).unwrap();
        assert_eq!(
            vp.get("segments_scanned").and_then(JsonValue::as_i64),
            Some(2),
            "{label} present scanned: {body_p}"
        );

        let (st_a, body_a) = sql_http(&coord_addr, absent, &[("X-API-Key", key)]);
        assert_eq!(st_a, 200, "{label} absent: {body_a}");
        let va = json::parse(&body_a).unwrap();
        assert_eq!(
            va.get("segments_scanned").and_then(JsonValue::as_i64),
            Some(0),
            "{label} absent scanned: {body_a}"
        );
    }

    coord.stop();
    srv0.stop();
    srv1.stop();
}
