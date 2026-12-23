//! End-to-End Petabyte-Scale & Enterprise Security Hardening Suite (v0.8.0):
//! 1. Tenant Write-Scope Isolation (`validate_span_write_scope` + `ingest_spans_as_role`),
//!    Duplicate `CREATE ROLE` Reject + Real SIEM Audit Actor, Per-Thread `SET ROLE` Isolation,
//!    and Concurrent Per-Caller Export Snapshots (`export_hydrated_spans_page_for`).
//! 2. O(1) Lock-Free `AuthLookupCache` + Off-Lock 3-Phase S3 Flush Under Heavy Contention,
//!    Immediate Cache Invalidation on Security Mutations, and Zero-PBKDF2 Key Verification.
//! 3. Batched 64 MiB `.tpak` + `.tidx` Merkle S3 Upload (PUT Count Proof `<= 5` for 500 Chunks),
//!    Stateless Byte-Range Recovery + Legacy `.blk` Fallback, and Checkpointed `checkpoint.meta`
//!    Fast Boot (`replayed_log_bytes == 0` + Tail-Only Replay).
//! 4. Bounded `max_mmap_segments = 4` Cap Across 16 `.tseg` Segments (Zero-mmap `pread` Fallback)
//!    + Wired `LazySegmentCatalog` (`catalog.zidx`) Across Live Flush & Cold Restart.
//! 5. P0-A `--api-keys-file` Node Restart & Key Rotation (proves `trajectdb serve --api-keys-file`
//!    restarts cleanly via `create_role_or_replace`, preserves SQL `GRANT`s, rotates keys, and
//!    keeps SQL `CREATE ROLE` duplicate rejection strict!).
//! 6. P0-B Version-Aware LWW Span Ingest & Dedup (`ingest_spans_lww` + `ingest_spans_dedup`:
//!    `_version`/`_peerdb_version` conflict resolution within batch & across memtable + `.tseg`,
//!    `is_deleted`/`_peerdb_is_deleted` tombstones via `.tdv`/memtable flush surviving restart!).
//! 7. P1 Score Write-Scope RLS (`validate_score_write_scope`, `validate_score_json_write_scope`,
//!    `ingest_scores_as_role`, `ingest_score_json_as_role`) & `is_deleted`/`_peerdb_is_deleted`
//!    Score Tombstones in `EvalLsmStore` surviving restart!

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::lz4;
use trajectdb::crypto::blake3::Blake3Hasher;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, HttpAuthFailure, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v08_hardening_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_span(name: &str, user_id: &str, project_id: Option<&str>, start_ns: u64) -> Span {
    let mut attributes = BTreeMap::new();
    if let Some(pid) = project_id {
        attributes.insert("project_id".to_string(), JsonValue::String(pid.to_string()));
    }
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 500_000,
        user_id: user_id.to_string(),
        model: "claude-4-sonnet".to_string(),
        provider: "anthropic".to_string(),
        agent_name: "hardening-agent".to_string(),
        status: SpanStatus::Ok,
        input_tokens: 120,
        output_tokens: 45,
        cost_usd: 0.002,
        output_text: format!("output-for-{name}"),
        attributes,
        ..Span::default()
    }
}

/// Instrumented `ObjectStore` counting every PUT / GET / range-GET and supporting optional
/// artificial PUT latency + in-flight signal to prove S3 uploads execute OFF the DB write lock!
struct InstrumentedObjectStore {
    inner: InMemoryObjectStore,
    put_count: AtomicUsize,
    get_count: AtomicUsize,
    get_range_count: AtomicUsize,
    put_keys: Mutex<Vec<String>>,
    put_delay: Duration,
    put_in_flight: AtomicBool,
    put_started_once: AtomicBool,
}

impl InstrumentedObjectStore {
    fn new(put_delay: Duration) -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            put_count: AtomicUsize::new(0),
            get_count: AtomicUsize::new(0),
            get_range_count: AtomicUsize::new(0),
            put_keys: Mutex::new(Vec::new()),
            put_delay,
            put_in_flight: AtomicBool::new(false),
            put_started_once: AtomicBool::new(false),
        }
    }

    fn puts(&self) -> usize {
        self.put_count.load(Ordering::SeqCst)
    }

    fn range_gets(&self) -> usize {
        self.get_range_count.load(Ordering::SeqCst)
    }

    fn recorded_put_keys(&self) -> Vec<String> {
        self.put_keys.lock().unwrap().clone()
    }
}

impl ObjectStore for InstrumentedObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.put_in_flight.store(true, Ordering::SeqCst);
        self.put_started_once.store(true, Ordering::SeqCst);
        if !self.put_delay.is_zero() {
            thread::sleep(self.put_delay);
        }
        self.put_count.fetch_add(1, Ordering::SeqCst);
        self.put_keys.lock().unwrap().push(key.to_string());
        let res = self.inner.put(key, data);
        self.put_in_flight.store(false, Ordering::SeqCst);
        res
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.put_count.fetch_add(1, Ordering::SeqCst);
        self.put_keys.lock().unwrap().push(key.to_string());
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.get_count.fetch_add(1, Ordering::SeqCst);
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.get_range_count.fetch_add(1, Ordering::SeqCst);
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

/// Test 1 — Tenant Write-Scope Isolation + Duplicate `CREATE ROLE` Reject + Real SIEM Audit Actor
/// + Per-Thread `SET ROLE` Isolation + Concurrent Per-Caller Export Snapshots!
#[test]
fn test_1_tenant_write_scope_duplicate_role_reject_and_per_thread_set_role() {
    let dir = temp_dir("test1_security");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_root_v08".to_string()];
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Create Tenant A & Tenant B with real SIEM audit actor `"secops_alice"` (not hardcoded `"admin"`)!
    db.create_role_as_actor(
        RoleDef {
            role_name: "tenant_a".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_tenant_a_orig".into()),
            created_ns: now_unix_nanos(),
        },
        "secops_alice",
    )
    .unwrap();
    db.create_policy_as_actor(
        RlsPolicy {
            policy_name: "rls_tenant_a".into(),
            table_name: "spans".into(),
            role_name: "tenant_a".into(),
            filter_column: "project_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        },
        "secops_alice",
    )
    .unwrap();

    db.create_role_as_actor(
        RoleDef {
            role_name: "tenant_b".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_tenant_b_orig".into()),
            created_ns: now_unix_nanos(),
        },
        "secops_bob",
    )
    .unwrap();
    db.create_policy_as_actor(
        RlsPolicy {
            policy_name: "rls_tenant_b".into(),
            table_name: "*".into(),
            role_name: "tenant_b".into(),
            filter_column: "project_id".into(),
            filter_value: "tenant_b".into(),
            created_ns: now_unix_nanos(),
        },
        "secops_bob",
    )
    .unwrap();

    // Verify SIEM audit log captured real actors (`secops_alice` / `secops_bob`)!
    let audit_entries = db.audit_logger().query_logs(20, None).unwrap();
    assert!(
        audit_entries
            .iter()
            .any(|e| e.actor == "secops_alice" && e.resource == "create_role:tenant_a"),
        "SIEM audit MUST record real actor 'secops_alice', got: {audit_entries:?}"
    );
    assert!(
        audit_entries
            .iter()
            .any(|e| e.actor == "secops_bob" && e.resource.contains("create_policy:rls_tenant_b")),
        "SIEM audit MUST record real actor 'secops_bob'"
    );

    // 2. Duplicate `CREATE ROLE` MUST fail cleanly (both embedded API and SQL!) without overwriting key/privileges!
    let dup_err = db
        .create_role(RoleDef {
            role_name: "tenant_a".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::new(),
            api_key: Some("hijacked_key".into()),
            created_ns: now_unix_nanos(),
        })
        .expect_err("duplicate create_role MUST fail");
    assert!(
        matches!(dup_err, DbError::InvalidArgument(_))
            && dup_err.to_string().contains("already exists"),
        "expected AlreadyExists InvalidArgument error, got: {dup_err}"
    );
    assert!(
        db.query("CREATE ROLE tenant_a SUPERUSER API_KEY 'hijacked_sql_key'")
            .is_err(),
        "duplicate SQL CREATE ROLE MUST fail"
    );
    // Original credentials & least-privilege role MUST remain 100% intact!
    let orig_principal = db.authenticate_http_bearer(Some("key_tenant_a_orig")).unwrap();
    assert!(!orig_principal.is_admin);
    assert_eq!(orig_principal.resolved_role.as_deref(), Some("tenant_a"));
    assert!(db.authenticate_http_bearer(Some("hijacked_key")).is_err());

    // 3. Tenant Write-Scope Isolation (`validate_span_write_scope` + `ingest_spans_as_role`):
    let base_ns = 1_750_000_000_000_000_000u64;
    // 3a. Cross-tenant span write (`project_id = 'tenant_b'` by `tenant_a`) -> PermissionDenied!
    let mut bad_batch = vec![
        make_span("valid_untagged", "u1", None, base_ns),
        make_span("spoofed_b", "u1", Some("tenant_b"), base_ns + 1_000),
    ];
    let reject = db
        .validate_span_write_scope(&mut bad_batch, Some("tenant_a"))
        .expect_err("Tenant A writing project_id='tenant_b' MUST be rejected");
    assert!(
        matches!(reject, DbError::PermissionDenied(_))
            && reject.to_string().contains("cross-tenant span write rejected"),
        "expected PermissionDenied('cross-tenant span write rejected'), got: {reject}"
    );
    // Pass-1 atomicity: rejected batch MUST NOT even stamp the first span!
    assert!(
        !bad_batch[0].attributes.contains_key("project_id"),
        "rejected batch must not half-mutate earlier spans"
    );

    // Case-spoofing bypass attempt (`Project_ID = 'tenant_b'`) MUST ALSO be rejected!
    let mut case_spoof = make_span("case_spoof", "u1", None, base_ns + 2_000);
    case_spoof.attributes.insert(
        "Project_ID".to_string(),
        JsonValue::String("tenant_b".to_string()),
    );
    assert!(matches!(
        db.ingest_spans_as_role(vec![case_spoof], Some("tenant_a")),
        Err(DbError::PermissionDenied(_))
    ));

    // 3b. Untagged span written by `tenant_a` -> auto-stamped `project_id = 'tenant_a'` and ingested!
    let untagged_a = make_span("untagged_from_a", "alice", None, base_ns + 3_000);
    let written_a = db
        .ingest_spans_as_role(vec![untagged_a], Some("tenant_a"))
        .unwrap();
    assert_eq!(written_a, 1);

    // Explicitly tagged span written by `tenant_b` -> accepted!
    let tagged_b = make_span("tagged_from_b", "bob", Some("tenant_b"), base_ns + 4_000);
    let written_b = db
        .ingest_spans_as_role(vec![tagged_b], Some("tenant_b"))
        .unwrap();
    assert_eq!(written_b, 1);

    // Verify Tenant A sees ONLY its auto-stamped span and Tenant B sees ONLY its span!
    let q_a = db
        .query_as_role("SELECT name, attributes->'project_id' FROM spans", Some("tenant_a"))
        .unwrap();
    assert_eq!(q_a.rows.len(), 1);
    assert_eq!(q_a.rows[0][0].as_str(), Some("untagged_from_a"));
    assert_eq!(q_a.rows[0][1].as_str(), Some("tenant_a"));

    let q_b = db
        .query_as_role("SELECT name, attributes->'project_id' FROM spans", Some("tenant_b"))
        .unwrap();
    assert_eq!(q_b.rows.len(), 1);
    assert_eq!(q_b.rows[0][0].as_str(), Some("tagged_from_b"));
    assert_eq!(q_b.rows[0][1].as_str(), Some("tenant_b"));

    // 4. Per-Thread `SET ROLE` Isolation: Thread 1 sets `SET ROLE 'tenant_a'`; concurrent Thread 2
    //    MUST NOT see Thread 1's role and STILL sees all 2 spans!
    let barrier = Arc::new(Barrier::new(2));
    let db_t1 = db.clone();
    let b1 = barrier.clone();
    let h1 = thread::spawn(move || {
        db_t1.query("SET ROLE 'tenant_a'").unwrap();
        assert_eq!(db_t1.active_thread_role().as_deref(), Some("tenant_a"));
        b1.wait();
        let qr = db_t1.query("SELECT name FROM spans").unwrap();
        assert_eq!(qr.rows.len(), 1, "Thread 1 under SET ROLE 'tenant_a' must see 1 span");
        assert_eq!(qr.rows[0][0].as_str(), Some("untagged_from_a"));
        // Stateless `query_as_role(sql, None)` MUST NOT inherit Thread 1's thread-local SET ROLE!
        let admin_qr = db_t1.query_as_role("SELECT name FROM spans", None).unwrap();
        assert_eq!(
            admin_qr.rows.len(),
            2,
            "explicit query_as_role(..., None) must stay isolated from thread-local SET ROLE"
        );
        b1.wait();
        db_t1.set_role(None).unwrap();
        assert_eq!(db_t1.active_thread_role(), None);
    });

    let db_t2 = db.clone();
    let b2 = barrier.clone();
    let h2 = thread::spawn(move || {
        b2.wait();
        // While Thread 1 has active `SET ROLE 'tenant_a'`, Thread 2 MUST remain unaffected!
        assert_eq!(
            db_t2.active_thread_role(),
            None,
            "Thread 1's SET ROLE MUST NOT leak onto concurrent Thread 2!"
        );
        let qr = db_t2.query("SELECT name FROM spans").unwrap();
        assert_eq!(
            qr.rows.len(),
            2,
            "Thread 2 MUST still see all 2 spans while Thread 1 is in SET ROLE 'tenant_a'!"
        );
        b2.wait();
    });
    h1.join().unwrap();
    h2.join().unwrap();

    // 5. Concurrent Per-Caller Export Snapshots (`export_hydrated_spans_page_for`):
    //    Exporter A starts pagination (2 spans pinned), new spans are ingested & flushed,
    //    Exporter B starts its own pagination (4 spans pinned) -> Exporter A's page 2 STILL sees
    //    its exact original 2-span snapshot without being stomped by Exporter B!
    let exp_a_p0 = db.export_hydrated_spans_page_for("exp_a", 0, 1).unwrap();
    assert_eq!(exp_a_p0.len(), 1);
    db.ingest_spans(vec![
        make_span("post_exp_a_1", "u3", Some("tenant_a"), base_ns + 5_000),
        make_span("post_exp_a_2", "u4", Some("tenant_b"), base_ns + 6_000),
    ])
    .unwrap();
    db.flush().unwrap();

    // Exporter B pins its own 4-span snapshot concurrently
    let exp_b_p0 = db.export_hydrated_spans_page_for("exp_b", 0, 2).unwrap();
    assert_eq!(exp_b_p0.len(), 2);

    // Exporter A continues from offset=1 -> MUST finish at exactly 2 total spans (not stomped by Exporter B!)
    let exp_a_p1 = db.export_hydrated_spans_page_for("exp_a", 1, 1).unwrap();
    let exp_a_p2 = db.export_hydrated_spans_page_for("exp_a", 2, 1).unwrap();
    assert_eq!(exp_a_p1.len(), 1);
    assert_eq!(exp_a_p2.len(), 0, "Exporter A snapshot must remain isolated at 2 spans");
    assert_ne!(exp_a_p0[0].span_id, exp_a_p1[0].span_id);

    // Exporter B continues from offset=2 -> sees all 4 spans in its own snapshot!
    let exp_b_p1 = db.export_hydrated_spans_page_for("exp_b", 2, 2).unwrap();
    let exp_b_p2 = db.export_hydrated_spans_page_for("exp_b", 4, 2).unwrap();
    assert_eq!(exp_b_p1.len(), 2);
    assert_eq!(exp_b_p2.len(), 0);

    let _ = fs::remove_dir_all(&dir);
}

/// Test 2 — Lock-Free O(1) Auth Cache + Off-Lock S3 Flush Under Heavy Write/Flush Contention
/// + Immediate Cache Invalidation on Role/Policy/Key Changes + Zero-PBKDF2 Key Verification!
#[test]
fn test_2_lock_free_o1_auth_cache_under_heavy_write_flush_contention() {
    let dir = temp_dir("test2_auth_cache");
    let slow_s3 = Arc::new(InstrumentedObjectStore::new(Duration::from_millis(60)));
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["static_admin_v08".to_string()];
    cfg.cold_store = Some(slow_s3.clone());
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "v08-auth-offlock".to_string();
    let db = TrajectDb::open(cfg).unwrap();

    // Populate 64 RBAC roles + policies so linear scan / PBKDF2 would be painfully slow
    for i in 0..64u32 {
        let rname = format!("svc_role_{i:03}");
        let key = format!("sk_service_secret_{i:03}");
        db.create_role(RoleDef {
            role_name: rname.clone(),
            is_superuser: false,
            can_write: i % 2 == 0,
            can_admin: false,
            allowed_tables: HashSet::new(),
            api_key: Some(key),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{i:03}"),
            table_name: "spans".into(),
            role_name: rname,
            filter_column: "project_id".into(),
            filter_value: format!("proj_{i:03}"),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    // Verify `RoleDef::matches_api_key` on an unhashed plaintext key NEVER invokes 4096-round PBKDF2!
    let plaintext_role = RoleDef {
        role_name: "plaintext_legacy".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::new(),
        api_key: Some("plain_fast_key_v08".into()),
        created_ns: 0,
    };
    let t_plain = Instant::now();
    for _ in 0..200 {
        assert!(plaintext_role.matches_api_key("plain_fast_key_v08"));
        assert!(!plaintext_role.matches_api_key("wrong_key"));
    }
    assert!(
        t_plain.elapsed() < Duration::from_millis(100),
        "400 matches_api_key calls took {:?} — PBKDF2 must NEVER run on auth path!",
        t_plain.elapsed()
    );

    // Seed spans to flush onto the slow S3 mock (60ms per PUT -> flush takes ~240ms+ in Phase 2!)
    let base_ns = 1_751_000_000_000_000_000u64;
    let spans: Vec<Span> = (0..120u64)
        .map(|i| make_span(&format!("contend_{i}"), "u_hot", Some("proj_042"), base_ns + i * 1_000))
        .collect();
    db.ingest_spans(spans).unwrap();

    // Launch background heavy S3 flush!
    let db_flush = db.clone();
    let flush_thread = thread::spawn(move || {
        db_flush.flush().unwrap();
    });

    // Wait until Phase 2 S3 PUT is actively in flight (sleeping inside `InstrumentedObjectStore::put`)!
    let wait_start = Instant::now();
    while !slow_s3.put_started_once.load(Ordering::SeqCst) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "timed out waiting for S3 flush PUT to start"
        );
        thread::sleep(Duration::from_millis(1));
    }

    // While S3 PUT is actively sleeping, execute 200 O(1) lock-free authentications AND a live SELECT!
    // If S3 uploads still held `DbInner::write()`, BOTH the SELECT and old lock-taking auth would stall > 60ms!
    let t_auth = Instant::now();
    for _ in 0..200 {
        let p = db
            .authenticate_http_bearer(Some("sk_service_secret_042"))
            .unwrap();
        assert_eq!(p.resolved_role.as_deref(), Some("svc_role_042"));
        assert!(p.can_write);
        assert_eq!(p.tenant_scopes, vec!["rls:project_id=proj_042".to_string()]);
        assert!(db.is_api_key_authorized(Some("static_admin_v08")));
        assert!(!db.is_admin_authorized(Some("sk_service_secret_042")));
    }
    let auth_elapsed = t_auth.elapsed();
    assert!(
        auth_elapsed < Duration::from_millis(40),
        "200 lock-free O(1) auth lookups during active slow S3 flush took {:?} (must be <40ms, zero DB lock stall!)",
        auth_elapsed
    );

    // Also prove concurrent reader query runs WITHOUT stalling on S3 PUT latency!
    let t_query = Instant::now();
    let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let q_elapsed = t_query.elapsed();
    assert_eq!(qr.rows[0][0].as_i64(), Some(120));
    assert!(
        q_elapsed < Duration::from_millis(45),
        "SELECT during slow 60ms/PUT S3 upload took {:?} — S3 uploads MUST be OFF the global DB write lock!",
        q_elapsed
    );

    flush_thread.join().unwrap();

    // Verify IMMEDIATE atomic invalidation of `auth_cache` on every security mutation!
    // 1. Revoke write privilege -> immediate reflection
    db.revoke_role_table("svc_role_042", "*", true).unwrap();
    let p_ro = db
        .authenticate_http_bearer(Some("sk_service_secret_042"))
        .unwrap();
    assert!(!p_ro.can_write, "auth_cache must immediately reflect revoke");
    assert!(!db.is_write_authorized(Some("sk_service_secret_042")));

    // 2. Grant write privilege -> immediate reflection
    db.grant_role_table("svc_role_042", "spans", true).unwrap();
    assert!(db.is_write_authorized(Some("sk_service_secret_042")));

    // 3. Drop RLS policy -> tenant_scopes immediately updated
    db.drop_policy("pol_042").unwrap();
    let p_nopol = db
        .authenticate_http_bearer(Some("sk_service_secret_042"))
        .unwrap();
    assert_eq!(p_nopol.tenant_scopes, vec!["role:svc_role_042".to_string()]);

    // 4. Rotate role API key -> old key immediately denied (401), new key immediately accepted!
    db.set_role_api_key("svc_role_042", Some("sk_rotated_042"))
        .unwrap();
    assert!(matches!(
        db.authenticate_http_bearer(Some("sk_service_secret_042")),
        Err(HttpAuthFailure::Unauthorized(_))
    ));
    let p_rot = db
        .authenticate_http_bearer(Some("sk_rotated_042"))
        .unwrap();
    assert_eq!(p_rot.resolved_role.as_deref(), Some("svc_role_042"));

    // 5. Drop role -> immediately denied (401)!
    db.drop_role("svc_role_042").unwrap();
    assert!(matches!(
        db.authenticate_http_bearer(Some("sk_rotated_042")),
        Err(HttpAuthFailure::Unauthorized(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// Test 3 — Batched `.tpak` Merkle S3 Upload (PUT Count Proof `<= 5` for 500 Chunks)
/// + Stateless Remote Range-Read Recovery + Legacy `.blk` Fallback + Checkpointed Fast Boot!
#[test]
fn test_3_batched_tpak_merkle_s3_upload_and_checkpointed_fast_boot() {
    let dir = temp_dir("test3_merkle_tpak");
    let stateless_dir = temp_dir("test3_merkle_stateless");
    let counting_store = Arc::new(InstrumentedObjectStore::new(Duration::ZERO));
    let prefix = "v08-merkle-packs";

    let mut chunks: Vec<(Hash256, Vec<u8>)> = Vec::with_capacity(500);
    let dag_head: Hash256;
    let dag_messages: Vec<ChatMessage>;

    {
        let mut store = MerkleDagStore::open_with_max_ram_index_entries(&dir, None, 128).unwrap();
        store.attach_remote_store(counting_store.clone(), prefix);

        // 1. Ingest 500 unique chunks + a 10-turn conversation Merkle-DAG chain!
        for i in 0..500u32 {
            let payload = format!(
                "v08-batched-merkle-chunk-{i:04}-{}",
                "payload_segment_data_".repeat((i % 8 + 2) as usize)
            )
            .into_bytes();
            let h = store.intern_blob(&payload).unwrap();
            chunks.push((h, payload));
        }

        let msgs: Vec<ChatMessage> = (0..10u32)
            .map(|t| {
                ChatMessage::new(
                    if t % 2 == 0 { "user" } else { "assistant" },
                    format!("batched-tpak-turn-{t}: deterministic prompt history content"),
                )
            })
            .collect();
        let (head, depth) = store.intern_messages(&msgs).unwrap();
        assert_eq!(depth, 10);
        dag_head = head.unwrap();
        dag_messages = msgs;

        // Publish all 500+ unique chunks & 10 DAG nodes to ObjectStore in batched `.tpak` + `.tidx`!
        store.publish_remote_packs().unwrap();

        let put_count = counting_store.puts();
        let put_keys = counting_store.recorded_put_keys();
        assert!(
            put_count <= 5,
            "500 unique chunks + 10 DAG nodes MUST batch into <= 5 S3 PUTs (not 510!), got {put_count}: {put_keys:?}"
        );
        assert!(
            put_keys.iter().any(|k| k.ends_with(".tpak")),
            "expected batched .tpak key, got: {put_keys:?}"
        );
        assert!(
            put_keys.iter().any(|k| k.ends_with(".tidx")),
            "expected companion .tidx pack index key, got: {put_keys:?}"
        );

        // 2. Force-spill hot RAM index to 64-partition `DiskHashIndex`, persisting `checkpoint.meta`!
        store.spill_ram_index_to_disk().unwrap();
        assert_eq!(store.ram_index_entries(), 0);
        assert!(store.disk_index_entries() >= 510);
        assert!(
            dir.join("merkle_idx").join("checkpoint.meta").exists(),
            "spill_ram_index_to_disk MUST atomically persist merkle_idx/checkpoint.meta"
        );
    }

    // 3. Stateless remote reader (ZERO local packfiles!) recovers 100% of 500 chunks + 10-turn DAG
    //    directly from batched `.tpak` via byte-range GETs AND falls back cleanly to legacy `.blk`!
    {
        let mut stateless = MerkleDagStore::open(&stateless_dir).unwrap();
        stateless.attach_remote_store(counting_store.clone(), prefix);

        for (i, (h, expected)) in chunks.iter().enumerate() {
            let got = stateless.read_blob(*h).unwrap();
            assert_eq!(&got, expected, "stateless .tpak range-read mismatch at chunk {i}");
        }
        let rec_msgs = stateless.reconstruct_messages(dag_head).unwrap();
        assert_eq!(rec_msgs.len(), dag_messages.len());
        for (a, b) in rec_msgs.iter().zip(dag_messages.iter()) {
            assert_eq!(a.role, b.role);
            assert_eq!(a.content, b.content);
        }
        assert!(
            counting_store.range_gets() >= 500,
            "stateless reader should fetch individual chunks from .tpak via get_range"
        );

        // Backwards-compatibility proof: hand-craft a legacy per-chunk `{prefix}/chunks/{h}.blk`
        // directly in ObjectStore and prove stateless reader decodes it seamlessly!
        let legacy_raw = b"legacy-v07-per-chunk-s3-object-payload-backwards-compat".to_vec();
        let mut hh = Blake3Hasher::new();
        hh.update(&[0x00]);
        hh.update(&legacy_raw);
        let legacy_hash = Hash256(hh.finalize());
        let legacy_comp = lz4::compress(&legacy_raw);
        let mut blk = Vec::with_capacity(44 + legacy_comp.len());
        blk.extend_from_slice(&legacy_hash.0);
        blk.extend_from_slice(&(legacy_raw.len() as u32).to_le_bytes());
        blk.extend_from_slice(&(legacy_comp.len() as u32).to_le_bytes());
        blk.extend_from_slice(&crc32c(&legacy_comp).to_le_bytes());
        blk.extend_from_slice(&legacy_comp);
        counting_store
            .put(&format!("{prefix}/chunks/{}.blk", legacy_hash.to_hex()), &blk)
            .unwrap();
        assert_eq!(stateless.read_blob(legacy_hash).unwrap(), legacy_raw);
    }

    // 4. Checkpointed Fast Boot Proof: reopen local `MerkleDagStore` -> `replayed_log_bytes() == 0`
    //    AND 100% chunk & DAG recovery!
    let mut extra_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
    {
        let mut reopened =
            MerkleDagStore::open_with_max_ram_index_entries(&dir, None, 128).unwrap();
        assert_eq!(
            reopened.replayed_log_bytes(),
            0,
            "checkpointed reopen MUST seek directly to checkpoint offset and replay 0 bytes!"
        );
        for (i, (h, expected)) in chunks.iter().enumerate() {
            let got = reopened.read_blob(*h).unwrap();
            assert_eq!(&got, expected, "post-checkpoint-boot chunk mismatch at {i}");
        }
        let rec_msgs = reopened.reconstruct_messages(dag_head).unwrap();
        assert_eq!(rec_msgs.len(), dag_messages.len());

        // Write 5 un-checkpointed tail chunks without spilling -> next reopen must replay ONLY the tiny tail!
        for j in 0..5u32 {
            let payload = format!("uncheckpointed-tail-chunk-{j}").into_bytes();
            let h = reopened.intern_blob(&payload).unwrap();
            extra_chunks.push((h, payload));
        }
        reopened.sync_local_only().unwrap();
    }

    {
        let reopened_tail =
            MerkleDagStore::open_with_max_ram_index_entries(&dir, None, 128).unwrap();
        let tail_bytes = reopened_tail.replayed_log_bytes();
        assert!(
            tail_bytes > 0 && tail_bytes < 2_048,
            "expected O(tail) replay of ONLY the 5 new chunks (< 2 KiB), got {tail_bytes} bytes"
        );
        for (h, expected) in chunks.iter().chain(extra_chunks.iter()) {
            assert_eq!(&reopened_tail.read_blob(*h).unwrap(), expected);
        }
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&stateless_dir);
}

/// Test 4 — Bounded `mmap` Cap (`max_mmap_segments = 4` Across 16 Segments)
/// + Wired `LazySegmentCatalog` (`catalog.zidx`) Across Live Flush & Cold Restart!
#[test]
fn test_4_bounded_mmap_cap_and_wired_lazy_segment_catalog() {
    let dir = temp_dir("test4_mmap_lazy_cat");
    let store_dir = temp_dir("test4_columnar_store_direct");
    let base_ns = 1_760_000_000_000_000_000u64;

    // 4A. End-to-End through `TrajectDb` with `max_mmap_segments = 4`, `max_cached_zonemaps = 4`!
    let mut expected_span_names: HashSet<String> = HashSet::with_capacity(320);
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.max_mmap_segments = 4;
        cfg.max_cached_zonemaps = 4;
        let db = TrajectDb::open(cfg).unwrap();

        // Flush 16 distinct `.tseg` segments (20 spans each = 320 spans total)!
        for seg_idx in 0..16u64 {
            let mut batch = Vec::with_capacity(20);
            for row in 0..20u64 {
                let name = format!("seg{seg_idx:02}_row{row:02}");
                let user = format!("user_seg_{seg_idx:02}");
                let proj = format!("proj_{:02}", seg_idx % 4);
                expected_span_names.insert(name.clone());
                batch.push(make_span(
                    &name,
                    &user,
                    Some(&proj),
                    base_ns + seg_idx * 10_000_000_000 + row * 1_000_000,
                ));
            }
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();

            assert!(
                db.active_mmap_segments() <= 4,
                "active_mmap_segments {} exceeded cap 4 after segment {}",
                db.active_mmap_segments(),
                seg_idx + 1
            );
        }

        assert_eq!(db.stats().unwrap().columnar_segments, 16);
        assert!(db.active_mmap_segments() <= 4);
        assert!(
            dir.join("segments").join("catalog.zidx").exists(),
            "wired LazySegmentCatalog MUST persist segments/catalog.zidx"
        );
        let (cat_segs, cat_cached, cat_max) = db
            .lazy_catalog_stats()
            .expect("lazy catalog must be active for unencrypted DB");
        assert_eq!(cat_segs, 16);
        assert!(cat_cached <= 4);
        assert_eq!(cat_max, 4);

        // Query ALL 16 segments (12 unmapped `pread` segments + 4 `mmap` segments) -> 100% exact spans!
        let all_qr = db.query("SELECT name FROM spans").unwrap();
        assert_eq!(all_qr.rows.len(), 320);
        let got_names: HashSet<String> = all_qr
            .rows
            .iter()
            .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
            .collect();
        assert_eq!(got_names, expected_span_names);

        // Spot-check oldest unmapped segment (seg 00) AND newest mmapped segment (seg 15)!
        let q_old = db
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'user_seg_00'")
            .unwrap();
        assert_eq!(q_old.rows[0][0].as_i64(), Some(20));
        let q_new = db
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'user_seg_15'")
            .unwrap();
        assert_eq!(q_new.rows[0][0].as_i64(), Some(20));
    }

    // 4B. Cold Restart Proof: reopen with `max_mmap_segments = 4`, `max_cached_zonemaps = 4`!
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.max_mmap_segments = 4;
        cfg.max_cached_zonemaps = 4;
        let db2 = TrajectDb::open(cfg).unwrap();
        assert_eq!(db2.stats().unwrap().columnar_segments, 16);
        assert!(
            db2.active_mmap_segments() <= 4,
            "post-restart active_mmap_segments {} exceeded cap 4",
            db2.active_mmap_segments()
        );
        let (cat_segs, cat_cached, cat_max) = db2.lazy_catalog_stats().unwrap();
        assert_eq!(cat_segs, 16);
        assert!(cat_cached <= 4);
        assert_eq!(cat_max, 4);

        let all_qr = db2.query("SELECT name FROM spans").unwrap();
        assert_eq!(all_qr.rows.len(), 320);
        let got_names: HashSet<String> = all_qr
            .rows
            .iter()
            .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
            .collect();
        assert_eq!(got_names, expected_span_names);
    }

    // 4C. Direct `ColumnarStore::open_with_lazy_catalog` verification across 16 segments!
    {
        let mut store = ColumnarStore::open_with_lazy_catalog(&store_dir, None, 4, 4).unwrap();
        for seg_idx in 0..16u64 {
            let spans: Vec<Span> = (0..10u64)
                .map(|r| {
                    make_span(
                        &format!("cs_{seg_idx:02}_{r:02}"),
                        &format!("u_{seg_idx:02}"),
                        Some("p0"),
                        base_ns + seg_idx * 1_000_000_000 + r * 1_000,
                    )
                })
                .collect();
            store
                .flush_spans(&spans, seg_idx * 10 + 1, (seg_idx + 1) * 10)
                .unwrap();
            assert!(store.active_mmap_count() <= 4);
        }
        assert_eq!(store.segments.len(), 16);
        assert!(store.active_mmap_count() <= 4);
        let cat = store.lazy_catalog().expect("lazy catalog wired");
        assert_eq!(cat.segment_count(), 16);
        assert!(cat.cached_zonemap_count() <= 4);

        // Zero-I/O 48-byte hot-header time-range pruning for segments [5..=8]
        let lo = base_ns + 4 * 1_000_000_000;
        let hi = base_ns + 7 * 1_000_000_000 + 9_000;
        let overlapping = store.segment_ids_overlapping_time(Some(lo), Some(hi));
        assert_eq!(overlapping, vec![5, 6, 7, 8]);

        // Page every zonemap through the bounded LRU (`<= 4`) and verify exact metadata
        for seg_id in 1..=16u64 {
            let zm = store.zonemap_for_segment(seg_id).unwrap().unwrap();
            assert_eq!(zm.segment_id, seg_id);
            assert_eq!(zm.row_count, 10);
            assert!(cat.cached_zonemap_count() <= 4);
        }
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn stop(&mut self) {
        if let Some(mut ch) = self.0.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn http_call(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_out))
}

fn wait_for_healthz(port: u16, child: &mut ChildGuard) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Some(ref mut ch) = child.0
            && let Ok(Some(exit_st)) = ch.try_wait()
        {
            panic!("trajectdb serve exited early with status {exit_st}");
        }
        if let Ok((200, _)) = http_call(port, "GET", "/healthz", None, "") {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for trajectdb serve on 127.0.0.1:{port}");
}

/// Test 5 — P0-A: Restarting `trajectdb serve --api-keys-file` on a persisted data directory
/// MUST succeed cleanly (via `create_role_or_replace`), preserve existing SQL `GRANT`s,
/// rotate changed keys, and STILL reject duplicate SQL `CREATE ROLE`!
#[test]
fn test_5_api_keys_file_restart_succeeds_and_rotates_keys() {
    let dir = temp_dir("test5_api_keys_restart");
    let data_dir = dir.join("data");
    let keys_path = dir.join("api_keys.txt");
    fs::write(
        &keys_path,
        "admin:sk_admin_boot1\ningestor:sk_ingest_boot1\nanalyst:sk_analyst_boot1\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // Boot #1: fresh data directory with `--api-keys-file`
    let port1 = free_loopback_port();
    let mut server1 = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{port1}"),
                "--api-keys-file",
                keys_path.to_str().unwrap(),
                "--workers",
                "4",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve boot #1"),
    ));
    wait_for_healthz(port1, &mut server1);

    // Admin query works, SQL REVOKE * + GRANT on analyst persists, and duplicate SQL `CREATE ROLE admin` fails!
    let (st_rev, _) = http_call(
        port1,
        "POST",
        "/api/v1/query",
        Some("sk_admin_boot1"),
        r#"{"query":"REVOKE SELECT ON * FROM analyst"}"#,
    )
    .unwrap();
    assert_eq!(st_rev, 200, "admin REVOKE * on boot #1 must succeed");
    let (st, _) = http_call(
        port1,
        "POST",
        "/api/v1/query",
        Some("sk_admin_boot1"),
        r#"{"query":"GRANT SELECT ON spans TO analyst"}"#,
    )
    .unwrap();
    assert_eq!(st, 200, "admin GRANT on boot #1 must succeed");

    let (dup_st, dup_body) = http_call(
        port1,
        "POST",
        "/api/v1/query",
        Some("sk_admin_boot1"),
        r#"{"query":"CREATE ROLE admin API_KEY 'hijack'"}"#,
    )
    .unwrap();
    assert_ne!(
        dup_st, 200,
        "SQL CREATE ROLE duplicate MUST remain strictly rejected (body={dup_body})"
    );
    assert!(
        dup_body.contains("already exists"),
        "expected 'already exists' error on SQL CREATE ROLE duplicate, got: {dup_body}"
    );

    // Stop boot #1 cleanly
    server1.stop();

    // Rotate admin key in `--api-keys-file` AND keep analyst/ingestor
    fs::write(
        &keys_path,
        "admin:sk_admin_boot2_rotated\ningestor:sk_ingest_boot1\nanalyst:sk_analyst_boot1\n",
    )
    .unwrap();

    // Boot #2: restart on the EXACT SAME persisted `--data` directory!
    // Before P0-A fix, this crashed immediately with `role 'admin' already exists`!
    let port2 = free_loopback_port();
    let mut server2 = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{port2}"),
                "--api-keys-file",
                keys_path.to_str().unwrap(),
                "--workers",
                "4",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve boot #2"),
    ));
    wait_for_healthz(port2, &mut server2);

    // Old admin key MUST be rejected (401); rotated admin key MUST succeed (200)!
    let (old_st, _) = http_call(
        port2,
        "POST",
        "/api/v1/query",
        Some("sk_admin_boot1"),
        r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
    )
    .unwrap();
    assert_eq!(old_st, 401, "old rotated-out admin key must be rejected");

    let (new_st, _) = http_call(
        port2,
        "POST",
        "/api/v1/query",
        Some("sk_admin_boot2_rotated"),
        r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
    )
    .unwrap();
    assert_eq!(new_st, 200, "rotated admin key must succeed on boot #2");

    // Analyst key still works AND preserved its `GRANT SELECT ON spans` table grant!
    let (an_st, _) = http_call(
        port2,
        "POST",
        "/api/v1/query",
        Some("sk_analyst_boot1"),
        r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
    )
    .unwrap();
    assert_eq!(an_st, 200, "analyst SELECT on spans must work after restart");

    let (an_deny, an_deny_body) = http_call(
        port2,
        "POST",
        "/api/v1/query",
        Some("sk_analyst_boot1"),
        r#"{"query":"SELECT COUNT(*) FROM scores"}"#,
    )
    .unwrap();
    assert!(
        an_deny == 403 || an_deny == 400,
        "preserved GRANT SELECT ON spans must still deny unscoped table 'scores', got HTTP {an_deny}: {an_deny_body}"
    );
    let deny_low = an_deny_body.to_ascii_lowercase();
    assert!(
        deny_low.contains("denied")
            || deny_low.contains("not granted")
            || deny_low.contains("permission")
            || deny_low.contains("access"),
        "expected permission denial message for unscoped table 'scores', got: {an_deny_body}"
    );

    server2.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// Test 6 — P0-B: Version-Aware LWW Span Ingest (`ingest_spans_lww`) & Dedup (`ingest_spans_dedup`):
/// verifies `_version` & `_peerdb_version` conflict resolution within batch, across memtable and
/// flushed `.tseg` segments, `is_deleted` & `_peerdb_is_deleted` tombstones (no resurrection on
/// restart!), out-of-order stale rejection, and resurrection at higher version!
#[test]
fn test_6_ingest_spans_lww_and_dedup_versions_and_tombstones() {
    let dir = temp_dir("test6_span_lww");
    let base_ns = 1_770_000_000_000_000_000u64;

    let make_ver_span = |tid: TraceId,
                         sid: SpanId,
                         name: &str,
                         ver_key: &str,
                         ver: u64,
                         del_key: Option<(&str, JsonValue)>|
     -> Span {
        let mut sp = make_span(name, "u_lww", Some("proj_lww"), base_ns + ver * 1_000);
        sp.trace_id = tid;
        sp.span_id = sid;
        sp.output_text = format!("{name}_v{ver}");
        sp.attributes
            .insert(ver_key.to_string(), JsonValue::Int(ver as i64));
        if let Some((dk, dv)) = del_key {
            sp.attributes.insert(dk.to_string(), dv);
        }
        sp
    };

    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let s2 = SpanId::new_random();
    let s3 = SpanId::new_random();
    let s4 = SpanId::new_random();

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        // 1. Within-batch out-of-order resolution: [v2, v1] for s1 (`_version`) and [v5, v2] for s2 (`_peerdb_version`)
        let applied = db
            .ingest_spans_lww(vec![
                make_ver_span(t1, s1, "s1_new", "_version", 2, None),
                make_ver_span(t1, s1, "s1_old", "_version", 1, None),
                make_ver_span(t1, s2, "s2_peerdb_new", "_peerdb_version", 5, None),
                make_ver_span(t1, s2, "s2_peerdb_old", "_peerdb_version", 2, None),
            ])
            .unwrap();
        assert_eq!(applied, 2);

        let qr = db
            .query("SELECT name, output_text FROM spans ORDER BY name")
            .unwrap();
        assert_eq!(qr.rows.len(), 2);
        assert_eq!(qr.rows[0][0].as_str(), Some("s1_new"));
        assert_eq!(qr.rows[1][0].as_str(), Some("s2_peerdb_new"));

        // 2a. Strictly stale update (v1 < v2) -> 0 applied, existing v2 row intact.
        let stale_applied = db
            .ingest_spans_lww(vec![make_ver_span(t1, s1, "s1_stale", "_version", 1, None)])
            .unwrap();
        assert_eq!(stale_applied, 0);

        // 2b. Equal-version live rewrite (v2 == v2) beats earlier live row (later-write-wins via
        // `lww_winner_replaces`), while stale v1 in the same batch is dropped -> 1 applied.
        let eq_ver_applied = db
            .ingest_spans_lww(vec![
                make_ver_span(t1, s1, "s1_replay", "_version", 2, None),
                make_ver_span(t1, s1, "s1_stale", "_version", 1, None),
            ])
            .unwrap();
        assert_eq!(eq_ver_applied, 1);
        let qr_eq = db
            .query("SELECT name FROM spans WHERE name = 's1_replay'")
            .unwrap();
        assert_eq!(qr_eq.rows.len(), 1);

        // 3. Memtable live update via `ingest_spans_dedup` (v3 beats v2 in memtable!)
        let upd_ids = db
            .ingest_spans_dedup(vec![make_ver_span(t1, s1, "s1_v3_mem", "_version", 3, None)])
            .unwrap();
        assert_eq!(upd_ids, vec![(t1, s1)]);
        let tr = db.get_trace_spans(&t1).unwrap();
        assert_eq!(tr.len(), 2);
        assert!(tr.iter().any(|s| s.span_id == s1 && s.name == "s1_v3_mem"));

        // 4. Flush to immutable `.tseg` segment, then apply LWW update (v4) to flushed s1 & delete to s2!
        db.flush().unwrap();
        assert_eq!(db.stats().unwrap().columnar_segments, 1);

        let applied_flushed = db
            .ingest_spans_lww(vec![
                make_ver_span(t1, s1, "s1_v4_after_flush", "_version", 4, None),
                make_ver_span(
                    t1,
                    s2,
                    "s2_deleted",
                    "_peerdb_version",
                    6,
                    Some(("_peerdb_is_deleted", JsonValue::Int(1))),
                ),
            ])
            .unwrap();
        assert_eq!(applied_flushed, 2);

        let tr_after = db.get_trace_spans(&t1).unwrap();
        assert_eq!(tr_after.len(), 1, "s2 must be .tdv-deleted and s1 v3 superseded");
        assert_eq!(tr_after[0].span_id, s1);
        assert_eq!(tr_after[0].name, "s1_v4_after_flush");

        // 5. Stale live write after tombstone (v5 < v6) MUST be rejected; higher version (v7) resurrects!
        let stale_after_del = db
            .ingest_spans_lww(vec![make_ver_span(
                t1,
                s2,
                "s2_stale_ghost",
                "_peerdb_version",
                5,
                None,
            )])
            .unwrap();
        assert_eq!(stale_after_del, 0);
        assert_eq!(db.get_trace_spans(&t1).unwrap().len(), 1);

        let resurrected = db
            .ingest_spans_lww(vec![make_ver_span(
                t1,
                s2,
                "s2_resurrected_v7",
                "_peerdb_version",
                7,
                None,
            )])
            .unwrap();
        assert_eq!(resurrected, 1);

        // 6. Memtable tombstone (s3 inserted in memtable, then deleted BEFORE explicit flush ->
        //    must NEVER resurrect on cold restart!) + flushed tombstone on s4 (`is_deleted = true`)!
        db.ingest_spans_lww(vec![
            make_ver_span(t1, s3, "s3_live_mem", "_version", 10, None),
            make_ver_span(t1, s4, "s4_live", "_version", 10, None),
        ])
        .unwrap();
        // Flush s4 only? Both s3 & s4 are in memtable; add a fresh memtable-only span then delete s3 & s4!
        let del_cnt = db
            .ingest_spans_lww(vec![
                make_ver_span(
                    t1,
                    s3,
                    "s3_del_mem",
                    "_version",
                    11,
                    Some(("is_deleted", JsonValue::Bool(true))),
                ),
                make_ver_span(
                    t1,
                    s4,
                    "s4_del_eq_ver",
                    "_version",
                    10,
                    Some(("is_deleted", JsonValue::Bool(true))),
                ),
            ])
            .unwrap();
        assert_eq!(del_cnt, 2);

        // Also update s1 again in memtable (v5) WITHOUT flushing to verify LWW WAL replay on restart!
        db.ingest_spans_lww(vec![make_ver_span(
            t1,
            s1,
            "s1_v5_wal_replay",
            "_version",
            5,
            None,
        )])
        .unwrap();

        let live_now = db.get_trace_spans(&t1).unwrap();
        assert_eq!(live_now.len(), 2);
        assert!(live_now.iter().any(|s| s.span_id == s1 && s.name == "s1_v5_wal_replay"));
        assert!(live_now.iter().any(|s| s.span_id == s2 && s.name == "s2_resurrected_v7"));
    }

    // 7. Cold Restart Proof: tombstoned s3 & s4 MUST NOT resurrect; winning s1(v5) & s2(v7) intact!
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let reopened = db2.get_trace_spans(&t1).unwrap();
        assert_eq!(
            reopened.len(),
            2,
            "reopened trace must contain ONLY s1(v5) and s2(v7), zero resurrected tombstones: {:?}",
            reopened.iter().map(|s| &s.name).collect::<Vec<_>>()
        );
        assert!(reopened.iter().any(|s| s.span_id == s1 && s.name == "s1_v5_wal_replay"));
        assert!(reopened.iter().any(|s| s.span_id == s2 && s.name == "s2_resurrected_v7"));
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 7 — P1: Score Write-Scope Tenant RLS (`validate_score_write_scope`,
/// `validate_score_json_write_scope`, `ingest_scores_as_role`, `ingest_score_json_as_role`)
/// AND `is_deleted` / `_peerdb_is_deleted` Score Tombstones in `EvalLsmStore` surviving restart!
#[test]
fn test_7_score_write_scope_rls_and_is_deleted_tombstones() {
    let dir = temp_dir("test7_score_rls_del");
    let base_ns = 1_780_000_000_000_000_000u64;

    let t_acme = TraceId::new_random();
    let s_acme = SpanId::new_random();
    let t_globex = TraceId::new_random();
    let s_globex = SpanId::new_random();
    let t_unseen = TraceId::new_random();

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        // Setup roles & RLS policies
        for (rname, key) in [
            ("tenant_acme", "sk_score_acme"),
            ("tenant_globex", "sk_score_globex"),
            ("tenant_exp", "sk_score_exp"),
        ] {
            db.create_role(RoleDef {
                role_name: rname.into(),
                is_superuser: false,
                can_write: true,
                can_admin: false,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some(key.into()),
                created_ns: now_unix_nanos(),
            })
            .unwrap();
        }
        db.create_policy(RlsPolicy {
            policy_name: "p_acme_spans".into(),
            table_name: "spans".into(),
            role_name: "tenant_acme".into(),
            filter_column: "project_id".into(),
            filter_value: "acme".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_globex_spans".into(),
            table_name: "spans".into(),
            role_name: "tenant_globex".into(),
            filter_column: "project_id".into(),
            filter_value: "globex".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "p_exp_scores".into(),
            table_name: "scores".into(),
            role_name: "tenant_exp".into(),
            filter_column: "experiment_id".into(),
            filter_value: "exp_alpha".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        // Seed spans owned by acme and globex
        let mut sp_a = make_span("acme_root", "u_a", Some("acme"), base_ns);
        sp_a.trace_id = t_acme;
        sp_a.span_id = s_acme;
        let mut sp_b = make_span("globex_root", "u_b", Some("globex"), base_ns + 1_000);
        sp_b.trace_id = t_globex;
        sp_b.span_id = s_globex;
        db.ingest_spans(vec![sp_a, sp_b]).unwrap();

        let mk_score = |id: &str, tid: TraceId, sid: Option<SpanId>, exp: &str, ver: u64| EvalScore {
            score_id: id.into(),
            trace_id: tid,
            span_id: sid,
            name: "helpfulness".into(),
            value_num: Some(0.95),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: exp.into(),
            dataset_item_id: String::new(),
            created_ns: base_ns,
            version_ns: ver,
        };

        // 1. Cross-tenant trace-linked score write MUST be rejected (`tenant_acme` targeting `t_globex`)!
        let err_trace = db
            .ingest_scores_as_role(
                vec![mk_score("sc_attack", t_globex, Some(s_globex), "", 100)],
                Some("tenant_acme"),
            )
            .unwrap_err();
        assert!(
            matches!(err_trace, DbError::PermissionDenied(ref m) if m.contains("cross-tenant score write rejected")),
            "expected cross-tenant score write rejection on foreign trace, got: {err_trace:?}"
        );

        // 2. Same-tenant trace-linked score write succeeds!
        let ok_cnt = db
            .ingest_scores_as_role(
                vec![mk_score("sc_acme_1", t_acme, Some(s_acme), "", 100)],
                Some("tenant_acme"),
            )
            .unwrap();
        assert_eq!(ok_cnt, 1);

        // 3. Direct score column RLS (`experiment_id = 'exp_alpha'`): foreign value rejected, empty auto-stamped!
        let err_exp = db
            .ingest_scores_as_role(
                vec![mk_score("sc_exp_bad", t_unseen, None, "exp_beta", 100)],
                Some("tenant_exp"),
            )
            .unwrap_err();
        assert!(
            matches!(err_exp, DbError::PermissionDenied(ref m) if m.contains("cross-tenant score write rejected")),
            "expected cross-tenant experiment_id rejection, got: {err_exp:?}"
        );

        let mut stamped = vec![mk_score("sc_exp_ok", t_unseen, None, "", 100)];
        db.validate_score_write_scope(&mut stamped, Some("tenant_exp"))
            .unwrap();
        assert_eq!(
            stamped[0].experiment_id, "exp_alpha",
            "omitted direct RLS score field must be auto-stamped"
        );
        db.put_scores(stamped).unwrap();

        // 4. Raw JSON score write with foreign `project_id` on an unseen trace MUST be rejected!
        let bad_json = json::parse(&format!(
            r#"{{"score_id":"sc_json_bad","trace_id":"{}","name":"safety","score":0.1,"project_id":"globex"}}"#,
            t_unseen.to_hex()
        ))
        .unwrap();
        let err_json = db
            .ingest_score_json_as_role(&[bad_json], Some("tenant_acme"))
            .unwrap_err();
        assert!(
            matches!(err_json, DbError::PermissionDenied(ref m) if m.contains("cross-tenant score write rejected")),
            "expected JSON project_id cross-tenant rejection, got: {err_json:?}"
        );

        // 5. Unknown role fails closed!
        let err_unk = db
            .validate_score_write_scope(&mut [mk_score("sc_unk", t_acme, None, "", 100)], Some("ghost_role"))
            .unwrap_err();
        assert!(matches!(err_unk, DbError::PermissionDenied(_)));

        // 6. `is_deleted` / `_peerdb_is_deleted` score tombstones (with LWW version semantics!):
        //    Seed sc_del_json (ver=100) and sc_del_meta (ver=100) on t_acme.
        db.put_scores(vec![
            mk_score("sc_del_json", t_acme, Some(s_acme), "", 100),
            mk_score("sc_del_meta", t_acme, Some(s_acme), "", 100),
        ])
        .unwrap();

        // Stale delete (ver=50 < 100) MUST NOT delete sc_del_json!
        let stale_del_json = json::parse(&format!(
            r#"{{"score_id":"sc_del_json","trace_id":"{}","span_id":"{}","name":"helpfulness","version_ns":50,"is_deleted":true,"project_id":"acme"}}"#,
            t_acme.to_hex(),
            s_acme.to_hex()
        ))
        .unwrap();
        db.ingest_score_json_as_role(&[stale_del_json], Some("tenant_acme"))
            .unwrap();
        let q_mid = db
            .query("SELECT score_id FROM scores WHERE score_id = 'sc_del_json'")
            .unwrap();
        assert_eq!(q_mid.rows.len(), 1, "stale version_ns=50 delete must not remove version_ns=100 score");

        // Newer delete (ver=200) via JSON `is_deleted: true` -> tombstones sc_del_json!
        let real_del_json = json::parse(&format!(
            r#"{{"score_id":"sc_del_json","trace_id":"{}","span_id":"{}","name":"helpfulness","_version":200,"is_deleted":true,"project_id":"acme"}}"#,
            t_acme.to_hex(),
            s_acme.to_hex()
        ))
        .unwrap();
        db.ingest_score_json_as_role(&[real_del_json], Some("tenant_acme"))
            .unwrap();

        // Direct `put_score` with embedded `_peerdb_is_deleted: 1` metadata -> tombstones sc_del_meta!
        let mut meta_del_score = mk_score("sc_del_meta", t_acme, Some(s_acme), "", 200);
        meta_del_score.rationale = r#"{"_peerdb_is_deleted":1,"project_id":"acme"}"#.into();
        db.put_score(meta_del_score).unwrap();

        let remaining = db
            .query("SELECT score_id FROM scores ORDER BY score_id")
            .unwrap();
        let rem_ids: Vec<&str> = remaining
            .rows
            .iter()
            .filter_map(|r| r[0].as_str())
            .collect();
        assert_eq!(
            rem_ids,
            vec!["sc_acme_1", "sc_exp_ok"],
            "deleted scores must be tombstoned immediately in EvalLsmStore"
        );
    }

    // 7. Cold Restart Proof: tombstoned scores MUST NEVER resurrect after WAL replay!
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let remaining = db2
            .query("SELECT score_id FROM scores ORDER BY score_id")
            .unwrap();
        let rem_ids: Vec<&str> = remaining
            .rows
            .iter()
            .filter_map(|r| r[0].as_str())
            .collect();
        assert_eq!(
            rem_ids,
            vec!["sc_acme_1", "sc_exp_ok"],
            "tombstoned scores must stay deleted across cold restart"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
