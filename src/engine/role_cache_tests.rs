//! Most tests pass synthetic, already verified claims to the metadata resolver. The `signed_`
//! test signs HS256 tokens and goes through `authenticate_http_bearer` with OIDC configured.
use super::*;
use std::cell::Cell;
use std::sync::Barrier;
use std::thread;

thread_local! {
    pub(super) static BUILDS: Cell<usize> = const { Cell::new(0) };
    pub(super) static POLICY_VISITS: Cell<usize> = const { Cell::new(0) };
}
fn reset_counts() {
    BUILDS.set(0);
    POLICY_VISITS.set(0);
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tra369-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        TrajectDb::open(self.config()).unwrap()
    }
    fn config(&self) -> DbConfig {
        let mut config = DbConfig::new(&self.0);
        config.wal_sync_mode = SyncMode::Buffered;
        config
    }
    /// A database that can save an HS256 secret in its OIDC settings. Unix writes the settings
    /// file owner-only (`0600`), so no key ring is needed there. Windows cannot create the file
    /// owner-only, so saving a symmetric secret needs an encryption key ring
    /// (`oidc_settings.rs`, `Settings::save`).
    fn open_for_symmetric_oidc(&self) -> TrajectDb {
        let mut config = self.config();
        if cfg!(windows) {
            config.key_ring = Some(crate::crypto::aead::KeyRing::new(1, [0x69; 32]));
        }
        TrajectDb::open(config).unwrap()
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn claims(tenant: usize) -> VerifiedJwtClaims {
    VerifiedJwtClaims {
        sub: "test".into(),
        alg: "synthetic".into(),
        kid: None,
        iss: "fixture".into(),
        aud: vec![],
        exp: 0,
        nbf: None,
        iat: None,
        role: "viewer".into(),
        roles: vec![],
        tenant_id: Some(format!("org-{tenant}")),
        tenant_rls_column: "project_id".into(),
        is_admin: false,
        can_write: false,
        raw_claims: BTreeMap::new(),
    }
}
fn resolve(db: &TrajectDb, i: usize) -> String {
    db.resolve_oidc_principal(&claims(i))
        .unwrap()
        .resolved_role
        .unwrap()
}
fn role(i: usize) -> RoleDef {
    RoleDef {
        role_name: format!("viewer-{i}"),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 1,
    }
}
fn policy(i: usize) -> RlsPolicy {
    RlsPolicy {
        policy_name: format!("policy-{i}"),
        role_name: format!("Viewer-{i}"),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: format!("org-{i}"),
        created_ns: 2,
    }
}

#[test]
fn indexed_build_visits_each_policy_once() {
    let roles: Vec<GrantedRole> = (0..2000).map(|i| GrantedRole::from(role(i))).collect();
    let policies: Vec<_> = (0..2000).map(policy).collect();
    reset_counts();
    let cache = AuthLookupCache::build(&[], &roles, &policies, true, false);
    assert_eq!(
        cache.roles_by_name["viewer-100"].tenant_scopes,
        ["rls:project_id=org-100"]
    );
    assert_eq!(POLICY_VISITS.get(), policies.len());
}

#[test]
fn onboarding_growth_and_rebuild_count() {
    let dir = Directory::new();
    let db = dir.open();
    let n = std::env::var("TRA369_TEST_BLOCK")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(5000);
    reset_counts();
    let run = |offset| {
        let start = Instant::now();
        for i in 0..n {
            resolve(&db, offset + i);
        }
        start.elapsed()
    };
    let first = run(0);
    let second = run(n);
    eprintln!(
        "two blocks of {n}: {first:?} / {second:?}; ratio {:.2}; builds {}",
        second.as_secs_f64() / first.as_secs_f64(),
        BUILDS.get()
    );
    assert_eq!(db.list_roles().unwrap().len(), 2 * n);
    assert_eq!(BUILDS.get(), 0);
    // On shared debug builders timing is diagnostic. Always enforce the
    // structural invariant above. Optimized runs also enforce the growth bound.
    if !cfg!(debug_assertions) {
        assert!(second <= first * 2);
    }
}

#[test]
fn concurrent_first_use_publishes_one_pair() {
    let dir = Directory::new();
    let db = dir.open();
    let gate = Barrier::new(17);
    let before = db.wal_last_lsn();
    thread::scope(|scope| {
        let lock = db.inner.write().unwrap();
        let mut callers = Vec::new();
        for _ in 0..16 {
            callers.push(scope.spawn(|| {
                gate.wait();
                resolve(&db, 17)
            }));
        }
        gate.wait();
        // Queue all misses behind the writer lock.
        thread::sleep(std::time::Duration::from_millis(75));
        drop(lock);
        let expected = callers.pop().unwrap().join().unwrap();
        for caller in callers {
            assert_eq!(caller.join().unwrap(), expected);
        }
    });
    let records = db.wal_entries_since(before, 128).unwrap();
    let count = |kind| records.iter().filter(|e| e.record_type == kind).count();
    let pairs = (
        count(WalRecordType::RolePut),
        count(WalRecordType::PolicyPut),
    );
    eprintln!("role and policy WAL records: {pairs:?}");
    assert_eq!(pairs, (1, 1));
}

#[test]
fn replay_builds_once_including_removals_and_ignores_duplicate_lsns() {
    let dir = Directory::new();
    let db = dir.open();
    let n = std::env::var("TRA369_TEST_REPLAY")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(2000);
    let mut entries = Vec::new();
    for i in 0..n {
        entries.push(WalEntry {
            lsn: 2 * i as u64 + 1,
            record_type: WalRecordType::RolePut,
            payload: GrantedRole::from(role(i)).encode_bin_with_origin(RoleOrigin::OidcScoped),
        });
        entries.push(WalEntry {
            lsn: 2 * i as u64 + 2,
            record_type: WalRecordType::PolicyPut,
            payload: policy(i).encode_bin(),
        });
    }
    reset_counts();
    let start = Instant::now();
    assert_eq!(
        db.apply_replicated_wal_entries(entries.clone()).unwrap(),
        2 * n
    );
    eprintln!(
        "{n} role/policy pairs in {:?}; builds {}",
        start.elapsed(),
        BUILDS.get()
    );
    assert_eq!(db.apply_replicated_wal_entries(entries).unwrap(), 0);
    assert_eq!(BUILDS.get(), 1);
    let reader = db.lookup_cached_role_by_name("VIEWER-1").unwrap().unwrap();
    assert_eq!(reader.tenant_scopes, ["rls:project_id=org-1"]);
    let drop_record = |lsn, record_type, name: &str| {
        let mut payload = 3u64.to_le_bytes().to_vec();
        payload.extend_from_slice(name.as_bytes());
        WalEntry {
            lsn,
            record_type,
            payload,
        }
    };
    let last = 2 * n as u64;
    let changes = vec![
        drop_record(last + 1, WalRecordType::RoleDrop, "viewer-0"),
        drop_record(last + 2, WalRecordType::PolicyDrop, "policy-1"),
    ];
    reset_counts();
    assert_eq!(db.apply_replicated_wal_entries(changes).unwrap(), 2);
    assert_eq!(BUILDS.get(), 1);
    assert!(!db.role_exists("viewer-0"));
    assert_eq!(
        db.lookup_cached_role_by_name("viewer-1")
            .unwrap()
            .unwrap()
            .tenant_scopes,
        ["role:viewer-1"]
    );
}

#[test]
fn writer_reopen_scope_transition_and_row_visibility() {
    let dir = Directory::new();
    let db = dir.open();
    db.create_role(role(1)).unwrap();
    let existing = || db.lookup_cached_role_by_name("viewer-1").unwrap().unwrap();
    assert!(existing().unscoped_single_tenant);
    let a = resolve(&db, 101);
    assert_eq!(existing().tenant_scopes, ["role:viewer-1"]);
    assert!(!existing().unscoped_single_tenant);
    let b = resolve(&db, 102);
    let before = db.wal_last_lsn();
    assert_eq!(a, resolve(&db, 101));
    assert_eq!(db.wal_last_lsn(), before);
    db.query(
        "CREATE TABLE project_events (project_id String, id Int64) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO project_events VALUES ('org-101',1),('org-102',2)")
        .unwrap();
    for (role, id) in [(&a, 1), (&b, 2)] {
        let result = db
            .query_as_role("SELECT id FROM project_events", Some(role))
            .unwrap();
        assert_eq!(result.rows, vec![vec![JsonValue::Int(id)]]);
    }
    let mut admin = claims(0);
    admin.tenant_id = None;
    admin.is_admin = true;
    let principal = db.resolve_oidc_principal(&admin).unwrap();
    assert!(principal.is_admin && principal.resolved_role.is_none());
    db.flush().unwrap();
    drop(db);
    let reopened = dir.open();
    let before = reopened.wal_last_lsn();
    assert!(reopened.role_exists(&a));
    assert_eq!(a, resolve(&reopened, 101));
    assert_eq!(reopened.wal_last_lsn(), before);
}

#[test]
fn reader_keeps_ephemeral_pairs_out_of_durable_state() {
    let dir = Directory::new();
    let writer = dir.open();
    let stored = resolve(&writer, 42);
    writer.flush().unwrap();
    drop(writer);
    let reader = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(true)).unwrap();
    let before = reader.wal_last_lsn();
    assert_eq!(stored, resolve(&reader, 42));
    let mut request = claims(43);
    request.can_write = true;
    let principal = reader.resolve_oidc_principal(&request).unwrap();
    assert!(!principal.can_write);
    let transient = principal.resolved_role.unwrap();
    assert!(reader.role_exists(&transient));
    assert_eq!(transient, resolve(&reader, 43));
    assert_eq!(before, reader.wal_last_lsn());
    drop(reader);
    let writer = dir.open();
    assert!(writer.role_exists(&stored));
    assert!(!writer.role_exists(&transient));
}

#[test]
fn invalidated_cache_recovers_every_role_and_policy() {
    let dir = Directory::new();
    let db = dir.open();
    let existing = resolve(&db, 11);
    *db.auth_cache.write().unwrap() = AuthLookupCache::invalidated();
    let added = resolve(&db, 12);
    for (name, id) in [(existing, 11), (added, 12)] {
        let info = db.lookup_cached_role_by_name(&name).unwrap().unwrap();
        assert_eq!(info.tenant_scopes, [format!("rls:project_id=org-{id}")]);
        assert_eq!(info.rls_policies.len(), 1);
    }
}

#[test]
fn query_latency_during_onboarding() {
    let dir = Directory::new();
    let db = dir.open();
    let small = std::env::var_os("TRA369_TEST_BLOCK").is_some();
    let thresholds = if small { [20, 100] } else { [1000, 10000] };
    let count = if small { 20 } else { 200 };
    let mut next = 0;
    let mut total_builds = 0;
    let mut worst = Vec::new();
    let mut worst_p99 = Vec::new();
    for threshold in thresholds {
        while next < threshold {
            resolve(&db, next);
            next += 1;
        }
        let gate = Barrier::new(2);
        let done = std::sync::atomic::AtomicBool::new(false);
        let queries = std::sync::atomic::AtomicUsize::new(0);
        reset_counts();
        let mut samples = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                db.query("SELECT 1").unwrap();
                gate.wait();
                let mut elapsed = Vec::new();
                loop {
                    let start = Instant::now();
                    db.query("SELECT 1").unwrap();
                    elapsed.push(start.elapsed().as_micros());
                    queries.fetch_add(1, Ordering::Release);
                    if done.load(Ordering::Acquire) {
                        break;
                    }
                }
                elapsed
            });
            gate.wait();
            // Wait for a new query before each sign-in and after the last one, so every sign-in
            // is bracketed by queries. A finished (panicked) worker ends the wait, and join below
            // reports its panic.
            let wait_for_query = |seen: usize| {
                while queries.load(Ordering::Acquire) == seen && !worker.is_finished() {
                    thread::yield_now();
                }
                queries.load(Ordering::Acquire)
            };
            let mut seen = wait_for_query(0);
            for _ in 0..count {
                resolve(&db, next);
                next += 1;
                seen = wait_for_query(seen);
            }
            done.store(true, Ordering::Release);
            worker.join().unwrap()
        });
        samples.sort();
        assert!(
            samples.len() >= count,
            "only {} queries ran during {count} sign-ins at {threshold} tenants",
            samples.len()
        );
        let max = *samples.last().unwrap();
        let p99 = samples[(samples.len() * 99 / 100).min(samples.len() - 1)];
        eprintln!(
            "at {threshold}, {count} new tenants: {} queries; p95={}us max={max}us; builds={}",
            samples.len(),
            samples[samples.len() * 95 / 100],
            BUILDS.get()
        );
        eprintln!("at {threshold}: p99={p99}us");
        worst.push(max);
        worst_p99.push(p99);
        total_builds += BUILDS.get();
    }
    assert_eq!(total_builds, 0);
    // Check 2: the worst query latency while new tenants sign in must not grow with the tenants
    // already known (no first sign-in holds a lock for work proportional to them). Timing is
    // diagnostic on shared debug builders; optimized runs enforce the bound. The 2 ms floor
    // absorbs scheduler noise in microsecond-scale maxima. The p99 bound sits beside the max
    // bound; it does not replace it.
    if !cfg!(debug_assertions) {
        let base = worst[0].max(2_000);
        assert!(
            worst[1] <= base * 4,
            "worst query latency grew from {}us to {}us",
            worst[0],
            worst[1]
        );
        let base_p99 = worst_p99[0].max(2_000);
        assert!(
            worst_p99[1] <= base_p99 * 4,
            "p99 query latency grew from {}us to {}us",
            worst_p99[0],
            worst_p99[1]
        );
    }
}

#[test]
fn pitr_replays_pairs_and_reopens_with_the_same_scopes() {
    let source = Directory::new();
    let target = Directory::new();
    let db = source.open();
    let names: Vec<_> = (1..=8).map(|id| resolve(&db, id)).collect();
    let lsn = db.wal_last_lsn();
    db.inner.write().unwrap().wal.sync().unwrap();
    reset_counts();
    let replayed = TrajectDb::restore_pitr(&source.0, &target.0, lsn).unwrap();
    assert_eq!(replayed, 16);
    // Opening the empty staging database builds the initial cache too.
    assert_eq!(BUILDS.get(), 2);
    let restored = target.open();
    let before = restored.wal_last_lsn();
    for (offset, name) in names.iter().enumerate() {
        assert_eq!(&resolve(&restored, offset + 1), name);
    }
    assert_eq!(restored.wal_last_lsn(), before);
}

#[test]
fn policies_loaded_before_the_role_join_the_new_scope() {
    let reference = Directory::new();
    let name = resolve(&reference.open(), 77);
    let dir = Directory::new();
    let db = dir.open();
    let mut prior = policy(77);
    prior.role_name = name.to_ascii_uppercase();
    prior.filter_column = "Region".into();
    prior.filter_value = "west".into();
    db.create_policy(prior).unwrap();
    reset_counts();
    assert_eq!(resolve(&db, 77), name);
    let info = db.lookup_cached_role_by_name(&name).unwrap().unwrap();
    assert_eq!(info.tenant_scopes, ["rls:project_id=org-77&region=west"]);
    assert_eq!(info.rls_policies.len(), 2);
    assert_eq!(BUILDS.get(), 0);
}

const OIDC_ISSUER: &str = "https://idp.tra369.example";
const OIDC_AUDIENCE: &str = "trajectdb-tra369";
const OIDC_SECRET: &str = "tra369-hs256-test-secret-of-at-least-32-bytes";

/// HS256 OIDC whose tenant claim and RLS column are both `project_id`, like `claims` above.
fn signed_oidc_config() -> OidcConfig {
    let mut cfg = OidcConfig::new(OIDC_ISSUER, OIDC_AUDIENCE);
    cfg.allowed_algs = vec!["HS256".into()];
    cfg.hs256_secret = Some(OIDC_SECRET.into());
    cfg.tenant_claim = "project_id".into();
    cfg.tenant_rls_column = "project_id".into();
    cfg
}

fn configure_signed_oidc(db: &TrajectDb) {
    db.configure_oidc(signed_oidc_config()).unwrap();
}

/// Windows cannot make the local OIDC settings file owner-only, so without a key ring an HS256
/// secret is refused instead of being saved in plaintext, and the previous settings stay.
#[cfg(windows)]
#[test]
fn windows_refuses_plaintext_symmetric_oidc_settings_without_a_key_ring() {
    let dir = Directory::new();
    let db = dir.open();
    let err = db
        .configure_oidc(signed_oidc_config())
        .expect_err("an HS256 secret must not be saved in plaintext on Windows");
    assert!(
        matches!(&err, DbError::InvalidArgument(m) if m.contains("encryption key ring")),
        "{err:?}"
    );
    assert!(!dir.0.join("oidc_settings.bin").exists());
    assert!(!db.has_oidc_configured());
}

fn signed_token(tenant: usize) -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mut claims = BTreeMap::new();
    claims.insert("iss".to_string(), JsonValue::String(OIDC_ISSUER.into()));
    claims.insert("aud".to_string(), JsonValue::String(OIDC_AUDIENCE.into()));
    claims.insert("sub".to_string(), JsonValue::String(format!("user-{tenant}")));
    claims.insert("exp".to_string(), JsonValue::Int(exp as i64));
    claims.insert("role".to_string(), JsonValue::String("viewer".into()));
    claims.insert(
        "project_id".to_string(),
        JsonValue::String(format!("org-{tenant}")),
    );
    crate::security::sign_jwt_hs256(None, &claims, OIDC_SECRET.as_bytes())
}

fn authenticate_signed(db: &TrajectDb, tenant: usize) -> String {
    let principal = db
        .authenticate_http_bearer(Some(&signed_token(tenant)))
        .unwrap_or_else(|e| panic!("signed token for tenant {tenant} rejected: {e:?}"));
    assert_eq!(principal.auth_method, "oidc_jwt");
    assert_eq!(
        principal.tenant_scopes,
        [format!("rls:project_id=org-{tenant}")]
    );
    principal.resolved_role.unwrap()
}

/// Checks 1 and 3 with real HS256 tokens through `authenticate_http_bearer`: sixteen concurrent
/// first sign-ins of one tenant write one role/policy pair, and an onboarding block adds pairs
/// to the cache without a rebuild.
#[test]
fn signed_tokens_first_use_and_onboarding_through_bearer_auth() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    configure_signed_oidc(&db);
    let before = db.wal_last_lsn();
    let gate = Barrier::new(17);
    thread::scope(|scope| {
        let lock = db.inner.write().unwrap();
        let mut callers = Vec::new();
        for _ in 0..16 {
            callers.push(scope.spawn(|| {
                gate.wait();
                authenticate_signed(&db, 17)
            }));
        }
        gate.wait();
        // Queue all misses behind the writer lock.
        thread::sleep(std::time::Duration::from_millis(75));
        drop(lock);
        let expected = callers.pop().unwrap().join().unwrap();
        for caller in callers {
            assert_eq!(caller.join().unwrap(), expected);
        }
    });
    let records = db.wal_entries_since(before, 128).unwrap();
    let count = |kind| records.iter().filter(|e| e.record_type == kind).count();
    let pairs = (
        count(WalRecordType::RolePut),
        count(WalRecordType::PolicyPut),
    );
    assert_eq!(pairs, (1, 1));

    // `configure_oidc` rebuilt the cache above; signed first sign-ins must not rebuild it.
    reset_counts();
    let block = 64;
    for tenant in 1000..1000 + block {
        let name = authenticate_signed(&db, tenant);
        let info = db.lookup_cached_role_by_name(&name).unwrap().unwrap();
        assert_eq!(info.tenant_scopes, [format!("rls:project_id=org-{tenant}")]);
    }
    assert_eq!(BUILDS.get(), 0);
    assert_eq!(db.list_roles().unwrap().len(), block + 1);
    // A repeat sign-in, signed or with the same synthetic claims, binds to the stored role and
    // writes nothing.
    let lsn = db.wal_last_lsn();
    let again = authenticate_signed(&db, 1000);
    assert_eq!(again, resolve(&db, 1000));
    assert_eq!(db.wal_last_lsn(), lsn);
    assert_eq!(BUILDS.get(), 0);
}

#[test]
fn tenant_query_policy_lookup_scales_independently_of_tenant_count() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Seed a few spans for tenant_0 and tenant_1.
    for t in 0..2usize {
        for s in 0..5u64 {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("op_{t}_{s}");
            sp.start_ns = 1_700_000_000_000_000_000 + s * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            sp.attributes
                .insert("project_id".into(), JsonValue::String(format!("org-{t}")));
            db.ingest_span(sp).unwrap();
        }
    }

    // Create 10 initial roles + policies via public API so auth_cache knows tenant_role_0.
    for i in 0..10usize {
        let r = RoleDef {
            role_name: format!("tenant_role_{i}"),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 1,
        };
        let p = RlsPolicy {
            policy_name: format!("pol_{i}"),
            role_name: format!("tenant_role_{i}"),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: format!("org-{i}"),
            created_ns: 1,
        };
        db.create_role(r).unwrap();
        db.create_policy(p).unwrap();
    }
    db.set_role(Some("tenant_role_0".into())).unwrap();

    // Positive control: tenant_role_0 sees only its 5 spans (not tenant_1's).
    let res = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(res.rows[0][0].as_i64(), Some(5));
    let pt = db
        .query("SELECT name FROM spans WHERE name = 'op_0_0'")
        .unwrap();
    assert_eq!(pt.rows.len(), 1);
    let cross = db
        .query("SELECT name FROM spans WHERE name = 'op_1_0'")
        .unwrap();
    assert_eq!(cross.rows.len(), 0);

    // Measure median uncached query latency at 10 policies.
    let measure_median_us = || -> u128 {
        let mut times = Vec::with_capacity(30);
        for _ in 0..30 {
            let t0 = Instant::now();
            let r = db.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(r.rows[0][0].as_i64(), Some(5));
            times.push(t0.elapsed().as_micros());
        }
        times.sort_unstable();
        times[times.len() / 2]
    };
    let med_10 = measure_median_us().max(1);

    // Bulk load 5,000 additional tenant policies directly into eval_lsm.
    {
        let mut inner = db.inner.write().unwrap();
        for i in 10..5010usize {
            let p = RlsPolicy {
                policy_name: format!("pol_{i}"),
                role_name: format!("tenant_role_{i}"),
                table_name: "spans".into(),
                filter_column: "project_id".into(),
                filter_value: format!("org-{i}"),
                created_ns: 1,
            };
            inner.eval_lsm.put_policy(&p).unwrap();
        }
    }

    let med_5010 = measure_median_us();
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);

    // Verify dropping a policy takes effect immediately on the next query.
    db.set_role(None).unwrap();
    db.drop_policy("pol_0").unwrap();
    db.set_role(Some("tenant_role_0".into())).unwrap();
    // With pol_0 dropped, tenant_role_0 no longer has an RLS filter on spans (sees all 10 spans).
    let after_drop = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(after_drop.rows[0][0].as_i64(), Some(10));
    db.set_role(None).unwrap();

    // With an O(1) per-role policy index, 5,010 policies must not cause a linear slowdown.
    assert!(
        med_5010 <= med_10.saturating_mul(2).saturating_add(150),
        "tenant query latency grew linearly with policy count: med_10={med_10}us, med_5010={med_5010}us"
    );
}

#[test]
fn policy_index_performs_zero_policy_decodes_per_tenant_query() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(RoleDef {
        role_name: "tenant_a".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_a".into(),
        role_name: "tenant_a".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-a".into(),
        created_ns: 1,
    })
    .unwrap();
    {
        let mut inner = db.inner.write().unwrap();
        for i in 0..2000usize {
            inner
                .eval_lsm
                .put_policy(&RlsPolicy {
                    policy_name: format!("extra_pol_{i}"),
                    role_name: format!("other_role_{i}"),
                    table_name: "spans".into(),
                    filter_column: "project_id".into(),
                    filter_value: format!("org-{i}"),
                    created_ns: 1,
                })
                .unwrap();
        }
    }
    db.set_role(Some("tenant_a".into())).unwrap();
    // Warm the lazy per-role policy index once.
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let before = crate::storage::eval_lsm::eval_lsm_policy_decode_count();
    for _ in 0..25 {
        let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    }
    let after = crate::storage::eval_lsm::eval_lsm_policy_decode_count();
    db.set_role(None).unwrap();
    assert_eq!(
        after - before,
        0,
        "warm per-role policy index must perform zero policy decodes across repeated queries"
    );
}

#[test]
fn policy_index_tombstone_blocks_older_version_write() {
    let dir = Directory::new();
    let db = dir.open();
    let make_pol = |ver: u64| RlsPolicy {
        policy_name: "pol_lww".into(),
        role_name: "role_lww".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-lww".into(),
        created_ns: ver,
    };

    // 1. In-memory warm index: write v=100, delete v=200, then apply an older v=150 write.
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.put_policy(&make_pol(100)).unwrap();
        // Warm the lazy per-role policy index.
        assert_eq!(inner.eval_lsm.policies_for_role("role_lww").unwrap().len(), 1);
        assert!(inner.eval_lsm.has_any_policy().unwrap());

        inner.eval_lsm.delete_policy("pol_lww", 200).unwrap();
        assert!(inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty());
        assert!(!inner.eval_lsm.has_policy_for_role("role_lww").unwrap());
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        // Older out-of-order write after tombstone must not resurrect the policy.
        inner.eval_lsm.put_policy(&make_pol(150)).unwrap();
        assert!(
            inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty(),
            "older write after tombstone must not resurrect policy in memtable"
        );
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        // 2. Flush tombstone to SST, reload lazy index, and send another older write v=175.
        inner.eval_lsm.flush().unwrap();
        inner.eval_lsm.invalidate_inventory_cache();
        assert!(inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty());
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        inner.eval_lsm.put_policy(&make_pol(175)).unwrap();
        assert!(
            inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty(),
            "older write after flushed SST tombstone must not resurrect policy"
        );
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        // Positive control: a strictly newer write v=300 restores the policy cleanly.
        inner.eval_lsm.put_policy(&make_pol(300)).unwrap();
        assert_eq!(inner.eval_lsm.policies_for_role("role_lww").unwrap().len(), 1);
        assert!(inner.eval_lsm.has_policy_for_role("role_lww").unwrap());
        assert!(inner.eval_lsm.has_any_policy().unwrap());
    }
}

#[test]
fn role_index_performs_zero_sst_block_reads_after_eval_lsm_flush() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    for t in 0..2usize {
        for s in 0..5u64 {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("blk_op_{t}_{s}");
            sp.start_ns = 1_700_000_000_000_000_000 + s * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            sp.attributes
                .insert("project_id".into(), JsonValue::String(format!("org-{t}")));
            db.ingest_span(sp).unwrap();
        }
    }

    db.create_role(RoleDef {
        role_name: "tenant_role_0".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_0".into(),
        role_name: "tenant_role_0".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-0".into(),
        created_ns: 1,
    })
    .unwrap();

    // Cross the default 512 KB eval_lsm_flush_bytes threshold so roles flush to disk `.tsst` files,
    // then drain any remaining memtable entries so durable roles reside strictly in SSTables.
    {
        let mut inner = db.inner.write().unwrap();
        for i in 1..5_010usize {
            inner
                .eval_lsm
                .put_policy(&RlsPolicy {
                    policy_name: format!("pol_{i}"),
                    role_name: format!("tenant_role_{i}"),
                    table_name: "spans".into(),
                    filter_column: "project_id".into(),
                    filter_value: format!("org-{i}"),
                    created_ns: 1,
                })
                .unwrap();
        }
        assert!(
            inner.eval_lsm.sst_count() >= 1,
            "bulk policy load must exceed eval_lsm_flush_bytes and produce at least one .tsst"
        );
        let _ = inner.eval_lsm.flush().unwrap();
        assert_eq!(inner.eval_lsm.memtable_len(), 0);
    }

    db.set_role(Some("tenant_role_0".into())).unwrap();
    let first = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(first.rows[0][0].as_i64(), Some(5));

    let blocks_before = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let decodes_before = crate::storage::eval_lsm::eval_lsm_role_decode_count();
    for _ in 0..25 {
        let res = db.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(5));
    }
    let blocks_after = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let decodes_after = crate::storage::eval_lsm::eval_lsm_role_decode_count();
    assert_eq!(
        blocks_after - blocks_before,
        0,
        "warm role index must perform zero SST block reads after eval_lsm flush"
    );
    assert_eq!(
        decodes_after - decodes_before,
        0,
        "warm role index must perform zero role decodes after eval_lsm flush"
    );
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    db.set_role(None).unwrap();
    db.flush().unwrap();
    drop(db);

    // Reopen read-write from disk and confirm repeated queries perform zero SST block reads.
    {
        let mut rw_cfg = dir.config();
        rw_cfg.enable_query_cache = false;
        let rw = TrajectDb::open(rw_cfg).unwrap();
        assert!(rw.inner.read().unwrap().eval_lsm.sst_count() >= 1);
        rw.set_role(Some("tenant_role_0".into())).unwrap();
        let first = rw.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(first.rows[0][0].as_i64(), Some(5));

        let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
        let d0 = crate::storage::eval_lsm::eval_lsm_role_decode_count();
        for _ in 0..10 {
            let res = rw.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(res.rows[0][0].as_i64(), Some(5));
        }
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
            0,
            "reopened read-write DB must perform zero SST block reads on repeated role queries"
        );
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_role_decode_count() - d0,
            0
        );
    }

    // Reopen read-only from disk: durable roles stay zero-I/O and ephemeral overrides work immediately.
    {
        let mut ro_cfg = dir.config();
        ro_cfg.enable_query_cache = false;
        ro_cfg.read_only = true;
        let ro = TrajectDb::open(ro_cfg).unwrap();
        ro.set_role(Some("tenant_role_0".into())).unwrap();
        let first = ro.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(first.rows[0][0].as_i64(), Some(5));

        let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
        let d0 = crate::storage::eval_lsm::eval_lsm_role_decode_count();
        for _ in 0..10 {
            let res = ro.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(res.rows[0][0].as_i64(), Some(5));
        }
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
            0,
            "read-only DB must perform zero SST block reads on repeated role queries"
        );
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_role_decode_count() - d0,
            0
        );

        ro.register_ephemeral_role(RoleDef {
            role_name: "ephemeral_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 10,
        })
        .unwrap();
        ro.set_role(Some("ephemeral_reader".into())).unwrap();
        let eph_res = ro.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(eph_res.rows[0][0].as_i64(), Some(10));
        ro.revoke_ephemeral_role("ephemeral_reader").unwrap();
        assert!(
            ro.query("SELECT COUNT(*) FROM spans").is_err(),
            "revoked ephemeral role must be rejected on the very next query"
        );
        ro.revoke_ephemeral_role("tenant_role_0").unwrap();
        ro.set_role(Some("tenant_role_0".into())).unwrap();
        assert!(
            ro.query("SELECT COUNT(*) FROM spans").is_err(),
            "ephemeral revocation must mask durable role on the very next query"
        );
    }

    // Stateless-S3 open and reader refresh keep role lookups zero-I/O and reflect updates immediately.
    {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let writer_dir = Directory::new();
        let reader_dir = Directory::new();
        let mut w_cfg = writer_dir.config();
        w_cfg.enable_query_cache = false;
        w_cfg.stateless_s3 = Some((
            Arc::clone(&store),
            crate::storage::stateless_ingest::StatelessS3Config::new("role-idx", &writer_dir.0)
                .with_manifest_poll_ttl_ms(0),
        ));
        let writer = TrajectDb::open(w_cfg).unwrap();
        let mut sp = Span::default();
        sp.trace_id = TraceId::new_random();
        sp.span_id = SpanId::new_random();
        sp.name = "s3_span".into();
        sp.start_ns = 1_700_000_000_000_000_000;
        sp.end_ns = sp.start_ns + 1_000;
        writer.ingest_span(sp).unwrap();
        writer
            .create_role(RoleDef {
                role_name: "s3_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["spans".into()]),
                api_key: None,
                created_ns: 1,
            })
            .unwrap();
        writer.flush().unwrap();

        let mut r_cfg = reader_dir.config();
        r_cfg.enable_query_cache = false;
        r_cfg.read_only = true;
        r_cfg.stateless_s3 = Some((
            Arc::clone(&store),
            crate::storage::stateless_ingest::StatelessS3Config::new("role-idx", &reader_dir.0)
                .with_manifest_poll_ttl_ms(0),
        ));
        let reader = TrajectDb::open(r_cfg).unwrap();
        reader.set_role(Some("s3_reader".into())).unwrap();
        assert_eq!(
            reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
        let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
        assert_eq!(
            reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
            0
        );

        writer.revoke_role_table("s3_reader", "spans", false).unwrap();
        reader.refresh_object_store_manifest_nonblocking().unwrap();
        assert!(
            reader.query("SELECT COUNT(*) FROM spans").is_err(),
            "stateless-S3 reader refresh must pick up revoked role privileges immediately"
        );
    }
}

#[test]
fn role_index_reflects_privilege_changes_drop_and_keyed_snapshot_immediately() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    for t in 0..2usize {
        let mut sp = Span::default();
        sp.trace_id = TraceId::new_random();
        sp.span_id = SpanId::new_random();
        sp.name = format!("mut_op_{t}");
        sp.start_ns = 1_700_000_000_000_000_000 + t as u64 * 1_000_000;
        sp.end_ns = sp.start_ns + 500_000;
        sp.attributes
            .insert("project_id".into(), JsonValue::String(format!("org-{t}")));
        db.ingest_span(sp).unwrap();
    }

    db.create_role(RoleDef {
        role_name: "analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_analyst".into(),
        role_name: "analyst".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-0".into(),
        created_ns: 1,
    })
    .unwrap();
    {
        let mut inner = db.inner.write().unwrap();
        let _ = inner.eval_lsm.flush().unwrap();
        assert!(inner.eval_lsm.sst_count() >= 1);
    }

    // Warm the role index and verify repeated queries do zero SST block reads.
    let initial = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
        .unwrap();
    assert_eq!(initial.rows[0][0].as_i64(), Some(1));
    let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let second = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
        .unwrap();
    assert_eq!(second.rows[0][0].as_i64(), Some(1));
    assert_eq!(
        crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
        0
    );

    // Revoking SELECT takes effect immediately on the very next query.
    db.revoke_role_table("analyst", "spans", false).unwrap();
    assert!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
            .is_err(),
        "revoking SELECT on spans must take effect on the very next query"
    );

    // Re-granting SELECT takes effect immediately on the very next query with zero SST block reads.
    db.grant_role_table("analyst", "spans", false).unwrap();
    let b1 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let regranted = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
        .unwrap();
    assert_eq!(regranted.rows[0][0].as_i64(), Some(1));
    assert_eq!(
        crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b1,
        0
    );

    // Dropping the role takes effect immediately on the very next query.
    db.drop_role("analyst").unwrap();
    assert!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
            .is_err(),
        "dropping a role must reject the very next query by that role"
    );

    // Keyed snapshot import updates existing roles, deletes dropped roles, and adds new roles immediately.
    let src_dir = Directory::new();
    let src_db = src_dir.open();
    src_db.inner.write().unwrap().eval_lsm.retain_raft_tombstones = true;
    src_db
        .create_role(RoleDef {
            role_name: "snap_keep".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 100,
        })
        .unwrap();
    src_db
        .create_role(RoleDef {
            role_name: "snap_drop".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 100,
        })
        .unwrap();
    src_db.drop_role("snap_drop").unwrap();

    db.create_role(RoleDef {
        role_name: "snap_drop".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    assert_eq!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("snap_drop"))
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );

    let mut snap_chunks = Vec::new();
    src_db
        .stream_keyed_tables_chunks(1024 * 1024, |chunk| {
            snap_chunks.push(chunk);
            Ok(())
        })
        .unwrap();
    assert!(!snap_chunks.is_empty());
    for chunk in &snap_chunks {
        db.import_keyed_tables_json(chunk).unwrap();
    }
    assert!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("snap_drop"))
            .is_err(),
        "role deleted in keyed snapshot must be rejected on the very next query"
    );
    let b2 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let kept = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("snap_keep"))
        .unwrap();
    assert_eq!(kept.rows[0][0].as_i64(), Some(2));
    assert_eq!(
        crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b2,
        0
    );
}

#[test]
fn role_index_tombstone_blocks_older_version_write() {
    let dir = Directory::new();
    let db = dir.open();
    let make_role = |ver: u64| RoleDef {
        role_name: "role_lww".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: ver,
    };

    // 1. In-memory warm index: write v=100, delete v=200, then apply an older v=150 write.
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.put_role(&make_role(100)).unwrap();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_some());

        inner.eval_lsm.delete_role("role_lww", 200).unwrap();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_none());

        inner.eval_lsm.put_role(&make_role(150)).unwrap();
        assert!(
            inner.eval_lsm.get_role("role_lww").unwrap().is_none(),
            "older write after tombstone must not resurrect role in warm index"
        );

        // 2. Flush tombstone to SST, reload lazy index, and send another older write v=175.
        inner.eval_lsm.flush().unwrap();
        inner.eval_lsm.invalidate_inventory_cache();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_none());

        inner.eval_lsm.put_role(&make_role(175)).unwrap();
        assert!(
            inner.eval_lsm.get_role("role_lww").unwrap().is_none(),
            "older write after flushed SST tombstone must not resurrect role"
        );

        // Positive control: a strictly newer write v=300 restores the role cleanly.
        inner.eval_lsm.put_role(&make_role(300)).unwrap();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_some());

        // 3. CLI role install/drop updates the warm index in-place and respects masking.
        let cli_role = GrantedRole::from(RoleDef {
            role_name: "cli_ops".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 400,
        });
        inner.eval_lsm.install_cli_roles(&[], &[cli_role], 400);
        let (_, origin) = inner
            .eval_lsm
            .get_role_with_origin("cli_ops")
            .unwrap()
            .expect("CLI role must appear in warm role index");
        assert_eq!(origin, RoleOrigin::CliManaged);

        inner.ephemeral_cli_roles_masked = true;
        assert!(inner.get_role_effective("cli_ops").unwrap().is_none());
        assert!(inner.get_role_effective("role_lww").unwrap().is_some());
        inner.ephemeral_cli_roles_masked = false;

        inner
            .eval_lsm
            .install_cli_roles(&["cli_ops".to_string()], &[], 500);
        assert!(inner.eval_lsm.get_role("cli_ops").unwrap().is_none());
    }
}
