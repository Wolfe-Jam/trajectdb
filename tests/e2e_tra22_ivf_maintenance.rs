//! TRA-22 standalone regression suite (public API that predates the fix):
//! 1. Maintenance (`VACUUM`, `COMPACT`, `DELETE USER`, `PURGE TRACE`, SQL `DELETE`) preserves
//!    admin-built vectors and scales > 50k without deleting `.tivf`.
//! 2. Crash probe (Verdict Check #3): saving `vectors.tivf` before `delete_user_data("u2")`
//!    (both partial-segment and whole-segment) and before SQL `DELETE` + `VACUUM`, restoring the
//!    pre-delete `vectors.tivf` after drop, and reopening MUST compact out all `u2` IDs!
//! 3. `rabitq_bits` 2 & 4 + KMS master key + `n * dim > 500k` (`use_raw_tv01`) + reopen (Check #4).
//! 4. `object_store_primary = true` writer: build, `DELETE USER 'nobody'`, drop without flush,
//!    reopen -> `vectors.tivf` MUST survive and remain searchable (Check #5).
//! 5. `chmod 0500 indexes/` + `delete_user_data("u1")` -> MUST fail loudly (`Err`), install fresh
//!    BM25/HNSW, drop in-memory IVF so `search_vector_ivf` never returns `u1`, and recover full
//!    compacted index after `chmod 0700 indexes/` + reopen (Check #6).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfQuantBits, IvfVectorItem};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::storage::vector::DistanceMetric;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra22_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        // Ensure read-only subdirs (e.g. chmod 0500 indexes/) are restored before cleanup
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let idx = self.0.join("indexes");
            if idx.exists() {
                let _ = fs::set_permissions(&idx, fs::Permissions::from_mode(0o700));
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unit_vec(dim: usize, hot_idx: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; dim];
    v[hot_idx % dim] = 1.0;
    v
}

fn make_span(tid: TraceId, sid: SpanId, user: &str, name: &str, vec: Vec<f32>, ts: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.to_string(),
        kind: SpanKind::Llm,
        user_id: user.to_string(),
        output_text: format!("payload for {user} {name}"),
        embedding: Some(vec),
        status: SpanStatus::Ok,
        start_ns: 1_700_000_000_000_000_000 + ts,
        end_ns: 1_700_000_000_000_010_000 + ts,
        ..Span::default()
    }
}

fn ivf_cfg(dim: usize, bits: IvfQuantBits, kr: Option<KeyRing>) -> IvfBuildConfig {
    IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        kmeans_iters: 3,
        store_exact_f32: true,
        seed: 7,
        rabitq_bits: bits,
        rot_seed: 13,
        key_ring: kr,
    }
}

fn make_test_keyring() -> KeyRing {
    KeyRing::new(1, [0xA5u8; 32])
}

/// The build-before-install hook is process-global. Tests that install it hold this lock so
/// they cannot replace each other's hook when the suite runs them on parallel threads.
static IVF_BUILD_HOOK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Local-disk object store whose writes or reads can be switched to fail.
mod toggle_store {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use trajectdb::error::{DbError, Result as DbResult};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    pub struct ToggleColdStore {
        inner: LocalFsObjectStore,
        pub fail_put: AtomicBool,
        pub fail_get: AtomicBool,
    }

    impl ToggleColdStore {
        pub fn new(dir: &Path) -> Self {
            Self {
                inner: LocalFsObjectStore::new(dir).unwrap(),
                fail_put: AtomicBool::new(false),
                fail_get: AtomicBool::new(false),
            }
        }
    }

    impl ObjectStore for ToggleColdStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET failure".into()));
            }
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET range failure".into()));
            }
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }
}

#[test]
fn tra22_crash_probe_restored_tivf_after_gdpr_whole_segment_and_sql_delete_vacuum() {
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let u2_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);

    // Helper running all 3 crash-probe modes:
    //   "partial_gdpr": u1 & u2 share a segment; delete_user_data("u2")
    //   "whole_seg_gdpr": u2 owns its own flushed segment (unlinked completely); delete_user_data("u2")
    //   "sql_delete_vacuum": SQL `DELETE FROM spans WHERE user_id = 'u2'` + `VACUUM`
    for mode in ["partial_gdpr", "whole_seg_gdpr", "sql_delete_vacuum"] {
        let dir = TempDirGuard::new(mode);
        let bak_tivf = dir.0.join("vectors.tivf.bak");
        let u2_sids: HashSet<SpanId>;
        let admin_sid = SpanId::new_random();
        let u1_sid = SpanId::new_random();

        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            let t_u1 = TraceId::new_random();
            let t_u2 = TraceId::new_random();
            let mut items = Vec::new();
            let mut u2_ids_local = HashSet::new();

            let sp_u1 = make_span(t_u1, u1_sid, "u1", "u1_keep", u1_vec.clone(), 1);
            items.push(IvfVectorItem {
                trace_id: t_u1,
                span_id: u1_sid,
                tenant_id: String::new(),
                vector: u1_vec.clone(),
            });
            db.ingest_span(sp_u1).unwrap();
            if mode == "whole_seg_gdpr" {
                db.flush().unwrap(); // u1 gets segment 1; u2 will own segment 2 completely!
            }

            let mut u2_spans = Vec::new();
            for i in 0..4u64 {
                let sid = SpanId::new_random();
                u2_ids_local.insert(sid);
                u2_spans.push(make_span(t_u2, sid, "u2", &format!("u2_{i}"), u2_vec.clone(), 10 + i));
                items.push(IvfVectorItem {
                    trace_id: t_u2,
                    span_id: sid,
                    tenant_id: String::new(),
                    vector: u2_vec.clone(),
                });
            }
            u2_sids = u2_ids_local;
            db.ingest_spans(u2_spans).unwrap();
            db.flush().unwrap();

            // Admin-only vector (no backing span in `spans`!)
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            });
            db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
                .unwrap();

            // Copy pre-delete `vectors.tivf` aside to simulate crash BEFORE `.tivf` rename!
            let tivf_path = dir.0.join("indexes").join("vectors.tivf");
            fs::copy(&tivf_path, &bak_tivf).unwrap();

            match mode {
                "partial_gdpr" | "whole_seg_gdpr" => {
                    db.delete_user_data("u2").unwrap();
                }
                "sql_delete_vacuum" => {
                    db.query("DELETE FROM spans WHERE user_id = 'u2'").unwrap();
                    db.query("VACUUM").unwrap();
                }
                _ => unreachable!(),
            }
            // Drop WITHOUT extra flush!
        }

        // Overwrite `vectors.tivf` with the saved pre-delete copy to simulate crash between
        // segment deletion and `.tivf` compaction!
        let tivf_path = dir.0.join("indexes").join("vectors.tivf");
        fs::copy(&bak_tivf, &tivf_path).unwrap();

        // Reopen: MUST detect stale `.tivf` via `ivf_exclusions.bin` and compact out ALL u2 IDs!
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let (hits_u2, _) = db2.search_vector_ivf(&u2_vec, 10, 0, None).unwrap();
        for h in &hits_u2 {
            assert!(
                !u2_sids.contains(&h.span_id),
                "TRA-22 crash probe ({mode}): deleted u2 span {:?} RESURRECTED from restored vectors.tivf!",
                h.span_id
            );
        }
        // Admin vector & u1 vector MUST still survive!
        let (hits_admin, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
        assert!(
            hits_admin.iter().any(|h| h.span_id == admin_sid),
            "TRA-22 crash probe ({mode}): admin vector lost after crash recovery!"
        );
        let (hits_u1, _) = db2.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
        assert!(
            hits_u1.iter().any(|h| h.span_id == u1_sid),
            "TRA-22 crash probe ({mode}): surviving u1 vector lost after crash recovery!"
        );
    }
}

#[test]
fn tra22_rabitq_bits2_bits4_kms_and_n_times_dim_over_500k_reopen() {
    // 1. TIV2 Bits2 + KMS master key and TIV2 Bits4 + KMS master key
    for (label, bits) in [("bits2_kms", IvfQuantBits::Bits2), ("bits4_kms", IvfQuantBits::Bits4)] {
        let dir = TempDirGuard::new(label);
        let dim = 32;
        let kr = make_test_keyring();
        let admin_sid = SpanId::new_random();
        let keep_sid = SpanId::new_random();
        let del_sid = SpanId::new_random();
        let q_admin = unit_vec(dim, 0);
        let q_keep = unit_vec(dim, 1);
        let q_del = unit_vec(dim, 2);

        {
            let mut cfg = DbConfig::new(&dir.0);
            cfg.key_ring = Some(kr.clone());
            let db = TrajectDb::open(cfg).unwrap();

            let t_keep = TraceId::new_random();
            let t_del = TraceId::new_random();
            db.ingest_spans(vec![
                make_span(t_keep, keep_sid, "keep_u", "keep", q_keep.clone(), 1),
                make_span(t_del, del_sid, "del_u", "del", q_del.clone(), 2),
            ])
            .unwrap();
            db.flush().unwrap();

            let mut items = Vec::new();
            items.push(IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: q_keep.clone(),
            });
            items.push(IvfVectorItem {
                trace_id: t_del,
                span_id: del_sid,
                tenant_id: String::new(),
                vector: q_del.clone(),
            });
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: q_admin.clone(),
            });
            for i in 0..40usize {
                items.push(IvfVectorItem {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    tenant_id: String::new(),
                    vector: unit_vec(dim, 3 + (i % (dim - 3))),
                });
            }
            let summary = db
                .build_ivf_vector_index(&items, &ivf_cfg(dim, bits, Some(kr.clone())))
                .unwrap();
            assert_eq!(summary.total_vectors, 43);

            db.delete_user_data("del_u").unwrap();
            let (h_del, _) = db.search_vector_ivf(&q_del, 10, 0, None).unwrap();
            assert!(!h_del.iter().any(|h| h.span_id == del_sid), "{label}: del_sid leaked live");
            let (h_adm, _) = db.search_vector_ivf(&q_admin, 5, 0, None).unwrap();
            assert!(h_adm.iter().any(|h| h.span_id == admin_sid), "{label}: admin lost live");
        }

        // Reopen with KMS KeyRing and verify!
        let mut cfg2 = DbConfig::new(&dir.0);
        cfg2.key_ring = Some(kr);
        let db2 = TrajectDb::open(cfg2).unwrap();
        let (h_del, _) = db2.search_vector_ivf(&q_del, 10, 0, None).unwrap();
        assert!(!h_del.iter().any(|h| h.span_id == del_sid), "{label}: del_sid resurrected");
        let (h_adm, _) = db2.search_vector_ivf(&q_admin, 5, 0, None).unwrap();
        assert!(h_adm.iter().any(|h| h.span_id == admin_sid), "{label}: admin lost on reopen");
        let (h_keep, _) = db2.search_vector_ivf(&q_keep, 5, 0, None).unwrap();
        assert!(h_keep.iter().any(|h| h.span_id == keep_sid), "{label}: keep_sid lost on reopen");
    }

    // 2. n * dim > 500,000 (8,000 vectors × 64 dims = 512,000 > 500,000 -> `use_raw_tv01` SQ8 path!)
    {
        let dir = TempDirGuard::new("over_500k_tv01");
        let dim = 64;
        let n_admin = 8_000usize;
        let admin_probe_sid = SpanId::new_random();
        let del_sid = SpanId::new_random();
        let q_admin = unit_vec(dim, 0);
        let q_del = unit_vec(dim, 1);
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            let t_del = TraceId::new_random();
            db.ingest_span(make_span(t_del, del_sid, "del_big", "del", q_del.clone(), 1))
                .unwrap();
            db.flush().unwrap();

            let mut items = Vec::with_capacity(n_admin + 2);
            items.push(IvfVectorItem {
                trace_id: t_del,
                span_id: del_sid,
                tenant_id: String::new(),
                vector: q_del.clone(),
            });
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_probe_sid,
                tenant_id: String::new(),
                vector: q_admin.clone(),
            });
            for i in 0..n_admin {
                items.push(IvfVectorItem {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    tenant_id: String::new(),
                    vector: unit_vec(dim, 2 + (i % (dim - 2))),
                });
            }
            let sum = db
                .build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
                .unwrap();
            assert_eq!(sum.total_vectors, (n_admin + 2) as u64);

            db.delete_user_data("del_big").unwrap();
            db.vacuum().unwrap();
        }
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let sum2 = db2
            .ivf_vector_summary()
            .unwrap()
            .expect("512k .tivf must survive reopen");
        assert_eq!(sum2.total_vectors, (n_admin + 1) as u64);
        let (h_del, _) = db2.search_vector_ivf(&q_del, 10, 0, None).unwrap();
        assert!(!h_del.iter().any(|h| h.span_id == del_sid));
        let (h_adm, _) = db2.search_vector_ivf(&q_admin, 5, 0, None).unwrap();
        assert!(h_adm.iter().any(|h| h.span_id == admin_probe_sid));
    }
}

#[test]
fn tra22_object_store_primary_writer_reopen_preserves_tivf() {
    let dir = TempDirGuard::new("obj_primary");
    let obj_dir = dir.0.join("obj_store");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let dim = 16;
    let admin_sid = SpanId::new_random();
    let admin_vec = unit_vec(dim, 0);

    let open_primary = |d: &Path| {
        let mut cfg = DbConfig::new(d);
        cfg.cold_store = Some(store.clone());
        cfg.object_store_prefix = "tra22_primary".into();
        cfg.object_store_primary = true;
        TrajectDb::open(cfg).unwrap()
    };

    {
        let db = open_primary(&data_dir);
        let mut items = vec![IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: admin_sid,
            tenant_id: String::new(),
            vector: admin_vec.clone(),
        }];
        for i in 1..12usize {
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: String::new(),
                vector: unit_vec(dim, i),
            });
        }
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        // Run `DELETE USER 'nobody'` and drop WITHOUT flush (triggers `gdpr_replayed` on reopen!)
        db.query("DELETE USER 'nobody'").unwrap();
    }

    let db2 = open_primary(&data_dir);
    assert!(
        data_dir.join("indexes").join("vectors.tivf").exists(),
        "TRA-22: object_store_primary=true writer reopen silently deleted vectors.tivf!"
    );
    assert_eq!(
        db2.ivf_vector_summary()
            .unwrap()
            .expect("ivf attached")
            .total_vectors,
        12
    );
    let (hits, _) = db2.search_vector_ivf(&admin_vec, 5, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == admin_sid));
}

#[cfg(unix)]
#[test]
fn tra22_readonly_indexes_dir_fails_loudly_drops_ivf_and_recovers_on_chmod() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("chmod_0500");
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let admin_vec = unit_vec(dim, 1);
    let u1_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    let idx_dir = dir.0.join("indexes");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let t_u1 = TraceId::new_random();
        db.ingest_span(make_span(t_u1, u1_sid, "u1", "u1_secret", u1_vec.clone(), 1))
            .unwrap();
        db.flush().unwrap();

        let mut items = vec![
            IvfVectorItem {
                trace_id: t_u1,
                span_id: u1_sid,
                tenant_id: String::new(),
                vector: u1_vec.clone(),
            },
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            },
        ];
        for i in 2..10usize {
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: String::new(),
                vector: unit_vec(dim, i),
            });
        }
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();

        // Make `indexes/` read-only so `.tivf` compaction temp file creation fails!
        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let err = db
            .delete_user_data("u1")
            .expect_err("delete_user_data MUST fail loudly when indexes/ is 0500");
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission")
                || err.to_string().to_ascii_lowercase().contains("denied")
                || err.to_string().to_ascii_lowercase().contains("read-only"),
            "expected permission error, got: {err}"
        );

        // Even after compaction failure, masked in-memory IVF stays attached (no silent HNSW
        // fallback or summary=None), u1 NEVER leaks, and admin vectors remain searchable!
        assert!(
            db.ivf_vector_summary().unwrap().is_some(),
            "TRA-22: transient chmod 0500 error must keep masked IVF attached instead of setting summary=None"
        );
        let (hits_ivf, _) = db.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
        assert!(
            !hits_ivf.iter().any(|h| h.span_id == u1_sid),
            "TRA-22: stale in-memory IVF leaked deleted u1 span after compaction failure!"
        );
        let (hits_admin_live, _) = db.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
        assert!(
            hits_admin_live.iter().any(|h| h.span_id == admin_sid),
            "TRA-22: live admin vector must remain searchable on masked IVF after chmod 0500 error"
        );
        // Fresh BM25/HNSW MUST also have been installed (u1 absent from BM25!)
        let bm25 = db.search_fulltext("u1_secret", 10).unwrap();
        assert!(
            !bm25.iter().any(|h| h.doc_ref.span_id == u1_sid),
            "TRA-22: fresh BM25 was discarded on IVF compaction error!"
        );

        // Restoring permissions and reopening MUST preserve surviving vectors and exclude u1!
        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (hits_u1, _) = db2.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
    assert!(!hits_u1.iter().any(|h| h.span_id == u1_sid), "u1 leaked after chmod 0700 reopen");
    let (hits_adm, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(
        hits_adm.iter().any(|h| h.span_id == admin_sid),
        "admin vector must recover after chmod 0700 + reopen!"
    );
}


#[cfg(unix)]
#[test]
fn tra22_zero_survivors_readonly_indexes_fails_closed_keeps_journal_and_recovers() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("zero_surv_0500");
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let u1_sid = SpanId::new_random();
    let idx_dir = dir.0.join("indexes");
    let journal_path = dir.0.join("ivf_exclusions.bin");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let t_u1 = TraceId::new_random();
        db.ingest_span(make_span(t_u1, u1_sid, "u1", "u1_only", u1_vec.clone(), 1))
            .unwrap();
        db.flush().unwrap();

        // Build IVF containing ONLY u1's vector -> 0 vectors survive after deleting u1!
        let items = vec![IvfVectorItem {
            trace_id: t_u1,
            span_id: u1_sid,
            tenant_id: String::new(),
            vector: u1_vec.clone(),
        }];
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();

        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let err = db
            .delete_user_data("u1")
            .expect_err("0-survivor unlink failure on chmod 0500 indexes/ MUST return Err");
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission")
                || err.to_string().to_ascii_lowercase().contains("denied")
                || err.to_string().to_ascii_lowercase().contains("read-only"),
            "expected permission error on 0-survivor unlink, got: {err}"
        );
        assert!(
            journal_path.exists(),
            "ivf_exclusions.bin MUST NOT be cleared when 0-survivor .tivf unlink fails!"
        );

        let (hits_live, _) = db.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
        assert!(
            !hits_live.iter().any(|h| h.span_id == u1_sid),
            "deleted u1 vector leaked live after 0-survivor unlink error"
        );

        fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Reopen after restoring permissions: pending journal MUST remove/compact stale .tivf so u1
    // NEVER resurrects!
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (hits_reopen, _) = db2.search_vector_ivf(&u1_vec, 10, 0, None).unwrap();
    assert!(
        !hits_reopen.iter().any(|h| h.span_id == u1_sid),
        "TRA-22 GDPR hole: deleted u1 vector resurrected on reopen after 0-survivor unlink failure!"
    );
}

#[cfg(unix)]
#[test]
fn tra22_ivf_write_error_invalidates_query_cache_and_writes_gdpr_audit_log() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("qcache_audit_0500");
    let dim = 16;
    let u1_vec = unit_vec(dim, 0);
    let admin_vec = unit_vec(dim, 1);
    let u1_sid = SpanId::new_random();
    let idx_dir = dir.0.join("indexes");

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let t_u1 = TraceId::new_random();
    db.ingest_span(make_span(t_u1, u1_sid, "u1", "u1_cached", u1_vec.clone(), 1))
        .unwrap();
    db.flush().unwrap();

    let items = vec![
        IvfVectorItem {
            trace_id: t_u1,
            span_id: u1_sid,
            tenant_id: String::new(),
            vector: u1_vec.clone(),
        },
        IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: admin_vec,
        },
    ];
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();

    // Prime default query cache by running the exact SELECT twice!
    let sql = "SELECT count() FROM spans WHERE user_id = 'u1'";
    assert_eq!(db.query(sql).unwrap().rows, vec![vec![JsonValue::Int(1)]]);
    assert_eq!(db.query(sql).unwrap().rows, vec![vec![JsonValue::Int(1)]]);

    fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let del_res = db.query("DELETE USER 'u1'");
    assert!(
        del_res.is_err(),
        "DELETE USER 'u1' must surface IVF compaction I/O error on chmod 0500 indexes/"
    );

    // Query cache MUST have been invalidated BEFORE returning the IVF error!
    let after = db.query(sql).unwrap();
    assert_eq!(
        after.rows,
        vec![vec![JsonValue::Int(0)]],
        "TRA-22: erased user's rows served from stale query cache after IVF I/O error!"
    );

    // GDPR audit log MUST record the deletion even though IVF compaction returned Err!
    let logs = db
        .audit_logger()
        .query_logs(100, Some("gdpr.delete"))
        .unwrap();
    assert!(
        logs.iter().any(|e| e.tenant == "u1" && e.resource.contains("user_id=u1")),
        "TRA-22: gdpr.delete audit log entry missing for 'u1' after IVF I/O error: {logs:?}"
    );

    fs::set_permissions(&idx_dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn tra22_cold_segment_general_delete_writes_journal_before_rewrite_and_recovers_crash() {
    let dir = TempDirGuard::new("cold_delete_crash");
    let obj_dir = dir.0.join("cold_obj");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let cold_store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let dim = 16;
    let del_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);
    let del_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    let bak_tivf = dir.0.join("vectors.tivf.bak");

    let open_cold = |d: &Path| {
        let mut cfg = DbConfig::new(d);
        cfg.cold_store = Some(cold_store.clone());
        TrajectDb::open(cfg).unwrap()
    };

    {
        let db = open_cold(&data_dir);
        let t_del = TraceId::new_random();
        let t_keep = TraceId::new_random();
        db.ingest_spans(vec![
            make_span(t_del, del_sid, "u_cold", "cold_del_target", del_vec.clone(), 1),
            make_span(t_keep, keep_sid, "u_cold", "cold_keep_row", keep_vec.clone(), 2),
        ])
        .unwrap();
        db.flush().unwrap();

        let pol = RetentionPolicy {
            policy_id: "cold_test".into(),
            warm_after_secs: Some(1),
            cold_after_secs: Some(2),
            tape_after_secs: None,
            expire_after_secs: None,
            ..RetentionPolicy::default()
        };
        db.set_retention_policy(pol).unwrap();
        // Tier the flushed segment to the attached `cfg.cold_store` (cold_store=None uses attached!)
        let future_ns = 1_700_000_000_000_000_000u64 + 60 * 1_000_000_000;
        let ret = db
            .apply_retention(None, None, Some(future_ns))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "expected 1 segment tiered to cold remote store, got: {ret:?}"
        );
        // Positive control: cold-remote segment is live and queryable before DELETE.
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE name = 'cold_del_target'")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]]
        );

        let items = vec![
            IvfVectorItem {
                trace_id: t_del,
                span_id: del_sid,
                tenant_id: String::new(),
                vector: del_vec.clone(),
            },
            IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: keep_vec.clone(),
            },
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            },
        ];
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();

        let tivf_path = data_dir.join("indexes").join("vectors.tivf");
        fs::copy(&tivf_path, &bak_tivf).unwrap();

        db.query("DELETE FROM spans WHERE name = 'cold_del_target'")
            .unwrap();
    }

    fs::copy(&bak_tivf, data_dir.join("indexes").join("vectors.tivf")).unwrap();

    let db2 = open_cold(&data_dir);
    let (h_del, _) = db2.search_vector_ivf(&del_vec, 10, 0, None).unwrap();
    assert!(
        !h_del.iter().any(|h| h.span_id == del_sid),
        "TRA-22: cold-segment deleted span resurrected from restored .tivf!"
    );
    let (h_keep, _) = db2.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(h_keep.iter().any(|h| h.span_id == keep_sid));
    let (h_adm, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(h_adm.iter().any(|h| h.span_id == admin_sid));
}

#[test]
fn tra22_cold_put_fault_verifies_journal_order_and_rolls_back_on_zero_delete() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::error::{DbError, Result as DbResult};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    struct FaultColdStore {
        inner: LocalFsObjectStore,
        journal_path: PathBuf,
        saw_journal_on_put: AtomicBool,
        fail_put: AtomicBool,
        fail_get: AtomicBool,
    }
    impl ObjectStore for FaultColdStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            if self.journal_path.exists() {
                self.saw_journal_on_put.store(true, Ordering::SeqCst);
            }
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            if self.journal_path.exists() {
                self.saw_journal_on_put.store(true, Ordering::SeqCst);
            }
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold PUT failure".into()));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET failure".into()));
            }
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(DbError::Storage("injected cold GET range failure".into()));
            }
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = TempDirGuard::new("cold_fault_journal");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    let journal_path = data_dir.join("ivf_exclusions.bin");
    let store = Arc::new(FaultColdStore {
        inner: LocalFsObjectStore::new(&obj_dir).unwrap(),
        journal_path: journal_path.clone(),
        saw_journal_on_put: AtomicBool::new(false),
        fail_put: AtomicBool::new(false),
        fail_get: AtomicBool::new(false),
    });

    let dim = 16;
    let del_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let del_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();

    // Part A: object_store_primary mode — cold DELETE uploads replacement via `store.put()`.
    // Inject PUT failure -> journal MUST already exist when PUT is called, and because 0 rows
    // were deleted, journal MUST be rolled back so del_sid is NOT over-excluded!
    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(store.clone() as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "tra22_fault".into();
    let db = TrajectDb::open(cfg).unwrap();
    let t_del = TraceId::new_random();
    let t_keep = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(t_del, del_sid, "u1", "cold_victim", del_vec.clone(), 0),
        make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
    ])
    .unwrap();
    db.flush().unwrap();

    let items = vec![
        IvfVectorItem {
            trace_id: t_del,
            span_id: del_sid,
            tenant_id: String::new(),
            vector: del_vec.clone(),
        },
        IvfVectorItem {
            trace_id: t_keep,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        },
    ];
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();

    store.fail_put.store(true, Ordering::SeqCst);
    let err = db
        .query("DELETE FROM spans WHERE name = 'cold_victim'")
        .expect_err("injected cold PUT failure must abort DELETE");
    assert!(err.to_string().contains("injected cold PUT failure"), "{err}");
    assert!(
        store.saw_journal_on_put.load(Ordering::SeqCst),
        "ivf_exclusions.bin must be written strictly BEFORE cold PUT rewrite"
    );
    assert!(
        !journal_path.exists(),
        "failed DELETE that deleted 0 rows must roll back ivf_exclusions.bin so live vectors stay visible"
    );
    store.fail_put.store(false, Ordering::SeqCst);
    db.rebuild_secondary_indexes().unwrap();
    let (hits, _) = db.search_vector_ivf(&del_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().any(|h| h.span_id == del_sid),
        "live vector must NOT be over-excluded after failed cold DELETE"
    );
    drop(db);

    // Part B: attached cold tier — inject GET failure during retention expiry ->
    // retention MUST fail closed when cold segment IDs cannot be read and NOT expire segment!
    let data_dir_b = dir.0.join("data_ret_fault");
    let mut cfg_b = DbConfig::new(&data_dir_b);
    cfg_b.cold_store = Some(store.clone() as Arc<dyn ObjectStore>);
    let db_b = TrajectDb::open(cfg_b).unwrap();
    db_b.ingest_spans(vec![
        make_span(t_del, del_sid, "u1", "cold_victim", del_vec.clone(), 0),
        make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
    ])
    .unwrap();
    db_b.flush().unwrap();
    db_b.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    let pol = RetentionPolicy {
        policy_id: "to_cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(120),
        tape_after_secs: None,
        expire_after_secs: None,
        ..RetentionPolicy::default()
    };
    db_b.set_retention_policy(pol).unwrap();
    let now_ns = 1_700_000_000_000_000_000u64 + 600 * 1_000_000_000;
    db_b.apply_retention(None, None, Some(now_ns)).unwrap();
    // Reopen so the cold segment is mounted purely via remote ObjectStore (no in-RAM mmap).
    drop(db_b);
    let mut cfg_b2 = DbConfig::new(&data_dir_b);
    cfg_b2.cold_store = Some(store.clone() as Arc<dyn ObjectStore>);
    let db_b = TrajectDb::open(cfg_b2).unwrap();

    let exp_pol = RetentionPolicy {
        policy_id: "expire_cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(120),
        tape_after_secs: None,
        expire_after_secs: Some(500),
        ..RetentionPolicy::default()
    };
    db_b.set_retention_policy(exp_pol).unwrap();
    store.fail_get.store(true, Ordering::SeqCst);
    let ret_err = db_b
        .apply_retention(None, None, Some(now_ns + 1_000_000_000_000))
        .expect_err("retention expiry must fail closed when cold segment IDs cannot be read");
    assert!(ret_err.to_string().contains("injected cold GET"), "{ret_err}");
    store.fail_get.store(false, Ordering::SeqCst);
    let cnt = db_b.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 2, "failed retention must not have expired the segment");
}

#[test]
fn tra22_concurrent_build_vs_delete_and_journal_pruning() {
    let dir = TempDirGuard::new("race_and_prune");
    let dim = 16;
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
    let mut all_items = Vec::new();
    for u in 0..20usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let vec = unit_vec(dim, u % dim);
        db.ingest_span(make_span(tid, sid, &format!("user_{u}"), "s", vec.clone(), u as u64))
            .unwrap();
        all_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: String::new(),
            vector: vec,
        });
    }
    db.flush().unwrap();
    let cfg = ivf_cfg(dim, IvfQuantBits::Bits1, None);
    db.build_ivf_vector_index(&all_items, &cfg).unwrap();

    // Concurrent build vs delete must never return Corruption or unlink vectors.tivf!
    let db_b = Arc::clone(&db);
    let items_b = all_items.clone();
    let cfg_b = cfg.clone();
    let builder = std::thread::spawn(move || {
        for _ in 0..8 {
            db_b.build_ivf_vector_index(&items_b, &cfg_b).unwrap();
        }
    });
    for u in 0..5usize {
        db.delete_user_data(&format!("user_{u}")).unwrap();
    }
    builder.join().unwrap();
    assert!(dir.0.join("indexes").join("vectors.tivf").exists());

    // Journal pruning: deleting 5 more users sequentially keeps ivf_exclusions.bin bounded
    // to only the latest batch (not monotonically accumulating all prior applied IDs).
    db.build_ivf_vector_index(&all_items[5..], &cfg).unwrap();
    db.delete_user_data("user_5").unwrap();
    let sz1 = fs::metadata(dir.0.join("ivf_exclusions.bin")).unwrap().len();
    for u in 6..12usize {
        db.delete_user_data(&format!("user_{u}")).unwrap();
    }
    let sz_last = fs::metadata(dir.0.join("ivf_exclusions.bin")).unwrap().len();
    assert_eq!(
        sz_last, sz1,
        "ivf_exclusions.bin must prune previously applied entries instead of growing unboundedly (sz1={sz1}, sz_last={sz_last})"
    );
}

/// A GDPR delete lands after `build_ivf_vector_index` has read its items and built the temp
/// file outside the lock, but before the install takes the write lock. The install must not
/// bring the deleted vectors back, live or after a reopen, both when it replaces an existing
/// `.tivf` and when it is the first build (no `.tivf` or journal on disk yet).
#[test]
fn tra22_delete_between_unlocked_build_and_install_is_not_resurrected() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::engine::set_ivf_build_before_install_hook;

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_ivf_build_before_install_hook(None);
        }
    }
    let _hook_lock = IVF_BUILD_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let admin_vec = unit_vec(dim, 1);
    for prebuilt in [true, false] {
        let dir = TempDirGuard::new(if prebuilt { "race_hook_replace" } else { "race_hook_first" });
        let admin_sid = SpanId::new_random();
        let mut victim_sids = HashSet::new();
        {
            let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
            let t_victim = TraceId::new_random();
            let mut items = Vec::new();
            let mut spans = Vec::new();
            for i in 0..4u64 {
                let sid = SpanId::new_random();
                victim_sids.insert(sid);
                spans.push(make_span(t_victim, sid, "victim", &format!("v_{i}"), victim_vec.clone(), i));
                items.push(IvfVectorItem {
                    trace_id: t_victim,
                    span_id: sid,
                    tenant_id: String::new(),
                    vector: victim_vec.clone(),
                });
            }
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            });
            let cfg = ivf_cfg(dim, IvfQuantBits::Bits1, None);
            if prebuilt {
                db.build_ivf_vector_index(&items, &cfg).unwrap();
            }

            // Fire once, and only for this test's data dir (other tests in this binary build
            // indexes concurrently): erase the victim between the unlocked build and the install.
            let fired = Arc::new(AtomicBool::new(false));
            let hook_fired = Arc::clone(&fired);
            let hook_db = Arc::downgrade(&db);
            let hook_dir = dir.0.clone();
            let guard = HookGuard;
            set_ivf_build_before_install_hook(Some(Arc::new(move |data_dir: &Path| {
                if data_dir != hook_dir.as_path() || hook_fired.swap(true, Ordering::SeqCst) {
                    return;
                }
                if let Some(db) = hook_db.upgrade() {
                    db.delete_user_data("victim").unwrap();
                }
            })));
            db.build_ivf_vector_index(&items, &cfg).unwrap();
            drop(guard);
            assert!(
                fired.load(Ordering::SeqCst),
                "prebuilt={prebuilt}: the delete must run inside the build window"
            );

            assert!(
                db.ivf_vector_summary().unwrap().is_some(),
                "prebuilt={prebuilt}: the new index must stay attached"
            );
            let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
            for h in &hits {
                assert!(
                    !victim_sids.contains(&h.span_id),
                    "TRA-22 (prebuilt={prebuilt}): span {:?} deleted during the build was installed back",
                    h.span_id
                );
            }
            let (hits, _) = db.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
            assert!(
                hits.iter().any(|h| h.span_id == admin_sid),
                "prebuilt={prebuilt}: admin vector lost by the raced install"
            );
            db.flush().unwrap();
        }

        // The raced exclusions must be durable: reopen compacts them out of the new file.
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let summary = db2
            .ivf_vector_summary()
            .unwrap()
            .expect("index must survive the reopen");
        assert_eq!(
            summary.total_vectors, 1,
            "prebuilt={prebuilt}: only the admin vector may remain after reopen"
        );
        let (hits, _) = db2.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
        for h in &hits {
            assert!(
                !victim_sids.contains(&h.span_id),
                "TRA-22 (prebuilt={prebuilt}): deleted span {:?} came back after reopen",
                h.span_id
            );
        }
        let (hits, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
        assert!(
            hits.iter().any(|h| h.span_id == admin_sid),
            "prebuilt={prebuilt}: admin vector lost after reopen"
        );
    }
}

/// A cold DELETE whose `ObjectStoreManifest` CAS already retired the purged row, but whose local
/// MANIFEST commit then fails, must keep the `.tivf` exclusion journal. Rolling it back would let
/// the next rebuild or reopen keep serving a vector whose row is gone from the active manifest.
#[test]
fn tra22_failed_delete_after_remote_manifest_cas_keeps_exclusion_journal() {
    use trajectdb::storage::object_store::ObjectStore;

    let dir = TempDirGuard::new("cas_then_local_fail");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "tra22_cas".into();
    let db = TrajectDb::open(cfg).unwrap();

    let dim = 16;
    let del_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let del_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();
    let t_del = TraceId::new_random();
    let t_keep = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(t_del, del_sid, "u1", "cold_victim", del_vec.clone(), 0),
        make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
    ])
    .unwrap();
    db.flush().unwrap();
    let items = vec![
        IvfVectorItem {
            trace_id: t_del,
            span_id: del_sid,
            tenant_id: String::new(),
            vector: del_vec,
        },
        IvfVectorItem {
            trace_id: t_keep,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec,
        },
    ];
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    let journal_path = data_dir.join("ivf_exclusions.bin");
    assert!(!journal_path.exists(), "a fresh build leaves no exclusion journal");

    // The replacement upload and the manifest CAS succeed; only the local MANIFEST rewrite,
    // whose temp file name is fixed, is blocked.
    let blocker = data_dir.join("segments").join("MANIFEST.tmp");
    fs::create_dir_all(&blocker).unwrap();
    let res = db.query("DELETE FROM spans WHERE name = 'cold_victim'");
    fs::remove_dir_all(&blocker).unwrap();
    assert!(res.is_err(), "the blocked local MANIFEST commit must fail the DELETE");
    assert!(
        journal_path.exists(),
        "TRA-22: exclusion journal rolled back although the remote manifest CAS already removed the row"
    );
}

#[test]
fn tra22_retention_expiry_writes_ivf_journal_and_excludes_expired_spans() {
    let dir = TempDirGuard::new("retention_expire_ivf");
    let dim = 16;
    let exp_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);
    let exp_sid = SpanId::new_random();
    let keep_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    let bak_tivf = dir.0.join("vectors.tivf.bak");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let t_exp = TraceId::new_random();
        let t_keep = TraceId::new_random();
        db.ingest_span(make_span(t_exp, exp_sid, "u1", "expired_span", exp_vec.clone(), 0))
            .unwrap();
        db.flush().unwrap();
        db.ingest_span(make_span(
            t_keep,
            keep_sid,
            "u1",
            "fresh_span",
            keep_vec.clone(),
            10_000 * 1_000_000_000,
        ))
        .unwrap();
        db.flush().unwrap();

        let items = vec![
            IvfVectorItem {
                trace_id: t_exp,
                span_id: exp_sid,
                tenant_id: String::new(),
                vector: exp_vec.clone(),
            },
            IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: keep_vec.clone(),
            },
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: admin_sid,
                tenant_id: String::new(),
                vector: admin_vec.clone(),
            },
        ];
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        fs::copy(dir.0.join("indexes").join("vectors.tivf"), &bak_tivf).unwrap();

        let pol = RetentionPolicy {
            policy_id: "expire_old".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(120),
            tape_after_secs: None,
            expire_after_secs: Some(5_000),
            ..RetentionPolicy::default()
        };
        db.set_retention_policy(pol).unwrap();
        let now_ns = 1_700_000_000_000_000_000u64 + 10_000 * 1_000_000_000 + 10;
        let rep = db.apply_retention(None, None, Some(now_ns)).unwrap();
        assert_eq!(rep.get("expired").and_then(|v| v.as_i64()), Some(1));

        let (h_exp, _) = db.search_vector_ivf(&exp_vec, 10, 0, None).unwrap();
        assert!(
            !h_exp.iter().any(|h| h.span_id == exp_sid),
            "expired span must be excluded from .tivf live"
        );
    }

    fs::copy(&bak_tivf, dir.0.join("indexes").join("vectors.tivf")).unwrap();
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (h_exp, _) = db2.search_vector_ivf(&exp_vec, 10, 0, None).unwrap();
    assert!(
        !h_exp.iter().any(|h| h.span_id == exp_sid),
        "TRA-22: retention-expired span resurrected from restored .tivf!"
    );
    let (h_keep, _) = db2.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(h_keep.iter().any(|h| h.span_id == keep_sid));
    let (h_adm, _) = db2.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(h_adm.iter().any(|h| h.span_id == admin_sid));
}

/// A SQL DELETE journals its exclusions, then fails on the cold PUT before it removes any row,
/// while `build_ivf_vector_index` is between its unlocked build and the install. The rollback
/// must cover the build capture as well as the journal file. Otherwise the install masks the
/// still-live vector and journals it as pending, and the next rebuild compacts it out.
#[test]
fn tra22_failed_delete_during_unlocked_build_keeps_live_vector() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::engine::set_ivf_build_before_install_hook;
    use trajectdb::storage::object_store::ObjectStore;

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_ivf_build_before_install_hook(None);
        }
    }
    let _hook_lock = IVF_BUILD_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    for prebuilt in [true, false] {
        let dir = TempDirGuard::new(if prebuilt {
            "failed_del_build_replace"
        } else {
            "failed_del_build_first"
        });
        let data_dir = dir.0.join("db");
        fs::create_dir_all(&data_dir).unwrap();
        let store = Arc::new(toggle_store::ToggleColdStore::new(&dir.0.join("obj")));
        let dyn_store: Arc<dyn ObjectStore> = store.clone();
        let mut cfg = DbConfig::new(&data_dir);
        cfg.cold_store = Some(dyn_store);
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "tra22_failed_del_build".into();
        let db = Arc::new(TrajectDb::open(cfg).unwrap());

        let victim_sid = SpanId::new_random();
        let keep_sid = SpanId::new_random();
        let t_victim = TraceId::new_random();
        let t_keep = TraceId::new_random();
        db.ingest_spans(vec![
            make_span(t_victim, victim_sid, "u1", "cold_victim", victim_vec.clone(), 0),
            make_span(t_keep, keep_sid, "u2", "cold_survivor", keep_vec.clone(), 0),
        ])
        .unwrap();
        db.flush().unwrap();
        let items = vec![
            IvfVectorItem {
                trace_id: t_victim,
                span_id: victim_sid,
                tenant_id: String::new(),
                vector: victim_vec.clone(),
            },
            IvfVectorItem {
                trace_id: t_keep,
                span_id: keep_sid,
                tenant_id: String::new(),
                vector: keep_vec.clone(),
            },
        ];
        let cfg_ivf = ivf_cfg(dim, IvfQuantBits::Bits1, None);
        if prebuilt {
            db.build_ivf_vector_index(&items, &cfg_ivf).unwrap();
        }

        // Fire once, and only for this data dir: run a DELETE whose cold PUT fails after its
        // exclusion was journaled, between the unlocked build and the install.
        let delete_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let hook_err = Arc::clone(&delete_err);
        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = Arc::clone(&fired);
        let hook_db = Arc::downgrade(&db);
        let hook_store = Arc::clone(&store);
        let hook_dir = data_dir.clone();
        let guard = HookGuard;
        set_ivf_build_before_install_hook(Some(Arc::new(move |d: &Path| {
            if d != hook_dir.as_path() || hook_fired.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(db) = hook_db.upgrade() {
                hook_store.fail_put.store(true, Ordering::SeqCst);
                let res = db.query("DELETE FROM spans WHERE name = 'cold_victim'");
                hook_store.fail_put.store(false, Ordering::SeqCst);
                let msg = match res {
                    Ok(_) => "DELETE succeeded".to_string(),
                    Err(e) => e.to_string(),
                };
                *hook_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            }
        })));
        db.build_ivf_vector_index(&items, &cfg_ivf).unwrap();
        drop(guard);
        assert!(
            fired.load(Ordering::SeqCst),
            "prebuilt={prebuilt}: the DELETE must run inside the build window"
        );
        let msg = delete_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_default();
        assert!(
            msg.contains("injected cold PUT failure"),
            "prebuilt={prebuilt}: the DELETE must fail on the injected cold PUT, got: {msg}"
        );

        // The failed DELETE removed nothing, so nothing may be excluded.
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE name = 'cold_victim'")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]],
            "prebuilt={prebuilt}: the failed DELETE must not remove the row"
        );
        assert!(
            !data_dir.join("ivf_exclusions.bin").exists(),
            "TRA-22 (prebuilt={prebuilt}): the install journaled the live vector of a DELETE that removed nothing"
        );
        let check = |when: &str| {
            let summary = db
                .ivf_vector_summary()
                .unwrap()
                .unwrap_or_else(|| panic!("prebuilt={prebuilt} ({when}): index must stay attached"));
            assert_eq!(
                summary.total_vectors, 2,
                "prebuilt={prebuilt} ({when}): both live vectors must stay in the index"
            );
            let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
            assert!(
                hits.iter().any(|h| h.span_id == victim_sid),
                "TRA-22 (prebuilt={prebuilt}, {when}): live vector of a failed DELETE was excluded"
            );
            let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
            assert!(
                hits.iter().any(|h| h.span_id == keep_sid),
                "prebuilt={prebuilt} ({when}): surviving vector lost"
            );
        };
        check("after install");
        // A rebuild compacts every pending journal entry out of the `.tivf`.
        db.rebuild_secondary_indexes().unwrap();
        check("after rebuild");
    }
}

/// A follower applying a replicated `GdprPurgeUser` reads every segment the purge may touch
/// before it journals or deletes anything. When a segment cannot be read, the apply must fail,
/// purge no row and journal no exclusion. A retry after the fault clears completes the purge.
#[test]
fn tra22_follower_gdpr_purge_user_read_failure_purges_nothing_and_journals_nothing() {
    use std::sync::atomic::Ordering;
    use trajectdb::storage::object_store::ObjectStore;
    use trajectdb::storage::wal::{WalEntry, WalRecordType};

    let dir = TempDirGuard::new("follower_gdpr_read_fault");
    let data_dir = dir.0.join("db");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(toggle_store::ToggleColdStore::new(&dir.0.join("obj")));
    let open = || {
        let dyn_store: Arc<dyn ObjectStore> = store.clone();
        let mut cfg = DbConfig::new(&data_dir);
        cfg.cold_store = Some(dyn_store);
        TrajectDb::open(cfg).unwrap()
    };
    let count = |db: &TrajectDb, user: &str| -> i64 {
        db.query(&format!("SELECT count() FROM spans WHERE user_id = '{user}'"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap()
    };

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let admin_vec = unit_vec(dim, 2);
    let victim_sids: HashSet<SpanId> = (0..2).map(|_| SpanId::new_random()).collect();
    let keep_sid = SpanId::new_random();
    let admin_sid = SpanId::new_random();
    {
        let db = open();
        let t_victim = TraceId::new_random();
        let t_keep = TraceId::new_random();
        let mut spans = Vec::new();
        let mut items = Vec::new();
        for (i, sid) in victim_sids.iter().enumerate() {
            spans.push(make_span(
                t_victim,
                *sid,
                "u_victim",
                &format!("victim_{i}"),
                victim_vec.clone(),
                i as u64,
            ));
            items.push(IvfVectorItem {
                trace_id: t_victim,
                span_id: *sid,
                tenant_id: String::new(),
                vector: victim_vec.clone(),
            });
        }
        spans.push(make_span(t_keep, keep_sid, "u_keep", "keep", keep_vec.clone(), 5));
        items.push(IvfVectorItem {
            trace_id: t_keep,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        });
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: admin_sid,
            tenant_id: String::new(),
            vector: admin_vec.clone(),
        });
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "to_cold".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(120),
            tape_after_secs: None,
            expire_after_secs: None,
            ..RetentionPolicy::default()
        })
        .unwrap();
        let ret = db
            .apply_retention(
                None,
                None,
                Some(1_700_000_000_000_000_000u64 + 600 * 1_000_000_000),
            )
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the segment must be tiered to the cold store, got: {ret:?}"
        );
    }

    // Reopen so the cold segment is read only through the object store.
    let db = open();
    let journal_path = data_dir.join("ivf_exclusions.bin");
    assert!(!journal_path.exists(), "a fresh build leaves no exclusion journal");
    let purge_ver = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut payload = b"V2\0".to_vec();
    payload.extend_from_slice(&purge_ver.to_le_bytes());
    payload.extend_from_slice(b"u_victim");
    let purge = WalEntry {
        lsn: 50_000,
        record_type: WalRecordType::GdprPurgeUser,
        payload,
    };

    store.fail_get.store(true, Ordering::SeqCst);
    let res = db.apply_replicated_wal_entries(vec![purge.clone()]);
    store.fail_get.store(false, Ordering::SeqCst);
    let err = res.expect_err("an unreadable segment must fail the replicated GdprPurgeUser apply");
    assert!(err.to_string().contains("injected cold GET"), "{err}");
    assert!(
        !journal_path.exists(),
        "TRA-22: a failed apply journaled a partial exclusion set"
    );
    assert_eq!(count(&db, "u_victim"), 2, "a failed apply must purge no row");
    assert_eq!(count(&db, "u_keep"), 1);
    let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().any(|h| victim_sids.contains(&h.span_id)),
        "the rows are still live, so the failed apply must not exclude their vectors"
    );

    // Retry once the store reads again: the purge completes and excludes the vectors.
    db.apply_replicated_wal_entries(vec![purge]).unwrap();
    assert_eq!(count(&db, "u_victim"), 0, "the retried purge must remove the rows");
    assert_eq!(count(&db, "u_keep"), 1, "the purge must keep other users' rows");
    let (hits, _) = db.search_vector_ivf(&victim_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().all(|h| !victim_sids.contains(&h.span_id)),
        "TRA-22: purged span vectors still served after the retried apply"
    );
    let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == keep_sid));
    let (hits, _) = db.search_vector_ivf(&admin_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == admin_sid));
}

/// `[trace_id | span_id]`, the form `ivf_exclusions.bin` stores an excluded vector ID in.
fn packed_ivf_id(tid: TraceId, sid: SpanId) -> [u8; 24] {
    let mut id = [0u8; 24];
    id[..16].copy_from_slice(&tid.0);
    id[16..].copy_from_slice(&sid.0);
    id
}

/// With no key ring, `ivf_exclusions.bin` is written in plaintext and shows the excluded IDs,
/// which the plaintext span segments of the same directory also hold (documented). Enabling
/// whole-DB encryption on the directory seals it, after which the file shows neither the
/// journal header nor the IDs, and the excluded vector stays excluded.
#[test]
fn ivf_exclusion_journal_plaintext_without_key_ring_and_sealed_by_tde_upgrade() {
    use trajectdb::crypto::aead::is_aead_envelope;

    let dir = TempDirGuard::new("journal_tde_seal");
    let dim = 16;
    let gone_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let (gone_tid, gone_sid) = (TraceId::new_random(), SpanId::new_random());
    let (keep_tid, keep_sid) = (TraceId::new_random(), SpanId::new_random());
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.ingest_spans(vec![
        make_span(gone_tid, gone_sid, "u_gone", "gone", gone_vec.clone(), 1),
        make_span(keep_tid, keep_sid, "u_keep", "keep", keep_vec.clone(), 2),
    ])
    .unwrap();
    db.flush().unwrap();
    let mut items = vec![
        IvfVectorItem {
            trace_id: gone_tid,
            span_id: gone_sid,
            tenant_id: String::new(),
            vector: gone_vec.clone(),
        },
        IvfVectorItem {
            trace_id: keep_tid,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        },
    ];
    for i in 0..4 {
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: unit_vec(dim, 2 + i),
        });
    }
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    db.delete_user_data("u_gone").unwrap();

    let gone_id = packed_ivf_id(gone_tid, gone_sid);
    let journal_path = dir.0.join("ivf_exclusions.bin");
    let plain = fs::read(&journal_path).unwrap();
    assert!(
        plain.starts_with(b"TIVE01") && !is_aead_envelope(&plain),
        "with no key ring the exclusion journal is plaintext"
    );
    assert!(
        plain.windows(24).any(|w| w == gone_id.as_slice()),
        "the plaintext journal names the excluded vector ID"
    );

    db.rotate_encryption_key(1, [0x5Au8; 32]).unwrap();
    let sealed = fs::read(&journal_path).unwrap();
    assert!(
        is_aead_envelope(&sealed) && !sealed.starts_with(b"TIVE01"),
        "enabling TDE must seal the exclusion journal"
    );
    assert!(
        !sealed.windows(24).any(|w| w == gone_id.as_slice()),
        "the sealed journal must not show the excluded vector ID"
    );
    let (hits, _) = db.search_vector_ivf(&gone_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().all(|h| h.span_id != gone_sid),
        "the deleted span's vector must stay excluded after the upgrade"
    );
    let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == keep_sid));
}

/// A delete that excludes vectors from an attached remote `.tivf` detaches it fail-closed and
/// records the deleted IDs in `ivf_exclusions_remote.bin`. `VACUUM` keeps it detached. Attaching
/// the same remote file again, in the same process or after a restart, masks the deleted IDs:
/// the IVF index answers again (not HNSW) and never returns a deleted vector.
#[test]
fn remote_ivf_detached_by_delete_user_masks_the_deletes_when_attached_again() {
    let dir = TempDirGuard::new("remote_keep_attached");
    let build_dir = dir.0.join("build_src");
    let data_dir = dir.0.join("db");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(dir.0.join("obj")).unwrap());

    let dim = 16;
    let gone_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let t_gone = TraceId::new_random();
    let t_keep = TraceId::new_random();
    let gone_sids: Vec<SpanId> = (0..2).map(|_| SpanId::new_random()).collect();
    let keep_sid = SpanId::new_random();
    let mut items: Vec<IvfVectorItem> = gone_sids
        .iter()
        .map(|sid| IvfVectorItem {
            trace_id: t_gone,
            span_id: *sid,
            tenant_id: String::new(),
            vector: gone_vec.clone(),
        })
        .collect();
    items.push(IvfVectorItem {
        trace_id: t_keep,
        span_id: keep_sid,
        tenant_id: String::new(),
        vector: keep_vec.clone(),
    });
    for i in 0..4 {
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: unit_vec(dim, 2 + i),
        });
    }
    // Built in a separate store, so `data_dir` has no local `vectors.tivf`.
    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        trajectdb::storage::ivf_vector::IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/keep_attached.tivf",
        )
        .unwrap()
    };

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        let mut spans: Vec<Span> = gone_sids
            .iter()
            .enumerate()
            .map(|(i, sid)| {
                make_span(t_gone, *sid, "u_gone", &format!("gone_{i}"), gone_vec.clone(), i as u64)
            })
            .collect();
        spans.push(make_span(t_keep, keep_sid, "u_keep", "keep", keep_vec.clone(), 10));
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        db.attach_remote_ivf_vector_index("remote/keep_attached.tivf", remote_bytes, store.clone())
            .unwrap();
        assert!(!data_dir.join("indexes").join("vectors.tivf").exists());

        db.delete_user_data("u_gone").unwrap();
        assert!(
            db.ivf_vector_summary().unwrap().is_none(),
            "a delete that excludes vectors from the remote IVF index must detach it"
        );
        assert_eq!(
            db.ivf_unavailable_reason().unwrap(),
            Some("ivf_remote_detached_after_exclusions")
        );
        let (hits, _, used) = db
            .search_vector_ivf_reporting_index(&gone_vec, 10, 0, None)
            .unwrap();
        assert_eq!(used, "hnsw", "after the detach the HNSW index answers");
        assert!(
            hits.iter().all(|h| !gone_sids.contains(&h.span_id)),
            "deleted span vectors returned after the detach: {hits:?}"
        );
        let remote_journal = fs::read(data_dir.join("ivf_exclusions_remote.bin")).unwrap();
        for sid in &gone_sids {
            let id = packed_ivf_id(t_gone, *sid);
            assert!(
                remote_journal.windows(24).any(|w| w == id.as_slice()),
                "the remote exclusion journal must list every deleted ID"
            );
        }

        // SQL `VACUUM` rebuilds the indexes and never attaches the remote index again.
        db.query("VACUUM").unwrap();
        assert!(
            db.ivf_vector_summary().unwrap().is_none(),
            "the remote IVF index must stay detached after VACUUM"
        );

        // Attaching the same remote file again masks the journaled IDs, and it answers again.
        db.attach_remote_ivf_vector_index("remote/keep_attached.tivf", remote_bytes, store.clone())
            .unwrap();
        let summary = db
            .ivf_vector_summary()
            .unwrap()
            .expect("the remote IVF index is attached again");
        assert!(summary.is_remote);
        let (hits, _, used) = db
            .search_vector_ivf_reporting_index(&gone_vec, 10, 0, None)
            .unwrap();
        assert_eq!(used, "ivf", "the attached remote IVF index must answer, not HNSW");
        assert!(
            hits.iter().all(|h| !gone_sids.contains(&h.span_id)),
            "deleted span vectors returned by the attached remote index: {hits:?}"
        );
        let (hits, _, used) = db
            .search_vector_ivf_reporting_index(&keep_vec, 10, 0, None)
            .unwrap();
        assert_eq!(used, "ivf");
        assert!(hits.iter().any(|h| h.span_id == keep_sid));
    }

    // Restart and attach the same remote file again: the journal masks the deleted IDs.
    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    db.attach_remote_ivf_vector_index("remote/keep_attached.tivf", remote_bytes, store)
        .unwrap();
    let (hits, _) = db.search_vector_ivf(&gone_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().all(|h| !gone_sids.contains(&h.span_id)),
        "deleted span vectors returned after a restart and a new attach: {hits:?}"
    );
    let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == keep_sid));
}

/// With no `.tivf` index attached, an IVF search is answered by HNSW. The search reports it in
/// `index_used` and counts it in `trajectdb_vector_index_fallback_total`.
#[test]
fn ivf_search_without_tivf_reports_hnsw_and_counts_fallback() {
    let dir = TempDirGuard::new("ivf_fallback_metric");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let metrics = db.prometheus_metrics().unwrap();
    assert!(
        metrics.contains("\ntrajectdb_vector_index_fallback_total 0\n"),
        "no fallback before the first search"
    );
    let (_, _, used) = db
        .search_vector_ivf_reporting_index(&unit_vec(16, 0), 5, 0, None)
        .unwrap();
    assert_eq!(used, "hnsw");
    let metrics = db.prometheus_metrics().unwrap();
    assert!(
        metrics.contains("\ntrajectdb_vector_index_fallback_total 1\n"),
        "the HNSW answer must be counted"
    );
}

/// After a last-write-wins update with a new embedding, the attached `.tivf` index masks the
/// span's old vector. IVF search must still return the span with its new vector (scored from
/// HNSW), never with the old one, also after an index rebuild compacts the old vector out of
/// the file, never for another tenant, and never once the span is deleted.
#[test]
fn ivf_search_returns_updated_span_new_vector_until_next_build() {
    let dir = TempDirGuard::new("ivf_update_delta");
    let dim = 16;
    let mut cfg = DbConfig::new(&dir.0);
    cfg.vector_dim = dim;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let versioned = |mut sp: Span, version: i64, deleted: bool| {
        sp.attributes.insert("_version".into(), JsonValue::Int(version));
        if deleted {
            sp.attributes.insert("is_deleted".into(), JsonValue::Int(1));
        }
        sp
    };
    let old_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let new_vec = unit_vec(dim, 6);
    let (x_tid, x_sid) = (TraceId::new_random(), SpanId::new_random());
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    db.ingest_spans_lww(vec![
        versioned(make_span(x_tid, x_sid, "u_x", "x_v1", old_vec.clone(), 1), 1, false),
        versioned(make_span(k_tid, k_sid, "u_k", "k_v1", keep_vec.clone(), 2), 1, false),
    ])
    .unwrap();
    db.flush().unwrap();
    let mut items = vec![
        IvfVectorItem {
            trace_id: x_tid,
            span_id: x_sid,
            tenant_id: String::new(),
            vector: old_vec.clone(),
        },
        IvfVectorItem {
            trace_id: k_tid,
            span_id: k_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        },
    ];
    for i in 0..4 {
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: unit_vec(dim, 2 + i),
        });
    }
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();

    db.ingest_spans_lww(vec![versioned(
        make_span(x_tid, x_sid, "u_x", "x_v2", new_vec.clone(), 3),
        2,
        false,
    )])
    .unwrap();
    let check_new_vector = |stage: &str| {
        let (hits, _) = db.search_vector_ivf(&new_vec, 3, 0, None).unwrap();
        assert!(
            hits.iter().any(|h| h.span_id == x_sid && h.distance < 0.05),
            "{stage}: the updated span must be returned with its new vector: {hits:?}"
        );
        let (hits, _) = db.search_vector_ivf(&old_vec, 10, 0, None).unwrap();
        assert!(
            hits.iter().all(|h| h.span_id != x_sid || h.distance > 0.5),
            "{stage}: the updated span must not be returned with its old vector: {hits:?}"
        );
        // No tenant attribute on the span: a tenant-filtered search must leave it out.
        let (hits, _) = db.search_vector_ivf(&new_vec, 3, 0, Some("acme")).unwrap();
        assert!(
            hits.iter().all(|h| h.span_id != x_sid),
            "{stage}: the updated span leaked into another tenant's search: {hits:?}"
        );
    };
    check_new_vector("after the update");
    // A rebuild compacts the old vector out of the local `.tivf`.
    db.rebuild_secondary_indexes().unwrap();
    check_new_vector("after an index rebuild");
    let (hits, _) = db.search_vector_ivf(&keep_vec, 3, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == k_sid));

    db.ingest_spans_lww(vec![versioned(
        make_span(x_tid, x_sid, "u_x", "x_v3", new_vec.clone(), 4),
        3,
        true,
    )])
    .unwrap();
    let (hits, _) = db.search_vector_ivf(&new_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().all(|h| h.span_id != x_sid),
        "a deleted span must not be returned: {hits:?}"
    );
}

/// An updated span is scored from HNSW while the `.tivf` index masks its old vector. When SQL
/// `DELETE` removes it, the rebuilt HNSW index still holds a vector under its ID, from a voice
/// turn that names the span. IVF search must not return the deleted span through that vector.
#[test]
fn ivf_search_skips_deleted_updated_span_whose_id_a_voice_turn_names() {
    let dir = TempDirGuard::new("ivf_delta_linked_delete");
    let dim = 16;
    let mut cfg = DbConfig::new(&dir.0);
    cfg.vector_dim = dim;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();
    let versioned = |mut sp: Span, version: i64| {
        sp.attributes.insert("_version".into(), JsonValue::Int(version));
        sp
    };
    let old_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let new_vec = unit_vec(dim, 6);
    let voice_vec = unit_vec(dim, 9);
    let (x_tid, x_sid) = (TraceId::new_random(), SpanId::new_random());
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    db.ingest_spans_lww(vec![
        versioned(make_span(x_tid, x_sid, "u_x", "x_v1", old_vec.clone(), 1), 1),
        versioned(make_span(k_tid, k_sid, "u_k", "k_v1", keep_vec.clone(), 2), 1),
    ])
    .unwrap();
    db.flush().unwrap();
    let mut items = vec![
        IvfVectorItem {
            trace_id: x_tid,
            span_id: x_sid,
            tenant_id: String::new(),
            vector: old_vec.clone(),
        },
        IvfVectorItem {
            trace_id: k_tid,
            span_id: k_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        },
    ];
    for i in 0..4 {
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: unit_vec(dim, 2 + i),
        });
    }
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    db.ingest_spans_lww(vec![versioned(
        make_span(x_tid, x_sid, "u_x", "x_v2", new_vec.clone(), 3),
        2,
    )])
    .unwrap();
    // Linked to the span, owned by another user, with its own embedding.
    db.put_voice_turn(trajectdb::multimodal::VoiceTurn {
        turn_id: "vt_linked_to_x".into(),
        session_id: "sess_x".into(),
        trace_id: x_tid,
        span_id: Some(x_sid),
        user_id: "u_voice".into(),
        turn_index: 1,
        speaker: trajectdb::multimodal::VoiceSpeaker::User,
        speech_start_ns: 1_700_000_000_000_000_100,
        speech_end_ns: 1_700_000_000_000_000_200,
        spoken_text: "linked voice turn".into(),
        embedding: Some(voice_vec.clone()),
        ..trajectdb::multimodal::VoiceTurn::default()
    })
    .unwrap();
    let (hits, _) = db.search_vector_ivf(&new_vec, 3, 0, None).unwrap();
    assert!(
        hits.iter().any(|h| h.span_id == x_sid),
        "before the delete the updated span is returned with its new vector: {hits:?}"
    );

    db.query("DELETE FROM spans WHERE user_id = 'u_x'").unwrap();
    for (label, q) in [("its new vector", &new_vec), ("the voice turn's vector", &voice_vec)] {
        let (hits, _, used) = db
            .search_vector_ivf_reporting_index(q, 10, 0, None)
            .unwrap();
        assert_eq!(used, "ivf");
        assert!(
            hits.iter().all(|h| h.span_id != x_sid),
            "the deleted span was returned through {label}: {hits:?}"
        );
    }
    let (hits, _) = db.search_vector_ivf(&keep_vec, 3, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == k_sid));
}

/// Local-disk object store that runs a hook, once, on its first read.
mod first_read_hook_store {
    use std::path::Path;
    use std::sync::Mutex;

    use trajectdb::error::Result as DbResult;
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    type Hook = Box<dyn FnOnce() + Send>;

    pub struct FirstReadHookStore {
        inner: LocalFsObjectStore,
        hook: Mutex<Option<Hook>>,
    }

    impl FirstReadHookStore {
        pub fn new(dir: &Path, hook: Hook) -> Self {
            Self {
                inner: LocalFsObjectStore::new(dir).unwrap(),
                hook: Mutex::new(Some(hook)),
            }
        }

        fn run_hook(&self) {
            let hook = self.hook.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    impl ObjectStore for FirstReadHookStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            self.run_hook();
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.run_hook();
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            self.run_hook();
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }
}

/// Builds a `.tivf` in a separate store, publishes it under `key` and returns its size, so the
/// store under test has no local `vectors.tivf`.
fn publish_remote_tivf(
    build_dir: &Path,
    obj_dir: &Path,
    key: &str,
    items: &[IvfVectorItem],
    dim: usize,
) -> u64 {
    fs::create_dir_all(build_dir).unwrap();
    let store = LocalFsObjectStore::new(obj_dir).unwrap();
    let src = TrajectDb::open(DbConfig::new(build_dir)).unwrap();
    src.build_ivf_vector_index(items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    trajectdb::storage::ivf_vector::IvfVectorIndex::publish_file_to_object_store(
        &build_dir.join("indexes").join("vectors.tivf"),
        &store,
        key,
    )
    .unwrap()
}

fn ivf_item(trace_id: TraceId, span_id: SpanId, vector: Vec<f32>) -> IvfVectorItem {
    IvfVectorItem {
        trace_id,
        span_id,
        tenant_id: String::new(),
        vector,
    }
}

/// A delete that runs while `attach_remote_ivf_vector_index` opens the remote file, on a store
/// with no local `vectors.tivf` and no exclusion journal yet, so the delete journals nothing
/// itself. The attach must still mask the deleted vectors and journal them for a later attach.
#[test]
fn remote_ivf_attach_masks_deletes_made_while_the_file_is_opened() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDirGuard::new("remote_attach_race");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&obj_dir).unwrap();
    let dim = 16;
    let gone_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let (gone_tid, gone_sid) = (TraceId::new_random(), SpanId::new_random());
    let (keep_tid, keep_sid) = (TraceId::new_random(), SpanId::new_random());
    let mut items = vec![
        ivf_item(gone_tid, gone_sid, gone_vec.clone()),
        ivf_item(keep_tid, keep_sid, keep_vec.clone()),
    ];
    for i in 0..4 {
        items.push(ivf_item(
            TraceId::new_random(),
            SpanId::new_random(),
            unit_vec(dim, 2 + i),
        ));
    }
    let key = "remote/attach_race.tivf";
    let remote_bytes = publish_remote_tivf(&dir.0.join("build_src"), &obj_dir, key, &items, dim);

    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&data_dir)).unwrap());
        db.ingest_spans(vec![
            make_span(gone_tid, gone_sid, "u_gone", "gone", gone_vec.clone(), 1),
            make_span(keep_tid, keep_sid, "u_keep", "keep", keep_vec.clone(), 2),
        ])
        .unwrap();
        db.flush().unwrap();
        assert!(!data_dir.join("indexes").join("vectors.tivf").exists());
        assert!(!data_dir.join("ivf_exclusions.bin").exists());
        assert!(!data_dir.join("ivf_exclusions_remote.bin").exists());

        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = fired.clone();
        let hook_db = Arc::downgrade(&db);
        let store = Arc::new(first_read_hook_store::FirstReadHookStore::new(
            &obj_dir,
            Box::new(move || {
                if let Some(db) = hook_db.upgrade() {
                    db.delete_user_data("u_gone").unwrap();
                    hook_fired.store(true, Ordering::SeqCst);
                }
            }),
        ));
        db.attach_remote_ivf_vector_index(key, remote_bytes, store)
            .unwrap();
        assert!(
            fired.load(Ordering::SeqCst),
            "the delete must run while the remote file is opened"
        );
        let (hits, _, used) = db
            .search_vector_ivf_reporting_index(&gone_vec, 10, 0, None)
            .unwrap();
        assert_eq!(used, "ivf");
        assert!(
            hits.iter().all(|h| h.span_id != gone_sid),
            "a vector deleted while the remote file was opened is served: {hits:?}"
        );
        let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
        assert!(hits.iter().any(|h| h.span_id == keep_sid));
        let remote_journal = fs::read(data_dir.join("ivf_exclusions_remote.bin")).unwrap();
        let gone_id = packed_ivf_id(gone_tid, gone_sid);
        assert!(
            remote_journal.windows(24).any(|w| w == gone_id.as_slice()),
            "the attach must journal the ID deleted while the file was opened"
        );
    }

    // Restart and attach the same file through a plain store: the ID stays masked.
    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    db.attach_remote_ivf_vector_index(key, remote_bytes, store)
        .unwrap();
    let (hits, _) = db.search_vector_ivf(&gone_vec, 10, 0, None).unwrap();
    assert!(
        hits.iter().all(|h| h.span_id != gone_sid),
        "deleted vector served after a restart and a new attach: {hits:?}"
    );
    let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == keep_sid));
}

/// A local `.tivf` built after a delete resets `ivf_exclusions.bin` to what the new file needs.
/// The remote file still holds the deleted vectors, so attaching it again after a restart must
/// still mask them, from `ivf_exclusions_remote.bin`.
#[test]
fn remote_ivf_masks_survive_a_later_local_tivf_build() {
    let dir = TempDirGuard::new("remote_after_local_build");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&obj_dir).unwrap();
    let dim = 16;
    let gone_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let (gone_tid, gone_sid) = (TraceId::new_random(), SpanId::new_random());
    let (keep_tid, keep_sid) = (TraceId::new_random(), SpanId::new_random());
    let mut items = vec![
        ivf_item(gone_tid, gone_sid, gone_vec.clone()),
        ivf_item(keep_tid, keep_sid, keep_vec.clone()),
    ];
    for i in 0..4 {
        items.push(ivf_item(
            TraceId::new_random(),
            SpanId::new_random(),
            unit_vec(dim, 2 + i),
        ));
    }
    let key = "remote/before_local.tivf";
    let remote_bytes = publish_remote_tivf(&dir.0.join("build_src"), &obj_dir, key, &items, dim);
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db.ingest_spans(vec![
            make_span(gone_tid, gone_sid, "u_gone", "gone", gone_vec.clone(), 1),
            make_span(keep_tid, keep_sid, "u_keep", "keep", keep_vec.clone(), 2),
        ])
        .unwrap();
        db.flush().unwrap();
        db.attach_remote_ivf_vector_index(key, remote_bytes, store.clone())
            .unwrap();
        db.delete_user_data("u_gone").unwrap();

        // A local build from current data, without the deleted span.
        let mut local_items = vec![ivf_item(keep_tid, keep_sid, keep_vec.clone())];
        for i in 0..5 {
            local_items.push(ivf_item(
                TraceId::new_random(),
                SpanId::new_random(),
                unit_vec(dim, 2 + i),
            ));
        }
        db.build_ivf_vector_index(&local_items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        assert!(
            !data_dir.join("ivf_exclusions.bin").exists(),
            "the local build resets the local journal, which no longer lists the deleted ID"
        );
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    db.attach_remote_ivf_vector_index(key, remote_bytes, store)
        .unwrap();
    let (hits, _, used) = db
        .search_vector_ivf_reporting_index(&gone_vec, 10, 0, None)
        .unwrap();
    assert_eq!(used, "ivf");
    assert!(
        hits.iter().all(|h| h.span_id != gone_sid),
        "the remote file's deleted vector is served after a local build and a restart: {hits:?}"
    );
    let (hits, _) = db.search_vector_ivf(&keep_vec, 10, 0, None).unwrap();
    assert!(hits.iter().any(|h| h.span_id == keep_sid));
}

/// Deterministic vector `i` of a fixed pseudo-random corpus (values in `[-0.5, 0.5)`).
fn corpus_vec(i: u64, dim: usize) -> Vec<f32> {
    let mut x = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (0..dim)
        .map(|_| {
            x ^= x >> 33;
            x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
            x ^= x >> 33;
            (x >> 40) as f32 / (1u64 << 24) as f32 - 0.5
        })
        .collect()
}

fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    1.0 - dot / (na * nb)
}

/// The delete detaches the remote index; attached again after `VACUUM`, it masks the journaled
/// deletes and, with every partition probed, keeps recall@10 against brute force over the
/// remaining vectors at 0.95 or more, and never returns a deleted vector. Ties at the tenth
/// distance count as correct.
#[test]
fn remote_ivf_recall_at_10_after_delete_and_vacuum() {
    let dir = TempDirGuard::new("remote_recall");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&obj_dir).unwrap();
    let dim = 16;
    let n = 48u64;
    let ids: Vec<(TraceId, SpanId)> = (0..n)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();
    let vectors: Vec<Vec<f32>> = (0..n).map(|i| corpus_vec(i, dim)).collect();
    let items: Vec<IvfVectorItem> = ids
        .iter()
        .zip(&vectors)
        .map(|(&(t, s), v)| ivf_item(t, s, v.clone()))
        .collect();
    let key = "remote/recall.tivf";
    let remote_bytes = publish_remote_tivf(&dir.0.join("build_src"), &obj_dir, key, &items, dim);
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    // Spans 0..8 belong to the deleted user, 8..16 to another; the rest are only in the index.
    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let spans: Vec<Span> = (0..16usize)
        .map(|i| {
            let user = if i < 8 { "u_del" } else { "u_keep" };
            let (t, s) = ids[i];
            make_span(t, s, user, &format!("s{i}"), vectors[i].clone(), i as u64)
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    db.attach_remote_ivf_vector_index(key, remote_bytes, store.clone())
        .unwrap();
    db.delete_user_data("u_del").unwrap();
    db.query("VACUUM").unwrap();
    assert!(
        db.ivf_vector_summary().unwrap().is_none(),
        "the delete detaches the remote index"
    );
    db.attach_remote_ivf_vector_index(key, remote_bytes, store)
        .unwrap();
    assert!(db.ivf_vector_summary().unwrap().unwrap().is_remote);

    let deleted: HashSet<SpanId> = ids[..8].iter().map(|&(_, s)| s).collect();
    let remaining: Vec<(SpanId, &Vec<f32>)> = ids
        .iter()
        .zip(&vectors)
        .skip(8)
        .map(|(&(_, s), v)| (s, v))
        .collect();
    let k = 10;
    let (mut correct, mut total) = (0usize, 0usize);
    for qi in 0..5u64 {
        let query = corpus_vec(1_000 + qi, dim);
        let mut brute: Vec<f32> = remaining
            .iter()
            .map(|(_, v)| cosine_distance(&query, v))
            .collect();
        brute.sort_by(f32::total_cmp);
        let kth = brute[k - 1];
        let (hits, _, used) = db
            .search_vector_ivf_reporting_index(&query, k, 4, None)
            .unwrap();
        assert_eq!(used, "ivf");
        assert!(
            hits.iter().all(|h| !deleted.contains(&h.span_id)),
            "a deleted vector was returned: {hits:?}"
        );
        total += k;
        correct += hits
            .iter()
            .filter(|h| {
                remaining.iter().any(|(s, v)| {
                    *s == h.span_id && cosine_distance(&query, v) <= kth + 1e-4
                })
            })
            .count();
    }
    let recall = correct as f64 / total as f64;
    assert!(recall >= 0.95, "recall@10 {recall} below 0.95 against brute force");
}

/// The C ABI vector search names the index that answered, like the HTTP endpoint.
#[cfg(feature = "full")]
#[test]
fn ffi_vector_search_reports_index_used() {
    use std::ffi::{CStr, CString};

    let dir = TempDirGuard::new("ffi_index_used");
    let c_path = CString::new(dir.0.join("db").to_str().unwrap()).unwrap();
    // SAFETY: every pointer passed comes from a live `CString` or from `trajectdb_open`, and
    // each returned string is freed once with `trajectdb_free_string`.
    unsafe {
        let h = trajectdb::ffi::trajectdb_open(c_path.as_ptr());
        assert!(!h.is_null());
        let req = CString::new(r#"{"vector":[1.0,0.0,0.0,0.0],"k":3}"#).unwrap();
        let out = trajectdb::ffi::trajectdb_vector_search_json(h, req.as_ptr());
        assert!(!out.is_null());
        let body = CStr::from_ptr(out).to_str().unwrap().to_string();
        trajectdb::ffi::trajectdb_free_string(out);
        let parsed = trajectdb::codec::json::parse(&body).unwrap();
        assert_eq!(
            parsed.get("index_used").and_then(|v| v.as_str()),
            Some("hnsw"),
            "no `.tivf` index is attached: {body}"
        );
        assert_eq!(trajectdb::ffi::trajectdb_close(h), 0);
    }
}

/// A delete that must exclude vectors from an attached remote `.tivf` detaches it. Vector
/// search then says it answered from HNSW and why, `require_ivf` refuses that answer, and
/// building a local IVF index clears the reason.
#[test]
fn remote_ivf_detach_is_reported_and_require_ivf_refuses_the_hnsw_answer() {
    use trajectdb::engine::VectorSearchIndex;

    let tmp = TempDirGuard::new("remote_detach_reason");
    let build_dir = tmp.0.join("build_src");
    let data_dir = tmp.0.join("db");
    let store = Arc::new(LocalFsObjectStore::new(tmp.0.join("obj")).unwrap());
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let dim = 16;
    let victim_vec = unit_vec(dim, 0);
    let keep_vec = unit_vec(dim, 1);
    let (victim_tid, victim_sid) = (TraceId::new_random(), SpanId::new_random());
    let (keep_tid, keep_sid) = (TraceId::new_random(), SpanId::new_random());
    let mut items = vec![
        IvfVectorItem {
            trace_id: victim_tid,
            span_id: victim_sid,
            tenant_id: String::new(),
            vector: victim_vec.clone(),
        },
        IvfVectorItem {
            trace_id: keep_tid,
            span_id: keep_sid,
            tenant_id: String::new(),
            vector: keep_vec.clone(),
        },
    ];
    for hot in 2..6 {
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: unit_vec(dim, hot),
        });
    }
    // Build in a separate database so `data_dir` has no local `vectors.tivf`.
    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        trajectdb::storage::ivf_vector::IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/detach_reason.tivf",
        )
        .unwrap()
    };

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    db.ingest_spans(vec![
        make_span(victim_tid, victim_sid, "u_victim", "victim", victim_vec.clone(), 1),
        make_span(keep_tid, keep_sid, "u_keep", "keep", keep_vec.clone(), 2),
    ])
    .unwrap();
    db.flush().unwrap();

    // Nothing attached yet.
    assert_eq!(db.ivf_unavailable_reason().unwrap(), Some("ivf_not_attached"));
    assert!(
        db.search_vector_index(&victim_vec, 5, 0, None, true)
            .unwrap()
            .is_none(),
        "require_ivf must refuse the HNSW answer"
    );
    let out = db
        .search_vector_index(&victim_vec, 5, 0, None, false)
        .unwrap()
        .expect("without require_ivf the search is answered");
    assert_eq!(out.index, VectorSearchIndex::Hnsw);
    assert_eq!(out.degraded_reason, Some("ivf_not_attached"));

    db.attach_remote_ivf_vector_index("remote/detach_reason.tivf", remote_bytes, store.clone())
        .unwrap();
    assert_eq!(db.ivf_unavailable_reason().unwrap(), None);
    let out = db
        .search_vector_index(&victim_vec, 5, 0, None, true)
        .unwrap()
        .expect("an attached IVF index answers a required search");
    assert_eq!(out.index, VectorSearchIndex::Ivf);
    assert_eq!(out.degraded_reason, None);
    assert!(out.hits.iter().any(|h| h.span_id == victim_sid));

    // The delete must exclude the victim's vector, which a remote file cannot drop locally.
    db.delete_user_data("u_victim").unwrap();
    assert!(
        db.ivf_vector_summary().unwrap().is_none(),
        "the remote IVF index is detached after the delete"
    );
    assert_eq!(
        db.ivf_unavailable_reason().unwrap(),
        Some("ivf_remote_detached_after_exclusions")
    );
    assert!(
        db.search_vector_index(&victim_vec, 5, 0, None, true)
            .unwrap()
            .is_none(),
        "require_ivf must refuse the HNSW answer after the detach"
    );
    let out = db
        .search_vector_index(&victim_vec, 5, 0, None, false)
        .unwrap()
        .expect("without require_ivf the search is answered");
    assert_eq!(out.index, VectorSearchIndex::Hnsw);
    assert_eq!(out.degraded_reason, Some("ivf_remote_detached_after_exclusions"));
    assert!(
        out.hits.iter().all(|h| h.span_id != victim_sid),
        "the deleted span must not be returned: {:?}",
        out.hits
    );

    // Building a local index clears the reason.
    db.build_ivf_vector_index(&items[1..], &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    assert_eq!(db.ivf_unavailable_reason().unwrap(), None);
    let out = db
        .search_vector_index(&keep_vec, 5, 0, None, true)
        .unwrap()
        .expect("a built IVF index answers a required search");
    assert_eq!(out.index, VectorSearchIndex::Ivf);
    assert!(out.hits.iter().any(|h| h.span_id == keep_sid));

    // An attached index hides any reason, so check that the build cleared it: replace the
    // index with one that holds only the kept span's vector, then delete that span. The
    // compaction removes the last vector and drops the index without noting a reason, so
    // search must report `ivf_not_attached`, not the earlier detach.
    db.build_ivf_vector_index(&items[1..2], &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();
    db.delete_user_data("u_keep").unwrap();
    assert!(
        db.ivf_vector_summary().unwrap().is_none(),
        "deleting the only indexed span drops the local IVF index"
    );
    assert_eq!(db.ivf_unavailable_reason().unwrap(), Some("ivf_not_attached"));
    let out = db
        .search_vector_index(&keep_vec, 5, 0, None, false)
        .unwrap()
        .expect("without require_ivf the search is answered");
    assert_eq!(out.index, VectorSearchIndex::Hnsw);
    assert_eq!(out.degraded_reason, Some("ivf_not_attached"));
}

/// Span with the last-write-wins `_version` and, for a delete, `is_deleted` attributes.
fn lww_span(tid: TraceId, sid: SpanId, vec: Vec<f32>, version: i64, deleted: bool, ts: u64) -> Span {
    let mut span = make_span(tid, sid, "u_lww", "lww", vec, ts);
    span.attributes.insert("_version".into(), JsonValue::Int(version));
    if deleted {
        span.attributes.insert("is_deleted".into(), JsonValue::Int(1));
    }
    span
}

/// `VACUUM` that must exclude vectors from an attached remote `.tivf` detaches it and reports
/// the same reason as a delete does.
#[test]
fn vacuum_detaches_remote_ivf_with_pending_exclusions_and_reports_the_reason() {
    use trajectdb::engine::VectorSearchIndex;

    let tmp = TempDirGuard::new("remote_vacuum_detach");
    let build_dir = tmp.0.join("build_src");
    let data_dir = tmp.0.join("db");
    let store = Arc::new(LocalFsObjectStore::new(tmp.0.join("obj")).unwrap());
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let dim = 16;
    let x_vec = unit_vec(dim, 0);
    let k_vec = unit_vec(dim, 1);
    let (x_tid, x_sid) = (TraceId::new_random(), SpanId::new_random());
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let items = vec![
        IvfVectorItem {
            trace_id: x_tid,
            span_id: x_sid,
            tenant_id: String::new(),
            vector: x_vec.clone(),
        },
        IvfVectorItem {
            trace_id: k_tid,
            span_id: k_sid,
            tenant_id: String::new(),
            vector: k_vec.clone(),
        },
    ];
    // Build in a separate database so `data_dir` has no local `vectors.tivf`.
    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
            .unwrap();
        trajectdb::storage::ivf_vector::IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/vacuum_detach.tivf",
        )
        .unwrap()
    };

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    db.ingest_spans_lww(vec![
        lww_span(x_tid, x_sid, x_vec.clone(), 1, false, 1_000),
        lww_span(k_tid, k_sid, k_vec.clone(), 1, false, 1_100),
    ])
    .unwrap();
    db.flush().unwrap();
    db.attach_remote_ivf_vector_index("remote/vacuum_detach.tivf", remote_bytes, store.clone())
        .unwrap();

    // An LWW delete masks X in the attached index and journals it, and keeps the index
    // attached, so the detach below comes from `VACUUM`.
    db.ingest_spans_lww(vec![lww_span(x_tid, x_sid, x_vec.clone(), 2, true, 2_000)])
        .unwrap();
    assert!(data_dir.join("ivf_exclusions.bin").exists());
    assert!(
        db.ivf_vector_summary()
            .unwrap()
            .is_some_and(|s| s.is_remote),
        "the LWW delete keeps the remote IVF index attached"
    );
    assert_eq!(db.ivf_unavailable_reason().unwrap(), None);

    db.vacuum().unwrap();
    assert!(
        db.ivf_vector_summary().unwrap().is_none(),
        "VACUUM detaches the remote IVF index it cannot compact"
    );
    assert_eq!(
        db.ivf_unavailable_reason().unwrap(),
        Some("ivf_remote_detached_after_exclusions")
    );
    assert!(
        db.search_vector_index(&x_vec, 5, 0, None, true)
            .unwrap()
            .is_none(),
        "require_ivf must refuse the HNSW answer after the detach"
    );
    let out = db
        .search_vector_index(&x_vec, 5, 0, None, false)
        .unwrap()
        .expect("without require_ivf the search is answered");
    assert_eq!(out.index, VectorSearchIndex::Hnsw);
    assert_eq!(out.degraded_reason, Some("ivf_remote_detached_after_exclusions"));
    assert!(
        out.hits.iter().all(|h| h.span_id != x_sid),
        "the deleted span must not be returned: {:?}",
        out.hits
    );
}

/// Deleting spans that a local IVF index never held does not report it as needing a rebuild.
/// The compaction check finds none of their ids in the file and unmasks them, and `VACUUM`
/// does not mask them again.
#[test]
fn deletes_of_spans_outside_the_ivf_index_do_not_set_needs_rebuild() {
    use trajectdb::engine::VectorSearchIndex;

    let tmp = TempDirGuard::new("needs_rebuild_outside");
    let dim = 16;
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // Two indexed spans, six appended spans of `u_gone` and six last-write-wins spans. Only
    // the two indexed spans are in the IVF index.
    let keep: Vec<(TraceId, SpanId)> = (0..2)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();
    let mut spans = Vec::new();
    for (i, &(tid, sid)) in keep.iter().enumerate() {
        spans.push(make_span(tid, sid, "u_keep", "keep", unit_vec(dim, i), i as u64));
    }
    for i in 0..6u64 {
        spans.push(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "u_gone",
            "gone",
            unit_vec(dim, 2 + i as usize),
            10 + i,
        ));
    }
    db.ingest_spans(spans).unwrap();
    let lww_ids: Vec<(TraceId, SpanId)> = (0..6)
        .map(|_| (TraceId::new_random(), SpanId::new_random()))
        .collect();
    db.ingest_spans_lww(
        lww_ids
            .iter()
            .enumerate()
            .map(|(i, &(tid, sid))| lww_span(tid, sid, unit_vec(dim, 15), 1, false, 100 + i as u64))
            .collect(),
    )
    .unwrap();
    db.flush().unwrap();

    // The index holds the two kept spans and two admin vectors without spans.
    let mut items: Vec<IvfVectorItem> = keep
        .iter()
        .enumerate()
        .map(|(i, &(tid, sid))| IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: String::new(),
            vector: unit_vec(dim, i),
        })
        .collect();
    for hot in 8..10 {
        items.push(IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: String::new(),
            vector: unit_vec(dim, hot),
        });
    }
    db.build_ivf_vector_index(&items, &ivf_cfg(dim, IvfQuantBits::Bits1, None))
        .unwrap();

    let check = |when: &str| {
        let sum = db
            .ivf_vector_summary()
            .unwrap()
            .expect("the local IVF index stays attached");
        assert_eq!(sum.total_vectors, 4, "{when}");
        assert_eq!(sum.masked_vectors, 0, "{when}: ids outside the index are still masked");
        assert!(!sum.needs_rebuild, "{when}");
        let out = db
            .search_vector_index(&unit_vec(dim, 0), 4, 0, None, true)
            .unwrap()
            .expect("an attached IVF index answers a required search");
        assert_eq!(out.index, VectorSearchIndex::Ivf, "{when}");
        assert_eq!(out.degraded_reason, None, "{when}");
        assert!(out.hits.iter().any(|h| h.span_id == keep[0].1), "{when}");
    };
    check("after the build");

    // Six deleted spans are 150% of the four-vector index, and none of them is in it.
    db.delete_user_data("u_gone").unwrap();
    check("after DELETE USER");

    // Six LWW deletes of spans outside the index, then `VACUUM`.
    db.ingest_spans_lww(
        lww_ids
            .iter()
            .enumerate()
            .map(|(i, &(tid, sid))| lww_span(tid, sid, unit_vec(dim, 15), 2, true, 200 + i as u64))
            .collect(),
    )
    .unwrap();
    db.vacuum().unwrap();
    check("after LWW deletes and VACUUM");
}

#[test]
fn remote_ivf_search_does_not_hold_delete_mask_lock_across_io() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use trajectdb::error::Result as DbResult;
    use trajectdb::storage::ivf_vector::IvfVectorIndex;
    use trajectdb::storage::object_store::{ByteRange, ObjectStore};

    struct GatedRangeStore {
        inner: LocalFsObjectStore,
        armed: Arc<AtomicBool>,
        entered_tx: std::sync::Mutex<Option<mpsc::Sender<()>>>,
        release_rx: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl ObjectStore for GatedRangeStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn get_ranges_coalesced(
            &self,
            key: &str,
            ranges: &[ByteRange],
            max_gap_bytes: u64,
            max_merged_bytes: u64,
        ) -> DbResult<Vec<Vec<u8>>> {
            if self.armed.swap(false, Ordering::SeqCst) {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_millis(1500));
                }
            }
            self.inner
                .get_ranges_coalesced(key, ranges, max_gap_bytes, max_merged_bytes)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    for (label, bits) in [("tiv1_bits1", IvfQuantBits::Bits1), ("tiv2_bits2", IvfQuantBits::Bits2)]
    {
        let dir = TempDirGuard::new(&format!("remote_ivf_delete_lock_{label}"));
        let data_dir = dir.0.join("db");
        let obj_dir = dir.0.join("obj");
        let build_dir = dir.0.join("build");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&obj_dir).unwrap();
        fs::create_dir_all(&build_dir).unwrap();

        let dim = 16;
        let masked_vec = unit_vec(dim, 0);
        let reingest_old_vec = unit_vec(dim, 1);
        let reingest_new_vec = unit_vec(dim, 2);
        let keep_vec = unit_vec(dim, 3);

        let (masked_tid, masked_sid) = (TraceId::new_random(), SpanId::new_random());
        let (reingest_tid, reingest_sid) = (TraceId::new_random(), SpanId::new_random());
        let (keep_tid, keep_sid) = (TraceId::new_random(), SpanId::new_random());

        let mut items = vec![
            ivf_item(masked_tid, masked_sid, masked_vec.clone()),
            ivf_item(reingest_tid, reingest_sid, reingest_old_vec.clone()),
            ivf_item(keep_tid, keep_sid, keep_vec.clone()),
        ];
        for i in 4..dim {
            items.push(ivf_item(
                TraceId::new_random(),
                SpanId::new_random(),
                unit_vec(dim, i),
            ));
        }

        let local_tivf = build_dir.join("idx.tivf");
        let cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            rabitq_bits: bits,
            ..IvfBuildConfig::default()
        };
        IvfVectorIndex::build_and_save(&items, &cfg, &local_tivf).unwrap();
        let plain_store = LocalFsObjectStore::new(&obj_dir).unwrap();
        let key = format!("remote/{label}.tivf");
        let remote_bytes =
            IvfVectorIndex::publish_file_to_object_store(&local_tivf, &plain_store, &key).unwrap();

        let db = Arc::new(TrajectDb::open(DbConfig::new(&data_dir)).unwrap());
        db.ingest_spans(vec![
            make_span(masked_tid, masked_sid, "u1", "masked", masked_vec.clone(), 1),
            make_span(
                reingest_tid,
                reingest_sid,
                "u1",
                "reingest",
                reingest_old_vec.clone(),
                2,
            ),
            make_span(keep_tid, keep_sid, "u1", "keep", keep_vec.clone(), 3),
        ])
        .unwrap();
        db.flush().unwrap();

        let armed = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let gated_store: Arc<dyn ObjectStore> = Arc::new(GatedRangeStore {
            inner: LocalFsObjectStore::new(&obj_dir).unwrap(),
            armed: armed.clone(),
            entered_tx: std::sync::Mutex::new(Some(entered_tx)),
            release_rx: std::sync::Mutex::new(Some(release_rx)),
        });
        db.attach_remote_ivf_vector_index(&key, remote_bytes, gated_store)
            .unwrap();

        // Trigger one delete mask so `has_deleted == true` before starting the slow search.
        db.ingest_spans_lww(vec![lww_span(
            masked_tid,
            masked_sid,
            unit_vec(dim, 14),
            2,
            true,
            10,
        )])
        .unwrap();

        // Arm the I/O gate and launch search on a background thread.
        armed.store(true, Ordering::SeqCst);
        let db_search = db.clone();
        let qv = keep_vec.clone();
        let search_handle =
            std::thread::spawn(move || db_search.search_vector_ivf(&qv, 10, 4, None));

        // Wait until search is actively inside `get_ranges_coalesced`.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("search must enter remote get_ranges_coalesced");

        // While search is blocked in remote I/O, re-ingest an already-indexed span without
        // `_version` (which calls `mark_deleted` under the engine write lock) and run a
        // concurrent SQL query. Neither may stall on the in-flight search.
        let t_start = Instant::now();
        let db_writer = db.clone();
        let reingest_span = make_span(
            reingest_tid,
            reingest_sid,
            "u1",
            "reingest_v2",
            reingest_new_vec.clone(),
            20,
        );
        let writer_handle = std::thread::spawn(move || {
            db_writer.ingest_spans(vec![reingest_span]).unwrap();
            let res = db_writer.query("SELECT 1 FROM spans LIMIT 1").unwrap();
            assert_eq!(res.rows.len(), 1);
        });
        writer_handle.join().unwrap();
        let write_and_query_elapsed = t_start.elapsed();

        // Release the paused remote search and verify it completes cleanly.
        let _ = release_tx.send(());
        let (hits_during, _) = search_handle.join().unwrap().unwrap();

        assert!(
            write_and_query_elapsed < Duration::from_millis(500),
            "{label}: re-ingest + concurrent SELECT stalled for {write_and_query_elapsed:?} while remote IVF search was in I/O"
        );
        assert!(
            hits_during.iter().all(|h| h.span_id != masked_sid),
            "{label}: masked vector must remain excluded during concurrent search"
        );
        assert!(
            hits_during.iter().any(|h| h.span_id == keep_sid),
            "{label}: live vector must be returned by concurrent search"
        );

        // Positive control after search completes: newly re-ingested vector is served and
        // its superseded vector is masked.
        let (hits_after_new, _) = db.search_vector_ivf(&reingest_new_vec, 5, 4, None).unwrap();
        assert_eq!(
            hits_after_new.first().map(|h| h.span_id),
            Some(reingest_sid),
            "{label}: updated embedding must be top hit after re-ingest"
        );
        let (hits_after_masked, _) = db.search_vector_ivf(&masked_vec, 10, 4, None).unwrap();
        assert!(
            hits_after_masked.iter().all(|h| h.span_id != masked_sid),
            "{label}: masked vector must remain excluded after re-ingest"
        );
    }
}

#[test]
fn ivf_search_bounds_in_flight_cluster_block_bytes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use trajectdb::error::Result as DbResult;
    use trajectdb::storage::ivf_vector::IvfVectorIndex;
    use trajectdb::storage::object_store::{ByteRange, ObjectStore};

    struct PeakRangeStore {
        inner: LocalFsObjectStore,
        max_call_bytes: Arc<AtomicUsize>,
        call_count: Arc<AtomicUsize>,
    }

    impl ObjectStore for PeakRangeStore {
        fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> DbResult<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> DbResult<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn get_ranges_coalesced(
            &self,
            key: &str,
            ranges: &[ByteRange],
            max_gap_bytes: u64,
            max_merged_bytes: u64,
        ) -> DbResult<Vec<Vec<u8>>> {
            let total_bytes: usize = ranges.iter().map(|r| r.len as usize).sum();
            self.max_call_bytes.fetch_max(total_bytes, Ordering::SeqCst);
            self.call_count.fetch_add(1, Ordering::SeqCst);
            self.inner
                .get_ranges_coalesced(key, ranges, max_gap_bytes, max_merged_bytes)
        }
        fn exists(&self, key: &str) -> DbResult<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> DbResult<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = TempDirGuard::new("ivf_bounded_fetch_batches");
    let obj_dir = dir.0.join("obj");
    let build_dir = dir.0.join("build");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&build_dir).unwrap();

    // 6,000 x 768-d vectors across 32 clusters => ~18.4 MiB exact TV01 tier.
    let dim = 768usize;
    let n = 6_000usize;
    let mut items = Vec::with_capacity(n);
    let mut query = vec![0.0f32; dim];
    query[0] = 1.0;

    let mut small_tenant_ids = Vec::new();
    for i in 0..n {
        let mut v = vec![0.0f32; dim];
        let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        let mut norm_sq = 0.0f32;
        for slot in &mut v {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let val = (((x >> 33) as f32) / (u32::MAX as f32)) - 0.5;
            *slot = val;
            norm_sq += val * val;
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-6);
        for val in &mut v {
            *val *= inv;
        }
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let tenant = if i < 3 {
            small_tenant_ids.push(sid);
            "small_tenant".to_string()
        } else {
            "large_tenant".to_string()
        };
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: tenant,
            vector: v,
        });
    }

    let local_tivf = build_dir.join("large_768d.tivf");
    let cfg = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 32,
        rabitq_bits: IvfQuantBits::Bits1,
        store_exact_f32: true,
        kmeans_iters: 2,
        ..IvfBuildConfig::default()
    };
    IvfVectorIndex::build_and_save(&items, &cfg, &local_tivf).unwrap();
    let plain_store = LocalFsObjectStore::new(&obj_dir).unwrap();
    let key = "remote/large_768d.tivf";
    let remote_bytes =
        IvfVectorIndex::publish_file_to_object_store(&local_tivf, &plain_store, key).unwrap();

    let max_call_bytes = Arc::new(AtomicUsize::new(0));
    let call_count = Arc::new(AtomicUsize::new(0));
    let store: Arc<dyn ObjectStore> = Arc::new(PeakRangeStore {
        inner: LocalFsObjectStore::new(&obj_dir).unwrap(),
        max_call_bytes: max_call_bytes.clone(),
        call_count: call_count.clone(),
    });
    let idx = IvfVectorIndex::open_remote(key, remote_bytes, store).unwrap();

    // Case A: high-k + high-nprobe forces probing all clusters and reranking across the exact tier.
    let (hits, _stats) = idx.search_with_stats(&query, 4_000, 32, None).unwrap();
    assert_eq!(hits.len(), 4_000, "high-k search must still return all 4,000 hits");

    let peak_single_fetch = max_call_bytes.load(Ordering::SeqCst);
    assert!(
        peak_single_fetch <= 10 * 1024 * 1024,
        "remote IVF search fetched {peak_single_fetch} bytes in a single unbatched call (limit <= 10 MiB)"
    );
    assert!(
        call_count.load(Ordering::SeqCst) >= 2,
        "expected multi-batch streaming across ~18.4 MiB exact tier, got {} call(s)",
        call_count.load(Ordering::SeqCst)
    );

    // Positive control: top-1 exact cosine hit matches brute force.
    let best_brute = items
        .iter()
        .min_by(|a, b| {
            let da = 1.0 - a.vector[0];
            let db = 1.0 - b.vector[0];
            da.total_cmp(&db)
        })
        .unwrap();
    assert_eq!(
        hits[0].span_id, best_brute.span_id,
        "batched IVF search must preserve exact top-1 recall"
    );

    // Case B: sparse tenant with only 3 vectors still finds all 3 without holding all blocks at once.
    let (small_hits, _) = idx
        .search_with_stats(&query, 10, 4, Some("small_tenant"))
        .unwrap();
    assert_eq!(
        small_hits.len(),
        3,
        "sparse tenant search must find all 3 vectors across batched probes"
    );
    for sid in &small_tenant_ids {
        assert!(
            small_hits.iter().any(|h| h.span_id == *sid),
            "missing sparse tenant vector {sid:?}"
        );
    }
}
