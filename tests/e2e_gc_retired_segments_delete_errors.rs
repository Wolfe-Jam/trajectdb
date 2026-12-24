//! Regression tests for retired-segment GC durability:
//! 1. When `ObjectStore::delete` fails (e.g. missing s3:DeleteObject / 403 / 503),
//!    `gc_retired_segments` must return `Err`, keep the failed entries in the manifest's
//!    `retired_segments` queue, and retry + delete them cleanly once delete recovers.
//! 2. Positive control: when delete succeeds (or object is already 404 NotFound),
//!    `gc_retired_segments` removes the entry from the manifest and returns the deleted keys.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use trajectdb::codec::json;
use trajectdb::error::{DbError, Result};
use trajectdb::model::span::Span;
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_gc_ret_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FailDeleteStore {
    inner: Arc<InMemoryObjectStore>,
    fail_delete: AtomicBool,
}

impl FailDeleteStore {
    fn new(inner: Arc<InMemoryObjectStore>, fail_delete: bool) -> Self {
        Self {
            inner,
            fail_delete: AtomicBool::new(fail_delete),
        }
    }
}

impl ObjectStore for FailDeleteStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        if self.fail_delete.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!(
                "simulated 403 AccessDenied on DELETE {key}"
            )));
        }
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn make_span(i: u64) -> Span {
    let start_ns = 1_765_700_000_000_000_000u64 + i * 1_000;
    let end_ns = start_ns + 500;
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"sp_{i}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{end_ns}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    Span::from_json(&json::parse(&raw).unwrap()).unwrap()
}

#[test]
fn gc_retired_segments_keeps_queue_entries_and_errors_on_delete_failure() {
    let tmp = TempDir::new("fail_delete");
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(FailDeleteStore::new(Arc::clone(&mem), false));
    let prefix = "gc_test";

    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open object-store-primary db");

    // Flush two separate small segments so compaction merges them and retires both.
    db.ingest_span(make_span(1)).unwrap();
    db.flush().unwrap();
    db.ingest_span(make_span(2)).unwrap();
    db.flush().unwrap();

    let compactor = StatelessCompactor::new(
        "gc-test-worker",
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        prefix,
        tmp.0.join("scratch"),
        None,
    )
    .expect("create compactor");
    let report = compactor.compact_once(16, 100_000).expect("compact two segments");
    assert!(report.committed, "compaction must commit");
    assert_eq!(report.retired_keys.len(), 2, "two segments must be retired");

    // Turn on DELETE failures (e.g. missing IAM s3:DeleteObject or transient 503).
    store.fail_delete.store(true, Ordering::Release);
    let gc_err = compactor.gc_retired_segments(0);
    assert!(
        gc_err.is_err(),
        "gc_retired_segments must return Err when delete() fails, got: {:?}",
        gc_err
    );

    // Every failed retired segment must STILL exist in the bucket AND stay queued in the manifest!
    let catalog = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);
    let latest = catalog.load_latest().unwrap().expect("latest manifest");
    assert_eq!(
        latest.retired_segments.len(),
        2,
        "manifest must keep failed retired_segments queued for retry"
    );
    for k in &report.retired_keys {
        assert!(mem.exists(k).unwrap(), "object {k} still exists while delete fails");
    }

    // Positive control: once delete permission/availability recovers, the next GC run deletes
    // both objects and drains retired_segments from the manifest!
    store.fail_delete.store(false, Ordering::Release);
    let deleted = compactor
        .gc_retired_segments(0)
        .expect("gc_retired_segments must succeed after delete recovers");
    assert_eq!(deleted.len(), 2, "second GC call must delete both queued segments");
    let latest2 = catalog.load_latest().unwrap().expect("latest manifest after recovery");
    assert!(
        latest2.retired_segments.is_empty(),
        "retired_segments queue must be empty after successful deletion"
    );
    for k in &report.retired_keys {
        assert!(!mem.exists(k).unwrap(), "object {k} must be deleted after recovery");
    }
}
