//! Stateless user erasure of hidden revisions (`TRA-203`) and payload-free
//! deletion watermarks (`TRA-204`). Check physical manifest rows as well as
//! the live query view. All objects are in-memory, including those read after
//! reopening the engine.
use std::{fs, path::PathBuf, sync::Arc};
use trajectdb::{
    Result, Span, SpanId, TraceId, TrajectDb,
    codec::json::JsonValue as J,
    model::span::ChatMessage,
    query::compaction::RehydrateMode,
    storage::{object_store::InMemoryObjectStore, stateless_ingest::StatelessS3Config},
};

struct Fixture(PathBuf, Arc<InMemoryObjectStore>);
impl Fixture {
    fn new() -> Self {
        Self(
            std::env::temp_dir().join(format!("tra203_hidden_{}", SpanId::new_random().to_hex())),
            Arc::new(InMemoryObjectStore::new()),
        )
    }
    fn open(&self) -> Result<TrajectDb> {
        TrajectDb::open_stateless_s3(
            self.1.clone(),
            StatelessS3Config::new("erasure", &self.0).with_manifest_poll_ttl_ms(0),
            None,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn revision(user: &str, version: i64, deleted: bool) -> Span {
    let mut span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: 1_730_000_000_000_000_000,
        end_ns: 1_730_000_000_001_000_000,
        name: format!("call-{user}"),
        user_id: user.into(),
        input_messages: vec![ChatMessage::new("user", user)],
        output_text: format!("result-{user}"),
        tool_args: format!("argument-{user}"),
        tool_result: format!("tool-{user}"),
        ..Span::default()
    };
    span.attributes
        .insert("_peerdb_version".into(), J::Int(version));
    span.attributes
        .insert("_peerdb_is_deleted".into(), J::Bool(deleted));
    span.attributes
        .insert("label".into(), J::String(format!("label-{user}")));
    span
}

fn same_key(old: &Span, user: &str, version: i64, deleted: bool) -> Span {
    Span {
        trace_id: old.trace_id,
        span_id: old.span_id,
        ..revision(user, version, deleted)
    }
}

fn physical(db: &TrajectDb) -> Result<Vec<Span>> {
    let engine = db.stateless_s3().unwrap();
    let mut rows = Vec::new();
    for seg in engine.list_active_segments()? {
        rows.extend(engine.read_spans(&seg, None)?);
    }
    Ok(rows)
}

fn no_erased_payload(spans: &[Span]) {
    for sp in spans {
        assert!(
            !sp.to_json().to_canonical_string().contains("retired-user"),
            "active segment retained erased content"
        );
    }
}

#[test]
fn superseded_only_user_is_erased_and_surviving_inline_head_is_selected() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    let old = revision("retired-user", 1, false);
    let new = same_key(&old, "survivor", 2, false);
    let trace = old.trace_id.to_hex();
    db.ingest_spans_lww(vec![old])?;
    let head = db
        .rehydrate_trajectory(&trace, "default", RehydrateMode::FullLossless)?
        .turns[0]
        .node_hash;
    db.record_compaction_trace_head(&trace, "default", head)?;
    db.ingest_spans_lww(vec![new])?;
    assert_eq!(physical(&db)?.len(), 2);
    // Ordinary SQL predicates select live rows, not expired revisions.
    db.query("DELETE FROM spans WHERE user_id = 'retired-user'")?;
    assert_eq!(physical(&db)?.len(), 2);
    db.query("DELETE USER 'retired-user'")?;
    let rows = physical(&db)?;
    assert_eq!(rows.len(), 1);
    no_erased_payload(&rows);
    assert_eq!(rows[0].user_id, "survivor");
    let read = db.rehydrate_trajectory(&trace, "default", RehydrateMode::FullLossless)?;
    assert_eq!(read.turns.len(), 1);
    assert_eq!(read.turns[0].content, "survivor");
    drop(db);
    let reader = f.open()?;
    no_erased_payload(&physical(&reader)?);
    assert_eq!(
        reader.query("SELECT user_id FROM spans")?.rows,
        vec![vec![J::String("survivor".into())]]
    );
    Ok(())
}

#[test]
fn only_tombstoned_rows_keep_a_payload_free_watermark_across_reopen() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    let old = revision("retired-user", 1, false);
    let tomb = same_key(&old, "retired-user", 3, true);
    db.ingest_spans_lww(vec![old.clone()])?;
    db.ingest_spans_lww(vec![tomb])?;
    assert!(db.get_trace_spans(&old.trace_id)?.is_empty());
    assert_eq!(physical(&db)?.len(), 2);
    db.delete_user_data("retired-user")?;
    let rows = physical(&db)?;
    assert_eq!(rows.len(), 1);
    no_erased_payload(&rows);
    assert!(rows[0].is_lww_deleted());
    assert_eq!(rows[0].lww_key(), old.lww_key());
    assert_eq!(rows[0].lww_version(), 3);
    assert!(rows[0].input_messages.is_empty());
    assert!(rows[0].user_id.is_empty());
    // A repeated erasure finds nothing left to rewrite.
    let eng = db.stateless_s3().unwrap();
    let version = eng.reader().current_manifest_version();
    db.delete_user_data("retired-user")?;
    assert_eq!(eng.refresh_manifest()?.unwrap().version, version);
    drop(db);
    // The retained watermark still suppresses a stale resend after reopen.
    let db = f.open()?;
    db.ingest_spans(vec![same_key(&old, "stale", 2, false)])?;
    assert!(db.get_trace_spans(&old.trace_id)?.is_empty());
    db.ingest_spans_lww(vec![same_key(&old, "survivor", 4, false)])?;
    assert_eq!(db.get_trace_spans(&old.trace_id)?[0].user_id, "survivor");
    Ok(())
}

#[test]
fn same_segment_losers_do_not_select_survivors_and_full_version_is_kept() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    let eng = db.stateless_s3().unwrap();
    let old = revision("retired-user", 1, false);
    let changed = same_key(&old, "survivor", 3, false);
    let mut tomb = revision("retired-user", 3, true);
    tomb.set_raw_ids(None, Some("non-canonical-span-77"), None);
    tomb.stamp_rls_tenant_scope("project_id=fixture");
    tomb.attributes
        .insert("_version".into(), J::String(u64::MAX.to_string()));
    let key = tomb.lww_key();
    let other = revision("retired-user", 2, false);
    eng.ingest(vec![old, tomb, changed, other])?;
    db.delete_user_data("retired-user")?;
    let rows = physical(&db)?;
    no_erased_payload(&rows);
    assert_eq!(rows.len(), 2);
    let watermark = rows.iter().find(|s| s.is_lww_deleted()).unwrap();
    assert_eq!(watermark.lww_key(), key);
    assert_eq!(watermark.lww_version(), u64::MAX);
    assert_eq!(rows.iter().filter(|s| s.user_id == "survivor").count(), 1);
    Ok(())
}

#[test]
fn stateless_delete_user_and_delete_where_wait_for_in_flight_async_drain() -> Result<()> {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    };
    use std::time::Duration;
    use trajectdb::storage::object_store::ObjectStore;
    use trajectdb::storage::stateless_ingest::StatelessDurability;

    struct ReleaseOnDrop(Option<mpsc::Sender<()>>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    struct BlockingFirstPutStore {
        inner: InMemoryObjectStore,
        puts: AtomicU64,
        entered: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl ObjectStore for BlockingFirstPutStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            if key.ends_with(".tseg") && self.puts.fetch_add(1, Ordering::SeqCst) == 0 {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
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
        fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
            self.inner.get_bounded(key, max_bytes)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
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

    for use_delete_user in [true, false] {
        let dir = std::env::temp_dir().join(format!(
            "stateless_erase_inflight_{use_delete_user}_{}",
            SpanId::new_random().to_hex()
        ));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut release_guard = ReleaseOnDrop(Some(release_tx));
        let store = Arc::new(BlockingFirstPutStore {
            inner: InMemoryObjectStore::new(),
            puts: AtomicU64::new(0),
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(release_rx),
        });
        let cfg = StatelessS3Config {
            durability: StatelessDurability::Async,
            max_batch_spans: 100,
            max_batch_bytes: 1024 * 1024,
            max_retry_bytes: 4 * 1024 * 1024,
            flush_interval_ms: 20,
            local_cache_dir: dir.clone(),
            manifest_poll_ttl_ms: 0,
            prefix: "erase-inflight".into(),
            ..StatelessS3Config::default()
        };
        let db = TrajectDb::open_stateless_s3(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            cfg,
            None,
        )?;

        let alice = revision("inflight-alice", 1, false);
        let bob = revision("live-bob", 1, false);
        db.ingest_spans(vec![alice, bob])?;
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("background drain must enter first segment PUT");

        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|s| {
            let db_ref = &db;
            s.spawn(move || {
                let res = if use_delete_user {
                    db_ref.query("DELETE USER 'inflight-alice'").map(|_| ())
                } else {
                    db_ref
                        .query("DELETE FROM spans WHERE user_id = 'inflight-alice'")
                        .map(|_| ())
                };
                let _ = done_tx.send(res);
            });
            assert!(
                done_rx.recv_timeout(Duration::from_millis(120)).is_err(),
                "delete must wait for in-flight async drain (use_delete_user={use_delete_user})"
            );
            release_guard.0.take().unwrap().send(()).unwrap();
            done_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("delete must complete after in-flight drain finishes")
                .expect("delete must succeed");
        });

        let rows = db.query("SELECT user_id FROM spans")?.rows;
        assert_eq!(
            rows,
            vec![vec![J::String("live-bob".into())]],
            "in-flight span for inflight-alice must be deleted (use_delete_user={use_delete_user})"
        );
        for sp in physical(&db)? {
            assert!(
                !sp.to_json()
                    .to_canonical_string()
                    .contains("inflight-alice"),
                "active segment retained inflight-alice payload after delete"
            );
        }
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

#[test]
fn stateless_flush_invalidates_reader_manifest_poll_ttl_after_wait_only() -> Result<()> {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    };
    use std::time::Duration;
    use trajectdb::storage::object_store::ObjectStore;
    use trajectdb::storage::stateless_ingest::StatelessDurability;

    struct ReleaseOnDrop(Option<mpsc::Sender<()>>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    struct BlockingFirstPutStore {
        inner: InMemoryObjectStore,
        puts: AtomicU64,
        entered: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl ObjectStore for BlockingFirstPutStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            if key.ends_with(".tseg") && self.puts.fetch_add(1, Ordering::SeqCst) == 0 {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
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
        fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
            self.inner.get_bounded(key, max_bytes)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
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

    let dir = std::env::temp_dir().join(format!(
        "stateless_flush_ttl_invalidate_{}",
        SpanId::new_random().to_hex()
    ));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut release_guard = ReleaseOnDrop(Some(release_tx));
    let store = Arc::new(BlockingFirstPutStore {
        inner: InMemoryObjectStore::new(),
        puts: AtomicU64::new(0),
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
    });
    let cfg = StatelessS3Config {
        durability: StatelessDurability::Async,
        max_batch_spans: 100,
        max_batch_bytes: 1024 * 1024,
        max_retry_bytes: 4 * 1024 * 1024,
        flush_interval_ms: 20,
        local_cache_dir: dir.clone(),
        // Long poll TTL so a reader that was not invalidated would serve the stale empty manifest.
        manifest_poll_ttl_ms: 60_000,
        prefix: "flush-ttl".into(),
        ..StatelessS3Config::default()
    };
    let db = TrajectDb::open_stateless_s3(
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        cfg,
        None,
    )?;

    // Prime the reader manifest cache before the async upload commits.
    assert!(db.query("SELECT user_id FROM spans")?.rows.is_empty());

    db.ingest_spans(vec![revision("ttl-alice", 1, false)])?;
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("background drain must enter first segment PUT");

    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|s| {
        let db_ref = &db;
        s.spawn(move || {
            let _ = done_tx.send(db_ref.flush());
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(120)).is_err(),
            "db.flush() must wait for in-flight background drain"
        );
        release_guard.0.take().unwrap().send(()).unwrap();
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("db.flush() must finish after background drain commits")
            .expect("db.flush() must succeed");
    });

    // Even though flush_now only waited (returning Ok(None)) and manifest_poll_ttl_ms is 60s,
    // an immediate SELECT must observe the newly committed batch.
    let rows = db.query("SELECT user_id FROM spans")?.rows;
    assert_eq!(rows, vec![vec![J::String("ttl-alice".into())]]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
