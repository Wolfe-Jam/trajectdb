//! End-to-end storage tests for persisted remote Merkle publish watermarks and bounded off-lock
//! pack windowing across clean restarts.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::wal::SyncMode;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_merkle_wm_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct CountingRemoteStore {
    inner: InMemoryObjectStore,
    merkle_puts: AtomicUsize,
}

impl CountingRemoteStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            merkle_puts: AtomicUsize::new(0),
        }
    }

    fn count_merkle_key(&self, key: &str) {
        if key.contains("/merkle/packs/") {
            self.merkle_puts.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl ObjectStore for CountingRemoteStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.count_merkle_key(key);
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.count_merkle_key(key);
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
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

#[test]
fn e2e_merkle_quiet_restart_preserves_published_watermark_and_avoids_reupload() {
    let dir = make_temp_dir("quiet_restart");
    let remote = Arc::new(CountingRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();

    let open_db = |p: &PathBuf| {
        let mut cfg = DbConfig::new(p);
        cfg.object_store_primary = true;
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.block_cache_bytes = 0;
        let db = TrajectDb::open(cfg).expect("open db");
        db.attach_cold_object_store(Arc::clone(&store))
            .expect("attach remote store");
        db
    };

    // 1. Write standalone blobs and flush to S3.
    let blob_a = b"persisted-watermark-blob-alpha-content-0123456789".to_vec();
    let blob_b = b"persisted-watermark-blob-beta-content-9876543210".to_vec();
    let (hash_a, hash_b) = {
        let db = open_db(&dir);
        let a = db.put_blob_fastcdc(&blob_a).expect("put blob_a").blob_hash;
        let b = db.put_blob_fastcdc(&blob_b).expect("put blob_b").blob_hash;
        assert!(
            db.has_unflushed_writes(),
            "new blobs must report pending remote writes before flush"
        );
        db.flush().expect("initial flush");
        assert!(
            !db.has_unflushed_writes(),
            "has_unflushed_writes must clear after flush"
        );
        assert!(
            remote.merkle_puts.load(Ordering::SeqCst) >= 2,
            "initial flush must publish merkle pack + tidx"
        );
        (a, b)
    };

    let pack_keys_before: Vec<String> = store
        .list("trajectdb/merkle/packs/")
        .unwrap_or_else(|_| store.list("").unwrap())
        .into_iter()
        .filter(|k| k.contains("/merkle/packs/"))
        .collect();
    assert!(!pack_keys_before.is_empty(), "remote packs must exist before restart");

    // 2. Quiet restart: reopen with the same local data dir and remote store.
    remote.merkle_puts.store(0, Ordering::SeqCst);
    let hash_c = {
        let db = open_db(&dir);
        assert!(
            !db.has_unflushed_writes(),
            "reopened writer whose local packs were already published must report has_unflushed_writes() == false"
        );
        db.flush().expect("quiet restart flush");
        assert_eq!(
            remote.merkle_puts.load(Ordering::SeqCst),
            0,
            "quiet restart must NOT re-upload already-published local Merkle packs"
        );

        // Positive control: a new blob written after restart IS published incrementally.
        let blob_c = b"post-restart-incremental-blob-gamma-content".to_vec();
        let c = db.put_blob_fastcdc(&blob_c).expect("put blob_c").blob_hash;
        assert!(
            db.has_unflushed_writes(),
            "new blob after restart must trigger pending remote writes"
        );
        db.flush().expect("post-restart incremental flush");
        assert!(
            remote.merkle_puts.load(Ordering::SeqCst) >= 2,
            "post-restart new blob must publish a new merkle pack"
        );
        assert!(
            !db.has_unflushed_writes(),
            "watermark must clear again after incremental publish"
        );
        c
    };

    // 3. Cold reader must read all three blobs (original + post-restart) from the remote store.
    let reader_dir = make_temp_dir("quiet_restart_reader");
    {
        let mut rcfg = DbConfig::new(&reader_dir);
        rcfg.object_store_primary = true;
        rcfg.block_cache_bytes = 0;
        let reader = TrajectDb::open(rcfg).expect("open reader");
        reader
            .attach_cold_object_store(Arc::clone(&store))
            .expect("attach reader store");
        assert_eq!(
            reader
                .get_blob_fastcdc(&hash_a, 1024 * 1024)
                .unwrap()
                .unwrap(),
            blob_a
        );
        assert_eq!(
            reader
                .get_blob_fastcdc(&hash_b, 1024 * 1024)
                .unwrap()
                .unwrap(),
            blob_b
        );
        assert_eq!(
            reader
                .get_blob_fastcdc(&hash_c, 1024 * 1024)
                .unwrap()
                .unwrap(),
            b"post-restart-incremental-blob-gamma-content".to_vec()
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

#[test]
fn e2e_merkle_take_pending_remote_batch_windows_local_packs_off_lock() {
    let dir = make_temp_dir("bounded_window");
    let remote = Arc::new(CountingRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();
    let prefix = "shard_window_test/s0";

    // Create 10 distinct local pack files (more than REMOTE_PUBLISH_PACK_WINDOW = 8) by writing
    // valid small packs on disk before attaching the remote store.
    let mut hashes = Vec::new();
    {
        let mut m = MerkleDagStore::open(&dir).expect("open initial merkle");
        let payload = b"windowed-pack-payload-0001".to_vec();
        let h = m.intern_blob(&payload).expect("intern blob 1");
        m.sync_local_only().expect("sync pack 1");
        hashes.push((h, payload));
    }
    let pack1_bytes = fs::read(dir.join("pack_000001.pak")).expect("read pack 1");
    for pid in 2..=10u32 {
        let mut m_tmp_dir = make_temp_dir(&format!("tmp_pack_{pid}"));
        {
            let mut mt = MerkleDagStore::open(&m_tmp_dir).expect("open tmp");
            let payload = format!("windowed-pack-payload-{pid:04}").into_bytes();
            let h = mt.intern_blob(&payload).expect("intern tmp blob");
            mt.sync_local_only().expect("sync tmp");
            let bytes = fs::read(m_tmp_dir.join("pack_000001.pak")).expect("read tmp pack");
            fs::write(dir.join(format!("pack_{pid:06}.pak")), bytes).expect("write pack N");
            hashes.push((h, payload));
        }
        let _ = fs::remove_dir_all(&mut m_tmp_dir);
    }
    assert!(!pack1_bytes.is_empty());

    // Reopen over all 10 local packs, attach remote store, and take one batch:
    // it MUST cover only the first bounded window (8 packs) and leave packs 9..=10 pending.
    let mut m = MerkleDagStore::open(&dir).expect("reopen 10 packs");
    m.attach_remote_store(Arc::clone(&store), prefix);
    assert!(m.has_pending_remote_writes());

    let batch1 = m
        .take_pending_remote_batch()
        .expect("take batch 1")
        .expect("expected first bounded window");
    let up1 = batch1.upload().map_err(|b| b.0).expect("upload window 1");
    assert!(up1.packs_uploaded >= 1);
    m.record_uploaded_remote_batch(up1);

    assert!(
        m.has_pending_remote_writes(),
        "first bounded window must NOT drain all 10 local packs in one unbounded batch"
    );

    // Second window drains packs 9..=10 and clears pending state cleanly.
    let batch2 = m
        .take_pending_remote_batch()
        .expect("take batch 2")
        .expect("expected second bounded window");
    let up2 = batch2.upload().map_err(|b| b.0).expect("upload window 2");
    assert!(up2.packs_uploaded >= 1);
    m.record_uploaded_remote_batch(up2);
    assert!(
        !m.has_pending_remote_writes(),
        "after draining all bounded windows, has_pending_remote_writes() must be false"
    );
    drop(m);

    // Reopen must keep watermark cleanly and report zero pending remote writes.
    let mut reopened = MerkleDagStore::open(&dir).expect("reopen after full publish");
    reopened.attach_remote_store(Arc::clone(&store), prefix);
    assert!(
        !reopened.has_pending_remote_writes(),
        "reopened store must keep persisted watermark after windowed publish"
    );
    drop(reopened);

    // Cold reader verifies every blob across all 10 original local packs landed in remote store.
    let reader_dir = make_temp_dir("bounded_window_reader");
    let mut reader = MerkleDagStore::open(&reader_dir).expect("open cold reader");
    reader.attach_remote_store(Arc::clone(&store), prefix);
    for (h, expected) in &hashes {
        assert_eq!(reader.read_blob(*h).expect("read remote blob"), *expected);
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&reader_dir);
}

#[test]
fn e2e_merkle_watermark_outside_chunks_allows_vacuum_local_repack() {
    // Part 1: Verify `object_store_primary` persists `remote_published_watermark.meta` as a
    // sibling beside `chunks/` and never inside `chunks/`.
    let dir_osp = make_temp_dir("watermark_vacuum_repack_osp");
    let remote = Arc::new(CountingRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();
    {
        let mut cfg = DbConfig::new(&dir_osp);
        cfg.object_store_primary = true;
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.block_cache_bytes = 0;
        let db = TrajectDb::open(cfg).expect("open osp db");
        db.attach_cold_object_store(Arc::clone(&store))
            .expect("attach remote store");
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u_osp".into(),
            name: "osp-span".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            input_messages: vec![ChatMessage::new("user", "osp-payload-data ".repeat(16))],
            output_text: "osp-output-data ".repeat(16),
            ..Default::default()
        };
        db.ingest_span(sp).expect("ingest osp span");
        db.flush().expect("flush osp publish");
        assert!(
            dir_osp.join("remote_published_watermark.meta").exists(),
            "watermark file must be persisted as sibling next to chunks/"
        );
        assert!(
            !dir_osp
                .join("chunks")
                .join("remote_published_watermark.meta")
                .exists(),
            "watermark file must NOT be placed inside chunks/ (breaks LocalRepack / rollback)"
        );
    }
    let _ = fs::remove_dir_all(&dir_osp);

    // Part 2: On a local-segment store whose `chunks/` had a real `MerkleDagStore` remote
    // published watermark persisted beside `chunks/`, GDPR `DELETE USER` + `VACUUM` must
    // execute `LocalRepack` cleanly (`reclaimed_local`) AND remove the stale pre-repack
    // `remote_published_watermark.meta` because repack rewrites `chunks/pack_*.pak`.
    let dir = make_temp_dir("watermark_vacuum_repack");
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.block_cache_bytes = 0;
        let db = TrajectDb::open(cfg).expect("open local db");

        let sp_del = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u_repack".into(),
            name: "delete-me".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            input_messages: vec![ChatMessage::new(
                "user",
                "ephemeral-user-secret-payload-to-repack ".repeat(16),
            )],
            output_text: "ephemeral-user-secret-output-to-repack ".repeat(16),
            ..Default::default()
        };
        let sp_keep = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u_keep".into(),
            name: "keep-me".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_002_000_000_000,
            end_ns: 1_700_000_003_000_000_000,
            input_messages: vec![ChatMessage::new(
                "user",
                "retained-span-payload-after-repack ".repeat(16),
            )],
            output_text: "retained-span-output-after-repack ".repeat(16),
            ..Default::default()
        };
        db.ingest_span(sp_del).expect("ingest sp_del");
        db.ingest_span(sp_keep).expect("ingest sp_keep");
        db.flush().expect("flush local spans");
    }

    // Persist a genuine remote Merkle published watermark beside `chunks/` via `MerkleDagStore`.
    {
        let mut m = MerkleDagStore::open(dir.join("chunks")).expect("open merkle for publish");
        m.attach_remote_store(Arc::clone(&store), "repack_test/s0");
        while let Some(batch) = m
            .take_pending_remote_batch()
            .expect("plan merkle publish batch")
        {
            let uploaded = batch.upload().map_err(|b| b.0).expect("upload merkle batch");
            m.record_uploaded_remote_batch(uploaded);
            if !m.has_pending_remote_writes() {
                break;
            }
        }
    }
    assert!(
        dir.join("remote_published_watermark.meta").exists(),
        "watermark file must exist beside chunks/ before LocalRepack"
    );
    assert!(
        !dir.join("chunks")
            .join("remote_published_watermark.meta")
            .exists(),
        "watermark file must never be written inside chunks/"
    );

    let mut local_cfg = DbConfig::new(&dir);
    local_cfg.wal_sync_mode = SyncMode::Always;
    local_cfg.block_cache_bytes = 0;
    let db = TrajectDb::open(local_cfg).expect("reopen db locally for LocalRepack");

    db.query("DELETE USER 'u_repack'")
        .expect("DELETE USER before VACUUM");
    let vac = db
        .vacuum()
        .expect("VACUUM / LocalRepack must succeed after remote watermark persistence");
    assert_eq!(
        vac.get("merkle_reclaim"),
        Some(&JsonValue::String("reclaimed_local".into())),
        "VACUUM must actually execute LocalRepack, got {vac:?}"
    );
    assert!(
        !dir.join("remote_published_watermark.meta").exists(),
        "LocalRepack must remove stale pre-repack remote_published_watermark.meta"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_merkle_bounded_flush_terminates_at_snapshot_end_under_concurrent_ingest() {
    let dir = make_temp_dir("bounded_flush_end");
    let remote = Arc::new(CountingRemoteStore::new());
    let store: Arc<dyn ObjectStore> = remote.clone();
    let prefix = "shard_bounded_flush/s0";

    // Create 10 local packs (> REMOTE_PUBLISH_PACK_WINDOW = 8) so a bounded flush needs 2 windows.
    let mut pre_hashes = Vec::new();
    {
        let mut m = MerkleDagStore::open(&dir).expect("open initial merkle");
        let payload = b"pre-bound-pack-0001".to_vec();
        let h = m.intern_blob(&payload).expect("intern 1");
        m.sync_local_only().expect("sync 1");
        pre_hashes.push((h, payload));
    }
    for pid in 2..=10u32 {
        let mut tmp = make_temp_dir(&format!("bf_pack_{pid}"));
        {
            let mut mt = MerkleDagStore::open(&tmp).expect("open tmp");
            let payload = format!("pre-bound-pack-{pid:04}").into_bytes();
            let h = mt.intern_blob(&payload).expect("intern tmp");
            mt.sync_local_only().expect("sync tmp");
            let bytes = fs::read(tmp.join("pack_000001.pak")).expect("read tmp pack");
            fs::write(dir.join(format!("pack_{pid:06}.pak")), bytes).expect("write pack N");
            pre_hashes.push((h, payload));
        }
        let _ = fs::remove_dir_all(&mut tmp);
    }

    let mut m = MerkleDagStore::open(&dir).expect("reopen 10 packs");
    m.attach_remote_store(Arc::clone(&store), prefix);

    // Snapshot end bound at flush start (covering packs 1..=10).
    let end_bound = m
        .snapshot_remote_publish_end_bound()
        .expect("snapshot end bound");

    // Take window 1 (packs 1..=8) bounded by `end_bound`.
    let b1 = m
        .take_pending_remote_batch_bounded(Some(end_bound))
        .expect("take w1")
        .expect("window 1 present");
    assert!(b1.has_more_local_windows());

    // Simulate concurrent ingest appending a NEW blob AFTER flush start while window 1 uploads!
    let post_payload = b"concurrent-post-bound-payload-must-wait-for-next-flush".to_vec();
    let post_hash = m.intern_blob(&post_payload).expect("intern concurrent blob");
    m.sync_local_only().expect("sync concurrent blob");

    let u1 = b1.upload().map_err(|b| b.0).expect("upload w1");
    m.record_uploaded_remote_batch(u1);

    // Take window 2 bounded by the SAME `end_bound`: MUST finish at `end_bound` (packs 9..=10)
    // and set `has_more_local_windows() == false` WITHOUT chasing the new post-bound blob!
    let b2 = m
        .take_pending_remote_batch_bounded(Some(end_bound))
        .expect("take w2")
        .expect("window 2 present");
    assert!(
        !b2.has_more_local_windows(),
        "bounded flush must terminate at end_bound instead of looping forever on concurrent writes"
    );
    let u2 = b2.upload().map_err(|b| b.0).expect("upload w2");
    m.record_uploaded_remote_batch(u2);

    // A third take with the same `end_bound` returns None (flush loop is strictly done!).
    assert!(
        m.take_pending_remote_batch_bounded(Some(end_bound))
            .expect("take w3 bounded")
            .is_none(),
        "no more batches may be emitted for the same end_bound"
    );

    // Meanwhile, the concurrent post-bound write is STILL pending and lands cleanly on the NEXT flush!
    assert!(
        m.has_pending_remote_writes(),
        "concurrent post-bound blob must remain pending for the next flush"
    );
    let next_bound = m
        .snapshot_remote_publish_end_bound()
        .expect("snapshot next bound");
    let b_next = m
        .take_pending_remote_batch_bounded(Some(next_bound))
        .expect("take next flush batch")
        .expect("post-bound blob must be yielded by next flush");
    let u_next = b_next.upload().map_err(|b| b.0).expect("upload next");
    m.record_uploaded_remote_batch(u_next);
    assert!(!m.has_pending_remote_writes());
    drop(m);

    // Cold reader verifies every pre-bound AND post-bound blob landed cleanly in remote storage!
    let reader_dir = make_temp_dir("bounded_flush_reader");
    let mut reader = MerkleDagStore::open(&reader_dir).expect("open cold reader");
    reader.attach_remote_store(Arc::clone(&store), prefix);
    for (h, expected) in &pre_hashes {
        assert_eq!(reader.read_blob(*h).expect("read pre-bound blob"), *expected);
    }
    assert_eq!(
        reader.read_blob(post_hash).expect("read post-bound blob"),
        post_payload
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&reader_dir);
}
