//! Stateless S3 rollup checkpoints and the segment replay at open. `pause_after_commit`
//! stops one engine's next plain or LWW span batch after its segment is committed and before
//! the batch feeds the rollup views. `pause_after_rollup_decision` stops one engine's next
//! plain span batch, stateless or local, after it decided whether to feed rollup views, before
//! it takes the span writers' gate. `rollup_backfill_tests` uses it for local ingest.
use super::*;
use crate::storage::object_store::InMemoryObjectStore;
use crate::storage::stateless_ingest::StatelessS3Config;
use crate::streaming::incremental_mv::RollupMetricSpec;
use std::sync::mpsc;
use std::time::Duration;

const BASE_NS: u64 = 1_760_000_100_000_000_000;

type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

/// `(engine instance, (signal "committed", wait for "resume"))`.
static PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());
/// `(engine instance, (signal "decided", wait for "resume"))`.
static DECISION_PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());

/// Called by plain span ingest, stateless and local, after the batch decided whether to feed
/// rollup views, before it takes the span writers' gate.
pub(super) fn pause_after_rollup_decision(db: &TrajectDb) {
    let pause = {
        let mut pauses = DECISION_PAUSES.lock().unwrap_or_else(|p| p.into_inner());
        pauses
            .iter()
            .position(|(id, _)| *id == db.instance_id)
            .map(|i| pauses.swap_remove(i).1)
    };
    if let Some((reached, resume)) = pause {
        let _ = reached.send(());
        let _ = resume.recv_timeout(Duration::from_secs(120));
    }
}

/// Returns `(decided, resume)` for the next plain span batch on `db`.
pub(super) fn pause_next_decision(db: &TrajectDb) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    DECISION_PAUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, (reached_tx, resume_rx)));
    (reached_rx, resume_tx)
}

/// Called by stateless plain and LWW span ingest after the batch's segment commit, before the
/// batch feeds the rollup views.
pub(super) fn pause_after_commit(db: &TrajectDb) {
    let pause = {
        let mut pauses = PAUSES.lock().unwrap_or_else(|p| p.into_inner());
        pauses
            .iter()
            .position(|(id, _)| *id == db.instance_id)
            .map(|i| pauses.swap_remove(i).1)
    };
    if let Some((reached, resume)) = pause {
        let _ = reached.send(());
        let _ = resume.recv_timeout(Duration::from_secs(120));
    }
}

/// Returns `(committed, resume)` for the next plain span batch on `db`.
fn pause_next_batch(db: &TrajectDb) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    PAUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, (reached_tx, resume_rx)));
    (reached_rx, resume_tx)
}

struct Directory(PathBuf);

impl Directory {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb_rollup_checkpoint_{tag}_{}",
            SpanId::new_random().to_hex()
        )))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(store: &Arc<dyn ObjectStore>, dir: &Directory) -> TrajectDb {
    TrajectDb::open_stateless_s3(
        Arc::clone(store),
        StatelessS3Config::new("rollup-checkpoint", &dir.0).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap()
}

/// Span `i`, in one minute bucket and one `model` group.
fn span(i: u64, cost: f64) -> Span {
    let mut trace = [0u8; 16];
    trace[..8].copy_from_slice(&(i + 1).to_be_bytes());
    Span {
        trace_id: TraceId(trace),
        span_id: SpanId((i + 1).to_be_bytes()),
        name: "llm".into(),
        model: "gpt-x".into(),
        start_ns: BASE_NS + 1_000,
        end_ns: BASE_NS + 11_000,
        cost_usd: cost,
        ..Default::default()
    }
}

fn view_def() -> RollupViewDef {
    RollupViewDef {
        name: "per_min".into(),
        tenant_id: String::new(),
        time_bucket_ns: 60_000_000_000,
        group_by_fields: vec!["model".into()],
        where_filters: Vec::new(),
        metrics: vec![RollupMetricSpec::count(), RollupMetricSpec::sum("cost_usd")],
        max_groups_per_view: crate::streaming::incremental_mv::DEFAULT_MAX_GROUPS_PER_VIEW,
        created_ns: 0,
    }
}

/// `(COUNT, SUM)` over every row of the view.
fn totals(db: &TrajectDb) -> (u64, f64) {
    let res = db.query_rollup_view("per_min", "", None, None).unwrap();
    let col = |name: &str| res.columns.iter().position(|c| c == name).unwrap();
    let (c, s) = (col("count"), col("sum_cost_usd"));
    let count: u64 = res.rows.iter().filter_map(|r| r[c].as_u64()).sum();
    let sum: f64 = res.rows.iter().filter_map(|r| r[s].as_f64()).sum();
    (count, sum)
}

/// A checkpoint never lists a committed segment whose batch has not fed the rollup views:
/// while a batch sits between its commit and its feed, the checkpoint's cut waits for it and
/// gives up. A pod replaced afterwards without `FLUSH` feeds that segment and is exact.
#[test]
fn a_checkpoint_never_lists_a_batch_committed_but_not_yet_fed() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("barrier_first");
    {
        let db = open(&store, &first);
        db.create_rollup_view(view_def()).unwrap();
        // The first batch publishes the first checkpoint.
        db.ingest_spans(vec![span(0, 1.0)]).unwrap();
        assert!(db.stateless_rollup_covered.load(Ordering::Acquire));
        let (committed, resume) = pause_next_batch(&db);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| db.ingest_spans(vec![span(1, 2.0)]));
            committed
                .recv_timeout(Duration::from_secs(60))
                .expect("the batch reached its commit");
            let published = db
                .checkpoint_stateless_rollups(false, 200)
                .and_then(|()| db.sync_stateless_catalog_state());
            assert!(
                published.is_err(),
                "the cut waits for a batch between its commit and its feed"
            );
            resume.send(()).unwrap();
            writer.join().unwrap().unwrap();
        });
        assert_eq!(totals(&db), (2, 3.0));
        // Dropped without FLUSH, as when the pod is replaced.
    }
    let second = Directory::new("barrier_second");
    let db = open(&store, &second);
    assert_eq!(totals(&db), (2, 3.0));
}

/// Until a published bundle lists the segments its rollup snapshot holds, a batch whose
/// checkpoint cannot run still publishes the snapshot, so a replacement pod has every batch.
#[test]
fn before_the_first_checkpoint_every_batch_publishes_the_snapshot() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("uncovered_first");
    {
        let db = open(&store, &first);
        db.create_rollup_view(view_def()).unwrap();
        // A span writer's shared gate keeps every checkpoint's cut waiting until it gives up.
        let gate = db.mv_catalog.source_write(&MvSourceTable::Spans).unwrap();
        db.ingest_spans(vec![span(0, 1.0)]).unwrap();
        db.ingest_spans(vec![span(1, 2.0)]).unwrap();
        drop(gate);
        assert!(!db.stateless_rollup_covered.load(Ordering::Acquire));
        assert_eq!(totals(&db), (2, 3.0));
    }
    let second = Directory::new("uncovered_second");
    let db = open(&store, &second);
    assert_eq!(totals(&db), (2, 3.0));
}

/// Span `i` at LWW `version`, optionally a tombstone.
fn lww_span(i: u64, version: i64, cost: f64, deleted: bool) -> Span {
    let mut sp = span(i, cost);
    sp.attributes.insert("_version".into(), JsonValue::Int(version));
    if deleted {
        sp.attributes.insert("is_deleted".into(), JsonValue::Int(1));
    }
    sp
}

/// The LWW ingest path takes rollup checkpoints too: in a pod that only ingests through LWW,
/// the first batch publishes the first checkpoint, and a checkpoint never lists an LWW batch
/// that is committed but has not fed the rollup views. A pod replaced afterwards without
/// `FLUSH` feeds the later segments, including an update and a tombstone, and is exact.
#[test]
fn lww_batches_checkpoint_and_never_list_a_batch_committed_but_not_yet_fed() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("lww_barrier_first");
    {
        let db = open(&store, &first);
        db.create_rollup_view(view_def()).unwrap();
        db.ingest_spans_lww(vec![lww_span(0, 1, 1.0, false)]).unwrap();
        assert!(
            db.stateless_rollup_covered.load(Ordering::Acquire),
            "the first LWW batch publishes the first rollup checkpoint"
        );
        let (committed, resume) = pause_next_batch(&db);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                db.ingest_spans_lww(vec![lww_span(0, 2, 3.0, false), lww_span(1, 1, 2.0, false)])
            });
            committed
                .recv_timeout(Duration::from_secs(60))
                .expect("the LWW batch reached its commit");
            let published = db
                .checkpoint_stateless_rollups(false, 200)
                .and_then(|()| db.sync_stateless_catalog_state());
            assert!(
                published.is_err(),
                "the cut waits for an LWW batch between its commit and its feed"
            );
            resume.send(()).unwrap();
            writer.join().unwrap().unwrap();
        });
        db.ingest_spans_lww(vec![lww_span(1, 2, 0.0, true)]).unwrap();
        // Span 0 at version 2 only; span 1 is deleted.
        assert_eq!(totals(&db), (1, 3.0));
        // Dropped without FLUSH, as when the pod is replaced.
    }
    let second = Directory::new("lww_barrier_second");
    let db = open(&store, &second);
    assert_eq!(totals(&db), (1, 3.0));
}

/// The segment ids a checkpoint listed in `db`'s local coverage file.
fn listed_segments(db: &TrajectDb) -> HashSet<u64> {
    match read_stateless_rollup_coverage(&db.storage_root.join(STATELESS_ROLLUP_COVERAGE_FILE)) {
        StatelessRollupCoverage::Segments(ids) => ids,
        other => panic!("no readable segment list: {other:?}"),
    }
}

/// A missing coverage file, one that cannot be parsed and a readable one are three
/// different results.
#[test]
fn a_coverage_file_that_cannot_be_parsed_is_unreadable_not_missing() {
    let dir = Directory::new("coverage_parse");
    std::fs::create_dir_all(&dir.0).unwrap();
    let path = dir.0.join("incremental_mvs.covered");
    assert_eq!(
        read_stateless_rollup_coverage(&path),
        StatelessRollupCoverage::Missing
    );
    write_stateless_rollup_coverage(&path, &[3, 7]).unwrap();
    assert_eq!(
        read_stateless_rollup_coverage(&path),
        StatelessRollupCoverage::Segments([3, 7].into_iter().collect())
    );
    for bad in [
        String::new(),
        "TDBRCOV2\n3\n7\n".to_string(),
        format!("{STATELESS_ROLLUP_COVERAGE_HEADER}\n3\nseven\n"),
    ] {
        std::fs::write(&path, &bad).unwrap();
        assert_eq!(
            read_stateless_rollup_coverage(&path),
            StatelessRollupCoverage::Unreadable,
            "{bad:?}"
        );
    }
}

/// A replacement pod that restores a segment list it cannot parse, for example one another
/// release wrote, rebuilds every rollup view from the stored spans instead of feeding no
/// segment, so the batches committed after the checkpoint still count.
#[test]
fn an_unreadable_restored_segment_list_rebuilds_the_rollup_views() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("unreadable_first");
    {
        let db = open(&store, &first);
        db.create_rollup_view(view_def()).unwrap();
        db.ingest_spans(vec![span(0, 1.0)]).unwrap();
        assert!(db.stateless_rollup_covered.load(Ordering::Acquire));
        // Publish the checkpoint again with a list this release cannot parse.
        std::fs::write(
            db.storage_root.join(STATELESS_ROLLUP_COVERAGE_FILE),
            "TDBRCOV2\n1\n",
        )
        .unwrap();
        db.sync_stateless_catalog_state().unwrap();
        // Committed after the checkpoint; neither batch publishes rollup state.
        db.ingest_spans(vec![span(1, 2.0)]).unwrap();
        db.ingest_spans(vec![span(2, 4.0)]).unwrap();
        assert_eq!(totals(&db), (3, 7.0));
        // Dropped without FLUSH, as when the pod is replaced.
    }
    let second = Directory::new("unreadable_second");
    let db = open(&store, &second);
    assert_eq!(totals(&db), (3, 7.0));
}

/// A pod that replaces another restores its checkpoint and feeds the segments the replaced
/// pod committed after it. Those segments carry the replaced pod's id but were fed at open,
/// so they do not count as another writer: the new pod's checkpoints keep listing covered
/// segments.
#[test]
fn a_replacement_pod_keeps_listing_covered_segments() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("replaced_first");
    {
        let db = open(&store, &first);
        db.create_rollup_view(view_def()).unwrap();
        db.ingest_spans(vec![span(0, 1.0)]).unwrap();
        db.ingest_spans(vec![span(1, 2.0)]).unwrap();
        // Dropped without FLUSH, as when the pod is replaced.
    }
    let second = Directory::new("replaced_second");
    let db = open(&store, &second);
    db.ingest_spans(vec![span(2, 4.0)]).unwrap();
    db.checkpoint_stateless_rollups(false, 2_000).unwrap();
    assert!(!db.stateless_rollup_other_writer.load(Ordering::Acquire));
    assert!(db.stateless_rollup_covered.load(Ordering::Acquire));
    assert_eq!(listed_segments(&db).len(), 3);
    assert_eq!(totals(&db), (3, 7.0));
}

/// A compaction committed by a separate process, such as `trajectdb compactor`, carries that
/// process's id but adds no span, so it does not count as another writer. The checkpoint
/// after it lists the compacted segment, and a replacement pod is exact.
#[test]
fn a_compaction_by_another_process_is_not_another_writer() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("compactor_first");
    let scratch = Directory::new("compactor_scratch");
    {
        let db = open(&store, &first);
        db.create_rollup_view(view_def()).unwrap();
        for i in 0..4 {
            db.ingest_spans(vec![span(i, 1.0)]).unwrap();
        }
        std::fs::create_dir_all(&scratch.0).unwrap();
        let compactor = crate::storage::stateless_ingest::StatelessS3Ingestor::new(
            Arc::clone(&store),
            StatelessS3Config::new("rollup-checkpoint", &scratch.0),
        );
        let (merged, _) = compactor.compact_until_idle().unwrap();
        assert_eq!(merged, 4, "the compactor merged every segment");
        db.ingest_spans(vec![span(4, 1.0)]).unwrap();
        db.checkpoint_stateless_rollups(false, 2_000).unwrap();
        assert!(!db.stateless_rollup_other_writer.load(Ordering::Acquire));
        assert!(db.stateless_rollup_covered.load(Ordering::Acquire));
        assert_eq!(listed_segments(&db).len(), 2);
        db.sync_stateless_catalog_state().unwrap();
        assert_eq!(totals(&db), (5, 5.0));
    }
    let second = Directory::new("compactor_second");
    let db = open(&store, &second);
    assert_eq!(totals(&db), (5, 5.0));
}

/// Two writer pods on one prefix. Each pod's rollup views hold only the spans it ingested.
/// Once a checkpoint finds the other pod's segment, it lists no new covered segments, and
/// each later batch publishes the snapshot again. The list published before stays, so a
/// replacement pod feeds the other pod's segment and counts every span.
#[test]
fn a_second_writer_stops_the_segment_list_and_a_replacement_counts_every_span() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let a_dir = Directory::new("writer_a");
    let b_dir = Directory::new("writer_b");
    {
        let a = open(&store, &a_dir);
        a.create_rollup_view(view_def()).unwrap();
        // The first batch publishes the first checkpoint, which lists its segment.
        a.ingest_spans(vec![span(0, 1.0)]).unwrap();
        let first_list = listed_segments(&a);
        assert_eq!(first_list.len(), 1);
        let b = open(&store, &b_dir);
        b.ingest_spans(vec![span(1, 2.0)]).unwrap();
        a.ingest_spans(vec![span(2, 4.0)]).unwrap();
        assert!(a.publish_stateless_rollup_checkpoint());
        assert!(a.stateless_rollup_other_writer.load(Ordering::Acquire));
        assert!(!a.stateless_rollup_covered.load(Ordering::Acquire));
        assert_eq!(listed_segments(&a), first_list);
        let metrics = a.prometheus_metrics().unwrap();
        assert!(
            metrics.contains("trajectdb_stateless_rollup_other_writer 1"),
            "{metrics}"
        );
        // Each batch publishes the snapshot again, and later checkpoints list nothing new.
        a.ingest_spans(vec![span(3, 8.0)]).unwrap();
        assert!(a.publish_stateless_rollup_checkpoint());
        assert!(!a.stateless_rollup_covered.load(Ordering::Acquire));
        assert_eq!(listed_segments(&a), first_list);
        assert_eq!(totals(&a), (3, 13.0));
        // Both dropped without FLUSH, as when the pods are replaced.
    }
    let replacement = Directory::new("writer_replacement");
    let db = open(&store, &replacement);
    assert_eq!(totals(&db), (4, 15.0));
}

/// A plain batch that decided before `CREATE ROLLUP VIEW` registered the view is fed late,
/// without a rollup guard. Stateless mode has no WAL, so the batch still takes or publishes a
/// rollup checkpoint, and a pod replaced afterwards without `FLUSH` counts it.
#[test]
fn a_batch_fed_late_after_create_rollup_view_is_published() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let first = Directory::new("late_first");
    {
        let db = open(&store, &first);
        let (decided, resume) = pause_next_decision(&db);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| db.ingest_spans(vec![span(0, 1.0)]));
            decided
                .recv_timeout(Duration::from_secs(60))
                .expect("the batch decided without rollup views");
            db.create_rollup_view(view_def()).unwrap();
            resume.send(()).unwrap();
            writer.join().unwrap().unwrap();
        });
        assert_eq!(totals(&db), (1, 1.0));
        // Dropped without FLUSH, as when the pod is replaced.
    }
    let second = Directory::new("late_second");
    let db = open(&store, &second);
    assert_eq!(totals(&db), (1, 1.0));
}

/// An ingest-path checkpoint whose cut gives up is counted, and the next one is due at the
/// first rollup batch after the retry delay instead of after the full cadence. A later
/// published checkpoint clears the batches it holds from the unpublished gauge.
#[test]
fn a_failed_ingest_checkpoint_is_counted_and_retried_after_the_delay() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let dir = Directory::new("retry");
    let db = open(&store, &dir);
    db.create_rollup_view(view_def()).unwrap();
    db.ingest_spans(vec![span(0, 1.0)]).unwrap();
    assert!(db.stateless_rollup_covered.load(Ordering::Acquire));
    assert_eq!(db.stateless_rollup_unpublished.load(Ordering::Acquire), 0);
    // The next rollup batch claims a checkpoint, and a span writer's shared gate keeps its
    // cut waiting until it gives up.
    *db.stateless_rollup_cadence.lock().unwrap() =
        (STATELESS_ROLLUP_CHECKPOINT_EVERY, Some(Instant::now()));
    let gate = db.mv_catalog.source_write(&MvSourceTable::Spans).unwrap();
    db.ingest_spans(vec![span(1, 2.0)]).unwrap();
    drop(gate);
    assert_eq!(
        db.stateless_rollup_checkpoints_skipped.load(Ordering::Relaxed),
        1
    );
    assert_eq!(db.stateless_rollup_unpublished.load(Ordering::Acquire), 1);
    let (batches, last) = *db.stateless_rollup_cadence.lock().unwrap();
    assert!(batches >= 1, "the failed checkpoint's batches stay pending");
    let waited = last.expect("a retry time").elapsed();
    assert!(
        waited >= STATELESS_ROLLUP_CHECKPOINT_INTERVAL - STATELESS_ROLLUP_CHECKPOINT_RETRY
            && waited < STATELESS_ROLLUP_CHECKPOINT_INTERVAL,
        "the retry is due within {STATELESS_ROLLUP_CHECKPOINT_RETRY:?}, not now: {waited:?}"
    );
    assert!(db.publish_stateless_rollup_checkpoint());
    assert_eq!(db.stateless_rollup_unpublished.load(Ordering::Acquire), 0);
    assert_eq!(listed_segments(&db).len(), 2);
}

/// Stateless single-writer mode must rewrite `incremental_mvs.timv` exactly once per 64-batch
/// checkpoint (never twice: once inside `feed_incremental_rollups` and again in
/// `checkpoint_stateless_rollups`), across plain ingest, LWW ingest, and with a span MV.
#[test]
fn stateless_single_writer_rewrites_timv_once_per_checkpoint() {
    for (mode, with_span_mv) in [
        ("plain", false),
        ("plain_with_mv", true),
        ("lww", false),
        ("lww_with_mv", true),
    ] {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let dir = Directory::new(mode);
        let db = open(&store, &dir);
        if with_span_mv {
            db.query(
                "CREATE MATERIALIZED VIEW mv_model ENGINE = AggregatingMergeTree ORDER BY model \
                 AS SELECT model, count() AS n FROM spans GROUP BY model",
            )
            .unwrap();
        }
        db.create_rollup_view(view_def()).unwrap();

        let total_batches = (STATELESS_ROLLUP_CHECKPOINT_EVERY * 2 + 1) as u64;
        let baseline = db.rollup_snapshot_saves.load(Ordering::Relaxed);
        let mut per_batch_saves = Vec::with_capacity(total_batches as usize);
        for i in 0..total_batches {
            // Keep the time-based checkpoint timestamp fresh after batch 0 so slow CI runners
            // test exact batch-count checkpoints (0, 64, 128) without spurious 30s time triggers.
            if i > 0 {
                let mut cadence = db.stateless_rollup_cadence.lock().unwrap();
                if cadence.1.is_some() {
                    cadence.1 = Some(Instant::now());
                }
            }
            let before = db.rollup_snapshot_saves.load(Ordering::Relaxed);
            if mode.starts_with("lww") {
                db.ingest_spans_lww(vec![lww_span(i, 1, 1.0, false)])
                    .unwrap();
            } else {
                db.ingest_spans(vec![span(i, 1.0)]).unwrap();
            }
            let delta = db.rollup_snapshot_saves.load(Ordering::Relaxed) - before;
            assert!(
                delta <= 1,
                "mode={mode} batch={i}: incremental_mvs.timv was rewritten {delta} times in one batch"
            );
            per_batch_saves.push(delta);
        }
        let total_saves = db.rollup_snapshot_saves.load(Ordering::Relaxed) - baseline;
        // Batch 0 publishes the first checkpoint, then batches 64 and 128 publish the next two.
        assert_eq!(
            total_saves, 3,
            "mode={mode}: expected exactly 3 snapshot writes across {total_batches} batches, got {total_saves} ({per_batch_saves:?})"
        );
        assert_eq!(per_batch_saves[0], 1, "mode={mode}: first batch checkpoints once");
        assert_eq!(
            per_batch_saves[STATELESS_ROLLUP_CHECKPOINT_EVERY], 1,
            "mode={mode}: 64th batch after first checkpoint rewrites timv once"
        );
        assert_eq!(
            per_batch_saves[STATELESS_ROLLUP_CHECKPOINT_EVERY * 2], 1,
            "mode={mode}: 128th batch after first checkpoint rewrites timv once"
        );
        assert_eq!(totals(&db), (total_batches, total_batches as f64));
    }
}
