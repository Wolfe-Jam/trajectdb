//! Resolve SIMILAR_TO against the same snapshot and predicate scope as the SELECT.

use std::cell::RefCell;
use std::collections::{BinaryHeap, HashSet};
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    BuiltinColumnExtension, EvalContext, FastHashMap, QueryExecutionContext, RlsPolicy, RowMap,
    VecPred, collect_col_refs_deep_expr, collect_vec_pred_col_mask, compile_vec_pred, eval_bool,
    eval_vec_pred_bitmask, eval_vec_pred_span, row_satisfies_rls, span_to_row_with_exts,
    vec_pred_has_unindexed_attr,
};
use crate::codec::json::JsonValue;
use crate::engine::{sketchable_kind, span_sketch_text};
use crate::error::{DbError, Result};
use crate::model::ids::{Hash256, SpanId, TraceId};
use crate::model::span::Span;
use crate::query::ast::{BinOp, Expr};
use crate::query::simd::simd_dot_f32;
use crate::storage::columnar_seg::{ColMask, ColumnarSegment};
use crate::storage::merkle_dag::MerkleReadHandle;
use crate::storage::vector::{embed_text_sketch, embed_text_sketch_into};

mod sketch_cache;
use sketch_cache::Source;

// Internal only. Never qualify this field or include it in SQL projections.
pub(super) const ROW_SCORES: &str = "__tdb_\0similarity_scores";

type Key = (TraceId, SpanId);
// Key, distance, bucket padding and hash table control bytes.
const DISTANCE_ENTRY_BYTES: usize = 48;

/// Retry delay suggested when a candidate's sketch input could not be read.
const SKETCH_INPUT_RETRY_AFTER_MS: u64 = 1_000;

thread_local! {
    /// Skipped-candidate counter of the innermost [`SimilarToPartialScope`] on this thread.
    static PARTIAL_SCOPE: RefCell<Option<Arc<AtomicU64>>> = const { RefCell::new(None) };
}

/// Opt-in partial results for `SIMILAR_TO`.
///
/// By default, a candidate span whose sketch input cannot be read (a failed payload read, stored
/// data that cannot be decoded, or a payload that is missing although no purge erased it) fails
/// the query, so a query never returns fewer matches than it should without saying so. While a
/// scope is alive on the thread that runs a query, such a candidate is skipped instead and
/// counted in [`skipped`](Self::skipped). A payload that a purge erased is skipped either way and
/// is not counted here.
///
/// Queries run inside a scope bypass the query cache, so a partial result is never served to a
/// query that did not ask for one. The scope belongs to the thread that entered it.
pub struct SimilarToPartialScope {
    skipped: Arc<AtomicU64>,
    previous: Option<Arc<AtomicU64>>,
    _thread_bound: PhantomData<*const ()>,
}

impl SimilarToPartialScope {
    /// Allow partial `SIMILAR_TO` results for queries on this thread until the scope is dropped.
    pub fn enter() -> Self {
        let skipped = Arc::new(AtomicU64::new(0));
        let previous = PARTIAL_SCOPE.with(|s| s.replace(Some(Arc::clone(&skipped))));
        Self {
            skipped,
            previous,
            _thread_bound: PhantomData,
        }
    }

    /// Candidates skipped so far because their sketch input could not be read.
    pub fn skipped(&self) -> u64 {
        self.skipped.load(Ordering::Relaxed)
    }
}

impl Drop for SimilarToPartialScope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        PARTIAL_SCOPE.with(|s| *s.borrow_mut() = previous);
    }
}

/// `true` while a [`SimilarToPartialScope`] is alive on this thread.
pub(crate) fn partial_scope_active() -> bool {
    PARTIAL_SCOPE.with(|s| s.borrow().is_some())
}

/// Count one skipped candidate in the innermost scope on this thread, as a failed read does.
#[cfg(test)]
pub(crate) fn note_partial_skip_for_test() {
    PARTIAL_SCOPE.with(|s| {
        if let Some(skipped) = s.borrow().as_ref() {
            skipped.fetch_add(1, Ordering::Relaxed);
        }
    });
}

/// Why a candidate with an unreadable sketch input is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipReason {
    /// The payload was not found while a replicated entry is applied, so the candidate has no
    /// sketch, as in earlier releases.
    Absent,
    /// The read failed, the stored data did not decode or the payload was lost, and the caller
    /// allowed partial results.
    Partial,
}

/// Decide what happens to a candidate whose sketch input failed to load with `err`, after any
/// retries (see [`input_failure`]): skip it, or fail the query.
/// - Query budget, deadline and cancellation errors always fail the query.
/// - A payload that is not found was lost: a purge removes the rows of the spans it erases, and
///   a payload that a purge erased is told apart before this, by [`references_erased_payload`].
///   It fails the query with its `NotFound` error (`ERR_NOT_FOUND`), which names the payload.
/// - With `allow_partial`, a lost payload, a failed read or undecodable stored data is skipped.
/// - Otherwise a failed read becomes a retryable `Unavailable` error (HTTP 503), and stored
///   data that cannot be decoded becomes `Corruption` (HTTP 500). An `Unavailable` or
///   `StorageFull` error, or an I/O error for a full volume or exhausted disk quota, keeps its
///   class, so it is not reported as retryable.
///
/// During replicated apply, `allow_partial` is ignored, a payload that is not found is skipped
/// as in earlier releases, and the other error kinds stay ones that halt apply rather than being
/// recorded as a deterministic statement error, so a node-local read failure makes that voter
/// wait instead of applying a result that differs from the others.
fn classify_sketch_input_error(
    err: DbError,
    allow_partial: bool,
    in_replicated_apply: bool,
) -> Result<SkipReason> {
    let allow_partial = allow_partial && !in_replicated_apply;
    let full_volume = matches!(&err, DbError::Io(io) if crate::error::is_storage_full_io(io));
    match err {
        DbError::QueryExec(_)
        | DbError::QueryCancelled(_)
        | DbError::Timeout(_)
        | DbError::ResourceExhausted(_) => Err(err),
        DbError::NotFound(_) if in_replicated_apply => Ok(SkipReason::Absent),
        DbError::NotFound(_) => {
            if allow_partial {
                Ok(SkipReason::Partial)
            } else {
                Err(err)
            }
        }
        DbError::Io(_)
        | DbError::Storage(_)
        | DbError::Http(_)
        | DbError::LockPoisoned(_)
        | DbError::Unavailable { .. }
        | DbError::StorageFull(_) => {
            if allow_partial {
                Ok(SkipReason::Partial)
            } else if full_volume
                || matches!(err, DbError::Unavailable { .. } | DbError::StorageFull(_))
            {
                Err(err)
            } else {
                Err(DbError::unavailable(
                    "sketch_input_unavailable",
                    SKETCH_INPUT_RETRY_AFTER_MS,
                    false,
                    format!(
                        "SIMILAR_TO could not read the sketch input of a candidate span ({err}); \
                         retry, or allow partial results with similar_to_allow_partial=1"
                    ),
                ))
            }
        }
        DbError::Corruption(_)
        | DbError::Codec(_)
        | DbError::Json(_)
        | DbError::Protobuf(_)
        | DbError::PayloadTooLarge(_) => {
            if allow_partial {
                Ok(SkipReason::Partial)
            } else {
                Err(DbError::Corruption(format!(
                    "SIMILAR_TO could not decode the sketch input of a candidate span ({err})"
                )))
            }
        }
        DbError::InvalidArgument(_)
        | DbError::QueryParse(_)
        | DbError::Conflict(_)
        | DbError::PermissionDenied(_) => Err(err),
    }
}

struct Predicate {
    query: Vec<f32>,
    k: usize,
    filter: Option<Expr>,
    best: BinaryHeap<(u32, Key)>,
    // Span top-k keeps only keys in the heap. Trace rollups collect one
    // minimum per trace before filtering the aggregate rows.
    distances: FastHashMap<Key, u32>,
}

impl Predicate {
    fn distance(&self, vector: &[f32]) -> u32 {
        // The query sketch is normalized; explicit span embeddings need not be.
        let norm = simd_dot_f32(vector, vector).sqrt();
        let cosine = if norm > 0.0 && norm.is_finite() {
            (simd_dot_f32(&self.query, vector) / norm).clamp(-1.0, 1.0)
        } else {
            0.0
        };
        // Non-negative finite cosine distances have the same ordering as their bits.
        (1.0 - cosine).to_bits()
    }

    fn record(&mut self, key: Key, vector: &[f32], qctx: &QueryExecutionContext) -> Result<()> {
        let d = self.distance(vector);
        let before = self.distances.capacity();
        let best = self.distances.entry(key).or_insert(d);
        *best = (*best).min(d);
        let growth = self.distances.capacity() - before;
        if growth != 0 {
            qctx.reserve_memory(growth * DISTANCE_ENTRY_BYTES)?;
        }
        Ok(())
    }

    fn offer(&mut self, key: Key, distance: u32) {
        // The cutoff only improves, so evicted keys do not need a seen set.
        if self.best.len() == self.k && self.best.peek().is_some_and(|&w| (distance, key) >= w) {
            return;
        }
        if let Some(&old) = self.distances.get(&key) {
            if old <= distance {
                return;
            }
            // Only a repeated key with a different, closer payload needs repair.
            self.best.retain(|&(_, k)| k != key);
        } else if self.best.len() == self.k
            && let Some(&(_, worst)) = self.best.peek()
        {
            self.distances.remove(&worst);
        }
        self.distances.insert(key, distance);
        self.offer_unique(key, distance);
    }

    fn offer_unique(&mut self, key: Key, distance: u32) {
        let hit = (distance, key);
        if self.best.len() < self.k {
            self.best.push(hit);
        } else if let Some(mut worst) = self.best.peek_mut()
            && hit < *worst
        {
            *worst = hit;
        }
    }
}

pub(super) struct Ranking {
    predicates: Vec<Predicate>,
    prefilter: Option<Expr>,
    pending_bytes: usize,
    scratch: Scratch,
}

struct Scratch {
    auto_sketch: bool,
    input_errors: Arc<AtomicU64>,
    /// Skipped-candidate counter of the caller's [`SimilarToPartialScope`], when partial results
    /// are allowed.
    partial: Option<Arc<AtomicU64>>,
    /// Set when the query runs while a replicated entry is applied. A payload that is not found
    /// then skips the candidate as in earlier releases; partial results are ignored, nothing is
    /// read again, and any other input error halts apply on this replica (see
    /// `classify_sketch_input_error`) instead of applying a result that differs from the others.
    replicated_apply: bool,
    /// Payload hashes listed in the purge journal when the query started (`None` when no purge
    /// has erased a payload). A payload not found under one of these was erased on purpose.
    erased: Option<Arc<HashSet<Hash256>>>,
    cache_budget: usize,
    sketch: Vec<f32>,
    text: String,
    bigram: String,
}

/// How many times a sketch input read that can succeed when repeated is retried.
const SKETCH_INPUT_RETRIES: u32 = 2;

/// What a SIMILAR_TO ranking does when it cannot read the stored text of one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputFailure {
    /// The query's own memory limit, deadline or cancellation: fail the query.
    Cancel,
    /// Rank without this candidate and count it in `trajectdb_sketch_input_errors_total`.
    Skip,
    /// Read the text again, at most [`SKETCH_INPUT_RETRIES`] times, then as `Abort`.
    Retry,
    /// Count the error and fail the query, or skip the candidate when the caller allowed
    /// partial results (see [`classify_sketch_input_error`]).
    Abort,
}

/// Classify a sketch input error:
/// - The query's own memory limit, deadline or cancellation stops the query.
/// - An I/O error (a local read, or a network error reaching the object store after the store's
///   own attempts) or a malformed object store response, which can succeed when repeated, is
///   retried, then fails the query. A full disk is not retried.
/// - Any other error fails the query, so a ranking never comes back silently short. That
///   includes a payload that is not found: a purge removes the rows of the spans it erases, so a
///   live span whose payload is missing has lost it. A payload that a purge erased is told apart
///   before this, by [`references_erased_payload`], and skipped without an error. It also
///   includes an object store that kept answering with a server error through the store's own
///   retries, corruption, a payload that does not decode and a locked key ring.
///
/// How a failing error is reported, and whether partial results skip the candidate instead, is
/// decided by [`classify_sketch_input_error`].
///
/// While a replicated entry is applied, a payload that is not found skips the candidate as in
/// earlier releases. Any other input error, except the query's own limits, is not read again:
/// it fails at once with an error that halts apply on this replica, so a node-local read
/// failure never makes this replica apply a result that differs from the others.
fn input_failure(e: &DbError, replicated_apply: bool) -> InputFailure {
    match e {
        DbError::QueryExec(_)
        | DbError::QueryCancelled(_)
        | DbError::Timeout(_)
        | DbError::ResourceExhausted(_) => {
            InputFailure::Cancel
        }
        DbError::NotFound(_) if replicated_apply => InputFailure::Skip,
        _ if replicated_apply => InputFailure::Abort,
        DbError::Io(io) if !crate::error::is_storage_full_io(io) => InputFailure::Retry,
        DbError::Http(_) => InputFailure::Retry,
        _ => InputFailure::Abort,
    }
}

/// Whether `sp` references a payload listed in `erased`, the purge journal captured when the
/// query started: its prompt head or one of its offloaded output, tool argument or tool result
/// payloads. A sketch input of such a span that is not found was erased, not lost.
fn references_erased_payload(sp: &Span, erased: Option<&HashSet<Hash256>>) -> bool {
    erased.is_some_and(|erased| {
        [
            sp.context_dag_head,
            sp.output_blob_ref,
            sp.tool_args_ref,
            sp.tool_result_ref,
        ]
        .into_iter()
        .flatten()
        .any(|hash| erased.contains(&hash))
    })
}

impl Ranking {
    pub(super) fn new(w: &mut Expr, db: &crate::engine::DbInner) -> Result<Self> {
        let dim = db
            .indexes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .vector
            .dim();
        let mut predicates = Vec::new();
        let prefilter = bind(w, dim, &mut predicates);
        Ok(Self {
            predicates,
            prefilter,
            pending_bytes: 0,
            scratch: Scratch {
                auto_sketch: db.config.auto_sketch_embeddings,
                input_errors: Arc::clone(&db.sketch_input_errors_total),
                partial: PARTIAL_SCOPE.with(|s| s.borrow().clone()),
                replicated_apply: crate::engine::in_replicated_apply()
                    || crate::cluster::multi_raft::current_raft_apply_entry().is_some(),
                erased: db.merkle.pending_references(),
                cache_budget: sketch_cache::SCAN_BUDGET,
                sketch: vec![0.0; dim],
                text: String::new(),
                bigram: String::new(),
            },
        })
    }

    /// Keep the original boolean expression for the final membership test. Only
    /// independent, necessary conjuncts may be pushed down while hits are unknown.
    pub(super) fn defer(&mut self, clause: &mut Option<Expr>) -> Option<Expr> {
        std::mem::replace(clause, self.prefilter.take())
    }
}

impl Scratch {
    fn vector<'a>(
        &'a mut self,
        sp: &'a Span,
        mh: Option<&MerkleReadHandle>,
        dest: Option<&'a mut [f32]>,
        qctx: &QueryExecutionContext,
    ) -> Result<Option<&'a [f32]>> {
        if let Some(v) = &sp.embedding {
            if v.len() != self.sketch.len() {
                return Ok(None);
            }
            if let Some(out) = dest {
                out.copy_from_slice(v);
            }
            return Ok(Some(v));
        }
        if !self.auto_sketch {
            return Ok(None);
        }
        // A payload that a purge erased leaves this candidate without text and is not an error.
        // Any other input error, a payload that is not found included, is counted and fails the
        // query unless the caller allowed partial results, so a ranking is never silently short.
        // A read that can succeed when repeated is read again first (see `input_failure`); the
        // error is then reported as `classify_sketch_input_error` maps it. While a replicated
        // entry is applied, a payload that is not found skips the candidate as in earlier
        // releases, and any other input error halts apply on this replica rather than applying
        // a result that differs from the other replicas.
        let mut attempt = 0u32;
        loop {
            match span_sketch_text(sp, mh, &mut self.text, qctx) {
                Ok(true) => break,
                Ok(false) => return Ok(None),
                Err(DbError::NotFound(_))
                    if !self.replicated_apply
                        && references_erased_payload(sp, self.erased.as_deref()) =>
                {
                    return Ok(None);
                }
                Err(e) => match input_failure(&e, self.replicated_apply) {
                    InputFailure::Cancel => return Err(e),
                    InputFailure::Skip => {
                        self.input_errors.fetch_add(1, Ordering::Relaxed);
                        return Ok(None);
                    }
                    InputFailure::Retry if attempt < SKETCH_INPUT_RETRIES => {
                        attempt += 1;
                        qctx.check()?;
                        std::thread::sleep(std::time::Duration::from_millis(10 << (2 * attempt)));
                        qctx.check()?;
                    }
                    InputFailure::Retry | InputFailure::Abort => {
                        self.input_errors.fetch_add(1, Ordering::Relaxed);
                        let allow_partial = self.partial.is_some();
                        let in_apply = self.replicated_apply;
                        match classify_sketch_input_error(e, allow_partial, in_apply) {
                            Ok(reason) => {
                                if reason == SkipReason::Partial
                                    && let Some(skipped) = &self.partial
                                {
                                    skipped.fetch_add(1, Ordering::Relaxed);
                                }
                                return Ok(None);
                            }
                            Err(err) => {
                                // Name the span whose stored text failed its integrity check
                                // or did not decode, for the operator. A missing payload keeps
                                // its `NotFound` error, which names the payload, and is not
                                // logged here as corrupt.
                                if matches!(err, DbError::Corruption(_)) {
                                    eprintln!(
                                        "[trajectdb] SIMILAR_TO failed: the stored text of span {}/{} is corrupt: {err}",
                                        sp.trace_id, sp.span_id
                                    );
                                }
                                return Err(err);
                            }
                        }
                    }
                },
            }
        }
        let out = dest.unwrap_or(&mut self.sketch);
        embed_text_sketch_into(&self.text, out, &mut self.bigram);
        Ok(Some(out))
    }

    fn score_rows(
        &mut self,
        source: Source<'_>,
        missing: &mut [u32],
        key: impl Fn(usize) -> Key,
        p: &mut Predicate,
        mh: &MerkleReadHandle,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        let dim = self.sketch.len();
        let cacheable = (1..=1024).contains(&dim);
        // Bound each fill buffer to 1 MiB. Never read or sketch rows outside
        // the filter in order to fill a cache block.
        let batch = if cacheable {
            (256 * 1024 / dim).min(1024)
        } else {
            1024
        };
        for chunk in missing.chunks_mut(batch) {
            qctx.check()?;
            let (rows, admit) = if cacheable {
                let bytes = source.bytes(chunk.len(), chunk.len() * dim);
                let admit = bytes <= self.cache_budget;
                self.cache_budget = self.cache_budget.saturating_sub(bytes);
                let count = source.misses(chunk, dim, |i, v| p.offer(key(i), p.distance(v)));
                (&mut chunk[..count], admit)
            } else {
                (chunk, false)
            };
            if rows.is_empty() {
                continue;
            }
            let decoded = match source {
                Source::Segment(seg) => {
                    let spans = seg.read_spans_at_rows(rows)?;
                    if spans.len() != rows.len() {
                        return Err(DbError::Corruption("short sketch row read".into()));
                    }
                    spans
                }
                Source::Memtable(_) => Vec::new(),
            };
            let mut vectors = if admit {
                vec![0.0; rows.len() * dim]
            } else {
                Vec::new()
            };
            let mut saved = 0;
            for i in 0..rows.len() {
                let row = rows[i];
                let sp = match source {
                    Source::Segment(_) => &decoded[i],
                    Source::Memtable(spans) => spans[row as usize].as_ref(),
                };
                let dest = if admit {
                    Some(&mut vectors[saved * dim..(saved + 1) * dim])
                } else {
                    None
                };
                if let Some(v) = self.vector(sp, Some(mh), dest, qctx)? {
                    p.offer((sp.trace_id, sp.span_id), p.distance(v));
                    if admit {
                        rows[saved] = row;
                        saved += 1;
                    }
                }
            }
            if saved > 0 {
                vectors.truncate(saved * dim);
                source.insert(&rows[..saved], vectors, dim);
            }
        }
        Ok(())
    }
}

impl Ranking {
    /// Keep SIMD predicates and late materialization for the common span scan.
    /// HNSW keys lack the physical row and its scope. A retried ID can
    /// point to a different payload, so reuse only physical-row cache hits.
    pub(super) fn try_columnar(
        &mut self,
        segments: &[Arc<ColumnarSegment>],
        memtable: &[Arc<Span>],
        mh: &MerkleReadHandle,
        ctx: &mut EvalContext,
        qctx: &QueryExecutionContext,
    ) -> Result<bool> {
        let [p] = self.predicates.as_slice() else {
            return Ok(false);
        };
        let mut attrs = Vec::new();
        let pred = match &p.filter {
            Some(filter) => match compile_vec_pred(filter, &mut attrs, Some(&*ctx)) {
                Some(pred) => pred,
                None => return Ok(false),
            },
            None => VecPred::AlwaysTrue,
        };
        if segments
            .iter()
            .any(|seg| vec_pred_has_unindexed_attr(&pred, seg))
        {
            return Ok(false);
        }
        let mut cols = ColMask::default();
        cols.add(ColMask::TRACE_ID);
        cols.add(ColMask::SPAN_ID);
        collect_vec_pred_col_mask(&pred, &mut cols);
        let mut selected = Vec::with_capacity(1024);
        let p = &mut self.predicates[0];
        p.distances.reserve(p.k);
        let reserved = p.distances.capacity() * DISTANCE_ENTRY_BYTES;
        qctx.reserve_memory(reserved)?;
        for seg in segments {
            qctx.check()?;
            let n = seg.zonemap.row_count as usize;
            if n == 0 || seg.live_row_count() == 0 {
                continue;
            }
            let proj = seg.read_projected_columns(cols)?;
            let (Some(tids), Some(sids)) = (&proj.trace_ids, &proj.span_ids) else {
                return Err(DbError::Corruption("missing projected span keys".into()));
            };
            if tids.len() < n || sids.len() < n {
                return Err(DbError::Corruption("short projected span keys".into()));
            }
            let shredded = seg.read_shredded_attributes_cached(&attrs)?;
            let mut mask = eval_vec_pred_bitmask(&pred, seg, &proj, &shredded, n);
            seg.mask_live_rows(0, n, &mut mask);
            // A segment can carry explicit vectors for any kind, even with
            // automatic sketches disabled. Read only the selected live rows.
            for (group, words) in mask.chunks(16).enumerate() {
                qctx.check()?;
                selected.clear();
                for (word, mut bits) in words.iter().copied().enumerate() {
                    while bits != 0 {
                        let i = group * 1024 + word * 64 + bits.trailing_zeros() as usize;
                        if i >= n {
                            break;
                        }
                        bits &= bits - 1;
                        selected.push(i as u32);
                    }
                }
                self.scratch.score_rows(
                    Source::Segment(seg),
                    &mut selected,
                    |i| (tids[i], sids[i]),
                    p,
                    mh,
                    qctx,
                )?;
            }
        }
        for batch in memtable.chunks(1024) {
            qctx.check()?;
            selected.clear();
            for (i, sp) in batch.iter().enumerate() {
                if !eval_vec_pred_span(&pred, sp) {
                    continue;
                }
                if let Some(v) = &sp.embedding {
                    if v.len() == p.query.len() {
                        p.offer((sp.trace_id, sp.span_id), p.distance(v));
                    }
                } else if self.scratch.auto_sketch && sketchable_kind(sp.kind, sp.status) {
                    selected.push(i as u32);
                }
            }
            self.scratch.score_rows(
                Source::Memtable(batch),
                &mut selected,
                |i| (batch[i].trace_id, batch[i].span_id),
                p,
                mh,
                qctx,
            )?;
        }
        p.distances = FastHashMap::default();
        qctx.release_memory(reserved);
        self.install(ctx, false);
        Ok(true)
    }

    /// The executor has already selected the visible span versions. A
    /// trace competes using its best such span, after trace-level filters.
    pub(super) fn record_trace_spans(
        &mut self,
        spans: &[Span],
        mh: Option<&MerkleReadHandle>,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        for batch in spans.chunks(1024) {
            qctx.check()?;
            for sp in batch {
                if let Some(v) = self.scratch.vector(sp, mh, None, qctx)? {
                    for p in &mut self.predicates {
                        p.record((sp.trace_id, SpanId::ZERO), v, qctx)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Preserve the score of this physical row until JOIN, SAMPLE and each
    /// ranking predicate have selected their inputs. Taking a per-key minimum
    /// here would let a filtered-out retry contribute a better distance.
    pub(super) fn record_span(
        &mut self,
        sp: &Span,
        row: &mut RowMap,
        mh: Option<&MerkleReadHandle>,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        let Some(v) = self.scratch.vector(sp, mh, None, qctx)? else {
            return Ok(());
        };
        let extra = if self.predicates.len() > 1 {
            self.predicates.len() * size_of::<JsonValue>()
        } else {
            0
        };
        let bytes = size_of::<(String, JsonValue)>() + ROW_SCORES.len() + extra;
        qctx.reserve_memory(bytes)?;
        self.pending_bytes += bytes;
        let score = |p: &Predicate| JsonValue::Int(p.distance(v) as i64);
        let scores = if let [p] = self.predicates.as_slice() {
            score(p)
        } else {
            JsonValue::Array(self.predicates.iter().map(score).collect())
        };
        row.insert(ROW_SCORES.into(), scores);
        Ok(())
    }

    pub(super) fn rank_rows(
        &mut self,
        rows: &mut [RowMap],
        trace: bool,
        ctx: &mut EvalContext,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        if !trace {
            for p in &mut self.predicates {
                p.distances.reserve(p.k.min(rows.len()));
                qctx.reserve_memory(p.distances.capacity() * DISTANCE_ENTRY_BYTES)?;
            }
        }
        let reserved: usize = self
            .predicates
            .iter()
            .map(|p| p.distances.capacity() * DISTANCE_ENTRY_BYTES)
            .sum();
        for (i, row) in rows.iter_mut().enumerate() {
            if i.is_multiple_of(1024) {
                qctx.check()?;
            }
            let scores = if trace { None } else { row.remove(ROW_SCORES) };
            let Some(tid) = row.get("trace_id").and_then(|v| v.as_str()) else {
                continue;
            };
            let sid = if trace {
                SpanId::ZERO
            } else if let Some(s) = row.get("span_id").and_then(|v| v.as_str()) {
                SpanId::parse_flexible(s)?
            } else {
                continue;
            };
            let key = (TraceId::parse_flexible(tid)?, sid);
            for (j, p) in self.predicates.iter_mut().enumerate() {
                if p.filter.as_ref().is_some_and(|f| !eval_bool(f, row, ctx)) {
                    continue;
                }
                if trace {
                    if let Some(d) = p.distances.remove(&key) {
                        p.offer_unique(key, d);
                    }
                } else if let Some(value) = &scores {
                    let score = match value {
                        JsonValue::Array(all) => all.get(j),
                        v => Some(v),
                    };
                    if let Some(JsonValue::Int(distance)) = score {
                        p.offer(key, *distance as u32);
                    }
                }
            }
        }
        for p in &mut self.predicates {
            p.distances = FastHashMap::default();
        }
        qctx.release_memory(reserved + std::mem::take(&mut self.pending_bytes));
        self.install(ctx, trace);
        Ok(())
    }

    fn install(&mut self, ctx: &mut EvalContext, trace: bool) {
        for (i, p) in self.predicates.iter_mut().enumerate() {
            let hits = p.best.drain().map(|(_, key)| key);
            if trace {
                Arc::make_mut(&mut ctx.vector_traces)
                    .insert(i.to_string(), hits.map(|key| key.0).collect());
            } else {
                Arc::make_mut(&mut ctx.vector_hits).insert(i.to_string(), hits.collect());
            }
        }
    }
}

/// Keep plain materialized scans in physical row order. In particular, never
/// recover payloads from a map keyed by IDs that another project can reuse.
pub(super) fn projection_candidates(
    spans: &mut Vec<Span>,
    full_where: &Expr,
    extensions: &[BuiltinColumnExtension],
    policies: &[RlsPolicy],
    mh: &MerkleReadHandle,
    qctx: &QueryExecutionContext,
    prefilter: impl Fn(&mut RowMap, bool) -> bool,
) -> Result<Vec<RowMap>> {
    // Promoted attributes and extensions may be offloaded even when the
    // independent filters don't reference a payload column directly.
    let mut attrs = Vec::new();
    collect_col_refs_deep_expr(full_where, &mut attrs);
    let qualified = attrs.iter().any(|c| c.contains('.'));
    attrs.extend(policies.iter().map(|p| p.filter_column.clone()));
    for attr in &mut attrs {
        *attr = attr.rsplit('.').next().unwrap_or(attr).to_ascii_lowercase();
    }
    for ext in extensions {
        if attrs.iter().any(|a| a.eq_ignore_ascii_case(&ext.name)) {
            attrs.push(ext.attr_key.clone());
        }
    }
    attrs.sort_unstable();
    attrs.dedup();

    let mut rows = Vec::with_capacity(spans.len());
    for i in 0..spans.len() {
        qctx.check()?;
        let sp = &mut spans[i];
        let mut bytes = 0;
        for attr in &attrs {
            if let Some(v) = sp.attributes.get_mut(attr) {
                let added = crate::engine::hydrate_attr_value(v, mh)?;
                if added != 0 {
                    qctx.reserve_memory(added)?;
                    bytes += added;
                }
            }
        }
        let mut row = span_to_row_with_exts(sp, extensions);
        if !row_satisfies_rls(&row, policies) || !prefilter(&mut row, qualified) {
            qctx.release_memory(bytes);
            continue;
        }
        spans.swap(rows.len(), i);
        rows.push(row);
    }
    spans.truncate(rows.len());
    Ok(rows)
}

/// Give each occurrence its own membership set (even for identical text with
/// different TOPs). Only independent AND conjuncts narrow the pool. An OR
/// containing another ranking cannot be evaluated until all sets are known.
fn bind(expr: &mut Expr, dim: usize, out: &mut Vec<Predicate>) -> Option<Expr> {
    let start = out.len();
    match expr {
        Expr::SimilarTo { text, top_k } => {
            let query = embed_text_sketch(text, dim);
            *text = start.to_string();
            out.push(Predicate {
                query,
                k: *top_k,
                filter: None,
                best: BinaryHeap::with_capacity(*top_k),
                distances: FastHashMap::default(),
            });
        }
        Expr::Binary { left, op, right } => {
            let lhs = bind(left, dim, out);
            let mid = out.len();
            let rhs = bind(right, dim, out);
            if *op == BinOp::And {
                for p in &mut out[start..mid] {
                    p.filter = and(p.filter.take(), rhs.clone());
                }
                for p in &mut out[mid..] {
                    p.filter = and(p.filter.take(), lhs.clone());
                }
                return and(lhs, rhs);
            }
        }
        Expr::Not(inner) => {
            let _ = bind(inner, dim, out);
        }
        _ => {}
    }
    (start == out.len()).then(|| expr.clone())
}

fn and(a: Option<Expr>, b: Option<Expr>) -> Option<Expr> {
    match (a, b) {
        (Some(a), Some(b)) => Some(Expr::Binary {
            left: Box::new(a),
            op: BinOp::And,
            right: Box::new(b),
        }),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod sketch_input_error_tests {
    use super::*;

    fn io() -> DbError {
        DbError::Io(std::io::Error::other("connection reset"))
    }

    /// By default a failed read fails the query with a retryable 503, a full volume with its own
    /// error, which is not retryable, undecodable stored data with a 500, and a lost payload (one
    /// that no purge erased) with its `NotFound` error (404, `ERR_NOT_FOUND`).
    #[test]
    fn unreadable_sketch_input_fails_the_query_by_default() {
        let missing = DbError::NotFound("unknown sketch payload size".into());
        let lost = classify_sketch_input_error(missing, false, false).unwrap_err();
        assert!(
            matches!(&lost, DbError::NotFound(m) if m.contains("sketch payload")),
            "{lost:?}"
        );
        assert_eq!(lost.http_status(), 404);
        assert_eq!(lost.error_code(), "ERR_NOT_FOUND");
        for err in [
            io(),
            DbError::Storage("pack read".into()),
            DbError::Http("object store 500".into()),
            DbError::LockPoisoned("index".into()),
        ] {
            let out = classify_sketch_input_error(err, false, false).unwrap_err();
            assert!(
                matches!(out, DbError::Unavailable { ambiguous: false, .. }),
                "{out:?}"
            );
            assert_eq!(out.http_status(), 503);
            assert!(out.is_retryable());
            assert_eq!(out.retry_after_ms(), Some(SKETCH_INPUT_RETRY_AFTER_MS));
        }
        let unavailable = DbError::unavailable("x", 5, false, "busy");
        assert!(matches!(
            classify_sketch_input_error(unavailable, false, false),
            Err(DbError::Unavailable { retry_after_ms: 5, .. })
        ));
        let full = DbError::StorageFull("volume".into());
        let out = classify_sketch_input_error(full, false, false);
        assert!(matches!(out, Err(DbError::StorageFull(_))), "{out:?}");
        for kind in [
            std::io::ErrorKind::StorageFull,
            std::io::ErrorKind::QuotaExceeded,
        ] {
            let full_io = DbError::Io(std::io::Error::from(kind));
            let out = classify_sketch_input_error(full_io, false, false).unwrap_err();
            assert!(
                matches!(&out, DbError::Io(io) if io.kind() == kind),
                "{out:?}"
            );
            assert!(!out.is_retryable());
        }
        for err in [
            DbError::Corruption("bad chunk".into()),
            DbError::Codec("zstd".into()),
            DbError::Json("message".into()),
            DbError::PayloadTooLarge("size".into()),
        ] {
            let out = classify_sketch_input_error(err, false, false).unwrap_err();
            assert!(matches!(out, DbError::Corruption(_)), "{out:?}");
            assert_eq!(out.http_status(), 500);
        }
    }

    /// Budget, deadline and cancellation errors always abort; caller errors pass through.
    #[test]
    fn query_limits_always_abort_even_with_partial_results() {
        for allow in [false, true] {
            for err in [
                DbError::ResourceExhausted("budget".into()),
                DbError::Timeout("deadline".into()),
                DbError::QueryExec("cancelled".into()),
                DbError::PermissionDenied("acl".into()),
            ] {
                let expected = std::mem::discriminant(&err);
                let out = classify_sketch_input_error(err, allow, false).unwrap_err();
                assert_eq!(std::mem::discriminant(&out), expected);
            }
        }
    }

    /// With partial results allowed, read and decode failures and lost payloads skip the
    /// candidate; during replicated apply they never do, and stay errors that halt apply, while
    /// a payload that is not found is skipped as in earlier releases.
    #[test]
    fn partial_results_skip_only_outside_replicated_apply() {
        for err in [
            io(),
            DbError::Corruption("bad".into()),
            DbError::Codec("x".into()),
            DbError::NotFound("lost".into()),
        ] {
            assert_eq!(
                classify_sketch_input_error(err, true, false).unwrap(),
                SkipReason::Partial
            );
        }
        let out = classify_sketch_input_error(io(), true, true).unwrap_err();
        assert!(matches!(out, DbError::Unavailable { .. }));
        for err in [DbError::Json("x".into()), DbError::Codec("x".into())] {
            let out = classify_sketch_input_error(err, true, true).unwrap_err();
            assert!(matches!(out, DbError::Corruption(_)), "{out:?}");
        }
        assert_eq!(
            classify_sketch_input_error(DbError::NotFound("gone".into()), true, true).unwrap(),
            SkipReason::Absent
        );
    }

    /// A scope is visible only while alive, nests, and restores the outer scope on drop.
    #[test]
    fn partial_scope_nests_and_restores() {
        assert!(!partial_scope_active());
        let outer = SimilarToPartialScope::enter();
        assert!(partial_scope_active());
        {
            let inner = SimilarToPartialScope::enter();
            PARTIAL_SCOPE.with(|s| {
                s.borrow().as_ref().unwrap().fetch_add(2, Ordering::Relaxed);
            });
            assert_eq!(inner.skipped(), 2);
        }
        assert!(partial_scope_active());
        assert_eq!(outer.skipped(), 0);
        drop(outer);
        assert!(!partial_scope_active());
    }
}

#[cfg(test)]
mod tests {
    use super::{InputFailure, input_failure, references_erased_payload};
    use crate::error::DbError;
    use crate::model::ids::Hash256;
    use crate::model::span::Span;
    use std::collections::HashSet;

    /// A read that can succeed when repeated is retried; a payload that is not found,
    /// corruption and other input errors fail the query; the query's own limits stop it.
    #[test]
    fn sketch_input_errors_are_classified() {
        let io = |kind| DbError::Io(std::io::Error::from(kind));
        let cases = [
            (DbError::QueryExec("cancelled".into()), InputFailure::Cancel),
            (DbError::Timeout("deadline".into()), InputFailure::Cancel),
            (DbError::ResourceExhausted("memory".into()), InputFailure::Cancel),
            (DbError::NotFound("unknown sketch payload size".into()), InputFailure::Abort),
            (DbError::NotFound("S3 object 'chunks/pack_7.tpak'".into()), InputFailure::Abort),
            (io(std::io::ErrorKind::Interrupted), InputFailure::Retry),
            (DbError::Http("object store 503".into()), InputFailure::Retry),
            (io(std::io::ErrorKind::StorageFull), InputFailure::Abort),
            (DbError::Corruption("chunk CRC mismatch".into()), InputFailure::Abort),
            (DbError::Codec("bad frame".into()), InputFailure::Abort),
            (DbError::Json("bad prompt".into()), InputFailure::Abort),
            (DbError::Storage("missing pack".into()), InputFailure::Abort),
            (DbError::PermissionDenied("key ring is locked".into()), InputFailure::Abort),
        ];
        for (err, expected) in &cases {
            assert_eq!(input_failure(err, false), *expected, "{err}");
        }
        // While a replicated entry is applied, a payload that is not found is skipped as in
        // earlier releases; any other input error fails at once, without a retry, so it halts
        // apply on this replica.
        for (err, expected) in &cases {
            let under_apply = match (err, expected) {
                (_, InputFailure::Cancel) => InputFailure::Cancel,
                (DbError::NotFound(_), _) => InputFailure::Skip,
                _ => InputFailure::Abort,
            };
            assert_eq!(input_failure(err, true), under_apply, "{err}");
        }
    }

    /// A span counts as erased only when one of the payloads it references is listed in the
    /// purge journal captured at query start.
    #[test]
    fn erased_payloads_are_told_apart_by_the_purge_journal() {
        let erased_hash = Hash256([0x11; 32]);
        let journal: HashSet<Hash256> = HashSet::from([erased_hash]);
        let mut sp = Span {
            output_blob_ref: Some(Hash256([0x22; 32])),
            ..Span::default()
        };
        assert!(!references_erased_payload(&sp, None));
        assert!(!references_erased_payload(&sp, Some(&journal)));
        let setters: [fn(&mut Span, Hash256); 4] = [
            |s, h| s.output_blob_ref = Some(h),
            |s, h| s.tool_args_ref = Some(h),
            |s, h| s.tool_result_ref = Some(h),
            |s, h| s.context_dag_head = Some(h),
        ];
        for set in setters {
            let mut marked = sp.clone();
            set(&mut marked, erased_hash);
            assert!(references_erased_payload(&marked, Some(&journal)));
            assert!(!references_erased_payload(&marked, None));
        }
        sp.output_blob_ref = None;
        assert!(!references_erased_payload(&sp, Some(&journal)));
    }
}
