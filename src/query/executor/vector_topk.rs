//! SQL vector top-k over immutable segment and memtable snapshots.
use super::*;
use crate::storage::fulltext::{
    ExactBm25PartitionAccum, ParsedBm25Query, compute_rrf_score, fuse_hybrid_rrf,
};
use crate::storage::ivf_vector::IvfVectorIndex;
use crate::storage::merkle_dag::MerkleReadHandle;
use std::collections::BinaryHeap;

type Id = (TraceId, SpanId);
type Position = (usize, usize);
/// Fused hits in output order: position, RRF score, BM25 score.
type Ranked = Vec<(Position, Option<f64>, Option<f64>)>;
/// One filtered row's leg values: BM25 score and vector distance, each if present.
type RowLegs = Option<(Option<f64>, Option<f64>)>;

pub(super) fn plan(stmt: &SelectStmt) -> Option<HybridOrderSpec> {
    let spec = crate::query::planner::extract_hybrid_order_spec(stmt)?;
    if !matches!(stmt.from, TableRef::Spans)
        || stmt.limit.is_none()
        || stmt.time_travel.is_some()
        || !stmt.joins.is_empty()
        || !stmt.array_joins.is_empty()
        || stmt.sample.is_some()
        || !stmt.group_by.is_empty()
        || !stmt.group_by_exprs.is_empty()
        || stmt.having.is_some()
        || stmt.limit_by.is_some()
        || stmt.distinct
        || stmt_has_window(stmt)
        || stmt
            .where_clause
            .as_ref()
            .is_some_and(expr_uses_legacy_search)
        || stmt
            .projections
            .iter()
            .any(|p| matches!(p, SelectItem::Expr {expr,..} if expr_contains_agg(expr)))
        || !spec
            .vector_column
            .as_deref()?
            .rsplit('.')
            .next()?
            .eq_ignore_ascii_case("embedding")
        || (spec.kind == HybridQueryKind::HybridRrf && !spec.descending)
        || (stmt.order_by[0].nulls_first == Some(true)
            && spec.kind != HybridQueryKind::VectorOnly)
        || !topk_serves_bm25_calls(stmt, &spec)
    {
        return None;
    }
    if stmt.order_by.len() != 1 {
        let second = stmt.order_by.get(1)?;
        let shadowed = stmt.projections.iter().any(|p| {
            matches!(p, SelectItem::Expr { alias: Some(a), .. } if a.eq_ignore_ascii_case("span_id"))
        });
        if stmt.order_by.len() != 2
            || second.desc
            || !second.column.eq_ignore_ascii_case("span_id")
            || spec.kind != HybridQueryKind::VectorOnly
            || shadowed
        {
            return None;
        }
    }
    Some(spec)
}

pub(super) struct Snapshot {
    segments: Vec<Arc<ColumnarSegment>>,
    mem: Vec<Arc<Span>>,
    merkle: MerkleReadHandle,
    lww: bool,
    lww_tombstones: crate::engine::LwwTombstoneSnapshot,
    key_ring: Option<crate::crypto::aead::KeyRing>,
    eval_lsm_snap: Option<crate::storage::eval_lsm::EvalLsmLinkedSnapshot>,
    ivf: Option<Arc<IvfVectorIndex>>,
    has_other_vector_widths: bool,
}

#[derive(Clone)]
struct Hit {
    value: f64,
    id: Id,
    pos: Position,
    span_first: bool,
    raw_span_id: Option<Box<str>>,
}
#[inline]
fn span_id_to_hex_stack(bytes: &[u8; 8]) -> [u8; 16] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for i in 0..8 {
        let b = bytes[i];
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

impl Hit {
    fn raw_bytes(&self) -> usize {
        self.raw_span_id.as_deref().map_or(0, str::len)
    }

    // Canonical lowercase hex sorts exactly like the underlying bytes. For
    // noncanonical IDs compare the displayed strings, including mixed pairs.
    fn compare_span_id(&self, other: &Self) -> Ordering {
        match (&self.raw_span_id, &other.raw_span_id) {
            (None, None) => self.id.1.cmp(&other.id.1),
            (Some(a), Some(b)) => a.cmp(b),
            (Some(a), None) => a.as_bytes().cmp(&span_id_to_hex_stack(&other.id.1.0)),
            (None, Some(b)) => span_id_to_hex_stack(&self.id.1.0).as_slice().cmp(b.as_bytes()),
        }
    }
}
impl Ord for Hit {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value
            .total_cmp(&other.value)
            .then_with(|| {
                if self.span_first && other.span_first {
                    self.compare_span_id(other)
                } else {
                    self.span_first.cmp(&other.span_first)
                }
            })
            .then_with(|| self.id.cmp(&other.id))
            .then_with(|| self.pos.cmp(&other.pos))
    }
}
impl PartialOrd for Hit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Hit {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Hit {}

fn retain(
    heap: &mut BinaryHeap<Hit>,
    hit: Hit,
    k: usize,
    qctx: &QueryExecutionContext,
    charged: &mut usize,
) -> Result<()> {
    if heap.len() < k {
        // Includes a slot for growth and the later ID/position lookup.
        let delta = 2 * std::mem::size_of::<Hit>() + 128 + hit.raw_bytes();
        qctx.reserve_memory(delta)?;
        *charged = charged.saturating_add(delta);
        heap.push(hit);
    } else if let Some(mut worst) = heap.peek_mut()
        && hit < *worst
    {
        let add = hit.raw_bytes().saturating_sub(worst.raw_bytes());
        let sub = worst.raw_bytes().saturating_sub(hit.raw_bytes());
        qctx.reserve_memory(add)?;
        qctx.release_memory(sub);
        *charged = charged.saturating_add(add).saturating_sub(sub);
        *worst = hit;
    }
    Ok(())
}

/// Largest per-leg window the windowed `RRF(...)` path keeps. A query that needs a larger one
/// fuses the full legs.
const MAX_RRF_WINDOW: usize = 1 << 16;
/// Budget charge per window entry: the ordered-map node, the ID index entry, growth slack and
/// the entry's share of the final ranking.
const RRF_WINDOW_ENTRY_BYTES: usize = 256;
/// Budget charge per span the second read tracks: an ID and a value in a hash map, with growth.
const RRF_COUNT_ENTRY_BYTES: usize = 96;
/// Budget charge per window span whose rank in the other leg the second read looks up.
const RRF_NEED_ENTRY_BYTES: usize = 64;

/// Per-leg window size for [`RrfWindows`], computed from the parameters as
/// [`compute_rrf_score`] clamps them: `ceil((w_b + w_v) / w_max * (rrf_k + k)) - rrf_k + 1`,
/// and at least `k + 1` (81 for the defaults and `k = 10`). `None` when both weights are 0 or
/// the window would exceed [`MAX_RRF_WINDOW`].
fn rrf_window(k: usize, rrf_k: f64, bm25_weight: f64, vec_weight: f64) -> Option<usize> {
    let weight = |w: f64| if w.is_finite() && w > 0.0 { w } else { 0.0 };
    let (wb, wv) = (weight(bm25_weight), weight(vec_weight));
    let w_max = wb.max(wv);
    if w_max <= 0.0 {
        return None;
    }
    let rrf_k = if rrf_k.is_finite() && rrf_k >= 0.0 {
        rrf_k
    } else {
        crate::storage::fulltext::DEFAULT_RRF_K
    };
    let reach = ((wb + wv) / w_max * (rrf_k + k as f64)).ceil() - rrf_k + 1.0;
    if !reach.is_finite() || reach > MAX_RRF_WINDOW as f64 {
        return None;
    }
    let window = (reach as usize).max(k.saturating_add(1));
    (window <= MAX_RRF_WINDOW).then_some(window)
}

/// Budget charge per stored row when `RRF(...)` fuses the full legs: a hit kept in each leg, as
/// [`retain`] charges it, plus its share of the fusion maps.
const RRF_FULL_ROW_BYTES: usize = 2 * (2 * std::mem::size_of::<Hit>() + 128 + 192);

/// Whether fusing the full legs of `rows` stored rows could need more than half of the query
/// memory left. Only then does `RRF(...)` keep windows ([`RrfWindows`]), which can read the rows
/// a second time; below that, one read of the full legs fits the budget. `false` when the query
/// has no memory budget.
fn full_legs_may_exceed_budget(rows: usize, qctx: &QueryExecutionContext) -> bool {
    if qctx.max_memory_bytes == 0 {
        return false;
    }
    let left = qctx
        .max_memory_bytes
        .saturating_sub(qctx.used_bytes.load(AtomicOrdering::Relaxed));
    rows.saturating_mul(RRF_FULL_ROW_BYTES) > left / 2
}

/// A leg's sort key, in the order [`fuse_hybrid_rrf`] ranks the leg: the value ascending (the
/// negated BM25 score, or the vector distance), then the trace ID, then the span ID.
#[derive(Clone, Copy)]
struct LegKey {
    value: f64,
    id: Id,
}

impl Ord for LegKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value
            .total_cmp(&other.value)
            .then_with(|| self.id.cmp(&other.id))
    }
}
impl PartialOrd for LegKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for LegKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for LegKey {}

/// The leg keys of one row: the negated BM25 score and the vector distance, each only if
/// finite ([`fuse_hybrid_rrf`] drops non-finite values).
fn leg_values(bm25: Option<f64>, dist: Option<f64>) -> (Option<f64>, Option<f64>) {
    (
        bm25.filter(|s| s.is_finite()).map(|s| -s),
        dist.filter(|d| d.is_finite()),
    )
}

/// The better (lower) of two leg keys of the same span.
fn better(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) if y.total_cmp(&x).is_lt() => Some(y),
        (Some(x), _) => Some(x),
        (None, y) => y,
    }
}

#[derive(Clone, Copy)]
struct WindowEntry {
    /// Position of the row that holds the span's best value in this leg.
    pos: Position,
    /// The best key in the other leg seen on rows of this span while it was in this window.
    other: Option<f64>,
}

/// The best `cap` distinct spans of one leg, each with its best value, as
/// [`fuse_hybrid_rrf`] keeps one value per span.
struct LegWindow {
    cap: usize,
    best: std::collections::BTreeMap<LegKey, WindowEntry>,
    values: HashMap<Id, f64>,
    /// A span with a value in this leg is not in the window. Until this is set, the window
    /// holds every span of the leg.
    truncated: bool,
    charged: usize,
}

impl LegWindow {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            best: std::collections::BTreeMap::new(),
            values: HashMap::new(),
            truncated: false,
            charged: 0,
        }
    }

    /// Offer one row's key in this leg. `other` is the row's key in the other leg.
    fn offer(
        &mut self,
        id: Id,
        value: f64,
        pos: Position,
        other: Option<f64>,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        let key = LegKey { value, id };
        if let Some(&held) = self.values.get(&id) {
            let old = LegKey { value: held, id };
            if let Some(entry) = self.best.get_mut(&old) {
                entry.other = better(entry.other, other);
                if key < old {
                    let moved = WindowEntry {
                        pos,
                        other: entry.other,
                    };
                    self.best.remove(&old);
                    self.best.insert(key, moved);
                    self.values.insert(id, value);
                }
            }
            return Ok(());
        }
        if self.best.len() >= self.cap {
            self.truncated = true;
            let Some(worst) = self.best.last_key_value().map(|(k, _)| *k) else {
                return Ok(());
            };
            if key >= worst {
                return Ok(());
            }
            self.best.remove(&worst);
            self.values.remove(&worst.id);
        } else {
            qctx.reserve_memory(RRF_WINDOW_ENTRY_BYTES)?;
            self.charged += RRF_WINDOW_ENTRY_BYTES;
        }
        self.best.insert(key, WindowEntry { pos, other });
        self.values.insert(id, value);
        Ok(())
    }

    /// 1-based rank and value of every span in the window. The window holds the best `cap`
    /// distinct spans of the leg, so these are their ranks in the whole leg.
    fn ranks(&self) -> HashMap<Id, (usize, f64)> {
        self.best
            .keys()
            .enumerate()
            .map(|(i, key)| (key.id, (i + 1, key.value)))
            .collect()
    }
}

/// The second read for one leg: the exact rank in this leg of each span that is in the other
/// leg's window but not in this one.
struct LegCount {
    /// Those spans, each with the key in this leg seen during the first read, if any.
    need: HashMap<Id, Option<f64>>,
    /// The largest key in `need`: a row at or past it ranks ahead of no span in `need`.
    threshold: Option<LegKey>,
    /// The best key of each span outside this leg's window that has a row before `threshold`.
    ahead: HashMap<Id, f64>,
    charged: usize,
}

impl LegCount {
    fn new(this: &LegWindow, other: &LegWindow) -> Self {
        let mut need = HashMap::new();
        if this.truncated {
            for (key, entry) in &other.best {
                if !this.values.contains_key(&key.id) {
                    need.insert(key.id, entry.other);
                }
            }
        }
        let threshold = need
            .iter()
            .filter_map(|(&id, &seen)| seen.map(|value| LegKey { value, id }))
            .max();
        Self {
            need,
            threshold,
            ahead: HashMap::new(),
            charged: 0,
        }
    }

    /// Record one row's key in this leg. `false`: the row gives a span in `need` a value in this
    /// leg that the first read did not see (another stored row with the same IDs), so the
    /// windows cannot give its score.
    fn record(
        &mut self,
        id: Id,
        value: f64,
        window: &LegWindow,
        qctx: &QueryExecutionContext,
    ) -> Result<bool> {
        if matches!(self.need.get(&id), Some(None)) {
            return Ok(false);
        }
        let key = LegKey { value, id };
        if window.values.contains_key(&id) || self.threshold.is_none_or(|t| key >= t) {
            return Ok(true);
        }
        match self.ahead.entry(id) {
            std::collections::hash_map::Entry::Occupied(mut held) => {
                if value.total_cmp(held.get()).is_lt() {
                    *held.get_mut() = value;
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                qctx.reserve_memory(RRF_COUNT_ENTRY_BYTES)?;
                self.charged += RRF_COUNT_ENTRY_BYTES;
                slot.insert(value);
            }
        }
        Ok(true)
    }

    /// 1-based rank and best key in this leg of each span in `need` that has a value in it:
    /// one plus the spans in the window plus the distinct spans of `ahead` ranked before it.
    /// Each span counts once however many rows it has.
    fn ranks(&self, window: &LegWindow) -> HashMap<Id, (usize, f64)> {
        let mut keys: Vec<LegKey> = self
            .need
            .iter()
            .filter_map(|(&id, &seen)| {
                let seen = seen?;
                let value = match self.ahead.get(&id) {
                    Some(&v) if v.total_cmp(&seen).is_lt() => v,
                    _ => seen,
                };
                Some(LegKey { value, id })
            })
            .collect();
        keys.sort_unstable();
        // between[i]: spans of `ahead` ranked after keys[i - 1] and before keys[i].
        let mut between = vec![0usize; keys.len() + 1];
        for (&id, &value) in &self.ahead {
            let key = LegKey { value, id };
            between[keys.partition_point(|t| *t <= key)] += 1;
        }
        let mut before = window.best.len();
        keys.iter()
            .zip(&between)
            .map(|(key, n)| {
                before += n;
                (key.id, (before + 1, key.value))
            })
            .collect()
    }
}

/// Weighted reciprocal rank fusion of the BM25 leg and the vector leg, with the same result as
/// [`fuse_hybrid_rrf`] over the full legs, while each leg keeps only its best `W` distinct spans
/// ([`rrf_window`]).
///
/// A span outside both windows ranks past `W` in every leg it is in, so it scores at most
/// `compute_rrf_score(W + 1, W + 1)`. That is below `w_max / (rrf_k + k)`, the lowest score of
/// the heavier leg's top `k`, so only spans in a window can be in the top `k`. Each of those
/// needs its exact rank in both legs. When a span is outside one leg's window and that leg has
/// spans beyond its window, a second read of the same rows counts the distinct spans ranked
/// ahead of it in that leg. Before it returns, [`RrfWindows::finish`] checks that the k-th score
/// is above the outside bound.
///
/// Memory: the two windows, plus one entry per distinct span ranked between a window's last
/// span and the lowest-ranked window span the second read looks up. That entry count grows with
/// the number of spans: when the two legs rank spans in unrelated orders, a window span usually
/// ranks near the end of the other leg, so the entries cover most of that leg. Counting rows
/// instead of distinct spans would need only the windows, but a span stored in several rows
/// would then count more than once.
struct RrfWindows {
    k: usize,
    rrf_k: f64,
    bm25_weight: f64,
    vec_weight: f64,
    bm25: LegWindow,
    vector: LegWindow,
    /// The second read, for the BM25 leg and the vector leg.
    count: Option<(LegCount, LegCount)>,
    /// Cleared when the second read finds a leg value the first read did not see.
    consistent: bool,
}

impl RrfWindows {
    /// `None` when [`rrf_window`] gives no window.
    fn new(k: usize, rrf_k: f64, bm25_weight: f64, vec_weight: f64) -> Option<Self> {
        let window = rrf_window(k, rrf_k, bm25_weight, vec_weight)?;
        Some(Self {
            k,
            rrf_k,
            bm25_weight,
            vec_weight,
            bm25: LegWindow::new(window),
            vector: LegWindow::new(window),
            count: None,
            consistent: true,
        })
    }

    /// First read: offer one filtered row to both windows.
    fn observe(
        &mut self,
        id: Id,
        pos: Position,
        bm25: Option<f64>,
        dist: Option<f64>,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        let (b, v) = leg_values(bm25, dist);
        if let Some(v) = v {
            self.vector.offer(id, v, pos, b, qctx)?;
        }
        if let Some(b) = b {
            self.bm25.offer(id, b, pos, v, qctx)?;
        }
        Ok(())
    }

    /// Whether some span in one window is outside the other leg's window while that leg has
    /// spans beyond its window. Only then is a rank, or the absence of a value, in that leg
    /// unknown after the first read.
    fn needs_count(&self) -> bool {
        let outside = |this: &LegWindow, other: &LegWindow| {
            this.truncated && other.values.keys().any(|id| !this.values.contains_key(id))
        };
        outside(&self.bm25, &self.vector) || outside(&self.vector, &self.bm25)
    }

    fn start_count(&mut self, qctx: &QueryExecutionContext) -> Result<()> {
        let mut bm25 = LegCount::new(&self.bm25, &self.vector);
        let mut vector = LegCount::new(&self.vector, &self.bm25);
        bm25.charged = bm25.need.len().saturating_mul(RRF_NEED_ENTRY_BYTES);
        vector.charged = vector.need.len().saturating_mul(RRF_NEED_ENTRY_BYTES);
        qctx.reserve_memory(bm25.charged.saturating_add(vector.charged))?;
        self.count = Some((bm25, vector));
        Ok(())
    }

    /// Second read: the same filtered rows as the first read.
    fn count(
        &mut self,
        id: Id,
        bm25: Option<f64>,
        dist: Option<f64>,
        qctx: &QueryExecutionContext,
    ) -> Result<()> {
        if !self.consistent {
            return Ok(());
        }
        let (b, v) = leg_values(bm25, dist);
        let Some((bm25_count, vector_count)) = self.count.as_mut() else {
            return Ok(());
        };
        if let Some(b) = b
            && !bm25_count.record(id, b, &self.bm25, qctx)?
        {
            self.consistent = false;
        }
        if let Some(v) = v
            && !vector_count.record(id, v, &self.vector, qctx)?
        {
            self.consistent = false;
        }
        Ok(())
    }

    fn charged(&self) -> usize {
        let counted = self
            .count
            .as_ref()
            .map_or(0, |(b, v)| b.charged.saturating_add(v.charged));
        self.bm25
            .charged
            .saturating_add(self.vector.charged)
            .saturating_add(counted)
    }

    /// The top `k` as (position, RRF score, BM25 score), in [`fuse_hybrid_rrf`] order, or `None`
    /// when the windows cannot show the result is exact. Releases every charge either way.
    fn finish(self, qctx: &QueryExecutionContext) -> Option<Ranked> {
        let ranked = self.fuse();
        qctx.release_memory(self.charged());
        ranked
    }

    fn fuse(&self) -> Option<Ranked> {
        if !self.consistent {
            return None;
        }
        let (bm25_outside, vector_outside) = match &self.count {
            Some((b, v)) => (b.ranks(&self.bm25), v.ranks(&self.vector)),
            None => (HashMap::new(), HashMap::new()),
        };
        let (bm25_inside, vector_inside) = (self.bm25.ranks(), self.vector.ranks());
        let mut seen = HashSet::new();
        let mut fused = Vec::with_capacity(bm25_inside.len() + vector_inside.len());
        // A span in both windows takes its row from the BM25 window.
        for (key, entry) in self.bm25.best.iter().chain(self.vector.best.iter()) {
            if !seen.insert(key.id) {
                continue;
            }
            let bm25 = bm25_inside
                .get(&key.id)
                .or_else(|| bm25_outside.get(&key.id))
                .copied();
            let vector = vector_inside
                .get(&key.id)
                .or_else(|| vector_outside.get(&key.id))
                .copied();
            let score = compute_rrf_score(
                bm25.map(|(rank, _)| rank),
                vector.map(|(rank, _)| rank),
                self.rrf_k,
                self.bm25_weight,
                self.vec_weight,
            );
            fused.push((score, key.id, entry.pos, bm25.map(|(_, value)| -value)));
        }
        fused.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        if self.bm25.truncated || self.vector.truncated {
            // The highest score any span outside both windows can have, computed by the same
            // float operations as its own score.
            let outside = compute_rrf_score(
                self.bm25.truncated.then_some(self.bm25.best.len() + 1),
                self.vector.truncated.then_some(self.vector.best.len() + 1),
                self.rrf_k,
                self.bm25_weight,
                self.vec_weight,
            );
            if fused.len() < self.k || fused[self.k - 1].0 <= outside {
                return None;
            }
        }
        fused.truncate(self.k);
        Some(
            fused
                .into_iter()
                .map(|(score, _, pos, bm25)| (pos, Some(score), bm25))
                .collect(),
        )
    }
}

impl Snapshot {
    pub(super) fn capture(
        guard: &crate::engine::DbInner,
        spec: &HybridOrderSpec,
        qctx: &QueryExecutionContext,
    ) -> Result<Self> {
        let segments = guard.columnar.segments.clone();
        let (mem, mem_lww) = guard.span_memtable.snapshot_all_with_lww_flag();
        qctx.reserve_memory(
            (mem.len() + segments.len()).saturating_mul(std::mem::size_of::<usize>()),
        )?;
        let lww = mem_lww || guard.lww_read_dedup_needed.load(AtomicOrdering::Acquire);
        let use_durable_lww_tombs = guard.use_durable_lww_tombstones();
        let lww_tombstones = if use_durable_lww_tombs && lww && !guard.lww_tombstones.is_empty() {
            guard.lww_tombstones.snapshot()
        } else {
            crate::engine::LwwTombstoneSnapshot::default()
        };
        let key_ring = if !lww_tombstones.is_empty() {
            guard.config.resolved_key_ring()
        } else {
            None
        };
        let ivf = if !lww && mem.is_empty() && spec.kind == HybridQueryKind::VectorOnly {
            guard.indexes.read().ok().and_then(|idx| {
                if segments
                    .iter()
                    .all(|s| idx.ivf_covered_segments.contains(&s.zonemap.segment_id))
                {
                    idx.ivf_vector.clone()
                } else {
                    None
                }
            })
        } else {
            None
        };
        let eval_lsm_snap = if spec.bm25_query.is_some() && spec.bm25_column.is_none() {
            // Budgeted: only the linked-text namespaces are cloned, each charged (`TRA-337`).
            // Not while applying a replicated log entry, so an entry an older version applied
            // applies the same way.
            if crate::engine::in_replicated_apply() {
                Some(guard.eval_lsm.snapshot_linked_text_reader())
            } else {
                Some(guard.eval_lsm.linked_search_text_snapshot(qctx)?)
            }
        } else {
            None
        };
        let check_vector_widths =
            !crate::cluster::apply_level::legacy_vector_width_mismatch_active();
        let has_other_vector_widths = check_vector_widths
            && spec.query_vector.as_deref().is_some_and(|qv| {
                guard.config.disable_inmem_secondary_indexes
                    || guard.indexes.read().ok().is_some_and(|idx| {
                        idx.vector_partitions.keys().any(|&d| d != qv.len())
                            || (!idx.vector.is_empty() && idx.vector.dim() != qv.len())
                    })
            });
        Ok(Self {
            segments,
            mem,
            merkle: guard.merkle.read_handle(),
            lww,
            lww_tombstones,
            key_ring,
            eval_lsm_snap,
            ivf,
            has_other_vector_widths,
        })
    }

    /// The segment iterator skips deleted spans. Track physical positions for
    /// point reads and use the segment ID (not iteration order) for LWW.
    fn visit(
        &self,
        hints: Option<&PushdownHints>,
        candidates: Option<&HashSet<Id>>,
        qctx: &QueryExecutionContext,
        mut f: impl FnMut(Position, Span) -> Result<()>,
    ) -> Result<usize> {
        let mut scanned = 0;
        for (seg_num, seg) in self.segments.iter().enumerate() {
            qctx.check()?;
            // TRA-80: trust a legacy segment's zone map only after its whole-file CRC.
            seg.verify_legacy_crc_before_prune()?;
            if hints.is_some_and(|h| !segment_may_match(&seg.zonemap, h, true)) {
                continue;
            }
            scanned += 1;
            if let Some(ids) = candidates {
                // Fully covered IVF search: verify only matching identities.
                // Keep the row buffer bounded even if many rows share a trace.
                use crate::storage::columnar_seg::ColMask;
                let bytes = (seg.zonemap.row_count as usize).saturating_mul(24);
                qctx.reserve_memory(bytes)?;
                let cols =
                    seg.read_projected_columns(ColMask(ColMask::TRACE_ID | ColMask::SPAN_ID))?;
                let traces = cols
                    .trace_ids
                    .as_deref()
                    .ok_or_else(|| DbError::Corruption("missing trace ids".into()))?;
                let spans = cols
                    .span_ids
                    .as_deref()
                    .ok_or_else(|| DbError::Corruption("missing span ids".into()))?;
                let mut matching =
                    traces
                        .iter()
                        .zip(spans)
                        .enumerate()
                        .filter_map(|(i, (&t, &s))| {
                            (ids.contains(&(t, s)) && !seg.is_row_deleted(i)).then_some(i as u32)
                        });
                loop {
                    qctx.check()?;
                    let positions: Vec<_> = matching.by_ref().take(128).collect();
                    if positions.is_empty() {
                        break;
                    }
                    let rows = seg.read_spans_at_rows(&positions)?;
                    if rows.len() != positions.len() {
                        return Err(DbError::Corruption("IVF candidate count mismatch".into()));
                    }
                    for (row, sp) in positions.into_iter().zip(rows) {
                        f((seg_num, row as usize), sp)?;
                    }
                }
                qctx.release_memory(bytes);
                continue;
            }
            let mut row = 0;
            seg.for_each_row_group(None, None, |batch| {
                qctx.check()?;
                for sp in batch {
                    while seg.is_row_deleted(row) {
                        row += 1;
                    }
                    f((seg_num, row), sp)?;
                    row += 1;
                }
                Ok(true)
            })?;
        }
        for (i, sp) in self.mem.iter().enumerate() {
            qctx.check()?;
            f((self.segments.len(), i), (**sp).clone())?;
        }
        Ok(scanned)
    }
    fn rank(&self, pos: Position, sp: &Span) -> (u64, bool, u64, usize) {
        (
            span_lww_version(sp),
            span_is_lww_deleted(sp),
            self.segments
                .get(pos.0)
                .map_or(u64::MAX, |s| s.zonemap.segment_id),
            pos.1,
        )
    }
    fn read(&self, pos: Position) -> Result<Span> {
        if let Some(seg) = self.segments.get(pos.0) {
            seg.read_span_at(pos.1)?
                .ok_or_else(|| DbError::Corruption("missing vector winner".into()))
        } else {
            Ok((*self.mem[pos.1]).clone())
        }
    }

    /// Rows a read can visit: every segment row, deleted or not, plus the memtable spans.
    fn stored_rows(&self) -> usize {
        self.segments.iter().fold(self.mem.len(), |rows, seg| {
            rows.saturating_add(seg.zonemap.row_count as usize)
        })
    }

    fn indexed_candidates(
        &self,
        metric: VectorDistanceOp,
        qvec: &[f32],
        k: usize,
        qctx: &QueryExecutionContext,
    ) -> Result<Option<HashSet<Id>>> {
        use crate::storage::vector::DistanceMetric;
        let Some(ivf) = &self.ivf else {
            return Ok(None);
        };
        let desired = match metric {
            VectorDistanceOp::Cosine => DistanceMetric::Cosine,
            VectorDistanceOp::L2 => DistanceMetric::L2,
            VectorDistanceOp::Dot => DistanceMetric::Dot,
        };
        if ivf.dim() != qvec.len()
            || ivf.is_empty()
            || ivf.summary().metric != desired
            || k > crate::query::cbo::DEFAULT_HYBRID_MAX_OVERFETCH
        {
            return Ok(None);
        }
        let count = k.saturating_mul(4).max(64).min(ivf.len() as usize);
        qctx.reserve_memory(count.saturating_mul(128))?;
        let (hits, _) = ivf.search_with_prefilter_stats_budgeted(
            qvec,
            count,
            0,
            None,
            None,
            4,
            Some(qctx),
        )?;
        if hits.len() < k {
            return Ok(None);
        }
        Ok(Some(
            hits.into_iter().map(|h| (h.trace_id, h.span_id)).collect(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn query(
        &self,
        stmt: &SelectStmt,
        spec: &HybridOrderSpec,
        ctx: &mut EvalContext,
        policies: &[RlsPolicy],
        extensions: &[BuiltinColumnExtension],
        qctx: &QueryExecutionContext,
        start: Instant,
    ) -> Result<QueryResult> {
        let k = stmt.offset.saturating_add(stmt.limit.unwrap()).max(1);
        let metric = spec.vector_metric.unwrap();
        let qvec = spec.query_vector.as_deref().unwrap();
        let mut hints = PushdownHints::default();
        if let Some(w) = &stmt.where_clause {
            crate::query::planner::extract_pushdown_hints(w, &mut hints);
        }
        let mut winners = HashMap::new();
        if self.lww {
            self.visit(None, None, qctx, |pos, sp| {
                let key = sp.lww_key();
                let rank = self.rank(pos, &sp);
                if let Some(old) = winners.get_mut(&key) {
                    if rank > *old {
                        *old = rank;
                    }
                } else {
                    qctx.reserve_memory(
                        256 + key.tenant_scope.len()
                            + key.raw_span_id.as_ref().map_or(0, String::len),
                    )?;
                    winners.insert(key, rank);
                }
                Ok(())
            })?;
            if !self.lww_tombstones.is_empty() && !winners.is_empty() {
                let tombs = self
                    .lww_tombstones
                    .lookup_many(winners.keys(), self.key_ring.as_ref())?;
                if !tombs.is_empty() {
                    winners.retain(|k, &mut (ver, _, _, _)| tombs.get(k).is_none_or(|&tv| ver > tv));
                }
            }
        }
        let live = |pos, sp: &Span| {
            !self.lww
                || (!span_is_lww_deleted(sp)
                    && winners.get(&sp.lww_key()) == Some(&self.rank(pos, sp)))
        };
        let row_for = |sp: &Span| {
            let mut row = span_to_row_with_exts(sp, extensions);
            if let Some(alias) = &stmt.from_alias {
                let qualified: Vec<_> = row
                    .iter()
                    .map(|(k, v)| (format!("{alias}.{k}"), v.clone()))
                    .collect();
                row.extend(qualified);
            }
            row
        };

        // A candidate filter usually needs only scalar fields. Avoid expanding
        // every 1,536-element vector into copied JSON values in temporary rows.
        // This plan admits one span source, including an alias. Inspect
        // qualified references inside casts, functions and compound predicates.
        let mut filter_cols = Vec::new();
        if let Some(expr) = &stmt.where_clause {
            collect_col_refs_deep_expr(expr, &mut filter_cols);
        }
        let need_embedding = policies.iter().map(|p| &p.filter_column)
            .chain(&filter_cols)
            .any(|col| col.rsplit('.').next().is_some_and(|s| s.eq_ignore_ascii_case("embedding")));
        let filtered_row = |sp: &mut Span| {
            let embedding = (!need_embedding).then(|| sp.embedding.take());
            let row = row_for(sp);
            if let Some(value) = embedding {
                sp.embedding = value;
            }
            row
        };
        let parsed = spec.bm25_query.as_deref().map(ParsedBm25Query::parse);
        let mut stats = parsed.as_ref().map(ParsedBm25Query::new_accum);
        let mut scratch = parsed.as_ref().map(ParsedBm25Query::new_accum);
        let column = spec
            .bm25_column
            .as_deref()
            .map(|s| s.rsplit('.').next().unwrap_or(s).to_ascii_lowercase());
        let linked_map = if let Some(ref lsm_snap) = self.eval_lsm_snap {
            collect_linked_searchable_text_from_snapshot(lsm_snap, qctx)?
        } else {
            HashMap::new()
        };
        let nulls_first = stmt.order_by.first().is_some_and(|ob| ob.nulls_first == Some(true));
        let accumulate = |p: &ParsedBm25Query, acc: &mut ExactBm25PartitionAccum, sp: &Span| {
            if let Some(col) = &column {
                let text = span_bm25_column_text(sp, col, extensions);
                p.accumulate_document(acc, sp.trace_id, sp.span_id, &[text.as_ref()], &[], true);
            } else {
                accumulate_span_bm25(
                    p,
                    acc,
                    sp,
                    linked_map.get(&(sp.trace_id, sp.span_id)),
                    &mut Vec::new(),
                    true,
                );
            }
        };
        // Corpus statistics are computed before the WHERE restriction, but
        // only over spans visible under the caller's policies.
        if let (Some(p), Some(acc)) = (&parsed, &mut stats) {
            self.visit(None, None, qctx, |pos, mut sp| {
                if !live(pos, &sp) {
                    return Ok(());
                }
                let bytes = crate::engine::hydrate_span_with_handle(&mut sp, &self.merkle)?;
                qctx.reserve_memory(bytes)?;
                let visible = if policies.is_empty() {
                    true
                } else {
                    let row = filtered_row(&mut sp);
                    let row_bytes = estimate_rowmap_bytes(&row);
                    qctx.reserve_memory(row_bytes)?;
                    let ok = row_satisfies_rls(&row, policies);
                    qctx.release_memory(row_bytes);
                    ok
                };
                if visible {
                    let old_prefixes = acc.prefix_dfs.len();
                    let retained = if let Some(col) = &column {
                        let text = span_bm25_column_text(&sp, col, extensions);
                        p.accumulate_document_stats(acc, &[text.as_ref()], &[])
                    } else {
                        accumulate_span_bm25_stats(
                            p,
                            acc,
                            &sp,
                            linked_map.get(&(sp.trace_id, sp.span_id)),
                            &mut Vec::new(),
                        )
                    };
                    let charge = if crate::cluster::apply_level::skip_eval_budget_active() {
                        acc.prefix_dfs
                            .len()
                            .saturating_sub(old_prefixes)
                            .saturating_mul(96)
                    } else {
                        retained
                    };
                    if charge > 0 {
                        qctx.reserve_memory(charge)?;
                    }
                }
                qctx.release_memory(bytes);
                Ok(())
            })?;
        }
        let check_vector_widths =
            !crate::cluster::apply_level::legacy_vector_width_mismatch_active();
        let need_row = !policies.is_empty() || stmt.where_clause.is_some();
        let visible_matched_width = std::cell::Cell::new(0usize);
        let visible_mismatched_rows = std::cell::Cell::new(0usize);
        let visible_mismatched_widths =
            std::cell::RefCell::new(std::collections::BTreeSet::<usize>::new());
        let record_width_stats = std::cell::Cell::new(check_vector_widths);
        // One visited row: `None` when it is not live, fails RLS or WHERE, or is skipped before
        // the filter; otherwise its finite BM25 score (`RRF` only) and its vector distance.
        let mut eval_row = |pos: Position, sp: &mut Span| -> Result<RowLegs> {
            if !live(pos, &*sp) {
                return Ok(None);
            }
            let emb_len = sp
                .embedding
                .as_deref()
                .filter(|e| !e.is_empty())
                .map(<[f32]>::len);
            let width_mismatch = check_vector_widths && emb_len.is_some_and(|len| len != qvec.len());
            let dist = sp
                .embedding
                .as_deref()
                .and_then(|e| exact_vector_distance(e, qvec, metric));
            if parsed.is_none() && dist.is_none() && !nulls_first && !width_mismatch {
                return Ok(None);
            }
            let bytes = if need_row || parsed.is_some() {
                crate::engine::hydrate_span_with_handle(sp, &self.merkle)?
            } else {
                0
            };
            qctx.reserve_memory(bytes)?;
            let pass = if need_row {
                let row = filtered_row(&mut *sp);
                let row_bytes = estimate_rowmap_bytes(&row);
                qctx.reserve_memory(row_bytes)?;
                let pass = row_satisfies_rls(&row, policies)
                    && stmt
                        .where_clause
                        .as_ref()
                        .is_none_or(|w| eval_bool(w, &row, ctx));
                qctx.release_memory(row_bytes);
                pass
            } else {
                true
            };
            if let Some(error) = ctx.take_eval_error() {
                return Err(error);
            }
            if pass
                && record_width_stats.get()
                && let Some(len) = emb_len
            {
                if len == qvec.len() {
                    visible_matched_width.set(visible_matched_width.get().saturating_add(1));
                } else {
                    visible_mismatched_rows
                        .set(visible_mismatched_rows.get().saturating_add(1));
                    visible_mismatched_widths.borrow_mut().insert(len);
                }
            }
            if parsed.is_none() && dist.is_none() && !nulls_first {
                qctx.release_memory(bytes);
                return Ok(None);
            }
            let mut score = None;
            if pass && let (Some(p), Some(corpus), Some(doc)) = (&parsed, &stats, &mut scratch) {
                accumulate(p, doc, &*sp);
                if let Some(hit) = doc.matches.pop() {
                    score = Some(p.score_document(corpus, hit)).filter(|s| s.is_finite());
                }
                doc.prefix_dfs.clear();
            }
            qctx.release_memory(bytes);
            Ok(pass.then_some((score, dist.map(f64::from))))
        };
        let mut windowed = None;
        // `RRF` first keeps only a window of each leg ([`RrfWindows`]) and falls back to fusing
        // the full legs when the windows cannot prove the result. Not while applying a replicated
        // log entry, so an entry an older version applied applies the same way, and not with a
        // volatile WHERE, which could pass different rows on the second read. Only when the full
        // legs could need more than half of the memory left: otherwise one read of the full legs
        // fits the budget and costs less than the windows' second read.
        if parsed.is_some()
            && !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none()
            && !stmt
                .where_clause
                .as_ref()
                .is_some_and(expr_contains_volatile_function)
            && full_legs_may_exceed_budget(self.stored_rows(), qctx)
            && let Some(mut fusion) =
                RrfWindows::new(k, spec.rrf_k, spec.bm25_weight, spec.vec_weight)
        {
            let first = self.visit(Some(&hints), None, qctx, |pos, mut sp| {
                let id = (sp.trace_id, sp.span_id);
                if let Some((score, dist)) = eval_row(pos, &mut sp)? {
                    fusion.observe(id, pos, score, dist, qctx)?;
                }
                Ok(())
            })?;
            if check_vector_widths
                && visible_matched_width.get() == 0
                && !visible_mismatched_widths.borrow().is_empty()
            {
                let dims_list: Vec<String> = visible_mismatched_widths
                    .borrow()
                    .iter()
                    .map(usize::to_string)
                    .collect();
                qctx.release_memory(fusion.charged());
                return Err(DbError::InvalidArgument(format!(
                    "vector query dimension {} does not match any visible stored embedding (available dimensions: [{}])",
                    qvec.len(),
                    dims_list.join(", ")
                )));
            }
            if fusion.needs_count() {
                record_width_stats.set(false);
                fusion.start_count(qctx)?;
                self.visit(Some(&hints), None, qctx, |pos, mut sp| {
                    let id = (sp.trace_id, sp.span_id);
                    if let Some((score, dist)) = eval_row(pos, &mut sp)? {
                        fusion.count(id, score, dist, qctx)?;
                    }
                    Ok(())
                })?;
                record_width_stats.set(check_vector_widths);
            }
            windowed = fusion.finish(qctx).map(|ranked| (ranked, first));
            if windowed.is_some() {
                qctx.exec_stats.note_rrf_window_answer();
            } else {
                visible_matched_width.set(0);
                visible_mismatched_rows.set(0);
                visible_mismatched_widths.borrow_mut().clear();
            }
        }
        let (ranked, scanned) = if let Some(found) = windowed {
            found
        } else {
            let cap = if parsed.is_some() {
                // Keep all filtered leg hits (budgeted per Hit) so streaming RRF agrees
                // bit-for-bit with generic rank_fusion across every corpus size.
                usize::MAX
            } else {
                k
            };
            let mut vectors = BinaryHeap::new();
            let mut lexical = BinaryHeap::new();
            let mut vectors_charged = 0usize;
            let mut lexical_charged = 0usize;
            let mut restrict = if !self.has_other_vector_widths
                && !nulls_first
                && stmt.where_clause.is_none()
                && policies.is_empty()
                && stmt.order_by.len() == 1
            {
                self.indexed_candidates(metric, qvec, k, qctx)?
            } else {
                None
            };
            let scanned = loop {
                let scanned = self.visit(Some(&hints), restrict.as_ref(), qctx, |pos, mut sp| {
                    let id = (sp.trace_id, sp.span_id);
                    if restrict.as_ref().is_some_and(|ids| !ids.contains(&id)) {
                        return Ok(());
                    }
                    let Some((score, dist)) = eval_row(pos, &mut sp)? else {
                        return Ok(());
                    };
                    let rank_val = match dist {
                        Some(v) => Some(v),
                        None if nulls_first && parsed.is_none() => Some(f64::NEG_INFINITY),
                        None => None,
                    };
                    if let Some(value) = rank_val {
                        retain(
                            &mut vectors,
                            Hit {
                                value,
                                id,
                                pos,
                                span_first: stmt.order_by.len() > 1,
                                raw_span_id: if stmt.order_by.len() > 1 {
                                    sp.raw_span_id().map(Box::from)
                                } else {
                                    None
                                },
                            },
                            cap,
                            qctx,
                            &mut vectors_charged,
                        )?;
                    }
                    if let Some(score) = score {
                        retain(
                            &mut lexical,
                            Hit {
                                value: -score,
                                id,
                                pos,
                                span_first: false,
                                raw_span_id: None,
                            },
                            cap,
                            qctx,
                            &mut lexical_charged,
                        )?;
                    }
                    Ok(())
                })?;
                if restrict.is_none() || vectors.len() >= k {
                    break scanned;
                }
                qctx.release_memory(vectors_charged);
                vectors_charged = 0;
                vectors.clear();
                visible_matched_width.set(0);
                visible_mismatched_rows.set(0);
                visible_mismatched_widths.borrow_mut().clear();
                restrict = None;
            };
            let mut ranked = Vec::new();
            if parsed.is_some() {
                let fuse_bytes = (vectors.len() + lexical.len()).saturating_mul(192);
                qctx.reserve_memory(fuse_bytes)?;
                let positions: HashMap<_, _> = vectors
                    .iter()
                    .chain(lexical.iter())
                    .map(|h| (h.id, h.pos))
                    .collect();
                let bm: Vec<_> = lexical
                    .into_iter()
                    .map(|h| (h.id.0, h.id.1, -h.value))
                    .collect();
                let vec: Vec<_> = vectors
                    .into_iter()
                    .map(|h| (h.id.0, h.id.1, h.value as f32))
                    .collect();
                for h in
                    fuse_hybrid_rrf(&bm, &vec, k, spec.rrf_k, spec.bm25_weight, spec.vec_weight)
                {
                    ranked.push((
                        positions[&(h.trace_id, h.span_id)],
                        Some(h.rrf_score),
                        h.bm25_score,
                    ));
                }
                drop(positions);
                drop(bm);
                drop(vec);
                let retained_bytes = ranked
                    .len()
                    .saturating_mul(std::mem::size_of::<(Position, Option<f64>, Option<f64>)>());
                let total_charged = vectors_charged
                    .saturating_add(lexical_charged)
                    .saturating_add(fuse_bytes);
                qctx.release_memory(total_charged.saturating_sub(retained_bytes));
            } else {
                ranked.extend(
                    vectors
                        .into_sorted_vec()
                        .into_iter()
                        .map(|h| (h.pos, None, None)),
                );
            }
            (ranked, scanned)
        };
        let matched_w = visible_matched_width.get();
        let mismatched_w = visible_mismatched_rows.get();
        let mismatched_dims = visible_mismatched_widths.into_inner();
        if check_vector_widths && matched_w == 0 && !mismatched_dims.is_empty() {
            let dims_list: Vec<String> = mismatched_dims.iter().map(usize::to_string).collect();
            return Err(DbError::InvalidArgument(format!(
                "vector query dimension {} does not match any visible stored embedding (available dimensions: [{}])",
                qvec.len(),
                dims_list.join(", ")
            )));
        }
        let extra_json = if check_vector_widths && matched_w > 0 && mismatched_w > 0 {
            let total_with_vec = matched_w.saturating_add(mismatched_w);
            let mut meta = std::collections::BTreeMap::new();
            meta.insert(
                "vector_leg_matched_rows".into(),
                JsonValue::Int(matched_w as i64),
            );
            meta.insert(
                "vector_leg_total_rows".into(),
                JsonValue::Int(total_with_vec as i64),
            );
            meta.insert(
                "vector_leg_mismatched_rows".into(),
                JsonValue::Int(mismatched_w as i64),
            );
            meta.insert(
                "vector_leg_coverage".into(),
                JsonValue::String(format!(
                    "vector leg covered {matched_w} of {total_with_vec} rows"
                )),
            );
            Some(JsonValue::Object(meta))
        } else {
            None
        };
        let mut output = Vec::new();
        let mut rrf = HashMap::new();
        let mut bm = HashMap::new();
        for (pos, score, text) in ranked
            .into_iter()
            .skip(stmt.offset)
            .take(stmt.limit.unwrap())
        {
            qctx.check()?;
            let mut sp = self.read(pos)?;
            let added = crate::engine::hydrate_span_with_handle(&mut sp, &self.merkle)?;
            let emb_bytes = sp
                .embedding
                .as_ref()
                .map_or(0, |e| e.len() * std::mem::size_of::<JsonValue>());
            qctx.reserve_memory(added.saturating_add(emb_bytes))?;
            let row = row_for(&sp);
            qctx.reserve_memory(estimate_rowmap_bytes(&row).saturating_mul(2))?;
            if let Some(score) = score {
                let id = (
                    sp.display_trace_id().into_owned(),
                    sp.display_span_id().into_owned(),
                );
                rrf.insert(id.clone(), score);
                if let Some(text) = text {
                    bm.insert(id, text);
                }
            }
            output.push(row);
        }
        if let Some(key) = extract_canonical_rrf_args_key(stmt)
            && let Some(query) = &spec.bm25_query
        {
            let extra = ctx.extras.get_or_insert_with(Default::default);
            extra.hybrid_rrf_scores = Some(Arc::new((key, rrf)));
            extra.hybrid_bm25_scores = Some(Arc::new((column, query.clone(), bm)));
        }
        let fields = super::builtin_wildcard_columns("spans", extensions);
        let (columns, projected) =
            execute_projection_with_source(stmt, &fields, output, ctx, None)?;
        if let Some(error) = ctx.take_eval_error() {
            return Err(error);
        }
        Ok(QueryResult {
            columns,
            rows: projected.into_iter().map(|(v, _, _)| v).collect(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.,
            segments_scanned: scanned,
            segments_pruned: self.segments.len().saturating_sub(scanned),
            text_output: None,
            extra_json,
        })
    }
}

#[cfg(test)]
mod rrf_window_tests {
    use super::*;

    /// xorshift64*: reproducible corpora without a random-number dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    #[derive(Clone, Copy)]
    struct Row {
        id: Id,
        bm25: Option<f64>,
        dist: Option<f32>,
    }

    /// Span `n`. Trace IDs repeat every 7 spans, so ties on a value fall through to the span ID.
    fn id(n: u64) -> Id {
        (
            TraceId(u128::from(n % 7).to_be_bytes()),
            SpanId(n.to_be_bytes()),
        )
    }

    /// (span, RRF score bits, BM25 score bits) of each fused hit.
    type Fused = Vec<(Id, u64, Option<u64>)>;

    fn full(rows: &[Row], k: usize, rrf_k: f64, wb: f64, wv: f64) -> Fused {
        let bm: Vec<_> = rows
            .iter()
            .filter_map(|r| r.bm25.map(|s| (r.id.0, r.id.1, s)))
            .collect();
        let vec: Vec<_> = rows
            .iter()
            .filter_map(|r| r.dist.map(|d| (r.id.0, r.id.1, d)))
            .collect();
        fuse_hybrid_rrf(&bm, &vec, k, rrf_k, wb, wv)
            .into_iter()
            .map(|h| {
                (
                    (h.trace_id, h.span_id),
                    h.rrf_score.to_bits(),
                    h.bm25_score.map(f64::to_bits),
                )
            })
            .collect()
    }

    /// Both reads over `rows` under `budget` bytes; `None` when the windows fall back.
    fn windowed(
        rows: &[Row],
        k: usize,
        rrf_k: f64,
        wb: f64,
        wv: f64,
        budget: usize,
    ) -> Option<Fused> {
        let qctx = QueryExecutionContext::new(None, budget, None);
        let mut fusion = RrfWindows::new(k, rrf_k, wb, wv)?;
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from), &qctx)
                .unwrap();
        }
        if fusion.needs_count() {
            fusion.start_count(&qctx).unwrap();
            for r in rows {
                fusion
                    .count(r.id, r.bm25, r.dist.map(f64::from), &qctx)
                    .unwrap();
            }
        }
        let ranked = fusion.finish(&qctx);
        assert_eq!(
            qctx.used_bytes.load(AtomicOrdering::Relaxed),
            0,
            "every window charge is released"
        );
        ranked.map(|ranked| {
            ranked
                .into_iter()
                .map(|(pos, score, bm25)| {
                    (
                        rows[pos.1].id,
                        score.expect("an RRF score").to_bits(),
                        bm25.map(f64::to_bits),
                    )
                })
                .collect()
        })
    }

    #[test]
    fn window_size_follows_the_clamped_parameters() {
        assert_eq!(rrf_window(10, 60.0, 1.0, 1.0), Some(81));
        assert_eq!(rrf_window(10, 60.0, 0.0, 1.0), Some(11));
        assert_eq!(rrf_window(10, 60.0, 2.0, 1.0), Some(46));
        assert_eq!(rrf_window(1, 0.0, 1.0, 1.0), Some(3));
        // Non-finite or negative parameters are clamped as `compute_rrf_score` clamps them.
        assert_eq!(rrf_window(10, f64::NAN, 1.0, f64::INFINITY), Some(11));
        assert_eq!(rrf_window(10, 60.0, 0.0, 0.0), None);
        assert_eq!(rrf_window(10, 60.0, -1.0, f64::NAN), None);
        assert_eq!(rrf_window(1 << 20, 60.0, 1.0, 1.0), None);
    }

    /// Random corpora with tied values, missing and non-finite leg values, zero weights and
    /// repeated span IDs: whenever the windows answer, the answer is the full fusion bit for bit,
    /// and with positive weights and distinct IDs they always answer.
    #[test]
    fn windows_match_full_fusion_on_random_corpora() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let weights = [0.0, 0.5, 1.0, 2.0];
        let rrf_ks = [0.0, 1.0, 60.0];
        let (mut answered, mut fell_back) = (0usize, 0usize);
        for _ in 0..10_000 {
            let n = rng.below(401) as usize;
            let repeats = rng.below(4) == 0;
            let mut rows: Vec<Row> = Vec::with_capacity(n);
            for i in 0..n {
                let span = if repeats && i > 0 && rng.below(5) == 0 {
                    rows[rng.below(i as u64) as usize].id
                } else {
                    id(i as u64)
                };
                let bm25 = match rng.below(40) {
                    0 => Some(f64::INFINITY),
                    1..=9 => None,
                    _ => Some(0.5 + rng.below(12) as f64 * 0.25),
                };
                let dist = match rng.below(40) {
                    0 => Some(f32::NAN),
                    1..=7 => None,
                    _ => Some(rng.below(16) as f32 / 8.0),
                };
                rows.push(Row {
                    id: span,
                    bm25,
                    dist,
                });
            }
            let k = 1 + rng.below(100) as usize;
            let rrf_k = rrf_ks[rng.below(3) as usize];
            let wb = weights[rng.below(4) as usize];
            let wv = weights[rng.below(4) as usize];
            let want = full(&rows, k, rrf_k, wb, wv);
            match windowed(&rows, k, rrf_k, wb, wv, 256 << 20) {
                Some(got) => {
                    answered += 1;
                    assert_eq!(
                        got, want,
                        "n={n} k={k} rrf_k={rrf_k} wb={wb} wv={wv} repeats={repeats}"
                    );
                }
                None => {
                    fell_back += 1;
                    assert!(
                        wb <= 0.0 || wv <= 0.0 || repeats,
                        "positive weights and distinct IDs must not fall back: \
                         n={n} k={k} rrf_k={rrf_k} wb={wb} wv={wv}"
                    );
                }
            }
        }
        assert!(answered > 7_000, "answered {answered}, fell back {fell_back}");
    }

    /// The BM25 leader ranks 151st by distance, behind 150 spans that each have two stored rows.
    /// Its vector rank counts each of those spans once, as the full fusion does.
    #[test]
    fn repeated_rows_ahead_of_a_window_span_count_once() {
        let mut rows = Vec::new();
        for j in 0..150u64 {
            for copy in 0..2u64 {
                rows.push(Row {
                    id: id(j),
                    bm25: None,
                    dist: Some((j * 2 + copy) as f32),
                });
            }
        }
        rows.push(Row {
            id: id(1_000),
            bm25: Some(10.0),
            dist: Some(400.0),
        });
        for m in 0..100u64 {
            rows.push(Row {
                id: id(2_000 + m),
                bm25: Some(1.0),
                dist: None,
            });
        }
        let got = windowed(&rows, 10, 60.0, 1.0, 1.0, 256 << 20).expect("windows answer");
        assert_eq!(got, full(&rows, 10, 60.0, 1.0, 1.0));
        assert_eq!(got[0].0, id(1_000));
        let want = compute_rrf_score(Some(1), Some(151), 60.0, 1.0, 1.0);
        assert_eq!(got[0].1, want.to_bits(), "vector rank 151, not 1 + 150 x 2 rows");
    }

    /// A span whose BM25 value is on a row the first read saw only before the span entered
    /// the vector window: the windows cannot score it, so they fall back.
    #[test]
    fn a_leg_value_unseen_by_the_first_read_falls_back() {
        let mut rows = vec![Row {
            id: id(7),
            bm25: Some(0.1),
            dist: None,
        }];
        for m in 0..200u64 {
            rows.push(Row {
                id: id(100 + m),
                bm25: Some(5.0 + m as f64),
                dist: Some(50.0 + m as f32),
            });
        }
        rows.push(Row {
            id: id(7),
            bm25: None,
            dist: Some(0.0),
        });
        assert_eq!(windowed(&rows, 10, 60.0, 1.0, 1.0, 256 << 20), None);
    }

    /// With one zero weight and fewer than `k` spans in the other leg, zero-score spans fill
    /// the top `k` in span ID order from outside the windows, so the windows fall back.
    #[test]
    fn zero_weight_leg_with_a_short_other_leg_falls_back() {
        let mut rows: Vec<Row> = (0..50u64)
            .map(|m| Row {
                id: id(m),
                bm25: Some(1.0 + m as f64),
                dist: None,
            })
            .collect();
        rows.push(Row {
            id: id(500),
            bm25: None,
            dist: Some(0.5),
        });
        assert_eq!(windowed(&rows, 10, 60.0, 0.0, 1.0, 256 << 20), None);
        assert_eq!(full(&rows, 10, 60.0, 0.0, 1.0).len(), 10);
    }

    /// When the legs agree, the windows hold everything the fusion needs: 100,000 spans fit in
    /// a 64 KiB budget, where keeping every leg hit would need more than 50 MB.
    #[test]
    fn agreeing_legs_fuse_in_memory_independent_of_the_span_count() {
        let n = 100_000u64;
        let rows: Vec<Row> = (0..n)
            .map(|i| Row {
                id: id(i),
                bm25: Some((n - i) as f64),
                dist: Some(i as f32),
            })
            .collect();
        let got = windowed(&rows, 10, 60.0, 1.0, 1.0, 64 << 10).expect("fits the budget");
        assert_eq!(got, full(&rows, 10, 60.0, 1.0, 1.0));
    }

    /// When the legs rank spans in unrelated orders, the second read keeps one entry for each
    /// distinct span outside a window that ranks ahead of the deepest window span it looks up in
    /// that leg. That is most of a leg, so this memory grows with the span count. The expected
    /// charge comes from independently sorted legs.
    #[test]
    fn second_read_holds_one_entry_per_span_ahead_of_the_deepest_lookup() {
        let n = 3_000u64;
        let rows: Vec<Row> = (0..n)
            .map(|i| Row {
                id: id(i),
                bm25: Some(1.0 + (i % 3) as f64),
                dist: Some(i as f32),
            })
            .collect();
        let (k, rrf_k, wb, wv) = (10, 60.0, 1.0, 1.0);
        let w = rrf_window(k, rrf_k, wb, wv).unwrap();
        // Each leg's spans in rank order: the key ascending, then the span's IDs.
        let rank_order = |key: fn(&Row) -> f64| -> Vec<Id> {
            let mut leg: Vec<(f64, Id)> = rows.iter().map(|r| (key(r), r.id)).collect();
            leg.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            leg.into_iter().map(|(_, id)| id).collect()
        };
        let lexical = rank_order(|r: &Row| -r.bm25.unwrap());
        let vector = rank_order(|r: &Row| f64::from(r.dist.unwrap()));
        // For one leg: the other window's spans outside this window are looked up, and each span
        // from the end of this window up to the deepest of them takes one entry.
        let entries = |this: &[Id], other: &[Id]| -> (usize, usize) {
            let window: HashSet<Id> = this[..w].iter().copied().collect();
            let lookups: Vec<usize> = other[..w]
                .iter()
                .filter(|id| !window.contains(*id))
                .map(|id| this.iter().position(|x| x == id).unwrap())
                .collect();
            let deepest = lookups.iter().copied().max().unwrap_or(w);
            (lookups.len(), deepest - w)
        };
        let (lexical_lookups, lexical_ahead) = entries(lexical.as_slice(), vector.as_slice());
        let (vector_lookups, vector_ahead) = entries(vector.as_slice(), lexical.as_slice());
        assert!(
            lexical_ahead.max(vector_ahead) > n as usize / 2,
            "unrelated orders: the entries cover most of a leg ({lexical_ahead}, {vector_ahead})"
        );

        let qctx = QueryExecutionContext::new(None, 256 << 20, None);
        let mut fusion = RrfWindows::new(k, rrf_k, wb, wv).unwrap();
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from), &qctx)
                .unwrap();
        }
        assert!(fusion.needs_count());
        fusion.start_count(&qctx).unwrap();
        for r in &rows {
            fusion
                .count(r.id, r.bm25, r.dist.map(f64::from), &qctx)
                .unwrap();
        }
        let charged = fusion.charged();
        assert_eq!(
            charged,
            2 * w * RRF_WINDOW_ENTRY_BYTES
                + (lexical_lookups + vector_lookups) * RRF_NEED_ENTRY_BYTES
                + (lexical_ahead + vector_ahead) * RRF_COUNT_ENTRY_BYTES
        );
        assert_eq!(qctx.used_bytes.load(AtomicOrdering::Relaxed), charged);
        assert!(
            charged < n as usize * RRF_FULL_ROW_BYTES,
            "still below fusing the full legs"
        );
        assert!(fusion.finish(&qctx).is_some(), "windows answer");
        assert_eq!(qctx.used_bytes.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            windowed(&rows, k, rrf_k, wb, wv, 256 << 20),
            Some(full(&rows, k, rrf_k, wb, wv))
        );
    }

    /// The windows are used only when fusing the full legs could need more than half of the
    /// memory the query has left, counting what it already holds, and never without a budget.
    #[test]
    fn windows_only_when_the_full_legs_could_need_half_the_memory_left() {
        let rows = 1_000;
        let need = rows * RRF_FULL_ROW_BYTES;
        let budget = |bytes: usize| QueryExecutionContext::new(None, bytes, None);
        assert!(!full_legs_may_exceed_budget(rows, &budget(0)));
        assert!(!full_legs_may_exceed_budget(rows, &budget(2 * need)));
        assert!(full_legs_may_exceed_budget(rows, &budget(2 * need - 2)));
        let qctx = budget(4 * need);
        assert!(!full_legs_may_exceed_budget(rows, &qctx));
        qctx.reserve_memory(2 * need + 2).unwrap();
        assert!(full_legs_may_exceed_budget(rows, &qctx));
    }

    /// Both the window pass and the second-read count pass reject cleanly when `max_query_memory_bytes`
    /// is exceeded, never allowing unbounded map growth.
    #[test]
    fn rrf_windows_enforce_budget_in_observe_and_count_passes() {
        let n = 3_000u64;
        let rows: Vec<Row> = (0..n)
            .map(|i| Row {
                id: id(i),
                bm25: Some(1.0 + (i % 3) as f64),
                dist: Some(i as f32),
            })
            .collect();

        // Budget too small for the two 81-entry windows (~41 KiB) fails during `observe`.
        let tight_observe = QueryExecutionContext::new(None, 4 << 10, None);
        let mut fusion = RrfWindows::new(10, 60.0, 1.0, 1.0).unwrap();
        let observe_err = rows
            .iter()
            .enumerate()
            .try_for_each(|(i, r)| {
                fusion.observe(r.id, (0, i), r.bm25, r.dist.map(f64::from), &tight_observe)
            })
            .expect_err("tight budget must reject window allocation");
        assert!(
            observe_err.to_string().contains("max_query_memory_bytes"),
            "{observe_err}"
        );

        // Budget that fits both windows (~41 KiB) plus `need` (~10 KiB) but is smaller than the
        // unrelated-leg `ahead` count map (~190 KiB) must fail cleanly during `count`.
        let tight_count = QueryExecutionContext::new(None, 64 << 10, None);
        let mut fusion = RrfWindows::new(10, 60.0, 1.0, 1.0).unwrap();
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from), &tight_count)
                .unwrap();
        }
        assert!(fusion.needs_count());
        fusion.start_count(&tight_count).unwrap();
        let count_err = rows
            .iter()
            .try_for_each(|r| fusion.count(r.id, r.bm25, r.dist.map(f64::from), &tight_count))
            .expect_err("tight budget must reject unbounded count-map growth");
        assert!(
            count_err.to_string().contains("max_query_memory_bytes"),
            "{count_err}"
        );
    }

    #[test]
    fn vector_width_mismatch_and_non_128_media_embeddings() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::multimodal::{MediaTrack, VoiceSpeaker, VoiceTurn};
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!(
            "tdb_vecwidth_repro_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        // Ingest 3 spans with 4D embeddings and searchable text.
        for i in 0..3usize {
            let mut emb = vec![0.0f32; 4];
            emb[i] = 1.0;
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("vec_span_{i}");
            sp.output_text = format!("alpha beta doc {i}");
            sp.embedding = Some(emb);
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            db.ingest_span(sp).unwrap();
        }

        // Positive control 1: matching 4D vector ranking returns rows.
        let ok_rank = db
            .query("SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 2")
            .expect("matching width ranking must succeed");
        assert_eq!(ok_rank.rows.len(), 2);

        // Positive control 2: scalar cosineDistance without ranking preserves documented NULL.
        let scalar = db
            .query("SELECT cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) FROM spans LIMIT 1")
            .expect("scalar cosineDistance must still return NULL on mismatched lengths");
        assert_eq!(scalar.rows.len(), 1);
        assert_eq!(scalar.rows[0][0], JsonValue::Null);

        // Wrong-width vector-only ranking must return an explicit error (not silent empty set).
        let err_vec = db.query(
            "SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2",
        );
        assert!(
            err_vec.is_err(),
            "wrong-width vector-only ORDER BY must return an error, got {err_vec:?}"
        );
        assert!(err_vec.unwrap_err().to_string().contains("4"));

        // Wrong-width RRF ranking must return an explicit error (not silent lexical-only ranking).
        let err_rrf = db.query(
            "SELECT name FROM spans ORDER BY RRF(BM25('alpha'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 2",
        );
        assert!(
            err_rrf.is_err(),
            "wrong-width RRF ORDER BY must return an error, got {err_rrf:?}"
        );

        // Mixed-width store: add one 8D span and verify 4D query succeeds and reports coverage.
        let mut sp8 = Span::default();
        sp8.trace_id = TraceId::new_random();
        sp8.span_id = SpanId::new_random();
        sp8.name = "vec_span_8d".into();
        sp8.output_text = "alpha beta doc 8d".into();
        sp8.embedding = Some(vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        sp8.start_ns = 1_700_000_000_010_000_000;
        sp8.end_ns = sp8.start_ns + 500_000;
        db.ingest_span(sp8).unwrap();

        let mixed = db
            .query("SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 2")
            .expect("mixed-width ranking must succeed when matching rows exist");
        assert_eq!(mixed.rows.len(), 2);
        let cov = mixed
            .extra_json
            .as_ref()
            .and_then(|j| j.get("vector_leg_coverage"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            cov.contains("3 of 4"),
            "mixed-width query must report per-leg coverage, got {cov:?}"
        );

        // Non-128D media chunk & unlinked voice turn embeddings across tenants with tenant filter.
        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let mut attrs_a = BTreeMap::new();
        attrs_a.insert("tenant_id".into(), JsonValue::String("tenant_a".into()));
        let mut attrs_b = BTreeMap::new();
        attrs_b.insert("tenant_id".into(), JsonValue::String("tenant_b".into()));

        db.create_media_track(MediaTrack {
            track_id: "trk_a_512".into(),
            trace_id: tid_a,
            session_id: "s_a".into(),
            user_id: "u_a".into(),
            track_name: "cam_a".into(),
            modality: "AUDIO".into(),
            codec: "pcm16".into(),
            sample_rate_hz: Some(16_000),
            channels: Some(1),
            width: None,
            height: None,
            fps: None,
            start_ns: 1_700_000_000_000_000_000,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: attrs_a.clone(),
        })
        .unwrap();
        db.create_media_track(MediaTrack {
            track_id: "trk_b_512".into(),
            trace_id: tid_b,
            session_id: "s_b".into(),
            user_id: "u_b".into(),
            track_name: "cam_b".into(),
            modality: "AUDIO".into(),
            codec: "pcm16".into(),
            sample_rate_hz: Some(16_000),
            channels: Some(1),
            width: None,
            height: None,
            fps: None,
            start_ns: 1_700_000_000_000_000_000,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: attrs_b.clone(),
        })
        .unwrap();

        let mut emb_a_512 = vec![0.0f32; 512];
        emb_a_512[7] = 1.0;
        let mut emb_b_512 = vec![0.0f32; 512];
        emb_b_512[13] = 1.0;
        let mut emb_v_768 = vec![0.0f32; 768];
        emb_v_768[19] = 1.0;

        db.append_media_chunk("trk_a_512", 0, 1000, &[0u8; 32], Some("chunk a"), Some(&emb_a_512))
            .unwrap();
        db.append_media_chunk("trk_b_512", 0, 1000, &[0u8; 32], Some("chunk b"), Some(&emb_b_512))
            .unwrap();

        let mut vt = VoiceTurn {
            turn_id: "vt_a_768".into(),
            session_id: "s_a".into(),
            trace_id: tid_a,
            span_id: None,
            user_id: "u_a".into(),
            speaker: VoiceSpeaker::User,
            embedding: Some(emb_v_768.clone()),
            ..VoiceTurn::default()
        };
        vt.attributes = attrs_a.clone();
        db.put_voice_turn(vt).unwrap();

        let hits_a = db
            .search_vector_index(&emb_a_512, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_a.len(), 1, "tenant_a must find its own 512D media chunk");
        assert_eq!(hits_a[0].trace_id, tid_a);

        let hits_cross = db
            .search_vector_index(&emb_a_512, 5, 16, Some("tenant_b"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert!(
            hits_cross.iter().all(|h| h.trace_id != tid_a),
            "tenant_b must never see tenant_a media chunk"
        );

        let hits_v = db
            .search_vector_index(&emb_v_768, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_v.len(), 1, "tenant_a must find its own 768D voice turn");
        assert_eq!(hits_v[0].trace_id, tid_a);

        // Verify persistence across flush + reopen.
        db.flush().unwrap();
        drop(db);
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let hits_a2 = db2
            .search_vector_index(&emb_a_512, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_a2.len(), 1, "512D media chunk must survive restart");
        let hits_v2 = db2
            .search_vector_index(&emb_v_768, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_v2.len(), 1, "768D voice turn must survive restart");
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windowed_rrf_errors_when_lexical_hits_lack_embeddings_and_mixed_store_reports_coverage_with_ivf() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

        let dir = std::env::temp_dir().join(format!(
            "tdb_rrf_win_ivf_cov_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        // Insert 20 spans matching BM25 "needle" with NO embedding, plus 20 spans with 4D
        // embeddings that do NOT match "needle".
        for i in 0..20usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("lex_only_{i}");
            sp.output_text = format!("needle document number {i}");
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            db.ingest_span(sp).unwrap();
        }
        for i in 0..20usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("vec4_{i}");
            sp.output_text = format!("unrelated text {i}");
            sp.start_ns = 1_700_000_000_100_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            sp.embedding = Some(vec![1.0, (i as f32) * 0.05, 0.0, 0.0]);
            db.ingest_span(sp).unwrap();
        }

        // Force windowed RRF with a tight memory budget (full_legs_may_exceed_budget = true).
        let sql_wrong_rrf =
            "SELECT name FROM spans ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 2";
        let stmt = match crate::query::parser::parse_query(sql_wrong_rrf).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        };
        let spec = plan(&stmt).expect("RRF query must plan on vector_topk");
        let qctx = QueryExecutionContext::new(None, 24 * 1024, None);
        let snap = {
            let guard = db.inner.read().unwrap();
            Snapshot::capture(&guard, &spec, &qctx).unwrap()
        };
        assert!(
            full_legs_may_exceed_budget(snap.stored_rows(), &qctx),
            "test must force windowed RRF path"
        );
        let mut eval_ctx = EvalContext::default();
        let err_rrf = snap.query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx, Instant::now());
        assert!(
            matches!(err_rrf, Err(DbError::InvalidArgument(ref msg)) if msg.contains("dimension 8") && msg.contains("[4]")),
            "windowed RRF with wrong width must return InvalidArgument listing [4], got {err_rrf:?}"
        );

        // Add 20 spans with 8D embeddings, flush, and build IVF on 8D so `restrict` / index-first
        // would fire; mixed-width store must still report `vector_leg_coverage` in `extra_json`.
        let mut ivf_items = Vec::with_capacity(20);
        for i in 0..20usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("vec8_{i}");
            sp.output_text = format!("needle eight dim {i}");
            sp.start_ns = 1_700_000_000_200_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            let emb = vec![1.0, (i as f32) * 0.05, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
            ivf_items.push(IvfVectorItem {
                trace_id: sp.trace_id,
                span_id: sp.span_id,
                vector: emb.clone(),
                tenant_id: String::new(),
            });
            sp.embedding = Some(emb);
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();
        let _ = db.build_ivf_vector_index(
            &ivf_items,
            &IvfBuildConfig {
                nlist: 4,
                ..IvfBuildConfig::default()
            },
        );

        // 1. Vector-only SQL query via vector_topk (where IVF restrict would otherwise run).
        let mixed_vec = db
            .query("SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 5")
            .unwrap();
        assert_eq!(mixed_vec.rows.len(), 5);
        let cov = mixed_vec
            .extra_json
            .as_ref()
            .and_then(|j| j.get("vector_leg_coverage"))
            .and_then(|v| v.as_str());
        assert_eq!(
            cov,
            Some("vector leg covered 20 of 40 rows"),
            "mixed-width store with IVF must still populate vector_leg_coverage, got {:?}",
            mixed_vec.extra_json
        );

        // 2. Hybrid RRF SQL query via CBO / vector_topk must also populate vector_leg_coverage.
        let mixed_rrf = db
            .query("SELECT name FROM spans ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 5")
            .unwrap();
        assert_eq!(mixed_rrf.rows.len(), 5);
        let cov_rrf = mixed_rrf
            .extra_json
            .as_ref()
            .and_then(|j| j.get("vector_leg_coverage"))
            .and_then(|v| v.as_str());
        assert_eq!(
            cov_rrf,
            Some("vector leg covered 20 of 40 rows"),
            "mixed-width RRF query must populate vector_leg_coverage, got {:?}",
            mixed_rrf.extra_json
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rrf_prefix_memory_budget_replicated_apply_uses_flat_96_bytes() {
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_rrf_prefix_budget_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        // 10 spans carrying 600 distinct 60-byte alphanumeric prefix tokens matching `prefx*`.
        // Direct queries charge `64 + len` = 124 B/word (74,400 B), whereas replicated apply
        // (`skip_eval_budget_active()`) charges the flat v1.13.2 96 B/word (57,600 B).
        let pad = "a".repeat(51);
        for i in 0..10usize {
            let words: String = (0..60usize)
                .map(|j| format!("prefx{pad}{:04}", i * 60 + j))
                .collect::<Vec<_>>()
                .join(" ");
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("sp_{i}");
            sp.output_text = words;
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            sp.embedding = Some(vec![1.0, (i as f32) * 0.01, 0.0, 0.0]);
            db.ingest_span(sp).unwrap();
        }

        let sql = "SELECT name FROM spans ORDER BY RRF(BM25('prefx*'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 2";
        let stmt = match crate::query::parser::parse_query(sql).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        };
        let spec = plan(&stmt).expect("RRF prefix query must plan on vector_topk");

        let run_with_budget = |budget: usize| -> (Result<QueryResult>, usize) {
            let qctx = QueryExecutionContext::new(None, budget, None);
            let snap = {
                let guard = db.inner.read().unwrap();
                Snapshot::capture(&guard, &spec, &qctx).unwrap()
            };
            let mut eval_ctx = EvalContext::default();
            let res = snap.query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx, Instant::now());
            let used = qctx.used_bytes.load(AtomicOrdering::Relaxed);
            (res, used)
        };

        // Measure exact retained memory charge for both paths with an ample budget (4 MiB):
        // 600 distinct 60-byte prefix words charge 600 * (124 - 96) = 16,800 bytes less under
        // replicated apply (`skip_eval_budget_active() == true`).
        let (direct_ok, direct_used) = run_with_budget(4 * 1024 * 1024);
        assert_eq!(direct_ok.unwrap().rows.len(), 2);
        let (apply_ok, apply_used) =
            crate::cluster::apply_level::with_worker_skip_eval_budget(true, || {
                run_with_budget(4 * 1024 * 1024)
            });
        assert_eq!(apply_ok.unwrap().rows.len(), 2);
        assert_eq!(
            direct_used.saturating_sub(apply_used),
            600 * (64 + 60 - 96),
            "expected exact 16,800-byte difference between direct (64+len) and replicated-apply (flat 96B) prefix charges (direct={direct_used}, apply={apply_used})"
        );

        // With a tight budget halfway between `apply_used` and `direct_used`, direct hits
        // ResourceExhausted while replicated apply succeeds cleanly.
        let tight_budget = apply_used + 8 * 1024;
        assert!(tight_budget < direct_used);
        let (direct_res, _) = run_with_budget(tight_budget);
        assert!(
            matches!(direct_res, Err(DbError::ResourceExhausted(_))),
            "direct RRF prefix query with tight budget ({tight_budget} B) must hit ResourceExhausted, got {direct_res:?}"
        );
        let (apply_res, _) =
            crate::cluster::apply_level::with_worker_skip_eval_budget(true, || {
                run_with_budget(tight_budget)
            });
        let qr = apply_res.expect(
            "replicated apply must use flat 96-byte prefix charge and succeed under tight budget",
        );
        assert_eq!(qr.rows.len(), 2);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicated_insert_select_vector_width_error_gated_on_level_3() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VECTOR_WIDTH_MISMATCH_ERROR};
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_vecwidth_l3_gate_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE dst_vec (name String) ENGINE = MergeTree ORDER BY name")
            .unwrap();
        db.query("INSERT INTO dst_vec (name) VALUES ('seed')").unwrap();

        for i in 0..3usize {
            let mut emb = vec![0.0f32; 4];
            emb[i] = 1.0;
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("sp4_{i}");
            sp.output_text = format!("alpha beta doc {i}");
            sp.embedding = Some(emb);
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            db.ingest_span(sp).unwrap();
        }

        let sql_vec_only = "DELETE FROM dst_vec WHERE name IN (SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2)";
        let sql_rrf_where = "DELETE FROM dst_vec WHERE name IN (SELECT name FROM spans WHERE name != 'nope' ORDER BY RRF(BM25('alpha'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 2)";

        // Below level 3 (levels 1 and 2): replicated INSERT ... SELECT must succeed like v1.13.2
        // instead of failing with InvalidArgument on mismatched query vector width.
        for legacy_lvl in [1u32, LEVEL_VECTOR_WIDTH_MISMATCH_ERROR - 1] {
            let mv_vec = format!(
                "CREATE MATERIALIZED VIEW mv_vec_l{legacy_lvl} AS SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2"
            );
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 50 + legacy_lvl as u64, || {
                let _lvl = ApplyLevelScope::enter(legacy_lvl);
                db.query_as_role_replicated_apply(sql_vec_only, None)
                    .expect("wrong-width vector-only DML subquery must succeed below level 3");
                db.query_as_role_replicated_apply(sql_rrf_where, None)
                    .expect("wrong-width RRF DML subquery must succeed below level 3");
                db.query_as_role_replicated_apply(&mv_vec, None)
                    .expect("wrong-width vector-only MV AS SELECT must succeed below level 3");
            });
        }

        // At level 3 (LEVEL_VECTOR_WIDTH_MISMATCH_ERROR): both paths return InvalidArgument.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 55, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_VECTOR_WIDTH_MISMATCH_ERROR);
            let e1 = db
                .query_as_role_replicated_apply(sql_vec_only, None)
                .expect_err("wrong-width vector-only INSERT..SELECT must error at level 3");
            assert!(
                matches!(e1, DbError::InvalidArgument(ref m) if m.contains("dimension 8") && m.contains("[4]")),
                "unexpected error: {e1:?}"
            );
            let e2 = db
                .query_as_role_replicated_apply(sql_rrf_where, None)
                .expect_err("wrong-width RRF INSERT..SELECT must error at level 3");
            assert!(
                matches!(e2, DbError::InvalidArgument(ref m) if m.contains("dimension 8") && m.contains("[4]")),
                "unexpected error: {e2:?}"
            );
        });

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
