//! Mutable LSM-Tree Overlay (`eval_lsm`) for Late-Arriving Eval Scores, Annotations,
//! Zero-Copy Dataset Snapshots, Experiments, and Replay Checkpoints.
//!
//! Keeps immutable columnar `.tseg` trace segments untouched while supporting high-throughput
//! upserts, LWW versioning, tombstones, sorted `.tsst` SSTables, Bloom filters, and leveled compaction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::memory::MemoryRecord;
use crate::model::eval::{
    DatasetItem, DatasetSnapshot, EvalScore, Experiment, ReplayCheckpoint, ScoreSource,
};
use crate::model::ids::{SpanId, TraceId, ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID};
use crate::model::rl::{PolicyGeneration, RlSignal};
use crate::multimodal::{
    ComputerAction, MediaAsset, MediaChunkRef, MediaTrack, VoiceSession, VoiceTurn,
};
use crate::robotics::{PlanGraph, SensorFrame};
use crate::security::{GrantedRole, RlsPolicy, RoleDef};
use crate::storage::backup::MaterializedView;
use crate::storage::bloom::BloomFilter;
use crate::storage::compactor::ManifestEvalSstEntry;
use crate::storage::object_store::ObjectStore;
use crate::storage::relations::{
    ColumnDef, LiveUserTable, SecondaryIndexDef, UserTable, UserTableDeltaOp,
};
use crate::streaming::TriggerDef;

const TSST_MAGIC: &[u8; 4] = b"TSST";
pub(crate) const MAX_SST_META_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum uncompressed SST data block payload accepted by `lz4::decompress` (`256 MiB`).
const MAX_SST_BLOCK_RAW_BYTES: usize = 256 * 1024 * 1024;
/// Maximum stored SST data block byte length (`256 MiB` raw + 5-byte LZ4 frame header + AEAD envelope overhead).
const MAX_SST_BLOCK_BYTES: u32 =
    (MAX_SST_BLOCK_RAW_BYTES + 5 + crate::crypto::aead::TAE_MAX_ENVELOPE_OVERHEAD) as u32;
/// Maximum stored SST block budget for a newly ingested memory record (`64 MiB` minus AEAD overhead).
pub(crate) const MAX_NEW_MEMORY_BLOCK_BYTES: usize =
    (64 * 1024 * 1024) - crate::crypto::aead::TAE_MAX_ENVELOPE_OVERHEAD;
pub(crate) const SCORE_NS_PREFIX: &str = "1:";
pub(crate) const DATASET_NS_PREFIX: &str = "2:";
const TRACK_NS_PREFIX: &str = "20:";
const CHUNK_NS_PREFIX: &str = "21:";
const MAX_EXACT_ZM_CARDINALITY: usize = 2_048;
const MAX_HOT_SCORE_CACHE_ENTRIES: usize = 500_000;
const HOUR_NS: u64 = 3_600_000_000_000;

std::thread_local! {
    static SCORE_ROWS_DECODED_OR_CLONED_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    static SCORE_ENTRIES_BUFFERED_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Score rows decoded from storage or cloned out of the hot score cache on the calling thread,
/// for diagnostics/tests (`TRA-311`). Counted per thread, so reads on other threads, such as
/// other tests in the same process, never add to it.
pub fn score_rows_decoded_or_cloned_on_this_thread() -> u64 {
    SCORE_ROWS_DECODED_OR_CLONED_THIS_THREAD.with(|c| c.get())
}

/// Reset [`score_rows_decoded_or_cloned_on_this_thread`] for the calling thread.
pub fn reset_score_rows_decoded_or_cloned_on_this_thread() {
    SCORE_ROWS_DECODED_OR_CLONED_THIS_THREAD.with(|c| c.set(0));
}

fn note_score_rows_decoded_or_cloned(n: u64) {
    if n > 0 {
        SCORE_ROWS_DECODED_OR_CLONED_THIS_THREAD.with(|c| c.set(c.get().saturating_add(n)));
    }
}

/// Distinct score keys that the filtered disk score visitor buffered in memory on the calling
/// thread, for diagnostics/tests (`TRA-311`): the size of its LWW merge map on the overlapping-SST
/// path (every live or deleted score key of the scanned SSTs and memtable), or of its
/// candidate-key set on the experiment-scoped path (keys whose payload passed the metadata
/// pre-filter). Every use of that visitor counts, including a hot score cache rebuild on an
/// overlapping store. Counted per thread, so reads on other threads never add to it. Reads served
/// by the warm hot score cache, by the `trace_id` point seek of `query_scores_filtered` or by the
/// disjoint streaming path add nothing.
pub fn score_entries_buffered_on_this_thread() -> u64 {
    SCORE_ENTRIES_BUFFERED_THIS_THREAD.with(|c| c.get())
}

/// Reset [`score_entries_buffered_on_this_thread`] for the calling thread.
pub fn reset_score_entries_buffered_on_this_thread() {
    SCORE_ENTRIES_BUFFERED_THIS_THREAD.with(|c| c.set(0));
}

fn note_score_entries_buffered(n: u64) {
    if n > 0 {
        SCORE_ENTRIES_BUFFERED_THIS_THREAD.with(|c| c.set(c.get().saturating_add(n)));
    }
}

/// Streaming visit item yielded by [`EvalLsmStore::visit_experiment_scores_for_metric_bounded`].
///
/// Live scores matching the requested metric are decoded in full; experiment-tagged scores of
/// other metrics yield only their `(experiment_id, trace_id)` membership link without decoding
/// or cloning the score payload.
pub enum ExperimentScoreVisit<'a> {
    MetricScore(EvalScore),
    LinkOnly {
        experiment_id: &'a str,
        trace_id: TraceId,
    },
}

/// Columnar/indexed pushdown filter for `EvalLsmStore` score queries (`scores` / `eval_results`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalScoreFilter {
    /// Optional `project_id` equality match (extracted from score metadata).
    pub project_id: Option<String>,
    /// Optional canonical 128-bit `trace_id` exact match.
    pub trace_id: Option<TraceId>,
    /// Optional lossless raw `trace_id` string (e.g. dashed UUID or custom non-hex ID).
    pub raw_trace_id: Option<String>,
    /// Optional canonical 64-bit `span_id` exact match.
    pub span_id: Option<SpanId>,
    /// Optional lossless raw `span_id` string.
    pub raw_span_id: Option<String>,
    /// Optional evaluation metric `name` equality match.
    pub name: Option<String>,
    /// Optional `custom_eval_config_id` equality match (from score metadata).
    pub custom_eval_config_id: Option<String>,
    /// Optional `source` equality match (e.g. `ScoreSource::Human`).
    pub source: Option<ScoreSource>,
    /// Optional `annotator` / `evaluator_version` equality match.
    pub annotator: Option<String>,
    /// Optional `experiment_id` equality match.
    pub experiment_id: Option<String>,
    /// If `true`, match only scores carrying a non-empty `experiment_id`.
    pub require_experiment_id: bool,
    /// Optional inclusive lower bound on `created_ns` (Unix nanoseconds).
    pub min_created_ns: Option<u64>,
    /// Optional inclusive upper bound on `created_ns` (Unix nanoseconds).
    pub max_created_ns: Option<u64>,
    /// Optional maximum number of scores returned by `query_scores_filtered`.
    pub limit: Option<usize>,
    /// If `true`, `query_scores_filtered` returns scores sorted by `created_ns` DESC
    /// (breaking ties deterministically by `score_id`).
    pub desc_created_at: bool,
}

impl EvalScoreFilter {
    /// Set `trace_id` (and lossless `raw_trace_id` when non-canonical) from a raw SQL string.
    pub fn with_trace_id_str(mut self, raw: &str) -> Self {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let (tid, raw_opt) = TraceId::parse_lossless(trimmed);
            self.trace_id = Some(tid);
            self.raw_trace_id = raw_opt;
        }
        self
    }

    /// Set `span_id` (and lossless `raw_span_id` when non-canonical) from a raw SQL string.
    pub fn with_span_id_str(mut self, raw: &str) -> Self {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let (sid, raw_opt) = SpanId::parse_lossless(trimmed);
            self.span_id = Some(sid);
            self.raw_span_id = raw_opt;
        }
        self
    }

    fn is_statically_empty(&self) -> bool {
        if let (Some(lo), Some(hi)) = (self.min_created_ns, self.max_created_ns)
            && lo > hi
        {
            return true;
        }
        false
    }
}

/// Grouping dimension for zero-allocation `EvalLsmStore::aggregate_scores_filtered`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalScoreGroupBy {
    /// Single global aggregate across all matching scores.
    None,
    /// `GROUP BY name`.
    Name,
    /// `GROUP BY custom_eval_config_id`.
    CustomEvalConfigId,
    /// `GROUP BY project_id`.
    ProjectId,
    /// `GROUP BY toStartOfHour(created_ns)` (Unix nanosecond timestamp floored to hour).
    HourBucket,
}

/// Aggregated statistics for one group returned by `EvalLsmStore::aggregate_scores_filtered`.
#[derive(Debug, Clone, PartialEq)]
pub struct EvalScoreGroupAgg {
    pub group_key: Option<String>,
    pub group_hour_ns: Option<u64>,
    pub count: u64,
    pub value_num_count: u64,
    pub value_num_sum: f64,
    pub value_num_sum_sq: f64,
    pub value_num_min: Option<f64>,
    pub value_num_max: Option<f64>,
    pub pass_count: u64,
    pub fail_count: u64,
}

#[derive(Clone)]
enum ValueMembership {
    Exact(HashSet<String>),
    Bloom(BloomFilter),
}

impl ValueMembership {
    fn new() -> Self {
        ValueMembership::Exact(HashSet::new())
    }

    fn insert(&mut self, val: &str) {
        if val.is_empty() {
            return;
        }
        match self {
            ValueMembership::Exact(set) => {
                if set.contains(val) {
                    return;
                }
                if set.len() >= MAX_EXACT_ZM_CARDINALITY {
                    let mut bf = BloomFilter::with_capacity(MAX_EXACT_ZM_CARDINALITY * 8, 10);
                    for existing in set.iter() {
                        bf.insert(existing.as_bytes());
                    }
                    bf.insert(val.as_bytes());
                    *self = ValueMembership::Bloom(bf);
                } else {
                    set.insert(val.to_string());
                }
            }
            ValueMembership::Bloom(bf) => {
                bf.insert(val.as_bytes());
            }
        }
    }

    fn may_contain(&self, val: &str) -> bool {
        match self {
            ValueMembership::Exact(set) => set.contains(val),
            ValueMembership::Bloom(bf) => bf.may_contain(val.as_bytes()),
        }
    }
}

/// Lightweight per-`.tsst` in-memory score zone map & bloom filter (built on open & flush
/// with ZERO disk format change so existing staging `.tsst` files get instant pruning!).
#[derive(Clone)]
struct SstScoreZoneMap {
    score_count: u32,
    has_tombstones: bool,
    min_created_ns: u64,
    max_created_ns: u64,
    project_ids: ValueMembership,
    names: ValueMembership,
    custom_eval_config_ids: ValueMembership,
    experiment_ids: ValueMembership,
    has_experiment_zm: bool,
    has_any_experiment: bool,
    trace_id_bloom: BloomFilter,
    has_trace_bloom: bool,
    /// Bit `1 << code` is set when a live score has that `ScoreSource` code; `None` when unknown.
    sources: Option<u8>,
    /// `evaluator_version` (annotator) values of the live scores; `None` when unknown.
    annotators: Option<ValueMembership>,
}

/// Bit of `src` in a zone map or rollup `sources` mask.
#[inline]
fn score_source_bit(src: ScoreSource) -> u8 {
    1u8 << (src as u8)
}

impl SstScoreZoneMap {
    fn empty() -> Self {
        Self {
            score_count: 0,
            has_tombstones: false,
            min_created_ns: u64::MAX,
            max_created_ns: 0,
            project_ids: ValueMembership::new(),
            names: ValueMembership::new(),
            custom_eval_config_ids: ValueMembership::new(),
            experiment_ids: ValueMembership::new(),
            has_experiment_zm: true,
            has_any_experiment: false,
            trace_id_bloom: BloomFilter::with_capacity(1, 10),
            has_trace_bloom: true,
            sources: Some(0),
            annotators: Some(ValueMembership::new()),
        }
    }

    /// Returns `false` if this SST can be skipped with 100% mathematical certainty.
    /// When `allow_secondary_prune` is `false` (uncompacted overlapping SSTs with LWW),
    /// only skips empty-score SSTs (no live scores and no tombstones) or `trace_id` mismatches
    /// (since tombstone keys also populate `trace_id_bloom`).
    fn may_match(&self, filter: &EvalScoreFilter, allow_secondary_prune: bool) -> bool {
        if self.score_count == 0 && !self.has_tombstones {
            return false;
        }
        if self.has_trace_bloom
            && let Some(tid) = filter.trace_id
            && !self.trace_id_bloom.may_contain(&tid.0)
        {
            return false;
        }
        if !allow_secondary_prune {
            return true;
        }
        if self.score_count == 0 {
            return false;
        }
        if let Some(lo) = filter.min_created_ns
            && self.max_created_ns < lo
        {
            return false;
        }
        if let Some(hi) = filter.max_created_ns
            && self.min_created_ns > hi
        {
            return false;
        }
        if let Some(ref pid) = filter.project_id
            && !self.project_ids.may_contain(pid)
        {
            return false;
        }
        if let Some(ref nm) = filter.name
            && !self.names.may_contain(nm)
        {
            return false;
        }
        if let Some(ref cfg) = filter.custom_eval_config_id
            && !self.custom_eval_config_ids.may_contain(cfg)
        {
            return false;
        }
        if self.has_experiment_zm {
            if filter.require_experiment_id && !self.has_any_experiment {
                return false;
            }
            if let Some(ref eid) = filter.experiment_id
                && !self.experiment_ids.may_contain(eid)
            {
                return false;
            }
        }
        if let (Some(src), Some(mask)) = (filter.source, self.sources)
            && mask & score_source_bit(src) == 0
        {
            return false;
        }
        // Empty values are never inserted into a membership, so only a non-empty annotator prunes.
        if let (Some(ann), Some(members)) = (filter.annotator.as_deref(), self.annotators.as_ref())
            && !ann.is_empty()
            && !members.may_contain(ann)
        {
            return false;
        }
        true
    }
}

/// Compact pre-aggregated per-`.tsst` score rollup stored inside the optional `0xB3` metadata
/// trailer so `GROUP BY name / project_id / custom_eval_config_id / toStartOfHour` and global
/// `COUNT/AVG/MIN/MAX/STDDEV` execute in O(1) (`< 1 ms`) with ZERO block reads on Hot SSD & Cold GCS!
#[derive(Clone)]
struct SstScoreRollup {
    score_count: u32,
    has_tombstones: bool,
    min_created_ns: u64,
    max_created_ns: u64,
    total: AggSlot,
    by_project_name: Option<Vec<(Option<String>, String, AggSlot)>>,
    by_config: Option<Vec<(Option<String>, AggSlot)>>,
    by_hour: Option<Vec<(u64, AggSlot)>>,
    // The fields below come from the optional rollup tail. Files written before the tail
    // existed decode them as `None` and stay unprunable on these dimensions until compaction
    // rewrites them. Each is `None` when a live score payload could not be decoded.
    /// Non-empty `experiment_id`s of the live scores.
    experiment_ids: Option<ValueMembership>,
    /// `true` when a live score has a non-empty `experiment_id` (meaningful with `experiment_ids`).
    has_any_experiment: bool,
    /// `ScoreSource` bits of the live scores (see [`score_source_bit`]).
    sources: Option<u8>,
    /// `evaluator_version` (annotator) values of the live scores.
    annotators: Option<ValueMembership>,
}

impl SstScoreRollup {
    fn to_remote_zonemap(&self) -> Option<SstScoreZoneMap> {
        let pn = self.by_project_name.as_ref()?;
        let cfgs = self.by_config.as_ref()?;
        let mut project_ids = ValueMembership::new();
        let mut names = ValueMembership::new();
        for (pid_opt, name, _) in pn {
            if let Some(pid) = pid_opt {
                project_ids.insert(pid);
            }
            names.insert(name);
        }
        let mut custom_eval_config_ids = ValueMembership::new();
        for (cfg_opt, _) in cfgs {
            if let Some(cfg) = cfg_opt {
                custom_eval_config_ids.insert(cfg);
            }
        }
        // Without the tail's experiment membership the SST cannot be skipped by experiment.
        let (experiment_ids, has_experiment_zm, has_any_experiment) = match &self.experiment_ids
        {
            Some(m) => (m.clone(), true, self.has_any_experiment),
            None => (ValueMembership::new(), false, true),
        };
        Some(SstScoreZoneMap {
            score_count: self.score_count,
            has_tombstones: self.has_tombstones,
            min_created_ns: self.min_created_ns,
            max_created_ns: self.max_created_ns,
            project_ids,
            names,
            custom_eval_config_ids,
            experiment_ids,
            has_experiment_zm,
            has_any_experiment,
            trace_id_bloom: BloomFilter::with_capacity(1, 10),
            has_trace_bloom: false,
            sources: self.sources,
            annotators: self.annotators.clone(),
        })
    }
}

/// Heap entry of [`TopByCreatedDesc`]:
/// `Reverse((created_ns, Reverse(score_id), Reverse(score key)))`.
type TopByCreatedEntry =
    std::cmp::Reverse<(u64, std::cmp::Reverse<String>, std::cmp::Reverse<String>)>;

/// Bounded result set of [`EvalLsmStore::query_scores_top_by_created_desc`]: the best `limit`
/// winners by `created_ns DESC, score_id ASC`, then score key ascending so that ties resolve
/// the same way whatever order the sources are read in, plus the score keys already resolved.
struct TopByCreatedDesc {
    limit: usize,
    /// Min-heap on the rank: its top ranks last among the kept results.
    heap: std::collections::BinaryHeap<TopByCreatedEntry>,
    /// Kept winners by score key.
    kept: HashMap<String, EvalScore>,
    /// Score keys whose winner was already looked up.
    resolved: HashSet<String>,
}

impl TopByCreatedDesc {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            heap: std::collections::BinaryHeap::new(),
            kept: HashMap::new(),
            resolved: HashSet::new(),
        }
    }

    /// `true` when `limit` results are held and every one was created after `created_ns`, so
    /// nothing created at `created_ns` can enter the result.
    fn below_floor(&self, created_ns: u64) -> bool {
        self.heap.len() >= self.limit
            && self
                .heap
                .peek()
                .is_some_and(|std::cmp::Reverse((c, _, _))| created_ns < *c)
    }

    /// Offer the winner `sc` of score key `key`.
    fn offer(&mut self, key: String, sc: EvalScore) {
        if self.limit == 0 {
            return;
        }
        let entry = std::cmp::Reverse((
            sc.created_ns,
            std::cmp::Reverse(sc.score_id.clone()),
            std::cmp::Reverse(key.clone()),
        ));
        if self.heap.len() >= self.limit {
            // A smaller entry ranks lower; keep the new one only if it ranks above the last.
            if self.heap.peek().is_none_or(|last| entry >= *last) {
                return;
            }
            if let Some(std::cmp::Reverse((_, _, std::cmp::Reverse(old_key)))) = self.heap.pop()
            {
                self.kept.remove(&old_key);
            }
        }
        self.heap.push(entry);
        self.kept.insert(key, sc);
    }

    /// The kept winners by `created_ns DESC, score_id ASC`, then score key.
    fn into_sorted(self) -> Vec<EvalScore> {
        let mut out: Vec<(String, EvalScore)> = self.kept.into_iter().collect();
        out.sort_unstable_by(|(ka, a), (kb, b)| {
            b.created_ns
                .cmp(&a.created_ns)
                .then_with(|| a.score_id.cmp(&b.score_id))
                .then_with(|| ka.cmp(kb))
        });
        out.into_iter().map(|(_, sc)| sc).collect()
    }
}

/// One source read by [`EvalLsmStore::query_scores_top_by_created_desc`].
#[derive(Clone, Copy)]
enum TopCandidateSource<'a> {
    Memtable,
    Sst(&'a SstMeta),
}

/// Bounded in-memory LWW-resolved indexed view over live `EvalScore` entries for
/// sub-millisecond point lookups and zero-clone filtered aggregations under 32-way concurrency.
struct ScoreHotIndex {
    scores: Vec<EvalScore>,
    created_ns: Vec<u64>,
    value_num: Vec<f64>,
    eff_pass: Vec<u8>, // 0 = None, 1 = false, 2 = true
    project_id_idx: Vec<u32>,
    name_idx: Vec<u32>,
    config_id_idx: Vec<u32>,
    raw_trace_ids: Vec<Option<String>>,
    raw_span_ids: Vec<Option<String>>,
    project_dict: Vec<String>,
    project_to_id: HashMap<String, u32>,
    name_dict: Vec<String>,
    name_to_id: HashMap<String, u32>,
    config_dict: Vec<String>,
    config_to_id: HashMap<String, u32>,
    by_trace_id: HashMap<TraceId, Vec<u32>>,
    by_project: HashMap<String, Vec<u32>>,
    by_name: HashMap<String, Vec<u32>>,
    by_config: HashMap<String, Vec<u32>>,
    min_created_ns: u64,
    max_created_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LsmNamespace {
    Score = 1,
    Dataset = 2,
    Experiment = 3,
    Checkpoint = 4,
    Generation = 5,
    RlSignal = 6,
    Memory = 7,
    SensorFrame = 8,
    PlanGraph = 9,
    MediaAsset = 10,
    ComputerAction = 11,
    MaterializedView = 12,
    UserTable = 13,
    SecondaryIndex = 14,
    Role = 15,
    RlsPolicy = 16,
    Trigger = 17,
    VoiceSession = 18,
    VoiceTurn = 19,
    MediaTrack = 20,
    MediaChunk = 21,
}

impl LsmNamespace {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Score),
            2 => Some(Self::Dataset),
            3 => Some(Self::Experiment),
            4 => Some(Self::Checkpoint),
            5 => Some(Self::Generation),
            6 => Some(Self::RlSignal),
            7 => Some(Self::Memory),
            8 => Some(Self::SensorFrame),
            9 => Some(Self::PlanGraph),
            10 => Some(Self::MediaAsset),
            11 => Some(Self::ComputerAction),
            12 => Some(Self::MaterializedView),
            13 => Some(Self::UserTable),
            14 => Some(Self::SecondaryIndex),
            15 => Some(Self::Role),
            16 => Some(Self::RlsPolicy),
            17 => Some(Self::Trigger),
            18 => Some(Self::VoiceSession),
            19 => Some(Self::VoiceTurn),
            20 => Some(Self::MediaTrack),
            21 => Some(Self::MediaChunk),
            _ => None,
        }
    }
}

/// Validated GDPR purge target. Empty user identities and zero trace IDs are refused on
/// construction so unattributed rows can never be matched by an empty owner.
#[derive(Clone)]
pub(crate) struct PurgeTarget<'a>(PurgeTargetKind<'a>);

#[derive(Clone)]
enum PurgeTargetKind<'a> {
    User {
        user_id: &'a str,
        exclusive_traces: HashSet<TraceId>,
        erased_spans: HashSet<(TraceId, SpanId)>,
    },
    /// Legacy user target matching strictly `user_id == uid` on legacy Eval LSM namespaces only
    /// (zero trace-link expansion, never matches `Dataset`, `PlanGraph`, `SensorFrame`, `RlSignal`,
    /// or `Experiment`). Used only for Multi-Raft apply below `LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE`
    /// and legacy V1/V2 WAL replay / erasure-ledger compatibility.
    LegacyUser(&'a str),
    Trace(TraceId),
    /// Legacy trace target accepting any `TraceId` (including `TraceId::ZERO`) on legacy Eval LSM
    /// namespaces only (`Score`, `Memory`, `MediaAsset`, `ComputerAction`, `VoiceSession`,
    /// `VoiceTurn`, `MediaTrack`, `MediaChunk`). Used below `LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE`
    /// and on legacy WAL / erasure-ledger replay so `PURGE TRACE '0000...0000'` matches `dev`.
    LegacyTrace(TraceId),
}

impl<'a> PurgeTarget<'a> {
    pub(crate) fn legacy_user(user_id: &'a str) -> Self {
        Self(PurgeTargetKind::LegacyUser(user_id))
    }

    pub(crate) fn legacy_trace(trace_id: TraceId) -> Self {
        Self(PurgeTargetKind::LegacyTrace(trace_id))
    }

    pub(crate) fn user_with_links(
        user_id: &'a str,
        mut exclusive_traces: HashSet<TraceId>,
        mut erased_spans: HashSet<(TraceId, SpanId)>,
    ) -> Result<Self> {
        if user_id.is_empty() {
            return Err(DbError::InvalidArgument(
                "DELETE USER requires a non-empty user_id".into(),
            ));
        }
        exclusive_traces.remove(&TraceId::ZERO);
        erased_spans.retain(|(tid, sid)| !tid.is_zero() && !sid.is_zero());
        Ok(Self(PurgeTargetKind::User {
            user_id,
            exclusive_traces,
            erased_spans,
        }))
    }

    pub(crate) fn trace(trace_id: TraceId) -> Result<Self> {
        if trace_id.is_zero() {
            return Err(DbError::InvalidArgument(
                "PURGE TRACE requires a non-zero trace_id".into(),
            ));
        }
        Ok(Self(PurgeTargetKind::Trace(trace_id)))
    }

    fn matches_user_or_trace(&self, user_id: &str, trace_id: Option<TraceId>) -> bool {
        match &self.0 {
            PurgeTargetKind::User {
                user_id: uid,
                exclusive_traces,
                ..
            } => {
                if !user_id.is_empty() {
                    user_id == *uid
                } else {
                    trace_id.is_some_and(|tid| !tid.is_zero() && exclusive_traces.contains(&tid))
                }
            }
            PurgeTargetKind::LegacyUser(uid) => user_id == *uid,
            PurgeTargetKind::Trace(tid) => trace_id.is_some_and(|t| !t.is_zero() && t == *tid),
            PurgeTargetKind::LegacyTrace(tid) => trace_id == Some(*tid),
        }
    }

    fn matches_trace(&self, trace_id: TraceId) -> bool {
        if trace_id.is_zero() {
            return false;
        }
        match &self.0 {
            PurgeTargetKind::User {
                exclusive_traces, ..
            } => exclusive_traces.contains(&trace_id),
            PurgeTargetKind::LegacyUser(_) | PurgeTargetKind::LegacyTrace(_) => false,
            PurgeTargetKind::Trace(tid) => trace_id == *tid,
        }
    }

    fn matches_trace_or_span(&self, trace_id: TraceId, span_id: Option<SpanId>) -> bool {
        if trace_id.is_zero() {
            return false;
        }
        match &self.0 {
            PurgeTargetKind::User {
                exclusive_traces,
                erased_spans,
                ..
            } => {
                exclusive_traces.contains(&trace_id)
                    || span_id.is_some_and(|sid| !sid.is_zero() && erased_spans.contains(&(trace_id, sid)))
            }
            PurgeTargetKind::LegacyUser(_) | PurgeTargetKind::LegacyTrace(_) => false,
            PurgeTargetKind::Trace(tid) => trace_id == *tid,
        }
    }

    fn matches_sensor_frame(&self, frame: &SensorFrame) -> bool {
        if let PurgeTargetKind::User { user_id, .. } = &self.0
            && let Some(owner) = frame.attributes.get("user_id").and_then(JsonValue::as_str)
            && !owner.is_empty()
        {
            return owner == *user_id;
        }
        self.matches_trace(frame.trace_id)
    }

    /// Dataset items match ONLY through a real non-zero `source_trace_id`, never an empty owner.
    fn matches_dataset_item(&self, item: &DatasetItem) -> bool {
        let Some(tid) = item.source_trace_id.filter(|t| !t.is_zero()) else {
            return false;
        };
        self.matches_trace_or_span(tid, item.source_span_id)
    }

    fn matches_experiment(&self, exp: &Experiment) -> bool {
        if let PurgeTargetKind::User { user_id, .. } = &self.0
            && let Some(owner) = exp.config.get("user_id").and_then(JsonValue::as_str)
            && !owner.is_empty()
        {
            return owner == *user_id;
        }
        for key in ["trace_id", "source_trace_id"] {
            if let Some(raw) = exp.config.get(key).and_then(JsonValue::as_str)
                && !raw.is_empty()
            {
                let (tid, _) = TraceId::parse_lossless(raw);
                if self.matches_trace(tid) {
                    return true;
                }
            }
        }
        if let Some(arr) = exp.config.get("trace_ids").and_then(JsonValue::as_array) {
            let mut found_real = false;
            let mut all_match = true;
            for v in arr {
                if let Some(raw) = v.as_str()
                    && !raw.is_empty()
                {
                    let (tid, _) = TraceId::parse_lossless(raw);
                    if !tid.is_zero() {
                        found_real = true;
                        if !self.matches_trace(tid) {
                            all_match = false;
                            break;
                        }
                    }
                }
            }
            if found_real && all_match {
                return true;
            }
        }
        false
    }
}

/// Exact item identity removed from a [`DatasetSnapshot`] without tombstoning unrelated items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DatasetItemRemoval {
    pub(crate) item_id: String,
    pub(crate) source_trace_id: TraceId,
    pub(crate) source_span_id: Option<SpanId>,
}

impl DatasetItemRemoval {
    pub(crate) fn matches_item(&self, item: &DatasetItem) -> bool {
        !self.source_trace_id.is_zero()
            && item.item_id == self.item_id
            && item.source_trace_id == Some(self.source_trace_id)
            && item.source_span_id == self.source_span_id
    }
}

/// Per-item rewrite of a [`DatasetSnapshot`] at a monotonic LSM version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DatasetSnapshotRewrite {
    pub(crate) key: String,
    pub(crate) version_ns: u64,
    pub(crate) removed_items: Vec<DatasetItemRemoval>,
}

/// Complete Eval LSM purge plan: composite key tombstones plus per-item dataset rewrites.
#[derive(Debug, Clone, Default)]
pub(crate) struct PurgePlan {
    pub(crate) tombstones: Vec<(String, u64)>,
    pub(crate) dataset_rewrites: Vec<DatasetSnapshotRewrite>,
}

/// WAL write positions used during startup replay to distinguish pre-purge rows
/// (including pre-purge rows whose version exceeds the purge floor) from writes made
/// strictly after the purge LSN.
pub(crate) struct EvalReplayPositions<'a> {
    pub(crate) latest_write_lsn: &'a HashMap<String, u64>,
    pub(crate) purge_lsn: u64,
}

impl EvalReplayPositions<'_> {
    pub(crate) fn written_after_purge(&self, composite_key: &str) -> bool {
        self.latest_write_lsn
            .get(composite_key)
            .is_some_and(|&lsn| lsn > self.purge_lsn)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PurgeVersion<'a> {
    Erase(u64),
    /// Startup replay of a legacy V1/V2 purge record without a key list. Uses WAL write
    /// positions to tell pre-purge rows (even with high/future versions) apart from rows
    /// written after `purge_lsn`.
    LegacyReplay {
        floor: u64,
        positions: Option<&'a EvalReplayPositions<'a>>,
    },
}

impl PurgeVersion<'_> {
    /// Compute the erasure version for `entry` at `composite_key`.
    /// `memtable_entry` is the live entry in the active memtable (if any), which during
    /// sequential WAL replay contains ONLY writes at `lsn <= purge_lsn` and NEVER future
    /// SST writes. A live memtable entry is ALWAYS erased above its version so a later
    /// post-purge write with an older version can never resurrect pre-purge data.
    fn for_entry(
        self,
        composite_key: &str,
        entry: &LsmEntry,
        memtable_entry: Option<&LsmEntry>,
    ) -> u64 {
        match self {
            Self::Erase(floor) => entry.erasure_version(floor),
            Self::LegacyReplay {
                floor,
                positions: Some(pos),
            } => {
                if let Some(mem) = memtable_entry.filter(|e| !e.deleted) {
                    // Written at or before `purge_lsn` in this WAL replay: always beat it.
                    let base = mem.erasure_version(floor);
                    if pos.written_after_purge(composite_key) {
                        base
                    } else {
                        base.max(entry.erasure_version(floor))
                    }
                } else if pos.written_after_purge(composite_key) {
                    // Entry exists only in an SST and a write at `lsn > purge_lsn` follows:
                    // apply the purge floor (never skip!) without raising above a later SST row.
                    floor
                } else {
                    // SST-only entry with no write after `purge_lsn`: guaranteed pre-purge.
                    entry.erasure_version(floor)
                }
            }
            Self::LegacyReplay {
                floor,
                positions: None,
            } => floor,
        }
    }
}

#[derive(Debug, Clone)]
struct LsmEntry {
    version_ns: u64,
    deleted: bool,
    payload: Vec<u8>,
}

impl LsmEntry {
    fn erasure_version(&self, floor: u64) -> u64 {
        // At u64::MAX the newer memtable/SST wins the tie, including in compaction.
        floor.max(self.version_ns.saturating_add(1))
    }
}

/// Trailing field of a keyed snapshot chunk that lists the stored version of each row
/// (`TRA-15`). Versions are decimal strings so that every `u64` survives the JSON codec.
const KEYED_VERSIONS_FIELD: &str = "keyed_versions_ns";
/// Optional trailing field emitted when multiple Multi-Raft shard groups share one database:
/// marks each row in the chunk as owned by the exporting shard (`true`) or unowned (`false`).
/// Earlier decoders ignore this field.
const KEYED_SHARD_OWNED_FIELD: &str = "keyed_shard_owned";
/// Optional trailing field emitted on shared-database shard snapshots listing live overlay
/// composite keys (`"<ns>:<key>"`) omitted because they belong exclusively to another shard group,
/// so install-time trace reconciliation protects them even under asymmetric ownership.
const KEYED_OMITTED_KEYS_FIELD: &str = "keyed_omitted_keys";

/// Keys per page when a snapshot export reads a keyed namespace.
pub(crate) const KEYED_SNAPSHOT_PAGE_KEYS: usize = 8_192;
/// Key and payload bytes one page reads at most from each SST and from the memtable (one more
/// entry can go past it), so a page holds at most this much per source.
pub(crate) const KEYED_SNAPSHOT_PAGE_SOURCE_BYTES: usize = 2 * 1024 * 1024;

/// One page of a keyed snapshot namespace and the cursor of the next page, if any.
pub(crate) type KeyedSnapshotPage = (Vec<KeyedSnapshotRow>, Option<String>);

/// Shard-scoped snapshot page carrying both included rows and live overlay composite keys omitted
/// because they belong exclusively to other shard groups.
pub(crate) struct KeyedSnapshotShardPage {
    rows: Vec<KeyedSnapshotRow>,
    omitted_overlay_keys: Vec<String>,
    next: Option<String>,
}

/// The winning revision of one key in a keyed snapshot chunk. `payload` is `None` for a delete.
pub(crate) struct KeyedSnapshotRow {
    key: String,
    version_ns: u64,
    payload: Option<Vec<u8>>,
    shard_owned: Option<bool>,
}

/// Summary of shard key ownership observed while importing one keyed snapshot chunk.
#[derive(Default)]
pub(crate) struct KeyedSnapshotImportOutcome {
    /// Composite keys (`"<ns>:<key>"`) that belong to the importing shard after this chunk.
    pub(crate) owned_keys: HashSet<String>,
    /// Whether the chunk carried explicit per-row shard ownership (`keyed_shard_owned`).
    pub(crate) has_explicit_ownership: bool,
}

/// Tracks which Multi-Raft shard groups share this `EvalLsmStore` and which composite keys each
/// shard group owns, so shard snapshots carry and install only that shard's keyed rows.
#[derive(Default)]
struct ShardKeyOwnership {
    /// Set when multiple Multi-Raft shard groups are configured (or persisted via `LSM_MANIFEST`)
    /// to share this database, so shared-store scoping is active before the second group opens.
    configured_shared: bool,
    attached_shards: HashSet<u32>,
    shard_keys: HashMap<u32, HashSet<String>>,
    key_owners: HashMap<String, HashSet<u32>>,
}

impl ShardKeyOwnership {
    fn is_shared(&self) -> bool {
        self.configured_shared || self.attached_shards.len() > 1
    }

    fn set_configured_shared(&mut self, shared: bool) {
        self.configured_shared = shared;
    }

    fn pre_register_shards(&mut self, shard_ids: &[u32]) {
        for &sid in shard_ids {
            self.attached_shards.insert(sid);
        }
        if shard_ids.len() > 1 {
            self.configured_shared = true;
        }
    }

    fn register_shard(&mut self, shard_id: u32, keys: &HashSet<String>, shared_db: bool) {
        self.attached_shards.insert(shard_id);
        if shared_db || self.attached_shards.len() > 1 {
            self.configured_shared = true;
        }
        self.replace_shard_keys(shard_id, keys);
    }

    fn unregister_shard(&mut self, shard_id: u32) {
        self.attached_shards.remove(&shard_id);
        if let Some(prev) = self.shard_keys.remove(&shard_id) {
            for old_key in prev {
                if let Some(owners) = self.key_owners.get_mut(&old_key) {
                    owners.remove(&shard_id);
                    if owners.is_empty() {
                        self.key_owners.remove(&old_key);
                    }
                }
            }
        }
        if self.attached_shards.len() <= 1 {
            self.configured_shared = false;
        }
    }

    fn record_key(&mut self, shard_id: u32, composite_key: &str) -> bool {
        self.attached_shards.insert(shard_id);
        if self
            .shard_keys
            .entry(shard_id)
            .or_default()
            .insert(composite_key.to_string())
        {
            self.key_owners
                .entry(composite_key.to_string())
                .or_default()
                .insert(shard_id);
            true
        } else {
            false
        }
    }

    fn rollback_keys(&mut self, shard_id: u32, keys: &[String]) {
        if let Some(shard_set) = self.shard_keys.get_mut(&shard_id) {
            for key in keys {
                if shard_set.remove(key)
                    && let Some(owners) = self.key_owners.get_mut(key)
                {
                    owners.remove(&shard_id);
                    if owners.is_empty() {
                        self.key_owners.remove(key);
                    }
                }
            }
        }
    }

    fn replace_shard_keys(&mut self, shard_id: u32, next_keys: &HashSet<String>) {
        self.attached_shards.insert(shard_id);
        if let Some(prev) = self.shard_keys.get(&shard_id) {
            for old_key in prev {
                if !next_keys.contains(old_key)
                    && let Some(owners) = self.key_owners.get_mut(old_key)
                {
                    owners.remove(&shard_id);
                    if owners.is_empty() {
                        self.key_owners.remove(old_key);
                    }
                }
            }
        }
        for key in next_keys {
            self.key_owners
                .entry(key.clone())
                .or_default()
                .insert(shard_id);
        }
        self.shard_keys.insert(shard_id, next_keys.clone());
    }

    fn is_owned_by_shard(&self, shard_id: u32, composite_key: &str) -> bool {
        self.shard_keys
            .get(&shard_id)
            .is_some_and(|keys| keys.contains(composite_key))
    }

    fn is_owned_by_other_shard(&self, shard_id: u32, composite_key: &str) -> bool {
        self.key_owners
            .get(composite_key)
            .is_some_and(|owners| owners.iter().any(|&id| id != shard_id))
    }

    fn is_reconcilable_by_shard(&self, shard_id: u32, composite_key: &str) -> bool {
        self.is_owned_by_shard(shard_id, composite_key)
            && !self.is_owned_by_other_shard(shard_id, composite_key)
    }
}

#[derive(Clone, Copy)]
enum RowImportMode {
    Authoritative { claim_owner: bool },
    LwwOnly { claim_owner: bool },
    Skip,
}

/// One validated operation decoded from a keyed snapshot chunk before mutating storage.
pub(crate) enum SnapshotKeyOp {
    Put {
        ns: LsmNamespace,
        key: String,
        leader_version: Option<u64>,
        score_version: Option<u64>,
        payload: Vec<u8>,
        row_owned: Option<bool>,
    },
    PutUserTable {
        key: String,
        leader_version: Option<u64>,
        table: Box<UserTable>,
        row_owned: Option<bool>,
    },
    Delete {
        ns: LsmNamespace,
        key: String,
        leader_version: u64,
        row_owned: Option<bool>,
    },
}

/// Validated keyed snapshot payload ready for pre-delete blob capture and LSM application.
pub(crate) struct ParsedSnapshotKeys {
    has_explicit_ownership: bool,
    omitted_keys: Vec<String>,
    ops: Vec<SnapshotKeyOp>,
}

/// Append the version list (and optional shard ownership / omitted overlay keys) for one keyed
/// snapshot chunk and close its array.
fn close_keyed_snapshot_chunk(
    buf: &mut String,
    has_rows: bool,
    versions: Vec<JsonValue>,
    shard_owned: Option<Vec<JsonValue>>,
    omitted_keys: Option<Vec<JsonValue>>,
) {
    let mut fields = BTreeMap::from([(KEYED_VERSIONS_FIELD.to_string(), JsonValue::Array(versions))]);
    if let Some(flags) = shard_owned {
        fields.insert(KEYED_SHARD_OWNED_FIELD.to_string(), JsonValue::Array(flags));
    }
    if let Some(omitted) = omitted_keys.filter(|list| !list.is_empty()) {
        fields.insert(KEYED_OMITTED_KEYS_FIELD.to_string(), JsonValue::Array(omitted));
    }
    let trailer = JsonValue::Object(fields);
    if has_rows {
        buf.push(',');
    }
    buf.push_str(&trailer.to_canonical_string());
    buf.push(']');
}

#[derive(Debug, Clone)]
struct SstBlockMeta {
    min_key: String,
    max_key: String,
    /// Offset relative to start of data body section in the `.tsst` file.
    rel_offset: u64,
    byte_len: u32,
}

const SCOL_GRANULE_ROWS: usize = 4_096;
const SCOL_MAX_GRANULE_ROWS: usize = 65_536;
const SCOL_MAX_GRANULE_BYTES: usize = 16 * 1024 * 1024;
const SCOL_MAX_DIR_BYTES: usize = 16 * 1024 * 1024;
const SCOL_FLAG_HAS_PROJECT_ID: u8 = 1 << 0;
const SCOL_FLAG_HAS_CUSTOM_CFG: u8 = 1 << 1;
const SCOL_FLAG_HAS_SPAN_ID: u8 = 1 << 2;
const SCOL_FLAG_HAS_RAW_IDS: u8 = 1 << 3;
/// Every score in this granule has `raw_trace_id == Some(trace_id_to_uuid_dashed(trace_id))`
/// (canonical lowercase RFC-4122 dashed UUID).
const SCOL_FLAG_ALL_RAW_TID_DASHED: u8 = 1 << 4;
/// Every score in this granule has `raw_trace_id == None` (canonical 32-char lowercase hex).
const SCOL_FLAG_NO_RAW_TID: u8 = 1 << 5;
/// Mixed granule where every `tid_run` is uniform (`0 = None`, `1 = lowercase dashed UUID`):
/// `num_runs` bytes are appended at the tail of the granule body indicating each run's kind.
const SCOL_FLAG_HAS_RUN_RAW_TID_KINDS: u8 = 1 << 6;
/// Current granule with arbitrary raw IDs. Raw filters still use the row path.
const SCOL_FLAG_OTHER_RAW_TID: u8 = 1 << 7;

#[inline]
fn trace_id_to_uuid_dashed(tid: TraceId) -> String {
    let h = tid.to_hex();
    let mut out = String::with_capacity(36);
    out.push_str(&h[0..8]);
    out.push('-');
    out.push_str(&h[8..12]);
    out.push('-');
    out.push_str(&h[12..16]);
    out.push('-');
    out.push_str(&h[16..20]);
    out.push('-');
    out.push_str(&h[20..32]);
    out
}

/// Metadata for one 4,096-row columnar score projection granule (`0xB4` `SCOL` trailer in `.tsst`).
/// Stores ONLY `(trace_id, name, value_num, pass, created_ns, project_id, custom_eval_config_id, span_id)`
/// — excluding large `rationale` / `metadata` text blobs for 10-30× smaller & faster score analytics!
#[derive(Clone, Debug)]
struct ScolGranuleMeta {
    min_tid: TraceId,
    max_tid: TraceId,
    min_created_ns: u64,
    max_created_ns: u64,
    row_count: u32,
    rel_offset: u64,
    byte_len: u32,
    flags: u8,
}

#[derive(Clone)]
struct SstMeta {
    id: u64,
    level: u8,
    path: PathBuf,
    min_key: String,
    max_key: String,
    _entry_count: u32,
    has_non_score_deletes: bool,
    bloom: BloomFilter,
    /// Absolute byte offset where the data blocks begin in the `.tsst` file.
    data_base_offset: u64,
    file_size_bytes: u64,
    /// Sorted 64-entry block index enabling O(log B) single-block seek on point/prefix reads!
    blocks: Vec<SstBlockMeta>,
    /// Optional remote S3/ObjectStore backing for stateless compute pods!
    remote_key: Option<String>,
    remote_store: Option<Arc<dyn ObjectStore>>,
    /// Lightweight per-SST in-memory score zone map & bloom filter (None for unindexed remote SSTs).
    score_zm: Option<Arc<SstScoreZoneMap>>,
    /// Pre-aggregated O(1) score rollup decoded from the optional `0xB3` `.tsst` metadata trailer.
    score_rollup: Option<Arc<SstScoreRollup>>,
    /// Optional 4,096-row columnar score projection granules decoded from the `0xB4` `.tsst` trailer.
    scol_granules: Vec<ScolGranuleMeta>,
    /// True when `scol_granules` are strictly non-decreasing in `min_tid`/`max_tid` (enables O(log G) seek).
    scol_tid_sorted: bool,
}

/// Exact live entity inventory counts across all `EvalLsmStore` namespaces (`TRA-377`).
/// Maintained incrementally on writes and compaction and cached off the `DbInner` read lock so
/// `/metrics`, `/api/v1/stats`, and SQL `STATS` remain O(1) even above 8 SSTs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvalInventoryCounts {
    pub scores: usize,
    pub datasets: usize,
    pub experiments: usize,
    pub checkpoints: usize,
    pub generations: usize,
    pub rl_signals: usize,
    pub memories: usize,
    pub sensor_frames: usize,
    pub plans: usize,
    pub media_assets: usize,
    pub computer_actions: usize,
    pub voice_sessions: usize,
    pub voice_turns: usize,
    pub media_tracks: usize,
    pub media_track_chunks: usize,
    pub materialized_views: usize,
}

impl EvalInventoryCounts {
    #[inline]
    fn slot_mut(&mut self, ns: LsmNamespace) -> Option<&mut usize> {
        match ns {
            LsmNamespace::Score => Some(&mut self.scores),
            LsmNamespace::Dataset => Some(&mut self.datasets),
            LsmNamespace::Experiment => Some(&mut self.experiments),
            LsmNamespace::Checkpoint => Some(&mut self.checkpoints),
            LsmNamespace::Generation => Some(&mut self.generations),
            LsmNamespace::RlSignal => Some(&mut self.rl_signals),
            LsmNamespace::Memory => Some(&mut self.memories),
            LsmNamespace::SensorFrame => Some(&mut self.sensor_frames),
            LsmNamespace::PlanGraph => Some(&mut self.plans),
            LsmNamespace::MediaAsset => Some(&mut self.media_assets),
            LsmNamespace::ComputerAction => Some(&mut self.computer_actions),
            LsmNamespace::MaterializedView => Some(&mut self.materialized_views),
            LsmNamespace::VoiceSession => Some(&mut self.voice_sessions),
            LsmNamespace::VoiceTurn => Some(&mut self.voice_turns),
            LsmNamespace::MediaTrack => Some(&mut self.media_tracks),
            LsmNamespace::MediaChunk => Some(&mut self.media_track_chunks),
            _ => None,
        }
    }

    #[inline]
    fn inc(&mut self, ns: LsmNamespace) {
        if let Some(s) = self.slot_mut(ns) {
            *s = s.saturating_add(1);
        }
    }

    #[inline]
    fn dec(&mut self, ns: LsmNamespace) {
        if let Some(s) = self.slot_mut(ns) {
            *s = s.saturating_sub(1);
        }
    }

    #[inline]
    fn ns_from_composite_key(k: &str) -> Option<LsmNamespace> {
        let prefix = k.split_once(':')?.0;
        let code: u8 = prefix.parse().ok()?;
        match code {
            1 => Some(LsmNamespace::Score),
            2 => Some(LsmNamespace::Dataset),
            3 => Some(LsmNamespace::Experiment),
            4 => Some(LsmNamespace::Checkpoint),
            5 => Some(LsmNamespace::Generation),
            6 => Some(LsmNamespace::RlSignal),
            7 => Some(LsmNamespace::Memory),
            8 => Some(LsmNamespace::SensorFrame),
            9 => Some(LsmNamespace::PlanGraph),
            10 => Some(LsmNamespace::MediaAsset),
            11 => Some(LsmNamespace::ComputerAction),
            12 => Some(LsmNamespace::MaterializedView),
            18 => Some(LsmNamespace::VoiceSession),
            19 => Some(LsmNamespace::VoiceTurn),
            20 => Some(LsmNamespace::MediaTrack),
            21 => Some(LsmNamespace::MediaChunk),
            _ => None,
        }
    }

    #[inline]
    fn inc_composite_key(&mut self, k: &str) {
        if let Some(ns) = Self::ns_from_composite_key(k) {
            self.inc(ns);
        }
    }
}

/// Owned snapshot of `EvalLsmStore` metadata allowing exact streaming K-way inventory counting
/// off the `DbInner::read()` lock, caching the result if no intervening mutation occurred.
/// Local `.tsst` handles are opened while the snapshot is taken (under the lock); only the
/// block reads run off the lock.
pub struct EvalInventorySnapshot {
    ssts: Vec<SstMeta>,
    /// One slot per entry of `ssts`: a handle on the local `.tsst`, or `None` when no local
    /// file could be opened (remote-only SSTs read through their object store). A compaction
    /// or publish can unlink a snapshotted file before the off-lock count reads it; the open
    /// handle keeps it readable, so `/metrics` does not fail with `NotFound` (`TRA-377`).
    files: Vec<Option<File>>,
    memtable_entries: Vec<(String, u64, bool)>,
    key_ring: Option<KeyRing>,
    expected_gen: u64,
    cache: Arc<RwLock<Option<(u64, EvalInventoryCounts)>>>,
    inventory_gen: Arc<AtomicU64>,
}

impl EvalInventorySnapshot {
    /// Stream keys across all SSTs (local & remote) + memtable in bounded O(#SSTs) RAM,
    /// resolve LWW versions without deserializing JSON payloads, and populate the cache if current.
    pub fn compute_and_cache(self) -> Result<EvalInventoryCounts> {
        use std::collections::{BinaryHeap, VecDeque};

        #[derive(Eq, PartialEq)]
        struct CountHeapItem {
            key: String,
            version_ns: u64,
            source_rank: usize,
            deleted: bool,
        }
        impl Ord for CountHeapItem {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                other
                    .key
                    .cmp(&self.key)
                    .then_with(|| self.version_ns.cmp(&other.version_ns))
                    .then_with(|| self.source_rank.cmp(&other.source_rank))
                    .then_with(|| self.deleted.cmp(&other.deleted))
            }
        }
        impl PartialOrd for CountHeapItem {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        struct SstKeyCursor {
            file: Option<File>,
            next_block: usize,
            legacy_loaded: bool,
            buf: VecDeque<(String, u64, bool)>,
        }

        let kr_ref = self.key_ring.as_ref();
        // Read through the handles opened under the lock (`TRA-377`). A `None` slot falls back
        // to the path-or-remote readers below.
        let mut cursors: Vec<SstKeyCursor> = self
            .files
            .into_iter()
            .map(|file| SstKeyCursor {
                file,
                next_block: 0,
                legacy_loaded: false,
                buf: VecDeque::new(),
            })
            .collect();

        let next_from_sst = |idx: usize,
                             cursors: &mut [SstKeyCursor],
                             ssts: &[SstMeta]|
         -> Result<Option<(String, u64, bool)>> {
            let cur = &mut cursors[idx];
            let sst = &ssts[idx];
            while cur.buf.is_empty() {
                if !sst.blocks.is_empty() {
                    if cur.next_block >= sst.blocks.len() {
                        return Ok(None);
                    }
                    let blk_idx = cur.next_block;
                    cur.next_block += 1;
                    let entries = if let Some(ref mut f) = cur.file {
                        read_sst_block_from_file(f, sst, blk_idx, kr_ref)?
                    } else {
                        read_sst_block(sst, blk_idx, kr_ref)?
                    };
                    for (k, e) in entries {
                        cur.buf.push_back((k, e.version_ns, e.deleted));
                    }
                } else if !cur.legacy_loaded {
                    cur.legacy_loaded = true;
                    let entries = if let Some(ref mut f) = cur.file {
                        read_legacy_sst_from_file(f, sst, kr_ref)?
                    } else {
                        read_sst_all(sst, kr_ref)?
                    };
                    for (k, e) in entries {
                        cur.buf.push_back((k, e.version_ns, e.deleted));
                    }
                } else {
                    return Ok(None);
                }
            }
            Ok(cur.buf.pop_front())
        };

        let mut mem_iter = self.memtable_entries.into_iter();
        let mut heap: BinaryHeap<CountHeapItem> = BinaryHeap::new();
        for idx in 0..self.ssts.len() {
            if let Some((k, v, del)) = next_from_sst(idx, &mut cursors, &self.ssts)? {
                heap.push(CountHeapItem {
                    key: k,
                    version_ns: v,
                    source_rank: idx,
                    deleted: del,
                });
            }
        }
        if let Some((k, v, del)) = mem_iter.next() {
            heap.push(CountHeapItem {
                key: k,
                version_ns: v,
                source_rank: usize::MAX,
                deleted: del,
            });
        }

        let mut counts = EvalInventoryCounts::default();
        let mut last_key: Option<String> = None;
        while let Some(top) = heap.pop() {
            if top.source_rank == usize::MAX {
                if let Some((k, v, del)) = mem_iter.next() {
                    heap.push(CountHeapItem {
                        key: k,
                        version_ns: v,
                        source_rank: usize::MAX,
                        deleted: del,
                    });
                }
            } else if let Some((k, v, del)) =
                next_from_sst(top.source_rank, &mut cursors, &self.ssts)?
            {
                heap.push(CountHeapItem {
                    key: k,
                    version_ns: v,
                    source_rank: top.source_rank,
                    deleted: del,
                });
            }
            if last_key.as_deref() == Some(top.key.as_str()) {
                continue;
            }
            last_key = Some(top.key.clone());
            if !top.deleted {
                counts.inc_composite_key(&top.key);
            }
        }
        if counts.media_tracks == 0 {
            counts.media_track_chunks = 0;
        }
        if self.inventory_gen.load(Ordering::Acquire) == self.expected_gen
            && let Ok(mut guard) = self.cache.write()
        {
            *guard = Some((self.expected_gen, counts));
        }
        Ok(counts)
    }
}

/// Accept bootstrap definitions and full role records without coercing a granted
/// role to its definition (which would discard table grants and exceptions).
pub trait RoleRecord {
    fn storage_record(&self, origin: crate::security::RoleOrigin) -> (&RoleDef, Vec<u8>);
}

impl RoleRecord for RoleDef {
    fn storage_record(&self, origin: crate::security::RoleOrigin) -> (&RoleDef, Vec<u8>) {
        (self, self.encode_bin_with_origin(origin))
    }
}

impl RoleRecord for GrantedRole {
    fn storage_record(&self, origin: crate::security::RoleOrigin) -> (&RoleDef, Vec<u8>) {
        (&self.definition, self.encode_bin_with_origin(origin))
    }
}

impl SstMeta {
    fn is_current_l1(&self, keep_tombstones: bool) -> bool {
        if !keep_tombstones && self.has_non_score_deletes {
            return false;
        }
        // Score tombstones are durable CDC watermarks, never purge candidates.
        if self.scol_granules.is_empty() {
            return self.score_zm.as_ref().is_some_and(|zm| zm.score_count == 0);
        }
        self.scol_granules.iter().all(|g| {
            g.flags
                & (SCOL_FLAG_ALL_RAW_TID_DASHED
                    | SCOL_FLAG_NO_RAW_TID
                    | SCOL_FLAG_HAS_RUN_RAW_TID_KINDS
                    | SCOL_FLAG_OTHER_RAW_TID)
                != 0
        })
    }
}

/// Build eval SST replacements in a private directory off the engine write lock,
/// then validate input identity and publish atomically under the write lock.
static ACTIVE_SST_GUARDS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(PathBuf, String), usize>>,
> = std::sync::OnceLock::new();

fn active_sst_guards() -> &'static std::sync::Mutex<HashMap<(PathBuf, String), usize>> {
    ACTIVE_SST_GUARDS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

struct ActiveSstGuard {
    key: (PathBuf, String),
}

impl ActiveSstGuard {
    fn new(dir: &Path, fname: &str) -> Self {
        let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let key = (canon_dir, fname.to_string());
        if let Ok(mut reg) = active_sst_guards().lock() {
            *reg.entry(key.clone()).or_insert(0) += 1;
        }
        Self { key }
    }
}

impl Drop for ActiveSstGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = active_sst_guards().lock()
            && let Some(cnt) = reg.get_mut(&self.key)
        {
            if *cnt <= 1 {
                reg.remove(&self.key);
            } else {
                *cnt -= 1;
            }
        }
    }
}

/// Return `true` if `fname` in `dir` is currently owned by an in-flight `.tsst` flush,
/// compaction rename, or pending-unlink cleanup in this process.
pub(crate) fn is_active_sst_guard(dir: &Path, fname: &str) -> bool {
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let Ok(reg) = active_sst_guards().lock() else {
        return false;
    };
    reg.get(&(canon_dir, fname.to_string())).is_some_and(|&n| n > 0)
}

pub(crate) struct EvalMerge {
    staging: PathBuf,
    // Runs are separated by unselected L1 ranges. The complete identity
    // list guards publication even when only part of the store participates.
    runs: Vec<Vec<SstMeta>>,
    snapshot: Vec<(u64, PathBuf, Option<String>)>,
    key_ring: Option<KeyRing>,
    keep_tombstones: bool,
    first_id: u64,
    outputs: Vec<SstMeta>,
    guards: Vec<ActiveSstGuard>,
    committed: bool,
}

impl EvalMerge {
    pub fn build(&mut self) -> Result<()> {
        self.build_cancellable(None)
    }

    pub fn build_cancellable(
        &mut self,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<()> {
        let check_shutdown = || -> Result<()> {
            if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            Ok(())
        };
        check_shutdown()?;
        fs::create_dir(&self.staging)?;
        for run in &self.runs {
            check_shutdown()?;
            self.outputs.extend(EvalLsmStore::build_local_ssts_cancellable(
                run,
                self.keep_tombstones,
                self.first_id + self.outputs.len() as u64,
                &self.staging,
                self.key_ring.as_ref(),
                shutdown_cancel,
            )?);
        }
        check_shutdown()?;
        Ok(())
    }

    pub fn current(&self, live: &EvalLsmStore) -> bool {
        self.first_id == live.next_sst_id
            && (self.keep_tombstones
                || (live.pending_remote.is_empty() && live.memtable.is_empty()))
            && self.snapshot.len() == live.ssts.len()
            && self
                .snapshot
                .iter()
                .zip(&live.ssts)
                .all(|((id, path, remote), s)| {
                    *id == s.id && path == &s.path && remote == &s.remote_key
                })
    }

    pub fn commit(&mut self, live: &mut EvalLsmStore) -> Result<usize> {
        // Carry forward live remote handles and every untouched local run.
        let retired: HashSet<u64> = self.runs.iter().flatten().map(|s| s.id).collect();
        let mut combined: Vec<_> = live
            .ssts
            .iter()
            .filter(|s| s.remote_key.is_some() || !retired.contains(&s.id))
            .cloned()
            .collect();
        // Guard every renamed output and retired input filename until `Drop` finishes unlinking
        // retired files so concurrent `VERIFY INTEGRITY` / scrub never sees a false orphan `.tsst`.
        for old in self.runs.iter().flatten() {
            if let Some(fname) = old.path.file_name().and_then(|n| n.to_str()) {
                self.guards.push(ActiveSstGuard::new(&live.dir, fname));
            }
        }
        // No file becomes visible via LSM_MANIFEST until all outputs
        // are present. WAL and active in-memory versions stay untouched.
        for output in &mut self.outputs {
            let fname_os = output.path.file_name().unwrap();
            if let Some(fname) = fname_os.to_str() {
                self.guards.push(ActiveSstGuard::new(&live.dir, fname));
            }
            let path = live.dir.join(fname_os);
            fs::rename(&output.path, &path)?;
            output.path = path;
            combined.push(output.clone());
        }
        let next = self.first_id + self.outputs.len() as u64;
        live.commit_manifest_with(&combined, next)?;
        self.committed = true;
        live.ssts = combined;
        live.next_sst_id = next;
        live.invalidate_score_cache();
        live.invalidate_inventory_cache();
        Ok(retired.len())
    }
}

impl Drop for EvalMerge {
    fn drop(&mut self) {
        if self.committed {
            for old in self.runs.iter().flatten() {
                let _ = fs::remove_file(&old.path);
            }
        }
        let _ = fs::remove_dir_all(&self.staging);
    }
}

/// Read snapshot restricted to the three namespaces that contribute linked search text.
/// Capture only mutable rows and immutable table descriptors. Data blocks are streamed
/// after the caller releases the database guard.
pub(crate) struct LinkedTextSnapshot {
    mem: BTreeMap<String, LsmEntry>,
    ssts: Vec<SstMeta>,
    keys: Option<KeyRing>,
}

impl EvalLsmStore {
    pub(crate) fn linked_text_snapshot(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> Result<LinkedTextSnapshot> {
        let prefixes = [
            LsmNamespace::MediaAsset,
            LsmNamespace::ComputerAction,
            LsmNamespace::VoiceTurn,
            LsmNamespace::MediaTrack,
            LsmNamespace::MediaChunk,
        ]
        .map(|ns| Self::composite_key(ns, ""));
        let mut mem = BTreeMap::new();
        for prefix in &prefixes {
            for (k, v) in self
                .memtable
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(prefix))
            {
                qctx.reserve_memory(128 + k.len() + v.payload.len())?;
                mem.insert(k.clone(), v.clone());
            }
        }
        let mut ssts = Vec::new();
        for sst in &self.ssts {
            if !prefixes
                .iter()
                .any(|prefix| sst_key_range_overlaps_prefix(sst, prefix))
            {
                continue;
            }
            qctx.reserve_memory(
                std::mem::size_of::<SstMeta>()
                    + sst.blocks.len() * std::mem::size_of::<SstBlockMeta>()
                    + sst.scol_granules.len() * std::mem::size_of::<ScolGranuleMeta>(),
            )?;
            ssts.push(sst.clone());
        }
        Ok(LinkedTextSnapshot {
            mem,
            ssts,
            keys: self.key_ring.clone(),
        })
    }
}

impl LinkedTextSnapshot {
    pub(crate) fn visit(
        &self,
        ns: LsmNamespace,
        qctx: &crate::query::executor::QueryExecutionContext,
        mut consume: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.visit_with_key(ns, qctx, |_, payload| consume(payload))
    }

    pub(crate) fn visit_with_key(
        &self,
        ns: LsmNamespace,
        qctx: &crate::query::executor::QueryExecutionContext,
        consume: impl FnMut(&str, &[u8]) -> Result<()>,
    ) -> Result<()> {
        visit_linked_rows_budgeted(&self.mem, &self.ssts, self.keys.as_ref(), ns, qctx, consume)
    }
}

/// Budgeted merge-and-visit of one namespace over a captured memtable slice and `.tsst`
/// descriptors: `.tsst` blocks are streamed off-lock, `qctx.check()` runs per row and every
/// merged row is charged to `qctx` while it is held (not while a replicated log entry is
/// applied). Shared by [`LinkedTextSnapshot`] and
/// [`EvalLsmLinkedSnapshot`] (`TRA-337`).
fn visit_linked_rows_budgeted(
    mem: &BTreeMap<String, LsmEntry>,
    ssts: &[SstMeta],
    keys: Option<&KeyRing>,
    ns: LsmNamespace,
    qctx: &crate::query::executor::QueryExecutionContext,
    mut consume: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    let prefix = EvalLsmStore::composite_key(ns, "");
    let mut rows = BTreeMap::<String, LsmEntry>::new();
    let mut reserved = 0usize;
    // While a replicated log entry is applied, merged rows are not charged, like the snapshot
    // they come from (`EvalLsmStore::linked_search_text_snapshot`): one node's memory budget
    // must not fail a committed entry on some replicas only (`TRA-337`).
    let charge_rows = !(crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some());
    // Release the merge reservation on every path, so a caller that retries after a
    // concurrent `.tsst` unlink (or fails on its budget) is not left charged (`TRA-337`).
    let result = (|| -> Result<()> {
        let mut merge = |k: String, v: LsmEntry| {
            qctx.check()?;
            if k.starts_with(&prefix)
                && rows
                    .get(&k)
                    .is_none_or(|prior| prior.version_ns <= v.version_ns)
            {
                let bytes = 128 + k.len() + v.payload.len();
                if charge_rows {
                    qctx.reserve_memory(bytes)?;
                    reserved += bytes;
                }
                let klen = k.len();
                if let Some(old) = rows.insert(k, v)
                    && charge_rows
                {
                    let bytes = 128 + klen + old.payload.len();
                    qctx.release_memory(bytes);
                    reserved -= bytes;
                }
            }
            Ok(true)
        };
        for sst in ssts {
            qctx.check()?;
            if sst_key_range_overlaps_prefix(sst, &prefix) {
                visit_sst_prefix_streaming(sst, &prefix, keys, &mut merge)?;
            }
        }
        for (k, v) in mem
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            merge(k.clone(), v.clone())?;
        }
        for (key, row) in &rows {
            qctx.check()?;
            if !row.deleted {
                consume(key, &row.payload)?;
            }
        }
        Ok(())
    })();
    qctx.release_memory(reserved);
    result
}

impl EvalLsmStore {
    /// Budgeted snapshot for text search (`WHERE MATCHES`, `BM25_SCORE`, `search_fulltext`,
    /// `search_hybrid`). Built by [`Self::linked_text_snapshot`], so every cloned memtable entry
    /// and `.tsst` descriptor is charged to `qctx`, and only the linked-text namespaces
    /// (`MediaAsset`, `ComputerAction`, `VoiceTurn`, `MediaTrack`, `MediaChunk`) and the `.tsst`
    /// files that overlap them are cloned under the caller's `DbInner` guard (`TRA-337`). Read
    /// it with the `visit_*_budgeted` methods of [`EvalLsmLinkedSnapshot`].
    ///
    /// While a replicated log entry is applied, the snapshot is taken uncharged, as before
    /// `TRA-337`, so a committed entry that reads linked text applies the same way on every
    /// replica and build instead of failing on one node's memory budget.
    pub(crate) fn linked_search_text_snapshot(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> Result<EvalLsmLinkedSnapshot> {
        if crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
        {
            return Ok(self.snapshot_linked_text_reader());
        }
        let snap = self.linked_text_snapshot(qctx)?;
        Ok(EvalLsmLinkedSnapshot {
            memtable: snap.mem,
            ssts: snap.ssts,
            key_ring: snap.keys,
        })
    }
}

/// Dedicated LSM-Tree engine for mutable agent evaluation entities.
/// Lightweight lock-free reader snapshot of `EvalLsmStore` for off-lock scans of linked
/// text/media/checkpoint/sensor namespaces (`MediaAsset`, `ComputerAction`, `VoiceTurn`,
/// `MediaTrack`, `MediaChunk`, `Checkpoint`, `SensorFrame`). Created without disk I/O while
/// holding `DbInner`'s lock: it clones the SST metadata list and every memtable entry in those
/// namespaces, so its cost grows with those memtable entries. Callers then scan the `.tsst`
/// files off-lock.
pub struct EvalLsmLinkedSnapshot {
    memtable: BTreeMap<String, LsmEntry>,
    ssts: Vec<SstMeta>,
    key_ring: Option<KeyRing>,
}

impl EvalLsmLinkedSnapshot {
    /// Approximate heap bytes of the memtable entries cloned into this snapshot (key, payload
    /// and a fixed per-entry overhead), so a query can charge the clone to its memory budget.
    pub fn memtable_bytes(&self) -> usize {
        self.memtable
            .iter()
            .map(|(k, e)| k.len().saturating_add(e.payload.len()).saturating_add(64))
            .fold(0usize, usize::saturating_add)
    }

    fn merged_prefix(&self, full_prefix: String) -> Result<BTreeMap<String, LsmEntry>> {
        let mut merged: BTreeMap<String, LsmEntry> = BTreeMap::new();
        for sst in &self.ssts {
            if !sst.max_key.is_empty() && sst.max_key < full_prefix {
                continue;
            }
            if !sst.min_key.is_empty()
                && !sst.min_key.starts_with(&full_prefix)
                && sst.min_key > full_prefix
            {
                continue;
            }
            for (k, entry) in read_sst_prefix(sst, &full_prefix, self.key_ring.as_ref())? {
                if k.starts_with(&full_prefix) {
                    match merged.get(&k) {
                        Some(curr) if curr.version_ns > entry.version_ns => {}
                        _ => {
                            merged.insert(k, entry);
                        }
                    }
                }
            }
        }
        for (k, entry) in self.memtable.range(full_prefix.clone()..) {
            if !k.starts_with(&full_prefix) {
                break;
            }
            match merged.get(k) {
                Some(curr) if curr.version_ns > entry.version_ns => {}
                _ => {
                    merged.insert(k.clone(), entry.clone());
                }
            }
        }
        Ok(merged)
    }

    fn scan_prefix(&self, ns: LsmNamespace, key_prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let merged = self.merged_prefix(EvalLsmStore::composite_key(ns, key_prefix))?;
        let ns_strip = format!("{}:", ns as u8);
        Ok(merged
            .into_iter()
            .filter(|(_, e)| !e.deleted)
            .map(|(k, e)| (k.strip_prefix(&ns_strip).unwrap_or(&k).to_string(), e.payload))
            .collect())
    }

    fn scan_media_chunk_rows(&self, track_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let prefix = format!("{track_id}:");
        let mut rows = self.scan_prefix(LsmNamespace::MediaChunk, &prefix)?;
        rows.retain(|(k, _)| {
            k.strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.len() == 10 && rest.bytes().all(|b| b.is_ascii_digit()))
        });
        Ok(rows)
    }

    pub fn all_media_assets(&self) -> Result<Vec<MediaAsset>> {
        let rows = self.scan_prefix(LsmNamespace::MediaAsset, "")?;
        rows.into_iter()
            .map(|(_, b)| MediaAsset::decode_bin(&b))
            .collect()
    }

    pub fn all_computer_actions(&self) -> Result<Vec<ComputerAction>> {
        let rows = self.scan_prefix(LsmNamespace::ComputerAction, "")?;
        rows.into_iter()
            .map(|(_, b)| ComputerAction::decode_bin(&b))
            .collect()
    }

    pub fn all_voice_turns(&self) -> Result<Vec<VoiceTurn>> {
        let rows = self.scan_prefix(LsmNamespace::VoiceTurn, "")?;
        rows.into_iter()
            .map(|(_, b)| VoiceTurn::decode_bin(&b))
            .collect()
    }

    pub fn all_media_tracks(&self) -> Result<Vec<MediaTrack>> {
        let rows = self.scan_prefix(LsmNamespace::MediaTrack, "")?;
        let mut tracks = Vec::with_capacity(rows.len());
        for (_, b) in rows {
            let mut t = MediaTrack::decode_bin(&b)?;
            let crows = self.scan_media_chunk_rows(&t.track_id)?;
            let mut chunks = Vec::with_capacity(crows.len());
            for (_, cb) in crows {
                chunks.push(MediaChunkRef::decode_bin(&cb)?);
            }
            chunks.sort_by_key(|c| (c.start_ms, c.end_ms, c.chunk_index));
            t.chunks = chunks;
            tracks.push(t);
        }
        Ok(tracks)
    }

    pub(crate) fn all_checkpoints(&self) -> Result<Vec<ReplayCheckpoint>> {
        let rows = self.scan_prefix(LsmNamespace::Checkpoint, "")?;
        rows.into_iter()
            .map(|(_, b)| ReplayCheckpoint::decode_bin(&b))
            .collect()
    }

    pub(crate) fn all_sensor_frames(&self) -> Result<Vec<SensorFrame>> {
        let rows = self.scan_prefix(LsmNamespace::SensorFrame, "")?;
        rows.into_iter()
            .map(|(_, b)| SensorFrame::decode_bin(&b))
            .collect()
    }
}

/// Budgeted streaming readers used by text search (`TRA-337`). Unlike the `all_*` methods,
/// which merge and decode a whole namespace before the caller sees a row, these stream the
/// `.tsst` blocks, run `qctx.check()` per row and charge each merged row to `qctx` while it
/// is held; the callback charges whatever it keeps.
impl EvalLsmLinkedSnapshot {
    fn visit_with_key_budgeted(
        &self,
        ns: LsmNamespace,
        qctx: &crate::query::executor::QueryExecutionContext,
        consume: impl FnMut(&str, &[u8]) -> Result<()>,
    ) -> Result<()> {
        visit_linked_rows_budgeted(
            &self.memtable,
            &self.ssts,
            self.key_ring.as_ref(),
            ns,
            qctx,
            consume,
        )
    }

    pub(crate) fn visit_media_assets_budgeted(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
        mut f: impl FnMut(MediaAsset) -> Result<()>,
    ) -> Result<()> {
        self.visit_with_key_budgeted(LsmNamespace::MediaAsset, qctx, |_, payload| {
            f(MediaAsset::decode_bin(payload)?)
        })
    }

    pub(crate) fn visit_computer_actions_budgeted(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
        mut f: impl FnMut(ComputerAction) -> Result<()>,
    ) -> Result<()> {
        self.visit_with_key_budgeted(LsmNamespace::ComputerAction, qctx, |_, payload| {
            f(ComputerAction::decode_bin(payload)?)
        })
    }

    pub(crate) fn visit_voice_turns_budgeted(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
        mut f: impl FnMut(VoiceTurn) -> Result<()>,
    ) -> Result<()> {
        self.visit_with_key_budgeted(LsmNamespace::VoiceTurn, qctx, |_, payload| {
            f(VoiceTurn::decode_bin(payload)?)
        })
    }

    /// Budgeted form of [`Self::all_media_tracks`]: each live track is passed to `f`, in track
    /// key order, with its chunk rows attached in `(start_ms, end_ms, chunk_index)` order. The
    /// decoded chunk rows are charged to `qctx` until every track has been visited.
    pub(crate) fn visit_media_tracks_budgeted(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
        mut f: impl FnMut(MediaTrack) -> Result<()>,
    ) -> Result<()> {
        let chunk_ns = EvalLsmStore::composite_key(LsmNamespace::MediaChunk, "");
        let mut chunks: HashMap<String, Vec<MediaChunkRef>> = HashMap::new();
        let mut held = 0usize;
        let result = (|| -> Result<()> {
            self.visit_with_key_budgeted(LsmNamespace::MediaChunk, qctx, |key, payload| {
                // Chunk rows are keyed `<track_id>:<10-digit index>`, exactly the rows
                // `scan_media_chunk_rows` attaches to a track.
                let Some((track_id, idx)) = key
                    .strip_prefix(chunk_ns.as_str())
                    .and_then(|rest| rest.rsplit_once(':'))
                else {
                    return Ok(());
                };
                if idx.len() != 10 || !idx.bytes().all(|b| b.is_ascii_digit()) {
                    return Ok(());
                }
                let bytes = 128 + key.len() + payload.len();
                qctx.reserve_memory(bytes)?;
                held += bytes;
                chunks
                    .entry(track_id.to_string())
                    .or_default()
                    .push(MediaChunkRef::decode_bin(payload)?);
                Ok(())
            })?;
            self.visit_with_key_budgeted(LsmNamespace::MediaTrack, qctx, |_, payload| {
                let mut track = MediaTrack::decode_bin(payload)?;
                let mut track_chunks = chunks.remove(&track.track_id).unwrap_or_default();
                track_chunks.sort_by_key(|c| (c.start_ms, c.end_ms, c.chunk_index));
                track.chunks = track_chunks;
                f(track)
            })
        })();
        qctx.release_memory(held);
        result
    }
}

#[allow(clippy::large_enum_variant)]
enum LiveUserTableState {
    Live(LiveUserTable),
    Deleted(u64),
}

struct CachedUserTable {
    state: LiveUserTableState,
    dirty: bool,
}

static POLICY_DECODE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Total calls to `RlsPolicy::decode_bin` performed by `EvalLsmStore` policy scans.
#[cfg(test)]
pub(crate) fn eval_lsm_policy_decode_count() -> u64 {
    POLICY_DECODE_COUNT.load(Ordering::Relaxed)
}

#[cfg(test)]
thread_local! {
    static SST_BLOCK_READ_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static ROLE_DECODE_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[inline]
fn inc_sst_block_read_count() {
    SST_BLOCK_READ_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(test)]
#[inline]
fn inc_role_decode_count() {
    ROLE_DECODE_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Total `.tsst` block decodes performed on the current thread by `EvalLsmStore`.
#[cfg(test)]
pub(crate) fn eval_lsm_sst_block_read_count() -> u64 {
    SST_BLOCK_READ_COUNT.with(|c| c.get())
}

/// Total calls to `RoleDef::decode_bin_with_origin` performed on the current thread by `EvalLsmStore`.
#[cfg(test)]
pub(crate) fn eval_lsm_role_decode_count() -> u64 {
    ROLE_DECODE_COUNT.with(|c| c.get())
}

#[derive(Default)]
struct PolicyRoleIndex {
    /// Lowercase policy name -> `(version_ns, Option<RlsPolicy>)`.
    /// Tombstones are retained as `None` with their `version_ns` so an older out-of-order
    /// write arriving after a newer delete never resurrects a deleted policy in memory.
    by_name: HashMap<String, (u64, Option<RlsPolicy>)>,
    /// Lowercase role name -> lowercase policy names owned by that role.
    by_role: HashMap<String, Vec<String>>,
    /// Number of live (non-tombstone) policies currently indexed.
    live_count: usize,
}

impl PolicyRoleIndex {
    fn upsert(&mut self, key_low: String, version_ns: u64, policy: RlsPolicy) {
        if let Some((old_ver, old_pol_opt)) = self.by_name.get(&key_low) {
            if version_ns < *old_ver {
                return;
            }
            let new_role = policy.role_name.to_ascii_lowercase();
            match old_pol_opt {
                Some(old_pol) => {
                    let old_role = old_pol.role_name.to_ascii_lowercase();
                    if old_role != new_role {
                        if let Some(list) = self.by_role.get_mut(&old_role) {
                            list.retain(|k| k != &key_low);
                            if list.is_empty() {
                                self.by_role.remove(&old_role);
                            }
                        }
                        self.by_role.entry(new_role).or_default().push(key_low.clone());
                    }
                }
                None => {
                    self.by_role.entry(new_role).or_default().push(key_low.clone());
                    self.live_count += 1;
                }
            }
            self.by_name.insert(key_low, (version_ns, Some(policy)));
        } else {
            let role_low = policy.role_name.to_ascii_lowercase();
            self.by_role
                .entry(role_low)
                .or_default()
                .push(key_low.clone());
            self.by_name.insert(key_low, (version_ns, Some(policy)));
            self.live_count += 1;
        }
    }

    fn remove(&mut self, key_low: &str, version_ns: u64) {
        if let Some((old_ver, old_pol_opt)) = self.by_name.get(key_low) {
            if version_ns < *old_ver {
                return;
            }
            if let Some(old_pol) = old_pol_opt {
                let role_low = old_pol.role_name.to_ascii_lowercase();
                if let Some(list) = self.by_role.get_mut(&role_low) {
                    list.retain(|k| k != key_low);
                    if list.is_empty() {
                        self.by_role.remove(&role_low);
                    }
                }
                self.live_count = self.live_count.saturating_sub(1);
            }
            self.by_name.insert(key_low.to_string(), (version_ns, None));
        } else {
            self.by_name.insert(key_low.to_string(), (version_ns, None));
        }
    }

    fn policies_for_role(&self, role_low: &str) -> Vec<RlsPolicy> {
        let Some(names) = self.by_role.get(role_low) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Some((_, Some(pol))) = self.by_name.get(name) {
                out.push(pol.clone());
            }
        }
        out
    }
}

#[derive(Default)]
struct RoleIndex {
    /// Lowercase role name -> `(version_ns, Option<(GrantedRole, RoleOrigin)>)`.
    /// Tombstones are retained as `None` with their `version_ns` so an older out-of-order
    /// write arriving after a newer delete never resurrects a deleted role in memory.
    by_name: HashMap<String, (u64, Option<(GrantedRole, crate::security::RoleOrigin)>)>,
}

impl RoleIndex {
    fn upsert(
        &mut self,
        key_low: String,
        version_ns: u64,
        role: GrantedRole,
        origin: crate::security::RoleOrigin,
    ) {
        if let Some((old_ver, _)) = self.by_name.get(&key_low)
            && version_ns < *old_ver
        {
            return;
        }
        self.by_name.insert(key_low, (version_ns, Some((role, origin))));
    }

    fn remove(&mut self, key_low: &str, version_ns: u64) {
        if let Some((old_ver, _)) = self.by_name.get(key_low)
            && version_ns < *old_ver
        {
            return;
        }
        self.by_name.insert(key_low.to_string(), (version_ns, None));
    }

    fn get(&self, key_low: &str) -> Option<(GrantedRole, crate::security::RoleOrigin)> {
        match self.by_name.get(key_low) {
            Some((_, Some(entry))) => Some(entry.clone()),
            _ => None,
        }
    }

    fn all_with_origin(&self) -> Vec<(GrantedRole, crate::security::RoleOrigin)> {
        let mut items: Vec<(&str, &(GrantedRole, crate::security::RoleOrigin))> = self
            .by_name
            .iter()
            .filter_map(|(k, (_, entry))| entry.as_ref().map(|e| (k.as_str(), e)))
            .collect();
        items.sort_unstable_by_key(|(a, _)| *a);
        items.into_iter().map(|(_, e)| e.clone()).collect()
    }
}

pub struct EvalLsmStore {
    dir: PathBuf,
    /// Set on stores that back a Multi-Raft group. A lagging peer can still hold a deleted key
    /// after local SST compaction, so keep delete markers for its next snapshot (`TRA-15`).
    pub(crate) retain_raft_tombstones: bool,
    memtable: BTreeMap<String, LsmEntry>,
    memtable_bytes: usize,
    flush_threshold_bytes: usize,
    ssts: Vec<SstMeta>,
    next_sst_id: u64,
    /// O(1) cache of appended chunk counts per `track_id` to eliminate O(N^2) MediaTrack rewrites.
    media_chunk_counts: HashMap<String, u32>,
    /// Live in-memory relational `UserTable` overlay so row-delta mutations never deserialize or
    /// re-encode whole tables on every statement; whole-table snapshots materialize on flush/export.
    /// Ordered by lowercase table name so paged keyed-snapshot scans stay strictly bounded.
    user_tables: BTreeMap<String, CachedUserTable>,
    key_ring: Option<KeyRing>,
    /// Pending remote SSTs recorded in LSM_MANIFEST before an ObjectStore is attached.
    pending_remote: Vec<ManifestEvalSstEntry>,
    /// Plaintext remote `.tsst` objects that `upgrade_to_tde_key_ring` replaced with sealed
    /// copies under new keys. Deleted by `delete_tde_retired_remote_ssts` once the caller's whole
    /// upgrade succeeded, or forgotten by `keep_tde_retired_remote_ssts` after a failure.
    tde_retired_remote: Vec<(Arc<dyn ObjectStore>, String)>,
    /// Keys of replaced plaintext remote `.tsst` objects that are kept until the caller's whole
    /// TDE upgrade has finished. `LSM_MANIFEST` records them as `held_remote_sst=` lines, which
    /// earlier releases ignore, in the same commit that names the sealed copies. A key loaded at
    /// open means an upgrade stopped after that commit and before it finished; such keys are
    /// reported and kept, never deleted automatically, because a backup taken before the upgrade
    /// may still name the objects.
    held_remote_deletes: Vec<String>,
    /// Replaced plaintext remote `.tsst` object keys whose deletion started but is not confirmed.
    /// `LSM_MANIFEST` records them as `retired_remote_sst=` lines, which earlier releases ignore,
    /// so `delete_pending_remote_objects` can finish the deletes after a crash.
    pending_remote_deletes: Vec<String>,
    /// Lazily-populated bounded hot score index shared across concurrent readers via `Arc`.
    hot_score_cache: RwLock<Option<Arc<ScoreHotIndex>>>,
    /// Lazily-populated per-role RBAC index for O(1) zero-disk-I/O role lookup per query.
    role_index: RwLock<Option<RoleIndex>>,
    /// Lazily-populated per-role RLS policy index for O(1) policy lookup per tenant query.
    policy_index: RwLock<Option<PolicyRoleIndex>>,
    /// Lazily-populated O(1) secondary index mapping `session_id -> { "{trace_hex}:{session_id}" }`
    /// so voice session authorization avoids full-namespace scans and record decoding.
    voice_session_index: RwLock<Option<HashMap<String, BTreeSet<String>>>>,
    /// Generation-guarded exact entity inventory counts across all namespaces (`TRA-377`).
    inventory_cache: Arc<RwLock<Option<(u64, EvalInventoryCounts)>>>,
    inventory_gen: Arc<AtomicU64>,
    /// Multi-Raft shard ownership metadata for shared databases.
    shard_ownership: ShardKeyOwnership,
}

impl EvalLsmStore {
    pub fn open(dir: impl AsRef<Path>, flush_threshold_bytes: usize) -> Result<Self> {
        Self::open_with_keyring(dir, flush_threshold_bytes, None)
    }

    pub fn open_with_encryption(
        dir: impl AsRef<Path>,
        flush_threshold_bytes: usize,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_with_keyring(dir, flush_threshold_bytes, KeyRing::from_optional_key(encryption_key))
    }

    pub fn open_with_keyring(
        dir: impl AsRef<Path>,
        flush_threshold_bytes: usize,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::open_with_keyring_mode(dir, flush_threshold_bytes, key_ring, false)
    }

    pub(crate) fn open_with_keyring_mode(
        dir: impl AsRef<Path>,
        flush_threshold_bytes: usize,
        key_ring: Option<KeyRing>,
        read_only: bool,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut ssts = Vec::new();
        let mut pending_remote = Vec::new();
        let mut pending_remote_deletes: Vec<String> = Vec::new();
        let mut held_remote_deletes: Vec<String> = Vec::new();
        let mut shared_raft_store = false;
        let mut next_sst_id = 1u64;
        let mut manifest_has_checksum = false;
        let mut tracked_fnames: HashSet<String> = HashSet::new();
        let manifest = dir.join("LSM_MANIFEST");
        if manifest.exists() {
            let text = fs::read_to_string(&manifest).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt LSM_MANIFEST at '{}': {e}; restore from backup or inspect .tsst files before restarting",
                    manifest.display()
                ))
            })?;
            let parsed = parse_lsm_manifest_strict(&text)?;
            next_sst_id = parsed.next_sst_id;
            pending_remote = parsed.pending_remote;
            pending_remote_deletes = parsed.pending_remote_deletes;
            held_remote_deletes = parsed.held_remote_deletes;
            shared_raft_store = parsed.shared_raft_store;
            manifest_has_checksum = parsed.has_valid_checksum;
            for r in &pending_remote {
                tracked_fnames.insert(r.filename.clone());
            }
            for (id, level, fname) in parsed.local_ssts {
                tracked_fnames.insert(fname.clone());
                let path = dir.join(&fname);
                if !path.exists() {
                    return Err(DbError::Corruption(format!(
                        "missing SSTable referenced in LSM_MANIFEST: {:?}",
                        path
                    )));
                }
                let active_kr = key_ring.as_ref().filter(|k| k.has_master_key());
                let meta = read_sst_meta(id, level, &path, active_kr)?;
                // Fail fast on open if key mismatch or plaintext downgrade on any existing SST!
                if !meta.blocks.is_empty() {
                    let _ = read_sst_block(&meta, 0, active_kr)?;
                } else if active_kr.is_some() {
                    return Err(DbError::Corruption(format!(
                        "legacy plaintext .tsst {:?} rejected while encryption key_ring is configured",
                        path
                    )));
                }
                next_sst_id = next_sst_id.max(id + 1);
                ssts.push(meta);
            }
            if !manifest_has_checksum {
                let max_disk_sst_id = max_sst_id_on_disk(&dir);
                if ssts.is_empty() && pending_remote.is_empty() && max_disk_sst_id > 0 {
                    return Err(DbError::Corruption(format!(
                        "corrupt truncated LSM_MANIFEST at '{}': lists no SSTables while .tsst files exist on disk (max id {max_disk_sst_id}); restore from backup or inspect .tsst files before restarting",
                        manifest.display()
                    )));
                }
                next_sst_id = next_sst_id.max(max_disk_sst_id.saturating_add(1));
            }
        } else {
            let max_disk_sst_id = max_sst_id_on_disk(&dir);
            if max_disk_sst_id > 0 {
                next_sst_id = next_sst_id.max(max_disk_sst_id.saturating_add(1));
            }
        }
        // Reclaim crash-leftover retired/staged `.tsst`, `.tmp`, and staging directories once a
        // checksum-verified `LSM_MANIFEST` and every referenced SST opened cleanly.
        if !read_only && manifest_has_checksum {
            sweep_lsm_crash_leftovers(&dir, &tracked_fnames);
        }
        // A key whose delete has started is no longer held.
        held_remote_deletes.retain(|k| !pending_remote_deletes.contains(k));

        let initial_inventory = if ssts.is_empty() && pending_remote.is_empty() {
            Some((0u64, EvalInventoryCounts::default()))
        } else {
            None
        };
        Ok(Self {
            dir,
            retain_raft_tombstones: false,
            memtable: BTreeMap::new(),
            memtable_bytes: 0,
            flush_threshold_bytes: flush_threshold_bytes.max(32 * 1024),
            ssts,
            next_sst_id,
            media_chunk_counts: HashMap::new(),
            user_tables: BTreeMap::new(),
            key_ring,
            pending_remote,
            tde_retired_remote: Vec::new(),
            held_remote_deletes,
            pending_remote_deletes,
            hot_score_cache: RwLock::new(None),
            role_index: RwLock::new(None),
            policy_index: RwLock::new(None),
            voice_session_index: RwLock::new(None),
            inventory_cache: Arc::new(RwLock::new(initial_inventory)),
            inventory_gen: Arc::new(AtomicU64::new(0)),
            shard_ownership: ShardKeyOwnership {
                configured_shared: shared_raft_store,
                ..ShardKeyOwnership::default()
            },
        })
    }

    pub(crate) fn register_raft_shard(
        &mut self,
        shard_id: u32,
        owned_keys: &HashSet<String>,
        shared_db: bool,
    ) -> Result<()> {
        let was_shared = self.shard_ownership.is_shared();
        self.retain_raft_tombstones = true;
        self.shard_ownership
            .register_shard(shard_id, owned_keys, shared_db);
        if self.shard_ownership.is_shared() != was_shared {
            self.commit_manifest_with(&self.ssts, self.next_sst_id)?;
        }
        Ok(())
    }

    pub(crate) fn pre_register_raft_shards(&mut self, shard_ids: &[u32]) -> Result<()> {
        let was_shared = self.shard_ownership.is_shared();
        self.shard_ownership.pre_register_shards(shard_ids);
        if self.shard_ownership.is_shared() != was_shared {
            self.commit_manifest_with(&self.ssts, self.next_sst_id)?;
        }
        Ok(())
    }

    pub(crate) fn set_shared_raft_store(&mut self, shared: bool) -> Result<()> {
        let was_shared = self.shard_ownership.is_shared();
        self.shard_ownership.set_configured_shared(shared);
        if self.shard_ownership.is_shared() != was_shared {
            self.commit_manifest_with(&self.ssts, self.next_sst_id)?;
        }
        Ok(())
    }

    pub(crate) fn unregister_raft_shard(&mut self, shard_id: u32) -> Result<()> {
        let was_shared = self.shard_ownership.is_shared();
        self.shard_ownership.unregister_shard(shard_id);
        if self.shard_ownership.is_shared() != was_shared {
            self.commit_manifest_with(&self.ssts, self.next_sst_id)?;
        }
        Ok(())
    }

    pub(crate) fn rollback_raft_shard_keys(&mut self, shard_id: u32, keys: &[String]) {
        self.shard_ownership.rollback_keys(shard_id, keys);
    }

    pub(crate) fn replace_raft_shard_keys(&mut self, shard_id: u32, owned_keys: &HashSet<String>) {
        self.shard_ownership.replace_shard_keys(shard_id, owned_keys);
    }

    pub(crate) fn is_shared_raft_store(&self) -> bool {
        self.shard_ownership.is_shared()
    }

    pub(crate) fn is_key_reconcilable_by_shard(&self, shard_id: u32, composite_key: &str) -> bool {
        self.shard_ownership
            .is_reconcilable_by_shard(shard_id, composite_key)
    }

    pub(crate) fn next_sst_id(&self) -> u64 {
        self.next_sst_id
    }

    /// Read-only inspection of `candidate_keys` returning composite keys that no longer exist in
    /// `eval_lsm`, plus tombstoned keys when `prune_tombstones` is `true`. Intended to run under
    /// a short-lived read lock in bounded batches rather than holding the global DB write lock.
    pub(crate) fn find_prunable_raft_shard_keys(
        &self,
        candidate_keys: &[String],
        prune_tombstones: bool,
    ) -> Result<Vec<String>> {
        let mut to_remove = Vec::new();
        for ck in candidate_keys {
            let Some((ns_s, key)) = ck.split_once(':') else {
                to_remove.push(ck.clone());
                continue;
            };
            let Some(ns) = ns_s.parse::<u8>().ok().and_then(LsmNamespace::from_u8) else {
                to_remove.push(ck.clone());
                continue;
            };
            match self.get_exact_revision(ns, key)? {
                None => to_remove.push(ck.clone()),
                Some(entry) if entry.deleted && prune_tombstones => to_remove.push(ck.clone()),
                Some(_) => {}
            }
        }
        Ok(to_remove)
    }

    /// Pure in-memory removal of already-identified pruned keys from `shard_ownership`.
    pub(crate) fn remove_raft_shard_keys(&mut self, shard_id: u32, keys: &[String]) {
        self.shard_ownership.rollback_keys(shard_id, keys);
    }

    #[inline]
    fn invalidate_score_cache(&mut self) {
        if let Ok(slot) = self.hot_score_cache.get_mut() {
            *slot = None;
        }
    }

    #[inline]
    fn invalidate_role_index(&mut self) {
        if let Ok(slot) = self.role_index.get_mut() {
            *slot = None;
        }
    }

    #[inline]
    fn invalidate_policy_index(&mut self) {
        if let Ok(slot) = self.policy_index.get_mut() {
            *slot = None;
        }
    }

    #[inline]
    pub(crate) fn invalidate_inventory_cache(&mut self) {
        self.invalidate_role_index();
        self.invalidate_policy_index();
        self.inventory_gen.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut slot) = self.inventory_cache.write() {
            *slot = None;
        }
        if let Ok(slot) = self.voice_session_index.get_mut() {
            *slot = None;
        }
    }

    #[inline]
    fn voice_session_id_from_raw_key(raw_key: &str) -> Option<&str> {
        raw_key
            .split_once(':')
            .map(|(_, sid)| sid)
            .filter(|sid| !sid.is_empty())
    }

    #[inline]
    fn update_voice_session_index_on_put(&mut self, raw_key: &str) {
        let Some(sid) = Self::voice_session_id_from_raw_key(raw_key) else {
            return;
        };
        if let Ok(Some(map)) = self.voice_session_index.get_mut().map(Option::as_mut) {
            map.entry(sid.to_string())
                .or_default()
                .insert(raw_key.to_string());
        }
    }

    /// Return O(1) cached exact inventory counts if warm and up to date with `inventory_gen`.
    pub fn cached_inventory_counts(&self) -> Option<EvalInventoryCounts> {
        let cur_gen = self.inventory_gen.load(Ordering::Acquire);
        let guard = self.inventory_cache.read().ok()?;
        let (cached_gen, counts) = (*guard)?;
        if cached_gen == cur_gen {
            Some(counts)
        } else {
            None
        }
    }

    /// Snapshot metadata needed to compute exact `EvalInventoryCounts` off the `DbInner::read()`
    /// lock (only called on cache miss, e.g. first scrape after restart). Call it while holding
    /// the lock: it opens a handle on every local `.tsst` (one `open` per SST, no data reads), so
    /// a compaction or publish that unlinks a file afterwards cannot fail the count (`TRA-377`).
    pub fn snapshot_for_inventory_counts(&self) -> EvalInventorySnapshot {
        let expected_gen = self.inventory_gen.load(Ordering::Acquire);
        let memtable_entries = self
            .memtable
            .iter()
            .map(|(k, e)| (k.clone(), e.version_ns, e.deleted))
            .collect();
        let files = self
            .ssts
            .iter()
            .map(|sst| File::open(&sst.path).ok())
            .collect();
        EvalInventorySnapshot {
            ssts: self.ssts.clone(),
            files,
            memtable_entries,
            key_ring: self.key_ring.clone(),
            expected_gen,
            cache: Arc::clone(&self.inventory_cache),
            inventory_gen: Arc::clone(&self.inventory_gen),
        }
    }

    #[inline]
    fn key_may_exist_in_ssts(&self, ck: &str) -> bool {
        self.ssts.iter().any(|s| {
            ck >= s.min_key.as_str()
                && ck <= s.max_key.as_str()
                && s.bloom.may_contain(ck.as_bytes())
        })
    }

    fn update_inventory_on_write(&mut self, ns: LsmNamespace, ck: &str, new_deleted: bool) {
        let prev_in_mem = self.memtable.get(ck).map(|e| e.deleted);
        let new_gen = self.inventory_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let may_exist_sst = self.key_may_exist_in_ssts(ck);
        if let Ok(mut slot) = self.inventory_cache.write() {
            if let Some((prev_gen, mut counts)) = *slot
                && prev_gen + 1 == new_gen
            {
                if may_exist_sst {
                    *slot = None;
                } else {
                    match (prev_in_mem, new_deleted) {
                        (None, false) | (Some(true), false) => counts.inc(ns),
                        (Some(false), true) => counts.dec(ns),
                        (None, true) | (Some(true), true) | (Some(false), false) => {}
                    }
                    *slot = Some((new_gen, counts));
                }
            } else {
                *slot = None;
            }
        }
    }

    pub(crate) fn writer_key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    /// Live-rotate the active encryption KeyRing for future SST flushes while retaining older
    /// key IDs for transparent decryption of historical SSTs!
    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) {
        self.key_ring = key_ring;
        self.invalidate_score_cache();
        self.invalidate_inventory_cache();
    }

    /// Bytes that [`Self::upgrade_to_tde_key_ring`] writes into this store's directory before
    /// it removes the plaintext copies: every `.tsst`, including a remote one with no local copy,
    /// is rewritten as a new local file. Zero once a master key is in use.
    pub(crate) fn tde_upgrade_staging_bytes(&self) -> u64 {
        if self.key_ring.as_ref().is_some_and(KeyRing::has_master_key) {
            return 0;
        }
        self.ssts
            .iter()
            .fold(0u64, |total, sst| total.saturating_add(sst.file_size_bytes))
    }

    /// Upgrade a plaintext `EvalLsmStore` to whole-DB TDE by re-encrypting all existing local
    /// and remote-keyed `.tsst` files under `ring` and committing `LSM_MANIFEST` before unlinking
    /// old plaintext SSTs.
    ///
    /// A remote `.tsst` object is never overwritten. Its sealed copy is uploaded under a new
    /// object key with a create-only put, and `LSM_MANIFEST` names that key. The plaintext object
    /// it replaces stays in the store, and the same `LSM_MANIFEST` commit records its key as held
    /// (see [`Self::held_remote_deletes`]). The caller runs
    /// [`Self::delete_tde_retired_remote_ssts`] only after every other step of its upgrade
    /// succeeded; after a later failure it runs [`Self::keep_tde_retired_remote_ssts`] instead,
    /// so a backup taken before the upgrade still finds the object. If a sealed copy cannot be
    /// written or uploaded, or the `LSM_MANIFEST` commit fails before its rename, every object
    /// this call uploaded is deleted again and the store keeps its previous key ring, manifest and
    /// objects. If only the directory sync after the rename fails, the new manifest is in place:
    /// the store keeps the new SSTs, the uploaded objects and every old file and object, and
    /// returns the error.
    pub fn upgrade_to_tde_key_ring(&mut self, ring: KeyRing) -> Result<()> {
        let prev_has_master = self.key_ring.as_ref().is_some_and(KeyRing::has_master_key);
        if prev_has_master {
            self.set_key_ring(Some(ring));
            return Ok(());
        }
        let mut new_ssts = Vec::with_capacity(self.ssts.len());
        let mut created_paths = Vec::new();
        let mut remote_temp_paths = Vec::new();
        let mut old_paths = Vec::new();
        let mut sst_guards: Vec<ActiveSstGuard> = Vec::new();
        // Sealed objects this call uploaded (deleted again if it fails before the commit), and
        // the plaintext objects they replace (deleted only after the caller's whole upgrade).
        let mut uploaded_keys: Vec<(Arc<dyn ObjectStore>, String)> = Vec::new();
        let mut retired_keys: Vec<(Arc<dyn ObjectStore>, String)> = Vec::new();
        let mut changed = false;
        let mut next_id = self.next_sst_id;
        let stage_res: Result<()> = (|| {
            for sst in &self.ssts {
                let is_remote = sst.remote_key.is_some();
                let had_local = sst.path.exists();
                if is_remote && !had_local && sst.remote_store.is_none() {
                    return Err(DbError::Storage(format!(
                        "cannot upgrade plaintext remote eval SST '{}' to TDE while remote object store is detached",
                        sst.remote_key.as_deref().unwrap_or("<unknown>")
                    )));
                }
                let raw_entries = read_sst_all(sst, None)?;
                let mut map = BTreeMap::new();
                for (k, v) in raw_entries {
                    map.insert(k, v);
                }
                let id = next_id;
                next_id += 1;
                sst_guards.push(ActiveSstGuard::new(
                    &self.dir,
                    &format!("L{}_{id:08}.tsst", sst.level),
                ));
                let mut meta = write_sst(&self.dir, id, sst.level, &map, Some(&ring))?;
                created_paths.push(meta.path.clone());
                if let Some(ref rkey) = sst.remote_key {
                    if let Some(ref rstore) = sst.remote_store {
                        let enc_bytes = fs::read(&meta.path)?;
                        let new_rkey = reencrypted_remote_sst_key(rkey, sst.level, id);
                        match rstore.put_if_none_match(&new_rkey, &enc_bytes) {
                            Ok(true) => uploaded_keys.push((Arc::clone(rstore), new_rkey.clone())),
                            Ok(false) => {
                                return Err(DbError::Storage(format!(
                                    "cannot upload re-encrypted eval SST '{rkey}': object '{new_rkey}' already exists"
                                )));
                            }
                            Err(e) => {
                                // The put may have created the object before it failed, but the
                                // error does not show whether the object existed before this
                                // call. Queue it for cleanup only when it holds exactly the bytes
                                // just uploaded: an orphaned sealed object is safer than deleting
                                // one this call did not create.
                                if matches!(rstore.get(&new_rkey), Ok(existing) if existing == enc_bytes)
                                {
                                    uploaded_keys.push((Arc::clone(rstore), new_rkey));
                                }
                                return Err(e);
                            }
                        }
                        retired_keys.push((Arc::clone(rstore), rkey.clone()));
                        meta.remote_key = Some(new_rkey);
                        meta.remote_store = Some(Arc::clone(rstore));
                        if !had_local {
                            remote_temp_paths.push(meta.path.clone());
                        }
                    } else {
                        // Local file existed alongside a stale remote_key with no attached store:
                        // keep the freshly encrypted local SST and drop the un-upgraded remote pointer.
                        meta.remote_key = None;
                        meta.remote_store = None;
                    }
                }
                if had_local {
                    if let Some(fname) = sst.path.file_name().and_then(|n| n.to_str()) {
                        sst_guards.push(ActiveSstGuard::new(&self.dir, fname));
                    }
                    old_paths.push(sst.path.clone());
                }
                changed = true;
                new_ssts.push(meta);
            }
            Ok(())
        })();
        if let Err(e) = stage_res {
            for (store, key) in &uploaded_keys {
                let _ = store.delete(key);
            }
            for p in created_paths {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }
        if changed {
            let prev_kr = self.key_ring.clone();
            let prev_held = self.held_remote_deletes.clone();
            self.key_ring = Some(ring.clone());
            // Record the plaintext objects as held in the same commit that names their sealed
            // copies, so they stay recorded if the process stops before the caller's upgrade
            // finishes.
            for (_, key) in &retired_keys {
                if !self.held_remote_deletes.contains(key) {
                    self.held_remote_deletes.push(key.clone());
                }
            }
            if let Err(fail) = self.try_commit_manifest_with(&new_ssts, next_id) {
                if fail.renamed {
                    // Only syncing the directory failed after the rename: `LSM_MANIFEST` already
                    // names the sealed copies and the held keys, and it may survive a crash. Treat
                    // the commit as done so memory, disk and the object store agree, and delete
                    // nothing: if the rename is lost, the previous manifest still names the old
                    // local files and plaintext objects. The error stops the caller's upgrade.
                    self.ssts = new_ssts;
                    self.next_sst_id = next_id;
                    self.tde_retired_remote.extend(retired_keys);
                    self.invalidate_score_cache();
                    self.invalidate_inventory_cache();
                    return Err(fail.error);
                }
                self.key_ring = prev_kr;
                self.held_remote_deletes = prev_held;
                for (store, key) in &uploaded_keys {
                    let _ = store.delete(key);
                }
                for p in created_paths {
                    let _ = fs::remove_file(p);
                }
                return Err(fail.error);
            }
            self.ssts = new_ssts;
            self.next_sst_id = next_id;
            for p in old_paths {
                let _ = fs::remove_file(p);
            }
            for p in remote_temp_paths {
                let _ = fs::remove_file(p);
            }
            // `LSM_MANIFEST` now names the sealed copies and holds the plaintext objects they
            // replace. Those are deleted by `delete_tde_retired_remote_ssts` once the caller's
            // whole upgrade succeeded.
            self.tde_retired_remote.extend(retired_keys);
        } else {
            self.key_ring = Some(ring);
        }
        self.invalidate_score_cache();
        self.invalidate_inventory_cache();
        Ok(())
    }

    /// Delete, best effort, the plaintext remote `.tsst` objects that `upgrade_to_tde_key_ring`
    /// replaced with sealed copies. Call only after the caller's whole upgrade has succeeded.
    /// One `LSM_MANIFEST` commit first turns their held keys into pending deletes, so if the
    /// process stops before every delete is confirmed, [`Self::delete_pending_remote_objects`]
    /// finishes them later. If that commit fails, nothing is deleted and the keys stay held.
    pub fn delete_tde_retired_remote_ssts(&mut self) {
        let retired = std::mem::take(&mut self.tde_retired_remote);
        if retired.is_empty() {
            return;
        }
        let prev_held = self.held_remote_deletes.clone();
        let prev_pending = self.pending_remote_deletes.clone();
        for (_, key) in &retired {
            self.held_remote_deletes.retain(|k| k != key);
            if !self.pending_remote_deletes.contains(key) {
                self.pending_remote_deletes.push(key.clone());
            }
        }
        if self.commit_manifest().is_err() {
            // A delete that failed now would be recorded nowhere. Keep the objects held.
            self.held_remote_deletes = prev_held;
            self.pending_remote_deletes = prev_pending;
            self.tde_retired_remote = retired;
            return;
        }
        for (store, key) in &retired {
            if store.delete(key).is_ok() {
                self.pending_remote_deletes.retain(|k| k != key);
            }
        }
        let _ = self.commit_manifest();
    }

    /// Keep the plaintext remote `.tsst` objects that `upgrade_to_tde_key_ring` replaced, after a
    /// later step of the caller's upgrade failed, so a backup taken before the upgrade still
    /// finds them. Their held keys are dropped from `LSM_MANIFEST` (best effort), and the
    /// objects are never deleted by this store.
    pub fn keep_tde_retired_remote_ssts(&mut self) {
        let kept = std::mem::take(&mut self.tde_retired_remote);
        if kept.is_empty() {
            return;
        }
        self.held_remote_deletes.retain(|k| !kept.iter().any(|(_, key)| key == k));
        let _ = self.commit_manifest();
    }

    /// Replaced plaintext remote `.tsst` object keys that `LSM_MANIFEST` records as pending
    /// deletion.
    pub fn pending_remote_deletes(&self) -> &[String] {
        &self.pending_remote_deletes
    }

    /// Replaced plaintext remote `.tsst` object keys that `LSM_MANIFEST` records as held: a TDE
    /// upgrade committed the sealed copies and then stopped before it finished (or is still
    /// running). Such objects are kept, because a backup taken before the upgrade may still name
    /// them, and this store never deletes them on its own.
    pub fn held_remote_deletes(&self) -> &[String] {
        &self.held_remote_deletes
    }

    /// Forget held keys (see [`Self::held_remote_deletes`]) whose objects no longer exist in
    /// `store`, for example after an operator deleted them, and commit `LSM_MANIFEST` if any was
    /// forgotten. A key that a live SST of this store reads, or whose existence check fails, is
    /// kept. Returns how many keys stay held.
    pub fn forget_missing_held_remote_ssts(
        &mut self,
        store: &Arc<dyn ObjectStore>,
    ) -> Result<usize> {
        if self.held_remote_deletes.is_empty() {
            return Ok(0);
        }
        let live: HashSet<String> = self
            .ssts
            .iter()
            .filter_map(|s| s.remote_key.clone())
            .chain(self.pending_remote.iter().map(|r| r.object_key.clone()))
            .collect();
        let before = self.held_remote_deletes.len();
        self.held_remote_deletes
            .retain(|key| live.contains(key) || !matches!(store.exists(key), Ok(false)));
        if self.held_remote_deletes.len() != before {
            self.commit_manifest()?;
        }
        Ok(self.held_remote_deletes.len())
    }

    /// Finish the deletes of replaced plaintext remote `.tsst` objects that `LSM_MANIFEST` still
    /// records as pending, for example after a crash inside `delete_tde_retired_remote_ssts`.
    /// A key that a live SST of this store still reads is never deleted. Returns how many keys
    /// remain pending because their delete failed.
    pub fn delete_pending_remote_objects(&mut self, store: &Arc<dyn ObjectStore>) -> Result<usize> {
        if self.pending_remote_deletes.is_empty() {
            return Ok(0);
        }
        let live: HashSet<String> = self
            .ssts
            .iter()
            .filter_map(|s| s.remote_key.clone())
            .chain(self.pending_remote.iter().map(|r| r.object_key.clone()))
            .collect();
        let mut remaining = Vec::new();
        for key in std::mem::take(&mut self.pending_remote_deletes) {
            if live.contains(&key) {
                continue;
            }
            if store.delete(&key).is_err() {
                remaining.push(key);
            }
        }
        let left = remaining.len();
        self.pending_remote_deletes = remaining;
        self.commit_manifest()?;
        Ok(left)
    }

    /// Mount remote `.tsst` files from the versioned `ObjectStoreManifest` (plus any `pending_remote`
    /// entries from local `LSM_MANIFEST`) so stateless compute pods serve eval scores, RL signals,
    /// voice sessions, media tracks, memories, roles, and views directly via byte-range GETs!
    pub fn mount_remote_ssts(
        &mut self,
        entries: &[ManifestEvalSstEntry],
        store: Arc<dyn ObjectStore>,
    ) -> Result<usize> {
        // Build combined list WITHOUT mutating `self.pending_remote` or `self.ssts` until EVERY
        // remote fetch succeeds so any transient S3/GCS error leaves existing state 100% intact!
        let mut combined: Vec<ManifestEvalSstEntry> =
            Vec::with_capacity(self.pending_remote.len() + entries.len());
        combined.extend(self.pending_remote.iter().cloned());
        combined.extend(entries.iter().cloned());

        let mut existing_remote: HashMap<String, usize> = HashMap::new();
        let mut local_count = 0usize;
        for (idx, sst) in self.ssts.iter().enumerate() {
            if let Some(ref rk) = sst.remote_key {
                existing_remote.insert(rk.clone(), idx);
            } else {
                local_count += 1;
            }
        }

        let mut seen = std::collections::HashSet::new();
        let mut mounted = Vec::with_capacity(combined.len() + local_count);
        let mut newly_mounted = 0usize;
        let mut max_next_sst_id = self.next_sst_id;
        for entry in combined {
            if !seen.insert(entry.object_key.clone()) {
                continue;
            }
            if let Some(&idx) = existing_remote.get(&entry.object_key) {
                let mut reuse = self.ssts[idx].clone();
                reuse.remote_store = Some(store.clone());
                mounted.push(reuse);
            } else {
                let active_kr = self.key_ring.as_ref().filter(|k| k.has_master_key());
                let meta = read_sst_meta_remote(
                    entry.sst_id,
                    entry.level,
                    self.dir.join(&entry.filename),
                    entry.object_key.clone(),
                    entry.file_size_bytes,
                    store.clone(),
                    active_kr,
                )?;
                if !meta.blocks.is_empty() && active_kr.is_some() {
                    let _ = read_sst_block(&meta, 0, active_kr)?;
                }
                max_next_sst_id = max_next_sst_id.max(entry.sst_id.saturating_add(1));
                mounted.push(meta);
                newly_mounted += 1;
            }
        }
        for sst in &self.ssts {
            if sst.remote_key.is_none() {
                mounted.push(sst.clone());
            }
        }
        // All remote fetches succeeded: commit atomically!
        self.ssts = mounted;
        self.pending_remote.clear();
        self.next_sst_id = max_next_sst_id;
        self.invalidate_score_cache();
        self.invalidate_inventory_cache();
        Ok(newly_mounted)
    }

    /// Upload all locally flushed `.tsst` files to `ObjectStore`, returning their manifest entries
    /// (caller commits them into `ObjectStoreManifest`, then calls `mark_ssts_published` to unlink local copies!).
    pub fn upload_local_ssts_to_object_store(
        &self,
        store: &Arc<dyn ObjectStore>,
        prefix: &str,
    ) -> Result<Vec<(ManifestEvalSstEntry, PathBuf)>> {
        let clean_prefix = prefix.trim_matches('/');
        let mut uploaded = Vec::new();
        for sst in &self.ssts {
            if sst.remote_key.is_some() || !sst.path.exists() {
                continue;
            }
            if let Some(meta_len) = sst_file_meta_len_over_remote_cap(&sst.path) {
                eprintln!(
                    "[trajectdb][eval-lsm] skipping object-store upload of {:?}: SST index size {} exceeds remote cap {} (keeping local)",
                    sst.path, meta_len, MAX_SST_META_BYTES
                );
                continue;
            }
            let raw = fs::read(&sst.path)?;
            let fname = sst
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("L{}_{:08}.tsst", sst.level, sst.id));
            let nonce = SpanId::new_random().to_hex();
            let object_key = format!(
                "{clean_prefix}/eval_lsm/L{}_{:08}_{nonce}.tsst",
                sst.level, sst.id
            );
            store.put(&object_key, &raw)?;
            uploaded.push((
                ManifestEvalSstEntry {
                    sst_id: sst.id,
                    level: sst.level,
                    filename: fname,
                    object_key,
                    file_size_bytes: raw.len() as u64,
                },
                sst.path.clone(),
            ));
        }
        Ok(uploaded)
    }

    /// Transition published local `.tsst` files to remote-backed, commit `LSM_MANIFEST` FIRST,
    /// and ONLY THEN unlink local `.tsst` files!
    pub fn mark_ssts_published(
        &mut self,
        published: &[(ManifestEvalSstEntry, PathBuf)],
        store: Arc<dyn ObjectStore>,
    ) -> Result<()> {
        if published.is_empty() {
            return Ok(());
        }
        let mut to_unlink = Vec::new();
        let mut sst_guards = Vec::new();
        for (entry, local_path) in published {
            if let Some(sst) = self
                .ssts
                .iter_mut()
                .find(|s| s.remote_key.is_none() && s.path == *local_path)
            {
                sst.remote_key = Some(entry.object_key.clone());
                sst.remote_store = Some(store.clone());
                sst.file_size_bytes = entry.file_size_bytes;
                if let Some(fname) = local_path.file_name().and_then(|n| n.to_str()) {
                    sst_guards.push(ActiveSstGuard::new(&self.dir, fname));
                }
                to_unlink.push(local_path.clone());
            }
        }
        self.commit_manifest()?;
        for p in to_unlink {
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
        drop(sst_guards);
        Ok(())
    }

    pub(crate) fn composite_key(ns: LsmNamespace, key: &str) -> String {
        format!("{}:{key}", ns as u8)
    }

    fn put_raw(&mut self, ns: LsmNamespace, key: &str, version_ns: u64, payload: Vec<u8>) -> Result<()> {
        self.put_raw_inner(ns, key, version_ns, payload, true)
    }

    fn put_raw_inner(
        &mut self,
        ns: LsmNamespace,
        key: &str,
        version_ns: u64,
        payload: Vec<u8>,
        track_raft_apply: bool,
    ) -> Result<()> {
        let ck = Self::composite_key(ns, key);
        if track_raft_apply
            && self.shard_ownership.is_shared()
            && let Some((shard_id, _)) = crate::cluster::multi_raft::current_raft_apply_entry()
        {
            let newly_owned = self.shard_ownership.record_key(shard_id, &ck);
            crate::cluster::multi_raft::record_raft_apply_keyed_mutation(&ck, newly_owned);
        }
        let should_insert = match self.memtable.get(&ck) {
            Some(existing) => version_ns >= existing.version_ns,
            None => true,
        };
        if should_insert {
            if ns == LsmNamespace::Score {
                self.invalidate_score_cache();
            } else if ns == LsmNamespace::VoiceSession {
                self.update_voice_session_index_on_put(key);
            }
            if ns == LsmNamespace::Role
                && let Ok(slot) = self.role_index.get_mut()
                && let Some(idx) = slot.as_mut()
            {
                match RoleDef::decode_bin_with_origin(&payload) {
                    Ok((role, origin)) => {
                        #[cfg(test)]
                        inc_role_decode_count();
                        idx.upsert(key.to_ascii_lowercase(), version_ns, role, origin);
                    }
                    Err(_) => {
                        *slot = None;
                    }
                }
            }
            if ns == LsmNamespace::RlsPolicy
                && let Ok(slot) = self.policy_index.get_mut()
                && let Some(idx) = slot.as_mut()
            {
                match RlsPolicy::decode_bin(&payload) {
                    Ok(pol) => {
                        POLICY_DECODE_COUNT.fetch_add(1, Ordering::Relaxed);
                        idx.upsert(key.to_ascii_lowercase(), version_ns, pol);
                    }
                    Err(_) => {
                        *slot = None;
                    }
                }
            }
            self.update_inventory_on_write(ns, &ck, false);
            self.memtable_bytes += ck.len() + payload.len() + 16;
            self.memtable.insert(
                ck,
                LsmEntry {
                    version_ns,
                    deleted: false,
                    payload,
                },
            );
            if self.memtable_bytes >= self.flush_threshold_bytes {
                self.flush()?;
            }
        }
        Ok(())
    }

    fn delete_raw(&mut self, ns: LsmNamespace, key: &str, version_ns: u64) -> Result<()> {
        self.delete_composite_inner(Self::composite_key(ns, key), version_ns, true)?;
        Ok(())
    }

    fn delete_composite(&mut self, ck: String, version_ns: u64) -> Result<bool> {
        self.delete_composite_inner(ck, version_ns, true)
    }

    fn delete_composite_inner(
        &mut self,
        ck: String,
        version_ns: u64,
        track_raft_apply: bool,
    ) -> Result<bool> {
        if track_raft_apply
            && self.shard_ownership.is_shared()
            && let Some((shard_id, _)) = crate::cluster::multi_raft::current_raft_apply_entry()
        {
            let newly_owned = self.shard_ownership.record_key(shard_id, &ck);
            crate::cluster::multi_raft::record_raft_apply_keyed_mutation(&ck, newly_owned);
        }
        let should_insert = match self.memtable.get(&ck) {
            Some(existing) => version_ns >= existing.version_ns,
            None => true,
        };
        if should_insert {
            if ck.starts_with(SCORE_NS_PREFIX) {
                self.invalidate_score_cache();
            }
            if let Some((p, raw_key)) = ck.split_once(':')
                && let Some(ns) = p.parse::<u8>().ok().and_then(LsmNamespace::from_u8)
            {
                if ns == LsmNamespace::Role
                    && let Ok(slot) = self.role_index.get_mut()
                    && let Some(idx) = slot.as_mut()
                {
                    idx.remove(&raw_key.to_ascii_lowercase(), version_ns);
                }
                if ns == LsmNamespace::RlsPolicy
                    && let Ok(slot) = self.policy_index.get_mut()
                    && let Some(idx) = slot.as_mut()
                {
                    idx.remove(&raw_key.to_ascii_lowercase(), version_ns);
                }
                if ns == LsmNamespace::VoiceSession
                    && let Ok(slot) = self.voice_session_index.get_mut()
                {
                    *slot = None;
                }
                self.update_inventory_on_write(ns, &ck, true);
            } else {
                self.invalidate_inventory_cache();
            }
            self.memtable_bytes += ck.len() + 16;
            self.memtable.insert(
                ck,
                LsmEntry {
                    version_ns,
                    deleted: true,
                    payload: Vec::new(),
                },
            );
            if self.memtable_bytes >= self.flush_threshold_bytes {
                self.flush()?;
            }
        }
        Ok(should_insert)
    }

    /// Flush active memtable to an immutable L0 `.tsst` SSTable.
    pub fn flush(&mut self) -> Result<bool> {
        self.flush_inner(true)
    }

    pub(crate) fn flush_inner(&mut self, auto_compact: bool) -> Result<bool> {
        self.materialize_dirty_user_tables_to_memtable();
        if self.memtable.is_empty() {
            return Ok(false);
        }
        let id = self.next_sst_id;
        self.next_sst_id += 1;
        let sst_guard = ActiveSstGuard::new(&self.dir, &format!("L0_{id:08}.tsst"));
        let meta = write_sst(
            &self.dir,
            id,
            0,
            &self.memtable,
            self.key_ring.as_ref(),
        )?;
        self.ssts.push(meta);
        self.memtable.clear();
        self.memtable_bytes = 0;
        self.commit_manifest()?;
        drop(sst_guard);

        // Auto-compact if local L0 has >= 4 tables
        let l0_count = self
            .ssts
            .iter()
            .filter(|s| s.level == 0 && s.remote_key.is_none())
            .count();
        if auto_compact && l0_count >= 4 {
            let _ = self.compact()?;
        }
        Ok(true)
    }

    /// Bounded-memory K-way streaming leveled compaction over local SSTs:
    /// streams 1 block (64 entries) per SST at a time through a min-heap, resolves LWW versions,
    /// Compact overlapping L0/L1 `.tsst` runs into minimal disjoint sorted L1 runs.
    /// Commits `LSM_MANIFEST` BEFORE mutating `self.ssts` or unlinking old SSTs!
    pub fn compact(&mut self) -> Result<usize> {
        self.compact_planned(false)
    }

    /// Flush active memtable and compact local `.tsst` files (upgrading outdated L1 runs
    /// and purging removable non-score tombstones when safe).
    pub fn compact_all(&mut self) -> Result<usize> {
        self.compact_all_cancellable(None)
    }

    /// Like [`Self::compact_all`], aborting cleanly with `server_shutdown` if `shutdown_cancel`
    /// is raised between runs or during SST merge streaming.
    pub fn compact_all_cancellable(
        &mut self,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<usize> {
        if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(DbError::unavailable(
                "server_shutdown",
                1_000,
                false,
                "statement cancelled: server is shutting down",
            ));
        }
        let _ = self.flush()?;
        let Some(mut plan) = self.plan_compaction(true) else {
            return Ok(0);
        };
        plan.build_cancellable(shutdown_cancel)?;
        plan.commit(self)
    }

    fn compact_planned(&mut self, repair: bool) -> Result<usize> {
        let Some(mut plan) = self.plan_compaction(repair) else {
            return Ok(0);
        };
        plan.build()?;
        plan.commit(self)
    }

    /// Build a staged compaction plan covering only L0 files and overlapping L1 components
    /// (plus outdated L1 files when `repair` is true), keeping disjoint current L1 runs untouched.
    pub(crate) fn plan_compaction(&self, repair: bool) -> Option<EvalMerge> {
        let mut local: Vec<_> = self
            .ssts
            .iter()
            .filter(|s| s.remote_key.is_none())
            .collect();
        let local_count = local.len();
        let keep_tombstones = self.retain_raft_tombstones
            || local_count != self.ssts.len()
            || !self.pending_remote.is_empty()
            || !self.memtable.is_empty()
            || self.has_dirty_user_tables();
        local.sort_unstable_by(|a, b| a.min_key.cmp(&b.min_key));
        let mut runs: Vec<Vec<SstMeta>> = Vec::new();
        let mut selected = Vec::new();
        let mut start = 0;
        while start < local.len() {
            // Include the entire connected component, even where two disjoint
            // L0 ranges touch the same L1 file. Never split versions of one key.
            let mut end = start + 1;
            let mut max = &local[start].max_key;
            while end < local.len() && &local[end].min_key <= max {
                max = max.max(&local[end].max_key);
                end += 1;
            }
            let component = &local[start..end];
            let merge = component.iter().any(|s| s.level == 0)
                || (repair
                    && (component.len() > 1
                        || !component[0].is_current_l1(keep_tombstones || local_count > 1)));
            if merge {
                selected.extend(component.iter().map(|s| (*s).clone()));
            } else if !selected.is_empty() {
                // End the output run here so a new L1 never straddles an untouched one.
                runs.push(std::mem::take(&mut selected));
            }
            start = end;
        }
        if !selected.is_empty() {
            runs.push(selected);
        }
        if runs.is_empty() {
            return None;
        }
        // Pending values, remote layers and partial merges must retain
        // tombstones. Only a complete pass can retire non-score deletes.
        let partial = runs.iter().map(Vec::len).sum::<usize>() != local_count;
        Some(EvalMerge {
            staging: self
                .dir
                .join(format!(".eval-merge-{}.tmp", TraceId::new_random().to_hex())),
            snapshot: self
                .ssts
                .iter()
                .map(|s| (s.id, s.path.clone(), s.remote_key.clone()))
                .collect(),
            runs,
            key_ring: self.key_ring.clone(),
            keep_tombstones: keep_tombstones || partial,
            first_id: self.next_sst_id,
            outputs: Vec::new(),
            guards: Vec::new(),
            committed: false,
        })
    }

    fn build_local_ssts_cancellable(
        local_ssts: &[SstMeta],
        keep_tombstones: bool,
        first_id: u64,
        out_dir: &Path,
        kr_ref: Option<&KeyRing>,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<SstMeta>> {
        use std::cmp::Reverse;
        use std::collections::{BinaryHeap, VecDeque};

        const MAX_L1_ENTRIES: usize = 65_536;
        const MAX_L1_BYTES: usize = 32 * 1024 * 1024;
        const LONG_KEY_BYTES: usize = 64 * 1024;
        const MAX_L1_LONG_KEY_INDEX_BYTES: usize = 32 * 1024 * 1024;

        struct SstCursor {
            next_block: usize,
            legacy_loaded: bool,
            buf: VecDeque<(String, LsmEntry)>,
        }

        #[derive(Eq, PartialEq)]
        struct HeapItem {
            key: String,
            version_ns: u64,
            deleted: bool,
            sst_id: u64,
            cursor_idx: usize,
        }
        impl Ord for HeapItem {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                // Min-heap on key, then MAX version_ns first, then newest sst_id first
                // (matching `scan_prefix` and `get_exact` on equal `version_ns`!), then
                // deleted flag and cursor_idx so LWW resolution is 100% deterministic & consistent!
                other
                    .key
                    .cmp(&self.key)
                    .then_with(|| self.version_ns.cmp(&other.version_ns))
                    .then_with(|| self.sst_id.cmp(&other.sst_id))
                    .then_with(|| self.deleted.cmp(&other.deleted))
                    .then_with(|| self.cursor_idx.cmp(&other.cursor_idx))
            }
        }
        impl PartialOrd for HeapItem {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut cursors: Vec<SstCursor> = local_ssts
            .iter()
            .map(|_| SstCursor {
                next_block: 0,
                legacy_loaded: false,
                buf: VecDeque::new(),
            })
            .collect();

        let next_from_cursor = |idx: usize,
                                cursors: &mut [SstCursor],
                                ssts: &[SstMeta],
                                kr: Option<&KeyRing>|
         -> Result<Option<(String, LsmEntry)>> {
            let cur = &mut cursors[idx];
            if cur.buf.is_empty() {
                let sst = &ssts[idx];
                if !sst.blocks.is_empty() {
                    if cur.next_block < sst.blocks.len() {
                        let rows = read_sst_block(sst, cur.next_block, kr)?;
                        cur.next_block += 1;
                        cur.buf.extend(rows);
                    }
                } else if !cur.legacy_loaded {
                    cur.legacy_loaded = true;
                    cur.buf.extend(read_sst_all(sst, kr)?);
                }
            }
            Ok(cur.buf.pop_front())
        };

        let mut heap: BinaryHeap<HeapItem> = BinaryHeap::new();
        let mut active_entries: Vec<Option<(String, LsmEntry)>> = vec![None; local_ssts.len()];

        for (idx, slot) in active_entries.iter_mut().enumerate() {
            if let Some((k, e)) = next_from_cursor(idx, &mut cursors, local_ssts, kr_ref)? {
                let v = e.version_ns;
                let del = e.deleted;
                *slot = Some((k.clone(), e));
                heap.push(HeapItem {
                    key: k,
                    version_ns: v,
                    deleted: del,
                    sst_id: local_ssts[idx].id,
                    cursor_idx: idx,
                });
            }
        }

        let mut new_local_ssts: Vec<SstMeta> = Vec::new();
        let mut next_id = first_id;
        let mut out_batch: BTreeMap<String, LsmEntry> = BTreeMap::new();
        let mut out_bytes = 0usize;
        let mut out_long_key_bytes = 0usize;
        let mut last_emitted_key: Option<String> = None;
        let score_prefix = EvalLsmStore::composite_key(LsmNamespace::Score, "");
        let checkpoint_prefix = EvalLsmStore::composite_key(LsmNamespace::Checkpoint, "");
        let stream_res: Result<()> = (|| {
            let mut processed = 0usize;
            while let Some(top) = heap.pop() {
                if (processed & 1023) == 0
                    && shutdown_cancel
                        .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
                {
                    return Err(DbError::unavailable(
                        "server_shutdown",
                        1_000,
                        false,
                        "statement cancelled: server is shutting down",
                    ));
                }
                processed = processed.wrapping_add(1);
                let idx = top.cursor_idx;
                let (k, entry) = active_entries[idx].take().unwrap();
                // Advance cursor for this SST
                if let Some((nk, ne)) = next_from_cursor(idx, &mut cursors, local_ssts, kr_ref)? {
                    let nv = ne.version_ns;
                    let ndel = ne.deleted;
                    active_entries[idx] = Some((nk.clone(), ne));
                    heap.push(HeapItem {
                        key: nk,
                        version_ns: nv,
                        deleted: ndel,
                        sst_id: local_ssts[idx].id,
                        cursor_idx: idx,
                    });
                }

                // Highest-version entry for each distinct key pops FIRST due to HeapItem::cmp!
                if last_emitted_key.as_deref() == Some(k.as_str()) {
                    continue;
                }
                last_emitted_key = Some(k.clone());
                // A checkpoint or score WAL put may replay after its source was
                // permanently removed. Keep the version fence for those keys.
                if entry.deleted
                    && !keep_tombstones
                    && !k.starts_with(&score_prefix)
                    && !k.starts_with(&checkpoint_prefix)
                {
                    continue; // Purge non-score/non-checkpoint tombstones when no older layers exist
                }
                if k.len() > LONG_KEY_BYTES
                    && !out_batch.is_empty()
                    && out_long_key_bytes
                        .saturating_add(k.len())
                        .saturating_mul(4)
                        > MAX_L1_LONG_KEY_INDEX_BYTES
                {
                    let id = next_id;
                    next_id += 1;
                    let meta = write_sst(out_dir, id, 1, &out_batch, kr_ref)?;
                    new_local_ssts.push(meta);
                    out_batch.clear();
                    out_bytes = 0;
                    out_long_key_bytes = 0;
                }
                if k.len() > LONG_KEY_BYTES {
                    out_long_key_bytes = out_long_key_bytes.saturating_add(k.len());
                }
                out_bytes += k.len() + entry.payload.len() + 16;
                out_batch.insert(k, entry);
                if out_batch.len() >= MAX_L1_ENTRIES || out_bytes >= MAX_L1_BYTES {
                    let id = next_id;
                    next_id += 1;
                    let meta = write_sst(out_dir, id, 1, &out_batch, kr_ref)?;
                    new_local_ssts.push(meta);
                    out_batch.clear();
                    out_bytes = 0;
                    out_long_key_bytes = 0;
                }
            }
            if !out_batch.is_empty() {
                let id = next_id;
                let meta = write_sst(out_dir, id, 1, &out_batch, kr_ref)?;
                new_local_ssts.push(meta);
            }
            // Keep unused Reverse import silence clean
            let _ = Reverse(0u8);
            Ok(())
        })();

        if let Err(e) = stream_res {
            for s in new_local_ssts {
                let _ = fs::remove_file(&s.path);
            }
            return Err(e);
        }
        Ok(new_local_ssts)
    }

    /// Preserve the physical keys and winning versions for erasure, including snapshot imports
    /// and media whose stored version need not equal a timestamp in the decoded payload.
    fn merged_prefix(
        &self,
        full_prefix: String,
        score_filter: Option<&EvalScoreFilter>,
    ) -> Result<BTreeMap<String, LsmEntry>> {
        let mut merged: BTreeMap<String, LsmEntry> = BTreeMap::new();

        // Read SSTables (oldest to newest; version_ns resolves LWW accurately)
        for sst in &self.ssts {
            if !sst.max_key.is_empty() && sst.max_key < full_prefix {
                continue;
            }
            if !sst.min_key.is_empty()
                && !sst.min_key.starts_with(&full_prefix)
                && sst.min_key > full_prefix
            {
                continue;
            }
            if let (Some(filter), Some(zm)) = (score_filter, &sst.score_zm)
                && !zm.may_match(filter, false)
            {
                continue;
            }
            for (k, entry) in read_sst_prefix(sst, &full_prefix, self.key_ring.as_ref())? {
                if k.starts_with(&full_prefix) {
                    match merged.get(&k) {
                        Some(curr) if curr.version_ns > entry.version_ns => {}
                        _ => {
                            merged.insert(k, entry);
                        }
                    }
                }
            }
        }

        // Overlay active memtable
        for (k, entry) in self.memtable.range(full_prefix.clone()..) {
            if !k.starts_with(&full_prefix) {
                break;
            }
            #[cfg(test)]
            add_snapshot_scan_bytes_read(k.len() + entry.payload.len());
            match merged.get(k) {
                Some(curr) if curr.version_ns > entry.version_ns => {}
                _ => {
                    merged.insert(k.clone(), entry.clone());
                }
            }
        }

        Ok(merged)
    }

    /// One page of [`Self::merged_prefix`] (without a score filter): the winning revision of
    /// at most `max_keys` keys under `full_prefix` that sort after `start_after`, in key order,
    /// and whether more keys may follow.
    ///
    /// Each SST and the memtable contribute at most `max_keys` keys, or fewer once
    /// `max_source_bytes` of key and payload has been read from that source. A source cut short
    /// ends the page at the last key read from it, so every key in the page was merged from
    /// every revision any source holds. Sources merge with the exact LWW and newest-source tie
    /// rule of [`Self::merged_prefix`] (newest SST wins equal-`version_ns` ties, and memtable
    /// beats all SSTs), so the pages of one unchanged store list exactly its entries.
    fn merged_prefix_page(
        &self,
        full_prefix: &str,
        start_after: Option<&str>,
        max_keys: usize,
        max_source_bytes: usize,
    ) -> Result<(Vec<(String, LsmEntry)>, bool)> {
        let max_keys = max_keys.max(1);
        let max_source_bytes = max_source_bytes.max(1);
        // Track `(entry, source_rank)` where SSTs carry their index in `self.ssts` (oldest = 0,
        // newest = `self.ssts.len() - 1`) and the active memtable carries `usize::MAX`. This lets
        // us visit SSTs in `min_key` order for zero-I/O disjoint-SST early-stop while still
        // breaking equal-`version_ns` ties identically to `merged_prefix`, `get_exact_revision`,
        // and compaction's `HeapItem` (newest SST wins, memtable beats all SSTs).
        let mut merged: BTreeMap<String, (LsmEntry, usize)> = BTreeMap::new();
        // Smallest last key over the sources that were cut short.
        let mut bound: Option<String> = None;
        let merge = |merged: &mut BTreeMap<String, (LsmEntry, usize)>,
                     k: String,
                     entry: LsmEntry,
                     source_rank: usize| {
            match merged.get(&k) {
                Some((curr, curr_rank))
                    if curr.version_ns > entry.version_ns
                        || (curr.version_ns == entry.version_ns && *curr_rank > source_rank) => {}
                _ => {
                    merged.insert(k, (entry, source_rank));
                }
            }
        };
        let after = |k: &str| start_after.is_none_or(|a| k > a);

        // Visit SSTs ordered by `min_key` (breaking ties by oldest-to-newest `sst_idx`) so the
        // earliest overlapping SST establishes the tightest `bound` first and later SSTs with
        // `min_key > bound` are skipped with zero I/O.
        let mut sst_order: Vec<usize> = (0..self.ssts.len()).collect();
        sst_order.sort_by(|&a, &b| {
            self.ssts[a]
                .min_key
                .cmp(&self.ssts[b].min_key)
                .then_with(|| a.cmp(&b))
        });
        let mut merged_bytes = 0usize;
        for sst_idx in sst_order {
            let sst = &self.ssts[sst_idx];
            if !sst.max_key.is_empty() && sst.max_key.as_str() < full_prefix {
                continue;
            }
            if !sst.min_key.is_empty()
                && !sst.min_key.starts_with(full_prefix)
                && sst.min_key.as_str() > full_prefix
            {
                continue;
            }
            if !sst.max_key.is_empty() && !after(sst.max_key.as_str()) {
                continue;
            }
            if let Some(ref b) = bound
                && !sst.min_key.is_empty()
                && sst.min_key.as_str() > b.as_str()
            {
                continue;
            }
            // If we already buffered >= max_source_bytes and this SST starts strictly past our
            // highest buffered key, it cannot override any buffered key and we already have a full
            // page — cut at the highest buffered key and stop scanning later SSTs!
            if merged_bytes >= max_source_bytes
                && !sst.min_key.is_empty()
                && let Some((last_k, _)) = merged.last_key_value()
                && sst.min_key.as_str() > last_k.as_str()
            {
                let cut_k = last_k.clone();
                if bound.as_ref().is_none_or(|b| cut_k < *b) {
                    bound = Some(cut_k);
                }
                break;
            }
            let mut taken = 0usize;
            let mut bytes = 0usize;
            let mut last: Option<String> = None;
            let mut cut = false;
            visit_sst_prefix_streaming_after(
                sst,
                full_prefix,
                start_after,
                self.key_ring.as_ref(),
                |event| match event {
                    SstScanEvent::BeforeBlock(blk_min_key) => {
                        if !blk_min_key.starts_with(full_prefix) && blk_min_key > full_prefix {
                            return Ok(false);
                        }
                        if let Some(ref b) = bound
                            && blk_min_key > b.as_str()
                        {
                            return Ok(false);
                        }
                        if taken >= max_keys || bytes >= max_source_bytes {
                            // `max_keys >= 1` and `max_source_bytes >= 1`, so an earlier block
                            // already yielded a matching key `< blk_min_key`; reading this block
                            // would immediately cut, so cut here without extra disk or LZ4 I/O.
                            cut = true;
                            return Ok(false);
                        }
                        Ok(true)
                    }
                    SstScanEvent::Entry(k, entry) => {
                        if !k.starts_with(full_prefix) {
                            // Past the prefix: nothing later in this SST matches.
                            return Ok(k.as_str() < full_prefix);
                        }
                        if !after(k.as_str()) {
                            return Ok(true);
                        }
                        if let Some(ref b) = bound
                            && k.as_str() > b.as_str()
                        {
                            return Ok(false);
                        }
                        if taken >= max_keys || bytes >= max_source_bytes {
                            cut = true;
                            return Ok(false);
                        }
                        taken += 1;
                        let entry_bytes = k.len() + entry.payload.len();
                        bytes = bytes.saturating_add(entry_bytes);
                        merged_bytes = merged_bytes.saturating_add(entry_bytes);
                        last = Some(k.clone());
                        merge(&mut merged, k, entry, sst_idx);
                        Ok(true)
                    }
                },
            )?;
            if cut
                && let Some(last) = last
                && bound.as_ref().is_none_or(|b| last < *b)
            {
                bound = Some(last);
            }
        }

        let lower: (std::ops::Bound<&str>, std::ops::Bound<&str>) = match start_after {
            Some(a) if a >= full_prefix => (std::ops::Bound::Excluded(a), std::ops::Bound::Unbounded),
            _ => (std::ops::Bound::Included(full_prefix), std::ops::Bound::Unbounded),
        };
        let mut bytes = 0usize;
        let mut last: Option<String> = None;
        let mut cut = false;
        for (taken, (k, entry)) in self.memtable.range::<str, _>(lower).enumerate() {
            if !k.starts_with(full_prefix) {
                break;
            }
            if let Some(ref b) = bound
                && k.as_str() > b.as_str()
            {
                break;
            }
            if taken >= max_keys || bytes >= max_source_bytes {
                cut = true;
                break;
            }
            bytes = bytes.saturating_add(k.len() + entry.payload.len());
            #[cfg(test)]
            add_snapshot_scan_bytes_read(k.len() + entry.payload.len());
            last = Some(k.clone());
            merge(&mut merged, k.clone(), entry.clone(), usize::MAX);
        }
        if cut
            && let Some(last) = last
            && bound.as_ref().is_none_or(|b| last < *b)
        {
            bound = Some(last);
        }

        let mut more = bound.is_some();
        let mut page: Vec<(String, LsmEntry)> = match &bound {
            Some(b) => merged
                .into_iter()
                .take_while(|(k, _)| k.as_str() <= b.as_str())
                .map(|(k, (e, _))| (k, e))
                .collect(),
            None => merged.into_iter().map(|(k, (e, _))| (k, e)).collect(),
        };
        if page.len() > max_keys {
            page.truncate(max_keys);
            more = true;
        }
        let mut page_bytes = 0usize;
        for (i, (k, entry)) in page.iter().enumerate() {
            if i > 0 && page_bytes >= max_source_bytes {
                page.truncate(i);
                more = true;
                break;
            }
            page_bytes = page_bytes.saturating_add(k.len() + entry.payload.len());
        }
        Ok((page, more))
    }

    /// Scan all live (non-tombstoned, latest-version) entries in a namespace with optional prefix,
    /// using per-SST block indexes to skip non-overlapping blocks without decompressing the entire SST!
    fn scan_prefix(&self, ns: LsmNamespace, key_prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let merged = self.merged_prefix(Self::composite_key(ns, key_prefix), None)?;
        let ns_strip = format!("{}:", ns as u8);
        Ok(merged
            .into_iter()
            .filter(|(_, e)| !e.deleted)
            .map(|(k, e)| (k.strip_prefix(&ns_strip).unwrap_or(&k).to_string(), e.payload))
            .collect())
    }

    // Snapshot imports can assign an LSM version different from event time.
    // Preserve both in the existing purge scan, without point-reading each SST.
    pub(crate) fn media_assets_for_purge(&self) -> Result<Vec<(MediaAsset, u64)>> {
        self.merged_prefix(Self::composite_key(LsmNamespace::MediaAsset, ""), None)?
            .into_values()
            .filter(|e| !e.deleted)
            .map(|e| Ok((MediaAsset::decode_bin(&e.payload)?, e.version_ns)))
            .collect()
    }

    /// O(log B) block-indexed point lookup: checks Bloom filter + binary searches 64-entry blocks
    /// so only ONE small block is ever read & decompressed from disk!
    fn get_exact_entry(&self, ns: LsmNamespace, key: &str) -> Result<Option<LsmEntry>> {
        Ok(self.get_exact_revision(ns, key)?.filter(|e| !e.deleted))
    }

    /// Point lookup of the winning revision of one key, including a delete marker.
    fn get_exact_revision(&self, ns: LsmNamespace, key: &str) -> Result<Option<LsmEntry>> {
        let ck = Self::composite_key(ns, key);
        let mut best: Option<LsmEntry> = self.memtable.get(&ck).cloned();

        for sst in self.ssts.iter().rev() {
            if ck < sst.min_key || ck > sst.max_key || !sst.bloom.may_contain(ck.as_bytes()) {
                continue;
            }
            if let Some(entry) = read_sst_point(sst, &ck, self.key_ring.as_ref())? {
                match &best {
                    Some(b) if b.version_ns >= entry.version_ns => {}
                    _ => best = Some(entry),
                }
            }
        }

        Ok(best)
    }

    pub(crate) fn get_exact(&self, ns: LsmNamespace, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.get_exact_entry(ns, key)?.map(|e| e.payload))
    }

    pub(crate) fn score_delete_version(&self, key: &str, floor: u64) -> Result<u64> {
        self.ensure_purge_ready()?;
        Ok(self
            .get_exact_entry(LsmNamespace::Score, key)?
            .map_or(floor, |e| e.erasure_version(floor)))
    }

    /// Refuse, as an erasure does, while remote Eval SSTs recorded in the manifest are not
    /// attached: a point lookup would then skip their rows. Replicated apply calls this before
    /// a decision that depends on whether a score row exists, so a replica that cannot see
    /// every row halts instead of deciding differently from the others.
    pub(crate) fn ensure_remote_ssts_attached(&self) -> Result<()> {
        self.ensure_purge_ready()
    }

    /// Version for a tombstone that retires the live row under `key`, or `None` when no live
    /// row exists: at least `floor`, and newer than the live row so the tombstone wins. Refuses
    /// while remote Eval SSTs are detached ([`Self::ensure_remote_ssts_attached`]). The result
    /// depends only on the stored rows, so replicas holding the same rows agree on it.
    /// Compute tombstones under the engine write lock from live LWW winners, not decoded event times.
    pub(crate) fn plan_score_purge(
        &self,
        tid: TraceId,
        version: PurgeVersion<'_>,
        keys: &mut Vec<(String, u64)>,
    ) -> Result<()> {
        if matches!(version, PurgeVersion::Erase(_)) {
            self.ensure_purge_ready()?;
        }
        let filter = EvalScoreFilter {
            trace_id: Some(tid),
            ..Default::default()
        };
        let prefix = format!("{SCORE_NS_PREFIX}{}:", tid.to_hex());
        for (key, entry) in self.merged_prefix(prefix, Some(&filter))? {
            if !entry.deleted {
                let ver = version.for_entry(&key, &entry, self.memtable.get(&key));
                keys.push((key, ver));
            }
        }
        Ok(())
    }

    pub(crate) fn ensure_purge_ready(&self) -> Result<()> {
        if !self.pending_remote.is_empty() {
            // A transient mount failure must not be acknowledged as a deterministic Raft error.
            return Err(DbError::Storage(
                "cannot purge while remote Eval SSTs are detached; attach object store first".into(),
            ));
        }
        Ok(())
    }

    /// Returns `true` when any live Eval LSM entry could require trace/span-link resolution
    /// (or extended-namespace tombstones / dataset rewrites) during `DELETE USER`.
    /// When this returns `false` alongside `score_count_bound_for_purge() == 0`, the purge plan
    /// depends solely on `user_id` equality over legacy namespaces, so `DELETE USER` can commit
    /// its durable `GdprPurgeUser` WAL record before scanning cold columnar segments.
    pub(crate) fn has_trace_linked_purge_candidates(&self) -> Result<bool> {
        for ns in [
            LsmNamespace::Experiment,
            LsmNamespace::Checkpoint,
            LsmNamespace::RlSignal,
            LsmNamespace::SensorFrame,
            LsmNamespace::PlanGraph,
        ] {
            if self
                .merged_prefix(Self::composite_key(ns, ""), None)?
                .values()
                .any(|e| !e.deleted)
            {
                return Ok(true);
            }
        }
        for (_, entry) in self.merged_prefix(DATASET_NS_PREFIX.to_owned(), None)? {
            if entry.deleted {
                continue;
            }
            let ds = DatasetSnapshot::decode_bin(&entry.payload)?;
            if ds
                .items
                .iter()
                .any(|item| item.source_trace_id.is_some_and(|t| !t.is_zero()))
            {
                return Ok(true);
            }
        }
        for ns in [
            LsmNamespace::Memory,
            LsmNamespace::MediaAsset,
            LsmNamespace::ComputerAction,
            LsmNamespace::VoiceSession,
            LsmNamespace::VoiceTurn,
            LsmNamespace::MediaTrack,
        ] {
            for (_, entry) in self.merged_prefix(Self::composite_key(ns, ""), None)? {
                if entry.deleted {
                    continue;
                }
                let bytes = &entry.payload;
                let unattributed_trace_linked = match ns {
                    LsmNamespace::Memory => {
                        let m = MemoryRecord::decode_bin(bytes)?;
                        m.user_id.is_empty() && m.source_trace_id.is_some_and(|t| !t.is_zero())
                    }
                    LsmNamespace::MediaAsset => {
                        let a = MediaAsset::decode_bin(bytes)?;
                        a.user_id.is_empty() && !a.trace_id.is_zero()
                    }
                    LsmNamespace::ComputerAction => {
                        let c = ComputerAction::decode_bin(bytes)?;
                        c.user_id.is_empty() && !c.trace_id.is_zero()
                    }
                    LsmNamespace::VoiceSession => {
                        let s = VoiceSession::decode_bin(bytes)?;
                        s.user_id.is_empty() && !s.trace_id.is_zero()
                    }
                    LsmNamespace::VoiceTurn => {
                        let t = VoiceTurn::decode_bin(bytes)?;
                        t.user_id.is_empty() && !t.trace_id.is_zero()
                    }
                    LsmNamespace::MediaTrack => {
                        let t = MediaTrack::decode_bin(bytes)?;
                        t.user_id.is_empty() && !t.trace_id.is_zero()
                    }
                    _ => unreachable!(),
                };
                if unattributed_trace_linked {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(crate) fn plan_purge_with_scope(
        &self,
        target: &PurgeTarget<'_>,
        version: PurgeVersion<'_>,
        include_trace_linked: bool,
    ) -> Result<PurgePlan> {
        let mut plan = PurgePlan::default();
        match &target.0 {
            PurgeTargetKind::User { .. } | PurgeTargetKind::LegacyUser(_)
                if matches!(version, PurgeVersion::Erase(_)) =>
            {
                self.ensure_purge_ready()?
            }
            PurgeTargetKind::Trace(tid) | PurgeTargetKind::LegacyTrace(tid) => {
                self.plan_score_purge(*tid, version, &mut plan.tombstones)?
            }
            PurgeTargetKind::User { .. } | PurgeTargetKind::LegacyUser(_) => {}
        }
        let namespaces: &[LsmNamespace] = if include_trace_linked {
            &[
                LsmNamespace::Memory,
                LsmNamespace::MediaAsset,
                LsmNamespace::ComputerAction,
                LsmNamespace::VoiceSession,
                LsmNamespace::VoiceTurn,
                LsmNamespace::PlanGraph,
                LsmNamespace::SensorFrame,
                LsmNamespace::RlSignal,
                LsmNamespace::Experiment,
            ]
        } else {
            &[
                LsmNamespace::Memory,
                LsmNamespace::MediaAsset,
                LsmNamespace::ComputerAction,
                LsmNamespace::VoiceSession,
                LsmNamespace::VoiceTurn,
            ]
        };
        for &ns in namespaces {
            for (key, entry) in self.merged_prefix(Self::composite_key(ns, ""), None)? {
                if entry.deleted {
                    continue;
                }
                let bytes = &entry.payload;
                let matches = match ns {
                    LsmNamespace::Memory => {
                        let m = MemoryRecord::decode_bin(bytes)?;
                        target.matches_user_or_trace(&m.user_id, m.source_trace_id)
                    }
                    LsmNamespace::MediaAsset => {
                        let a = MediaAsset::decode_bin(bytes)?;
                        target.matches_user_or_trace(&a.user_id, Some(a.trace_id))
                    }
                    LsmNamespace::ComputerAction => {
                        let c = ComputerAction::decode_bin(bytes)?;
                        target.matches_user_or_trace(&c.user_id, Some(c.trace_id))
                    }
                    LsmNamespace::VoiceSession => {
                        let s = VoiceSession::decode_bin(bytes)?;
                        target.matches_user_or_trace(&s.user_id, Some(s.trace_id))
                    }
                    LsmNamespace::VoiceTurn => {
                        let t = VoiceTurn::decode_bin(bytes)?;
                        target.matches_user_or_trace(&t.user_id, Some(t.trace_id))
                    }
                    LsmNamespace::PlanGraph => {
                        let p = PlanGraph::decode_bin(bytes)?;
                        target.matches_trace(p.trace_id)
                    }
                    LsmNamespace::SensorFrame => {
                        let f = SensorFrame::decode_bin(bytes)?;
                        target.matches_sensor_frame(&f)
                    }
                    LsmNamespace::RlSignal => {
                        let s = RlSignal::decode_bin(bytes)?;
                        target.matches_trace_or_span(s.trace_id, s.span_id)
                    }
                    LsmNamespace::Experiment => {
                        let e = Experiment::decode_bin(bytes)?;
                        target.matches_experiment(&e)
                    }
                    _ => unreachable!(),
                };
                if matches {
                    let ver = version.for_entry(&key, &entry, self.memtable.get(&key));
                    plan.tombstones.push((key, ver));
                }
            }
        }
        self.plan_track_purge(target, version, &mut plan.tombstones)?;
        if include_trace_linked {
            self.plan_dataset_purge(target, version, &mut plan.dataset_rewrites)?;
        }
        Ok(plan)
    }

    fn plan_dataset_purge(
        &self,
        target: &PurgeTarget<'_>,
        version: PurgeVersion<'_>,
        rewrites: &mut Vec<DatasetSnapshotRewrite>,
    ) -> Result<()> {
        for (key, entry) in self.merged_prefix(DATASET_NS_PREFIX.to_owned(), None)? {
            if entry.deleted {
                continue;
            }
            let ds = DatasetSnapshot::decode_bin(&entry.payload)?;
            let mut removed_items = Vec::new();
            for item in &ds.items {
                if target.matches_dataset_item(item)
                    && let Some(tid) = item.source_trace_id.filter(|t| !t.is_zero())
                {
                    let removal = DatasetItemRemoval {
                        item_id: item.item_id.clone(),
                        source_trace_id: tid,
                        source_span_id: item.source_span_id,
                    };
                    if !removed_items.contains(&removal) {
                        removed_items.push(removal);
                    }
                }
            }
            if !removed_items.is_empty() {
                let rewrite_ver = version.for_entry(&key, &entry, self.memtable.get(&key));
                rewrites.push(DatasetSnapshotRewrite {
                    key,
                    version_ns: rewrite_ver,
                    removed_items,
                });
            }
        }
        Ok(())
    }

    /// Materialize the rewritten [`DatasetSnapshot`]s for `rewrites` (with `created_ns` set to
    /// `rewrite.version_ns`) so they can be logged durably as standard `WalRecordType::DatasetSnapshot`
    /// records readable by all builds.
    pub(crate) fn build_rewritten_datasets(
        &self,
        rewrites: &[DatasetSnapshotRewrite],
    ) -> Result<Vec<DatasetSnapshot>> {
        let mut out = Vec::with_capacity(rewrites.len());
        for rewrite in rewrites {
            let Some(raw_key) = rewrite.key.strip_prefix(DATASET_NS_PREFIX) else {
                return Err(DbError::Corruption(
                    "dataset rewrite key missing Dataset namespace prefix".into(),
                ));
            };
            let Some(entry) = self.get_exact_entry(LsmNamespace::Dataset, raw_key)? else {
                continue;
            };
            if entry.version_ns > rewrite.version_ns {
                continue;
            }
            let mut ds = DatasetSnapshot::decode_bin(&entry.payload)?;
            let before = ds.items.len();
            ds.items
                .retain(|item| !rewrite.removed_items.iter().any(|r| r.matches_item(item)));
            if ds.items.len() < before {
                ds.created_ns = rewrite.version_ns;
                out.push(ds);
            }
        }
        Ok(out)
    }

    /// Resolve the `(trace_id, span_id)` secondary-index keys for any MediaAsset, ComputerAction,
    /// VoiceTurn, or MediaChunk entries listed in `keys` (before `apply_purge` tombstones them).
    pub(crate) fn secondary_ids_for_purge_keys(
        &self,
        keys: &[(String, u64)],
        synth: impl Fn(&str, &str) -> SpanId,
    ) -> Result<Vec<(TraceId, SpanId)>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let media_prefix = Self::composite_key(LsmNamespace::MediaAsset, "");
        let action_prefix = Self::composite_key(LsmNamespace::ComputerAction, "");
        let voice_prefix = Self::composite_key(LsmNamespace::VoiceTurn, "");
        let mut track_traces: HashMap<String, Option<TraceId>> = HashMap::new();
        let mut out = Vec::new();
        for (ck, _) in keys {
            if let Some(raw) = ck.strip_prefix(&media_prefix) {
                if let Some(bytes) = self.get_exact(LsmNamespace::MediaAsset, raw)? {
                    let a = MediaAsset::decode_bin(&bytes)?;
                    let sid = a.span_id.unwrap_or_else(|| synth("media", &a.asset_id));
                    out.push((a.trace_id, sid));
                }
            } else if let Some(raw) = ck.strip_prefix(&action_prefix) {
                if let Some(bytes) = self.get_exact(LsmNamespace::ComputerAction, raw)? {
                    let c = ComputerAction::decode_bin(&bytes)?;
                    let sid = c.span_id.unwrap_or_else(|| synth("action", &c.action_id));
                    out.push((c.trace_id, sid));
                }
            } else if let Some(raw) = ck.strip_prefix(&voice_prefix) {
                if let Some(bytes) = self.get_exact(LsmNamespace::VoiceTurn, raw)? {
                    let vt = VoiceTurn::decode_bin(&bytes)?;
                    let sid = vt.span_id.unwrap_or_else(|| synth("voice", &vt.turn_id));
                    out.push((vt.trace_id, sid));
                }
            } else if let Some(raw) = ck.strip_prefix(CHUNK_NS_PREFIX)
                && let Some((track_id, chunk_idx)) = raw.rsplit_once(':')
            {
                let tid_opt = if let Some(&cached) = track_traces.get(track_id) {
                    cached
                } else {
                    let found = self.get_media_track_meta(track_id)?.map(|t| t.trace_id);
                    track_traces.insert(track_id.to_string(), found);
                    found
                };
                if let Some(tid) = tid_opt {
                    let sid = match chunk_idx.parse::<u32>() {
                        Ok(idx) => synth("chunk", &format!("{track_id}:{idx}")),
                        Err(_) => synth("chunk", &format!("{track_id}:{chunk_idx}")),
                    };
                    out.push((tid, sid));
                }
            }
        }
        Ok(out)
    }

    /// Return surviving `MediaAsset`, `ComputerAction`, `VoiceTurn`, and
    /// `(trace_id, track_id, MediaChunkRef)` entries whose `trace_id` is in `traces`.
    /// Uses per-trace prefix scans when `traces` is small so targeted span erasures do not
    /// scan unrelated `eval_lsm` history.
    #[allow(clippy::type_complexity)]
    pub(crate) fn multimodal_records_for_traces(
        &self,
        traces: &HashSet<TraceId>,
    ) -> Result<(
        Vec<MediaAsset>,
        Vec<ComputerAction>,
        Vec<VoiceTurn>,
        Vec<(TraceId, String, MediaChunkRef)>,
    )> {
        if traces.is_empty() {
            return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        }
        let mut media = Vec::new();
        let mut actions = Vec::new();
        let mut voices = Vec::new();
        let mut chunks = Vec::new();

        if traces.len() <= 64 {
            for tid in traces {
                let prefix = format!("{}:", tid.to_hex());
                for (_, b) in self.scan_prefix(LsmNamespace::MediaAsset, &prefix)? {
                    let a = MediaAsset::decode_bin(&b)?;
                    if traces.contains(&a.trace_id) {
                        media.push(a);
                    }
                }
                for (_, b) in self.scan_prefix(LsmNamespace::ComputerAction, &prefix)? {
                    let a = ComputerAction::decode_bin(&b)?;
                    if traces.contains(&a.trace_id) {
                        actions.push(a);
                    }
                }
                for (_, b) in self.scan_prefix(LsmNamespace::VoiceTurn, &prefix)? {
                    let v = VoiceTurn::decode_bin(&b)?;
                    if traces.contains(&v.trace_id) {
                        voices.push(v);
                    }
                }
            }
        } else {
            for (_, b) in self.scan_prefix(LsmNamespace::MediaAsset, "")? {
                let a = MediaAsset::decode_bin(&b)?;
                if traces.contains(&a.trace_id) {
                    media.push(a);
                }
            }
            for (_, b) in self.scan_prefix(LsmNamespace::ComputerAction, "")? {
                let a = ComputerAction::decode_bin(&b)?;
                if traces.contains(&a.trace_id) {
                    actions.push(a);
                }
            }
            for (_, b) in self.scan_prefix(LsmNamespace::VoiceTurn, "")? {
                let v = VoiceTurn::decode_bin(&b)?;
                if traces.contains(&v.trace_id) {
                    voices.push(v);
                }
            }
        }

        for (_, b) in self.scan_prefix(LsmNamespace::MediaTrack, "")? {
            let t = MediaTrack::decode_bin(&b)?;
            if traces.contains(&t.trace_id) {
                let crows = self.scan_media_chunk_rows(&t.track_id)?;
                let mut track_chunks = Vec::with_capacity(crows.len());
                for (_, cb) in crows {
                    track_chunks.push(MediaChunkRef::decode_bin(&cb)?);
                }
                track_chunks.sort_by_key(|c| (c.start_ms, c.end_ms, c.chunk_index));
                for c in track_chunks {
                    chunks.push((t.trace_id, t.track_id.clone(), c));
                }
            }
        }

        Ok((media, actions, voices, chunks))
    }

    pub(crate) fn apply_purge(&mut self, keys: Vec<(String, u64)>) -> Result<usize> {
        let mut deleted = 0;
        for (key, version) in keys {
            if let Some(id) = key.strip_prefix(TRACK_NS_PREFIX) {
                self.media_chunk_counts.remove(id);
            }
            // Chunks are storage for the track, not additional logical records.
            let count = !key.starts_with(CHUNK_NS_PREFIX);
            if self.delete_composite(key, version)? && count {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    pub(crate) fn apply_purge_plan(&mut self, plan: PurgePlan) -> Result<usize> {
        let mut deleted = self.apply_purge(plan.tombstones)?;
        for rewrite in &plan.dataset_rewrites {
            deleted += self.apply_dataset_rewrite(rewrite)?;
        }
        Ok(deleted)
    }

    fn apply_dataset_rewrite(&mut self, rewrite: &DatasetSnapshotRewrite) -> Result<usize> {
        let Some(raw_key) = rewrite.key.strip_prefix(DATASET_NS_PREFIX) else {
            return Err(DbError::Corruption(
                "dataset rewrite key missing Dataset namespace prefix".into(),
            ));
        };
        let Some(entry) = self.get_exact_entry(LsmNamespace::Dataset, raw_key)? else {
            return Ok(0);
        };
        // Never overwrite a strictly newer snapshot revision.
        if entry.version_ns > rewrite.version_ns {
            return Ok(0);
        }
        let mut ds = DatasetSnapshot::decode_bin(&entry.payload)?;
        let before = ds.items.len();
        ds.items
            .retain(|item| !rewrite.removed_items.iter().any(|r| r.matches_item(item)));
        let removed = before - ds.items.len();
        if removed == 0 {
            return Ok(0);
        }
        ds.created_ns = rewrite.version_ns;
        self.put_raw(
            LsmNamespace::Dataset,
            raw_key,
            rewrite.version_ns,
            ds.encode_bin(),
        )?;
        Ok(removed)
    }

    /// Replay a logged purge plan in exact WAL LSN order. Never skips a tombstone or
    /// dataset rewrite based on later WAL LSNs: any live memtable entry was replayed at
    /// `lsn <= purge_lsn` and is always erased above its version, while SST-only entries
    /// with a post-purge write keep the logged floor so a later SST write is not hidden.
    pub(crate) fn replay_purge_plan(
        &mut self,
        target: &PurgeTarget<'_>,
        mut plan: PurgePlan,
        positions: Option<&EvalReplayPositions<'_>>,
    ) -> Result<()> {
        for (key, version) in &mut plan.tombstones {
            let written_after = positions.is_some_and(|p| p.written_after_purge(key));
            if let Some(track_id) = key.strip_prefix(TRACK_NS_PREFIX) {
                let candidate = if let Some(mem) = self.memtable.get(key.as_str()).filter(|e| !e.deleted) {
                    Some(mem.clone())
                } else if !written_after {
                    self.get_exact_entry(LsmNamespace::MediaTrack, track_id)?
                } else {
                    None
                };
                if let Some(entry) = candidate {
                    let track = MediaTrack::decode_bin(&entry.payload)?;
                    let owner_matches = track.user_id.is_empty()
                        || target.matches_user_or_trace(&track.user_id, Some(track.trace_id));
                    if owner_matches && entry.version_ns >= *version {
                        *version = entry.erasure_version(*version);
                    }
                }
            } else if let Some(chunk_key) = key.strip_prefix(CHUNK_NS_PREFIX) {
                let candidate = if let Some(mem) = self.memtable.get(key.as_str()).filter(|e| !e.deleted) {
                    Some(mem.clone())
                } else if !written_after {
                    self.get_exact_entry(LsmNamespace::MediaChunk, chunk_key)?
                } else {
                    None
                };
                if let Some(child) = candidate
                    && child.version_ns >= *version
                {
                    *version = child.erasure_version(*version);
                }
            }
        }
        self.apply_purge(plan.tombstones)?;
        for rewrite in &plan.dataset_rewrites {
            self.apply_dataset_rewrite(rewrite)?;
        }
        Ok(())
    }

    fn plan_track_purge(
        &self,
        target: &PurgeTarget<'_>,
        version: PurgeVersion<'_>,
        keys: &mut Vec<(String, u64)>,
    ) -> Result<()> {
        for (key, entry) in self.merged_prefix(TRACK_NS_PREFIX.to_owned(), None)? {
            if entry.deleted {
                continue;
            }
            let track = MediaTrack::decode_bin(&entry.payload)?;
            if !target.matches_user_or_trace(&track.user_id, Some(track.trace_id)) {
                continue;
            }
            let mut prefix = Self::composite_key(LsmNamespace::MediaChunk, &track.track_id);
            prefix.push(':');
            let prefix_len = prefix.len();
            for (chunk, child) in self.merged_prefix(prefix, None)? {
                // Track IDs may themselves contain colons. Only delete direct children.
                if !child.deleted && !chunk[prefix_len..].contains(':') {
                    let ver = version.for_entry(&chunk, &child, self.memtable.get(&chunk));
                    keys.push((chunk, ver));
                }
            }
            let ver = version.for_entry(&key, &entry, self.memtable.get(&key));
            keys.push((key, ver));
        }
        Ok(())
    }

    // ---- High-Level Typed API ----

    pub fn put_score(&mut self, score: &EvalScore) -> Result<()> {
        self.put_raw(LsmNamespace::Score, &score.lsm_key(), score.version_ns, score.encode_bin())
    }

    pub fn delete_score(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Score, lsm_key, version_ns)
    }

    pub fn has_live_score(&self, lsm_key: &str) -> Result<bool> {
        Ok(self.get_exact(LsmNamespace::Score, lsm_key)?.is_some())
    }

    pub(crate) fn score_revision_state(&self, lsm_key: &str) -> Result<Option<(u64, bool)>> {
        Ok(self
            .get_exact_revision(LsmNamespace::Score, lsm_key)?
            .map(|e| (e.version_ns, e.deleted)))
    }

    pub fn has_any_entries(&self) -> bool {
        !self.memtable.is_empty()
            || !self.ssts.is_empty()
            || !self.pending_remote.is_empty()
            || !self.user_tables.is_empty()
    }

    pub fn scores_for_trace(&self, trace_id: &TraceId) -> Result<Vec<EvalScore>> {
        self.query_scores_filtered(&EvalScoreFilter {
            trace_id: Some(*trace_id),
            ..Default::default()
        })
    }

    pub fn all_scores(&self) -> Result<Vec<EvalScore>> {
        if let Some(hot) = self.get_or_build_hot_score_index()? {
            note_score_rows_decoded_or_cloned(hot.scores.len() as u64);
            return Ok(hot.scores.clone());
        }
        let rows = self.scan_prefix(LsmNamespace::Score, "")?;
        note_score_rows_decoded_or_cloned(rows.len() as u64);
        rows.into_iter()
            .map(|(_, bytes)| EvalScore::decode_bin(&bytes))
            .collect()
    }

    /// Returns `true` if any SST or memtable score may carry a non-empty `experiment_id`.
    pub fn may_have_experiment_scores(&self) -> bool {
        for (k, entry) in self.memtable.range(SCORE_NS_PREFIX.to_string()..) {
            if !k.starts_with(SCORE_NS_PREFIX) {
                break;
            }
            if !entry.deleted
                && extract_score_meta_from_bin(&entry.payload)
                    .is_none_or(|m| !m.experiment_id.is_empty())
            {
                return true;
            }
        }
        for sst in &self.ssts {
            if !sst_key_range_overlaps_scores(sst, None) {
                continue;
            }
            match &sst.score_zm {
                Some(zm) if zm.has_experiment_zm => {
                    if zm.has_any_experiment {
                        return true;
                    }
                }
                _ => return true,
            }
        }
        false
    }

    /// Indexed & zone-map pruned filtered score query (`< 1 ms` for `trace_id` point lookups
    /// both cold and warm, zero unnecessary `.tsst` reads, optional `ORDER BY created_ns DESC`
    /// + `LIMIT` early-stop).
    pub fn query_scores_filtered(&self, filter: &EvalScoreFilter) -> Result<Vec<EvalScore>> {
        self.query_scores_filtered_until(filter, None)
    }

    /// [`Self::query_scores_filtered`] with a query deadline. The bounded-memory disk fallback
    /// stops with `DbError::Timeout` once `deadline` passes: between SSTs, on every winner point
    /// lookup and every 1,024 streamed entries. The fast paths and the warm hot-cache paths do
    /// not read SSTs and are unchanged.
    pub fn query_scores_filtered_until(
        &self,
        filter: &EvalScoreFilter,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<EvalScore>> {
        if filter.limit == Some(0) || filter.is_statically_empty() {
            return Ok(Vec::new());
        }

        // Fast Path A: `trace_id` point lookup!
        // Uses cached `ScoreHotIndex` if already warm; otherwise does a direct O(log B)
        // single-block `.tsst` prefix seek WITHOUT triggering a full 100k hot-index build!
        if filter.trace_id.is_some() {
            let cached = self
                .hot_score_cache
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Some(hot) = cached {
                return Ok(hot.query(filter));
            }
            return self.query_scores_by_trace_cold(filter);
        }

        // Fast Path B: Check if all SSTs + memtable are statically pruned before touching disk!
        if self.all_sources_pruned_by_zonemap(filter) {
            return Ok(Vec::new());
        }

        // Fast Path C: `ORDER BY created_ns DESC LIMIT n` without `trace_id`. Use the hot cache
        // only if it is already warm; otherwise read the top n through the zone maps instead of
        // building the cache or reading and sorting every score.
        if filter.desc_created_at
            && let Some(limit) = filter.limit
        {
            let cached = self
                .hot_score_cache
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Some(hot) = cached {
                return Ok(hot.query(filter));
            }
            return self.query_scores_top_by_created_desc(filter, limit);
        }

        // For sparse lookups (experiment-scoped scores or human annotations), use the hot cache
        // ONLY if already warm; do not trigger a full-store hot-index rebuild just to find a
        // handful of scores.
        if is_sparse_score_filter(filter) {
            let cached = self
                .hot_score_cache
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Some(hot) = cached {
                return Ok(hot.query(filter));
            }
        } else if let Some(hot) = self.get_or_build_hot_score_index()? {
            return Ok(hot.query(filter));
        }

        // Bounded-memory disk streaming fallback (remote-only SSTs or > MAX_HOT_SCORE_CACHE_ENTRIES).
        let mut out = Vec::new();
        let cap_before_sort = if filter.desc_created_at {
            None
        } else {
            filter.limit
        };
        let mut inner_filter = filter.clone();
        inner_filter.limit = cap_before_sort;
        self.for_each_score_filtered_disk_until(&inner_filter, deadline, |sc| {
            out.push(sc.clone());
        })?;
        if filter.desc_created_at {
            out.sort_unstable_by(|a, b| {
                b.created_ns
                    .cmp(&a.created_ns)
                    .then_with(|| a.score_id.cmp(&b.score_id))
            });
            if let Some(lim) = filter.limit {
                out.truncate(lim);
            }
        }
        Ok(out)
    }

    /// Top `limit` live scores matching `filter` by `created_ns DESC, score_id ASC`, without a
    /// `trace_id`, read through the zone maps instead of reading and sorting every score.
    ///
    /// The memtable is read first, then each SST in descending order of the highest `created_ns`
    /// of its live scores (unknown first). SSTs whose zone map rules out a match are skipped: a
    /// result is the LWW winner of its key, and the winner is a live entry of its own source.
    /// Candidate keys are resolved to their winners by point lookup (see
    /// [`Self::read_top_candidates`]); deleted winners never count, and winners are ranked by
    /// their own `created_ns`. The read stops before the first SST whose highest `created_ns` is
    /// below the `limit`-th result held so far.
    fn query_scores_top_by_created_desc(
        &self,
        filter: &EvalScoreFilter,
        limit: usize,
    ) -> Result<Vec<EvalScore>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut top = TopByCreatedDesc::new(limit);

        self.read_top_candidates(&mut top, filter, TopCandidateSource::Memtable)?;

        let mut order: Vec<(u64, usize)> = Vec::new();
        for (idx, sst) in self.ssts.iter().enumerate() {
            if !sst_key_range_overlaps_prefix(sst, SCORE_NS_PREFIX) {
                continue;
            }
            let newest = match &sst.score_zm {
                Some(zm) if !zm.may_match(filter, true) => continue,
                Some(zm) => zm.max_created_ns,
                None => u64::MAX,
            };
            order.push((newest, idx));
        }
        order.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));

        for (newest, idx) in order {
            // Ties at the boundary break on `score_id`, so stop only when strictly below it.
            if top.below_floor(newest) {
                break;
            }
            self.read_top_candidates(&mut top, filter, TopCandidateSource::Sst(&self.ssts[idx]))?;
        }

        note_score_entries_buffered(top.resolved.len() as u64);
        Ok(top.into_sorted())
    }

    /// Visit the score entries of one source of [`Self::query_scores_top_by_created_desc`] in
    /// key order.
    fn visit_top_candidate_source(
        &self,
        source: TopCandidateSource<'_>,
        mut on_entry: impl FnMut(&str, &LsmEntry) -> Result<()>,
    ) -> Result<()> {
        match source {
            TopCandidateSource::Memtable => {
                for (k, entry) in self.memtable.range(SCORE_NS_PREFIX.to_string()..) {
                    if !k.starts_with(SCORE_NS_PREFIX) {
                        break;
                    }
                    on_entry(k.as_str(), entry)?;
                }
                Ok(())
            }
            TopCandidateSource::Sst(sst) => visit_sst_prefix_streaming(
                sst,
                SCORE_NS_PREFIX,
                self.key_ring.as_ref(),
                |k, entry| {
                    if !k.starts_with(SCORE_NS_PREFIX) {
                        // Keys before the prefix are skipped; the first key after it ends the read.
                        return Ok(k.as_str() < SCORE_NS_PREFIX);
                    }
                    on_entry(k.as_str(), &entry)?;
                    Ok(true)
                },
            ),
        }
    }

    /// Read one source for [`Self::query_scores_top_by_created_desc`] and resolve the keys of
    /// its entries that can still enter the result.
    ///
    /// The first pass keeps the `limit` best live entries of the source, ranked by their own
    /// `(created_ns, key)`, in a bounded heap, and resolves only those. A source whose keys follow
    /// creation order therefore costs about `limit` point lookups instead of one per entry. Every
    /// entry dropped from the heap ranks below every kept one. When the dropped entries are all
    /// below the result floor once the kept ones are resolved, none of them can enter the result.
    /// Otherwise, for example when the kept keys were overwritten with older scores or deleted, a
    /// second pass resolves each remaining entry that ranks below the weakest kept one and is not
    /// below the floor.
    ///
    /// An entry below the floor is left unresolved: if its key's winner ranks higher, the winner
    /// is a live entry of its own source and is considered there. An entry whose metadata cannot
    /// be read cannot be ranked, so it is resolved at once.
    fn read_top_candidates(
        &self,
        top: &mut TopByCreatedDesc,
        filter: &EvalScoreFilter,
        source: TopCandidateSource<'_>,
    ) -> Result<()> {
        let limit = top.limit;
        // Min-heap on `(created_ns, key)`: its top is the weakest kept entry.
        let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, String)>> =
            std::collections::BinaryHeap::with_capacity(limit.min(1024) + 1);
        // Highest `created_ns` among the entries dropped from the heap.
        let mut best_dropped: Option<u64> = None;
        self.visit_top_candidate_source(source, |key, entry| {
            if entry.deleted
                || top.resolved.contains(key)
                || !raw_score_payload_may_match_filter(&entry.payload, filter)
            {
                return Ok(());
            }
            let Some(created_ns) = extract_score_meta_from_bin(&entry.payload).map(|m| m.created_ns)
            else {
                return self.resolve_top_candidate(top, filter, key);
            };
            if top.below_floor(created_ns) {
                return Ok(());
            }
            if heap.len() >= limit {
                let Some(std::cmp::Reverse((weakest_ns, weakest_key))) = heap.peek() else {
                    return Ok(());
                };
                if (created_ns, key) <= (*weakest_ns, weakest_key.as_str()) {
                    best_dropped = best_dropped.max(Some(created_ns));
                    return Ok(());
                }
                if let Some(std::cmp::Reverse((dropped_ns, _))) = heap.pop() {
                    best_dropped = best_dropped.max(Some(dropped_ns));
                }
            }
            heap.push(std::cmp::Reverse((created_ns, key.to_string())));
            Ok(())
        })?;

        // `into_sorted_vec` is ascending in `Reverse`, so the best entry comes first.
        let kept = heap.into_sorted_vec();
        let cutoff = kept
            .last()
            .map(|std::cmp::Reverse((ns, key))| (*ns, key.clone()));
        for std::cmp::Reverse((created_ns, key)) in kept {
            if top.below_floor(created_ns) {
                break;
            }
            self.resolve_top_candidate(top, filter, &key)?;
        }
        let (Some(dropped_ns), Some((cutoff_ns, cutoff_key))) = (best_dropped, cutoff) else {
            return Ok(());
        };
        if top.below_floor(dropped_ns) {
            return Ok(());
        }
        self.visit_top_candidate_source(source, |key, entry| {
            if entry.deleted
                || top.resolved.contains(key)
                || !raw_score_payload_may_match_filter(&entry.payload, filter)
            {
                return Ok(());
            }
            if let Some(meta) = extract_score_meta_from_bin(&entry.payload)
                && ((meta.created_ns, key) >= (cutoff_ns, cutoff_key.as_str())
                    || top.below_floor(meta.created_ns))
            {
                return Ok(());
            }
            self.resolve_top_candidate(top, filter, key)
        })
    }

    /// Resolve `key` for [`Self::query_scores_top_by_created_desc`] once: look up its LWW winner
    /// and offer the winner if it is live and matches `filter`.
    fn resolve_top_candidate(
        &self,
        top: &mut TopByCreatedDesc,
        filter: &EvalScoreFilter,
        key: &str,
    ) -> Result<()> {
        if !top.resolved.insert(key.to_string()) {
            return Ok(());
        }
        let Some(raw_key) = key.strip_prefix(SCORE_NS_PREFIX) else {
            return Ok(());
        };
        // `get_exact_entry` returns `None` when the winner is a delete.
        let Some(winner) = self.get_exact_entry(LsmNamespace::Score, raw_key)? else {
            return Ok(());
        };
        if !raw_score_payload_may_match_filter(&winner.payload, filter) {
            return Ok(());
        }
        if let Some(meta) = extract_score_meta_from_bin(&winner.payload)
            && top.below_floor(meta.created_ns)
        {
            return Ok(());
        }
        note_score_rows_decoded_or_cloned(1);
        let sc = EvalScore::decode_bin(&winner.payload)?;
        if score_matches_filter(&sc, filter) {
            top.offer(key.to_string(), sc);
        }
        Ok(())
    }

    /// Zero-clone streaming visitor over all live `EvalScore` entries matching `filter`.
    /// Avoids allocating/cloning a `Vec<EvalScore>` when callers compute custom aggregations
    /// or projections (e.g. `GROUP BY name`, `GROUP BY toStartOfHour(created_at)`).
    pub fn for_each_score_filtered<F>(&self, filter: &EvalScoreFilter, mut f: F) -> Result<()>
    where
        F: FnMut(&EvalScore),
    {
        if filter.limit == Some(0) || filter.is_statically_empty() {
            return Ok(());
        }

        if filter.trace_id.is_some() {
            let cached = self
                .hot_score_cache
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Some(hot) = cached {
                hot.for_each(filter, f);
                return Ok(());
            }
            let scores = self.query_scores_by_trace_cold(filter)?;
            for sc in &scores {
                f(sc);
            }
            return Ok(());
        }

        if self.all_sources_pruned_by_zonemap(filter) {
            return Ok(());
        }

        if let Some(hot) = self.get_or_build_hot_score_index()? {
            hot.for_each(filter, f);
            return Ok(());
        }

        self.for_each_score_filtered_disk(filter, f)
    }

    /// Streams experiment-scoped scores for a target `metric` with metric pushdown and
    /// incremental memory/deadline enforcement during the scan.
    ///
    /// Scores matching `metric` are decoded and passed as [`ExperimentScoreVisit::MetricScore`].
    /// Experiment-tagged scores of other metrics are never decoded or cloned: they yield only
    /// [`ExperimentScoreVisit::LinkOnly`] via zero-allocation binary header inspection so callers
    /// can preserve trace-to-experiment membership without materializing unrelated metric rows.
    /// Both temporary scan scratch buffers and caller-held results reserve memory incrementally
    /// via `reserve_mem` / `on_visit` and abort immediately when the budget or deadline expires.
    #[allow(clippy::too_many_arguments)]
    pub fn visit_experiment_scores_for_metric_bounded<K, R, L, F>(
        &self,
        filter: &EvalScoreFilter,
        metric: &str,
        deadline: Option<std::time::Instant>,
        is_link_known: K,
        reserve_mem: &R,
        release_mem: &L,
        mut on_visit: F,
    ) -> Result<()>
    where
        K: Fn(&str, TraceId) -> bool,
        R: Fn(usize) -> Result<()>,
        L: Fn(usize),
        F: FnMut(ExperimentScoreVisit<'_>) -> Result<()>,
    {
        struct ScratchGuard<'a, Rel: Fn(usize)> {
            reserved: usize,
            release: &'a Rel,
        }
        impl<Rel: Fn(usize)> ScratchGuard<'_, Rel> {
            fn reserve<Res: Fn(usize) -> Result<()>>(
                &mut self,
                bytes: usize,
                reserve_fn: &Res,
            ) -> Result<()> {
                if bytes > 0 {
                    reserve_fn(bytes)?;
                    self.reserved = self.reserved.saturating_add(bytes);
                }
                Ok(())
            }
        }
        impl<Rel: Fn(usize)> Drop for ScratchGuard<'_, Rel> {
            fn drop(&mut self) {
                if self.reserved > 0 {
                    (self.release)(self.reserved);
                }
            }
        }

        if filter.limit == Some(0) || filter.is_statically_empty() {
            return Ok(());
        }
        if self.all_sources_pruned_by_zonemap(filter) {
            return Ok(());
        }

        let expired = || deadline.is_some_and(|dl| std::time::Instant::now() >= dl);
        let timed_out = || {
            DbError::Timeout("query exceeded max_query_ms deadline during execution".into())
        };

        // Use the hot cache only if already warm; never trigger a full-store hot-index rebuild.
        let cached = self
            .hot_score_cache
            .read()
            .ok()
            .and_then(|g| g.clone());
        if let Some(hot) = cached {
            let mut visited = 0usize;
            return hot.try_for_each(filter, |sc| {
                visited += 1;
                if visited.is_multiple_of(1024) && expired() {
                    return Err(timed_out());
                }
                if sc.name == metric {
                    note_score_rows_decoded_or_cloned(1);
                    on_visit(ExperimentScoreVisit::MetricScore(sc.clone()))
                } else {
                    on_visit(ExperimentScoreVisit::LinkOnly {
                        experiment_id: &sc.experiment_id,
                        trace_id: sc.trace_id,
                    })
                }
            });
        }

        let full_prefix = match filter.trace_id {
            Some(tid) => format!("{SCORE_NS_PREFIX}{}:", tid.to_hex()),
            None => SCORE_NS_PREFIX.to_string(),
        };
        let mut visited = 0usize;

        if self.is_disjoint_compacted_scores() {
            let mut sst_order: Vec<usize> = (0..self.ssts.len()).collect();
            sst_order.sort_by(|&a, &b| self.ssts[a].min_key.cmp(&self.ssts[b].min_key));
            for idx in sst_order {
                if expired() {
                    return Err(timed_out());
                }
                let sst = &self.ssts[idx];
                if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                    continue;
                }
                if let Some(ref zm) = sst.score_zm
                    && !zm.may_match(filter, true)
                {
                    continue;
                }
                visit_sst_prefix_streaming(
                    sst,
                    &full_prefix,
                    self.key_ring.as_ref(),
                    |k, entry| {
                        visited += 1;
                        if visited.is_multiple_of(1024) && expired() {
                            return Err(timed_out());
                        }
                        if entry.deleted || !k.starts_with(&full_prefix) {
                            return Ok(true);
                        }
                        if !raw_score_payload_may_match_filter(&entry.payload, filter) {
                            return Ok(true);
                        }
                        if let Some(meta) = extract_score_meta_from_bin(&entry.payload)
                            && meta.name != metric
                        {
                            on_visit(ExperimentScoreVisit::LinkOnly {
                                experiment_id: meta.experiment_id,
                                trace_id: meta.trace_id,
                            })?;
                            return Ok(true);
                        }
                        note_score_rows_decoded_or_cloned(1);
                        let sc = EvalScore::decode_bin(&entry.payload)?;
                        if score_matches_filter(&sc, filter) {
                            if sc.name == metric {
                                on_visit(ExperimentScoreVisit::MetricScore(sc))?;
                            } else {
                                on_visit(ExperimentScoreVisit::LinkOnly {
                                    experiment_id: &sc.experiment_id,
                                    trace_id: sc.trace_id,
                                })?;
                            }
                        }
                        Ok(true)
                    },
                )?;
            }
            return Ok(());
        }

        // Overlapping SSTs / active memtable: collect candidate keys ONLY for scores matching
        // `metric` (charging candidate-key scratch memory incrementally), and resolve non-metric
        // experiment-to-trace links at most once per unconfirmed `(experiment_id, trace_id)` pair
        // without decoding payloads or buffering unrelated metric keys.
        let mut metric_filter = filter.clone();
        metric_filter.name = Some(metric.to_string());
        let mut scratch = ScratchGuard {
            reserved: 0,
            release: release_mem,
        };
        let mut metric_candidate_keys: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut confirmed_links: HashMap<String, HashSet<TraceId>> = HashMap::new();

        let mut handle_raw_entry = |k: &str, entry: &LsmEntry| -> Result<()> {
            if entry.deleted
                || !k.starts_with(&full_prefix)
                || !raw_score_payload_may_match_filter(&entry.payload, filter)
            {
                return Ok(());
            }
            if let Some(meta) = extract_score_meta_from_bin(&entry.payload)
                && meta.name != metric
            {
                if is_link_known(meta.experiment_id, meta.trace_id)
                    || confirmed_links
                        .get(meta.experiment_id)
                        .is_some_and(|s| s.contains(&meta.trace_id))
                {
                    return Ok(());
                }
                let Some(raw_key) = k.strip_prefix(SCORE_NS_PREFIX) else {
                    return Ok(());
                };
                if expired() {
                    return Err(timed_out());
                }
                let Some(winner) = self.get_exact_entry(LsmNamespace::Score, raw_key)? else {
                    return Ok(());
                };
                if winner.deleted || !raw_score_payload_may_match_filter(&winner.payload, filter) {
                    return Ok(());
                }
                if let Some(wmeta) = extract_score_meta_from_bin(&winner.payload) {
                    if wmeta.name == metric {
                        if !metric_candidate_keys.contains(k) {
                            scratch.reserve(64 + k.len(), reserve_mem)?;
                            metric_candidate_keys.insert(k.to_string());
                        }
                    } else if !is_link_known(wmeta.experiment_id, wmeta.trace_id) {
                        let already = confirmed_links
                            .get(wmeta.experiment_id)
                            .is_some_and(|s| s.contains(&wmeta.trace_id));
                        if !already {
                            scratch.reserve(48 + wmeta.experiment_id.len(), reserve_mem)?;
                            confirmed_links
                                .entry(wmeta.experiment_id.to_string())
                                .or_default()
                                .insert(wmeta.trace_id);
                            on_visit(ExperimentScoreVisit::LinkOnly {
                                experiment_id: wmeta.experiment_id,
                                trace_id: wmeta.trace_id,
                            })?;
                        }
                    }
                    return Ok(());
                }
            }
            if !metric_candidate_keys.contains(k) {
                scratch.reserve(64 + k.len(), reserve_mem)?;
                metric_candidate_keys.insert(k.to_string());
            }
            Ok(())
        };

        for sst in &self.ssts {
            if expired() {
                return Err(timed_out());
            }
            if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                continue;
            }
            if let Some(ref zm) = sst.score_zm
                && !zm.may_match(filter, true)
            {
                continue;
            }
            visit_sst_prefix_streaming(sst, &full_prefix, self.key_ring.as_ref(), |k, entry| {
                visited += 1;
                if visited.is_multiple_of(1024) && expired() {
                    return Err(timed_out());
                }
                handle_raw_entry(&k, &entry)?;
                Ok(true)
            })?;
        }
        for (k, entry) in self.memtable.range(full_prefix.clone()..) {
            if !k.starts_with(&full_prefix) {
                break;
            }
            visited += 1;
            if visited.is_multiple_of(1024) && expired() {
                return Err(timed_out());
            }
            handle_raw_entry(k, entry)?;
        }

        note_score_entries_buffered(metric_candidate_keys.len() as u64);
        for ck in metric_candidate_keys {
            if expired() {
                return Err(timed_out());
            }
            let Some(raw_key) = ck.strip_prefix(SCORE_NS_PREFIX) else {
                continue;
            };
            let Some(winner) = self.get_exact_entry(LsmNamespace::Score, raw_key)? else {
                continue;
            };
            if winner.deleted || !raw_score_payload_may_match_filter(&winner.payload, &metric_filter)
            {
                continue;
            }
            note_score_rows_decoded_or_cloned(1);
            let sc = EvalScore::decode_bin(&winner.payload)?;
            if score_matches_filter(&sc, &metric_filter) {
                on_visit(ExperimentScoreVisit::MetricScore(sc))?;
            }
        }
        Ok(())
    }

    /// Streams live scores for one `trace_id` matching `metric` with incremental memory/deadline
    /// enforcement during the scan (never materializing an unbounded `Vec<EvalScore>` first).
    pub fn visit_trace_scores_for_metric_bounded<R, L, F>(
        &self,
        trace_id: TraceId,
        metric: &str,
        deadline: Option<std::time::Instant>,
        reserve_mem: &R,
        release_mem: &L,
        mut on_score: F,
    ) -> Result<()>
    where
        R: Fn(usize) -> Result<()>,
        L: Fn(usize),
        F: FnMut(EvalScore) -> Result<()>,
    {
        struct ScratchGuard<'a, Rel: Fn(usize)> {
            reserved: usize,
            release: &'a Rel,
        }
        impl<Rel: Fn(usize)> ScratchGuard<'_, Rel> {
            fn reserve<Res: Fn(usize) -> Result<()>>(
                &mut self,
                bytes: usize,
                reserve_fn: &Res,
            ) -> Result<()> {
                if bytes > 0 {
                    reserve_fn(bytes)?;
                    self.reserved = self.reserved.saturating_add(bytes);
                }
                Ok(())
            }
        }
        impl<Rel: Fn(usize)> Drop for ScratchGuard<'_, Rel> {
            fn drop(&mut self) {
                if self.reserved > 0 {
                    (self.release)(self.reserved);
                }
            }
        }

        let filter = EvalScoreFilter {
            trace_id: Some(trace_id),
            name: Some(metric.to_string()),
            ..Default::default()
        };
        let expired = || deadline.is_some_and(|dl| std::time::Instant::now() >= dl);
        let timed_out = || {
            DbError::Timeout("query exceeded max_query_ms deadline during execution".into())
        };

        let cached = self
            .hot_score_cache
            .read()
            .ok()
            .and_then(|g| g.clone());
        if let Some(hot) = cached {
            let mut visited = 0usize;
            return hot.try_for_each(&filter, |sc| {
                visited += 1;
                if visited.is_multiple_of(1024) && expired() {
                    return Err(timed_out());
                }
                note_score_rows_decoded_or_cloned(1);
                on_score(sc.clone())
            });
        }

        if self.all_sources_pruned_by_zonemap(&filter) {
            return Ok(());
        }

        let full_prefix = format!("{SCORE_NS_PREFIX}{}:", trace_id.to_hex());
        let mut visited = 0usize;

        if self.is_disjoint_compacted_scores() {
            let mut sst_order: Vec<usize> = (0..self.ssts.len()).collect();
            sst_order.sort_by(|&a, &b| self.ssts[a].min_key.cmp(&self.ssts[b].min_key));
            for idx in sst_order {
                if expired() {
                    return Err(timed_out());
                }
                let sst = &self.ssts[idx];
                if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                    continue;
                }
                if let Some(ref zm) = sst.score_zm
                    && !zm.may_match(&filter, true)
                {
                    continue;
                }
                visit_sst_prefix_streaming(
                    sst,
                    &full_prefix,
                    self.key_ring.as_ref(),
                    |k, entry| {
                        visited += 1;
                        if visited.is_multiple_of(1024) && expired() {
                            return Err(timed_out());
                        }
                        if entry.deleted || !k.starts_with(&full_prefix) {
                            return Ok(true);
                        }
                        if !raw_score_payload_may_match_filter(&entry.payload, &filter) {
                            return Ok(true);
                        }
                        note_score_rows_decoded_or_cloned(1);
                        let sc = EvalScore::decode_bin(&entry.payload)?;
                        if score_matches_filter(&sc, &filter) {
                            on_score(sc)?;
                        }
                        Ok(true)
                    },
                )?;
            }
            return Ok(());
        }

        let mut scratch = ScratchGuard {
            reserved: 0,
            release: release_mem,
        };
        let mut candidate_keys: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();

        for sst in &self.ssts {
            if expired() {
                return Err(timed_out());
            }
            if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                continue;
            }
            if let Some(ref zm) = sst.score_zm
                && !zm.may_match(&filter, true)
            {
                continue;
            }
            visit_sst_prefix_streaming(sst, &full_prefix, self.key_ring.as_ref(), |k, entry| {
                visited += 1;
                if visited.is_multiple_of(1024) && expired() {
                    return Err(timed_out());
                }
                if !entry.deleted
                    && k.starts_with(&full_prefix)
                    && raw_score_payload_may_match_filter(&entry.payload, &filter)
                    && !candidate_keys.contains(&k)
                {
                    scratch.reserve(64 + k.len(), reserve_mem)?;
                    candidate_keys.insert(k);
                }
                Ok(true)
            })?;
        }
        for (k, entry) in self.memtable.range(full_prefix.clone()..) {
            if !k.starts_with(&full_prefix) {
                break;
            }
            visited += 1;
            if visited.is_multiple_of(1024) && expired() {
                return Err(timed_out());
            }
            if !entry.deleted
                && raw_score_payload_may_match_filter(&entry.payload, &filter)
                && !candidate_keys.contains(k)
            {
                scratch.reserve(64 + k.len(), reserve_mem)?;
                candidate_keys.insert(k.clone());
            }
        }

        for ck in candidate_keys {
            if expired() {
                return Err(timed_out());
            }
            let Some(raw_key) = ck.strip_prefix(SCORE_NS_PREFIX) else {
                continue;
            };
            let Some(winner) = self.get_exact_entry(LsmNamespace::Score, raw_key)? else {
                continue;
            };
            if winner.deleted || !raw_score_payload_may_match_filter(&winner.payload, &filter) {
                continue;
            }
            note_score_rows_decoded_or_cloned(1);
            let sc = EvalScore::decode_bin(&winner.payload)?;
            if score_matches_filter(&sc, &filter) {
                on_score(sc)?;
            }
        }
        Ok(())
    }

    /// Zero-clone, zero-`RowMap` filtered columnar/indexed score aggregation supporting
    /// global (`None`), `GROUP BY name`, `GROUP BY custom_eval_config_id`,
    /// `GROUP BY project_id`, and `GROUP BY toStartOfHour(created_ns)`.
    pub fn aggregate_scores_filtered(
        &self,
        filter: &EvalScoreFilter,
        group_by: EvalScoreGroupBy,
    ) -> Result<Vec<EvalScoreGroupAgg>> {
        if filter.is_statically_empty() || self.all_sources_pruned_by_zonemap(filter) {
            return Ok(empty_score_agg_result(group_by));
        }

        // O(1) zero-I/O metadata rollup fast path (works on BOTH Hot SSD & stateless Cold S3/GCS!).
        if let Some(rolled) = self.try_aggregate_scores_from_rollups(filter, group_by) {
            return Ok(rolled);
        }

        // For `trace_id` queries when hot cache isn't built yet, use O(log B) cold seek directly!
        if filter.trace_id.is_some() {
            let cached = self
                .hot_score_cache
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Some(hot) = cached {
                return Ok(hot.aggregate(filter, group_by));
            }
            let mut acc = ScoreAggAccumulator::new(group_by);
            let mut scan_filter = filter.clone();
            scan_filter.limit = None;
            scan_filter.desc_created_at = false;
            if self.is_disjoint_compacted_scores() {
                self.aggregate_scores_disjoint_streaming(&scan_filter, &mut acc)?;
                return Ok(acc.finalize());
            }
            let scores = self.query_scores_by_trace_cold(&scan_filter)?;
            for sc in &scores {
                acc.add_score(sc);
            }
            return Ok(acc.finalize());
        }

        if let Some(hot) = self.get_or_build_hot_score_index()? {
            return Ok(hot.aggregate(filter, group_by));
        }

        let mut acc = ScoreAggAccumulator::new(group_by);
        let mut scan_filter = filter.clone();
        scan_filter.limit = None;
        scan_filter.desc_created_at = false;
        if self.is_disjoint_compacted_scores() {
            self.aggregate_scores_disjoint_streaming(&scan_filter, &mut acc)?;
            return Ok(acc.finalize());
        }
        self.for_each_score_filtered_disk(&scan_filter, |sc| {
            acc.add_score(sc);
        })?;
        Ok(acc.finalize())
    }

    /// Returns `true` when at least one SST in this store carries a `0xB4` `SCOL` columnar score index.
    pub fn has_scol_index(&self) -> bool {
        self.ssts.iter().any(|s| !s.scol_granules.is_empty())
    }

    /// Zero-allocation slab-streaming binary score aggregation across disjoint compacted L1 SSTs:
    /// prefers the `0xB4` `SCOL` columnar score projection granules (reads ONLY `(trace_id, name,
    /// value_num, pass, created_ns, ...)` without touching large `rationale` text blobs!), and
    /// transparently falls back to `8 MiB` slab-streaming over raw LZ4 row blocks for legacy `.tsst`.
    fn aggregate_scores_disjoint_streaming(
        &self,
        filter: &EvalScoreFilter,
        acc: &mut ScoreAggAccumulator,
    ) -> Result<()> {
        let full_prefix = match filter.trace_id {
            Some(tid) => format!("{SCORE_NS_PREFIX}{}:", tid.to_hex()),
            None => SCORE_NS_PREFIX.to_string(),
        };
        for sst in &self.ssts {
            if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                continue;
            }
            if let Some(ref zm) = sst.score_zm
                && !zm.may_match(filter, true)
            {
                continue;
            }
            if filter.raw_span_id.is_none()
                && filter.source.is_none()
                && filter.annotator.is_none()
                && filter.experiment_id.is_none()
                && !filter.require_experiment_id
                && !sst.scol_granules.is_empty()
                && scol_can_answer_sst(sst, filter)
            {
                aggregate_sst_from_scol(sst, filter, self.key_ring.as_ref(), acc)?;
                continue;
            }
            visit_sst_prefix_raw_slices(
                sst,
                &full_prefix,
                self.key_ring.as_ref(),
                |k, deleted, payload| {
                    if deleted || !k.starts_with(&full_prefix) {
                        return Ok(true);
                    }
                    if !raw_score_payload_may_match_filter(payload, filter) {
                        return Ok(true);
                    }
                    let raw = extract_score_agg_fields_fast(payload).ok_or_else(|| {
                        DbError::Corruption("corrupt EvalScore binary payload in .tsst".into())
                    })?;
                    if raw_score_matches_filter(&raw, filter) {
                        acc.add_raw_fields(&raw);
                    }
                    Ok(true)
                },
            )?;
        }
        Ok(())
    }

    /// True when memtable has no score entries, NO score-bearing SST carries tombstones,
    /// and all score-bearing SST key ranges are strictly disjoint (so every live score key
    /// appears in at most one SST and O(1) `0xB3` rollups are 100% exact!).
    fn is_disjoint_score_ssts_no_tombstones(&self) -> bool {
        if self.memtable_has_scores() {
            return false;
        }
        let mut ranges: Vec<(&str, &str)> = Vec::new();
        for sst in &self.ssts {
            if !sst_key_range_overlaps_prefix(sst, SCORE_NS_PREFIX) {
                continue;
            }
            let Some(ref r) = sst.score_rollup else {
                return false;
            };
            if r.has_tombstones {
                return false;
            }
            if r.score_count == 0 {
                continue;
            }
            if sst.min_key.is_empty() || sst.max_key.is_empty() {
                return false;
            }
            ranges.push((sst.min_key.as_str(), sst.max_key.as_str()));
        }
        if ranges.len() <= 1 {
            return true;
        }
        ranges.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for w in ranges.windows(2) {
            if w[0].1 >= w[1].0 {
                return false;
            }
        }
        true
    }

    /// Answer `aggregate_scores_filtered` in O(1) (`< 0.1 ms`, ZERO block reads / ZERO GCS GETs)
    /// directly from per-`.tsst` `0xB3` metadata rollups whenever every invariant holds strictly.
    fn try_aggregate_scores_from_rollups(
        &self,
        filter: &EvalScoreFilter,
        group_by: EvalScoreGroupBy,
    ) -> Option<Vec<EvalScoreGroupAgg>> {
        if filter.trace_id.is_some()
            || filter.raw_trace_id.is_some()
            || filter.span_id.is_some()
            || filter.raw_span_id.is_some()
            || filter.source.is_some()
            || filter.annotator.is_some()
            || filter.experiment_id.is_some()
            || filter.require_experiment_id
        {
            return None;
        }
        if !self.is_disjoint_score_ssts_no_tombstones() {
            return None;
        }
        let mut global = AggSlot::new();
        let mut by_str: HashMap<Option<String>, AggSlot> = HashMap::new();
        let mut by_hour: HashMap<u64, AggSlot> = HashMap::new();

        for sst in &self.ssts {
            if !sst_key_range_overlaps_prefix(sst, SCORE_NS_PREFIX) {
                continue;
            }
            let r = sst.score_rollup.as_ref()?;
            if r.score_count == 0 {
                continue;
            }
            if let Some(lo) = filter.min_created_ns {
                if r.max_created_ns < lo {
                    continue;
                }
                if r.min_created_ns < lo {
                    return None;
                }
            }
            if let Some(hi) = filter.max_created_ns {
                if r.min_created_ns > hi {
                    continue;
                }
                if r.max_created_ns > hi {
                    return None;
                }
            }
            match group_by {
                EvalScoreGroupBy::None
                    if filter.project_id.is_none()
                        && filter.name.is_none()
                        && filter.custom_eval_config_id.is_none() =>
                {
                    global.merge(&r.total);
                }
                EvalScoreGroupBy::None | EvalScoreGroupBy::Name | EvalScoreGroupBy::ProjectId
                    if filter.custom_eval_config_id.is_none() =>
                {
                    let pn = r.by_project_name.as_ref()?;
                    for (pid_opt, name, slot) in pn {
                        if let Some(ref want_pid) = filter.project_id
                            && pid_opt.as_deref() != Some(want_pid.as_str())
                        {
                            continue;
                        }
                        if let Some(ref want_name) = filter.name
                            && name != want_name
                        {
                            continue;
                        }
                        match group_by {
                            EvalScoreGroupBy::None => global.merge(slot),
                            EvalScoreGroupBy::Name => {
                                by_str
                                    .entry(Some(name.clone()))
                                    .or_insert_with(AggSlot::new)
                                    .merge(slot);
                            }
                            EvalScoreGroupBy::ProjectId => {
                                by_str
                                    .entry(pid_opt.clone())
                                    .or_insert_with(AggSlot::new)
                                    .merge(slot);
                            }
                            _ => unreachable!(),
                        }
                    }
                }
                EvalScoreGroupBy::None | EvalScoreGroupBy::CustomEvalConfigId
                    if filter.project_id.is_none() && filter.name.is_none() =>
                {
                    let cfgs = r.by_config.as_ref()?;
                    for (cfg_opt, slot) in cfgs {
                        if let Some(ref want_cfg) = filter.custom_eval_config_id
                            && cfg_opt.as_deref() != Some(want_cfg.as_str())
                        {
                            continue;
                        }
                        match group_by {
                            EvalScoreGroupBy::None => global.merge(slot),
                            EvalScoreGroupBy::CustomEvalConfigId => {
                                by_str
                                    .entry(cfg_opt.clone())
                                    .or_insert_with(AggSlot::new)
                                    .merge(slot);
                            }
                            _ => unreachable!(),
                        }
                    }
                }
                EvalScoreGroupBy::HourBucket
                    if filter.project_id.is_none()
                        && filter.name.is_none()
                        && filter.custom_eval_config_id.is_none() =>
                {
                    let hours = r.by_hour.as_ref()?;
                    for (h, slot) in hours {
                        by_hour
                            .entry(*h)
                            .or_insert_with(AggSlot::new)
                            .merge(slot);
                    }
                }
                _ => return None,
            }
        }

        Some(match group_by {
            EvalScoreGroupBy::None => vec![global.into_group(None, None)],
            EvalScoreGroupBy::Name
            | EvalScoreGroupBy::ProjectId
            | EvalScoreGroupBy::CustomEvalConfigId => by_str
                .into_iter()
                .map(|(k, slot)| slot.into_group(k, None))
                .collect(),
            EvalScoreGroupBy::HourBucket => by_hour
                .into_iter()
                .map(|(h, slot)| slot.into_group(None, Some(h)))
                .collect(),
        })
    }

    fn has_remote_only_ssts(&self) -> bool {
        self.ssts
            .iter()
            .any(|s| s.remote_key.is_some() && !s.path.exists())
    }

    fn memtable_has_scores(&self) -> bool {
        self.memtable
            .range(SCORE_NS_PREFIX.to_string()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(SCORE_NS_PREFIX))
    }

    /// True when all score-bearing SSTs are non-overlapping compacted L1 runs AND memtable
    /// contains no score entries — enabling 100% zero-`BTreeMap` streaming & full secondary pruning!
    fn is_disjoint_compacted_scores(&self) -> bool {
        if self.memtable_has_scores() {
            return false;
        }
        let mut score_ranges: Vec<(&str, &str)> = Vec::new();
        for sst in &self.ssts {
            if let Some(ref zm) = sst.score_zm
                && zm.score_count == 0
                && !zm.has_tombstones
            {
                continue;
            }
            if sst.level < 1 {
                return false;
            }
            if sst.min_key.is_empty() || sst.max_key.is_empty() {
                return false;
            }
            score_ranges.push((sst.min_key.as_str(), sst.max_key.as_str()));
        }
        if score_ranges.len() <= 1 {
            return true;
        }
        score_ranges.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for w in score_ranges.windows(2) {
            if w[0].1 >= w[1].0 {
                return false;
            }
        }
        true
    }

    /// A purge may skip score discovery only when all SSTs are mounted and none
    /// can contain a live score. Overestimates (including stale versions) are OK.
    pub(crate) fn score_count_bound_for_purge(&self) -> Result<usize> {
        if !self.pending_remote.is_empty() {
            return Err(DbError::InvalidArgument(
                "cannot purge user data while remote Eval SSTs are detached".into(),
            ));
        }
        Ok(self.estimated_score_count())
    }

    fn estimated_score_count(&self) -> usize {
        let mut total = 0usize;
        for sst in &self.ssts {
            if let Some(ref zm) = sst.score_zm {
                total = total.saturating_add(zm.score_count as usize);
            } else {
                total = total.saturating_add(sst._entry_count as usize);
            }
        }
        if self.memtable_has_scores() {
            total = total.saturating_add(self.memtable.len());
        }
        total
    }

    fn all_sources_pruned_by_zonemap(&self, filter: &EvalScoreFilter) -> bool {
        if self.memtable_has_scores() {
            return false;
        }
        let disjoint = self.is_disjoint_compacted_scores();
        for sst in &self.ssts {
            if !sst_key_range_overlaps_scores(sst, filter.trace_id) {
                continue;
            }
            match &sst.score_zm {
                Some(zm) => {
                    let allow_sec = disjoint || !zm.has_tombstones;
                    // For non-disjoint SSTs, only prune safely on `score_count == 0` or `trace_id`
                    // unless we are disjoint L1!
                    if zm.may_match(filter, disjoint && allow_sec) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        true
    }

    fn get_or_build_hot_score_index(&self) -> Result<Option<Arc<ScoreHotIndex>>> {
        if let Ok(guard) = self.hot_score_cache.read()
            && let Some(ref hot) = *guard
        {
            return Ok(Some(Arc::clone(hot)));
        }
        if self.has_remote_only_ssts() || self.estimated_score_count() > MAX_HOT_SCORE_CACHE_ENTRIES
        {
            return Ok(None);
        }
        let Ok(mut write_guard) = self.hot_score_cache.write() else {
            return Ok(None);
        };
        if let Some(ref hot) = *write_guard {
            return Ok(Some(Arc::clone(hot)));
        }
        let mut live_scores = Vec::with_capacity(self.estimated_score_count().min(65_536));
        let empty_filter = EvalScoreFilter::default();
        self.for_each_score_filtered_disk(&empty_filter, |sc| {
            live_scores.push(sc.clone());
        })?;
        if live_scores.len() > MAX_HOT_SCORE_CACHE_ENTRIES {
            return Ok(None);
        }
        let hot = Arc::new(ScoreHotIndex::build(live_scores));
        *write_guard = Some(Arc::clone(&hot));
        Ok(Some(hot))
    }

    /// Direct O(log B) cold point/prefix seek for `filter.trace_id = Some(tid)`:
    /// prunes SSTs via key range + `trace_id_bloom`, opens each surviving SST ONCE,
    /// binary searches `sst.blocks` for `1:{tid_hex}:`, and resolves LWW over only
    /// that single trace's entries!
    fn query_scores_by_trace_cold(&self, filter: &EvalScoreFilter) -> Result<Vec<EvalScore>> {
        let Some(tid) = filter.trace_id else {
            return Ok(Vec::new());
        };
        let full_prefix = format!("{SCORE_NS_PREFIX}{}:", tid.to_hex());
        let merged = self.merged_prefix(full_prefix, Some(filter))?;
        let mut out = Vec::new();
        for (_, entry) in merged {
            if entry.deleted {
                continue;
            }
            if !raw_score_payload_may_match_filter(&entry.payload, filter) {
                continue;
            }
            note_score_rows_decoded_or_cloned(1);
            let sc = EvalScore::decode_bin(&entry.payload)?;
            if score_matches_filter(&sc, filter) {
                out.push(sc);
                if !filter.desc_created_at
                    && let Some(lim) = filter.limit
                    && out.len() >= lim
                {
                    break;
                }
            }
        }
        if filter.desc_created_at {
            out.sort_unstable_by(|a, b| {
                b.created_ns
                    .cmp(&a.created_ns)
                    .then_with(|| a.score_id.cmp(&b.score_id))
            });
            if let Some(lim) = filter.limit {
                out.truncate(lim);
            }
        }
        Ok(out)
    }

    /// Disk-streaming filtered score visitor with zone-map pruning, single-file-handle
    /// sequential block I/O, and zero-`BTreeMap` streaming on disjoint compacted L1 runs.
    fn for_each_score_filtered_disk<F>(&self, filter: &EvalScoreFilter, f: F) -> Result<()>
    where
        F: FnMut(&EvalScore),
    {
        self.for_each_score_filtered_disk_until(filter, None, f)
    }

    /// [`Self::for_each_score_filtered_disk`] with a query deadline: once `deadline` passes it
    /// returns `DbError::Timeout`, checked before each SST, on every candidate winner point
    /// lookup and every 1,024 streamed SST entries, memtable entries or merged entries.
    fn for_each_score_filtered_disk_until<F>(
        &self,
        filter: &EvalScoreFilter,
        deadline: Option<std::time::Instant>,
        mut f: F,
    ) -> Result<()>
    where
        F: FnMut(&EvalScore),
    {
        let expired = || deadline.is_some_and(|dl| std::time::Instant::now() >= dl);
        let timed_out = || {
            DbError::Timeout("query exceeded max_query_ms deadline during execution".into())
        };
        let full_prefix = match filter.trace_id {
            Some(tid) => format!("{SCORE_NS_PREFIX}{}:", tid.to_hex()),
            None => SCORE_NS_PREFIX.to_string(),
        };
        let disjoint = self.is_disjoint_compacted_scores();
        let mut emitted = 0usize;
        // Entries visited so far, for the deadline check every 1,024 entries.
        let mut visited = 0usize;

        if disjoint {
            // 100% zero-`BTreeMap` streaming directly over disjoint compacted L1 SST blocks!
            let mut sst_order: Vec<usize> = (0..self.ssts.len()).collect();
            sst_order.sort_by(|&a, &b| self.ssts[a].min_key.cmp(&self.ssts[b].min_key));
            for idx in sst_order {
                if expired() {
                    return Err(timed_out());
                }
                let sst = &self.ssts[idx];
                if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                    continue;
                }
                if let Some(ref zm) = sst.score_zm
                    && !zm.may_match(filter, true)
                {
                    continue;
                }
                let mut stop = false;
                visit_sst_prefix_streaming(
                    sst,
                    &full_prefix,
                    self.key_ring.as_ref(),
                    |k, entry| {
                        if stop {
                            return Ok(false);
                        }
                        visited += 1;
                        if visited.is_multiple_of(1024) && expired() {
                            return Err(timed_out());
                        }
                        if entry.deleted || !k.starts_with(&full_prefix) {
                            return Ok(true);
                        }
                        // Pre-filter via zero-alloc binary metadata scan before full EvalScore::decode_bin!
                        if !raw_score_payload_may_match_filter(&entry.payload, filter) {
                            return Ok(true);
                        }
                        note_score_rows_decoded_or_cloned(1);
                        let sc = EvalScore::decode_bin(&entry.payload)?;
                        if score_matches_filter(&sc, filter) {
                            f(&sc);
                            emitted += 1;
                            if !filter.desc_created_at
                                && let Some(lim) = filter.limit
                                && emitted >= lim
                            {
                                stop = true;
                                return Ok(false);
                            }
                        }
                        Ok(true)
                    },
                )?;
                if stop {
                    break;
                }
            }
            return Ok(());
        }

        // When filtering by experiment or for human annotations (with no trace_id), avoid
        // copying every unrelated score across L0 SSTs + memtable into a full-store BTreeMap
        // under the read lock: first collect only candidate matching keys from zone-map-eligible
        // SSTs and the memtable, then verify each candidate's exact LWW winner via O(log B)
        // point lookup (`get_exact_entry`) across all SSTs + memtable. A key's winner that
        // matches is a live matching entry of its own source, so that source is never pruned.
        if filter.trace_id.is_none() && is_sparse_score_filter(filter) {
            let mut candidate_keys: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            for sst in &self.ssts {
                if expired() {
                    return Err(timed_out());
                }
                if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                    continue;
                }
                if let Some(ref zm) = sst.score_zm
                    && !zm.may_match(filter, true)
                {
                    continue;
                }
                visit_sst_prefix_streaming(
                    sst,
                    &full_prefix,
                    self.key_ring.as_ref(),
                    |k, entry| {
                        visited += 1;
                        if visited.is_multiple_of(1024) && expired() {
                            return Err(timed_out());
                        }
                        if !entry.deleted
                            && k.starts_with(&full_prefix)
                            && raw_score_payload_may_match_filter(&entry.payload, filter)
                        {
                            candidate_keys.insert(k);
                        }
                        Ok(true)
                    },
                )?;
            }
            for (k, entry) in self.memtable.range(full_prefix.clone()..) {
                if !k.starts_with(&full_prefix) {
                    break;
                }
                visited += 1;
                if visited.is_multiple_of(1024) && expired() {
                    return Err(timed_out());
                }
                if !entry.deleted && raw_score_payload_may_match_filter(&entry.payload, filter) {
                    candidate_keys.insert(k.clone());
                }
            }
            note_score_entries_buffered(candidate_keys.len() as u64);
            for ck in candidate_keys {
                if expired() {
                    return Err(timed_out());
                }
                let Some(raw_key) = ck.strip_prefix(SCORE_NS_PREFIX) else {
                    continue;
                };
                let Some(winner) = self.get_exact_entry(LsmNamespace::Score, raw_key)? else {
                    continue;
                };
                if winner.deleted || !raw_score_payload_may_match_filter(&winner.payload, filter) {
                    continue;
                }
                note_score_rows_decoded_or_cloned(1);
                let sc = EvalScore::decode_bin(&winner.payload)?;
                if score_matches_filter(&sc, filter) {
                    f(&sc);
                    emitted += 1;
                    if !filter.desc_created_at
                        && let Some(lim) = filter.limit
                        && emitted >= lim
                    {
                        break;
                    }
                }
            }
            return Ok(());
        }

        // Overlapping SSTs / active memtable: resolve LWW accurately while still skipping
        // empty-score SSTs and `trace_id`-pruned SSTs!
        let mut merged: BTreeMap<String, LsmEntry> = BTreeMap::new();
        for sst in &self.ssts {
            if expired() {
                return Err(timed_out());
            }
            if !sst_key_range_overlaps_prefix(sst, &full_prefix) {
                continue;
            }
            if let Some(ref zm) = sst.score_zm
                && !zm.may_match(filter, false)
            {
                continue;
            }
            visit_sst_prefix_streaming(
                sst,
                &full_prefix,
                self.key_ring.as_ref(),
                |k, entry| {
                    visited += 1;
                    if visited.is_multiple_of(1024) && expired() {
                        return Err(timed_out());
                    }
                    if k.starts_with(&full_prefix) {
                        match merged.get(&k) {
                            Some(curr) if curr.version_ns > entry.version_ns => {}
                            _ => {
                                merged.insert(k, entry);
                            }
                        }
                    }
                    Ok(true)
                },
            )?;
        }

        for (k, entry) in self.memtable.range(full_prefix.clone()..) {
            if !k.starts_with(&full_prefix) {
                break;
            }
            visited += 1;
            if visited.is_multiple_of(1024) && expired() {
                return Err(timed_out());
            }
            match merged.get(k) {
                Some(curr) if curr.version_ns > entry.version_ns => {}
                _ => {
                    merged.insert(k.clone(), entry.clone());
                }
            }
        }
        note_score_entries_buffered(merged.len() as u64);

        for (_, entry) in merged {
            visited += 1;
            if visited.is_multiple_of(1024) && expired() {
                return Err(timed_out());
            }
            if entry.deleted {
                continue;
            }
            if !raw_score_payload_may_match_filter(&entry.payload, filter) {
                continue;
            }
            note_score_rows_decoded_or_cloned(1);
            let sc = EvalScore::decode_bin(&entry.payload)?;
            if score_matches_filter(&sc, filter) {
                f(&sc);
                emitted += 1;
                if !filter.desc_created_at
                    && let Some(lim) = filter.limit
                    && emitted >= lim
                {
                    break;
                }
            }
        }
        Ok(())
    }

    pub fn put_dataset(&mut self, ds: &DatasetSnapshot) -> Result<()> {
        self.put_raw(LsmNamespace::Dataset, &ds.lsm_key(), ds.created_ns, ds.encode_bin())
    }

    pub fn get_dataset(&self, name: &str, version: Option<u32>) -> Result<Option<DatasetSnapshot>> {
        if !self.pending_remote.is_empty() {
            return Err(DbError::Storage(
                "cannot resolve dataset versions with detached Eval SSTs".into(),
            ));
        }
        if let Some(v) = version {
            let key = format!("{name}:v{v:06}");
            return match self.get_exact(LsmNamespace::Dataset, &key)? {
                Some(b) => Ok(Some(DatasetSnapshot::decode_bin(&b)?)),
                None => Ok(None),
            };
        }
        let rows = self.scan_prefix(LsmNamespace::Dataset, &format!("{name}:v"))?;
        let mut latest: Option<DatasetSnapshot> = None;
        for (_, b) in rows {
            let ds = DatasetSnapshot::decode_bin(&b)?;
            // "foo:variant" shares the "foo:v" key prefix with versions of "foo".
            if ds.name == name && latest.as_ref().is_none_or(|l| ds.version > l.version) {
                latest = Some(ds);
            }
        }
        Ok(latest)
    }

    pub fn all_datasets(&self) -> Result<Vec<DatasetSnapshot>> {
        let rows = self.scan_prefix(LsmNamespace::Dataset, "")?;
        rows.into_iter()
            .map(|(_, b)| DatasetSnapshot::decode_bin(&b))
            .collect()
    }

    pub fn put_experiment(&mut self, exp: &Experiment) -> Result<()> {
        self.put_raw(
            LsmNamespace::Experiment,
            &exp.experiment_id,
            exp.created_ns,
            exp.encode_bin(),
        )
    }

    pub fn get_experiment(&self, experiment_id: &str) -> Result<Option<Experiment>> {
        match self.get_exact(LsmNamespace::Experiment, experiment_id)? {
            Some(b) => Ok(Some(Experiment::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_experiments(&self) -> Result<Vec<Experiment>> {
        let rows = self.scan_prefix(LsmNamespace::Experiment, "")?;
        rows.into_iter()
            .map(|(_, b)| Experiment::decode_bin(&b))
            .collect()
    }

    pub fn put_checkpoint(&mut self, cp: &ReplayCheckpoint) -> Result<()> {
        self.put_raw(LsmNamespace::Checkpoint, &cp.lsm_key(), cp.created_ns, cp.encode_bin())
    }

    pub fn checkpoints_for_trace(&self, trace_id: &TraceId) -> Result<Vec<ReplayCheckpoint>> {
        let rows = self.scan_prefix(LsmNamespace::Checkpoint, &format!("{}:", trace_id.to_hex()))?;
        rows.into_iter()
            .map(|(_, b)| ReplayCheckpoint::decode_bin(&b))
            .collect()
    }

    pub fn all_checkpoints(&self) -> Result<Vec<ReplayCheckpoint>> {
        let rows = self.scan_prefix(LsmNamespace::Checkpoint, "")?;
        rows.into_iter()
            .map(|(_, b)| ReplayCheckpoint::decode_bin(&b))
            .collect()
    }

    pub(crate) fn get_checkpoint(&self, lsm_key: &str) -> Result<Option<ReplayCheckpoint>> {
        match self.get_exact(LsmNamespace::Checkpoint, lsm_key)? {
            Some(b) => Ok(Some(ReplayCheckpoint::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn put_generation(&mut self, generation: &PolicyGeneration) -> Result<()> {
        self.put_raw(
            LsmNamespace::Generation,
            &generation.generation_id,
            generation.created_ns,
            generation.encode_bin(),
        )
    }

    pub fn all_generations(&self) -> Result<Vec<PolicyGeneration>> {
        let rows = self.scan_prefix(LsmNamespace::Generation, "")?;
        rows.into_iter()
            .map(|(_, b)| PolicyGeneration::decode_bin(&b))
            .collect()
    }

    pub fn put_rl_signal(&mut self, sig: &RlSignal) -> Result<()> {
        self.put_raw(
            LsmNamespace::RlSignal,
            &sig.lsm_key(),
            sig.created_ns,
            sig.encode_bin(),
        )
    }

    pub fn all_rl_signals(&self) -> Result<Vec<RlSignal>> {
        let rows = self.scan_prefix(LsmNamespace::RlSignal, "")?;
        rows.into_iter()
            .map(|(_, b)| RlSignal::decode_bin(&b))
            .collect()
    }

    pub fn put_memory(&mut self, mem: &MemoryRecord) -> Result<()> {
        self.put_raw(
            LsmNamespace::Memory,
            &mem.memory_id,
            mem.recorded_ns,
            mem.encode_bin(),
        )
    }

    pub fn get_memory(&self, memory_id: &str) -> Result<Option<MemoryRecord>> {
        match self.get_exact(LsmNamespace::Memory, memory_id)? {
            Some(b) => Ok(Some(MemoryRecord::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_memories(&self) -> Result<Vec<MemoryRecord>> {
        let rows = self.scan_prefix(LsmNamespace::Memory, "")?;
        rows.into_iter()
            .map(|(_, b)| MemoryRecord::decode_bin(&b))
            .collect()
    }

    pub fn put_sensor_frame(&mut self, frame: &SensorFrame) -> Result<()> {
        self.put_raw(
            LsmNamespace::SensorFrame,
            &frame.lsm_key(),
            frame.timestamp_ns,
            frame.encode_bin(),
        )
    }

    pub(crate) fn put_sensor_frame_with_marker(
        &mut self,
        frame: &SensorFrame,
        nan_positional: bool,
    ) -> Result<()> {
        self.put_raw(
            LsmNamespace::SensorFrame,
            &frame.lsm_key(),
            frame.timestamp_ns,
            frame.encode_bin_with_marker(nan_positional),
        )
    }

    pub fn all_sensor_frames(&self) -> Result<Vec<SensorFrame>> {
        let rows = self.scan_prefix(LsmNamespace::SensorFrame, "")?;
        rows.into_iter()
            .map(|(_, b)| SensorFrame::decode_bin(&b))
            .collect()
    }

    pub(crate) fn get_sensor_frame(&self, lsm_key: &str) -> Result<Option<SensorFrame>> {
        match self.get_exact(LsmNamespace::SensorFrame, lsm_key)? {
            Some(b) => Ok(Some(SensorFrame::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub(crate) fn get_media_asset(&self, lsm_key: &str) -> Result<Option<MediaAsset>> {
        match self.get_exact(LsmNamespace::MediaAsset, lsm_key)? {
            Some(b) => Ok(Some(MediaAsset::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn put_plan(&mut self, plan: &PlanGraph) -> Result<()> {
        self.put_raw(
            LsmNamespace::PlanGraph,
            &plan.lsm_key(),
            plan.created_ns,
            plan.encode_bin(),
        )
    }

    pub fn all_plans(&self) -> Result<Vec<PlanGraph>> {
        let rows = self.scan_prefix(LsmNamespace::PlanGraph, "")?;
        rows.into_iter()
            .map(|(_, b)| PlanGraph::decode_bin(&b))
            .collect()
    }

    pub fn put_media_asset(&mut self, asset: &MediaAsset) -> Result<()> {
        self.put_raw(
            LsmNamespace::MediaAsset,
            &asset.lsm_key(),
            asset.timestamp_ns,
            asset.encode_bin(),
        )
    }

    pub(crate) fn has_pending_remote_ssts(&self) -> bool {
        !self.pending_remote.is_empty()
    }

    /// Whether any live SST is backed by an object in an attached remote store. A whole-DB TDE
    /// upgrade uploads a sealed copy of such an object under a new key and retires the old one.
    pub(crate) fn has_attached_remote_ssts(&self) -> bool {
        self.ssts
            .iter()
            .any(|s| s.remote_key.is_some() && s.remote_store.is_some())
    }

    pub fn all_media_assets(&self) -> Result<Vec<MediaAsset>> {
        let rows = self.scan_prefix(LsmNamespace::MediaAsset, "")?;
        rows.into_iter()
            .map(|(_, b)| MediaAsset::decode_bin(&b))
            .collect()
    }

    pub fn delete_media_asset(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::MediaAsset, lsm_key, version_ns)
    }

    pub fn put_computer_action(&mut self, action: &ComputerAction) -> Result<()> {
        self.put_raw(
            LsmNamespace::ComputerAction,
            &action.lsm_key(),
            action.timestamp_ns,
            action.encode_bin(),
        )
    }

    pub fn all_computer_actions(&self) -> Result<Vec<ComputerAction>> {
        let rows = self.scan_prefix(LsmNamespace::ComputerAction, "")?;
        rows.into_iter()
            .map(|(_, b)| ComputerAction::decode_bin(&b))
            .collect()
    }

    pub fn delete_computer_action(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::ComputerAction, lsm_key, version_ns)
    }

    pub fn put_materialized_view(&mut self, view: &MaterializedView) -> Result<()> {
        self.put_raw(
            LsmNamespace::MaterializedView,
            &view.name.to_ascii_lowercase(),
            view.last_refreshed_ns,
            view.encode_bin(),
        )
    }

    pub fn get_materialized_view(&self, name: &str) -> Result<Option<MaterializedView>> {
        match self.get_exact(LsmNamespace::MaterializedView, &name.to_ascii_lowercase())? {
            Some(b) => Ok(Some(MaterializedView::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    pub fn all_materialized_views(&self) -> Result<Vec<MaterializedView>> {
        let rows = self.scan_prefix(LsmNamespace::MaterializedView, "")?;
        rows.into_iter()
            .map(|(_, b)| MaterializedView::decode_bin(&b))
            .collect()
    }

    pub fn delete_materialized_view(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::MaterializedView,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn delete_memory(&mut self, memory_id: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Memory, memory_id, version_ns)
    }

    pub fn delete_rl_signal(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::RlSignal, lsm_key, version_ns)
    }

    pub fn delete_sensor_frame(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::SensorFrame, lsm_key, version_ns)
    }

    pub fn delete_plan(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::PlanGraph, lsm_key, version_ns)
    }

    pub fn delete_checkpoint(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Checkpoint, lsm_key, version_ns)
    }

    #[inline]
    fn has_dirty_user_tables(&self) -> bool {
        self.user_tables.values().any(|c| c.dirty)
    }

    #[inline]
    fn dirty_user_table_count(&self) -> usize {
        self.user_tables.values().filter(|c| c.dirty).count()
    }

    fn materialize_dirty_user_tables_to_memtable(&mut self) {
        for (name, entry) in self.user_tables.iter_mut() {
            if !entry.dirty {
                continue;
            }
            let ck = Self::composite_key(LsmNamespace::UserTable, name);
            match &entry.state {
                LiveUserTableState::Live(live) => {
                    let payload = live.table.encode_bin();
                    let version_ns = live.table.updated_ns;
                    let should_insert = match self.memtable.get(&ck) {
                        Some(existing) => version_ns >= existing.version_ns,
                        None => true,
                    };
                    if should_insert {
                        self.memtable_bytes += ck.len() + payload.len() + 16;
                        self.memtable.insert(
                            ck,
                            LsmEntry {
                                version_ns,
                                deleted: false,
                                payload,
                            },
                        );
                    }
                }
                LiveUserTableState::Deleted(version_ns) => {
                    let version_ns = *version_ns;
                    let should_insert = match self.memtable.get(&ck) {
                        Some(existing) => version_ns >= existing.version_ns,
                        None => true,
                    };
                    if should_insert {
                        self.memtable_bytes += ck.len() + 16;
                        self.memtable.insert(
                            ck,
                            LsmEntry {
                                version_ns,
                                deleted: true,
                                payload: Vec::new(),
                            },
                        );
                    }
                }
            }
            entry.dirty = false;
        }
    }

    fn load_user_table_into_cache(&mut self, low: &str) -> Result<()> {
        if self.user_tables.contains_key(low) {
            return Ok(());
        }
        if let Some(entry) = self.get_exact_revision(LsmNamespace::UserTable, low)? {
            let state = if entry.deleted {
                LiveUserTableState::Deleted(entry.version_ns)
            } else {
                let tbl = UserTable::decode_bin(&entry.payload)?;
                LiveUserTableState::Live(LiveUserTable::from_user_table(tbl))
            };
            self.user_tables.insert(
                low.to_string(),
                CachedUserTable {
                    state,
                    dirty: false,
                },
            );
        }
        Ok(())
    }

    /// Return a shared reference to an already-cached live user table (zero cloning).
    pub(crate) fn get_cached_live_user_table(&self, name: &str) -> Option<&LiveUserTable> {
        let low = name.to_ascii_lowercase();
        match self.user_tables.get(&low) {
            Some(CachedUserTable {
                state: LiveUserTableState::Live(live),
                ..
            }) => Some(live),
            _ => None,
        }
    }

    /// Ensure table `name` is loaded into the in-memory live cache and return a shared reference.
    pub(crate) fn ensure_user_table_cached(&mut self, name: &str) -> Result<Option<&LiveUserTable>> {
        let low = name.to_ascii_lowercase();
        self.load_user_table_into_cache(&low)?;
        Ok(match self.user_tables.get(&low) {
            Some(CachedUserTable {
                state: LiveUserTableState::Live(live),
                ..
            }) => Some(live),
            _ => None,
        })
    }

    /// Strictly monotonic timestamp version for table `name` so create/mutate/drop/recreate
    /// events always order cleanly across SST checkpoints and WAL replay.
    pub(crate) fn next_user_table_version(&mut self, name: &str) -> Result<u64> {
        let low = name.to_ascii_lowercase();
        self.load_user_table_into_cache(&low)?;
        let prev = match self.user_tables.get(&low) {
            Some(CachedUserTable {
                state: LiveUserTableState::Live(live),
                ..
            }) => live.table.updated_ns,
            Some(CachedUserTable {
                state: LiveUserTableState::Deleted(ver),
                ..
            }) => *ver,
            None => 0,
        };
        Ok(crate::model::ids::now_unix_nanos().max(prev.saturating_add(1)))
    }

    pub fn put_user_table(&mut self, tbl: &UserTable) -> Result<()> {
        self.put_user_table_at_lsn(tbl, tbl.last_wal_lsn, false)
    }

    pub(crate) fn put_user_table_at_lsn(
        &mut self,
        tbl: &UserTable,
        wal_lsn: u64,
        respect_lsn_gate: bool,
    ) -> Result<()> {
        let low = tbl.name.to_ascii_lowercase();
        self.load_user_table_into_cache(&low)?;
        if respect_lsn_gate
            && let Some(existing) = self.user_tables.get(&low)
        {
            match &existing.state {
                LiveUserTableState::Live(live) => {
                    if wal_lsn > 0
                        && live.table.last_wal_lsn > 0
                        && wal_lsn <= live.table.last_wal_lsn
                    {
                        return Ok(());
                    }
                    if wal_lsn == 0 && tbl.updated_ns < live.table.updated_ns {
                        return Ok(());
                    }
                }
                LiveUserTableState::Deleted(del_ver) => {
                    if tbl.updated_ns < *del_ver {
                        return Ok(());
                    }
                }
            }
        }
        let mut owned = tbl.clone();
        owned.name = low.clone();
        if wal_lsn > 0 {
            owned.last_wal_lsn = wal_lsn;
        }
        self.user_tables.insert(
            low,
            CachedUserTable {
                state: LiveUserTableState::Live(LiveUserTable::from_user_table(owned)),
                dirty: true,
            },
        );
        Ok(())
    }

    pub fn delete_user_table(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_user_table_at_lsn(name, version_ns, 0, false)
    }

    pub(crate) fn delete_user_table_at_lsn(
        &mut self,
        name: &str,
        version_ns: u64,
        wal_lsn: u64,
        respect_lsn_gate: bool,
    ) -> Result<()> {
        let low = name.to_ascii_lowercase();
        self.load_user_table_into_cache(&low)?;
        if respect_lsn_gate
            && let Some(existing) = self.user_tables.get(&low)
        {
            match &existing.state {
                LiveUserTableState::Live(live) => {
                    if wal_lsn > 0
                        && live.table.last_wal_lsn > 0
                        && wal_lsn <= live.table.last_wal_lsn
                    {
                        return Ok(());
                    }
                    if version_ns < live.table.updated_ns {
                        return Ok(());
                    }
                }
                LiveUserTableState::Deleted(del_ver) => {
                    if version_ns <= *del_ver {
                        return Ok(());
                    }
                }
            }
        }
        let eff_ver = match self.user_tables.get(&low) {
            Some(CachedUserTable {
                state: LiveUserTableState::Live(live),
                ..
            }) => version_ns.max(live.table.updated_ns),
            Some(CachedUserTable {
                state: LiveUserTableState::Deleted(del_ver),
                ..
            }) => version_ns.max(*del_ver),
            None => version_ns,
        };
        self.user_tables.insert(
            low,
            CachedUserTable {
                state: LiveUserTableState::Deleted(eff_ver),
                dirty: true,
            },
        );
        Ok(())
    }

    /// Apply a single O(1) relational-table delta directly to the live in-memory overlay without
    /// serializing the whole table; whole-table snapshots are written to SSTs on flush/checkpoint.
    #[cfg(test)]
    pub(crate) fn apply_user_table_delta(
        &mut self,
        op: &UserTableDeltaOp,
        updated_ns: u64,
        wal_lsn: u64,
        respect_lsn_gate: bool,
    ) -> Result<bool> {
        self.apply_user_table_delta_with_raft(op, updated_ns, wal_lsn, respect_lsn_gate, None)
    }

    /// Apply a relational-table delta with an optional Multi-Raft apply step watermark
    /// `(shard_id, raft_index, step_ordinal)`. Entries at or below the table's recorded watermark
    /// for that shard are skipped idempotently.
    pub(crate) fn apply_user_table_delta_with_raft(
        &mut self,
        op: &UserTableDeltaOp,
        updated_ns: u64,
        wal_lsn: u64,
        respect_lsn_gate: bool,
        raft_step: Option<(u32, u64, u32)>,
    ) -> Result<bool> {
        match op {
            UserTableDeltaOp::CreateTable {
                table,
                columns,
                created_ns,
            } => {
                let low = table.to_ascii_lowercase();
                self.load_user_table_into_cache(&low)?;
                if let Some(existing) = self.user_tables.get(&low) {
                    match &existing.state {
                        LiveUserTableState::Live(live) => {
                            if let Some(step) = raft_step
                                && live.table.raft_step_already_applied(step)
                            {
                                return Ok(false);
                            }
                            if respect_lsn_gate
                                && wal_lsn > 0
                                && live.table.last_wal_lsn > 0
                                && wal_lsn <= live.table.last_wal_lsn
                            {
                                return Ok(false);
                            }
                        }
                        LiveUserTableState::Deleted(del_ver) => {
                            if respect_lsn_gate && updated_ns <= *del_ver {
                                return Ok(false);
                            }
                        }
                    }
                }
                let mut raft_watermarks = BTreeMap::new();
                if let Some((sid, ridx, ord)) = raft_step {
                    raft_watermarks.insert(sid, (ridx, ord));
                }
                let tbl = UserTable {
                    name: low.clone(),
                    columns: columns.clone(),
                    rows: Vec::new(),
                    next_rowid: 1,
                    created_ns: *created_ns,
                    updated_ns,
                    last_wal_lsn: wal_lsn,
                    raft_watermarks,
                };
                self.user_tables.insert(
                    low,
                    CachedUserTable {
                        state: LiveUserTableState::Live(LiveUserTable::from_user_table(tbl)),
                        dirty: true,
                    },
                );
                Ok(true)
            }
            UserTableDeltaOp::DropTable { table } => {
                if let Some(step) = raft_step {
                    let low = table.to_ascii_lowercase();
                    self.load_user_table_into_cache(&low)?;
                    if let Some(existing) = self.user_tables.get(&low)
                        && let LiveUserTableState::Live(live) = &existing.state
                        && live.table.raft_step_already_applied(step)
                    {
                        return Ok(false);
                    }
                }
                self.delete_user_table_at_lsn(table, updated_ns, wal_lsn, respect_lsn_gate)?;
                Ok(true)
            }
            UserTableDeltaOp::AlterAddColumn { table, column } => {
                let low = table.to_ascii_lowercase();
                self.load_user_table_into_cache(&low)?;
                let Some(entry) = self.user_tables.get_mut(&low) else {
                    return Ok(false);
                };
                let LiveUserTableState::Live(live) = &mut entry.state else {
                    return Ok(false);
                };
                if let Some(step) = raft_step
                    && live.table.raft_step_already_applied(step)
                {
                    return Ok(false);
                }
                if respect_lsn_gate
                    && wal_lsn > 0
                    && live.table.last_wal_lsn > 0
                    && wal_lsn <= live.table.last_wal_lsn
                {
                    return Ok(false);
                }
                live.apply_alter_add_column(column.clone(), updated_ns, wal_lsn);
                if let Some(step) = raft_step {
                    live.table.record_raft_step(step);
                }
                entry.dirty = true;
                Ok(true)
            }
            UserTableDeltaOp::TruncateTable { table } => {
                let low = table.to_ascii_lowercase();
                self.load_user_table_into_cache(&low)?;
                let Some(entry) = self.user_tables.get_mut(&low) else {
                    return Ok(false);
                };
                let LiveUserTableState::Live(live) = &mut entry.state else {
                    return Ok(false);
                };
                if let Some(step) = raft_step
                    && live.table.raft_step_already_applied(step)
                {
                    return Ok(false);
                }
                if respect_lsn_gate
                    && wal_lsn > 0
                    && live.table.last_wal_lsn > 0
                    && wal_lsn <= live.table.last_wal_lsn
                {
                    return Ok(false);
                }
                live.apply_truncate(updated_ns, wal_lsn);
                if let Some(step) = raft_step {
                    live.table.record_raft_step(step);
                }
                entry.dirty = true;
                Ok(true)
            }
            UserTableDeltaOp::InsertRows {
                table,
                rows,
                next_rowid,
            } => {
                let low = table.to_ascii_lowercase();
                self.load_user_table_into_cache(&low)?;
                let Some(entry) = self.user_tables.get_mut(&low) else {
                    return Ok(false);
                };
                let LiveUserTableState::Live(live) = &mut entry.state else {
                    return Ok(false);
                };
                if let Some(step) = raft_step
                    && live.table.raft_step_already_applied(step)
                {
                    return Ok(false);
                }
                if respect_lsn_gate
                    && wal_lsn > 0
                    && live.table.last_wal_lsn > 0
                    && wal_lsn <= live.table.last_wal_lsn
                {
                    return Ok(false);
                }
                live.apply_insert_rows(rows.clone(), *next_rowid, updated_ns, wal_lsn);
                if let Some(step) = raft_step {
                    live.table.record_raft_step(step);
                }
                entry.dirty = true;
                Ok(true)
            }
            UserTableDeltaOp::UpdateRows {
                table,
                rows,
                positions,
            } => {
                let low = table.to_ascii_lowercase();
                self.load_user_table_into_cache(&low)?;
                let Some(entry) = self.user_tables.get_mut(&low) else {
                    return Ok(false);
                };
                let LiveUserTableState::Live(live) = &mut entry.state else {
                    return Ok(false);
                };
                if let Some(step) = raft_step
                    && live.table.raft_step_already_applied(step)
                {
                    return Ok(false);
                }
                if respect_lsn_gate
                    && wal_lsn > 0
                    && live.table.last_wal_lsn > 0
                    && wal_lsn <= live.table.last_wal_lsn
                {
                    return Ok(false);
                }
                live.apply_update_rows(rows.clone(), positions.as_deref(), updated_ns, wal_lsn);
                if let Some(step) = raft_step {
                    live.table.record_raft_step(step);
                }
                entry.dirty = true;
                Ok(true)
            }
            UserTableDeltaOp::DeleteRows {
                table,
                rowids,
                positions,
            } => {
                let low = table.to_ascii_lowercase();
                self.load_user_table_into_cache(&low)?;
                let Some(entry) = self.user_tables.get_mut(&low) else {
                    return Ok(false);
                };
                let LiveUserTableState::Live(live) = &mut entry.state else {
                    return Ok(false);
                };
                if let Some(step) = raft_step
                    && live.table.raft_step_already_applied(step)
                {
                    return Ok(false);
                }
                if respect_lsn_gate
                    && wal_lsn > 0
                    && live.table.last_wal_lsn > 0
                    && wal_lsn <= live.table.last_wal_lsn
                {
                    return Ok(false);
                }
                live.apply_delete_rows(rowids, positions.as_deref(), updated_ns, wal_lsn);
                if let Some(step) = raft_step {
                    live.table.record_raft_step(step);
                }
                entry.dirty = true;
                Ok(true)
            }
            UserTableDeltaOp::CommitTx | UserTableDeltaOp::RollbackTx => Ok(false),
        }
    }

    pub fn get_user_table(&self, name: &str) -> Result<Option<UserTable>> {
        let low = name.to_ascii_lowercase();
        if let Some(cached) = self.user_tables.get(&low) {
            return Ok(match &cached.state {
                LiveUserTableState::Live(live) => Some(live.table.clone()),
                LiveUserTableState::Deleted(_) => None,
            });
        }
        match self.get_exact(LsmNamespace::UserTable, &low)? {
            Some(b) => Ok(Some(UserTable::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    /// O(1) schema lookup when cached (avoids cloning rows during `INSERT` / `DESCRIBE` / planning).
    pub(crate) fn get_user_table_columns(&self, name: &str) -> Result<Option<Vec<ColumnDef>>> {
        let low = name.to_ascii_lowercase();
        if let Some(cached) = self.user_tables.get(&low) {
            return Ok(match &cached.state {
                LiveUserTableState::Live(live) => Some(live.table.columns.clone()),
                LiveUserTableState::Deleted(_) => None,
            });
        }
        Ok(self.get_user_table(&low)?.map(|t| t.columns))
    }

    /// O(1) existence check when cached (avoids decoding/cloning rows).
    pub(crate) fn user_table_exists(&self, name: &str) -> Result<bool> {
        let low = name.to_ascii_lowercase();
        if let Some(cached) = self.user_tables.get(&low) {
            return Ok(matches!(cached.state, LiveUserTableState::Live(_)));
        }
        Ok(self.get_exact(LsmNamespace::UserTable, &low)?.is_some())
    }

    /// O(1) row-count lookup when cached (avoids cloning rows during CBO cardinality estimation).
    pub(crate) fn user_table_row_count(&self, name: &str) -> Result<Option<usize>> {
        let low = name.to_ascii_lowercase();
        if let Some(cached) = self.user_tables.get(&low) {
            return Ok(match &cached.state {
                LiveUserTableState::Live(live) => Some(live.table.rows.len()),
                LiveUserTableState::Deleted(_) => None,
            });
        }
        Ok(self.get_user_table(&low)?.map(|t| t.rows.len()))
    }

    pub fn all_user_tables(&self) -> Result<Vec<UserTable>> {
        let mut by_name: BTreeMap<String, UserTable> = BTreeMap::new();
        let rows = self.scan_prefix(LsmNamespace::UserTable, "")?;
        for (k, b) in rows {
            let low = k.to_ascii_lowercase();
            if self.user_tables.contains_key(&low) {
                continue;
            }
            by_name.insert(low, UserTable::decode_bin(&b)?);
        }
        for (low, cached) in &self.user_tables {
            if let LiveUserTableState::Live(live) = &cached.state {
                by_name.insert(low.clone(), live.table.clone());
            }
        }
        Ok(by_name.into_values().collect())
    }

    /// Schema-only listing of all live user tables (never clones rows of cached tables).
    #[allow(clippy::type_complexity)]
    pub(crate) fn all_user_table_schemas(&self) -> Result<Vec<(String, Vec<(String, String)>)>> {
        let mut by_name: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let rows = self.scan_prefix(LsmNamespace::UserTable, "")?;
        for (k, b) in rows {
            let low = k.to_ascii_lowercase();
            if self.user_tables.contains_key(&low) {
                continue;
            }
            let t = UserTable::decode_bin(&b)?;
            by_name.insert(
                low,
                t.columns.into_iter().map(|c| (c.name, c.col_type)).collect(),
            );
        }
        for (low, cached) in &self.user_tables {
            if let LiveUserTableState::Live(live) = &cached.state {
                by_name.insert(
                    low.clone(),
                    live.table
                        .columns
                        .iter()
                        .map(|c| (c.name.clone(), c.col_type.clone()))
                        .collect(),
                );
            }
        }
        Ok(by_name.into_iter().collect())
    }

    /// Return `(max_step, existing_tables)` for exactly `(shard_id, raft_index)` across all live
    /// relational user tables: `max_step` is the highest saved step ordinal recorded for this
    /// exact entry (or `0` when no table carries progress for it), and `existing_tables` holds the
    /// lowercased names of all currently live relational user tables.
    pub(crate) fn raft_entry_progress(
        &self,
        shard_id: u32,
        raft_index: u64,
    ) -> Result<(u32, HashSet<String>)> {
        let mut max_step = 0u32;
        let mut tables = HashSet::new();
        let rows = self.scan_prefix(LsmNamespace::UserTable, "")?;
        for (k, b) in rows {
            let low = k.to_ascii_lowercase();
            if self.user_tables.contains_key(&low) {
                continue;
            }
            let table = UserTable::decode_bin(&b)?;
            if let Some(&(idx, step)) = table.raft_watermarks.get(&shard_id)
                && idx == raft_index
            {
                max_step = max_step.max(step);
            }
            tables.insert(low);
        }
        for (low, cached) in &self.user_tables {
            if let LiveUserTableState::Live(live) = &cached.state {
                if let Some(&(idx, step)) = live.table.raft_watermarks.get(&shard_id)
                    && idx == raft_index
                {
                    max_step = max_step.max(step);
                }
                tables.insert(low.clone());
            }
        }
        Ok((max_step, tables))
    }

    pub fn put_secondary_index(&mut self, idx: &SecondaryIndexDef) -> Result<()> {
        self.put_raw(
            LsmNamespace::SecondaryIndex,
            &idx.index_name.to_ascii_lowercase(),
            idx.created_ns,
            idx.encode_bin(),
        )
    }

    pub fn all_secondary_indexes(&self) -> Result<Vec<SecondaryIndexDef>> {
        let rows = self.scan_prefix(LsmNamespace::SecondaryIndex, "")?;
        rows.into_iter()
            .map(|(_, b)| SecondaryIndexDef::decode_bin(&b))
            .collect()
    }

    pub fn delete_secondary_index(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::SecondaryIndex,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    /// Move a needed flush ahead of the WAL commit. A single large CLI
    /// batch can exceed the threshold until the next put or explicit flush.
    pub(crate) fn prepare_cli_roles(&mut self, bytes: usize) -> Result<()> {
        if self.memtable_bytes.saturating_add(bytes) >= self.flush_threshold_bytes {
            self.flush()?;
        }
        Ok(())
    }

    /// Apply the entire validated CLI role batch without an intervening SST write,
    /// using the same revision order as `put_raw` and `delete_raw`.
    pub(crate) fn install_cli_roles(
        &mut self,
        drops: &[String],
        puts: &[GrantedRole],
        version_ns: u64,
    ) {
        let deleted = drops.iter().map(|name| (name.as_str(), None));
        let updated = puts.iter().map(|role| (role.role_name.as_str(), Some(role)));
        for (name, role) in deleted.chain(updated) {
            let low = name.to_ascii_lowercase();
            let key = Self::composite_key(LsmNamespace::Role, &low);
            if self
                .memtable
                .get(&key)
                .is_some_and(|old| old.version_ns > version_ns)
            {
                continue;
            }
            let payload = role
                .map(|r| r.encode_bin_with_origin(crate::security::RoleOrigin::CliManaged))
                .unwrap_or_default();
            if let Ok(slot) = self.role_index.get_mut()
                && let Some(idx) = slot.as_mut()
            {
                match role {
                    Some(r) => idx.upsert(
                        low,
                        version_ns,
                        r.clone(),
                        crate::security::RoleOrigin::CliManaged,
                    ),
                    None => idx.remove(&low, version_ns),
                }
            }
            self.memtable_bytes += key.len() + payload.len() + 16;
            self.memtable.insert(
                key,
                LsmEntry {
                    version_ns,
                    deleted: role.is_none(),
                    payload,
                },
            );
        }
    }

    pub fn put_role(&mut self, role: &impl RoleRecord) -> Result<()> {
        self.put_role_with_origin(role, crate::security::RoleOrigin::SqlManaged)
    }

    pub fn put_role_with_origin(
        &mut self,
        role: &impl RoleRecord,
        origin: crate::security::RoleOrigin,
    ) -> Result<()> {
        let (definition, bytes) = role.storage_record(origin);
        self.put_raw(
            LsmNamespace::Role,
            &definition.role_name.to_ascii_lowercase(),
            definition.created_ns,
            bytes,
        )
    }

    #[doc(hidden)]
    pub fn put_raw_role_payload(
        &mut self,
        role_name: &str,
        version_ns: u64,
        raw_payload: Vec<u8>,
    ) -> Result<()> {
        self.put_raw(
            LsmNamespace::Role,
            &role_name.to_ascii_lowercase(),
            version_ns,
            raw_payload,
        )
    }

    fn with_role_index<T>(&self, f: impl FnOnce(&RoleIndex) -> T) -> Result<T> {
        if let Ok(guard) = self.role_index.read()
            && let Some(idx) = guard.as_ref()
        {
            return Ok(f(idx));
        }
        let merged = self.merged_prefix(Self::composite_key(LsmNamespace::Role, ""), None)?;
        let ns_strip = format!("{}:", LsmNamespace::Role as u8);
        let mut idx = RoleIndex::default();
        for (ck, entry) in merged {
            let key_low = ck.strip_prefix(&ns_strip).unwrap_or(&ck).to_ascii_lowercase();
            if entry.deleted {
                idx.remove(&key_low, entry.version_ns);
                continue;
            }
            let (role, origin) = RoleDef::decode_bin_with_origin(&entry.payload)?;
            #[cfg(test)]
            inc_role_decode_count();
            idx.upsert(key_low, entry.version_ns, role, origin);
        }
        let out = f(&idx);
        if let Ok(mut guard) = self.role_index.write() {
            *guard = Some(idx);
        }
        Ok(out)
    }

    /// Read a complete role. Pass the returned record, not just its `definition`,
    /// to [`Self::put_role`] to preserve write grants and revocations.
    pub fn get_role(&self, name: &str) -> Result<Option<GrantedRole>> {
        Ok(self.get_role_with_origin(name)?.map(|(r, _)| r))
    }

    pub fn get_role_with_origin(
        &self,
        name: &str,
    ) -> Result<Option<(GrantedRole, crate::security::RoleOrigin)>> {
        let low = name.to_ascii_lowercase();
        self.with_role_index(|idx| idx.get(&low))
    }

    pub fn all_roles(&self) -> Result<Vec<GrantedRole>> {
        Ok(self
            .all_roles_with_origin()?
            .into_iter()
            .map(|(r, _)| r)
            .collect())
    }

    pub fn all_roles_with_origin(&self) -> Result<Vec<(GrantedRole, crate::security::RoleOrigin)>> {
        self.with_role_index(RoleIndex::all_with_origin)
    }

    pub fn delete_role(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::Role, &name.to_ascii_lowercase(), version_ns)
    }

    pub fn put_policy(&mut self, pol: &RlsPolicy) -> Result<()> {
        self.put_raw(
            LsmNamespace::RlsPolicy,
            &pol.policy_name.to_ascii_lowercase(),
            pol.created_ns,
            pol.encode_bin(),
        )
    }

    /// A put can lose to a newer revision, including a tombstone. Use two
    /// point lookups to confirm the pair before updating the role cache.
    pub(crate) fn scoped_pair_is_current(
        &self,
        role: &RoleDef,
        policy: &RlsPolicy,
    ) -> Result<bool> {
        let role_entry =
            self.get_exact_entry(LsmNamespace::Role, &role.role_name.to_ascii_lowercase())?;
        let policy_entry = self.get_exact_entry(
            LsmNamespace::RlsPolicy,
            &policy.policy_name.to_ascii_lowercase(),
        )?;
        Ok(role_entry.is_some_and(|e| e.version_ns == role.created_ns)
            && policy_entry.is_some_and(|e| e.version_ns == policy.created_ns))
    }

    fn with_policy_index<T>(&self, f: impl FnOnce(&PolicyRoleIndex) -> T) -> Result<T> {
        if let Ok(guard) = self.policy_index.read()
            && let Some(idx) = guard.as_ref()
        {
            return Ok(f(idx));
        }
        let merged = self.merged_prefix(Self::composite_key(LsmNamespace::RlsPolicy, ""), None)?;
        let ns_strip = format!("{}:", LsmNamespace::RlsPolicy as u8);
        let mut idx = PolicyRoleIndex::default();
        for (ck, entry) in merged {
            let key_low = ck.strip_prefix(&ns_strip).unwrap_or(&ck).to_ascii_lowercase();
            if entry.deleted {
                idx.remove(&key_low, entry.version_ns);
                continue;
            }
            let pol = RlsPolicy::decode_bin(&entry.payload)?;
            POLICY_DECODE_COUNT.fetch_add(1, Ordering::Relaxed);
            idx.upsert(key_low, entry.version_ns, pol);
        }
        let out = f(&idx);
        if let Ok(mut guard) = self.policy_index.write() {
            *guard = Some(idx);
        }
        Ok(out)
    }

    /// O(1) lookup of durable RLS policies belonging to `role_name` (case-insensitive).
    pub fn policies_for_role(&self, role_name: &str) -> Result<Vec<RlsPolicy>> {
        let low = role_name.to_ascii_lowercase();
        self.with_policy_index(|idx| idx.policies_for_role(&low))
    }

    /// O(1) check whether any durable RLS policy belongs to `role_name` (case-insensitive).
    pub fn has_policy_for_role(&self, role_name: &str) -> Result<bool> {
        let low = role_name.to_ascii_lowercase();
        self.with_policy_index(|idx| idx.by_role.get(&low).is_some_and(|v| !v.is_empty()))
    }

    /// O(1) check whether any durable RLS policy exists in the store.
    pub fn has_any_policy(&self) -> Result<bool> {
        self.with_policy_index(|idx| idx.live_count > 0)
    }

    pub fn all_policies(&self) -> Result<Vec<RlsPolicy>> {
        let rows = self.scan_prefix(LsmNamespace::RlsPolicy, "")?;
        rows.into_iter()
            .map(|(_, b)| {
                POLICY_DECODE_COUNT.fetch_add(1, Ordering::Relaxed);
                RlsPolicy::decode_bin(&b)
            })
            .collect()
    }

    pub fn delete_policy(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::RlsPolicy,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn put_trigger(&mut self, trig: &TriggerDef) -> Result<()> {
        self.put_raw(
            LsmNamespace::Trigger,
            &trig.trigger_name.to_ascii_lowercase(),
            trig.created_ns,
            trig.encode_bin(),
        )
    }

    pub fn all_triggers(&self) -> Result<Vec<TriggerDef>> {
        let rows = self.scan_prefix(LsmNamespace::Trigger, "")?;
        rows.into_iter()
            .map(|(_, b)| TriggerDef::decode_bin(&b))
            .collect()
    }

    pub fn delete_trigger(&mut self, name: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(
            LsmNamespace::Trigger,
            &name.to_ascii_lowercase(),
            version_ns,
        )
    }

    pub fn put_voice_session(&mut self, sess: &VoiceSession) -> Result<()> {
        self.put_voice_session_raw(sess, sess.encode_bin())
    }

    /// Store pre-encoded `VoiceSession` bytes unchanged (used by WAL replay so crash recovery
    /// preserves the exact level-1/2/3 payload written at commit time).
    pub fn put_voice_session_raw(&mut self, sess: &VoiceSession, raw_bytes: Vec<u8>) -> Result<()> {
        self.put_raw(
            LsmNamespace::VoiceSession,
            &sess.lsm_key(),
            sess.end_ns.max(sess.start_ns),
            raw_bytes,
        )
    }

    pub fn all_voice_sessions(&self) -> Result<Vec<VoiceSession>> {
        let rows = self.scan_prefix(LsmNamespace::VoiceSession, "")?;
        rows.into_iter()
            .map(|(_, b)| VoiceSession::decode_bin(&b))
            .collect()
    }

    /// O(1) indexed lookup of all live `VoiceSession` records matching `session_id`.
    /// Builds the `session_id -> lsm_keys` key-only map once lazily (without decoding payloads)
    /// and maintains it incrementally on `VoiceSession` puts (invalidating on deletes so stale tombstones cannot hide newer live SSTable records).
    pub fn get_voice_sessions_by_id(&self, session_id: &str) -> Result<Vec<VoiceSession>> {
        if session_id.is_empty() {
            return Ok(Vec::new());
        }
        let matching_keys: Vec<String> = {
            let cached = self
                .voice_session_index
                .read()
                .ok()
                .and_then(|g| g.as_ref().map(|m| m.get(session_id).cloned()));
            if let Some(opt_keys) = cached {
                opt_keys.map(|s| s.into_iter().collect()).unwrap_or_default()
            } else {
                // Cold path (runs at most once after open or bulk SST replacement):
                // index live VoiceSession keys without decoding any VoiceSession payload.
                let rows = self.scan_prefix(LsmNamespace::VoiceSession, "")?;
                let mut built: HashMap<String, BTreeSet<String>> =
                    HashMap::with_capacity(rows.len());
                for (raw_key, _) in rows {
                    if let Some(sid) = Self::voice_session_id_from_raw_key(&raw_key) {
                        built
                            .entry(sid.to_string())
                            .or_default()
                            .insert(raw_key);
                    }
                }
                let matched = built
                    .get(session_id)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                if let Ok(mut wg) = self.voice_session_index.write() {
                    *wg = Some(built);
                }
                matched
            }
        };
        let mut out = Vec::with_capacity(matching_keys.len());
        for lsm_key in matching_keys {
            if let Some(bytes) = self.get_exact(LsmNamespace::VoiceSession, &lsm_key)? {
                out.push(VoiceSession::decode_bin(&bytes)?);
            }
        }
        Ok(out)
    }

    pub fn delete_voice_session(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::VoiceSession, lsm_key, version_ns)
    }

    pub fn put_voice_turn(&mut self, turn: &VoiceTurn) -> Result<()> {
        self.put_voice_turn_raw(turn, turn.encode_bin())
    }

    /// Store pre-encoded `VoiceTurn` bytes unchanged (used by WAL replay so crash recovery
    /// preserves the exact level-1/2/3 payload written at commit time).
    pub fn put_voice_turn_raw(&mut self, turn: &VoiceTurn, raw_bytes: Vec<u8>) -> Result<()> {
        self.put_raw(
            LsmNamespace::VoiceTurn,
            &turn.lsm_key(),
            turn.speech_end_ns.max(turn.speech_start_ns),
            raw_bytes,
        )
    }

    pub fn all_voice_turns(&self) -> Result<Vec<VoiceTurn>> {
        let rows = self.scan_prefix(LsmNamespace::VoiceTurn, "")?;
        rows.into_iter()
            .map(|(_, b)| VoiceTurn::decode_bin(&b))
            .collect()
    }

    pub fn delete_voice_turn(&mut self, lsm_key: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::VoiceTurn, lsm_key, version_ns)
    }

    /// Store MediaTrack metadata (O(1) size, keyed directly by `track_id`);
    /// any chunks present on `track.chunks` are stored individually in `LsmNamespace::MediaChunk`.
    pub fn put_media_track(&mut self, track: &MediaTrack) -> Result<()> {
        self.put_media_track_at_version(track, None)
    }

    /// [`Self::put_media_track`] with an explicit LSM version for the track row and for every
    /// chunk on `track.chunks`. `Some(version)` is stored as given when it is above the stored
    /// revision of that key (row or delete marker); otherwise the stored revision's version plus
    /// one is used, so the write applied last always wins, as a clock-stamped write does.
    /// Replicas that apply the same writes in the same order from the same explicit versions
    /// store identical rows and versions. `None` stamps from the local clock, or from the track's
    /// start time when that is later, as `put_media_track` does.
    pub fn put_media_track_at_version(
        &mut self,
        track: &MediaTrack,
        version: Option<u64>,
    ) -> Result<()> {
        let ver = match version {
            Some(explicit) => {
                self.explicit_version_after_stored(LsmNamespace::MediaTrack, &track.track_id, explicit)?
            }
            None => crate::model::ids::now_unix_nanos().max(track.start_ns),
        };
        let mut meta = track.clone();
        let inline_chunks = std::mem::take(&mut meta.chunks);
        self.put_raw(
            LsmNamespace::MediaTrack,
            &meta.track_id,
            ver,
            meta.encode_bin(),
        )?;
        for c in &inline_chunks {
            self.put_media_chunk_at_version(&meta.track_id, c, version)?;
        }
        Ok(())
    }

    /// O(1) append of a single time-indexed `MediaChunkRef` without rewriting the entire track!
    pub fn put_media_chunk(&mut self, track_id: &str, chunk: &MediaChunkRef) -> Result<()> {
        self.put_media_chunk_at_version(track_id, chunk, None)
    }

    /// [`Self::put_media_chunk`] with an explicit LSM version, chosen as in
    /// [`Self::put_media_track_at_version`]. `None` stamps from the local clock, or from the
    /// chunk's timestamp when that is later.
    pub fn put_media_chunk_at_version(
        &mut self,
        track_id: &str,
        chunk: &MediaChunkRef,
        version: Option<u64>,
    ) -> Result<()> {
        let key = format!("{track_id}:{:010}", chunk.chunk_index);
        let ver = match version {
            Some(explicit) => {
                self.explicit_version_after_stored(LsmNamespace::MediaChunk, &key, explicit)?
            }
            None => crate::model::ids::now_unix_nanos().max(chunk.timestamp_ns),
        };
        self.put_raw(LsmNamespace::MediaChunk, &key, ver, chunk.encode_bin())?;
        let entry = self
            .media_chunk_counts
            .entry(track_id.to_string())
            .or_insert(0);
        *entry = (*entry).max(chunk.chunk_index + 1);
        Ok(())
    }

    /// Version for an explicit-version write of `key`: `explicit` when it is above the version of
    /// the stored revision (a live row or a delete marker, in the memtable or any SST), otherwise
    /// that version plus one. A row stamped earlier from a clock that ran ahead, or restamped by a
    /// write-ahead log replay, therefore never hides a later write.
    fn explicit_version_after_stored(
        &self,
        ns: LsmNamespace,
        key: &str,
        explicit: u64,
    ) -> Result<u64> {
        Ok(match self.get_exact_revision(ns, key)? {
            Some(stored) if stored.version_ns >= explicit => stored.version_ns.saturating_add(1),
            _ => explicit,
        })
    }

    /// LSM versions of the stored row of media track `track_id` and of its chunk `chunk_index`.
    #[cfg(test)]
    pub(crate) fn media_row_versions(
        &self,
        track_id: &str,
        chunk_index: u32,
    ) -> (Option<u64>, Option<u64>) {
        let track = self
            .get_exact_entry(LsmNamespace::MediaTrack, track_id)
            .ok()
            .flatten()
            .map(|e| e.version_ns);
        let chunk = self
            .get_exact_entry(LsmNamespace::MediaChunk, &format!("{track_id}:{chunk_index:010}"))
            .ok()
            .flatten()
            .map(|e| e.version_ns);
        (track, chunk)
    }

    /// O(1) point lookup of `MediaTrack` metadata without loading all tracks or all chunks.
    pub fn get_media_track_meta(&self, track_id: &str) -> Result<Option<MediaTrack>> {
        match self.get_exact(LsmNamespace::MediaTrack, track_id)? {
            Some(b) => Ok(Some(MediaTrack::decode_bin(&b)?)),
            None => Ok(None),
        }
    }

    /// Chunk rows of exactly `track_id`. Chunk keys are `<track_id>:<10-digit index>`, so a plain
    /// `<track_id>:` prefix scan would also return the rows of a longer id such as
    /// `<track_id>:agent`. Keep only keys whose remainder after the prefix is exactly ten ASCII
    /// digits; this is unambiguous for keys already on disk.
    fn scan_media_chunk_rows(&self, track_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let prefix = format!("{track_id}:");
        let mut rows = self.scan_prefix(LsmNamespace::MediaChunk, &prefix)?;
        rows.retain(|(k, _)| {
            k.strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.len() == 10 && rest.bytes().all(|b| b.is_ascii_digit()))
        });
        Ok(rows)
    }

    /// O(1) next chunk index lookup (populates cache once per track on cold open).
    pub fn next_media_chunk_index(&mut self, track_id: &str) -> Result<u32> {
        if let Some(&cnt) = self.media_chunk_counts.get(track_id) {
            return Ok(cnt);
        }
        let existing = self.scan_media_chunk_rows(track_id)?;
        let cnt = existing.len() as u32;
        self.media_chunk_counts.insert(track_id.to_string(), cnt);
        Ok(cnt)
    }

    /// Hydrated point lookup of a single `MediaTrack` with its time-ordered chunks.
    pub fn get_media_track(&self, track_id: &str) -> Result<Option<MediaTrack>> {
        let Some(mut track) = self.get_media_track_meta(track_id)? else {
            return Ok(None);
        };
        let rows = self.scan_media_chunk_rows(track_id)?;
        let mut chunks = Vec::with_capacity(rows.len());
        for (_, b) in rows {
            chunks.push(MediaChunkRef::decode_bin(&b)?);
        }
        chunks.sort_by_key(|c| (c.start_ms, c.end_ms, c.chunk_index));
        track.chunks = chunks;
        Ok(Some(track))
    }

    pub fn all_media_tracks(&self) -> Result<Vec<MediaTrack>> {
        let rows = self.scan_prefix(LsmNamespace::MediaTrack, "")?;
        let mut tracks = Vec::with_capacity(rows.len());
        for (_, b) in rows {
            let mut t = MediaTrack::decode_bin(&b)?;
            let crows = self.scan_media_chunk_rows(&t.track_id)?;
            let mut chunks = Vec::with_capacity(crows.len());
            for (_, cb) in crows {
                chunks.push(MediaChunkRef::decode_bin(&cb)?);
            }
            chunks.sort_by_key(|c| (c.start_ms, c.end_ms, c.chunk_index));
            t.chunks = chunks;
            tracks.push(t);
        }
        Ok(tracks)
    }

    const KEYED_SNAPSHOT_NAMESPACES: &'static [LsmNamespace] = &[
        LsmNamespace::Score,
        LsmNamespace::Dataset,
        LsmNamespace::Experiment,
        LsmNamespace::Checkpoint,
        LsmNamespace::Generation,
        LsmNamespace::RlSignal,
        LsmNamespace::Memory,
        LsmNamespace::SensorFrame,
        LsmNamespace::PlanGraph,
        LsmNamespace::MediaAsset,
        LsmNamespace::ComputerAction,
        LsmNamespace::MaterializedView,
        LsmNamespace::UserTable,
        LsmNamespace::SecondaryIndex,
        LsmNamespace::Role,
        LsmNamespace::RlsPolicy,
        LsmNamespace::Trigger,
        LsmNamespace::VoiceSession,
        LsmNamespace::VoiceTurn,
        LsmNamespace::MediaTrack,
        LsmNamespace::MediaChunk,
    ];

    /// Export all keyed-table namespaces (`scores`, `memories`, `media_assets`, `media_tracks`,
    /// `media_chunks`, `computer_actions`, `voice_sessions`, `voice_turns`, `sensor_frames`,
    /// `rl_signals`, `plans`, `checkpoints`, `datasets`, `experiments`, `generations`) as a compact
    /// JSON payload for Multi-Raft snapshot replication (`TRA-15`).
    pub fn export_keyed_tables_json(&self) -> Result<Option<String>> {
        let mut entries: Vec<JsonValue> = Vec::new();
        for &ns in Self::KEYED_SNAPSHOT_NAMESPACES {
            if ns == LsmNamespace::UserTable {
                let mut cursor: Option<String> = None;
                loop {
                    let (rows, next) = self.scan_keyed_snapshot_namespace_page(
                        ns,
                        cursor.as_deref(),
                        KEYED_SNAPSHOT_PAGE_KEYS,
                        KEYED_SNAPSHOT_PAGE_SOURCE_BYTES,
                    )?;
                    for row in rows {
                        let Some(payload) = row.payload else {
                            continue;
                        };
                        entries.push(JsonValue::Array(vec![
                            JsonValue::Int(ns as u8 as i64),
                            JsonValue::String(row.key),
                            JsonValue::String(crate::codec::base64::base64_encode(&payload)),
                        ]));
                    }
                    match next {
                        Some(n) => cursor = Some(n),
                        None => break,
                    }
                }
                continue;
            }
            for (key, payload) in self.scan_prefix(ns, "")? {
                entries.push(JsonValue::Array(vec![
                    JsonValue::Int(ns as u8 as i64),
                    JsonValue::String(key),
                    JsonValue::String(crate::codec::base64::base64_encode(&payload)),
                ]));
            }
        }
        if entries.is_empty() {
            return Ok(None);
        }
        Ok(Some(JsonValue::Array(entries).to_canonical_string()))
    }

    /// Stream all keyed-table namespaces as bounded JSON array chunks (`target_chunk_bytes`),
    /// invoking `emit` for each non-empty chunk so arbitrarily large score, memory, media, or
    /// checkpoint stores never assemble a single monolithic snapshot chunk (`TRA-64`). Each chunk
    /// also carries the stored version of its rows and the retained deletes (`TRA-15`).
    pub fn stream_keyed_tables_chunks<F>(&self, target_chunk_bytes: usize, emit: F) -> Result<usize>
    where
        F: FnMut(String) -> Result<()>,
    {
        Self::stream_keyed_snapshot_namespaces(
            target_chunk_bytes,
            false,
            |ns, start_after| {
                let (rows, next) = self.scan_keyed_snapshot_namespace_page(
                    ns,
                    start_after,
                    KEYED_SNAPSHOT_PAGE_KEYS,
                    KEYED_SNAPSHOT_PAGE_SOURCE_BYTES,
                )?;
                Ok(KeyedSnapshotShardPage {
                    rows,
                    omitted_overlay_keys: Vec::new(),
                    next,
                })
            },
            emit,
        )
    }

    /// One page of [`Self::scan_keyed_snapshot_namespace`]: the rows whose stored key sorts
    /// after `start_after` (a cursor this function returned, or `None` to start), in key
    /// order, and the cursor for the next page when more may follow.
    ///
    /// A page holds at most `max_keys` keys and reads at most about `max_source_bytes` of key
    /// and payload from each SST and from the memtable, so memory stays bounded however large
    /// the namespace is. Each page reads the store as it is when the page is read; pages read
    /// under separate lock holds still list each key at most once.
    pub(crate) fn scan_keyed_snapshot_namespace_page(
        &self,
        ns: LsmNamespace,
        start_after: Option<&str>,
        max_keys: usize,
        max_source_bytes: usize,
    ) -> Result<KeyedSnapshotPage> {
        let page = self.scan_keyed_snapshot_namespace_page_for_shard(
            None,
            ns,
            start_after,
            max_keys,
            max_source_bytes,
        )?;
        Ok((page.rows, page.next))
    }

    /// Shard-scoped counterpart of [`Self::scan_keyed_snapshot_namespace_page`]. When multiple
    /// Multi-Raft shard groups share this store, keys owned exclusively by other shards are
    /// omitted (with live overlay keys recorded in `omitted_overlay_keys` for install-time purge
    /// protection) and remaining rows record whether `shard_id` owns them.
    pub(crate) fn scan_keyed_snapshot_namespace_page_for_shard(
        &self,
        shard_id: Option<u32>,
        ns: LsmNamespace,
        start_after: Option<&str>,
        max_keys: usize,
        max_source_bytes: usize,
    ) -> Result<KeyedSnapshotShardPage> {
        let prefix = Self::composite_key(ns, "");
        if ns == LsmNamespace::UserTable {
            let max_keys = max_keys.max(1);
            let max_source_bytes = max_source_bytes.max(1);
            let (disk_page, disk_more) =
                self.merged_prefix_page(&prefix, start_after, max_keys, max_source_bytes)?;
            let disk_bound = if disk_more {
                disk_page.last().map(|(k, _)| k.clone())
            } else {
                None
            };
            let range_lower = match start_after {
                Some(a) => match a.strip_prefix(&prefix) {
                    Some(rest) => std::ops::Bound::Excluded(rest),
                    None if a < prefix.as_str() => std::ops::Bound::Unbounded,
                    None => {
                        return Ok(KeyedSnapshotShardPage {
                            rows: Vec::new(),
                            omitted_overlay_keys: Vec::new(),
                            next: None,
                        });
                    }
                },
                None => std::ops::Bound::Unbounded,
            };
            let mut dirty_page: Vec<(String, LsmEntry)> = Vec::new();
            let mut dirty_taken = 0usize;
            let mut dirty_bytes = 0usize;
            let mut dirty_last: Option<String> = None;
            let mut dirty_cut = false;
            for (low, cached) in self
                .user_tables
                .range::<str, _>((range_lower, std::ops::Bound::Unbounded))
            {
                if !cached.dirty {
                    continue;
                }
                let ck = Self::composite_key(LsmNamespace::UserTable, low);
                if let Some(ref b) = disk_bound
                    && ck.as_str() > b.as_str()
                {
                    dirty_cut = true;
                    break;
                }
                if dirty_taken >= max_keys || dirty_bytes >= max_source_bytes {
                    dirty_cut = true;
                    break;
                }
                let entry = match &cached.state {
                    LiveUserTableState::Live(live) => LsmEntry {
                        version_ns: live.table.updated_ns,
                        deleted: false,
                        payload: live.table.encode_bin_for_snapshot(),
                    },
                    LiveUserTableState::Deleted(ver) => LsmEntry {
                        version_ns: *ver,
                        deleted: true,
                        payload: Vec::new(),
                    },
                };
                dirty_taken += 1;
                dirty_bytes = dirty_bytes.saturating_add(ck.len() + entry.payload.len());
                dirty_last = Some(ck.clone());
                dirty_page.push((ck, entry));
            }
            let dirty_bound = if dirty_cut { dirty_last } else { None };
            let bound = match (disk_bound, dirty_bound) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let mut merged: BTreeMap<String, LsmEntry> = disk_page.into_iter().collect();
            for (k, e) in dirty_page {
                merged.insert(k, e);
            }
            let mut more = bound.is_some();
            let mut page: Vec<(String, LsmEntry)> = match &bound {
                Some(b) => merged
                    .into_iter()
                    .take_while(|(k, _)| k.as_str() <= b.as_str())
                    .collect(),
                None => merged.into_iter().collect(),
            };
            if page.len() > max_keys {
                page.truncate(max_keys);
                more = true;
            }
            let mut page_bytes = 0usize;
            for (i, (k, entry)) in page.iter().enumerate() {
                if i > 0 && page_bytes >= max_source_bytes {
                    page.truncate(i);
                    more = true;
                    break;
                }
                page_bytes = page_bytes.saturating_add(k.len() + entry.payload.len());
            }
            let next = if more {
                page.last().map(|(k, _)| k.clone())
            } else {
                None
            };
            let shared = shard_id.is_some() && self.shard_ownership.is_shared();
            let mut rows = Vec::with_capacity(page.len());
            let mut omitted_overlay_keys = Vec::new();
            for (k, e) in page {
                let shard_owned = if let Some(sid) = shard_id.filter(|_| shared) {
                    let owned_by_self = self.shard_ownership.is_owned_by_shard(sid, &k);
                    let owned_by_other = self.shard_ownership.is_owned_by_other_shard(sid, &k);
                    if !owned_by_self && owned_by_other {
                        if !e.deleted {
                            omitted_overlay_keys.push(k);
                        }
                        continue;
                    }
                    Some(owned_by_self)
                } else {
                    None
                };
                rows.push(KeyedSnapshotRow {
                    key: k.strip_prefix(&prefix).unwrap_or(&k).to_string(),
                    version_ns: e.version_ns,
                    payload: (!e.deleted).then_some(e.payload),
                    shard_owned,
                });
            }
            return Ok(KeyedSnapshotShardPage {
                rows,
                omitted_overlay_keys,
                next,
            });
        }
        let (page, more) =
            self.merged_prefix_page(&prefix, start_after, max_keys, max_source_bytes)?;
        let next = if more {
            page.last().map(|(k, _)| k.clone())
        } else {
            None
        };
        let shared = shard_id.is_some() && self.shard_ownership.is_shared();
        let mut rows = Vec::with_capacity(page.len());
        let mut omitted_overlay_keys = Vec::new();
        for (k, e) in page {
            if e.deleted && ns == LsmNamespace::Score {
                continue;
            }
            let shard_owned = if let Some(sid) = shard_id.filter(|_| shared) {
                let owned_by_self = self.shard_ownership.is_owned_by_shard(sid, &k);
                let owned_by_other = self.shard_ownership.is_owned_by_other_shard(sid, &k);
                if !owned_by_self && owned_by_other {
                    if !e.deleted {
                        omitted_overlay_keys.push(k);
                    }
                    continue;
                }
                Some(owned_by_self)
            } else {
                None
            };
            rows.push(KeyedSnapshotRow {
                key: k.strip_prefix(&prefix).unwrap_or(&k).to_string(),
                version_ns: e.version_ns,
                payload: (!e.deleted).then_some(e.payload),
                shard_owned,
            });
        }
        Ok(KeyedSnapshotShardPage {
            rows,
            omitted_overlay_keys,
            next,
        })
    }

    /// Read the winning revision of every key in one keyed snapshot namespace (`TRA-64`). The
    /// whole namespace is materialized; the snapshot export reads it in pages instead
    /// ([`Self::scan_keyed_snapshot_namespace_page`]). Deletes are
    /// included so that a follower that missed one removes the key on install (`TRA-15`). Score
    /// deletes stay out, as before: an imported score takes its version from its payload.
    #[cfg(test)]
    pub(crate) fn scan_keyed_snapshot_namespace(
        &self,
        ns: LsmNamespace,
    ) -> Result<Vec<KeyedSnapshotRow>> {
        let prefix = Self::composite_key(ns, "");
        if ns == LsmNamespace::UserTable {
            let mut out = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let (rows, next) = self.scan_keyed_snapshot_namespace_page(
                    ns,
                    cursor.as_deref(),
                    KEYED_SNAPSHOT_PAGE_KEYS,
                    KEYED_SNAPSHOT_PAGE_SOURCE_BYTES,
                )?;
                out.extend(rows);
                match next {
                    Some(n) => cursor = Some(n),
                    None => break,
                }
            }
            return Ok(out);
        }
        Ok(self
            .merged_prefix(prefix.clone(), None)?
            .into_iter()
            .filter(|(_, e)| !(e.deleted && ns == LsmNamespace::Score))
            .map(|(k, e)| KeyedSnapshotRow {
                key: k.strip_prefix(&prefix).unwrap_or(&k).to_string(),
                version_ns: e.version_ns,
                payload: (!e.deleted).then_some(e.payload),
                shard_owned: None,
            })
            .collect())
    }

    /// Chunking core of [`Self::stream_keyed_tables_chunks`]. `scan_page(ns, cursor)` returns
    /// one page of a keyed snapshot namespace and the cursor of the next page, as
    /// [`Self::scan_keyed_snapshot_namespace_page`] does. Namespaces are read in order, each
    /// page by page, and `emit` is never called from inside `scan_page`, so a caller can hold a
    /// store lock only while one page is read and the export never holds a whole namespace.
    ///
    /// Rows keep the three-field `[ns, key, payload]` shape. A delete has a `null` payload, and
    /// every chunk ends with one `{"keyed_versions_ns": [...]}` object that lists the stored
    /// version of each row in order (`TRA-15`). Decoders from before that change skip the object
    /// and the deletes, and import the live rows as they did.
    pub(crate) fn stream_keyed_snapshot_namespaces<S, F>(
        target_chunk_bytes: usize,
        include_shard_owned: bool,
        mut scan_page: S,
        mut emit: F,
    ) -> Result<usize>
    where
        S: FnMut(LsmNamespace, Option<&str>) -> Result<KeyedSnapshotShardPage>,
        F: FnMut(String) -> Result<()>,
    {
        // `,{"keyed_versions_ns":[]}` (or with `,"keyed_shard_owned":[],"keyed_omitted_keys":[]`).
        let trailer_len = if include_shard_owned {
            KEYED_VERSIONS_FIELD.len()
                + KEYED_SHARD_OWNED_FIELD.len()
                + KEYED_OMITTED_KEYS_FIELD.len()
                + 24
        } else {
            KEYED_VERSIONS_FIELD.len() + 8
        };
        let budget = target_chunk_bytes.max(64 * 1024);
        let init_cap = budget.min(2 * 1024 * 1024).saturating_add(1024);
        let mut cur_buf = String::with_capacity(init_cap);
        cur_buf.push('[');
        let mut cur_versions: Vec<JsonValue> = Vec::new();
        let mut cur_owned: Vec<JsonValue> = Vec::new();
        let mut cur_omitted: Vec<JsonValue> = Vec::new();
        let mut versions_len = trailer_len;
        let mut emitted = 0usize;

        for &ns in Self::KEYED_SNAPSHOT_NAMESPACES {
            let mut cursor: Option<String> = None;
            loop {
                let page = scan_page(ns, cursor.as_deref())?;
                for omitted_ck in page.omitted_overlay_keys {
                    let omitted_len = omitted_ck.len() + 4;
                    if (!cur_versions.is_empty() || !cur_omitted.is_empty())
                        && cur_buf.len() + 1 + versions_len + omitted_len + 1 > budget
                    {
                        let has_rows = !cur_versions.is_empty();
                        close_keyed_snapshot_chunk(
                            &mut cur_buf,
                            has_rows,
                            std::mem::take(&mut cur_versions),
                            include_shard_owned.then(|| std::mem::take(&mut cur_owned)),
                            include_shard_owned.then(|| std::mem::take(&mut cur_omitted)),
                        );
                        let out = std::mem::replace(&mut cur_buf, String::with_capacity(init_cap));
                        cur_buf.push('[');
                        versions_len = trailer_len;
                        emit(out)?;
                        emitted += 1;
                    }
                    cur_omitted.push(JsonValue::String(omitted_ck));
                    versions_len += omitted_len;
                }
                for row in page.rows {
                    let entry_str = JsonValue::Array(vec![
                        JsonValue::Int(ns as u8 as i64),
                        JsonValue::String(row.key),
                        row.payload.map_or(JsonValue::Null, |payload| {
                            JsonValue::String(crate::codec::base64::base64_encode(&payload))
                        }),
                    ])
                    .to_canonical_string();
                    let version = row.version_ns.to_string();
                    let owned_flag = row.shard_owned.unwrap_or(false);
                    // Two quotes and a separator around each listed version, plus optional flag.
                    let owned_len = if include_shard_owned {
                        if owned_flag { 5 } else { 6 }
                    } else {
                        0
                    };
                    let version_len = version.len() + 3 + owned_len;
                    if (!cur_versions.is_empty() || !cur_omitted.is_empty())
                        && cur_buf.len() + 1 + entry_str.len() + versions_len + version_len + 1
                            > budget
                    {
                        let has_rows = !cur_versions.is_empty();
                        close_keyed_snapshot_chunk(
                            &mut cur_buf,
                            has_rows,
                            std::mem::take(&mut cur_versions),
                            include_shard_owned.then(|| std::mem::take(&mut cur_owned)),
                            include_shard_owned.then(|| std::mem::take(&mut cur_omitted)),
                        );
                        let out = std::mem::replace(&mut cur_buf, String::with_capacity(init_cap));
                        cur_buf.push('[');
                        versions_len = trailer_len;
                        emit(out)?;
                        emitted += 1;
                    }
                    if !cur_versions.is_empty() {
                        cur_buf.push(',');
                    }
                    cur_buf.push_str(&entry_str);
                    cur_versions.push(JsonValue::String(version));
                    if include_shard_owned {
                        cur_owned.push(JsonValue::Bool(owned_flag));
                    }
                    versions_len += version_len;
                }
                match page.next {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
        }

        if !cur_versions.is_empty() || !cur_omitted.is_empty() {
            let has_rows = !cur_versions.is_empty();
            close_keyed_snapshot_chunk(
                &mut cur_buf,
                has_rows,
                cur_versions,
                include_shard_owned.then_some(cur_owned),
                include_shard_owned.then_some(cur_omitted),
            );
            emit(cur_buf)?;
            emitted += 1;
        }
        Ok(emitted)
    }

    /// Idempotently import keyed-table entries exported by [`Self::export_keyed_tables_json`]
    /// and flush them to durable SST storage (`TRA-15`).
    pub fn import_keyed_tables_json(&mut self, raw: &str) -> Result<()> {
        self.import_snapshot_keys(raw, None)
    }

    pub(crate) fn extract_snapshot_keyed_keys(
        raw: &str,
        include_unowned: bool,
    ) -> HashSet<String> {
        let mut out = HashSet::new();
        let Ok(v) = json::parse(raw) else {
            return out;
        };
        let Some(arr) = v.as_array() else {
            return out;
        };
        let (rows, owned_flags) = match arr.split_last() {
            Some((tail, rows)) if tail.get(KEYED_VERSIONS_FIELD).is_some() => {
                let flags = tail
                    .get(KEYED_SHARD_OWNED_FIELD)
                    .and_then(JsonValue::as_array)
                    .filter(|list| list.len() == rows.len())
                    .and_then(|list| {
                        list.iter()
                            .map(JsonValue::as_bool)
                            .collect::<Option<Vec<bool>>>()
                    });
                (rows, flags)
            }
            _ => (arr, None),
        };
        for (idx, item) in rows.iter().enumerate() {
            let include = match &owned_flags {
                Some(flags) => flags[idx],
                None => include_unowned,
            };
            if !include {
                continue;
            }
            let Some(parts) = item.as_array() else {
                continue;
            };
            if parts.len() != 3 {
                continue;
            }
            let Some(ns_num) = parts[0].as_u64().and_then(|n| u8::try_from(n).ok()) else {
                continue;
            };
            let Some(ns) = LsmNamespace::from_u8(ns_num) else {
                continue;
            };
            let Some(key) = parts[1].as_str() else {
                continue;
            };
            out.insert(Self::composite_key(ns, key));
        }
        out
    }

    pub(crate) fn parse_snapshot_keys(raw: &str) -> Result<ParsedSnapshotKeys> {
        let v = json::parse(raw)?;
        let arr = v
            .as_array()
            .ok_or_else(|| DbError::Corruption("keyed_tables_state must be a JSON array".into()))?;
        // A chunk streamed since `TRA-15` ends with the stored version of every preceding row.
        // Without it (older leaders and the legacy export) live rows take the local import clock.
        let (rows, versions, shard_owned_flags, omitted_keys) = match arr.split_last() {
            Some((tail, rows)) if tail.get(KEYED_VERSIONS_FIELD).is_some() => {
                let versions = tail
                    .get(KEYED_VERSIONS_FIELD)
                    .and_then(JsonValue::as_array)
                    .filter(|list| list.len() == rows.len())
                    .ok_or_else(|| {
                        DbError::Corruption("keyed snapshot version count mismatch".into())
                    })?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                            .ok_or_else(|| {
                                DbError::Corruption("invalid keyed snapshot version".into())
                            })
                    })
                    .collect::<Result<Vec<u64>>>()?;
                let owned_flags = match tail.get(KEYED_SHARD_OWNED_FIELD) {
                    Some(raw_flags) => {
                        let parsed = raw_flags
                            .as_array()
                            .filter(|list| list.len() == rows.len())
                            .ok_or_else(|| {
                                DbError::Corruption(
                                    "keyed snapshot ownership count mismatch".into(),
                                )
                            })?
                            .iter()
                            .map(|v| {
                                v.as_bool().ok_or_else(|| {
                                    DbError::Corruption(
                                        "invalid keyed snapshot ownership flag".into(),
                                    )
                                })
                            })
                            .collect::<Result<Vec<bool>>>()?;
                        Some(parsed)
                    }
                    None => None,
                };
                let omitted = match tail.get(KEYED_OMITTED_KEYS_FIELD) {
                    Some(raw_omitted) => raw_omitted
                        .as_array()
                        .ok_or_else(|| {
                            DbError::Corruption("invalid keyed snapshot omitted keys".into())
                        })?
                        .iter()
                        .map(|v| {
                            v.as_str().map(str::to_string).ok_or_else(|| {
                                DbError::Corruption("invalid keyed snapshot omitted key".into())
                            })
                        })
                        .collect::<Result<Vec<String>>>()?,
                    None => Vec::new(),
                };
                (rows, Some(versions), owned_flags, omitted)
            }
            _ => (arr, None, None, Vec::new()),
        };
        let has_explicit_ownership = shard_owned_flags.is_some();
        let mut ops = Vec::with_capacity(rows.len());
        for (index, item) in rows.iter().enumerate() {
            let Some(parts) = item.as_array() else {
                continue;
            };
            if parts.len() != 3 {
                continue;
            }
            let Some(ns_num) = parts[0].as_u64() else {
                continue;
            };
            let Some(key) = parts[1].as_str() else {
                continue;
            };
            let ns = match ns_num {
                1 => LsmNamespace::Score,
                2 => LsmNamespace::Dataset,
                3 => LsmNamespace::Experiment,
                4 => LsmNamespace::Checkpoint,
                5 => LsmNamespace::Generation,
                6 => LsmNamespace::RlSignal,
                7 => LsmNamespace::Memory,
                8 => LsmNamespace::SensorFrame,
                9 => LsmNamespace::PlanGraph,
                10 => LsmNamespace::MediaAsset,
                11 => LsmNamespace::ComputerAction,
                12 => LsmNamespace::MaterializedView,
                13 => LsmNamespace::UserTable,
                14 => LsmNamespace::SecondaryIndex,
                15 => LsmNamespace::Role,
                16 => LsmNamespace::RlsPolicy,
                17 => LsmNamespace::Trigger,
                18 => LsmNamespace::VoiceSession,
                19 => LsmNamespace::VoiceTurn,
                20 => LsmNamespace::MediaTrack,
                21 => LsmNamespace::MediaChunk,
                _ => continue,
            };
            let row_owned = shard_owned_flags.as_ref().map(|flags| flags[index]);
            let leader_version = versions.as_ref().map(|list| list[index]);
            let Some(b64) = parts[2].as_str() else {
                match (leader_version, &parts[2]) {
                    // A delete this follower may have missed. Score deletes are never streamed.
                    (Some(version), JsonValue::Null) => {
                        if ns != LsmNamespace::Score {
                            ops.push(SnapshotKeyOp::Delete {
                                ns,
                                key: key.to_owned(),
                                leader_version: version,
                                row_owned,
                            });
                        }
                    }
                    (Some(_), _) => {
                        return Err(DbError::Corruption("invalid keyed snapshot payload".into()));
                    }
                    // Unversioned chunks carry live rows only.
                    (None, _) => {}
                }
                continue;
            };
            let payload = crate::codec::base64::base64_decode(b64)?;
            if ns == LsmNamespace::UserTable {
                let table = Box::new(UserTable::decode_bin(&payload)?);
                ops.push(SnapshotKeyOp::PutUserTable {
                    key: key.to_owned(),
                    leader_version,
                    table,
                    row_owned,
                });
            } else {
                let score_version = if ns == LsmNamespace::Score {
                    // Older v2 snapshots duplicated live scores here. The payload version keeps
                    // later CDC sequence numbers ordered (`TRA-201`).
                    Some(EvalScore::decode_bin(&payload)?.version_ns)
                } else {
                    None
                };
                ops.push(SnapshotKeyOp::Put {
                    ns,
                    key: key.to_owned(),
                    leader_version,
                    score_version,
                    payload,
                    row_owned,
                });
            }
        }
        Ok(ParsedSnapshotKeys {
            has_explicit_ownership,
            omitted_keys,
            ops,
        })
    }

    fn row_import_mode(
        &self,
        shard_id: Option<u32>,
        shared: bool,
        composite_key: &str,
        row_owned: Option<bool>,
    ) -> RowImportMode {
        match shard_id {
            None => RowImportMode::Authoritative { claim_owner: false },
            Some(_) if !shared => RowImportMode::Authoritative { claim_owner: false },
            Some(sid) => {
                let local_owned_by_self = self.shard_ownership.is_owned_by_shard(sid, composite_key);
                let local_owned_by_other =
                    self.shard_ownership.is_owned_by_other_shard(sid, composite_key);
                match (row_owned, local_owned_by_self, local_owned_by_other) {
                    (Some(true), _, false) => RowImportMode::Authoritative {
                        claim_owner: true,
                    },
                    (Some(true), _, true) => RowImportMode::LwwOnly { claim_owner: true },
                    (None, true, true) => RowImportMode::LwwOnly { claim_owner: true },
                    (Some(false), _, true) | (None, false, true) => RowImportMode::Skip,
                    (None, true, false) => RowImportMode::Authoritative { claim_owner: true },
                    (Some(false), _, false) | (None, false, false) => {
                        RowImportMode::LwwOnly { claim_owner: false }
                    }
                }
            }
        }
    }

    fn local_revision_version(&self, ns: LsmNamespace, key: &str) -> Result<Option<u64>> {
        let mut local_ver = self.get_exact_revision(ns, key)?.map(|local| local.version_ns);
        if ns == LsmNamespace::UserTable {
            let low = key.to_ascii_lowercase();
            if let Some(cached) = self.user_tables.get(&low) {
                let cached_ver = match &cached.state {
                    LiveUserTableState::Live(live) => live.table.updated_ns,
                    LiveUserTableState::Deleted(ver) => *ver,
                };
                local_ver = Some(local_ver.map_or(cached_ver, |v| v.max(cached_ver)));
            }
        }
        Ok(local_ver)
    }

    /// Return only the `(namespace, key)` pairs that [`Self::apply_snapshot_keys_at_lsn_for_shard`]
    /// will actually delete on this shard, so pre-delete Merkle/ACL revocation never touches keys
    /// skipped or superseded by another shard on a shared Multi-Raft store.
    pub(crate) fn snapshot_deleted_keys_for_shard(
        &self,
        parsed: &ParsedSnapshotKeys,
        shard_id: Option<u32>,
    ) -> Result<Vec<(LsmNamespace, String)>> {
        let shared = shard_id.is_some() && self.shard_ownership.is_shared();
        let mut out = Vec::new();
        for op in &parsed.ops {
            let SnapshotKeyOp::Delete {
                ns,
                key,
                leader_version,
                row_owned,
            } = op
            else {
                continue;
            };
            let ck = Self::composite_key(*ns, key);
            let mode = self.row_import_mode(shard_id, shared, &ck, *row_owned);
            let will_delete = match mode {
                RowImportMode::Authoritative { .. } => true,
                RowImportMode::LwwOnly { .. } => self
                    .local_revision_version(*ns, key)?
                    .is_none_or(|v| *leader_version > v),
                RowImportMode::Skip => false,
            };
            if will_delete {
                out.push((*ns, key.clone()));
            }
        }
        Ok(out)
    }

    pub(crate) fn apply_snapshot_keys_at_lsn_for_shard(
        &mut self,
        parsed: ParsedSnapshotKeys,
        shard_id: Option<u32>,
        mut seen: Option<&mut HashSet<String>>,
        local_wal_lsn: u64,
    ) -> Result<KeyedSnapshotImportOutcome> {
        if let Some(keys) = seen.as_deref_mut() {
            keys.extend(parsed.omitted_keys);
        }
        let mut outcome = KeyedSnapshotImportOutcome {
            owned_keys: HashSet::new(),
            has_explicit_ownership: parsed.has_explicit_ownership,
        };
        let shared = shard_id.is_some() && self.shard_ownership.is_shared();
        let now_ns = crate::model::ids::now_unix_nanos().max(1);
        let mut wrote_any = false;
        for op in parsed.ops {
            match op {
                SnapshotKeyOp::Delete {
                    ns,
                    key,
                    leader_version,
                    row_owned,
                } => {
                    let ck = Self::composite_key(ns, &key);
                    let mode = self.row_import_mode(shard_id, shared, &ck, row_owned);
                    let claim_owner = match mode {
                        RowImportMode::Authoritative { claim_owner } => {
                            let import_ver =
                                self.snapshot_import_version(ns, &key, leader_version)?;
                            if ns == LsmNamespace::MediaTrack {
                                self.media_chunk_counts.remove(&key);
                            } else if ns == LsmNamespace::UserTable {
                                self.user_tables.remove(&key.to_ascii_lowercase());
                            }
                            self.delete_composite_inner(ck.clone(), import_ver, false)?;
                            wrote_any = true;
                            claim_owner
                        }
                        RowImportMode::LwwOnly { claim_owner } => {
                            let local = self.local_revision_version(ns, &key)?;
                            if local.is_none_or(|v| leader_version > v) {
                                if ns == LsmNamespace::MediaTrack {
                                    self.media_chunk_counts.remove(&key);
                                } else if ns == LsmNamespace::UserTable {
                                    self.user_tables.remove(&key.to_ascii_lowercase());
                                }
                                self.delete_composite_inner(ck.clone(), leader_version, false)?;
                                wrote_any = true;
                            }
                            claim_owner
                        }
                        RowImportMode::Skip => false,
                    };
                    if claim_owner && let Some(sid) = shard_id {
                        self.shard_ownership.record_key(sid, &ck);
                        outcome.owned_keys.insert(ck);
                    }
                }
                SnapshotKeyOp::PutUserTable {
                    key,
                    leader_version,
                    mut table,
                    row_owned,
                } => {
                    let ck = Self::composite_key(LsmNamespace::UserTable, &key);
                    let mode = self.row_import_mode(shard_id, shared, &ck, row_owned);
                    if matches!(mode, RowImportMode::Skip) {
                        if let Some(keys) = seen.as_deref_mut() {
                            keys.insert(ck);
                        }
                        continue;
                    }
                    let claim_owner = match mode {
                        RowImportMode::Authoritative { claim_owner } => {
                            // Replace any leader-side local WAL LSN with this follower's current
                            // local WAL LSN so pre-install WAL frames cannot replay over the
                            // imported snapshot image.
                            let version = self.snapshot_import_version(
                                LsmNamespace::UserTable,
                                &key,
                                leader_version.unwrap_or(now_ns),
                            )?;
                            table.updated_ns = table.updated_ns.max(version);
                            table.last_wal_lsn = local_wal_lsn;
                            let encoded = if local_wal_lsn > 0 {
                                table.encode_bin()
                            } else {
                                table.encode_bin_for_snapshot()
                            };
                            self.user_tables.remove(&key.to_ascii_lowercase());
                            self.put_raw_inner(
                                LsmNamespace::UserTable,
                                &key,
                                version,
                                encoded,
                                false,
                            )?;
                            wrote_any = true;
                            claim_owner
                        }
                        RowImportMode::LwwOnly { claim_owner } => {
                            let local =
                                self.local_revision_version(LsmNamespace::UserTable, &key)?;
                            let import_ver = match (local, leader_version) {
                                (None, Some(v)) => Some(v),
                                (None, None) => Some(now_ns),
                                (Some(lv), Some(v)) if v > lv => Some(v),
                                _ => None,
                            };
                            if let Some(version) = import_ver {
                                table.updated_ns = table.updated_ns.max(version);
                                table.last_wal_lsn = local_wal_lsn;
                                let encoded = if local_wal_lsn > 0 {
                                    table.encode_bin()
                                } else {
                                    table.encode_bin_for_snapshot()
                                };
                                self.user_tables.remove(&key.to_ascii_lowercase());
                                self.put_raw_inner(
                                    LsmNamespace::UserTable,
                                    &key,
                                    version,
                                    encoded,
                                    false,
                                )?;
                                wrote_any = true;
                            }
                            claim_owner
                        }
                        RowImportMode::Skip => false,
                    };
                    if claim_owner && let Some(sid) = shard_id {
                        self.shard_ownership.record_key(sid, &ck);
                        outcome.owned_keys.insert(ck.clone());
                    }
                    if let Some(keys) = seen.as_deref_mut() {
                        keys.insert(ck);
                    }
                }
                SnapshotKeyOp::Put {
                    ns,
                    key,
                    leader_version,
                    score_version,
                    payload,
                    row_owned,
                } => {
                    let ck = Self::composite_key(ns, &key);
                    let mode = self.row_import_mode(shard_id, shared, &ck, row_owned);
                    if matches!(mode, RowImportMode::Skip) {
                        if let Some(keys) = seen.as_deref_mut() {
                            keys.insert(ck);
                        }
                        continue;
                    }
                    let claim_owner = if let Some(score_ver) = score_version {
                        match mode {
                            RowImportMode::Authoritative { claim_owner } => {
                                self.put_raw_inner(ns, &key, score_ver, payload, false)?;
                                wrote_any = true;
                                claim_owner
                            }
                            RowImportMode::LwwOnly { claim_owner } => {
                                let local = self.get_exact_revision(ns, &key)?;
                                if local.is_none_or(|e| score_ver > e.version_ns) {
                                    self.put_raw_inner(ns, &key, score_ver, payload, false)?;
                                    wrote_any = true;
                                }
                                claim_owner
                            }
                            RowImportMode::Skip => false,
                        }
                    } else {
                        match mode {
                            RowImportMode::Authoritative { claim_owner } => {
                                let version = match leader_version {
                                    Some(version) => {
                                        self.snapshot_import_version(ns, &key, version)?
                                    }
                                    None => now_ns,
                                };
                                self.put_raw_inner(ns, &key, version, payload, false)?;
                                wrote_any = true;
                                claim_owner
                            }
                            RowImportMode::LwwOnly { claim_owner } => {
                                let local = self.get_exact_revision(ns, &key)?;
                                let import_ver = match (local, leader_version) {
                                    (None, Some(v)) => Some(v),
                                    (None, None) => Some(now_ns),
                                    (Some(e), Some(v)) if v > e.version_ns => Some(v),
                                    _ => None,
                                };
                                if let Some(version) = import_ver {
                                    self.put_raw_inner(ns, &key, version, payload, false)?;
                                    wrote_any = true;
                                }
                                claim_owner
                            }
                            RowImportMode::Skip => false,
                        }
                    };
                    if claim_owner && let Some(sid) = shard_id {
                        self.shard_ownership.record_key(sid, &ck);
                        outcome.owned_keys.insert(ck.clone());
                    }
                    if let Some(keys) = seen.as_deref_mut() {
                        // The leader still has this key even if some or all of its spans disappeared.
                        keys.insert(ck);
                    }
                }
            }
        }
        if wrote_any {
            self.flush()?;
        }
        Ok(outcome)
    }

    pub(crate) fn import_snapshot_keys(
        &mut self,
        raw: &str,
        seen: Option<&mut HashSet<String>>,
    ) -> Result<()> {
        let parsed = Self::parse_snapshot_keys(raw)?;
        self.apply_snapshot_keys_at_lsn_for_shard(parsed, None, seen, 0)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn import_snapshot_keys_for_shard(
        &mut self,
        raw: &str,
        shard_id: Option<u32>,
        seen: Option<&mut HashSet<String>>,
    ) -> Result<KeyedSnapshotImportOutcome> {
        let parsed = Self::parse_snapshot_keys(raw)?;
        self.apply_snapshot_keys_at_lsn_for_shard(parsed, shard_id, seen, 0)
    }

    /// Version for one imported snapshot revision (`TRA-15`). The leader's stored version lets
    /// later writes order the same way on every replica. A replica clock can still have stamped
    /// a newer local revision of the key (media tracks and chunks take the local clock), so step
    /// just past it and keep the leader's row authoritative, as the import clock did before.
    fn snapshot_import_version(
        &self,
        ns: LsmNamespace,
        key: &str,
        leader_version: u64,
    ) -> Result<u64> {
        let mut local_ver = self
            .get_exact_revision(ns, key)?
            .map(|local| local.version_ns)
            .unwrap_or(0);
        if ns == LsmNamespace::UserTable {
            let low = key.to_ascii_lowercase();
            if let Some(cached) = self.user_tables.get(&low) {
                let cached_ver = match &cached.state {
                    LiveUserTableState::Live(live) => live.table.updated_ns,
                    LiveUserTableState::Deleted(ver) => *ver,
                };
                local_ver = local_ver.max(cached_ver);
            }
        }
        Ok(if local_ver > leader_version {
            local_ver.saturating_add(1)
        } else {
            leader_version
        })
    }

    pub fn delete_media_track(&mut self, track_id: &str, version_ns: u64) -> Result<()> {
        self.delete_raw(LsmNamespace::MediaTrack, track_id, version_ns)?;
        let existing = self.scan_media_chunk_rows(track_id)?;
        for (ck, _) in existing {
            self.delete_raw(LsmNamespace::MediaChunk, &ck, version_ns)?;
        }
        self.media_chunk_counts.remove(track_id);
        Ok(())
    }

    /// Capture a snapshot of SST metadata and linked-namespace memtable entries (zero disk I/O)
    /// so callers can scan linked text/media/checkpoint/sensor records off-lock. It clones every
    /// memtable entry in those namespaces, so it is O(those entries), not O(1), and it runs
    /// under the caller's lock. [`EvalLsmLinkedSnapshot::memtable_bytes`] reports the clone size.
    pub fn snapshot_linked_text_reader(&self) -> EvalLsmLinkedSnapshot {
        let mut memtable = BTreeMap::new();
        for ns in [
            LsmNamespace::Checkpoint,
            LsmNamespace::SensorFrame,
            LsmNamespace::MediaAsset,
            LsmNamespace::ComputerAction,
            LsmNamespace::VoiceTurn,
            LsmNamespace::MediaTrack,
            LsmNamespace::MediaChunk,
        ] {
            let prefix = Self::composite_key(ns, "");
            for (k, entry) in self.memtable.range(prefix.clone()..) {
                if !k.starts_with(&prefix) {
                    break;
                }
                memtable.insert(k.clone(), entry.clone());
            }
        }
        EvalLsmLinkedSnapshot {
            memtable,
            ssts: self.ssts.clone(),
            key_ring: self.key_ring.clone(),
        }
    }

    pub fn sst_count(&self) -> usize {
        self.ssts.len()
    }

    pub fn memtable_len(&self) -> usize {
        self.memtable.len() + self.dirty_user_table_count()
    }

    fn commit_manifest(&self) -> Result<()> {
        self.commit_manifest_with(&self.ssts, self.next_sst_id)
    }

    fn commit_manifest_with(&self, ssts: &[SstMeta], next_id: u64) -> Result<()> {
        self.try_commit_manifest_with(ssts, next_id).map_err(|fail| fail.error)
    }

    /// [`Self::commit_manifest_with`] that, on failure, also tells whether the rename had already
    /// put the new `LSM_MANIFEST` in place, so that only syncing the directory failed.
    fn try_commit_manifest_with(
        &self,
        ssts: &[SstMeta],
        next_id: u64,
    ) -> std::result::Result<(), ManifestCommitError> {
        let mut s = format!("next_id={next_id}\n");
        for sst in ssts {
            if let Some(fname) = sst.path.file_name().and_then(|n| n.to_str()) {
                if let Some(ref rkey) = sst.remote_key {
                    s.push_str(&format!(
                        "remote_sst={}|{}|{fname}|{rkey}|{}\n",
                        sst.id, sst.level, sst.file_size_bytes
                    ));
                } else {
                    s.push_str(&format!("sst={}|{}|{fname}\n", sst.id, sst.level));
                }
            }
        }
        for r in &self.pending_remote {
            s.push_str(&format!(
                "remote_sst={}|{}|{}|{}|{}\n",
                r.sst_id, r.level, r.filename, r.object_key, r.file_size_bytes
            ));
        }
        // Earlier releases skip lines with an unknown prefix, so these records are safe for them.
        // An earlier release that commits this manifest drops them.
        for key in &self.pending_remote_deletes {
            s.push_str(&format!("retired_remote_sst={key}\n"));
        }
        for key in &self.held_remote_deletes {
            s.push_str(&format!("held_remote_sst={key}\n"));
        }
        if self.shard_ownership.is_shared() {
            s.push_str("shared_raft_store=1\n");
        }
        let s = crate::storage::columnar_seg::append_manifest_checksum(&s);
        let tmp = self.dir.join("LSM_MANIFEST.tmp");
        let dst = self.dir.join("LSM_MANIFEST");
        write_manifest_file(&tmp, &dst, &s).map_err(|error| ManifestCommitError {
            renamed: false,
            error,
        })?;
        sync_manifest_dir(&self.dir).map_err(|error| ManifestCommitError {
            renamed: true,
            error,
        })
    }
}

fn max_sst_id_on_disk(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut max_id = 0u64;
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".tsst") else {
            continue;
        };
        let id_str = stem.rsplit('_').next().unwrap_or(stem);
        if let Ok(id) = id_str.parse::<u64>() {
            max_id = max_id.max(id);
        }
    }
    max_id
}

fn sweep_lsm_crash_leftovers(dir: &Path, tracked_fnames: &HashSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut removed_any = false;
    for ent in entries.flatten() {
        let p = ent.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if p.is_dir() && fname.starts_with(".eval-merge-") && fname.ends_with(".tmp") {
            let _ = fs::remove_dir_all(&p);
            removed_any = true;
            continue;
        }
        if !p.is_file() {
            continue;
        }
        if fname.ends_with(".tmp") {
            let _ = fs::remove_file(&p);
            removed_any = true;
            continue;
        }
        if fname.ends_with(".tsst")
            && !tracked_fnames.contains(fname)
            && !is_active_sst_guard(dir, fname)
        {
            let _ = fs::remove_file(&p);
            removed_any = true;
        }
    }
    if removed_any {
        let _ = crate::storage::kernel_io::sync_dir(dir);
    }
}

#[derive(Debug, Default)]
pub(crate) struct ParsedLsmManifest {
    pub next_sst_id: u64,
    pub local_ssts: Vec<(u64, u8, String)>,
    pub pending_remote: Vec<ManifestEvalSstEntry>,
    pub pending_remote_deletes: Vec<String>,
    pub held_remote_deletes: Vec<String>,
    pub shared_raft_store: bool,
    pub has_valid_checksum: bool,
}

/// Strictly parse `eval_lsm/LSM_MANIFEST` (verifying `checksum_blake3=` when present and
/// rejecting ANY unknown or malformed non-empty line fail-closed with `DbError::Corruption`).
pub(crate) fn parse_lsm_manifest_strict(text: &str) -> Result<ParsedLsmManifest> {
    if text.trim().is_empty() {
        return Err(DbError::Corruption(
            "corrupt empty eval_lsm/LSM_MANIFEST: refusing to open eval store as empty; restore from backup or inspect .tsst files before restarting"
                .into(),
        ));
    }
    if !text.ends_with('\n') {
        return Err(DbError::Corruption(
            "corrupt truncated eval_lsm/LSM_MANIFEST: missing trailing newline; restore from backup or inspect .tsst files before restarting"
                .into(),
        ));
    }
    let (body, has_valid_checksum) =
        crate::storage::columnar_seg::verify_and_strip_manifest_checksum(
            text,
            "eval_lsm/LSM_MANIFEST",
        )?;
    let mut parsed = ParsedLsmManifest {
        next_sst_id: 1,
        has_valid_checksum,
        ..ParsedLsmManifest::default()
    };
    let mut saw_next_id = false;
    for (idx, raw_line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("next_id=") {
            let next_id = rest.parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid next_id {rest:?}: {e}"
                ))
            })?;
            if next_id == 0 {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: next_id must be >= 1"
                )));
            }
            parsed.next_sst_id = next_id;
            saw_next_id = true;
        } else if let Some(rest) = line.strip_prefix("sst=") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 3 {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: malformed sst entry {rest:?}"
                )));
            }
            let id = parts[0].parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid sst id {:?}: {e}",
                    parts[0]
                ))
            })?;
            let level = parts[1].parse::<u8>().map_err(|e| {
                DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid sst level {:?}: {e}",
                    parts[1]
                ))
            })?;
            let fname = parts[2];
            if fname.is_empty()
                || fname.contains('/')
                || fname.contains('\\')
                || fname == "."
                || fname == ".."
            {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid sst filename {fname:?}"
                )));
            }
            parsed.next_sst_id = parsed.next_sst_id.max(id + 1);
            parsed.local_ssts.push((id, level, fname.to_string()));
        } else if let Some(rest) = line.strip_prefix("remote_sst=") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 5 {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: malformed remote_sst entry {rest:?}"
                )));
            }
            let id = parts[0].parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid remote_sst id {:?}: {e}",
                    parts[0]
                ))
            })?;
            let level = parts[1].parse::<u8>().map_err(|e| {
                DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid remote_sst level {:?}: {e}",
                    parts[1]
                ))
            })?;
            let fname = parts[2];
            let key = parts[3];
            if fname.is_empty()
                || fname.contains('/')
                || fname.contains('\\')
                || fname == "."
                || fname == ".."
                || key.is_empty()
            {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid remote_sst target {rest:?}"
                )));
            }
            let sz = parts[4].parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: invalid remote_sst size {:?}: {e}",
                    parts[4]
                ))
            })?;
            parsed.next_sst_id = parsed.next_sst_id.max(id + 1);
            parsed.pending_remote.push(ManifestEvalSstEntry {
                sst_id: id,
                level,
                filename: fname.to_string(),
                object_key: key.to_string(),
                file_size_bytes: sz,
            });
        } else if let Some(rest) = line.strip_prefix("retired_remote_sst=") {
            if rest.is_empty() {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: empty retired_remote_sst key"
                )));
            }
            parsed.pending_remote_deletes.push(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("held_remote_sst=") {
            if rest.is_empty() {
                return Err(DbError::Corruption(format!(
                    "eval_lsm/LSM_MANIFEST line {line_no}: empty held_remote_sst key"
                )));
            }
            if !parsed.held_remote_deletes.iter().any(|k| k == rest) {
                parsed.held_remote_deletes.push(rest.to_string());
            }
        } else if line == "shared_raft_store=1" {
            parsed.shared_raft_store = true;
        } else {
            return Err(DbError::Corruption(format!(
                "eval_lsm/LSM_MANIFEST line {line_no}: unrecognized or malformed entry {line:?}"
            )));
        }
    }
    if !saw_next_id {
        return Err(DbError::Corruption(
            "corrupt truncated eval_lsm/LSM_MANIFEST: missing required next_id= header; restore from backup or inspect .tsst files before restarting"
                .into(),
        ));
    }
    Ok(parsed)
}

/// Write `contents` to `tmp`, sync it and rename it over `dst`.
fn write_manifest_file(tmp: &Path, dst: &Path, contents: &str) -> Result<()> {
    #[cfg(test)]
    manifest_commit_fault(ManifestCommitFault::BeforeRename)?;
    {
        let mut f = File::create(tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_data()?;
    }
    fs::rename(tmp, dst)?;
    Ok(())
}

/// Sync the directory that holds a renamed manifest.
fn sync_manifest_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    manifest_commit_fault(ManifestCommitFault::AfterRename)?;
    crate::storage::kernel_io::sync_dir(dir)?;
    Ok(())
}

/// A failed `LSM_MANIFEST` commit.
struct ManifestCommitError {
    /// The rename had already put the new `LSM_MANIFEST` in place; only the directory sync
    /// failed, so the new manifest may or may not survive a crash.
    renamed: bool,
    error: DbError,
}

/// Test-only fault points of an `LSM_MANIFEST` commit.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManifestCommitFault {
    /// Fail before the rename; the previous `LSM_MANIFEST` stays in place.
    BeforeRename,
    /// Fail the directory sync after the rename put the new `LSM_MANIFEST` in place.
    AfterRename,
}

#[cfg(test)]
std::thread_local! {
    static MANIFEST_COMMIT_FAULT: std::cell::Cell<Option<ManifestCommitFault>> =
        const { std::cell::Cell::new(None) };
}

/// Fail every `LSM_MANIFEST` commit on the calling thread at `fault` until it is set to `None`.
#[cfg(test)]
fn set_manifest_commit_fault(fault: Option<ManifestCommitFault>) {
    MANIFEST_COMMIT_FAULT.with(|f| f.set(fault));
}

#[cfg(test)]
fn manifest_commit_fault(at: ManifestCommitFault) -> Result<()> {
    if MANIFEST_COMMIT_FAULT.with(|f| f.get()) == Some(at) {
        return Err(DbError::Storage(format!(
            "injected LSM_MANIFEST commit failure ({at:?})"
        )));
    }
    Ok(())
}

/// Object key for the sealed copy of the remote `.tsst` at `old_key`, re-encrypted as SST
/// `new_id`: the old key's prefix, the new SST id and a random suffix, so a TDE upgrade never
/// overwrites the plaintext object.
fn reencrypted_remote_sst_key(old_key: &str, level: u8, new_id: u64) -> String {
    let name = format!(
        "L{level}_{new_id:08}_{}.tsst",
        SpanId::new_random().to_hex()
    );
    match old_key.rsplit_once('/') {
        Some((prefix, _)) => format!("{prefix}/{name}"),
        None => name,
    }
}

const SST_BLOCK_ENTRIES: usize = 64;
/// Soft uncompressed byte cap per SST data block so small entries still pack up to
/// `SST_BLOCK_ENTRIES` per block while large values (such as multi-MiB UserTable snapshots)
/// occupy their own blocks for O(1) point seeks and O(N) paged snapshot scans.
const SST_BLOCK_MAX_RAW_BYTES: usize = 256 * 1024;

fn encode_entries_raw<'a>(
    entries: impl ExactSizeIterator<Item = (&'a str, &'a LsmEntry)>,
) -> Vec<u8> {
    let mut raw_blk = Vec::new();
    varint::encode_u64(entries.len() as u64, &mut raw_blk);
    for (k, e) in entries {
        varint::encode_u64(k.len() as u64, &mut raw_blk);
        raw_blk.extend_from_slice(k.as_bytes());
        raw_blk.extend_from_slice(&e.version_ns.to_le_bytes());
        raw_blk.push(if e.deleted { 1 } else { 0 });
        varint::encode_u64(e.payload.len() as u64, &mut raw_blk);
        raw_blk.extend_from_slice(&e.payload);
    }
    raw_blk
}

fn memory_raw_block(mem: &MemoryRecord) -> (usize, Vec<u8>) {
    let key = EvalLsmStore::composite_key(LsmNamespace::Memory, &mem.memory_id);
    let entry = LsmEntry {
        version_ns: mem.recorded_ns,
        deleted: false,
        payload: mem.encode_bin(),
    };
    let raw_blk = encode_entries_raw(std::iter::once((key.as_str(), &entry)));
    (key.len(), raw_blk)
}

/// Returns the uncompressed SST single-entry block size for `mem`.
pub(crate) fn memory_raw_block_len(mem: &MemoryRecord) -> usize {
    memory_raw_block(mem).1.len()
}

/// Computes `(json_raw_bytes, json_lz4_bytes)` for a memory content blob encoded as a JSON string.
pub(crate) fn memory_content_json_sizes(text: &str) -> (usize, usize) {
    let mut json_str = String::with_capacity(text.len().saturating_add(2));
    crate::codec::json::write_escaped_str(text, &mut json_str);
    let raw = json_str.len();
    let lz4_len = lz4::compress(json_str.as_bytes()).len();
    (raw, lz4_len)
}

/// Checks whether a newly ingested memory record fits within the Eval LSM SST block and index caps.
///
/// When `content` is `Some((content_raw, content_lz4))`, `mem` carries an empty `content` string
/// and `content` holds the precomputed JSON-string raw and LZ4 sizes of its deferred content blob.
pub(crate) fn check_new_memory_fits(
    mem: &MemoryRecord,
    content: Option<(usize, usize)>,
) -> Result<()> {
    let limit = MAX_NEW_MEMORY_BLOCK_BYTES;
    let (key_len, raw_blk) = memory_raw_block(mem);
    if key_len.saturating_mul(4).saturating_add(64 * 1024) > limit {
        return Err(DbError::PayloadTooLarge(format!(
            "memory_id length ({key_len} bytes) exceeds maximum SST index budget ({limit} bytes)"
        )));
    }
    let raw_size = match content {
        Some((content_raw, _)) => raw_blk.len().saturating_add(content_raw),
        None => raw_blk.len(),
    };
    if raw_size > MAX_SST_BLOCK_RAW_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "memory record raw size ({raw_size} bytes) exceeds maximum SST block size ({MAX_SST_BLOCK_RAW_BYTES} bytes)"
        )));
    }
    if raw_size.saturating_add(5) > limit {
        let lz4_size = match content {
            Some((_, content_lz4)) => lz4::compress(&raw_blk).len().saturating_add(content_lz4),
            None => lz4::compress(&raw_blk).len(),
        };
        if lz4_size > limit {
            return Err(DbError::PayloadTooLarge(format!(
                "memory record compressed size ({lz4_size} bytes) exceeds maximum SST block limit ({limit} bytes)"
            )));
        }
    }
    Ok(())
}

/// Applies superseding metadata updates to `old` in place and validates its resulting size only
/// when `check_size` is true and `old` already fitted before superseding.
pub(crate) fn check_superseded_memory_fits(
    old: &mut MemoryRecord,
    new_valid_until_ns: u64,
    new_memory_id: &str,
    new_recorded_ns: u64,
    check_size: bool,
) -> Result<()> {
    let prev_valid_until = old.valid_until_ns;
    let prev_superseded_by = old.superseded_by.replace(new_memory_id.to_string());
    let prev_recorded_ns = old.recorded_ns;
    old.valid_until_ns = Some(new_valid_until_ns);
    old.recorded_ns = new_recorded_ns;
    if check_size && let Err(err) = check_new_memory_fits(old, None) {
        let next_valid_until = old.valid_until_ns;
        let next_superseded_by = std::mem::replace(&mut old.superseded_by, prev_superseded_by);
        let next_recorded_ns = old.recorded_ns;
        old.valid_until_ns = prev_valid_until;
        old.recorded_ns = prev_recorded_ns;
        let fitted_before = check_new_memory_fits(old, None).is_ok();
        old.valid_until_ns = next_valid_until;
        old.superseded_by = next_superseded_by;
        old.recorded_ns = next_recorded_ns;
        if fitted_before {
            return Err(err);
        }
    }
    Ok(())
}

/// Returns `Some(meta_len)` if the `.tsst` file header at `path` declares an index larger than
/// `MAX_SST_META_BYTES` (so remote object-store range readers would refuse it).
pub(crate) fn sst_file_meta_len_over_remote_cap(path: &Path) -> Option<u64> {
    let mut f = File::open(path).ok()?;
    let mut head = [0u8; 8];
    f.read_exact(&mut head).ok()?;
    if &head[0..4] != TSST_MAGIC {
        return None;
    }
    let meta_len = u32::from_le_bytes(head[4..8].try_into().unwrap()) as u64;
    (meta_len > MAX_SST_META_BYTES).then_some(meta_len)
}

fn decode_entries_raw(raw: &[u8]) -> Result<Vec<(String, LsmEntry)>> {
    let mut pos = 0;
    let n = varint::decode_u64(raw, &mut pos)? as usize;
    let mut out = Vec::with_capacity(n.min(raw.len() / 10 + 1));
    for _ in 0..n {
        let klen = varint::decode_u64(raw, &mut pos)? as usize;
        let kend = pos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("SST key len overflow".into()))?;
        if kend + 9 > raw.len() {
            return Err(DbError::Corruption("truncated SST entry".into()));
        }
        let k = String::from_utf8(raw[pos..kend].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        pos = kend;
        let version_ns = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let deleted = raw[pos] != 0;
        pos += 1;
        let plen = varint::decode_u64(raw, &mut pos)? as usize;
        let pend = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("SST payload len overflow".into()))?;
        if pend > raw.len() {
            return Err(DbError::Corruption("truncated SST payload".into()));
        }
        let payload = raw[pos..pend].to_vec();
        pos = pend;
        out.push((
            k,
            LsmEntry {
                version_ns,
                deleted,
                payload,
            },
        ));
    }
    Ok(out)
}

fn write_sst(
    dir: &Path,
    id: u64,
    level: u8,
    entries: &BTreeMap<String, LsmEntry>,
    key_ring: Option<&KeyRing>,
) -> Result<SstMeta> {
    let mut bloom = BloomFilter::with_capacity(entries.len(), 10);
    let mut min_key = String::new();
    let mut max_key = String::new();
    let all_items: Vec<(&String, &LsmEntry)> = entries.iter().collect();
    if let Some((first_k, _)) = all_items.first() {
        min_key = (*first_k).clone();
    }
    if let Some((last_k, _)) = all_items.last() {
        max_key = (*last_k).clone();
    }
    for (k, _) in &all_items {
        bloom.insert(k.as_bytes());
    }

    let active_kr = key_ring.filter(|k| k.has_master_key());

    // Encode entries in sorted LZ4 (+ optional AEAD KeyRing) blocks capped by both entry count
    // (`SST_BLOCK_ENTRIES`) and uncompressed byte size (`SST_BLOCK_MAX_RAW_BYTES`), with a
    // per-block key-range index!
    let mut blocks_body = Vec::new();
    let mut blocks = Vec::new();
    let mut start = 0usize;
    while start < all_items.len() {
        let mut end = start;
        let mut block_raw_bytes = 0usize;
        while end < all_items.len() && (end - start) < SST_BLOCK_ENTRIES {
            let (k, e) = all_items[end];
            let entry_bytes = k.len().saturating_add(e.payload.len()).saturating_add(16);
            if end > start && block_raw_bytes.saturating_add(entry_bytes) > SST_BLOCK_MAX_RAW_BYTES
            {
                break;
            }
            block_raw_bytes = block_raw_bytes.saturating_add(entry_bytes);
            end += 1;
        }
        let chunk = &all_items[start..end];
        let blk_idx = blocks.len();
        let b_min = chunk.first().unwrap().0.clone();
        let b_max = chunk.last().unwrap().0.clone();
        let raw_blk = encode_entries_raw(chunk.iter().map(|(k, e)| (k.as_str(), *e)));
        let comp = lz4::compress(&raw_blk);
        let stored = if let Some(kr) = active_kr {
            let aad = format!("tsst:{id}:blk:{blk_idx}");
            kr.encrypt(aad.as_bytes(), &comp)?
        } else {
            comp
        };
        let rel_offset = blocks_body.len() as u64;
        let byte_len = u32::try_from(stored.len())
            .map_err(|_| DbError::Storage("SST block exceeds u32::MAX".into()))?;
        blocks_body.extend_from_slice(&stored);
        blocks.push(SstBlockMeta {
            min_key: b_min,
            max_key: b_max,
            rel_offset,
            byte_len,
        });
        start = end;
    }

    let bloom_bytes = bloom.encode();
    let mut meta_buf = Vec::new();
    varint::encode_u64(entries.len() as u64, &mut meta_buf);
    varint::encode_u64(min_key.len() as u64, &mut meta_buf);
    meta_buf.extend_from_slice(min_key.as_bytes());
    varint::encode_u64(max_key.len() as u64, &mut meta_buf);
    meta_buf.extend_from_slice(max_key.as_bytes());
    varint::encode_u64(bloom_bytes.len() as u64, &mut meta_buf);
    meta_buf.extend_from_slice(&bloom_bytes);
    // Append v2 block index marker (`0xB2`) + block entries (backwards compatible with v1 readers!)
    meta_buf.push(0xB2);
    varint::encode_u64(blocks.len() as u64, &mut meta_buf);
    for b in &blocks {
        varint::encode_u64(b.min_key.len() as u64, &mut meta_buf);
        meta_buf.extend_from_slice(b.min_key.as_bytes());
        varint::encode_u64(b.max_key.len() as u64, &mut meta_buf);
        meta_buf.extend_from_slice(b.max_key.as_bytes());
        meta_buf.extend_from_slice(&b.rel_offset.to_le_bytes());
        meta_buf.extend_from_slice(&b.byte_len.to_le_bytes());
    }

    // Append v4 `0xB4` `SCOL` 4,096-row columnar score projection granules at the tail of
    // `blocks_body` (AEAD-encrypted when `key_ring` is active; 100% ignored by v1-v3 readers!).
    let (scol_granules, scol_tid_sorted) =
        append_scol_granules_to_body(id, &all_items, &mut blocks_body, active_kr)?;

    // Append v3 score rollup summary (`0xB3`) for O(1) Hot SSD & Cold S3/GCS score analytics
    // (skipped when at-rest AEAD encryption is active so plaintext metadata never leaks!).
    let score_rollup = if active_kr.is_none() {
        let rollup = build_score_rollup_from_entries(&all_items);
        if let Ok(encoded) = encode_score_rollup(&rollup) {
            meta_buf.push(0xB3);
            varint::encode_u64(encoded.len() as u64, &mut meta_buf);
            meta_buf.extend_from_slice(&encoded);
        }
        Some(Arc::new(rollup))
    } else {
        None
    };

    // Append v4 `0xB4` `SCOL` granule directory to `meta_buf` (AEAD-encrypted when `key_ring`
    // is configured so `min/max_tid` and `min/max_created_ns` never sit plaintext under KMS!).
    if !scol_granules.is_empty() {
        let scol_meta_plain = encode_scol_granule_dir(&scol_granules, scol_tid_sorted);
        let scol_meta = if let Some(kr) = active_kr {
            let aad = format!("tsst:{id}:scol_dir");
            kr.encrypt(aad.as_bytes(), &scol_meta_plain)?
        } else {
            scol_meta_plain
        };
        meta_buf.push(0xB4);
        varint::encode_u64(scol_meta.len() as u64, &mut meta_buf);
        meta_buf.extend_from_slice(&scol_meta);
    }

    // Older readers ignore trailing metadata. Only mark deletes that can
    // eventually be purged. Score and checkpoint watermarks must survive.
    let score_prefix = EvalLsmStore::composite_key(LsmNamespace::Score, "");
    let checkpoint_prefix = EvalLsmStore::composite_key(LsmNamespace::Checkpoint, "");
    let has_non_score_deletes = entries.iter().any(|(k, e)| {
        e.deleted && !k.starts_with(&score_prefix) && !k.starts_with(&checkpoint_prefix)
    });
    if has_non_score_deletes {
        meta_buf.push(0xB5);
    }

    // Seal the ENTIRE `meta_buf` (including `min_key`, `max_key`, bloom, and per-block routing keys)
    // inside an authenticated AEAD envelope whenever a master `KeyRing` is configured!
    let stored_meta = if let Some(kr) = active_kr {
        let mut meta_aad = Vec::with_capacity(10 + 8);
        meta_aad.extend_from_slice(b"tsst:meta:");
        meta_aad.extend_from_slice(&id.to_le_bytes());
        kr.encrypt(&meta_aad, &meta_buf)?
    } else {
        meta_buf
    };

    let meta_len_u32 = u32::try_from(stored_meta.len())
        .map_err(|_| DbError::Storage("SST meta exceeds u32::MAX".into()))?;
    let body_len_u32 = u32::try_from(blocks_body.len())
        .map_err(|_| DbError::Storage("SST body exceeds u32::MAX".into()))?;
    let data_base_offset = 8 + (stored_meta.len() as u64) + 4;

    let mut out = Vec::with_capacity(16 + stored_meta.len() + blocks_body.len());
    out.extend_from_slice(TSST_MAGIC);
    out.extend_from_slice(&meta_len_u32.to_le_bytes());
    out.extend_from_slice(&stored_meta);
    out.extend_from_slice(&body_len_u32.to_le_bytes());
    out.extend_from_slice(&blocks_body);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());

    let fname = format!("L{level}_{id:08}.tsst");
    let final_path = dir.join(&fname);
    let tmp_path = dir.join(format!("{fname}.tmp"));
    let file_size_bytes = out.len() as u64;
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&out)?;
        f.sync_data()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    crate::storage::kernel_io::sync_dir(dir)?;

    let score_zm = Some(Arc::new(build_score_zonemap_from_entries(&all_items)));

    Ok(SstMeta {
        id,
        level,
        path: final_path,
        min_key,
        max_key,
        _entry_count: entries.len() as u32,
        has_non_score_deletes,
        bloom,
        data_base_offset,
        file_size_bytes,
        blocks,
        remote_key: None,
        remote_store: None,
        score_zm,
        score_rollup,
        scol_granules,
        scol_tid_sorted,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_sst_meta_slice(
    id: u64,
    level: u8,
    path: PathBuf,
    raw_meta: &[u8],
    data_base_offset: u64,
    file_size_bytes: u64,
    remote: Option<(String, Arc<dyn ObjectStore>)>,
    key_ring: Option<&KeyRing>,
) -> Result<SstMeta> {
    let active_kr = key_ring.filter(|k| k.has_master_key());
    let meta_plain_owned: Vec<u8>;
    let m: &[u8] = if crate::crypto::aead::is_aead_envelope(raw_meta) {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                ".tsst metadata is AEAD-encrypted but no encryption key_ring was configured".into(),
            )
        })?;
        let mut meta_aad = Vec::with_capacity(10 + 8);
        meta_aad.extend_from_slice(b"tsst:meta:");
        meta_aad.extend_from_slice(&id.to_le_bytes());
        meta_plain_owned = kr.decrypt(&meta_aad, raw_meta)?;
        &meta_plain_owned
    } else if active_kr.is_some() {
        return Err(DbError::Corruption(
            "plaintext .tsst metadata rejected while at-rest encryption is configured (downgrade protection)"
                .into(),
        ));
    } else {
        raw_meta
    };

    let mut pos = 0;
    let entry_count = varint::decode_u64(m, &mut pos)? as u32;
    let min_len = varint::decode_u64(m, &mut pos)? as usize;
    let min_end = pos
        .checked_add(min_len)
        .ok_or_else(|| DbError::Corruption("min_len overflow in .tsst".into()))?;
    if min_end > m.len() {
        return Err(DbError::Corruption("truncated min_key in .tsst".into()));
    }
    let min_key = String::from_utf8(m[pos..min_end].to_vec())
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    pos = min_end;
    let max_len = varint::decode_u64(m, &mut pos)? as usize;
    let max_end = pos
        .checked_add(max_len)
        .ok_or_else(|| DbError::Corruption("max_len overflow in .tsst".into()))?;
    if max_end > m.len() {
        return Err(DbError::Corruption("truncated max_key in .tsst".into()));
    }
    let max_key = String::from_utf8(m[pos..max_end].to_vec())
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    pos = max_end;
    let blen = varint::decode_u64(m, &mut pos)? as usize;
    let bloom_end = pos
        .checked_add(blen)
        .ok_or_else(|| DbError::Corruption("bloom len overflow in .tsst".into()))?;
    if bloom_end > m.len() {
        return Err(DbError::Corruption("truncated bloom in .tsst".into()));
    }
    let bloom = BloomFilter::decode(&m[pos..bloom_end])?;
    pos = bloom_end;

    let max_data_end = file_size_bytes.saturating_sub(4);
    let mut blocks = Vec::new();
    if pos < m.len() && m[pos] == 0xB2 {
        pos += 1;
        let nb = varint::decode_u64(m, &mut pos)? as usize;
        // Each 0xB2 block entry requires at least 2 length varints + 12 bytes (rel_offset + byte_len) = 14 bytes.
        if nb > m.len().saturating_sub(pos) / 14 {
            return Err(DbError::Corruption(format!(
                ".tsst block count {nb} exceeds metadata bounds"
            )));
        }
        blocks.reserve(nb.min(65_536));
        for _ in 0..nb {
            let bml = varint::decode_u64(m, &mut pos)? as usize;
            let bme = pos
                .checked_add(bml)
                .ok_or_else(|| DbError::Corruption("block min_key overflow".into()))?;
            if bme > m.len() {
                return Err(DbError::Corruption("truncated block min_key".into()));
            }
            let b_min = String::from_utf8(m[pos..bme].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = bme;
            let bxl = varint::decode_u64(m, &mut pos)? as usize;
            let bxe = pos
                .checked_add(bxl)
                .ok_or_else(|| DbError::Corruption("block max_key overflow".into()))?;
            let entry_end = bxe
                .checked_add(12)
                .ok_or_else(|| DbError::Corruption("block index entry offset overflow".into()))?;
            if entry_end > m.len() {
                return Err(DbError::Corruption("truncated block index entry".into()));
            }
            let b_max = String::from_utf8(m[pos..bxe].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = bxe;
            let rel_offset = u64::from_le_bytes(m[pos..pos + 8].try_into().unwrap());
            let byte_len = u32::from_le_bytes(m[pos + 8..pos + 12].try_into().unwrap());
            pos += 12;
            if byte_len > MAX_SST_BLOCK_BYTES {
                return Err(DbError::Corruption(format!(
                    ".tsst block byte_len {byte_len} exceeds safety cap {MAX_SST_BLOCK_BYTES}"
                )));
            }
            let blk_end = data_base_offset
                .checked_add(rel_offset)
                .and_then(|s| s.checked_add(byte_len as u64))
                .ok_or_else(|| DbError::Corruption(".tsst block offset overflow".into()))?;
            if blk_end > max_data_end {
                return Err(DbError::Corruption(format!(
                    ".tsst block end {blk_end} exceeds file data end {max_data_end}"
                )));
            }
            blocks.push(SstBlockMeta {
                min_key: b_min,
                max_key: b_max,
                rel_offset,
                byte_len,
            });
        }
    }

    let mut score_rollup: Option<Arc<SstScoreRollup>> = None;
    if pos < m.len() && m[pos] == 0xB3 {
        pos += 1;
        let rlen = varint::decode_u64(m, &mut pos)? as usize;
        let rend = pos
            .checked_add(rlen)
            .ok_or_else(|| DbError::Corruption("score rollup len overflow".into()))?;
        if rend > m.len() {
            return Err(DbError::Corruption("truncated score rollup in .tsst".into()));
        }
        if let Ok(r) = decode_score_rollup(&m[pos..rend]) {
            score_rollup = Some(Arc::new(r));
        }
        pos = rend;
    }

    let mut scol_granules: Vec<ScolGranuleMeta> = Vec::new();
    let mut scol_tid_sorted = false;
    if pos < m.len() && m[pos] == 0xB4 {
        pos += 1;
        let slen = varint::decode_u64(m, &mut pos)? as usize;
        if slen > SCOL_MAX_DIR_BYTES {
            return Err(DbError::Corruption(format!(
                "SCOL dir length {slen} exceeds max {SCOL_MAX_DIR_BYTES}"
            )));
        }
        let send = pos
            .checked_add(slen)
            .ok_or_else(|| DbError::Corruption("SCOL dir len overflow".into()))?;
        if send > m.len() {
            return Err(DbError::Corruption("truncated SCOL dir in .tsst".into()));
        }
        let scol_slice = &m[pos..send];
        let scol_plain_owned: Vec<u8>;
        let scol_plain: &[u8] = if crate::crypto::aead::is_aead_envelope(scol_slice) {
            let kr = active_kr.ok_or_else(|| {
                DbError::Corruption(
                    ".tsst 0xB4 SCOL dir is AEAD-encrypted but no encryption key_ring was configured"
                        .into(),
                )
            })?;
            let aad = format!("tsst:{id}:scol_dir");
            scol_plain_owned = kr.decrypt(aad.as_bytes(), scol_slice)?;
            &scol_plain_owned
        } else if active_kr.is_some() {
            return Err(DbError::Corruption(
                "plaintext .tsst 0xB4 SCOL dir rejected while at-rest encryption is configured (downgrade protection)".into(),
            ));
        } else {
            scol_slice
        };
        let (grans, sorted) = decode_scol_granule_dir(scol_plain)?;
        scol_granules = grans;
        scol_tid_sorted = sorted;
        pos = send;
    }
    let has_non_score_deletes = m.get(pos) == Some(&0xB5);

    let score_zm = if remote.is_some() {
        score_rollup
            .as_ref()
            .and_then(|r| r.to_remote_zonemap())
            .map(Arc::new)
    } else {
        None
    };
    let (remote_key, remote_store) = match remote {
        Some((k, s)) => (Some(k), Some(s)),
        None => (None, None),
    };
    Ok(SstMeta {
        id,
        level,
        path,
        min_key,
        max_key,
        _entry_count: entry_count,
        has_non_score_deletes,
        bloom,
        data_base_offset,
        file_size_bytes,
        blocks,
        remote_key,
        remote_store,
        score_zm,
        score_rollup,
        scol_granules,
        scol_tid_sorted,
    })
}

fn read_sst_meta(
    id: u64,
    level: u8,
    path: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<SstMeta> {
    let data = fs::read(path)?;
    if data.len() < 12 || &data[0..4] != TSST_MAGIC {
        return Err(DbError::Corruption(format!("invalid .tsst magic in {:?}", path)));
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Err(DbError::Corruption(format!("CRC32C mismatch in {:?}", path)));
    }
    let meta_len_u64 = u32::from_le_bytes(data[4..8].try_into().unwrap()) as u64;
    let meta_end_u64 = 8u64.saturating_add(meta_len_u64);
    let meta_past_end = meta_end_u64.saturating_add(4) > data.len() as u64;
    if meta_len_u64 > MAX_SST_META_BYTES && meta_past_end {
        return Err(DbError::Corruption(format!(
            "invalid .tsst meta_len {meta_len_u64} exceeds MAX_SST_META_BYTES ({MAX_SST_META_BYTES})"
        )));
    }
    let meta_len = usize::try_from(meta_len_u64)
        .map_err(|_| DbError::Corruption("meta_len overflow in .tsst".into()))?;
    let meta_end = 8usize
        .checked_add(meta_len)
        .ok_or_else(|| DbError::Corruption("meta_len overflow in .tsst".into()))?;
    if meta_past_end {
        return Err(DbError::Corruption("truncated meta in .tsst".into()));
    }
    let mut meta = parse_sst_meta_slice(
        id,
        level,
        path.to_path_buf(),
        &data[8..meta_end],
        (meta_end + 4) as u64,
        data.len() as u64,
        None,
        key_ring,
    )?;
    // Build lightweight in-memory per-SST score zone map directly from the already-read
    // `data` buffer (zero extra disk I/O, zero disk format change!).
    if !sst_key_range_overlaps_prefix(&meta, SCORE_NS_PREFIX) {
        meta.score_zm = Some(Arc::new(SstScoreZoneMap::empty()));
    } else if !meta.blocks.is_empty()
        && let Ok(zm) = build_score_zonemap_from_file_bytes(&meta, &data, key_ring)
    {
        meta.score_zm = Some(Arc::new(zm));
    }
    Ok(meta)
}

/// Range-GET ONLY the header + metadata section of a remote `.tsst` SSTable from `ObjectStore`!
fn read_sst_meta_remote(
    id: u64,
    level: u8,
    placeholder_path: PathBuf,
    remote_key: String,
    file_size_bytes: u64,
    store: Arc<dyn ObjectStore>,
    key_ring: Option<&KeyRing>,
) -> Result<SstMeta> {
    if file_size_bytes < 16 {
        return Err(DbError::Corruption(format!(
            "remote .tsst '{remote_key}' shorter than 16 bytes"
        )));
    }
    let head = store.get_range(&remote_key, 0, 7)?;
    if head.len() != 8 || &head[0..4] != TSST_MAGIC {
        return Err(DbError::Corruption(format!(
            "invalid remote .tsst magic for '{remote_key}'"
        )));
    }
    let meta_len = u32::from_le_bytes(head[4..8].try_into().unwrap()) as u64;
    if meta_len == 0 || meta_len > MAX_SST_META_BYTES {
        return Err(DbError::Corruption(format!(
            "invalid remote .tsst meta_len {meta_len} for '{remote_key}' (max {MAX_SST_META_BYTES})"
        )));
    }
    let meta_end = 8u64
        .checked_add(meta_len)
        .ok_or_else(|| DbError::Corruption("remote .tsst meta_len overflow".into()))?;
    if meta_end.checked_add(8).is_none_or(|e| e > file_size_bytes) {
        return Err(DbError::Corruption(format!(
            "invalid remote .tsst meta_len {meta_len} for '{remote_key}'"
        )));
    }
    let meta_bytes = store.get_range(&remote_key, 8, meta_end - 1)?;
    if meta_bytes.len() as u64 != meta_len {
        return Err(DbError::Corruption(format!(
            "short remote .tsst meta read for '{remote_key}'"
        )));
    }
    parse_sst_meta_slice(
        id,
        level,
        placeholder_path,
        &meta_bytes,
        meta_end + 4,
        file_size_bytes,
        Some((remote_key, store)),
        key_ring,
    )
}

fn decode_sst_block_buf(
    sst_id: u64,
    blk_idx: usize,
    buf: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    let active_kr = key_ring.filter(|k| k.has_master_key());
    let comp_owned: Vec<u8>;
    let comp: &[u8] = if crate::crypto::aead::is_aead_envelope(buf) {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                ".tsst block is AEAD-encrypted but no encryption key_ring was configured".into(),
            )
        })?;
        let aad = format!("tsst:{sst_id}:blk:{blk_idx}");
        comp_owned = kr.decrypt(aad.as_bytes(), buf)?;
        &comp_owned
    } else if active_kr.is_some() {
        return Err(DbError::Corruption(
            "plaintext .tsst block rejected while at-rest encryption is configured (downgrade protection)".into(),
        ));
    } else {
        buf
    };
    let raw = lz4::decompress(comp)?;
    #[cfg(test)]
    {
        add_snapshot_scan_bytes_read(raw.len());
        inc_sst_block_read_count();
    }
    decode_entries_raw(&raw)
}

fn read_sst_block_from_file(
    file: &mut File,
    sst: &SstMeta,
    blk_idx: usize,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    let blk = &sst.blocks[blk_idx];
    let abs_off = sst
        .data_base_offset
        .checked_add(blk.rel_offset)
        .ok_or_else(|| DbError::Corruption(".tsst block offset overflow".into()))?;
    let abs_end = abs_off
        .checked_add(blk.byte_len as u64)
        .ok_or_else(|| DbError::Corruption(".tsst block end overflow".into()))?;
    if abs_end > sst.file_size_bytes.saturating_sub(4) {
        return Err(DbError::Corruption(".tsst block exceeds file bounds".into()));
    }
    file.seek(SeekFrom::Start(abs_off))?;
    let mut buf = vec![0u8; blk.byte_len as usize];
    file.read_exact(&mut buf)?;
    decode_sst_block_buf(sst.id, blk_idx, &buf, key_ring)
}

fn read_sst_block(
    sst: &SstMeta,
    blk_idx: usize,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    let blk = &sst.blocks[blk_idx];
    let abs_off = sst
        .data_base_offset
        .checked_add(blk.rel_offset)
        .ok_or_else(|| DbError::Corruption(".tsst block offset overflow".into()))?;
    let abs_end = abs_off
        .checked_add(blk.byte_len as u64)
        .ok_or_else(|| DbError::Corruption(".tsst block end overflow".into()))?;
    if abs_end > sst.file_size_bytes.saturating_sub(4) {
        return Err(DbError::Corruption(".tsst block exceeds file bounds".into()));
    }
    let buf = if sst.path.exists() {
        let mut f = File::open(&sst.path)?;
        f.seek(SeekFrom::Start(abs_off))?;
        let mut buf = vec![0u8; blk.byte_len as usize];
        f.read_exact(&mut buf)?;
        buf
    } else if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
        if blk.byte_len == 0 {
            Vec::new()
        } else {
            let got = store.get_range(rkey, abs_off, abs_end - 1)?;
            if got.len() != blk.byte_len as usize {
                return Err(DbError::Corruption(format!(
                    "short remote .tsst block read for '{rkey}': expected {}, got {}",
                    blk.byte_len,
                    got.len()
                )));
            }
            got
        }
    } else {
        return Err(DbError::NotFound(format!(
            "SST {:?} missing locally and no ObjectStore attached",
            sst.path
        )));
    };
    decode_sst_block_buf(sst.id, blk_idx, &buf, key_ring)
}

fn read_sst_point(
    sst: &SstMeta,
    ck: &str,
    key_ring: Option<&KeyRing>,
) -> Result<Option<LsmEntry>> {
    if sst.blocks.is_empty() {
        for (k, e) in read_sst_all(sst, key_ring)? {
            if k == ck {
                return Ok(Some(e));
            }
        }
        return Ok(None);
    }
    // Binary search for the single block whose max_key >= ck!
    let idx = sst.blocks.partition_point(|b| b.max_key.as_str() < ck);
    if idx >= sst.blocks.len() || sst.blocks[idx].min_key.as_str() > ck {
        return Ok(None);
    }
    for (k, e) in read_sst_block(sst, idx, key_ring)? {
        if k == ck {
            return Ok(Some(e));
        }
    }
    Ok(None)
}

enum SstScanEvent<'a> {
    BeforeBlock(&'a str),
    Entry(String, LsmEntry),
}

/// Stream a contiguous range of blocks `[start_idx..end_idx)` from a cold remote `.tsst` in
/// `8 MiB` contiguous slabs (replacing 1,000+ serial HTTP Range GETs with 1–3 slab GETs!).
fn visit_remote_sst_block_range<F>(
    sst: &SstMeta,
    rkey: &str,
    store: &dyn ObjectStore,
    start_idx: usize,
    end_idx: usize,
    key_ring: Option<&KeyRing>,
    mut on_event: F,
) -> Result<()>
where
    F: FnMut(SstScanEvent<'_>) -> Result<bool>,
{
    const REMOTE_SST_SLAB_BYTES: u64 = 8 * 1024 * 1024;
    let mut bi = start_idx;
    while bi < end_idx {
        if !on_event(SstScanEvent::BeforeBlock(sst.blocks[bi].min_key.as_str()))? {
            return Ok(());
        }
        let slab_start_off = sst
            .data_base_offset
            .checked_add(sst.blocks[bi].rel_offset)
            .ok_or_else(|| DbError::Corruption(".tsst remote slab start overflow".into()))?;
        let mut slab_end_idx = bi + 1;
        let mut slab_end_off = slab_start_off
            .checked_add(sst.blocks[bi].byte_len as u64)
            .ok_or_else(|| DbError::Corruption(".tsst remote slab end overflow".into()))?;
        while slab_end_idx < end_idx {
            let nb = &sst.blocks[slab_end_idx];
            let nb_off = sst
                .data_base_offset
                .checked_add(nb.rel_offset)
                .ok_or_else(|| DbError::Corruption(".tsst remote block offset overflow".into()))?;
            let nb_end = nb_off
                .checked_add(nb.byte_len as u64)
                .ok_or_else(|| DbError::Corruption(".tsst remote block end overflow".into()))?;
            // Only coalesce contiguous blocks up to `REMOTE_SST_SLAB_BYTES`
            if nb_off < slab_end_off || nb_end.saturating_sub(slab_start_off) > REMOTE_SST_SLAB_BYTES
            {
                break;
            }
            slab_end_off = nb_end;
            slab_end_idx += 1;
        }
        let slab_len = slab_end_off.saturating_sub(slab_start_off);
        let slab = if slab_len == 0 {
            Vec::new()
        } else {
            let got = store.get_range(rkey, slab_start_off, slab_end_off - 1)?;
            if got.len() as u64 != slab_len {
                return Err(DbError::Corruption(format!(
                    "short remote .tsst slab read for '{rkey}': expected {slab_len}, got {}",
                    got.len()
                )));
            }
            got
        };
        for cur in bi..slab_end_idx {
            if cur > bi
                && !on_event(SstScanEvent::BeforeBlock(sst.blocks[cur].min_key.as_str()))?
            {
                return Ok(());
            }
            let blk = &sst.blocks[cur];
            let blk_off = sst
                .data_base_offset
                .checked_add(blk.rel_offset)
                .ok_or_else(|| DbError::Corruption(".tsst remote block offset overflow".into()))?;
            let rel_u64 = blk_off
                .checked_sub(slab_start_off)
                .ok_or_else(|| DbError::Corruption(".tsst remote block rel underflow".into()))?;
            let rel = usize::try_from(rel_u64)
                .map_err(|_| DbError::Corruption(".tsst remote block rel usize overflow".into()))?;
            let end = rel
                .checked_add(blk.byte_len as usize)
                .ok_or_else(|| DbError::Corruption(".tsst remote block slice overflow".into()))?;
            if end > slab.len() {
                return Err(DbError::Corruption(".tsst remote block slice out of bounds".into()));
            }
            let entries = decode_sst_block_buf(sst.id, cur, &slab[rel..end], key_ring)?;
            for (k, e) in entries {
                if !on_event(SstScanEvent::Entry(k, e))? {
                    return Ok(());
                }
            }
        }
        bi = slab_end_idx;
    }
    Ok(())
}

/// Zero-allocation raw-slice visitor over one decompressed `.tsst` block: avoids allocating
/// per-entry `String`, `Vec<u8>`, `BTreeMap`, and `EvalScore` objects during streaming aggregation!
fn visit_sst_block_entries_raw<F>(
    sst_id: u64,
    blk_idx: usize,
    buf: &[u8],
    key_ring: Option<&KeyRing>,
    on_entry: &mut F,
) -> Result<bool>
where
    F: FnMut(&str, bool, &[u8]) -> Result<bool>,
{
    let active_kr = key_ring.filter(|k| k.has_master_key());
    let comp_owned: Vec<u8>;
    let comp: &[u8] = if crate::crypto::aead::is_aead_envelope(buf) {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                ".tsst block is AEAD-encrypted but no encryption key_ring was configured".into(),
            )
        })?;
        let aad = format!("tsst:{sst_id}:blk:{blk_idx}");
        comp_owned = kr.decrypt(aad.as_bytes(), buf)?;
        &comp_owned
    } else if active_kr.is_some() {
        return Err(DbError::Corruption(
            "plaintext .tsst block rejected while at-rest encryption is configured (downgrade protection)".into(),
        ));
    } else {
        buf
    };
    let raw = lz4::decompress(comp)?;
    let mut pos = 0usize;
    let n = varint::decode_u64(&raw, &mut pos)? as usize;
    for _ in 0..n {
        let klen = varint::decode_u64(&raw, &mut pos)? as usize;
        let kend = pos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("SST key len overflow".into()))?;
        if kend + 9 > raw.len() {
            return Err(DbError::Corruption("truncated SST entry".into()));
        }
        let k = std::str::from_utf8(&raw[pos..kend])
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        pos = kend + 8; // skip version_ns
        let deleted = raw[pos] != 0;
        pos += 1;
        let plen = varint::decode_u64(&raw, &mut pos)? as usize;
        let pend = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("SST payload len overflow".into()))?;
        if pend > raw.len() {
            return Err(DbError::Corruption("truncated SST payload".into()));
        }
        let payload = &raw[pos..pend];
        pos = pend;
        if !on_entry(k, deleted, payload)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Zero-allocation contiguous `8 MiB` slab streaming over `[start_idx..end_idx)` matching `prefix`
/// on BOTH local SSD (1 sequential `read_exact` slab instead of thousands of `seek`+`read`!) AND
/// Cold S3/GCS (1 coalesced slab Range GET)!
fn visit_sst_prefix_raw_slices<F>(
    sst: &SstMeta,
    prefix: &str,
    key_ring: Option<&KeyRing>,
    mut on_entry: F,
) -> Result<()>
where
    F: FnMut(&str, bool, &[u8]) -> Result<bool>,
{
    if sst.blocks.is_empty() {
        for (k, e) in read_sst_all(sst, key_ring)? {
            if !on_entry(&k, e.deleted, &e.payload)? {
                break;
            }
        }
        return Ok(());
    }
    let start_idx = sst.blocks.partition_point(|b| b.max_key.as_str() < prefix);
    if start_idx >= sst.blocks.len() {
        return Ok(());
    }
    let mut end_idx = start_idx;
    while end_idx < sst.blocks.len() {
        let b = &sst.blocks[end_idx];
        if !b.min_key.starts_with(prefix) && b.min_key.as_str() > prefix {
            break;
        }
        end_idx += 1;
    }
    if end_idx <= start_idx {
        return Ok(());
    }

    const SLAB_BYTES: u64 = 8 * 1024 * 1024;
    if sst.path.exists() {
        let mut f = File::open(&sst.path)?;
        let mut slab_buf: Vec<u8> = Vec::new();
        let mut bi = start_idx;
        while bi < end_idx {
            let slab_start = sst
                .data_base_offset
                .checked_add(sst.blocks[bi].rel_offset)
                .ok_or_else(|| DbError::Corruption(".tsst local slab start overflow".into()))?;
            let mut slab_end_idx = bi + 1;
            let mut slab_end = slab_start
                .checked_add(sst.blocks[bi].byte_len as u64)
                .ok_or_else(|| DbError::Corruption(".tsst local slab end overflow".into()))?;
            while slab_end_idx < end_idx {
                let nb = &sst.blocks[slab_end_idx];
                let nb_off = sst
                    .data_base_offset
                    .checked_add(nb.rel_offset)
                    .ok_or_else(|| DbError::Corruption(".tsst local block offset overflow".into()))?;
                let nb_end = nb_off
                    .checked_add(nb.byte_len as u64)
                    .ok_or_else(|| DbError::Corruption(".tsst local block end overflow".into()))?;
                if nb_off < slab_end || nb_end.saturating_sub(slab_start) > SLAB_BYTES {
                    break;
                }
                slab_end = nb_end;
                slab_end_idx += 1;
            }
            let slab_len = usize::try_from(slab_end.saturating_sub(slab_start))
                .map_err(|_| DbError::Corruption(".tsst local slab len overflow".into()))?;
            slab_buf.resize(slab_len, 0);
            if slab_len > 0 {
                f.seek(SeekFrom::Start(slab_start))?;
                f.read_exact(&mut slab_buf)?;
            }
            for cur in bi..slab_end_idx {
                let blk = &sst.blocks[cur];
                let blk_off = sst
                    .data_base_offset
                    .checked_add(blk.rel_offset)
                    .ok_or_else(|| DbError::Corruption(".tsst local block offset overflow".into()))?;
                let rel_u64 = blk_off
                    .checked_sub(slab_start)
                    .ok_or_else(|| DbError::Corruption(".tsst local block rel underflow".into()))?;
                let rel = usize::try_from(rel_u64)
                    .map_err(|_| DbError::Corruption(".tsst local block rel usize overflow".into()))?;
                let end = rel
                    .checked_add(blk.byte_len as usize)
                    .ok_or_else(|| DbError::Corruption(".tsst local block slice overflow".into()))?;
                if end > slab_buf.len() {
                    return Err(DbError::Corruption(".tsst local block slice out of bounds".into()));
                }
                if !visit_sst_block_entries_raw(
                    sst.id,
                    cur,
                    &slab_buf[rel..end],
                    key_ring,
                    &mut on_entry,
                )? {
                    return Ok(());
                }
            }
            bi = slab_end_idx;
        }
        return Ok(());
    }

    if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
        let mut bi = start_idx;
        while bi < end_idx {
            let slab_start = sst
                .data_base_offset
                .checked_add(sst.blocks[bi].rel_offset)
                .ok_or_else(|| DbError::Corruption(".tsst remote slab start overflow".into()))?;
            let mut slab_end_idx = bi + 1;
            let mut slab_end = slab_start
                .checked_add(sst.blocks[bi].byte_len as u64)
                .ok_or_else(|| DbError::Corruption(".tsst remote slab end overflow".into()))?;
            while slab_end_idx < end_idx {
                let nb = &sst.blocks[slab_end_idx];
                let nb_off = sst
                    .data_base_offset
                    .checked_add(nb.rel_offset)
                    .ok_or_else(|| DbError::Corruption(".tsst remote block offset overflow".into()))?;
                let nb_end = nb_off
                    .checked_add(nb.byte_len as u64)
                    .ok_or_else(|| DbError::Corruption(".tsst remote block end overflow".into()))?;
                if nb_off < slab_end || nb_end.saturating_sub(slab_start) > SLAB_BYTES {
                    break;
                }
                slab_end = nb_end;
                slab_end_idx += 1;
            }
            let slab_len = slab_end.saturating_sub(slab_start);
            let slab = if slab_len == 0 {
                Vec::new()
            } else {
                let got = store.get_range(rkey, slab_start, slab_end - 1)?;
                if got.len() as u64 != slab_len {
                    return Err(DbError::Corruption(format!(
                        "short remote .tsst slab read for '{rkey}': expected {slab_len}, got {}",
                        got.len()
                    )));
                }
                got
            };
            for cur in bi..slab_end_idx {
                let blk = &sst.blocks[cur];
                let blk_off = sst
                    .data_base_offset
                    .checked_add(blk.rel_offset)
                    .ok_or_else(|| DbError::Corruption(".tsst remote block offset overflow".into()))?;
                let rel_u64 = blk_off
                    .checked_sub(slab_start)
                    .ok_or_else(|| DbError::Corruption(".tsst remote block rel underflow".into()))?;
                let rel = usize::try_from(rel_u64)
                    .map_err(|_| DbError::Corruption(".tsst remote block rel usize overflow".into()))?;
                let end = rel
                    .checked_add(blk.byte_len as usize)
                    .ok_or_else(|| DbError::Corruption(".tsst remote block slice overflow".into()))?;
                if end > slab.len() {
                    return Err(DbError::Corruption(".tsst remote block slice out of bounds".into()));
                }
                if !visit_sst_block_entries_raw(
                    sst.id,
                    cur,
                    &slab[rel..end],
                    key_ring,
                    &mut on_entry,
                )? {
                    return Ok(());
                }
            }
            bi = slab_end_idx;
        }
        return Ok(());
    }

    Err(DbError::NotFound(format!(
        "SST {:?} missing locally and no ObjectStore attached",
        sst.path
    )))
}

/// Stream entries matching `prefix` from a single SST using ONE file handle per local SST or
/// contiguous `8 MiB` slab Range GETs on cold remote `.tsst` files!
fn visit_sst_prefix_streaming<F>(
    sst: &SstMeta,
    prefix: &str,
    key_ring: Option<&KeyRing>,
    mut on_entry: F,
) -> Result<()>
where
    F: FnMut(String, LsmEntry) -> Result<bool>,
{
    visit_sst_prefix_streaming_after(sst, prefix, None, key_ring, |event| match event {
        SstScanEvent::BeforeBlock(_) => Ok(true),
        SstScanEvent::Entry(k, e) => on_entry(k, e),
    })
}

/// [`visit_sst_prefix_streaming`] that also skips every block whose keys all sort at or before
/// `start_after`, so a paged scan reads each block about once. Entries of the first block read
/// can still sort at or before `start_after`; the caller filters them.
fn visit_sst_prefix_streaming_after<F>(
    sst: &SstMeta,
    prefix: &str,
    start_after: Option<&str>,
    key_ring: Option<&KeyRing>,
    mut on_event: F,
) -> Result<()>
where
    F: FnMut(SstScanEvent<'_>) -> Result<bool>,
{
    if sst.blocks.is_empty() {
        for (k, e) in read_sst_all(sst, key_ring)? {
            if !on_event(SstScanEvent::Entry(k, e))? {
                break;
            }
        }
        return Ok(());
    }
    let start_idx = sst.blocks.partition_point(|b| {
        b.max_key.as_str() < prefix || start_after.is_some_and(|after| b.max_key.as_str() <= after)
    });
    if start_idx >= sst.blocks.len() {
        return Ok(());
    }
    let mut end_idx = start_idx;
    while end_idx < sst.blocks.len() {
        let b = &sst.blocks[end_idx];
        if !b.min_key.starts_with(prefix) && b.min_key.as_str() > prefix {
            break;
        }
        end_idx += 1;
    }
    if end_idx <= start_idx {
        return Ok(());
    }
    if sst.path.exists() {
        let mut file: Option<File> = None;
        for bi in start_idx..end_idx {
            if !on_event(SstScanEvent::BeforeBlock(sst.blocks[bi].min_key.as_str()))? {
                return Ok(());
            }
            if file.is_none() {
                file = Some(File::open(&sst.path)?);
            }
            let f = file.as_mut().unwrap();
            for (k, e) in read_sst_block_from_file(f, sst, bi, key_ring)? {
                if !on_event(SstScanEvent::Entry(k, e))? {
                    return Ok(());
                }
            }
        }
        return Ok(());
    }
    if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
        return visit_remote_sst_block_range(
            sst,
            rkey,
            store.as_ref(),
            start_idx,
            end_idx,
            key_ring,
            on_event,
        );
    }
    Err(DbError::NotFound(format!(
        "SST {:?} missing locally and no ObjectStore attached",
        sst.path
    )))
}

fn read_sst_prefix(
    sst: &SstMeta,
    prefix: &str,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    let mut out = Vec::new();
    visit_sst_prefix_streaming(sst, prefix, key_ring, |k, e| {
        out.push((k, e));
        Ok(true)
    })?;
    Ok(out)
}

fn read_sst_all(
    sst: &SstMeta,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    if !sst.blocks.is_empty() {
        let mut out = Vec::new();
        if sst.path.exists() {
            let mut f = File::open(&sst.path)?;
            for bi in 0..sst.blocks.len() {
                out.extend(read_sst_block_from_file(&mut f, sst, bi, key_ring)?);
            }
            return Ok(out);
        }
        if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
            visit_remote_sst_block_range(
                sst,
                rkey,
                store.as_ref(),
                0,
                sst.blocks.len(),
                key_ring,
                |event| match event {
                    SstScanEvent::BeforeBlock(_) => Ok(true),
                    SstScanEvent::Entry(k, e) => {
                        out.push((k, e));
                        Ok(true)
                    }
                },
            )?;
            return Ok(out);
        }
        return Err(DbError::NotFound(format!(
            "SST {:?} missing locally and no ObjectStore attached",
            sst.path
        )));
    }
    // Legacy v1 single-block `.tsst` fallback (rejected if at-rest encryption is active!)
    reject_legacy_sst_under_encryption(key_ring)?;
    let data = if sst.path.exists() {
        fs::read(&sst.path)?
    } else if let (Some(rkey), Some(store)) = (&sst.remote_key, &sst.remote_store) {
        store.get(rkey)?
    } else {
        return Err(DbError::NotFound(format!("SST {:?} missing", sst.path)));
    };
    decode_legacy_sst(sst, &data)
}

/// Read a legacy v1 single-block `.tsst` through a handle opened before a compaction or
/// publish could unlink its path (`TRA-377`). Same checks as the path read in `read_sst_all`.
fn read_legacy_sst_from_file(
    file: &mut File,
    sst: &SstMeta,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<(String, LsmEntry)>> {
    reject_legacy_sst_under_encryption(key_ring)?;
    let mut data = Vec::new();
    file.rewind()?;
    file.read_to_end(&mut data)?;
    decode_legacy_sst(sst, &data)
}

fn reject_legacy_sst_under_encryption(key_ring: Option<&KeyRing>) -> Result<()> {
    if key_ring.is_some_and(|k| k.has_master_key()) {
        return Err(DbError::Corruption(
            "legacy plaintext v1 .tsst rejected while at-rest encryption is configured (downgrade protection)".into(),
        ));
    }
    Ok(())
}

fn decode_legacy_sst(sst: &SstMeta, data: &[u8]) -> Result<Vec<(String, LsmEntry)>> {
    if data.len() < 16 || &data[0..4] != TSST_MAGIC {
        return Err(DbError::Corruption("invalid .tsst magic".into()));
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Err(DbError::Corruption(format!("CRC32C mismatch in {:?}", sst.path)));
    }
    let meta_len_u64 = u32::from_le_bytes(data[4..8].try_into().unwrap()) as u64;
    if meta_len_u64 > MAX_SST_META_BYTES {
        return Err(DbError::Corruption(format!(
            "invalid .tsst meta_len {meta_len_u64} exceeds MAX_SST_META_BYTES ({MAX_SST_META_BYTES})"
        )));
    }
    let meta_len = meta_len_u64 as usize;
    let body_len_off = 8usize
        .checked_add(meta_len)
        .ok_or_else(|| DbError::Corruption("SST meta_len overflow".into()))?;
    if body_len_off + 4 > data.len() - 4 {
        return Err(DbError::Corruption("truncated SST body header".into()));
    }
    let body_len =
        u32::from_le_bytes(data[body_len_off..body_len_off + 4].try_into().unwrap()) as usize;
    let body_end = body_len_off
        .checked_add(4)
        .and_then(|x| x.checked_add(body_len))
        .ok_or_else(|| DbError::Corruption("SST body_len overflow".into()))?;
    if body_end > data.len() - 4 {
        return Err(DbError::Corruption("truncated SST body".into()));
    }
    let raw = lz4::decompress(&data[body_len_off + 4..body_end])?;
    #[cfg(test)]
    {
        add_snapshot_scan_bytes_read(raw.len());
        inc_sst_block_read_count();
    }
    decode_entries_raw(&raw)
}

// =============================================================================
// Score Zone Maps, Zero-Alloc Binary Metadata Scan & Hot Score Index
// =============================================================================

fn sst_key_range_overlaps_prefix(sst: &SstMeta, prefix: &str) -> bool {
    if !sst.max_key.is_empty() && sst.max_key.as_str() < prefix {
        return false;
    }
    if !sst.min_key.is_empty()
        && !sst.min_key.starts_with(prefix)
        && sst.min_key.as_str() > prefix
    {
        return false;
    }
    true
}

fn sst_key_range_overlaps_scores(sst: &SstMeta, trace_id: Option<TraceId>) -> bool {
    match trace_id {
        Some(tid) => {
            let pfx = format!("{SCORE_NS_PREFIX}{}:", tid.to_hex());
            sst_key_range_overlaps_prefix(sst, &pfx)
        }
        None => sst_key_range_overlaps_prefix(sst, SCORE_NS_PREFIX),
    }
}

/// Parse a 32-hex `TraceId` directly from a composite score key `"1:<32-hex>:..."` (works for tombstones!).
fn parse_trace_id_from_score_key(key: &str) -> Option<TraceId> {
    let rest = key.strip_prefix(SCORE_NS_PREFIX)?;
    if rest.len() < 32 {
        return None;
    }
    TraceId::from_hex(&rest[..32]).ok()
}

/// Zero-alloc slice view of all filter + aggregation fields extracted directly from
/// `EvalScore::encode_bin()` bytes without allocating a single `String`!
struct RawScoreAggFields<'a> {
    trace_id: TraceId,
    span_id: Option<SpanId>,
    name: &'a str,
    value_num: Option<f64>,
    value_bool: Option<bool>,
    rationale: &'a str,
    created_ns: u64,
}

fn extract_score_agg_fields_fast(data: &[u8]) -> Option<RawScoreAggFields<'_>> {
    let mut pos = 0usize;
    let _score_id = skip_bin_str(data, &mut pos)?;
    if pos + 16 > data.len() {
        return None;
    }
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&data[pos..pos + 16]);
    pos += 16;
    if pos >= data.len() {
        return None;
    }
    let has_span = data[pos];
    pos += 1;
    let span_id = if has_span != 0 {
        if pos + 8 > data.len() {
            return None;
        }
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
        Some(SpanId(sid))
    } else {
        None
    };
    let name = skip_bin_str(data, &mut pos)?;
    if pos >= data.len() {
        return None;
    }
    let value_num = if data[pos] != 0 {
        pos += 1;
        if pos + 8 > data.len() {
            return None;
        }
        let v = f64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        Some(v)
    } else {
        pos += 1;
        None
    };
    if pos >= data.len() {
        return None;
    }
    let value_bool = if data[pos] != 0 {
        pos += 1;
        if pos >= data.len() {
            return None;
        }
        let b = data[pos] != 0;
        pos += 1;
        Some(b)
    } else {
        pos += 1;
        None
    };
    // value_cat
    if pos >= data.len() {
        return None;
    }
    let has_cat = data[pos];
    pos += 1;
    if has_cat != 0 {
        let _ = skip_bin_str(data, &mut pos)?;
    }
    // source
    if pos >= data.len() {
        return None;
    }
    pos += 1;
    // evaluator_version
    let _ = skip_bin_str(data, &mut pos)?;
    // rationale
    let rationale = skip_bin_str(data, &mut pos)?;
    // experiment_id, dataset_item_id
    let _ = skip_bin_str(data, &mut pos)?;
    let _ = skip_bin_str(data, &mut pos)?;
    // created_ns
    let created_ns = varint::decode_u64(data, &mut pos).ok()?;
    Some(RawScoreAggFields {
        trace_id: TraceId(tid),
        span_id,
        name,
        value_num,
        value_bool,
        rationale,
        created_ns,
    })
}

#[inline]
fn raw_score_matches_filter(raw: &RawScoreAggFields<'_>, filter: &EvalScoreFilter) -> bool {
    if let Some(tid) = filter.trace_id
        && raw.trace_id != tid
    {
        return false;
    }
    if let Some(sid) = filter.span_id
        && raw.span_id != Some(sid)
    {
        return false;
    }
    if let Some(ref nm) = filter.name
        && raw.name != nm.as_str()
    {
        return false;
    }
    if let Some(lo) = filter.min_created_ns
        && raw.created_ns < lo
    {
        return false;
    }
    if let Some(hi) = filter.max_created_ns
        && raw.created_ns > hi
    {
        return false;
    }
    if filter.project_id.is_some()
        || filter.custom_eval_config_id.is_some()
        || filter.raw_trace_id.is_some()
        || filter.raw_span_id.is_some()
    {
        let rmeta = extract_rationale_meta_fast(raw.rationale);
        if let Some(ref pid) = filter.project_id
            && rmeta.project_id.as_deref() != Some(pid.as_str())
        {
            return false;
        }
        if let Some(ref cfg) = filter.custom_eval_config_id
            && rmeta.custom_eval_config_id.as_deref() != Some(cfg.as_str())
        {
            return false;
        }
        if let Some(ref rtid) = filter.raw_trace_id
            && rmeta.raw_trace_id.as_deref() != Some(rtid.as_str())
        {
            return false;
        }
        if let Some(ref rsid) = filter.raw_span_id
            && rmeta.raw_span_id.as_deref() != Some(rsid.as_str())
        {
            return false;
        }
    }
    true
}

fn encode_scol_granule_dir(granules: &[ScolGranuleMeta], tid_sorted: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + granules.len() * 64);
    out.push(if tid_sorted { 1 } else { 0 });
    varint::encode_u64(granules.len() as u64, &mut out);
    for g in granules {
        out.extend_from_slice(&g.min_tid.0);
        out.extend_from_slice(&g.max_tid.0);
        varint::encode_u64(g.min_created_ns, &mut out);
        varint::encode_u64(g.max_created_ns.saturating_sub(g.min_created_ns), &mut out);
        varint::encode_u64(g.row_count as u64, &mut out);
        out.extend_from_slice(&g.rel_offset.to_le_bytes());
        out.extend_from_slice(&g.byte_len.to_le_bytes());
        out.push(g.flags);
    }
    out
}

fn decode_scol_granule_dir(buf: &[u8]) -> Result<(Vec<ScolGranuleMeta>, bool)> {
    if buf.is_empty() {
        return Ok((Vec::new(), false));
    }
    let tid_sorted = buf[0] != 0;
    let mut pos = 1usize;
    let count = varint::decode_u64(buf, &mut pos)? as usize;
    let max_possible = (buf.len().saturating_sub(pos) / 48).min(1_048_576);
    if count > max_possible {
        return Err(DbError::Corruption(format!(
            "SCOL granule dir count {count} exceeds max plausible {max_possible}"
        )));
    }
    let mut out = Vec::with_capacity(count.min(65_536));
    for _ in 0..count {
        if pos + 32 > buf.len() {
            return Err(DbError::Corruption("truncated SCOL tid range".into()));
        }
        let mut min_t = [0u8; 16];
        min_t.copy_from_slice(&buf[pos..pos + 16]);
        pos += 16;
        let mut max_t = [0u8; 16];
        max_t.copy_from_slice(&buf[pos..pos + 16]);
        pos += 16;
        let min_created_ns = varint::decode_u64(buf, &mut pos)?;
        let span_created = varint::decode_u64(buf, &mut pos)?;
        let row_count = varint::decode_u64(buf, &mut pos)? as u32;
        if pos + 13 > buf.len() {
            return Err(DbError::Corruption("truncated SCOL granule offsets".into()));
        }
        let rel_offset = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        let byte_len = u32::from_le_bytes(buf[pos + 8..pos + 12].try_into().unwrap());
        let flags = buf[pos + 12];
        pos += 13;
        if byte_len == 0 || (byte_len as usize) > SCOL_MAX_GRANULE_BYTES {
            return Err(DbError::Corruption(format!(
                "invalid SCOL granule byte_len {byte_len} in dir"
            )));
        }
        out.push(ScolGranuleMeta {
            min_tid: TraceId(min_t),
            max_tid: TraceId(max_t),
            min_created_ns,
            max_created_ns: min_created_ns.saturating_add(span_created),
            row_count,
            rel_offset,
            byte_len,
            flags,
        });
    }
    Ok((out, tid_sorted))
}

fn encode_scol_dict_u16(ids: &[u32], dict: &[String], out: &mut Vec<u8>) {
    varint::encode_u64(dict.len() as u64, out);
    for s in dict {
        varint::encode_u64(s.len() as u64, out);
        out.extend_from_slice(s.as_bytes());
    }
    if dict.len() <= 255 {
        out.push(1);
        for &id in ids {
            out.push(id as u8);
        }
    } else {
        out.push(2);
        for &id in ids {
            varint::encode_u64(id as u64, out);
        }
    }
}

fn decode_scol_dict_u16(
    buf: &[u8],
    pos: &mut usize,
    n: usize,
) -> Result<(Vec<String>, Vec<u32>)> {
    if n > SCOL_MAX_GRANULE_ROWS {
        return Err(DbError::Corruption(format!(
            "SCOL dict row count {n} exceeds max {SCOL_MAX_GRANULE_ROWS}"
        )));
    }
    let dlen = varint::decode_u64(buf, pos)? as usize;
    if dlen > SCOL_MAX_GRANULE_ROWS + 1 {
        return Err(DbError::Corruption(format!(
            "SCOL dict length {dlen} exceeds max {}",
            SCOL_MAX_GRANULE_ROWS + 1
        )));
    }
    let mut dict = Vec::with_capacity(dlen.min(65_536));
    for _ in 0..dlen {
        let sl = varint::decode_u64(buf, pos)? as usize;
        let end = pos
            .checked_add(sl)
            .ok_or_else(|| DbError::Corruption("SCOL dict str overflow".into()))?;
        if end > buf.len() {
            return Err(DbError::Corruption("truncated SCOL dict str".into()));
        }
        let s = String::from_utf8(buf[*pos..end].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        *pos = end;
        dict.push(s);
    }
    if *pos >= buf.len() {
        return Err(DbError::Corruption("truncated SCOL dict id mode".into()));
    }
    let mode = buf[*pos];
    *pos += 1;
    let mut ids = Vec::with_capacity(n);
    if mode == 1 {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| DbError::Corruption("SCOL u8 ids overflow".into()))?;
        if end > buf.len() {
            return Err(DbError::Corruption("truncated SCOL u8 ids".into()));
        }
        for &b in &buf[*pos..end] {
            let id = b as usize;
            if id >= dict.len() {
                return Err(DbError::Corruption(format!(
                    "SCOL dict u8 id {id} out of bounds (dict len {})",
                    dict.len()
                )));
            }
            ids.push(b as u32);
        }
        *pos = end;
    } else if mode == 2 {
        for _ in 0..n {
            let raw_id = varint::decode_u64(buf, pos)?;
            let id = usize::try_from(raw_id)
                .map_err(|_| DbError::Corruption("SCOL dict id overflow".into()))?;
            if id >= dict.len() {
                return Err(DbError::Corruption(format!(
                    "SCOL dict id {id} out of bounds (dict len {})",
                    dict.len()
                )));
            }
            ids.push(id as u32);
        }
    } else {
        return Err(DbError::Corruption(format!(
            "invalid SCOL dict id mode {mode}"
        )));
    }
    Ok((dict, ids))
}

fn append_scol_granules_to_body(
    sst_id: u64,
    all_items: &[(&String, &LsmEntry)],
    blocks_body: &mut Vec<u8>,
    key_ring: Option<&KeyRing>,
) -> Result<(Vec<ScolGranuleMeta>, bool)> {
    let mut live_scores: Vec<(&[u8], usize)> = Vec::new();
    for (idx, (k, e)) in all_items.iter().enumerate() {
        if !e.deleted && k.starts_with(SCORE_NS_PREFIX) {
            live_scores.push((e.payload.as_slice(), idx));
        }
    }
    if live_scores.is_empty() {
        return Ok((Vec::new(), true));
    }

    let mut granules: Vec<ScolGranuleMeta> =
        Vec::with_capacity(live_scores.len().div_ceil(SCOL_GRANULE_ROWS));
    let mut tid_sorted = true;
    let mut prev_max_tid: Option<TraceId> = None;

    for (g_idx, chunk) in live_scores.chunks(SCOL_GRANULE_ROWS).enumerate() {
        let mut parsed: Vec<RawScoreAggFields<'_>> = Vec::with_capacity(chunk.len());
        for &(payload, _) in chunk {
            let Some(raw) = extract_score_agg_fields_fast(payload) else {
                return Ok((Vec::new(), false));
            };
            parsed.push(raw);
        }
        let n = parsed.len();
        let mut min_tid = parsed[0].trace_id;
        let mut max_tid = parsed[0].trace_id;
        let mut min_created_ns = u64::MAX;
        let mut max_created_ns = 0u64;

        let mut name_dict: Vec<String> = Vec::new();
        let mut name_map: HashMap<&str, u32> = HashMap::new();
        let mut name_ids: Vec<u32> = Vec::with_capacity(n);

        let mut proj_dict: Vec<String> = Vec::new();
        let mut proj_map: HashMap<String, u32> = HashMap::new();
        let mut proj_ids: Vec<u32> = Vec::with_capacity(n);

        let mut cfg_dict: Vec<String> = Vec::new();
        let mut cfg_map: HashMap<String, u32> = HashMap::new();
        let mut cfg_ids: Vec<u32> = Vec::with_capacity(n);

        let mut tid_runs: Vec<(TraceId, u32)> = Vec::new();
        let mut run_raw_tid_kinds: Vec<u8> = Vec::new();
        let mut cached_dashed_tid: Option<(TraceId, String)> = None;
        let mut val_bitmap = vec![0u8; n.div_ceil(8)];
        let mut valid_vals: Vec<f64> = Vec::with_capacity(n);
        let mut pass_packed = vec![0u8; n.div_ceil(4)];
        let mut span_bitmap = vec![0u8; n.div_ceil(8)];
        let mut present_sids: Vec<[u8; 8]> = Vec::new();

        let mut has_any_proj = false;
        let mut has_any_cfg = false;
        let mut has_any_sid = false;
        let mut has_raw_ids = false;
        let mut all_dashed_raw_tid = true;
        let mut all_no_raw_tid = true;

        for (i, raw) in parsed.iter().enumerate() {
            if raw.trace_id.0 < min_tid.0 {
                min_tid = raw.trace_id;
            }
            if raw.trace_id.0 > max_tid.0 {
                max_tid = raw.trace_id;
            }
            if raw.created_ns < min_created_ns {
                min_created_ns = raw.created_ns;
            }
            if raw.created_ns > max_created_ns {
                max_created_ns = raw.created_ns;
            }
            let rmeta = extract_rationale_meta_fast(raw.rationale);
            if rmeta.raw_trace_id.is_some() || rmeta.raw_span_id.is_some() {
                has_raw_ids = true;
            }
            let row_rtid_kind: u8 = match rmeta.raw_trace_id.as_deref() {
                None => 0,
                Some(rt) if rt.len() == 36 => {
                    let dashed = match cached_dashed_tid {
                        Some((ctid, ref s)) if ctid == raw.trace_id => s.as_str(),
                        _ => {
                            cached_dashed_tid =
                                Some((raw.trace_id, trace_id_to_uuid_dashed(raw.trace_id)));
                            cached_dashed_tid.as_ref().unwrap().1.as_str()
                        }
                    };
                    if rt == dashed { 1 } else { 2 }
                }
                Some(_) => 2,
            };
            if row_rtid_kind != 0 {
                all_no_raw_tid = false;
            }
            if row_rtid_kind != 1 {
                all_dashed_raw_tid = false;
            }
            if let Some(last) = tid_runs.last_mut()
                && last.0 == raw.trace_id
            {
                last.1 += 1;
                if let Some(last_kind) = run_raw_tid_kinds.last_mut()
                    && *last_kind != row_rtid_kind
                {
                    *last_kind = 2;
                }
            } else {
                tid_runs.push((raw.trace_id, 1));
                run_raw_tid_kinds.push(row_rtid_kind);
            }
            let nid = if let Some(&id) = name_map.get(raw.name) {
                id
            } else {
                let id = name_dict.len() as u32;
                name_dict.push(raw.name.to_string());
                name_map.insert(raw.name, id);
                id
            };
            name_ids.push(nid);

            if let Some(v) = raw.value_num.filter(|f| f.is_finite()) {
                val_bitmap[i >> 3] |= 1u8 << (i & 7);
                valid_vals.push(v);
            }
            let eff_pass = raw.value_bool.or_else(|| raw.value_num.map(|v| v >= 0.5));
            let ptag: u8 = match eff_pass {
                Some(true) => 2,
                Some(false) => 1,
                None => 0,
            };
            pass_packed[i >> 2] |= ptag << ((i & 3) * 2);

            if let Some(sid) = raw.span_id {
                has_any_sid = true;
                span_bitmap[i >> 3] |= 1u8 << (i & 7);
                present_sids.push(sid.0);
            }

            if let Some(pid) = rmeta.project_id {
                has_any_proj = true;
                let id = if let Some(&existing) = proj_map.get(pid.as_ref()) {
                    existing
                } else {
                    let id = (proj_dict.len() + 1) as u32;
                    let owned = pid.into_owned();
                    proj_dict.push(owned.clone());
                    proj_map.insert(owned, id);
                    id
                };
                proj_ids.push(id);
            } else {
                proj_ids.push(0);
            }
            if let Some(cfg) = rmeta.custom_eval_config_id {
                has_any_cfg = true;
                let id = if let Some(&existing) = cfg_map.get(cfg.as_ref()) {
                    existing
                } else {
                    let id = (cfg_dict.len() + 1) as u32;
                    let owned = cfg.into_owned();
                    cfg_dict.push(owned.clone());
                    cfg_map.insert(owned, id);
                    id
                };
                cfg_ids.push(id);
            } else {
                cfg_ids.push(0);
            }
        }

        if let Some(prev) = prev_max_tid
            && min_tid.0 < prev.0
        {
            tid_sorted = false;
        }
        prev_max_tid = Some(max_tid);

        let mut flags = 0u8;
        if has_any_proj {
            flags |= SCOL_FLAG_HAS_PROJECT_ID;
        }
        if has_any_cfg {
            flags |= SCOL_FLAG_HAS_CUSTOM_CFG;
        }
        if has_any_sid {
            flags |= SCOL_FLAG_HAS_SPAN_ID;
        }
        if has_raw_ids {
            flags |= SCOL_FLAG_HAS_RAW_IDS;
        }
        if all_dashed_raw_tid {
            flags |= SCOL_FLAG_ALL_RAW_TID_DASHED;
        } else if all_no_raw_tid {
            flags |= SCOL_FLAG_NO_RAW_TID;
        } else if run_raw_tid_kinds.iter().all(|&k| k <= 1) {
            flags |= SCOL_FLAG_HAS_RUN_RAW_TID_KINDS;
        } else {
            flags |= SCOL_FLAG_OTHER_RAW_TID;
        }

        let mut raw_g = Vec::with_capacity(n * 14);
        varint::encode_u64(n as u64, &mut raw_g);
        raw_g.push(flags);

        varint::encode_u64(tid_runs.len() as u64, &mut raw_g);
        for (tid, rlen) in &tid_runs {
            raw_g.extend_from_slice(&tid.0);
            varint::encode_u64(*rlen as u64, &mut raw_g);
        }

        encode_scol_dict_u16(&name_ids, &name_dict, &mut raw_g);

        raw_g.extend_from_slice(&val_bitmap);
        varint::encode_u64(valid_vals.len() as u64, &mut raw_g);
        for v in &valid_vals {
            raw_g.extend_from_slice(&v.to_le_bytes());
        }

        raw_g.extend_from_slice(&pass_packed);

        varint::encode_u64(min_created_ns, &mut raw_g);
        for raw in &parsed {
            varint::encode_u64(raw.created_ns.saturating_sub(min_created_ns), &mut raw_g);
        }

        if has_any_proj {
            let mut full_dict = Vec::with_capacity(proj_dict.len() + 1);
            full_dict.push(String::new());
            full_dict.extend(proj_dict);
            encode_scol_dict_u16(&proj_ids, &full_dict, &mut raw_g);
        }

        if has_any_cfg {
            let mut full_dict = Vec::with_capacity(cfg_dict.len() + 1);
            full_dict.push(String::new());
            full_dict.extend(cfg_dict);
            encode_scol_dict_u16(&cfg_ids, &full_dict, &mut raw_g);
        }

        if has_any_sid {
            raw_g.extend_from_slice(&span_bitmap);
            varint::encode_u64(present_sids.len() as u64, &mut raw_g);
            for sid in &present_sids {
                raw_g.extend_from_slice(sid);
            }
        }

        if (flags & SCOL_FLAG_HAS_RUN_RAW_TID_KINDS) != 0 {
            raw_g.extend_from_slice(&run_raw_tid_kinds);
        }

        let comp = lz4::compress(&raw_g);
        let stored = if let Some(kr) = key_ring.filter(|k| k.has_master_key()) {
            let aad = format!("tsst:{sst_id}:scol:{g_idx}");
            kr.encrypt(aad.as_bytes(), &comp)?
        } else {
            comp
        };
        let rel_offset = blocks_body.len() as u64;
        let byte_len = u32::try_from(stored.len())
            .map_err(|_| DbError::Storage("SCOL granule exceeds u32::MAX".into()))?;
        blocks_body.extend_from_slice(&stored);
        granules.push(ScolGranuleMeta {
            min_tid,
            max_tid,
            min_created_ns,
            max_created_ns,
            row_count: n as u32,
            rel_offset,
            byte_len,
            flags,
        });
    }

    Ok((granules, tid_sorted))
}

fn scol_overlapping_granule_range(sst: &SstMeta, filter: &EvalScoreFilter) -> (usize, usize) {
    let grans = &sst.scol_granules;
    if grans.is_empty() {
        return (0, 0);
    }
    if let Some(tid) = filter.trace_id
        && sst.scol_tid_sorted
    {
        let s = grans.partition_point(|g| g.max_tid.0 < tid.0);
        if s >= grans.len() {
            return (0, 0);
        }
        let mut e = s;
        while e < grans.len() && grans[e].min_tid.0 <= tid.0 {
            e += 1;
        }
        (s, e)
    } else {
        (0, grans.len())
    }
}

fn scol_filter_is_canonical_dashed_raw_tid(filter: &EvalScoreFilter) -> bool {
    match (filter.trace_id, filter.raw_trace_id.as_deref()) {
        (Some(tid), Some(rtid)) => rtid.len() == 36 && rtid == trace_id_to_uuid_dashed(tid),
        _ => false,
    }
}

/// Returns `true` iff every overlapping `0xB4` SCOL granule in `sst` can answer `filter`
/// with 100.00% bit-exact parity (including canonical dashed UUID `raw_trace_id` filters!).
fn scol_can_answer_sst(sst: &SstMeta, filter: &EvalScoreFilter) -> bool {
    if filter.raw_span_id.is_some() {
        return false;
    }
    if filter.raw_trace_id.is_none() {
        return true;
    }
    let is_canon_dashed = scol_filter_is_canonical_dashed_raw_tid(filter);
    let (start_g, end_g) = scol_overlapping_granule_range(sst, filter);
    for g in &sst.scol_granules[start_g..end_g] {
        if let Some(tid) = filter.trace_id
            && (tid.0 < g.min_tid.0 || tid.0 > g.max_tid.0)
        {
            continue;
        }
        if let Some(lo) = filter.min_created_ns
            && g.max_created_ns < lo
        {
            continue;
        }
        if let Some(hi) = filter.max_created_ns
            && g.min_created_ns > hi
        {
            continue;
        }
        if filter.project_id.is_some() && (g.flags & SCOL_FLAG_HAS_PROJECT_ID) == 0 {
            continue;
        }
        if filter.custom_eval_config_id.is_some() && (g.flags & SCOL_FLAG_HAS_CUSTOM_CFG) == 0 {
            continue;
        }
        if filter.span_id.is_some() && (g.flags & SCOL_FLAG_HAS_SPAN_ID) == 0 {
            continue;
        }
        if (g.flags & SCOL_FLAG_NO_RAW_TID) != 0 {
            continue;
        }
        if is_canon_dashed
            && (g.flags & (SCOL_FLAG_ALL_RAW_TID_DASHED | SCOL_FLAG_HAS_RUN_RAW_TID_KINDS)) != 0
        {
            continue;
        }
        return false;
    }
    true
}

/// Ultra-fast columnar aggregation directly over `0xB4` `SCOL` granules (works identically on
/// local SSD and stateless Cold S3/GCS with `8 MiB` coalesced slab reads & zero `rationale` I/O!).
fn aggregate_sst_from_scol(
    sst: &SstMeta,
    filter: &EvalScoreFilter,
    key_ring: Option<&KeyRing>,
    acc: &mut ScoreAggAccumulator,
) -> Result<()> {
    let grans = &sst.scol_granules;
    if grans.is_empty() {
        return Ok(());
    }
    let (start_g, end_g) = scol_overlapping_granule_range(sst, filter);
    if end_g <= start_g {
        return Ok(());
    }

    let mut matched_indices: Vec<usize> = Vec::with_capacity(end_g - start_g);
    for (gi, g) in grans[start_g..end_g].iter().enumerate() {
        if let Some(tid) = filter.trace_id
            && (tid.0 < g.min_tid.0 || tid.0 > g.max_tid.0)
        {
            continue;
        }
        if let Some(lo) = filter.min_created_ns
            && g.max_created_ns < lo
        {
            continue;
        }
        if let Some(hi) = filter.max_created_ns
            && g.min_created_ns > hi
        {
            continue;
        }
        if filter.project_id.is_some() && (g.flags & SCOL_FLAG_HAS_PROJECT_ID) == 0 {
            continue;
        }
        if filter.custom_eval_config_id.is_some() && (g.flags & SCOL_FLAG_HAS_CUSTOM_CFG) == 0 {
            continue;
        }
        if filter.span_id.is_some() && (g.flags & SCOL_FLAG_HAS_SPAN_ID) == 0 {
            continue;
        }
        if filter.raw_trace_id.is_some() && (g.flags & SCOL_FLAG_NO_RAW_TID) != 0 {
            continue;
        }
        matched_indices.push(start_g + gi);
    }
    if matched_indices.is_empty() {
        return Ok(());
    }

    // Validate every matched granule's bounds upfront (prevents u64 overflow, 0-byte underflow,
    // and uncapped 4 GiB slab allocations on corrupt/untrusted `.tsst` metadata!).
    for &g_idx in &matched_indices {
        let g = &grans[g_idx];
        if g.byte_len == 0 || (g.byte_len as usize) > SCOL_MAX_GRANULE_BYTES {
            return Err(DbError::Corruption(format!(
                "invalid SCOL granule byte_len {} (must be 1..={SCOL_MAX_GRANULE_BYTES})",
                g.byte_len
            )));
        }
        let g_start = sst
            .data_base_offset
            .checked_add(g.rel_offset)
            .ok_or_else(|| DbError::Corruption("SCOL granule offset overflow".into()))?;
        let g_end = g_start
            .checked_add(g.byte_len as u64)
            .ok_or_else(|| DbError::Corruption("SCOL granule end offset overflow".into()))?;
        if g_end > sst.file_size_bytes {
            return Err(DbError::Corruption(format!(
                "SCOL granule range [{g_start}..{g_end}) exceeds .tsst file size {}",
                sst.file_size_bytes
            )));
        }
    }

    let need_created_ns = filter.min_created_ns.is_some()
        || filter.max_created_ns.is_some()
        || matches!(acc.group_by, EvalScoreGroupBy::HourBucket);
    let need_proj =
        filter.project_id.is_some() || matches!(acc.group_by, EvalScoreGroupBy::ProjectId);
    let need_cfg = filter.custom_eval_config_id.is_some()
        || matches!(acc.group_by, EvalScoreGroupBy::CustomEvalConfigId);
    let need_span = filter.span_id.is_some();
    let want_dashed_raw_tid = filter.raw_trace_id.is_some();

    let active_kr = key_ring.filter(|k| k.has_master_key());
    let decode_and_accum =
        |g_idx: usize, stored: &[u8], acc: &mut ScoreAggAccumulator| -> Result<()> {
            let comp: std::borrow::Cow<'_, [u8]> = if crate::crypto::aead::is_aead_envelope(stored) {
                let kr = active_kr.ok_or_else(|| {
                    DbError::Corruption(
                        "SCOL granule is AEAD-encrypted but no encryption key_ring was configured"
                            .into(),
                    )
                })?;
                let aad = format!("tsst:{}:scol:{g_idx}", sst.id);
                std::borrow::Cow::Owned(kr.decrypt(aad.as_bytes(), stored)?)
            } else if active_kr.is_some() {
                return Err(DbError::Corruption(
                    "plaintext SCOL granule rejected while at-rest encryption is configured (downgrade protection)".into(),
                ));
            } else {
                std::borrow::Cow::Borrowed(stored)
            };
            let raw = lz4::decompress_bounded(&comp, SCOL_MAX_GRANULE_BYTES)?;
            let mut pos = 0usize;
            let n = varint::decode_u64(&raw, &mut pos)? as usize;
            if n == 0 {
                return Ok(());
            }
            if n > SCOL_MAX_GRANULE_ROWS {
                return Err(DbError::Corruption(format!(
                    "SCOL granule row count {n} exceeds max {SCOL_MAX_GRANULE_ROWS}"
                )));
            }
            if pos >= raw.len() {
                return Err(DbError::Corruption("truncated SCOL granule flags".into()));
            }
            let flags = raw[pos];
            pos += 1;

            if want_dashed_raw_tid {
                if (flags & SCOL_FLAG_NO_RAW_TID) != 0 {
                    return Ok(());
                }
                if (flags & (SCOL_FLAG_ALL_RAW_TID_DASHED | SCOL_FLAG_HAS_RUN_RAW_TID_KINDS)) == 0 {
                    return Err(DbError::Corruption(
                        "SCOL granule flags do not support dashed raw_trace_id filter".into(),
                    ));
                }
            }

            let num_runs = varint::decode_u64(&raw, &mut pos)? as usize;
            if num_runs == 0 || num_runs > n {
                return Err(DbError::Corruption(format!(
                    "SCOL granule num_runs {num_runs} invalid for row count {n}"
                )));
            }
            let (raw_body, run_raw_tid_kinds): (&[u8], Option<&[u8]>) =
                if (flags & SCOL_FLAG_HAS_RUN_RAW_TID_KINDS) != 0 {
                    if raw.len().saturating_sub(pos) < num_runs {
                        return Err(DbError::Corruption(
                            "truncated SCOL per-run raw_trace_id kinds".into(),
                        ));
                    }
                    let split = raw.len() - num_runs;
                    let kinds = &raw[split..];
                    if kinds.iter().any(|&k| k > 1) {
                        return Err(DbError::Corruption(
                            "invalid SCOL per-run raw_trace_id kind".into(),
                        ));
                    }
                    (&raw[..split], Some(kinds))
                } else {
                    (&raw[..], None)
                };

            let mut tid_runs: Vec<(TraceId, usize)> = Vec::with_capacity(num_runs);
            let mut single_tid_match = false;
            if num_runs == 1 {
                let end = pos
                    .checked_add(16)
                    .ok_or_else(|| DbError::Corruption("SCOL tid run overflow".into()))?;
                if end > raw_body.len() {
                    return Err(DbError::Corruption("truncated SCOL tid run".into()));
                }
                let mut t = [0u8; 16];
                t.copy_from_slice(&raw_body[pos..end]);
                pos = end;
                let rlen = varint::decode_u64(raw_body, &mut pos)? as usize;
                let run_tid = TraceId(t);
                let run_raw_ok = !want_dashed_raw_tid || run_raw_tid_kinds.is_none_or(|k| k[0] == 1);
                if !run_raw_ok {
                    return Ok(());
                }
                if let Some(ft) = filter.trace_id {
                    if run_tid != ft {
                        return Ok(());
                    }
                    single_tid_match = true;
                }
                tid_runs.push((run_tid, rlen));
            } else {
                let mut any_match = false;
                for ri in 0..num_runs {
                    let end = pos
                        .checked_add(16)
                        .ok_or_else(|| DbError::Corruption("SCOL tid run overflow".into()))?;
                    if end > raw_body.len() {
                        return Err(DbError::Corruption("truncated SCOL tid run".into()));
                    }
                    let mut t = [0u8; 16];
                    t.copy_from_slice(&raw_body[pos..end]);
                    pos = end;
                    let rlen = varint::decode_u64(raw_body, &mut pos)? as usize;
                    let run_tid = TraceId(t);
                    let run_raw_ok =
                        !want_dashed_raw_tid || run_raw_tid_kinds.is_none_or(|k| k[ri] == 1);
                    if run_raw_ok && filter.trace_id.is_none_or(|ft| ft == run_tid) {
                        any_match = true;
                    }
                    tid_runs.push((run_tid, rlen));
                }
                if !any_match {
                    return Ok(());
                }
            }

            let (name_dict, name_ids) = decode_scol_dict_u16(raw_body, &mut pos, n)?;
            let filter_name_id: Option<u32> = if let Some(ref fnm) = filter.name {
                match name_dict.iter().position(|s| s == fnm) {
                    Some(idx) => Some(idx as u32),
                    None => return Ok(()),
                }
            } else {
                None
            };

            let vbm_len = n.div_ceil(8);
            let vbm_end = pos
                .checked_add(vbm_len)
                .ok_or_else(|| DbError::Corruption("SCOL val bitmap overflow".into()))?;
            if vbm_end > raw_body.len() {
                return Err(DbError::Corruption("truncated SCOL val bitmap".into()));
            }
            let val_bitmap = &raw_body[pos..vbm_end];
            pos = vbm_end;
            let num_valid_vals = varint::decode_u64(raw_body, &mut pos)? as usize;
            if num_valid_vals > n {
                return Err(DbError::Corruption(format!(
                    "SCOL num_valid_vals {num_valid_vals} exceeds row count {n}"
                )));
            }
            let vals_byte_len = num_valid_vals
                .checked_mul(8)
                .ok_or_else(|| DbError::Corruption("SCOL vals overflow".into()))?;
            let vals_end = pos
                .checked_add(vals_byte_len)
                .ok_or_else(|| DbError::Corruption("SCOL vals end overflow".into()))?;
            if vals_end > raw_body.len() {
                return Err(DbError::Corruption("truncated SCOL f64 vals".into()));
            }
            let vals_bytes = &raw_body[pos..vals_end];
            pos = vals_end;

            let p_len = n.div_ceil(4);
            let p_end = pos
                .checked_add(p_len)
                .ok_or_else(|| DbError::Corruption("SCOL pass_packed overflow".into()))?;
            if p_end > raw_body.len() {
                return Err(DbError::Corruption("truncated SCOL pass_packed".into()));
            }
            let pass_packed = &raw_body[pos..p_end];
            pos = p_end;

            let mut created_ns_vec: Vec<u64> = Vec::new();
            let need_after_created = need_proj || need_cfg || need_span;
            if need_created_ns || need_after_created {
                let min_c = varint::decode_u64(raw_body, &mut pos)?;
                if need_created_ns {
                    created_ns_vec.reserve(n);
                    for _ in 0..n {
                        let d = varint::decode_u64(raw_body, &mut pos)?;
                        created_ns_vec.push(min_c.saturating_add(d));
                    }
                } else {
                    for _ in 0..n {
                        let _ = varint::decode_u64(raw_body, &mut pos)?;
                    }
                }
            }

            let mut proj_col: Option<(Vec<String>, Vec<u32>)> = None;
            let mut filter_proj_id: Option<u32> = None;
            if (flags & SCOL_FLAG_HAS_PROJECT_ID) != 0 && (need_proj || need_cfg || need_span) {
                let (pdict, pids) = decode_scol_dict_u16(raw_body, &mut pos, n)?;
                if let Some(ref fpid) = filter.project_id {
                    match pdict.iter().skip(1).position(|s| s == fpid) {
                        Some(idx) => filter_proj_id = Some((idx + 1) as u32),
                        None => return Ok(()),
                    }
                }
                if need_proj {
                    proj_col = Some((pdict, pids));
                }
            } else if filter.project_id.is_some() {
                return Ok(());
            }

            let mut cfg_col: Option<(Vec<String>, Vec<u32>)> = None;
            let mut filter_cfg_id: Option<u32> = None;
            if (flags & SCOL_FLAG_HAS_CUSTOM_CFG) != 0 && (need_cfg || need_span) {
                let (cdict, cids) = decode_scol_dict_u16(raw_body, &mut pos, n)?;
                if let Some(ref fcfg) = filter.custom_eval_config_id {
                    match cdict.iter().skip(1).position(|s| s == fcfg) {
                        Some(idx) => filter_cfg_id = Some((idx + 1) as u32),
                        None => return Ok(()),
                    }
                }
                if need_cfg {
                    cfg_col = Some((cdict, cids));
                }
            } else if filter.custom_eval_config_id.is_some() {
                return Ok(());
            }

            let mut span_match_bitmap: Option<Vec<u8>> = None;
            if let Some(target_sid) = filter.span_id {
                if (flags & SCOL_FLAG_HAS_SPAN_ID) == 0 {
                    return Ok(());
                }
                let sbm_len = n.div_ceil(8);
                let sbm_end = pos
                    .checked_add(sbm_len)
                    .ok_or_else(|| DbError::Corruption("SCOL span bitmap overflow".into()))?;
                if sbm_end > raw_body.len() {
                    return Err(DbError::Corruption("truncated SCOL span bitmap".into()));
                }
                let sbm = &raw_body[pos..sbm_end];
                pos = sbm_end;
                let nsids = varint::decode_u64(raw_body, &mut pos)? as usize;
                if nsids > n {
                    return Err(DbError::Corruption(format!(
                        "SCOL nsids {nsids} exceeds row count {n}"
                    )));
                }
                let sbytes_len = nsids
                    .checked_mul(8)
                    .ok_or_else(|| DbError::Corruption("SCOL sids overflow".into()))?;
                let sbytes_end = pos
                    .checked_add(sbytes_len)
                    .ok_or_else(|| DbError::Corruption("SCOL sids end overflow".into()))?;
                if sbytes_end > raw_body.len() {
                    return Err(DbError::Corruption("truncated SCOL sids".into()));
                }
                let sbytes = &raw_body[pos..sbytes_end];
                let mut sm = vec![0u8; sbm_len];
                let mut s_cursor = 0usize;
                for i in 0..n {
                    if (sbm[i >> 3] & (1u8 << (i & 7))) != 0 {
                        if s_cursor >= nsids {
                            return Err(DbError::Corruption(
                                "SCOL span bitmap set bits exceed nsids".into(),
                            ));
                        }
                        if sbytes[s_cursor * 8..(s_cursor + 1) * 8] == target_sid.0 {
                            sm[i >> 3] |= 1u8 << (i & 7);
                        }
                        s_cursor += 1;
                    }
                }
                span_match_bitmap = Some(sm);
            }

            let all_vals_valid = num_valid_vals == n;
            let simple_row_filter = filter_name_id.is_none()
                && filter.min_created_ns.is_none()
                && filter.max_created_ns.is_none()
                && filter_proj_id.is_none()
                && filter_cfg_id.is_none()
                && span_match_bitmap.is_none();
            let all_runs_raw_ok =
                !want_dashed_raw_tid || run_raw_tid_kinds.is_none() || single_tid_match;

            if (filter.trace_id.is_none() || single_tid_match)
                && all_runs_raw_ok
                && simple_row_filter
                && matches!(acc.group_by, EvalScoreGroupBy::Name | EvalScoreGroupBy::None)
            {
                match acc.group_by {
                    EvalScoreGroupBy::None => {
                        let mut vc = 0usize;
                        for i in 0..n {
                            let vnum = if all_vals_valid {
                                f64::from_le_bytes(
                                    vals_bytes[i * 8..(i + 1) * 8].try_into().unwrap(),
                                )
                            } else if (val_bitmap[i >> 3] & (1u8 << (i & 7))) != 0 {
                                if vc >= num_valid_vals {
                                    return Err(DbError::Corruption(
                                        "SCOL val bitmap set bits exceed num_valid_vals".into(),
                                    ));
                                }
                                let v = f64::from_le_bytes(
                                    vals_bytes[vc * 8..(vc + 1) * 8].try_into().unwrap(),
                                );
                                vc += 1;
                                v
                            } else {
                                f64::NAN
                            };
                            let ptag = (pass_packed[i >> 2] >> ((i & 3) * 2)) & 3;
                            acc.global.add_dense(vnum, ptag);
                        }
                        return Ok(());
                    }
                    EvalScoreGroupBy::Name => {
                        let mut slots: Vec<AggSlot> = vec![AggSlot::new(); name_dict.len()];
                        let mut vc = 0usize;
                        for i in 0..n {
                            let vnum = if all_vals_valid {
                                f64::from_le_bytes(
                                    vals_bytes[i * 8..(i + 1) * 8].try_into().unwrap(),
                                )
                            } else if (val_bitmap[i >> 3] & (1u8 << (i & 7))) != 0 {
                                if vc >= num_valid_vals {
                                    return Err(DbError::Corruption(
                                        "SCOL val bitmap set bits exceed num_valid_vals".into(),
                                    ));
                                }
                                let v = f64::from_le_bytes(
                                    vals_bytes[vc * 8..(vc + 1) * 8].try_into().unwrap(),
                                );
                                vc += 1;
                                v
                            } else {
                                f64::NAN
                            };
                            let ptag = (pass_packed[i >> 2] >> ((i & 3) * 2)) & 3;
                            let slot = slots.get_mut(name_ids[i] as usize).ok_or_else(|| {
                                DbError::Corruption("SCOL name_id out of bounds".into())
                            })?;
                            slot.add_dense(vnum, ptag);
                        }
                        for (name, slot) in name_dict.into_iter().zip(slots) {
                            if slot.count > 0 {
                                acc.by_non_null_str
                                    .entry(name)
                                    .and_modify(|dst| dst.merge(&slot))
                                    .or_insert(slot);
                            }
                        }
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let mut flat_name_slots: Vec<AggSlot> =
                if matches!(acc.group_by, EvalScoreGroupBy::Name) {
                    vec![AggSlot::new(); name_dict.len()]
                } else {
                    Vec::new()
                };
            let mut val_cursor = 0usize;
            let mut row_i = 0usize;
            for (ri, (run_tid, rlen)) in tid_runs.into_iter().enumerate() {
                let run_raw_ok =
                    !want_dashed_raw_tid || run_raw_tid_kinds.is_none_or(|k| k[ri] == 1);
                let tid_ok = run_raw_ok && filter.trace_id.is_none_or(|ft| ft == run_tid);
                let run_end = row_i.saturating_add(rlen).min(n);
                if !tid_ok {
                    if !all_vals_valid {
                        for r in row_i..run_end {
                            if (val_bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                                val_cursor += 1;
                            }
                        }
                    }
                    row_i = run_end;
                    continue;
                }
                for i in row_i..run_end {
                    let vnum = if all_vals_valid {
                        f64::from_le_bytes(vals_bytes[i * 8..(i + 1) * 8].try_into().unwrap())
                    } else if (val_bitmap[i >> 3] & (1u8 << (i & 7))) != 0 {
                        if val_cursor >= num_valid_vals {
                            return Err(DbError::Corruption(
                                "SCOL val bitmap set bits exceed num_valid_vals".into(),
                            ));
                        }
                        let v = f64::from_le_bytes(
                            vals_bytes[val_cursor * 8..(val_cursor + 1) * 8]
                                .try_into()
                                .unwrap(),
                        );
                        val_cursor += 1;
                        v
                    } else {
                        f64::NAN
                    };
                    if let Some(fnid) = filter_name_id
                        && name_ids[i] != fnid
                    {
                        continue;
                    }
                    if let Some(lo) = filter.min_created_ns
                        && created_ns_vec[i] < lo
                    {
                        continue;
                    }
                    if let Some(hi) = filter.max_created_ns
                        && created_ns_vec[i] > hi
                    {
                        continue;
                    }
                    if let Some(fpid) = filter_proj_id
                        && let Some((_, ref pids)) = proj_col
                        && pids[i] != fpid
                    {
                        continue;
                    }
                    if let Some(fcid) = filter_cfg_id
                        && let Some((_, ref cids)) = cfg_col
                        && cids[i] != fcid
                    {
                        continue;
                    }
                    if let Some(ref sm) = span_match_bitmap
                        && (sm[i >> 3] & (1u8 << (i & 7))) == 0
                    {
                        continue;
                    }
                    let ptag = (pass_packed[i >> 2] >> ((i & 3) * 2)) & 3;
                    match acc.group_by {
                        EvalScoreGroupBy::None => acc.global.add_dense(vnum, ptag),
                        EvalScoreGroupBy::Name => {
                            let slot =
                                flat_name_slots.get_mut(name_ids[i] as usize).ok_or_else(|| {
                                    DbError::Corruption("SCOL name_id out of bounds".into())
                                })?;
                            slot.add_dense(vnum, ptag);
                        }
                        EvalScoreGroupBy::ProjectId => {
                            let pid_opt = match proj_col.as_ref() {
                                Some((d, ids)) => {
                                    let id = ids[i] as usize;
                                    if id == 0 {
                                        None
                                    } else {
                                        let s = d.get(id).ok_or_else(|| {
                                            DbError::Corruption("SCOL proj_id out of bounds".into())
                                        })?;
                                        Some(s.as_str())
                                    }
                                }
                                None => None,
                            };
                            match pid_opt {
                                Some(p) => {
                                    if let Some(slot) = acc.by_non_null_str.get_mut(p) {
                                        slot.add_dense(vnum, ptag);
                                    } else {
                                        let mut slot = AggSlot::new();
                                        slot.add_dense(vnum, ptag);
                                        acc.by_non_null_str.insert(p.to_string(), slot);
                                    }
                                }
                                None => {
                                    acc.by_str
                                        .entry(None)
                                        .or_insert_with(AggSlot::new)
                                        .add_dense(vnum, ptag);
                                }
                            }
                        }
                        EvalScoreGroupBy::CustomEvalConfigId => {
                            let cfg_opt = match cfg_col.as_ref() {
                                Some((d, ids)) => {
                                    let id = ids[i] as usize;
                                    if id == 0 {
                                        None
                                    } else {
                                        let s = d.get(id).ok_or_else(|| {
                                            DbError::Corruption("SCOL cfg_id out of bounds".into())
                                        })?;
                                        Some(s.as_str())
                                    }
                                }
                                None => None,
                            };
                            match cfg_opt {
                                Some(c) => {
                                    if let Some(slot) = acc.by_non_null_str.get_mut(c) {
                                        slot.add_dense(vnum, ptag);
                                    } else {
                                        let mut slot = AggSlot::new();
                                        slot.add_dense(vnum, ptag);
                                        acc.by_non_null_str.insert(c.to_string(), slot);
                                    }
                                }
                                None => {
                                    acc.by_str
                                        .entry(None)
                                        .or_insert_with(AggSlot::new)
                                        .add_dense(vnum, ptag);
                                }
                            }
                        }
                        EvalScoreGroupBy::HourBucket => {
                            let hb = (created_ns_vec[i] / HOUR_NS) * HOUR_NS;
                            acc.by_hour
                                .entry(hb)
                                .or_insert_with(AggSlot::new)
                                .add_dense(vnum, ptag);
                        }
                    }
                }
                row_i = run_end;
            }
            if matches!(acc.group_by, EvalScoreGroupBy::Name) {
                for (name, slot) in name_dict.into_iter().zip(flat_name_slots) {
                    if slot.count > 0 {
                        acc.by_non_null_str
                            .entry(name)
                            .and_modify(|dst| dst.merge(&slot))
                            .or_insert(slot);
                    }
                }
            }
            Ok(())
        };

    const SCOL_SLAB_BYTES: u64 = 8 * 1024 * 1024;
    const SCOL_MAX_GAP_BYTES: u64 = 256 * 1024;
    if sst.path.exists() {
        let mut f = File::open(&sst.path)?;
        let mut slab_buf: Vec<u8> = Vec::new();
        let mut mi = 0usize;
        while mi < matched_indices.len() {
            let g0 = &grans[matched_indices[mi]];
            let slab_start = sst
                .data_base_offset
                .checked_add(g0.rel_offset)
                .ok_or_else(|| DbError::Corruption("SCOL slab start overflow".into()))?;
            let mut slab_end = slab_start
                .checked_add(g0.byte_len as u64)
                .ok_or_else(|| DbError::Corruption("SCOL slab end overflow".into()))?;
            let mut me = mi + 1;
            while me < matched_indices.len() {
                let gn = &grans[matched_indices[me]];
                let noff = sst
                    .data_base_offset
                    .checked_add(gn.rel_offset)
                    .ok_or_else(|| DbError::Corruption("SCOL granule offset overflow".into()))?;
                let nend = noff
                    .checked_add(gn.byte_len as u64)
                    .ok_or_else(|| DbError::Corruption("SCOL granule end overflow".into()))?;
                if noff >= slab_end
                    && noff - slab_end <= SCOL_MAX_GAP_BYTES
                    && nend - slab_start <= SCOL_SLAB_BYTES
                {
                    slab_end = nend;
                    me += 1;
                } else {
                    break;
                }
            }
            let slab_len = usize::try_from(slab_end - slab_start)
                .map_err(|_| DbError::Corruption("SCOL slab length overflow".into()))?;
            if slab_len > SCOL_MAX_GRANULE_BYTES {
                return Err(DbError::Corruption("SCOL slab length exceeds cap".into()));
            }
            slab_buf.resize(slab_len, 0);
            f.seek(SeekFrom::Start(slab_start))?;
            f.read_exact(&mut slab_buf)?;
            for &g_idx in &matched_indices[mi..me] {
                let g = &grans[g_idx];
                let g_abs = sst
                    .data_base_offset
                    .checked_add(g.rel_offset)
                    .ok_or_else(|| DbError::Corruption("SCOL granule offset overflow".into()))?;
                let rel = usize::try_from(
                    g_abs
                        .checked_sub(slab_start)
                        .ok_or_else(|| DbError::Corruption("SCOL granule rel underflow".into()))?,
                )
                .map_err(|_| DbError::Corruption("SCOL rel overflow".into()))?;
                let end = rel
                    .checked_add(g.byte_len as usize)
                    .ok_or_else(|| DbError::Corruption("SCOL slice end overflow".into()))?;
                if end > slab_buf.len() {
                    return Err(DbError::Corruption(
                        "SCOL granule slice exceeds local slab buffer".into(),
                    ));
                }
                decode_and_accum(g_idx, &slab_buf[rel..end], acc)?;
            }
            mi = me;
        }
    } else if let (Some(rkey), Some(rstore)) = (&sst.remote_key, &sst.remote_store) {
        let mut mi = 0usize;
        while mi < matched_indices.len() {
            let g0 = &grans[matched_indices[mi]];
            let slab_start = sst
                .data_base_offset
                .checked_add(g0.rel_offset)
                .ok_or_else(|| DbError::Corruption("SCOL slab start overflow".into()))?;
            let mut slab_end = slab_start
                .checked_add(g0.byte_len as u64)
                .ok_or_else(|| DbError::Corruption("SCOL slab end overflow".into()))?;
            let mut me = mi + 1;
            while me < matched_indices.len() {
                let gn = &grans[matched_indices[me]];
                let noff = sst
                    .data_base_offset
                    .checked_add(gn.rel_offset)
                    .ok_or_else(|| DbError::Corruption("SCOL granule offset overflow".into()))?;
                let nend = noff
                    .checked_add(gn.byte_len as u64)
                    .ok_or_else(|| DbError::Corruption("SCOL granule end overflow".into()))?;
                if noff >= slab_end
                    && noff - slab_end <= SCOL_MAX_GAP_BYTES
                    && nend - slab_start <= SCOL_SLAB_BYTES
                {
                    slab_end = nend;
                    me += 1;
                } else {
                    break;
                }
            }
            let expected_slab_len = usize::try_from(slab_end - slab_start)
                .map_err(|_| DbError::Corruption("SCOL remote slab length overflow".into()))?;
            if expected_slab_len == 0 || expected_slab_len > SCOL_MAX_GRANULE_BYTES {
                return Err(DbError::Corruption(
                    "SCOL remote slab length invalid".into(),
                ));
            }
            let slab_buf = rstore.get_range(rkey, slab_start, slab_end - 1)?;
            if slab_buf.len() != expected_slab_len {
                return Err(DbError::Corruption(format!(
                    "short remote SCOL slab read: expected {expected_slab_len} bytes, got {}",
                    slab_buf.len()
                )));
            }
            for &g_idx in &matched_indices[mi..me] {
                let g = &grans[g_idx];
                let g_abs = sst
                    .data_base_offset
                    .checked_add(g.rel_offset)
                    .ok_or_else(|| DbError::Corruption("SCOL granule offset overflow".into()))?;
                let rel = usize::try_from(
                    g_abs
                        .checked_sub(slab_start)
                        .ok_or_else(|| DbError::Corruption("SCOL granule rel underflow".into()))?,
                )
                .map_err(|_| DbError::Corruption("SCOL rel overflow".into()))?;
                let end = rel
                    .checked_add(g.byte_len as usize)
                    .ok_or_else(|| DbError::Corruption("SCOL slice end overflow".into()))?;
                if end > slab_buf.len() {
                    return Err(DbError::Corruption(
                        "SCOL granule slice exceeds remote slab buffer".into(),
                    ));
                }
                decode_and_accum(g_idx, &slab_buf[rel..end], acc)?;
            }
            mi = me;
        }
    }
    Ok(())
}

/// Zero-alloc slice view of key metadata fields extracted directly from `EvalScore::encode_bin()` bytes.
struct RawScoreMeta<'a> {
    trace_id: TraceId,
    span_id: Option<SpanId>,
    name: &'a str,
    source: ScoreSource,
    evaluator_version: &'a str,
    rationale: &'a str,
    experiment_id: &'a str,
    created_ns: u64,
}

fn skip_bin_str<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = varint::decode_u64(data, pos).ok()? as usize;
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let s = std::str::from_utf8(&data[*pos..end]).ok()?;
    *pos = end;
    Some(s)
}

fn extract_score_meta_from_bin(data: &[u8]) -> Option<RawScoreMeta<'_>> {
    let mut pos = 0usize;
    let _score_id = skip_bin_str(data, &mut pos)?;
    if pos + 16 > data.len() {
        return None;
    }
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&data[pos..pos + 16]);
    pos += 16;
    if pos >= data.len() {
        return None;
    }
    let has_span = data[pos];
    pos += 1;
    let span_id = if has_span != 0 {
        if pos + 8 > data.len() {
            return None;
        }
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
        Some(SpanId(sid))
    } else {
        None
    };
    let name = skip_bin_str(data, &mut pos)?;
    // value_num
    if pos >= data.len() {
        return None;
    }
    if data[pos] != 0 {
        pos = pos.checked_add(9)?;
    } else {
        pos += 1;
    }
    // value_bool
    if pos >= data.len() {
        return None;
    }
    if data[pos] != 0 {
        pos = pos.checked_add(2)?;
    } else {
        pos += 1;
    }
    // value_cat
    if pos >= data.len() {
        return None;
    }
    let has_cat = data[pos];
    pos += 1;
    if has_cat != 0 {
        let _ = skip_bin_str(data, &mut pos)?;
    }
    // source
    if pos >= data.len() {
        return None;
    }
    let source = ScoreSource::from_u8(data[pos]);
    pos += 1;
    // evaluator_version
    let evaluator_version = skip_bin_str(data, &mut pos)?;
    // rationale
    let rationale = skip_bin_str(data, &mut pos)?;
    // experiment_id, dataset_item_id
    let experiment_id = skip_bin_str(data, &mut pos)?;
    let _ = skip_bin_str(data, &mut pos)?;
    // created_ns
    let created_ns = varint::decode_u64(data, &mut pos).ok()?;
    Some(RawScoreMeta {
        trace_id: TraceId(tid),
        span_id,
        name,
        source,
        evaluator_version,
        rationale,
        experiment_id,
        created_ns,
    })
}

fn rationale_json_slice(rationale: &str) -> Option<&str> {
    let trimmed = rationale.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        Some(trimmed)
    } else if let Some((_, tail)) = trimmed.rsplit_once("\n__meta__:") {
        let t = tail.trim();
        if t.starts_with('{') && t.ends_with('}') {
            Some(t)
        } else {
            None
        }
    } else {
        None
    }
}

/// Fast zero-DOM extractor for top-level string/int fields in score rationale JSON
/// (`project_id`, `custom_eval_config_id`, `__trajectdb_raw_trace_id`, `__trajectdb_raw_span_id`).
/// Falls back to `json::parse` ONLY when backslash escapes or non-string numbers appear.
struct ExtractedRationaleMeta<'a> {
    project_id: Option<std::borrow::Cow<'a, str>>,
    custom_eval_config_id: Option<std::borrow::Cow<'a, str>>,
    raw_trace_id: Option<std::borrow::Cow<'a, str>>,
    raw_span_id: Option<std::borrow::Cow<'a, str>>,
}

fn extract_rationale_meta_fast(rationale: &str) -> ExtractedRationaleMeta<'_> {
    use std::borrow::Cow;
    let mut out = ExtractedRationaleMeta {
        project_id: None,
        custom_eval_config_id: None,
        raw_trace_id: None,
        raw_span_id: None,
    };
    let Some(obj) = rationale_json_slice(rationale) else {
        return out;
    };

    // Fast single-pass scan of top-level JSON object keys (zero heap allocation when unescaped!).
    let bytes = obj.as_bytes();
    let n = bytes.len();
    let mut i = 1usize; // skip opening '{'
    let mut depth = 1usize;
    let mut need_full_parse = false;

    while i < n {
        while i < n && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
        }
        if i >= n {
            break;
        }
        if bytes[i] == b'}' {
            depth -= 1;
            i += 1;
            if depth == 0 {
                break;
            }
            continue;
        }
        if depth != 1 || bytes[i] != b'"' {
            need_full_parse = true;
            break;
        }
        // Parse key string
        i += 1;
        let k_start = i;
        let mut k_escaped = false;
        while i < n && bytes[i] != b'"' {
            if bytes[i] == b'\\' {
                k_escaped = true;
                i += 2;
                continue;
            }
            i += 1;
        }
        if i >= n || k_escaped {
            need_full_parse = true;
            break;
        }
        let key = &obj[k_start..i];
        i += 1; // closing '"'
        while i < n && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= n || bytes[i] != b':' {
            need_full_parse = true;
            break;
        }
        i += 1;
        while i < n && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= n {
            need_full_parse = true;
            break;
        }
        let want = matches!(
            key,
            "project_id" | "custom_eval_config_id" | ATTR_RAW_TRACE_ID | ATTR_RAW_SPAN_ID
        );
        match bytes[i] {
            b'"' => {
                i += 1;
                let v_start = i;
                let mut v_escaped = false;
                while i < n && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        v_escaped = true;
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
                if i >= n {
                    need_full_parse = true;
                    break;
                }
                if want {
                    if v_escaped {
                        need_full_parse = true;
                        break;
                    }
                    let val = &obj[v_start..i];
                    if !val.is_empty() {
                        match key {
                            "project_id" => out.project_id = Some(Cow::Borrowed(val)),
                            "custom_eval_config_id" => {
                                out.custom_eval_config_id = Some(Cow::Borrowed(val));
                            }
                            ATTR_RAW_TRACE_ID => out.raw_trace_id = Some(Cow::Borrowed(val)),
                            ATTR_RAW_SPAN_ID => out.raw_span_id = Some(Cow::Borrowed(val)),
                            _ => {}
                        }
                    }
                }
                i += 1; // closing '"'
            }
            b'{' | b'[' => {
                if want {
                    need_full_parse = true;
                    break;
                }
                let mut sub_depth = 1usize;
                i += 1;
                let mut in_str = false;
                while i < n && sub_depth > 0 {
                    if in_str {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            in_str = false;
                        }
                    } else {
                        match bytes[i] {
                            b'"' => in_str = true,
                            b'{' | b'[' => sub_depth += 1,
                            b'}' | b']' => sub_depth -= 1,
                            _ => {}
                        }
                    }
                    i += 1;
                }
            }
            _ => {
                let v_start = i;
                while i < n && !matches!(bytes[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                    i += 1;
                }
                if want {
                    let raw_tok = &obj[v_start..i];
                    if raw_tok != "null" && !raw_tok.is_empty() {
                        match key {
                            "project_id" => out.project_id = Some(Cow::Borrowed(raw_tok)),
                            "custom_eval_config_id" => {
                                out.custom_eval_config_id = Some(Cow::Borrowed(raw_tok));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    if need_full_parse
        && let Ok(JsonValue::Object(m)) = json::parse(obj)
    {
        let get_str = |k: &str| -> Option<Cow<'static, str>> {
            match m.get(k)? {
                JsonValue::String(s) if !s.is_empty() => Some(Cow::Owned(s.clone())),
                JsonValue::Int(v) => Some(Cow::Owned(v.to_string())),
                _ => None,
            }
        };
        out.project_id = get_str("project_id");
        out.custom_eval_config_id = get_str("custom_eval_config_id");
        out.raw_trace_id = get_str(ATTR_RAW_TRACE_ID);
        out.raw_span_id = get_str(ATTR_RAW_SPAN_ID);
    }
    out
}

fn build_score_zonemap_from_entries(entries: &[(&String, &LsmEntry)]) -> SstScoreZoneMap {
    let mut score_count = 0u32;
    let mut has_tombstones = false;
    let mut min_created_ns = u64::MAX;
    let mut max_created_ns = 0u64;
    let mut project_ids = ValueMembership::new();
    let mut names = ValueMembership::new();
    let mut custom_eval_config_ids = ValueMembership::new();
    let mut experiment_ids = ValueMembership::new();
    let mut has_any_experiment = false;
    let mut trace_ids_seen: Vec<[u8; 16]> = Vec::new();
    let mut sources = 0u8;
    let mut annotators = ValueMembership::new();
    let mut all_meta_read = true;

    for (k, e) in entries {
        if !k.starts_with(SCORE_NS_PREFIX) {
            continue;
        }
        if e.deleted {
            has_tombstones = true;
            if let Some(tid) = parse_trace_id_from_score_key(k) {
                trace_ids_seen.push(tid.0);
            }
            continue;
        }
        score_count = score_count.saturating_add(1);
        if let Some(meta) = extract_score_meta_from_bin(&e.payload) {
            min_created_ns = min_created_ns.min(meta.created_ns);
            max_created_ns = max_created_ns.max(meta.created_ns);
            names.insert(meta.name);
            if !meta.experiment_id.is_empty() {
                experiment_ids.insert(meta.experiment_id);
                has_any_experiment = true;
            }
            sources |= score_source_bit(meta.source);
            annotators.insert(meta.evaluator_version);
            trace_ids_seen.push(meta.trace_id.0);
            let rmeta = extract_rationale_meta_fast(meta.rationale);
            if let Some(ref pid) = rmeta.project_id {
                project_ids.insert(pid.as_ref());
            }
            if let Some(ref cfg) = rmeta.custom_eval_config_id {
                custom_eval_config_ids.insert(cfg.as_ref());
            }
        } else {
            all_meta_read = false;
        }
    }

    let mut trace_id_bloom = BloomFilter::with_capacity(trace_ids_seen.len().max(1), 10);
    for tid in &trace_ids_seen {
        trace_id_bloom.insert(tid);
    }
    SstScoreZoneMap {
        score_count,
        has_tombstones,
        min_created_ns,
        max_created_ns,
        project_ids,
        names,
        custom_eval_config_ids,
        experiment_ids,
        has_experiment_zm: true,
        has_any_experiment,
        trace_id_bloom,
        has_trace_bloom: true,
        sources: all_meta_read.then_some(sources),
        annotators: all_meta_read.then_some(annotators),
    }
}

fn build_score_zonemap_from_file_bytes(
    meta: &SstMeta,
    data: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<SstScoreZoneMap> {
    let mut score_count = 0u32;
    let mut has_tombstones = false;
    let mut min_created_ns = u64::MAX;
    let mut max_created_ns = 0u64;
    let mut project_ids = ValueMembership::new();
    let mut names = ValueMembership::new();
    let mut custom_eval_config_ids = ValueMembership::new();
    let mut experiment_ids = ValueMembership::new();
    let mut has_any_experiment = false;
    let mut trace_ids_seen: Vec<[u8; 16]> = Vec::new();
    let mut sources = 0u8;
    let mut annotators = ValueMembership::new();
    let mut all_meta_read = true;

    let start_idx = meta
        .blocks
        .partition_point(|b| b.max_key.as_str() < SCORE_NS_PREFIX);
    for bi in start_idx..meta.blocks.len() {
        let b = &meta.blocks[bi];
        if !b.min_key.starts_with(SCORE_NS_PREFIX) && b.min_key.as_str() > SCORE_NS_PREFIX {
            break;
        }
        let abs_off_u64 = meta
            .data_base_offset
            .checked_add(b.rel_offset)
            .ok_or_else(|| DbError::Corruption("block offset overflow in .tsst".into()))?;
        let abs_off = usize::try_from(abs_off_u64)
            .map_err(|_| DbError::Corruption("block offset usize overflow in .tsst".into()))?;
        let end = abs_off
            .checked_add(b.byte_len as usize)
            .ok_or_else(|| DbError::Corruption("block end overflow in .tsst".into()))?;
        if end > data.len() {
            return Err(DbError::Corruption("block offset exceeds .tsst size".into()));
        }
        let entries = decode_sst_block_buf(meta.id, bi, &data[abs_off..end], key_ring)?;
        for (k, e) in entries {
            if !k.starts_with(SCORE_NS_PREFIX) {
                continue;
            }
            if e.deleted {
                has_tombstones = true;
                if let Some(tid) = parse_trace_id_from_score_key(&k) {
                    trace_ids_seen.push(tid.0);
                }
                continue;
            }
            score_count = score_count.saturating_add(1);
            if let Some(smeta) = extract_score_meta_from_bin(&e.payload) {
                min_created_ns = min_created_ns.min(smeta.created_ns);
                max_created_ns = max_created_ns.max(smeta.created_ns);
                names.insert(smeta.name);
                if !smeta.experiment_id.is_empty() {
                    experiment_ids.insert(smeta.experiment_id);
                    has_any_experiment = true;
                }
                sources |= score_source_bit(smeta.source);
                annotators.insert(smeta.evaluator_version);
                trace_ids_seen.push(smeta.trace_id.0);
                let rmeta = extract_rationale_meta_fast(smeta.rationale);
                if let Some(ref pid) = rmeta.project_id {
                    project_ids.insert(pid.as_ref());
                }
                if let Some(ref cfg) = rmeta.custom_eval_config_id {
                    custom_eval_config_ids.insert(cfg.as_ref());
                }
            } else {
                all_meta_read = false;
            }
        }
    }

    let mut trace_id_bloom = BloomFilter::with_capacity(trace_ids_seen.len().max(1), 10);
    for tid in &trace_ids_seen {
        trace_id_bloom.insert(tid);
    }
    Ok(SstScoreZoneMap {
        score_count,
        has_tombstones,
        min_created_ns,
        max_created_ns,
        project_ids,
        names,
        custom_eval_config_ids,
        experiment_ids,
        has_experiment_zm: true,
        has_any_experiment,
        trace_id_bloom,
        has_trace_bloom: true,
        sources: all_meta_read.then_some(sources),
        annotators: all_meta_read.then_some(annotators),
    })
}

const MAX_ROLLUP_PROJECT_NAME_GROUPS: usize = 8_192;
const MAX_ROLLUP_DIM_GROUPS: usize = 2_048;

fn build_score_rollup_from_entries(entries: &[(&String, &LsmEntry)]) -> SstScoreRollup {
    let mut score_count = 0u32;
    let mut has_tombstones = false;
    let mut min_created_ns = u64::MAX;
    let mut max_created_ns = 0u64;
    let mut total = AggSlot::new();
    let mut by_pn: Option<BTreeMap<(Option<String>, String), AggSlot>> = Some(BTreeMap::new());
    let mut by_cfg: Option<BTreeMap<Option<String>, AggSlot>> = Some(BTreeMap::new());
    let mut by_hr: Option<BTreeMap<u64, AggSlot>> = Some(BTreeMap::new());
    let mut experiment_ids = ValueMembership::new();
    let mut has_any_experiment = false;
    let mut sources = 0u8;
    let mut annotators = ValueMembership::new();
    let mut all_decoded = true;

    for (k, e) in entries {
        if !k.starts_with(SCORE_NS_PREFIX) {
            continue;
        }
        if e.deleted {
            has_tombstones = true;
            continue;
        }
        let Ok(sc) = EvalScore::decode_bin(&e.payload) else {
            // Unparseable payload -> force exact fallback via tombstone flag, and advertise no
            // membership that this score might be missing from.
            has_tombstones = true;
            all_decoded = false;
            continue;
        };
        score_count = score_count.saturating_add(1);
        min_created_ns = min_created_ns.min(sc.created_ns);
        max_created_ns = max_created_ns.max(sc.created_ns);
        if !sc.experiment_id.is_empty() {
            experiment_ids.insert(&sc.experiment_id);
            has_any_experiment = true;
        }
        sources |= score_source_bit(sc.source);
        annotators.insert(&sc.evaluator_version);
        let vnum = sc.value_num.filter(|f| f.is_finite()).unwrap_or(f64::NAN);
        let pass_tag = match sc.effective_pass() {
            Some(true) => 2u8,
            Some(false) => 1u8,
            None => 0u8,
        };
        total.add_dense(vnum, pass_tag);

        let rmeta = extract_rationale_meta_fast(&sc.rationale);
        if let Some(ref mut map) = by_pn {
            let key = (rmeta.project_id.as_ref().map(|c| c.to_string()), sc.name.clone());
            if let Some(slot) = map.get_mut(&key) {
                slot.add_dense(vnum, pass_tag);
            } else if map.len() < MAX_ROLLUP_PROJECT_NAME_GROUPS {
                let mut slot = AggSlot::new();
                slot.add_dense(vnum, pass_tag);
                map.insert(key, slot);
            } else {
                by_pn = None;
            }
        }
        if let Some(ref mut map) = by_cfg {
            let key = rmeta.custom_eval_config_id.as_ref().map(|c| c.to_string());
            if let Some(slot) = map.get_mut(&key) {
                slot.add_dense(vnum, pass_tag);
            } else if map.len() < MAX_ROLLUP_DIM_GROUPS {
                let mut slot = AggSlot::new();
                slot.add_dense(vnum, pass_tag);
                map.insert(key, slot);
            } else {
                by_cfg = None;
            }
        }
        if let Some(ref mut map) = by_hr {
            let bucket = (sc.created_ns / HOUR_NS) * HOUR_NS;
            if let Some(slot) = map.get_mut(&bucket) {
                slot.add_dense(vnum, pass_tag);
            } else if map.len() < MAX_ROLLUP_DIM_GROUPS {
                let mut slot = AggSlot::new();
                slot.add_dense(vnum, pass_tag);
                map.insert(bucket, slot);
            } else {
                by_hr = None;
            }
        }
    }

    SstScoreRollup {
        score_count,
        has_tombstones,
        min_created_ns,
        max_created_ns,
        total,
        by_project_name: by_pn.map(|m| m.into_iter().map(|((p, n), s)| (p, n, s)).collect()),
        by_config: by_cfg.map(|m| m.into_iter().collect()),
        by_hour: by_hr.map(|m| m.into_iter().collect()),
        experiment_ids: all_decoded.then(|| bounded_rollup_membership(experiment_ids)),
        has_any_experiment,
        sources: all_decoded.then_some(sources),
        annotators: all_decoded.then(|| bounded_rollup_membership(annotators)),
    }
}

/// Largest decoded score rollup that a reader accepts. The previous release enforces the same
/// limit, so the encoder never writes a larger rollup.
const MAX_SCORE_ROLLUP_RAW_BYTES: usize = 32 * 1024 * 1024;
/// Largest exact membership in a rollup tail, by the total length of its values. A larger one is
/// kept as a Bloom filter, so long values cannot make a rollup, or its copy in memory, large.
const MAX_ROLLUP_EXACT_MEMBERSHIP_BYTES: usize = 64 * 1024;

/// `m` as a rollup tail keeps it: an exact set whose values total more than
/// [`MAX_ROLLUP_EXACT_MEMBERSHIP_BYTES`] becomes a Bloom filter holding the same values.
fn bounded_rollup_membership(m: ValueMembership) -> ValueMembership {
    match m {
        ValueMembership::Exact(set)
            if set.iter().map(String::len).sum::<usize>() > MAX_ROLLUP_EXACT_MEMBERSHIP_BYTES =>
        {
            let mut bf = BloomFilter::with_capacity(MAX_EXACT_ZM_CARDINALITY * 8, 10);
            for v in &set {
                bf.insert(v.as_bytes());
            }
            ValueMembership::Bloom(bf)
        }
        other => other,
    }
}

/// Tags of the optional sections after `by_hour` in an encoded score rollup.
const ROLLUP_TAIL_EXPERIMENTS: u8 = 1;
const ROLLUP_TAIL_SOURCES: u8 = 2;
const ROLLUP_TAIL_ANNOTATORS: u8 = 3;
/// Kinds of an encoded [`ValueMembership`].
const MEMBERSHIP_EXACT: u8 = 0;
const MEMBERSHIP_BLOOM: u8 = 1;

/// Encode `m`: an exact set as its values in sorted order, or a Bloom filter as its bytes.
fn encode_value_membership(m: &ValueMembership, out: &mut Vec<u8>) {
    match m {
        ValueMembership::Exact(set) => {
            out.push(MEMBERSHIP_EXACT);
            let mut vals: Vec<&String> = set.iter().collect();
            vals.sort_unstable();
            varint::encode_u64(vals.len() as u64, out);
            for v in vals {
                varint::encode_u64(v.len() as u64, out);
                out.extend_from_slice(v.as_bytes());
            }
        }
        ValueMembership::Bloom(bf) => {
            out.push(MEMBERSHIP_BLOOM);
            let bytes = bf.encode();
            varint::encode_u64(bytes.len() as u64, out);
            out.extend_from_slice(&bytes);
        }
    }
}

fn decode_value_membership(buf: &[u8], pos: &mut usize) -> Result<ValueMembership> {
    let truncated = || DbError::Corruption("truncated membership in .tsst rollup".into());
    let kind = *buf.get(*pos).ok_or_else(truncated)?;
    *pos += 1;
    match kind {
        MEMBERSHIP_EXACT => {
            let n = varint::decode_u64(buf, pos)? as usize;
            if n > MAX_EXACT_ZM_CARDINALITY {
                return Err(DbError::Corruption(
                    "excessive exact membership in .tsst rollup".into(),
                ));
            }
            let mut set = HashSet::with_capacity(n);
            for _ in 0..n {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .filter(|&e| e <= buf.len())
                    .ok_or_else(truncated)?;
                let s = std::str::from_utf8(&buf[*pos..end])
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                set.insert(s.to_string());
                *pos = end;
            }
            Ok(ValueMembership::Exact(set))
        }
        MEMBERSHIP_BLOOM => {
            let len = varint::decode_u64(buf, pos)? as usize;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= buf.len())
                .ok_or_else(truncated)?;
            let bf = BloomFilter::decode(&buf[*pos..end])?;
            *pos = end;
            Ok(ValueMembership::Bloom(bf))
        }
        _ => Err(DbError::Corruption(
            "unknown membership kind in .tsst rollup".into(),
        )),
    }
}

/// Append one optional rollup tail section: tag, varint length, bytes.
fn push_rollup_tail_section(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    varint::encode_u64(body.len() as u64, out);
    out.extend_from_slice(body);
}

/// Optional fields read from the tail of an encoded score rollup.
#[derive(Default)]
struct RollupTail {
    experiment_ids: Option<ValueMembership>,
    has_any_experiment: bool,
    sources: Option<u8>,
    annotators: Option<ValueMembership>,
}

/// Read the optional tail sections that follow `by_hour`. Unknown tags are skipped, so a later
/// release can add sections. A malformed tail yields no tail fields, which only disables
/// pruning on those dimensions; the rest of the rollup is unaffected.
fn decode_rollup_tail(buf: &[u8]) -> RollupTail {
    let mut tail = RollupTail::default();
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = buf[pos];
        pos += 1;
        let Ok(len) = varint::decode_u64(buf, &mut pos) else {
            return RollupTail::default();
        };
        let Some(end) = usize::try_from(len)
            .ok()
            .and_then(|l| pos.checked_add(l))
            .filter(|&e| e <= buf.len())
        else {
            return RollupTail::default();
        };
        let body = &buf[pos..end];
        pos = end;
        match tag {
            ROLLUP_TAIL_EXPERIMENTS => {
                let Some((&flag, rest)) = body.split_first() else {
                    return RollupTail::default();
                };
                let mut p = 0usize;
                let Ok(m) = decode_value_membership(rest, &mut p) else {
                    return RollupTail::default();
                };
                tail.has_any_experiment = flag != 0;
                tail.experiment_ids = Some(m);
            }
            ROLLUP_TAIL_SOURCES => {
                let [mask] = body else {
                    return RollupTail::default();
                };
                tail.sources = Some(*mask);
            }
            ROLLUP_TAIL_ANNOTATORS => {
                let mut p = 0usize;
                let Ok(m) = decode_value_membership(body, &mut p) else {
                    return RollupTail::default();
                };
                tail.annotators = Some(m);
            }
            _ => {}
        }
    }
    tail
}

fn encode_agg_slot(slot: &AggSlot, out: &mut Vec<u8>) {
    varint::encode_u64(slot.count, out);
    varint::encode_u64(slot.value_num_count, out);
    out.extend_from_slice(&slot.value_num_sum.to_le_bytes());
    out.extend_from_slice(&slot.value_num_sum_sq.to_le_bytes());
    out.extend_from_slice(&slot.value_num_min.to_le_bytes());
    out.extend_from_slice(&slot.value_num_max.to_le_bytes());
    varint::encode_u64(slot.pass_count, out);
    varint::encode_u64(slot.fail_count, out);
}

fn decode_agg_slot(buf: &[u8], pos: &mut usize) -> Result<AggSlot> {
    let count = varint::decode_u64(buf, pos)?;
    let value_num_count = varint::decode_u64(buf, pos)?;
    if *pos + 32 > buf.len() {
        return Err(DbError::Corruption("truncated AggSlot floats in .tsst rollup".into()));
    }
    let value_num_sum = f64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    let value_num_sum_sq = f64::from_le_bytes(buf[*pos + 8..*pos + 16].try_into().unwrap());
    let value_num_min = f64::from_le_bytes(buf[*pos + 16..*pos + 24].try_into().unwrap());
    let value_num_max = f64::from_le_bytes(buf[*pos + 24..*pos + 32].try_into().unwrap());
    *pos += 32;
    let pass_count = varint::decode_u64(buf, pos)?;
    let fail_count = varint::decode_u64(buf, pos)?;
    Ok(AggSlot {
        count,
        value_num_count,
        value_num_sum,
        value_num_sum_sq,
        value_num_min,
        value_num_max,
        pass_count,
        fail_count,
    })
}

fn encode_opt_str(s: Option<&str>, out: &mut Vec<u8>) {
    match s {
        Some(v) => {
            out.push(1);
            varint::encode_u64(v.len() as u64, out);
            out.extend_from_slice(v.as_bytes());
        }
        None => out.push(0),
    }
}

fn decode_opt_str(buf: &[u8], pos: &mut usize) -> Result<Option<String>> {
    if *pos >= buf.len() {
        return Err(DbError::Corruption("truncated opt str flag in .tsst rollup".into()));
    }
    let tag = buf[*pos];
    *pos += 1;
    if tag == 0 {
        return Ok(None);
    }
    let len = varint::decode_u64(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("opt str len overflow in .tsst rollup".into()))?;
    if end > buf.len() {
        return Err(DbError::Corruption("truncated opt str in .tsst rollup".into()));
    }
    let s = String::from_utf8(buf[*pos..end].to_vec())
        .map_err(|e| DbError::Corruption(e.to_string()))?;
    *pos = end;
    Ok(Some(s))
}

fn encode_score_rollup(r: &SstScoreRollup) -> Result<Vec<u8>> {
    encode_score_rollup_within(r, MAX_SCORE_ROLLUP_RAW_BYTES)
}

/// [`encode_score_rollup`] with the decoded size limited to `max_raw_bytes`. A tail section that
/// would take the rollup past the limit is left out, so the fields every release reads are always
/// written; a file without a tail section is only unprunable on that dimension. A rollup whose
/// fields before the tail already exceed the limit is an error, and the caller writes no rollup.
fn encode_score_rollup_within(r: &SstScoreRollup, max_raw_bytes: usize) -> Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(256);
    raw.push(1u8); // rollup schema v1
    raw.extend_from_slice(&r.score_count.to_le_bytes());
    raw.push(if r.has_tombstones { 1 } else { 0 });
    raw.extend_from_slice(&r.min_created_ns.to_le_bytes());
    raw.extend_from_slice(&r.max_created_ns.to_le_bytes());
    encode_agg_slot(&r.total, &mut raw);

    match &r.by_project_name {
        Some(items) => {
            raw.push(1);
            varint::encode_u64(items.len() as u64, &mut raw);
            for (pid, name, slot) in items {
                encode_opt_str(pid.as_deref(), &mut raw);
                varint::encode_u64(name.len() as u64, &mut raw);
                raw.extend_from_slice(name.as_bytes());
                encode_agg_slot(slot, &mut raw);
            }
        }
        None => raw.push(0),
    }
    match &r.by_config {
        Some(items) => {
            raw.push(1);
            varint::encode_u64(items.len() as u64, &mut raw);
            for (cfg, slot) in items {
                encode_opt_str(cfg.as_deref(), &mut raw);
                encode_agg_slot(slot, &mut raw);
            }
        }
        None => raw.push(0),
    }
    match &r.by_hour {
        Some(items) => {
            raw.push(1);
            varint::encode_u64(items.len() as u64, &mut raw);
            for (h, slot) in items {
                raw.extend_from_slice(&h.to_le_bytes());
                encode_agg_slot(slot, &mut raw);
            }
        }
        None => raw.push(0),
    }
    if raw.len() > max_raw_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "tsst rollup of {} bytes exceeds the {max_raw_bytes}-byte limit",
            raw.len()
        )));
    }
    // Optional tail sections after `by_hour`, schema byte unchanged. Readers from before the tail
    // stop after `by_hour` and ignore the trailing bytes.
    let mut sections: Vec<(u8, Vec<u8>)> = Vec::with_capacity(3);
    if let Some(ref exp) = r.experiment_ids {
        let mut body = vec![u8::from(r.has_any_experiment)];
        encode_value_membership(exp, &mut body);
        sections.push((ROLLUP_TAIL_EXPERIMENTS, body));
    }
    if let Some(mask) = r.sources {
        sections.push((ROLLUP_TAIL_SOURCES, vec![mask]));
    }
    if let Some(ref ann) = r.annotators {
        let mut body = Vec::new();
        encode_value_membership(ann, &mut body);
        sections.push((ROLLUP_TAIL_ANNOTATORS, body));
    }
    for (tag, body) in sections {
        let mut section = Vec::with_capacity(body.len() + 11);
        push_rollup_tail_section(tag, &body, &mut section);
        if raw.len().saturating_add(section.len()) <= max_raw_bytes {
            raw.extend_from_slice(&section);
        }
    }
    let comp = zstd::bulk::compress(&raw, 3)
        .map_err(|e| DbError::Codec(format!("tsst rollup zstd compress: {e}")))?;
    let mut out = Vec::with_capacity(4 + comp.len());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&comp);
    Ok(out)
}

fn decode_score_rollup(bytes: &[u8]) -> Result<SstScoreRollup> {
    if bytes.len() < 4 {
        return Err(DbError::Corruption("truncated .tsst rollup header".into()));
    }
    let raw_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    if raw_len > MAX_SCORE_ROLLUP_RAW_BYTES {
        return Err(DbError::Corruption("oversized .tsst rollup".into()));
    }
    let raw = crate::codec::compress::zstd_decompress_bounded(&bytes[4..], raw_len)
        .map_err(|e| DbError::Corruption(format!("tsst rollup zstd decode: {e}")))?;
    if raw.len() != raw_len {
        return Err(DbError::Corruption(format!(
            "tsst rollup zstd decoded len {} != declared {raw_len}",
            raw.len()
        )));
    }
    if raw.len() < 22 || raw[0] != 1 {
        return Err(DbError::Corruption("invalid .tsst rollup version".into()));
    }
    let score_count = u32::from_le_bytes(raw[1..5].try_into().unwrap());
    let has_tombstones = raw[5] != 0;
    let min_created_ns = u64::from_le_bytes(raw[6..14].try_into().unwrap());
    let max_created_ns = u64::from_le_bytes(raw[14..22].try_into().unwrap());
    let mut pos = 22usize;
    let total = decode_agg_slot(&raw, &mut pos)?;

    let by_project_name = if pos < raw.len() && raw[pos] == 1 {
        pos += 1;
        let n = varint::decode_u64(&raw, &mut pos)? as usize;
        if n > MAX_ROLLUP_PROJECT_NAME_GROUPS {
            return Err(DbError::Corruption("excessive rollup project_name groups".into()));
        }
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            let pid = decode_opt_str(&raw, &mut pos)?;
            let nlen = varint::decode_u64(&raw, &mut pos)? as usize;
            let nend = pos
                .checked_add(nlen)
                .ok_or_else(|| DbError::Corruption("rollup name len overflow".into()))?;
            if nend > raw.len() {
                return Err(DbError::Corruption("truncated rollup name".into()));
            }
            let name = String::from_utf8(raw[pos..nend].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = nend;
            let slot = decode_agg_slot(&raw, &mut pos)?;
            items.push((pid, name, slot));
        }
        Some(items)
    } else {
        if pos < raw.len() {
            pos += 1;
        }
        None
    };

    let by_config = if pos < raw.len() && raw[pos] == 1 {
        pos += 1;
        let n = varint::decode_u64(&raw, &mut pos)? as usize;
        if n > MAX_ROLLUP_DIM_GROUPS {
            return Err(DbError::Corruption("excessive rollup config groups".into()));
        }
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            let cfg = decode_opt_str(&raw, &mut pos)?;
            let slot = decode_agg_slot(&raw, &mut pos)?;
            items.push((cfg, slot));
        }
        Some(items)
    } else {
        if pos < raw.len() {
            pos += 1;
        }
        None
    };

    let by_hour = if pos < raw.len() && raw[pos] == 1 {
        pos += 1;
        let n = varint::decode_u64(&raw, &mut pos)? as usize;
        if n > MAX_ROLLUP_DIM_GROUPS {
            return Err(DbError::Corruption("excessive rollup hour groups".into()));
        }
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            if pos + 8 > raw.len() {
                return Err(DbError::Corruption("truncated rollup hour".into()));
            }
            let h = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let slot = decode_agg_slot(&raw, &mut pos)?;
            items.push((h, slot));
        }
        Some(items)
    } else {
        // Step over the `by_hour` absence tag so the optional tail can be read.
        if pos < raw.len() {
            pos += 1;
        }
        None
    };
    let tail = decode_rollup_tail(raw.get(pos..).unwrap_or(&[]));

    Ok(SstScoreRollup {
        score_count,
        has_tombstones,
        min_created_ns,
        max_created_ns,
        total,
        by_project_name,
        by_config,
        by_hour,
        experiment_ids: tail.experiment_ids,
        has_any_experiment: tail.has_any_experiment,
        sources: tail.sources,
        annotators: tail.annotators,
    })
}

/// Filters that match few of the stored scores: experiment-scoped reads and human annotations
/// (`ScoreSource::Human`). Without a `trace_id`, their reads use the hot score cache only when
/// it is warm, and otherwise collect candidate keys instead of building a full-store hot index
/// or merging every score key. A broad source such as `LLM_JUDGE` is not included: nearly every
/// key would be a candidate, each with its own point lookup.
fn is_sparse_score_filter(filter: &EvalScoreFilter) -> bool {
    filter.experiment_id.is_some()
        || filter.require_experiment_id
        || filter.source == Some(ScoreSource::Human)
}

/// Zero-alloc fast pre-filter on raw `EvalScore::encode_bin()` bytes BEFORE full `EvalScore::decode_bin`!
fn raw_score_payload_may_match_filter(payload: &[u8], filter: &EvalScoreFilter) -> bool {
    let has_any = filter.trace_id.is_some()
        || filter.span_id.is_some()
        || filter.name.is_some()
        || filter.project_id.is_some()
        || filter.custom_eval_config_id.is_some()
        || filter.source.is_some()
        || filter.annotator.is_some()
        || filter.experiment_id.is_some()
        || filter.require_experiment_id
        || filter.min_created_ns.is_some()
        || filter.max_created_ns.is_some();
    if !has_any {
        return true;
    }
    let Some(meta) = extract_score_meta_from_bin(payload) else {
        return true;
    };
    if let Some(tid) = filter.trace_id
        && meta.trace_id != tid
    {
        return false;
    }
    if let Some(sid) = filter.span_id
        && meta.span_id != Some(sid)
    {
        return false;
    }
    if let Some(ref nm) = filter.name
        && meta.name != nm.as_str()
    {
        return false;
    }
    if let Some(src) = filter.source
        && meta.source != src
    {
        return false;
    }
    if let Some(ref ann) = filter.annotator
        && meta.evaluator_version != ann.as_str()
    {
        return false;
    }
    if filter.require_experiment_id && meta.experiment_id.is_empty() {
        return false;
    }
    if let Some(ref eid) = filter.experiment_id
        && meta.experiment_id != eid.as_str()
    {
        return false;
    }
    if let Some(lo) = filter.min_created_ns
        && meta.created_ns < lo
    {
        return false;
    }
    if let Some(hi) = filter.max_created_ns
        && meta.created_ns > hi
    {
        return false;
    }
    if filter.project_id.is_some()
        || filter.custom_eval_config_id.is_some()
        || filter.raw_trace_id.is_some()
        || filter.raw_span_id.is_some()
    {
        let rmeta = extract_rationale_meta_fast(meta.rationale);
        if let Some(ref pid) = filter.project_id
            && rmeta.project_id.as_deref() != Some(pid.as_str())
        {
            return false;
        }
        if let Some(ref cfg) = filter.custom_eval_config_id
            && rmeta.custom_eval_config_id.as_deref() != Some(cfg.as_str())
        {
            return false;
        }
        if let Some(ref rtid) = filter.raw_trace_id {
            match rmeta.raw_trace_id.as_deref() {
                Some(stored) if stored == rtid.as_str() => {}
                _ => return false,
            }
        }
        if let Some(ref rsid) = filter.raw_span_id {
            match rmeta.raw_span_id.as_deref() {
                Some(stored) if stored == rsid.as_str() => {}
                _ => return false,
            }
        }
    }
    true
}

fn score_matches_filter(sc: &EvalScore, filter: &EvalScoreFilter) -> bool {
    if let Some(tid) = filter.trace_id
        && sc.trace_id != tid
    {
        return false;
    }
    if let Some(sid) = filter.span_id
        && sc.span_id != Some(sid)
    {
        return false;
    }
    if let Some(ref nm) = filter.name
        && sc.name != *nm
    {
        return false;
    }
    if let Some(src) = filter.source
        && sc.source != src
    {
        return false;
    }
    if let Some(ref ann) = filter.annotator
        && sc.evaluator_version != *ann
    {
        return false;
    }
    if filter.require_experiment_id && sc.experiment_id.is_empty() {
        return false;
    }
    if let Some(ref eid) = filter.experiment_id
        && sc.experiment_id != *eid
    {
        return false;
    }
    if let Some(lo) = filter.min_created_ns
        && sc.created_ns < lo
    {
        return false;
    }
    if let Some(hi) = filter.max_created_ns
        && sc.created_ns > hi
    {
        return false;
    }
    if filter.project_id.is_some()
        || filter.custom_eval_config_id.is_some()
        || filter.raw_trace_id.is_some()
        || filter.raw_span_id.is_some()
    {
        let rmeta = extract_rationale_meta_fast(&sc.rationale);
        if let Some(ref pid) = filter.project_id
            && rmeta.project_id.as_deref() != Some(pid.as_str())
        {
            return false;
        }
        if let Some(ref cfg) = filter.custom_eval_config_id
            && rmeta.custom_eval_config_id.as_deref() != Some(cfg.as_str())
        {
            return false;
        }
        if let Some(ref rtid) = filter.raw_trace_id
            && rmeta.raw_trace_id.as_deref() != Some(rtid.as_str())
        {
            return false;
        }
        if let Some(ref rsid) = filter.raw_span_id
            && rmeta.raw_span_id.as_deref() != Some(rsid.as_str())
        {
            return false;
        }
    }
    true
}

#[derive(Clone)]
struct AggSlot {
    count: u64,
    value_num_count: u64,
    value_num_sum: f64,
    value_num_sum_sq: f64,
    value_num_min: f64,
    value_num_max: f64,
    pass_count: u64,
    fail_count: u64,
}

impl AggSlot {
    fn new() -> Self {
        Self {
            count: 0,
            value_num_count: 0,
            value_num_sum: 0.0,
            value_num_sum_sq: 0.0,
            value_num_min: f64::INFINITY,
            value_num_max: f64::NEG_INFINITY,
            pass_count: 0,
            fail_count: 0,
        }
    }

    #[inline]
    fn add_dense(&mut self, vnum: f64, pass_tag: u8) {
        self.count += 1;
        if !vnum.is_nan() {
            self.value_num_count += 1;
            self.value_num_sum += vnum;
            self.value_num_sum_sq += vnum * vnum;
            if vnum < self.value_num_min {
                self.value_num_min = vnum;
            }
            if vnum > self.value_num_max {
                self.value_num_max = vnum;
            }
        }
        match pass_tag {
            2 => self.pass_count += 1,
            1 => self.fail_count += 1,
            _ => {}
        }
    }

    #[inline]
    fn merge(&mut self, other: &AggSlot) {
        self.count += other.count;
        if other.value_num_count > 0 {
            self.value_num_count += other.value_num_count;
            self.value_num_sum += other.value_num_sum;
            self.value_num_sum_sq += other.value_num_sum_sq;
            if other.value_num_min < self.value_num_min {
                self.value_num_min = other.value_num_min;
            }
            if other.value_num_max > self.value_num_max {
                self.value_num_max = other.value_num_max;
            }
        }
        self.pass_count += other.pass_count;
        self.fail_count += other.fail_count;
    }

    fn into_group(self, group_key: Option<String>, group_hour_ns: Option<u64>) -> EvalScoreGroupAgg {
        EvalScoreGroupAgg {
            group_key,
            group_hour_ns,
            count: self.count,
            value_num_count: self.value_num_count,
            value_num_sum: self.value_num_sum,
            value_num_sum_sq: self.value_num_sum_sq,
            value_num_min: if self.value_num_count > 0 {
                Some(self.value_num_min)
            } else {
                None
            },
            value_num_max: if self.value_num_count > 0 {
                Some(self.value_num_max)
            } else {
                None
            },
            pass_count: self.pass_count,
            fail_count: self.fail_count,
        }
    }
}

fn empty_score_agg_result(group_by: EvalScoreGroupBy) -> Vec<EvalScoreGroupAgg> {
    match group_by {
        EvalScoreGroupBy::None => vec![AggSlot::new().into_group(None, None)],
        _ => Vec::new(),
    }
}

struct ScoreAggAccumulator {
    group_by: EvalScoreGroupBy,
    global: AggSlot,
    by_str: HashMap<Option<String>, AggSlot>,
    by_non_null_str: HashMap<String, AggSlot>,
    by_hour: HashMap<u64, AggSlot>,
}

impl ScoreAggAccumulator {
    fn new(group_by: EvalScoreGroupBy) -> Self {
        Self {
            group_by,
            global: AggSlot::new(),
            by_str: HashMap::new(),
            by_non_null_str: HashMap::new(),
            by_hour: HashMap::new(),
        }
    }

    #[inline]
    fn add_raw_fields(&mut self, raw: &RawScoreAggFields<'_>) {
        let vnum = raw.value_num.filter(|f| f.is_finite()).unwrap_or(f64::NAN);
        let eff_pass = raw.value_bool.or_else(|| raw.value_num.map(|n| n >= 0.5));
        let pass_tag = match eff_pass {
            Some(true) => 2u8,
            Some(false) => 1u8,
            None => 0u8,
        };
        match self.group_by {
            EvalScoreGroupBy::None => self.global.add_dense(vnum, pass_tag),
            EvalScoreGroupBy::Name => {
                if let Some(slot) = self.by_non_null_str.get_mut(raw.name) {
                    slot.add_dense(vnum, pass_tag);
                } else {
                    let mut slot = AggSlot::new();
                    slot.add_dense(vnum, pass_tag);
                    self.by_non_null_str.insert(raw.name.to_string(), slot);
                }
            }
            EvalScoreGroupBy::ProjectId => {
                let pid = extract_rationale_meta_fast(raw.rationale).project_id;
                match pid {
                    Some(p) => {
                        if let Some(slot) = self.by_non_null_str.get_mut(p.as_ref()) {
                            slot.add_dense(vnum, pass_tag);
                        } else {
                            let mut slot = AggSlot::new();
                            slot.add_dense(vnum, pass_tag);
                            self.by_non_null_str.insert(p.into_owned(), slot);
                        }
                    }
                    None => self
                        .by_str
                        .entry(None)
                        .or_insert_with(AggSlot::new)
                        .add_dense(vnum, pass_tag),
                }
            }
            EvalScoreGroupBy::CustomEvalConfigId => {
                let cfg = extract_rationale_meta_fast(raw.rationale).custom_eval_config_id;
                match cfg {
                    Some(c) => {
                        if let Some(slot) = self.by_non_null_str.get_mut(c.as_ref()) {
                            slot.add_dense(vnum, pass_tag);
                        } else {
                            let mut slot = AggSlot::new();
                            slot.add_dense(vnum, pass_tag);
                            self.by_non_null_str.insert(c.into_owned(), slot);
                        }
                    }
                    None => self
                        .by_str
                        .entry(None)
                        .or_insert_with(AggSlot::new)
                        .add_dense(vnum, pass_tag),
                }
            }
            EvalScoreGroupBy::HourBucket => {
                let bucket = (raw.created_ns / HOUR_NS) * HOUR_NS;
                let slot = self.by_hour.entry(bucket).or_insert_with(AggSlot::new);
                slot.add_dense(vnum, pass_tag);
            }
        }
    }

    fn add_score(&mut self, sc: &EvalScore) {
        let vnum = sc.value_num.filter(|f| f.is_finite()).unwrap_or(f64::NAN);
        let pass_tag = match sc.effective_pass() {
            Some(true) => 2u8,
            Some(false) => 1u8,
            None => 0u8,
        };
        match self.group_by {
            EvalScoreGroupBy::None => self.global.add_dense(vnum, pass_tag),
            EvalScoreGroupBy::Name => {
                if let Some(slot) = self.by_non_null_str.get_mut(sc.name.as_str()) {
                    slot.add_dense(vnum, pass_tag);
                } else {
                    let mut slot = AggSlot::new();
                    slot.add_dense(vnum, pass_tag);
                    self.by_non_null_str.insert(sc.name.clone(), slot);
                }
            }
            EvalScoreGroupBy::ProjectId => {
                let pid = extract_rationale_meta_fast(&sc.rationale)
                    .project_id
                    .map(|c| c.into_owned());
                let slot = self.by_str.entry(pid).or_insert_with(AggSlot::new);
                slot.add_dense(vnum, pass_tag);
            }
            EvalScoreGroupBy::CustomEvalConfigId => {
                let cfg = extract_rationale_meta_fast(&sc.rationale)
                    .custom_eval_config_id
                    .map(|c| c.into_owned());
                let slot = self.by_str.entry(cfg).or_insert_with(AggSlot::new);
                slot.add_dense(vnum, pass_tag);
            }
            EvalScoreGroupBy::HourBucket => {
                let bucket = (sc.created_ns / HOUR_NS) * HOUR_NS;
                let slot = self.by_hour.entry(bucket).or_insert_with(AggSlot::new);
                slot.add_dense(vnum, pass_tag);
            }
        }
    }

    fn finalize(self) -> Vec<EvalScoreGroupAgg> {
        match self.group_by {
            EvalScoreGroupBy::None => vec![self.global.into_group(None, None)],
            EvalScoreGroupBy::Name
            | EvalScoreGroupBy::ProjectId
            | EvalScoreGroupBy::CustomEvalConfigId => {
                let mut merged = self.by_str;
                for (k, slot) in self.by_non_null_str {
                    merged
                        .entry(Some(k))
                        .or_insert_with(AggSlot::new)
                        .merge(&slot);
                }
                merged
                    .into_iter()
                    .map(|(k, slot)| slot.into_group(k, None))
                    .collect()
            }
            EvalScoreGroupBy::HourBucket => self
                .by_hour
                .into_iter()
                .map(|(h, slot)| slot.into_group(None, Some(h)))
                .collect(),
        }
    }
}

enum HotCandidateIter<'a> {
    Empty,
    Slice(&'a [u32]),
    All(usize),
}

impl ScoreHotIndex {
    fn build(scores: Vec<EvalScore>) -> Self {
        let n = scores.len();
        let mut created_ns = Vec::with_capacity(n);
        let mut value_num = Vec::with_capacity(n);
        let mut eff_pass = Vec::with_capacity(n);
        let mut project_id_idx = Vec::with_capacity(n);
        let mut name_idx = Vec::with_capacity(n);
        let mut config_id_idx = Vec::with_capacity(n);
        let mut raw_trace_ids = Vec::with_capacity(n);
        let mut raw_span_ids = Vec::with_capacity(n);

        let mut project_dict: Vec<String> = Vec::new();
        let mut project_to_id: HashMap<String, u32> = HashMap::new();
        let mut name_dict: Vec<String> = Vec::new();
        let mut name_to_id: HashMap<String, u32> = HashMap::new();
        let mut config_dict: Vec<String> = Vec::new();
        let mut config_to_id: HashMap<String, u32> = HashMap::new();

        let mut by_trace_id: HashMap<TraceId, Vec<u32>> = HashMap::with_capacity(n / 2);
        let mut by_project: HashMap<String, Vec<u32>> = HashMap::new();
        let mut by_name: HashMap<String, Vec<u32>> = HashMap::new();
        let mut by_config: HashMap<String, Vec<u32>> = HashMap::new();

        let mut min_created_ns = u64::MAX;
        let mut max_created_ns = 0u64;

        for (i, sc) in scores.iter().enumerate() {
            let idx = i as u32;
            min_created_ns = min_created_ns.min(sc.created_ns);
            max_created_ns = max_created_ns.max(sc.created_ns);
            created_ns.push(sc.created_ns);
            value_num.push(sc.value_num.filter(|f| f.is_finite()).unwrap_or(f64::NAN));
            eff_pass.push(match sc.effective_pass() {
                Some(true) => 2u8,
                Some(false) => 1u8,
                None => 0u8,
            });

            by_trace_id.entry(sc.trace_id).or_default().push(idx);

            let nid = if let Some(&id) = name_to_id.get(sc.name.as_str()) {
                id
            } else {
                let id = name_dict.len() as u32;
                name_dict.push(sc.name.clone());
                name_to_id.insert(sc.name.clone(), id);
                id
            };
            name_idx.push(nid);
            by_name.entry(sc.name.clone()).or_default().push(idx);

            let rmeta = extract_rationale_meta_fast(&sc.rationale);
            if let Some(pid_cow) = rmeta.project_id {
                let pid_id = if let Some(&id) = project_to_id.get(pid_cow.as_ref()) {
                    id
                } else {
                    let id = project_dict.len() as u32;
                    let owned = pid_cow.to_string();
                    project_dict.push(owned.clone());
                    project_to_id.insert(owned, id);
                    id
                };
                project_id_idx.push(pid_id);
                if let Some(vec) = by_project.get_mut(pid_cow.as_ref()) {
                    vec.push(idx);
                } else {
                    by_project.insert(pid_cow.into_owned(), vec![idx]);
                }
            } else {
                project_id_idx.push(u32::MAX);
            }

            if let Some(cfg_cow) = rmeta.custom_eval_config_id {
                let cid = if let Some(&id) = config_to_id.get(cfg_cow.as_ref()) {
                    id
                } else {
                    let id = config_dict.len() as u32;
                    let owned = cfg_cow.to_string();
                    config_dict.push(owned.clone());
                    config_to_id.insert(owned, id);
                    id
                };
                config_id_idx.push(cid);
                if let Some(vec) = by_config.get_mut(cfg_cow.as_ref()) {
                    vec.push(idx);
                } else {
                    by_config.insert(cfg_cow.into_owned(), vec![idx]);
                }
            } else {
                config_id_idx.push(u32::MAX);
            }

            raw_trace_ids.push(rmeta.raw_trace_id.map(|c| c.into_owned()));
            raw_span_ids.push(rmeta.raw_span_id.map(|c| c.into_owned()));
        }

        Self {
            scores,
            created_ns,
            value_num,
            eff_pass,
            project_id_idx,
            name_idx,
            config_id_idx,
            raw_trace_ids,
            raw_span_ids,
            project_dict,
            project_to_id,
            name_dict,
            name_to_id,
            config_dict,
            config_to_id,
            by_trace_id,
            by_project,
            by_name,
            by_config,
            min_created_ns,
            max_created_ns,
        }
    }

    fn resolve_filter(
        &self,
        filter: &EvalScoreFilter,
    ) -> (HotCandidateIter<'_>, Option<u32>, Option<u32>, Option<u32>) {
        if self.scores.is_empty() {
            return (HotCandidateIter::Empty, None, None, None);
        }
        if let Some(lo) = filter.min_created_ns
            && self.max_created_ns < lo
        {
            return (HotCandidateIter::Empty, None, None, None);
        }
        if let Some(hi) = filter.max_created_ns
            && self.min_created_ns > hi
        {
            return (HotCandidateIter::Empty, None, None, None);
        }

        let target_pid = if let Some(ref pid) = filter.project_id {
            let Some(&id) = self.project_to_id.get(pid.as_str()) else {
                return (HotCandidateIter::Empty, None, None, None);
            };
            Some(id)
        } else {
            None
        };
        let target_name = if let Some(ref nm) = filter.name {
            let Some(&id) = self.name_to_id.get(nm.as_str()) else {
                return (HotCandidateIter::Empty, None, None, None);
            };
            Some(id)
        } else {
            None
        };
        let target_cfg = if let Some(ref cfg) = filter.custom_eval_config_id {
            let Some(&id) = self.config_to_id.get(cfg.as_str()) else {
                return (HotCandidateIter::Empty, None, None, None);
            };
            Some(id)
        } else {
            None
        };

        let mut best: Option<&[u32]> = None;

        if let Some(tid) = filter.trace_id {
            match self.by_trace_id.get(&tid) {
                Some(v) => {
                    if best.is_none_or(|cur| v.len() < cur.len()) {
                        best = Some(v.as_slice());
                    }
                }
                None => return (HotCandidateIter::Empty, None, None, None),
            }
        }
        if let Some(ref pid) = filter.project_id {
            match self.by_project.get(pid.as_str()) {
                Some(v) => {
                    if best.is_none_or(|cur| v.len() < cur.len()) {
                        best = Some(v.as_slice());
                    }
                }
                None => return (HotCandidateIter::Empty, None, None, None),
            }
        }
        if let Some(ref nm) = filter.name {
            match self.by_name.get(nm.as_str()) {
                Some(v) => {
                    if best.is_none_or(|cur| v.len() < cur.len()) {
                        best = Some(v.as_slice());
                    }
                }
                None => return (HotCandidateIter::Empty, None, None, None),
            }
        }
        if let Some(ref cfg) = filter.custom_eval_config_id {
            match self.by_config.get(cfg.as_str()) {
                Some(v) => {
                    if best.is_none_or(|cur| v.len() < cur.len()) {
                        best = Some(v.as_slice());
                    }
                }
                None => return (HotCandidateIter::Empty, None, None, None),
            }
        }

        let iter = match best {
            Some([]) => HotCandidateIter::Empty,
            Some(s) => HotCandidateIter::Slice(s),
            None => HotCandidateIter::All(self.scores.len()),
        };
        (iter, target_pid, target_name, target_cfg)
    }

    #[inline]
    fn matches_idx(
        &self,
        idx: usize,
        filter: &EvalScoreFilter,
        target_pid: Option<u32>,
        target_name: Option<u32>,
        target_cfg: Option<u32>,
    ) -> bool {
        if let Some(pid) = target_pid
            && self.project_id_idx[idx] != pid
        {
            return false;
        }
        if let Some(nid) = target_name
            && self.name_idx[idx] != nid
        {
            return false;
        }
        if let Some(cid) = target_cfg
            && self.config_id_idx[idx] != cid
        {
            return false;
        }
        let ts = self.created_ns[idx];
        if let Some(lo) = filter.min_created_ns
            && ts < lo
        {
            return false;
        }
        if let Some(hi) = filter.max_created_ns
            && ts > hi
        {
            return false;
        }
        if let Some(tid) = filter.trace_id
            && self.scores[idx].trace_id != tid
        {
            return false;
        }
        if let Some(ref rtid) = filter.raw_trace_id
            && self.raw_trace_ids[idx].as_deref() != Some(rtid.as_str())
        {
            return false;
        }
        if let Some(sid) = filter.span_id
            && self.scores[idx].span_id != Some(sid)
        {
            return false;
        }
        if let Some(ref rsid) = filter.raw_span_id
            && self.raw_span_ids[idx].as_deref() != Some(rsid.as_str())
        {
            return false;
        }
        if let Some(src) = filter.source
            && self.scores[idx].source != src
        {
            return false;
        }
        if let Some(ref ann) = filter.annotator
            && self.scores[idx].evaluator_version != *ann
        {
            return false;
        }
        if filter.require_experiment_id && self.scores[idx].experiment_id.is_empty() {
            return false;
        }
        if let Some(ref eid) = filter.experiment_id
            && self.scores[idx].experiment_id != *eid
        {
            return false;
        }
        true
    }

    fn try_for_each<F>(&self, filter: &EvalScoreFilter, mut f: F) -> Result<()>
    where
        F: FnMut(&EvalScore) -> Result<()>,
    {
        let (cands, target_pid, target_name, target_cfg) = self.resolve_filter(filter);
        let lim = if filter.desc_created_at {
            None
        } else {
            filter.limit
        };
        let mut emitted = 0usize;
        match cands {
            HotCandidateIter::Empty => {}
            HotCandidateIter::Slice(slice) => {
                for &idx_u32 in slice {
                    let idx = idx_u32 as usize;
                    if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                        f(&self.scores[idx])?;
                        emitted += 1;
                        if lim == Some(emitted) {
                            break;
                        }
                    }
                }
            }
            HotCandidateIter::All(n) => {
                for idx in 0..n {
                    if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                        f(&self.scores[idx])?;
                        emitted += 1;
                        if lim == Some(emitted) {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn for_each<F>(&self, filter: &EvalScoreFilter, mut f: F)
    where
        F: FnMut(&EvalScore),
    {
        let (cands, target_pid, target_name, target_cfg) = self.resolve_filter(filter);
        let lim = if filter.desc_created_at {
            None
        } else {
            filter.limit
        };
        let mut emitted = 0usize;
        match cands {
            HotCandidateIter::Empty => {}
            HotCandidateIter::Slice(slice) => {
                for &idx_u32 in slice {
                    let idx = idx_u32 as usize;
                    if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                        f(&self.scores[idx]);
                        emitted += 1;
                        if lim == Some(emitted) {
                            break;
                        }
                    }
                }
            }
            HotCandidateIter::All(n) => {
                for idx in 0..n {
                    if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                        f(&self.scores[idx]);
                        emitted += 1;
                        if lim == Some(emitted) {
                            break;
                        }
                    }
                }
            }
        }
    }

    fn query(&self, filter: &EvalScoreFilter) -> Vec<EvalScore> {
        let (cands, target_pid, target_name, target_cfg) = self.resolve_filter(filter);
        if !filter.desc_created_at {
            let mut out = Vec::new();
            let lim = filter.limit;
            match cands {
                HotCandidateIter::Empty => {}
                HotCandidateIter::Slice(slice) => {
                    for &idx_u32 in slice {
                        let idx = idx_u32 as usize;
                        if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                            note_score_rows_decoded_or_cloned(1);
                            out.push(self.scores[idx].clone());
                            if lim == Some(out.len()) {
                                break;
                            }
                        }
                    }
                }
                HotCandidateIter::All(n) => {
                    for idx in 0..n {
                        if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                            note_score_rows_decoded_or_cloned(1);
                            out.push(self.scores[idx].clone());
                            if lim == Some(out.len()) {
                                break;
                            }
                        }
                    }
                }
            }
            return out;
        }

        // `desc_created_at == true`: collect ONLY `(created_ns, idx)` pairs (16 bytes each,
        // ZERO EvalScore clones!) -> O(N) partial Top-K -> clone ONLY the final `<= limit` scores!
        let mut matched: Vec<(u64, u32)> = Vec::new();
        match cands {
            HotCandidateIter::Empty => return Vec::new(),
            HotCandidateIter::Slice(slice) => {
                matched.reserve(slice.len());
                for &idx_u32 in slice {
                    let idx = idx_u32 as usize;
                    if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                        matched.push((self.created_ns[idx], idx_u32));
                    }
                }
            }
            HotCandidateIter::All(n) => {
                for idx in 0..n {
                    if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                        matched.push((self.created_ns[idx], idx as u32));
                    }
                }
            }
        }
        let cmp_desc = |a: &(u64, u32), b: &(u64, u32)| {
            b.0.cmp(&a.0).then_with(|| {
                self.scores[a.1 as usize]
                    .score_id
                    .cmp(&self.scores[b.1 as usize].score_id)
            })
        };
        if let Some(lim) = filter.limit
            && matched.len() > lim
        {
            matched.select_nth_unstable_by(lim, cmp_desc);
            matched.truncate(lim);
        }
        matched.sort_unstable_by(cmp_desc);
        note_score_rows_decoded_or_cloned(matched.len() as u64);
        matched
            .into_iter()
            .map(|(_, idx)| self.scores[idx as usize].clone())
            .collect()
    }

    fn aggregate(
        &self,
        filter: &EvalScoreFilter,
        group_by: EvalScoreGroupBy,
    ) -> Vec<EvalScoreGroupAgg> {
        let (cands, target_pid, target_name, target_cfg) = self.resolve_filter(filter);
        if matches!(cands, HotCandidateIter::Empty) {
            return empty_score_agg_result(group_by);
        }

        macro_rules! run_loop {
            ($body:expr) => {
                match cands {
                    HotCandidateIter::Empty => {}
                    HotCandidateIter::Slice(slice) => {
                        for &idx_u32 in slice {
                            let idx = idx_u32 as usize;
                            if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                                $body(idx);
                            }
                        }
                    }
                    HotCandidateIter::All(n) => {
                        for idx in 0..n {
                            if self.matches_idx(idx, filter, target_pid, target_name, target_cfg) {
                                $body(idx);
                            }
                        }
                    }
                }
            };
        }

        match group_by {
            EvalScoreGroupBy::None => {
                let mut slot = AggSlot::new();
                run_loop!(|idx: usize| {
                    slot.add_dense(self.value_num[idx], self.eff_pass[idx]);
                });
                vec![slot.into_group(None, None)]
            }
            EvalScoreGroupBy::Name => {
                let mut slots = vec![AggSlot::new(); self.name_dict.len()];
                run_loop!(|idx: usize| {
                    let g = self.name_idx[idx] as usize;
                    slots[g].add_dense(self.value_num[idx], self.eff_pass[idx]);
                });
                slots
                    .into_iter()
                    .enumerate()
                    .filter(|(_, s)| s.count > 0)
                    .map(|(g, s)| s.into_group(Some(self.name_dict[g].clone()), None))
                    .collect()
            }
            EvalScoreGroupBy::ProjectId => {
                let mut slots = vec![AggSlot::new(); self.project_dict.len()];
                let mut null_slot = AggSlot::new();
                run_loop!(|idx: usize| {
                    let g = self.project_id_idx[idx];
                    if g == u32::MAX {
                        null_slot.add_dense(self.value_num[idx], self.eff_pass[idx]);
                    } else {
                        slots[g as usize].add_dense(self.value_num[idx], self.eff_pass[idx]);
                    }
                });
                let mut out: Vec<EvalScoreGroupAgg> = slots
                    .into_iter()
                    .enumerate()
                    .filter(|(_, s)| s.count > 0)
                    .map(|(g, s)| s.into_group(Some(self.project_dict[g].clone()), None))
                    .collect();
                if null_slot.count > 0 {
                    out.push(null_slot.into_group(None, None));
                }
                out
            }
            EvalScoreGroupBy::CustomEvalConfigId => {
                let mut slots = vec![AggSlot::new(); self.config_dict.len()];
                let mut null_slot = AggSlot::new();
                run_loop!(|idx: usize| {
                    let g = self.config_id_idx[idx];
                    if g == u32::MAX {
                        null_slot.add_dense(self.value_num[idx], self.eff_pass[idx]);
                    } else {
                        slots[g as usize].add_dense(self.value_num[idx], self.eff_pass[idx]);
                    }
                });
                let mut out: Vec<EvalScoreGroupAgg> = slots
                    .into_iter()
                    .enumerate()
                    .filter(|(_, s)| s.count > 0)
                    .map(|(g, s)| s.into_group(Some(self.config_dict[g].clone()), None))
                    .collect();
                if null_slot.count > 0 {
                    out.push(null_slot.into_group(None, None));
                }
                out
            }
            EvalScoreGroupBy::HourBucket => {
                let mut buckets: HashMap<u64, AggSlot> = HashMap::new();
                run_loop!(|idx: usize| {
                    let h = (self.created_ns[idx] / HOUR_NS) * HOUR_NS;
                    buckets
                        .entry(h)
                        .or_insert_with(AggSlot::new)
                        .add_dense(self.value_num[idx], self.eff_pass[idx]);
                });
                buckets
                    .into_iter()
                    .map(|(h, s)| s.into_group(None, Some(h)))
                    .collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::eval::ScoreSource;

    /// TRA-337: the budgeted linked-text reader charges every merged row to the query budget,
    /// except while a replicated log entry is applied, so a node-local budget cannot fail a
    /// committed entry on some replicas only.
    #[test]
    fn tra337_linked_row_charge_is_skipped_in_replicated_apply() {
        let ns = LsmNamespace::MediaAsset;
        let mut mem = BTreeMap::new();
        for (version_ns, key) in [(1u64, "a"), (2, "b")] {
            mem.insert(
                EvalLsmStore::composite_key(ns, key),
                LsmEntry {
                    version_ns,
                    deleted: false,
                    payload: vec![7; 64],
                },
            );
        }
        // Each row is charged 128 bytes plus its key and payload, so a 128-byte budget
        // refuses the first one.
        let read = |budget: usize| {
            let qctx = crate::query::executor::QueryExecutionContext::new(None, budget, None);
            let mut rows = 0usize;
            let res = visit_linked_rows_budgeted(&mem, &[], None, ns, &qctx, |_, _| {
                rows += 1;
                Ok(())
            });
            (res, rows)
        };
        let (res, rows) = read(128);
        assert!(
            matches!(res, Err(DbError::ResourceExhausted(ref m)) if m.contains("max_query_memory_bytes")),
            "{res:?}"
        );
        assert_eq!(rows, 0);
        let (res, rows) = read(1 << 20);
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(rows, 2);

        let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
        let (res, rows) = read(128);
        assert!(res.is_ok(), "a replicated apply must not be refused by the budget: {res:?}");
        assert_eq!(rows, 2);
    }

    /// An explicit media version is stored as given for the track row and for every chunk on the
    /// track when the key has no newer revision, and a write without one still stamps from the
    /// clock or the later start time.
    #[test]
    fn explicit_media_versions_are_stored_verbatim() {
        fn version(lsm: &EvalLsmStore, ns: LsmNamespace, key: &str) -> Option<u64> {
            lsm.get_exact_entry(ns, key).unwrap().map(|e| e.version_ns)
        }
        let dir =
            std::env::temp_dir().join(format!("media-version-{}", SpanId::new_random().to_hex()));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        let track = MediaTrack::from_json(
            &crate::codec::json::parse(
                r#"{"track_id":"trk_ver","start_ns":5,"chunks":[{"chunk_index":0,"timestamp_ns":7},{"chunk_index":1,"timestamp_ns":9}]}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(track.chunks.len(), 2);
        lsm.put_media_track_at_version(&track, Some(42)).unwrap();
        assert_eq!(version(&lsm, LsmNamespace::MediaTrack, "trk_ver"), Some(42));
        for idx in 0..2u32 {
            assert_eq!(
                version(&lsm, LsmNamespace::MediaChunk, &format!("trk_ver:{idx:010}")),
                Some(42),
                "inline chunk {idx} must take the track's explicit version"
            );
        }
        let mut chunk = track.chunks[0].clone();
        chunk.chunk_index = 2;
        lsm.put_media_chunk_at_version("trk_ver", &chunk, Some(43)).unwrap();
        assert_eq!(
            version(&lsm, LsmNamespace::MediaChunk, &format!("trk_ver:{:010}", 2)),
            Some(43)
        );
        // A later write with the same explicit version replaces the row one version above it.
        let mut renamed = track.clone();
        renamed.chunks.clear();
        renamed.track_name = "renamed".into();
        lsm.put_media_track_at_version(&renamed, Some(42)).unwrap();
        assert_eq!(
            lsm.get_media_track_meta("trk_ver").unwrap().map(|t| t.track_name),
            Some("renamed".to_string())
        );
        assert_eq!(version(&lsm, LsmNamespace::MediaTrack, "trk_ver"), Some(43));

        // Without an explicit version the store stamps from the clock, never below the start.
        let start = crate::model::ids::now_unix_nanos() + 3_600_000_000_000;
        let mut future = track.clone();
        future.track_id = "trk_future".into();
        future.chunks.clear();
        future.start_ns = start;
        lsm.put_media_track(&future).unwrap();
        assert_eq!(version(&lsm, LsmNamespace::MediaTrack, "trk_future"), Some(start));
        drop(lsm);
        let _ = fs::remove_dir_all(dir);
    }

    /// A row stamped from a clock that runs ahead (a level 0 write, a write-ahead log replay, or a
    /// future start time) must never hide a later explicit-version write with a smaller version,
    /// before or after a flush, and the same holds for a delete marker.
    #[test]
    fn explicit_media_version_never_loses_to_a_newer_stored_revision() {
        let dir = std::env::temp_dir()
            .join(format!("media-version-floor-{}", SpanId::new_random().to_hex()));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        let ahead = crate::model::ids::now_unix_nanos() + 3_600_000_000_000;
        let named = |name: &str| {
            MediaTrack::from_json(
                &crate::codec::json::parse(&format!(
                    r#"{{"track_id":"trk_floor","start_ns":{ahead},"track_name":"{name}","chunks":[{{"chunk_index":0,"timestamp_ns":{ahead},"transcript":"{name}"}}]}}"#
                ))
                .unwrap(),
            )
            .unwrap()
        };
        let read_back = |lsm: &EvalLsmStore| {
            let track = lsm.get_media_track_meta("trk_floor").unwrap().map(|t| t.track_name);
            let chunk = lsm
                .get_exact(LsmNamespace::MediaChunk, &format!("trk_floor:{:010}", 0))
                .unwrap()
                .map(|b| MediaChunkRef::decode_bin(&b).unwrap().transcript);
            (track, chunk)
        };
        // Clock-stamped row and chunk, both at the future start time.
        lsm.put_media_track(&named("clock")).unwrap();
        let (clock_track, clock_chunk) = lsm.media_row_versions("trk_floor", 0);
        assert_eq!(clock_track, Some(ahead));
        assert_eq!(clock_chunk, Some(ahead));
        // A later explicit write with a much smaller version still wins, in the memtable.
        lsm.put_media_track_at_version(&named("explicit_1"), Some(42)).unwrap();
        assert_eq!(
            read_back(&lsm),
            (Some("explicit_1".to_string()), Some("explicit_1".to_string()))
        );
        assert_eq!(lsm.media_row_versions("trk_floor", 0), (Some(ahead + 1), Some(ahead + 1)));
        // And against a flushed SST row.
        lsm.flush().unwrap();
        lsm.put_media_track_at_version(&named("explicit_2"), Some(43)).unwrap();
        assert_eq!(
            read_back(&lsm),
            (Some("explicit_2".to_string()), Some("explicit_2".to_string()))
        );
        lsm.flush().unwrap();
        drop(lsm);
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        assert_eq!(
            read_back(&lsm),
            (Some("explicit_2".to_string()), Some("explicit_2".to_string())),
            "the explicit write must survive a reopen"
        );
        // A delete marker stamped ahead does not hide a later explicit write either.
        lsm.delete_raw(LsmNamespace::MediaTrack, "trk_floor", ahead + 100).unwrap();
        assert_eq!(lsm.get_media_track_meta("trk_floor").unwrap(), None);
        lsm.put_media_track_at_version(&named("after_delete"), Some(44)).unwrap();
        assert_eq!(
            read_back(&lsm).0,
            Some("after_delete".to_string()),
            "a write applied after a delete must be visible"
        );
        drop(lsm);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tra285_pending_value_cannot_outlive_newer_delete_during_eval_merge() {
        let dir =
            std::env::temp_dir().join(format!("tra285-eval-{}", SpanId::new_random().to_hex()));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        let ns = LsmNamespace::MediaAsset;
        lsm.put_raw(ns, "a", 1, vec![1]).unwrap();
        lsm.flush().unwrap();
        lsm.delete_raw(ns, "a", 3).unwrap();
        lsm.flush().unwrap();
        let mut plan = lsm.plan_compaction(false).unwrap();
        plan.build().unwrap();
        lsm.put_raw(ns, "a", 2, vec![2]).unwrap();
        assert!(lsm.get_exact(ns, "a").unwrap().is_none());
        if plan.current(&lsm) {
            plan.commit(&mut lsm).unwrap();
        } else {
            drop(plan);
            let mut retry = lsm.plan_compaction(false).unwrap();
            retry.build().unwrap();
            assert!(retry.current(&lsm));
            retry.commit(&mut lsm).unwrap();
        }
        assert!(lsm.get_exact(ns, "a").unwrap().is_none());
        lsm.flush().unwrap();
        drop(lsm);
        let lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        assert!(lsm.get_exact(ns, "a").unwrap().is_none());
        drop(lsm);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_eval_lsm_lww_tombstone_and_compaction() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_lsm_test_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let tid = TraceId::new_random();
        {
            let mut lsm = EvalLsmStore::open(&dir, 32 * 1024).unwrap();
            let mut s1 = EvalScore {
                score_id: "s1".into(),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(0.4),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "initial".into(),
                experiment_id: "exp1".into(),
                dataset_item_id: "item1".into(),
                created_ns: 100,
                version_ns: 100,
            };
            lsm.put_score(&s1).unwrap();
            lsm.flush().unwrap();

            // Update score later (LWW!)
            s1.value_num = Some(0.95);
            s1.rationale = "human override".into();
            s1.source = ScoreSource::Human;
            s1.version_ns = 200;
            lsm.put_score(&s1).unwrap();
            lsm.flush().unwrap();
            lsm.compact().unwrap();
        }
        // Reopen from disk
        let lsm2 = EvalLsmStore::open(&dir, 32 * 1024).unwrap();
        let scores = lsm2.scores_for_trace(&tid).unwrap();
        assert_eq!(scores.len(), 1);
        assert!((scores[0].value_num.unwrap() - 0.95).abs() < 1e-9);
        assert_eq!(scores[0].source, ScoreSource::Human);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_scol_dashed_uuid_unlock_mixed_granules_and_parity() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_scol_dashed_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let dashed_uuid = "ab07f52c-1a4a-41c6-a2fe-57e1ba2c3fce";
        let hex_only_uuid = "bb07f52c1a4a41c6a2fe57e1ba2c3fce";
        let hex_only_dashed_form = "bb07f52c-1a4a-41c6-a2fe-57e1ba2c3fce";
        let custom_raw_tid = "custom_trace_non_canonical_99";
        let eval_names = ["faithfulness", "toxicity", "hallucination", "coherence"];
        let base_ts = 1_700_000_000_000_000_000u64;

        let mut lsm = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();
        // 5,000 dashed-UUID scores (spans >1 granule, creating BOTH pure dashed & mixed boundary!)
        for i in 0..5_000u64 {
            let mut sc = EvalScore {
                score_id: format!("d_{i:06}"),
                trace_id: TraceId::ZERO,
                span_id: None,
                name: eval_names[(i as usize) % eval_names.len()].to_string(),
                value_num: if i % 100 == 0 {
                    Some(f64::NAN)
                } else {
                    Some(((i % 100) as f64) / 100.0)
                },
                value_bool: Some(i % 2 == 0),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v2".into(),
                rationale: format!(
                    "{{\"project_id\":\"proj_c5\",\"custom_eval_config_id\":\"cfg_{}\"}}",
                    i % 2
                ),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: base_ts + i * 1_000,
                version_ns: base_ts + i * 1_000,
            };
            sc.set_raw_ids(Some(dashed_uuid), None);
            lsm.put_score(&sc).unwrap();
        }
        // 500 canonical 32-char hex scores (no raw_trace_id) in the same SST!
        for i in 0..500u64 {
            let mut sc = EvalScore {
                score_id: format!("h_{i:06}"),
                trace_id: TraceId::ZERO,
                span_id: None,
                name: eval_names[(i as usize) % eval_names.len()].to_string(),
                value_num: Some(0.5),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: "v2".into(),
                rationale: "{\"project_id\":\"proj_hex\"}".into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: base_ts + i * 1_000,
                version_ns: base_ts + i * 1_000,
            };
            sc.set_raw_ids(Some(hex_only_uuid), None);
            lsm.put_score(&sc).unwrap();
        }
        lsm.compact_all().unwrap();
        assert!(lsm.has_scol_index());

        // 1. Dashed-UUID query MUST hit 0xB4 SCOL (`scol_can_answer_sst == true`)!
        let f_dashed = EvalScoreFilter::default().with_trace_id_str(dashed_uuid);
        assert!(f_dashed.raw_trace_id.is_some());
        assert!(
            lsm.ssts
                .iter()
                .all(|sst| scol_can_answer_sst(sst, &f_dashed)),
            "dashed-UUID C5 filter MUST be eligible for 0xB4 SCOL!"
        );
        let mut scol_res = lsm
            .aggregate_scores_filtered(&f_dashed, EvalScoreGroupBy::Name)
            .unwrap();
        scol_res.sort_by(|a, b| a.group_key.cmp(&b.group_key));

        // Compare bit-for-bit against row-oriented `query_scores_by_trace_cold`!
        let cold_scores = lsm.query_scores_by_trace_cold(&f_dashed).unwrap();
        let mut ref_acc = ScoreAggAccumulator::new(EvalScoreGroupBy::Name);
        for sc in &cold_scores {
            ref_acc.add_score(sc);
        }
        let mut ref_res = ref_acc.finalize();
        ref_res.sort_by(|a, b| a.group_key.cmp(&b.group_key));
        assert_eq!(scol_res.len(), 4);
        assert_eq!(scol_res.len(), ref_res.len());
        for (a, b) in scol_res.iter().zip(ref_res.iter()) {
            assert_eq!(a.group_key, b.group_key);
            assert_eq!(a.group_hour_ns, b.group_hour_ns);
            assert_eq!(a.count, b.count);
            assert_eq!(a.value_num_count, b.value_num_count);
            assert!((a.value_num_sum - b.value_num_sum).abs() < 1e-9);
            assert!((a.value_num_sum_sq - b.value_num_sum_sq).abs() < 1e-9);
            assert_eq!(a.value_num_min, b.value_num_min);
            assert_eq!(a.value_num_max, b.value_num_max);
            assert_eq!(a.pass_count, b.pass_count);
            assert_eq!(a.fail_count, b.fail_count);
        }
        assert_eq!(scol_res.iter().map(|g| g.count).sum::<u64>(), 5_000);

        // 2. Querying the hex-ingested trace WITH dashed UUID must return 0 rows (matching raw filter!)
        let f_hex_as_dashed = EvalScoreFilter::default().with_trace_id_str(hex_only_dashed_form);
        assert!(
            lsm.ssts
                .iter()
                .all(|sst| scol_can_answer_sst(sst, &f_hex_as_dashed))
        );
        let hex_as_dashed_res = lsm
            .aggregate_scores_filtered(&f_hex_as_dashed, EvalScoreGroupBy::None)
            .unwrap();
        assert_eq!(hex_as_dashed_res.len(), 1);
        assert_eq!(hex_as_dashed_res[0].count, 0);
        assert!(
            lsm.aggregate_scores_filtered(&f_hex_as_dashed, EvalScoreGroupBy::Name)
                .unwrap()
                .is_empty()
        );

        // 3. Querying the hex-ingested trace WITH 32-char hex returns all 500 scores via SCOL!
        let f_hex = EvalScoreFilter::default().with_trace_id_str(hex_only_uuid);
        let hex_res = lsm
            .aggregate_scores_filtered(&f_hex, EvalScoreGroupBy::None)
            .unwrap();
        assert_eq!(hex_res.len(), 1);
        assert_eq!(hex_res[0].count, 500);

        // 4. Add a custom non-canonical raw_trace_id -> SCOL safely falls back with exact parity!
        for i in 0..10u64 {
            let mut sc = EvalScore {
                score_id: format!("c_{i:06}"),
                trace_id: TraceId::ZERO,
                span_id: None,
                name: "faithfulness".into(),
                value_num: Some(0.8),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::Human,
                evaluator_version: "v2".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: base_ts + i,
                version_ns: base_ts + i,
            };
            sc.set_raw_ids(Some(custom_raw_tid), None);
            lsm.put_score(&sc).unwrap();
        }
        lsm.compact_all().unwrap();
        let f_custom = EvalScoreFilter::default().with_trace_id_str(custom_raw_tid);
        assert!(
            lsm.ssts
                .iter()
                .any(|sst| !scol_can_answer_sst(sst, &f_custom)),
            "custom non-canonical raw_trace_id must fall back safely"
        );
        let custom_res = lsm
            .aggregate_scores_filtered(&f_custom, EvalScoreGroupBy::None)
            .unwrap();
        assert_eq!(custom_res.len(), 1);
        assert_eq!(custom_res[0].count, 10);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_scol_corrupt_oob_and_short_remote_return_corruption_no_panic() {
        struct ShortReadStore(Vec<u8>);
        impl ObjectStore for ShortReadStore {
            fn put(&self, _key: &str, _data: &[u8]) -> Result<()> {
                Ok(())
            }
            fn put_if_none_match(&self, _key: &str, _data: &[u8]) -> Result<bool> {
                Ok(true)
            }
            fn get(&self, _key: &str) -> Result<Vec<u8>> {
                Ok(self.0.clone())
            }
            fn get_range(&self, _key: &str, _start: u64, _end_inclusive: u64) -> Result<Vec<u8>> {
                Ok(self.0.clone())
            }
            fn exists(&self, _key: &str) -> Result<bool> {
                Ok(true)
            }
            fn delete(&self, _key: &str) -> Result<()> {
                Ok(())
            }
            fn list(&self, _prefix: &str) -> Result<Vec<String>> {
                Ok(Vec::new())
            }
        }

        let make_sst_with_raw_granule =
            |raw_granule: &[u8], rel_offset: u64, byte_len: u32, file_size: u64, flags: u8| {
                let comp = lz4::compress(raw_granule);
                let store: Arc<dyn ObjectStore> = Arc::new(ShortReadStore(comp.clone()));
                let actual_len = if byte_len == u32::MAX {
                    comp.len() as u32
                } else {
                    byte_len
                };
                SstMeta {
                    id: 1,
                    level: 1,
                    path: PathBuf::from("/nonexistent_scol_test.tsst"),
                    min_key: "1:".into(),
                    max_key: "1:~".into(),
                    _entry_count: 1,
                    has_non_score_deletes: false,
                    bloom: BloomFilter::with_capacity(16, 10),
                    data_base_offset: 0,
                    file_size_bytes: file_size.max(actual_len as u64),
                    blocks: Vec::new(),
                    remote_key: Some("k".into()),
                    remote_store: Some(store),
                    score_zm: None,
                    score_rollup: None,
                    scol_granules: vec![ScolGranuleMeta {
                        min_tid: TraceId([0u8; 16]),
                        max_tid: TraceId([0xFFu8; 16]),
                        min_created_ns: 0,
                        max_created_ns: u64::MAX,
                        row_count: 2,
                        rel_offset,
                        byte_len: actual_len,
                        flags,
                    }],
                    scol_tid_sorted: true,
                }
            };

        let run_case = |sst: &SstMeta, filter: &EvalScoreFilter, gb: EvalScoreGroupBy| {
            let mut acc = ScoreAggAccumulator::new(gb);
            aggregate_sst_from_scol(sst, filter, None, &mut acc)
        };

        // 1. byte_len == 0 -> Corruption (no underflow!)
        let sst_zero = make_sst_with_raw_granule(&[0], 0, 0, 100, 0);
        assert!(matches!(
            run_case(&sst_zero, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));

        // 2. byte_len > 16 MiB -> Corruption (no 4 GiB alloc!)
        let sst_huge = make_sst_with_raw_granule(&[0], 0, 32 * 1024 * 1024, 64 * 1024 * 1024, 0);
        assert!(matches!(
            run_case(&sst_huge, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));

        // 3. data_base_offset + rel_offset overflow -> Corruption!
        let sst_ovf = make_sst_with_raw_granule(&[0], u64::MAX - 2, 10, u64::MAX, 0);
        assert!(matches!(
            run_case(&sst_ovf, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));

        // 4. Remote short read (get_range returns fewer bytes than byte_len) -> Corruption!
        let sst_short = make_sst_with_raw_granule(&[1, 0, 1], 0, 1024, 2048, 0);
        assert!(matches!(
            run_case(&sst_short, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));

        // 5. Uncapped n > 65_536 -> Corruption!
        let mut bad_n = Vec::new();
        varint::encode_u64(100_000, &mut bad_n);
        bad_n.push(0);
        let sst_n = make_sst_with_raw_granule(&bad_n, 0, u32::MAX, 1024, 0);
        assert!(matches!(
            run_case(&sst_n, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));

        // 6. num_runs > n -> Corruption!
        let mut bad_runs = Vec::new();
        varint::encode_u64(2, &mut bad_runs);
        bad_runs.push(0);
        varint::encode_u64(99, &mut bad_runs);
        let sst_runs = make_sst_with_raw_granule(&bad_runs, 0, u32::MAX, 1024, 0);
        assert!(matches!(
            run_case(&sst_runs, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));

        // 7. OOB dict id (`name_id >= name_dict.len()`) -> Corruption!
        let mut bad_dict = Vec::new();
        varint::encode_u64(1, &mut bad_dict);
        bad_dict.push(0);
        varint::encode_u64(1, &mut bad_dict);
        bad_dict.extend_from_slice(&[1u8; 16]);
        varint::encode_u64(1, &mut bad_dict);
        varint::encode_u64(1, &mut bad_dict); // dict len = 1
        varint::encode_u64(1, &mut bad_dict);
        bad_dict.push(b'a');
        bad_dict.push(1); // u8 mode
        bad_dict.push(7); // OOB id 7 >= 1!
        let sst_dict = make_sst_with_raw_granule(&bad_dict, 0, u32::MAX, 1024, 0);
        assert!(matches!(
            run_case(&sst_dict, &EvalScoreFilter::default(), EvalScoreGroupBy::Name),
            Err(DbError::Corruption(_))
        ));

        // 8. OOB `vc >= num_valid_vals` (val_bitmap has 2 bits set, num_valid_vals = 1) -> Corruption!
        let mut bad_vc = Vec::new();
        varint::encode_u64(2, &mut bad_vc);
        bad_vc.push(0);
        varint::encode_u64(1, &mut bad_vc);
        bad_vc.extend_from_slice(&[1u8; 16]);
        varint::encode_u64(2, &mut bad_vc);
        encode_scol_dict_u16(&[0, 0], &["m".into()], &mut bad_vc);
        bad_vc.push(0b11); // 2 bits set
        varint::encode_u64(1, &mut bad_vc); // only 1 valid f64!
        bad_vc.extend_from_slice(&1.0f64.to_le_bytes());
        bad_vc.push(0); // pass_packed
        let sst_vc = make_sst_with_raw_granule(&bad_vc, 0, u32::MAX, 1024, 0);
        assert!(matches!(
            run_case(&sst_vc, &EvalScoreFilter::default(), EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));
        assert!(matches!(
            run_case(&sst_vc, &EvalScoreFilter::default(), EvalScoreGroupBy::Name),
            Err(DbError::Corruption(_))
        ));

        // 9. OOB `s_cursor >= nsids` (span_bitmap has 2 bits set, nsids = 1) -> Corruption!
        let mut bad_sid = Vec::new();
        varint::encode_u64(2, &mut bad_sid);
        bad_sid.push(SCOL_FLAG_HAS_SPAN_ID);
        varint::encode_u64(1, &mut bad_sid);
        bad_sid.extend_from_slice(&[1u8; 16]);
        varint::encode_u64(2, &mut bad_sid);
        encode_scol_dict_u16(&[0, 0], &["m".into()], &mut bad_sid);
        bad_sid.push(0); // val_bitmap
        varint::encode_u64(0, &mut bad_sid); // 0 valid vals
        bad_sid.push(0); // pass_packed
        varint::encode_u64(100, &mut bad_sid); // min_created_ns
        varint::encode_u64(0, &mut bad_sid);
        varint::encode_u64(0, &mut bad_sid);
        bad_sid.push(0b11); // 2 span bits set
        varint::encode_u64(1, &mut bad_sid); // only 1 span id!
        bad_sid.extend_from_slice(&[2u8; 8]);
        let sst_sid = make_sst_with_raw_granule(&bad_sid, 0, u32::MAX, 1024, SCOL_FLAG_HAS_SPAN_ID);
        let f_sid = EvalScoreFilter {
            span_id: Some(SpanId([2u8; 8])),
            ..Default::default()
        };
        assert!(matches!(
            run_case(&sst_sid, &f_sid, EvalScoreGroupBy::None),
            Err(DbError::Corruption(_))
        ));
    }

    #[test]
    fn test_scol_0xb4_dir_encrypted_under_kms_and_fails_closed_on_wrong_key() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_scol_kms_dir_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let kr1 = KeyRing::new(1, [0x42u8; 32]);
        let kr_wrong = KeyRing::new(1, [0x99u8; 32]);
        let tid = TraceId([0xDE; 16]);
        {
            let mut lsm = EvalLsmStore::open_with_keyring(&dir, 4 * 1024 * 1024, Some(kr1.clone()))
                .unwrap();
            let sc = EvalScore {
                score_id: "kms_s1".into(),
                trace_id: tid,
                span_id: None,
                name: "faithfulness".into(),
                value_num: Some(0.9),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v2".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_123_456_789,
                version_ns: 1_700_000_000_123_456_789,
            };
            lsm.put_score(&sc).unwrap();
            lsm.compact_all().unwrap();
            assert!(lsm.has_scol_index());
        }
        // Reopen with correct key succeeds and keeps SCOL active!
        let ok_lsm = EvalLsmStore::open_with_keyring(&dir, 4 * 1024 * 1024, Some(kr1)).unwrap();
        assert!(ok_lsm.has_scol_index());
        // Reopen with wrong key or no key MUST fail closed!
        assert!(EvalLsmStore::open_with_keyring(&dir, 4 * 1024 * 1024, Some(kr_wrong)).is_err());
        assert!(EvalLsmStore::open_with_keyring(&dir, 4 * 1024 * 1024, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    fn tra15_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("tra15-keyed-{tag}-{}", SpanId::new_random().to_hex()))
    }

    fn tra15_memory(id: &str, version: u64, content: &str) -> MemoryRecord {
        let raw = format!(
            r#"{{"memory_id":"{id}","user_id":"{id}","valid_from_ns":1,"recorded_ns":{version},"content":"{content}"}}"#
        );
        MemoryRecord::from_json(&json::parse(&raw).unwrap()).unwrap()
    }

    fn tra15_content(lsm: &EvalLsmStore, id: &str) -> Option<String> {
        lsm.get_memory(id).unwrap().map(|m| m.content)
    }

    fn tra15_chunks(lsm: &EvalLsmStore) -> Vec<String> {
        let mut chunks = Vec::new();
        lsm.stream_keyed_tables_chunks(64 * 1024, |chunk| {
            chunks.push(chunk);
            Ok(())
        })
        .unwrap();
        chunks
    }

    #[test]
    fn tra15_raft_store_keeps_deletes_through_full_compaction() {
        for retain in [false, true] {
            let dir = tra15_dir("compact");
            let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
            lsm.retain_raft_tombstones = retain;
            lsm.put_memory(&tra15_memory("a", 100, "removed")).unwrap();
            lsm.flush().unwrap();
            lsm.delete_memory("a", 200).unwrap();
            lsm.compact_all().unwrap();
            let rows = lsm.scan_keyed_snapshot_namespace(LsmNamespace::Memory).unwrap();
            let kept: Vec<_> = rows
                .iter()
                .map(|r| (r.key.as_str(), r.version_ns, r.payload.is_none()))
                .collect();
            if retain {
                assert_eq!(kept, vec![("a", 200, true)]);
            } else {
                assert!(kept.is_empty(), "{kept:?}");
            }
            drop(lsm);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Paged keyed snapshot reads list exactly what one whole-namespace read lists, across
    /// overlapping SSTs, the memtable and deletes, however small the pages are.
    #[test]
    fn keyed_snapshot_pages_match_the_whole_namespace() {
        let dir = tra15_dir("pages");
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        lsm.retain_raft_tombstones = true;
        let ids: Vec<String> = (0..12).map(|i| format!("m{i:02}")).collect();
        for id in &ids {
            lsm.put_memory(&tra15_memory(id, 100, "first")).unwrap();
        }
        lsm.flush().unwrap();
        for id in &ids[2..5] {
            lsm.put_memory(&tra15_memory(id, 200, "second")).unwrap();
        }
        lsm.delete_memory("m05", 300).unwrap();
        lsm.flush().unwrap();
        lsm.put_memory(&tra15_memory("m00", 400, "third")).unwrap();
        lsm.put_memory(&tra15_memory("m12", 400, "new")).unwrap();
        lsm.delete_memory("m01", 500).unwrap();
        // An older revision written last must still lose to the newer one in an SST.
        lsm.put_memory(&tra15_memory("m03", 150, "stale")).unwrap();

        let whole: Vec<(String, u64, Option<Vec<u8>>)> = lsm
            .scan_keyed_snapshot_namespace(LsmNamespace::Memory)
            .unwrap()
            .into_iter()
            .map(|r| (r.key, r.version_ns, r.payload))
            .collect();
        assert_eq!(whole.len(), 13);
        for (max_keys, max_bytes) in [(1, 1), (3, 1), (3, usize::MAX), (5, 64), (100, usize::MAX)] {
            let mut paged = Vec::new();
            let mut cursor: Option<String> = None;
            let mut pages = 0usize;
            loop {
                let (rows, next) = lsm
                    .scan_keyed_snapshot_namespace_page(
                        LsmNamespace::Memory,
                        cursor.as_deref(),
                        max_keys,
                        max_bytes,
                    )
                    .unwrap();
                assert!(rows.len() <= max_keys, "page of {} rows above {max_keys}", rows.len());
                pages += 1;
                assert!(pages <= 100, "paging does not advance");
                paged.extend(rows.into_iter().map(|r| (r.key, r.version_ns, r.payload)));
                match next {
                    Some(next) => {
                        assert!(cursor.as_deref().is_none_or(|c| next.as_str() > c));
                        cursor = Some(next);
                    }
                    None => break,
                }
            }
            assert_eq!(paged, whole, "pages of {max_keys} keys / {max_bytes} bytes");
            if max_keys < whole.len() {
                assert!(pages > 1, "{max_keys}-key pages must split 13 keys");
            }
        }
        drop(lsm);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra15_keyed_snapshot_replays_deletes_and_versions() {
        let leader_dir = tra15_dir("leader");
        let follower_dir = tra15_dir("follower");
        let fresh_dir = tra15_dir("fresh");
        let mut leader = EvalLsmStore::open(&leader_dir, 64 * 1024).unwrap();
        leader.retain_raft_tombstones = true;
        let mut follower = EvalLsmStore::open(&follower_dir, 64 * 1024).unwrap();
        for lsm in [&mut leader, &mut follower] {
            lsm.put_memory(&tra15_memory("a", 100, "removed")).unwrap();
            lsm.put_memory(&tra15_memory("b", 100, "original")).unwrap();
        }
        // The follower misses this delete, then the leader compacts every file.
        leader.delete_memory("a", 150).unwrap();
        leader.compact_all().unwrap();

        let chunks = tra15_chunks(&leader);
        assert_eq!(chunks.len(), 1);
        let parsed = json::parse(&chunks[0]).unwrap();
        let items = parsed.as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].to_canonical_string(), r#"[7,"a",null]"#);
        assert_eq!(
            items[2].to_canonical_string(),
            r#"{"keyed_versions_ns":["150","100"]}"#
        );
        // An older decoder skips any item that is not a three-field array.
        assert!(items[1].as_array().is_some_and(|row| row.len() == 3));
        assert!(items[2].as_array().is_none());

        for chunk in &chunks {
            follower.import_snapshot_keys(chunk, None).unwrap();
        }
        assert_eq!(tra15_content(&follower, "a"), None);
        assert_eq!(tra15_content(&follower, "b").as_deref(), Some("original"));
        // A correction stamped before the install clock wins, and an older write loses.
        follower.put_memory(&tra15_memory("b", 101, "corrected")).unwrap();
        follower.put_memory(&tra15_memory("b", 99, "stale")).unwrap();
        assert_eq!(tra15_content(&follower, "b").as_deref(), Some("corrected"));

        // The unversioned export still imports its live rows.
        let mut fresh = EvalLsmStore::open(&fresh_dir, 64 * 1024).unwrap();
        fresh
            .import_keyed_tables_json(&leader.export_keyed_tables_json().unwrap().unwrap())
            .unwrap();
        assert_eq!(tra15_content(&fresh, "a"), None);
        assert_eq!(tra15_content(&fresh, "b").as_deref(), Some("original"));

        drop((leader, follower, fresh));
        for dir in [leader_dir, follower_dir, fresh_dir] {
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn tra15_keyed_snapshot_replaces_newer_local_revision() {
        let leader_dir = tra15_dir("clock-leader");
        let follower_dir = tra15_dir("clock-follower");
        let mut leader = EvalLsmStore::open(&leader_dir, 64 * 1024).unwrap();
        let mut follower = EvalLsmStore::open(&follower_dir, 64 * 1024).unwrap();
        let ns = LsmNamespace::MediaAsset;
        leader.put_raw(ns, "kept", 300, b"leader".to_vec()).unwrap();
        leader.put_raw(ns, "gone", 300, b"x".to_vec()).unwrap();
        leader.delete_raw(ns, "gone", 310).unwrap();
        // This replica's clock stamped the same keys later than the leader's clock.
        follower.put_raw(ns, "kept", 500, b"follower".to_vec()).unwrap();
        follower.put_raw(ns, "gone", 900, b"x".to_vec()).unwrap();
        follower.flush().unwrap();

        for chunk in tra15_chunks(&leader) {
            follower.import_snapshot_keys(&chunk, None).unwrap();
        }
        assert_eq!(follower.get_exact(ns, "kept").unwrap(), Some(b"leader".to_vec()));
        assert_eq!(follower.get_exact(ns, "gone").unwrap(), None);

        drop((leader, follower));
        for dir in [leader_dir, follower_dir] {
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn shared_store_keyed_snapshot_scopes_rows_by_shard_and_preserves_single_group_deletes() {
        let mk_dir = |tag: &str| {
            std::env::temp_dir().join(format!(
                "eval-lsm-shard-scope-{tag}-{}",
                SpanId::new_random().to_hex()
            ))
        };
        let mk_mem = |id: &str, version: u64, content: &str| {
            let raw = format!(
                r#"{{"memory_id":"{id}","user_id":"{id}","valid_from_ns":1,"recorded_ns":{version},"content":"{content}"}}"#
            );
            MemoryRecord::from_json(&json::parse(&raw).unwrap()).unwrap()
        };
        let mem_content = |lsm: &EvalLsmStore, id: &str| -> Option<String> {
            lsm.get_memory(id).unwrap().map(|m| m.content)
        };
        let stream_for_shard = |lsm: &EvalLsmStore, shard_id: u32| -> Vec<String> {
            let mut chunks = Vec::new();
            let include_owned = lsm.is_shared_raft_store();
            EvalLsmStore::stream_keyed_snapshot_namespaces(
                64 * 1024,
                include_owned,
                |ns, cursor| {
                    lsm.scan_keyed_snapshot_namespace_page_for_shard(
                        Some(shard_id),
                        ns,
                        cursor,
                        KEYED_SNAPSHOT_PAGE_KEYS,
                        KEYED_SNAPSHOT_PAGE_SOURCE_BYTES,
                    )
                },
                |chunk| {
                    chunks.push(chunk);
                    Ok(())
                },
            )
            .unwrap();
            chunks
        };

        let leader_dir = mk_dir("shared-leader");
        let follower_dir = mk_dir("shared-follower");
        let single_dir = mk_dir("single-follower");

        let mut leader = EvalLsmStore::open(&leader_dir, 64 * 1024).unwrap();
        leader.register_raft_shard(0, &HashSet::new(), true).unwrap();
        leader.register_raft_shard(1, &HashSet::new(), true).unwrap();
        let mut follower = EvalLsmStore::open(&follower_dir, 64 * 1024).unwrap();
        follower.register_raft_shard(0, &HashSet::new(), true).unwrap();
        follower.register_raft_shard(1, &HashSet::new(), true).unwrap();

        // Shard-0 Raft-owned keys on both leader (stale v1 + a leader-deleted tombstone) and
        // follower (newer v2 / delete / recreate).
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 1, || {
            leader.put_memory(&mk_mem("s0_upd", 100, "v1")).unwrap();
            leader.put_memory(&mk_mem("s0_del", 100, "alive")).unwrap();
            leader.put_memory(&mk_mem("s0_rec", 100, "old")).unwrap();
            leader.put_memory(&mk_mem("s0_tomb", 100, "gone")).unwrap();
            leader.delete_memory("s0_tomb", 150).unwrap();
            follower.put_memory(&mk_mem("s0_upd", 200, "v2")).unwrap();
            follower.put_memory(&mk_mem("s0_del", 100, "alive")).unwrap();
            follower.delete_memory("s0_del", 200).unwrap();
            follower.put_memory(&mk_mem("s0_rec", 100, "old")).unwrap();
            follower.delete_memory("s0_rec", 200).unwrap();
            follower.put_memory(&mk_mem("s0_rec", 300, "recreated")).unwrap();
        });

        // Shard-1 Raft-owned keys: positive control live row + shard-1 delete overriding higher
        // follower clock skew.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(1, 1, || {
            leader.put_memory(&mk_mem("s1_live", 100, "from_s1")).unwrap();
            leader.put_memory(&mk_mem("s1_gone", 100, "x")).unwrap();
            leader.delete_memory("s1_gone", 150).unwrap();
            follower.put_memory(&mk_mem("s1_gone", 900, "skewed")).unwrap();
        });

        // Unowned direct writes: newer/deleted/recreated local rows stay untouched, while a
        // missing control key still installs.
        leader.put_memory(&mk_mem("direct_upd", 100, "v1")).unwrap();
        leader.put_memory(&mk_mem("direct_del", 100, "alive")).unwrap();
        leader.put_memory(&mk_mem("direct_rec", 100, "old")).unwrap();
        leader.put_memory(&mk_mem("direct_ctrl", 100, "ctrl")).unwrap();
        follower.put_memory(&mk_mem("direct_upd", 200, "v2")).unwrap();
        follower.put_memory(&mk_mem("direct_del", 100, "alive")).unwrap();
        follower.delete_memory("direct_del", 200).unwrap();
        follower.put_memory(&mk_mem("direct_rec", 100, "old")).unwrap();
        follower.delete_memory("direct_rec", 200).unwrap();
        follower.put_memory(&mk_mem("direct_rec", 300, "recreated")).unwrap();

        let shard1_chunks = stream_for_shard(&leader, 1);
        assert_eq!(shard1_chunks.len(), 1);
        // Shard 1's snapshot must not export shard 0's owned rows as data entries, while listing
        // omitted live overlay keys in `keyed_omitted_keys` for install-time purge protection.
        let parsed_chunk = json::parse(&shard1_chunks[0]).unwrap();
        let arr = parsed_chunk.as_array().unwrap();
        let (chunk_rows, chunk_tail) = (&arr[..arr.len() - 1], &arr[arr.len() - 1]);
        let row_keys: HashSet<&str> = chunk_rows
            .iter()
            .filter_map(|r| r.as_array().and_then(|p| p.get(1)).and_then(JsonValue::as_str))
            .collect();
        assert!(!row_keys.contains("s0_upd"));
        assert!(!row_keys.contains("s0_del"));
        assert!(!row_keys.contains("s0_rec"));
        assert!(chunk_tail.get(KEYED_SHARD_OWNED_FIELD).is_some());
        let omitted: HashSet<&str> = chunk_tail
            .get(KEYED_OMITTED_KEYS_FIELD)
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        assert!(omitted.contains("7:s0_upd"));
        assert!(omitted.contains("7:s0_del"));
        assert!(omitted.contains("7:s0_rec"));
        assert!(!omitted.contains("7:s0_tomb"));

        let mut imported_owned = HashSet::new();
        for chunk in &shard1_chunks {
            let out = follower
                .import_snapshot_keys_for_shard(chunk, Some(1), None)
                .unwrap();
            assert!(out.has_explicit_ownership);
            imported_owned.extend(out.owned_keys);
        }
        assert!(imported_owned.contains(&EvalLsmStore::composite_key(LsmNamespace::Memory, "s1_live")));
        assert!(imported_owned.contains(&EvalLsmStore::composite_key(LsmNamespace::Memory, "s1_gone")));
        assert!(!imported_owned.contains(&EvalLsmStore::composite_key(LsmNamespace::Memory, "direct_ctrl")));

        assert_eq!(mem_content(&follower, "s1_live").as_deref(), Some("from_s1"));
        assert_eq!(mem_content(&follower, "s1_gone"), None);
        assert_eq!(mem_content(&follower, "direct_ctrl").as_deref(), Some("ctrl"));
        assert_eq!(mem_content(&follower, "s0_upd").as_deref(), Some("v2"));
        assert_eq!(mem_content(&follower, "s0_del"), None);
        assert_eq!(mem_content(&follower, "s0_rec").as_deref(), Some("recreated"));
        assert_eq!(mem_content(&follower, "direct_upd").as_deref(), Some("v2"));
        assert_eq!(mem_content(&follower, "direct_del"), None);
        assert_eq!(mem_content(&follower, "direct_rec").as_deref(), Some("recreated"));

        // Even an unfiltered legacy v3 chunk (no `keyed_shard_owned`) must not overwrite shard 0's
        // owned rows or newer unowned rows on a shared store.
        let legacy_unfiltered = tra15_chunks(&leader);
        assert!(legacy_unfiltered.iter().any(|c| c.contains("s0_upd")));
        for chunk in &legacy_unfiltered {
            let out = follower
                .import_snapshot_keys_for_shard(chunk, Some(1), None)
                .unwrap();
            assert!(!out.has_explicit_ownership);
        }
        assert_eq!(mem_content(&follower, "s0_upd").as_deref(), Some("v2"));
        assert_eq!(mem_content(&follower, "s0_del"), None);
        assert_eq!(mem_content(&follower, "s0_rec").as_deref(), Some("recreated"));
        assert_eq!(mem_content(&follower, "direct_upd").as_deref(), Some("v2"));
        assert_eq!(mem_content(&follower, "direct_del"), None);
        assert_eq!(mem_content(&follower, "direct_rec").as_deref(), Some("recreated"));

        // Single-group store keeps exact version-3 authoritative delete semantics and trailer shape,
        // including when installing a chunk exported by a shared-DB leader with `keyed_shard_owned = false`.
        let mut single = EvalLsmStore::open(&single_dir, 64 * 1024).unwrap();
        single.register_raft_shard(0, &HashSet::new(), false).unwrap();
        single.put_memory(&mk_mem("s1_gone", 900, "local_newer")).unwrap();
        single.put_memory(&mk_mem("direct_upd", 900, "local_newer")).unwrap();
        for chunk in &shard1_chunks {
            single
                .import_snapshot_keys_for_shard(chunk, Some(0), None)
                .unwrap();
        }
        assert_eq!(mem_content(&single, "s1_gone"), None);
        assert_eq!(
            mem_content(&single, "direct_upd").as_deref(),
            Some("v1"),
            "single-group follower must stay leader-authoritative even on unowned rows from a shared leader"
        );
        let single_out = stream_for_shard(&single, 0);
        assert!(single_out.iter().all(|c| !c.contains(KEYED_SHARD_OWNED_FIELD)));

        // Reopening a shared store restores `is_shared_raft_store() == true` from `LSM_MANIFEST`
        // (including strict `checksum_blake3=` validation) before any second shard opens, and
        // `unregister_raft_shard` clears it cleanly.
        drop(leader);
        let manifest_text = fs::read_to_string(leader_dir.join("LSM_MANIFEST")).unwrap();
        assert!(
            manifest_text.contains("shared_raft_store=1"),
            "LSM_MANIFEST must persist shared_raft_store=1"
        );
        assert!(
            manifest_text.contains("checksum_blake3="),
            "LSM_MANIFEST must carry strict checksum alongside shared_raft_store=1"
        );
        let parsed_manifest = parse_lsm_manifest_strict(&manifest_text).unwrap();
        assert!(parsed_manifest.shared_raft_store);
        assert!(parsed_manifest.has_valid_checksum);
        let mut reopened = EvalLsmStore::open(&leader_dir, 64 * 1024).unwrap();
        assert!(reopened.is_shared_raft_store());
        reopened.register_raft_shard(0, &HashSet::new(), false).unwrap();
        assert!(reopened.is_shared_raft_store());
        reopened.register_raft_shard(1, &HashSet::new(), false).unwrap();
        // Verify pre-delete blob planning skips tombstones owned exclusively by another shard.
        let unowned_delete_chunk = r#"[[10,"other_asset",null],{"keyed_versions_ns":["999"],"keyed_shard_owned":[false]}]"#;
        reopened.replace_raft_shard_keys(0, &HashSet::from(["10:other_asset".to_string()]));
        let parsed_del = EvalLsmStore::parse_snapshot_keys(unowned_delete_chunk).unwrap();
        assert!(
            reopened
                .snapshot_deleted_keys_for_shard(&parsed_del, Some(1))
                .unwrap()
                .is_empty(),
            "shard 1 must not plan pre-delete blob revocation for a key owned by shard 0"
        );
        reopened.unregister_raft_shard(1).unwrap();
        assert!(!reopened.is_shared_raft_store());

        drop((reopened, follower, single));
        for dir in [leader_dir, follower_dir, single_dir] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    fn zm_score(
        id: &str,
        tid: TraceId,
        source: ScoreSource,
        annotator: &str,
        created_ns: u64,
        version_ns: u64,
    ) -> EvalScore {
        EvalScore {
            score_id: id.into(),
            trace_id: tid,
            span_id: None,
            name: "quality".into(),
            value_num: Some(0.5),
            value_bool: None,
            value_cat: None,
            source,
            evaluator_version: annotator.into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns,
            version_ns,
        }
    }

    fn zm_entry(sc: &EvalScore) -> (String, LsmEntry) {
        (
            EvalLsmStore::composite_key(LsmNamespace::Score, &sc.lsm_key()),
            LsmEntry {
                version_ns: sc.version_ns,
                deleted: false,
                payload: sc.encode_bin(),
            },
        )
    }

    fn zm_filter(
        experiment: Option<&str>,
        source: Option<ScoreSource>,
        annotator: Option<&str>,
    ) -> EvalScoreFilter {
        EvalScoreFilter {
            experiment_id: experiment.map(String::from),
            source,
            annotator: annotator.map(String::from),
            ..Default::default()
        }
    }

    fn rollup_raw(encoded: &[u8]) -> Vec<u8> {
        let raw_len = u32::from_le_bytes(encoded[0..4].try_into().unwrap()) as usize;
        crate::codec::compress::zstd_decompress_bounded(&encoded[4..], raw_len).unwrap()
    }

    fn rollup_from_raw(raw: &[u8]) -> Vec<u8> {
        let mut out = (raw.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&zstd::bulk::compress(raw, 3).unwrap());
        out
    }

    /// The rollup tail carries experiment, source and annotator memberships, so a remote SST
    /// (whose zone map comes from the rollup alone) can be skipped on them. The tailed encoding
    /// starts with the exact legacy bytes, which a reader from before the tail decodes as before.
    #[test]
    fn score_rollup_tail_prunes_remote_ssts_and_keeps_the_legacy_prefix() {
        let tid = TraceId([3u8; 16]);
        let mut with_exp = zm_score("r1", tid, ScoreSource::Human, "alice", 10, 10);
        with_exp.experiment_id = "exp_a".into();
        let auto = zm_score("r2", tid, ScoreSource::LlmJudge, "judge", 20, 20);
        let owned: Vec<(String, LsmEntry)> = [&with_exp, &auto].into_iter().map(zm_entry).collect();
        let entries: Vec<(&String, &LsmEntry)> = owned.iter().map(|(k, e)| (k, e)).collect();
        let rollup = build_score_rollup_from_entries(&entries);
        let encoded = encode_score_rollup(&rollup).unwrap();
        let zm = decode_score_rollup(&encoded)
            .unwrap()
            .to_remote_zonemap()
            .expect("remote zone map");
        assert!(zm.has_experiment_zm && zm.has_any_experiment);
        assert!(zm.may_match(&zm_filter(Some("exp_a"), None, None), true));
        assert!(!zm.may_match(&zm_filter(Some("exp_other"), None, None), true));
        assert!(zm.may_match(&zm_filter(None, Some(ScoreSource::Human), None), true));
        assert!(!zm.may_match(&zm_filter(None, Some(ScoreSource::Guardrail), None), true));
        assert!(zm.may_match(&zm_filter(None, None, Some("alice")), true));
        assert!(!zm.may_match(&zm_filter(None, None, Some("carol")), true));
        // Overlapping SSTs never prune on secondary dimensions.
        let none_match = zm_filter(Some("exp_other"), Some(ScoreSource::Guardrail), Some("carol"));
        assert!(zm.may_match(&none_match, false));

        // No experiment at all: `require_experiment_id` prunes the SST.
        let plain_owned = [zm_entry(&auto)];
        let plain_entries: Vec<(&String, &LsmEntry)> =
            plain_owned.iter().map(|(k, e)| (k, e)).collect();
        let plain = decode_score_rollup(&encode_score_rollup(&build_score_rollup_from_entries(
            &plain_entries,
        ))
        .unwrap())
        .unwrap()
        .to_remote_zonemap()
        .unwrap();
        let require_exp = EvalScoreFilter {
            require_experiment_id: true,
            ..Default::default()
        };
        assert!(!plain.may_match(&require_exp, true));

        // Without tail fields the encoder writes the legacy bytes, and the tailed bytes start
        // with them.
        let legacy = SstScoreRollup {
            experiment_ids: None,
            has_any_experiment: false,
            sources: None,
            annotators: None,
            ..rollup.clone()
        };
        let legacy_raw = rollup_raw(&encode_score_rollup(&legacy).unwrap());
        let tailed_raw = rollup_raw(&encoded);
        assert!(tailed_raw.len() > legacy_raw.len());
        assert_eq!(&tailed_raw[..legacy_raw.len()], &legacy_raw[..]);

        // A file written before the tail stays unprunable on the tail dimensions.
        let old = decode_score_rollup(&rollup_from_raw(&legacy_raw)).unwrap();
        assert_eq!(old.score_count, rollup.score_count);
        assert!(old.experiment_ids.is_none() && old.sources.is_none() && old.annotators.is_none());
        let old_zm = old.to_remote_zonemap().unwrap();
        assert!(!old_zm.has_experiment_zm);
        assert!(old_zm.may_match(&none_match, true));

        // A malformed tail drops only the tail fields; unknown tail sections are skipped.
        let mut bad = legacy_raw.clone();
        bad.extend_from_slice(&[ROLLUP_TAIL_SOURCES, 5, 1]);
        let bad_rollup = decode_score_rollup(&rollup_from_raw(&bad)).unwrap();
        assert_eq!(bad_rollup.score_count, rollup.score_count);
        assert!(bad_rollup.sources.is_none());
        let mut future = legacy_raw.clone();
        future.extend_from_slice(&[0x7F, 2, 0xAA, 0xBB, ROLLUP_TAIL_SOURCES, 1, 0b1]);
        let future_rollup = decode_score_rollup(&rollup_from_raw(&future)).unwrap();
        assert_eq!(future_rollup.sources, Some(0b1));

        // A live score whose payload cannot be decoded leaves no membership to advertise.
        let mut corrupt = owned.clone();
        corrupt[0].1.payload = vec![0xFF; 3];
        let corrupt_entries: Vec<(&String, &LsmEntry)> =
            corrupt.iter().map(|(k, e)| (k, e)).collect();
        let partial = build_score_rollup_from_entries(&corrupt_entries);
        assert!(partial.experiment_ids.is_none());
        assert!(partial.sources.is_none() && partial.annotators.is_none());
    }

    /// Score rollup as the previous release's decoder returns it.
    struct PreviousReleaseRollup {
        score_count: u32,
        has_tombstones: bool,
        min_created_ns: u64,
        max_created_ns: u64,
        total: AggSlot,
        by_project_name: Option<Vec<(Option<String>, String, AggSlot)>>,
        by_config: Option<Vec<(Option<String>, AggSlot)>>,
        by_hour: Option<Vec<(u64, AggSlot)>>,
    }

    // Frozen copy of the previous release's score rollup decoder and its helpers, with that
    // release's group limits. It stands for binaries already deployed: do not change it when the
    // current decoder changes.
    const PREVIOUS_RELEASE_MAX_ROLLUP_PROJECT_NAME_GROUPS: usize = 8_192;
    const PREVIOUS_RELEASE_MAX_ROLLUP_DIM_GROUPS: usize = 2_048;

    fn previous_release_decode_agg_slot(buf: &[u8], pos: &mut usize) -> Result<AggSlot> {
        let count = varint::decode_u64(buf, pos)?;
        let value_num_count = varint::decode_u64(buf, pos)?;
        if *pos + 32 > buf.len() {
            return Err(DbError::Corruption("truncated AggSlot floats in .tsst rollup".into()));
        }
        let value_num_sum = f64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
        let value_num_sum_sq = f64::from_le_bytes(buf[*pos + 8..*pos + 16].try_into().unwrap());
        let value_num_min = f64::from_le_bytes(buf[*pos + 16..*pos + 24].try_into().unwrap());
        let value_num_max = f64::from_le_bytes(buf[*pos + 24..*pos + 32].try_into().unwrap());
        *pos += 32;
        let pass_count = varint::decode_u64(buf, pos)?;
        let fail_count = varint::decode_u64(buf, pos)?;
        Ok(AggSlot {
            count,
            value_num_count,
            value_num_sum,
            value_num_sum_sq,
            value_num_min,
            value_num_max,
            pass_count,
            fail_count,
        })
    }

    fn previous_release_decode_opt_str(buf: &[u8], pos: &mut usize) -> Result<Option<String>> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated opt str flag in .tsst rollup".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        if tag == 0 {
            return Ok(None);
        }
        let len = varint::decode_u64(buf, pos)? as usize;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| DbError::Corruption("opt str len overflow in .tsst rollup".into()))?;
        if end > buf.len() {
            return Err(DbError::Corruption("truncated opt str in .tsst rollup".into()));
        }
        let s = String::from_utf8(buf[*pos..end].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        *pos = end;
        Ok(Some(s))
    }

    fn previous_release_decode_score_rollup(bytes: &[u8]) -> Result<PreviousReleaseRollup> {
        if bytes.len() < 4 {
            return Err(DbError::Corruption("truncated .tsst rollup header".into()));
        }
        let raw_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        if raw_len > 32 * 1024 * 1024 {
            return Err(DbError::Corruption("oversized .tsst rollup".into()));
        }
        let raw = crate::codec::compress::zstd_decompress_bounded(&bytes[4..], raw_len)
            .map_err(|e| DbError::Corruption(format!("tsst rollup zstd decode: {e}")))?;
        if raw.len() != raw_len {
            return Err(DbError::Corruption(format!(
                "tsst rollup zstd decoded len {} != declared {raw_len}",
                raw.len()
            )));
        }
        if raw.len() < 22 || raw[0] != 1 {
            return Err(DbError::Corruption("invalid .tsst rollup version".into()));
        }
        let score_count = u32::from_le_bytes(raw[1..5].try_into().unwrap());
        let has_tombstones = raw[5] != 0;
        let min_created_ns = u64::from_le_bytes(raw[6..14].try_into().unwrap());
        let max_created_ns = u64::from_le_bytes(raw[14..22].try_into().unwrap());
        let mut pos = 22usize;
        let total = previous_release_decode_agg_slot(&raw, &mut pos)?;

        let by_project_name = if pos < raw.len() && raw[pos] == 1 {
            pos += 1;
            let n = varint::decode_u64(&raw, &mut pos)? as usize;
            if n > PREVIOUS_RELEASE_MAX_ROLLUP_PROJECT_NAME_GROUPS {
                return Err(DbError::Corruption("excessive rollup project_name groups".into()));
            }
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                let pid = previous_release_decode_opt_str(&raw, &mut pos)?;
                let nlen = varint::decode_u64(&raw, &mut pos)? as usize;
                let nend = pos
                    .checked_add(nlen)
                    .ok_or_else(|| DbError::Corruption("rollup name len overflow".into()))?;
                if nend > raw.len() {
                    return Err(DbError::Corruption("truncated rollup name".into()));
                }
                let name = String::from_utf8(raw[pos..nend].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                pos = nend;
                let slot = previous_release_decode_agg_slot(&raw, &mut pos)?;
                items.push((pid, name, slot));
            }
            Some(items)
        } else {
            if pos < raw.len() {
                pos += 1;
            }
            None
        };

        let by_config = if pos < raw.len() && raw[pos] == 1 {
            pos += 1;
            let n = varint::decode_u64(&raw, &mut pos)? as usize;
            if n > PREVIOUS_RELEASE_MAX_ROLLUP_DIM_GROUPS {
                return Err(DbError::Corruption("excessive rollup config groups".into()));
            }
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                let cfg = previous_release_decode_opt_str(&raw, &mut pos)?;
                let slot = previous_release_decode_agg_slot(&raw, &mut pos)?;
                items.push((cfg, slot));
            }
            Some(items)
        } else {
            if pos < raw.len() {
                pos += 1;
            }
            None
        };

        let by_hour = if pos < raw.len() && raw[pos] == 1 {
            pos += 1;
            let n = varint::decode_u64(&raw, &mut pos)? as usize;
            if n > PREVIOUS_RELEASE_MAX_ROLLUP_DIM_GROUPS {
                return Err(DbError::Corruption("excessive rollup hour groups".into()));
            }
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                if pos + 8 > raw.len() {
                    return Err(DbError::Corruption("truncated rollup hour".into()));
                }
                let h = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let slot = previous_release_decode_agg_slot(&raw, &mut pos)?;
                items.push((h, slot));
            }
            Some(items)
        } else {
            None
        };

        Ok(PreviousReleaseRollup {
            score_count,
            has_tombstones,
            min_created_ns,
            max_created_ns,
            total,
            by_project_name,
            by_config,
            by_hour,
        })
    }

    /// The previous release's decoder reads a rollup with a full tail (exact and Bloom
    /// memberships and a source mask) without error, and gets the same fields as from the same
    /// rollup written without the tail.
    #[test]
    fn previous_release_decoder_reads_rollups_with_a_full_tail() {
        let tid = TraceId([5u8; 16]);
        let mut few = vec![zm_score("j1", tid, ScoreSource::LlmJudge, "judge", 20, 20)];
        let mut human = zm_score("h1", tid, ScoreSource::Human, "alice", 10, 10);
        human.experiment_id = "exp_a".into();
        few.push(human);
        // More experiments than an exact membership holds, so it is written as a Bloom filter.
        let mut many = few.clone();
        for i in 0..(MAX_EXACT_ZM_CARDINALITY as u64 + 10) {
            let mut sc = zm_score(&format!("m{i}"), tid, ScoreSource::Human, "bob", 30 + i, 30);
            sc.experiment_id = format!("exp_{i}");
            many.push(sc);
        }
        for (case, scores) in [("exact", few), ("bloom", many)] {
            let owned: Vec<(String, LsmEntry)> = scores.iter().map(zm_entry).collect();
            let entries: Vec<(&String, &LsmEntry)> = owned.iter().map(|(k, e)| (k, e)).collect();
            let rollup = build_score_rollup_from_entries(&entries);
            assert!(
                rollup.experiment_ids.is_some()
                    && rollup.sources.is_some()
                    && rollup.annotators.is_some(),
                "{case}: the rollup must carry every tail section"
            );
            if case == "bloom" {
                assert!(matches!(rollup.experiment_ids, Some(ValueMembership::Bloom(_))));
            }
            let tailed = encode_score_rollup(&rollup).unwrap();
            let legacy = SstScoreRollup {
                experiment_ids: None,
                has_any_experiment: false,
                sources: None,
                annotators: None,
                ..rollup.clone()
            };
            let legacy_raw = rollup_raw(&encode_score_rollup(&legacy).unwrap());
            assert!(rollup_raw(&tailed).len() > legacy_raw.len(), "{case}: no tail written");

            let old = previous_release_decode_score_rollup(&tailed)
                .unwrap_or_else(|e| panic!("{case}: the previous release must decode it: {e}"));
            let as_read = SstScoreRollup {
                score_count: old.score_count,
                has_tombstones: old.has_tombstones,
                min_created_ns: old.min_created_ns,
                max_created_ns: old.max_created_ns,
                total: old.total,
                by_project_name: old.by_project_name,
                by_config: old.by_config,
                by_hour: old.by_hour,
                experiment_ids: None,
                has_any_experiment: false,
                sources: None,
                annotators: None,
            };
            assert_eq!(
                rollup_raw(&encode_score_rollup(&as_read).unwrap()),
                legacy_raw,
                "{case}: the previous release must read the same fields"
            );
        }
    }

    /// Long values cannot make a rollup large. An exact membership whose values pass
    /// `MAX_ROLLUP_EXACT_MEMBERSHIP_BYTES` is kept as a Bloom filter, and a tail section that
    /// would take the rollup past its size limit is left out while the fields every release reads
    /// are kept.
    #[test]
    fn score_rollup_tail_is_bounded() {
        let tid = TraceId([6u8; 16]);
        let long = "x".repeat(1024);
        let owned: Vec<(String, LsmEntry)> = (0..100u64)
            .map(|i| {
                let value = format!("{long}{i}");
                let mut sc = zm_score(&format!("l{i}"), tid, ScoreSource::Human, &value, 10 + i, 10);
                sc.experiment_id = value;
                zm_entry(&sc)
            })
            .collect();
        let entries: Vec<(&String, &LsmEntry)> = owned.iter().map(|(k, e)| (k, e)).collect();
        let rollup = build_score_rollup_from_entries(&entries);
        assert!(matches!(rollup.experiment_ids, Some(ValueMembership::Bloom(_))));
        assert!(matches!(rollup.annotators, Some(ValueMembership::Bloom(_))));
        let encoded = encode_score_rollup(&rollup).unwrap();
        // The exact experiment values alone would take more than 100 KiB.
        assert!(rollup_raw(&encoded).len() < 100 * 1024);
        let zm = decode_score_rollup(&encoded)
            .unwrap()
            .to_remote_zonemap()
            .unwrap();
        let seventh = format!("{long}7");
        assert!(zm.may_match(&zm_filter(Some(seventh.as_str()), None, None), true));
        assert!(zm.may_match(&zm_filter(None, None, Some(seventh.as_str())), true));

        // Room for only the source mask: the legacy fields and that section are written.
        let small = build_score_rollup_from_entries(&entries[..2]);
        assert!(matches!(small.experiment_ids, Some(ValueMembership::Exact(_))));
        let legacy = SstScoreRollup {
            experiment_ids: None,
            has_any_experiment: false,
            sources: None,
            annotators: None,
            ..small.clone()
        };
        let legacy_raw = rollup_raw(&encode_score_rollup(&legacy).unwrap());
        let sources_only = encode_score_rollup_within(&small, legacy_raw.len() + 3).unwrap();
        let raw = rollup_raw(&sources_only);
        assert_eq!(raw.len(), legacy_raw.len() + 3);
        assert_eq!(&raw[..legacy_raw.len()], &legacy_raw[..]);
        let decoded = decode_score_rollup(&sources_only).unwrap();
        assert_eq!(decoded.sources, small.sources);
        assert!(decoded.experiment_ids.is_none() && decoded.annotators.is_none());
        assert!(previous_release_decode_score_rollup(&sources_only).is_ok());
        // No room for any tail section: the legacy bytes alone.
        assert_eq!(
            rollup_raw(&encode_score_rollup_within(&small, legacy_raw.len()).unwrap()),
            legacy_raw
        );
        // Legacy fields past the limit: no rollup is written.
        assert!(encode_score_rollup_within(&small, legacy_raw.len() - 1).is_err());
    }

    /// Brute-force reference for the top-by-created read: every live LWW winner matching
    /// `filter`, by `created_ns DESC, score_id ASC`, cut to `limit`.
    fn top_reference(lsm: &EvalLsmStore, filter: &EvalScoreFilter, limit: usize) -> Vec<(String, u64)> {
        let mut scan = filter.clone();
        scan.limit = None;
        scan.desc_created_at = false;
        let mut all: Vec<EvalScore> = Vec::new();
        lsm.for_each_score_filtered_disk(&scan, |sc| all.push(sc.clone()))
            .unwrap();
        all.sort_by(|a, b| {
            b.created_ns
                .cmp(&a.created_ns)
                .then_with(|| a.score_id.cmp(&b.score_id))
        });
        all.truncate(limit);
        all.into_iter().map(|s| (s.score_id, s.created_ns)).collect()
    }

    fn top_ids(scores: &[EvalScore]) -> Vec<(String, u64)> {
        scores
            .iter()
            .map(|s| (s.score_id.clone(), s.created_ns))
            .collect()
    }

    #[test]
    fn top_by_created_desc_ranks_lww_winners_and_skips_unrelated_ssts() {
        let dir = std::env::temp_dir().join(format!("tdb-top-created-{}", SpanId::new_random().to_hex()));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
        let tid = TraceId([7u8; 16]);
        // Older versions.
        lsm.put_score(&zm_score("a", tid, ScoreSource::Human, "alice", 900, 10)).unwrap();
        lsm.put_score(&zm_score("b", tid, ScoreSource::Human, "alice", 800, 10)).unwrap();
        lsm.put_score(&zm_score("c", tid, ScoreSource::Human, "alice", 100, 10)).unwrap();
        lsm.put_score(&zm_score("d", tid, ScoreSource::Human, "alice", 500, 10)).unwrap();
        lsm.flush().unwrap();
        // Newer versions: `a` is now automated, `b` is deleted, `c` was re-created later.
        lsm.put_score(&zm_score("a", tid, ScoreSource::LlmJudge, "judge", 900, 20)).unwrap();
        let b_key = zm_score("b", tid, ScoreSource::Human, "alice", 800, 10).lsm_key();
        lsm.delete_score(&b_key, 20).unwrap();
        lsm.put_score(&zm_score("c", tid, ScoreSource::Human, "alice", 950, 20)).unwrap();
        lsm.flush().unwrap();
        // An SST of newer automated scores only.
        for i in 0..200u64 {
            let auto_tid = TraceId([9u8; 16]);
            let sc = zm_score(&format!("auto{i}"), auto_tid, ScoreSource::LlmJudge, "judge", 5_000 + i, 30);
            lsm.put_score(&sc).unwrap();
        }
        lsm.flush().unwrap();
        // The newest annotation stays in the memtable.
        lsm.put_score(&zm_score("e", tid, ScoreSource::Human, "bob", 700, 40)).unwrap();

        let human = |limit: usize| EvalScoreFilter {
            source: Some(ScoreSource::Human),
            desc_created_at: true,
            limit: Some(limit),
            ..Default::default()
        };
        reset_score_rows_decoded_or_cloned_on_this_thread();
        let got = lsm.query_scores_filtered(&human(10)).unwrap();
        let decoded = score_rows_decoded_or_cloned_on_this_thread();
        let want = vec![
            ("c".to_string(), 950),
            ("e".to_string(), 700),
            ("d".to_string(), 500),
        ];
        assert_eq!(top_ids(&got), want);
        // Only the three winners are decoded; the automated SST is skipped by its zone map.
        assert_eq!(decoded, 3, "decoded {decoded} score rows");
        assert!(
            lsm.hot_score_cache.read().unwrap().is_none(),
            "the top-by-created read must not build the hot score cache"
        );

        assert_eq!(top_ids(&lsm.query_scores_filtered(&human(2)).unwrap()), want[..2].to_vec());
        let bob = EvalScoreFilter {
            annotator: Some("bob".into()),
            ..human(10)
        };
        assert_eq!(top_ids(&lsm.query_scores_filtered(&bob).unwrap()), vec![("e".to_string(), 700)]);
        // Without a source filter the newest automated scores lead.
        let any = EvalScoreFilter {
            desc_created_at: true,
            limit: Some(3),
            ..Default::default()
        };
        assert_eq!(
            top_ids(&lsm.query_scores_filtered(&any).unwrap()),
            top_reference(&lsm, &any, 3)
        );

        drop(lsm);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn top_by_created_desc_matches_full_read_on_random_stores() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..12u64 {
            let dir = std::env::temp_dir().join(format!(
                "tdb-top-created-rand-{round}-{}",
                SpanId::new_random().to_hex()
            ));
            let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
            let mut version = 1u64;
            for step in 0..150u64 {
                version += 1;
                let id = format!("s{}", next() % 40);
                let tid = TraceId([(next() % 3) as u8; 16]);
                let roll = next() % 10;
                if roll == 0 {
                    let key = zm_score(&id, tid, ScoreSource::Human, "", 0, 0).lsm_key();
                    lsm.delete_score(&key, version).unwrap();
                } else {
                    let source = if roll < 5 {
                        ScoreSource::Human
                    } else {
                        ScoreSource::LlmJudge
                    };
                    let annotator = if next() % 2 == 0 { "alice" } else { "bob" };
                    let created = next() % 500;
                    lsm.put_score(&zm_score(&id, tid, source, annotator, created, version))
                        .unwrap();
                }
                if step % 40 == 39 {
                    lsm.flush().unwrap();
                }
            }
            let filters = [
                zm_filter(None, Some(ScoreSource::Human), None),
                zm_filter(None, Some(ScoreSource::Human), Some("alice")),
                zm_filter(None, Some(ScoreSource::LlmJudge), None),
                EvalScoreFilter::default(),
            ];
            for base in &filters {
                for limit in [1usize, 3, 10, 100] {
                    let mut f = base.clone();
                    f.desc_created_at = true;
                    f.limit = Some(limit);
                    let got = lsm.query_scores_top_by_created_desc(&f, limit).unwrap();
                    assert_eq!(
                        top_ids(&got),
                        top_reference(&lsm, &f, limit),
                        "round {round}, filter {f:?}"
                    );
                }
            }
            drop(lsm);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Human-annotation reads without a trace collect candidate keys and resolve each by point
    /// lookup, instead of building the hot score cache or merging every score key. On random
    /// stores with updates that change the source, deletes and several overlapping SSTs, they
    /// return exactly the matching live winners that the full merge returns.
    #[test]
    fn human_score_reads_match_the_full_merge_on_random_stores() {
        let mut state = 0x6A09_E667_F3BC_C909u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..8u64 {
            let dir = std::env::temp_dir().join(format!(
                "tdb-human-candidates-{round}-{}",
                SpanId::new_random().to_hex()
            ));
            let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
            let mut version = 1u64;
            for step in 0..150u64 {
                version += 1;
                let id = format!("s{}", next() % 40);
                let tid = TraceId([(next() % 3) as u8; 16]);
                let roll = next() % 10;
                if roll == 0 {
                    let key = zm_score(&id, tid, ScoreSource::Human, "", 0, 0).lsm_key();
                    lsm.delete_score(&key, version).unwrap();
                } else {
                    let source = if roll < 5 {
                        ScoreSource::Human
                    } else {
                        ScoreSource::LlmJudge
                    };
                    let annotator = if next() % 2 == 0 { "alice" } else { "bob" };
                    let created = next() % 500;
                    lsm.put_score(&zm_score(&id, tid, source, annotator, created, version))
                        .unwrap();
                }
                if step % 40 == 39 {
                    lsm.flush().unwrap();
                }
            }
            // The full merge: no filter, so neither the candidate path nor the hot cache.
            let mut all: Vec<EvalScore> = Vec::new();
            lsm.for_each_score_filtered_disk(&EvalScoreFilter::default(), |sc| all.push(sc.clone()))
                .unwrap();
            for filter in [
                zm_filter(None, Some(ScoreSource::Human), None),
                zm_filter(None, Some(ScoreSource::Human), Some("alice")),
            ] {
                let mut want: Vec<(String, u64)> = all
                    .iter()
                    .filter(|sc| score_matches_filter(sc, &filter))
                    .map(|sc| (sc.score_id.clone(), sc.created_ns))
                    .collect();
                want.sort();
                let mut got = top_ids(&lsm.query_scores_filtered(&filter).unwrap());
                got.sort();
                assert_eq!(got, want, "round {round}, filter {filter:?}");
                assert!(
                    lsm.hot_score_cache.read().unwrap().is_none(),
                    "a human-annotation read must not build the hot score cache"
                );
            }
            drop(lsm);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// TRA-311: experiment-scoped score reads that fall back to the SSTs stop with the
    /// `max_query_ms` deadline error once the deadline passes, and return the same scores as
    /// the read without a deadline while it has not passed.
    #[test]
    fn experiment_score_disk_read_stops_at_the_query_deadline() {
        let dir = std::env::temp_dir().join(format!(
            "tdb-score-deadline-{}",
            SpanId::new_random().to_hex()
        ));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
        // Two flushed local SSTs of scores tagged with experiment `a`, plus untagged scores.
        for batch in 0..2u64 {
            for i in 0..50u64 {
                let n = batch * 50 + i;
                let tid = TraceId([(n % 7) as u8 + 1; 16]);
                let mut sc = zm_score(&format!("exp{n}"), tid, ScoreSource::LlmJudge, "judge", n, n + 1);
                sc.experiment_id = "a".into();
                lsm.put_score(&sc).unwrap();
                let plain = zm_score(&format!("plain{n}"), tid, ScoreSource::LlmJudge, "judge", n, n + 1);
                lsm.put_score(&plain).unwrap();
            }
            lsm.flush().unwrap();
        }
        assert!(
            lsm.hot_score_cache.read().unwrap().is_none(),
            "the hot score cache must be cold so the read falls back to the SSTs"
        );

        let tagged = EvalScoreFilter {
            require_experiment_id: true,
            ..Default::default()
        };
        let exp_a = EvalScoreFilter {
            experiment_id: Some("a".into()),
            ..Default::default()
        };
        let sorted = |mut v: Vec<EvalScore>| {
            v.sort_by(|x, y| x.score_id.cmp(&y.score_id));
            v
        };
        for filter in [&tagged, &exp_a] {
            // (a), (c): a deadline that has already passed stops the read.
            let err = lsm
                .query_scores_filtered_until(filter, Some(std::time::Instant::now()))
                .expect_err("a read past its deadline must stop");
            assert!(matches!(err, DbError::Timeout(_)), "{filter:?}: {err:?}");
            assert!(
                err.to_string().contains("max_query_ms"),
                "{filter:?}: unexpected error: {err}"
            );

            // (b), (c): no deadline returns exactly what `query_scores_filtered` returns.
            let plain = lsm.query_scores_filtered(filter).unwrap();
            let none = lsm.query_scores_filtered_until(filter, None).unwrap();
            assert!(!plain.is_empty(), "{filter:?}: the experiment scores must be found");
            assert_eq!(plain.len(), 100, "{filter:?}");
            assert!(plain.iter().all(|sc| sc.experiment_id == "a"), "{filter:?}");
            assert_eq!(none, plain, "{filter:?}");

            // (d): a deadline one hour ahead returns the same scores as no deadline.
            let later = std::time::Instant::now() + std::time::Duration::from_secs(3600);
            let ahead = lsm.query_scores_filtered_until(filter, Some(later)).unwrap();
            assert_eq!(sorted(ahead), sorted(none), "{filter:?}");
            assert!(
                lsm.hot_score_cache.read().unwrap().is_none(),
                "{filter:?}: an experiment-scoped read must not build the hot score cache"
            );
        }

        drop(lsm);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Trace id whose hex form sorts like `i`, so score keys follow `i` (as with time-ordered
    /// trace ids).
    fn ordered_trace_id(i: u64) -> TraceId {
        let mut b = [0u8; 16];
        b[8..].copy_from_slice(&i.to_be_bytes());
        TraceId(b)
    }

    /// When score keys follow creation order, an unfiltered top-`limit` read resolves about
    /// `limit` keys instead of every key of the newest SST.
    #[test]
    fn top_by_created_desc_resolves_about_limit_keys_when_keys_follow_creation_order() {
        let dir = std::env::temp_dir().join(format!(
            "tdb-top-created-ordered-{}",
            SpanId::new_random().to_hex()
        ));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
        for i in 0..2_000u64 {
            let sc = zm_score(
                &format!("s{i}"),
                ordered_trace_id(i),
                ScoreSource::LlmJudge,
                "judge",
                1_000 + i,
                1,
            );
            lsm.put_score(&sc).unwrap();
        }
        lsm.flush().unwrap();
        let filter = EvalScoreFilter {
            desc_created_at: true,
            limit: Some(10),
            ..Default::default()
        };
        reset_score_entries_buffered_on_this_thread();
        reset_score_rows_decoded_or_cloned_on_this_thread();
        let got = lsm.query_scores_top_by_created_desc(&filter, 10).unwrap();
        let resolved = score_entries_buffered_on_this_thread();
        let decoded = score_rows_decoded_or_cloned_on_this_thread();
        assert_eq!(top_ids(&got), top_reference(&lsm, &filter, 10));
        assert_eq!(got.first().map(|s| s.created_ns), Some(2_999));
        assert!(resolved <= 10, "resolved {resolved} keys for limit 10");
        assert!(decoded <= 10, "decoded {decoded} score rows for limit 10");
        drop(lsm);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Keys in creation order whose newest versions were later overwritten with older scores or
    /// deleted, so the first pass over an SST resolves keys that do not enter the result: the
    /// read still matches the full read.
    #[test]
    fn top_by_created_desc_matches_full_read_after_the_newest_keys_are_overwritten() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..8u64 {
            let dir = std::env::temp_dir().join(format!(
                "tdb-top-created-overwrite-{round}-{}",
                SpanId::new_random().to_hex()
            ));
            let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
            let n = 200u64;
            let source_of = |roll: u64| {
                if roll.is_multiple_of(2) {
                    ScoreSource::Human
                } else {
                    ScoreSource::LlmJudge
                }
            };
            for i in 0..n {
                let sc = zm_score(
                    &format!("s{i}"),
                    ordered_trace_id(i),
                    source_of(next()),
                    "alice",
                    1_000 + i,
                    1,
                );
                lsm.put_score(&sc).unwrap();
            }
            lsm.flush().unwrap();
            for i in (n / 4)..n {
                match next() % 4 {
                    0 => {}
                    1 => {
                        let key =
                            zm_score(&format!("s{i}"), ordered_trace_id(i), ScoreSource::Human, "", 0, 0)
                                .lsm_key();
                        lsm.delete_score(&key, 2).unwrap();
                    }
                    _ => {
                        let sc = zm_score(
                            &format!("s{i}"),
                            ordered_trace_id(i),
                            source_of(next()),
                            "bob",
                            next() % 1_000,
                            2,
                        );
                        lsm.put_score(&sc).unwrap();
                    }
                }
                if round % 2 == 1 && i % 50 == 49 {
                    lsm.flush().unwrap();
                }
            }
            if round % 3 == 0 {
                lsm.flush().unwrap();
            }
            let filters = [
                EvalScoreFilter::default(),
                zm_filter(None, Some(ScoreSource::Human), None),
                zm_filter(None, None, Some("bob")),
            ];
            for base in &filters {
                for limit in [1usize, 5, 20, 300] {
                    let mut f = base.clone();
                    f.desc_created_at = true;
                    f.limit = Some(limit);
                    let got = lsm.query_scores_top_by_created_desc(&f, limit).unwrap();
                    assert_eq!(
                        top_ids(&got),
                        top_reference(&lsm, &f, limit),
                        "round {round}, filter {f:?}"
                    );
                }
            }
            drop(lsm);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// In-memory object store for the TDE upgrade tests below. Create-only puts or deletes fail
    /// while the matching flag is set.
    #[derive(Default)]
    struct TdeUpgradeFaultStore {
        inner: crate::storage::object_store::InMemoryObjectStore,
        fail_conditional_puts: std::sync::atomic::AtomicBool,
        fail_deletes: std::sync::atomic::AtomicBool,
    }

    impl ObjectStore for TdeUpgradeFaultStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            if self.fail_conditional_puts.load(std::sync::atomic::Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected put failure for '{key}'")));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            if self.fail_deletes.load(std::sync::atomic::Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected delete failure for '{key}'")));
            }
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    fn tde_upgrade_score(n: u64) -> EvalScore {
        EvalScore {
            score_id: format!("tde-upgrade-{n}"),
            trace_id: TraceId::new_random(),
            span_id: None,
            name: "quality".into(),
            value_num: Some(0.5),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: String::new(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_700_000_000_000_000_000 + n,
            version_ns: 1_700_000_000_000_000_000 + n,
        }
    }

    /// A plaintext store holding three scores in one SST that lives only in `store`. Returns the
    /// store directory, the store and the SST's object key.
    fn tde_upgrade_remote_only_store(
        tag: &str,
        store: &Arc<dyn ObjectStore>,
    ) -> (PathBuf, EvalLsmStore, String) {
        let dir = std::env::temp_dir().join(format!(
            "eval-tde-upgrade-{tag}-{}",
            SpanId::new_random().to_hex()
        ));
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        for n in 1..=3 {
            lsm.put_score(&tde_upgrade_score(n)).unwrap();
        }
        lsm.flush().unwrap();
        let uploaded = lsm
            .upload_local_ssts_to_object_store(store, "tde-upgrade")
            .unwrap();
        assert_eq!(uploaded.len(), 1, "precondition: one flushed SST");
        lsm.mark_ssts_published(&uploaded, Arc::clone(store)).unwrap();
        assert!(lsm.has_attached_remote_ssts(), "precondition: the SST is remote");
        let key = uploaded[0].0.object_key.clone();
        (dir, lsm, key)
    }

    /// A TDE upgrade never overwrites a remote `.tsst`. The sealed copy goes to a new object key
    /// that `LSM_MANIFEST` names, and the plaintext object keeps its bytes until the caller's
    /// whole upgrade succeeded; then it is deleted. Scores stay readable, also after reopening
    /// with the key.
    #[test]
    fn tde_upgrade_writes_remote_sst_under_new_key_and_retires_old_object() {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("new-key", &store);
        let plain_bytes = store.get(&plain_key).unwrap();
        let ring = KeyRing::new(1, [0x5a; 32]);

        lsm.upgrade_to_tde_key_ring(ring.clone()).unwrap();
        let keys = store.list("tde-upgrade/").unwrap();
        assert_eq!(keys.len(), 2, "{keys:?}");
        let sealed_key = keys
            .iter()
            .find(|k| **k != plain_key)
            .expect("a sealed copy under a new key")
            .clone();
        assert_eq!(
            store.get(&plain_key).unwrap(),
            plain_bytes,
            "the plaintext object must keep its bytes until the whole upgrade succeeded"
        );
        assert_ne!(store.get(&sealed_key).unwrap(), plain_bytes);
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(manifest.contains(&format!("|{sealed_key}|")), "{manifest}");
        // No SST line names the plaintext object; the same commit records it only as held.
        assert!(
            manifest
                .lines()
                .filter(|l| l.starts_with("remote_sst=") || l.starts_with("sst="))
                .all(|l| !l.contains(&plain_key)),
            "{manifest}"
        );
        assert!(
            manifest.contains(&format!("held_remote_sst={plain_key}\n")),
            "{manifest}"
        );
        assert_eq!(lsm.held_remote_deletes().to_vec(), vec![plain_key.clone()]);
        assert_eq!(lsm.all_scores().unwrap().len(), 3);

        lsm.delete_tde_retired_remote_ssts();
        assert!(
            !store.exists(&plain_key).unwrap(),
            "the replaced plaintext object must be deleted after the upgrade"
        );
        assert!(store.exists(&sealed_key).unwrap());
        assert!(lsm.pending_remote_deletes().is_empty());
        assert!(lsm.held_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(!manifest.contains("retired_remote_sst="), "{manifest}");
        assert!(!manifest.contains("held_remote_sst="), "{manifest}");
        drop(lsm);

        let mut reopened = EvalLsmStore::open_with_keyring(&dir, 64 * 1024, Some(ring)).unwrap();
        reopened.mount_remote_ssts(&[], Arc::clone(&store)).unwrap();
        assert_eq!(reopened.all_scores().unwrap().len(), 3);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    /// When the sealed copy cannot be uploaded, the upgrade fails before `LSM_MANIFEST` changes:
    /// the plaintext object keeps its key and bytes, no sealed object is left behind, the store
    /// keeps no key ring and its scores stay readable.
    #[test]
    fn tde_upgrade_failed_remote_upload_keeps_plaintext_sst_and_manifest() {
        let faulty = Arc::new(TdeUpgradeFaultStore::default());
        let store: Arc<dyn ObjectStore> = faulty.clone();
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("failed-put", &store);
        let plain_bytes = store.get(&plain_key).unwrap();
        let manifest_before = fs::read(dir.join("LSM_MANIFEST")).unwrap();

        faulty
            .fail_conditional_puts
            .store(true, std::sync::atomic::Ordering::Release);
        let upgraded = lsm.upgrade_to_tde_key_ring(KeyRing::new(1, [0x5a; 32]));
        faulty
            .fail_conditional_puts
            .store(false, std::sync::atomic::Ordering::Release);
        let err = upgraded.expect_err("the failed upload must fail the upgrade");
        assert!(err.to_string().contains("injected put failure"), "{err}");

        assert_eq!(
            store.list("tde-upgrade/").unwrap(),
            vec![plain_key.clone()],
            "a failed upload must leave no sealed object behind"
        );
        assert_eq!(store.get(&plain_key).unwrap(), plain_bytes);
        assert_eq!(fs::read(dir.join("LSM_MANIFEST")).unwrap(), manifest_before);
        assert!(lsm.writer_key_ring().is_none(), "the failed upgrade must keep no key ring");
        assert_eq!(lsm.all_scores().unwrap().len(), 3);
        drop(lsm);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A create-only put that fails with an error does not show whether the object at that key
    /// existed before. The upgrade deletes the object at the new key again only when it holds
    /// exactly the bytes the upgrade uploaded, so an object it did not create survives.
    #[test]
    fn tde_upgrade_failed_create_only_put_keeps_an_object_it_did_not_create() {
        /// Answers an armed create-only put as if another writer's object were already at the
        /// key and the request then failed in transport, instead of a clean refusal.
        #[derive(Default)]
        struct ForeignObjectOnPutStore {
            inner: crate::storage::object_store::InMemoryObjectStore,
            armed: std::sync::atomic::AtomicBool,
        }
        impl ObjectStore for ForeignObjectOnPutStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                self.inner.put(key, data)
            }
            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                if self.armed.load(std::sync::atomic::Ordering::Acquire) {
                    self.inner.put(key, b"another object")?;
                    return Err(DbError::Storage(format!("injected put failure for '{key}'")));
                }
                self.inner.put_if_none_match(key, data)
            }
            fn get(&self, key: &str) -> Result<Vec<u8>> {
                self.inner.get(key)
            }
            fn head_size(&self, key: &str) -> Result<Option<u64>> {
                self.inner.head_size(key)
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

        let faulty = Arc::new(ForeignObjectOnPutStore::default());
        let store: Arc<dyn ObjectStore> = faulty.clone();
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("foreign-put", &store);
        let plain_bytes = store.get(&plain_key).unwrap();

        faulty
            .armed
            .store(true, std::sync::atomic::Ordering::Release);
        let upgraded = lsm.upgrade_to_tde_key_ring(KeyRing::new(1, [0x5a; 32]));
        faulty
            .armed
            .store(false, std::sync::atomic::Ordering::Release);
        let err = upgraded.expect_err("the failed upload must fail the upgrade");
        assert!(err.to_string().contains("injected put failure"), "{err}");

        let keys = store.list("tde-upgrade/").unwrap();
        assert_eq!(
            keys.len(),
            2,
            "an object this upgrade did not create must not be deleted: {keys:?}"
        );
        let other = keys
            .iter()
            .find(|k| **k != plain_key)
            .expect("the other writer's object");
        assert_eq!(store.get(other).unwrap(), b"another object".to_vec());
        assert_eq!(store.get(&plain_key).unwrap(), plain_bytes);
        assert!(lsm.writer_key_ring().is_none(), "the failed upgrade must keep no key ring");
        assert_eq!(lsm.all_scores().unwrap().len(), 3);
        drop(lsm);
        let _ = fs::remove_dir_all(&dir);
    }

    /// After a later step of the caller's upgrade fails, `keep_tde_retired_remote_ssts` keeps the
    /// plaintext object. When the deletes fail after a successful upgrade, `LSM_MANIFEST` records
    /// the keys, a reopen still knows them, and `delete_pending_remote_objects` finishes them.
    #[test]
    fn tde_upgrade_retired_remote_objects_kept_on_failure_and_pending_deletes_survive_reopen() {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("keep", &store);
        lsm.upgrade_to_tde_key_ring(KeyRing::new(1, [0x5a; 32])).unwrap();
        lsm.keep_tde_retired_remote_ssts();
        lsm.delete_tde_retired_remote_ssts();
        assert!(
            store.exists(&plain_key).unwrap(),
            "a kept plaintext object must not be deleted"
        );
        assert!(lsm.held_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(!manifest.contains("retired_remote_sst="), "{manifest}");
        assert!(!manifest.contains("held_remote_sst="), "{manifest}");
        drop(lsm);
        let _ = fs::remove_dir_all(&dir);

        let faulty = Arc::new(TdeUpgradeFaultStore::default());
        let store: Arc<dyn ObjectStore> = faulty.clone();
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("pending", &store);
        let ring = KeyRing::new(1, [0x5a; 32]);
        lsm.upgrade_to_tde_key_ring(ring.clone()).unwrap();
        faulty
            .fail_deletes
            .store(true, std::sync::atomic::Ordering::Release);
        lsm.delete_tde_retired_remote_ssts();
        faulty
            .fail_deletes
            .store(false, std::sync::atomic::Ordering::Release);
        assert!(store.exists(&plain_key).unwrap());
        assert_eq!(lsm.pending_remote_deletes().to_vec(), vec![plain_key.clone()]);
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(
            manifest.contains(&format!("retired_remote_sst={plain_key}\n")),
            "{manifest}"
        );
        assert!(!manifest.contains("held_remote_sst="), "{manifest}");
        drop(lsm);

        let mut reopened = EvalLsmStore::open_with_keyring(&dir, 64 * 1024, Some(ring)).unwrap();
        assert_eq!(reopened.pending_remote_deletes().to_vec(), vec![plain_key.clone()]);
        assert!(reopened.held_remote_deletes().is_empty());
        reopened.mount_remote_ssts(&[], Arc::clone(&store)).unwrap();
        assert_eq!(reopened.delete_pending_remote_objects(&store).unwrap(), 0);
        assert!(!store.exists(&plain_key).unwrap());
        assert!(reopened.pending_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(!manifest.contains("retired_remote_sst="), "{manifest}");
        assert_eq!(reopened.all_scores().unwrap().len(), 3);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    /// When the caller's upgrade stops after this store's commit and before it deletes or keeps
    /// the replaced objects (a crash), `LSM_MANIFEST` still records the plaintext key as held. A
    /// reopen loads it, later commits keep it, and nothing deletes the object. Once the object
    /// is gone, `forget_missing_held_remote_ssts` drops the record.
    #[test]
    fn tde_upgrade_interrupted_after_commit_keeps_plaintext_keys_held_across_reopen() {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("held", &store);
        let ring = KeyRing::new(1, [0x5a; 32]);
        lsm.upgrade_to_tde_key_ring(ring.clone()).unwrap();
        // Neither `delete_tde_retired_remote_ssts` nor `keep_tde_retired_remote_ssts` runs.
        drop(lsm);

        let mut reopened =
            EvalLsmStore::open_with_keyring(&dir, 64 * 1024, Some(ring.clone())).unwrap();
        assert_eq!(reopened.held_remote_deletes().to_vec(), vec![plain_key.clone()]);
        assert!(reopened.pending_remote_deletes().is_empty());
        reopened.mount_remote_ssts(&[], Arc::clone(&store)).unwrap();
        assert_eq!(reopened.all_scores().unwrap().len(), 3);
        // A later commit keeps the record, and nothing deletes the object.
        reopened.put_score(&tde_upgrade_score(4)).unwrap();
        reopened.flush().unwrap();
        assert_eq!(reopened.delete_pending_remote_objects(&store).unwrap(), 0);
        assert_eq!(reopened.forget_missing_held_remote_ssts(&store).unwrap(), 1);
        assert!(store.exists(&plain_key).unwrap(), "a held object must not be deleted");
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(
            manifest.contains(&format!("held_remote_sst={plain_key}\n")),
            "{manifest}"
        );
        drop(reopened);

        let mut reopened = EvalLsmStore::open_with_keyring(&dir, 64 * 1024, Some(ring)).unwrap();
        assert_eq!(reopened.held_remote_deletes().to_vec(), vec![plain_key.clone()]);
        // After the object is removed by hand, the record is dropped.
        store.delete(&plain_key).unwrap();
        assert_eq!(reopened.forget_missing_held_remote_ssts(&store).unwrap(), 0);
        assert!(reopened.held_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(!manifest.contains("held_remote_sst="), "{manifest}");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    /// If only the directory sync after the `LSM_MANIFEST` rename fails, the new manifest is in
    /// place. The upgrade returns the error but keeps the new SSTs and the sealed objects that
    /// manifest names, and the plaintext object stays in the store, so a reopen still reads
    /// every score.
    #[test]
    fn tde_upgrade_manifest_sync_failure_after_rename_keeps_sealed_objects() {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("sync-fail", &store);
        let ring = KeyRing::new(1, [0x5a; 32]);

        set_manifest_commit_fault(Some(ManifestCommitFault::AfterRename));
        let upgraded = lsm.upgrade_to_tde_key_ring(ring.clone());
        set_manifest_commit_fault(None);
        let err = upgraded.expect_err("the failed directory sync must fail the upgrade");
        assert!(
            err.to_string().contains("injected LSM_MANIFEST commit failure"),
            "{err}"
        );

        let keys = store.list("tde-upgrade/").unwrap();
        assert_eq!(keys.len(), 2, "the sealed copy must be kept: {keys:?}");
        let sealed_key = keys
            .iter()
            .find(|k| **k != plain_key)
            .expect("a sealed copy under a new key")
            .clone();
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(manifest.contains(&format!("|{sealed_key}|")), "{manifest}");
        assert!(
            manifest.contains(&format!("held_remote_sst={plain_key}\n")),
            "{manifest}"
        );
        assert!(lsm.writer_key_ring().is_some_and(KeyRing::has_master_key));
        assert_eq!(lsm.all_scores().unwrap().len(), 3);

        // The caller's upgrade failed, so it keeps the replaced object.
        lsm.keep_tde_retired_remote_ssts();
        assert!(store.exists(&plain_key).unwrap());
        assert!(store.exists(&sealed_key).unwrap());
        drop(lsm);

        let mut reopened = EvalLsmStore::open_with_keyring(&dir, 64 * 1024, Some(ring)).unwrap();
        reopened.mount_remote_ssts(&[], Arc::clone(&store)).unwrap();
        assert_eq!(reopened.all_scores().unwrap().len(), 3);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `delete_tde_retired_remote_ssts` deletes nothing when it cannot first record the pending
    /// deletes in `LSM_MANIFEST`: the plaintext key stays held and the object stays in the store.
    /// A later call, once commits work again, deletes it.
    #[test]
    fn tde_retired_remote_delete_keeps_keys_held_when_manifest_commit_fails() {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let (dir, mut lsm, plain_key) = tde_upgrade_remote_only_store("delete-commit", &store);
        lsm.upgrade_to_tde_key_ring(KeyRing::new(1, [0x5a; 32])).unwrap();

        set_manifest_commit_fault(Some(ManifestCommitFault::BeforeRename));
        lsm.delete_tde_retired_remote_ssts();
        set_manifest_commit_fault(None);
        assert!(
            store.exists(&plain_key).unwrap(),
            "nothing may be deleted before the pending deletes are recorded"
        );
        assert_eq!(lsm.held_remote_deletes().to_vec(), vec![plain_key.clone()]);
        assert!(lsm.pending_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("LSM_MANIFEST")).unwrap();
        assert!(
            manifest.contains(&format!("held_remote_sst={plain_key}\n")),
            "{manifest}"
        );
        assert!(!manifest.contains("retired_remote_sst="), "{manifest}");

        lsm.delete_tde_retired_remote_ssts();
        assert!(!store.exists(&plain_key).unwrap());
        assert!(lsm.held_remote_deletes().is_empty());
        assert!(lsm.pending_remote_deletes().is_empty());
        drop(lsm);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyed_snapshot_user_table_pages_stay_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_snapshot_ut_bounded_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut lsm = EvalLsmStore::open(dir.join("eval_lsm"), 4 * 1024 * 1024).unwrap();
        let n_tables = 20usize;
        let payload_len = 3 * 1024 * 1024usize;
        let big_str = "x".repeat(payload_len);
        let mut total_ns_bytes = 0u64;
        for i in 0..n_tables {
            let name = format!("ut_{i:02}");
            let mut tbl = UserTable::new(
                name.clone(),
                vec![ColumnDef {
                    name: "v".into(),
                    col_type: "TEXT".into(),
                    primary_key: false,
                    not_null: false,
                }],
            );
            tbl.rows
                .push(BTreeMap::from([("v".into(), JsonValue::String(big_str.clone()))]));
            let encoded = tbl.encode_bin_for_snapshot();
            total_ns_bytes += encoded.len() as u64;
            lsm.put_raw(LsmNamespace::UserTable, &name, 1000 + i as u64, encoded)
                .unwrap();
        }
        lsm.flush().unwrap();

        reset_snapshot_scan_bytes_read();
        let mut chunks = 0usize;
        let mut cursor = None;
        let mut seen = Vec::new();
        loop {
            let (rows, next) = lsm
                .scan_keyed_snapshot_namespace_page(
                    LsmNamespace::UserTable,
                    cursor.as_deref(),
                    KEYED_SNAPSHOT_PAGE_KEYS,
                    KEYED_SNAPSHOT_PAGE_SOURCE_BYTES,
                )
                .unwrap();
            chunks += 1;
            for r in rows {
                seen.push(r.key);
            }
            match next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
        let read_bytes = get_snapshot_scan_bytes_read();
        assert_eq!(seen.len(), n_tables);
        assert!(chunks >= n_tables, "expected paging across 3 MiB tables, got {chunks} pages");
        assert!(
            read_bytes >= total_ns_bytes,
            "snapshot read counter must observe real SST block reads: read_bytes={read_bytes}, total_ns_bytes={total_ns_bytes}"
        );
        assert!(
            read_bytes <= total_ns_bytes * 2 + (payload_len as u64 * 2),
            "keyed snapshot read amplified: read_bytes={read_bytes}, total_ns_bytes={total_ns_bytes}, ratio={:.2}x",
            read_bytes as f64 / total_ns_bytes as f64
        );

        drop(lsm);

        // Also verify dirty (unflushed) cached UserTables are encoded O(1) times per table across
        // paged keyed-snapshot scans rather than re-encoding the entire dirty cache on every page.
        let dir_dirty = std::env::temp_dir().join(format!(
            "tdb_snapshot_ut_dirty_bounded_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir_dirty);
        let mut lsm_dirty = EvalLsmStore::open(dir_dirty.join("eval_lsm"), 4 * 1024 * 1024).unwrap();
        let n_dirty = 12usize;
        let dirty_payload = "y".repeat(2_500_000);
        for i in 0..n_dirty {
            let name = format!("dirty_ut_{i:02}");
            let ver = 2000 + (i as u64) * 2;
            lsm_dirty
                .apply_user_table_delta(
                    &UserTableDeltaOp::CreateTable {
                        table: name.clone(),
                        columns: vec![ColumnDef {
                            name: "v".into(),
                            col_type: "TEXT".into(),
                            primary_key: false,
                            not_null: false,
                        }],
                        created_ns: ver,
                    },
                    ver,
                    0,
                    false,
                )
                .unwrap();
            lsm_dirty
                .apply_user_table_delta(
                    &UserTableDeltaOp::InsertRows {
                        table: name,
                        rows: vec![BTreeMap::from([
                            ("_rowid".into(), JsonValue::Int(1)),
                            ("v".into(), JsonValue::String(dirty_payload.clone())),
                        ])],
                        next_rowid: 2,
                    },
                    ver + 1,
                    0,
                    false,
                )
                .unwrap();
        }
        crate::storage::relations::reset_user_table_snapshot_encode_bytes();
        let mut dirty_chunks = 0usize;
        let mut dirty_cursor = None;
        let mut dirty_seen = Vec::new();
        let mut dirty_total_bytes = 0u64;
        loop {
            let (rows, next) = lsm_dirty
                .scan_keyed_snapshot_namespace_page(
                    LsmNamespace::UserTable,
                    dirty_cursor.as_deref(),
                    KEYED_SNAPSHOT_PAGE_KEYS,
                    KEYED_SNAPSHOT_PAGE_SOURCE_BYTES,
                )
                .unwrap();
            dirty_chunks += 1;
            for r in rows {
                dirty_total_bytes += r.payload.as_ref().map_or(0, Vec::len) as u64;
                dirty_seen.push(r.key);
            }
            match next {
                Some(n) => dirty_cursor = Some(n),
                None => break,
            }
        }
        let dirty_enc_bytes = crate::storage::relations::get_user_table_snapshot_encode_bytes();
        assert_eq!(dirty_seen.len(), n_dirty);
        assert!(
            dirty_chunks >= n_dirty,
            "expected paging across dirty 2.5 MiB tables, got {dirty_chunks} pages"
        );
        assert!(
            dirty_enc_bytes >= dirty_total_bytes,
            "dirty encode counter must observe real snapshot encodings: enc={dirty_enc_bytes}, total={dirty_total_bytes}"
        );
        assert!(
            dirty_enc_bytes <= dirty_total_bytes * 2,
            "dirty user table snapshot encoding amplified: enc={dirty_enc_bytes}, total={dirty_total_bytes}, ratio={:.2}x",
            dirty_enc_bytes as f64 / dirty_total_bytes as f64
        );

        drop(lsm_dirty);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir_dirty);
    }

    #[test]
    fn merged_prefix_page_equal_version_ns_resolves_to_newest_sst() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_merged_prefix_page_tie_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut lsm = EvalLsmStore::open(dir.join("eval_lsm"), 64 * 1024 * 1024).unwrap();
        let prefix = EvalLsmStore::composite_key(LsmNamespace::UserTable, "");

        // Older SST (sst_idx = 0) has a LARGER min_key ("ut:ut_k") than the newer SST below.
        lsm.put_raw(LsmNamespace::UserTable, "ut_k", 500, b"stale_k".to_vec())
            .unwrap();
        lsm.put_raw(LsmNamespace::UserTable, "ut_del", 600, b"alive_del".to_vec())
            .unwrap();
        lsm.put_raw(LsmNamespace::UserTable, "ut_z", 500, b"val_z".to_vec())
            .unwrap();
        lsm.flush().unwrap();

        // Newer SST (sst_idx = 1) has a SMALLER min_key ("ut:ut_a") and overwrites "ut_k" +
        // tombstones "ut_del" at the EXACT SAME version_ns as SST 0.
        lsm.put_raw(LsmNamespace::UserTable, "ut_a", 500, b"val_a".to_vec())
            .unwrap();
        lsm.put_raw(LsmNamespace::UserTable, "ut_k", 500, b"fresh_k".to_vec())
            .unwrap();
        lsm.delete_raw(LsmNamespace::UserTable, "ut_del", 600)
            .unwrap();
        lsm.flush().unwrap();

        // Confirm SST 1 indeed has min_key < SST 0 min_key (the exact order that previously
        // caused min_key sorting to overwrite newer SST entries with older SST entries).
        assert_eq!(lsm.ssts.len(), 2);
        assert!(
            lsm.ssts[1].min_key < lsm.ssts[0].min_key,
            "expected newer SST min_key ({}) < older SST min_key ({})",
            lsm.ssts[1].min_key,
            lsm.ssts[0].min_key
        );

        let expected = lsm.merged_prefix(prefix.clone(), None).unwrap();
        assert_eq!(
            expected.get(&format!("{prefix}ut_k")).unwrap().payload,
            b"fresh_k"
        );
        assert!(
            expected.get(&format!("{prefix}ut_del")).unwrap().deleted,
            "newer SST tombstone must win equal-version_ns tie"
        );

        // Verify both full-page and 1-key-per-page / 1-byte-budget scans match `merged_prefix`
        // and `get_exact_revision` identically (no stale revisions, no resurrected tombstones).
        for &(max_keys, max_bytes) in &[(64usize, 64 * 1024usize), (1, 64 * 1024), (64, 1)] {
            let mut collected: BTreeMap<String, LsmEntry> = BTreeMap::new();
            let mut cursor: Option<String> = None;
            loop {
                let (page, more) = lsm
                    .merged_prefix_page(&prefix, cursor.as_deref(), max_keys, max_bytes)
                    .unwrap();
                let last_k = page.last().map(|(k, _)| k.clone());
                for (k, e) in page {
                    collected.insert(k, e);
                }
                if !more {
                    break;
                }
                cursor = last_k;
            }
            assert_eq!(
                collected.len(),
                expected.len(),
                "page size ({max_keys}, {max_bytes}) key count mismatch"
            );
            for (k, exp) in &expected {
                let got = collected.get(k).expect("missing key in paged scan");
                assert_eq!(got.version_ns, exp.version_ns, "version_ns mismatch for {k}");
                assert_eq!(got.deleted, exp.deleted, "deleted mismatch for {k}");
                assert_eq!(got.payload, exp.payload, "payload mismatch for {k}");
            }
        }

        // Verify snapshot page API also matches: "ut_k" has "fresh_k" and "ut_del" is deleted.
        let (snap_rows, next) = lsm
            .scan_keyed_snapshot_namespace_page(LsmNamespace::UserTable, None, 64, 64 * 1024)
            .unwrap();
        assert!(next.is_none());
        let snap_map: BTreeMap<String, Option<Vec<u8>>> = snap_rows
            .into_iter()
            .map(|r| (r.key, r.payload))
            .collect();
        assert_eq!(
            snap_map.get("ut_k").and_then(|p| p.as_deref()),
            Some(b"fresh_k".as_slice())
        );
        assert_eq!(
            snap_map.get("ut_del"),
            Some(&None),
            "deleted key must not be resurrected by older SST on equal version_ns"
        );

        // Equal version_ns in active memtable must also beat all SSTs.
        lsm.put_raw(LsmNamespace::UserTable, "ut_k", 500, b"mem_k".to_vec())
            .unwrap();
        let (page_mem, more_mem) = lsm
            .merged_prefix_page(&prefix, None, 64, 64 * 1024)
            .unwrap();
        assert!(!more_mem);
        let mem_k = page_mem
            .into_iter()
            .find(|(k, _)| k == &format!("{prefix}ut_k"))
            .expect("ut_k present");
        assert_eq!(mem_k.1.payload, b"mem_k");
        assert_eq!(
            lsm.get_exact_revision(LsmNamespace::UserTable, "ut_k")
                .unwrap()
                .unwrap()
                .payload,
            b"mem_k"
        );

        drop(lsm);
        let _ = fs::remove_dir_all(&dir);
    }

    fn seeded_base64_random(mut state: u64, len: usize) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let mut x = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            for _ in 0..10 {
                if out.len() == len {
                    break;
                }
                out.push(ALPHABET[(x & 63) as usize]);
                x >>= 6;
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn make_test_memory(memory_id: String, content: String, ts: u64) -> MemoryRecord {
        MemoryRecord {
            memory_id,
            tier: crate::memory::MemoryTier::Semantic,
            agent_name: "agent".into(),
            user_id: "u1".into(),
            conversation_id: "c1".into(),
            content,
            edges: Vec::new(),
            confidence: 0.9,
            salience: 0.8,
            valid_from_ns: ts,
            valid_until_ns: None,
            recorded_ns: ts,
            superseded_by: None,
            source_trace_id: None,
            source_span_id: None,
            tags: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn oversized_memory_block_reopens() {
        let big_content = seeded_base64_random(0x9E37_79B9_7F4A_7C15, 70 * 1024 * 1024);

        // 1. Plaintext 70 MiB incompressible memory block flushes and reopens cleanly.
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_oversized_mem_plain_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = fs::remove_dir_all(&dir);
            let mem = make_test_memory("mem_big_plain".into(), big_content.clone(), 1_000);
            let mut lsm = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();
            lsm.put_memory(&mem).unwrap();
            lsm.flush().unwrap();
            drop(lsm);

            let reopened = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();
            let got = reopened
                .get_memory("mem_big_plain")
                .unwrap()
                .expect("plain oversized memory must reopen");
            assert_eq!(got.content.len(), big_content.len());
            assert_eq!(got.content, big_content);
            drop(reopened);
            let _ = fs::remove_dir_all(&dir);
        }

        // 2. Encrypted (KeyRing) 70 MiB incompressible memory block flushes and reopens cleanly.
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_oversized_mem_tde_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = fs::remove_dir_all(&dir);
            let kr = KeyRing::new(1, [0x42; 32]);
            let mem = make_test_memory("mem_big_tde".into(), big_content.clone(), 2_000);
            let mut lsm = EvalLsmStore::open_with_keyring(&dir, 4 * 1024 * 1024, Some(kr.clone()))
                .unwrap();
            lsm.put_memory(&mem).unwrap();
            lsm.flush().unwrap();
            drop(lsm);

            let reopened =
                EvalLsmStore::open_with_keyring(&dir, 4 * 1024 * 1024, Some(kr)).unwrap();
            let got = reopened
                .get_memory("mem_big_tde")
                .unwrap()
                .expect("encrypted oversized memory must reopen");
            assert_eq!(got.content.len(), big_content.len());
            assert_eq!(got.content, big_content);
            drop(reopened);
            let _ = fs::remove_dir_all(&dir);
        }

        // 3. 17 MiB memory_id produces an SST index > 64 MiB: local reopen succeeds and
        //    object-store upload skips it so it stays local.
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_oversized_mem_id_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = fs::remove_dir_all(&dir);
            let long_id = "k".repeat(17 * 1024 * 1024);
            let mem = make_test_memory(long_id.clone(), "small content".into(), 3_000);
            let mut lsm = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();
            lsm.put_memory(&mem).unwrap();
            lsm.flush().unwrap();

            let sst_paths: Vec<PathBuf> = fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tsst"))
                .collect();
            assert!(!sst_paths.is_empty());
            assert!(
                sst_paths
                    .iter()
                    .any(|p| sst_file_meta_len_over_remote_cap(p).is_some()),
                "17 MiB memory_id SST index should exceed 64 MiB remote cap"
            );
            let store: Arc<dyn ObjectStore> =
                Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
            let uploaded = lsm.upload_local_ssts_to_object_store(&store, "pref").unwrap();
            assert!(
                uploaded.is_empty(),
                "SST with index > 64 MiB must be skipped during object-store upload"
            );
            drop(lsm);

            let reopened = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();
            let got = reopened
                .get_memory(&long_id)
                .unwrap()
                .expect("17 MiB id memory must reopen locally");
            assert_eq!(got.memory_id.len(), long_id.len());
            assert_eq!(got.content, "small content");
            drop(reopened);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn compaction_splits_long_ids() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_compact_long_ids_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);

        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
        let mut ids = Vec::new();
        for i in 0..4usize {
            let mut id = format!("id_{i}_");
            id.push_str(&"x".repeat(15 * 1024 * 1024 - id.len()));
            let mem = make_test_memory(id.clone(), format!("payload_{i}"), 10_000 + i as u64);
            lsm.put_memory(&mem).unwrap();
            lsm.flush().unwrap();
            ids.push(id);
        }
        lsm.compact_all().unwrap();

        let sst_paths: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tsst"))
            .collect();
        assert!(
            sst_paths.len() >= 4,
            "compaction must split 4 x 15 MiB keys across separate SSTs, got {}",
            sst_paths.len()
        );
        for p in &sst_paths {
            assert!(
                sst_file_meta_len_over_remote_cap(p).is_none(),
                "compacted SST {:?} index must stay below 64 MiB",
                p
            );
        }
        drop(lsm);

        let reopened = EvalLsmStore::open(&dir, 64 * 1024 * 1024).unwrap();
        for (i, id) in ids.iter().enumerate() {
            let got = reopened
                .get_memory(id)
                .unwrap()
                .unwrap_or_else(|| panic!("missing compacted memory {i}"));
            assert_eq!(got.content, format!("payload_{i}"));
        }
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_new_memory_fits_accounts_for_lz4_frame_header() {
        let limit = MAX_NEW_MEMORY_BLOCK_BYTES;
        let base = make_test_memory("mem_hdr_edge".into(), String::new(), 1_000);
        let empty_raw_len = memory_raw_block_len(&base);
        // Aim for raw_size == limit - 2 (in (limit - 5, limit]): incompressible payload + 5-byte
        // LZ4 frame header exceeds `limit`, so `check_new_memory_fits` must refuse it.
        let target_content_len = limit.saturating_sub(empty_raw_len).saturating_sub(4);
        let mut mem = make_test_memory(
            "mem_hdr_edge".into(),
            seeded_base64_random(0x55AA_33CC_77EE_1199, target_content_len),
            1_000,
        );
        let actual_raw = memory_raw_block_len(&mem);
        // Fine-tune content length so actual_raw lands squarely in (limit - 5, limit].
        if actual_raw > limit {
            mem.content.truncate(mem.content.len() - (actual_raw - (limit - 2)));
        } else if actual_raw <= limit - 5 {
            let extra = (limit - 2) - actual_raw;
            mem.content
                .push_str(&seeded_base64_random(0x1357_9BDF_2468_ACE0, extra));
        }
        let tuned_raw = memory_raw_block_len(&mem);
        assert!(
            tuned_raw > limit - 5 && tuned_raw <= limit,
            "expected tuned_raw in (limit - 5, limit], got {tuned_raw} vs limit {limit}"
        );
        let err = check_new_memory_fits(&mem, None)
            .expect_err("incompressible memory in (limit - 5, limit] must fail due to 5-byte LZ4 frame header");
        assert!(matches!(err, DbError::PayloadTooLarge(_)), "got {err:?}");
    }

    #[test]
    fn voice_session_index_keeps_newer_session_after_stale_delete() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_voice_idx_stale_del_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut lsm = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        let tid = TraceId([0x11; 16]);
        let lsm_key = format!("{}:call-1", tid.to_hex());
        let sess = VoiceSession {
            session_id: "call-1".into(),
            trace_id: tid,
            start_ns: 1000,
            end_ns: 2000,
            user_id: "tenant_a".into(),
            ..Default::default()
        };
        lsm.put_voice_session(&sess).unwrap();
        lsm.flush().unwrap();

        // Warm the in-memory `voice_session_index` from the flushed SSTable.
        let before = lsm.get_voice_sessions_by_id("call-1").unwrap();
        assert_eq!(before.len(), 1, "initial lookup must see flushed live session");

        // Apply a stale tombstone (version 1500 < live version 2000).
        lsm.delete_voice_session(&lsm_key, 1500).unwrap();

        // Running store and reopened store must agree: the newer SSTable record is still live.
        let running_after_stale = lsm.get_voice_sessions_by_id("call-1").unwrap();
        assert_eq!(
            running_after_stale.len(),
            1,
            "running store must retain live session after stale delete"
        );
        lsm.flush().unwrap();
        drop(lsm);

        let mut reopened = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        let reopened_after_stale = reopened.get_voice_sessions_by_id("call-1").unwrap();
        assert_eq!(
            reopened_after_stale.len(),
            1,
            "reopened store must match running store after stale delete"
        );

        // Apply a newer tombstone (version 3000 > live version 2000).
        reopened.delete_voice_session(&lsm_key, 3000).unwrap();
        assert!(
            reopened.get_voice_sessions_by_id("call-1").unwrap().is_empty(),
            "running store must hide session after newer delete"
        );
        reopened.flush().unwrap();
        drop(reopened);

        let reopened2 = EvalLsmStore::open(&dir, 64 * 1024).unwrap();
        assert!(
            reopened2.get_voice_sessions_by_id("call-1").unwrap().is_empty(),
            "reopened store must hide session after newer delete"
        );

        drop(reopened2);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
thread_local! {
    static SNAPSHOT_SCAN_BYTES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_snapshot_scan_bytes_read() {
    SNAPSHOT_SCAN_BYTES_READ.with(|c| c.set(0));
}

#[cfg(test)]
fn get_snapshot_scan_bytes_read() -> u64 {
    SNAPSHOT_SCAN_BYTES_READ.with(|c| c.get())
}

#[cfg(test)]
fn add_snapshot_scan_bytes_read(n: usize) {
    SNAPSHOT_SCAN_BYTES_READ.with(|c| c.set(c.get().saturating_add(n as u64)));
}
