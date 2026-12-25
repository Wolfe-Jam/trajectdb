//! Autonomous Zero-Downtime Online Shard Splitting & Epoch-Fenced Rebalancer (v1.11.0).
//!
//! Implements a Spanner / CockroachDB / TiKV-style 5-phase atomic online split & rebalance protocol:
//! 1. **PREPARING (Epoch Fence & Dual-Write):** Bumps `rebalance_epoch`, computes `target_ring`
//!    via [`ConsistentHashRing`], activates synchronous dual-write routing for migrating trace keys
//!    so concurrent writes land on BOTH source and target shards, and drains pre-dual-write
//!    in-flight writers via an RCU epoch barrier.
//! 2. **BACKFILLING (Chunked, Rate-Limited, Checksummed Streaming Transfer):** Streams hydrated
//!    spans belonging to migrating keys from source shards into the target shard using isolated
//!    MVCC pagination, per-batch BLAKE3-256 verification, optional throughput pacing, idempotent
//!    dedup import, and resumable per-source checkpoints persisted to the `TRBL01` journal.
//! 3. **VERIFYING (Flush & Order-Independent BLAKE3 Integrity Check):** Quiesces in-flight writers,
//!    runs a final idempotent delta catch-up, flushes target WAL/segments, computes exact
//!    order-independent BLAKE3 + additive multiset digests & span/trace counts across BOTH source
//!    and target shards, and FAILS CLOSED into `Aborted` rollback on any mismatch.
//! 4. **COMMITTED (Atomic Cutover + Idempotent Source Prune):** Atomically flips the active
//!    `ConsistentHashRing`, bumps `ring_epoch`, disables dual-write, persists commit state, and
//!    executes idempotent post-cutover source pruning while coordinator scatter-gather attaches
//!    `X-TrajectDB-Exclude-Migrated-To` on unpruned source shards to prevent double-counting.
//! 5. **ABORTED (Clean Fail-Closed Rollback):** Cleanly disables dual-write, leaves the original
//!    `ConsistentHashRing` intact, wipes partial target data, persists rollback state, and
//!    preserves 100% read/write continuity.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::cluster::sharding::{
    canonical_shard_key, span_partition_key, ConsistentHashRing, DEFAULT_VNODES_PER_SHARD,
};
use crate::codec::base64::hex_encode;
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::crc32c::crc32c;
use crate::crypto::tls::{connect_tls_client, MaybeTlsStream, TlsClientConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::Span;
use crate::query::executor::QueryResult;

/// Magic header for durable, CRC32C-checked, optionally KMS-encrypted rebalance journals.
pub const TRBL_JOURNAL_MAGIC: &[u8; 6] = b"TRBL01";
const TRBL_JOURNAL_VERSION: u16 = 1;
const TRBL_FLAG_ENCRYPTED: u32 = 0x0000_0001;
const TRBL_JOURNAL_AAD: &[u8] = b"trajectdb-rebalancer-journal-TRBL01-v1";
const MAX_JOURNAL_HISTORY: usize = 256;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ── Backwards-Compatible Coordinator Rebalance State ──────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebalancePhase {
    Preparing,
    Backfilling,
    Verifying,
    /// Post-cutover roll-forward state (`TRA-18`): `target_ring` is live, source shards still
    /// hold unpruned migrated traces, scatter-gather applies `X-TrajectDB-Exclude-Migrated-To`
    /// on all `pending_prune_sources`, and roll-forward retries until every source confirms prune.
    Pruning,
    Committed,
    Aborted(String),
}

impl RebalancePhase {
    pub fn as_str(&self) -> &str {
        match self {
            RebalancePhase::Preparing => "PREPARING",
            RebalancePhase::Backfilling => "BACKFILLING",
            RebalancePhase::Verifying => "VERIFYING",
            RebalancePhase::Pruning => "PRUNING",
            RebalancePhase::Committed => "COMMITTED",
            RebalancePhase::Aborted(_) => "ABORTED",
        }
    }

    pub fn is_in_flight(&self) -> bool {
        matches!(
            self,
            RebalancePhase::Preparing
                | RebalancePhase::Backfilling
                | RebalancePhase::Verifying
                | RebalancePhase::Pruning
        )
    }
}

/// Active or most recently completed live online shard migration state on a Coordinator.
///
/// Field layout and methods are strictly preserved for backwards compatibility with
/// `crate::cluster::coordinator`.
#[derive(Debug, Clone)]
pub struct ActiveMigration {
    pub migration_id: String,
    pub new_shard_id: u32,
    pub new_endpoints: Vec<String>,
    pub target_ring: ConsistentHashRing,
    pub dual_write_active: bool,
    pub phase: RebalancePhase,
    pub spans_migrated: u64,
    pub traces_migrated: u64,
    pub source_traces_pruned: u64,
    pub started_ns: u64,
    pub completed_ns: Option<u64>,
    /// All pre-cutover source shards involved in this migration (`TRA-18`).
    pub source_shards: Vec<(u32, Vec<String>)>,
    /// Source shards whose post-cutover final delta + prune have NOT yet completed (`TRA-18`).
    pub pending_prune_sources: Vec<(u32, Vec<String>)>,
    /// Whether source pruning was requested on this rebalance (`true` by default).
    pub prune_source: bool,
    /// Coordinator `route_epoch` stamped atomically at cutover (`TRA-18`).
    pub cutover_epoch: u64,
    /// Last transient post-cutover roll-forward error while remaining in `RebalancePhase::Pruning`.
    pub last_error: Option<String>,
    /// A `RegisterShard` for this migration's target was proposed and its outcome is unknown:
    /// it may still commit, after which siblings route writes to the target. While set, neither
    /// the operator abort nor a restart wipes the target; the migration only rolls forward.
    pub register_outcome_unknown: bool,
    /// Raft catalog epoch of the committed cutover, at which every roll-forward attempt raises
    /// the shards' routing fence before the final delta and the prune. 0 when not recorded (a
    /// migration rebuilt from the catalog, or saved by an earlier release); the roll-forward
    /// then fences at the current catalog epoch and records it.
    pub route_fence_epoch: u64,
}

impl ActiveMigration {
    pub fn new(
        new_shard_id: u32,
        new_endpoints: Vec<String>,
        target_ring: ConsistentHashRing,
    ) -> Self {
        let now = now_unix_nanos();
        Self {
            migration_id: format!("rebal-{new_shard_id}-{now}"),
            new_shard_id,
            new_endpoints,
            target_ring,
            dual_write_active: true,
            phase: RebalancePhase::Preparing,
            spans_migrated: 0,
            traces_migrated: 0,
            source_traces_pruned: 0,
            started_ns: now,
            completed_ns: None,
            source_shards: Vec::new(),
            pending_prune_sources: Vec::new(),
            prune_source: true,
            cutover_epoch: 0,
            last_error: None,
            register_outcome_unknown: false,
            route_fence_epoch: 0,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "migration_id".into(),
            JsonValue::String(self.migration_id.clone()),
        );
        if self.register_outcome_unknown {
            m.insert("register_outcome_unknown".into(), JsonValue::Bool(true));
        }
        m.insert("new_shard_id".into(), JsonValue::Int(self.new_shard_id as i64));
        m.insert(
            "new_endpoints".into(),
            JsonValue::Array(
                self.new_endpoints
                    .iter()
                    .map(|e| JsonValue::String(e.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "dual_write_active".into(),
            JsonValue::Bool(self.dual_write_active),
        );
        m.insert("phase".into(), JsonValue::String(self.phase.as_str().into()));
        if let RebalancePhase::Aborted(ref reason) = self.phase {
            m.insert("error".into(), JsonValue::String(reason.clone()));
        } else if let Some(ref err) = self.last_error {
            m.insert("last_error".into(), JsonValue::String(err.clone()));
        }
        if !self.pending_prune_sources.is_empty() {
            m.insert(
                "pending_prune_shards".into(),
                JsonValue::Array(
                    self.pending_prune_sources
                        .iter()
                        .map(|(sid, _)| JsonValue::Int(*sid as i64))
                        .collect(),
                ),
            );
        }
        m.insert(
            "spans_migrated".into(),
            JsonValue::Int(self.spans_migrated as i64),
        );
        m.insert(
            "traces_migrated".into(),
            JsonValue::Int(self.traces_migrated as i64),
        );
        m.insert(
            "source_traces_pruned".into(),
            JsonValue::Int(self.source_traces_pruned as i64),
        );
        m.insert(
            "new_shard_count".into(),
            JsonValue::Int(self.target_ring.shard_count() as i64),
        );
        m.insert("started_ns".into(), JsonValue::Int(self.started_ns as i64));
        if let Some(done) = self.completed_ns {
            m.insert("completed_ns".into(), JsonValue::Int(done as i64));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Float(done.saturating_sub(self.started_ns) as f64 / 1e6),
            );
        }
        JsonValue::Object(m)
    }
}

// ── Hot-Shard Skew Detector ───────────────────────────────────────────────────────────────────────

/// Point-in-time telemetry sample for a single shard fed into [`SkewDetector`].
#[derive(Debug, Clone, PartialEq)]
pub struct ShardLoadSample {
    pub shard_id: u32,
    pub span_count: u64,
    pub disk_bytes: u64,
    pub ingest_qps: f64,
    pub p99_latency_ms: f64,
    pub sampled_at_ns: u64,
}

impl ShardLoadSample {
    pub fn new(
        shard_id: u32,
        span_count: u64,
        disk_bytes: u64,
        ingest_qps: f64,
        p99_latency_ms: f64,
    ) -> Self {
        Self {
            shard_id,
            span_count,
            disk_bytes,
            ingest_qps,
            p99_latency_ms,
            sampled_at_ns: now_unix_nanos(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("shard_id".into(), JsonValue::Int(self.shard_id as i64));
        m.insert("span_count".into(), JsonValue::Int(self.span_count as i64));
        m.insert("disk_bytes".into(), JsonValue::Int(self.disk_bytes as i64));
        m.insert("ingest_qps".into(), JsonValue::Float(self.ingest_qps));
        m.insert("p99_latency_ms".into(), JsonValue::Float(self.p99_latency_ms));
        m.insert("sampled_at_ns".into(), JsonValue::Int(self.sampled_at_ns as i64));
        JsonValue::Object(m)
    }
}

/// Threshold & anti-oscillation configuration for [`SkewDetector`].
#[derive(Debug, Clone, PartialEq)]
pub struct SkewDetectorConfig {
    /// Trigger split when `max / mean` across shards exceeds this ratio (default `1.6`).
    pub skew_ratio_threshold: f64,
    /// Hard capacity trigger: split when any shard reaches this disk size (default 50 GiB).
    pub max_shard_bytes: u64,
    /// Hard capacity trigger: split when any shard reaches this span count (default 50M).
    pub max_shard_spans: u64,
    /// Minimum bytes on the hottest shard before ratio-based skew triggers (default 16 MiB).
    pub min_shard_bytes: u64,
    /// Minimum cluster-wide spans before span-ratio skew triggers (default 10,000).
    pub min_cluster_spans: u64,
    /// Minimum P99 latency (ms) on the hottest shard before latency-skew triggers (default 100 ms).
    pub min_hot_p99_latency_ms: f64,
    /// Minimum seconds between consecutive autonomous splits to prevent oscillation (default 300s).
    pub cooldown_secs: u64,
}

impl Default for SkewDetectorConfig {
    fn default() -> Self {
        Self {
            skew_ratio_threshold: 1.6,
            max_shard_bytes: 50 * 1024 * 1024 * 1024,
            max_shard_spans: 50_000_000,
            min_shard_bytes: 16 * 1024 * 1024,
            min_cluster_spans: 10_000,
            min_hot_p99_latency_ms: 100.0,
            cooldown_secs: 300,
        }
    }
}

/// Structured reason why [`SkewDetector`] recommended an online shard split.
#[derive(Debug, Clone, PartialEq)]
pub enum SplitReason {
    SkewRatioExceeded {
        metric: String,
        max_to_mean_ratio: f64,
        threshold: f64,
    },
    MaxShardBytesExceeded {
        disk_bytes: u64,
        limit_bytes: u64,
    },
    MaxShardSpansExceeded {
        span_count: u64,
        limit_spans: u64,
    },
}

impl fmt::Display for SplitReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SplitReason::SkewRatioExceeded {
                metric,
                max_to_mean_ratio,
                threshold,
            } => write!(
                f,
                "{metric} max/mean skew {max_to_mean_ratio:.2}x exceeded threshold {threshold:.2}x"
            ),
            SplitReason::MaxShardBytesExceeded {
                disk_bytes,
                limit_bytes,
            } => write!(
                f,
                "shard disk usage {disk_bytes} bytes exceeded max_shard_bytes {limit_bytes}"
            ),
            SplitReason::MaxShardSpansExceeded {
                span_count,
                limit_spans,
            } => write!(
                f,
                "shard span count {span_count} exceeded max_shard_spans {limit_spans}"
            ),
        }
    }
}

impl SplitReason {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            SplitReason::SkewRatioExceeded {
                metric,
                max_to_mean_ratio,
                threshold,
            } => {
                m.insert("kind".into(), JsonValue::String("skew_ratio_exceeded".into()));
                m.insert("metric".into(), JsonValue::String(metric.clone()));
                m.insert("max_to_mean_ratio".into(), JsonValue::Float(*max_to_mean_ratio));
                m.insert("threshold".into(), JsonValue::Float(*threshold));
            }
            SplitReason::MaxShardBytesExceeded {
                disk_bytes,
                limit_bytes,
            } => {
                m.insert("kind".into(), JsonValue::String("max_shard_bytes_exceeded".into()));
                m.insert("disk_bytes".into(), JsonValue::Int(*disk_bytes as i64));
                m.insert("limit_bytes".into(), JsonValue::Int(*limit_bytes as i64));
            }
            SplitReason::MaxShardSpansExceeded {
                span_count,
                limit_spans,
            } => {
                m.insert("kind".into(), JsonValue::String("max_shard_spans_exceeded".into()));
                m.insert("span_count".into(), JsonValue::Int(*span_count as i64));
                m.insert("limit_spans".into(), JsonValue::Int(*limit_spans as i64));
            }
        }
        m.insert("summary".into(), JsonValue::String(self.to_string()));
        JsonValue::Object(m)
    }
}

/// Deterministic split recommendation produced by [`SkewDetector`].
#[derive(Debug, Clone, PartialEq)]
pub struct SplitPlan {
    pub source_shard_id: u32,
    pub new_shard_id: u32,
    pub migrating_key_count_est: u64,
    pub skew_ratio: f64,
    pub reason: SplitReason,
    pub created_at_ns: u64,
}

impl SplitPlan {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "source_shard_id".into(),
            JsonValue::Int(self.source_shard_id as i64),
        );
        m.insert("new_shard_id".into(), JsonValue::Int(self.new_shard_id as i64));
        m.insert(
            "migrating_key_count_est".into(),
            JsonValue::Int(self.migrating_key_count_est as i64),
        );
        m.insert("skew_ratio".into(), JsonValue::Float(self.skew_ratio));
        m.insert("reason".into(), self.reason.to_json());
        m.insert("created_at_ns".into(), JsonValue::Int(self.created_at_ns as i64));
        JsonValue::Object(m)
    }
}

/// Full skew analysis snapshot across all sampled shards.
#[derive(Debug, Clone, PartialEq)]
pub struct SkewReport {
    pub shard_count: usize,
    pub span_skew_ratio: f64,
    pub bytes_skew_ratio: f64,
    pub qps_skew_ratio: f64,
    pub latency_skew_ratio: f64,
    pub effective_skew_ratio: f64,
    pub hottest_shard_id: Option<u32>,
    pub cooldown_active: bool,
    pub cooldown_remaining_secs: u64,
    pub recommended_plan: Option<SplitPlan>,
}

impl SkewReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("shard_count".into(), JsonValue::Int(self.shard_count as i64));
        m.insert("span_skew_ratio".into(), JsonValue::Float(self.span_skew_ratio));
        m.insert("bytes_skew_ratio".into(), JsonValue::Float(self.bytes_skew_ratio));
        m.insert("qps_skew_ratio".into(), JsonValue::Float(self.qps_skew_ratio));
        m.insert(
            "latency_skew_ratio".into(),
            JsonValue::Float(self.latency_skew_ratio),
        );
        m.insert(
            "effective_skew_ratio".into(),
            JsonValue::Float(self.effective_skew_ratio),
        );
        if let Some(sid) = self.hottest_shard_id {
            m.insert("hottest_shard_id".into(), JsonValue::Int(sid as i64));
        }
        m.insert("cooldown_active".into(), JsonValue::Bool(self.cooldown_active));
        m.insert(
            "cooldown_remaining_secs".into(),
            JsonValue::Int(self.cooldown_remaining_secs as i64),
        );
        if let Some(ref plan) = self.recommended_plan {
            m.insert("recommended_plan".into(), plan.to_json());
        }
        JsonValue::Object(m)
    }
}

/// Autonomous hot-shard skew detector with deterministic tie-breaking and anti-oscillation cooldown.
#[derive(Debug, Clone)]
pub struct SkewDetector {
    config: SkewDetectorConfig,
    last_split_ns: Option<u64>,
    last_shard_split_ns: BTreeMap<u32, u64>,
}

impl SkewDetector {
    pub fn new(config: SkewDetectorConfig) -> Self {
        Self {
            config,
            last_split_ns: None,
            last_shard_split_ns: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &SkewDetectorConfig {
        &self.config
    }

    pub fn last_split_ns(&self) -> Option<u64> {
        self.last_split_ns
    }

    /// Record a completed split so cooldown guards against back-to-back split oscillation.
    pub fn record_split_completed(&mut self, source_shard_id: u32, completed_at_ns: u64) {
        self.last_split_ns = Some(
            self.last_split_ns
                .map_or(completed_at_ns, |prev| prev.max(completed_at_ns)),
        );
        self.last_shard_split_ns.insert(source_shard_id, completed_at_ns);
    }

    pub fn record_split_now(&mut self, source_shard_id: u32) {
        self.record_split_completed(source_shard_id, now_unix_nanos());
    }

    pub fn recommend_split(&self, samples: &[ShardLoadSample]) -> Option<SplitPlan> {
        self.evaluate(samples, now_unix_nanos()).recommended_plan
    }

    pub fn recommend_split_at(&self, samples: &[ShardLoadSample], now_ns: u64) -> Option<SplitPlan> {
        self.evaluate(samples, now_ns).recommended_plan
    }

    /// Deterministically analyze per-shard load samples and optionally recommend a [`SplitPlan`].
    pub fn evaluate(&self, samples: &[ShardLoadSample], now_ns: u64) -> SkewReport {
        // Deduplicate & order deterministically by shard_id (latest sample wins if duplicate).
        let mut by_shard: BTreeMap<u32, &ShardLoadSample> = BTreeMap::new();
        for s in samples {
            by_shard
                .entry(s.shard_id)
                .and_modify(|cur| {
                    if s.sampled_at_ns >= cur.sampled_at_ns {
                        *cur = s;
                    }
                })
                .or_insert(s);
        }
        let ordered: Vec<&ShardLoadSample> = by_shard.values().copied().collect();
        if ordered.is_empty() {
            return SkewReport {
                shard_count: 0,
                span_skew_ratio: 1.0,
                bytes_skew_ratio: 1.0,
                qps_skew_ratio: 1.0,
                latency_skew_ratio: 1.0,
                effective_skew_ratio: 1.0,
                hottest_shard_id: None,
                cooldown_active: false,
                cooldown_remaining_secs: 0,
                recommended_plan: None,
            };
        }

        let n = ordered.len() as f64;
        let total_spans: u64 = ordered.iter().map(|s| s.span_count).fold(0u64, u64::saturating_add);
        let max_shard_id = ordered.iter().map(|s| s.shard_id).max().unwrap_or(0);
        let new_shard_id = max_shard_id.saturating_add(1);

        let sanitize = |v: f64| if v.is_finite() && v > 0.0 { v } else { 0.0 };

        let (span_max, span_hot_sid, span_ratio) = {
            let mut best = (0u64, ordered[0].shard_id);
            let mut sum = 0.0f64;
            for s in &ordered {
                sum += s.span_count as f64;
                if s.span_count > best.0 {
                    best = (s.span_count, s.shard_id);
                }
            }
            let mean = sum / n;
            let ratio = if mean > 0.0 { best.0 as f64 / mean } else { 1.0 };
            (best.0, best.1, ratio)
        };

        let (bytes_max, bytes_hot_sid, bytes_ratio) = {
            let mut best = (0u64, ordered[0].shard_id);
            let mut sum = 0.0f64;
            for s in &ordered {
                sum += s.disk_bytes as f64;
                if s.disk_bytes > best.0 {
                    best = (s.disk_bytes, s.shard_id);
                }
            }
            let mean = sum / n;
            let ratio = if mean > 0.0 { best.0 as f64 / mean } else { 1.0 };
            (best.0, best.1, ratio)
        };

        let (_qps_max, qps_hot_sid, qps_ratio) = {
            let mut best = (-1.0f64, ordered[0].shard_id);
            let mut sum = 0.0f64;
            for s in &ordered {
                let q = sanitize(s.ingest_qps);
                sum += q;
                if q > best.0 {
                    best = (q, s.shard_id);
                }
            }
            let mean = sum / n;
            let ratio = if mean > 0.0 { best.0 / mean } else { 1.0 };
            (best.0.max(0.0), best.1, ratio)
        };

        let (lat_max, lat_hot_sid, lat_ratio) = {
            let mut best = (-1.0f64, ordered[0].shard_id);
            let mut sum = 0.0f64;
            for s in &ordered {
                let l = sanitize(s.p99_latency_ms);
                sum += l;
                if l > best.0 {
                    best = (l, s.shard_id);
                }
            }
            let mean = sum / n;
            let ratio = if mean > 0.0 { best.0 / mean } else { 1.0 };
            (best.0.max(0.0), best.1, ratio)
        };

        let effective_skew_ratio = span_ratio
            .max(bytes_ratio)
            .max(qps_ratio)
            .max(lat_ratio);

        let hottest_shard_id = Some(if bytes_ratio >= span_ratio && bytes_ratio >= qps_ratio {
            bytes_hot_sid
        } else if span_ratio >= qps_ratio {
            span_hot_sid
        } else {
            qps_hot_sid
        });

        let cooldown_ns = self.config.cooldown_secs.saturating_mul(1_000_000_000);
        let (cooldown_active, cooldown_remaining_secs) = match self.last_split_ns {
            Some(last) if cooldown_ns > 0 && now_ns < last.saturating_add(cooldown_ns) => {
                let rem_ns = last.saturating_add(cooldown_ns).saturating_sub(now_ns);
                (true, rem_ns.div_ceil(1_000_000_000))
            }
            _ => (false, 0),
        };

        if cooldown_active {
            return SkewReport {
                shard_count: ordered.len(),
                span_skew_ratio: span_ratio,
                bytes_skew_ratio: bytes_ratio,
                qps_skew_ratio: qps_ratio,
                latency_skew_ratio: lat_ratio,
                effective_skew_ratio,
                hottest_shard_id,
                cooldown_active: true,
                cooldown_remaining_secs,
                recommended_plan: None,
            };
        }

        // Consistent hashing moves ~1/(N+1) of cluster keys onto the newly added shard.
        let est_migrating = if total_spans == 0 {
            0
        } else {
            (total_spans / (ordered.len() as u64 + 1)).max(1)
        };

        let mut recommended: Option<SplitPlan> = None;

        // 1. Hard capacity limits (work even on a single-shard cluster).
        if self.config.max_shard_bytes > 0 && bytes_max >= self.config.max_shard_bytes {
            recommended = Some(SplitPlan {
                source_shard_id: bytes_hot_sid,
                new_shard_id,
                migrating_key_count_est: est_migrating,
                skew_ratio: bytes_ratio.max(effective_skew_ratio),
                reason: SplitReason::MaxShardBytesExceeded {
                    disk_bytes: bytes_max,
                    limit_bytes: self.config.max_shard_bytes,
                },
                created_at_ns: now_ns,
            });
        } else if self.config.max_shard_spans > 0 && span_max >= self.config.max_shard_spans {
            recommended = Some(SplitPlan {
                source_shard_id: span_hot_sid,
                new_shard_id,
                migrating_key_count_est: est_migrating,
                skew_ratio: span_ratio.max(effective_skew_ratio),
                reason: SplitReason::MaxShardSpansExceeded {
                    span_count: span_max,
                    limit_spans: self.config.max_shard_spans,
                },
                created_at_ns: now_ns,
            });
        } else if ordered.len() >= 2 && self.config.skew_ratio_threshold > 1.0 {
            // 2. Relative max/mean skew check guarded by min_shard_bytes & min_cluster_spans.
            let thresh = self.config.skew_ratio_threshold;
            let bytes_hot_sample = by_shard[&bytes_hot_sid];
            let span_hot_sample = by_shard[&span_hot_sid];
            let qps_hot_sample = by_shard[&qps_hot_sid];
            let lat_hot_sample = by_shard[&lat_hot_sid];

            let mut candidates: Vec<(f64, u32, &'static str)> = Vec::new();
            if bytes_ratio > thresh && bytes_hot_sample.disk_bytes >= self.config.min_shard_bytes {
                candidates.push((bytes_ratio, bytes_hot_sid, "disk_bytes"));
            }
            if span_ratio > thresh
                && total_spans >= self.config.min_cluster_spans
                && span_hot_sample.disk_bytes >= self.config.min_shard_bytes
            {
                candidates.push((span_ratio, span_hot_sid, "span_count"));
            }
            if qps_ratio > thresh && qps_hot_sample.disk_bytes >= self.config.min_shard_bytes {
                candidates.push((qps_ratio, qps_hot_sid, "ingest_qps"));
            }
            if lat_ratio > thresh
                && lat_max >= self.config.min_hot_p99_latency_ms
                && lat_hot_sample.disk_bytes >= self.config.min_shard_bytes
            {
                candidates.push((lat_ratio, lat_hot_sid, "p99_latency_ms"));
            }

            // Deterministic selection: highest skew ratio, tie-broken by metric priority & lowest shard_id.
            candidates.sort_by(|a, b| {
                b.0.total_cmp(&a.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(b.2))
            });
            if let Some((ratio, hot_sid, metric)) = candidates.first().copied() {
                recommended = Some(SplitPlan {
                    source_shard_id: hot_sid,
                    new_shard_id,
                    migrating_key_count_est: est_migrating,
                    skew_ratio: ratio,
                    reason: SplitReason::SkewRatioExceeded {
                        metric: metric.to_string(),
                        max_to_mean_ratio: ratio,
                        threshold: thresh,
                    },
                    created_at_ns: now_ns,
                });
            }
        }

        SkewReport {
            shard_count: ordered.len(),
            span_skew_ratio: span_ratio,
            bytes_skew_ratio: bytes_ratio,
            qps_skew_ratio: qps_ratio,
            latency_skew_ratio: lat_ratio,
            effective_skew_ratio,
            hottest_shard_id,
            cooldown_active: false,
            cooldown_remaining_secs: 0,
            recommended_plan: recommended,
        }
    }
}

// ── Deterministic Routing, Batch Checksums & Order-Independent Partition Digests ──────────────────

/// Canonical partition routing key for a [`Span`] matching [`ConsistentHashRing::route_span`].
pub fn span_routing_key(sp: &Span) -> String {
    let project_id = sp.attributes.get("project_id").and_then(|v| v.as_str());
    let tid = if sp.trace_id.is_zero() {
        None
    } else {
        Some(sp.trace_id.to_hex())
    };
    span_partition_key(tid.as_deref(), project_id).unwrap_or_else(|| sp.trace_id.to_hex())
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.update(&[1u8]);
            hash_str(h, v);
        }
        None => h.update(&[0u8]),
    }
}

/// Deterministic canonical BLAKE3-256 fingerprint of a [`Span`]'s semantic payload.
///
/// Invariant across memtable vs `.tseg` flush, Merkle hydration, and shard import/export so
/// source and target shards produce identical hashes for identical spans.
pub fn compute_span_canonical_blake3(sp: &Span) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb.rebalance.span.v1\0");
    h.update(&sp.trace_id.0);
    h.update(&sp.span_id.0);
    match sp.parent_span_id {
        Some(p) => {
            h.update(&[1u8]);
            h.update(&p.0);
        }
        None => h.update(&[0u8]),
    }
    hash_str(&mut h, &sp.session_id);
    hash_str(&mut h, &sp.conversation_id);
    hash_str(&mut h, &sp.user_id);
    hash_str(&mut h, &sp.agent_name);
    hash_str(&mut h, &sp.agent_version);
    hash_str(&mut h, &sp.generation_id);
    hash_str(&mut h, &sp.rollout_group_id);
    hash_str(&mut h, &sp.embodiment_id);
    hash_str(&mut h, &sp.name);
    hash_str(&mut h, &sp.operation_name);
    h.update(&[sp.kind as u8]);
    hash_str(&mut h, &sp.provider);
    hash_str(&mut h, &sp.model);
    h.update(&sp.start_ns.to_le_bytes());
    h.update(&sp.end_ns.to_le_bytes());
    h.update(&[sp.status as u8]);
    hash_str(&mut h, &sp.status_message);
    hash_str(&mut h, &sp.finish_reason);
    h.update(&sp.input_tokens.to_le_bytes());
    h.update(&sp.output_tokens.to_le_bytes());
    h.update(&sp.cache_read_tokens.to_le_bytes());
    h.update(&sp.cache_write_tokens.to_le_bytes());
    h.update(&sp.reasoning_tokens.to_le_bytes());
    let norm_cost = if sp.cost_usd == 0.0 || !sp.cost_usd.is_finite() {
        0.0f64
    } else {
        sp.cost_usd
    };
    h.update(&norm_cost.to_bits().to_le_bytes());
    h.update(&sp.step_index.to_le_bytes());
    hash_str(&mut h, &sp.tool_name);
    hash_str(&mut h, &sp.mcp_method);
    hash_str(&mut h, &sp.mcp_resource_uri);
    hash_str(&mut h, &sp.output_text);
    hash_str(&mut h, &sp.tool_args);
    hash_str(&mut h, &sp.tool_result);
    h.update(&(sp.input_messages.len() as u64).to_le_bytes());
    let mut canonical = String::new();
    for msg in &sp.input_messages {
        if msg.parts.is_some() {
            // Tag multipart messages with an impossible role length; leave flat digests intact.
            h.update(&u64::MAX.to_le_bytes());
            canonical.clear();
            msg.write_canonical(&mut canonical);
            h.update(&(canonical.len() as u64).to_le_bytes());
            h.update(canonical.as_bytes());
            continue;
        }
        hash_str(&mut h, &msg.role);
        hash_str(&mut h, &msg.content);
        hash_opt_str(&mut h, msg.name.as_deref());
        hash_opt_str(&mut h, msg.tool_call_id.as_deref());
        h.update(&(msg.tool_calls.len() as u64).to_le_bytes());
        for tc in &msg.tool_calls {
            hash_str(&mut h, &tc.id);
            hash_str(&mut h, &tc.name);
            hash_str(&mut h, &tc.arguments);
        }
    }
    hash_str(&mut h, &sp.experiment_id);
    hash_str(&mut h, &sp.dataset_item_id);
    match sp.forked_from_trace {
        Some(ft) => {
            h.update(&[1u8]);
            h.update(&ft.0);
        }
        None => h.update(&[0u8]),
    }
    match sp.forked_from_step {
        Some(step) => {
            h.update(&[1u8]);
            h.update(&step.to_le_bytes());
        }
        None => h.update(&[0u8]),
    }
    h.update(&(sp.tags.len() as u64).to_le_bytes());
    for tag in &sp.tags {
        hash_str(&mut h, tag);
    }
    h.update(&(sp.attributes.len() as u64).to_le_bytes());
    for (k, v) in &sp.attributes {
        hash_str(&mut h, k);
        hash_str(&mut h, &v.to_canonical_string());
    }
    h.update(&(sp.events.len() as u64).to_le_bytes());
    for ev in &sp.events {
        hash_str(&mut h, &ev.name);
        h.update(&ev.timestamp_ns.to_le_bytes());
        h.update(&(ev.attributes.len() as u64).to_le_bytes());
        for (k, v) in &ev.attributes {
            hash_str(&mut h, k);
            hash_str(&mut h, &v.to_canonical_string());
        }
    }
    h.finalize()
}

/// Deterministic BLAKE3-256 checksum over an ordered batch of spans transferred during backfill.
pub fn compute_span_batch_blake3(spans: &[Span]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb.rebalance.batch.v1\0");
    h.update(&(spans.len() as u64).to_le_bytes());
    for sp in spans {
        let sh = compute_span_canonical_blake3(sp);
        h.update(&sh);
    }
    h.finalize()
}

/// Order-independent, commutative, duplicate-sensitive cryptographic multiset digest over all
/// migrating spans in a partition (`XOR` + 256-bit wrapping `SUM` + exact span & trace counts).
///
/// Merging digests across multiple source shards yields the exact same digest as computing it
/// directly over the union on the target shard in `O(1)` memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionDigest {
    pub span_count: u64,
    pub trace_count: u64,
    pub xor_digest: [u8; 32],
    pub sum_digest: [u64; 4],
    pub blake3_digest: [u8; 32],
    pub blake3_hex: String,
    pub trace_ids: BTreeSet<String>,
}

impl PartitionDigest {
    pub fn empty() -> Self {
        Self::finalize_from_accumulators(0, [0u8; 32], [0u64; 4], BTreeSet::new())
    }

    pub fn from_spans(spans: &[Span]) -> Self {
        let mut acc = PartitionDigestAccumulator::default();
        for sp in spans {
            acc.record_span(sp);
        }
        acc.finish()
    }

    /// Commutatively & associatively merge per-shard digests into a single cluster-wide digest.
    pub fn merge(parts: &[PartitionDigest]) -> Self {
        let mut total_spans = 0u64;
        let mut xor = [0u8; 32];
        let mut sum = [0u64; 4];
        let mut traces = BTreeSet::new();
        for p in parts {
            total_spans = total_spans.saturating_add(p.span_count);
            for (dst, src) in xor.iter_mut().zip(p.xor_digest.iter()) {
                *dst ^= *src;
            }
            for (dst, &src) in sum.iter_mut().zip(p.sum_digest.iter()) {
                *dst = dst.wrapping_add(src);
            }
            traces.extend(p.trace_ids.iter().cloned());
        }
        Self::finalize_from_accumulators(total_spans, xor, sum, traces)
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.span_count == other.span_count
            && self.trace_count == other.trace_count
            && self.xor_digest == other.xor_digest
            && self.sum_digest == other.sum_digest
            && self.blake3_digest == other.blake3_digest
    }

    fn finalize_from_accumulators(
        span_count: u64,
        xor_digest: [u8; 32],
        sum_digest: [u64; 4],
        trace_ids: BTreeSet<String>,
    ) -> Self {
        let trace_count = trace_ids.len() as u64;
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb.rebalance.partition_digest.v1\0");
        h.update(&span_count.to_le_bytes());
        h.update(&trace_count.to_le_bytes());
        h.update(&xor_digest);
        for limb in &sum_digest {
            h.update(&limb.to_le_bytes());
        }
        let blake3_digest = h.finalize();
        let blake3_hex = hex_encode(&blake3_digest);
        Self {
            span_count,
            trace_count,
            xor_digest,
            sum_digest,
            blake3_digest,
            blake3_hex,
            trace_ids,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("span_count".into(), JsonValue::Int(self.span_count as i64));
        m.insert("trace_count".into(), JsonValue::Int(self.trace_count as i64));
        m.insert("blake3_hex".into(), JsonValue::String(self.blake3_hex.clone()));
        m.insert("xor_hex".into(), JsonValue::String(hex_encode(&self.xor_digest)));
        JsonValue::Object(m)
    }
}

/// Streaming O(1)-memory accumulator for [`PartitionDigest`].
#[derive(Default)]
pub struct PartitionDigestAccumulator {
    span_count: u64,
    xor_digest: [u8; 32],
    sum_digest: [u64; 4],
    trace_ids: BTreeSet<String>,
}

impl PartitionDigestAccumulator {
    pub fn record_span(&mut self, sp: &Span) {
        let hash = compute_span_canonical_blake3(sp);
        self.span_count = self.span_count.saturating_add(1);
        for (dst, src) in self.xor_digest.iter_mut().zip(hash.iter()) {
            *dst ^= *src;
        }
        let (limbs, _) = hash.as_chunks::<8>();
        for (dst, &chunk) in self.sum_digest.iter_mut().zip(limbs.iter()) {
            *dst = dst.wrapping_add(u64::from_le_bytes(chunk));
        }
        self.trace_ids.insert(sp.trace_id.to_hex());
    }

    pub fn finish(self) -> PartitionDigest {
        PartitionDigest::finalize_from_accumulators(
            self.span_count,
            self.xor_digest,
            self.sum_digest,
            self.trace_ids,
        )
    }
}

// ── Durable KMS-Encrypted Journal (`TRBL01` + CRC32C) ─────────────────────────────────────────────

/// Resumable per-source-shard pagination checkpoint persisted during `Backfilling`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationCheckpoint {
    pub source_shard_id: u32,
    pub next_offset: usize,
    pub spans_exported: u64,
    pub batches_transferred: u64,
    pub last_batch_blake3_hex: String,
    pub completed: bool,
}

impl MigrationCheckpoint {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "source_shard_id".into(),
            JsonValue::Int(self.source_shard_id as i64),
        );
        m.insert("next_offset".into(), JsonValue::Int(self.next_offset as i64));
        m.insert(
            "spans_exported".into(),
            JsonValue::Int(self.spans_exported as i64),
        );
        m.insert(
            "batches_transferred".into(),
            JsonValue::Int(self.batches_transferred as i64),
        );
        m.insert(
            "last_batch_blake3_hex".into(),
            JsonValue::String(self.last_batch_blake3_hex.clone()),
        );
        m.insert("completed".into(), JsonValue::Bool(self.completed));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let source_shard_id = v
            .get("source_shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("checkpoint missing source_shard_id".into()))?
            as u32;
        Ok(Self {
            source_shard_id,
            next_offset: v.get("next_offset").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
            spans_exported: v.get("spans_exported").and_then(|x| x.as_u64()).unwrap_or(0),
            batches_transferred: v
                .get("batches_transferred")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            last_batch_blake3_hex: v
                .get("last_batch_blake3_hex")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            completed: v.get("completed").and_then(|x| x.as_bool()).unwrap_or(false),
        })
    }
}

/// Complete durable migration record persisted in the `TRBL01` journal.
#[derive(Debug, Clone)]
pub struct MigrationRecord {
    pub migration_id: String,
    pub rebalance_epoch: u64,
    pub ring_epoch_before: u64,
    pub ring_epoch_after: Option<u64>,
    pub source_shard_ids: Vec<u32>,
    pub new_shard_id: u32,
    pub new_endpoints: Vec<String>,
    pub source_ring: ConsistentHashRing,
    pub target_ring: ConsistentHashRing,
    pub dual_write_active: bool,
    pub phase: RebalancePhase,
    pub prune_completed: bool,
    pub checkpoints: BTreeMap<u32, MigrationCheckpoint>,
    pub spans_migrated: u64,
    pub traces_migrated: u64,
    pub source_traces_pruned: u64,
    pub migrated_traces_by_source: BTreeMap<u32, Vec<String>>,
    pub verification_digest_hex: Option<String>,
    pub verification_span_count: u64,
    pub verification_trace_count: u64,
    pub reason: Option<String>,
    pub started_ns: u64,
    pub updated_ns: u64,
    pub completed_ns: Option<u64>,
}

impl MigrationRecord {
    pub fn to_active_migration(&self) -> ActiveMigration {
        ActiveMigration {
            migration_id: self.migration_id.clone(),
            new_shard_id: self.new_shard_id,
            new_endpoints: self.new_endpoints.clone(),
            target_ring: self.target_ring.clone(),
            dual_write_active: self.dual_write_active,
            phase: self.phase.clone(),
            spans_migrated: self.spans_migrated,
            traces_migrated: self.traces_migrated,
            source_traces_pruned: self.source_traces_pruned,
            started_ns: self.started_ns,
            completed_ns: self.completed_ns,
            source_shards: Vec::new(),
            pending_prune_sources: Vec::new(),
            prune_source: true,
            cutover_epoch: 0,
            last_error: None,
            register_outcome_unknown: false,
            route_fence_epoch: 0,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "migration_id".into(),
            JsonValue::String(self.migration_id.clone()),
        );
        m.insert("rebalance_epoch".into(), epoch_json(self.rebalance_epoch));
        m.insert("ring_epoch_before".into(), epoch_json(self.ring_epoch_before));
        if let Some(after) = self.ring_epoch_after {
            m.insert("ring_epoch_after".into(), epoch_json(after));
        }
        m.insert(
            "source_shard_ids".into(),
            JsonValue::Array(
                self.source_shard_ids
                    .iter()
                    .map(|&id| JsonValue::Int(id as i64))
                    .collect(),
            ),
        );
        m.insert("new_shard_id".into(), JsonValue::Int(self.new_shard_id as i64));
        m.insert(
            "new_endpoints".into(),
            JsonValue::Array(
                self.new_endpoints
                    .iter()
                    .map(|e| JsonValue::String(e.clone()))
                    .collect(),
            ),
        );
        m.insert("source_ring".into(), self.source_ring.to_json());
        m.insert("target_ring".into(), self.target_ring.to_json());
        m.insert(
            "dual_write_active".into(),
            JsonValue::Bool(self.dual_write_active),
        );
        m.insert("phase".into(), JsonValue::String(self.phase.as_str().into()));
        if let RebalancePhase::Aborted(ref err) = self.phase {
            m.insert("error".into(), JsonValue::String(err.clone()));
        }
        m.insert("prune_completed".into(), JsonValue::Bool(self.prune_completed));
        let mut ck_obj = BTreeMap::new();
        for (&sid, ck) in &self.checkpoints {
            ck_obj.insert(sid.to_string(), ck.to_json());
        }
        m.insert("checkpoints".into(), JsonValue::Object(ck_obj));
        m.insert(
            "spans_migrated".into(),
            JsonValue::Int(self.spans_migrated as i64),
        );
        m.insert(
            "traces_migrated".into(),
            JsonValue::Int(self.traces_migrated as i64),
        );
        m.insert(
            "source_traces_pruned".into(),
            JsonValue::Int(self.source_traces_pruned as i64),
        );
        let mut mt_obj = BTreeMap::new();
        for (&sid, tids) in &self.migrated_traces_by_source {
            mt_obj.insert(
                sid.to_string(),
                JsonValue::Array(tids.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        m.insert("migrated_traces_by_source".into(), JsonValue::Object(mt_obj));
        if let Some(ref d) = self.verification_digest_hex {
            m.insert(
                "verification_digest_hex".into(),
                JsonValue::String(d.clone()),
            );
        }
        m.insert(
            "verification_span_count".into(),
            JsonValue::Int(self.verification_span_count as i64),
        );
        m.insert(
            "verification_trace_count".into(),
            JsonValue::Int(self.verification_trace_count as i64),
        );
        if let Some(ref r) = self.reason {
            m.insert("reason".into(), JsonValue::String(r.clone()));
        }
        m.insert("started_ns".into(), JsonValue::Int(self.started_ns as i64));
        m.insert("updated_ns".into(), JsonValue::Int(self.updated_ns as i64));
        if let Some(done) = self.completed_ns {
            m.insert("completed_ns".into(), JsonValue::Int(done as i64));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let migration_id = v
            .get("migration_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("TRBL01 record missing migration_id".into()))?
            .to_string();
        let rebalance_epoch = v
            .get("rebalance_epoch")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let ring_epoch_before = v
            .get("ring_epoch_before")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let ring_epoch_after = v.get("ring_epoch_after").and_then(|x| x.as_u64());
        let source_shard_ids = v
            .get("source_shard_ids")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_u64().map(|u| u as u32))
                    .collect()
            })
            .unwrap_or_default();
        let new_shard_id = v
            .get("new_shard_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TRBL01 record missing new_shard_id".into()))?
            as u32;
        let new_endpoints = v
            .get("new_endpoints")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let source_ring = ring_from_json(
            v.get("source_ring")
                .ok_or_else(|| DbError::Corruption("TRBL01 record missing source_ring".into()))?,
        )?;
        let target_ring = ring_from_json(
            v.get("target_ring")
                .ok_or_else(|| DbError::Corruption("TRBL01 record missing target_ring".into()))?,
        )?;
        let dual_write_active = v
            .get("dual_write_active")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let phase = match v.get("phase").and_then(|x| x.as_str()).unwrap_or("ABORTED") {
            "PREPARING" => RebalancePhase::Preparing,
            "BACKFILLING" => RebalancePhase::Backfilling,
            "VERIFYING" => RebalancePhase::Verifying,
            "PRUNING" => RebalancePhase::Pruning,
            "COMMITTED" => RebalancePhase::Committed,
            _ => RebalancePhase::Aborted(
                v.get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("recovered aborted migration")
                    .to_string(),
            ),
        };
        let prune_completed = v
            .get("prune_completed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let mut checkpoints = BTreeMap::new();
        if let Some(ck_map) = v.get("checkpoints").and_then(|x| x.as_object()) {
            for (k, ck_v) in ck_map {
                let sid: u32 = k.parse().map_err(|_| {
                    DbError::Corruption(format!("TRBL01 invalid checkpoint shard key '{k}'"))
                })?;
                checkpoints.insert(sid, MigrationCheckpoint::from_json(ck_v)?);
            }
        }
        let mut migrated_traces_by_source = BTreeMap::new();
        if let Some(mt_map) = v.get("migrated_traces_by_source").and_then(|x| x.as_object()) {
            for (k, arr_v) in mt_map {
                let sid: u32 = k.parse().map_err(|_| {
                    DbError::Corruption(format!("TRBL01 invalid migrated_traces key '{k}'"))
                })?;
                let list: Vec<String> = arr_v
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|e| e.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                migrated_traces_by_source.insert(sid, list);
            }
        }
        Ok(Self {
            migration_id,
            rebalance_epoch,
            ring_epoch_before,
            ring_epoch_after,
            source_shard_ids,
            new_shard_id,
            new_endpoints,
            source_ring,
            target_ring,
            dual_write_active,
            phase,
            prune_completed,
            checkpoints,
            spans_migrated: v.get("spans_migrated").and_then(|x| x.as_u64()).unwrap_or(0),
            traces_migrated: v.get("traces_migrated").and_then(|x| x.as_u64()).unwrap_or(0),
            source_traces_pruned: v
                .get("source_traces_pruned")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            migrated_traces_by_source,
            verification_digest_hex: v
                .get("verification_digest_hex")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            verification_span_count: v
                .get("verification_span_count")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            verification_trace_count: v
                .get("verification_trace_count")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            reason: v.get("reason").and_then(|x| x.as_str()).map(|s| s.to_string()),
            started_ns: v.get("started_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            updated_ns: v.get("updated_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            completed_ns: v.get("completed_ns").and_then(|x| x.as_u64()),
        })
    }
}

/// Top-level snapshot persisted atomically into the `TRBL01` journal.
#[derive(Debug, Clone)]
pub struct JournalSnapshot {
    pub rebalance_epoch: u64,
    pub ring_epoch: u64,
    pub active_ring: ConsistentHashRing,
    pub records: Vec<MigrationRecord>,
}

impl JournalSnapshot {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("rebalance_epoch".into(), epoch_json(self.rebalance_epoch));
        m.insert("ring_epoch".into(), epoch_json(self.ring_epoch));
        m.insert("active_ring".into(), self.active_ring.to_json());
        m.insert(
            "records".into(),
            JsonValue::Array(self.records.iter().map(|r| r.to_json()).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let rebalance_epoch = v
            .get("rebalance_epoch")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let ring_epoch = v.get("ring_epoch").and_then(|x| x.as_u64()).unwrap_or(0);
        let active_ring = ring_from_json(
            v.get("active_ring")
                .ok_or_else(|| DbError::Corruption("TRBL01 snapshot missing active_ring".into()))?,
        )?;
        let mut records = Vec::new();
        if let Some(arr) = v.get("records").and_then(|x| x.as_array()) {
            for item in arr {
                records.push(MigrationRecord::from_json(item)?);
            }
        }
        Ok(Self {
            rebalance_epoch,
            ring_epoch,
            active_ring,
            records,
        })
    }
}

/// Epochs are `u64`. Values above `i64::MAX` are written as exact decimal strings so a reload
/// keeps them instead of a wrapped negative integer (`TRA-65`). Smaller values keep the JSON
/// integer form, and the `as_u64` readers accept both.
fn epoch_json(epoch: u64) -> JsonValue {
    match i64::try_from(epoch) {
        Ok(small) => JsonValue::Int(small),
        Err(_) => JsonValue::String(epoch.to_string()),
    }
}

fn ring_from_json(v: &JsonValue) -> Result<ConsistentHashRing> {
    let vnodes = v
        .get("vnodes_per_shard")
        .and_then(|x| x.as_u64())
        .unwrap_or(DEFAULT_VNODES_PER_SHARD as u64) as u32;
    let mut ring = ConsistentHashRing::new(vnodes);
    if let Some(shards) = v.get("shards").and_then(|x| x.as_array()) {
        for sg in shards {
            if let Some(sid) = sg.get("shard_id").and_then(|x| x.as_u64()) {
                let eps: Vec<String> = sg
                    .get("endpoints")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|e| e.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                ring.add_shard(sid as u32, eps);
            }
        }
    }
    Ok(ring)
}

/// Crash-atomic, CRC32C-verified, optionally KMS-AEAD-encrypted `TRBL01` journal persisted with
/// `0600` permissions.
#[derive(Clone)]
pub struct RebalanceJournal {
    path: PathBuf,
    key_ring: Option<KeyRing>,
    io_lock: Arc<Mutex<()>>,
}

impl RebalanceJournal {
    pub fn open(path: impl Into<PathBuf>, key_ring: Option<KeyRing>) -> Self {
        Self {
            path: path.into(),
            key_ring,
            io_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_encrypted(&self) -> bool {
        self.key_ring.is_some()
    }

    /// Persist a [`JournalSnapshot`] atomically (`0600` perms, fsync file + rename + fsync dir).
    pub fn save(&self, snapshot: &JournalSnapshot) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut bounded = snapshot.clone();
        if bounded.records.len() > MAX_JOURNAL_HISTORY {
            let drain_n = bounded.records.len() - MAX_JOURNAL_HISTORY;
            bounded.records.drain(0..drain_n);
        }
        let plain = bounded.to_json().to_canonical_string().into_bytes();
        let (flags, payload) = if let Some(ref kr) = self.key_ring {
            let sealed = kr.encrypt(TRBL_JOURNAL_AAD, &plain)?;
            (TRBL_FLAG_ENCRYPTED, sealed)
        } else {
            (0u32, plain)
        };
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| DbError::InvalidArgument("TRBL01 journal exceeds 4 GiB".into()))?;
        let mut buf = Vec::with_capacity(6 + 2 + 4 + 4 + payload.len() + 4);
        buf.extend_from_slice(TRBL_JOURNAL_MAGIC);
        buf.extend_from_slice(&TRBL_JOURNAL_VERSION.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&payload_len.to_le_bytes());
        buf.extend_from_slice(&payload);
        let checksum = crc32c(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());

        atomic_write_0600(&self.path, &buf)
    }

    /// Load and strictly validate the `TRBL01` journal (fails closed on CRC32C, magic, downgrade,
    /// missing KMS key, or AEAD tag tamper).
    pub fn load(&self) -> Result<Option<JournalSnapshot>> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !self.path.exists() {
            return Ok(None);
        }
        if let Ok(md) = fs::symlink_metadata(&self.path)
            && md.file_type().is_symlink()
        {
            return Err(DbError::InvalidArgument(format!(
                "refusing to read symlinked TRBL01 journal '{}'",
                self.path.display()
            )));
        }
        let raw = fs::read(&self.path)?;
        if raw.len() < 6 + 2 + 4 + 4 + 4 {
            return Err(DbError::Corruption(format!(
                "TRBL01 journal truncated ({} bytes)",
                raw.len()
            )));
        }
        if &raw[0..6] != TRBL_JOURNAL_MAGIC {
            return Err(DbError::Corruption(
                "invalid TRBL01 journal magic header".into(),
            ));
        }
        let stored_crc = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
        let actual_crc = crc32c(&raw[..raw.len() - 4]);
        if stored_crc != actual_crc {
            return Err(DbError::Corruption(format!(
                "TRBL01 journal CRC32C mismatch (expected {stored_crc:#010x}, computed {actual_crc:#010x})"
            )));
        }
        let version = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        if version != TRBL_JOURNAL_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported TRBL01 journal version {version}"
            )));
        }
        let flags = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let payload_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        if 16usize.saturating_add(payload_len).saturating_add(4) != raw.len() {
            return Err(DbError::Corruption(format!(
                "TRBL01 journal payload length mismatch (header={payload_len}, actual={})",
                raw.len().saturating_sub(20)
            )));
        }
        let payload = &raw[16..16 + payload_len];
        let is_enc_flag = (flags & TRBL_FLAG_ENCRYPTED) != 0;
        let is_enc_env = is_aead_envelope(payload);

        let plaintext = match (&self.key_ring, is_enc_flag || is_enc_env) {
            (Some(kr), true) => kr.decrypt(TRBL_JOURNAL_AAD, payload)?,
            (Some(_), false) => {
                return Err(DbError::Corruption(
                    "plaintext TRBL01 journal rejected while KMS KeyRing is configured (downgrade protection)"
                        .into(),
                ));
            }
            (None, true) => {
                return Err(DbError::Corruption(
                    "TRBL01 journal is KMS-encrypted but no KeyRing was provided".into(),
                ));
            }
            (None, false) => payload.to_vec(),
        };

        let text = std::str::from_utf8(&plaintext)
            .map_err(|e| DbError::Corruption(format!("TRBL01 journal invalid UTF-8: {e}")))?;
        let val = json::parse(text)?;
        Ok(Some(JournalSnapshot::from_json(&val)?))
    }
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing to overwrite symlinked TRBL01 journal '{}'",
            path.display()
        )));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rebalancer_journal.trbl");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(DbError::Io(e));
        }
    }
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = crate::storage::kernel_io::sync_dir(parent);
    Ok(())
}

// ── Trait-Based Shard Transport (In-Process TrajectDb + Real HTTP/HTTPS) ──────────────────────────

/// Paginated batch exported from a source shard during online backfill.
#[derive(Debug, Clone)]
pub struct ExportedSpanBatch {
    pub source_shard_id: u32,
    pub offset: usize,
    pub next_offset: usize,
    pub eof: bool,
    pub spans: Vec<Span>,
    pub batch_blake3: [u8; 32],
}

/// Abstract shard transport used by [`ShardSplitController`].
///
/// Implemented both for direct in-process [`TrajectDb`] handles ([`InProcessTrajectDbTransport`])
/// and real networked TrajectDB shard HTTP/HTTPS servers ([`HttpShardSplitTransport`]).
pub trait ShardSplitTransport: Send + Sync {
    /// Pre-flight health probe against a shard.
    fn health_check(&self, shard_id: u32, endpoints: &[String]) -> Result<()>;

    /// Live write path (routed writes and synchronous dual-writes).
    fn ingest_spans(&self, shard_id: u32, endpoints: &[String], spans: Vec<Span>) -> Result<usize>;

    /// Idempotent deduplicated span import used during `Backfilling`, verifying the per-batch
    /// BLAKE3-256 checksum BEFORE writing into the target shard.
    fn import_spans_verified(
        &self,
        shard_id: u32,
        endpoints: &[String],
        spans: Vec<Span>,
        expected_batch_blake3: &[u8; 32],
    ) -> Result<usize>;

    /// Paginated MVCC-snapshot export of hydrated spans from a shard.
    fn export_spans_page(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ExportedSpanBatch>;

    /// Return the per-column `CLEAR COLUMN` mode (`Level1Timestamp` vs `Level2Epoch`) for all
    /// cleared built-in `spans` extension columns on `shard_id`, or `None` when a legacy replica
    /// does not advertise `spans_clear_modes`.
    fn spans_clear_modes(
        &self,
        _shard_id: u32,
        _endpoints: &[String],
    ) -> Result<Option<BTreeMap<String, crate::engine::SpansClearMode>>> {
        Ok(None)
    }

    /// Release an export snapshot early on completion or abort.
    fn release_export_snapshot(&self, _shard_id: u32, _endpoints: &[String], _export_id: &str) {}

    /// Flush shard WAL/memtable to durable columnar `.tseg` storage.
    fn flush_shard(&self, shard_id: u32, endpoints: &[String]) -> Result<()>;

    /// Idempotently prune migrated traces from a shard (post-cutover source prune OR abort target wipe).
    fn prune_traces(
        &self,
        shard_id: u32,
        endpoints: &[String],
        trace_ids: &[String],
        prune_scores: bool,
    ) -> Result<u64>;

    /// Execute SQL on a single shard (used for scatter-gather reads).
    fn query_sql(&self, shard_id: u32, endpoints: &[String], sql: &str) -> Result<QueryResult>;

    /// Lookup hydrated spans for a single trace on its owning shard.
    fn get_trace_spans(
        &self,
        shard_id: u32,
        endpoints: &[String],
        trace_id: &str,
    ) -> Result<Vec<Span>>;

    /// Compute the deterministic order-independent [`PartitionDigest`] over all spans on `shard_id`
    /// whose routing key belongs to `target_shard_id` under `target_ring`.
    fn compute_migrating_digest(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        target_ring: &ConsistentHashRing,
        target_shard_id: u32,
        page_size: usize,
    ) -> Result<PartitionDigest> {
        self.compute_migrating_digest_with_attempts(
            shard_id,
            endpoints,
            export_id,
            target_ring,
            target_shard_id,
            page_size,
            5,
        )
    }

    /// Like [`Self::compute_migrating_digest`], bounding total export attempts (for example `1`
    /// while holding the cutover lock so conflicts fail fast without prolonging the lock hold).
    #[allow(clippy::too_many_arguments)]
    fn compute_migrating_digest_with_attempts(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        target_ring: &ConsistentHashRing,
        target_shard_id: u32,
        page_size: usize,
        max_attempts: u32,
    ) -> Result<PartitionDigest> {
        let max_attempts = max_attempts.max(1);
        let limit = page_size.clamp(1, 2_000);
        let mut attempt = 1u32;
        loop {
            let attempt_export_id = if attempt == 1 {
                export_id.to_string()
            } else {
                format!("{export_id}-a{attempt}")
            };
            let mut offset = 0usize;
            let mut acc = PartitionDigestAccumulator::default();
            let mut restart = false;
            loop {
                match self.export_spans_page(
                    shard_id,
                    endpoints,
                    &attempt_export_id,
                    offset,
                    limit,
                ) {
                    Ok(page) => {
                        let count = page.spans.len();
                        for sp in &page.spans {
                            let key = span_routing_key(sp);
                            if target_ring.route(&key).map(|s| s.shard_id) == Some(target_shard_id) {
                                acc.record_span(sp);
                            }
                        }
                        offset = page.next_offset;
                        if page.eof || count == 0 {
                            break;
                        }
                    }
                    Err(DbError::Conflict(msg)) if attempt < max_attempts => {
                        self.release_export_snapshot(shard_id, endpoints, &attempt_export_id);
                        eprintln!(
                            "[trajectdb][rebalancer] digest export from shard {shard_id} (export_id={attempt_export_id}) attempt {attempt}/{max_attempts} conflicted: {msg}; restarting from offset 0"
                        );
                        attempt += 1;
                        restart = true;
                        break;
                    }
                    Err(e) => {
                        self.release_export_snapshot(shard_id, endpoints, &attempt_export_id);
                        return Err(e);
                    }
                }
            }
            if restart {
                continue;
            }
            self.release_export_snapshot(shard_id, endpoints, &attempt_export_id);
            return Ok(acc.finish());
        }
    }
}

/// Real in-process [`ShardSplitTransport`] backed directly by live [`TrajectDb`] shard instances.
#[derive(Clone, Default)]
pub struct InProcessTrajectDbTransport {
    shards: Arc<RwLock<BTreeMap<u32, Arc<TrajectDb>>>>,
}

impl InProcessTrajectDbTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_shard(&self, shard_id: u32, db: Arc<TrajectDb>) -> Result<()> {
        let mut g = self
            .shards
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.insert(shard_id, db);
        Ok(())
    }

    pub fn get_shard(&self, shard_id: u32) -> Result<Arc<TrajectDb>> {
        let g = self
            .shards
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.get(&shard_id)
            .cloned()
            .ok_or_else(|| DbError::NotFound(format!("shard {shard_id} not registered in transport")))
    }

    pub fn shard_ids(&self) -> Vec<u32> {
        self.shards
            .read()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }
}

impl ShardSplitTransport for InProcessTrajectDbTransport {
    fn health_check(&self, shard_id: u32, _endpoints: &[String]) -> Result<()> {
        let db = self.get_shard(shard_id)?;
        let _ = db.stats()?;
        Ok(())
    }

    fn ingest_spans(&self, shard_id: u32, _endpoints: &[String], spans: Vec<Span>) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let db = self.get_shard(shard_id)?;
        let ids = db.ingest_spans_dedup_trusted(spans)?;
        Ok(ids.len())
    }

    fn import_spans_verified(
        &self,
        shard_id: u32,
        _endpoints: &[String],
        spans: Vec<Span>,
        expected_batch_blake3: &[u8; 32],
    ) -> Result<usize> {
        let actual = compute_span_batch_blake3(&spans);
        if &actual != expected_batch_blake3 {
            return Err(DbError::Corruption(format!(
                "backfill batch BLAKE3 mismatch on target shard {shard_id}: expected {}, got {}",
                hex_encode(expected_batch_blake3),
                hex_encode(&actual)
            )));
        }
        if spans.is_empty() {
            return Ok(0);
        }
        let db = self.get_shard(shard_id)?;
        let ids = db.import_rebalanced_spans(spans)?;
        Ok(ids.len())
    }

    fn export_spans_page(
        &self,
        shard_id: u32,
        _endpoints: &[String],
        export_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ExportedSpanBatch> {
        let db = self.get_shard(shard_id)?;
        let eff_limit = limit.clamp(1, 2_000);
        let spans = db.export_rebalanced_spans_page_for_key(export_id, offset, eff_limit)?;
        let batch_blake3 = compute_span_batch_blake3(&spans);
        let len = spans.len();
        Ok(ExportedSpanBatch {
            source_shard_id: shard_id,
            offset,
            next_offset: offset.saturating_add(len),
            eof: len < eff_limit,
            spans,
            batch_blake3,
        })
    }

    fn spans_clear_modes(
        &self,
        shard_id: u32,
        _endpoints: &[String],
    ) -> Result<Option<BTreeMap<String, crate::engine::SpansClearMode>>> {
        let db = self.get_shard(shard_id)?;
        db.spans_clear_modes().map(Some)
    }

    fn release_export_snapshot(&self, shard_id: u32, _endpoints: &[String], export_id: &str) {
        if let Ok(db) = self.get_shard(shard_id) {
            db.release_export_snapshot(export_id);
        }
    }

    fn flush_shard(&self, shard_id: u32, _endpoints: &[String]) -> Result<()> {
        let db = self.get_shard(shard_id)?;
        db.flush()
    }

    fn prune_traces(
        &self,
        shard_id: u32,
        _endpoints: &[String],
        trace_ids: &[String],
        prune_scores: bool,
    ) -> Result<u64> {
        if trace_ids.is_empty() {
            return Ok(0);
        }
        let db = self.get_shard(shard_id)?;
        let mut parsed = Vec::with_capacity(trace_ids.len());
        for raw in trace_ids {
            parsed.push(TraceId::parse_flexible(raw)?);
        }
        db.purge_trace_spans_batch(&parsed)?;
        if prune_scores {
            let _ = db.purge_trace_scores_batch(&parsed)?;
        }
        Ok(parsed.len() as u64)
    }

    fn query_sql(&self, shard_id: u32, _endpoints: &[String], sql: &str) -> Result<QueryResult> {
        let db = self.get_shard(shard_id)?;
        db.query(sql)
    }

    fn get_trace_spans(
        &self,
        shard_id: u32,
        _endpoints: &[String],
        trace_id: &str,
    ) -> Result<Vec<Span>> {
        let db = self.get_shard(shard_id)?;
        db.get_trace_spans_hydrated_by_str(trace_id)
    }
}

/// Real networked HTTP/1.1 (+ optional TLS/mTLS + Bearer API key) [`ShardSplitTransport`]
/// targeting live TrajectDB HTTP shard servers.
#[derive(Clone)]
pub struct HttpShardSplitTransport {
    api_key: Option<String>,
    tls: Option<TlsClientConfig>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl Default for HttpShardSplitTransport {
    fn default() -> Self {
        Self::new()
    }
}

const MAX_HTTP_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADER_COUNT: usize = 128;
const MAX_HTTP_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

fn validate_url_token(val: &str, field: &str) -> Result<()> {
    if val.is_empty() || val.len() > 128 {
        return Err(DbError::InvalidArgument(format!(
            "invalid {field}: length must be 1..=128"
        )));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid {field} '{val}': only ASCII alphanumeric, '-', and '_' are allowed"
        )));
    }
    Ok(())
}

fn validate_http_header_value(val: &str, name: &str) -> Result<()> {
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(format!(
            "invalid {name}: contains forbidden CR/LF or control characters"
        )));
    }
    Ok(())
}

fn validate_http_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || path.len() > 4096
        || path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid HTTP request path '{path}'"
        )));
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only.split('/').any(|seg| seg == "..") {
        return Err(DbError::InvalidArgument(format!(
            "path traversal segment rejected in HTTP path '{path}'"
        )));
    }
    Ok(())
}

fn canonicalize_endpoint_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid shard endpoint '{raw}'"
        )));
    }
    let no_slash = trimmed.trim_end_matches('/');
    let Some((scheme_raw, rest_raw)) = no_slash.split_once("://") else {
        return Ok(no_slash.to_ascii_lowercase());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme == "http" || scheme == "https" {
        let (use_tls, full, _sni) = parse_http_endpoint(trimmed, false)?;
        let norm_scheme = if use_tls { "https" } else { "http" };
        return Ok(format!("{norm_scheme}://{}", full.to_ascii_lowercase()));
    }
    let rest = rest_raw.trim_end_matches('/').to_ascii_lowercase();
    Ok(format!("{scheme}://{rest}"))
}

fn is_sql_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn matches_sql_keyword_at(bytes: &[u8], pos: usize, kw: &[u8]) -> bool {
    if pos + kw.len() > bytes.len() {
        return false;
    }
    if pos > 0 && is_sql_ident_byte(bytes[pos - 1]) {
        return false;
    }
    if pos + kw.len() < bytes.len() && is_sql_ident_byte(bytes[pos + kw.len()]) {
        return false;
    }
    bytes[pos..pos + kw.len()]
        .iter()
        .zip(kw.iter())
        .all(|(a, b)| a.to_ascii_uppercase() == *b)
}

/// Inject a `trace_id NOT IN (...)` predicate into a single-table `SELECT ... FROM spans|traces`
/// query (no joins) so a scatter-gather read of an unpruned source shard skips migrated traces.
/// Returns `None` for any other statement shape (other tables, joins, non-`SELECT`) or when no
/// trace id passes the format check; the caller then sends the query unchanged, so that query can
/// still count a migrated trace on both the source and the new shard.
fn inject_exclude_trace_ids_sql(sql: &str, tids: &[String]) -> Option<String> {
    if tids.is_empty() {
        return None;
    }
    let clean_tids: Vec<&str> = tids
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .collect();
    if clean_tids.is_empty() {
        return None;
    }
    let Ok(crate::query::ast::Statement::Select(sel)) = crate::query::parser::parse_query(sql)
    else {
        return None;
    };
    if !sel.joins.is_empty()
        || !matches!(
            sel.from,
            crate::query::ast::TableRef::Spans | crate::query::ast::TableRef::Traces
        )
    {
        return None;
    }
    let col = match sel.from_alias.as_deref() {
        Some(alias)
            if !alias.is_empty()
                && alias
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            format!("{alias}.trace_id")
        }
        _ => "trace_id".to_string(),
    };

    let mut clauses = Vec::new();
    for chunk in clean_tids.chunks(500) {
        let mut list = String::with_capacity(chunk.len() * 36);
        for (i, tid) in chunk.iter().enumerate() {
            if i > 0 {
                list.push_str(", ");
            }
            list.push('\'');
            list.push_str(tid);
            list.push('\'');
        }
        clauses.push(format!("{col} NOT IN ({list})"));
    }
    let pred = clauses.join(" AND ");

    let bytes = sql.as_bytes();
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut paren_depth = 0usize;
    let mut where_pos: Option<usize> = None;
    let mut tail_pos = sql.len();

    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        if in_double_quote {
            if b == b'"' {
                in_double_quote = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single_quote = true,
            b'"' => in_double_quote = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b';' if paren_depth == 0 => {
                tail_pos = tail_pos.min(i);
                break;
            }
            _ if paren_depth == 0 => {
                if where_pos.is_none() && matches_sql_keyword_at(bytes, i, b"WHERE") {
                    where_pos = Some(i);
                } else if matches_sql_keyword_at(bytes, i, b"GROUP")
                    || matches_sql_keyword_at(bytes, i, b"HAVING")
                    || matches_sql_keyword_at(bytes, i, b"ORDER")
                    || matches_sql_keyword_at(bytes, i, b"LIMIT")
                    || matches_sql_keyword_at(bytes, i, b"OFFSET")
                {
                    tail_pos = tail_pos.min(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(wpos) = where_pos {
        let existing_cond = sql[wpos + 5..tail_pos].trim();
        let suffix = &sql[tail_pos..];
        Some(if suffix.is_empty() {
            format!("{}WHERE ({existing_cond}) AND ({pred})", &sql[..wpos])
        } else {
            format!("{}WHERE ({existing_cond}) AND ({pred}) {suffix}", &sql[..wpos])
        })
    } else {
        let prefix = sql[..tail_pos].trim_end();
        let suffix = &sql[tail_pos..];
        Some(if suffix.is_empty() {
            format!("{prefix} WHERE ({pred})")
        } else {
            format!("{prefix} WHERE ({pred}) {suffix}")
        })
    }
}

fn read_bounded_http_line<R: BufRead>(br: &mut R, max_len: usize) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let avail = br.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().checked_add(take).is_none_or(|n| n > max_len) {
                return Err(DbError::Http(format!(
                    "HTTP header line exceeded maximum {max_len} bytes"
                )));
            }
            buf.extend_from_slice(&avail[..take]);
            br.consume(take);
            break;
        }
        let n = avail.len();
        if buf.len().checked_add(n).is_none_or(|tot| tot > max_len) {
            return Err(DbError::Http(format!(
                "HTTP header line exceeded maximum {max_len} bytes"
            )));
        }
        buf.extend_from_slice(avail);
        br.consume(n);
    }
    let line = String::from_utf8(buf)
        .map_err(|e| DbError::Http(format!("invalid UTF-8 in HTTP header line: {e}")))?;
    Ok(Some(line))
}

fn read_exact_bounded<R: Read>(
    br: &mut R,
    dst: &mut Vec<u8>,
    expected_len: usize,
    max_total_bytes: usize,
) -> Result<()> {
    let target_total = dst
        .len()
        .checked_add(expected_len)
        .ok_or_else(|| DbError::Http("HTTP response body length overflow".into()))?;
    if target_total > max_total_bytes {
        return Err(DbError::Http(format!(
            "HTTP response body ({target_total} bytes) exceeds max {max_total_bytes} bytes"
        )));
    }
    let reserve = expected_len.min(64 * 1024);
    dst.reserve(reserve);
    let mut remaining = expected_len;
    let mut chunk = [0u8; 16 * 1024];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let n = br.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Err(DbError::Http(format!(
                "truncated HTTP response body ({remaining} bytes remaining)"
            )));
        }
        dst.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(())
}

impl HttpShardSplitTransport {
    pub fn new() -> Self {
        Self {
            api_key: None,
            tls: None,
            connect_timeout: Duration::from_secs(3),
            rpc_timeout: Duration::from_secs(30),
        }
    }

    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, rpc_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.rpc_timeout = rpc_timeout;
        self
    }

    pub(crate) fn request_any_endpoint(
        &self,
        endpoints: &[String],
        method: &str,
        path: &str,
        body: &[u8],
        send_auth: bool,
        idempotent_failover: bool,
    ) -> Result<(u16, Vec<u8>)> {
        if endpoints.is_empty() {
            return Err(DbError::InvalidArgument(
                "shard has no configured endpoints".into(),
            ));
        }
        validate_http_path(path)?;
        let mut last_err: Option<DbError> = None;
        let mut last_5xx: Option<(u16, Vec<u8>)> = None;
        for ep in endpoints {
            match self.request_single(ep, method, path, body, send_auth) {
                Ok((code, resp)) if idempotent_failover && (500..=599).contains(&code) => {
                    last_5xx = Some((code, resp));
                }
                Ok(resp) => return Ok(resp),
                Err(e @ DbError::InvalidArgument(_)) => return Err(e),
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(resp_5xx) = last_5xx {
            return Ok(resp_5xx);
        }
        Err(last_err.unwrap_or_else(|| DbError::Http("all shard endpoints failed".into())))
    }

    fn post_span_batch(
        &self,
        shard_id: u32,
        endpoints: &[String],
        spans: Vec<Span>,
        path: &str,
    ) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let payload = JsonValue::Array(spans.iter().map(Span::to_internal_json).collect())
            .to_canonical_string()
            .into_bytes();
        let (code, body) = self.request_any_endpoint(
            endpoints,
            "POST",
            path,
            &payload,
            true,
            false,
        )?;
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {shard_id} ingest HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let n = json::parse(&String::from_utf8_lossy(&body))
            .ok()
            .and_then(|v| v.get("ingested").and_then(|x| x.as_u64()))
            .unwrap_or(spans.len() as u64);
        Ok(n as usize)
    }

    fn request_single(
        &self,
        endpoint: &str,
        method: &str,
        path: &str,
        body: &[u8],
        send_auth: bool,
    ) -> Result<(u16, Vec<u8>)> {
        validate_http_header_value(method, "HTTP method")?;
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DbError::InvalidArgument(format!(
                "invalid HTTP method '{method}'"
            )));
        }
        validate_http_path(path)?;
        if send_auth && let Some(ref key) = self.api_key {
            validate_http_header_value(key, "api_key")?;
        }
        let require_tls = self.tls.is_some();
        let (use_tls, host_port, sni_host) = parse_http_endpoint(endpoint, require_tls)?;
        let mut stream = if use_tls {
            let cfg = self.tls.as_ref().ok_or_else(|| {
                DbError::InvalidArgument(
                    "https:// shard endpoint requires HttpShardSplitTransport::with_tls".into(),
                )
            })?;
            let s = connect_tls_client(cfg, &host_port, &sni_host, self.connect_timeout)?;
            let _ = s.set_read_timeout(Some(self.rpc_timeout));
            let _ = s.set_write_timeout(Some(self.rpc_timeout));
            s
        } else {
            let addrs: Vec<_> = host_port.to_socket_addrs()?.collect();
            let mut tcp_opt = None;
            let mut last_io = None;
            for addr in addrs {
                match TcpStream::connect_timeout(&addr, self.connect_timeout) {
                    Ok(s) => {
                        tcp_opt = Some(s);
                        break;
                    }
                    Err(e) => last_io = Some(e),
                }
            }
            let tcp = tcp_opt.ok_or_else(|| {
                DbError::Io(last_io.unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "connect failed")
                }))
            })?;
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(self.rpc_timeout));
            let _ = tcp.set_write_timeout(Some(self.rpc_timeout));
            MaybeTlsStream::Plain(tcp)
        };

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if send_auth && let Some(ref key) = self.api_key {
            req.push_str(&format!("Authorization: Bearer {key}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes())?;
        if !body.is_empty() {
            stream.write_all(body)?;
        }
        stream.flush()?;

        read_http_response(&mut stream)
    }
}

fn parse_http_endpoint(raw: &str, require_tls: bool) -> Result<(bool, String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#' || b == b'@')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid shard HTTP endpoint '{raw}'"
        )));
    }
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if require_tls {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext http:// shard endpoint '{raw}' while TLS is configured"
            )));
        }
        (false, r)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "shard endpoint '{raw}' must start with explicit 'http://' or 'https://'"
        )));
    };
    let host_port = rest.trim_end_matches('/');
    if host_port.is_empty() || host_port.contains('/') {
        return Err(DbError::InvalidArgument(format!(
            "invalid shard HTTP endpoint '{raw}'"
        )));
    }
    let (sni, full) = if host_port.starts_with('[') {
        if let Some((bracketed, port_str)) = host_port.rsplit_once("]:") {
            let inner = &bracketed[1..];
            if inner.is_empty() || inner.contains('[') || inner.contains(']') {
                return Err(DbError::InvalidArgument(format!(
                    "invalid bracketed IPv6 host in shard endpoint '{raw}'"
                )));
            }
            let port = port_str.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid port in shard endpoint '{raw}'"))
            })?;
            if port == 0 {
                return Err(DbError::InvalidArgument(format!(
                    "invalid port 0 in shard endpoint '{raw}'"
                )));
            }
            (inner.to_string(), host_port.to_string())
        } else if host_port.ends_with(']') {
            let inner = &host_port[1..host_port.len() - 1];
            if inner.is_empty() || inner.contains('[') || inner.contains(']') {
                return Err(DbError::InvalidArgument(format!(
                    "invalid bracketed IPv6 host in shard endpoint '{raw}'"
                )));
            }
            let default_port = if use_tls { 443 } else { 80 };
            (inner.to_string(), format!("{host_port}:{default_port}"))
        } else {
            return Err(DbError::InvalidArgument(format!(
                "malformed IPv6 shard endpoint '{raw}'"
            )));
        }
    } else if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(DbError::InvalidArgument(format!(
                "invalid host/port in shard endpoint '{raw}' (bracket IPv6 addresses)"
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid port in shard endpoint '{raw}'"))
        })?;
        if port == 0 {
            return Err(DbError::InvalidArgument(format!(
                "invalid port 0 in shard endpoint '{raw}'"
            )));
        }
        (host.to_string(), host_port.to_string())
    } else {
        let default_port = if use_tls { 443 } else { 80 };
        (host_port.to_string(), format!("{host_port}:{default_port}"))
    };
    if sni.is_empty()
        || !sni
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid host '{sni}' in shard endpoint '{raw}'"
        )));
    }
    Ok((use_tls, full, sni))
}

fn read_http_response<R: Read>(reader: &mut R) -> Result<(u16, Vec<u8>)> {
    let mut br = BufReader::new(reader);
    let Some(status_line) = read_bounded_http_line(&mut br, MAX_HTTP_HEADER_LINE_BYTES)? else {
        return Err(DbError::Http(
            "shard closed connection before HTTP status line".into(),
        ));
    };
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| DbError::Http(format!("malformed HTTP status line: '{status_line}'")))?
        .parse()
        .map_err(|_| DbError::Http(format!("invalid HTTP status code in '{status_line}'")))?;

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    while let Some(line) = read_bounded_http_line(&mut br, MAX_HTTP_HEADER_LINE_BYTES)? {
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_COUNT {
            return Err(DbError::Http(format!(
                "HTTP response exceeded maximum {MAX_HTTP_HEADER_COUNT} headers"
            )));
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                let parsed = vl.parse::<usize>().map_err(|_| {
                    DbError::Http(format!("invalid Content-Length header '{vl}'"))
                })?;
                if let Some(prev) = content_len
                    && prev != parsed
                {
                    return Err(DbError::Http(
                        "conflicting duplicate Content-Length headers".into(),
                    ));
                }
                content_len = Some(parsed);
            } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let Some(size_line) = read_bounded_http_line(&mut br, MAX_HTTP_HEADER_LINE_BYTES)?
            else {
                return Err(DbError::Http("truncated chunked HTTP response".into()));
            };
            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex, 16)
                .map_err(|_| DbError::Http(format!("invalid chunk size '{hex}'")))?;
            if chunk_len == 0 {
                // Drain bounded trailers until blank line.
                let mut trailers = 0usize;
                while let Some(tline) =
                    read_bounded_http_line(&mut br, MAX_HTTP_HEADER_LINE_BYTES)?
                {
                    if tline == "\r\n" || tline == "\n" {
                        break;
                    }
                    trailers += 1;
                    if trailers > MAX_HTTP_HEADER_COUNT {
                        return Err(DbError::Http("excessive HTTP chunk trailers".into()));
                    }
                }
                break;
            }
            read_exact_bounded(&mut br, &mut body, chunk_len, MAX_HTTP_RESPONSE_BODY_BYTES)?;
            let _ = read_bounded_http_line(&mut br, MAX_HTTP_HEADER_LINE_BYTES)?;
        }
    } else if let Some(len) = content_len {
        read_exact_bounded(&mut br, &mut body, len, MAX_HTTP_RESPONSE_BODY_BYTES)?;
    } else {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = br.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            let next_len = body
                .len()
                .checked_add(n)
                .ok_or_else(|| DbError::Http("HTTP response body length overflow".into()))?;
            if next_len > MAX_HTTP_RESPONSE_BODY_BYTES {
                return Err(DbError::Http(format!(
                    "HTTP response body exceeded max {MAX_HTTP_RESPONSE_BODY_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }
    Ok((status, body))
}

impl ShardSplitTransport for HttpShardSplitTransport {
    fn health_check(&self, shard_id: u32, endpoints: &[String]) -> Result<()> {
        let (code, body) =
            self.request_any_endpoint(endpoints, "GET", "/healthz", &[], false, true)?;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(DbError::Http(format!(
                "shard {shard_id} /healthz HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )))
        }
    }

    fn ingest_spans(&self, shard_id: u32, endpoints: &[String], spans: Vec<Span>) -> Result<usize> {
        self.post_span_batch(shard_id, endpoints, spans, "/api/v1/internal/shard/import?new_span_batch=1")
    }

    fn import_spans_verified(
        &self,
        shard_id: u32,
        endpoints: &[String],
        spans: Vec<Span>,
        expected_batch_blake3: &[u8; 32],
    ) -> Result<usize> {
        let actual = compute_span_batch_blake3(&spans);
        if &actual != expected_batch_blake3 {
            return Err(DbError::Corruption(format!(
                "HTTP backfill batch BLAKE3 mismatch on target shard {shard_id}: expected {}, got {}",
                hex_encode(expected_batch_blake3),
                hex_encode(&actual)
            )));
        }
        self.post_span_batch(shard_id, endpoints, spans, "/api/v1/internal/shard/import")
    }

    fn export_spans_page(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ExportedSpanBatch> {
        validate_url_token(export_id, "export_id")?;
        let eff_limit = limit.clamp(1, 2_000);
        let path = format!(
            "/api/v1/internal/shard/export?offset={offset}&limit={eff_limit}&export_id={export_id}"
        );
        let (code, body) = self.request_any_endpoint(endpoints, "GET", &path, &[], true, true)?;
        if code == 409 {
            return Err(DbError::Conflict(format!(
                "shard {shard_id} export HTTP 409: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {shard_id} export HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let val = json::parse(&String::from_utf8_lossy(&body))?;
        let arr = val
            .get("spans")
            .and_then(|v| v.as_array())
            .map(|s| s.to_vec())
            .unwrap_or_default();
        let mut spans = Vec::with_capacity(arr.len());
        for item in &arr {
            spans.push(Span::from_internal_json(item)?);
        }
        let batch_blake3 = compute_span_batch_blake3(&spans);
        let len = spans.len();
        Ok(ExportedSpanBatch {
            source_shard_id: shard_id,
            offset,
            next_offset: offset.saturating_add(len),
            eof: len < eff_limit,
            spans,
            batch_blake3,
        })
    }

    fn spans_clear_modes(
        &self,
        shard_id: u32,
        endpoints: &[String],
    ) -> Result<Option<BTreeMap<String, crate::engine::SpansClearMode>>> {
        let export_id = format!("rebal-clear-modes-s{shard_id}");
        let path = format!("/api/v1/internal/shard/export?offset=0&limit=1&export_id={export_id}");
        let (code, body) = self.request_any_endpoint(endpoints, "GET", &path, &[], true, true)?;
        self.release_export_snapshot(shard_id, endpoints, &export_id);
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {shard_id} clear-mode probe HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let val = json::parse(&String::from_utf8_lossy(&body))?;
        Ok(crate::engine::parse_spans_clear_modes_json(&val))
    }

    fn release_export_snapshot(&self, _shard_id: u32, endpoints: &[String], export_id: &str) {
        if validate_url_token(export_id, "export_id").is_err() || endpoints.is_empty() {
            return;
        }
        // Requesting an offset past EOF causes `export_hydrated_spans_page_for` on the shard to
        // return 0 spans and immediately evict the pinned MVCC snapshot for `export_id` in O(1).
        let path = format!(
            "/api/v1/internal/shard/export?offset={}&limit=1&export_id={export_id}",
            usize::MAX / 2
        );
        for ep in endpoints {
            let _ = self.request_single(ep, "GET", &path, &[], true);
        }
    }

    fn flush_shard(&self, shard_id: u32, endpoints: &[String]) -> Result<()> {
        let (code, body) = self.request_any_endpoint(
            endpoints,
            "POST",
            "/api/v1/admin/flush",
            b"{}",
            true,
            false,
        )?;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(DbError::Http(format!(
                "shard {shard_id} flush HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )))
        }
    }

    fn prune_traces(
        &self,
        shard_id: u32,
        endpoints: &[String],
        trace_ids: &[String],
        prune_scores: bool,
    ) -> Result<u64> {
        if trace_ids.is_empty() {
            return Ok(0);
        }
        let mut body_map = BTreeMap::new();
        body_map.insert(
            "trace_ids".into(),
            JsonValue::Array(trace_ids.iter().cloned().map(JsonValue::String).collect()),
        );
        body_map.insert("prune_scores".into(), JsonValue::Bool(prune_scores));
        let payload = JsonValue::Object(body_map).to_canonical_string().into_bytes();
        let (code, body) = self.request_any_endpoint(
            endpoints,
            "POST",
            "/api/v1/internal/shard/prune_traces",
            &payload,
            true,
            false,
        )?;
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {shard_id} prune_traces HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let pruned = json::parse(&String::from_utf8_lossy(&body))
            .ok()
            .and_then(|v| v.get("pruned_traces").and_then(|x| x.as_u64()))
            .unwrap_or(0);
        Ok(pruned)
    }

    fn query_sql(&self, shard_id: u32, endpoints: &[String], sql: &str) -> Result<QueryResult> {
        let mut body_map = BTreeMap::new();
        body_map.insert("query".into(), JsonValue::String(sql.to_string()));
        let payload = JsonValue::Object(body_map).to_canonical_string().into_bytes();
        let (code, body) =
            self.request_any_endpoint(endpoints, "POST", "/api/v1/query", &payload, true, true)?;
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {shard_id} query HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let v = json::parse(&String::from_utf8_lossy(&body))?;
        let columns: Vec<String> = v
            .get("columns")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut rows: Vec<Vec<JsonValue>> = Vec::new();
        if let Some(arr) = v.get("rows").and_then(|x| x.as_array()) {
            for r in arr {
                if let Some(obj) = r.as_object() {
                    let row: Vec<JsonValue> = columns
                        .iter()
                        .map(|c| obj.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect();
                    rows.push(row);
                } else if let Some(ra) = r.as_array() {
                    rows.push(ra.to_vec());
                }
            }
        }
        Ok(QueryResult {
            columns,
            rows,
            elapsed_ms: v.get("elapsed_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            segments_scanned: v
                .get("segments_scanned")
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize,
            segments_pruned: v
                .get("segments_pruned")
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize,
            text_output: v
                .get("text")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            extra_json: v.get("detail").cloned(),
        })
    }

    fn get_trace_spans(
        &self,
        shard_id: u32,
        endpoints: &[String],
        trace_id: &str,
    ) -> Result<Vec<Span>> {
        validate_url_token(trace_id, "trace_id")?;
        let path = format!("/api/v1/traces/{trace_id}/spans");
        let (code, body) = self.request_any_endpoint(endpoints, "GET", &path, &[], true, true)?;
        if code == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {shard_id} get_trace_spans HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let val = json::parse(&String::from_utf8_lossy(&body))?;
        let arr = val.as_array().map(|s| s.to_vec()).unwrap_or_default();
        let mut spans = Vec::with_capacity(arr.len());
        for item in &arr {
            spans.push(Span::from_json(item)?);
        }
        Ok(spans)
    }
}

// ── Autonomous Epoch-Fenced 5-Phase ShardSplitController ──────────────────────────────────────────

/// Configuration for [`ShardSplitController`].
#[derive(Debug, Clone)]
pub struct ShardSplitConfig {
    /// Page / batch size for chunked backfill transfer (clamped `1..=2000`, default `500`).
    pub batch_size: usize,
    /// Optional backfill throughput ceiling in spans/sec (`0` = unthrottled).
    pub max_spans_per_sec: u64,
    /// Maximum time to wait for pre-epoch in-flight writers to quiesce (default 15s).
    pub quiescence_timeout: Duration,
    /// Prune migrated traces from old source shards after atomic cutover (default `true`).
    pub prune_source: bool,
    /// Also prune eval scores belonging to migrated traces on source shards (default `false`;
    /// rejected until score backfill migration is implemented so EvalScores are never lost).
    pub prune_scores: bool,
    /// Number of retry attempts for idempotent post-cutover source pruning (default `3`).
    pub prune_retries: usize,
    /// Skew detector thresholds & oscillation cooldown.
    pub skew: SkewDetectorConfig,
}

impl Default for ShardSplitConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_spans_per_sec: 0,
            quiescence_timeout: Duration::from_secs(15),
            prune_source: true,
            prune_scores: false,
            prune_retries: 3,
            skew: SkewDetectorConfig::default(),
        }
    }
}

/// Summary report returned after an online shard split completes or aborts.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    pub migration_id: String,
    pub phase: RebalancePhase,
    pub rebalance_epoch: u64,
    pub ring_epoch: u64,
    pub new_shard_id: u32,
    pub spans_migrated: u64,
    pub traces_migrated: u64,
    pub source_traces_pruned: u64,
    pub batches_transferred: u64,
    pub source_digest: Option<PartitionDigest>,
    pub target_digest: Option<PartitionDigest>,
    pub elapsed_ms: f64,
    pub record: MigrationRecord,
}

impl MigrationReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "migration_id".into(),
            JsonValue::String(self.migration_id.clone()),
        );
        m.insert("phase".into(), JsonValue::String(self.phase.as_str().into()));
        if let RebalancePhase::Aborted(ref reason) = self.phase {
            m.insert("error".into(), JsonValue::String(reason.clone()));
        }
        m.insert("rebalance_epoch".into(), epoch_json(self.rebalance_epoch));
        m.insert("ring_epoch".into(), epoch_json(self.ring_epoch));
        m.insert("new_shard_id".into(), JsonValue::Int(self.new_shard_id as i64));
        m.insert(
            "spans_migrated".into(),
            JsonValue::Int(self.spans_migrated as i64),
        );
        m.insert(
            "traces_migrated".into(),
            JsonValue::Int(self.traces_migrated as i64),
        );
        m.insert(
            "source_traces_pruned".into(),
            JsonValue::Int(self.source_traces_pruned as i64),
        );
        m.insert(
            "batches_transferred".into(),
            JsonValue::Int(self.batches_transferred as i64),
        );
        if let Some(ref sd) = self.source_digest {
            m.insert("source_digest".into(), sd.to_json());
        }
        if let Some(ref td) = self.target_digest {
            m.insert("target_digest".into(), td.to_json());
        }
        m.insert("elapsed_ms".into(), JsonValue::Float(self.elapsed_ms));
        JsonValue::Object(m)
    }
}

#[derive(Clone)]
struct DualWriteState {
    rebalance_epoch: u64,
    new_shard_id: u32,
    new_endpoints: Vec<String>,
    target_ring: ConsistentHashRing,
}

struct EpochWriteGuard<'a> {
    map: &'a Mutex<BTreeMap<u64, usize>>,
    epoch: u64,
}

impl Drop for EpochWriteGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.map.lock()
            && let Some(cnt) = g.get_mut(&self.epoch)
        {
            if *cnt <= 1 {
                g.remove(&self.epoch);
            } else {
                *cnt -= 1;
            }
        }
    }
}

/// Autonomous, epoch-fenced 5-phase online shard split & rebalance controller.
///
/// Manages:
/// - Hot-shard skew evaluation & cooldown via [`SkewDetector`]
/// - Linearizable epoch-fenced live write routing & synchronous dual-writes
/// - Epoch-fenced scatter-gather & trace read routing that excludes unpruned migrated traces on
///   source shards where the query shape allows it (see `route_scatter_query`)
/// - Chunked, rate-limited, BLAKE3-checksummed resumable backfill
/// - Fail-closed order-independent BLAKE3 verification before atomic cutover
/// - Post-cutover idempotent source pruning
/// - Durable KMS-encrypted `TRBL01` + CRC32C journaling & crash recovery
pub struct ShardSplitController<T: ShardSplitTransport> {
    transport: Arc<T>,
    config: ShardSplitConfig,
    journal: Option<RebalanceJournal>,
    /// Epoch lock ordering (strictly enforced everywhere to prevent deadlock):
    /// `migration_mutex` -> `route_epoch` -> `active_ring` -> `dual_write` -> `records`
    migration_mutex: Mutex<()>,
    route_epoch: RwLock<u64>,
    in_flight_by_epoch: Mutex<BTreeMap<u64, usize>>,
    active_ring: RwLock<ConsistentHashRing>,
    dual_write: RwLock<Option<DualWriteState>>,
    dual_write_error: Mutex<Option<String>>,
    dual_written_traces: Mutex<BTreeMap<u32, BTreeSet<String>>>,
    rebalance_epoch: AtomicU64,
    ring_epoch: AtomicU64,
    routed_writes_total: AtomicU64,
    dual_writes_total: AtomicU64,
    routed_reads_total: AtomicU64,
    splits_committed_total: AtomicU64,
    splits_aborted_total: AtomicU64,
    records: RwLock<Vec<MigrationRecord>>,
    skew_detector: Mutex<SkewDetector>,
}

/// A migration takes one route epoch on entry and one more at cutover or rollback, and one ring
/// epoch at cutover. Reserve them before publishing dual-write state (`TRA-65`).
fn check_migration_epochs(route: u64, ring: u64) -> Result<()> {
    if route.checked_add(2).is_none() || ring.checked_add(1).is_none() {
        return Err(DbError::Storage("migration route or ring epoch exhausted".into()));
    }
    Ok(())
}

impl<T: ShardSplitTransport> ShardSplitController<T> {
    /// Create a fresh controller with an optional durable [`RebalanceJournal`].
    pub fn new(
        initial_ring: ConsistentHashRing,
        transport: Arc<T>,
        config: ShardSplitConfig,
        journal: Option<RebalanceJournal>,
    ) -> Result<Self> {
        if config.prune_scores {
            return Err(DbError::InvalidArgument(
                "ShardSplitConfig::prune_scores=true is rejected because ShardSplitController does not migrate EvalScores; set prune_scores=false to prevent score data loss"
                    .into(),
            ));
        }
        let mut ring = initial_ring;
        let mut rebal_epoch = 0u64;
        let mut r_epoch = 0u64;
        let mut records = Vec::new();
        let mut skew_det = SkewDetector::new(config.skew.clone());

        if let Some(ref j) = journal
            && let Some(snap) = j.load()?
        {
            ring = snap.active_ring;
            rebal_epoch = snap.rebalance_epoch;
            r_epoch = snap.ring_epoch;
            records = snap.records;
            for rec in &records {
                if rec.phase == RebalancePhase::Committed
                    && let Some(done) = rec.completed_ns
                {
                    let src = rec.source_shard_ids.first().copied().unwrap_or(0);
                    skew_det.record_split_completed(src, done);
                }
            }
        }

        let ctrl = Self {
            transport,
            config,
            journal,
            migration_mutex: Mutex::new(()),
            route_epoch: RwLock::new(r_epoch),
            in_flight_by_epoch: Mutex::new(BTreeMap::new()),
            active_ring: RwLock::new(ring),
            dual_write: RwLock::new(None),
            dual_write_error: Mutex::new(None),
            dual_written_traces: Mutex::new(BTreeMap::new()),
            rebalance_epoch: AtomicU64::new(rebal_epoch),
            ring_epoch: AtomicU64::new(r_epoch),
            routed_writes_total: AtomicU64::new(0),
            dual_writes_total: AtomicU64::new(0),
            routed_reads_total: AtomicU64::new(0),
            splits_committed_total: AtomicU64::new(0),
            splits_aborted_total: AtomicU64::new(0),
            records: RwLock::new(records),
            skew_detector: Mutex::new(skew_det),
        };
        Ok(ctrl)
    }

    /// Open (or initialize) a controller backed by a durable `TRBL01` journal on disk.
    pub fn open(
        initial_ring_if_empty: ConsistentHashRing,
        transport: Arc<T>,
        config: ShardSplitConfig,
        journal_path: impl Into<PathBuf>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let journal = RebalanceJournal::open(journal_path, key_ring);
        Self::new(initial_ring_if_empty, transport, config, Some(journal))
    }

    pub fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    pub fn active_ring(&self) -> ConsistentHashRing {
        self.active_ring
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD))
    }

    pub fn ring_epoch(&self) -> u64 {
        self.ring_epoch.load(Ordering::Acquire)
    }

    pub fn rebalance_epoch(&self) -> u64 {
        self.rebalance_epoch.load(Ordering::Acquire)
    }

    pub fn is_dual_write_active(&self) -> bool {
        self.dual_write
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Return the latest migration state in backwards-compatible [`ActiveMigration`] format.
    pub fn active_migration(&self) -> Option<ActiveMigration> {
        self.records
            .read()
            .ok()?
            .last()
            .map(|r| r.to_active_migration())
    }

    /// Return an interrupted or currently active in-flight [`MigrationRecord`], if any.
    pub fn in_flight_record(&self) -> Option<MigrationRecord> {
        self.records
            .read()
            .ok()?
            .iter()
            .rev()
            .find(|r| {
                r.phase.is_in_flight()
                    || (r.phase == RebalancePhase::Committed
                        && !r.prune_completed
                        && self.config.prune_source)
            })
            .cloned()
    }

    pub fn history(&self) -> Vec<MigrationRecord> {
        self.records
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Evaluate per-shard telemetry for hot-shard skew and oscillation cooldown.
    pub fn evaluate_skew(&self, samples: &[ShardLoadSample]) -> SkewReport {
        self.evaluate_skew_at(samples, now_unix_nanos())
    }

    pub fn evaluate_skew_at(&self, samples: &[ShardLoadSample], now_ns: u64) -> SkewReport {
        match self.skew_detector.lock() {
            Ok(det) => det.evaluate(samples, now_ns),
            Err(_) => SkewReport {
                shard_count: samples.len(),
                span_skew_ratio: 1.0,
                bytes_skew_ratio: 1.0,
                qps_skew_ratio: 1.0,
                latency_skew_ratio: 1.0,
                effective_skew_ratio: 1.0,
                hottest_shard_id: None,
                cooldown_active: false,
                cooldown_remaining_secs: 0,
                recommended_plan: None,
            },
        }
    }

    /// Autonomously check skew and execute a zero-downtime split if warranted by [`SkewDetector`].
    pub fn maybe_autonomous_split(
        &self,
        samples: &[ShardLoadSample],
        new_endpoints: Vec<String>,
    ) -> Result<Option<MigrationReport>> {
        let report = self.evaluate_skew(samples);
        let Some(plan) = report.recommended_plan else {
            return Ok(None);
        };
        let mig = self.execute_split(
            plan.new_shard_id,
            new_endpoints,
            Some(plan.reason.to_string()),
        )?;
        Ok(Some(mig))
    }

    // ── Live Epoch-Fenced Routing (Zero-Downtime Writes & Reads) ──────────────────────────────────

    fn enter_write_epoch(
        &self,
    ) -> Result<(EpochWriteGuard<'_>, ConsistentHashRing, Option<DualWriteState>)> {
        let ep_guard = self
            .route_epoch
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let epoch = *ep_guard;
        {
            let mut map = self
                .in_flight_by_epoch
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            *map.entry(epoch).or_insert(0) += 1;
        }
        let guard = EpochWriteGuard {
            map: &self.in_flight_by_epoch,
            epoch,
        };
        let ring = self
            .active_ring
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone();
        let dual = self
            .dual_write
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone();
        drop(ep_guard);
        Ok((guard, ring, dual))
    }

    fn drain_epochs_before(&self, target_epoch: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let pending: usize = self
                .in_flight_by_epoch
                .lock()
                .map(|m| {
                    m.range(..target_epoch)
                        .map(|(_, &cnt)| cnt)
                        .sum()
                })
                .unwrap_or(0);
            if pending == 0 {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn drain_all_in_flight(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let pending: usize = self
                .in_flight_by_epoch
                .lock()
                .map(|m| m.values().copied().sum())
                .unwrap_or(0);
            if pending == 0 {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Epoch-fenced live span ingest with automatic synchronous dual-write during shard splits.
    ///
    /// Guarantees:
    /// - Every span gets canonical non-zero `(trace_id, span_id)` before routing so dual-writes
    ///   produce identical IDs on source and target shards.
    /// - If a dual-write to the migrating target shard fails, the authoritative source write STILL
    ///   succeeds (preserving 100% write availability) while tainting the active migration so
    ///   `ShardSplitController` fails closed into `Aborted` rollback!
    pub fn route_ingest(&self, mut spans: Vec<Span>) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let now = now_unix_nanos();
        for sp in &mut spans {
            if sp.trace_id.is_zero() {
                sp.trace_id = TraceId::new_random();
            }
            if sp.span_id.is_zero() {
                sp.span_id = SpanId::new_random();
            }
            if sp.start_ns == 0 {
                sp.start_ns = now;
            }
            if sp.end_ns < sp.start_ns {
                sp.end_ns = sp.start_ns;
            }
        }

        let (_wg, ring, dual) = self.enter_write_epoch()?;

        let mut primary_batches: BTreeMap<u32, (Vec<String>, Vec<Span>)> = BTreeMap::new();
        let mut dual_batch: Vec<Span> = Vec::new();
        let mut dual_trace_pairs: Vec<(u32, String)> = Vec::new();

        for sp in spans {
            let key = span_routing_key(&sp);
            let owner = ring.route(&key).ok_or_else(|| {
                DbError::InvalidArgument("active shard ring has no configured shards".into())
            })?;
            if let Some(ref dw) = dual
                && dw.target_ring.route(&key).map(|s| s.shard_id) == Some(dw.new_shard_id)
                && owner.shard_id != dw.new_shard_id
            {
                dual_trace_pairs.push((owner.shard_id, sp.trace_id.to_hex()));
                dual_batch.push(sp.clone());
            }
            primary_batches
                .entry(owner.shard_id)
                .or_insert_with(|| (owner.endpoints.clone(), Vec::new()))
                .1
                .push(sp);
        }

        let mut total_written = 0usize;
        for (sid, (eps, batch)) in primary_batches {
            let n = self.transport.ingest_spans(sid, &eps, batch)?;
            total_written = total_written.saturating_add(n);
        }
        self.routed_writes_total
            .fetch_add(total_written as u64, Ordering::Relaxed);

        if let Some(dw) = dual
            && !dual_batch.is_empty()
        {
            match self
                .transport
                .ingest_spans(dw.new_shard_id, &dw.new_endpoints, dual_batch)
            {
                Ok(n) => {
                    if let Ok(mut dwt) = self.dual_written_traces.lock() {
                        for (src_sid, tid_hex) in dual_trace_pairs {
                            dwt.entry(src_sid).or_default().insert(tid_hex);
                        }
                    }
                    self.dual_writes_total.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e) => {
                    if let Ok(mut err_slot) = self.dual_write_error.lock()
                        && err_slot.is_none()
                    {
                        *err_slot = Some(format!(
                            "synchronous dual-write to target shard {} (epoch {}) failed: {e}",
                            dw.new_shard_id, dw.rebalance_epoch
                        ));
                    }
                }
            }
        }
        Ok(total_written)
    }

    /// Collect any trace IDs migrated away from a source shard in a `Committed` split whose
    /// post-cutover source prune has not yet completed (must be called under `route_epoch.read()`).
    fn unpruned_migrated_traces_by_source(&self) -> BTreeMap<u32, BTreeSet<String>> {
        let mut out: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        let Ok(recs) = self.records.read() else {
            return out;
        };
        for rec in recs.iter() {
            if rec.phase == RebalancePhase::Committed && !rec.prune_completed {
                for (&src_sid, tids) in &rec.migrated_traces_by_source {
                    if !tids.is_empty() {
                        let entry = out.entry(src_sid).or_default();
                        for t in tids {
                            entry.insert(canonical_shard_key(t));
                        }
                    }
                }
            }
        }
        out
    }

    /// Epoch-fenced linearizable trace lookup routed to the trace's owning shard.
    pub fn route_get_trace_spans(&self, trace_id: &str) -> Result<Vec<Span>> {
        let _ep = self
            .route_epoch
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ring = self
            .active_ring
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone();
        let key = canonical_shard_key(trace_id);
        let owner = ring.route(&key).ok_or_else(|| {
            DbError::InvalidArgument("active shard ring has no configured shards".into())
        })?;
        self.routed_reads_total.fetch_add(1, Ordering::Relaxed);
        self.transport
            .get_trace_spans(owner.shard_id, &owner.endpoints, trace_id)
    }

    /// Epoch-fenced scatter-gather SQL query across all shards in the active ring.
    ///
    /// While a committed split's post-cutover prune is pending or failed, each unpruned source
    /// shard gets the query with a `trace_id NOT IN (...)` filter for its migrated traces when
    /// `inject_exclude_trace_ids_sql` can rewrite it (single-table `spans`/`traces` SELECT), and
    /// result rows that project a `trace_id` column are filtered the same way. Any other query is
    /// sent to that shard unchanged.
    pub fn route_scatter_query(&self, sql: &str) -> Result<Vec<(u32, QueryResult)>> {
        let (shards, unpruned_by_source) = {
            let _ep = self
                .route_epoch
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let shards: Vec<(u32, Vec<String>)> = {
                let ring = self
                    .active_ring
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                ring.all_shards()
                    .into_iter()
                    .map(|s| (s.shard_id, s.endpoints.clone()))
                    .collect()
            };
            let unpruned = self.unpruned_migrated_traces_by_source();
            (shards, unpruned)
        };
        let mut results = Vec::with_capacity(shards.len());
        for (sid, eps) in shards {
            if let Some(excl_tids) = unpruned_by_source.get(&sid)
                && !excl_tids.is_empty()
            {
                let tid_vec: Vec<String> = excl_tids.iter().cloned().collect();
                let effective_sql =
                    inject_exclude_trace_ids_sql(sql, &tid_vec).unwrap_or_else(|| sql.to_string());
                let mut qr = self.transport.query_sql(sid, &eps, &effective_sql)?;
                // Defensive row-level deduplication when `trace_id` is projected.
                if let Some(tid_col_idx) = qr
                    .columns
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case("trace_id"))
                {
                    qr.rows.retain(|row| {
                        row.get(tid_col_idx)
                            .and_then(|v| v.as_str())
                            .map(canonical_shard_key)
                            .is_none_or(|k| !excl_tids.contains(&k))
                    });
                }
                results.push((sid, qr));
            } else {
                let qr = self.transport.query_sql(sid, &eps, sql)?;
                results.push((sid, qr));
            }
        }
        self.routed_reads_total.fetch_add(1, Ordering::Relaxed);
        Ok(results)
    }

    /// Epoch-fenced cluster `SELECT COUNT(*) FROM spans` across all active shards.
    ///
    /// Goes through `route_scatter_query`, which adds a `trace_id NOT IN (...)` filter
    /// for the unpruned migrated traces still on each source shard, so a trace that was copied to
    /// the new shard and not yet pruned from its source is counted once while post-cutover
    /// pruning is pending or has failed.
    pub fn route_scatter_count_spans(&self) -> Result<u64> {
        let per_shard = self.route_scatter_query("SELECT COUNT(*) AS cnt FROM spans")?;
        let mut total = 0u64;
        for (_, qr) in per_shard {
            if let Some(first_row) = qr.rows.first()
                && let Some(cell) = first_row.first()
            {
                let cnt = cell
                    .as_u64()
                    .or_else(|| cell.as_i64().map(|i| i.max(0) as u64))
                    .unwrap_or(0);
                total = total.saturating_add(cnt);
            }
        }
        Ok(total)
    }

    // ── 5-Phase Atomic Online Shard Split & Crash Recovery ────────────────────────────────────────

    /// Execute the full 5-phase epoch-fenced online shard split adding `new_shard_id`.
    ///
    /// Transitions:
    /// `Preparing -> Backfilling -> Verifying -> Committed (+ Idempotent Prune)`
    /// or fails closed cleanly into `Aborted(reason)` on ANY health, transfer, checksum,
    /// dual-write, or BLAKE3 verification error.
    pub fn execute_split(
        &self,
        new_shard_id: u32,
        new_endpoints: Vec<String>,
        reason: Option<String>,
    ) -> Result<MigrationReport> {
        if self.config.prune_scores {
            return Err(DbError::InvalidArgument(
                "ShardSplitConfig::prune_scores=true is rejected because EvalScores are not migrated"
                    .into(),
            ));
        }
        let _mig_lock = self
            .migration_mutex
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        if let Some(existing) = self.in_flight_record() {
            return Err(DbError::InvalidArgument(format!(
                "cannot start new shard split while migration '{}' (phase={}, prune_completed={}) is in flight; call resume_in_flight or rollback_in_flight first",
                existing.migration_id,
                existing.phase.as_str(),
                existing.prune_completed
            )));
        }

        if new_endpoints.is_empty() {
            return Err(DbError::InvalidArgument(
                "new_endpoints must not be empty".into(),
            ));
        }

        let mut canonical_new_eps = BTreeSet::new();
        for ep in &new_endpoints {
            let canon = canonicalize_endpoint_key(ep)?;
            if !canonical_new_eps.insert(canon.clone()) {
                return Err(DbError::InvalidArgument(format!(
                    "duplicate endpoint '{ep}' (canonical '{canon}') in new_endpoints"
                )));
            }
        }

        // Pre-flight check: verify new_shard_id and canonicalized endpoints do not collide with any
        // existing shard in the active ring, and verify target shard is healthy.
        {
            let ring = self
                .active_ring
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for existing_shard in ring.all_shards() {
                if existing_shard.shard_id == new_shard_id {
                    return Err(DbError::InvalidArgument(format!(
                        "shard_id {new_shard_id} already exists in active ring"
                    )));
                }
                for existing_ep in &existing_shard.endpoints {
                    if let Ok(canon_existing) = canonicalize_endpoint_key(existing_ep)
                        && canonical_new_eps.contains(&canon_existing)
                    {
                        return Err(DbError::InvalidArgument(format!(
                            "new_endpoints overlaps existing shard {} endpoint '{existing_ep}' (canonical '{canon_existing}'); refusing self-pruning split",
                            existing_shard.shard_id
                        )));
                    }
                }
            }
        }
        self.transport.health_check(new_shard_id, &new_endpoints)?;

        // Phase 1: PREPARING — persist journal BEFORE activating dual-write or bumping epochs!
        let (record, dual_write_route_epoch) = {
            let mut ep_w = self
                .route_epoch
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let source_ring = self
                .active_ring
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .clone();
            let source_shard_ids: Vec<u32> = source_ring
                .all_shards()
                .into_iter()
                .map(|s| s.shard_id)
                .collect();
            let mut target_ring = source_ring.clone();
            target_ring.add_shard(new_shard_id, new_endpoints.clone());

            let next_rebal_epoch = self
                .rebalance_epoch
                .load(Ordering::Acquire)
                .checked_add(1)
                .ok_or_else(|| DbError::Storage("rebalance epoch exhausted".into()))?;
            let ring_epoch_before = self.ring_epoch.load(Ordering::Acquire);
            check_migration_epochs(*ep_w, ring_epoch_before)?;
            let now = now_unix_nanos();

            let mut checkpoints = BTreeMap::new();
            for &sid in &source_shard_ids {
                checkpoints.insert(
                    sid,
                    MigrationCheckpoint {
                        source_shard_id: sid,
                        next_offset: 0,
                        spans_exported: 0,
                        batches_transferred: 0,
                        last_batch_blake3_hex: String::new(),
                        completed: false,
                    },
                );
            }

            let rec = MigrationRecord {
                migration_id: format!("rebal-e{next_rebal_epoch}-s{new_shard_id}-{now}"),
                rebalance_epoch: next_rebal_epoch,
                ring_epoch_before,
                ring_epoch_after: None,
                source_shard_ids,
                new_shard_id,
                new_endpoints: new_endpoints.clone(),
                source_ring: source_ring.clone(),
                target_ring: target_ring.clone(),
                dual_write_active: true,
                phase: RebalancePhase::Preparing,
                prune_completed: false,
                checkpoints,
                spans_migrated: 0,
                traces_migrated: 0,
                source_traces_pruned: 0,
                migrated_traces_by_source: BTreeMap::new(),
                verification_digest_hex: None,
                verification_span_count: 0,
                verification_trace_count: 0,
                reason,
                started_ns: now,
                updated_ns: now,
                completed_ns: None,
            };

            // Durably persist `Preparing` BEFORE mutating in-memory `dual_write` / `rebalance_epoch` / `records`!
            let next_records = self.persist_candidate_snapshot(
                &rec,
                next_rebal_epoch,
                ring_epoch_before,
                &source_ring,
            )?;

            if let Ok(mut err_slot) = self.dual_write_error.lock() {
                *err_slot = None;
            }
            if let Ok(mut dwt) = self.dual_written_traces.lock() {
                dwt.clear();
            }
            self.rebalance_epoch.store(next_rebal_epoch, Ordering::Release);
            {
                let mut dw = self
                    .dual_write
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *dw = Some(DualWriteState {
                    rebalance_epoch: next_rebal_epoch,
                    new_shard_id,
                    new_endpoints,
                    target_ring,
                });
            }
            {
                let mut recs_w = self
                    .records
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *recs_w = next_records;
            }
            *ep_w += 1;
            (rec, *ep_w)
        };

        self.run_migration_from_preparing(record, dual_write_route_epoch)
    }

    /// Resume an interrupted in-flight migration recovered from the `TRBL01` journal.
    ///
    /// - If interrupted during `Preparing | Backfilling | Verifying`: re-activates dual-write,
    ///   resumes backfill from persisted `MigrationCheckpoint` offsets, verifies BLAKE3 digest,
    ///   commits ring cutover, and prunes source shards.
    /// - If interrupted after `Committed` ring flip but before `prune_completed`: finishes the
    ///   idempotent post-cutover source prune!
    pub fn resume_in_flight(&self) -> Result<Option<MigrationReport>> {
        let _mig_lock = self
            .migration_mutex
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let Some(mut rec) = self.in_flight_record() else {
            return Ok(None);
        };

        // Case A: Ring already flipped to `Committed`, only post-cutover source prune remained.
        if rec.phase == RebalancePhase::Committed && !rec.prune_completed {
            let started = Instant::now();
            let pruned = self.execute_source_prune_with_retries(&rec)?;
            rec.source_traces_pruned = rec.source_traces_pruned.max(pruned);
            rec.prune_completed = true;
            let done_ns = now_unix_nanos();
            rec.updated_ns = done_ns;
            rec.completed_ns = Some(done_ns);
            self.upsert_record_and_persist(&rec)?;
            if let Ok(mut det) = self.skew_detector.lock() {
                let src = rec.source_shard_ids.first().copied().unwrap_or(0);
                det.record_split_completed(src, done_ns);
            }
            let batches: u64 = rec.checkpoints.values().map(|c| c.batches_transferred).sum();
            return Ok(Some(MigrationReport {
                migration_id: rec.migration_id.clone(),
                phase: rec.phase.clone(),
                rebalance_epoch: rec.rebalance_epoch,
                ring_epoch: self.ring_epoch(),
                new_shard_id: rec.new_shard_id,
                spans_migrated: rec.spans_migrated,
                traces_migrated: rec.traces_migrated,
                source_traces_pruned: rec.source_traces_pruned,
                batches_transferred: batches,
                source_digest: None,
                target_digest: None,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                record: rec,
            }));
        }

        // Case B: Interrupted in Preparing / Backfilling / Verifying -> persist BEFORE re-enabling dual-write!
        let dual_write_route_epoch = {
            let mut ep_w = self
                .route_epoch
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let active_ring = self
                .active_ring
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .clone();
            check_migration_epochs(*ep_w, self.ring_epoch.load(Ordering::Acquire))?;
            rec.dual_write_active = true;
            rec.updated_ns = now_unix_nanos();
            let next_records = self.persist_candidate_snapshot(
                &rec,
                self.rebalance_epoch.load(Ordering::Acquire),
                self.ring_epoch.load(Ordering::Acquire),
                &active_ring,
            )?;
            if let Ok(mut err_slot) = self.dual_write_error.lock() {
                *err_slot = None;
            }
            if let Ok(mut dwt) = self.dual_written_traces.lock() {
                dwt.clear();
            }
            {
                let mut dw = self
                    .dual_write
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *dw = Some(DualWriteState {
                    rebalance_epoch: rec.rebalance_epoch,
                    new_shard_id: rec.new_shard_id,
                    new_endpoints: rec.new_endpoints.clone(),
                    target_ring: rec.target_ring.clone(),
                });
            }
            {
                let mut recs_w = self
                    .records
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *recs_w = next_records;
            }
            if let Ok(mut dwt) = self.dual_written_traces.lock() {
                dwt.clear();
            }
            *ep_w += 1;
            *ep_w
        };

        let rep = self.run_migration_from_preparing(rec, dual_write_route_epoch)?;
        Ok(Some(rep))
    }

    /// Cleanly abort & roll back an interrupted in-flight migration recovered from the `TRBL01` journal.
    pub fn rollback_in_flight(&self, reason: &str) -> Result<Option<MigrationRecord>> {
        let _mig_lock = self
            .migration_mutex
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let Some(rec) = self.in_flight_record() else {
            return Ok(None);
        };
        if rec.phase == RebalancePhase::Committed {
            return Err(DbError::InvalidArgument(
                "cannot roll back a migration that already committed ring cutover; call resume_in_flight to finish pruning"
                    .into(),
            ));
        }
        let aborted = self.abort_and_rollback(rec, reason.to_string())?;
        Ok(Some(aborted))
    }

    fn run_migration_from_preparing(
        &self,
        mut rec: MigrationRecord,
        dual_write_route_epoch: u64,
    ) -> Result<MigrationReport> {
        let started = Instant::now();

        // Barrier #1: wait for ALL writers from epochs < dual_write_route_epoch to finish.
        if !self.drain_epochs_before(dual_write_route_epoch, self.config.quiescence_timeout) {
            let reason = "timed out waiting for pre-dual-write epoch quiescence".to_string();
            let aborted = self.abort_and_rollback(rec, reason)?;
            return Ok(self.build_aborted_report(aborted, None, None, started));
        }

        // Phase 2: BACKFILLING — chunked, rate-limited, BLAKE3-verified streaming transfer!
        rec.phase = RebalancePhase::Backfilling;
        rec.updated_ns = now_unix_nanos();
        self.upsert_record_and_persist(&rec)?;

        let mut migrated_traces: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        for (&sid, list) in &rec.migrated_traces_by_source {
            migrated_traces.insert(sid, list.iter().cloned().collect());
        }

        let source_endpoints: Vec<(u32, Vec<String>)> = rec
            .source_ring
            .all_shards()
            .into_iter()
            .map(|s| (s.shard_id, s.endpoints.clone()))
            .collect();

        let page_size = self.config.batch_size.clamp(1, 2_000);
        let rate_start = Instant::now();
        let mut rate_transferred = 0u64;

        // Fail closed before moving spans if any source and target shard have mismatched
        // `CLEAR COLUMN` modes (level-1 timestamp vs level-2 epoch) on the same column.
        if let Err(err_msg) = self.verify_spans_clear_modes_compatible(&source_endpoints, &rec) {
            let aborted = self.abort_and_rollback(rec, err_msg)?;
            return Ok(self.build_aborted_report(aborted, None, None, started));
        }

        const REBALANCE_SPAN_EXPORT_ATTEMPTS: u32 = 5;
        for (src_sid, src_eps) in &source_endpoints {
            let ck_completed = rec
                .checkpoints
                .get(src_sid)
                .map(|c| c.completed)
                .unwrap_or(false);
            if ck_completed {
                continue;
            }
            let export_id = format!("rebal-e{}-p2-s{src_sid}", rec.rebalance_epoch);
            let spans_migrated_before_shard = rec.spans_migrated;
            let mut export_attempt = 1u32;
            let mut offset = rec
                .checkpoints
                .get(src_sid)
                .map(|c| c.next_offset)
                .unwrap_or(0);

            loop {
                // Fail fast if a concurrent dual-write to the target shard failed!
                if let Some(dw_err) = self.take_dual_write_error() {
                    self.transport
                        .release_export_snapshot(*src_sid, src_eps, &export_id);
                    let aborted = self.abort_and_rollback(rec, dw_err)?;
                    return Ok(self.build_aborted_report(aborted, None, None, started));
                }

                let page = match self.transport.export_spans_page(
                    *src_sid,
                    src_eps,
                    &export_id,
                    offset,
                    page_size,
                ) {
                    Ok(p) => p,
                    Err(DbError::Conflict(msg))
                        if export_attempt < REBALANCE_SPAN_EXPORT_ATTEMPTS =>
                    {
                        self.transport
                            .release_export_snapshot(*src_sid, src_eps, &export_id);
                        eprintln!(
                            "[trajectdb][rebalancer] backfill export from source shard {src_sid} attempt {export_attempt}/{REBALANCE_SPAN_EXPORT_ATTEMPTS} conflicted: {msg}; restarting from offset 0"
                        );
                        export_attempt += 1;
                        offset = 0;
                        migrated_traces.remove(src_sid);
                        rec.spans_migrated = spans_migrated_before_shard;
                        rec.checkpoints.insert(
                            *src_sid,
                            MigrationCheckpoint {
                                source_shard_id: *src_sid,
                                next_offset: 0,
                                spans_exported: 0,
                                batches_transferred: 0,
                                last_batch_blake3_hex: String::new(),
                                completed: false,
                            },
                        );
                        continue;
                    }
                    Err(e) => {
                        self.transport
                            .release_export_snapshot(*src_sid, src_eps, &export_id);
                        let aborted = self.abort_and_rollback(
                            rec,
                            format!("export from source shard {src_sid} failed: {e}"),
                        )?;
                        return Ok(self.build_aborted_report(aborted, None, None, started));
                    }
                };

                let mut migrating_batch = Vec::new();
                for sp in page.spans {
                    let key = span_routing_key(&sp);
                    if rec.target_ring.route(&key).map(|s| s.shard_id) == Some(rec.new_shard_id) {
                        migrated_traces
                            .entry(*src_sid)
                            .or_default()
                            .insert(sp.trace_id.to_hex());
                        migrating_batch.push(sp);
                    }
                }

                let mut batch_hash_hex = String::new();
                if !migrating_batch.is_empty() {
                    let batch_blake3 = compute_span_batch_blake3(&migrating_batch);
                    batch_hash_hex = hex_encode(&batch_blake3);
                    let batch_len = migrating_batch.len() as u64;
                    if let Err(e) = self.transport.import_spans_verified(
                        rec.new_shard_id,
                        &rec.new_endpoints,
                        migrating_batch,
                        &batch_blake3,
                    ) {
                        self.transport
                            .release_export_snapshot(*src_sid, src_eps, &export_id);
                        let err_msg = format!(
                            "verified import into target shard {} failed: {e}",
                            rec.new_shard_id
                        );
                        let aborted = self.abort_and_rollback(rec, err_msg)?;
                        return Ok(self.build_aborted_report(aborted, None, None, started));
                    }
                    rec.spans_migrated = rec.spans_migrated.saturating_add(batch_len);
                    rate_transferred = rate_transferred.saturating_add(batch_len);
                    self.apply_rate_limit(rate_start, rate_transferred);
                }

                offset = page.next_offset;
                let ck = rec
                    .checkpoints
                    .entry(*src_sid)
                    .or_insert(MigrationCheckpoint {
                        source_shard_id: *src_sid,
                        next_offset: 0,
                        spans_exported: 0,
                        batches_transferred: 0,
                        last_batch_blake3_hex: String::new(),
                        completed: false,
                    });
                ck.next_offset = offset;
                ck.spans_exported = offset as u64;
                if !batch_hash_hex.is_empty() {
                    ck.batches_transferred = ck.batches_transferred.saturating_add(1);
                    ck.last_batch_blake3_hex = batch_hash_hex;
                }
                ck.completed = page.eof;

                rec.migrated_traces_by_source = migrated_traces
                    .iter()
                    .map(|(&sid, set)| (sid, set.iter().cloned().collect()))
                    .collect();
                rec.traces_migrated = migrated_traces.values().map(|s| s.len() as u64).sum();
                rec.updated_ns = now_unix_nanos();
                self.upsert_record_and_persist(&rec)?;

                if page.eof {
                    break;
                }
            }
            self.transport
                .release_export_snapshot(*src_sid, src_eps, &export_id);
        }

        // Phase 3: VERIFYING — execute heavy delta catch-up and initial BLAKE3 verification
        // COMPLETELY OUTSIDE `route_epoch.write()` so concurrent readers & writers continue
        // uninterrupted without stalling!
        rec.phase = RebalancePhase::Verifying;
        rec.updated_ns = now_unix_nanos();
        self.upsert_record_and_persist(&rec)?;

        if let Some(dw_err) = self.take_dual_write_error() {
            let aborted = self.abort_and_rollback(rec, dw_err)?;
            return Ok(self.build_aborted_report(aborted, None, None, started));
        }

        // Step 3a (outside `route_epoch.write()`): Heavy delta catch-up pass captures any
        // concurrent writes that raced with backfill pagination (e.g., after a checkpoint).
        for (src_sid, src_eps) in &source_endpoints {
            let delta_export_id = format!("rebal-e{}-delta-s{src_sid}", rec.rebalance_epoch);
            let mut d_offset = 0usize;
            let mut delta_attempt = 1u32;
            let mut delta_traces: BTreeSet<String> = BTreeSet::new();
            loop {
                match self.transport.export_spans_page(
                    *src_sid,
                    src_eps,
                    &delta_export_id,
                    d_offset,
                    page_size,
                ) {
                    Ok(page) => {
                        let mut delta_spans = Vec::new();
                        for sp in page.spans {
                            let key = span_routing_key(&sp);
                            if rec.target_ring.route(&key).map(|s| s.shard_id)
                                == Some(rec.new_shard_id)
                            {
                                delta_traces.insert(sp.trace_id.to_hex());
                                delta_spans.push(sp);
                            }
                        }
                        if !delta_spans.is_empty() {
                            let batch_blake3 = compute_span_batch_blake3(&delta_spans);
                            if let Err(e) = self.transport.import_spans_verified(
                                rec.new_shard_id,
                                &rec.new_endpoints,
                                delta_spans,
                                &batch_blake3,
                            ) {
                                self.transport
                                    .release_export_snapshot(*src_sid, src_eps, &delta_export_id);
                                let err_msg = format!(
                                    "final delta import to shard {} failed: {e}",
                                    rec.new_shard_id
                                );
                                let aborted = self.abort_and_rollback(rec, err_msg)?;
                                return Ok(self.build_aborted_report(aborted, None, None, started));
                            }
                        }
                        d_offset = page.next_offset;
                        if page.eof {
                            migrated_traces
                                .entry(*src_sid)
                                .or_default()
                                .extend(delta_traces);
                            break;
                        }
                    }
                    Err(DbError::Conflict(msg))
                        if delta_attempt < REBALANCE_SPAN_EXPORT_ATTEMPTS =>
                    {
                        self.transport
                            .release_export_snapshot(*src_sid, src_eps, &delta_export_id);
                        eprintln!(
                            "[trajectdb][rebalancer] delta export from shard {src_sid} attempt {delta_attempt}/{REBALANCE_SPAN_EXPORT_ATTEMPTS} conflicted: {msg}; restarting from offset 0"
                        );
                        delta_attempt += 1;
                        d_offset = 0;
                        delta_traces.clear();
                    }
                    Err(e) => {
                        self.transport
                            .release_export_snapshot(*src_sid, src_eps, &delta_export_id);
                        let aborted = self.abort_and_rollback(
                            rec,
                            format!("final delta export from shard {src_sid} failed: {e}"),
                        )?;
                        return Ok(self.build_aborted_report(aborted, None, None, started));
                    }
                }
            }
            self.transport
                .release_export_snapshot(*src_sid, src_eps, &delta_export_id);
        }

        if let Err(e) = self
            .transport
            .flush_shard(rec.new_shard_id, &rec.new_endpoints)
        {
            let err_msg = format!(
                "pre-verify flush on target shard {} failed: {e}",
                rec.new_shard_id
            );
            let aborted = self.abort_and_rollback(rec, err_msg)?;
            return Ok(self.build_aborted_report(aborted, None, None, started));
        }

        if let Some(dw_err) = self.take_dual_write_error() {
            let aborted = self.abort_and_rollback(rec, dw_err)?;
            return Ok(self.build_aborted_report(aborted, None, None, started));
        }

        // Step 3b (outside `route_epoch.write()`): Initial deterministic order-independent BLAKE3
        // digest comparison on BOTH sources & target. If no concurrent writes overlapped, a
        // mismatch fails closed immediately without ever acquiring `route_epoch.write()`, and a
        // match lets cutover complete with ZERO shard RPCs under `route_epoch.write()`!
        let writes_before_verify = self.routed_writes_total.load(Ordering::Acquire);
        let dw_before_verify = self.dual_writes_total.load(Ordering::Acquire);
        let in_flight_before_verify = self.in_flight_write_count();

        let (initial_source_digest, initial_target_digest) = match self.compute_pair_digests(
            &source_endpoints,
            &rec,
            page_size,
            "v",
            5,
            &mut migrated_traces,
        ) {
            Ok(pair) => pair,
            Err((err_msg, sd, td)) => {
                let aborted = self.abort_and_rollback(rec, err_msg)?;
                return Ok(self.build_aborted_report(aborted, sd, td, started));
            }
        };

        let writes_after_verify = self.routed_writes_total.load(Ordering::Acquire);
        let dw_after_verify = self.dual_writes_total.load(Ordering::Acquire);
        let verify_was_quiet = in_flight_before_verify == 0
            && writes_after_verify == writes_before_verify
            && dw_after_verify == dw_before_verify;

        if verify_was_quiet && !initial_source_digest.matches(&initial_target_digest) {
            let err_msg = format!(
                "verification mismatch (fail-closed): source(spans={}, traces={}, blake3={}) != target(spans={}, traces={}, blake3={})",
                initial_source_digest.span_count,
                initial_source_digest.trace_count,
                initial_source_digest.blake3_hex,
                initial_target_digest.span_count,
                initial_target_digest.trace_count,
                initial_target_digest.blake3_hex
            );
            let aborted = self.abort_and_rollback(rec, err_msg)?;
            return Ok(self.build_aborted_report(
                aborted,
                Some(initial_source_digest),
                Some(initial_target_digest),
                started,
            ));
        }

        // Phase 4: COMMITTED — Hold `route_epoch.write()` ONLY for final brief quiescence,
        // durable `Committed` journal persist, and O(1) atomic ring flip! Post-cutover source
        // pruning executes OUTSIDE `route_epoch.write()`; until it finishes, `route_scatter_query`
        // excludes the unpruned migrated traces on source shards for the query shapes
        // `inject_exclude_trace_ids_sql` can rewrite.
        type VerifyOutcome = std::result::Result<
            (PartitionDigest, PartitionDigest),
            (String, Option<PartitionDigest>, Option<PartitionDigest>),
        >;
        let verify_result: VerifyOutcome = {
            let mut ep_w = self
                .route_epoch
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

            if !self.drain_all_in_flight(self.config.quiescence_timeout) {
                Err((
                    "timed out waiting for in-flight dual-writers before cutover".into(),
                    None,
                    None,
                ))
            } else if let Some(dw_err) = self.take_dual_write_error() {
                Err((dw_err, None, None))
            } else {
                // Fold every trace dual-written during Phases 2-3 into `migrated_traces`.
                if let Ok(mut dwt) = self.dual_written_traces.lock() {
                    for (src_sid, tids) in std::mem::take(&mut *dwt) {
                        migrated_traces.entry(src_sid).or_default().extend(tids);
                    }
                }

                let writes_at_cutover = self.routed_writes_total.load(Ordering::Acquire);
                let dw_at_cutover = self.dual_writes_total.load(Ordering::Acquire);
                let digests_res = if verify_was_quiet
                    && writes_at_cutover == writes_before_verify
                    && dw_at_cutover == dw_before_verify
                    && initial_source_digest.matches(&initial_target_digest)
                {
                    // Zero concurrent writes since outside-lock verification -> ZERO shard RPCs
                    // inside `route_epoch.write()`!
                    Ok((initial_source_digest, initial_target_digest))
                } else {
                    // Concurrent dual-writes landed during outside-lock verification -> quick
                    // quiescent digest verification (no heavy delta catch-up needed because all
                    // writes since Barrier #1 were synchronously dual-written).
                    match self
                        .transport
                        .flush_shard(rec.new_shard_id, &rec.new_endpoints)
                    {
                        Err(e) => Err((
                            format!(
                                "target shard {} verify flush failed: {e}",
                                rec.new_shard_id
                            ),
                            None,
                            None,
                        )),
                        Ok(()) => self.compute_pair_digests(
                            &source_endpoints,
                            &rec,
                            page_size,
                            "vq",
                            1,
                            &mut migrated_traces,
                        ),
                    }
                };

                match digests_res {
                    Err(e) => Err(e),
                    Ok((source_digest, target_digest)) => {
                        if !source_digest.matches(&target_digest) {
                            Err((
                                format!(
                                    "verification mismatch (fail-closed): source(spans={}, traces={}, blake3={}) != target(spans={}, traces={}, blake3={})",
                                    source_digest.span_count,
                                    source_digest.trace_count,
                                    source_digest.blake3_hex,
                                    target_digest.span_count,
                                    target_digest.trace_count,
                                    target_digest.blake3_hex
                                ),
                                Some(source_digest),
                                Some(target_digest),
                            ))
                        } else {
                            let new_ring_epoch = self.ring_epoch.load(Ordering::Acquire) + 1;
                            rec.migrated_traces_by_source = migrated_traces
                                .iter()
                                .map(|(&sid, set)| (sid, set.iter().cloned().collect()))
                                .collect();
                            rec.spans_migrated = target_digest.span_count;
                            rec.traces_migrated = target_digest.trace_count;
                            rec.verification_digest_hex = Some(target_digest.blake3_hex.clone());
                            rec.verification_span_count = target_digest.span_count;
                            rec.verification_trace_count = target_digest.trace_count;
                            rec.ring_epoch_after = Some(new_ring_epoch);
                            rec.dual_write_active = false;
                            rec.phase = RebalancePhase::Committed;
                            rec.prune_completed = !self.config.prune_source;
                            rec.updated_ns = now_unix_nanos();
                            if rec.prune_completed {
                                rec.completed_ns = Some(rec.updated_ns);
                            }

                            // Persist durable `Committed` journal snapshot (with `active_ring =
                            // target_ring`, `ring_epoch = new_ring_epoch`) BEFORE mutating
                            // in-memory `active_ring`, `dual_write`, `ring_epoch`, or `records`!
                            match self.persist_candidate_snapshot(
                                &rec,
                                self.rebalance_epoch.load(Ordering::Acquire),
                                new_ring_epoch,
                                &rec.target_ring,
                            ) {
                                Err(e) => Err((
                                    format!("failed to persist Committed journal snapshot: {e}"),
                                    Some(source_digest),
                                    Some(target_digest),
                                )),
                                Ok(next_records) => {
                                    // O(1) atomic in-memory cutover!
                                    {
                                        let mut ring_w = self
                                            .active_ring
                                            .write()
                                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                        *ring_w = rec.target_ring.clone();
                                    }
                                    {
                                        let mut dw = self
                                            .dual_write
                                            .write()
                                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                        *dw = None;
                                    }
                                    {
                                        let mut recs_w = self
                                            .records
                                            .write()
                                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                        *recs_w = next_records;
                                    }
                                    self.ring_epoch.store(new_ring_epoch, Ordering::Release);
                                    *ep_w += 1;
                                    Ok((source_digest, target_digest))
                                }
                            }
                        }
                    }
                }
            }
        };

        match verify_result {
            Ok((source_digest, target_digest)) => {
                // Post-cutover idempotent source prune runs OUTSIDE `route_epoch.write()`.
                // If prune fails, `rec` remains durably `Committed` with `prune_completed = false`:
                // `in_flight_record()` blocks any new split until `resume_in_flight()` finishes
                // pruning, and `route_scatter_query` / `route_scatter_count_spans` exclude
                // unpruned migrated traces on source shards for single-table `spans`/`traces`
                // SELECTs (other query shapes are sent unchanged; see
                // `inject_exclude_trace_ids_sql`).
                if self.config.prune_source {
                    match self.execute_source_prune_with_retries(&rec) {
                        Ok(pruned) => {
                            rec.source_traces_pruned = pruned;
                            rec.prune_completed = true;
                            let done_ns = now_unix_nanos();
                            rec.updated_ns = done_ns;
                            rec.completed_ns = Some(done_ns);
                            self.upsert_record_and_persist(&rec)?;
                        }
                        Err(prune_err) => {
                            rec.prune_completed = false;
                            rec.updated_ns = now_unix_nanos();
                            let _ = self.upsert_record_and_persist(&rec);
                            self.splits_committed_total.fetch_add(1, Ordering::Relaxed);
                            return Err(prune_err);
                        }
                    }
                }
                self.splits_committed_total.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut det) = self.skew_detector.lock() {
                    let src = rec.source_shard_ids.first().copied().unwrap_or(0);
                    det.record_split_completed(
                        src,
                        rec.completed_ns.unwrap_or_else(now_unix_nanos),
                    );
                }
                let batches: u64 = rec.checkpoints.values().map(|c| c.batches_transferred).sum();
                Ok(MigrationReport {
                    migration_id: rec.migration_id.clone(),
                    phase: RebalancePhase::Committed,
                    rebalance_epoch: rec.rebalance_epoch,
                    ring_epoch: self.ring_epoch(),
                    new_shard_id: rec.new_shard_id,
                    spans_migrated: rec.spans_migrated,
                    traces_migrated: rec.traces_migrated,
                    source_traces_pruned: rec.source_traces_pruned,
                    batches_transferred: batches,
                    source_digest: Some(source_digest),
                    target_digest: Some(target_digest),
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    record: rec,
                })
            }
            Err((reason, sd, td)) => {
                let aborted = self.abort_and_rollback(rec, reason)?;
                Ok(self.build_aborted_report(aborted, sd, td, started))
            }
        }
    }

    /// Phase 5: ABORTED — disable dual-write, keep original `ConsistentHashRing` intact,
    /// wipe partial target shard data, and persist rollback state to `TRBL01` journal.
    fn abort_and_rollback(
        &self,
        mut rec: MigrationRecord,
        reason: String,
    ) -> Result<MigrationRecord> {
        let abort_epoch = {
            let mut ep_w = self
                .route_epoch
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            {
                let mut dw = self
                    .dual_write
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *dw = None;
            }
            // Ensure active_ring stays on the original pre-migration ring.
            {
                let mut ring_w = self
                    .active_ring
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *ring_w = rec.source_ring.clone();
            }
            if let Ok(mut dwt) = self.dual_written_traces.lock() {
                dwt.clear();
            }
            *ep_w += 1;
            *ep_w
        };

        // Drain any writer that saw dual-write active before wiping target partial data.
        let _ = self.drain_epochs_before(abort_epoch, self.config.quiescence_timeout);

        // Best-effort wipe of partial migrating traces from the target shard so retry starts clean.
        let mut target_traces: BTreeSet<String> = rec
            .migrated_traces_by_source
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect();
        let wipe_eid = format!("rebal-e{}-wipe-s{}", rec.rebalance_epoch, rec.new_shard_id);
        if let Ok(tgt_digest) = self.transport.compute_migrating_digest(
            rec.new_shard_id,
            &rec.new_endpoints,
            &wipe_eid,
            &rec.target_ring,
            rec.new_shard_id,
            self.config.batch_size.clamp(1, 2_000),
        ) {
            target_traces.extend(tgt_digest.trace_ids);
        }
        if !target_traces.is_empty() {
            let list: Vec<String> = target_traces.into_iter().collect();
            let _ = self.transport.prune_traces(
                rec.new_shard_id,
                &rec.new_endpoints,
                &list,
                self.config.prune_scores,
            );
            let _ = self
                .transport
                .flush_shard(rec.new_shard_id, &rec.new_endpoints);
        }

        let now = now_unix_nanos();
        rec.dual_write_active = false;
        rec.phase = RebalancePhase::Aborted(reason);
        rec.updated_ns = now;
        rec.completed_ns = Some(now);
        self.upsert_record_and_persist(&rec)?;
        self.splits_aborted_total.fetch_add(1, Ordering::Relaxed);
        Ok(rec)
    }

    fn execute_source_prune_with_retries(&self, rec: &MigrationRecord) -> Result<u64> {
        let mut total_pruned = 0u64;
        let max_attempts = self.config.prune_retries.max(1);
        for sg in rec.source_ring.all_shards() {
            let Some(tids) = rec.migrated_traces_by_source.get(&sg.shard_id) else {
                continue;
            };
            if tids.is_empty() {
                continue;
            }
            let mut last_err = None;
            let mut succeeded = false;
            for _attempt in 0..max_attempts {
                match self.transport.prune_traces(
                    sg.shard_id,
                    &sg.endpoints,
                    tids,
                    self.config.prune_scores,
                ) {
                    Ok(pruned) => {
                        total_pruned = total_pruned.saturating_add(pruned);
                        succeeded = true;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
            if !succeeded {
                return Err(last_err.unwrap_or_else(|| {
                    DbError::Http(format!("source shard {} prune failed", sg.shard_id))
                }));
            }
        }
        Ok(total_pruned)
    }

    fn take_dual_write_error(&self) -> Option<String> {
        self.dual_write_error
            .lock()
            .ok()
            .and_then(|mut g| g.take())
    }

    fn apply_rate_limit(&self, rate_start: Instant, transferred: u64) {
        let cap = self.config.max_spans_per_sec;
        if cap == 0 || transferred == 0 {
            return;
        }
        let expected_secs = transferred as f64 / cap as f64;
        let elapsed_secs = rate_start.elapsed().as_secs_f64();
        if expected_secs > elapsed_secs {
            let sleep_ms = ((expected_secs - elapsed_secs) * 1000.0).min(250.0) as u64;
            if sleep_ms > 0 {
                thread::sleep(Duration::from_millis(sleep_ms));
            }
        }
    }

    fn in_flight_write_count(&self) -> usize {
        self.in_flight_by_epoch
            .lock()
            .map(|m| m.values().copied().sum())
            .unwrap_or(0)
    }

    fn verify_spans_clear_modes_compatible(
        &self,
        source_endpoints: &[(u32, Vec<String>)],
        rec: &MigrationRecord,
    ) -> std::result::Result<(), String> {
        let dst_modes = self
            .transport
            .spans_clear_modes(rec.new_shard_id, &rec.new_endpoints)
            .map_err(|e| {
                format!(
                    "target shard {} clear-mode probe failed: {e}",
                    rec.new_shard_id
                )
            })?;
        for (src_sid, src_eps) in source_endpoints {
            let src_modes = self
                .transport
                .spans_clear_modes(*src_sid, src_eps)
                .map_err(|e| format!("source shard {src_sid} clear-mode probe failed: {e}"))?;
            crate::engine::check_rebalance_spans_clear_modes_compatible_opt(
                Some(*src_sid),
                src_modes.as_ref(),
                Some(rec.new_shard_id),
                dst_modes.as_ref(),
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    #[allow(clippy::type_complexity, clippy::result_large_err)]
    fn compute_pair_digests(
        &self,
        source_endpoints: &[(u32, Vec<String>)],
        rec: &MigrationRecord,
        page_size: usize,
        tag: &str,
        max_attempts: u32,
        migrated_traces: &mut BTreeMap<u32, BTreeSet<String>>,
    ) -> std::result::Result<
        (PartitionDigest, PartitionDigest),
        (String, Option<PartitionDigest>, Option<PartitionDigest>),
    > {
        if let Err(msg) = self.verify_spans_clear_modes_compatible(source_endpoints, rec) {
            return Err((msg, None, None));
        }
        let mut source_parts = Vec::with_capacity(source_endpoints.len());
        for (src_sid, src_eps) in source_endpoints {
            let vid = format!("rebal-e{}-{tag}src-s{src_sid}", rec.rebalance_epoch);
            let src_res = if max_attempts == 1 {
                self.transport.compute_migrating_digest_with_attempts(
                    *src_sid,
                    src_eps,
                    &vid,
                    &rec.target_ring,
                    rec.new_shard_id,
                    page_size,
                    1,
                )
            } else {
                self.transport.compute_migrating_digest(
                    *src_sid,
                    src_eps,
                    &vid,
                    &rec.target_ring,
                    rec.new_shard_id,
                    page_size,
                )
            };
            match src_res {
                Ok(d) => {
                    migrated_traces
                        .entry(*src_sid)
                        .or_default()
                        .extend(d.trace_ids.iter().cloned());
                    source_parts.push(d);
                }
                Err(e) => {
                    return Err((
                        format!("source shard {src_sid} verification digest failed: {e}"),
                        None,
                        None,
                    ));
                }
            }
        }
        let source_digest = PartitionDigest::merge(&source_parts);
        let target_vid = format!("rebal-e{}-{tag}tgt-s{}", rec.rebalance_epoch, rec.new_shard_id);
        let tgt_res = if max_attempts == 1 {
            self.transport.compute_migrating_digest_with_attempts(
                rec.new_shard_id,
                &rec.new_endpoints,
                &target_vid,
                &rec.target_ring,
                rec.new_shard_id,
                page_size,
                1,
            )
        } else {
            self.transport.compute_migrating_digest(
                rec.new_shard_id,
                &rec.new_endpoints,
                &target_vid,
                &rec.target_ring,
                rec.new_shard_id,
                page_size,
            )
        };
        match tgt_res {
            Err(e) => Err((
                format!(
                    "target shard {} verification digest failed: {e}",
                    rec.new_shard_id
                ),
                Some(source_digest),
                None,
            )),
            Ok(target_digest) => Ok((source_digest, target_digest)),
        }
    }

    fn persist_candidate_snapshot(
        &self,
        rec: &MigrationRecord,
        rebalance_epoch: u64,
        ring_epoch: u64,
        active_ring: &ConsistentHashRing,
    ) -> Result<Vec<MigrationRecord>> {
        let mut next_records = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone();
        if let Some(existing) = next_records
            .iter_mut()
            .rev()
            .find(|r| r.migration_id == rec.migration_id)
        {
            *existing = rec.clone();
        } else {
            next_records.push(rec.clone());
            if next_records.len() > MAX_JOURNAL_HISTORY {
                let drop_n = next_records.len() - MAX_JOURNAL_HISTORY;
                next_records.drain(0..drop_n);
            }
        }
        if let Some(ref j) = self.journal {
            let snapshot = JournalSnapshot {
                rebalance_epoch,
                ring_epoch,
                active_ring: active_ring.clone(),
                records: next_records.clone(),
            };
            j.save(&snapshot)?;
        }
        Ok(next_records)
    }

    fn upsert_record_and_persist(&self, rec: &MigrationRecord) -> Result<()> {
        let ring = self
            .active_ring
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone();
        let next_records = self.persist_candidate_snapshot(
            rec,
            self.rebalance_epoch.load(Ordering::Acquire),
            self.ring_epoch.load(Ordering::Acquire),
            &ring,
        )?;
        let mut recs = self
            .records
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *recs = next_records;
        Ok(())
    }

    fn build_aborted_report(
        &self,
        rec: MigrationRecord,
        source_digest: Option<PartitionDigest>,
        target_digest: Option<PartitionDigest>,
        started: Instant,
    ) -> MigrationReport {
        let batches: u64 = rec.checkpoints.values().map(|c| c.batches_transferred).sum();
        MigrationReport {
            migration_id: rec.migration_id.clone(),
            phase: rec.phase.clone(),
            rebalance_epoch: rec.rebalance_epoch,
            ring_epoch: self.ring_epoch(),
            new_shard_id: rec.new_shard_id,
            spans_migrated: rec.spans_migrated,
            traces_migrated: rec.traces_migrated,
            source_traces_pruned: rec.source_traces_pruned,
            batches_transferred: batches,
            source_digest,
            target_digest,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            record: rec,
        }
    }

    /// Render Prometheus text-format metrics for autonomous shard split & rebalance observability.
    pub fn prometheus_metrics(&self) -> String {
        let active_shards = self.active_ring().shard_count();
        let phase_code = match self.active_migration().map(|m| m.phase) {
            None => 0,
            Some(RebalancePhase::Preparing) => 1,
            Some(RebalancePhase::Backfilling) => 2,
            Some(RebalancePhase::Verifying) => 3,
            Some(RebalancePhase::Pruning) => 6,
            Some(RebalancePhase::Committed) => 4,
            Some(RebalancePhase::Aborted(_)) => 5,
        };
        format!(
            "# HELP trajectdb_rebalancer_active_shards Number of active shards in the consistent hash ring\n\
             # TYPE trajectdb_rebalancer_active_shards gauge\n\
             trajectdb_rebalancer_active_shards {active_shards}\n\
             # HELP trajectdb_rebalancer_ring_epoch Monotonic shard ring epoch\n\
             # TYPE trajectdb_rebalancer_ring_epoch gauge\n\
             trajectdb_rebalancer_ring_epoch {}\n\
             # HELP trajectdb_rebalancer_epoch Monotonic rebalance operation epoch\n\
             # TYPE trajectdb_rebalancer_epoch gauge\n\
             trajectdb_rebalancer_epoch {}\n\
             # HELP trajectdb_rebalancer_phase Current rebalance phase (0=idle,1=preparing,2=backfilling,3=verifying,4=committed,5=aborted)\n\
             # TYPE trajectdb_rebalancer_phase gauge\n\
             trajectdb_rebalancer_phase {phase_code}\n\
             # HELP trajectdb_rebalancer_dual_write_active Whether synchronous dual-write is currently enabled\n\
             # TYPE trajectdb_rebalancer_dual_write_active gauge\n\
             trajectdb_rebalancer_dual_write_active {}\n\
             # HELP trajectdb_rebalancer_splits_committed_total Total online shard splits committed\n\
             # TYPE trajectdb_rebalancer_splits_committed_total counter\n\
             trajectdb_rebalancer_splits_committed_total {}\n\
             # HELP trajectdb_rebalancer_splits_aborted_total Total online shard splits aborted and rolled back\n\
             # TYPE trajectdb_rebalancer_splits_aborted_total counter\n\
             trajectdb_rebalancer_splits_aborted_total {}\n\
             # HELP trajectdb_rebalancer_routed_writes_total Total spans routed through ShardSplitController\n\
             # TYPE trajectdb_rebalancer_routed_writes_total counter\n\
             trajectdb_rebalancer_routed_writes_total {}\n\
             # HELP trajectdb_rebalancer_dual_writes_total Total spans synchronously dual-written to target shards\n\
             # TYPE trajectdb_rebalancer_dual_writes_total counter\n\
             trajectdb_rebalancer_dual_writes_total {}\n",
            self.ring_epoch(),
            self.rebalance_epoch(),
            u8::from(self.is_dual_write_active()),
            self.splits_committed_total.load(Ordering::Relaxed),
            self.splits_aborted_total.load(Ordering::Relaxed),
            self.routed_writes_total.load(Ordering::Relaxed),
            self.dual_writes_total.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::span::{SpanKind, SpanStatus};

    fn make_sample_span(tid: TraceId, sid: SpanId, name: &str, tokens: u64) -> Span {
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.to_string(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".to_string(),
            status: SpanStatus::Ok,
            start_ns: 1_730_000_000_000_000_000,
            end_ns: 1_730_000_000_050_000_000,
            input_tokens: tokens,
            output_tokens: tokens / 2,
            output_text: format!("payload-{name}"),
            ..Span::default()
        }
    }

    #[test]
    fn test_active_migration_backwards_compat() {
        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
        ring.add_shard(1, vec!["http://127.0.0.1:4319".into()]);
        let mig = ActiveMigration::new(1, vec!["http://127.0.0.1:4319".into()], ring);
        assert_eq!(mig.phase, RebalancePhase::Preparing);
        assert_eq!(mig.phase.as_str(), "PREPARING");
        assert!(mig.dual_write_active);
        let j = mig.to_json();
        assert_eq!(j.get("new_shard_id").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(j.get("phase").and_then(|v| v.as_str()), Some("PREPARING"));
    }

    #[test]
    fn rebalance_fingerprint_detects_dropped_parts_even_when_text_matches() {
        use crate::model::span::ChatMessage;

        let mut span = make_sample_span(TraceId::new_random(), SpanId::new_random(), "chat", 1);
        let raw = json::parse(r#"{"role":"user","content":"look","parts":[{"type":"uri","uri":"file:///a"}]}"#)
            .expect("message");
        let message = ChatMessage::from_json(&raw).expect("parse message");
        span.input_messages.push(message);
        let digest = compute_span_canonical_blake3(&span);
        let wire = span.input_messages[0].to_json();
        span.input_messages[0] = ChatMessage::from_json(&wire).expect("decode message");
        assert_eq!(compute_span_canonical_blake3(&span), digest);

        // A peer that discarded parts must not be accepted as a lossless copy.
        span.input_messages[0] = ChatMessage::new("user", "look");
        assert_ne!(compute_span_canonical_blake3(&span), digest);
    }

    #[test]
    fn test_partition_digest_order_independent_and_duplicate_sensitive() {
        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let s1 = make_sample_span(t1, SpanId::new_random(), "a", 100);
        let s2 = make_sample_span(t1, SpanId::new_random(), "b", 200);
        let s3 = make_sample_span(t2, SpanId::new_random(), "c", 300);

        let d_forward = PartitionDigest::from_spans(&[s1.clone(), s2.clone(), s3.clone()]);
        let d_reverse = PartitionDigest::from_spans(&[s3.clone(), s1.clone(), s2.clone()]);
        let d_merged = PartitionDigest::merge(&[
            PartitionDigest::from_spans(&[s1.clone(), s2.clone()]),
            PartitionDigest::from_spans(std::slice::from_ref(&s3)),
        ]);
        assert!(d_forward.matches(&d_reverse));
        assert!(d_forward.matches(&d_merged));

        // Duplicate span must NEVER cancel out!
        let d_dup = PartitionDigest::from_spans(&[s1.clone(), s1.clone(), s2.clone(), s3.clone()]);
        assert!(!d_forward.matches(&d_dup));
        let d_double_only = PartitionDigest::from_spans(&[s1.clone(), s1.clone()]);
        assert_ne!(d_double_only.sum_digest, [0u64; 4]);
    }

    #[test]
    fn test_skew_detector_threshold_min_bytes_and_cooldown() {
        let mut det = SkewDetector::new(SkewDetectorConfig {
            skew_ratio_threshold: 1.6,
            min_shard_bytes: 10 * 1024 * 1024,
            min_cluster_spans: 1_000,
            cooldown_secs: 120,
            ..SkewDetectorConfig::default()
        });

        let now = 1_730_000_000_000_000_000u64;
        // Balanced cluster -> no split
        let balanced = vec![
            ShardLoadSample::new(0, 50_000, 100 * 1024 * 1024, 500.0, 12.0),
            ShardLoadSample::new(1, 52_000, 105 * 1024 * 1024, 510.0, 13.0),
            ShardLoadSample::new(2, 48_000, 95 * 1024 * 1024, 490.0, 11.0),
        ];
        assert!(det.recommend_split_at(&balanced, now).is_none());

        // Skewed but below min_shard_bytes -> suppressed
        let tiny_skewed = vec![
            ShardLoadSample::new(0, 100, 100_000, 5.0, 2.0),
            ShardLoadSample::new(1, 10_000, 1_000_000, 50.0, 10.0),
        ];
        assert!(det.recommend_split_at(&tiny_skewed, now).is_none());

        // Hot shard > 1.6x above mean & above min_shard_bytes -> triggers split
        let hot = vec![
            ShardLoadSample::new(0, 20_000, 40 * 1024 * 1024, 200.0, 10.0),
            ShardLoadSample::new(1, 20_000, 40 * 1024 * 1024, 200.0, 10.0),
            ShardLoadSample::new(2, 160_000, 220 * 1024 * 1024, 1400.0, 65.0),
        ];
        let plan = det
            .recommend_split_at(&hot, now)
            .expect("hot shard should recommend split");
        assert_eq!(plan.source_shard_id, 2);
        assert_eq!(plan.new_shard_id, 3);
        assert!(plan.skew_ratio > 1.6);

        // Cooldown prevents oscillation immediately after a split
        det.record_split_completed(2, now);
        assert!(
            det.recommend_split_at(&hot, now + 60_000_000_000).is_none(),
            "cooldown should suppress split during window"
        );
        assert!(
            det.recommend_split_at(&hot, now + 121_000_000_000)
                .is_some(),
            "split should resume after cooldown expires"
        );
    }

    #[test]
    fn test_trbl01_journal_kms_roundtrip_tamper_and_downgrade_protection() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_trbl01_unit_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("rebalancer_journal.trbl");

        let kr = KeyRing::new(1, [0x42u8; 32]);
        let j = RebalanceJournal::open(&path, Some(kr.clone()));

        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec!["http://secret-shard-0.internal:4318".into()]);
        ring.add_shard(1, vec!["http://secret-shard-1.internal:4318".into()]);
        let snap = JournalSnapshot {
            rebalance_epoch: 7,
            ring_epoch: 3,
            active_ring: ring,
            records: Vec::new(),
        };
        j.save(&snap).expect("save TRBL01 journal");

        // Zero plaintext leak check!
        let raw = fs::read(&path).expect("read raw TRBL01");
        assert_eq!(&raw[0..6], TRBL_JOURNAL_MAGIC);
        assert!(
            !String::from_utf8_lossy(&raw).contains("secret-shard-0.internal"),
            "KMS-encrypted TRBL01 journal must contain ZERO plaintext"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "TRBL01 journal must be created with 0600 perms");
        }

        // Valid reload
        let loaded = j.load().expect("load TRBL01").expect("some snapshot");
        assert_eq!(loaded.rebalance_epoch, 7);
        assert_eq!(loaded.ring_epoch, 3);
        assert_eq!(loaded.active_ring.shard_count(), 2);

        // Fail closed without KeyRing
        let j_no_key = RebalanceJournal::open(&path, None);
        assert!(j_no_key.load().is_err());

        // Fail closed with wrong KeyRing
        let j_wrong_key = RebalanceJournal::open(&path, Some(KeyRing::new(1, [0x99u8; 32])));
        assert!(j_wrong_key.load().is_err());

        // Fail closed on single-bit tamper
        let mut tampered = raw.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        fs::write(&path, &tampered).unwrap();
        assert!(j.load().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: journal and record epochs keep their exact value across a save and reload,
    /// including values above `i64::MAX` that a JSON integer cannot hold.
    #[test]
    fn tra65_journal_epochs_survive_reload() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_trbl01_epochs_{}",
            SpanId::new_random().to_hex()
        ));
        let path = dir.join("rebalancer_journal.trbl");
        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
        let mut record = MigrationRecord::from_json(&JsonValue::Object(BTreeMap::from([
            ("migration_id".into(), JsonValue::String("sample".into())),
            ("new_shard_id".into(), JsonValue::Int(2)),
            ("source_ring".into(), ring.to_json()),
            ("target_ring".into(), ring.to_json()),
        ])))
        .expect("minimal migration record");
        for epoch in [0, 1, i64::MAX as u64, (i64::MAX as u64) + 1, u64::MAX] {
            record.rebalance_epoch = epoch;
            record.ring_epoch_before = epoch;
            record.ring_epoch_after = Some(epoch);
            let snapshot = JournalSnapshot {
                rebalance_epoch: epoch,
                ring_epoch: epoch,
                active_ring: ring.clone(),
                records: vec![record.clone()],
            };
            RebalanceJournal::open(&path, None)
                .save(&snapshot)
                .expect("save TRBL01 journal");
            let restored = RebalanceJournal::open(&path, None)
                .load()
                .expect("load TRBL01 journal")
                .expect("some snapshot");
            assert_eq!(restored.rebalance_epoch, epoch);
            assert_eq!(restored.ring_epoch, epoch);
            assert_eq!(restored.records[0].rebalance_epoch, epoch);
            assert_eq!(restored.records[0].ring_epoch_before, epoch);
            assert_eq!(restored.records[0].ring_epoch_after, Some(epoch));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a migration reserves its route and ring epochs before it starts.
    #[test]
    fn tra65_migration_reserves_route_and_ring_epochs() {
        assert!(check_migration_epochs(0, 0).is_ok());
        assert!(check_migration_epochs(u64::MAX - 2, u64::MAX - 1).is_ok());
        assert!(check_migration_epochs(u64::MAX - 1, 0).is_err());
        assert!(check_migration_epochs(0, u64::MAX).is_err());
    }

    #[test]
    fn test_split_controller_aborts_on_mismatched_or_legacy_spans_clear_modes() {
        use crate::DbConfig;
        use crate::engine::{BuiltinColumnExtension, SpansClearMode};
        use crate::storage::custom_tables::CustomColType;

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_split_clear_modes_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::create_dir_all(&dir);

        let mk_ring = |shards: &[u32]| {
            let mut r = ConsistentHashRing::new(16);
            for &sid in shards {
                r.add_shard(sid, vec![format!("http://127.0.0.1:{}", 4318 + sid)]);
            }
            r
        };

        // 1. In-process L2 source -> L1 target aborts through `verify_spans_clear_modes_compatible`.
        let db_l2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("s0_l2"))).unwrap());
        let db_l1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("s1_l1"))).unwrap());
        for db in [&db_l2, &db_l1] {
            let mut ext_c = BuiltinColumnExtension::new("c", CustomColType::Int64);
            ext_c.default_value = Some(JsonValue::Int(-1));
            db.alter_builtin_add_column("spans", ext_c, false, None)
                .unwrap();
        }
        db_l2
            .alter_builtin_clear_column("spans", "c", false, None)
            .unwrap();
        {
            let _lvl = crate::cluster::apply_level::ApplyLevelScope::enter(1);
            db_l1
                .alter_builtin_clear_column("spans", "c", false, None)
                .unwrap();
        }
        let transport = Arc::new(InProcessTrajectDbTransport::new());
        transport.register_shard(0, db_l2.clone()).unwrap();
        transport.register_shard(1, db_l1.clone()).unwrap();
        let controller = ShardSplitController::new(
            mk_ring(&[0]),
            transport,
            ShardSplitConfig::default(),
            None,
        )
        .unwrap();
        let report = controller
            .execute_split(1, vec!["http://127.0.0.1:4319".into()], None)
            .unwrap();
        assert!(
            matches!(report.phase, RebalancePhase::Aborted(ref msg) if msg.contains("mismatched CLEAR COLUMN modes")),
            "expected aborted report on L2->L1 clear-mode mismatch, got: {:?}",
            report.phase
        );

        // 2. Legacy replica omitting `spans_clear_modes` (`None`) while the other side holds
        //    `Level2Epoch` also aborts fail-closed via `verify_spans_clear_modes_compatible`.
        struct LegacyModeTransport {
            src_modes: Option<BTreeMap<String, SpansClearMode>>,
            dst_modes: Option<BTreeMap<String, SpansClearMode>>,
        }
        impl ShardSplitTransport for LegacyModeTransport {
            fn health_check(&self, _shard_id: u32, _endpoints: &[String]) -> Result<()> {
                Ok(())
            }
            fn ingest_spans(
                &self,
                _shard_id: u32,
                _endpoints: &[String],
                spans: Vec<Span>,
            ) -> Result<usize> {
                Ok(spans.len())
            }
            fn import_spans_verified(
                &self,
                _shard_id: u32,
                _endpoints: &[String],
                spans: Vec<Span>,
                _expected_batch_blake3: &[u8; 32],
            ) -> Result<usize> {
                Ok(spans.len())
            }
            fn export_spans_page(
                &self,
                shard_id: u32,
                _endpoints: &[String],
                _export_id: &str,
                offset: usize,
                _limit: usize,
            ) -> Result<ExportedSpanBatch> {
                Ok(ExportedSpanBatch {
                    source_shard_id: shard_id,
                    offset,
                    next_offset: offset,
                    eof: true,
                    spans: Vec::new(),
                    batch_blake3: [0u8; 32],
                })
            }
            fn spans_clear_modes(
                &self,
                shard_id: u32,
                _endpoints: &[String],
            ) -> Result<Option<BTreeMap<String, SpansClearMode>>> {
                if shard_id == 0 {
                    Ok(self.src_modes.clone())
                } else {
                    Ok(self.dst_modes.clone())
                }
            }
            fn flush_shard(&self, _shard_id: u32, _endpoints: &[String]) -> Result<()> {
                Ok(())
            }
            fn prune_traces(
                &self,
                _shard_id: u32,
                _endpoints: &[String],
                _trace_ids: &[String],
                _prune_scores: bool,
            ) -> Result<u64> {
                Ok(0)
            }
            fn query_sql(
                &self,
                _shard_id: u32,
                _endpoints: &[String],
                _sql: &str,
            ) -> Result<QueryResult> {
                Err(DbError::InvalidArgument("unused in clear-mode test".into()))
            }
            fn get_trace_spans(
                &self,
                _shard_id: u32,
                _endpoints: &[String],
                _trace_id: &str,
            ) -> Result<Vec<Span>> {
                Ok(Vec::new())
            }
        }
        let l2_map = BTreeMap::from([("c".to_string(), SpansClearMode::Level2Epoch)]);
        for (tag, src_m, dst_m) in [
            ("legacy_src_to_l2_dst", None, Some(l2_map.clone())),
            ("l2_src_to_legacy_dst", Some(l2_map), None),
        ] {
            let ctrl = ShardSplitController::new(
                mk_ring(&[0]),
                Arc::new(LegacyModeTransport {
                    src_modes: src_m,
                    dst_modes: dst_m,
                }),
                ShardSplitConfig::default(),
                None,
            )
            .unwrap();
            let rep = ctrl
                .execute_split(1, vec!["http://127.0.0.1:4319".into()], None)
                .unwrap();
            assert!(
                matches!(rep.phase, RebalancePhase::Aborted(ref msg) if msg.contains("did not advertise spans_clear_modes")),
                "{tag}: expected fail-closed abort, got {:?}",
                rep.phase
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebalancer_backfill_restarts_from_offset_zero_on_export_conflict_and_http_409() {
        use crate::DbConfig;
        use std::sync::atomic::{AtomicUsize, Ordering as AOrd};

        let dir = std::env::temp_dir().join(format!(
            "tdb_rebal_export_conflict_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let src_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap());
        let dst_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap());

        let mut target_ring = ConsistentHashRing::new(128);
        target_ring.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
        target_ring.add_shard(1, vec!["http://127.0.0.1:4319".into()]);

        // Insert 180 spans across 36 traces (5 spans each) so backfill requires 4 pages at batch_size=50.
        let mut expected_dst_spans = BTreeSet::new();
        let mut keep_src_spans = BTreeSet::new();
        let mut purge_victim_trace: Option<TraceId> = None;
        for ti in 0..36usize {
            let tid = TraceId::new_random();
            let mut batch = Vec::new();
            for si in 0..5usize {
                let sid = SpanId::new_random();
                let sp = make_sample_span(tid, sid, &format!("t{ti}_s{si}"), 100);
                batch.push(sp);
            }
            let route_shard = target_ring.route(&span_routing_key(&batch[0])).unwrap().shard_id;
            // Pick a source-staying trace in page 1 as the purge victim so it evicts the export pin
            // mid-backfill without altering the target shard's expected live span set.
            if route_shard == 0 && purge_victim_trace.is_none() {
                purge_victim_trace = Some(tid);
            } else {
                for sp in &batch {
                    if route_shard == 1 {
                        expected_dst_spans.insert((sp.trace_id, sp.span_id));
                    } else {
                        keep_src_spans.insert((sp.trace_id, sp.span_id));
                    }
                }
            }
            src_db.ingest_spans(batch).unwrap();
        }
        src_db.flush().unwrap();
        let victim_tid = purge_victim_trace.expect("at least one source-staying trace");
        assert!(
            !expected_dst_spans.is_empty(),
            "test requires spans routing to target shard 1"
        );

        struct EvictingTransport {
            inner: InProcessTrajectDbTransport,
            src_db: Arc<TrajectDb>,
            victim_tid: TraceId,
            backfill_evict_budget: AtomicUsize,
            digest_evict_budget: AtomicUsize,
            conflicts_seen: AtomicUsize,
        }

        impl ShardSplitTransport for EvictingTransport {
            fn health_check(&self, shard_id: u32, endpoints: &[String]) -> Result<()> {
                self.inner.health_check(shard_id, endpoints)
            }
            fn ingest_spans(
                &self,
                shard_id: u32,
                endpoints: &[String],
                spans: Vec<Span>,
            ) -> Result<usize> {
                self.inner.ingest_spans(shard_id, endpoints, spans)
            }
            fn import_spans_verified(
                &self,
                shard_id: u32,
                endpoints: &[String],
                spans: Vec<Span>,
                expected_batch_blake3: &[u8; 32],
            ) -> Result<usize> {
                self.inner
                    .import_spans_verified(shard_id, endpoints, spans, expected_batch_blake3)
            }
            fn export_spans_page(
                &self,
                shard_id: u32,
                endpoints: &[String],
                export_id: &str,
                offset: usize,
                limit: usize,
            ) -> Result<ExportedSpanBatch> {
                let res = self
                    .inner
                    .export_spans_page(shard_id, endpoints, export_id, offset, limit);
                match res {
                    Ok(batch) => {
                        // Right after page 1 of Phase 2 backfill OR digest verification, run a
                        // real purge on source shard 0 so the next page (`offset > 0`) hits Conflict!
                        if shard_id == 0 && offset == 0 && !batch.eof {
                            let budget = if export_id.contains("-p2-") {
                                Some(&self.backfill_evict_budget)
                            } else if export_id.contains("src-s0") {
                                Some(&self.digest_evict_budget)
                            } else {
                                None
                            };
                            if let Some(b) = budget
                                && b.try_update(AOrd::AcqRel, AOrd::Acquire, |n| n.checked_sub(1))
                                    .is_ok()
                            {
                                let _ = self.src_db.purge_trace(&self.victim_tid);
                            }
                        }
                        Ok(batch)
                    }
                    Err(DbError::Conflict(m)) => {
                        self.conflicts_seen.fetch_add(1, AOrd::Relaxed);
                        Err(DbError::Conflict(m))
                    }
                    Err(e) => Err(e),
                }
            }
            fn spans_clear_modes(
                &self,
                shard_id: u32,
                endpoints: &[String],
            ) -> Result<Option<BTreeMap<String, crate::engine::SpansClearMode>>> {
                self.inner.spans_clear_modes(shard_id, endpoints)
            }
            fn release_export_snapshot(&self, shard_id: u32, endpoints: &[String], export_id: &str) {
                self.inner
                    .release_export_snapshot(shard_id, endpoints, export_id)
            }
            fn flush_shard(&self, shard_id: u32, endpoints: &[String]) -> Result<()> {
                self.inner.flush_shard(shard_id, endpoints)
            }
            fn prune_traces(
                &self,
                shard_id: u32,
                endpoints: &[String],
                trace_ids: &[String],
                prune_scores: bool,
            ) -> Result<u64> {
                self.inner
                    .prune_traces(shard_id, endpoints, trace_ids, prune_scores)
            }
            fn query_sql(&self, shard_id: u32, endpoints: &[String], sql: &str) -> Result<QueryResult> {
                self.inner.query_sql(shard_id, endpoints, sql)
            }
            fn get_trace_spans(
                &self,
                shard_id: u32,
                endpoints: &[String],
                trace_id: &str,
            ) -> Result<Vec<Span>> {
                self.inner.get_trace_spans(shard_id, endpoints, trace_id)
            }
        }

        let inner = InProcessTrajectDbTransport::new();
        inner.register_shard(0, src_db.clone()).unwrap();
        inner.register_shard(1, dst_db.clone()).unwrap();
        // Inject 1 eviction during backfill AND 1 during digest verification.
        let transport = Arc::new(EvictingTransport {
            inner,
            src_db: src_db.clone(),
            victim_tid,
            backfill_evict_budget: AtomicUsize::new(1),
            digest_evict_budget: AtomicUsize::new(1),
            conflicts_seen: AtomicUsize::new(0),
        });

        let mut init_ring = ConsistentHashRing::new(128);
        init_ring.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
        let cfg = ShardSplitConfig {
            batch_size: 50,
            ..ShardSplitConfig::default()
        };
        let ctrl = ShardSplitController::new(init_ring, transport.clone(), cfg, None).unwrap();
        let rep = ctrl
            .execute_split(1, vec!["http://127.0.0.1:4319".into()], None)
            .unwrap();
        assert_eq!(
            rep.phase,
            RebalancePhase::Committed,
            "rebalance must recover from mid-export Conflict by restarting from offset 0: {rep:?}"
        );
        assert!(
            transport.conflicts_seen.load(AOrd::Relaxed) >= 2,
            "must have hit and recovered from at least 2 export Conflicts"
        );

        // Verify target shard holds EVERY expected migrated span with zero drops!
        let mut actual_dst_spans = BTreeSet::new();
        let mut off = 0usize;
        loop {
            let pg = dst_db
                .export_hydrated_spans_page_for("verify-dst", off, 200)
                .unwrap();
            let n = pg.len();
            for sp in pg {
                actual_dst_spans.insert((sp.trace_id, sp.span_id));
            }
            if n < 200 {
                break;
            }
            off += n;
        }
        assert_eq!(
            actual_dst_spans, expected_dst_spans,
            "target shard must match every migrating span after conflict restart"
        );

        // Part B: Verify HttpShardSplitTransport maps HTTP 409 directly to DbError::Conflict!
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let body = br#"{"error":"Conflict: span export snapshot pin evicted"}"#;
                let resp = format!(
                    "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        let http_tx = HttpShardSplitTransport::new();
        let err = http_tx
            .export_spans_page(0, &[format!("http://{addr}")], "http-409-test", 50, 50)
            .unwrap_err();
        srv.join().unwrap();
        assert!(
            matches!(err, DbError::Conflict(_)),
            "HttpShardSplitTransport must map HTTP 409 to DbError::Conflict, got {err:?}"
        );

        // Part C: Exhausted conflicts on every backfill retry must abort cleanly (never skip spans)!
        let src_db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard0_exh"))).unwrap());
        let dst_db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard1_exh"))).unwrap());
        let mut batch2 = Vec::new();
        for i in 0..120usize {
            batch2.push(make_sample_span(
                TraceId::new_random(),
                SpanId::new_random(),
                &format!("exh_{i}"),
                10,
            ));
        }
        src_db2.ingest_spans(batch2).unwrap();
        src_db2.flush().unwrap();
        let inner2 = InProcessTrajectDbTransport::new();
        inner2.register_shard(0, src_db2.clone()).unwrap();
        inner2.register_shard(1, dst_db2.clone()).unwrap();
        let transport2 = Arc::new(EvictingTransport {
            inner: inner2,
            src_db: src_db2.clone(),
            victim_tid: TraceId::new_random(),
            backfill_evict_budget: AtomicUsize::new(100),
            digest_evict_budget: AtomicUsize::new(0),
            conflicts_seen: AtomicUsize::new(0),
        });
        let mut init_ring2 = ConsistentHashRing::new(128);
        init_ring2.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
        let cfg2 = ShardSplitConfig {
            batch_size: 50,
            ..ShardSplitConfig::default()
        };
        let ctrl2 = ShardSplitController::new(init_ring2, transport2.clone(), cfg2, None).unwrap();
        let rep2 = ctrl2
            .execute_split(1, vec!["http://127.0.0.1:4319".into()], None)
            .unwrap();
        assert!(
            matches!(rep2.phase, RebalancePhase::Aborted(_)),
            "exhausted export conflicts must abort cleanly rather than skip spans: {rep2:?}"
        );
        assert!(transport2.conflicts_seen.load(AOrd::Relaxed) >= 5);

        drop((src_db, dst_db, src_db2, dst_db2));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
