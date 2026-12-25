//! Pluggable ObjectStore abstraction for local filesystem, in-memory ephemeral mode,
//! and S3-compatible HTTP object stores (with full pure-Rust AWS SigV4 request signing).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::codec::base64::hex_encode;
use crate::crypto::blake3::{hmac_sha256, sha256};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};

/// Default maximum gap between adjacent byte ranges to coalesce into a single ObjectStore GET (`128 KiB`).
pub const DEFAULT_COALESCE_MAX_GAP_BYTES: u64 = 128 * 1024;
/// Default maximum merged byte length for a single coalesced ObjectStore GET (`4 MiB`).
pub const DEFAULT_COALESCE_MAX_MERGED_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum concurrent worker threads for parallel multi-range coalesced ObjectStore fetches
/// (capped at 3 to avoid GCS/S3 TLS handshake burst storms when 8 shards × multi-segment queries
/// run concurrently while still delivering 3× speedup across 2–3 disjoint column/attribute clusters).
const MAX_PARALLEL_COALESCE_WORKERS: usize = 3;

/// Default minimum adaptive hedge delay for cold object-store Range-GETs (`180 ms`).
pub const DEFAULT_HEDGE_MIN_DELAY_MS: u64 = 180;
/// Default maximum adaptive hedge delay for cold object-store Range-GETs (`1,500 ms`).
pub const DEFAULT_HEDGE_MAX_DELAY_MS: u64 = 1_500;
/// Default concurrent hedged request budget ratio (`15%` cap prevents retry amplification storms).
pub const DEFAULT_HEDGE_MAX_RATIO_PCT: u64 = 15;
const HEDGE_SAMPLE_WINDOW: usize = 256;
const HEDGE_COLD_START_MIN_SAMPLES: usize = 8;

/// Configuration for Dean & Barroso ("The Tail at Scale", CACM 2013) adaptive hedged Range-GETs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HedgeConfig {
    /// Enable adaptive hedged Range-GETs (default `true`; disabled if `TRAJECTDB_DISABLE_HEDGE=1`).
    pub enabled: bool,
    /// Lower clamp for rolling P95 hedge trigger delay in milliseconds (`TRAJECTDB_HEDGE_MIN_MS`).
    pub min_delay_ms: u64,
    /// Upper clamp for rolling P95 hedge trigger delay in milliseconds (`TRAJECTDB_HEDGE_MAX_MS`).
    pub max_delay_ms: u64,
    /// Maximum percentage of concurrent requests allowed to spawn a backup hedge (`15` = 15%).
    pub max_hedge_ratio_pct: u64,
}

impl Default for HedgeConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl HedgeConfig {
    /// Construct hedge config honoring `TRAJECTDB_DISABLE_HEDGE`, `TRAJECTDB_HEDGE_MIN_MS`,
    /// `TRAJECTDB_HEDGE_MAX_MS`, and optional `TRAJECTDB_HEDGE_MAX_RATIO_PCT`.
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic environment parser used by [`HedgeConfig::from_env`] and unit tests.
    pub fn from_env_with<F>(get_var: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let disabled = get_var("TRAJECTDB_DISABLE_HEDGE").is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        });
        let min_delay_ms = get_var("TRAJECTDB_HEDGE_MIN_MS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HEDGE_MIN_DELAY_MS)
            .max(1);
        let max_delay_ms = get_var("TRAJECTDB_HEDGE_MAX_MS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HEDGE_MAX_DELAY_MS)
            .max(min_delay_ms);
        let max_hedge_ratio_pct = get_var("TRAJECTDB_HEDGE_MAX_RATIO_PCT")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HEDGE_MAX_RATIO_PCT)
            .min(100);
        Self {
            enabled: !disabled,
            min_delay_ms,
            max_delay_ms,
            max_hedge_ratio_pct,
        }
    }

    /// Return a config with hedging explicitly disabled.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            min_delay_ms: DEFAULT_HEDGE_MIN_DELAY_MS,
            max_delay_ms: DEFAULT_HEDGE_MAX_DELAY_MS,
            max_hedge_ratio_pct: DEFAULT_HEDGE_MAX_RATIO_PCT,
        }
    }

    /// Return an enabled config with explicit `[min_delay_ms, max_delay_ms]` and ratio cap.
    pub fn new(min_delay_ms: u64, max_delay_ms: u64, max_hedge_ratio_pct: u64) -> Self {
        let min_ms = min_delay_ms.max(1);
        let max_ms = max_delay_ms.max(min_ms);
        Self {
            enabled: true,
            min_delay_ms: min_ms,
            max_delay_ms: max_ms,
            max_hedge_ratio_pct: max_hedge_ratio_pct.min(100),
        }
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn with_min_delay_ms(mut self, min_delay_ms: u64) -> Self {
        self.min_delay_ms = min_delay_ms.max(1);
        self.max_delay_ms = self.max_delay_ms.max(self.min_delay_ms);
        self
    }

    pub fn with_max_delay_ms(mut self, max_delay_ms: u64) -> Self {
        self.max_delay_ms = max_delay_ms.max(self.min_delay_ms);
        self
    }

    pub fn with_max_hedge_ratio_pct(mut self, pct: u64) -> Self {
        self.max_hedge_ratio_pct = pct.min(100);
        self
    }
}

/// Snapshot of adaptive hedging metrics from [`HedgeTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HedgeStats {
    pub requests_total: u64,
    pub hedges_fired: u64,
    pub hedges_won: u64,
    pub p95_us: u64,
}

/// RAII concurrency guard that decrements `hedges_inflight` on `Drop`.
#[derive(Debug)]
pub struct HedgeBudgetGuard {
    hedges_inflight: Arc<AtomicUsize>,
}

impl Drop for HedgeBudgetGuard {
    fn drop(&mut self) {
        self.hedges_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII concurrency guard that decrements `total_inflight` on `Drop`.
#[derive(Debug)]
pub struct HedgeRequestGuard {
    total_inflight: Arc<AtomicUsize>,
}

impl Drop for HedgeRequestGuard {
    fn drop(&mut self) {
        self.total_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Lock-free rolling 256-sample tail-latency tracker & concurrency-budgeted hedge controller.
///
/// Tracks recent successful Range-GET durations in microseconds in a fixed `[AtomicU64; 256]` ring
/// and bounds concurrent hedged requests to `max_hedge_ratio_pct` (while always permitting 1 hedge
/// on a single straggler when `hedges_inflight == 0`) to eliminate multi-second tail stalls without
/// triggering retry amplification storms.
pub struct HedgeTracker {
    config: HedgeConfig,
    samples: [AtomicU64; HEDGE_SAMPLE_WINDOW],
    cursor: AtomicUsize,
    total_inflight: Arc<AtomicUsize>,
    hedges_inflight: Arc<AtomicUsize>,
    requests_total: AtomicU64,
    hedges_fired: AtomicU64,
    hedges_won: AtomicU64,
}

impl HedgeTracker {
    pub fn new(config: HedgeConfig) -> Self {
        let min_ms = config.min_delay_ms.max(1);
        let max_ms = config.max_delay_ms.max(min_ms);
        let normalized = HedgeConfig {
            enabled: config.enabled,
            min_delay_ms: min_ms,
            max_delay_ms: max_ms,
            max_hedge_ratio_pct: config.max_hedge_ratio_pct.min(100),
        };
        Self {
            config: normalized,
            samples: std::array::from_fn(|_| AtomicU64::new(0)),
            cursor: AtomicUsize::new(0),
            total_inflight: Arc::new(AtomicUsize::new(0)),
            hedges_inflight: Arc::new(AtomicUsize::new(0)),
            requests_total: AtomicU64::new(0),
            hedges_fired: AtomicU64::new(0),
            hedges_won: AtomicU64::new(0),
        }
    }

    pub fn from_env() -> Self {
        Self::new(HedgeConfig::from_env())
    }

    #[inline]
    pub fn config(&self) -> HedgeConfig {
        self.config
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// Track an active in-flight Range-GET request; decrements `total_inflight` on `Drop`.
    pub fn enter_request(&self) -> HedgeRequestGuard {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.total_inflight.fetch_add(1, Ordering::AcqRel);
        HedgeRequestGuard {
            total_inflight: Arc::clone(&self.total_inflight),
        }
    }

    /// Record a successful Range-GET latency in the lock-free 256-sample rolling ring.
    pub fn record_latency(&self, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX).max(1);
        let slot = self.cursor.fetch_add(1, Ordering::Relaxed) & (HEDGE_SAMPLE_WINDOW - 1);
        self.samples[slot].store(us, Ordering::Relaxed);
    }

    /// Increment count of dispatched backup hedge requests.
    pub fn record_hedge_fired(&self) {
        self.hedges_fired.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment count of requests where the backup hedge returned a valid payload before primary.
    pub fn record_hedge_won(&self) {
        self.hedges_won.fetch_add(1, Ordering::Relaxed);
    }

    fn compute_rolling_p95_us(&self) -> (usize, u64) {
        let count = self.cursor.load(Ordering::Relaxed).min(HEDGE_SAMPLE_WINDOW);
        if count == 0 {
            return (0, 0);
        }
        let mut vals = Vec::with_capacity(count);
        for slot in &self.samples[..count] {
            let v = slot.load(Ordering::Relaxed);
            if v > 0 {
                vals.push(v);
            }
        }
        if vals.is_empty() {
            return (0, 0);
        }
        vals.sort_unstable();
        let idx = ((vals.len() * 95).div_ceil(100))
            .saturating_sub(1)
            .min(vals.len() - 1);
        (vals.len(), vals[idx])
    }

    /// Compute current adaptive hedge trigger delay: rolling P95 clamped to
    /// `[min_delay_ms, max_delay_ms]`, or `min_delay_ms` during cold start (`< 8` samples).
    pub fn hedge_delay(&self) -> Duration {
        let (sample_count, p95_us) = self.compute_rolling_p95_us();
        if sample_count < HEDGE_COLD_START_MIN_SAMPLES {
            return Duration::from_millis(self.config.min_delay_ms);
        }
        let min_us = self.config.min_delay_ms.saturating_mul(1_000);
        let max_us = self.config.max_delay_ms.saturating_mul(1_000);
        Duration::from_micros(p95_us.clamp(min_us, max_us))
    }

    /// Attempt to acquire a concurrency permit for firing a backup hedge request.
    ///
    /// Grants a permit ONLY if hedging is enabled (`max_hedge_ratio_pct > 0`) AND EITHER:
    /// - `hedges_inflight == 0` (a single straggler on a quiet query ALWAYS gets hedged), OR
    /// - `(hedges_inflight + 1) * 100 <= max(total_inflight, 1) * max_hedge_ratio_pct`.
    pub fn try_acquire_hedge_budget(&self) -> Option<HedgeBudgetGuard> {
        if !self.config.enabled || self.config.max_hedge_ratio_pct == 0 {
            return None;
        }
        let total = self.total_inflight.load(Ordering::Acquire).max(1) as u64;
        let ratio = self.config.max_hedge_ratio_pct;
        loop {
            let cur = self.hedges_inflight.load(Ordering::Acquire);
            let allowed = cur == 0
                || ((cur as u64)
                    .saturating_add(1)
                    .saturating_mul(100)
                    <= total.saturating_mul(ratio));
            if !allowed {
                return None;
            }
            if self
                .hedges_inflight
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(HedgeBudgetGuard {
                    hedges_inflight: Arc::clone(&self.hedges_inflight),
                });
            }
        }
    }

    /// Return `(total_inflight, hedges_inflight)` concurrency counts.
    pub fn inflight_counts(&self) -> (usize, usize) {
        (
            self.total_inflight.load(Ordering::Acquire),
            self.hedges_inflight.load(Ordering::Acquire),
        )
    }

    /// Atomic snapshot of hedging counters and rolling P95 latency in microseconds.
    pub fn stats(&self) -> HedgeStats {
        let (_, p95_us) = self.compute_rolling_p95_us();
        HedgeStats {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            hedges_fired: self.hedges_fired.load(Ordering::Relaxed),
            hedges_won: self.hedges_won.load(Ordering::Relaxed),
            p95_us,
        }
    }
}

/// Half-open byte range `[offset, offset + len)` for coalesced multi-range ObjectStore reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    pub offset: u64,
    pub len: u64,
}

impl ByteRange {
    pub const fn new(offset: u64, len: u64) -> Self {
        Self { offset, len }
    }

    pub const fn end_exclusive(&self) -> Option<u64> {
        self.offset.checked_add(self.len)
    }
}

/// Telemetry from a coalesced multi-range GET proving HTTP/FS GET amplification reduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoalescedGetStats {
    pub original_range_requests: usize,
    pub coalesced_get_calls: usize,
    pub requested_bytes: u64,
    pub fetched_bytes: u64,
}

/// One planned contiguous merged byte-range GET covering one or more original `ByteRange` indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescedRangePlan {
    pub offset: u64,
    pub len: u64,
    pub member_indices: Vec<usize>,
}

/// Sort and merge nearby `[offset, offset + len)` byte ranges within `max_gap_bytes`,
/// capping each merged GET at `max_merged_bytes` (while still permitting single ranges larger than
/// `max_merged_bytes` and ranges wholly contained within an already-planned span).
pub fn plan_coalesced_ranges(
    ranges: &[ByteRange],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Result<Vec<CoalescedRangePlan>> {
    let mut non_empty: Vec<(usize, u64, u64)> = Vec::with_capacity(ranges.len());
    for (idx, r) in ranges.iter().enumerate() {
        let end_exclusive = r.end_exclusive().ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "byte range overflow: offset={} len={}",
                r.offset, r.len
            ))
        })?;
        if r.len > 0 {
            non_empty.push((idx, r.offset, end_exclusive));
        }
    }
    non_empty.sort_unstable_by_key(|&(idx, start, end)| (start, end, idx));

    let mut plans: Vec<CoalescedRangePlan> = Vec::new();
    for (orig_idx, start, end_exclusive) in non_empty {
        if let Some(last) = plans.last_mut() {
            let last_end = last.offset + last.len;
            let within_gap = start <= last_end.saturating_add(max_gap_bytes);
            let new_end = last_end.max(end_exclusive);
            let new_len = new_end - last.offset;
            if within_gap && (end_exclusive <= last_end || new_len <= max_merged_bytes) {
                last.len = new_len;
                last.member_indices.push(orig_idx);
                continue;
            }
        }
        plans.push(CoalescedRangePlan {
            offset: start,
            len: end_exclusive - start,
            member_indices: vec![orig_idx],
        });
    }
    Ok(plans)
}

fn coalesce_and_fetch_ranges<S: ObjectStore + ?Sized>(
    store: &S,
    key: &str,
    ranges: &[ByteRange],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
    if ranges.is_empty() {
        return Ok((Vec::new(), CoalescedGetStats::default()));
    }
    let plans = plan_coalesced_ranges(ranges, max_gap_bytes, max_merged_bytes)?;
    let mut results = vec![Vec::new(); ranges.len()];
    let mut requested_bytes = 0u64;
    for r in ranges {
        requested_bytes = requested_bytes.saturating_add(r.len);
    }

    // Validate & collect all non-empty fetch tasks `(plan_idx, offset, end_inclusive)`.
    let mut fetch_tasks: Vec<(usize, u64, u64)> = Vec::with_capacity(plans.len());
    for (pi, plan) in plans.iter().enumerate() {
        if plan.len == 0 {
            continue;
        }
        let end_inclusive = plan
            .offset
            .checked_add(plan.len - 1)
            .ok_or_else(|| DbError::InvalidArgument("coalesced byte range overflow".into()))?;
        fetch_tasks.push((pi, plan.offset, end_inclusive));
    }

    let mut fetched_slots: Vec<Option<Vec<u8>>> = (0..plans.len()).map(|_| None).collect();
    if fetch_tasks.len() >= 2 {
        let workers = fetch_tasks.len().min(MAX_PARALLEL_COALESCE_WORKERS);
        let next_idx = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let tasks_ref = &fetch_tasks;
        let worker_batches: Vec<Vec<(usize, Result<Vec<u8>>)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_idx;
                let failed_ref = &failed;
                handles.push(s.spawn(move || {
                    let mut local_out: Vec<(usize, Result<Vec<u8>>)> = Vec::new();
                    loop {
                        if failed_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let ti = next_ref.fetch_add(1, Ordering::Relaxed);
                        if ti >= tasks_ref.len() {
                            break;
                        }
                        let (pi, off, end_inc) = tasks_ref[ti];
                        let res = store.get_range(key, off, end_inc);
                        if res.is_err() {
                            failed_ref.store(true, Ordering::Release);
                            local_out.push((pi, res));
                            break;
                        }
                        local_out.push((pi, res));
                    }
                    local_out
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        vec![(
                            usize::MAX,
                            Err(DbError::Io(std::io::Error::other(
                                "parallel coalesced range worker panicked",
                            ))),
                        )]
                    })
                })
                .collect()
        });

        let mut first_err: Option<(usize, DbError)> = None;
        for batch in worker_batches {
            for (pi, res) in batch {
                match res {
                    Ok(buf) => {
                        if pi < fetched_slots.len() {
                            fetched_slots[pi] = Some(buf);
                        }
                    }
                    Err(e) => {
                        if first_err.as_ref().is_none_or(|(prev_pi, _)| pi < *prev_pi) {
                            first_err = Some((pi, e));
                        }
                    }
                }
            }
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
    } else if let Some(&(pi, off, end_inc)) = fetch_tasks.first() {
        fetched_slots[pi] = Some(store.get_range(key, off, end_inc)?);
    }

    let mut coalesced_get_calls = 0usize;
    let mut fetched_bytes = 0u64;
    for (pi, plan) in plans.into_iter().enumerate() {
        let Some(buf) = fetched_slots[pi].take() else {
            continue;
        };
        coalesced_get_calls += 1;
        fetched_bytes = fetched_bytes.saturating_add(buf.len() as u64);

        for orig_idx in plan.member_indices {
            let r = ranges[orig_idx];
            if r.len == 0 {
                continue;
            }
            let rel_start_u64 = r.offset.saturating_sub(plan.offset);
            let rel_start = usize::try_from(rel_start_u64)
                .map_err(|_| DbError::InvalidArgument("byte range offset exceeds usize".into()))?;
            let r_len = usize::try_from(r.len)
                .map_err(|_| DbError::InvalidArgument("byte range length exceeds usize".into()))?;
            if rel_start >= buf.len() {
                results[orig_idx] = Vec::new();
            } else {
                let rel_end = rel_start.saturating_add(r_len).min(buf.len());
                results[orig_idx] = buf[rel_start..rel_end].to_vec();
            }
        }
    }

    let stats = CoalescedGetStats {
        original_range_requests: ranges.len(),
        coalesced_get_calls,
        requested_bytes,
        fetched_bytes,
    };
    Ok((results, stats))
}

pub trait ObjectStore: Send + Sync {
    /// External URI for the directory or bucket holding this store's keys.
    /// Shared keyspaces (including the in-memory store) keep the bucket in the key.
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(None)
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()>;
    /// Conditional atomic create-if-absent (`If-None-Match: *` on S3, atomic `hard_link` /
    /// `OpenOptions::create_new(true)` on POSIX, write-locked `Vacant` insert in memory).
    /// Returns `Ok(true)` if created atomically, `Ok(false)` if an object at `key` already exists!
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool>;
    /// Semantic alias for [`ObjectStore::put_if_none_match`] used by optimistic-CAS manifest writers.
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>>;
    /// Probe an object's exact byte length without downloading payload bytes (e.g. HTTP `HEAD`
    /// on S3, GCS metadata `GET`, `stat(2)` on local FS). Returns `Ok(Some(len))` when the object
    /// exists and its length is known, or `Ok(None)` when absent or unsupported.
    fn head_size(&self, _key: &str) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Probe an object's server-side or filesystem last-modified Unix timestamp in seconds
    /// without downloading payload bytes (HTTP `Last-Modified` on S3, JSON `updated` on GCS,
    /// `stat(2)` mtime on local FS). Returns `Ok(None)` when absent or unsupported (`TRA-20`).
    fn last_modified_secs(&self, _key: &str) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Fetch an entire object while strictly capping payload size at `max_bytes`.
    /// Uses `head_size` + exact `[0, len - 1]` range when supported so production S3/GCS stores
    /// never fail with HTTP 206 length mismatches or over-fetch oversized objects!
    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        if let Some(len) = self.head_size(key)? {
            if len > max_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "object '{key}' size {len} exceeds max_bytes cap {max_bytes}"
                )));
            }
            if len == 0 {
                return Ok(Vec::new());
            }
            return self.get_range(key, 0, len - 1);
        }
        let data = self.get(key)?;
        if (data.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {} exceeds max_bytes cap {max_bytes}",
                data.len()
            )));
        }
        Ok(data)
    }
    /// Byte-range GET `[start, end_inclusive]` for footer-only / column-only / row-group cold reads.
    /// Required method (no full-object fallback!) so adapters can never silently download entire objects.
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>>;
    /// Coalesced multi-range GET: merges nearby ranges within `max_gap_bytes` (capped at
    /// `max_merged_bytes`), issues minimal `get_range` calls, slices exact per-range payloads in
    /// original caller order, and returns [`CoalescedGetStats`].
    fn get_ranges_coalesced_with_stats(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<(Vec<Vec<u8>>, CoalescedGetStats)> {
        coalesce_and_fetch_ranges(self, key, ranges, max_gap_bytes, max_merged_bytes)
    }
    /// Coalesced multi-range GET returning exact per-range byte slices in original caller order.
    fn get_ranges_coalesced(
        &self,
        key: &str,
        ranges: &[ByteRange],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let (chunks, _) =
            self.get_ranges_coalesced_with_stats(key, ranges, max_gap_bytes, max_merged_bytes)?;
        Ok(chunks)
    }
    fn exists(&self, key: &str) -> Result<bool>;
    fn delete(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    /// Drop any bytes for `key` held by a local cache layer (NVMe range cache, block LRU cache,
    /// RAM range cache) WITHOUT touching the backing object. Caching wrappers evict their own
    /// entries and forward to their inner store; stores with no cache do nothing (`TRA-203`:
    /// retired stateless segments must leave local caches once a refreshed manifest drops them).
    fn invalidate_cached(&self, _key: &str) {}
    /// Drop the bytes of every object whose key is not in `live` from any local cache layer that
    /// keeps entries across restarts (the NVMe range cache), WITHOUT touching backing objects.
    /// Caching wrappers forward to their inner store; stores with no such cache do nothing
    /// (`TRA-203`: a stateless reader calls this on its first manifest install, which has no
    /// previous manifest to diff against, so segments retired while the process was down
    /// cannot stay in a reloaded NVMe cache).
    fn retain_cached_objects(&self, _live: &std::collections::HashSet<String>) {}
}

/// Atomic local-filesystem object store (temp write + sync + atomic rename).
pub struct LocalFsObjectStore {
    root: PathBuf,
}

impl LocalFsObjectStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        fs::create_dir_all(root.as_ref())?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
        })
    }

    fn resolve(&self, key: &str) -> Result<PathBuf> {
        let clean = key.trim_start_matches('/');
        if clean.contains("..") {
            return Err(DbError::InvalidArgument(format!("unsafe object key: {key}")));
        }
        Ok(self.root.join(clean))
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(Some(crate::storage::iceberg::local_file_uri(&fs::canonicalize(&self.root)?)))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        let path = self.resolve(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!(
            "tmp.{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &path)?;
        if let Some(parent) = path.parent() {
            crate::storage::kernel_io::sync_dir(parent)?;
        }
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let path = self.resolve(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!(
            "tmp.{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_data()?;
        }
        // POSIX `link(2)` is atomic and fails with AlreadyExists if `path` already exists,
        // guaranteeing readers never observe an empty/partial file!
        let linked = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    crate::storage::kernel_io::sync_dir(parent)?;
                }
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                // Fallback for filesystems that do not support POSIX hard links (e.g. FUSE/FAT):
                // `O_CREAT | O_EXCL` (`create_new(true)`) still guarantees single-winner creation.
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(mut f) => {
                        f.write_all(data)?;
                        f.sync_data()?;
                        if let Some(parent) = path.parent() {
                            crate::storage::kernel_io::sync_dir(parent)?;
                        }
                        Ok(true)
                    }
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                    Err(ce) => Err(ce.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let path = self.resolve(key)?;
        if !path.exists() {
            return Err(DbError::NotFound(format!("object '{key}'")));
        }
        Ok(fs::read(path)?)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let path = self.resolve(key)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(Some(meta.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let path = self.resolve(key)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let path = self.resolve(key)?;
        let f = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(DbError::NotFound(format!("object '{key}'")));
            }
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        if len > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {len} exceeds max_bytes cap {max_bytes}"
            )));
        }
        let mut buf = Vec::with_capacity(len.min(64 * 1024) as usize);
        f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
        if (buf.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {} exceeds max_bytes cap {max_bytes}",
                buf.len()
            )));
        }
        Ok(buf)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        use std::io::{Seek, SeekFrom};
        let path = self.resolve(key)?;
        if !path.exists() {
            return Err(DbError::NotFound(format!("object '{key}'")));
        }
        let mut f = fs::File::open(path)?;
        let len = f.metadata()?.len();
        if start >= len || end_inclusive < start {
            return Ok(Vec::new());
        }
        let take = end_inclusive.min(len - 1) - start + 1;
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; take as usize];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.resolve(key)?.exists())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let path = self.resolve(key)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let mut results = Vec::new();
        let clean_prefix = prefix.trim_start_matches('/');
        walk_dir(&self.root, &self.root, clean_prefix, &mut results)?;
        results.sort();
        Ok(results)
    }
}

fn walk_dir(root: &Path, dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            walk_dir(root, &p, prefix, out)?;
        } else if let Ok(rel) = p.strip_prefix(root) {
            let key = rel.to_string_lossy().replace('\\', "/");
            if key.starts_with(prefix) && !key.contains(".tmp.") {
                out.push(key);
            }
        }
    }
    Ok(())
}

/// Thread-safe in-memory object store (ideal for testing and ephemeral CI mode).
#[derive(Default)]
pub struct InMemoryObjectStore {
    data: RwLock<BTreeMap<String, Vec<u8>>>,
    mtimes: RwLock<BTreeMap<String, u64>>,
}

impl InMemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly override the simulated `last_modified_secs` metadata for `key` in tests.
    pub fn set_last_modified_secs(&self, key: &str, unix_secs: u64) {
        if let Ok(mut mt) = self.mtimes.write() {
            mt.insert(key.trim_start_matches('/').to_string(), unix_secs);
        }
    }
}

impl ObjectStore for InMemoryObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        let clean = key.trim_start_matches('/').to_string();
        let mut guard = self
            .data
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.insert(clean, data.to_vec());
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let mut guard = self
            .data
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let clean = key.trim_start_matches('/').to_string();
        if let std::collections::btree_map::Entry::Vacant(e) = guard.entry(clean) {
            e.insert(data.to_vec());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard
            .get(key.trim_start_matches('/'))
            .cloned()
            .ok_or_else(|| DbError::NotFound(format!("object '{key}'")))
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard
            .get(key.trim_start_matches('/'))
            .map(|v| v.len() as u64))
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let guard = self
            .mtimes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(key.trim_start_matches('/')).copied())
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let obj = guard
            .get(key.trim_start_matches('/'))
            .ok_or_else(|| DbError::NotFound(format!("object '{key}'")))?;
        if (obj.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "object '{key}' size {} exceeds max_bytes cap {max_bytes}",
                obj.len()
            )));
        }
        Ok(obj.clone())
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let obj = guard
            .get(key.trim_start_matches('/'))
            .ok_or_else(|| DbError::NotFound(format!("object '{key}'")))?;
        if start >= obj.len() as u64 || end_inclusive < start {
            return Ok(Vec::new());
        }
        let s = start as usize;
        let e = ((end_inclusive as usize).saturating_add(1)).min(obj.len());
        Ok(obj[s..e].to_vec())
    }

    fn exists(&self, key: &str) -> Result<bool> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.contains_key(key.trim_start_matches('/')))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let clean = key.trim_start_matches('/');
        let mut guard = self
            .data
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.remove(clean);
        if let Ok(mut mt) = self.mtimes.write() {
            mt.remove(clean);
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let guard = self
            .data
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let p = prefix.trim_start_matches('/');
        Ok(guard.keys().filter(|k| k.starts_with(p)).cloned().collect())
    }
}

/// Default overall S3 HTTP transfer timeout in seconds when not overridden via
/// `TRAJECTDB_S3_TIMEOUT_SECS`. Covers large multi-megabyte cold reads, compaction downloads,
/// multipart uploads, and server-side multipart completion while stalled sockets still fail fast
/// under [`DEFAULT_S3_STALL_TIMEOUT_SECS`].
pub const DEFAULT_S3_HTTP_TIMEOUT_SECS: u64 = 30;
/// Default connect, TLS handshake, response-header, and idle/low-throughput stall timeout in
/// seconds when not overridden via `TRAJECTDB_S3_STALL_TIMEOUT_SECS`. Kept well below the
/// standard 10-second OTLP exporter timeout so stalled object-store sockets fail fast with a
/// retryable status instead of blocking HTTP workers.
pub const DEFAULT_S3_STALL_TIMEOUT_SECS: u64 = 3;
/// Minimum sustained streaming throughput floor (`64 KiB/s`) required for an S3 body transfer to
/// keep extending past the stall window up to the overall `timeout_secs` transfer cap.
pub const DEFAULT_S3_MIN_STREAM_BYTES_PER_SEC: u64 = 64 * 1024;
/// Minimum timeout in seconds for WAN AWS STS `AssumeRoleWithWebIdentity` token exchanges.
const MIN_STS_WEB_IDENTITY_TIMEOUT_SECS: u64 = 10;

/// Production S3-compatible HTTP/HTTPS ObjectStore with AWS Signature Version 4 (SigV4),
/// native TLS 1.3 (`rustls`), conditional `If-None-Match: *` CAS commits, and S3 Multipart Upload (>5 MiB).
#[derive(Debug, Clone)]
pub struct S3HttpConfig {
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    /// Optional AWS STS temporary session token (`AWS_SESSION_TOKEN` -> `X-Amz-Security-Token` SigV4 header).
    pub session_token: Option<String>,
    pub timeout_secs: u64,
    /// Enable native TLS 1.3 HTTPS transport to S3 / GCS / MinIO.
    pub use_tls: bool,
    /// Custom TLS client config (CA bundle / optional mTLS client cert) when `use_tls = true`.
    pub tls_config: Option<TlsClientConfig>,
}

impl S3HttpConfig {
    /// Resolve the overall S3 HTTP transfer timeout in seconds from `TRAJECTDB_S3_TIMEOUT_SECS`,
    /// falling back to [`DEFAULT_S3_HTTP_TIMEOUT_SECS`].
    pub fn timeout_secs_from_env() -> u64 {
        std::env::var("TRAJECTDB_S3_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_S3_HTTP_TIMEOUT_SECS)
    }

    /// Resolve the S3 HTTP stall timeout in seconds from `TRAJECTDB_S3_STALL_TIMEOUT_SECS`,
    /// falling back to [`DEFAULT_S3_STALL_TIMEOUT_SECS`].
    pub fn stall_timeout_secs_from_env() -> u64 {
        std::env::var("TRAJECTDB_S3_STALL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_S3_STALL_TIMEOUT_SECS)
    }
}

/// Resolved short-lived or static AWS S3 SigV4 credentials.
#[derive(Debug, Clone)]
pub struct S3Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

/// Dynamic S3 credential provider supporting static keys, rotating secret files (Vault CSI /
/// ExternalSecrets / AWS credentials file), and live AWS EKS IRSA (`AssumeRoleWithWebIdentity`).
#[derive(Debug, Clone)]
pub enum S3CredentialSource {
    /// Static `access_key` / `secret_key` / optional `session_token` from `S3HttpConfig`.
    Static,
    /// Reloads JSON (`{"AccessKeyId","SecretAccessKey","SessionToken"}`) or INI credentials file
    /// automatically whenever modified or every 60s without restarting pods!
    RotatingFile(PathBuf),
    /// Native AWS EKS IRSA: exchanges projected OIDC JWT (`AWS_WEB_IDENTITY_TOKEN_FILE`) against
    /// AWS STS `AssumeRoleWithWebIdentity` over TLS 1.3 and auto-refreshes 5 min before expiry!
    AwsWebIdentity {
        token_file: PathBuf,
        role_arn: String,
        role_session_name: String,
        sts_host: String,
        sts_port: u16,
        use_tls: bool,
    },
}

struct CachedS3Creds {
    creds: S3Credentials,
    expires_at: SystemTime,
}

/// AWS S3 minimum multipart upload part size (5 MiB).
pub const S3_MULTIPART_MIN_PART_BYTES: usize = 5 * 1024 * 1024;

/// Convenience alias matching stateless S3 architecture docs.
pub type S3ObjectStore = S3HttpObjectStore;

/// Status code, response headers and body of one S3 HTTP response.
type S3HttpResponse = (u16, HashMap<String, String>, Vec<u8>);

#[derive(Debug)]
enum RequestFailure {
    BeforeSend(DbError),
    AfterSend(DbError),
}

impl RequestFailure {
    fn error(&self) -> &DbError {
        match self {
            Self::BeforeSend(error) | Self::AfterSend(error) => error,
        }
    }

    fn into_error(self) -> DbError {
        match self {
            Self::BeforeSend(error) | Self::AfterSend(error) => error,
        }
    }
}

fn is_s3_timeout_error(err: &DbError) -> bool {
    match err {
        DbError::Timeout(_) => true,
        DbError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ),
        _ => false,
    }
}

fn connect_tcp_with_deadline(addr: &str, deadline: Instant) -> std::io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<std::net::SocketAddr> = addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("no socket addresses resolved for '{addr}'"),
        ));
    }
    let mut last_err = None;
    let total = addrs.len();
    for (idx, sock_addr) in addrs.into_iter().enumerate() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("S3 TCP connect to '{addr}' timed out"),
            ));
        }
        let remaining_addrs = (total - idx) as u32;
        let step = if remaining_addrs > 1 {
            (rem / remaining_addrs)
                .max(Duration::from_millis(250))
                .min(rem)
        } else {
            rem
        };
        match TcpStream::connect_timeout(&sock_addr, step) {
            Ok(tcp) => return Ok(tcp),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("S3 TCP connect to '{addr}' timed out"),
        )
    }))
}

fn read_response_to_end_with_deadline(
    stream: &mut MaybeTlsStream,
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "S3 HTTP response timed out",
            ));
        }
        stream.set_read_timeout(Some(rem))?;
        match stream.read(&mut buf) {
            Ok(0) => return Ok(raw),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("S3 HTTP response timed out: {err}"),
                ));
            }
            Err(err) => return Err(err),
        }
    }
}

fn throughput_below_floor(window_bytes: u64, window_elapsed: Duration, min_bytes_per_sec: u64) -> bool {
    let min_needed = (u128::from(min_bytes_per_sec) * window_elapsed.as_millis()) / 1_000;
    u128::from(window_bytes) < min_needed.max(1)
}

/// Write an HTTP request head + body while enforcing an idle/low-throughput `stall_timeout` and
/// overall `transfer_deadline`. Active streaming uploads sustaining `min_bytes_per_sec` may run
/// past `stall_timeout` up to `transfer_deadline`, while stalled peers abort at `stall_timeout`.
fn write_request_bytes_with_deadlines(
    stream: &mut MaybeTlsStream,
    head: &[u8],
    body: &[u8],
    stall_timeout: Duration,
    transfer_deadline: Instant,
    min_bytes_per_sec: u64,
) -> std::result::Result<(), RequestFailure> {
    let mut request_sent = false;
    let mut last_progress = Instant::now();
    let mut window_start = last_progress;
    let mut window_bytes = 0u64;

    let fail = |sent: bool, err: std::io::Error| -> RequestFailure {
        let db_err = DbError::Io(err);
        if sent {
            RequestFailure::AfterSend(db_err)
        } else {
            RequestFailure::BeforeSend(db_err)
        }
    };

    for bytes in [head, body] {
        let mut offset = 0;
        while offset < bytes.len() {
            let now = Instant::now();
            let transfer_rem = transfer_deadline.saturating_duration_since(now);
            if transfer_rem.is_zero() {
                return Err(fail(
                    request_sent,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "S3 HTTP request write exceeded transfer deadline",
                    ),
                ));
            }
            let idle_elapsed = now.saturating_duration_since(last_progress);
            if idle_elapsed >= stall_timeout {
                return Err(fail(
                    request_sent,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "S3 HTTP request write stalled",
                    ),
                ));
            }
            let window_elapsed = now.saturating_duration_since(window_start);
            if window_elapsed >= stall_timeout {
                if throughput_below_floor(window_bytes, window_elapsed, min_bytes_per_sec) {
                    return Err(fail(
                        request_sent,
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "S3 HTTP request write stalled below minimum throughput floor",
                        ),
                    ));
                }
                window_start = now;
                window_bytes = 0;
            }
            let idle_rem = stall_timeout.saturating_sub(idle_elapsed);
            let window_rem = stall_timeout
                .saturating_sub(now.saturating_duration_since(window_start))
                .max(Duration::from_millis(1));
            let step = idle_rem
                .min(window_rem)
                .min(transfer_rem)
                .max(Duration::from_millis(1));
            stream
                .set_write_timeout(Some(step))
                .map_err(|err| fail(request_sent, err))?;
            match stream.write(&bytes[offset..]) {
                Ok(0) => {
                    return Err(fail(
                        request_sent,
                        std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "S3 request stream accepted no bytes",
                        ),
                    ));
                }
                Ok(written) => {
                    offset += written;
                    request_sent = true;
                    last_progress = Instant::now();
                    window_bytes = window_bytes.saturating_add(written as u64);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    let now_err = Instant::now();
                    if now_err >= transfer_deadline
                        || now_err.saturating_duration_since(last_progress) >= stall_timeout
                    {
                        return Err(fail(
                            request_sent,
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("S3 HTTP request write timed out: {err}"),
                            ),
                        ));
                    }
                    let w_el = now_err.saturating_duration_since(window_start);
                    if w_el >= stall_timeout {
                        if throughput_below_floor(window_bytes, w_el, min_bytes_per_sec) {
                            return Err(fail(
                                request_sent,
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "S3 HTTP request write stalled below minimum throughput floor",
                                ),
                            ));
                        }
                        window_start = now_err;
                        window_bytes = 0;
                        continue;
                    }
                    return Err(fail(
                        request_sent,
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("S3 HTTP request write timed out: {err}"),
                        ),
                    ));
                }
                Err(err) => return Err(fail(request_sent, err)),
            }
        }
    }

    loop {
        let now = Instant::now();
        let rem = transfer_deadline
            .saturating_duration_since(now)
            .min(stall_timeout);
        if rem.is_zero() {
            return Err(fail(
                request_sent,
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "S3 HTTP request flush timed out",
                ),
            ));
        }
        stream
            .set_write_timeout(Some(rem))
            .map_err(|err| fail(request_sent, err))?;
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(fail(
                    request_sent,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("S3 HTTP request flush timed out: {err}"),
                    ),
                ));
            }
            Err(err) => return Err(fail(request_sent, err)),
        }
    }
}

/// Read a full HTTP response while enforcing:
/// 1. Response headers (`\r\n\r\n`) must arrive within `header_deadline` (normally `stall_timeout`,
///    or `transfer_deadline` for long server-side operations like `CompleteMultipartUpload`).
/// 2. Body streaming allows healthy transfers sustaining `min_bytes_per_sec` to run past
///    `stall_timeout` up to `transfer_deadline`, while idle or slow-drip sockets abort in
///    `stall_timeout`.
fn read_response_to_end_with_stall_and_deadline(
    stream: &mut MaybeTlsStream,
    stall_timeout: Duration,
    transfer_deadline: Instant,
    allow_long_header_wait: bool,
    min_bytes_per_sec: u64,
) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let started = Instant::now();
    let header_deadline = if allow_long_header_wait {
        transfer_deadline
    } else {
        (started + stall_timeout).min(transfer_deadline)
    };
    let mut headers_complete = false;
    let mut scan_from = 0usize;
    let mut last_progress = started;
    let mut window_start = started;
    let mut window_bytes = 0u64;

    loop {
        let now = Instant::now();
        let transfer_rem = transfer_deadline.saturating_duration_since(now);
        if transfer_rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "S3 HTTP response exceeded transfer deadline",
            ));
        }

        let step = if !headers_complete {
            let hdr_rem = header_deadline.saturating_duration_since(now);
            if hdr_rem.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "S3 HTTP response headers timed out",
                ));
            }
            hdr_rem.min(transfer_rem)
        } else {
            let idle_elapsed = now.saturating_duration_since(last_progress);
            if idle_elapsed >= stall_timeout {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "S3 HTTP response body stalled",
                ));
            }
            let window_elapsed = now.saturating_duration_since(window_start);
            if window_elapsed >= stall_timeout {
                if throughput_below_floor(window_bytes, window_elapsed, min_bytes_per_sec) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "S3 HTTP response stream stalled below minimum throughput floor",
                    ));
                }
                window_start = now;
                window_bytes = 0;
            }
            let idle_rem = stall_timeout.saturating_sub(idle_elapsed);
            let window_rem = stall_timeout
                .saturating_sub(now.saturating_duration_since(window_start))
                .max(Duration::from_millis(1));
            idle_rem
                .min(window_rem)
                .min(transfer_rem)
                .max(Duration::from_millis(1))
        };

        stream.set_read_timeout(Some(step))?;
        match stream.read(&mut buf) {
            Ok(0) => return Ok(raw),
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                let now_read = Instant::now();
                last_progress = now_read;
                if !headers_complete {
                    if let Some(rel) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                        let split = scan_from + rel;
                        headers_complete = true;
                        window_start = now_read;
                        window_bytes = (raw.len().saturating_sub(split + 4)) as u64;
                    } else {
                        scan_from = raw.len().saturating_sub(3);
                    }
                } else {
                    window_bytes = window_bytes.saturating_add(n as u64);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                let now_err = Instant::now();
                if !headers_complete {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("S3 HTTP response headers timed out: {err}"),
                    ));
                }
                if now_err >= transfer_deadline
                    || now_err.saturating_duration_since(last_progress) >= stall_timeout
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("S3 HTTP response body timed out: {err}"),
                    ));
                }
                let w_el = now_err.saturating_duration_since(window_start);
                if w_el >= stall_timeout {
                    if throughput_below_floor(window_bytes, w_el, min_bytes_per_sec) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "S3 HTTP response stream stalled below minimum throughput floor",
                        ));
                    }
                    window_start = now_err;
                    window_bytes = 0;
                    continue;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("S3 HTTP response timed out: {err}"),
                ));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
fn write_request_bytes_tracking_sent<W: Write>(
    stream: &mut W,
    head: &[u8],
    body: &[u8],
) -> std::result::Result<(), RequestFailure> {
    let mut request_sent = false;
    for bytes in [head, body] {
        let mut offset = 0;
        while offset < bytes.len() {
            match stream.write(&bytes[offset..]) {
                Ok(0) => {
                    let error = DbError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "S3 request stream accepted no bytes",
                    ));
                    return Err(if request_sent {
                        RequestFailure::AfterSend(error)
                    } else {
                        RequestFailure::BeforeSend(error)
                    });
                }
                Ok(written) => {
                    offset += written;
                    request_sent = true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    let failure = if request_sent {
                        RequestFailure::AfterSend(DbError::Io(error))
                    } else {
                        RequestFailure::BeforeSend(DbError::Io(error))
                    };
                    return Err(failure);
                }
            }
        }
    }
    loop {
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(if request_sent {
                    RequestFailure::AfterSend(DbError::Io(error))
                } else {
                    RequestFailure::BeforeSend(DbError::Io(error))
                });
            }
        }
    }
}

/// Production S3-compatible HTTP/HTTPS ObjectStore.
///
/// Multipart cleanup aborts only upload IDs returned by a successful create response. S3 does not
/// expose a create request's ownership marker in `ListMultipartUploads`, so an ambiguous create
/// response is never cleaned up by deleting a list-discovered ID. Deployments must configure an S3
/// bucket lifecycle rule such as `AbortIncompleteMultipartUpload` to reclaim uploads whose create
/// response is lost or unusable.
pub struct S3HttpObjectStore {
    cfg: S3HttpConfig,
    cred_source: S3CredentialSource,
    cached_creds: RwLock<Option<CachedS3Creds>>,
}

static MULTIPART_KEY_LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();

impl S3HttpObjectStore {
    pub fn new(cfg: S3HttpConfig) -> Self {
        Self {
            cfg,
            cred_source: S3CredentialSource::Static,
            cached_creds: RwLock::new(None),
        }
    }

    fn multipart_key_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let clean_key = key.trim_start_matches('/');
        let mut locks = MULTIPART_KEY_LOCKS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Drop idle entries so the lock table follows concurrent work rather than the total
        // number of multipart object keys written over the store's lifetime.
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        // Scope by endpoint and bucket so uploads to the same key in different stores in one
        // process do not serialize each other.
        let scoped = format!(
            "{}:{}/{}/{}",
            self.cfg.endpoint_host, self.cfg.endpoint_port, self.cfg.bucket, clean_key
        );
        locks
            .entry(scoped)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn with_credential_source(mut self, source: S3CredentialSource) -> Self {
        self.cred_source = source;
        self
    }

    /// Resolve active S3 credentials, transparently reloading rotating files or refreshing
    /// EKS IRSA STS tokens before expiry (zero pod restarts!).
    pub fn resolve_credentials(&self) -> Result<S3Credentials> {
        match &self.cred_source {
            S3CredentialSource::Static => Ok(S3Credentials {
                access_key: self.cfg.access_key.clone(),
                secret_key: self.cfg.secret_key.clone(),
                session_token: self
                    .cfg
                    .session_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            }),
            S3CredentialSource::RotatingFile(path) => {
                let now = SystemTime::now();
                if let Ok(guard) = self.cached_creds.read()
                    && let Some(ref c) = *guard
                    && now < c.expires_at
                {
                    return Ok(c.creds.clone());
                }
                let raw = fs::read_to_string(path).map_err(|e| {
                    DbError::Storage(format!(
                        "failed to read rotating S3 credentials '{}': {e}",
                        path.display()
                    ))
                })?;
                let creds = parse_s3_credentials_file(&raw)?;
                if let Ok(mut w) = self.cached_creds.write() {
                    *w = Some(CachedS3Creds {
                        creds: creds.clone(),
                        expires_at: now + Duration::from_secs(60),
                    });
                }
                Ok(creds)
            }
            S3CredentialSource::AwsWebIdentity {
                token_file,
                role_arn,
                role_session_name,
                sts_host,
                sts_port,
                use_tls,
            } => {
                let now = SystemTime::now();
                if let Ok(guard) = self.cached_creds.read()
                    && let Some(ref c) = *guard
                    && now + Duration::from_secs(300) < c.expires_at
                {
                    return Ok(c.creds.clone());
                }
                let jwt = fs::read_to_string(token_file)
                    .map_err(|e| {
                        DbError::Storage(format!(
                            "failed to read AWS_WEB_IDENTITY_TOKEN_FILE '{}': {e}",
                            token_file.display()
                        ))
                    })?
                    .trim()
                    .to_string();
                let (creds, ttl_secs) = self.fetch_sts_web_identity(
                    sts_host,
                    *sts_port,
                    *use_tls,
                    role_arn,
                    role_session_name,
                    &jwt,
                )?;
                if let Ok(mut w) = self.cached_creds.write() {
                    *w = Some(CachedS3Creds {
                        creds: creds.clone(),
                        expires_at: now + Duration::from_secs(ttl_secs.max(60)),
                    });
                }
                Ok(creds)
            }
        }
    }

    fn fetch_sts_web_identity(
        &self,
        sts_host: &str,
        sts_port: u16,
        use_tls: bool,
        role_arn: &str,
        session_name: &str,
        web_identity_token: &str,
    ) -> Result<(S3Credentials, u64)> {
        let form = format!(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}&DurationSeconds=3600",
            aws_uri_encode(role_arn),
            aws_uri_encode(session_name),
            aws_uri_encode(web_identity_token),
        );
        let addr = format!("{sts_host}:{sts_port}");
        let sts_timeout =
            Duration::from_secs(self.cfg.timeout_secs.max(MIN_STS_WEB_IDENTITY_TIMEOUT_SECS));
        let deadline = Instant::now() + sts_timeout;
        let tcp = connect_tcp_with_deadline(&addr, deadline)?;
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("STS request to '{addr}' timed out"),
            )));
        }
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));
        let mut stream = if use_tls {
            let tls = match self.cfg.tls_config.as_ref() {
                Some(t) => t.clone(),
                None => TlsClientConfig::from_pem_files(None, None, None)?,
            };
            tls.connect_with_deadline(sts_host, tcp, deadline)?
        } else {
            if !is_loopback_host(sts_host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext STS WebIdentity call to non-loopback host '{sts_host}'"
                )));
            }
            MaybeTlsStream::Plain(tcp)
        };
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        let write_rem = deadline.saturating_duration_since(Instant::now());
        if write_rem.is_zero() {
            return Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("STS request to '{addr}' timed out"),
            )));
        }
        let _ = stream.set_write_timeout(Some(write_rem));
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let raw = read_response_to_end_with_deadline(&mut stream, deadline)?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| DbError::Http("malformed STS HTTP response".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(500);
        let xml = String::from_utf8_lossy(&raw[split + 4..]);
        if !(200..300).contains(&status) {
            return Err(DbError::Storage(format!(
                "STS AssumeRoleWithWebIdentity failed (HTTP {status}): {}",
                xml.chars().take(256).collect::<String>()
            )));
        }
        let ak = extract_xml_tag(&xml, "AccessKeyId")
            .ok_or_else(|| DbError::Storage("STS response missing <AccessKeyId>".into()))?;
        let sk = extract_xml_tag(&xml, "SecretAccessKey")
            .ok_or_else(|| DbError::Storage("STS response missing <SecretAccessKey>".into()))?;
        let st = extract_xml_tag(&xml, "SessionToken")
            .ok_or_else(|| DbError::Storage("STS response missing <SessionToken>".into()))?;
        Ok((
            S3Credentials {
                access_key: ak,
                secret_key: sk,
                session_token: Some(st),
            },
            3600,
        ))
    }

    /// Generate AWS SigV4 Authorization + X-Amz-Content-Sha256 headers.
    pub fn sign_sigv4(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
        amz_date: &str,
        date_stamp: &str,
    ) -> (String, String) {
        let creds = S3Credentials {
            access_key: self.cfg.access_key.clone(),
            secret_key: self.cfg.secret_key.clone(),
            session_token: self.cfg.session_token.clone(),
        };
        self.sign_sigv4_with_creds(
            method,
            canonical_uri,
            canonical_query,
            payload,
            amz_date,
            date_stamp,
            None,
            &creds,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_sigv4_with_creds(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
        amz_date: &str,
        date_stamp: &str,
        if_none_match: Option<&str>,
        creds: &S3Credentials,
    ) -> (String, String) {
        let payload_hash = hex_encode(&sha256(payload));
        let host_header = format!("{}:{}", self.cfg.endpoint_host, self.cfg.endpoint_port);
        let session_tok = creds
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        // Strict AWS SigV4 lexicographical order:
        // host < if-none-match (opt) < x-amz-content-sha256 < x-amz-date < x-amz-security-token (opt)
        let mut canonical_headers = format!("host:{host_header}\n");
        let mut signed_parts: Vec<&str> = vec!["host"];
        if let Some(inm) = if_none_match {
            canonical_headers.push_str(&format!("if-none-match:{inm}\n"));
            signed_parts.push("if-none-match");
        }
        canonical_headers.push_str(&format!(
            "x-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        ));
        signed_parts.push("x-amz-content-sha256");
        signed_parts.push("x-amz-date");
        if let Some(tok) = session_tok {
            canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
            signed_parts.push("x-amz-security-token");
        }
        let signed_headers = signed_parts.join(";");
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            hex_encode(&sha256(canonical_request.as_bytes()))
        );

        let k_secret = format!("AWS4{}", creds.secret_key);
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, self.cfg.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key
        );
        (auth, payload_hash)
    }

    fn transfer_deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(self.cfg.timeout_secs.max(1))
    }

    fn stall_timeout(&self) -> Duration {
        let transfer_secs = self.cfg.timeout_secs.max(1);
        let stall_secs = S3HttpConfig::stall_timeout_secs_from_env().min(transfer_secs);
        Duration::from_secs(stall_secs.max(1))
    }

    fn request_once(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let deadline = self.transfer_deadline();
        self.request_once_with_state(
            method,
            key,
            query,
            body,
            range_hdr,
            if_none_match,
            deadline,
        )
        .map_err(RequestFailure::into_error)
    }

    #[allow(clippy::too_many_arguments)]
    fn request_once_with_state(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
        if_none_match: Option<&str>,
        transfer_deadline: Instant,
    ) -> std::result::Result<S3HttpResponse, RequestFailure> {
        let stall_timeout = self.stall_timeout();
        let creds = self
            .resolve_credentials()
            .map_err(RequestFailure::BeforeSend)?;
        let (amz_date, date_stamp) = current_amz_dates();
        let uri = if key.is_empty() {
            format!("/{}", aws_uri_encode(&self.cfg.bucket))
        } else {
            format!(
                "/{}/{}",
                aws_uri_encode(&self.cfg.bucket),
                aws_uri_encode_path(key.trim_start_matches('/'))
            )
        };
        let (auth, payload_hash) = self.sign_sigv4_with_creds(
            method,
            &uri,
            query,
            body,
            &amz_date,
            &date_stamp,
            if_none_match,
            &creds,
        );
        let req_target = if query.is_empty() {
            uri.clone()
        } else {
            format!("{uri}?{query}")
        };
        let addr = format!("{}:{}", self.cfg.endpoint_host, self.cfg.endpoint_port);
        let connect_deadline = (Instant::now() + stall_timeout).min(transfer_deadline);
        let tcp = connect_tcp_with_deadline(&addr, connect_deadline)
            .map_err(|error| RequestFailure::BeforeSend(DbError::Io(error)))?;
        let hs_rem = connect_deadline.saturating_duration_since(Instant::now());
        if hs_rem.is_zero() {
            return Err(RequestFailure::BeforeSend(DbError::Io(
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("S3 request to '{addr}' timed out before send"),
                ),
            )));
        }
        tcp.set_read_timeout(Some(hs_rem))
            .map_err(|error| RequestFailure::BeforeSend(DbError::Io(error)))?;
        tcp.set_write_timeout(Some(hs_rem))
            .map_err(|error| RequestFailure::BeforeSend(DbError::Io(error)))?;
        let mut stream = if self.cfg.use_tls {
            let tls_cfg = self.cfg.tls_config.as_ref().ok_or_else(|| {
                RequestFailure::BeforeSend(DbError::InvalidArgument(
                    "S3 HTTPS (use_tls=true) requires tls_config with trusted CA certificates"
                        .into(),
                ))
            })?;
            tls_cfg
                .connect_with_deadline(&self.cfg.endpoint_host, tcp, connect_deadline)
                .map_err(RequestFailure::BeforeSend)?
        } else {
            if !is_loopback_host(&self.cfg.endpoint_host) {
                return Err(RequestFailure::BeforeSend(DbError::InvalidArgument(format!(
                    "refusing plain-HTTP S3 request with credentials to non-loopback host '{}'; enable use_tls=true",
                    self.cfg.endpoint_host
                ))));
            }
            MaybeTlsStream::Plain(tcp)
        };

        let range_line = range_hdr
            .map(|r| format!("Range: {r}\r\n"))
            .unwrap_or_default();
        let inm_line = if_none_match
            .map(|v| format!("If-None-Match: {v}\r\n"))
            .unwrap_or_default();
        let st_line = creds
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| format!("X-Amz-Security-Token: {t}\r\n"))
            .unwrap_or_default();
        let req_head = format!(
            "{method} {req_target} HTTP/1.1\r\nHost: {addr}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {payload_hash}\r\n{st_line}Authorization: {auth}\r\n{inm_line}{range_line}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        write_request_bytes_with_deadlines(
            &mut stream,
            req_head.as_bytes(),
            body,
            stall_timeout,
            transfer_deadline,
            DEFAULT_S3_MIN_STREAM_BYTES_PER_SEC,
        )?;

        // CompleteMultipartUpload (`POST ?uploadId=...`) can take >3s server-side on S3 while
        // assembling parts; allow up to `transfer_deadline` for its response headers.
        let is_complete_multipart =
            method.eq_ignore_ascii_case("POST") && query.starts_with("uploadId=");
        let raw = read_response_to_end_with_stall_and_deadline(
            &mut stream,
            stall_timeout,
            transfer_deadline,
            is_complete_multipart,
            DEFAULT_S3_MIN_STREAM_BYTES_PER_SEC,
        )
        .map_err(|error| RequestFailure::AfterSend(DbError::Io(error)))?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                RequestFailure::AfterSend(DbError::Http("malformed S3 HTTP response".into()))
            })?;
        let head = std::str::from_utf8(&raw[..split]).map_err(|e| {
            RequestFailure::AfterSend(DbError::Http(format!("invalid S3 header utf8: {e}")))
        })?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| {
                RequestFailure::AfterSend(DbError::Http("missing S3 status code".into()))
            })?;
        let mut resp_headers = HashMap::new();
        for l in head.lines().skip(1) {
            if let Some((k, v)) = l.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let is_chunked = resp_headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let expected_cl: Option<usize> = resp_headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok());
        let raw_body = &raw[split + 4..];
        let body_out = if is_chunked {
            decode_http_chunked(raw_body).map_err(RequestFailure::AfterSend)?
        } else {
            // Verify full Content-Length arrived (except on HEAD where body is always empty)
            if !method.eq_ignore_ascii_case("HEAD")
                && let Some(cl) = expected_cl
                && raw_body.len() != cl
            {
                return Err(RequestFailure::AfterSend(DbError::Http(format!(
                    "S3 truncated response body: expected {cl} bytes, got {}",
                    raw_body.len()
                ))));
            }
            raw_body.to_vec()
        };
        Ok((status, resp_headers, body_out))
    }

    fn request(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
    ) -> Result<(u16, Vec<u8>)> {
        let (st, _, b) = self.request_with_headers(method, key, query, body, range_hdr, None)?;
        Ok((st, b))
    }

    fn request_with_headers(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        self.request_with_headers_state(method, key, query, body, range_hdr, if_none_match)
            .map_err(RequestFailure::into_error)
    }

    fn request_with_headers_state(
        &self,
        method: &str,
        key: &str,
        query: &str,
        body: &[u8],
        range_hdr: Option<&str>,
        if_none_match: Option<&str>,
    ) -> std::result::Result<S3HttpResponse, RequestFailure> {
        let is_create = method.eq_ignore_ascii_case("POST") && query == "uploads=";
        let deadline = self.transfer_deadline();
        let mut last_err = DbError::Storage("S3 request failed".into());
        for attempt in 0..3u32 {
            match self.request_once_with_state(
                method,
                key,
                query,
                body,
                range_hdr,
                if_none_match,
                deadline,
            ) {
                Ok((status, _, _))
                    if (!is_create && matches!(status, 429 | 500 | 502 | 503 | 504)
                        || is_create && matches!(status, 429 | 503))
                        && attempt < 2 =>
                {
                    last_err = DbError::Storage(format!("S3 transient HTTP {status}"));
                    let backoff = Duration::from_millis(50 * (1u64 << attempt));
                    if deadline.saturating_duration_since(Instant::now()) <= backoff {
                        return Err(RequestFailure::AfterSend(last_err));
                    }
                    std::thread::sleep(backoff);
                }
                Ok(ok) => return Ok(ok),
                Err(failure) if is_s3_timeout_error(failure.error()) => {
                    return Err(failure);
                }
                Err(failure @ RequestFailure::BeforeSend(_)) if is_create && attempt < 2 => {
                    let backoff = Duration::from_millis(50 * (1u64 << attempt));
                    if deadline.saturating_duration_since(Instant::now()) <= backoff {
                        return Err(failure);
                    }
                    last_err = failure.into_error();
                    std::thread::sleep(backoff);
                }
                Err(failure) if !is_create && attempt < 2 => {
                    let backoff = Duration::from_millis(50 * (1u64 << attempt));
                    if deadline.saturating_duration_since(Instant::now()) <= backoff {
                        return Err(failure);
                    }
                    last_err = failure.into_error();
                    std::thread::sleep(backoff);
                }
                Err(failure) => return Err(failure),
            }
        }
        Err(RequestFailure::BeforeSend(last_err))
    }

    /// Return all active multipart upload IDs for `key`, following ListMultipartUploads pages.
    #[cfg(test)]
    fn list_multipart_upload_ids_for_key(&self, key: &str) -> Result<Vec<String>> {
        let clean_key = key.trim_start_matches('/');
        let mut upload_ids = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut upload_id_marker: Option<String> = None;

        loop {
            // Keep the wire query in SigV4's canonical lexicographical order. The signer
            // signs this string verbatim, so appending continuation markers after `prefix`
            // would make the second request fail with SignatureDoesNotMatch.
            let mut query_params = vec![
                ("prefix", aws_uri_encode(clean_key)),
                ("uploads", String::new()),
            ];
            if let Some(marker) = key_marker.as_deref() {
                query_params.push(("key-marker", aws_uri_encode(marker)));
            }
            if let Some(marker) = upload_id_marker.as_deref() {
                query_params.push(("upload-id-marker", aws_uri_encode(marker)));
            }
            query_params.sort_unstable_by_key(|(left, _)| *left);
            let query = query_params
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("&");

            let (status, _, body) =
                self.request_with_headers("GET", "", &query, &[], None, None)?;
            if !(200..300).contains(&status) {
                return Err(DbError::Storage(format!(
                    "S3 ListMultipartUploads {clean_key} failed with HTTP {status}"
                )));
            }
            let xml = String::from_utf8_lossy(&body);
            for upload_id in extract_multipart_upload_ids(&xml, clean_key) {
                if !upload_ids.contains(&upload_id) {
                    upload_ids.push(upload_id);
                }
            }

            let is_truncated = extract_xml_tag(&xml, "IsTruncated")
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
            if !is_truncated {
                return Ok(upload_ids);
            }

            let next_key_marker = extract_xml_tag(&xml, "NextKeyMarker")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let next_upload_id_marker = extract_xml_tag(&xml, "NextUploadIdMarker")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let (Some(next_key), Some(next_upload_id)) =
                (next_key_marker, next_upload_id_marker)
            else {
                return Err(DbError::Storage(
                    "S3 ListMultipartUploads response missing pagination markers".into(),
                ));
            };
            if key_marker.as_deref() == Some(next_key.as_str())
                && upload_id_marker.as_deref() == Some(next_upload_id.as_str())
            {
                return Err(DbError::Storage(
                    "S3 ListMultipartUploads pagination did not advance".into(),
                ));
            }
            key_marker = Some(next_key);
            upload_id_marker = Some(next_upload_id);
        }
    }

    /// Abort one upload ID that this call received from `CreateMultipartUpload`.
    ///
    /// Never derive an ID to delete from `ListMultipartUploads`: a lost create response does not
    /// identify which listed upload belongs to this call, so that case is left to the bucket's
    /// `AbortIncompleteMultipartUpload` lifecycle rule.
    fn abort_known_multipart_upload(&self, key: &str, upload_id: &str) -> Result<()> {
        let clean_key = key.trim_start_matches('/');
        match self.request(
            "DELETE",
            clean_key,
            &format!("uploadId={}", aws_uri_encode(upload_id)),
            &[],
            None,
        ) {
            Ok((status, _)) if !(200..300).contains(&status) => {
                let error = DbError::Storage(format!(
                    "S3 AbortMultipartUpload {clean_key} upload ID {upload_id} failed with HTTP {status}"
                ));
                eprintln!("{error}");
                Err(error)
            }
            Err(error) => {
                eprintln!(
                    "S3 AbortMultipartUpload {clean_key} upload ID {upload_id} failed: {error}"
                );
                Err(error)
            }
            Ok(_) => Ok(()),
        }
    }

    /// Perform an S3 Multipart Upload (`CreateMultipartUpload` -> `UploadPart` x N -> `CompleteMultipartUpload`),
    /// aborting via `AbortMultipartUpload` only for an upload ID returned by S3. If the create
    /// response is lost or lacks a usable ID, the unknown upload is left for the bucket's
    /// `AbortIncompleteMultipartUpload` lifecycle rule.
    pub fn put_multipart_with_part_size(
        &self,
        key: &str,
        data: &[u8],
        part_size: usize,
    ) -> Result<()> {
        let _ = self.put_multipart_internal(key, data, part_size, None)?;
        Ok(())
    }

    /// Multipart conditional upload (`If-None-Match: *` on `CompleteMultipartUpload`) so objects
    /// larger than 5 MiB preserve per-part transfer deadlines and retries while atomically
    /// preventing overwrites of existing keys.
    pub fn put_if_none_match_multipart_with_part_size(
        &self,
        key: &str,
        data: &[u8],
        part_size: usize,
    ) -> Result<bool> {
        self.put_multipart_internal(key, data, part_size, Some("*"))
    }

    fn put_multipart_internal(
        &self,
        key: &str,
        data: &[u8],
        part_size: usize,
        if_none_match: Option<&str>,
    ) -> Result<bool> {
        let key = key.trim_start_matches('/');
        let multipart_key_lock = self.multipart_key_lock(key);
        let _multipart_key_guard = multipart_key_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let chunk_sz = part_size.max(1);
        // Do not list multipart uploads before create. ListMultipartUploads is not required by
        // the normal create/part/complete permission set, and its results cannot identify an
        // upload owned by this call. Unknown IDs from an ambiguous create remain lifecycle-owned.
        let (init_st, _, init_body) = match self
            .request_with_headers_state("POST", key, "uploads=", &[], None, None)
        {
            Ok(response) => response,
            Err(RequestFailure::AfterSend(error)) => {
                eprintln!(
                    "S3 CreateMultipartUpload {key} response was ambiguous; configure AbortIncompleteMultipartUpload to reclaim any accepted upload: {error}"
                );
                return Err(error);
            }
            Err(RequestFailure::BeforeSend(error)) => return Err(error),
        };
        if !(200..300).contains(&init_st) {
            if (500..600).contains(&init_st) {
                eprintln!(
                    "S3 CreateMultipartUpload {key} response was ambiguous after HTTP {init_st}; configure AbortIncompleteMultipartUpload to reclaim any accepted upload"
                );
            }
            return Err(DbError::Storage(format!(
                "S3 CreateMultipartUpload {key} failed with HTTP {init_st}"
            )));
        }
        let init_xml = String::from_utf8_lossy(&init_body);
        let upload_id = extract_xml_tag(&init_xml, "UploadId")
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty());
        let Some(upload_id) = upload_id else {
            eprintln!(
                "S3 CreateMultipartUpload {key} returned no usable UploadId; configure AbortIncompleteMultipartUpload to reclaim any accepted upload"
            );
            return Err(DbError::Storage(
                "S3 CreateMultipartUpload response missing <UploadId>".into(),
            ));
        };
        let enc_uid = aws_uri_encode(&upload_id);

        let mut parts: Vec<(usize, String)> = Vec::new();
        for (idx, chunk) in data.chunks(chunk_sz).enumerate() {
            let part_num = idx + 1;
            let q = format!("partNumber={part_num}&uploadId={enc_uid}");
            let res = self.request_with_headers("PUT", key, &q, chunk, None, None);
            match res {
                Ok((st, hdrs, _)) if (200..300).contains(&st) => {
                    let Some(etag) = hdrs.get("etag").cloned().filter(|e| !e.trim().is_empty())
                    else {
                        let _ = self.abort_known_multipart_upload(key, &upload_id);
                        return Err(DbError::Storage(format!(
                            "S3 UploadPart {key} part {part_num} missing required ETag response header"
                        )));
                    };
                    parts.push((part_num, etag));
                }
                Ok((st, _, _)) => {
                    let _ = self.abort_known_multipart_upload(key, &upload_id);
                    return Err(DbError::Storage(format!(
                        "S3 UploadPart {key} part {part_num} failed with HTTP {st}"
                    )));
                }
                Err(e) => {
                    let _ = self.abort_known_multipart_upload(key, &upload_id);
                    return Err(e);
                }
            }
        }

        let mut complete_xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in &parts {
            let clean_etag = etag.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            complete_xml.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{clean_etag}</ETag></Part>"
            ));
        }
        complete_xml.push_str("</CompleteMultipartUpload>");

        // NEVER blindly retry non-idempotent CompleteMultipartUpload (retrying a lost 200 yields NoSuchUpload!).
        match self.request_once(
            "POST",
            key,
            &format!("uploadId={enc_uid}"),
            complete_xml.as_bytes(),
            None,
            if_none_match,
        ) {
            Ok((comp_st, _, comp_body)) => {
                let comp_str = String::from_utf8_lossy(&comp_body);
                if if_none_match.is_some()
                    && (comp_st == 412
                        || comp_st == 409
                        || comp_str.contains("<Code>PreconditionFailed</Code>")
                        || comp_str.contains("<Code>ConditionalRequestConflict</Code>"))
                {
                    let _ = self.abort_known_multipart_upload(key, &upload_id);
                    return Ok(false);
                }
                if !(200..300).contains(&comp_st) || comp_str.contains("<Error>") {
                    let _ = self.abort_known_multipart_upload(key, &upload_id);
                    return Err(DbError::Storage(format!(
                        "S3 CompleteMultipartUpload {key} failed (HTTP {comp_st})"
                    )));
                }
                Ok(true)
            }
            Err(e) => {
                if if_none_match.is_some() {
                    // For conditional multipart, never guess `Ok(true)` blindly on ambiguous
                    // transport errors (another writer may have created the key): surface the
                    // error so the caller verifies byte equality or retries cleanly.
                    return Err(e);
                }
                // Ambiguous transport error on unconditional CompleteMultipartUpload: check if
                // object actually landed.
                if self.exists(key).unwrap_or(false) {
                    Ok(true)
                } else {
                    let _ = self.abort_known_multipart_upload(key, &upload_id);
                    Err(e)
                }
            }
        }
    }
}

impl ObjectStore for S3HttpObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        Ok(Some(format!("s3://{}", self.cfg.bucket)))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if data.len() > S3_MULTIPART_MIN_PART_BYTES {
            return self.put_multipart_with_part_size(key, data, S3_MULTIPART_MIN_PART_BYTES);
        }
        let (status, _) = self.request("PUT", key, "", data, None)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(DbError::Storage(format!("S3 PUT {key} failed with HTTP {status}")))
        }
    }

    /// Conditional `PUT If-None-Match: *` — switches to S3 conditional multipart upload above
    /// 5 MiB (5 MiB parts with per-part deadlines and retries, plus `If-None-Match: *` on
    /// `CompleteMultipartUpload`) and never blindly retries single-shot conditional PUTs so a
    /// lost 200 response never turns into a false 412 conflict.
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if data.len() > S3_MULTIPART_MIN_PART_BYTES {
            return self.put_if_none_match_multipart_with_part_size(
                key,
                data,
                S3_MULTIPART_MIN_PART_BYTES,
            );
        }
        let (status, _, _) =
            self.request_once("PUT", key, "", data, None, Some("*"))?;
        match status {
            200..=299 => Ok(true),
            412 | 409 => Ok(false),
            other => Err(DbError::Storage(format!(
                "S3 conditional PUT {key} (If-None-Match: *) failed with HTTP {other}"
            ))),
        }
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let (status, body) = self.request("GET", key, "", &[], None)?;
        if status == 404 {
            return Err(DbError::NotFound(format!("S3 object '{key}'")));
        }
        if (200..300).contains(&status) {
            Ok(body)
        } else {
            Err(DbError::Storage(format!(
                "S3 GET {key} on {}:{} (region {}) failed with HTTP {status}",
                self.cfg.endpoint_host, self.cfg.endpoint_port, self.cfg.region
            )))
        }
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        let (status, headers, _) = self.request_with_headers("HEAD", key, "", &[], None, None)?;
        match status {
            200..=299 => {
                let len = headers
                    .get("content-length")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .ok_or_else(|| {
                        DbError::Storage(format!(
                            "S3 HEAD {key} succeeded (HTTP {status}) without valid Content-Length header"
                        ))
                    })?;
                Ok(Some(len))
            }
            404 => Ok(None),
            other => Err(DbError::Storage(format!(
                "S3 HEAD {key} failed with HTTP {other}"
            ))),
        }
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        let (status, headers, _) = self.request_with_headers("HEAD", key, "", &[], None, None)?;
        match status {
            200..=299 => Ok(headers
                .get("last-modified")
                .and_then(|v| parse_http_date_unix_secs(v))),
            404 => Ok(None),
            other => Err(DbError::Storage(format!(
                "S3 HEAD {key} failed with HTTP {other}"
            ))),
        }
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let Some(len) = self.head_size(key)? else {
            return Err(DbError::NotFound(format!("S3 object '{key}'")));
        };
        if len > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "S3 object '{key}' size {len} exceeds max_bytes cap {max_bytes}"
            )));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        self.get_range(key, 0, len - 1)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if end_inclusive < start {
            return Err(DbError::InvalidArgument(format!(
                "invalid S3 range {start}..={end_inclusive}"
            )));
        }
        let expected_len = (end_inclusive - start + 1) as usize;
        let range = format!("bytes={start}-{end_inclusive}");
        let (status, body) = self.request("GET", key, "", &[], Some(&range))?;
        if status == 404 {
            return Err(DbError::NotFound(format!("S3 object '{key}'")));
        }
        // Strictly require HTTP 206 Partial Content and exact requested byte length!
        if status != 206 {
            return Err(DbError::Storage(format!(
                "S3 ranged GET {key} ({range}) expected HTTP 206 Partial Content, got HTTP {status}"
            )));
        }
        if body.len() != expected_len {
            return Err(DbError::Storage(format!(
                "S3 ranged GET {key} ({range}) returned {} bytes, expected {expected_len}",
                body.len()
            )));
        }
        Ok(body)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        let (status, _) = self.request("HEAD", key, "", &[], None)?;
        match status {
            200..=299 => Ok(true),
            404 => Ok(false),
            other => Err(DbError::Storage(format!(
                "S3 HEAD {key} failed with HTTP {other}"
            ))),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let (status, _) = self.request("DELETE", key, "", &[], None)?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(DbError::Storage(format!("S3 DELETE {key} failed with HTTP {status}")))
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let enc_prefix = aws_uri_encode(prefix.trim_start_matches('/'));
        let mut token: Option<String> = None;
        for _page in 0..10_000 {
            // AWS SigV4 requires canonical query params sorted lexicographically by key!
            let q = match &token {
                Some(tok) => format!(
                    "continuation-token={}&list-type=2&prefix={enc_prefix}",
                    aws_uri_encode(tok)
                ),
                None => format!("list-type=2&prefix={enc_prefix}"),
            };
            let (status, body) = self.request("GET", "", &q, &[], None)?;
            if !(200..300).contains(&status) {
                return Err(DbError::Storage(format!(
                    "S3 LIST on {}:{} (region {}) failed with HTTP {status}",
                    self.cfg.endpoint_host, self.cfg.endpoint_port, self.cfg.region
                )));
            }
            let xml = String::from_utf8_lossy(&body);
            let mut rest = xml.as_ref();
            while let Some(s) = rest.find("<Key>") {
                rest = &rest[s + 5..];
                if let Some(e) = rest.find("</Key>") {
                    keys.push(xml_unescape(&rest[..e]));
                    rest = &rest[e + 6..];
                } else {
                    break;
                }
            }
            let truncated = xml.contains("<IsTruncated>true</IsTruncated>");
            if !truncated {
                break;
            }
            if let Some(ts) = xml.find("<NextContinuationToken>") {
                let after = &xml[ts + 23..];
                if let Some(te) = after.find("</NextContinuationToken>") {
                    token = Some(xml_unescape(&after[..te]));
                    continue;
                }
            }
            break;
        }
        Ok(keys)
    }
}

/// Parse an RFC 7231 IMF-fixdate HTTP `Last-Modified` header (`"Sun, 06 Nov 1994 08:49:37 GMT"`)
/// into Unix epoch seconds without external crates (`TRA-20`).
pub(crate) fn parse_http_date_unix_secs(header: &str) -> Option<u64> {
    let mut parts = header.split_whitespace();
    let _dow = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let mon: i64 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time_str = parts.next()?;
    let mut tparts = time_str.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let min: i64 = tparts.next()?.parse().ok()?;
    let sec: i64 = tparts.next()?.parse().ok()?;
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
        || year < 1970
    {
        return None;
    }
    let y = year - if mon <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = mon + if mon > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    u64::try_from(total).ok()
}

/// Decode HTTP/1.1 `Transfer-Encoding: chunked` body cleanly, strictly requiring the terminating `0` chunk.
pub fn decode_http_chunked(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut saw_terminator = false;
    while pos < data.len() {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(DbError::Http("truncated HTTP chunk size line".into()));
        };
        let sz_str = std::str::from_utf8(&data[pos..pos + rel_end])
            .map_err(|_| DbError::Http("non-utf8 HTTP chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(sz_str, 16)
            .map_err(|_| DbError::Http(format!("invalid hex chunk size '{sz_str}'")))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            saw_terminator = true;
            break;
        }
        if pos + chunk_len > data.len() {
            return Err(DbError::Http("truncated HTTP chunk body".into()));
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 > data.len() || &data[pos..pos + 2] != b"\r\n" {
            return Err(DbError::Http("missing CRLF after HTTP chunk body".into()));
        }
        pos += 2;
    }
    if !saw_terminator {
        return Err(DbError::Http(
            "truncated HTTP chunked stream: missing terminating 0-length chunk".into(),
        ));
    }
    Ok(out)
}

fn aws_uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(aws_uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn aws_uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_s3_credentials_file(raw: &str) -> Result<S3Credentials> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let v = crate::codec::json::parse(trimmed)?;
        let ak = v
            .get("AccessKeyId")
            .or_else(|| v.get("access_key_id"))
            .or_else(|| v.get("AWS_ACCESS_KEY_ID"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let sk = v
            .get("SecretAccessKey")
            .or_else(|| v.get("secret_access_key"))
            .or_else(|| v.get("AWS_SECRET_ACCESS_KEY"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let st = v
            .get("SessionToken")
            .or_else(|| v.get("session_token"))
            .or_else(|| v.get("AWS_SESSION_TOKEN"))
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if ak.is_empty() || sk.is_empty() {
            return Err(DbError::InvalidArgument(
                "rotating S3 credentials JSON missing AccessKeyId/SecretAccessKey".into(),
            ));
        }
        return Ok(S3Credentials {
            access_key: ak,
            secret_key: sk,
            session_token: st,
        });
    }
    let mut ak = String::new();
    let mut sk = String::new();
    let mut st: Option<String> = None;
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match key.as_str() {
                "aws_access_key_id" | "access_key_id" => ak = val,
                "aws_secret_access_key" | "secret_access_key" => sk = val,
                "aws_session_token" | "session_token" if !val.is_empty() => {
                    st = Some(val);
                }
                _ => {}
            }
        }
    }
    if ak.is_empty() || sk.is_empty() {
        return Err(DbError::InvalidArgument(
            "rotating S3 credentials file missing aws_access_key_id / aws_secret_access_key".into(),
        ));
    }
    Ok(S3Credentials {
        access_key: ak,
        secret_key: sk,
        session_token: st,
    })
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml_unescape(&xml[start..start + end]))
}

// Only the test-only `list_multipart_upload_ids_for_key` uses this since uploads abort by
// self-recorded IDs instead of listing.
#[cfg(test)]
fn extract_multipart_upload_ids(xml: &str, key: &str) -> Vec<String> {
    let mut upload_ids = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Upload>") {
        rest = &rest[start + "<Upload>".len()..];
        let Some(end) = rest.find("</Upload>") else {
            break;
        };
        let entry = &rest[..end];
        if extract_xml_tag(entry, "Key").as_deref() == Some(key)
            && let Some(upload_id) = extract_xml_tag(entry, "UploadId")
                .map(|id| id.trim().to_string())
                .filter(|id| !id.is_empty())
        {
            upload_ids.push(upload_id);
        }
        rest = &rest[end + "</Upload>".len()..];
    }
    upload_ids
}

fn current_amz_dates() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (y, m, d, hh, mm, ss) = unix_secs_to_ymd_hms(secs);
    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
    (amz_date, date_stamp)
}

fn unix_secs_to_ymd_hms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;
    let ss = (rem % 60) as u32;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigv4_signing_deterministic() {
        let store = S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "localhost".into(),
            endpoint_port: 9000,
            bucket: "trajectdb".into(),
            region: "us-east-1".into(),
            access_key: "minioadmin".into(),
            secret_key: "minioadmin".into(),
            session_token: Some("IQoJb3JpZ2luX2VjEC0=".into()),
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        });
        let (auth, hash) = store.sign_sigv4(
            "PUT",
            "/trajectdb/seg_01.tseg",
            "",
            b"payload",
            "20261128T120000Z",
            "20261128",
        );
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=minioadmin/20261128/us-east-1/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"));
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_coalesced_multi_range_preserves_order_and_reduces_gets() {
        let store = InMemoryObjectStore::new();
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
        store.put("seg/test.tseg", &payload).unwrap();

        // 10 ranges in scrambled order across 2 clusters separated by > 64 KiB
        let ranges = vec![
            ByteRange::new(150_500, 128),
            ByteRange::new(1_000, 64),
            ByteRange::new(150_000, 256),
            ByteRange::new(0, 128),
            ByteRange::new(152_000, 512),
            ByteRange::new(2_500, 300),
            ByteRange::new(500, 0), // zero-length edge case
            ByteRange::new(150_100, 100), // overlapping with 150_000..150_256
            ByteRange::new(4_000, 1024),
            ByteRange::new(154_000, 64),
        ];

        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "seg/test.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        assert_eq!(chunks.len(), ranges.len());
        assert_eq!(stats.original_range_requests, 10);
        assert_eq!(stats.coalesced_get_calls, 2);
        for (i, r) in ranges.iter().enumerate() {
            let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
            assert_eq!(chunks[i].as_slice(), expected, "range index {i} mismatch");
        }
    }

    #[test]
    fn test_put_if_absent_local_fs_and_memory() {
        let mem = InMemoryObjectStore::new();
        assert!(mem.put_if_absent("manifests/v1.json", b"v1").unwrap());
        assert!(!mem.put_if_absent("manifests/v1.json", b"v1-dup").unwrap());
        assert_eq!(mem.get("manifests/v1.json").unwrap(), b"v1");

        let dir = std::env::temp_dir().join(format!(
            "tdb_objstore_cas_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let fs_store = LocalFsObjectStore::new(&dir).unwrap();
        assert!(fs_store.put_if_absent("manifests/v1.json", b"first").unwrap());
        assert!(!fs_store.put_if_absent("manifests/v1.json", b"second").unwrap());
        assert_eq!(fs_store.get("manifests/v1.json").unwrap(), b"first");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s3_object_store_put_if_absent_and_coalesced_range_get_over_http() {
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let seen_inm: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let range_req_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let st_srv = Arc::clone(&state);
        let inm_srv = Arc::clone(&seen_inm);
        let rng_srv = Arc::clone(&range_req_count);

        // Serve exactly 4 HTTP requests: 2 conditional PUTs + 1 regular PUT + 1 coalesced Range GET.
        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && raw.len() >= he + content_len
                    {
                        break;
                    }
                }
                let he = header_end.unwrap();
                let head = String::from_utf8_lossy(&raw[..he - 4]).to_string();
                let body = raw[he..he + content_len].to_vec();
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                match method {
                    "PUT" => {
                        if let Some(inm) = headers.get("if-none-match") {
                            inm_srv.lock().unwrap().push(inm.clone());
                            let mut map = st_srv.lock().unwrap();
                            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(path) {
                                e.insert(body);
                                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes());
                            } else {
                                let resp = "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes());
                            }
                        } else {
                            st_srv.lock().unwrap().insert(path, body);
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes());
                        }
                    }
                    "GET" => {
                        rng_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let data = st_srv.lock().unwrap().get(&path).cloned().unwrap_or_default();
                        let rng = headers.get("range").cloned().unwrap_or_default();
                        let bounds = rng.strip_prefix("bytes=").unwrap();
                        let (s, e) = bounds.split_once('-').unwrap();
                        let start: usize = s.parse().unwrap();
                        let end: usize = e.parse().unwrap();
                        let slice = &data[start..=end];
                        let resp_head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        let _ = sock.write_all(resp_head.as_bytes());
                        let _ = sock.write_all(slice);
                    }
                    _ => {}
                }
            }
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        });

        // 1 & 2: Conditional PUT If-None-Match: *
        assert!(store.put_if_absent("manifests/v0000000001.json", b"{\"version\":1}").unwrap());
        assert!(!store.put_if_absent("manifests/v0000000001.json", b"{\"version\":1}").unwrap());

        // 3 & 4: Upload object + 5 nearby range reads coalesced into 1 HTTP 206 Range GET!
        let obj: Vec<u8> = (0..16_384u32).map(|i| (i & 0xFF) as u8).collect();
        store.put("segments/seg_1.tseg", &obj).unwrap();
        let ranges = vec![
            ByteRange::new(4000, 64),
            ByteRange::new(100, 32),
            ByteRange::new(800, 128),
            ByteRange::new(2000, 64),
            ByteRange::new(9000, 256),
        ];
        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "segments/seg_1.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        srv.join().unwrap();

        assert_eq!(seen_inm.lock().unwrap().as_slice(), &["*", "*"]);
        assert_eq!(stats.original_range_requests, 5);
        assert_eq!(stats.coalesced_get_calls, 1);
        assert_eq!(range_req_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        for (i, r) in ranges.iter().enumerate() {
            assert_eq!(chunks[i].as_slice(), &obj[r.offset as usize..(r.offset + r.len) as usize]);
        }
    }

    struct MockHttpRequest {
        method: String,
        target: String,
        headers: HashMap<String, String>,
    }

    fn read_mock_http_request(sock: &mut TcpStream) -> MockHttpRequest {
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        let header_end = loop {
            match sock.read(&mut buf) {
                Ok(0) => break raw.len(),
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => panic!("read request failed: {error}"),
            }
        };
        let head = String::from_utf8_lossy(&raw[..header_end]);
        let first_line = head.lines().next().unwrap_or("");
        let mut fields = first_line.split_whitespace();
        let method = fields.next().unwrap_or("").to_string();
        let target = fields.next().unwrap_or("").to_string();
        let mut headers = HashMap::new();
        for line in head.lines().skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body_read = raw.len().saturating_sub(header_end);
        while body_read < content_len {
            let remaining = content_len - body_read;
            let to_read = remaining.min(buf.len());
            match sock.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => body_read += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => panic!("read request body failed: {error}"),
            }
        }
        MockHttpRequest {
            method,
            target,
            headers,
        }
    }

    fn mock_query_param<'a>(target: &'a str, name: &str) -> Option<&'a str> {
        let query = target.split_once('?')?.1;
        query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == name).then_some(v)
        })
    }

    fn render_list_multipart_uploads_xml(key: &str, upload_ids: &[String]) -> String {
        let mut xml = String::from("<ListMultipartUploadsResult><IsTruncated>false</IsTruncated>");
        for id in upload_ids {
            xml.push_str(&format!(
                "<Upload><Key>{key}</Key><UploadId>{id}</UploadId></Upload>"
            ));
        }
        xml.push_str("</ListMultipartUploadsResult>");
        xml
    }

    #[test]
    fn test_s3_request_write_retries_interrupted_and_tracks_sent_state() {
        use std::collections::VecDeque;

        enum WriteStep {
            Interrupted,
            Partial(usize),
            Zero,
            Err(std::io::ErrorKind),
        }

        struct ScriptedWriter {
            write_steps: VecDeque<WriteStep>,
            flush_steps: VecDeque<std::io::Result<()>>,
            written: Vec<u8>,
            flushed: usize,
        }

        impl Write for ScriptedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                match self.write_steps.pop_front() {
                    Some(WriteStep::Interrupted) => {
                        Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "eintr"))
                    }
                    Some(WriteStep::Partial(max_bytes)) => {
                        let n = buf.len().min(max_bytes);
                        self.written.extend_from_slice(&buf[..n]);
                        Ok(n)
                    }
                    Some(WriteStep::Zero) => Ok(0),
                    Some(WriteStep::Err(kind)) => Err(std::io::Error::new(kind, "write failed")),
                    None => {
                        self.written.extend_from_slice(buf);
                        Ok(buf.len())
                    }
                }
            }

            fn flush(&mut self) -> std::io::Result<()> {
                match self.flush_steps.pop_front() {
                    Some(Ok(())) | None => {
                        self.flushed += 1;
                        Ok(())
                    }
                    Some(Err(error)) => Err(error),
                }
            }
        }

        // 1. Interrupted before first byte, mid-head, mid-body, and during flush all retry cleanly.
        let mut ok_writer = ScriptedWriter {
            write_steps: VecDeque::from([
                WriteStep::Interrupted,
                WriteStep::Partial(4),
                WriteStep::Interrupted,
                WriteStep::Partial(64),
                WriteStep::Interrupted,
                WriteStep::Partial(2),
                WriteStep::Interrupted,
            ]),
            flush_steps: VecDeque::from([
                Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "eintr")),
                Ok(()),
            ]),
            written: Vec::new(),
            flushed: 0,
        };
        write_request_bytes_tracking_sent(&mut ok_writer, b"POST /tdb/k HTTP/1.1\r\n\r\n", b"body")
            .expect("Interrupted errors must be retried like Write::write_all");
        assert_eq!(ok_writer.written, b"POST /tdb/k HTTP/1.1\r\n\r\nbody");
        assert_eq!(ok_writer.flushed, 1);

        // 2. Interrupted followed by a real error before any byte is written stays BeforeSend.
        let mut before_writer = ScriptedWriter {
            write_steps: VecDeque::from([
                WriteStep::Interrupted,
                WriteStep::Err(std::io::ErrorKind::BrokenPipe),
            ]),
            flush_steps: VecDeque::new(),
            written: Vec::new(),
            flushed: 0,
        };
        let before_err = write_request_bytes_tracking_sent(&mut before_writer, b"HEAD", b"")
            .expect_err("BrokenPipe must fail");
        assert!(
            matches!(before_err, RequestFailure::BeforeSend(_)),
            "expected BeforeSend before any byte was written, got {before_err:?}"
        );

        // 3. Partial write followed by Interrupted then BrokenPipe is AfterSend.
        let mut after_writer = ScriptedWriter {
            write_steps: VecDeque::from([
                WriteStep::Partial(2),
                WriteStep::Interrupted,
                WriteStep::Err(std::io::ErrorKind::BrokenPipe),
            ]),
            flush_steps: VecDeque::new(),
            written: Vec::new(),
            flushed: 0,
        };
        let after_err = write_request_bytes_tracking_sent(&mut after_writer, b"HEAD", b"")
            .expect_err("BrokenPipe after partial write must fail");
        assert!(
            matches!(after_err, RequestFailure::AfterSend(_)),
            "expected AfterSend after bytes were written, got {after_err:?}"
        );

        // 4. WriteZero before and after sending preserves BeforeSend vs AfterSend.
        let mut zero_before = ScriptedWriter {
            write_steps: VecDeque::from([WriteStep::Zero]),
            flush_steps: VecDeque::new(),
            written: Vec::new(),
            flushed: 0,
        };
        assert!(matches!(
            write_request_bytes_tracking_sent(&mut zero_before, b"HEAD", b"").unwrap_err(),
            RequestFailure::BeforeSend(_)
        ));
        let mut zero_after = ScriptedWriter {
            write_steps: VecDeque::from([WriteStep::Partial(1), WriteStep::Zero]),
            flush_steps: VecDeque::new(),
            written: Vec::new(),
            flushed: 0,
        };
        assert!(matches!(
            write_request_bytes_tracking_sent(&mut zero_after, b"HEAD", b"").unwrap_err(),
            RequestFailure::AfterSend(_)
        ));
    }

    #[test]
    fn test_s3_multipart_failed_create_never_aborts_unknown_uploads() {
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let active_uploads = Arc::new(Mutex::new(vec![
            "writer-id".to_string(),
            "preexisting-later".to_string(),
        ]));
        let seen_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let done = Arc::new(AtomicBool::new(false));
        let active_srv = Arc::clone(&active_uploads);
        let targets_srv = Arc::clone(&seen_targets);
        let done_srv = Arc::clone(&done);

        // The explicit paginated list call verifies continuation signing. The multipart create
        // itself must not require that permission: it is accepted but its response is lost, and
        // because no upload ID is recorded, no list-discovered ID is deleted. The mock server
        // stays alive for the whole client call and genuinely mutates `active_uploads` on any
        // extra POST create or DELETE abort so cleanup/retry regressions fail the assertion.
        let srv = std::thread::spawn(move || {
            let signing_store = S3ObjectStore::new(S3HttpConfig {
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: port,
                bucket: "tdb".into(),
                region: "us-east-1".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                session_token: None,
                timeout_secs: 1,
                use_tls: false,
                tls_config: None,
            });
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut request_no = 0usize;
            let mut orphan_seq = 0usize;
            while !done_srv.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let req = read_mock_http_request(&mut sock);
                targets_srv.lock().unwrap().push(req.target.clone());

                match request_no {
                    0 => {
                        assert_eq!(req.method, "GET");
                        assert!(req.target.contains("prefix=segments%2Fambiguous.tseg&uploads="));
                        let body = "<ListMultipartUploadsResult><IsTruncated>true</IsTruncated><NextKeyMarker>segments/ambiguous.tseg</NextKeyMarker><NextUploadIdMarker>writer-id</NextUploadIdMarker><Upload><Key>segments/ambiguous.tseg</Key><UploadId>writer-id</UploadId></Upload></ListMultipartUploadsResult>";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    1 => {
                        assert_eq!(req.method, "GET");
                        assert!(req.target.contains(
                            "?key-marker=segments%2Fambiguous.tseg&prefix=segments%2Fambiguous.tseg&upload-id-marker=writer-id&uploads="
                        ));
                        let query = req.target.split_once('?').unwrap().1;
                        let amz_date = req.headers.get("x-amz-date").unwrap();
                        let authorization = req.headers.get("authorization").unwrap();
                        let (expected, _) = signing_store.sign_sigv4(
                            "GET",
                            "/tdb",
                            query,
                            &[],
                            amz_date,
                            &amz_date[..8],
                        );
                        assert_eq!(authorization, &expected, "continuation query must verify under SigV4");
                        let body = "<ListMultipartUploadsResult><IsTruncated>false</IsTruncated><Upload><Key>segments/ambiguous.tseg</Key><UploadId>preexisting-later</UploadId></Upload></ListMultipartUploadsResult>";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    _ if req.method == "POST" && req.target.ends_with("?uploads=") => {
                        assert!(req.target.ends_with("/tdb/segments/ambiguous.tseg?uploads="));
                        orphan_seq += 1;
                        active_srv
                            .lock()
                            .unwrap()
                            .push(format!("orphan-{orphan_seq}"));
                        // Simulate S3 accepting the create and dropping the response.
                    }
                    _ if req.method == "GET" && req.target.contains("uploads=") => {
                        let current = active_srv.lock().unwrap().clone();
                        let body = render_list_multipart_uploads_xml(
                            "segments/ambiguous.tseg",
                            &current,
                        );
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    _ if req.method == "DELETE" => {
                        let removed = if let Some(upload_id) =
                            mock_query_param(&req.target, "uploadId")
                        {
                            let mut active = active_srv.lock().unwrap();
                            let before = active.len();
                            active.retain(|id| id != upload_id);
                            active.len() != before
                        } else {
                            false
                        };
                        let status_line = if removed {
                            "204 No Content"
                        } else {
                            "404 Not Found"
                        };
                        let response = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    _ => {
                        let response =
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        sock.write_all(response).unwrap();
                    }
                }
                request_no += 1;
            }
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });

        assert_eq!(
            store
                .list_multipart_upload_ids_for_key("/segments/ambiguous.tseg")
                .unwrap(),
            vec!["writer-id", "preexisting-later"]
        );
        assert!(store
            .put_multipart_with_part_size("/segments/ambiguous.tseg", b"part", 1)
            .is_err());
        done.store(true, Ordering::SeqCst);
        srv.join().unwrap();

        let targets = seen_targets.lock().unwrap();
        assert_eq!(targets.len(), 3);
        assert!(targets.iter().all(|target| !target.contains("prefix=%2Fsegments")));
        assert!(targets.iter().all(|target| !target.contains("uploadId=")));
        assert_eq!(
            active_uploads.lock().unwrap().as_slice(),
            &["writer-id", "preexisting-later", "orphan-1"],
            "ambiguous cleanup must leave all unknown uploads for lifecycle cleanup"
        );
    }

    #[test]
    fn test_multipart_key_lock_is_shared_across_store_instances() {
        use std::net::TcpListener;
        use std::sync::{mpsc, Condvar};
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let done = Arc::new(AtomicBool::new(false));
        let release_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let tdb_in_flight = Arc::new(AtomicUsize::new(0));
        let tdb_max_concurrent = Arc::new(AtomicUsize::new(0));
        let tdb_create_seq = Arc::new(AtomicUsize::new(0));
        let other_create_seq = Arc::new(AtomicUsize::new(0));
        let (first_part_tx, first_part_rx) = mpsc::channel::<()>();
        let (second_create_tx, second_create_rx) = mpsc::channel::<()>();

        let done_srv = Arc::clone(&done);
        let release_srv = Arc::clone(&release_gate);
        let events_srv = Arc::clone(&events);
        let tdb_in_flight_srv = Arc::clone(&tdb_in_flight);
        let tdb_max_srv = Arc::clone(&tdb_max_concurrent);
        let tdb_seq_srv = Arc::clone(&tdb_create_seq);
        let other_seq_srv = Arc::clone(&other_create_seq);
        let first_part_tx = Arc::new(Mutex::new(Some(first_part_tx)));
        let second_create_tx = Arc::new(Mutex::new(Some(second_create_tx)));

        let srv = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut handlers = Vec::new();
            while !done_srv.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let release_h = Arc::clone(&release_srv);
                let events_h = Arc::clone(&events_srv);
                let in_flight_h = Arc::clone(&tdb_in_flight_srv);
                let max_h = Arc::clone(&tdb_max_srv);
                let tdb_seq_h = Arc::clone(&tdb_seq_srv);
                let other_seq_h = Arc::clone(&other_seq_srv);
                let first_part_h = Arc::clone(&first_part_tx);
                let second_create_h = Arc::clone(&second_create_tx);

                handlers.push(std::thread::spawn(move || {
                    let req = read_mock_http_request(&mut sock);
                    if req.target.starts_with("/tdb/segments/shared.tseg") {
                        if req.method == "POST" && req.target.ends_with("?uploads=") {
                            let seq = tdb_seq_h.fetch_add(1, Ordering::SeqCst) + 1;
                            let upload_id = format!("tdb-{seq}");
                            let active = in_flight_h.fetch_add(1, Ordering::SeqCst) + 1;
                            max_h.fetch_max(active, Ordering::SeqCst);
                            events_h.lock().unwrap().push(format!("create:{upload_id}"));
                            if seq == 2
                                && let Some(tx) = second_create_h.lock().unwrap().take()
                            {
                                let _ = tx.send(());
                            }
                            let body = format!(
                                "<InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
                            );
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        } else if req.method == "PUT" {
                            let upload_id = mock_query_param(&req.target, "uploadId")
                                .unwrap_or("unknown")
                                .to_string();
                            events_h.lock().unwrap().push(format!("part:{upload_id}"));
                            if upload_id == "tdb-1" {
                                if let Some(tx) = first_part_h.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                let (lock, cvar) = &*release_h;
                                let mut released = lock.lock().unwrap();
                                let wait_deadline = Instant::now() + Duration::from_secs(5);
                                while !*released {
                                    let rem =
                                        wait_deadline.saturating_duration_since(Instant::now());
                                    assert!(
                                        !rem.is_zero(),
                                        "timed out waiting to release first upload"
                                    );
                                    let (guard, _) = cvar.wait_timeout(released, rem).unwrap();
                                    released = guard;
                                }
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nETag: etag-{upload_id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        } else if req.method == "POST" && req.target.contains("uploadId=") {
                            let upload_id = mock_query_param(&req.target, "uploadId")
                                .unwrap_or("unknown")
                                .to_string();
                            events_h
                                .lock()
                                .unwrap()
                                .push(format!("complete:{upload_id}"));
                            in_flight_h.fetch_sub(1, Ordering::SeqCst);
                            sock.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .unwrap();
                        } else {
                            panic!("unexpected request for tdb: {} {}", req.method, req.target);
                        }
                    } else if req.target.starts_with("/tdb-other/segments/shared.tseg") {
                        if req.method == "POST" && req.target.ends_with("?uploads=") {
                            let seq = other_seq_h.fetch_add(1, Ordering::SeqCst) + 1;
                            let upload_id = format!("other-{seq}");
                            events_h.lock().unwrap().push(format!("create:{upload_id}"));
                            let body = format!(
                                "<InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
                            );
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        } else if req.method == "PUT" {
                            let upload_id = mock_query_param(&req.target, "uploadId")
                                .unwrap_or("unknown")
                                .to_string();
                            events_h.lock().unwrap().push(format!("part:{upload_id}"));
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nETag: etag-{upload_id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        } else if req.method == "POST" && req.target.contains("uploadId=") {
                            let upload_id = mock_query_param(&req.target, "uploadId")
                                .unwrap_or("unknown")
                                .to_string();
                            events_h
                                .lock()
                                .unwrap()
                                .push(format!("complete:{upload_id}"));
                            sock.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .unwrap();
                        } else {
                            panic!(
                                "unexpected request for tdb-other: {} {}",
                                req.method, req.target
                            );
                        }
                    } else {
                        panic!("unexpected target: {} {}", req.method, req.target);
                    }
                }));
            }
            for h in handlers {
                h.join().unwrap();
            }
        });

        let cfg = S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        };
        let mut other_bucket_cfg = cfg.clone();
        other_bucket_cfg.bucket = "tdb-other".into();
        let first = S3ObjectStore::new(cfg.clone());
        let second = S3ObjectStore::new(cfg);
        let other = S3ObjectStore::new(other_bucket_cfg);

        // Start a real multipart upload on `first` and wait until it is mid-flight in PUT.
        let first_worker = std::thread::spawn(move || {
            first
                .put_multipart_with_part_size("segments/shared.tseg", b"a", 1)
                .unwrap();
        });
        first_part_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first upload must reach PUT part 1");

        // The same key in another bucket must complete without waiting on `first`'s lock.
        other
            .put_multipart_with_part_size("segments/shared.tseg", b"b", 1)
            .expect("multipart upload to a different bucket must not block on tdb's key lock");

        // A second store instance targeting the same endpoint, bucket, and key must wait until
        // `first` completes its multipart upload.
        let second_worker = std::thread::spawn(move || {
            second
                .put_multipart_with_part_size("segments/shared.tseg", b"c", 1)
                .unwrap();
        });
        assert!(
            second_create_rx
                .recv_timeout(Duration::from_millis(60))
                .is_err(),
            "a second S3ObjectStore instance must not start CreateMultipartUpload while the first upload for the same key is still in flight"
        );

        {
            let (lock, cvar) = &*release_gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        second_create_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second store instance should start after the first upload completes");
        first_worker.join().unwrap();
        second_worker.join().unwrap();
        done.store(true, Ordering::SeqCst);
        srv.join().unwrap();

        assert_eq!(tdb_max_concurrent.load(Ordering::SeqCst), 1);
        let log = events.lock().unwrap();
        let tdb_events: Vec<&str> = log
            .iter()
            .filter(|e| e.contains(":tdb-"))
            .map(String::as_str)
            .collect();
        assert_eq!(
            tdb_events.as_slice(),
            &[
                "create:tdb-1",
                "part:tdb-1",
                "complete:tdb-1",
                "create:tdb-2",
                "part:tdb-2",
                "complete:tdb-2",
            ]
        );
        let other_complete = log
            .iter()
            .position(|e| e == "complete:other-1")
            .expect("other-bucket upload must complete");
        let first_complete = log
            .iter()
            .position(|e| e == "complete:tdb-1")
            .expect("first tdb upload must complete");
        assert!(
            other_complete < first_complete,
            "different-bucket upload must complete while first tdb upload is still held: {log:?}"
        );
    }

    #[test]
    fn test_s3_multipart_create_failure_does_not_retry() {
        use std::net::TcpListener;
        use std::time::Instant;

        for non_retry_status in [500u16, 502u16, 504u16] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let create_requests = Arc::new(AtomicUsize::new(0));
            let list_requests = Arc::new(AtomicUsize::new(0));
            let other_requests = Arc::new(AtomicUsize::new(0));
            let done = Arc::new(AtomicBool::new(false));
            let create_srv = Arc::clone(&create_requests);
            let list_srv = Arc::clone(&list_requests);
            let other_srv = Arc::clone(&other_requests);
            let done_srv = Arc::clone(&done);

            // Keep the listener alive across multiple requests until `put_multipart_with_part_size`
            // returns, so any retry attempt is accepted and increments `create_requests`.
            let srv = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(30);
                while !done_srv.load(Ordering::SeqCst) && Instant::now() < deadline {
                    match listener.accept() {
                        Ok((mut sock, _)) => {
                            let req = read_mock_http_request(&mut sock);
                            if req.method == "POST" && req.target.ends_with("?uploads=") {
                                create_srv.fetch_add(1, Ordering::SeqCst);
                            } else if req.method == "GET" {
                                list_srv.fetch_add(1, Ordering::SeqCst);
                            } else {
                                other_srv.fetch_add(1, Ordering::SeqCst);
                            }
                            let response = format!(
                                "HTTP/1.1 {non_retry_status} Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("accept failed: {error}"),
                    }
                }
            });

            let store = S3ObjectStore::new(S3HttpConfig {
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: port,
                bucket: "tdb".into(),
                region: "us-east-1".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                session_token: None,
                timeout_secs: 10,
                use_tls: false,
                tls_config: None,
            });
            let err = store
                .put_multipart_with_part_size("segments/no-snapshot.tseg", b"part", 1)
                .expect_err("ambiguous 5xx CreateMultipartUpload must fail");
            done.store(true, Ordering::SeqCst);
            srv.join().unwrap();

            assert!(
                err.to_string().contains(&format!("HTTP {non_retry_status}")),
                "expected HTTP {non_retry_status} error, got {err}"
            );
            assert_eq!(
                create_requests.load(Ordering::SeqCst),
                1,
                "CreateMultipartUpload must not retry HTTP {non_retry_status}"
            );
            assert_eq!(list_requests.load(Ordering::SeqCst), 0);
            assert_eq!(other_requests.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn test_s3_multipart_create_retries_only_safe_statuses() {
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::time::{Duration, Instant};

        for retry_status in [429u16, 503u16] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let create_count = Arc::new(AtomicUsize::new(0));
            let uploads_created = Arc::new(AtomicUsize::new(0));
            let create_count_srv = Arc::clone(&create_count);
            let uploads_created_srv = Arc::clone(&uploads_created);
            let srv = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(30);
                let mut request_no = 0;
                while request_no < 4 && Instant::now() < deadline {
                    let (mut sock, _) = match listener.accept() {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("accept failed: {error}"),
                    };
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut buf).unwrap();
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let first_line = String::from_utf8_lossy(&raw)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let method = first_line.split_whitespace().next().unwrap_or("");
                    match request_no {
                        0 => {
                            assert_eq!(method, "POST");
                            create_count_srv.fetch_add(1, Ordering::SeqCst);
                            let response = format!(
                                "HTTP/1.1 {retry_status} Retry\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        }
                        1 => {
                            assert_eq!(method, "POST");
                            create_count_srv.fetch_add(1, Ordering::SeqCst);
                            uploads_created_srv.fetch_add(1, Ordering::SeqCst);
                            let body = "<InitiateMultipartUploadResult><UploadId>retry-id</UploadId></InitiateMultipartUploadResult>";
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            sock.write_all(response.as_bytes()).unwrap();
                        }
                        2 => {
                            assert_eq!(method, "PUT");
                            sock.write_all(
                                b"HTTP/1.1 200 OK\r\nETag: retry-etag\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .unwrap();
                        }
                        3 => {
                            assert_eq!(method, "POST");
                            sock.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .unwrap();
                        }
                        _ => unreachable!(),
                    }
                    request_no += 1;
                }
                assert_eq!(request_no, 4, "safe create retry must complete one upload");
            });

            let store = S3ObjectStore::new(S3HttpConfig {
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: port,
                bucket: "tdb".into(),
                region: "us-east-1".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                session_token: None,
                timeout_secs: 10,
                use_tls: false,
                tls_config: None,
            });
            store
                .put_multipart_with_part_size("segments/retry.tseg", b"p", 1)
                .unwrap();
            srv.join().unwrap();
            assert_eq!(create_count.load(Ordering::SeqCst), 2);
            assert_eq!(uploads_created.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn test_s3_multipart_create_does_not_require_list_permission() {
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            // Generous: the loop ends as soon as the expected requests are served, and a short
            // deadline makes the mock server exit before a loaded test runner's client connects.
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut request_no = 0;
            while request_no < 3 && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&raw)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let mut fields = first_line.split_whitespace();
                let method = fields.next().unwrap_or("");
                let target = fields.next().unwrap_or("");
                match request_no {
                    0 => {
                        assert_eq!(method, "POST");
                        assert!(target.ends_with("/tdb/segments/no-list.tseg?uploads="));
                        let body = "<InitiateMultipartUploadResult><UploadId>known-id</UploadId></InitiateMultipartUploadResult>";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    1 => {
                        assert_eq!(method, "PUT");
                        assert!(target.contains("partNumber=1&uploadId=known-id"));
                        sock.write_all(
                            b"HTTP/1.1 200 OK\r\nETag: etag\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    }
                    2 => {
                        assert_eq!(method, "POST");
                        assert!(target.contains("uploadId=known-id"));
                        sock.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    }
                    _ => unreachable!(),
                }
                request_no += 1;
            }
            assert_eq!(request_no, 3, "multipart create must work without a list request");
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });
        store
            // One byte at part size 1 is exactly one part: create, one PUT, complete.
            .put_multipart_with_part_size("segments/no-list.tseg", b"p", 1)
            .unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn test_s3_multipart_empty_upload_id_is_left_for_lifecycle() {
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let active_uploads = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let done = Arc::new(AtomicBool::new(false));
        let active_srv = Arc::clone(&active_uploads);
        let targets_srv = Arc::clone(&seen_targets);
        let done_srv = Arc::clone(&done);

        let srv = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut create_seq = 0usize;
            while !done_srv.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let req = read_mock_http_request(&mut sock);
                targets_srv.lock().unwrap().push(req.target.clone());
                if req.method == "POST" && req.target.ends_with("?uploads=") {
                    assert!(req.target.ends_with("/tdb/segments/empty-id.tseg?uploads="));
                    create_seq += 1;
                    let orphan_id = if create_seq == 1 {
                        "orphan-empty".to_string()
                    } else {
                        format!("orphan-empty-{create_seq}")
                    };
                    active_srv.lock().unwrap().push(orphan_id);
                    let body = "<InitiateMultipartUploadResult><UploadId>   </UploadId></InitiateMultipartUploadResult>";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(response.as_bytes()).unwrap();
                } else if req.method == "GET" && req.target.contains("uploads=") {
                    let current = active_srv.lock().unwrap().clone();
                    let body = render_list_multipart_uploads_xml(
                        "segments/empty-id.tseg",
                        &current,
                    );
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(response.as_bytes()).unwrap();
                } else if req.method == "DELETE" {
                    let removed =
                        if let Some(upload_id) = mock_query_param(&req.target, "uploadId") {
                            let mut active = active_srv.lock().unwrap();
                            let before = active.len();
                            active.retain(|id| id != upload_id);
                            active.len() != before
                        } else {
                            false
                        };
                    let status_line = if removed {
                        "204 No Content"
                    } else {
                        "404 Not Found"
                    };
                    let response = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    sock.write_all(response.as_bytes()).unwrap();
                } else {
                    let response =
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    sock.write_all(response).unwrap();
                }
            }
            assert_eq!(
                create_seq, 1,
                "exactly one create request may use an empty UploadId"
            );
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });

        assert!(store
            .put_multipart_with_part_size("segments/empty-id.tseg", b"part", 1)
            .is_err());
        done.store(true, Ordering::SeqCst);
        srv.join().unwrap();
        assert_eq!(active_uploads.lock().unwrap().as_slice(), &["orphan-empty"]);
        let targets = seen_targets.lock().unwrap();
        assert_eq!(targets.len(), 1, "empty UploadId must not issue a part request");
        assert!(targets[0].ends_with("/tdb/segments/empty-id.tseg?uploads="));
    }

    #[test]
    fn test_s3_multipart_known_upload_id_is_aborted_directly() {
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let active_uploads = Arc::new(Mutex::new(vec!["other-writer-id".to_string()]));
        let done = Arc::new(AtomicBool::new(false));
        let active_srv = Arc::clone(&active_uploads);
        let done_srv = Arc::clone(&done);

        let srv = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut request_no = 0usize;
            while !done_srv.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let req = read_mock_http_request(&mut sock);
                match (req.method.as_str(), req.target.as_str()) {
                    ("POST", target) if target.ends_with("/tdb/segments/known.tseg?uploads=") => {
                        active_srv.lock().unwrap().push("known-id".into());
                        let body = "<InitiateMultipartUploadResult><UploadId>known-id</UploadId></InitiateMultipartUploadResult>";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    ("PUT", target) if target.contains("partNumber=1&uploadId=known-id") => {
                        // Missing ETag forces abort of this writer's upload ID.
                        sock.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    }
                    ("DELETE", target) => {
                        let removed = if let Some(upload_id) = mock_query_param(target, "uploadId")
                        {
                            let mut active = active_srv.lock().unwrap();
                            let before = active.len();
                            active.retain(|id| id != upload_id);
                            active.len() != before
                        } else {
                            false
                        };
                        let status_line = if removed {
                            "204 No Content"
                        } else {
                            "404 Not Found"
                        };
                        let response = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    }
                    _ => panic!("unexpected request: {} {}", req.method, req.target),
                }
                request_no += 1;
            }
            assert_eq!(
                request_no, 3,
                "the returned upload ID must be aborted on part failure"
            );
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });
        assert!(store
            .put_multipart_with_part_size("/segments/known.tseg", b"part", 1)
            .is_err());
        done.store(true, Ordering::SeqCst);
        srv.join().unwrap();
        assert_eq!(
            active_uploads.lock().unwrap().as_slice(),
            &["other-writer-id"],
            "abort must remove only this writer's upload ID and keep other writers' uploads intact"
        );
    }

    #[test]
    fn test_s3_abort_logs_and_reports_non_success_status() {
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut request_no = 0;
            while request_no < 1 && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&raw)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                assert!(first_line.starts_with("DELETE "));
                assert!(first_line.contains("uploadId=known-id"));
                sock.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                request_no += 1;
            }
            assert_eq!(request_no, 1);
        });

        let store = S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });
        let error = store
            .abort_known_multipart_upload("segments/status.tseg", "known-id")
            .expect_err("a non-success abort response must be reported");
        assert!(error.to_string().contains("HTTP 400"));
        srv.join().unwrap();
    }

    #[test]
    fn test_coalesced_multi_range_parallel_8_disjoint_order_stats_and_fail_fast() {
        struct InstrumentedRangeStore {
            inner: InMemoryObjectStore,
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
            calls: AtomicUsize,
            fail_offset: Option<u64>,
            delay: Duration,
        }

        impl ObjectStore for InstrumentedRangeStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                self.inner.put(key, data)
            }
            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                self.inner.put_if_none_match(key, data)
            }
            fn get(&self, key: &str) -> Result<Vec<u8>> {
                self.inner.get(key)
            }
            fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = self
                    .max_in_flight
                    .fetch_max(cur, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    std::thread::sleep(self.delay);
                }
                let res = if self.fail_offset == Some(start) {
                    Err(DbError::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        format!("injected failure at offset {start}"),
                    )))
                } else {
                    self.inner.get_range(key, start, end_inclusive)
                };
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                res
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

        assert_eq!(DEFAULT_COALESCE_MAX_GAP_BYTES, 128 * 1024);
        assert_eq!(MAX_PARALLEL_COALESCE_WORKERS, 3);

        // 8 disjoint clusters separated by 256 KiB (> 128 KiB gap) so we get 8 independent plans!
        let stride = 256 * 1024usize;
        let payload: Vec<u8> = (0..(stride * 8 + 4096))
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let store = InstrumentedRangeStore {
            inner: InMemoryObjectStore::new(),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            fail_offset: None,
            delay: Duration::from_millis(8),
        };
        store.put("seg/parallel8.tseg", &payload).unwrap();

        // Scrambled order across all 8 disjoint clusters + a zero-length range + an overlapping subrange.
        let scrambled = [6usize, 1, 7, 0, 4, 2, 5, 3];
        let mut ranges: Vec<ByteRange> = scrambled
            .iter()
            .enumerate()
            .map(|(k, &c)| ByteRange::new((c * stride + 64) as u64, 512 + (k as u64) * 37))
            .collect();
        ranges.push(ByteRange::new(128, 0)); // zero-length edge case
        ranges.push(ByteRange::new((3 * stride + 100) as u64, 96)); // overlaps cluster 3

        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                "seg/parallel8.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();

        assert_eq!(chunks.len(), ranges.len());
        assert_eq!(stats.original_range_requests, ranges.len());
        assert_eq!(stats.coalesced_get_calls, 8);
        assert_eq!(store.calls.load(Ordering::SeqCst), 8);
        assert_eq!(
            stats.requested_bytes,
            ranges.iter().map(|r| r.len).sum::<u64>()
        );
        // Cluster 3's extra range is wholly inside cluster 3's span, so fetched_bytes equals sum of the 8 cluster spans.
        let expected_fetched: u64 = ranges[..8].iter().map(|r| r.len).sum();
        assert_eq!(stats.fetched_bytes, expected_fetched);
        let max_conc = store.max_in_flight.load(Ordering::SeqCst);
        assert!(
            (2..=MAX_PARALLEL_COALESCE_WORKERS).contains(&max_conc),
            "expected bounded parallel concurrency in 2..={MAX_PARALLEL_COALESCE_WORKERS}, got {max_conc}"
        );
        for (i, r) in ranges.iter().enumerate() {
            let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
            assert_eq!(chunks[i].as_slice(), expected, "parallel range index {i} mismatch");
        }

        // Verify fail-fast error propagation when one of the 8 disjoint range fetches fails.
        let failing_offset = (2 * stride + 64) as u64;
        let failing_store = InstrumentedRangeStore {
            inner: InMemoryObjectStore::new(),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            fail_offset: Some(failing_offset),
            delay: Duration::from_millis(2),
        };
        failing_store.put("seg/parallel8.tseg", &payload).unwrap();
        let err = failing_store
            .get_ranges_coalesced_with_stats(
                "seg/parallel8.tseg",
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .expect_err("expected error propagation from failing range");
        assert!(
            err.to_string().contains(&format!("offset {failing_offset}")),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn test_hedge_config_env_parsing_and_disable_flag() {
        let def = HedgeConfig::from_env_with(|_| None);
        assert!(def.enabled);
        assert_eq!(def.min_delay_ms, 180);
        assert_eq!(def.max_delay_ms, 1_500);
        assert_eq!(def.max_hedge_ratio_pct, 15);

        let disabled = HedgeConfig::from_env_with(|k| match k {
            "TRAJECTDB_DISABLE_HEDGE" => Some("1".into()),
            "TRAJECTDB_HEDGE_MIN_MS" => Some("90".into()),
            "TRAJECTDB_HEDGE_MAX_MS" => Some("750".into()),
            _ => None,
        });
        assert!(!disabled.enabled);
        assert_eq!(disabled.min_delay_ms, 90);
        assert_eq!(disabled.max_delay_ms, 750);
    }

    #[test]
    fn test_s3_multipart_same_key_lock_serializes_concurrent_operations() {
        use std::net::TcpListener;
        use std::sync::{mpsc, Condvar};
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let done = Arc::new(AtomicBool::new(false));
        let release_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let create_seq = Arc::new(AtomicUsize::new(0));
        let (first_part_tx, first_part_rx) = mpsc::channel::<()>();
        let (second_create_tx, second_create_rx) = mpsc::channel::<()>();

        let done_srv = Arc::clone(&done);
        let release_srv = Arc::clone(&release_gate);
        let events_srv = Arc::clone(&events);
        let in_flight_srv = Arc::clone(&in_flight);
        let max_srv = Arc::clone(&max_concurrent);
        let seq_srv = Arc::clone(&create_seq);
        let first_part_tx = Arc::new(Mutex::new(Some(first_part_tx)));
        let second_create_tx = Arc::new(Mutex::new(Some(second_create_tx)));

        // Accept connections concurrently so only the client's same-key lock can serialize the two
        // real `put_multipart_with_part_size` calls.
        let srv = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut handlers = Vec::new();
            while !done_srv.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (mut sock, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept failed: {error}"),
                };
                let release_h = Arc::clone(&release_srv);
                let events_h = Arc::clone(&events_srv);
                let in_flight_h = Arc::clone(&in_flight_srv);
                let max_h = Arc::clone(&max_srv);
                let seq_h = Arc::clone(&seq_srv);
                let first_part_h = Arc::clone(&first_part_tx);
                let second_create_h = Arc::clone(&second_create_tx);

                handlers.push(std::thread::spawn(move || {
                    let req = read_mock_http_request(&mut sock);
                    assert!(
                        req.target.starts_with("/tdb/segments/race.tseg"),
                        "unexpected target: {}",
                        req.target
                    );
                    if req.method == "POST" && req.target.ends_with("?uploads=") {
                        let seq = seq_h.fetch_add(1, Ordering::SeqCst) + 1;
                        let upload_id = format!("u{seq}");
                        let active = in_flight_h.fetch_add(1, Ordering::SeqCst) + 1;
                        max_h.fetch_max(active, Ordering::SeqCst);
                        events_h.lock().unwrap().push(format!("create:{upload_id}"));
                        if seq == 2
                            && let Some(tx) = second_create_h.lock().unwrap().take()
                        {
                            let _ = tx.send(());
                        }
                        let body = format!(
                            "<InitiateMultipartUploadResult><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
                        );
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    } else if req.method == "PUT" {
                        let upload_id = mock_query_param(&req.target, "uploadId")
                            .unwrap_or("unknown")
                            .to_string();
                        events_h.lock().unwrap().push(format!("part:{upload_id}"));
                        if upload_id == "u1" {
                            if let Some(tx) = first_part_h.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            let (lock, cvar) = &*release_h;
                            let mut released = lock.lock().unwrap();
                            let wait_deadline = Instant::now() + Duration::from_secs(5);
                            while !*released {
                                let rem = wait_deadline.saturating_duration_since(Instant::now());
                                assert!(!rem.is_zero(), "timed out waiting to release u1");
                                let (guard, _) = cvar.wait_timeout(released, rem).unwrap();
                                released = guard;
                            }
                        }
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nETag: etag-{upload_id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        sock.write_all(response.as_bytes()).unwrap();
                    } else if req.method == "POST" && req.target.contains("uploadId=") {
                        let upload_id = mock_query_param(&req.target, "uploadId")
                            .unwrap_or("unknown")
                            .to_string();
                        events_h
                            .lock()
                            .unwrap()
                            .push(format!("complete:{upload_id}"));
                        in_flight_h.fetch_sub(1, Ordering::SeqCst);
                        sock.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    } else {
                        panic!("unexpected request: {} {}", req.method, req.target);
                    }
                }));
            }
            for h in handlers {
                h.join().unwrap();
            }
        });

        let store = Arc::new(S3ObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 5,
            use_tls: false,
            tls_config: None,
        }));

        let store1 = Arc::clone(&store);
        let worker1 = std::thread::spawn(move || {
            store1
                .put_multipart_with_part_size("segments/race.tseg", b"p", 1)
                .unwrap();
        });
        first_part_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first put_multipart must reach PUT part 1");

        // Second upload uses a leading slash to verify canonical key locking across both forms.
        let store2 = Arc::clone(&store);
        let worker2 = std::thread::spawn(move || {
            store2
                .put_multipart_with_part_size("/segments/race.tseg", b"q", 1)
                .unwrap();
        });
        assert!(
            second_create_rx
                .recv_timeout(Duration::from_millis(60))
                .is_err(),
            "a concurrent same-key put_multipart must wait before sending CreateMultipartUpload"
        );

        {
            let (lock, cvar) = &*release_gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        second_create_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("waiting put_multipart should proceed after the active upload completes");
        worker1.join().unwrap();
        worker2.join().unwrap();
        done.store(true, Ordering::SeqCst);
        srv.join().unwrap();

        assert_eq!(max_concurrent.load(Ordering::SeqCst), 1);
        assert_eq!(
            events.lock().unwrap().as_slice(),
            &[
                "create:u1",
                "part:u1",
                "complete:u1",
                "create:u2",
                "part:u2",
                "complete:u2",
            ]
        );
    }

    #[test]
    fn test_hedge_tracker_p95_clamping_and_15pct_budget_cap() {
        let tracker = HedgeTracker::new(HedgeConfig::new(100, 1_000, 15));

        // Cold start (< 8 samples) returns `min_delay_ms`.
        for _ in 0..7 {
            tracker.record_latency(Duration::from_millis(500));
        }
        assert_eq!(tracker.hedge_delay(), Duration::from_millis(100));

        // After 20 samples (19 at 300ms, 1 at 400ms), P95 = 300ms (within [100, 1000]).
        let t2 = HedgeTracker::new(HedgeConfig::new(100, 1_000, 15));
        for _ in 0..19 {
            t2.record_latency(Duration::from_millis(300));
        }
        t2.record_latency(Duration::from_millis(400));
        assert_eq!(t2.hedge_delay(), Duration::from_millis(300));
        assert_eq!(t2.stats().p95_us, 300_000);

        // Clamp low (below min_delay_ms) and high (above max_delay_ms).
        let t_low = HedgeTracker::new(HedgeConfig::new(180, 1_500, 15));
        for _ in 0..20 {
            t_low.record_latency(Duration::from_millis(25));
        }
        assert_eq!(t_low.hedge_delay(), Duration::from_millis(180));

        let t_high = HedgeTracker::new(HedgeConfig::new(180, 1_500, 15));
        for _ in 0..20 {
            t_high.record_latency(Duration::from_millis(4_000));
        }
        assert_eq!(t_high.hedge_delay(), Duration::from_millis(1_500));

        // Single quiet straggler (`total_inflight = 1`): 1st hedge ALWAYS granted, 2nd denied!
        let req1 = tracker.enter_request();
        let h1 = tracker
            .try_acquire_hedge_budget()
            .expect("single straggler must always receive a hedge permit");
        assert!(
            tracker.try_acquire_hedge_budget().is_none(),
            "2nd hedge on 1 in-flight request must be denied"
        );
        assert_eq!(tracker.inflight_counts(), (1, 1));
        drop(h1);
        assert_eq!(tracker.inflight_counts(), (1, 0));
        drop(req1);

        // 100-request burst: strict <= 15% concurrency cap (15 permits granted, 16th denied)!
        let mut req_guards = Vec::with_capacity(100);
        for _ in 0..100 {
            req_guards.push(tracker.enter_request());
        }
        let mut hedge_guards = Vec::new();
        for _ in 0..25 {
            if let Some(g) = tracker.try_acquire_hedge_budget() {
                hedge_guards.push(g);
            }
        }
        assert_eq!(
            hedge_guards.len(),
            15,
            "100-request burst must cap concurrent hedges at exactly 15% (15)"
        );
        assert_eq!(tracker.inflight_counts(), (100, 15));
        // Dropping 1 permit frees exactly 1 slot.
        hedge_guards.pop();
        assert!(tracker.try_acquire_hedge_budget().is_some());
        drop(hedge_guards);
        drop(req_guards);
        assert_eq!(tracker.inflight_counts(), (0, 0));

        // Disabled tracker never grants hedge permits.
        let disabled = HedgeTracker::new(HedgeConfig::disabled());
        let _r = disabled.enter_request();
        assert!(disabled.try_acquire_hedge_budget().is_none());
    }

    #[test]
    fn test_s3_http_stalled_and_slow_drip_socket_respects_single_bounded_deadline() {
        use std::net::TcpListener;

        // Part 1: Stalled listener accepts TCP connections and never replies.
        let stalled_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        stalled_listener.set_nonblocking(true).unwrap();
        let stalled_port = stalled_listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop_srv = Arc::clone(&stop);
        let accepted_srv = Arc::clone(&accepted);
        let stalled_srv = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match stalled_listener.accept() {
                    Ok((sock, _)) => {
                        accepted_srv.fetch_add(1, Ordering::AcqRel);
                        held.push(sock);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });

        let store = S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: stalled_port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });

        let started = Instant::now();
        let err = store
            .put("segments/stalled.tseg", b"hello-stalled-s3")
            .expect_err("stalled S3 listener must fail with timeout");
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Release);
        stalled_srv.join().unwrap();

        assert!(
            is_s3_timeout_error(&err),
            "expected timeout error from stalled socket, got: {err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(800) && elapsed < Duration::from_millis(2_500),
            "1s timeout must complete in ~1s without 5s floor or 3x retry multiplication, elapsed={elapsed:?}"
        );
        assert_eq!(
            accepted.load(Ordering::Acquire),
            1,
            "timed-out request must not retry and multiply latency"
        );

        // Part 2: Slow-drip listener trickles 1 byte every 250ms; total deadline must still fire.
        let drip_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        drip_listener.set_nonblocking(true).unwrap();
        let drip_port = drip_listener.local_addr().unwrap().port();
        let drip_stop = Arc::new(AtomicBool::new(false));
        let drip_stop_srv = Arc::clone(&drip_stop);
        let drip_srv = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !drip_stop_srv.load(Ordering::Acquire) {
                match drip_listener.accept() {
                    Ok((mut sock, _)) => {
                        let flag = Arc::clone(&drip_stop_srv);
                        workers.push(std::thread::spawn(move || {
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                            let mut req_buf = [0u8; 4096];
                            let _ = sock.read(&mut req_buf);
                            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                            if sock.write_all(head).is_err() {
                                return;
                            }
                            let _ = sock.flush();
                            for _ in 0..40 {
                                if flag.load(Ordering::Acquire) {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(250));
                                if sock.write_all(b"x").is_err() {
                                    break;
                                }
                                let _ = sock.flush();
                            }
                        }));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let drip_store = S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: drip_port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: 1,
            use_tls: false,
            tls_config: None,
        });

        let drip_started = Instant::now();
        let drip_err = drip_store
            .get("segments/drip.tseg")
            .expect_err("slow-drip response must hit overall wall-clock deadline");
        let drip_elapsed = drip_started.elapsed();
        drip_stop.store(true, Ordering::Release);
        drip_srv.join().unwrap();

        assert!(
            is_s3_timeout_error(&drip_err),
            "expected timeout error from slow-drip socket, got: {drip_err:?}"
        );
        assert!(
            drip_elapsed < Duration::from_millis(2_500),
            "slow-drip response must not stretch past 1s deadline, elapsed={drip_elapsed:?}"
        );
    }

    #[test]
    fn test_s3_http_active_streaming_and_complete_multipart_succeed_past_stall_timeout() {
        use std::net::TcpListener;

        // With default transfer timeout (30s) and default stall timeout (3s):
        // 1. An active streaming GET taking >3.3s at >= 64 KiB/s (~290 KiB/s) must SUCCEED.
        // 2. A multipart upload whose CompleteMultipartUpload takes >3.2s must SUCCEED.
        // 3. A slow-drip GET (1 byte / 250ms, well below 64 KiB/s) with timeout_secs=30 must still
        //    abort in < 5s (at the 3s stall window).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let chunk_size = 16 * 1024usize;
        let chunk_count = 64usize; // 1 MiB streamed at 16 KiB / 55ms (~290 KiB/s) over ~3.5s
        let expected_stream: Vec<u8> = (0..(chunk_size * chunk_count))
            .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
            .collect();
        let expected_srv = expected_stream.clone();

        let srv = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let flag = Arc::clone(&stop_srv);
                        let payload = expected_srv.clone();
                        workers.push(std::thread::spawn(move || {
                            let req = read_mock_http_request(&mut sock);
                            if req.method == "GET" && req.target.ends_with("/segments/large-stream.tseg") {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                if sock.write_all(head.as_bytes()).is_err() {
                                    return;
                                }
                                let _ = sock.flush();
                                for chunk in payload.chunks(chunk_size) {
                                    if flag.load(Ordering::Acquire) {
                                        return;
                                    }
                                    if sock.write_all(chunk).is_err() {
                                        return;
                                    }
                                    let _ = sock.flush();
                                    std::thread::sleep(Duration::from_millis(55));
                                }
                            } else if req.method == "GET" && req.target.ends_with("/segments/slow-drip-30s.tseg") {
                                let head = b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n";
                                if sock.write_all(head).is_err() {
                                    return;
                                }
                                let _ = sock.flush();
                                for _ in 0..40 {
                                    if flag.load(Ordering::Acquire) {
                                        return;
                                    }
                                    std::thread::sleep(Duration::from_millis(250));
                                    if sock.write_all(b"z").is_err() {
                                        return;
                                    }
                                    let _ = sock.flush();
                                }
                            } else if req.method == "POST" && req.target.ends_with("?uploads=") {
                                let body = "<InitiateMultipartUploadResult><UploadId>slow-complete-id</UploadId></InitiateMultipartUploadResult>";
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            } else if req.method == "PUT" && req.target.contains("partNumber=") {
                                let resp = b"HTTP/1.1 200 OK\r\nETag: \"part-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = sock.write_all(resp);
                            } else if req.method == "POST" && req.target.contains("uploadId=slow-complete-id") {
                                // Simulate AWS S3 server-side multipart assembly taking >3s.
                                std::thread::sleep(Duration::from_millis(3_300));
                                let body = "<CompleteMultipartUploadResult><ETag>\"done\"</ETag></CompleteMultipartUploadResult>";
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
                        }));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let store = S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: port,
            bucket: "tdb".into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            timeout_secs: DEFAULT_S3_HTTP_TIMEOUT_SECS,
            use_tls: false,
            tls_config: None,
        });

        // 1. Active streaming GET (>3.3s, >= 64 KiB/s) succeeds.
        let get_started = Instant::now();
        let got = store
            .get("segments/large-stream.tseg")
            .expect("active streaming S3 GET taking >3s must succeed");
        let get_elapsed = get_started.elapsed();
        assert_eq!(got, expected_stream);
        assert!(
            get_elapsed >= Duration::from_secs(DEFAULT_S3_STALL_TIMEOUT_SECS),
            "streaming GET test must span beyond stall timeout ({DEFAULT_S3_STALL_TIMEOUT_SECS}s), elapsed={get_elapsed:?}"
        );

        // 2. CompleteMultipartUpload (>3.2s server assembly) succeeds.
        let mp_started = Instant::now();
        store
            .put_multipart_with_part_size("segments/large-put.tseg", b"part1-part2", 6)
            .expect("CompleteMultipartUpload taking >3s must succeed under 30s transfer timeout");
        let mp_elapsed = mp_started.elapsed();
        assert!(
            mp_elapsed >= Duration::from_secs(DEFAULT_S3_STALL_TIMEOUT_SECS),
            "CompleteMultipartUpload test must span beyond stall timeout, elapsed={mp_elapsed:?}"
        );

        // 3. Slow-drip GET with timeout_secs=30 still aborts at the 3s stall window (< 5s).
        let drip_started = Instant::now();
        let drip_err = store
            .get("segments/slow-drip-30s.tseg")
            .expect_err("slow-drip stream below 64 KiB/s must abort at stall timeout");
        let drip_elapsed = drip_started.elapsed();
        assert!(
            is_s3_timeout_error(&drip_err),
            "expected timeout error from slow-drip stream, got: {drip_err:?}"
        );
        assert!(
            drip_elapsed < Duration::from_secs(5),
            "slow-drip stream with timeout_secs=30 must still abort in < 5s, elapsed={drip_elapsed:?}"
        );

        stop.store(true, Ordering::Release);
        srv.join().unwrap();
    }
}
