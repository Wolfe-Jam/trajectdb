//! Pure-Rust HNSW (Hierarchical Navigable Small World) Vector Index with SQ8 Scalar Quantization,
//! Cosine/L2/Dot metrics, persistence (`.thnsw`), and a deterministic zero-API semantic sketch embedder.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};

use crate::codec::compress::CompressionProfile;
use crate::codec::lz4;
use crate::codec::tensor::{decode_f32_tensor_lossless, encode_f32_tensor_lossless, MAX_TENSOR_ELEMS};
use crate::codec::varint;
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{Rng64, SpanId, TraceId};
use crate::storage::fulltext::for_each_token;

const THNSW_MAGIC: &[u8; 4] = b"THNS";
const THNSW_V3_MAGIC: &[u8; 4] = b"THN3";
const THNSW_V3_FLAG_EXACT_VECTORS: u8 = 0x01;
pub const DEFAULT_SKETCH_DIM: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DistanceMetric {
    Cosine = 0,
    L2 = 1,
    Dot = 2,
}

#[derive(Debug, Clone)]
pub struct VectorHit {
    pub node_id: u32,
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub raw_trace_id: Option<String>,
    pub raw_span_id: Option<String>,
    pub distance: f32,
    pub similarity: f32,
}

impl VectorHit {
    pub fn display_trace_id(&self) -> String {
        self.raw_trace_id
            .clone()
            .unwrap_or_else(|| self.trace_id.to_hex())
    }

    pub fn display_span_id(&self) -> String {
        self.raw_span_id
            .clone()
            .unwrap_or_else(|| self.span_id.to_hex())
    }
}

/// SQ8 scalar-quantized vector (4x memory reduction vs f32).
#[derive(Debug, Clone)]
struct Sq8Vec {
    min: f32,
    scale: f32,
    codes: Vec<u8>,
}

/// **RaBitQ 1-Bit Randomized Binary Vector Quantization (Gao & Long, SIGMOD 2024)**:
/// Applies an exact orthogonal **Randomized Walsh-Hadamard Rotation (`D · H · x`)** to eliminate
/// axis-alignment & sparsity skew, then quantizes each rotated coordinate to 1 sign bit packed into
/// `ceil(dim / 64)` `u64` words (**32× smaller than f32** — 128-dim vector = 16 bytes!).
/// Enables 2-instruction hardware `XOR + POPCNT` candidate pruning before exact SIMD SQ8 rerank.
#[derive(Debug, Clone)]
struct RaBitQCode {
    bits: Vec<u64>,
}

/// Two-round orthogonal Randomized Walsh-Hadamard Rotation (`H · D2 · H · D1 · x`, `O(d log d)`):
/// Two independent Rademacher sign diagonals eliminate sparse 2-term / 4-term cancellation
/// while preserving exact inner products & L2 norms!
fn rabitq_hadamard_rotate(v: &[f32]) -> Vec<f32> {
    let n = v.len();
    let pow2 = n.next_power_of_two();
    let mut buf = vec![0.0f32; pow2];
    buf[..n].copy_from_slice(v);

    for seed in [0x9e37_79b9_7f4a_7c15u64, 0xd1b5_4a32_d192_ed03u64] {
        for (i, slot) in buf.iter_mut().enumerate() {
            let mut z = (i as u64).wrapping_add(seed);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            if (z >> 63) != 0 {
                *slot = -*slot;
            }
        }
        let mut h = 1usize;
        while h < pow2 {
            let step = h << 1;
            let mut i = 0usize;
            while i < pow2 {
                for j in i..i + h {
                    let a = buf[j];
                    let b = buf[j + h];
                    buf[j] = a + b;
                    buf[j + h] = a - b;
                }
                i += step;
            }
            h = step;
        }
    }
    buf
}

impl RaBitQCode {
    fn encode(v: &[f32]) -> Self {
        let rotated = rabitq_hadamard_rotate(v);
        let words = rotated.len().div_ceil(64).max(1);
        let mut bits = vec![0u64; words];
        for (i, &x) in rotated.iter().enumerate() {
            // Balanced tie-breaking on exact 0.0 avoids all-1 bias on sparse/zero vectors
            if x > 0.0 || (x == 0.0 && (i & 1) == 0) {
                bits[i / 64] |= 1u64 << (i & 63);
            }
        }
        Self { bits }
    }

    /// Exact RaBitQ / Charikar angular cosine distance estimator via hardware `XOR + POPCNT`:
    /// `est_cos = cos(pi * hamming / rotated_dim)` -> `dist = 1 - est_cos`.
    #[inline(always)]
    fn approx_cosine_dist(&self, other: &RaBitQCode, dim: usize) -> f32 {
        let rdim = dim.next_power_of_two().max(1);
        let ham = crate::query::simd::simd_rabitq_hamming_u64(&self.bits, &other.bits);
        let est_cos = (std::f32::consts::PI * (ham as f32) / (rdim as f32)).cos();
        1.0 - est_cos
    }
}

impl Sq8Vec {
    fn encode(v: &[f32]) -> Self {
        let mut min = f32::INFINITY;
        let mut max = f32::NEG_INFINITY;
        for &x in v {
            if x < min {
                min = x;
            }
            if x > max {
                max = x;
            }
        }
        let span = max - min;
        let scale = if span > 1e-12 { span / 255.0 } else { 1.0 };
        let codes = v
            .iter()
            .map(|&x| (((x - min) / scale).round().clamp(0.0, 255.0)) as u8)
            .collect();
        Self { min, scale, codes }
    }

    fn decode(&self) -> Vec<f32> {
        self.codes
            .iter()
            .map(|&c| self.min + (c as f32) * self.scale)
            .collect()
    }
}

#[derive(Debug, Clone)]
struct HnswNode {
    trace_id: TraceId,
    span_id: SpanId,
    vector: Sq8Vec,
    rabitq: RaBitQCode,
    /// True when the stored vector has zero (or non-finite) L2 norm, so its cosine distance is undefined.
    is_zero_norm: bool,
    /// neighbors[layer] = list of neighbor node_ids
    neighbors: Vec<Vec<u32>>,
}

#[derive(Clone, Copy)]
struct OrdF32(f32);

impl PartialEq for OrdF32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}
impl Eq for OrdF32 {}
impl PartialOrd for OrdF32 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for OrdF32 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Candidate {
    dist: OrdF32,
    id: u32,
}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap by default
        self.dist.cmp(&other.dist).then_with(|| self.id.cmp(&other.id))
    }
}
impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MinCandidate {
    dist: OrdF32,
    id: u32,
}

impl Ord for MinCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap (reversed)
        other.dist.cmp(&self.dist).then_with(|| other.id.cmp(&self.id))
    }
}
impl PartialOrd for MinCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug)]
struct ExactStatsCache {
    elems: AtomicUsize,
    compressed_bytes: AtomicU64,
}

impl ExactStatsCache {
    fn new(elems: usize, compressed_bytes: u64) -> Self {
        Self {
            elems: AtomicUsize::new(elems),
            compressed_bytes: AtomicU64::new(compressed_bytes),
        }
    }

    fn get(&self, expected_elems: usize) -> Option<u64> {
        if self.elems.load(AtomicOrdering::Acquire) == expected_elems {
            let b = self.compressed_bytes.load(AtomicOrdering::Acquire);
            if b > 0 || expected_elems == 0 {
                return Some(b);
            }
        }
        None
    }

    fn set(&self, elems: usize, compressed_bytes: u64) {
        self.compressed_bytes
            .store(compressed_bytes, AtomicOrdering::Release);
        self.elems.store(elems, AtomicOrdering::Release);
    }
}

impl Clone for ExactStatsCache {
    fn clone(&self) -> Self {
        Self::new(
            self.elems.load(AtomicOrdering::Acquire),
            self.compressed_bytes.load(AtomicOrdering::Acquire),
        )
    }
}

/// Arena-allocated HNSW vector index with SQ8 + 1-bit RaBitQ search codes and
/// bit-exact lossless full-precision `f32` vector storage (`TV01` persistence).
#[derive(Debug, Clone)]
pub struct HnswIndex {
    dim: usize,
    metric: DistanceMetric,
    m: usize,
    m_max0: usize,
    ef_construction: usize,
    ef_search: usize,
    level_mult: f64,
    entry_point: Option<u32>,
    max_level: usize,
    nodes: Vec<HnswNode>,
    lookup: HashMap<(TraceId, SpanId), u32>,
    deleted_nodes: HashSet<u32>,
    rng: Rng64,
    compression_profile: CompressionProfile,
    /// First node index covered by `exact_vectors` (`0` for fresh indexes; `n` for legacy v1/v2 loads).
    exact_start_node: usize,
    /// Contiguous full-precision `f32` vectors (`(nodes.len() - exact_start_node) * dim` elements).
    exact_vectors: Vec<f32>,
    /// Cached compressed byte count for `exact_vectors` (`TV01` frame length).
    exact_stats_cache: ExactStatsCache,
}

impl HnswIndex {
    pub fn new(dim: usize, metric: DistanceMetric) -> Self {
        let m = 16usize;
        Self {
            dim: dim.max(1),
            metric,
            m,
            m_max0: m * 2,
            ef_construction: 64,
            ef_search: 48,
            level_mult: 1.0 / (m as f64).ln(),
            entry_point: None,
            max_level: 0,
            nodes: Vec::new(),
            lookup: HashMap::new(),
            deleted_nodes: HashSet::new(),
            rng: Rng64::from_seed(0x7472_616A_6563_7464),
            compression_profile: CompressionProfile::Balanced,
            exact_start_node: 0,
            exact_vectors: Vec::new(),
            exact_stats_cache: ExactStatsCache::new(0, 0),
        }
    }

    pub fn set_compression_profile(&mut self, profile: CompressionProfile) {
        if self.compression_profile != profile {
            self.compression_profile = profile;
            self.exact_stats_cache.set(0, 0);
        }
    }

    pub fn compression_profile(&self) -> CompressionProfile {
        self.compression_profile
    }

    pub fn len(&self) -> usize {
        self.nodes.len().saturating_sub(self.deleted_nodes.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// O(1) logical tombstone removal of `(trace_id, span_id)` from HNSW search results
    /// while preserving graph traversal connectivity. Compacted out automatically on `save()`.
    pub fn remove(&mut self, trace_id: TraceId, span_id: SpanId) -> bool {
        let Some(id) = self.lookup.remove(&(trace_id, span_id)) else {
            return false;
        };
        let idx = id as usize;
        if idx >= self.exact_start_node && idx < self.nodes.len() {
            let rel = idx - self.exact_start_node;
            if let Some(start) = rel.checked_mul(self.dim)
                && let Some(end) = start.checked_add(self.dim)
                && end <= self.exact_vectors.len()
            {
                self.exact_vectors[start..end].fill(0.0);
                self.exact_stats_cache.set(0, 0);
            }
        }
        self.deleted_nodes.insert(id)
    }

    /// Logical tombstone removal of every node belonging to any trace in `traces`.
    pub fn remove_traces(&mut self, traces: &HashSet<TraceId>) -> usize {
        if traces.is_empty() || self.lookup.is_empty() {
            return 0;
        }
        let matching: Vec<(TraceId, SpanId)> = self
            .lookup
            .keys()
            .filter(|(tid, _)| traces.contains(tid))
            .copied()
            .collect();
        let mut removed = 0usize;
        for (tid, sid) in matching {
            if self.remove(tid, sid) {
                removed += 1;
            }
        }
        removed
    }

    /// Returns `true` if a live (non-deleted) node exists for `(trace_id, span_id)`.
    pub fn contains(&self, trace_id: TraceId, span_id: SpanId) -> bool {
        self.lookup.contains_key(&(trace_id, span_id))
    }

    #[inline]
    fn is_excluded_from_search(&self, id: u32) -> bool {
        self.deleted_nodes.contains(&id)
            || (self.metric == DistanceMetric::Cosine && self.nodes[id as usize].is_zero_norm)
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    pub fn live_ids(&self) -> impl Iterator<Item = (TraceId, SpanId)> + '_ {
        self.lookup.keys().copied()
    }

    /// Retrieve the bit-exact full-precision `f32` vector for `node_id` if stored.
    /// Returns `None` for legacy v1/v2 `.thnsw` nodes that predate `TV01` lossless persistence.
    pub fn get_exact_vector(&self, node_id: u32) -> Option<&[f32]> {
        let idx = node_id as usize;
        if idx < self.exact_start_node || idx >= self.nodes.len() {
            return None;
        }
        let rel = idx - self.exact_start_node;
        let start = rel.checked_mul(self.dim)?;
        let end = start.checked_add(self.dim)?;
        self.exact_vectors.get(start..end)
    }

    /// Retrieve the bit-exact full-precision `f32` vector for `(trace_id, span_id)` if stored.
    pub fn get_exact_vector_for_span(&self, trace_id: TraceId, span_id: SpanId) -> Option<&[f32]> {
        let &id = self.lookup.get(&(trace_id, span_id))?;
        self.get_exact_vector(id)
    }

    /// Return `(raw_bytes, compressed_bytes)` for bit-exact `TV01` lossless vector storage.
    pub fn lossless_vector_stats(&self) -> (u64, u64) {
        let elems = self.exact_vectors.len();
        if elems == 0 {
            return (0, 0);
        }
        let raw_bytes = (elems as u64).saturating_mul(4);
        if let Some(cached) = self.exact_stats_cache.get(elems) {
            return (raw_bytes, cached);
        }
        let comp_bytes = if elems <= MAX_TENSOR_ELEMS {
            let profile = if elems > 4_000_000 {
                CompressionProfile::Fast
            } else {
                self.compression_profile
            };
            encode_f32_tensor_lossless(&self.exact_vectors, profile).len() as u64
        } else {
            raw_bytes
        };
        self.exact_stats_cache.set(elems, comp_bytes);
        (raw_bytes, comp_bytes)
    }

    /// Insert a vector for `(trace_id, span_id)`. Preserves exact `f32` bits when `raw_vec.len() == dim`
    /// while building fast SQ8 + RaBitQ search codes.
    pub fn insert(&mut self, trace_id: TraceId, span_id: SpanId, raw_vec: &[f32]) -> u32 {
        if let Some(&existing) = self.lookup.get(&(trace_id, span_id)) {
            return existing;
        }
        let vec = adapt_to_dim(raw_vec, self.dim, self.metric == DistanceMetric::Cosine);
        let id = self.nodes.len() as u32;

        // Draw level from exponential distribution
        let u = self.rng.next_f64().clamp(1e-9, 1.0 - 1e-9);
        let level = ((-u.ln()) * self.level_mult).floor() as usize;
        let level = level.min(12);

        let is_zero_norm = vec_is_zero_norm(&vec);
        self.nodes.push(HnswNode {
            trace_id,
            span_id,
            vector: Sq8Vec::encode(&vec),
            rabitq: RaBitQCode::encode(&vec),
            is_zero_norm,
            neighbors: vec![Vec::new(); level + 1],
        });
        if raw_vec.len() == self.dim {
            self.exact_vectors.extend_from_slice(raw_vec);
        } else {
            let mut adapted = vec![0.0f32; self.dim];
            for (i, &val) in raw_vec.iter().enumerate() {
                if val.is_finite() {
                    adapted[i % self.dim] += val;
                }
            }
            self.exact_vectors.extend_from_slice(&adapted);
        }
        self.exact_stats_cache.set(0, 0);
        self.lookup.insert((trace_id, span_id), id);

        let Some(mut curr_ep) = self.entry_point else {
            self.entry_point = Some(id);
            self.max_level = level;
            return id;
        };

        let mut curr_dist = self.dist_to_node(&vec, curr_ep);

        // Phase 1: Greedy descent from top layer to level + 1
        for lc in (level + 1..=self.max_level).rev() {
            let mut changed = true;
            while changed {
                changed = false;
                let nbrs = &self.nodes[curr_ep as usize].neighbors[lc];
                for &nbr in nbrs {
                    let d = self.dist_to_node(&vec, nbr);
                    if d < curr_dist {
                        curr_dist = d;
                        curr_ep = nbr;
                        changed = true;
                    }
                }
            }
        }

        // Phase 2: Bidirectional connection on layers min(level, max_level)..=0
        let top_connect = level.min(self.max_level);
        for lc in (0..=top_connect).rev() {
            let candidates = self.search_layer(&vec, curr_ep, self.ef_construction, lc, false);
            let m_limit = if lc == 0 { self.m_max0 } else { self.m };
            // Prefer live neighbors so newly inserted / re-embedded vectors stay connected to
            // live regions instead of wasting edge budget on tombstoned nodes.
            let mut selected: Vec<u32> = candidates
                .iter()
                .filter(|c| c.id != id && !self.deleted_nodes.contains(&c.id))
                .take(m_limit)
                .map(|c| c.id)
                .collect();
            if selected.is_empty() {
                selected = candidates
                    .iter()
                    .filter(|c| c.id != id)
                    .take(m_limit)
                    .map(|c| c.id)
                    .collect();
            }

            if let Some(first) = candidates.first() {
                curr_ep = first.id;
            }

            self.nodes[id as usize].neighbors[lc] = selected.clone();

            for &nbr in &selected {
                if !self.nodes[nbr as usize].neighbors[lc].contains(&id) {
                    self.nodes[nbr as usize].neighbors[lc].push(id);
                }
                if self.nodes[nbr as usize].neighbors[lc].len() > m_limit {
                    self.prune_neighbors(nbr, lc, m_limit);
                }
            }
        }

        if level > self.max_level {
            self.max_level = level;
            self.entry_point = Some(id);
        }
        id
    }

    /// Retrieve top-k approximate nearest neighbors using **RaBitQ 1-bit hardware POPCNT
    /// upper-layer descent & beam pre-filter (SIGMOD 2024)** followed by exact SIMD SQ8 reranking.
    pub fn search(&self, query_raw: &[f32], k: usize) -> Vec<VectorHit> {
        let Some(mut curr_ep) = self.entry_point else {
            return Vec::new();
        };
        let live_len = self.len();
        let k = k.min(10_000).min(live_len);
        if k == 0 {
            return Vec::new();
        }
        let query = adapt_to_dim(query_raw, self.dim, self.metric == DistanceMetric::Cosine);
        if self.metric == DistanceMetric::Cosine && vec_is_zero_norm(&query) {
            return Vec::new();
        }
        let q_rabitq = (self.metric == DistanceMetric::Cosine && self.dim >= 32)
            .then(|| RaBitQCode::encode(&query));

        // 2-Stage SIGMOD 2024 RaBitQ 1-Bit Hardware `POPCNT` Full-Candidate Shortlist + SIMD SQ8 Rerank!
        // For graphs up to 32,768 nodes, all 1-bit RaBitQ codes fit inside L2 cache (~512 KiB);
        // integer `XOR + POPCNT` scans every node in microseconds (immune to HNSW isolated-outlier
        // in-degree drop!) then reranks the top `rerank_k` shortlist with exact AVX2/NEON SQ8!
        if let Some(ref qr) = q_rabitq
            && self.nodes.len() <= 32_768
        {
            return self.search_rabitq_full_scan(&query, qr, k, live_len);
        }

        // Exact scan for small graphs where RaBitQ is not active (e.g. low-dimensional
        // explicit embedding partitions or non-cosine metrics): guarantees 100% recall
        // and exact full-precision distances even after many updates or deletions.
        if q_rabitq.is_none() && self.nodes.len() <= 32_768 {
            return self.search_linear_full_scan(&query, k);
        }

        let mut curr_dist = self.dist_to_node(&query, curr_ep);

        for lc in (1..=self.max_level).rev() {
            let mut changed = true;
            while changed {
                changed = false;
                for &nbr in &self.nodes[curr_ep as usize].neighbors[lc] {
                    // RaBitQ 2-instruction fast reject on upper greedy descent when graph is large
                    if let Some(ref qr) = q_rabitq
                        && self.nodes.len() > 512
                    {
                        let approx = qr.approx_cosine_dist(&self.nodes[nbr as usize].rabitq, self.dim);
                        if approx > curr_dist + 0.45 {
                            continue;
                        }
                    }
                    let d = self.dist_to_node(&query, nbr);
                    if d < curr_dist {
                        curr_dist = d;
                        curr_ep = nbr;
                        changed = true;
                    }
                }
            }
        }

        let ef = self.ef_search.max(k * 2);
        let results = if let Some(ref qr) = q_rabitq
            && self.nodes.len() > 512
        {
            self.search_layer_rabitq(&query, qr, curr_ep, ef, 0)
        } else {
            self.search_layer(&query, curr_ep, ef, 0, true)
        };
        let mut hits: Vec<VectorHit> = results
            .into_iter()
            .filter(|c| !self.is_excluded_from_search(c.id))
            .take(k)
            .map(|c| self.candidate_to_hit(c))
            .collect();
        // If heavy deletions left the entry component unable to reach `k` live valid nodes,
        // fall back to a fast live-only scan so callers still receive up to `min(k, live_valid)` hits.
        if hits.len() < k && live_len > hits.len() {
            hits = if let Some(ref qr) = q_rabitq {
                self.search_rabitq_full_scan(&query, qr, k, live_len)
            } else {
                self.search_linear_full_scan(&query, k)
            };
        }
        hits
    }

    fn candidate_to_hit(&self, c: Candidate) -> VectorHit {
        let node = &self.nodes[c.id as usize];
        let similarity = match self.metric {
            DistanceMetric::Cosine => (1.0 - c.dist.0).clamp(-1.0, 1.0),
            DistanceMetric::L2 => 1.0 / (1.0 + c.dist.0),
            DistanceMetric::Dot => -c.dist.0,
        };
        VectorHit {
            node_id: c.id,
            trace_id: node.trace_id,
            span_id: node.span_id,
            raw_trace_id: None,
            raw_span_id: None,
            distance: c.dist.0,
            similarity,
        }
    }

    fn search_rabitq_full_scan(
        &self,
        query: &[f32],
        qr: &RaBitQCode,
        k: usize,
        live_len: usize,
    ) -> Vec<VectorHit> {
        let rerank_k = (k.saturating_mul(12)).max(96).min(live_len);
        // Max-heap by (hamming_dist, id) keeps the `rerank_k` SMALLEST Hamming distances
        let mut shortlist: BinaryHeap<(u32, u32)> = BinaryHeap::with_capacity(rerank_k + 1);
        for (idx, node) in self.nodes.iter().enumerate() {
            let id = idx as u32;
            if self.is_excluded_from_search(id) {
                continue;
            }
            let ham = crate::query::simd::simd_rabitq_hamming_u64(&qr.bits, &node.rabitq.bits);
            if shortlist.len() < rerank_k {
                shortlist.push((ham, id));
            } else if let Some(&(worst_ham, _)) = shortlist.peek()
                && ham < worst_ham
            {
                shortlist.pop();
                shortlist.push((ham, id));
            }
        }
        let mut reranked: Vec<Candidate> = shortlist
            .into_iter()
            .map(|(_, id)| Candidate {
                dist: OrdF32(self.exact_dist_to_node(query, id)),
                id,
            })
            .collect();
        reranked.sort_by_key(|c| c.dist);
        reranked
            .into_iter()
            .take(k)
            .map(|c| self.candidate_to_hit(c))
            .collect()
    }

    fn search_linear_full_scan(&self, query: &[f32], k: usize) -> Vec<VectorHit> {
        let mut best: BinaryHeap<Candidate> = BinaryHeap::with_capacity(k.saturating_add(1));
        for idx in 0..self.nodes.len() {
            let id = idx as u32;
            if self.is_excluded_from_search(id) {
                continue;
            }
            let d = self.exact_dist_to_node(query, id);
            if best.len() < k {
                best.push(Candidate { dist: OrdF32(d), id });
            } else if let Some(worst) = best.peek()
                && d < worst.dist.0
            {
                best.pop();
                best.push(Candidate { dist: OrdF32(d), id });
            }
        }
        let mut sorted: Vec<Candidate> = best.into_vec();
        sorted.sort_by_key(|c| c.dist);
        sorted
            .into_iter()
            .map(|c| self.candidate_to_hit(c))
            .collect()
    }

    /// Ultra-fast 1-bit RaBitQ hardware `XOR + POPCNT` beam search + exact SIMD SQ8 rerank.
    /// Excluded (deleted or zero-norm cosine) nodes are traversed for connectivity but never
    /// consume `ef` result slots, preventing clusters of tombstones from starving live hits.
    fn search_layer_rabitq(
        &self,
        query: &[f32],
        q_rabitq: &RaBitQCode,
        ep: u32,
        ef: usize,
        layer: usize,
    ) -> Vec<Candidate> {
        let mut visited: HashSet<u32> =
            HashSet::with_capacity((ef.saturating_mul(2)).min(self.nodes.len()));
        let mut candidates: BinaryHeap<MinCandidate> = BinaryHeap::new();
        let mut results: BinaryHeap<Candidate> = BinaryHeap::new();

        let d0 = self.dist_to_node(query, ep);
        visited.insert(ep);
        candidates.push(MinCandidate { dist: OrdF32(d0), id: ep });
        if !self.is_excluded_from_search(ep) {
            results.push(Candidate { dist: OrdF32(d0), id: ep });
        }

        while let Some(curr) = candidates.pop() {
            let worst = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
            if curr.dist.0 > worst && results.len() >= ef {
                break;
            }
            if layer < self.nodes[curr.id as usize].neighbors.len() {
                for &nbr in &self.nodes[curr.id as usize].neighbors[layer] {
                    if !visited.insert(nbr) {
                        continue;
                    }
                    let worst_now = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
                    if results.len() >= ef {
                        // 2-instruction RaBitQ hardware POPCNT fast-reject before full SQ8 dot!
                        let est =
                            q_rabitq.approx_cosine_dist(&self.nodes[nbr as usize].rabitq, self.dim);
                        if est > worst_now + 0.40 {
                            continue;
                        }
                    }
                    let d = self.dist_to_node(query, nbr);
                    if d < worst_now || results.len() < ef {
                        candidates.push(MinCandidate { dist: OrdF32(d), id: nbr });
                        if !self.is_excluded_from_search(nbr) {
                            results.push(Candidate { dist: OrdF32(d), id: nbr });
                            if results.len() > ef {
                                results.pop();
                            }
                        }
                    }
                }
            }
        }

        let mut sorted: Vec<Candidate> = results.into_vec();
        sorted.sort_by_key(|a| a.dist);
        sorted
    }

    pub fn get_vector(&self, trace_id: TraceId, span_id: SpanId) -> Option<Vec<f32>> {
        let &id = self.lookup.get(&(trace_id, span_id))?;
        if let Some(exact) = self.get_exact_vector(id) {
            Some(exact.to_vec())
        } else {
            Some(self.nodes[id as usize].vector.decode())
        }
    }

    fn search_layer(
        &self,
        query: &[f32],
        ep: u32,
        ef: usize,
        layer: usize,
        skip_excluded: bool,
    ) -> Vec<Candidate> {
        let mut visited: HashSet<u32> = HashSet::with_capacity((ef.saturating_mul(2)).min(self.nodes.len()));
        let mut candidates: BinaryHeap<MinCandidate> = BinaryHeap::new();
        let mut results: BinaryHeap<Candidate> = BinaryHeap::new();

        let d0 = self.dist_to_node(query, ep);
        visited.insert(ep);
        candidates.push(MinCandidate { dist: OrdF32(d0), id: ep });
        if !skip_excluded || !self.is_excluded_from_search(ep) {
            results.push(Candidate { dist: OrdF32(d0), id: ep });
        }

        while let Some(curr) = candidates.pop() {
            let worst = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
            if curr.dist.0 > worst && results.len() >= ef {
                break;
            }
            if layer < self.nodes[curr.id as usize].neighbors.len() {
                for &nbr in &self.nodes[curr.id as usize].neighbors[layer] {
                    if !visited.insert(nbr) {
                        continue;
                    }
                    let d = self.dist_to_node(query, nbr);
                    let worst_now = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
                    if d < worst_now || results.len() < ef {
                        candidates.push(MinCandidate { dist: OrdF32(d), id: nbr });
                        if !skip_excluded || !self.is_excluded_from_search(nbr) {
                            results.push(Candidate { dist: OrdF32(d), id: nbr });
                            if results.len() > ef {
                                results.pop();
                            }
                        }
                    }
                }
            }
        }

        let mut sorted: Vec<Candidate> = results.into_vec();
        sorted.sort_by_key(|a| a.dist);
        sorted
    }

    fn prune_neighbors(&mut self, node_id: u32, layer: usize, max_conn: usize) {
        let base_vec = self.nodes[node_id as usize].vector.decode();
        let mut scored: Vec<(f32, u32)> = self.nodes[node_id as usize].neighbors[layer]
            .iter()
            .map(|&nbr| (self.dist_to_node(&base_vec, nbr), nbr))
            .collect();
        scored.sort_by(|a, b| a.0.total_cmp(&b.0));
        scored.truncate(max_conn);
        self.nodes[node_id as usize].neighbors[layer] = scored.into_iter().map(|(_, id)| id).collect();
    }

    fn dist_to_node(&self, query: &[f32], node_id: u32) -> f32 {
        let target = &self.nodes[node_id as usize].vector;
        distance_sq8(query, target, self.metric)
    }

    fn exact_dist_to_node(&self, query: &[f32], node_id: u32) -> f32 {
        let Some(raw) = self.get_exact_vector(node_id) else {
            return self.dist_to_node(query, node_id);
        };
        match self.metric {
            DistanceMetric::Cosine => {
                let sim = cosine_similarity(query, raw);
                (1.0 - sim).max(0.0)
            }
            DistanceMetric::L2 => {
                let mut sum = 0.0f32;
                for (&a, &b) in query.iter().zip(raw.iter()) {
                    let d = a - b;
                    sum += d * d;
                }
                sum.sqrt()
            }
            DistanceMetric::Dot => {
                let mut dot = 0.0f32;
                for (&a, &b) in query.iter().zip(raw.iter()) {
                    dot += a * b;
                }
                -dot
            }
        }
    }

    /// Serialize HNSW graph to `.thnsw` (v3 `THN3`) bytes in RAM with LZ4 graph + optional
    /// bit-exact `TV01` lossless vector block & CRC32C.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !self.deleted_nodes.is_empty() {
            let mut compacted = HnswIndex::new(self.dim, self.metric);
            compacted.set_compression_profile(self.compression_profile);
            for (idx, node) in self.nodes.iter().enumerate() {
                if self.deleted_nodes.contains(&(idx as u32)) {
                    continue;
                }
                if let Some(exact) = self.get_exact_vector(idx as u32) {
                    compacted.insert(node.trace_id, node.span_id, exact);
                } else {
                    let approx = node.vector.decode();
                    compacted.insert(node.trace_id, node.span_id, &approx);
                }
            }
            return compacted.to_bytes();
        }
        let mut raw = Vec::new();
        varint::encode_u64(self.dim as u64, &mut raw);
        raw.push(self.metric as u8);
        varint::encode_u64(self.max_level as u64, &mut raw);
        match self.entry_point {
            Some(ep) => {
                raw.push(1);
                varint::encode_u64(ep as u64, &mut raw);
            }
            None => raw.push(0),
        }
        varint::encode_u64(self.nodes.len() as u64, &mut raw);
        for node in &self.nodes {
            raw.extend_from_slice(&node.trace_id.0);
            raw.extend_from_slice(&node.span_id.0);
            raw.extend_from_slice(&node.vector.min.to_le_bytes());
            raw.extend_from_slice(&node.vector.scale.to_le_bytes());
            raw.extend_from_slice(&node.vector.codes);
            varint::encode_u64(node.neighbors.len() as u64, &mut raw);
            for layer in &node.neighbors {
                varint::encode_u64(layer.len() as u64, &mut raw);
                for &nbr in layer {
                    varint::encode_u64(nbr as u64, &mut raw);
                }
            }
        }
        let comp = lz4::compress(&raw);
        crate::crypto::aead::zeroize_bytes(&mut raw);
        let comp_len = u32::try_from(comp.len())
            .map_err(|_| DbError::Codec("HNSW graph payload exceeds u32::MAX".into()))?;

        let has_exact = !self.exact_vectors.is_empty()
            && self.exact_vectors.len() <= MAX_TENSOR_ELEMS
            && self.exact_start_node <= self.nodes.len();
        let tv01_block = if has_exact {
            let encoded = encode_f32_tensor_lossless(&self.exact_vectors, self.compression_profile);
            self.exact_stats_cache
                .set(self.exact_vectors.len(), encoded.len() as u64);
            Some(encoded)
        } else {
            None
        };

        let extra_cap = tv01_block.as_ref().map_or(0, |b| 8 + 4 + b.len() + 4);
        let mut out = Vec::with_capacity(4 + 4 + comp.len() + 1 + extra_cap + 4);
        out.extend_from_slice(THNSW_V3_MAGIC);
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&comp);
        if let Some(ref tv01) = tv01_block {
            let tv01_len = u32::try_from(tv01.len())
                .map_err(|_| DbError::Codec("TV01 exact-vector block exceeds u32::MAX".into()))?;
            out.push(THNSW_V3_FLAG_EXACT_VECTORS);
            out.extend_from_slice(&(self.exact_start_node as u64).to_le_bytes());
            out.extend_from_slice(&tv01_len.to_le_bytes());
            out.extend_from_slice(tv01);
            out.extend_from_slice(&crc32c(tv01).to_le_bytes());
        } else {
            out.push(0u8);
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Return `true` when `bytes` is a CRC32C-valid `THNS` or `THN3` vector graph whose
    /// LZ4 frame declares an uncompressed length or carries a compressed payload above the
    /// 256 MiB single-block `lz4::decompress` load limit.
    pub fn graph_over_load_limit(bytes: &[u8]) -> bool {
        const GRAPH_LOAD_LIMIT_BYTES: usize = 256 * 1024 * 1024;
        if bytes.len() < 8 {
            return false;
        }
        let magic = &bytes[0..4];
        let is_v3 = if magic == THNSW_V3_MAGIC {
            true
        } else if magic == THNSW_MAGIC {
            false
        } else {
            return false;
        };
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return false;
        }
        let body = &bytes[4..bytes.len() - 4];
        let comp = if is_v3 {
            if body.len() < 5 {
                return false;
            }
            let comp_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
            let Some(comp_end) = 4usize.checked_add(comp_len) else {
                return false;
            };
            if comp_end >= body.len() {
                return false;
            }
            &body[4..comp_end]
        } else {
            body
        };
        if comp.len() < 5 || !matches!(comp[0], 0 | 1) {
            return false;
        }
        let declared_len = u32::from_le_bytes(comp[1..5].try_into().unwrap()) as usize;
        declared_len > GRAPH_LOAD_LIMIT_BYTES || comp.len() > GRAPH_LOAD_LIMIT_BYTES
    }

    /// Deserialize HNSW graph from `.thnsw` bytes in RAM (supports v3 `THN3` and legacy `THNS`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(DbError::Corruption("truncated .thnsw file".into()));
        }
        let magic = &bytes[0..4];
        let is_v3 = if magic == THNSW_V3_MAGIC {
            true
        } else if magic == THNSW_MAGIC {
            false
        } else {
            return Err(DbError::Corruption("invalid .thnsw magic".into()));
        };
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return Err(DbError::Corruption("CRC32C mismatch in .thnsw".into()));
        }

        let body = &bytes[4..bytes.len() - 4];
        let (mut raw, trailer) = if is_v3 {
            if body.len() < 5 {
                return Err(DbError::Corruption("truncated THN3 header".into()));
            }
            let comp_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
            let comp_end = 4usize
                .checked_add(comp_len)
                .ok_or_else(|| DbError::Corruption("THN3 graph length overflow".into()))?;
            if comp_end >= body.len() {
                return Err(DbError::Corruption("truncated THN3 graph payload".into()));
            }
            let raw = lz4::decompress(&body[4..comp_end])?;
            (raw, Some(&body[comp_end..]))
        } else {
            (lz4::decompress(body)?, None)
        };

        let res = (|| -> Result<Self> {
            let mut pos = 0;
            let dim = varint::decode_u64(&raw, &mut pos)? as usize;
            if dim == 0 || dim > 65_536 {
                return Err(DbError::Corruption(format!("invalid HNSW dim {dim}")));
            }
            let metric = match raw.get(pos).copied().unwrap_or(0) {
                1 => DistanceMetric::L2,
                2 => DistanceMetric::Dot,
                _ => DistanceMetric::Cosine,
            };
            pos += 1;
            let max_level = varint::decode_u64(&raw, &mut pos)? as usize;
            if max_level > 64 {
                return Err(DbError::Corruption(format!(
                    "invalid HNSW max_level {max_level}"
                )));
            }
            let has_ep = raw.get(pos).copied().unwrap_or(0);
            pos += 1;
            let entry_point = if has_ep != 0 {
                Some(varint::decode_u64(&raw, &mut pos)? as u32)
            } else {
                None
            };
            let n = varint::decode_u64(&raw, &mut pos)? as usize;
            if n > 10_000_000 {
                return Err(DbError::Corruption(format!("excessive HNSW node count {n}")));
            }
            if let Some(ep) = entry_point {
                if (ep as usize) >= n {
                    return Err(DbError::Corruption(format!(
                        "HNSW entry_point {ep} out of bounds for {n} nodes"
                    )));
                }
            } else if n > 0 {
                return Err(DbError::Corruption(
                    "HNSW has nodes but missing entry_point".into(),
                ));
            }
            let mut nodes = Vec::with_capacity(n.min(4096));
            let mut lookup = HashMap::with_capacity(n.min(4096));
            for id in 0..n {
                let need = pos
                    .checked_add(32)
                    .and_then(|v| v.checked_add(dim))
                    .ok_or_else(|| DbError::Corruption("HNSW node offset overflow".into()))?;
                if need > raw.len() {
                    return Err(DbError::Corruption("truncated HNSW node".into()));
                }
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&raw[pos..pos + 16]);
                pos += 16;
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&raw[pos..pos + 8]);
                pos += 8;
                let min = f32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let scale = f32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let codes = raw[pos..pos + dim].to_vec();
                pos += dim;
                let layers_len = varint::decode_u64(&raw, &mut pos)? as usize;
                if layers_len == 0 || layers_len > 65 {
                    return Err(DbError::Corruption(format!(
                        "invalid HNSW layers_len {layers_len}"
                    )));
                }
                let mut neighbors = Vec::with_capacity(layers_len);
                for _ in 0..layers_len {
                    let llen = varint::decode_u64(&raw, &mut pos)? as usize;
                    if llen > 4096 {
                        return Err(DbError::Corruption(format!(
                            "excessive HNSW neighbor list {llen}"
                        )));
                    }
                    let mut layer = Vec::with_capacity(llen);
                    for _ in 0..llen {
                        let nbr = varint::decode_u64(&raw, &mut pos)? as u32;
                        if (nbr as usize) >= n {
                            return Err(DbError::Corruption(format!(
                                "HNSW neighbor {nbr} out of bounds for {n} nodes"
                            )));
                        }
                        layer.push(nbr);
                    }
                    neighbors.push(layer);
                }
                let t = TraceId(tid);
                let s = SpanId(sid);
                lookup.insert((t, s), id as u32);
                let sq8 = Sq8Vec { min, scale, codes };
                let decoded_for_flags = sq8.decode();
                let is_zero_norm = vec_is_zero_norm(&decoded_for_flags);
                let rabitq = RaBitQCode::encode(&decoded_for_flags);
                nodes.push(HnswNode {
                    trace_id: t,
                    span_id: s,
                    vector: sq8,
                    rabitq,
                    is_zero_norm,
                    neighbors,
                });
            }

            let (exact_start_node, exact_vectors, exact_comp_bytes) = if let Some(tr) = trailer {
                if tr.is_empty() {
                    return Err(DbError::Corruption("truncated THN3 trailer flags".into()));
                }
                let flags = tr[0];
                if (flags & !THNSW_V3_FLAG_EXACT_VECTORS) != 0 {
                    return Err(DbError::Corruption(format!(
                        "unknown THN3 trailer flags {flags:#04x}"
                    )));
                }
                if (flags & THNSW_V3_FLAG_EXACT_VECTORS) != 0 {
                    if tr.len() < 1 + 8 + 4 + 4 {
                        return Err(DbError::Corruption(
                            "truncated THN3 TV01 exact-vector header".into(),
                        ));
                    }
                    let start_node =
                        u64::from_le_bytes(tr[1..9].try_into().unwrap()) as usize;
                    if start_node > n {
                        return Err(DbError::Corruption(format!(
                            "THN3 exact_start_node {start_node} exceeds node count {n}"
                        )));
                    }
                    let tv01_len =
                        u32::from_le_bytes(tr[9..13].try_into().unwrap()) as usize;
                    let tv01_end = 13usize
                        .checked_add(tv01_len)
                        .ok_or_else(|| DbError::Corruption("THN3 TV01 length overflow".into()))?;
                    if tv01_end + 4 != tr.len() {
                        return Err(DbError::Corruption(
                            "THN3 TV01 block length mismatch".into(),
                        ));
                    }
                    let tv01 = &tr[13..tv01_end];
                    let block_crc =
                        u32::from_le_bytes(tr[tv01_end..tv01_end + 4].try_into().unwrap());
                    if crc32c(tv01) != block_crc {
                        return Err(DbError::Corruption(
                            "THN3 TV01 exact-vector block CRC32C mismatch".into(),
                        ));
                    }
                    let expected_elems = (n - start_node)
                        .checked_mul(dim)
                        .ok_or_else(|| {
                            DbError::Corruption("THN3 exact vector element overflow".into())
                        })?;
                    let decoded = decode_f32_tensor_lossless(tv01, expected_elems)?;
                    if decoded.len() != expected_elems {
                        return Err(DbError::Corruption(format!(
                            "THN3 TV01 decoded {} elements != expected {expected_elems}",
                            decoded.len()
                        )));
                    }
                    (start_node, decoded, tv01.len() as u64)
                } else {
                    (n, Vec::new(), 0u64)
                }
            } else {
                // Legacy v1/v2 THNS file: no exact vectors persisted
                (n, Vec::new(), 0u64)
            };

            let mut idx = HnswIndex::new(dim, metric);
            idx.max_level = max_level;
            idx.entry_point = entry_point;
            idx.nodes = nodes;
            idx.lookup = lookup;
            idx.exact_start_node = exact_start_node;
            idx.exact_vectors = exact_vectors;
            idx.exact_stats_cache = ExactStatsCache::new(idx.exact_vectors.len(), exact_comp_bytes);
            Ok(idx)
        })();
        crate::crypto::aead::zeroize_bytes(&mut raw);
        res
    }

    /// Persist HNSW graph to `.thnsw` (v3 `THN3`) with LZ4 graph + optional bit-exact `TV01`
    /// lossless vector block & CRC32C. 100% backwards-compatible with legacy `THNS` v1/v2 on load.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let out = self.to_bytes()?;
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("thnsw.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&out)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = fs::read(path.as_ref())?;
        Self::from_bytes(&data)
    }
}

/// Deterministic zero-API semantic sketch embedder (signed feature hashing over word unigrams,
/// word bigrams, and character trigrams -> L2-normalized 128-dim vector).
pub fn embed_text_sketch(text: &str, dim: usize) -> Vec<f32> {
    let mut vec = vec![0.0f32; dim.max(1)];
    embed_text_sketch_into(text, &mut vec, &mut String::new());
    vec
}

/// Reuse both buffers when scoring spans outside the in-memory index.
pub(crate) fn embed_text_sketch_into(text: &str, out: &mut [f32], bigram: &mut String) {
    out.fill(0.0);
    bigram.clear();
    for_each_token(text, |tok| {
        accumulate_feature(tok.as_bytes(), 2.0, out);
        for win in tok.as_bytes().windows(3) {
            accumulate_feature(win, 0.5, out);
        }
        if !bigram.is_empty() {
            bigram.push(' ');
            bigram.push_str(tok);
            accumulate_feature(bigram.as_bytes(), 1.5, out);
            bigram.clear();
        }
        bigram.push_str(tok);
    });
    l2_normalize(out);
}

fn accumulate_feature(feat: &[u8], weight: f32, vec: &mut [f32]) {
    let h = blake3::hash(feat);
    let idx1 = (u32::from_le_bytes(h[0..4].try_into().unwrap()) as usize) % vec.len();
    let sign1 = if (h[4] & 1) == 0 { 1.0 } else { -1.0 };
    vec[idx1] += sign1 * weight;

    let idx2 = (u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize) % vec.len();
    let sign2 = if (h[12] & 1) == 0 { 1.0 } else { -1.0 };
    vec[idx2] += sign2 * (weight * 0.5);
}

#[inline]
fn vec_is_zero_norm(v: &[f32]) -> bool {
    let mut norm_sq = 0.0f64;
    for &x in v {
        if !x.is_finite() {
            return true;
        }
        let xf = x as f64;
        norm_sq += xf * xf;
    }
    !norm_sq.is_finite() || norm_sq <= 1e-24
}

pub fn l2_normalize(v: &mut [f32]) {
    let max_abs = v.iter().map(|x| x.abs()).fold(0.0f32, f32::max);
    if !max_abs.is_finite() || max_abs <= 1e-30 {
        return;
    }
    let inv_max = 1.0f64 / (max_abs as f64);
    let mut sum_sq = 0.0f64;
    for &x in v.iter() {
        let s = (x as f64) * inv_max;
        sum_sq += s * s;
    }
    let norm = sum_sq.sqrt() * (max_abs as f64);
    if norm > 1e-12 && norm.is_finite() {
        let inv_norm = 1.0f64 / norm;
        for x in v.iter_mut() {
            *x = ((*x as f64) * inv_norm) as f32;
        }
    }
}

fn adapt_to_dim(raw: &[f32], dim: usize, normalize: bool) -> Vec<f32> {
    let mut out = if raw.len() == dim {
        raw.iter()
            .map(|&v| if v.is_finite() { v } else { 0.0 })
            .collect()
    } else {
        let mut v = vec![0.0f32; dim];
        for (i, &val) in raw.iter().enumerate() {
            if val.is_finite() {
                v[i % dim] += val;
            }
        }
        v
    };
    if normalize {
        l2_normalize(&mut out);
    }
    out
}

fn distance_sq8(a: &[f32], b: &Sq8Vec, metric: DistanceMetric) -> f32 {
    crate::query::simd::simd_sq8_distance(a, &b.codes, b.min, b.scale, metric as u8)
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = (na * nb).sqrt();
    if denom < 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hnsw_semantic_retrieval_and_persistence() {
        let mut hnsw = HnswIndex::new(DEFAULT_SKETCH_DIM, DistanceMetric::Cosine);
        let samples = [
            "HTTP 429 rate limit exceeded calling Anthropic API retry after 30s",
            "Anthropic API returned 429 too many requests rate limit backoff",
            "PostgreSQL connection refused on port 5432 authentication timeout",
            "SQL syntax error near SELECT FROM users missing semicolon",
            "Rust borrow checker error cannot borrow mutable more than once",
        ];
        let mut ids = Vec::new();
        for txt in samples {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let emb = embed_text_sketch(txt, DEFAULT_SKETCH_DIM);
            hnsw.insert(tid, sid, &emb);
            ids.push((tid, sid));
        }

        let q = embed_text_sketch("429 rate limit anthropic api error", DEFAULT_SKETCH_DIM);
        let hits = hnsw.search(&q, 2);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].trace_id == ids[0].0 || hits[0].trace_id == ids[1].0);
        assert!(hits[1].trace_id == ids[0].0 || hits[1].trace_id == ids[1].0);

        let p = std::env::temp_dir().join(format!("thnsw_test_{}.thnsw", SpanId::new_random().to_hex()));
        hnsw.save(&p).unwrap();
        let loaded = HnswIndex::load(&p).unwrap();
        let hits2 = loaded.search(&q, 2);
        assert_eq!(hits2[0].trace_id, hits[0].trace_id);
        let (raw_b, comp_b) = loaded.lossless_vector_stats();
        assert_eq!(raw_b, (samples.len() * DEFAULT_SKETCH_DIM * 4) as u64);
        assert!(comp_b > 0);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn test_hnsw_lossless_exact_vectors_and_legacy_v1_compat() {
        let mut hnsw = HnswIndex::new(64, DistanceMetric::Cosine);
        let mut v0 = vec![0.0f32; 64];
        v0[0] = -0.0f32;
        for (i, slot) in v0.iter_mut().enumerate().skip(1) {
            *slot = ((i as f32) * 0.013_75) - 0.4;
        }
        let n0 = hnsw.insert(TraceId::new_random(), SpanId::new_random(), &v0);
        let p = std::env::temp_dir().join(format!("thnsw_v3_{}.thnsw", SpanId::new_random().to_hex()));
        hnsw.save(&p).unwrap();

        let loaded = HnswIndex::load(&p).unwrap();
        let got = loaded.get_exact_vector(n0).expect("exact vector persisted");
        assert_eq!(got.len(), 64);
        assert_eq!(got[0].to_bits(), (-0.0f32).to_bits());
        for (a, b) in v0.iter().zip(got.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
        let _ = fs::remove_file(&p);

        // Verify legacy THNS v1/v2 file loads cleanly with exact_vectors empty
        let mut raw = Vec::new();
        varint::encode_u64(4, &mut raw);
        raw.push(DistanceMetric::Cosine as u8);
        varint::encode_u64(0, &mut raw);
        raw.push(1);
        varint::encode_u64(0, &mut raw);
        varint::encode_u64(1, &mut raw);
        raw.extend_from_slice(&TraceId::new_random().0);
        raw.extend_from_slice(&SpanId::new_random().0);
        raw.extend_from_slice(&0.0f32.to_le_bytes());
        raw.extend_from_slice(&1.0f32.to_le_bytes());
        raw.extend_from_slice(&[10, 20, 30, 40]);
        varint::encode_u64(1, &mut raw);
        varint::encode_u64(0, &mut raw);
        let comp = lz4::compress(&raw);
        let mut legacy = Vec::with_capacity(8 + comp.len());
        legacy.extend_from_slice(THNSW_MAGIC);
        legacy.extend_from_slice(&comp);
        let crc = crc32c(&legacy);
        legacy.extend_from_slice(&crc.to_le_bytes());

        let lp = std::env::temp_dir().join(format!("thnsw_legacy_{}.thnsw", SpanId::new_random().to_hex()));
        fs::write(&lp, &legacy).unwrap();
        let legacy_idx = HnswIndex::load(&lp).unwrap();
        assert_eq!(legacy_idx.len(), 1);
        assert!(legacy_idx.get_exact_vector(0).is_none());
        assert_eq!(legacy_idx.lossless_vector_stats(), (0, 0));
        let _ = fs::remove_file(&lp);
    }

    #[test]
    fn test_graph_over_load_limit() {
        let make_thn3 = |payload: &[u8]| {
            let mut out = Vec::with_capacity(4 + 4 + payload.len() + 1 + 4);
            out.extend_from_slice(THNSW_V3_MAGIC);
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(payload);
            out.push(0u8);
            let crc = crc32c(&out);
            out.extend_from_slice(&crc.to_le_bytes());
            out
        };
        let make_thns = |payload: &[u8]| {
            let mut out = Vec::with_capacity(4 + payload.len() + 4);
            out.extend_from_slice(THNSW_MAGIC);
            out.extend_from_slice(payload);
            let crc = crc32c(&out);
            out.extend_from_slice(&crc.to_le_bytes());
            out
        };

        // 256 MiB + 1 declared uncompressed length -> true for both THN3 and THNS.
        let over_payload = [1u8, 0x01, 0x00, 0x00, 0x10, 0x00];
        let over_thn3 = make_thn3(&over_payload);
        assert!(HnswIndex::graph_over_load_limit(&over_thn3));
        assert!(HnswIndex::from_bytes(&over_thn3).is_err());

        let over_thns = make_thns(&over_payload);
        assert!(HnswIndex::graph_over_load_limit(&over_thns));
        assert!(HnswIndex::from_bytes(&over_thns).is_err());

        // Flipped bit breaks outer CRC -> false.
        let mut bad_crc = over_thn3.clone();
        bad_crc[9] ^= 0x01;
        assert!(!HnswIndex::graph_over_load_limit(&bad_crc));

        // Exact 256 MiB declared length is not over the load limit -> false.
        let at_limit = make_thn3(&[1u8, 0x00, 0x00, 0x00, 0x10, 0x00]);
        assert!(!HnswIndex::graph_over_load_limit(&at_limit));

        // Unknown LZ4 mode byte -> false.
        let bad_mode = make_thn3(&[0x7Fu8, 0x01, 0x00, 0x00, 0x10, 0x00]);
        assert!(!HnswIndex::graph_over_load_limit(&bad_mode));

        // Wrong magic -> false.
        let mut wrong_magic = over_thn3;
        wrong_magic[..4].copy_from_slice(b"NOPE");
        let n = wrong_magic.len();
        let crc = crc32c(&wrong_magic[..n - 4]);
        wrong_magic[n - 4..].copy_from_slice(&crc.to_le_bytes());
        assert!(!HnswIndex::graph_over_load_limit(&wrong_magic));
    }
}
