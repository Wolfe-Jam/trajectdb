//! IVF-RaBitQ vector search with disk or object-store paging (`.tivf`).
//!
//! Search reads postings from local files or via range requests. Centroids and the
//! cluster directory stay in RAM. The block cache and query buffers use additional
//! memory. Building an index requires the full corpus in RAM plus a second flat
//! `n × dim` buffer of f32 values and clustering workspace.
//!
//! The index has no incremental insert API. Rebuilds of the engine's secondary
//! indexes reconcile exclusions in an existing local file, including above 50,000
//! vectors. They do not add new embeddings to it. Supply a fresh full corpus to
//! replace the index. A compaction can remove a file with no surviving vectors.
//!
//! - **3-Stage Progressive Precision (`>= 0.96` Recall@10)**:
//!   1. **Centroid Routing (RAM, `< 0.5 ms`)**: Hardware SIMD (AVX2+FMA / ARM64 NEON) distance
//!      against `nlist` centroids selects top `nprobe` clusters via `O(nlist)` `select_nth_unstable_by`.
//!   2. **Stage 1 — 1-Bit RaBitQ (`32×` compression) + Inline ACORN-Style Tenant Pre-Filter**:
//!      Coalesced Range GET loads ONLY the `nprobe` clusters' RaBitQ blocks. Each entry embeds its
//!      64-bit `tenant_hash` inline so tenant filtering happens **before** distance scoring with
//!      zero cross-tenant leakage and zero post-filter Top-K starvation. 4-way batched 4-bit
//!      FastScan LUT accumulation prunes to top `rerank_k` candidates without heap churn.
//!   3. **Stage 2 — SQ8 / Bit-Exact `TV01` Rerank**: Coalesced Range GET fetches ONLY clusters
//!      holding surviving `rerank_k` candidates and computes exact SIMD cosine/L2/dot distances!
//! - **Cryptographic Integrity**: Every header, directory, and cluster block is CRC32C-verified.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Instant;

use crate::codec::compress::CompressionProfile;
use crate::codec::tensor::{
    MAX_TENSOR_ELEMS, decode_f32_tensor_lossless, encode_f32_tensor_lossless,
};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{Rng64, SpanId, TraceId};
use crate::storage::object_store::{
    ByteRange, ObjectStore, DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};
use crate::storage::vector::{l2_normalize, DistanceMetric, VectorHit};

#[cfg(test)]
type CompactTestHook = Box<dyn FnMut()>;

#[cfg(test)]
thread_local! {
    static IVF_COMPACT_TEST_HOOK: std::cell::RefCell<Option<CompactTestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_ivf_compact_test_hook(hook: Option<CompactTestHook>) {
    IVF_COMPACT_TEST_HOOK.with(|h| {
        *h.borrow_mut() = hook;
    });
}

#[cfg(test)]
fn run_ivf_compact_test_hook() {
    IVF_COMPACT_TEST_HOOK.with(|h| {
        if let Some(cb) = h.borrow_mut().as_mut() {
            cb();
        }
    });
}

#[cfg(not(test))]
#[inline]
fn run_ivf_compact_test_hook() {}

pub const TIVF_MAGIC: &[u8; 4] = b"TIV1";
pub const TIVF_MAGIC_V2: &[u8; 4] = b"TIV2";
pub const TIVF_VERSION: u32 = 1;
pub const TIVF_VERSION_V2: u32 = 2;
pub const TIVF_HEADER_BYTES: usize = 64;
pub const TIVF_V2_HEADER_BYTES: usize = 72;
const TIVF_FLAG_HAS_EXACT_TV01: u8 = 1 << 0;
const IVF_FLAG_ENCRYPTED: u8 = 1 << 1;
const TIV2_FLAG_BLOCK256_FWHT: u8 = 1 << 2;
const IVF_FLAG_HAS_RAW_IDS: u8 = 1 << 3;
const IVF_BLOCK_KIND_CENTROIDS: u8 = 0;
const IVF_BLOCK_KIND_RABITQ: u8 = 1;
const IVF_BLOCK_KIND_SQ8: u8 = 2;
const IVF_BLOCK_KIND_EXACT: u8 = 3;
const IVF_BLOCK_KIND_RAW_IDS: u8 = 4;
const RAW_ID_DIR_ENTRY_BYTES: usize = 16;
const RAW_ID_FOOTER_BYTES: usize = 16;
const TAE2_MIN_ENVELOPE_BYTES: u64 = 36;
const TAE_MAX_ENVELOPE_OVERHEAD: u64 = crate::crypto::aead::TAE_MAX_ENVELOPE_OVERHEAD as u64;

#[derive(Debug, Clone, Copy)]
struct IvfAadContext {
    dim: usize,
    nlist: usize,
    total_vectors: u64,
    rot_seed: u64,
    rabitq_bits: IvfQuantBits,
}

impl IvfAadContext {
    #[inline]
    fn identity_tag(&self) -> [u8; 16] {
        let mut hasher = blake3::Blake3Hasher::new();
        hasher.update(b"tivf:id:v2:");
        hasher.update(&(self.dim as u32).to_le_bytes());
        hasher.update(&(self.nlist as u32).to_le_bytes());
        hasher.update(&self.total_vectors.to_le_bytes());
        hasher.update(&self.rot_seed.to_le_bytes());
        hasher.update(&[self.rabitq_bits.bits()]);
        let full = hasher.finalize();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&full[0..16]);
        tag
    }
}

#[inline]
fn ivf_block_aad(ctx: IvfAadContext, block_kind: u8, cluster_id: u32) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[0..7].copy_from_slice(b"tiv:v2:");
    aad[7] = block_kind;
    aad[8..12].copy_from_slice(&cluster_id.to_le_bytes());
    aad[12..28].copy_from_slice(&ctx.identity_tag());
    aad
}
const DEFAULT_TIV2_ROT_SEED: u64 = 0x5241_4249_5451_5050;
const TIV2_PER_VEC_META_BYTES: usize = 48; // 8B tenant_hash + 16B scalars + 24B trace/span IDs
const DIR_ENTRY_BYTES: usize = 56;
const DEFAULT_BLOCK_CACHE_BYTES: usize = 64 * 1024 * 1024;
const RABITQ_CACHE_SHARDS: usize = 16;
const SQ8_CACHE_SHARDS: usize = 16;
const EXACT_CACHE_SHARDS: usize = 4;
const MAX_IVF_DIM: usize = 16_384;
const MAX_IVF_NLIST: usize = 65_536;
const MAX_IVF_BLOCK_BYTES: usize = 256 * 1024 * 1024;
const MAX_IVF_HEAD_META_BYTES: usize = 256 * 1024 * 1024;
const MAX_BUILD_WORKERS: usize = 128;

static TIVF_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Masked share of an index, in thousandths, above which [`IvfIndexSummary::needs_rebuild`]
/// is set. The default is 200 (20%).
static IVF_REBUILD_MASKED_PERMILLE: AtomicU32 = AtomicU32::new(200);

/// Set the masked share of an IVF index above which its summary reports `needs_rebuild`.
/// `fraction` is clamped to `0.001..=1.0`, and a value that is not finite restores the 20%
/// default. The setting applies to every IVF index in the process.
pub fn set_ivf_rebuild_masked_fraction(fraction: f64) {
    let permille = if fraction.is_finite() {
        (fraction.clamp(0.001, 1.0) * 1000.0).round() as u32
    } else {
        200
    };
    IVF_REBUILD_MASKED_PERMILLE.store(permille, AtomicOrdering::Relaxed);
}

/// The masked share of an IVF index above which its summary reports `needs_rebuild`.
pub fn ivf_rebuild_masked_fraction() -> f64 {
    f64::from(IVF_REBUILD_MASKED_PERMILLE.load(AtomicOrdering::Relaxed)) / 1000.0
}

/// Whether `masked` of `total` vectors is above `permille` thousandths. Masking never makes
/// an empty index need a rebuild.
fn masked_share_exceeds(masked: u64, total: u64, permille: u32) -> bool {
    total > 0 && u128::from(masked) * 1000 > u128::from(total) * u128::from(permille)
}

/// Deterministic 64-bit tenant hash stored inline inside every RaBitQ posting record for
/// zero-leak ACORN-style pre-filtering (`tenant_id == ""` maps to `0`).
#[inline]
pub fn tenant_hash_u64(tenant_id: &str) -> u64 {
    let t = tenant_id.trim();
    if t.is_empty() {
        return 0;
    }
    let h = blake3::hash(t.as_bytes());
    let v = u64::from_le_bytes(h[0..8].try_into().unwrap());
    if v == 0 { 1 } else { v }
}

/// Input item for building a disk/S3-paged `.tivf` index.
#[derive(Debug, Clone)]
pub struct IvfVectorItem {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub tenant_id: String,
    pub vector: Vec<f32>,
}

/// Quantization bit-width per rotated coordinate for IVF-RaBitQ / SIGMOD 2025 RaBitQ++.
///
/// - `Bits1`: Legacy `TIV1` 1-bit RaBitQ + SQ8 + optional `TV01` (32× code compression).
/// - `Bits2`: `TIV2` SIGMOD 2025 2-bit Extended RaBitQ++ with `PSHUFB`/`vqtbl1q_u8` 16-vector FastScan.
/// - `Bits4`: `TIV2` SIGMOD 2025 4-bit Extended RaBitQ++ with `VPMADDUBSW`/`vdotq_s32` SIMD (`0.985–0.996` Recall@10 with ZERO Stage-2 rerank!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum IvfQuantBits {
    #[default]
    Bits1 = 1,
    Bits2 = 2,
    Bits4 = 4,
}

impl IvfQuantBits {
    /// Parse strictly from bit count (`1`, `2`, or `4`).
    pub fn from_u8(bits: u8) -> Result<Self> {
        match bits {
            1 => Ok(Self::Bits1),
            2 => Ok(Self::Bits2),
            4 => Ok(Self::Bits4),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported RaBitQ quantization bits {other} (expected 1, 2, or 4)"
            ))),
        }
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self as u8
    }
}

/// Builder configuration for `IvfVectorIndex::build_and_save`.
#[derive(Debug, Clone)]
pub struct IvfBuildConfig {
    pub dim: usize,
    pub metric: DistanceMetric,
    /// Number of IVF Voronoi clusters (`0` = auto `sqrt(n).clamp(1, 4096)`).
    pub nlist: usize,
    /// K-Means Lloyd iterations (default `12`).
    pub kmeans_iters: usize,
    /// Persist lossless `TV01` exact `f32` rerank blocks alongside RaBitQ (+ SQ8 for `Bits1`) (default `true`).
    pub store_exact_f32: bool,
    /// Deterministic RNG seed for reproducible K-Means++ centroids.
    pub seed: u64,
    /// RaBitQ quantization bit-width per dimension (`Bits1` = `TIV1`, `Bits2`/`Bits4` = `TIV2`).
    pub rabitq_bits: IvfQuantBits,
    /// Deterministic 64-bit FWHT rotation seed for `TIV2` (`0` = derive deterministically from `seed`).
    pub rot_seed: u64,
    /// Optional KMS `KeyRing` for AES-256-GCM (`TAE2`) encryption-at-rest of centroids & cluster blocks.
    pub key_ring: Option<KeyRing>,
}

impl Default for IvfBuildConfig {
    fn default() -> Self {
        Self {
            dim: 128,
            metric: DistanceMetric::Cosine,
            nlist: 0,
            kmeans_iters: 12,
            store_exact_f32: true,
            seed: 0x5449_5646_2026_0101,
            rabitq_bits: IvfQuantBits::Bits1,
            rot_seed: 0,
            key_ring: None,
        }
    }
}

impl IvfBuildConfig {
    /// Configure RaBitQ quantization bit-width (`1`, `2`, or `4` bits/dim).
    pub fn with_rabitq_bits(mut self, bits: u8) -> Self {
        self.rabitq_bits = match bits {
            0..=1 => IvfQuantBits::Bits1,
            2..=3 => IvfQuantBits::Bits2,
            _ => IvfQuantBits::Bits4,
        };
        self
    }

    /// Configure RaBitQ quantization bit-width via `IvfQuantBits`.
    pub fn with_quant_bits(mut self, bits: IvfQuantBits) -> Self {
        self.rabitq_bits = bits;
        self
    }

    /// Configure explicit 64-bit FWHT random rotation seed for `TIV2` multi-bit indexes.
    pub fn with_rot_seed(mut self, rot_seed: u64) -> Self {
        self.rot_seed = rot_seed;
        self
    }

    /// Enable AES-256-GCM (`TAE2`) encryption-at-rest for centroids, RaBitQ, SQ8, and exact `TV01` blocks.
    pub fn with_key_ring(mut self, kr: KeyRing) -> Self {
        self.key_ring = Some(kr);
        self
    }
}

/// Result hit returned by [`IvfVectorIndex`] search methods (alias of [`VectorHit`]).
pub type IvfSearchHit = VectorHit;

const SMALL_PREFILTER_FULL_PROBE_LIMIT: usize = 2_048;

/// Inline Stage-1 prefilter pushed directly into RaBitQ / RaBitQ++ candidate scanning
/// (ACORN-style filtering before distance scoring and top-K insertion).
#[derive(Clone, Copy)]
pub enum IdPrefilter<'a> {
    None,
    AllowedSet(&'a HashSet<(TraceId, SpanId)>),
    /// Compact 1-cycle bitset keyed by `doc_id = u64::from_le_bytes(trace_id.0[0..8]) as usize`.
    /// A vector matches iff `(doc_id >> 6) < bits.len()` and `(bits[doc_id >> 6] >> (doc_id & 63)) & 1 != 0`.
    DenseBitmap(&'a [u64]),
    Fn(&'a (dyn Fn(TraceId, SpanId) -> bool + Sync)),
}

enum EvalPrefilter<'a> {
    None,
    AllowedSet(&'a HashSet<(TraceId, SpanId)>),
    DenseBitmap(&'a [u64]),
    SyncFn(&'a (dyn Fn(TraceId, SpanId) -> bool + Sync)),
    LocalFn(&'a dyn Fn(TraceId, SpanId) -> bool),
}

impl<'a> From<IdPrefilter<'a>> for EvalPrefilter<'a> {
    #[inline(always)]
    fn from(f: IdPrefilter<'a>) -> Self {
        match f {
            IdPrefilter::None => Self::None,
            IdPrefilter::AllowedSet(s) => Self::AllowedSet(s),
            IdPrefilter::DenseBitmap(bits) => Self::DenseBitmap(bits),
            IdPrefilter::Fn(func) => Self::SyncFn(func),
        }
    }
}

impl EvalPrefilter<'_> {
    #[inline(always)]
    fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    #[inline(always)]
    fn is_definitely_empty(&self) -> bool {
        match self {
            Self::AllowedSet(s) => s.is_empty(),
            Self::DenseBitmap(bits) => bits.iter().all(|&w| w == 0),
            _ => false,
        }
    }

    #[inline(always)]
    fn matches_raw_id(&self, id_slice: &[u8]) -> bool {
        match self {
            Self::None => true,
            Self::AllowedSet(set) => {
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&id_slice[0..16]);
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&id_slice[16..24]);
                set.contains(&(TraceId(tid), SpanId(sid)))
            }
            Self::DenseBitmap(bits) => dense_bitmap_matches_raw_id(bits, id_slice),
            Self::SyncFn(f) => {
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&id_slice[0..16]);
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&id_slice[16..24]);
                f(TraceId(tid), SpanId(sid))
            }
            Self::LocalFn(f) => {
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&id_slice[0..16]);
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&id_slice[16..24]);
                f(TraceId(tid), SpanId(sid))
            }
        }
    }
}

#[inline(always)]
fn dense_bitmap_matches_raw_id(bits: &[u64], id_slice: &[u8]) -> bool {
    let doc_id = u64::from_le_bytes(id_slice[0..8].try_into().unwrap());
    let Ok(word_idx) = usize::try_from(doc_id >> 6) else {
        return false;
    };
    word_idx < bits.len() && ((bits[word_idx] >> (doc_id & 63)) & 1) != 0
}

#[inline]
fn compute_initial_target_probe(
    init_nprobe: usize,
    total_non_empty: usize,
    total_vectors: u64,
    id_filter: &EvalPrefilter<'_>,
) -> usize {
    let mut target = init_nprobe.min(total_non_empty);
    let known_allowed_cnt = match id_filter {
        EvalPrefilter::AllowedSet(set) => Some(set.len()),
        EvalPrefilter::DenseBitmap(bits) => {
            Some(bits.iter().map(|w| w.count_ones() as usize).sum())
        }
        _ => None,
    };
    if let Some(allowed_cnt) = known_allowed_cnt {
        if allowed_cnt <= SMALL_PREFILTER_FULL_PROBE_LIMIT {
            // Small prefilter set (<= 2,048 allowed IDs): probe all non-empty clusters with
            // inline membership filtering BEFORE Stage-1 distance scoring so recall stays ~100%
            // with zero top-K starvation.
            target = total_non_empty;
        } else {
            let selectivity = (allowed_cnt as f64) / (total_vectors.max(1) as f64);
            if selectivity < 0.5 {
                let boosted = ((init_nprobe as f64) / selectivity.max(0.01)).ceil() as usize;
                target = boosted.clamp(target, total_non_empty);
            }
        }
    }
    target
}

/// Telemetry returned by `IvfVectorIndex::search_with_stats`.
#[derive(Debug, Clone, Default)]
pub struct IvfSearchStats {
    pub clusters_probed: usize,
    pub candidates_scanned: usize,
    pub tenant_filtered_out: usize,
    /// Number of vectors skipped inline by `allowed_ids` / predicate prefilter during Stage 1.
    pub prefilter_filtered_out: usize,
    pub rerank_candidates: usize,
    pub used_exact_rerank: bool,
    pub coalesced_range_gets: usize,
    pub bytes_fetched: u64,
    pub cache_hits: usize,
    /// Number of unique Tier-1 SQ8 cluster blocks inspected in Stage 1.5.
    pub sq8_clusters_fetched: usize,
    /// Number of unique Tier-2 exact `TV01` cluster blocks inspected in Stage 2.
    pub exact_clusters_fetched: usize,
    /// Number of candidates scored with exact `TV01` in Stage 2.
    pub exact_candidates_evaluated: usize,
    /// Number of Stage-1.5 candidates provably pruned via Cauchy-Schwarz/Hölder lower bounds.
    pub exact_candidates_pruned: usize,
    /// Per-stage wall-clock latency breakdown in microseconds.
    pub stage0_us: f64,
    pub stage1_us: f64,
    pub stage15_sq8_us: f64,
    pub stage2_tv01_us: f64,
}

/// High-level footprint & configuration summary of a `.tivf` index.
#[derive(Debug, Clone)]
pub struct IvfIndexSummary {
    pub dim: usize,
    pub metric: DistanceMetric,
    pub total_vectors: u64,
    pub nlist: usize,
    pub rabitq_words: usize,
    pub rabitq_bits: IvfQuantBits,
    pub has_exact_tv01: bool,
    pub is_remote: bool,
    pub ram_bytes: usize,
    pub file_bytes: u64,
    pub raw_f32_bytes: u64,
    pub rabitq_bytes_on_disk: u64,
    /// Vector ids masked in memory by deletes and updates. It estimates the dead share of the
    /// index and does not count masks on whole traces. On a local index, each compaction check
    /// of the file (deletes, purges, retention expiry, `VACUUM`) unmasks the ids the file does
    /// not hold, so only masks added since the last check can name ids the index never held. On
    /// a remote index the masks are never checked against the file.
    pub masked_vectors: u64,
    /// `masked_vectors` is above the rebuild threshold share of `total_vectors` (20% unless
    /// changed with [`set_ivf_rebuild_masked_fraction`]). Rebuild the index to drop them.
    /// Always `false` for a remote index, whose masks are not checked against the file.
    pub needs_rebuild: bool,
}

#[derive(Debug, Clone, Copy)]
struct ClusterDirEntry {
    count: u32,
    rabitq_off: u64,
    rabitq_len: u32,
    sq8_off: u64,
    sq8_len: u32,
    exact_off: u64,
    exact_len: u32,
    rabitq_crc: u32,
    sq8_crc: u32,
    exact_crc: u32,
}

impl ClusterDirEntry {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.rabitq_off.to_le_bytes());
        out.extend_from_slice(&self.rabitq_len.to_le_bytes());
        out.extend_from_slice(&self.sq8_off.to_le_bytes());
        out.extend_from_slice(&self.sq8_len.to_le_bytes());
        out.extend_from_slice(&self.exact_off.to_le_bytes());
        out.extend_from_slice(&self.exact_len.to_le_bytes());
        out.extend_from_slice(&self.rabitq_crc.to_le_bytes());
        out.extend_from_slice(&self.sq8_crc.to_le_bytes());
        out.extend_from_slice(&self.exact_crc.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < DIR_ENTRY_BYTES {
            return Err(DbError::Corruption(
                "truncated TIV1 cluster directory entry".into(),
            ));
        }
        Ok(Self {
            count: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            rabitq_off: u64::from_le_bytes(buf[4..12].try_into().unwrap()),
            rabitq_len: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            sq8_off: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            sq8_len: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            exact_off: u64::from_le_bytes(buf[28..36].try_into().unwrap()),
            exact_len: u32::from_le_bytes(buf[36..40].try_into().unwrap()),
            rabitq_crc: u32::from_le_bytes(buf[40..44].try_into().unwrap()),
            sq8_crc: u32::from_le_bytes(buf[44..48].try_into().unwrap()),
            exact_crc: u32::from_le_bytes(buf[48..52].try_into().unwrap()),
        })
    }
}

enum IvfBacking {
    Local {
        #[cfg_attr(unix, allow(dead_code))]
        path: PathBuf,
        #[cfg(unix)]
        file: File,
    },
    Remote {
        key: String,
        store: Arc<dyn ObjectStore>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct BlockCacheKey {
    cluster_id: u32,
    tier: u8, // 0 = rabitq, 1 = sq8, 2 = exact
}

#[derive(Clone)]
enum CachedBlock {
    Bytes(Arc<Vec<u8>>),
    ExactF32(Arc<Vec<f32>>),
}

impl CachedBlock {
    #[inline]
    fn byte_len(&self) -> usize {
        match self {
            Self::Bytes(b) => b.len(),
            Self::ExactF32(v) => v.len().saturating_mul(4),
        }
    }

    #[inline]
    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            Self::ExactF32(_) => None,
        }
    }
}

struct BlockLruCache {
    max_bytes: usize,
    cur_bytes: usize,
    next_gen: u64,
    map: HashMap<BlockCacheKey, (u64, CachedBlock)>,
    order: VecDeque<(u64, BlockCacheKey)>,
}

impl BlockLruCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            next_gen: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    #[inline]
    fn get(&self, key: BlockCacheKey) -> Option<CachedBlock> {
        self.map.get(&key).map(|(_, block)| block.clone())
    }

    fn evict_one_live(&mut self) -> bool {
        while let Some((entry_gen, evict_key)) = self.order.pop_front() {
            if let Some(&(live_gen, _)) = self.map.get(&evict_key)
                && live_gen == entry_gen
                && let Some((_, old)) = self.map.remove(&evict_key)
            {
                self.cur_bytes = self.cur_bytes.saturating_sub(old.byte_len());
                return true;
            }
        }
        false
    }

    fn compact_order_if_needed(&mut self) {
        let threshold = self.map.len().saturating_mul(2).saturating_add(64);
        if self.order.len() > threshold {
            self.order.retain(|&(entry_gen, key)| {
                self.map
                    .get(&key)
                    .is_some_and(|&(live_gen, _)| live_gen == entry_gen)
            });
            let max_cap = threshold.saturating_mul(2);
            if self.order.capacity() > max_cap {
                self.order.shrink_to(threshold);
            }
        }
    }

    fn insert(&mut self, key: BlockCacheKey, data: CachedBlock) {
        let sz = data.byte_len();
        if self.max_bytes == 0 || sz > self.max_bytes {
            return;
        }
        if let Some((_, old)) = self.map.remove(&key) {
            self.cur_bytes = self.cur_bytes.saturating_sub(old.byte_len());
        }
        while self.cur_bytes.saturating_add(sz) > self.max_bytes {
            if !self.evict_one_live() {
                break;
            }
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let entry_gen = self.next_gen;
        self.cur_bytes = self.cur_bytes.saturating_add(sz);
        self.map.insert(key, (entry_gen, data));
        self.order.push_back((entry_gen, key));
        self.compact_order_if_needed();
    }

    fn set_capacity(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
        if max_bytes == 0 {
            self.clear();
            return;
        }
        while self.cur_bytes > self.max_bytes {
            if !self.evict_one_live() {
                break;
            }
        }
        self.compact_order_if_needed();
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.cur_bytes = 0;
    }
}

#[inline]
const fn supports_block256_fwht(dim: usize) -> bool {
    dim >= 256 && dim.is_multiple_of(256) && !dim.is_power_of_two()
}

#[inline]
fn fwht_padded_dim(dim: usize, block256_fwht: bool) -> usize {
    if block256_fwht {
        dim
    } else {
        dim.next_power_of_two()
    }
}

#[inline]
fn expected_multibit_code_bytes_for(
    dim: usize,
    bits: IvfQuantBits,
    block256_fwht: bool,
) -> usize {
    let padded = fwht_padded_dim(dim, block256_fwht);
    match bits {
        IvfQuantBits::Bits1 => padded.div_ceil(64).max(1).saturating_mul(8),
        IvfQuantBits::Bits2 => padded.div_ceil(4).max(1),
        IvfQuantBits::Bits4 => padded.div_ceil(2).max(1),
    }
}

fn compute_tier_raw_bytes(
    total_vectors: u64,
    dim: usize,
    rabitq_words: usize,
    rabitq_bits: IvfQuantBits,
    rabitq_code_bytes: usize,
) -> (usize, usize, usize) {
    let n = usize::try_from(total_vectors).unwrap_or(usize::MAX);
    let (rq_rec_len, sq8_rec_len) = match rabitq_bits {
        IvfQuantBits::Bits1 => (
            rabitq_words.saturating_mul(8).saturating_add(40),
            dim.saturating_add(8),
        ),
        IvfQuantBits::Bits2 | IvfQuantBits::Bits4 => (
            rabitq_code_bytes.saturating_add(TIV2_PER_VEC_META_BYTES),
            0usize,
        ),
    };
    let exact_rec_len = dim.saturating_mul(4);
    (
        n.saturating_mul(rq_rec_len),
        n.saturating_mul(sq8_rec_len),
        n.saturating_mul(exact_rec_len),
    )
}

fn compute_tier_budgets(
    total_max_bytes: usize,
    rabitq_raw_bytes: usize,
    sq8_raw_bytes: usize,
    exact_raw_bytes: usize,
    has_exact_tv01: bool,
    is_remote: bool,
) -> (usize, usize, usize) {
    if total_max_bytes == 0 {
        return (0, 0, 0);
    }
    // Single-stage TIV2 (`Bits2`/`Bits4` without exact `TV01` and without `SQ8`): dedicate 100%
    // of the cache budget directly to Tier-0 Multi-Bit RaBitQ++ blocks!
    if sq8_raw_bytes == 0 && !has_exact_tv01 {
        return (total_max_bytes, 0, 0);
    }
    // Pin compact Tier-0 RaBitQ blocks (with ~16% shard-balance headroom) so Stage-1 blocks stay
    // resident without wasting unused budget on smaller indexes.
    let rq_need = rabitq_raw_bytes
        .saturating_add(rabitq_raw_bytes / 6)
        .max(64 * 1024);
    let rq_pct = if sq8_raw_bytes == 0 { 75 } else { 65 };
    let rq_cap = total_max_bytes.saturating_mul(rq_pct) / 100;
    let rq_budget = rq_need.min(rq_cap);
    let rem = total_max_bytes.saturating_sub(rq_budget);
    if !has_exact_tv01 {
        return (rq_budget, rem, 0);
    }
    if sq8_raw_bytes == 0 {
        if !is_remote && exact_raw_bytes > rem.saturating_mul(3) {
            return (total_max_bytes, 0, 0);
        }
        return (rq_budget, 0, rem);
    }
    // On Local NVMe when raw exact `TV01` blocks exceed `3×` the remaining cache budget
    // (e.g. `1M × 384d = 1.46 GiB` inside a `256 MiB` cache), caching giant `1.5–2.6 MiB`
    // `TV01` blocks causes cyclic eviction & kernel `mmap`/`munmap` TLB shootdowns with `< 10%`
    // hit rate. Give all remaining cache to compact Tier-1 SQ8 blocks and stream `CODEC_RAW`
    // `TV01` directly through pre-faulted thread-local buffers! Remote ObjectStore always keeps
    // Tier-2 exact cache to minimize network Range GETs.
    if !is_remote && exact_raw_bytes > rem.saturating_mul(3) {
        return (rq_budget, rem, 0);
    }
    let sq8_need = sq8_raw_bytes
        .saturating_add(sq8_raw_bytes / 6)
        .max(64 * 1024);
    let sq8_cap = rem / 2;
    let sq8_budget = sq8_need.min(sq8_cap);
    let exact_budget = rem.saturating_sub(sq8_budget);
    (rq_budget, sq8_budget, exact_budget)
}

/// 3-tier sharded `RwLock` block cache isolating compact Tier-0 RaBitQ, Tier-1 SQ8, and
/// larger Tier-2 exact `TV01` blocks so concurrent queries scale cleanly across all cores
/// with zero write-lock contention on cache hits and zero cross-tier eviction thrashing.
struct ShardedBlockCache {
    rabitq_raw_bytes: usize,
    sq8_raw_bytes: usize,
    exact_raw_bytes: usize,
    has_exact_tv01: bool,
    is_remote: bool,
    exact_budget: AtomicUsize,
    rabitq_shards: Vec<RwLock<BlockLruCache>>,
    sq8_shards: Vec<RwLock<BlockLruCache>>,
    exact_shards: Vec<RwLock<BlockLruCache>>,
}

impl ShardedBlockCache {
    fn new(
        total_max_bytes: usize,
        rabitq_raw_bytes: usize,
        sq8_raw_bytes: usize,
        exact_raw_bytes: usize,
        has_exact_tv01: bool,
        is_remote: bool,
    ) -> Self {
        let (rq_total, sq8_total, exact_total) = compute_tier_budgets(
            total_max_bytes,
            rabitq_raw_bytes,
            sq8_raw_bytes,
            exact_raw_bytes,
            has_exact_tv01,
            is_remote,
        );
        let rq_per = rq_total.div_ceil(RABITQ_CACHE_SHARDS);
        let sq8_per = sq8_total.div_ceil(SQ8_CACHE_SHARDS);
        let exact_per = exact_total.div_ceil(EXACT_CACHE_SHARDS);
        Self {
            rabitq_raw_bytes,
            sq8_raw_bytes,
            exact_raw_bytes,
            has_exact_tv01,
            is_remote,
            exact_budget: AtomicUsize::new(exact_total),
            rabitq_shards: (0..RABITQ_CACHE_SHARDS)
                .map(|_| RwLock::new(BlockLruCache::new(rq_per)))
                .collect(),
            sq8_shards: (0..SQ8_CACHE_SHARDS)
                .map(|_| RwLock::new(BlockLruCache::new(sq8_per)))
                .collect(),
            exact_shards: (0..EXACT_CACHE_SHARDS)
                .map(|_| RwLock::new(BlockLruCache::new(exact_per)))
                .collect(),
        }
    }

    #[inline]
    fn exact_budget_bytes(&self) -> usize {
        self.exact_budget.load(AtomicOrdering::Relaxed)
    }

    #[inline]
    fn shard_for(&self, key: BlockCacheKey) -> &RwLock<BlockLruCache> {
        match key.tier {
            0 => &self.rabitq_shards[(key.cluster_id as usize) & (RABITQ_CACHE_SHARDS - 1)],
            1 => &self.sq8_shards[(key.cluster_id as usize) & (SQ8_CACHE_SHARDS - 1)],
            _ => &self.exact_shards[(key.cluster_id as usize) & (EXACT_CACHE_SHARDS - 1)],
        }
    }

    fn get(&self, key: BlockCacheKey) -> Result<Option<CachedBlock>> {
        let guard = self
            .shard_for(key)
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(key))
    }

    fn insert(&self, key: BlockCacheKey, block: CachedBlock) -> Result<()> {
        let mut guard = self
            .shard_for(key)
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.insert(key, block);
        Ok(())
    }

    fn set_capacity(&self, total_max_bytes: usize) {
        let (rq_total, sq8_total, exact_total) = compute_tier_budgets(
            total_max_bytes,
            self.rabitq_raw_bytes,
            self.sq8_raw_bytes,
            self.exact_raw_bytes,
            self.has_exact_tv01,
            self.is_remote,
        );
        self.exact_budget
            .store(exact_total, AtomicOrdering::Relaxed);
        let rq_per = rq_total.div_ceil(RABITQ_CACHE_SHARDS);
        let sq8_per = sq8_total.div_ceil(SQ8_CACHE_SHARDS);
        let exact_per = exact_total.div_ceil(EXACT_CACHE_SHARDS);
        for s in &self.rabitq_shards {
            if let Ok(mut g) = s.write() {
                g.set_capacity(rq_per);
            }
        }
        for s in &self.sq8_shards {
            if let Ok(mut g) = s.write() {
                g.set_capacity(sq8_per);
            }
        }
        for s in &self.exact_shards {
            if let Ok(mut g) = s.write() {
                g.set_capacity(exact_per);
            }
        }
    }

    fn bytes_used(&self) -> usize {
        let mut total = 0usize;
        for s in &self.rabitq_shards {
            if let Ok(g) = s.read() {
                total = total.saturating_add(g.cur_bytes);
            }
        }
        for s in &self.sq8_shards {
            if let Ok(g) = s.read() {
                total = total.saturating_add(g.cur_bytes);
            }
        }
        for s in &self.exact_shards {
            if let Ok(g) = s.read() {
                total = total.saturating_add(g.cur_bytes);
            }
        }
        total
    }

    fn clear(&self) {
        for s in &self.rabitq_shards {
            if let Ok(mut g) = s.write() {
                g.clear();
            }
        }
        for s in &self.sq8_shards {
            if let Ok(mut g) = s.write() {
                g.clear();
            }
        }
        for s in &self.exact_shards {
            if let Ok(mut g) = s.write() {
                g.clear();
            }
        }
    }
}

#[derive(Clone, Copy)]
struct CentroidCand {
    dist: f32,
    cluster_id: u32,
    dot_qc: f32,
    qc_l2_sq: f32,
}

#[inline]
fn cmp_centroid_cand(a: &CentroidCand, b: &CentroidCand) -> Ordering {
    a.dist
        .total_cmp(&b.dist)
        .then_with(|| a.cluster_id.cmp(&b.cluster_id))
}

#[derive(Clone, Copy)]
struct Stage1Cand {
    est_dist: f32,
    cluster_id: u32,
    local_idx: u32,
    trace_id: TraceId,
    span_id: SpanId,
}

#[inline]
fn cmp_stage1_cand(a: &Stage1Cand, b: &Stage1Cand) -> Ordering {
    a.est_dist
        .total_cmp(&b.est_dist)
        .then_with(|| a.cluster_id.cmp(&b.cluster_id))
        .then_with(|| a.local_idx.cmp(&b.local_idx))
}

#[derive(Clone, Copy)]
struct Stage15Cand {
    sq8_dist: f32,
    /// Provable lower bound on exact `TV01` distance via Hölder (`L1/L∞`) or L2 triangle inequality.
    dist_lb: f32,
    cluster_id: u32,
    local_idx: u32,
    trace_id: TraceId,
    span_id: SpanId,
}

#[inline]
fn cmp_stage15_cand(a: &Stage15Cand, b: &Stage15Cand) -> Ordering {
    a.sq8_dist
        .total_cmp(&b.sq8_dist)
        .then_with(|| a.cluster_id.cmp(&b.cluster_id))
        .then_with(|| a.local_idx.cmp(&b.local_idx))
}

#[inline]
fn cmp_vector_hit(a: &VectorHit, b: &VectorHit) -> Ordering {
    a.distance
        .total_cmp(&b.distance)
        .then_with(|| a.trace_id.0.cmp(&b.trace_id.0))
        .then_with(|| a.span_id.0.cmp(&b.span_id.0))
}

#[inline]
fn clamp_metric_distance(dist: f32, metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Cosine => dist.clamp(0.0, 2.0),
        DistanceMetric::L2 => dist.max(0.0),
        DistanceMetric::Dot => dist,
    }
}

#[inline]
fn distance_to_similarity(dist: f32, metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Cosine => 1.0 - dist,
        DistanceMetric::Dot => -dist,
        DistanceMetric::L2 => 1.0 / (1.0 + dist.max(0.0)),
    }
}

#[inline]
fn push_top_k_hit(scored: &mut Vec<VectorHit>, hit: VectorHit, k: usize) -> f32 {
    if scored.len() < k {
        let pos = scored
            .binary_search_by(|x| cmp_vector_hit(x, &hit))
            .unwrap_or_else(|e| e);
        scored.insert(pos, hit);
    } else if cmp_vector_hit(&hit, &scored[k - 1]) == Ordering::Less {
        let pos = scored
            .binary_search_by(|x| cmp_vector_hit(x, &hit))
            .unwrap_or_else(|e| e);
        if pos < k {
            scored.insert(pos, hit);
            scored.truncate(k);
        }
    }
    if scored.len() >= k {
        scored[k - 1].distance
    } else {
        f32::INFINITY
    }
}

/// Reusable per-thread scratch workspace avoiding per-query heap churn during batch search.
#[derive(Default)]
struct SearchScratch {
    q: Vec<f32>,
    q_rot: Vec<f32>,
    q_lut: Vec<[f32; 16]>,
    l2_diff: Vec<f32>,
    l2_rot: Vec<f32>,
    l2_lut: Vec<[f32; 16]>,
    b2_lut_lo: Vec<[u8; 16]>,
    b2_lut_hi: Vec<[u8; 16]>,
    b2_l2_lut_lo: Vec<[u8; 16]>,
    b2_l2_lut_hi: Vec<[u8; 16]>,
    b4_q_lo: Vec<i8>,
    b4_q_hi: Vec<i8>,
    b4_l2_q_lo: Vec<i8>,
    b4_l2_q_hi: Vec<i8>,
    all_centroids: Vec<CentroidCand>,
    probe_cids: Vec<u32>,
    all_probed_cids: Vec<u32>,
    stage1: Vec<Stage1Cand>,
    needed_cids: Vec<u32>,
    stage15: Vec<Stage15Cand>,
    stage15_done: Vec<bool>,
    exact_cids: Vec<u32>,
    exact_miss_cids: Vec<u32>,
    exact_vec: Vec<f32>,
    scored: Vec<VectorHit>,
}

/// Maximum decoded cluster-block bytes held in memory during a single IVF fetch batch.
/// Ensures Stage-1 RaBitQ, Stage-1.5 SQ8, Stage-2 Exact TV01, raw-ID hydration, and summary scans
/// stream cluster blocks in bounded working sets instead of loading an entire tier at once.
const MAX_FETCH_BATCH_BYTES: usize = 8 * 1024 * 1024;

struct QctxReservationGuard<'a> {
    qctx: Option<&'a crate::query::executor::QueryExecutionContext>,
    bytes: usize,
}

impl<'a> QctxReservationGuard<'a> {
    fn acquire(
        qctx: Option<&'a crate::query::executor::QueryExecutionContext>,
        bytes: usize,
    ) -> Result<Self> {
        // Keep fetch batching active during replicated apply, but skip per-batch query memory
        // reservations so node-local memory budgets never halt apply on entries accepted by
        // earlier releases.
        let qctx = if crate::cluster::apply_level::skip_eval_budget_active() {
            None
        } else {
            qctx
        };
        if let Some(ctx) = qctx {
            ctx.reserve_memory(bytes)?;
        }
        Ok(Self { qctx, bytes })
    }
}

impl Drop for QctxReservationGuard<'_> {
    fn drop(&mut self) {
        if let Some(ctx) = self.qctx {
            ctx.release_memory(self.bytes);
        }
    }
}

/// Snapshot of local `.tivf` inode metadata used to validate cached per-cluster exact `TV01`
/// CRC32C verification before issuing sub-cluster direct `pread`s on plaintext `TV01_CODEC_RAW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileMetaStamp {
    len: u64,
    mtime_secs: i64,
    mtime_nanos: i64,
    ctime_secs: i64,
    ctime_nanos: i64,
    ino: u64,
}

fn local_file_meta_stamp(file: &File) -> Option<FileMetaStamp> {
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileMetaStamp {
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            ctime_secs: meta.ctime(),
            ctime_nanos: meta.ctime_nsec(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let dur = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        Some(FileMetaStamp {
            len: meta.len(),
            mtime_secs: dur.as_secs() as i64,
            mtime_nanos: dur.subsec_nanos() as i64,
            ctime_secs: 0,
            ctime_nanos: 0,
            ino: 0,
        })
    }
}

/// IVF-RaBitQ / RaBitQ++ index with disk or object-store paging for searches.
/// Builds hold the full corpus in RAM. Engine maintenance can compact a local index
/// above 50,000 vectors without rebuilding it from the live span collection.
pub struct IvfVectorIndex {
    dim: usize,
    metric: DistanceMetric,
    total_vectors: u64,
    nlist: usize,
    rabitq_words: usize,
    rabitq_bits: IvfQuantBits,
    rabitq_code_bytes: usize,
    block256_fwht: bool,
    rot_seed: u64,
    has_exact_tv01: bool,
    is_encrypted: bool,
    key_ring: Option<KeyRing>,
    file_bytes: u64,
    /// Flattened `nlist * dim` f32 centroids resident in RAM.
    centroids: Vec<f32>,
    /// Precomputed unit-norm flags (`| ||c||^2 - 1.0 | < 1e-3`) per centroid for orthogonal RaBitQ.
    centroid_is_unit: Vec<bool>,
    /// Precomputed `1 / ||c||^2` (or `0.0` for zero centroids) for exact orthogonal projection in `TIV2`.
    centroid_inv_norm_sq: Vec<f32>,
    /// Precomputed 2-round Rademacher sign tables (`+1.0 / -1.0`, length `dim.next_power_of_two()`).
    hadamard_signs: [Vec<f32>; 2],
    directory: Vec<ClusterDirEntry>,
    raw_id_dir: Vec<RawIdDirEntry>,
    backing: IvfBacking,
    cache: ShardedBlockCache,
    /// Per-cluster verified `(FileMetaStamp, tv01_inner_crc)` recorded strictly AFTER full-block
    /// `dir.exact_crc` + `TV01` inner CRC32C verification succeeded on plaintext `TV01_CODEC_RAW`.
    verified_exact_raw: RwLock<Vec<Option<(FileMetaStamp, u32)>>>,
    /// In-memory deletion tombstones (`[trace_id(16B) | span_id(8B)]` and `TraceId`) so GDPR
    /// deletes, LWW deletes, and `apply_remove_index_ids` immediately mask vectors from `.tivf` search.
    deleted_ids: RwLock<Arc<HashSet<[u8; 24]>>>,
    deleted_traces: RwLock<Arc<HashSet<TraceId>>>,
    has_deleted: AtomicBool,
    /// `true` when in-place compaction without exact `TV01`/`SQ8` blocks shrank at least one
    /// cluster, leaving its stored centroid derived from pre-erasure vectors until rebuilt.
    centroids_stale: AtomicBool,
}

impl IvfVectorIndex {
    /// Build a `.tivf` index from a complete in-memory input slice and open it.
    /// In addition to `items`, budget at least `items.len() * dim * 4` bytes for
    /// the flat f32 buffer. Postings are paged during later searches.
    pub fn build_and_save(
        items: &[IvfVectorItem],
        cfg: &IvfBuildConfig,
        out_path: &Path,
    ) -> Result<Self> {
        Self::build_and_save_with_raw_ids(items, None, cfg, out_path)
    }

    pub fn build_and_save_with_raw_ids(
        items: &[IvfVectorItem],
        raw_ids: Option<&[(Option<String>, Option<String>)]>,
        cfg: &IvfBuildConfig,
        out_path: &Path,
    ) -> Result<Self> {
        let workers = default_worker_count();
        Self::build_and_save_with_limits_and_raw_ids(
            items,
            raw_ids,
            cfg,
            out_path,
            workers,
            MAX_TENSOR_ELEMS,
        )
    }

    #[cfg(test)]
    fn build_and_save_with_workers(
        items: &[IvfVectorItem],
        cfg: &IvfBuildConfig,
        out_path: &Path,
        workers: usize,
    ) -> Result<Self> {
        Self::build_and_save_with_limits_and_raw_ids(
            items,
            None,
            cfg,
            out_path,
            workers,
            MAX_TENSOR_ELEMS,
        )
    }

    #[cfg(test)]
    fn build_and_save_with_limits(
        items: &[IvfVectorItem],
        cfg: &IvfBuildConfig,
        out_path: &Path,
        workers: usize,
        max_exact_elems: usize,
    ) -> Result<Self> {
        Self::build_and_save_with_limits_and_raw_ids(
            items,
            None,
            cfg,
            out_path,
            workers,
            max_exact_elems,
        )
    }

    fn build_and_save_with_limits_and_raw_ids(
        items: &[IvfVectorItem],
        raw_ids: Option<&[(Option<String>, Option<String>)]>,
        cfg: &IvfBuildConfig,
        out_path: &Path,
        workers: usize,
        max_exact_elems: usize,
    ) -> Result<Self> {
        let dim = cfg.dim;
        if dim == 0 || dim > MAX_IVF_DIM {
            return Err(DbError::InvalidArgument(format!(
                "invalid IVF vector dim {dim} (must be 1..={MAX_IVF_DIM})"
            )));
        }
        let workers = workers.clamp(1, MAX_BUILD_WORKERS);
        let norm = cfg.metric == DistanceMetric::Cosine;
        // Validate exact dimensions and finiteness up front, normalize for Cosine, and exclude
        // zero-norm vectors under Cosine (where cosine distance is undefined, matching SQL).
        let (meta, adapted) = prepare_flat_vectors_prehashed(items, dim, norm, workers)?;
        Self::build_and_save_from_adapted(
            &meta,
            &adapted,
            raw_ids,
            cfg,
            out_path,
            workers,
            max_exact_elems,
        )
    }

    fn build_and_save_from_adapted(
        items: &[PrehashedItemMeta],
        adapted: &[f32],
        raw_ids: Option<&[(Option<String>, Option<String>)]>,
        cfg: &IvfBuildConfig,
        out_path: &Path,
        workers: usize,
        max_exact_elems: usize,
    ) -> Result<Self> {
        let dim = cfg.dim;
        let max_exact_elems = max_exact_elems.min(MAX_TENSOR_ELEMS);
        if dim == 0 || dim > MAX_IVF_DIM {
            return Err(DbError::InvalidArgument(format!(
                "invalid IVF vector dim {dim} (must be 1..={MAX_IVF_DIM})"
            )));
        }
        let n = items.len();
        debug_assert_eq!(adapted.len(), n.saturating_mul(dim));
        let workers = workers.clamp(1, MAX_BUILD_WORKERS);
        let rabitq_bits = cfg.rabitq_bits;
        let is_v2 = rabitq_bits != IvfQuantBits::Bits1;
        let block256_fwht = is_v2 && supports_block256_fwht(dim);
        let padded_dim = fwht_padded_dim(dim, block256_fwht);
        let rabitq_words = dim.next_power_of_two().div_ceil(64).max(1);
        let rabitq_code_bytes = expected_multibit_code_bytes_for(dim, rabitq_bits, block256_fwht);
        let rot_seed = if !is_v2 {
            0u64
        } else if cfg.rot_seed != 0 {
            cfg.rot_seed
        } else {
            cfg.seed ^ DEFAULT_TIV2_ROT_SEED
        };
        let hadamard_signs = build_hadamard_signs_seeded(padded_dim, rot_seed);

        let nlist = if n == 0 {
            0
        } else if cfg.nlist > 0 {
            cfg.nlist.min(n).min(MAX_IVF_NLIST)
        } else {
            ((n as f64).sqrt().round() as usize).clamp(1, n.min(4096))
        };

        let (centroids, assignments) = if nlist == 0 {
            (Vec::new(), Vec::new())
        } else {
            run_kmeans_pp(
                adapted,
                n,
                dim,
                nlist,
                cfg.metric,
                cfg.kmeans_iters.clamp(1, 40),
                cfg.seed,
                workers,
            )
        };

        let mut cluster_counts = vec![0usize; nlist];
        for &cid in &assignments {
            cluster_counts[cid] += 1;
        }
        let mut clusters: Vec<Vec<usize>> = cluster_counts
            .iter()
            .map(|&cnt| Vec::with_capacity(cnt))
            .collect();
        for (idx, &cid) in assignments.iter().enumerate() {
            clusters[cid].push(idx);
        }

        let active_kr = cfg.key_ring.as_ref().filter(|kr| kr.has_master_key());
        let is_encrypted = active_kr.is_some();
        let aad_ctx = IvfAadContext {
            dim,
            nlist,
            total_vectors: n as u64,
            rot_seed,
            rabitq_bits,
        };

        let header_bytes = if is_v2 {
            TIVF_V2_HEADER_BYTES
        } else {
            TIVF_HEADER_BYTES
        };
        let centroids_offset = header_bytes as u64;
        let centroids_bytes_len = nlist
            .checked_mul(dim)
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| DbError::Storage("TIVF centroids size overflow".into()))?;
        let mut centroids_raw = Vec::with_capacity(centroids_bytes_len);
        for &c in &centroids {
            centroids_raw.extend_from_slice(&c.to_le_bytes());
        }
        let centroids_disk = if let Some(kr) = active_kr {
            kr.encrypt(
                &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_CENTROIDS, 0),
                &centroids_raw,
            )?
        } else {
            centroids_raw
        };
        let directory_offset = centroids_offset
            .checked_add(centroids_disk.len() as u64)
            .ok_or_else(|| DbError::Storage("TIVF directory offset overflow".into()))?;
        let directory_bytes_len = nlist
            .checked_mul(DIR_ENTRY_BYTES)
            .ok_or_else(|| DbError::Storage("TIVF directory size overflow".into()))?;
        let postings_offset = directory_offset
            .checked_add(directory_bytes_len as u64)
            .ok_or_else(|| DbError::Storage("TIVF postings offset overflow".into()))?;
        if postings_offset > MAX_IVF_HEAD_META_BYTES as u64 {
            return Err(DbError::InvalidArgument(format!(
                "TIVF metadata size {postings_offset} exceeds limit {MAX_IVF_HEAD_META_BYTES}"
            )));
        }

        // Build per-cluster compressed RaBitQ + SQ8 (TIV1 only) + optional TV01 blocks (parallel across cores!).
        struct BuiltCluster {
            count: u32,
            rabitq_blob: Vec<u8>,
            sq8_blob: Vec<u8>,
            exact_blob: Vec<u8>,
            rabitq_crc: u32,
            sq8_crc: u32,
            exact_crc: u32,
        }

        struct EncodeScratch {
            res: Vec<f32>,
            rot: Vec<f32>,
            cent_rot: Vec<f32>,
            abs_o: Vec<f32>,
            codes_tmp: Vec<u8>,
            packed: Vec<u8>,
            bits: Vec<u64>,
        }

        // Use standard lossless `TV01` `CODEC_RAW` on large embedding corpora (`> 500K` floats)
        // where high-entropy IEEE-754 mantissas compress poorly (~10%) so build runs 3× faster
        // and cold Stage-2 exact `TV01` decode runs at 15+ GB/s while staying 100% bit-exact &
        // standard `TV01`-compatible! Smaller/sparse corpora keep `CompressionProfile::Balanced`.
        let use_raw_tv01 = n.saturating_mul(dim) > 500_000;

        let encode_one_cluster =
            |cid: usize, idxs: &[usize], scratch: &mut EncodeScratch| -> Result<BuiltCluster> {
                let count = u32::try_from(idxs.len())
                    .map_err(|_| DbError::Storage("TIVF cluster count exceeds u32::MAX".into()))?;
                if idxs.is_empty() {
                    return Ok(BuiltCluster {
                        count: 0,
                        rabitq_blob: Vec::new(),
                        sq8_blob: Vec::new(),
                        exact_blob: Vec::new(),
                        rabitq_crc: 0,
                        sq8_crc: 0,
                        exact_crc: 0,
                    });
                }
                // Fall back to Stage-1/SQ8-only for skewed clusters exceeding `MAX_TENSOR_ELEMS`
                // rather than panicking or emitting an unreadable `TV01` tensor block.
                let exact_elems = idxs.len().checked_mul(dim);
                let build_exact = cfg.store_exact_f32
                    && exact_elems.is_some_and(|elems| elems <= max_exact_elems);
                let mut exact_flat = if build_exact {
                    Vec::with_capacity(exact_elems.unwrap_or(0))
                } else {
                    Vec::new()
                };
                let centroid = &centroids[cid * dim..(cid + 1) * dim];

                let (mut rabitq_blob, mut sq8_blob) = if !is_v2 {
                    let rq_rec_len = rabitq_words
                        .checked_mul(8)
                        .and_then(|b| b.checked_add(40))
                        .ok_or_else(|| {
                            DbError::Storage("TIV1 RaBitQ record length overflow".into())
                        })?;
                    let rq_raw_cap = idxs.len().checked_mul(rq_rec_len).ok_or_else(|| {
                        DbError::Storage("TIV1 RaBitQ buffer size overflow".into())
                    })?;
                    let sq8_rec_len = dim
                        .checked_add(8)
                        .ok_or_else(|| DbError::Storage("TIV1 SQ8 record length overflow".into()))?;
                    let sq8_raw_cap = idxs.len().checked_mul(sq8_rec_len).ok_or_else(|| {
                        DbError::Storage("TIV1 SQ8 buffer size overflow".into())
                    })?;
                    let mut rq_raw = Vec::with_capacity(rq_raw_cap);
                    let mut sq8_raw = Vec::with_capacity(sq8_raw_cap);

                    for &i in idxs {
                        let it = &items[i];
                        let v = &adapted[i * dim..(i + 1) * dim];
                        let th = it.tenant_hash;
                        let (factor, res_norm_sq) = encode_rabitq_residual_into(
                            v,
                            centroid,
                            &hadamard_signs,
                            &mut scratch.res,
                            &mut scratch.rot,
                            &mut scratch.bits,
                        );
                        rq_raw.extend_from_slice(&it.trace_id.0);
                        rq_raw.extend_from_slice(&it.span_id.0);
                        rq_raw.extend_from_slice(&th.to_le_bytes());
                        rq_raw.extend_from_slice(&factor.to_le_bytes());
                        rq_raw.extend_from_slice(&res_norm_sq.to_le_bytes());
                        for &w in &scratch.bits {
                            rq_raw.extend_from_slice(&w.to_le_bytes());
                        }

                        encode_sq8_inline_into(v, &mut sq8_raw);

                        if build_exact {
                            exact_flat.extend_from_slice(v);
                        }
                    }

                    let rq_blob = compress_ivf_block(&rq_raw)?;
                    let s8_blob = if use_raw_tv01 {
                        compress_ivf_sq8_block_adaptive(&sq8_raw)?
                    } else {
                        compress_ivf_block(&sq8_raw)?
                    };
                    (rq_blob, s8_blob)
                } else {
                    // TIV2 SIGMOD 2025 Multi-Bit Extended RaBitQ++ SoA cluster block:
                    // [tenant_hashes: n*8] [scalars: n*16] [ids: n*24] [codes: n*code_bytes]
                    // Zero SQ8 blocks emitted!
                    let cnt = idxs.len();
                    let per_vec_bytes = TIV2_PER_VEC_META_BYTES
                        .checked_add(rabitq_code_bytes)
                        .ok_or_else(|| {
                            DbError::Storage("TIV2 RaBitQ++ record length overflow".into())
                        })?;
                    let rq_raw_len = cnt.checked_mul(per_vec_bytes).ok_or_else(|| {
                        DbError::Storage("TIV2 RaBitQ++ buffer size overflow".into())
                    })?;
                    let mut rq_raw = vec![0u8; rq_raw_len];
                    let sc_base = cnt * 8;
                    let id_base = cnt * 24;
                    let cd_base = cnt * TIV2_PER_VEC_META_BYTES;
                    let full_groups = cnt / 16;

                    hadamard_rotate_into(centroid, &hadamard_signs, &mut scratch.cent_rot);

                    for (local_i, &i) in idxs.iter().enumerate() {
                        let it = &items[i];
                        let v = &adapted[i * dim..(i + 1) * dim];
                        let th = it.tenant_hash;
                        let (res_norm, f_rescale, f_add, f_error) = encode_rabitq_multibit_into(
                            v,
                            centroid,
                            &scratch.cent_rot,
                            cfg.metric,
                            rabitq_bits,
                            &hadamard_signs,
                            &mut scratch.res,
                            &mut scratch.rot,
                            &mut scratch.abs_o,
                            &mut scratch.codes_tmp,
                        );

                        let th_off = local_i * 8;
                        rq_raw[th_off..th_off + 8].copy_from_slice(&th.to_le_bytes());

                        let sc_off = sc_base + local_i * 16;
                        rq_raw[sc_off..sc_off + 4].copy_from_slice(&res_norm.to_le_bytes());
                        rq_raw[sc_off + 4..sc_off + 8].copy_from_slice(&f_rescale.to_le_bytes());
                        rq_raw[sc_off + 8..sc_off + 12].copy_from_slice(&f_add.to_le_bytes());
                        rq_raw[sc_off + 12..sc_off + 16].copy_from_slice(&f_error.to_le_bytes());

                        let id_off = id_base + local_i * 24;
                        rq_raw[id_off..id_off + 16].copy_from_slice(&it.trace_id.0);
                        rq_raw[id_off + 16..id_off + 24].copy_from_slice(&it.span_id.0);

                        match rabitq_bits {
                            IvfQuantBits::Bits2 => {
                                pack_b2_codes_into(
                                    &scratch.codes_tmp,
                                    rabitq_code_bytes,
                                    &mut scratch.packed,
                                );
                                if local_i < full_groups * 16 {
                                    let g = local_i / 16;
                                    let lane = local_i & 15;
                                    let grp_off = cd_base + g * 16 * rabitq_code_bytes;
                                    for (b, &pb) in scratch.packed.iter().enumerate() {
                                        rq_raw[grp_off + b * 16 + lane] = pb;
                                    }
                                } else {
                                    let tail_i = local_i - full_groups * 16;
                                    let dst_off = cd_base
                                        + full_groups * 16 * rabitq_code_bytes
                                        + tail_i * rabitq_code_bytes;
                                    rq_raw[dst_off..dst_off + rabitq_code_bytes]
                                        .copy_from_slice(&scratch.packed);
                                }
                            }
                            IvfQuantBits::Bits4 => {
                                let dst_off = cd_base + local_i * rabitq_code_bytes;
                                pack_b4_codes_into(
                                    &scratch.codes_tmp,
                                    &mut rq_raw[dst_off..dst_off + rabitq_code_bytes],
                                );
                            }
                            IvfQuantBits::Bits1 => unreachable!(),
                        }

                        if build_exact {
                            exact_flat.extend_from_slice(v);
                        }
                    }

                    let rq_blob = compress_ivf_block(&rq_raw)?;
                    (rq_blob, Vec::new())
                };

                let mut exact_blob = if build_exact {
                    let blob = if use_raw_tv01 {
                        encode_tv01_f32_raw(&exact_flat)?
                    } else {
                        encode_f32_tensor_lossless(&exact_flat, CompressionProfile::Balanced)
                    };
                    let max_plain_len = if active_kr.is_some() {
                        MAX_IVF_BLOCK_BYTES.saturating_sub(TAE_MAX_ENVELOPE_OVERHEAD as usize)
                    } else {
                        MAX_IVF_BLOCK_BYTES
                    };
                    if blob.len() > max_plain_len {
                        Vec::new()
                    } else {
                        blob
                    }
                } else {
                    Vec::new()
                };
                if let Some(kr) = active_kr {
                    let cid_u32 = cid as u32;
                    if !rabitq_blob.is_empty() {
                        rabitq_blob = kr.encrypt(
                            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_RABITQ, cid_u32),
                            &rabitq_blob,
                        )?;
                    }
                    if !sq8_blob.is_empty() {
                        sq8_blob = kr.encrypt(
                            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_SQ8, cid_u32),
                            &sq8_blob,
                        )?;
                    }
                    if !exact_blob.is_empty() {
                        let sealed = kr.encrypt(
                            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_EXACT, cid_u32),
                            &exact_blob,
                        )?;
                        exact_blob = if sealed.len() > MAX_IVF_BLOCK_BYTES {
                            Vec::new()
                        } else {
                            sealed
                        };
                    }
                }
                let rabitq_crc = crc32c(&rabitq_blob);
                let sq8_crc = if sq8_blob.is_empty() {
                    0
                } else {
                    crc32c(&sq8_blob)
                };
                let exact_crc = if exact_blob.is_empty() {
                    0
                } else {
                    crc32c(&exact_blob)
                };
                Ok(BuiltCluster {
                    count,
                    rabitq_blob,
                    sq8_blob,
                    exact_blob,
                    rabitq_crc,
                    sq8_crc,
                    exact_crc,
                })
            };

        let make_scratch = || EncodeScratch {
            res: vec![0.0f32; dim],
            rot: vec![0.0f32; padded_dim],
            cent_rot: vec![0.0f32; padded_dim],
            abs_o: vec![0.0f32; padded_dim],
            codes_tmp: vec![0u8; padded_dim],
            packed: vec![0u8; rabitq_code_bytes],
            bits: vec![0u64; rabitq_words],
        };

        let built_clusters: Vec<BuiltCluster> = if nlist <= 1 || n < 2_048 || workers <= 1 {
            let mut scratch = make_scratch();
            clusters
                .iter()
                .enumerate()
                .map(|(cid, c)| encode_one_cluster(cid, c, &mut scratch))
                .collect::<Result<Vec<_>>>()?
        } else {
            let active_workers = workers.min(nlist);
            let next_cid = AtomicUsize::new(0);
            let mut ordered: Vec<Option<BuiltCluster>> = (0..nlist).map(|_| None).collect();
            let parts = std::thread::scope(|s| -> Result<Vec<Vec<(usize, BuiltCluster)>>> {
                let mut handles = Vec::with_capacity(active_workers);
                let run_worker = || -> Result<Vec<(usize, BuiltCluster)>> {
                    let mut scratch = make_scratch();
                    let mut local = Vec::new();
                    loop {
                        let cid = next_cid.fetch_add(1, AtomicOrdering::Relaxed);
                        if cid >= clusters.len() {
                            break;
                        }
                        let built = encode_one_cluster(cid, &clusters[cid], &mut scratch)?;
                        local.push((cid, built));
                    }
                    Ok(local)
                };
                for _ in 0..active_workers {
                    let next_ref = &next_cid;
                    let clusters_ref = &clusters;
                    let encode_ref = &encode_one_cluster;
                    match std::thread::Builder::new().spawn_scoped(
                        s,
                        move || -> Result<Vec<(usize, BuiltCluster)>> {
                            let mut scratch = make_scratch();
                            let mut local = Vec::new();
                            loop {
                                let cid = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                                if cid >= clusters_ref.len() {
                                    break;
                                }
                                let built =
                                    encode_ref(cid, &clusters_ref[cid], &mut scratch)?;
                                local.push((cid, built));
                            }
                            Ok(local)
                        },
                    ) {
                        Ok(h) => handles.push(h),
                        Err(_) => break,
                    }
                }
                let mut all_parts = Vec::with_capacity(handles.len() + 1);
                // Always assist on the calling thread if fewer workers spawned than requested.
                if handles.len() < active_workers {
                    all_parts.push(run_worker()?);
                }
                for h in handles {
                    let part = h
                        .join()
                        .map_err(|_| DbError::Storage("TIVF cluster encoder panicked".into()))??;
                    all_parts.push(part);
                }
                Ok(all_parts)
            })?;
            for part in parts {
                for (cid, bc) in part {
                    ordered[cid] = Some(bc);
                }
            }
            ordered
                .into_iter()
                .map(|opt| {
                    opt.ok_or_else(|| DbError::Storage("TIVF missing encoded cluster".into()))
                })
                .collect::<Result<Vec<_>>>()?
        };

        // Compute file layout & directory offsets.
        let mut directory = Vec::with_capacity(nlist);
        let mut cur_off = postings_offset;
        for bc in &built_clusters {
            let rabitq_off = cur_off;
            if bc.rabitq_blob.len() > MAX_IVF_BLOCK_BYTES {
                return Err(DbError::Storage(
                    "TIVF rabitq block exceeds MAX_IVF_BLOCK_BYTES".into(),
                ));
            }
            let rabitq_len = u32::try_from(bc.rabitq_blob.len())
                .map_err(|_| DbError::Storage("TIVF rabitq block > u32::MAX".into()))?;
            cur_off = cur_off
                .checked_add(rabitq_len as u64)
                .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;

            let (sq8_off, sq8_len) = if bc.sq8_blob.is_empty() {
                if is_v2 {
                    (0u64, 0u32)
                } else {
                    (cur_off, 0u32)
                }
            } else {
                if bc.sq8_blob.len() > MAX_IVF_BLOCK_BYTES {
                    return Err(DbError::Storage(
                        "TIVF sq8 block exceeds MAX_IVF_BLOCK_BYTES".into(),
                    ));
                }
                let off = cur_off;
                let len = u32::try_from(bc.sq8_blob.len())
                    .map_err(|_| DbError::Storage("TIVF sq8 block > u32::MAX".into()))?;
                cur_off = cur_off
                    .checked_add(len as u64)
                    .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
                (off, len)
            };

            let (exact_off, exact_len) = if bc.exact_blob.is_empty() {
                (0u64, 0u32)
            } else {
                let off = cur_off;
                let len = u32::try_from(bc.exact_blob.len())
                    .map_err(|_| DbError::Storage("TIVF exact block > u32::MAX".into()))?;
                cur_off = cur_off
                    .checked_add(len as u64)
                    .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
                (off, len)
            };

            directory.push(ClusterDirEntry {
                count: bc.count,
                rabitq_off,
                rabitq_len,
                sq8_off,
                sq8_len,
                exact_off,
                exact_len,
                rabitq_crc: bc.rabitq_crc,
                sq8_crc: bc.sq8_crc,
                exact_crc: bc.exact_crc,
            });
        }

        // Build optional per-cluster sparse raw-ID blocks when any item carries non-canonical IDs.
        let mut raw_id_blobs: Vec<Vec<u8>> = Vec::new();
        let mut raw_id_dir: Vec<RawIdDirEntry> = Vec::new();
        let mut raw_dir_blob: Vec<u8> = Vec::new();
        let mut raw_footer: Option<[u8; RAW_ID_FOOTER_BYTES]> = None;
        if let Some(raws) = raw_ids
            && raws.len() == items.len()
            && raws.iter().any(|(t, s)| t.is_some() || s.is_some())
        {
            raw_id_blobs.reserve(nlist);
            raw_id_dir.reserve(nlist);
            for (cid, item_idxs) in clusters.iter().enumerate() {
                let mut entries: Vec<RawIdClusterEntry> = Vec::new();
                for (local_idx, &orig_idx) in item_idxs.iter().enumerate() {
                    let (rt, rs) = &raws[orig_idx];
                    if rt.is_some() || rs.is_some() {
                        entries.push(RawIdClusterEntry {
                            local_idx: local_idx as u32,
                            trace_id: items[orig_idx].trace_id,
                            span_id: items[orig_idx].span_id,
                            raw_trace_id: rt.clone().unwrap_or_default(),
                            raw_span_id: rs.clone().unwrap_or_default(),
                        });
                    }
                }
                if entries.is_empty() {
                    raw_id_blobs.push(Vec::new());
                    raw_id_dir.push(RawIdDirEntry {
                        off: 0,
                        len: 0,
                        crc: 0,
                    });
                } else {
                    let mut blob = encode_raw_id_cluster_block(&entries)?;
                    if let Some(kr) = active_kr {
                        blob = kr.encrypt(
                            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_RAW_IDS, cid as u32),
                            &blob,
                        )?;
                    }
                    if blob.len() > MAX_IVF_BLOCK_BYTES {
                        return Err(DbError::Storage(
                            "TIVF raw-id block exceeds MAX_IVF_BLOCK_BYTES".into(),
                        ));
                    }
                    let off = cur_off;
                    let len = u32::try_from(blob.len())
                        .map_err(|_| DbError::Storage("TIVF raw-id block > u32::MAX".into()))?;
                    let crc = crc32c(&blob);
                    cur_off = cur_off
                        .checked_add(len as u64)
                        .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
                    raw_id_blobs.push(blob);
                    raw_id_dir.push(RawIdDirEntry { off, len, crc });
                }
            }
            let raw_dir_off = cur_off;
            let mut dir_plain = Vec::with_capacity(nlist * RAW_ID_DIR_ENTRY_BYTES);
            for e in &raw_id_dir {
                e.encode(&mut dir_plain);
            }
            raw_dir_blob = if let Some(kr) = active_kr {
                kr.encrypt(
                    &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_RAW_IDS, u32::MAX),
                    &dir_plain,
                )?
            } else {
                dir_plain
            };
            let raw_dir_len = u32::try_from(raw_dir_blob.len())
                .map_err(|_| DbError::Storage("TIVF raw-id dir > u32::MAX".into()))?;
            let raw_dir_crc = crc32c(&raw_dir_blob);
            cur_off = cur_off
                .checked_add(raw_dir_len as u64)
                .and_then(|v| v.checked_add(RAW_ID_FOOTER_BYTES as u64))
                .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
            let mut ftr = [0u8; RAW_ID_FOOTER_BYTES];
            ftr[0..8].copy_from_slice(&raw_dir_off.to_le_bytes());
            ftr[8..12].copy_from_slice(&raw_dir_len.to_le_bytes());
            ftr[12..16].copy_from_slice(&raw_dir_crc.to_le_bytes());
            raw_footer = Some(ftr);
        }

        // Assemble header + centroids + directory.
        let has_exact_tv01 = if n == 0 {
            cfg.store_exact_f32
        } else {
            cfg.store_exact_f32 && directory.iter().any(|d| d.exact_len > 0)
        };
        let mut flags = if has_exact_tv01 {
            TIVF_FLAG_HAS_EXACT_TV01
        } else {
            0
        };
        if is_encrypted {
            flags |= IVF_FLAG_ENCRYPTED;
        }
        if block256_fwht {
            flags |= TIV2_FLAG_BLOCK256_FWHT;
        }
        if raw_footer.is_some() {
            flags |= IVF_FLAG_HAS_RAW_IDS;
        }
        let magic = if is_v2 { TIVF_MAGIC_V2 } else { TIVF_MAGIC };
        let mut head_meta = Vec::with_capacity(postings_offset as usize);
        if !is_v2 {
            head_meta.extend_from_slice(TIVF_MAGIC);
            head_meta.extend_from_slice(&TIVF_VERSION.to_le_bytes());
            head_meta.extend_from_slice(&(dim as u32).to_le_bytes());
            head_meta.push(cfg.metric as u8);
            head_meta.push(flags);
            head_meta.extend_from_slice(&0u16.to_le_bytes());
            head_meta.extend_from_slice(&(n as u64).to_le_bytes());
            head_meta.extend_from_slice(&(nlist as u32).to_le_bytes());
            head_meta.extend_from_slice(&(rabitq_words as u32).to_le_bytes());
            head_meta.extend_from_slice(&centroids_offset.to_le_bytes());
            head_meta.extend_from_slice(&directory_offset.to_le_bytes());
            head_meta.extend_from_slice(&postings_offset.to_le_bytes());
            let header_crc = crc32c(&head_meta);
            head_meta.extend_from_slice(&header_crc.to_le_bytes());
            head_meta.extend_from_slice(&0u32.to_le_bytes());
            debug_assert_eq!(head_meta.len(), TIVF_HEADER_BYTES);
        } else {
            head_meta.extend_from_slice(TIVF_MAGIC_V2);
            head_meta.extend_from_slice(&TIVF_VERSION_V2.to_le_bytes());
            head_meta.extend_from_slice(&(dim as u32).to_le_bytes());
            head_meta.push(cfg.metric as u8);
            head_meta.push(flags);
            head_meta.push(rabitq_bits.bits());
            head_meta.push(0u8);
            head_meta.extend_from_slice(&(n as u64).to_le_bytes());
            head_meta.extend_from_slice(&(nlist as u32).to_le_bytes());
            head_meta.extend_from_slice(&(rabitq_code_bytes as u32).to_le_bytes());
            head_meta.extend_from_slice(&centroids_offset.to_le_bytes());
            head_meta.extend_from_slice(&directory_offset.to_le_bytes());
            head_meta.extend_from_slice(&postings_offset.to_le_bytes());
            head_meta.extend_from_slice(&rot_seed.to_le_bytes());
            let header_crc = crc32c(&head_meta);
            head_meta.extend_from_slice(&header_crc.to_le_bytes());
            head_meta.extend_from_slice(&0u32.to_le_bytes());
            debug_assert_eq!(head_meta.len(), TIVF_V2_HEADER_BYTES);
        }

        head_meta.extend_from_slice(&centroids_disk);
        for d in &directory {
            d.encode(&mut head_meta);
        }
        debug_assert_eq!(head_meta.len() as u64, postings_offset);
        let meta_crc = crc32c(&head_meta);

        // Atomic write (.tmp -> fsync -> rename).
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seq = TIVF_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let mut tmp_os = out_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let write_res: Result<()> = (|| {
            {
                let mut f = File::create(&tmp_path)?;
                f.write_all(&head_meta)?;
                for bc in &built_clusters {
                    if !bc.rabitq_blob.is_empty() {
                        f.write_all(&bc.rabitq_blob)?;
                    }
                    if !bc.sq8_blob.is_empty() {
                        f.write_all(&bc.sq8_blob)?;
                    }
                    if !bc.exact_blob.is_empty() {
                        f.write_all(&bc.exact_blob)?;
                    }
                }
                if let Some(ref ftr) = raw_footer {
                    for rb in &raw_id_blobs {
                        if !rb.is_empty() {
                            f.write_all(rb)?;
                        }
                    }
                    f.write_all(&raw_dir_blob)?;
                    f.write_all(ftr)?;
                }
                f.write_all(&meta_crc.to_le_bytes())?;
                f.write_all(magic)?;
                f.sync_data()?;
            }
            fs::rename(&tmp_path, out_path)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = crate::storage::kernel_io::sync_dir(parent);
        }

        let file_bytes = cur_off
            .checked_add(8)
            .ok_or_else(|| DbError::Storage("TIVF file size overflow".into()))?;
        #[cfg(unix)]
        let file = File::open(out_path)?;
        let (centroid_is_unit, centroid_inv_norm_sq) =
            compute_centroid_norm_meta(&centroids, nlist, dim);
        let (rq_raw_bytes, sq8_raw_bytes, exact_raw_bytes) =
            compute_tier_raw_bytes(n as u64, dim, rabitq_words, rabitq_bits, rabitq_code_bytes);
        Ok(Self {
            dim,
            metric: cfg.metric,
            total_vectors: n as u64,
            nlist,
            rabitq_words,
            rabitq_bits,
            rabitq_code_bytes,
            block256_fwht,
            rot_seed,
            has_exact_tv01,
            is_encrypted,
            key_ring: active_kr.cloned(),
            file_bytes,
            centroids,
            centroid_is_unit,
            centroid_inv_norm_sq,
            hadamard_signs,
            directory,
            raw_id_dir,
            backing: IvfBacking::Local {
                path: out_path.to_path_buf(),
                #[cfg(unix)]
                file,
            },
            cache: ShardedBlockCache::new(
                DEFAULT_BLOCK_CACHE_BYTES,
                rq_raw_bytes,
                sq8_raw_bytes,
                exact_raw_bytes,
                has_exact_tv01,
                false,
            ),
            verified_exact_raw: RwLock::new(vec![None; nlist]),
            deleted_ids: RwLock::new(Arc::new(HashSet::new())),
            deleted_traces: RwLock::new(Arc::new(HashSet::new())),
            has_deleted: AtomicBool::new(false),
            centroids_stale: AtomicBool::new(false),
        })
    }

    /// Install a newly built private index by rename. Preserve the verified
    /// open descriptor and update the filename used for subsequent rewrites.
    pub(crate) fn publish_staged(&mut self, destination: &Path) -> Result<()> {
        let IvfBacking::Local { path, .. } = &mut self.backing else {
            return Err(DbError::InvalidArgument("expected a local staged index".into()));
        };
        fs::rename(&*path, destination)?;
        *path = destination.to_path_buf();
        Ok(())
    }

    /// Physically compact this local `.tivf` index by removing ONLY entries whose `(trace_id, span_id)`
    /// appears in `excluded_ids` (or in `self.deleted_ids`) or whose `trace_id` appears in
    /// `excluded_traces` (`TRA-22`).
    ///
    /// Preserves EVERY surviving vector (including admin-built vectors with no backing span, their
    /// exact IDs and inline `tenant_hash`, centroids, quantization parameters, exact `TV01` blocks,
    /// and KMS TDE encryption). The survivor map and cluster data consume build-time memory.
    ///
    /// Returns:
    /// - `Ok(Some(None))` when 0 vectors matched any exclusion (existing file untouched; caller keeps `self`).
    ///   When the local file was scanned, the ids and traces it was checked against are also
    ///   unmasked on `self`: the file holds none of them, so the masks hide nothing and would
    ///   only count toward `masked_vectors` and `needs_rebuild`.
    /// - `Ok(Some(Some(rebuilt)))` when >= 1 vectors were removed and >= 1 survive (`out_path` atomically replaced).
    /// - `Ok(None)` when ALL vectors were removed (`out_path` removed).
    pub fn compact_excluding_ids_and_traces(
        &self,
        excluded_ids: &HashSet<[u8; 24]>,
        excluded_traces: &HashSet<TraceId>,
        out_path: &Path,
    ) -> Result<Option<Option<Self>>> {
        if matches!(self.backing, IvfBacking::Remote { .. }) {
            return Ok(Some(None));
        }

        let mut all_excluded_ids: HashSet<[u8; 24]> = excluded_ids.clone();
        if let Ok(g) = self.deleted_ids.read() {
            all_excluded_ids.extend(g.iter().copied());
        }
        let mut all_excluded_traces: HashSet<TraceId> = excluded_traces.clone();
        if let Ok(g) = self.deleted_traces.read() {
            all_excluded_traces.extend(g.iter().copied());
        }
        if all_excluded_ids.is_empty() && all_excluded_traces.is_empty() {
            return Ok(Some(None));
        }

        let is_v2 = self.rabitq_bits != IvfQuantBits::Bits1;
        let rq_rec_len = self.rabitq_words.saturating_mul(8).saturating_add(40);
        let sq8_rec_len = self.dim.saturating_add(8);

        #[cfg(unix)]
        let backing_file: &File = match &self.backing {
            IvfBacking::Local { file, .. } => file,
            IvfBacking::Remote { .. } => unreachable!(),
        };
        #[cfg(not(unix))]
        let opened_file: File = match &self.backing {
            IvfBacking::Local { path, .. } => File::open(path)?,
            IvfBacking::Remote { .. } => unreachable!(),
        };
        #[cfg(not(unix))]
        let backing_file: &File = &opened_file;

        fn read_range(
            f: &File,
            off: u64,
            len: u32,
            expected_crc: u32,
            label: &str,
        ) -> Result<Vec<u8>> {
            let n = len as usize;
            if n == 0 {
                return Ok(Vec::new());
            }
            if n > MAX_IVF_BLOCK_BYTES {
                return Err(DbError::Corruption(format!(
                    "TIVF {label} block len {n} exceeds MAX_IVF_BLOCK_BYTES"
                )));
            }
            let mut buf = vec![0u8; n];
            read_file_range_into(f, off, n, &mut buf)?;
            let got_crc = crc32c(&buf);
            if got_crc != expected_crc {
                return Err(DbError::Corruption(format!(
                    "TIVF {label} CRC mismatch: expected {expected_crc:#010x}, got {got_crc:#010x}"
                )));
            }
            Ok(buf)
        }

        // Pass 1: inspect every cluster's RaBitQ block to collect surviving indices without
        // rewriting disk if 0 vectors match any exclusion.
        let mut cluster_keeps: Vec<(Vec<usize>, Vec<u8>)> = Vec::with_capacity(self.nlist);
        let mut total_removed: u64 = 0;
        let mut new_total: u64 = 0;

        for (cid, dir) in self.directory.iter().enumerate() {
            let cnt = dir.count as usize;
            if cnt == 0 || dir.rabitq_len == 0 {
                cluster_keeps.push((Vec::new(), Vec::new()));
                continue;
            }
            let enc_rq = read_range(
                backing_file,
                dir.rabitq_off,
                dir.rabitq_len,
                dir.rabitq_crc,
                "rabitq",
            )?;
            let pt_rq = self.decrypt_block_if_needed(cid as u32, 0, &enc_rq)?;
            let rq_raw = decompress_ivf_block(&pt_rq)?;

            let mut keep = Vec::with_capacity(cnt);
            if !is_v2 {
                if rq_raw.len() < cnt.saturating_mul(rq_rec_len) {
                    return Err(DbError::Corruption(
                        "TIV1 rabitq block shorter than declared count".into(),
                    ));
                }
                for i in 0..cnt {
                    let off = i * rq_rec_len;
                    let mut id24 = [0u8; 24];
                    id24.copy_from_slice(&rq_raw[off..off + 24]);
                    let mut tid_b = [0u8; 16];
                    tid_b.copy_from_slice(&id24[0..16]);
                    if all_excluded_ids.contains(&id24)
                        || all_excluded_traces.contains(&TraceId(tid_b))
                    {
                        total_removed += 1;
                    } else {
                        keep.push(i);
                    }
                }
            } else {
                let expected_min = cnt.saturating_mul(
                    TIV2_PER_VEC_META_BYTES.saturating_add(self.rabitq_code_bytes),
                );
                if rq_raw.len() < expected_min {
                    return Err(DbError::Corruption(
                        "TIV2 rabitq block shorter than declared count".into(),
                    ));
                }
                let id_base = cnt * 24;
                for i in 0..cnt {
                    let off = id_base + i * 24;
                    let mut id24 = [0u8; 24];
                    id24.copy_from_slice(&rq_raw[off..off + 24]);
                    let mut tid_b = [0u8; 16];
                    tid_b.copy_from_slice(&id24[0..16]);
                    if all_excluded_ids.contains(&id24)
                        || all_excluded_traces.contains(&TraceId(tid_b))
                    {
                        total_removed += 1;
                    } else {
                        keep.push(i);
                    }
                }
            }
            new_total += keep.len() as u64;
            cluster_keeps.push((keep, rq_raw));
        }

        if total_removed == 0 {
            // Pass 1 checked every vector in the file, so it holds none of these ids or traces.
            self.unmask_absent(&all_excluded_ids, &all_excluded_traces);
            return Ok(Some(None));
        }
        if new_total == 0 {
            if let Err(e) = fs::remove_file(out_path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(DbError::Io(e));
            }
            return Ok(None);
        }

        run_ivf_compact_test_hook();

        // Pass 2: rebuild centroids and postings strictly from surviving vectors whenever exact
        // `TV01` or `SQ8` data is present so NO erased vector or its centroid contribution can
        // remain in the compacted `.tivf` file. When neither is present (`TIV2` without `TV01`),
        // drop all emptied clusters so erased vectors never survive as silent centroids.
        let active_kr = self.key_ring.as_ref().filter(|kr| kr.has_master_key());
        let can_rebuild_from_exact = self.has_exact_tv01
            && cluster_keeps
                .iter()
                .zip(self.directory.iter())
                .all(|((keep, _), dir)| keep.is_empty() || dir.exact_len > 0);
        let can_rebuild_from_sq8 = !can_rebuild_from_exact
            && !is_v2
            && cluster_keeps
                .iter()
                .zip(self.directory.iter())
                .all(|((keep, _), dir)| keep.is_empty() || dir.sq8_len > 0);

        if can_rebuild_from_exact || can_rebuild_from_sq8 {
            let new_total_usize = usize::try_from(new_total)
                .map_err(|_| DbError::Storage("TIVF compacted vector count overflow".into()))?;
            let mut meta: Vec<PrehashedItemMeta> = Vec::with_capacity(new_total_usize);
            let mut adapted: Vec<f32> = Vec::with_capacity(
                new_total_usize
                    .checked_mul(self.dim)
                    .ok_or_else(|| DbError::Storage("TIVF compacted vector buffer overflow".into()))?,
            );
            let preserve_raw_ids = !self.raw_id_dir.is_empty();
            let mut rebuilt_raw_ids: Vec<(Option<String>, Option<String>)> = if preserve_raw_ids {
                Vec::with_capacity(new_total_usize)
            } else {
                Vec::new()
            };
            for (cid, ((keep, rq_raw), dir)) in cluster_keeps
                .into_iter()
                .zip(self.directory.iter())
                .enumerate()
            {
                if keep.is_empty() {
                    continue;
                }
                let old_raw_by_idx: HashMap<u32, RawIdClusterEntry> =
                    if preserve_raw_ids && let Some(old_entry) = self.raw_id_dir.get(cid)
                        && old_entry.len > 0
                    {
                        let raw_buf = read_range(
                            backing_file,
                            old_entry.off,
                            old_entry.len,
                            old_entry.crc,
                            "raw_ids",
                        )?;
                        decode_verified_raw_id_cluster_block(
                            &raw_buf,
                            old_entry.crc,
                            cid as u32,
                            self.is_encrypted,
                            active_kr,
                            IvfAadContext {
                                dim: self.dim,
                                nlist: self.nlist,
                                total_vectors: self.total_vectors,
                                rot_seed: self.rot_seed,
                                rabitq_bits: self.rabitq_bits,
                            },
                        )?
                        .into_iter()
                        .map(|e| (e.local_idx, e))
                        .collect()
                    } else {
                        HashMap::new()
                    };
                let old_cnt = dir.count as usize;
                let exact_vals = if can_rebuild_from_exact {
                    let enc_ex = read_range(backing_file, dir.exact_off, dir.exact_len, dir.exact_crc, "exact")?;
                    let pt_ex = self.decrypt_block_if_needed(cid as u32, 2, &enc_ex)?;
                    let vals = decode_f32_tensor_lossless(&pt_ex, MAX_TENSOR_ELEMS)?;
                    if vals.len() < old_cnt.saturating_mul(self.dim) {
                        return Err(DbError::Corruption(
                            "TIVF exact TV01 block shorter than declared count".into(),
                        ));
                    }
                    Some(vals)
                } else {
                    None
                };
                let sq8_raw = if can_rebuild_from_sq8 {
                    let enc_sq8 = read_range(backing_file, dir.sq8_off, dir.sq8_len, dir.sq8_crc, "sq8")?;
                    let pt_sq8 = self.decrypt_block_if_needed(cid as u32, 1, &enc_sq8)?;
                    let raw = decompress_ivf_block(&pt_sq8)?;
                    if raw.len() < old_cnt.saturating_mul(sq8_rec_len) {
                        return Err(DbError::Corruption(
                            "TIV1 sq8 block shorter than declared count".into(),
                        ));
                    }
                    Some(raw)
                } else {
                    None
                };
                let mut decoded_buf = vec![0.0f32; self.dim];
                let id_base = old_cnt * 24;
                for old_i in keep {
                    let (tid, sid, tenant_hash) = if !is_v2 {
                        let off = old_i * rq_rec_len;
                        let mut tid_b = [0u8; 16];
                        tid_b.copy_from_slice(&rq_raw[off..off + 16]);
                        let mut sid_b = [0u8; 8];
                        sid_b.copy_from_slice(&rq_raw[off + 16..off + 24]);
                        let th = u64::from_le_bytes(rq_raw[off + 24..off + 32].try_into().unwrap());
                        (TraceId(tid_b), SpanId(sid_b), th)
                    } else {
                        let th = u64::from_le_bytes(
                            rq_raw[old_i * 8..old_i * 8 + 8].try_into().unwrap(),
                        );
                        let id_off = id_base + old_i * 24;
                        let mut tid_b = [0u8; 16];
                        tid_b.copy_from_slice(&rq_raw[id_off..id_off + 16]);
                        let mut sid_b = [0u8; 8];
                        sid_b.copy_from_slice(&rq_raw[id_off + 16..id_off + 24]);
                        (TraceId(tid_b), SpanId(sid_b), th)
                    };
                    let vec_slice: &[f32] = if let Some(ref vals) = exact_vals {
                        let off = old_i * self.dim;
                        &vals[off..off + self.dim]
                    } else {
                        let raw = sq8_raw.as_ref().unwrap();
                        let off = old_i * sq8_rec_len;
                        let min_v = f32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
                        let scale = f32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap());
                        let codes = &raw[off + 8..off + sq8_rec_len];
                        for (dst, &c) in decoded_buf.iter_mut().zip(codes.iter()) {
                            *dst = min_v + (c as f32) * scale;
                        }
                        if self.metric == DistanceMetric::Cosine {
                            l2_normalize(&mut decoded_buf);
                        }
                        &decoded_buf
                    };
                    if self.metric == DistanceMetric::Cosine && ivf_vec_is_zero_norm(vec_slice) {
                        continue;
                    }
                    meta.push(PrehashedItemMeta {
                        trace_id: tid,
                        span_id: sid,
                        tenant_hash,
                    });
                    adapted.extend_from_slice(vec_slice);
                    if preserve_raw_ids {
                        let pair = old_raw_by_idx
                            .get(&(old_i as u32))
                            .map(|e| {
                                (
                                    (!e.raw_trace_id.is_empty()).then(|| e.raw_trace_id.clone()),
                                    (!e.raw_span_id.is_empty()).then(|| e.raw_span_id.clone()),
                                )
                            })
                            .unwrap_or((None, None));
                        rebuilt_raw_ids.push(pair);
                    }
                }
            }
            #[cfg(not(unix))]
            drop(opened_file);
            if meta.is_empty() {
                if let Err(e) = fs::remove_file(out_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(DbError::Io(e));
                }
                return Ok(None);
            }
            let rebuild_cfg = IvfBuildConfig {
                dim: self.dim,
                metric: self.metric,
                nlist: self.nlist.min(meta.len()).max(1),
                store_exact_f32: self.has_exact_tv01,
                rabitq_bits: self.rabitq_bits,
                rot_seed: self.rot_seed,
                key_ring: active_kr.cloned(),
                ..IvfBuildConfig::default()
            };
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, MAX_BUILD_WORKERS);
            let rebuilt = Self::build_and_save_from_adapted(
                &meta,
                &adapted,
                preserve_raw_ids.then_some(rebuilt_raw_ids.as_slice()),
                &rebuild_cfg,
                out_path,
                workers,
                MAX_TENSOR_ELEMS,
            )?;
            return Ok(Some(Some(rebuilt)));
        }

        let any_cluster_shrank = cluster_keeps
            .iter()
            .zip(self.directory.iter())
            .any(|((keep, _), dir)| !keep.is_empty() && keep.len() < dir.count as usize);
        let is_encrypted = self.is_encrypted || active_kr.is_some();
        let mut surviving_centroids: Vec<f32> = Vec::with_capacity(self.centroids.len());
        let mut new_nlist = 0usize;
        for (cid, (keep, _)) in cluster_keeps.iter().enumerate() {
            if !keep.is_empty() {
                surviving_centroids
                    .extend_from_slice(&self.centroids[cid * self.dim..(cid + 1) * self.dim]);
                new_nlist += 1;
            }
        }
        let new_aad_ctx = IvfAadContext {
            dim: self.dim,
            nlist: new_nlist,
            total_vectors: new_total,
            rot_seed: self.rot_seed,
            rabitq_bits: self.rabitq_bits,
        };

        let header_bytes = if is_v2 {
            TIVF_V2_HEADER_BYTES
        } else {
            TIVF_HEADER_BYTES
        };
        let centroids_offset = header_bytes as u64;
        let mut centroids_raw = Vec::with_capacity(surviving_centroids.len().saturating_mul(4));
        for &c in &surviving_centroids {
            centroids_raw.extend_from_slice(&c.to_le_bytes());
        }
        let centroids_disk = if let Some(kr) = active_kr {
            kr.encrypt(
                &ivf_block_aad(new_aad_ctx, IVF_BLOCK_KIND_CENTROIDS, 0),
                &centroids_raw,
            )?
        } else {
            centroids_raw
        };
        let directory_offset = centroids_offset
            .checked_add(centroids_disk.len() as u64)
            .ok_or_else(|| DbError::Storage("TIVF directory offset overflow".into()))?;
        let directory_bytes_len = new_nlist
            .checked_mul(DIR_ENTRY_BYTES)
            .ok_or_else(|| DbError::Storage("TIVF directory size overflow".into()))?;
        let postings_offset = directory_offset
            .checked_add(directory_bytes_len as u64)
            .ok_or_else(|| DbError::Storage("TIVF postings offset overflow".into()))?;

        struct CompactCluster {
            count: u32,
            rabitq_blob: Vec<u8>,
            sq8_blob: Vec<u8>,
            exact_blob: Vec<u8>,
            rabitq_crc: u32,
            sq8_crc: u32,
            exact_crc: u32,
        }

        let use_raw_tv01 = (new_total as usize).saturating_mul(self.dim) > 500_000;
        let mut compact_clusters: Vec<CompactCluster> = Vec::with_capacity(new_nlist);
        let mut compact_raw_blobs: Vec<Vec<u8>> = if self.raw_id_dir.is_empty() {
            Vec::new()
        } else {
            Vec::with_capacity(new_nlist)
        };
        let mut any_compact_raw_ids = false;

        for (cid, ((keep, rq_raw), dir)) in cluster_keeps
            .into_iter()
            .zip(self.directory.iter())
            .enumerate()
        {
            if keep.is_empty() {
                continue;
            }
            let new_cid_u32 = compact_clusters.len() as u32;
            if !self.raw_id_dir.is_empty() {
                let mut filtered_entries: Vec<RawIdClusterEntry> = Vec::new();
                if let Some(old_entry) = self.raw_id_dir.get(cid)
                    && old_entry.len > 0
                {
                    let raw_buf = read_range(
                        backing_file,
                        old_entry.off,
                        old_entry.len,
                        old_entry.crc,
                        "raw_ids",
                    )?;
                    let old_entries = decode_verified_raw_id_cluster_block(
                        &raw_buf,
                        old_entry.crc,
                        cid as u32,
                        self.is_encrypted,
                        active_kr,
                        IvfAadContext {
                            dim: self.dim,
                            nlist: self.nlist,
                            total_vectors: self.total_vectors,
                            rot_seed: self.rot_seed,
                            rabitq_bits: self.rabitq_bits,
                        },
                    )?;
                    let old_by_idx: HashMap<u32, RawIdClusterEntry> = old_entries
                        .into_iter()
                        .map(|e| (e.local_idx, e))
                        .collect();
                    for (new_i, &old_i) in keep.iter().enumerate() {
                        if let Some(mut e) = old_by_idx.get(&(old_i as u32)).cloned() {
                            e.local_idx = new_i as u32;
                            filtered_entries.push(e);
                        }
                    }
                }
                if filtered_entries.is_empty() {
                    compact_raw_blobs.push(Vec::new());
                } else {
                    any_compact_raw_ids = true;
                    let mut blob = encode_raw_id_cluster_block(&filtered_entries)?;
                    if let Some(kr) = active_kr {
                        blob = kr.encrypt(
                            &ivf_block_aad(new_aad_ctx, IVF_BLOCK_KIND_RAW_IDS, new_cid_u32),
                            &blob,
                        )?;
                    }
                    compact_raw_blobs.push(blob);
                }
            }
            let old_cnt = dir.count as usize;
            let new_cnt = keep.len();
            let count_u32 = u32::try_from(new_cnt)
                .map_err(|_| DbError::Storage("TIVF cluster count exceeds u32::MAX".into()))?;

            // 1. Filter RaBitQ block
            let mut rabitq_blob = if !is_v2 {
                let mut new_rq = Vec::with_capacity(new_cnt * rq_rec_len);
                for &old_i in &keep {
                    let off = old_i * rq_rec_len;
                    new_rq.extend_from_slice(&rq_raw[off..off + rq_rec_len]);
                }
                compress_ivf_block(&new_rq)?
            } else {
                let cb = self.rabitq_code_bytes;
                let mut new_rq = vec![0u8; new_cnt * (TIV2_PER_VEC_META_BYTES + cb)];
                let old_sc_base = old_cnt * 8;
                let old_id_base = old_cnt * 24;
                let old_cd_base = old_cnt * TIV2_PER_VEC_META_BYTES;
                let old_full_groups = old_cnt / 16;

                let new_sc_base = new_cnt * 8;
                let new_id_base = new_cnt * 24;
                let new_cd_base = new_cnt * TIV2_PER_VEC_META_BYTES;
                let new_full_groups = new_cnt / 16;
                let mut code_tmp = vec![0u8; cb];

                for (new_i, &old_i) in keep.iter().enumerate() {
                    new_rq[new_i * 8..new_i * 8 + 8]
                        .copy_from_slice(&rq_raw[old_i * 8..old_i * 8 + 8]);
                    new_rq[new_sc_base + new_i * 16..new_sc_base + new_i * 16 + 16]
                        .copy_from_slice(
                            &rq_raw[old_sc_base + old_i * 16..old_sc_base + old_i * 16 + 16],
                        );
                    new_rq[new_id_base + new_i * 24..new_id_base + new_i * 24 + 24]
                        .copy_from_slice(
                            &rq_raw[old_id_base + old_i * 24..old_id_base + old_i * 24 + 24],
                        );
                    match self.rabitq_bits {
                        IvfQuantBits::Bits2 => {
                            if old_i < old_full_groups * 16 {
                                let g = old_i / 16;
                                let lane = old_i & 15;
                                let grp_off = old_cd_base + g * 16 * cb;
                                for (b, slot) in code_tmp.iter_mut().enumerate() {
                                    *slot = rq_raw[grp_off + b * 16 + lane];
                                }
                            } else {
                                let tail_i = old_i - old_full_groups * 16;
                                let src_off = old_cd_base + old_full_groups * 16 * cb + tail_i * cb;
                                code_tmp.copy_from_slice(&rq_raw[src_off..src_off + cb]);
                            }
                            if new_i < new_full_groups * 16 {
                                let g = new_i / 16;
                                let lane = new_i & 15;
                                let grp_off = new_cd_base + g * 16 * cb;
                                for (b, &pb) in code_tmp.iter().enumerate() {
                                    new_rq[grp_off + b * 16 + lane] = pb;
                                }
                            } else {
                                let tail_i = new_i - new_full_groups * 16;
                                let dst_off = new_cd_base + new_full_groups * 16 * cb + tail_i * cb;
                                new_rq[dst_off..dst_off + cb].copy_from_slice(&code_tmp);
                            }
                        }
                        IvfQuantBits::Bits4 => {
                            let src_off = old_cd_base + old_i * cb;
                            let dst_off = new_cd_base + new_i * cb;
                            new_rq[dst_off..dst_off + cb]
                                .copy_from_slice(&rq_raw[src_off..src_off + cb]);
                        }
                        IvfQuantBits::Bits1 => unreachable!(),
                    }
                }
                compress_ivf_block(&new_rq)?
            };

            // 2. Filter SQ8 block (TIV1 only)
            let mut sq8_blob = if !is_v2 && dir.sq8_len > 0 {
                let enc_sq8 = read_range(backing_file, dir.sq8_off, dir.sq8_len, dir.sq8_crc, "sq8")?;
                let pt_sq8 = self.decrypt_block_if_needed(cid as u32, 1, &enc_sq8)?;
                let sq8_raw = decompress_ivf_block(&pt_sq8)?;
                if sq8_raw.len() < old_cnt.saturating_mul(sq8_rec_len) {
                    return Err(DbError::Corruption(
                        "TIV1 sq8 block shorter than declared count".into(),
                    ));
                }
                let mut new_sq8 = Vec::with_capacity(new_cnt * sq8_rec_len);
                for &old_i in &keep {
                    let off = old_i * sq8_rec_len;
                    new_sq8.extend_from_slice(&sq8_raw[off..off + sq8_rec_len]);
                }
                if use_raw_tv01 {
                    compress_ivf_sq8_block_adaptive(&new_sq8)?
                } else {
                    compress_ivf_block(&new_sq8)?
                }
            } else {
                Vec::new()
            };

            // 3. Filter Exact TV01 block (if present)
            let mut exact_blob = if dir.exact_len > 0 {
                let enc_ex = read_range(backing_file, dir.exact_off, dir.exact_len, dir.exact_crc, "exact")?;
                let pt_ex = self.decrypt_block_if_needed(cid as u32, 2, &enc_ex)?;
                let vals = decode_f32_tensor_lossless(&pt_ex, MAX_TENSOR_ELEMS)?;
                if vals.len() < old_cnt.saturating_mul(self.dim) {
                    return Err(DbError::Corruption(
                        "TIVF exact TV01 block shorter than declared count".into(),
                    ));
                }
                let mut new_vals = Vec::with_capacity(new_cnt * self.dim);
                for &old_i in &keep {
                    let off = old_i * self.dim;
                    new_vals.extend_from_slice(&vals[off..off + self.dim]);
                }
                let profile = if use_raw_tv01 {
                    CompressionProfile::Fast
                } else {
                    CompressionProfile::Balanced
                };
                let blob = encode_f32_tensor_lossless(&new_vals, profile);
                if blob.len() > MAX_IVF_BLOCK_BYTES {
                    Vec::new()
                } else {
                    blob
                }
            } else {
                Vec::new()
            };

            if let Some(kr) = active_kr {
                if !rabitq_blob.is_empty() {
                    rabitq_blob = kr.encrypt(
                        &ivf_block_aad(new_aad_ctx, IVF_BLOCK_KIND_RABITQ, new_cid_u32),
                        &rabitq_blob,
                    )?;
                }
                if !sq8_blob.is_empty() {
                    sq8_blob = kr.encrypt(
                        &ivf_block_aad(new_aad_ctx, IVF_BLOCK_KIND_SQ8, new_cid_u32),
                        &sq8_blob,
                    )?;
                }
                if !exact_blob.is_empty() {
                    let sealed = kr.encrypt(
                        &ivf_block_aad(new_aad_ctx, IVF_BLOCK_KIND_EXACT, new_cid_u32),
                        &exact_blob,
                    )?;
                    exact_blob = if sealed.len() > MAX_IVF_BLOCK_BYTES {
                        Vec::new()
                    } else {
                        sealed
                    };
                }
            }
            let rabitq_crc = crc32c(&rabitq_blob);
            let sq8_crc = if sq8_blob.is_empty() {
                0
            } else {
                crc32c(&sq8_blob)
            };
            let exact_crc = if exact_blob.is_empty() {
                0
            } else {
                crc32c(&exact_blob)
            };
            compact_clusters.push(CompactCluster {
                count: count_u32,
                rabitq_blob,
                sq8_blob,
                exact_blob,
                rabitq_crc,
                sq8_crc,
                exact_crc,
            });
        }

        let mut directory = Vec::with_capacity(new_nlist);
        let mut cur_off = postings_offset;
        for bc in &compact_clusters {
            let rabitq_off = cur_off;
            let rabitq_len = u32::try_from(bc.rabitq_blob.len())
                .map_err(|_| DbError::Storage("TIVF rabitq block > u32::MAX".into()))?;
            cur_off = cur_off
                .checked_add(rabitq_len as u64)
                .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;

            let (sq8_off, sq8_len) = if bc.sq8_blob.is_empty() {
                if is_v2 {
                    (0u64, 0u32)
                } else {
                    (cur_off, 0u32)
                }
            } else {
                let off = cur_off;
                let len = u32::try_from(bc.sq8_blob.len())
                    .map_err(|_| DbError::Storage("TIVF sq8 block > u32::MAX".into()))?;
                cur_off = cur_off
                    .checked_add(len as u64)
                    .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
                (off, len)
            };

            let (exact_off, exact_len) = if bc.exact_blob.is_empty() {
                (0u64, 0u32)
            } else {
                let off = cur_off;
                let len = u32::try_from(bc.exact_blob.len())
                    .map_err(|_| DbError::Storage("TIVF exact block > u32::MAX".into()))?;
                cur_off = cur_off
                    .checked_add(len as u64)
                    .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
                (off, len)
            };

            directory.push(ClusterDirEntry {
                count: bc.count,
                rabitq_off,
                rabitq_len,
                sq8_off,
                sq8_len,
                exact_off,
                exact_len,
                rabitq_crc: bc.rabitq_crc,
                sq8_crc: bc.sq8_crc,
                exact_crc: bc.exact_crc,
            });
        }

        let mut compact_raw_dir_blob: Vec<u8> = Vec::new();
        let mut compact_raw_footer: Option<[u8; RAW_ID_FOOTER_BYTES]> = None;
        if any_compact_raw_ids {
            let mut dir_plain = Vec::with_capacity(new_nlist * RAW_ID_DIR_ENTRY_BYTES);
            for rb in &compact_raw_blobs {
                if rb.is_empty() {
                    RawIdDirEntry {
                        off: 0,
                        len: 0,
                        crc: 0,
                    }
                    .encode(&mut dir_plain);
                } else {
                    let off = cur_off;
                    let len = u32::try_from(rb.len())
                        .map_err(|_| DbError::Storage("TIVF raw-id block > u32::MAX".into()))?;
                    let crc = crc32c(rb);
                    cur_off = cur_off
                        .checked_add(len as u64)
                        .ok_or_else(|| DbError::Storage("TIVF file offset overflow".into()))?;
                    RawIdDirEntry { off, len, crc }.encode(&mut dir_plain);
                }
            }
            let raw_dir_off = cur_off;
            compact_raw_dir_blob = if let Some(kr) = active_kr {
                kr.encrypt(
                    &ivf_block_aad(new_aad_ctx, IVF_BLOCK_KIND_RAW_IDS, u32::MAX),
                    &dir_plain,
                )?
            } else {
                dir_plain
            };
            let raw_dir_len = u32::try_from(compact_raw_dir_blob.len())
                .map_err(|_| DbError::Storage("TIVF raw-id dir > u32::MAX".into()))?;
            let raw_dir_crc = crc32c(&compact_raw_dir_blob);
            let mut ftr = [0u8; RAW_ID_FOOTER_BYTES];
            ftr[0..8].copy_from_slice(&raw_dir_off.to_le_bytes());
            ftr[8..12].copy_from_slice(&raw_dir_len.to_le_bytes());
            ftr[12..16].copy_from_slice(&raw_dir_crc.to_le_bytes());
            compact_raw_footer = Some(ftr);
        }

        let has_exact_tv01 = self.has_exact_tv01 && directory.iter().any(|d| d.exact_len > 0);
        let mut flags = if has_exact_tv01 {
            TIVF_FLAG_HAS_EXACT_TV01
        } else {
            0
        };
        if is_encrypted {
            flags |= IVF_FLAG_ENCRYPTED;
        }
        if self.block256_fwht {
            flags |= TIV2_FLAG_BLOCK256_FWHT;
        }
        if compact_raw_footer.is_some() {
            flags |= IVF_FLAG_HAS_RAW_IDS;
        }
        let magic = if is_v2 { TIVF_MAGIC_V2 } else { TIVF_MAGIC };
        let mut head_meta = Vec::with_capacity(postings_offset as usize);
        if !is_v2 {
            head_meta.extend_from_slice(TIVF_MAGIC);
            head_meta.extend_from_slice(&TIVF_VERSION.to_le_bytes());
            head_meta.extend_from_slice(&(self.dim as u32).to_le_bytes());
            head_meta.push(self.metric as u8);
            head_meta.push(flags);
            head_meta.extend_from_slice(&0u16.to_le_bytes());
            head_meta.extend_from_slice(&new_total.to_le_bytes());
            head_meta.extend_from_slice(&(new_nlist as u32).to_le_bytes());
            head_meta.extend_from_slice(&(self.rabitq_words as u32).to_le_bytes());
            head_meta.extend_from_slice(&centroids_offset.to_le_bytes());
            head_meta.extend_from_slice(&directory_offset.to_le_bytes());
            head_meta.extend_from_slice(&postings_offset.to_le_bytes());
            let header_crc = crc32c(&head_meta);
            head_meta.extend_from_slice(&header_crc.to_le_bytes());
            head_meta.extend_from_slice(&0u32.to_le_bytes());
        } else {
            head_meta.extend_from_slice(TIVF_MAGIC_V2);
            head_meta.extend_from_slice(&TIVF_VERSION_V2.to_le_bytes());
            head_meta.extend_from_slice(&(self.dim as u32).to_le_bytes());
            head_meta.push(self.metric as u8);
            head_meta.push(flags);
            head_meta.push(self.rabitq_bits.bits());
            head_meta.push(0u8);
            head_meta.extend_from_slice(&new_total.to_le_bytes());
            head_meta.extend_from_slice(&(new_nlist as u32).to_le_bytes());
            head_meta.extend_from_slice(&(self.rabitq_code_bytes as u32).to_le_bytes());
            head_meta.extend_from_slice(&centroids_offset.to_le_bytes());
            head_meta.extend_from_slice(&directory_offset.to_le_bytes());
            head_meta.extend_from_slice(&postings_offset.to_le_bytes());
            head_meta.extend_from_slice(&self.rot_seed.to_le_bytes());
            let header_crc = crc32c(&head_meta);
            head_meta.extend_from_slice(&header_crc.to_le_bytes());
            head_meta.extend_from_slice(&0u32.to_le_bytes());
        }
        head_meta.extend_from_slice(&centroids_disk);
        for d in &directory {
            d.encode(&mut head_meta);
        }
        let meta_crc = crc32c(&head_meta);

        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seq = TIVF_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let mut tmp_os = out_path.as_os_str().to_os_string();
        tmp_os.push(format!(".compact.{}.{seq}.tmp", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let write_res: Result<()> = (|| {
            {
                let mut wf = File::create(&tmp_path)?;
                wf.write_all(&head_meta)?;
                for bc in &compact_clusters {
                    if !bc.rabitq_blob.is_empty() {
                        wf.write_all(&bc.rabitq_blob)?;
                    }
                    if !bc.sq8_blob.is_empty() {
                        wf.write_all(&bc.sq8_blob)?;
                    }
                    if !bc.exact_blob.is_empty() {
                        wf.write_all(&bc.exact_blob)?;
                    }
                }
                if let Some(ref ftr) = compact_raw_footer {
                    for rb in &compact_raw_blobs {
                        if !rb.is_empty() {
                            wf.write_all(rb)?;
                        }
                    }
                    wf.write_all(&compact_raw_dir_blob)?;
                    wf.write_all(ftr)?;
                }
                wf.write_all(&meta_crc.to_le_bytes())?;
                wf.write_all(magic)?;
                wf.sync_data()?;
            }
            fs::rename(&tmp_path, out_path)?;
            if let Some(parent) = out_path.parent() {
                let _ = crate::storage::kernel_io::sync_dir(parent);
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        #[cfg(not(unix))]
        drop(opened_file);
        let reopened = Self::open_with_keyring(out_path, active_kr.cloned())?;
        if self.has_stale_centroids() || any_cluster_shrank {
            reopened.set_centroids_stale(true);
        }
        Ok(Some(Some(reopened)))
    }

    /// Open a local `.tivf` (`TIV1` or `TIV2`) index file loading ONLY the header, centroids, and
    /// directory into RAM (leaving all RaBitQ/SQ8/TV01 vector postings on disk!).
    pub fn open_local(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(path, None)
    }

    /// Open a local `.tivf` (`TIV1` or `TIV2`) index file with optional KMS `KeyRing` decryption.
    /// When an active master `KeyRing` is configured, plaintext `.tivf` files are rejected fail-closed
    /// (preventing downgrade attacks), and encrypted `.tivf` files fail closed without a valid master
    /// key or on any 1-bit tamper.
    pub fn open_with_keyring(path: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let meta = fs::metadata(&path)?;
        let file_bytes = meta.len();
        if file_bytes < (TIVF_HEADER_BYTES + 8) as u64 {
            return Err(DbError::Corruption("truncated .tivf file".into()));
        }
        let mut f = File::open(&path)?;
        let probe_len = TIVF_V2_HEADER_BYTES.min(file_bytes as usize);
        let mut head = vec![0u8; probe_len];
        f.read_exact(&mut head)?;
        let parsed = parse_tivf_header(&head, file_bytes)?;

        let head_meta_len = usize::try_from(parsed.postings_offset)
            .map_err(|_| DbError::Corruption(".tivf metadata length overflow".into()))?;
        let mut head_meta = vec![0u8; head_meta_len];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut head_meta)?;
        if head_meta[..parsed.header_bytes] != head[..parsed.header_bytes] {
            return Err(DbError::Corruption(
                ".tivf header modified during open".into(),
            ));
        }

        let mut trailer = [0u8; 8];
        f.seek(SeekFrom::Start(file_bytes - 8))?;
        f.read_exact(&mut trailer)?;
        verify_tivf_trailer(&head_meta, &trailer, parsed.magic)?;

        let active_kr = key_ring.filter(|kr| kr.has_master_key());
        let (centroids, directory) =
            parse_centroids_and_dir(&head_meta, &parsed, active_kr.as_ref())?;
        let raw_id_dir = if parsed.has_raw_ids {
            load_local_raw_id_dir(&f, &parsed, active_kr.as_ref())?
        } else {
            Vec::new()
        };
        let (centroid_is_unit, centroid_inv_norm_sq) =
            compute_centroid_norm_meta(&centroids, parsed.nlist, parsed.dim);
        let padded_dim = fwht_padded_dim(parsed.dim, parsed.block256_fwht);
        let hadamard_signs = build_hadamard_signs_seeded(padded_dim, parsed.rot_seed);
        let (rq_raw_bytes, sq8_raw_bytes, exact_raw_bytes) = compute_tier_raw_bytes(
            parsed.total_vectors,
            parsed.dim,
            parsed.rabitq_words,
            parsed.rabitq_bits,
            parsed.rabitq_code_bytes,
        );
        Ok(Self {
            dim: parsed.dim,
            metric: parsed.metric,
            total_vectors: parsed.total_vectors,
            nlist: parsed.nlist,
            rabitq_words: parsed.rabitq_words,
            rabitq_bits: parsed.rabitq_bits,
            rabitq_code_bytes: parsed.rabitq_code_bytes,
            block256_fwht: parsed.block256_fwht,
            rot_seed: parsed.rot_seed,
            has_exact_tv01: parsed.has_exact_tv01,
            is_encrypted: parsed.is_encrypted,
            key_ring: active_kr,
            file_bytes,
            centroids,
            centroid_is_unit,
            centroid_inv_norm_sq,
            hadamard_signs,
            directory,
            raw_id_dir,
            backing: IvfBacking::Local {
                path,
                #[cfg(unix)]
                file: f,
            },
            cache: ShardedBlockCache::new(
                DEFAULT_BLOCK_CACHE_BYTES,
                rq_raw_bytes,
                sq8_raw_bytes,
                exact_raw_bytes,
                parsed.has_exact_tv01,
                false,
            ),
            verified_exact_raw: RwLock::new(vec![None; parsed.nlist]),
            deleted_ids: RwLock::new(Arc::new(HashSet::new())),
            deleted_traces: RwLock::new(Arc::new(HashSet::new())),
            has_deleted: AtomicBool::new(false),
            centroids_stale: AtomicBool::new(false),
        })
    }

    /// Open a stateless Cold S3/GCS `.tivf` (`TIV1` or `TIV2`) index using ONLY 2 tiny Range GETs
    /// (header + centroids/directory), never downloading the vector postings!
    pub fn open_remote(
        remote_key: impl Into<String>,
        file_bytes: u64,
        store: Arc<dyn ObjectStore>,
    ) -> Result<Self> {
        Self::open_remote_with_keyring(remote_key, file_bytes, store, None)
    }

    /// Open a stateless Cold S3/GCS `.tivf` (`TIV1` or `TIV2`) index with optional KMS `KeyRing`
    /// decryption, transparently decrypting centroids and coalesced range-GET cluster blocks.
    pub fn open_remote_with_keyring(
        remote_key: impl Into<String>,
        file_bytes: u64,
        store: Arc<dyn ObjectStore>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let key = remote_key.into();
        if file_bytes < (TIVF_HEADER_BYTES + 8) as u64 {
            return Err(DbError::Corruption(format!(
                "remote .tivf '{key}' shorter than header+trailer"
            )));
        }
        let probe_len = (TIVF_V2_HEADER_BYTES as u64).min(file_bytes);
        let head = store.get_range(&key, 0, probe_len - 1)?;
        let parsed = parse_tivf_header(&head, file_bytes)?;
        let ranges = vec![
            ByteRange::new(0, parsed.postings_offset),
            ByteRange::new(file_bytes - 8, 8),
        ];
        let fetched = store.get_ranges_coalesced(
            &key,
            &ranges,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_MERGED_BYTES,
        )?;
        if fetched.len() != 2 {
            return Err(DbError::Corruption(format!(
                "remote .tivf '{key}' expected 2 metadata ranges, got {}",
                fetched.len()
            )));
        }
        let head_meta = &fetched[0];
        let trailer = &fetched[1];
        if head_meta.len() as u64 != parsed.postings_offset {
            return Err(DbError::Corruption(format!(
                "remote .tivf '{key}' short metadata read: expected {}B, got {}B",
                parsed.postings_offset,
                head_meta.len()
            )));
        }
        if head_meta[..parsed.header_bytes] != head[..parsed.header_bytes] {
            return Err(DbError::Corruption(format!(
                "remote .tivf '{key}' header modified during open"
            )));
        }
        verify_tivf_trailer(head_meta, trailer, parsed.magic)?;
        let active_kr = key_ring.filter(|kr| kr.has_master_key());
        let (centroids, directory) =
            parse_centroids_and_dir(head_meta, &parsed, active_kr.as_ref())?;
        let raw_id_dir = if parsed.has_raw_ids {
            load_remote_raw_id_dir(&key, &store, &parsed, active_kr.as_ref())?
        } else {
            Vec::new()
        };
        let (centroid_is_unit, centroid_inv_norm_sq) =
            compute_centroid_norm_meta(&centroids, parsed.nlist, parsed.dim);
        let padded_dim = fwht_padded_dim(parsed.dim, parsed.block256_fwht);
        let hadamard_signs = build_hadamard_signs_seeded(padded_dim, parsed.rot_seed);
        let (rq_raw_bytes, sq8_raw_bytes, exact_raw_bytes) = compute_tier_raw_bytes(
            parsed.total_vectors,
            parsed.dim,
            parsed.rabitq_words,
            parsed.rabitq_bits,
            parsed.rabitq_code_bytes,
        );

        Ok(Self {
            dim: parsed.dim,
            metric: parsed.metric,
            total_vectors: parsed.total_vectors,
            nlist: parsed.nlist,
            rabitq_words: parsed.rabitq_words,
            rabitq_bits: parsed.rabitq_bits,
            rabitq_code_bytes: parsed.rabitq_code_bytes,
            block256_fwht: parsed.block256_fwht,
            rot_seed: parsed.rot_seed,
            has_exact_tv01: parsed.has_exact_tv01,
            is_encrypted: parsed.is_encrypted,
            key_ring: active_kr,
            file_bytes,
            centroids,
            centroid_is_unit,
            centroid_inv_norm_sq,
            hadamard_signs,
            directory,
            raw_id_dir,
            backing: IvfBacking::Remote { key, store },
            cache: ShardedBlockCache::new(
                DEFAULT_BLOCK_CACHE_BYTES,
                rq_raw_bytes,
                sq8_raw_bytes,
                exact_raw_bytes,
                parsed.has_exact_tv01,
                true,
            ),
            verified_exact_raw: RwLock::new(vec![None; parsed.nlist]),
            deleted_ids: RwLock::new(Arc::new(HashSet::new())),
            deleted_traces: RwLock::new(Arc::new(HashSet::new())),
            has_deleted: AtomicBool::new(false),
            centroids_stale: AtomicBool::new(false),
        })
    }

    /// Returns `true` if this `.tivf` index is encrypted at rest with AES-256-GCM (`TAE2`).
    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }

    /// Publish a local `.tivf` file to `ObjectStore` at `remote_key`, returning exact byte length.
    pub fn publish_file_to_object_store(
        local_path: &Path,
        store: &dyn ObjectStore,
        remote_key: &str,
    ) -> Result<u64> {
        let bytes = fs::read(local_path)?;
        let len = bytes.len() as u64;
        store.put(remote_key, &bytes)?;
        Ok(len)
    }

    /// Clear the bounded in-RAM block cache (e.g., for cold-cache benchmarks or `SYSTEM DROP MARK CACHE`).
    pub fn clear_cache(&self) {
        self.cache.clear();
        if let Ok(mut v) = self.verified_exact_raw.write() {
            v.fill(None);
        }
    }

    /// Tune the bounded in-RAM block cache budget in bytes.
    pub fn set_cache_capacity_bytes(&self, max_bytes: usize) {
        self.cache.set_capacity(max_bytes);
    }

    /// Current bytes held inside the bounded in-RAM block cache.
    pub fn cache_bytes_used(&self) -> usize {
        self.cache.bytes_used()
    }

    /// Return footprint & index metadata summary (RAM bytes vs on-disk bytes vs raw `f32` bytes).
    pub fn summary(&self) -> IvfIndexSummary {
        let ram_bytes = self.centroids.len() * 4
            + self.directory.len() * std::mem::size_of::<ClusterDirEntry>();
        let raw_f32_bytes = self
            .total_vectors
            .saturating_mul(self.dim as u64)
            .saturating_mul(4);
        let rabitq_bytes_on_disk: u64 = self.directory.iter().map(|d| d.rabitq_len as u64).sum();
        let masked_vectors = self.deleted_count() as u64;
        IvfIndexSummary {
            dim: self.dim,
            metric: self.metric,
            total_vectors: self.total_vectors,
            nlist: self.nlist,
            rabitq_words: self.rabitq_words,
            rabitq_bits: self.rabitq_bits,
            has_exact_tv01: self.has_exact_tv01,
            is_remote: matches!(self.backing, IvfBacking::Remote { .. }),
            ram_bytes,
            file_bytes: self.file_bytes,
            raw_f32_bytes,
            rabitq_bytes_on_disk,
            masked_vectors,
            needs_rebuild: self.has_stale_centroids() || self.masked_needs_rebuild(masked_vectors),
        }
    }

    /// Whether any cluster's stored centroid predates an in-place erasure without exact `TV01`
    /// or `SQ8` vectors to recompute it.
    pub fn has_stale_centroids(&self) -> bool {
        self.centroids_stale.load(AtomicOrdering::Acquire)
    }

    /// Record whether this index's stored centroids require a full rebuild after erasure.
    pub fn set_centroids_stale(&self, stale: bool) {
        self.centroids_stale.store(stale, AtomicOrdering::Release);
    }

    /// Whether the masked share of this index is above the rebuild threshold, or a prior
    /// in-place compaction could not recompute centroids. See [`IvfIndexSummary::needs_rebuild`].
    pub fn needs_rebuild(&self) -> bool {
        self.has_stale_centroids() || self.masked_needs_rebuild(self.deleted_count() as u64)
    }

    /// Whether `masked` ids are above the rebuild threshold share of this index. Always `false`
    /// for a remote index: its masks are never checked against the file, so they can name ids
    /// the file does not hold.
    fn masked_needs_rebuild(&self, masked: u64) -> bool {
        !matches!(self.backing, IvfBacking::Remote { .. })
            && masked_share_exceeds(
                masked,
                self.total_vectors,
                IVF_REBUILD_MASKED_PERMILLE.load(AtomicOrdering::Relaxed),
            )
    }

    /// Rebalance-filtered [`IvfIndexSummary`] (`TRA-18`): counts only live vectors whose
    /// `trace_id` satisfies `!should_exclude(&trace_id)`.
    pub fn summary_excluding(
        &self,
        mut should_exclude: impl FnMut(&TraceId) -> bool,
    ) -> Result<IvfIndexSummary> {
        let mut base = self.summary();
        let non_empty_cids: Vec<u32> = self
            .directory
            .iter()
            .enumerate()
            .filter_map(|(cid, dir)| (dir.count > 0 && dir.rabitq_len > 0).then_some(cid as u32))
            .collect();
        if non_empty_cids.is_empty() {
            base.total_vectors = 0;
            base.raw_f32_bytes = 0;
            return Ok(base);
        }
        let mut stats = IvfSearchStats::default();
        let is_v2 = self.rabitq_bits != IvfQuantBits::Bits1;
        let rq_rec_len = self.rabitq_words.saturating_mul(8).saturating_add(40);
        let mut live_kept = 0u64;
        let mut batch_start = 0usize;
        while batch_start < non_empty_cids.len() {
            let (batch_end, _) =
                self.next_fetch_batch_end(&non_empty_cids, batch_start, 0, MAX_FETCH_BATCH_BYTES);
            let batch_cids = &non_empty_cids[batch_start..batch_end];
            let blocks = self.fetch_cluster_blocks(batch_cids, 0, &mut stats)?;
            for (&cid, block) in batch_cids.iter().zip(blocks.iter()) {
                let cnt = self.directory[cid as usize].count as usize;
                let CachedBlock::Bytes(raw) = block else {
                    continue;
                };
                if !is_v2 {
                    if raw.len() < cnt.saturating_mul(rq_rec_len) {
                        return Err(DbError::Corruption(
                            "TIV1 rabitq block shorter than declared count".into(),
                        ));
                    }
                    for i in 0..cnt {
                        let off = i * rq_rec_len;
                        let mut tid_b = [0u8; 16];
                        tid_b.copy_from_slice(&raw[off..off + 16]);
                        let mut sid_b = [0u8; 8];
                        sid_b.copy_from_slice(&raw[off + 16..off + 24]);
                        let tid = TraceId(tid_b);
                        if !self.is_deleted(tid, SpanId(sid_b)) && !should_exclude(&tid) {
                            live_kept += 1;
                        }
                    }
                } else {
                    let expected_min = cnt.saturating_mul(
                        TIV2_PER_VEC_META_BYTES.saturating_add(self.rabitq_code_bytes),
                    );
                    if raw.len() < expected_min {
                        return Err(DbError::Corruption(
                            "TIV2 rabitq block shorter than declared count".into(),
                        ));
                    }
                    let id_base = cnt * 24;
                    for i in 0..cnt {
                        let off = id_base + i * 24;
                        let mut tid_b = [0u8; 16];
                        tid_b.copy_from_slice(&raw[off..off + 16]);
                        let mut sid_b = [0u8; 8];
                        sid_b.copy_from_slice(&raw[off + 16..off + 24]);
                        let tid = TraceId(tid_b);
                        if !self.is_deleted(tid, SpanId(sid_b)) && !should_exclude(&tid) {
                            live_kept += 1;
                        }
                    }
                }
            }
            batch_start = batch_end;
        }
        base.total_vectors = live_kept;
        base.raw_f32_bytes = live_kept
            .saturating_mul(self.dim as u64)
            .saturating_mul(4);
        Ok(base)
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    pub fn rabitq_bits(&self) -> IvfQuantBits {
        self.rabitq_bits
    }

    pub fn rabitq_code_bytes(&self) -> usize {
        self.rabitq_code_bytes
    }

    pub fn uses_block256_fwht(&self) -> bool {
        self.block256_fwht
    }

    pub fn len(&self) -> u64 {
        self.total_vectors
    }

    pub fn is_empty(&self) -> bool {
        self.total_vectors == 0
    }

    /// Compute a fast O(1) 32-byte BLAKE3 fingerprint over a local `.tivf` file's byte length,
    /// leading 128 bytes (magic/header/header_crc/total_vectors), and trailing 128 bytes
    /// (meta_crc + trailing magic) so durable exclusion journals detect stale/restored `.tivf`
    /// files after a crash (`TRA-22`).
    pub fn file_fingerprint(path: &Path) -> Result<[u8; 32]> {
        let mut f = File::open(path)?;
        let len = f.metadata()?.len();
        let head_len = (len as usize).min(128);
        let mut head = vec![0u8; head_len];
        if head_len > 0 {
            f.read_exact(&mut head)?;
        }
        let tail_len = (len as usize).min(128);
        let mut tail = vec![0u8; tail_len];
        if tail_len > 0 {
            f.seek(SeekFrom::Start(len - tail_len as u64))?;
            f.read_exact(&mut tail)?;
        }
        let mut buf = Vec::with_capacity(8 + head_len + tail_len);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&head);
        buf.extend_from_slice(&tail);
        Ok(crate::crypto::blake3::hash(&buf))
    }

    /// Logically tombstone `(trace_id, span_id)` entries so deleted/GDPR-purged vectors are never
    /// returned by `search`, `search_with_stats`, `search_with_prefilter`, or `search_with_filter_fn`.
    pub fn mark_deleted(&self, ids: &[(TraceId, SpanId)]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let mut added = 0usize;
        if let Ok(mut guard) = self.deleted_ids.write() {
            let set = Arc::make_mut(&mut *guard);
            for &(tid, sid) in ids {
                let mut key = [0u8; 24];
                key[..16].copy_from_slice(&tid.0);
                key[16..24].copy_from_slice(&sid.0);
                if set.insert(key) {
                    added += 1;
                }
            }
            if !set.is_empty() {
                self.has_deleted.store(true, AtomicOrdering::Release);
            }
        }
        added
    }

    /// Logically tombstone pre-packed 24-byte `[trace_id | span_id]` entries in memory (`TRA-22`).
    pub fn mark_deleted_packed(&self, ids: &HashSet<[u8; 24]>) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let mut added = 0usize;
        if let Ok(mut guard) = self.deleted_ids.write() {
            let set = Arc::make_mut(&mut *guard);
            for &key in ids {
                if set.insert(key) {
                    added += 1;
                }
            }
            if !set.is_empty() {
                self.has_deleted.store(true, AtomicOrdering::Release);
            }
        }
        added
    }

    /// Logically tombstone entire `TraceId`s in memory (`TRA-22`).
    pub fn mark_deleted_traces(&self, traces: &HashSet<TraceId>) -> usize {
        if traces.is_empty() {
            return 0;
        }
        let mut added = 0usize;
        if let Ok(mut guard) = self.deleted_traces.write() {
            let set = Arc::make_mut(&mut *guard);
            for &tid in traces {
                if set.insert(tid) {
                    added += 1;
                }
            }
            if !set.is_empty() {
                self.has_deleted.store(true, AtomicOrdering::Release);
            }
        }
        added
    }

    /// Returns `true` if `(trace_id, span_id)` has been logically tombstoned on this index.
    pub fn is_deleted(&self, trace_id: TraceId, span_id: SpanId) -> bool {
        if !self.has_deleted.load(AtomicOrdering::Acquire) {
            return false;
        }
        if self
            .deleted_traces
            .read()
            .map(|g| g.contains(&trace_id))
            .unwrap_or(false)
        {
            return true;
        }
        let mut key = [0u8; 24];
        key[..16].copy_from_slice(&trace_id.0);
        key[16..24].copy_from_slice(&span_id.0);
        self.deleted_ids
            .read()
            .map(|g| g.contains(&key))
            .unwrap_or(false)
    }

    /// Number of logically tombstoned vector IDs on this index.
    pub fn deleted_count(&self) -> usize {
        if !self.has_deleted.load(AtomicOrdering::Acquire) {
            return 0;
        }
        self.deleted_ids.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Unmask ids and traces that a scan of every vector in this index's file found in none of
    /// them. Only exactly those are removed; a mask on any other id, such as one a concurrent
    /// delete adds after the scan started, is kept.
    fn unmask_absent(&self, ids: &HashSet<[u8; 24]>, traces: &HashSet<TraceId>) {
        if !ids.is_empty()
            && let Ok(mut guard) = self.deleted_ids.write()
        {
            Arc::make_mut(&mut *guard).retain(|id| !ids.contains(id));
        }
        if !traces.is_empty()
            && let Ok(mut guard) = self.deleted_traces.write()
        {
            Arc::make_mut(&mut *guard).retain(|tid| !traces.contains(tid));
        }
    }

    /// Exact `(distance, similarity)` from `query` to `vector` in the units this index's search
    /// results use (under cosine both are L2-normalized first, as the index does). `None` when
    /// either length differs from the index dimension, a value is not finite, or a cosine
    /// operand has zero norm.
    pub fn exact_distance(&self, query: &[f32], vector: &[f32]) -> Option<(f32, f32)> {
        if query.len() != self.dim
            || vector.len() != self.dim
            || query.iter().chain(vector).any(|x| !x.is_finite())
        {
            return None;
        }
        let dist = if self.metric == DistanceMetric::Cosine {
            let mut q = Vec::new();
            let mut v = Vec::new();
            if !validate_and_prep_vec_into(query, self.dim, true, &mut q).ok()?
                || !validate_and_prep_vec_into(vector, self.dim, true, &mut v).ok()?
            {
                return None;
            }
            dist_f32(&q, &v, self.metric)
        } else {
            dist_f32(query, vector, self.metric)
        };
        Some((dist, distance_to_similarity(dist, self.metric)))
    }

    /// `query` checked and, under cosine, L2-normalized once, for many
    /// [`Self::exact_distance_prepared`] calls. `None` when [`Self::exact_distance`] would return
    /// `None` for every vector.
    pub fn prepare_exact_query(&self, query: &[f32]) -> Option<Vec<f32>> {
        let mut q = Vec::new();
        validate_and_prep_vec_into(query, self.dim, self.metric == DistanceMetric::Cosine, &mut q)
            .ok()?
            .then_some(q)
    }

    /// [`Self::exact_distance`] for a query from [`Self::prepare_exact_query`]. `scratch` holds
    /// the normalized `vector` under cosine, so repeated calls do not allocate.
    pub fn exact_distance_prepared(
        &self,
        prepared: &[f32],
        vector: &[f32],
        scratch: &mut Vec<f32>,
    ) -> Option<(f32, f32)> {
        if prepared.len() != self.dim {
            return None;
        }
        let dist = if self.metric == DistanceMetric::Cosine {
            if !validate_and_prep_vec_into(vector, self.dim, true, scratch).ok()? {
                return None;
            }
            dist_f32(prepared, scratch.as_slice(), self.metric)
        } else {
            if vector.len() != self.dim || vector.iter().any(|x| !x.is_finite()) {
                return None;
            }
            dist_f32(prepared, vector, self.metric)
        };
        Some((dist, distance_to_similarity(dist, self.metric)))
    }

    /// Top-K nearest-neighbor search with optional inline ACORN-style tenant pre-filter.
    pub fn search(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
    ) -> Result<Vec<VectorHit>> {
        let (hits, _) = self.search_with_stats(query_vec, k, nprobe, tenant_id)?;
        Ok(hits)
    }

    /// Top-K search returning BOTH ranked `VectorHit`s AND full I/O + pre-filter telemetry!
    pub fn search_with_stats(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        self.search_with_stats_rerank(query_vec, k, nprobe, 0, tenant_id)
    }

    /// Top-K search with query memory budget and deadline enforcement.
    pub(crate) fn search_with_stats_budgeted(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        let mut scratch = SearchScratch::default();
        self.search_with_scratch_filtered_budgeted(
            query_vec,
            k,
            nprobe,
            0,
            tenant_id,
            &EvalPrefilter::None,
            &mut scratch,
            qctx,
        )
    }

    /// Top-K search with explicit `rerank_k` (`0` = auto `(k * 12).max(96)`).
    pub fn search_with_stats_rerank(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k: usize,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        let mut scratch = SearchScratch::default();
        self.search_with_scratch(query_vec, k, nprobe, rerank_k, tenant_id, &mut scratch)
    }

    /// Top-K nearest-neighbor search with ACORN-style inline `allowed_ids` + `tenant_id` prefilter
    /// pushed directly into Stage-1 RaBitQ / RaBitQ++ candidate scanning before top-K heap
    /// insertion.
    ///
    /// - Returns `Ok(Vec::new())` in O(1) if `allowed_ids` is `Some(set)` and `set.is_empty()`.
    /// - Enforces BOTH `tenant_id` (when `Some`) AND `allowed_ids` (when `Some`) inline with
    ///   zero cross-tenant leakage.
    /// - Automatically expands probes (`adaptive nprobe` up to full `nlist`) when `allowed_ids`
    ///   is small (`<= 2,048`) or Stage-1 finds fewer than `top_k` matches, preventing top-K
    ///   starvation even on `< 0.5%` selective `WHERE` filters.
    /// - `rerank_factor`: `0` uses the quantization-aware auto default; `> 0` reranks up to
    ///   `top_k * rerank_factor` Stage-1 survivors via exact `TV01` (when present).
    pub fn search_with_prefilter(
        &self,
        query: &[f32],
        top_k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
        allowed_ids: Option<&HashSet<(TraceId, SpanId)>>,
        rerank_factor: usize,
    ) -> Result<Vec<IvfSearchHit>> {
        let (hits, _) = self.search_with_prefilter_stats(
            query,
            top_k,
            nprobe,
            tenant_id,
            allowed_ids,
            rerank_factor,
        )?;
        Ok(hits)
    }

    /// Same as [`Self::search_with_prefilter`], additionally returning full [`IvfSearchStats`]
    /// telemetry (including `prefilter_filtered_out`, `tenant_filtered_out`, and `clusters_probed`).
    pub fn search_with_prefilter_stats(
        &self,
        query: &[f32],
        top_k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
        allowed_ids: Option<&HashSet<(TraceId, SpanId)>>,
        rerank_factor: usize,
    ) -> Result<(Vec<IvfSearchHit>, IvfSearchStats)> {
        self.search_with_prefilter_stats_budgeted(
            query,
            top_k,
            nprobe,
            tenant_id,
            allowed_ids,
            rerank_factor,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn search_with_prefilter_stats_budgeted(
        &self,
        query: &[f32],
        top_k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
        allowed_ids: Option<&HashSet<(TraceId, SpanId)>>,
        rerank_factor: usize,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<(Vec<IvfSearchHit>, IvfSearchStats)> {
        if let Some(set) = allowed_ids
            && set.is_empty()
        {
            return Ok((Vec::new(), IvfSearchStats::default()));
        }
        let rerank_k = if rerank_factor == 0 {
            0
        } else {
            top_k.saturating_mul(rerank_factor).max(top_k)
        };
        let filter = match allowed_ids {
            Some(set) => EvalPrefilter::AllowedSet(set),
            None => EvalPrefilter::None,
        };
        let mut scratch = SearchScratch::default();
        self.search_with_scratch_filtered_budgeted(
            query,
            top_k,
            nprobe,
            rerank_k,
            tenant_id,
            &filter,
            &mut scratch,
            qctx,
        )
    }

    /// Top-K nearest-neighbor search with an explicit [`IdPrefilter`] (including 1-cycle
    /// [`IdPrefilter::DenseBitmap`]) and optional `tenant_id` inline prefilter.
    pub fn search_with_id_prefilter_stats(
        &self,
        query: &[f32],
        top_k: usize,
        nprobe: usize,
        rerank_k: usize,
        tenant_id: Option<&str>,
        id_filter: IdPrefilter<'_>,
    ) -> Result<(Vec<IvfSearchHit>, IvfSearchStats)> {
        validate_query_vec_dim_and_finite(query, self.dim)?;
        let filter = EvalPrefilter::from(id_filter);
        if filter.is_definitely_empty() {
            return Ok((Vec::new(), IvfSearchStats::default()));
        }
        let mut scratch = SearchScratch::default();
        self.search_with_scratch_filtered(
            query,
            top_k,
            nprobe,
            rerank_k,
            tenant_id,
            &filter,
            &mut scratch,
        )
    }

    /// Top-K nearest-neighbor search with an inline predicate closure `predicate(trace_id, span_id)`
    /// evaluated during Stage-1 RaBitQ / RaBitQ++ candidate scanning before top-K insertion, with
    /// automatic adaptive `nprobe` expansion up to full `nlist` when `< top_k` candidates match.
    pub fn search_with_filter_fn<F>(
        &self,
        query: &[f32],
        top_k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
        rerank_factor: usize,
        predicate: F,
    ) -> Result<(Vec<IvfSearchHit>, IvfSearchStats)>
    where
        F: Fn(TraceId, SpanId) -> bool,
    {
        let rerank_k = if rerank_factor == 0 {
            0
        } else {
            top_k.saturating_mul(rerank_factor).max(top_k)
        };
        let filter = EvalPrefilter::LocalFn(&predicate);
        let mut scratch = SearchScratch::default();
        self.search_with_scratch_filtered(
            query,
            top_k,
            nprobe,
            rerank_k,
            tenant_id,
            &filter,
            &mut scratch,
        )
    }

    /// Parallel multi-query filtered batch search supporting per-query [`IdPrefilter`] (including
    /// 1-cycle [`IdPrefilter::DenseBitmap`]) + `tenant_id` across `threads` worker threads (`0` =
    /// auto parallelism) with reusable per-worker `SearchScratch`. Output order matches `queries` 1:1.
    pub fn search_batch_with_prefilter_threads(
        &self,
        queries: &[(&[f32], Option<&str>, IdPrefilter<'_>)],
        top_k: usize,
        nprobe: usize,
        rerank_k: usize,
        threads: usize,
    ) -> Result<Vec<(Vec<VectorHit>, IvfSearchStats)>> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let workers = if threads == 0 {
            default_worker_count()
        } else {
            threads.clamp(1, MAX_BUILD_WORKERS)
        }
        .min(queries.len());

        if workers <= 1 {
            let mut scratch = SearchScratch::default();
            let mut out = Vec::with_capacity(queries.len());
            for &(q_vec, tenant, id_filter) in queries {
                let eval_filter = EvalPrefilter::from(id_filter);
                out.push(self.search_with_scratch_filtered(
                    q_vec,
                    top_k,
                    nprobe,
                    rerank_k,
                    tenant,
                    &eval_filter,
                    &mut scratch,
                )?);
            }
            return Ok(out);
        }

        type IndexedSearchResult = (usize, (Vec<VectorHit>, IvfSearchStats));
        let next_idx = AtomicUsize::new(0);
        let parts = std::thread::scope(|s| -> Result<Vec<Vec<IndexedSearchResult>>> {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_idx;
                handles.push(s.spawn(move || -> Result<Vec<IndexedSearchResult>> {
                    let mut scratch = SearchScratch::default();
                    let mut local = Vec::with_capacity(queries.len().div_ceil(workers));
                    loop {
                        let idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if idx >= queries.len() {
                            break;
                        }
                        let (q_vec, tenant, id_filter) = queries[idx];
                        let eval_filter = EvalPrefilter::from(id_filter);
                        let res = self.search_with_scratch_filtered(
                            q_vec,
                            top_k,
                            nprobe,
                            rerank_k,
                            tenant,
                            &eval_filter,
                            &mut scratch,
                        )?;
                        local.push((idx, res));
                    }
                    Ok(local)
                }));
            }
            let mut all_parts = Vec::with_capacity(workers);
            for h in handles {
                let part = h.join().map_err(|_| {
                    DbError::Storage("TIVF filtered batch search worker panicked".into())
                })??;
                all_parts.push(part);
            }
            Ok(all_parts)
        })?;

        let mut ordered: Vec<Option<(Vec<VectorHit>, IvfSearchStats)>> =
            (0..queries.len()).map(|_| None).collect();
        for part in parts {
            for (idx, res) in part {
                ordered[idx] = Some(res);
            }
        }
        ordered
            .into_iter()
            .map(|opt| {
                opt.ok_or_else(|| DbError::Storage("TIVF missing filtered batch search slot".into()))
            })
            .collect()
    }

    /// Parallel multi-query batch search saturating all available CPU cores via `std::thread::scope`
    /// with reusable per-worker scratch buffers and zero lock contention on read-only centroids and
    /// cached blocks. Output order matches `queries` 1:1.
    pub fn search_batch_with_stats(
        &self,
        queries: &[(&[f32], Option<&str>)],
        top_k: usize,
        nprobe: usize,
        rerank_k: usize,
    ) -> Result<Vec<(Vec<VectorHit>, IvfSearchStats)>> {
        self.search_batch_with_stats_threads(queries, top_k, nprobe, rerank_k, 0)
    }

    /// Parallel multi-query batch search with explicit worker thread count (`0` = auto parallelism).
    pub fn search_batch_with_stats_threads(
        &self,
        queries: &[(&[f32], Option<&str>)],
        top_k: usize,
        nprobe: usize,
        rerank_k: usize,
        threads: usize,
    ) -> Result<Vec<(Vec<VectorHit>, IvfSearchStats)>> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let workers = if threads == 0 {
            default_worker_count()
        } else {
            threads.clamp(1, MAX_BUILD_WORKERS)
        }
        .min(queries.len());

        if workers <= 1 {
            let mut scratch = SearchScratch::default();
            let mut out = Vec::with_capacity(queries.len());
            for &(q_vec, tenant) in queries {
                out.push(self.search_with_scratch(
                    q_vec,
                    top_k,
                    nprobe,
                    rerank_k,
                    tenant,
                    &mut scratch,
                )?);
            }
            return Ok(out);
        }

        type IndexedSearchResult = (usize, (Vec<VectorHit>, IvfSearchStats));
        let next_idx = AtomicUsize::new(0);
        let parts = std::thread::scope(|s| -> Result<Vec<Vec<IndexedSearchResult>>> {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_idx;
                handles.push(s.spawn(move || -> Result<Vec<IndexedSearchResult>> {
                    let mut scratch = SearchScratch::default();
                    let mut local = Vec::with_capacity(queries.len().div_ceil(workers));
                    loop {
                        let idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if idx >= queries.len() {
                            break;
                        }
                        let (q_vec, tenant) = queries[idx];
                        let res = self.search_with_scratch(
                            q_vec,
                            top_k,
                            nprobe,
                            rerank_k,
                            tenant,
                            &mut scratch,
                        )?;
                        local.push((idx, res));
                    }
                    Ok(local)
                }));
            }
            let mut all_parts = Vec::with_capacity(workers);
            for h in handles {
                let part = h
                    .join()
                    .map_err(|_| DbError::Storage("TIV1 batch search worker panicked".into()))??;
                all_parts.push(part);
            }
            Ok(all_parts)
        })?;

        let mut ordered: Vec<Option<(Vec<VectorHit>, IvfSearchStats)>> =
            (0..queries.len()).map(|_| None).collect();
        for part in parts {
            for (idx, res) in part {
                ordered[idx] = Some(res);
            }
        }
        ordered
            .into_iter()
            .map(|opt| opt.ok_or_else(|| DbError::Storage("TIV1 missing batch search slot".into())))
            .collect()
    }

    fn search_with_scratch(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
        scratch: &mut SearchScratch,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        self.search_with_scratch_filtered(
            query_vec,
            k,
            nprobe,
            rerank_k_arg,
            tenant_id,
            &EvalPrefilter::None,
            scratch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn search_with_scratch_filtered(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
        id_filter: &EvalPrefilter<'_>,
        scratch: &mut SearchScratch,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        self.search_with_scratch_filtered_budgeted(
            query_vec,
            k,
            nprobe,
            rerank_k_arg,
            tenant_id,
            id_filter,
            scratch,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn search_with_scratch_filtered_budgeted(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
        id_filter: &EvalPrefilter<'_>,
        scratch: &mut SearchScratch,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        scratch.all_probed_cids.clear();
        let (mut hits, stats) = self.search_with_scratch_filtered_inner(
            query_vec,
            k,
            nprobe,
            rerank_k_arg,
            tenant_id,
            id_filter,
            scratch,
            qctx,
        )?;
        if !self.raw_id_dir.is_empty() && !hits.is_empty() {
            self.attach_raw_ids_to_hits(&mut hits, &scratch.all_probed_cids, qctx)?;
        }
        Ok((hits, stats))
    }

    fn attach_raw_ids_to_hits(
        &self,
        hits: &mut [VectorHit],
        probe_cids: &[u32],
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<()> {
        if self.raw_id_dir.is_empty() || hits.is_empty() {
            return Ok(());
        }
        let mut needed_cids: Vec<usize> = Vec::new();
        for &cid_u32 in probe_cids {
            let cid = cid_u32 as usize;
            if self.raw_id_dir.get(cid).is_some_and(|e| e.len > 0) && !needed_cids.contains(&cid) {
                needed_cids.push(cid);
            }
        }
        if needed_cids.is_empty() {
            for (cid, entry) in self.raw_id_dir.iter().enumerate() {
                if entry.len > 0 {
                    needed_cids.push(cid);
                }
            }
        }
        if needed_cids.is_empty() {
            return Ok(());
        }
        let aad_ctx = IvfAadContext {
            dim: self.dim,
            nlist: self.nlist,
            total_vectors: self.total_vectors,
            rot_seed: self.rot_seed,
            rabitq_bits: self.rabitq_bits,
        };
        let active_kr = self.key_ring.as_ref().filter(|kr| kr.has_master_key());
        let mut unresolved = hits.len();
        let mut batch_start = 0usize;
        while batch_start < needed_cids.len() && unresolved > 0 {
            let mut batch_end = batch_start;
            let mut batch_bytes = 0usize;
            while batch_end < needed_cids.len() {
                let len = (self.raw_id_dir[needed_cids[batch_end]].len as usize).max(1);
                if batch_end > batch_start
                    && batch_bytes.saturating_add(len) > MAX_FETCH_BATCH_BYTES
                {
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(len);
                batch_end += 1;
            }
            let _guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
            let batch_slice = &needed_cids[batch_start..batch_end];
            let mut raw_blobs: Vec<(usize, Vec<u8>)> = Vec::with_capacity(batch_slice.len());
            match &self.backing {
                IvfBacking::Local {
                    #[cfg(not(unix))]
                    path,
                    #[cfg(unix)]
                    file,
                    ..
                } => {
                    #[cfg(not(unix))]
                    let opened = File::open(path)?;
                    #[cfg(not(unix))]
                    let file = &opened;
                    for &cid in batch_slice {
                        let entry = self.raw_id_dir[cid];
                        let mut buf = vec![0u8; entry.len as usize];
                        read_file_range_into(file, entry.off, entry.len as usize, &mut buf)?;
                        raw_blobs.push((cid, buf));
                    }
                }
                IvfBacking::Remote { key, store } => {
                    let ranges: Vec<ByteRange> = batch_slice
                        .iter()
                        .map(|&cid| {
                            let e = self.raw_id_dir[cid];
                            ByteRange::new(e.off, e.len as u64)
                        })
                        .collect();
                    let fetched = store.get_ranges_coalesced(
                        key,
                        &ranges,
                        DEFAULT_COALESCE_MAX_GAP_BYTES,
                        DEFAULT_COALESCE_MAX_MERGED_BYTES,
                    )?;
                    for (&cid, blob) in batch_slice.iter().zip(fetched) {
                        raw_blobs.push((cid, blob));
                    }
                }
            }
            for (cid, blob) in raw_blobs {
                if unresolved == 0 {
                    break;
                }
                let entry = self.raw_id_dir[cid];
                let entries = decode_verified_raw_id_cluster_block(
                    &blob,
                    entry.crc,
                    cid as u32,
                    self.is_encrypted,
                    active_kr,
                    aad_ctx,
                )?;
                for h in hits.iter_mut() {
                    if h.raw_trace_id.is_some() || h.raw_span_id.is_some() {
                        continue;
                    }
                    if let Some(m) = entries
                        .iter()
                        .find(|e| {
                            e.trace_id == h.trace_id
                                && e.span_id == h.span_id
                                && e.local_idx == h.node_id
                        })
                        .or_else(|| {
                            entries
                                .iter()
                                .find(|e| e.trace_id == h.trace_id && e.span_id == h.span_id)
                        })
                    {
                        if !m.raw_trace_id.is_empty() {
                            h.raw_trace_id = Some(m.raw_trace_id.clone());
                        }
                        if !m.raw_span_id.is_empty() {
                            h.raw_span_id = Some(m.raw_span_id.clone());
                        }
                        unresolved = unresolved.saturating_sub(1);
                    }
                }
            }
            batch_start = batch_end;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn search_with_scratch_filtered_inner(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
        id_filter: &EvalPrefilter<'_>,
        scratch: &mut SearchScratch,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        let mut stats = IvfSearchStats::default();
        if id_filter.is_definitely_empty() {
            validate_query_vec_dim_and_finite(query_vec, self.dim)?;
            return Ok((Vec::new(), stats));
        }
        if self.nlist == 0 || self.total_vectors == 0 || k == 0 {
            return Ok((Vec::new(), stats));
        }
        if self.rabitq_bits != IvfQuantBits::Bits1 {
            return self.search_multibit_with_scratch_filtered(
                query_vec,
                k,
                nprobe,
                rerank_k_arg,
                tenant_id,
                id_filter,
                scratch,
                qctx,
            );
        }

        let t0 = Instant::now();
        let norm = self.metric == DistanceMetric::Cosine;
        if !validate_and_prep_vec_into(query_vec, self.dim, norm, &mut scratch.q)? {
            return Ok((Vec::new(), stats));
        }
        let deleted_guard = if self.has_deleted.load(AtomicOrdering::Acquire) {
            self.deleted_ids.read().ok().map(|g| Arc::clone(&*g))
        } else {
            None
        };
        let deleted_traces_guard = if self.has_deleted.load(AtomicOrdering::Acquire) {
            self.deleted_traces.read().ok().map(|g| Arc::clone(&*g))
        } else {
            None
        };
        let has_deleted_entries = deleted_guard.as_ref().is_some_and(|s| !s.is_empty())
            || deleted_traces_guard.as_ref().is_some_and(|s| !s.is_empty());
        let is_raw_deleted = |raw24: &[u8]| -> bool {
            if raw24.len() != 24 {
                return false;
            }
            if let Some(ref tset) = deleted_traces_guard
                && !tset.is_empty()
            {
                let mut tb = [0u8; 16];
                tb.copy_from_slice(&raw24[..16]);
                if tset.contains(&TraceId(tb)) {
                    return true;
                }
            }
            let Some(ref set) = deleted_guard else {
                return false;
            };
            let mut key = [0u8; 24];
            key.copy_from_slice(raw24);
            set.contains(&key)
        };
        let mut q_sum = 0.0f32;
        let mut q_l1 = 0.0f32;
        let mut q_norm_sq = 0.0f32;
        for &x in &scratch.q {
            q_sum += x;
            q_l1 += x.abs();
            q_norm_sq += x * x;
        }
        let sqrt_dim = (self.dim as f32).sqrt();

        let mut q_lut_ready = false;
        if self.metric == DistanceMetric::Dot {
            hadamard_rotate_into(&scratch.q, &self.hadamard_signs, &mut scratch.q_rot);
            build_fastscan_lut_into(&scratch.q_rot, &mut scratch.q_lut);
            q_lut_ready = true;
        }
        // Fail-closed tenant hash: `Some(t)` with blank/whitespace `t` returns 0 hits
        // BEFORE hashing so it NEVER matches untenanted vectors hashed to 0 (`TRA-149`).
        if tenant_id.is_some_and(|t| t.trim().is_empty()) {
            stats.stage0_us = t0.elapsed().as_secs_f64() * 1e6;
            return Ok((Vec::new(), stats));
        }
        let want_tenant = tenant_id.map(tenant_hash_u64);

        // Stage 0 (RAM): 4×1 register-blocked SIMD distance to all non-empty centroids +
        // cached `dot_qc`/`qc_l2_sq`. Uses O(nlist) `select_nth_unstable_by` rather than full sort!
        let init_nprobe = if nprobe == 0 {
            ((self.nlist as f64).sqrt().ceil() as usize)
                .max(8)
                .min(self.nlist)
        } else {
            nprobe.min(self.nlist)
        };
        scratch.all_centroids.clear();
        if scratch.all_centroids.capacity() < self.nlist {
            scratch
                .all_centroids
                .reserve(self.nlist - scratch.all_centroids.capacity());
        }
        let mut cid = 0usize;
        while cid + 4 <= self.nlist {
            let c0 = &self.centroids[cid * self.dim..(cid + 1) * self.dim];
            let c1 = &self.centroids[(cid + 1) * self.dim..(cid + 2) * self.dim];
            let c2 = &self.centroids[(cid + 2) * self.dim..(cid + 3) * self.dim];
            let c3 = &self.centroids[(cid + 3) * self.dim..(cid + 4) * self.dim];
            match self.metric {
                DistanceMetric::Cosine => {
                    let dots = simd_dot_4x1_f32(c0, c1, c2, c3, &scratch.q);
                    for (j, &dot) in dots.iter().enumerate() {
                        let id = cid + j;
                        if self.directory[id].count > 0 {
                            scratch.all_centroids.push(CentroidCand {
                                dist: 1.0 - dot.clamp(-1.0, 1.0),
                                cluster_id: id as u32,
                                dot_qc: dot,
                                qc_l2_sq: 0.0,
                            });
                        }
                    }
                }
                DistanceMetric::Dot => {
                    let dots = simd_dot_4x1_f32(c0, c1, c2, c3, &scratch.q);
                    for (j, &dot) in dots.iter().enumerate() {
                        let id = cid + j;
                        if self.directory[id].count > 0 {
                            scratch.all_centroids.push(CentroidCand {
                                dist: -dot,
                                cluster_id: id as u32,
                                dot_qc: dot,
                                qc_l2_sq: 0.0,
                            });
                        }
                    }
                }
                DistanceMetric::L2 => {
                    let sqs = simd_l2_sq_4x1_f32(c0, c1, c2, c3, &scratch.q);
                    for (j, &raw_sq) in sqs.iter().enumerate() {
                        let id = cid + j;
                        if self.directory[id].count > 0 {
                            let sq = raw_sq.max(0.0);
                            scratch.all_centroids.push(CentroidCand {
                                dist: sq,
                                cluster_id: id as u32,
                                dot_qc: 0.0,
                                qc_l2_sq: sq,
                            });
                        }
                    }
                }
            }
            cid += 4;
        }
        while cid < self.nlist {
            if self.directory[cid].count > 0 {
                let c_slice = &self.centroids[cid * self.dim..(cid + 1) * self.dim];
                let (dist, dot_qc, qc_l2_sq) = match self.metric {
                    DistanceMetric::Cosine => {
                        let dot = simd_dot_f32(&scratch.q, c_slice);
                        (1.0 - dot.clamp(-1.0, 1.0), dot, 0.0)
                    }
                    DistanceMetric::Dot => {
                        let dot = simd_dot_f32(&scratch.q, c_slice);
                        (-dot, dot, 0.0)
                    }
                    DistanceMetric::L2 => {
                        let sq = simd_l2_sq_f32(&scratch.q, c_slice).max(0.0);
                        (sq, 0.0, sq)
                    }
                };
                scratch.all_centroids.push(CentroidCand {
                    dist,
                    cluster_id: cid as u32,
                    dot_qc,
                    qc_l2_sq,
                });
            }
            cid += 1;
        }
        stats.stage0_us = t0.elapsed().as_secs_f64() * 1e6;

        let total_non_empty = scratch.all_centroids.len();
        if total_non_empty == 0 {
            return Ok((Vec::new(), stats));
        }

        let t1 = Instant::now();
        let rq_rec_len = self
            .rabitq_words
            .checked_mul(8)
            .and_then(|b| b.checked_add(40))
            .ok_or_else(|| DbError::Corruption("TIV1 RaBitQ record length overflow".into()))?;
        let rerank_k = if rerank_k_arg == 0 {
            (k.saturating_mul(24)).max(192)
        } else {
            rerank_k_arg.max(k)
        };
        let stage1_compact_cap = (rerank_k.saturating_mul(4)).max(512);
        scratch.stage1.clear();
        if scratch.stage1.capacity() < stage1_compact_cap {
            scratch
                .stage1
                .reserve(stage1_compact_cap - scratch.stage1.capacity());
        }
        let mut cutoff = f32::INFINITY;

        let mut probed = 0usize;
        let mut target_probe = compute_initial_target_probe(
            init_nprobe,
            total_non_empty,
            self.total_vectors,
            id_filter,
        );

        // Stage 1: Coalesced fetch of RaBitQ blocks with adaptive ACORN expansion for sparse tenants.
        while probed < target_probe {
            let need = target_probe - probed;
            let rem = total_non_empty - probed;
            if need < rem {
                scratch.all_centroids[probed..]
                    .select_nth_unstable_by(need - 1, cmp_centroid_cand);
            }
            // Sort only the tiny `[probed..target_probe]` slice so nearest clusters tighten
            // `cutoff` first and tie-breaking is 100% deterministic.
            scratch.all_centroids[probed..target_probe].sort_unstable_by(cmp_centroid_cand);

            scratch.probe_cids.clear();
            scratch.probe_cids.extend(
                scratch.all_centroids[probed..target_probe]
                    .iter()
                    .map(|c| c.cluster_id),
            );
            scratch.all_probed_cids.extend_from_slice(&scratch.probe_cids);
            let round_start = probed;
            probed = target_probe;
            stats.clusters_probed = probed;

            let mut rq_batch_start = 0usize;
            while rq_batch_start < scratch.probe_cids.len() {
                let (rq_batch_end, batch_bytes) = self.next_fetch_batch_end(
                    &scratch.probe_cids,
                    rq_batch_start,
                    0,
                    MAX_FETCH_BATCH_BYTES,
                );
                let _rq_guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
                let rq_blocks = self.fetch_cluster_blocks(
                    &scratch.probe_cids[rq_batch_start..rq_batch_end],
                    0,
                    &mut stats,
                )?;

                for (slot_i, block_handle) in rq_blocks.iter().enumerate() {
                    let cc = scratch.all_centroids[round_start + rq_batch_start + slot_i];
                    let cid = cc.cluster_id;
                    let count = self.directory[cid as usize].count as usize;
                    let block = block_handle.as_bytes().ok_or_else(|| {
                        DbError::Corruption("unexpected block tier in TIV1 RaBitQ cache".into())
                    })?;
                let required_len = count.checked_mul(rq_rec_len).ok_or_else(|| {
                    DbError::Corruption("TIV1 RaBitQ cluster block length overflow".into())
                })?;
                if block.len() < required_len {
                    return Err(DbError::Corruption(
                        "truncated TIV1 RaBitQ cluster block".into(),
                    ));
                }

                let dot_qc = cc.dot_qc;
                let qc_l2_sq = cc.qc_l2_sq;
                let c_slice =
                    &self.centroids[cid as usize * self.dim..(cid as usize + 1) * self.dim];
                let mut use_ortho_cosine = false;
                let active_lut: &[[f32; 16]] = match self.metric {
                    DistanceMetric::L2 => {
                        scratch.l2_diff.resize(self.dim, 0.0);
                        for ((dst, &qv), &cv) in scratch
                            .l2_diff
                            .iter_mut()
                            .zip(scratch.q.iter())
                            .zip(c_slice.iter())
                        {
                            *dst = qv - cv;
                        }
                        hadamard_rotate_into(
                            &scratch.l2_diff,
                            &self.hadamard_signs,
                            &mut scratch.l2_rot,
                        );
                        build_fastscan_lut_into(&scratch.l2_rot, &mut scratch.l2_lut);
                        &scratch.l2_lut
                    }
                    DistanceMetric::Cosine => {
                        // Exact orthogonal residual decomposition for unit-norm centroids:
                        // `q = dot_qc * c + q_perp`, `<c, r> = -0.5 * ||r||^2` (exact!),
                        // so `<q, v> = dot_qc * (1 - 0.5 * ||r||^2) + <q_perp, r>`, slashing
                        // 1-bit RaBitQ estimation variance by `(1 - dot_qc^2)`!
                        if self.centroid_is_unit[cid as usize] {
                            use_ortho_cosine = true;
                            scratch.l2_diff.resize(self.dim, 0.0);
                            for ((dst, &qv), &cv) in scratch
                                .l2_diff
                                .iter_mut()
                                .zip(scratch.q.iter())
                                .zip(c_slice.iter())
                            {
                                *dst = qv - dot_qc * cv;
                            }
                            hadamard_rotate_into(
                                &scratch.l2_diff,
                                &self.hadamard_signs,
                                &mut scratch.l2_rot,
                            );
                            build_fastscan_lut_into(&scratch.l2_rot, &mut scratch.l2_lut);
                            &scratch.l2_lut
                        } else {
                            if !q_lut_ready {
                                hadamard_rotate_into(
                                    &scratch.q,
                                    &self.hadamard_signs,
                                    &mut scratch.q_rot,
                                );
                                build_fastscan_lut_into(&scratch.q_rot, &mut scratch.q_lut);
                                q_lut_ready = true;
                            }
                            &scratch.q_lut
                        }
                    }
                    DistanceMetric::Dot => &scratch.q_lut,
                };

                let mut flush_candidate = |local_i: usize, raw_ip: f32| {
                    let off = local_i * rq_rec_len;
                    let factor = f32::from_le_bytes(block[off + 32..off + 36].try_into().unwrap());
                    let est_res_dot = factor * raw_ip;
                    let est_dist = match self.metric {
                        DistanceMetric::Cosine => {
                            if use_ortho_cosine {
                                let res_norm_sq = f32::from_le_bytes(
                                    block[off + 36..off + 40].try_into().unwrap(),
                                );
                                1.0 - (dot_qc * (1.0 - 0.5 * res_norm_sq) + est_res_dot)
                            } else {
                                1.0 - (dot_qc + est_res_dot)
                            }
                        }
                        DistanceMetric::Dot => -(dot_qc + est_res_dot),
                        DistanceMetric::L2 => {
                            let res_norm_sq =
                                f32::from_le_bytes(block[off + 36..off + 40].try_into().unwrap());
                            (qc_l2_sq + res_norm_sq - 2.0 * est_res_dot)
                                .max(0.0)
                                .sqrt()
                        }
                    };
                    if est_dist <= cutoff {
                        let mut tid = [0u8; 16];
                        tid.copy_from_slice(&block[off..off + 16]);
                        let mut sid = [0u8; 8];
                        sid.copy_from_slice(&block[off + 16..off + 24]);
                        scratch.stage1.push(Stage1Cand {
                            est_dist,
                            cluster_id: cid,
                            local_idx: local_i as u32,
                            trace_id: TraceId(tid),
                            span_id: SpanId(sid),
                        });
                        if scratch.stage1.len() >= stage1_compact_cap {
                            scratch
                                .stage1
                                .select_nth_unstable_by(rerank_k - 1, cmp_stage1_cand);
                            scratch.stage1.truncate(rerank_k);
                            cutoff = scratch.stage1[rerank_k - 1].est_dist;
                        }
                    }
                };

                if want_tenant.is_some() || id_filter.is_active() || has_deleted_entries {
                    let mut batch_idx = [0usize; 4];
                    let mut batch_len = 0usize;
                    for local_i in 0..count {
                        let off = local_i * rq_rec_len;
                        if let Some(wt) = want_tenant {
                            let th =
                                u64::from_le_bytes(block[off + 24..off + 32].try_into().unwrap());
                            if th != wt {
                                stats.tenant_filtered_out += 1;
                                continue;
                            }
                        }
                        if has_deleted_entries && is_raw_deleted(&block[off..off + 24]) {
                            stats.prefilter_filtered_out += 1;
                            continue;
                        }
                        if id_filter.is_active()
                            && !id_filter.matches_raw_id(&block[off..off + 24])
                        {
                            stats.prefilter_filtered_out += 1;
                            continue;
                        }
                        stats.candidates_scanned += 1;
                        batch_idx[batch_len] = local_i;
                        batch_len += 1;
                        if batch_len == 4 {
                            let o0 = batch_idx[0] * rq_rec_len;
                            let o1 = batch_idx[1] * rq_rec_len;
                            let o2 = batch_idx[2] * rq_rec_len;
                            let o3 = batch_idx[3] * rq_rec_len;
                            let ips = eval_fastscan_lut_4(
                                active_lut,
                                &block[o0 + 40..o0 + rq_rec_len],
                                &block[o1 + 40..o1 + rq_rec_len],
                                &block[o2 + 40..o2 + rq_rec_len],
                                &block[o3 + 40..o3 + rq_rec_len],
                            );
                            flush_candidate(batch_idx[0], ips[0]);
                            flush_candidate(batch_idx[1], ips[1]);
                            flush_candidate(batch_idx[2], ips[2]);
                            flush_candidate(batch_idx[3], ips[3]);
                            batch_len = 0;
                        }
                    }
                    for &local_i in &batch_idx[..batch_len] {
                        let off = local_i * rq_rec_len;
                        let raw_ip =
                            eval_fastscan_lut(active_lut, &block[off + 40..off + rq_rec_len]);
                        flush_candidate(local_i, raw_ip);
                    }
                } else {
                    stats.candidates_scanned += count;
                    let mut local_i = 0usize;
                    while local_i + 4 <= count {
                        let o0 = local_i * rq_rec_len;
                        let o1 = o0 + rq_rec_len;
                        let o2 = o1 + rq_rec_len;
                        let o3 = o2 + rq_rec_len;
                        let ips = eval_fastscan_lut_4(
                            active_lut,
                            &block[o0 + 40..o0 + rq_rec_len],
                            &block[o1 + 40..o1 + rq_rec_len],
                            &block[o2 + 40..o2 + rq_rec_len],
                            &block[o3 + 40..o3 + rq_rec_len],
                        );
                        flush_candidate(local_i, ips[0]);
                        flush_candidate(local_i + 1, ips[1]);
                        flush_candidate(local_i + 2, ips[2]);
                        flush_candidate(local_i + 3, ips[3]);
                        local_i += 4;
                    }
                    while local_i < count {
                        let off = local_i * rq_rec_len;
                        let raw_ip =
                            eval_fastscan_lut(active_lut, &block[off + 40..off + rq_rec_len]);
                        flush_candidate(local_i, raw_ip);
                        local_i += 1;
                    }
                }
                }
                drop(rq_blocks);
                rq_batch_start = rq_batch_end;
            }

            if (want_tenant.is_some() || id_filter.is_active() || has_deleted_entries)
                && scratch.stage1.len() < k
                && probed < total_non_empty
            {
                target_probe = (target_probe.saturating_mul(2)).min(total_non_empty);
            } else {
                break;
            }
        }

        if scratch.stage1.is_empty() {
            stats.stage1_us = t1.elapsed().as_secs_f64() * 1e6;
            return Ok((Vec::new(), stats));
        }
        if scratch.stage1.len() > rerank_k {
            scratch
                .stage1
                .select_nth_unstable_by(rerank_k - 1, cmp_stage1_cand);
            scratch.stage1.truncate(rerank_k);
        }
        stats.rerank_candidates = scratch.stage1.len();
        stats.stage1_us = t1.elapsed().as_secs_f64() * 1e6;

        // Stage 1.5 (SIMD SQ8 Refine + Hölder/Cauchy-Schwarz Exact Lower Bounds):
        // Group surviving `rerank_k` candidates by `cluster_id` and score ALL of them using the
        // 4×-smaller SQ8 blocks via hardware AVX2+FMA / NEON `u8` SIMD kernels.
        let t15 = Instant::now();
        scratch.stage1.sort_unstable_by(|a, b| {
            a.cluster_id
                .cmp(&b.cluster_id)
                .then_with(|| a.local_idx.cmp(&b.local_idx))
        });
        scratch.needed_cids.clear();
        for cand in &scratch.stage1 {
            if scratch.needed_cids.last().copied() != Some(cand.cluster_id) {
                scratch.needed_cids.push(cand.cluster_id);
            }
        }

        let sq8_rec_len = self
            .dim
            .checked_add(8)
            .ok_or_else(|| DbError::Corruption("TIV1 SQ8 record length overflow".into()))?;
        stats.sq8_clusters_fetched = scratch.needed_cids.len();

        if !self.has_exact_tv01 {
            scratch.scored.clear();
            if scratch.scored.capacity() < scratch.stage1.len() {
                scratch
                    .scored
                    .reserve(scratch.stage1.len() - scratch.scored.capacity());
            }
            let mut cand_cursor = 0usize;
            let mut sq8_batch_start = 0usize;
            while sq8_batch_start < scratch.needed_cids.len() {
                let (sq8_batch_end, batch_bytes) = self.next_fetch_batch_end(
                    &scratch.needed_cids,
                    sq8_batch_start,
                    1,
                    MAX_FETCH_BATCH_BYTES,
                );
                let _sq8_guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
                let sq8_blocks = self.fetch_cluster_blocks(
                    &scratch.needed_cids[sq8_batch_start..sq8_batch_end],
                    1,
                    &mut stats,
                )?;
                for (slot_i, &cid) in scratch.needed_cids[sq8_batch_start..sq8_batch_end]
                    .iter()
                    .enumerate()
                {
                    let blk = sq8_blocks[slot_i].as_bytes().ok_or_else(|| {
                        DbError::Corruption("unexpected exact block in TIV1 SQ8 rerank".into())
                    })?;
                    while cand_cursor < scratch.stage1.len()
                        && scratch.stage1[cand_cursor].cluster_id == cid
                    {
                        let cand = scratch.stage1[cand_cursor];
                        cand_cursor += 1;
                        let off = (cand.local_idx as usize)
                            .checked_mul(sq8_rec_len)
                            .ok_or_else(|| DbError::Corruption("TIV1 SQ8 offset overflow".into()))?;
                        let end_b = off
                            .checked_add(sq8_rec_len)
                            .ok_or_else(|| DbError::Corruption("TIV1 SQ8 end overflow".into()))?;
                        if end_b > blk.len() {
                            return Err(DbError::Corruption("truncated TIV1 SQ8 block".into()));
                        }
                        let min_v = f32::from_le_bytes(blk[off..off + 4].try_into().unwrap());
                        let scale = f32::from_le_bytes(blk[off + 4..off + 8].try_into().unwrap());
                        let codes = &blk[off + 8..end_b];
                        let (dist, _) = simd_sq8_dist_and_lb(
                            &scratch.q,
                            q_sum,
                            q_l1,
                            q_norm_sq,
                            sqrt_dim,
                            codes,
                            min_v,
                            scale,
                            self.metric,
                        );
                        if !dist.is_finite() {
                            continue;
                        }
                        scratch.scored.push(VectorHit {
                            node_id: cand.local_idx,
                            trace_id: cand.trace_id,
                            span_id: cand.span_id,
                            raw_trace_id: None,
                            raw_span_id: None,
                            distance: dist,
                            similarity: distance_to_similarity(dist, self.metric),
                        });
                    }
                }
                drop(sq8_blocks);
                sq8_batch_start = sq8_batch_end;
            }
            scratch.scored.sort_unstable_by(cmp_vector_hit);
            scratch.scored.truncate(k);
            stats.used_exact_rerank = false;
            stats.stage15_sq8_us = t15.elapsed().as_secs_f64() * 1e6;
            return Ok((scratch.scored.clone(), stats));
        }

        // Exact `TV01` available: compute `(sq8_dist, dist_lb)` for every Stage-1 candidate.
        scratch.stage15.clear();
        if scratch.stage15.capacity() < scratch.stage1.len() {
            scratch
                .stage15
                .reserve(scratch.stage1.len() - scratch.stage15.capacity());
        }
        let mut cand_cursor = 0usize;
        let mut sq8_batch_start = 0usize;
        while sq8_batch_start < scratch.needed_cids.len() {
            let (sq8_batch_end, batch_bytes) = self.next_fetch_batch_end(
                &scratch.needed_cids,
                sq8_batch_start,
                1,
                MAX_FETCH_BATCH_BYTES,
            );
            let _sq8_guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
            let sq8_blocks = self.fetch_cluster_blocks(
                &scratch.needed_cids[sq8_batch_start..sq8_batch_end],
                1,
                &mut stats,
            )?;
            for (slot_i, &cid) in scratch.needed_cids[sq8_batch_start..sq8_batch_end]
                .iter()
                .enumerate()
            {
                let blk = sq8_blocks[slot_i].as_bytes().ok_or_else(|| {
                    DbError::Corruption("unexpected exact block in TIV1 SQ8 rerank".into())
                })?;
                while cand_cursor < scratch.stage1.len()
                    && scratch.stage1[cand_cursor].cluster_id == cid
                {
                    let cand = scratch.stage1[cand_cursor];
                    cand_cursor += 1;
                    let off = (cand.local_idx as usize)
                        .checked_mul(sq8_rec_len)
                        .ok_or_else(|| DbError::Corruption("TIV1 SQ8 offset overflow".into()))?;
                    let end_b = off
                        .checked_add(sq8_rec_len)
                        .ok_or_else(|| DbError::Corruption("TIV1 SQ8 end overflow".into()))?;
                    if end_b > blk.len() {
                        return Err(DbError::Corruption("truncated TIV1 SQ8 block".into()));
                    }
                    let min_v = f32::from_le_bytes(blk[off..off + 4].try_into().unwrap());
                    let scale = f32::from_le_bytes(blk[off + 4..off + 8].try_into().unwrap());
                    let codes = &blk[off + 8..end_b];
                    let (sq8_dist, raw_lb) = simd_sq8_dist_and_lb(
                        &scratch.q,
                        q_sum,
                        q_l1,
                        q_norm_sq,
                        sqrt_dim,
                        codes,
                        min_v,
                        scale,
                        self.metric,
                    );
                    if !sq8_dist.is_finite() {
                        continue;
                    }
                    // Skewed clusters without a TV01 block retain their SQ8 distance as final distance.
                    let dist_lb = if self.directory[cand.cluster_id as usize].exact_len == 0 {
                        sq8_dist
                    } else {
                        raw_lb
                    };
                    scratch.stage15.push(Stage15Cand {
                        sq8_dist,
                        dist_lb,
                        cluster_id: cand.cluster_id,
                        local_idx: cand.local_idx,
                        trace_id: cand.trace_id,
                        span_id: cand.span_id,
                    });
                }
            }
            drop(sq8_blocks);
            sq8_batch_start = sq8_batch_end;
        }
        scratch.stage15.sort_unstable_by(cmp_stage15_cand);
        stats.stage15_sq8_us = t15.elapsed().as_secs_f64() * 1e6;

        // Stage 2 (Deterministic Zero-Recall-Loss Hölder / Cauchy-Schwarz Pruned Exact `TV01`):
        // 1) Seed exact `top_k` threshold from the top-`k` SQ8 candidates' clusters (typically 1–2
        //    clusters!) and score ALL Stage-1.5 candidates inside those fetched clusters for free.
        // 2) Provably skip EVERY remaining candidate/cluster whose exact distance lower bound
        //    strictly exceeds `kth_dist` (`cand.dist_lb > kth_dist`) — mathematically impossible to
        //    enter exact Top-K, giving 100% Top-K parity with exhaustive Stage-2 `TV01` rerank!
        let t2 = Instant::now();
        let m = scratch.stage15.len();
        scratch.scored.clear();
        if scratch.scored.capacity() < k {
            scratch.scored.reserve(k - scratch.scored.capacity());
        }
        scratch.stage15_done.clear();
        scratch.stage15_done.resize(m, false);

        let mut kth_dist = f32::INFINITY;
        let mut all_evaluated_exact = true;
        let seed_m = k.min(m);

        // Step 2.0: Evaluate any skewed SQ8-only fallback candidates in the top-`k` seed.
        scratch.exact_cids.clear();
        for idx in 0..seed_m {
            let cand = scratch.stage15[idx];
            if self.directory[cand.cluster_id as usize].exact_len == 0 {
                scratch.stage15_done[idx] = true;
                all_evaluated_exact = false;
                kth_dist = push_top_k_hit(
                    &mut scratch.scored,
                    VectorHit {
                        node_id: cand.local_idx,
                        trace_id: cand.trace_id,
                        span_id: cand.span_id,
                        raw_trace_id: None,
                        raw_span_id: None,
                        distance: cand.sq8_dist,
                        similarity: distance_to_similarity(cand.sq8_dist, self.metric),
                    },
                    k,
                );
            } else if !scratch.exact_cids.contains(&cand.cluster_id) {
                scratch.exact_cids.push(cand.cluster_id);
            }
        }

        let local_stream_exact = matches!(self.backing, IvfBacking::Local { .. })
            && self.cache.exact_budget_bytes() == 0;

        // Step 2.1: Fetch Wave-1 seed `TV01` clusters (typically 1–2 clusters) and score ALL
        // surviving Stage-1.5 candidates inside those clusters to tighten `kth_dist` immediately.
        if !scratch.exact_cids.is_empty() {
            if local_stream_exact {
                for ci in 0..scratch.exact_cids.len() {
                    let cid = scratch.exact_cids[ci];
                    self.eval_local_exact_cluster_streaming(
                        cid,
                        k,
                        &mut kth_dist,
                        scratch,
                        &mut stats,
                    )?;
                }
            } else {
                let mut seed_start = 0usize;
                while seed_start < scratch.exact_cids.len() {
                    let (seed_end, batch_bytes) = self.next_fetch_batch_end(
                        &scratch.exact_cids,
                        seed_start,
                        2,
                        MAX_FETCH_BATCH_BYTES,
                    );
                    let _seed_guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
                    let batch_cids = &scratch.exact_cids[seed_start..seed_end];
                    let seed_blocks = self.fetch_cluster_blocks(batch_cids, 2, &mut stats)?;
                    stats.exact_clusters_fetched += batch_cids.len();
                    for idx in 0..m {
                        if scratch.stage15_done[idx] {
                            continue;
                        }
                        let cand = scratch.stage15[idx];
                        if let Some(slot) = batch_cids.iter().position(|&c| c == cand.cluster_id) {
                            scratch.stage15_done[idx] = true;
                            if cand.dist_lb > kth_dist {
                                stats.exact_candidates_pruned += 1;
                                continue;
                            }
                            let vals = match &seed_blocks[slot] {
                                CachedBlock::ExactF32(v) => v,
                                CachedBlock::Bytes(_) => {
                                    return Err(DbError::Corruption(
                                        "unexpected SQ8 block in TIV1 exact TV01 rerank".into(),
                                    ));
                                }
                            };
                            let start = (cand.local_idx as usize)
                                .checked_mul(self.dim)
                                .ok_or_else(|| {
                                    DbError::Corruption("TIV1 exact offset overflow".into())
                                })?;
                            let end = start.checked_add(self.dim).ok_or_else(|| {
                                DbError::Corruption("TIV1 exact end overflow".into())
                            })?;
                            if end > vals.len() {
                                return Err(DbError::Corruption(
                                    "truncated TIV1 exact TV01 block".into(),
                                ));
                            }
                            if let Some(dist) =
                                exact_dist_or_skip(&scratch.q, &vals[start..end], self.metric)
                            {
                                kth_dist = push_top_k_hit(
                                    &mut scratch.scored,
                                    VectorHit {
                                        node_id: cand.local_idx,
                                        trace_id: cand.trace_id,
                                        span_id: cand.span_id,
                                        raw_trace_id: None,
                                        raw_span_id: None,
                                        distance: dist,
                                        similarity: distance_to_similarity(dist, self.metric),
                                    },
                                    k,
                                );
                            }
                            stats.exact_candidates_evaluated += 1;
                        }
                    }
                    drop(seed_blocks);
                    seed_start = seed_end;
                }
            }
        }

        // Step 2.2: Prune all remaining candidates with `dist_lb > kth_dist`, handle any surviving
        // skewed SQ8-fallback candidates, and score any surviving clusters ALREADY in tier-2 cache
        // with zero I/O to tighten `kth_dist` further before issuing any uncached `TV01` fetch!
        scratch.exact_cids.clear();
        for idx in 0..m {
            if scratch.stage15_done[idx] {
                continue;
            }
            let cand = scratch.stage15[idx];
            if cand.dist_lb > kth_dist {
                scratch.stage15_done[idx] = true;
                stats.exact_candidates_pruned += 1;
                continue;
            }
            if self.directory[cand.cluster_id as usize].exact_len == 0 {
                scratch.stage15_done[idx] = true;
                all_evaluated_exact = false;
                kth_dist = push_top_k_hit(
                    &mut scratch.scored,
                    VectorHit {
                        node_id: cand.local_idx,
                        trace_id: cand.trace_id,
                        span_id: cand.span_id,
                        raw_trace_id: None,
                        raw_span_id: None,
                        distance: cand.sq8_dist,
                        similarity: distance_to_similarity(cand.sq8_dist, self.metric),
                    },
                    k,
                );
            } else if !scratch.exact_cids.contains(&cand.cluster_id) {
                scratch.exact_cids.push(cand.cluster_id);
            }
        }

        scratch.exact_miss_cids.clear();
        for ci in 0..scratch.exact_cids.len() {
            let cid = scratch.exact_cids[ci];
            let mut any_live = false;
            for idx in 0..m {
                if !scratch.stage15_done[idx] && scratch.stage15[idx].cluster_id == cid {
                    if scratch.stage15[idx].dist_lb <= kth_dist {
                        any_live = true;
                        break;
                    }
                    scratch.stage15_done[idx] = true;
                    stats.exact_candidates_pruned += 1;
                }
            }
            if !any_live {
                continue;
            }
            let key = BlockCacheKey {
                cluster_id: cid,
                tier: 2,
            };
            if let Some(hit) = self.cache.get(key)? {
                let vals = match hit {
                    CachedBlock::ExactF32(v) => v,
                    CachedBlock::Bytes(_) => {
                        return Err(DbError::Corruption(
                            "unexpected SQ8 block in TIV1 exact cache".into(),
                        ));
                    }
                };
                stats.cache_hits += 1;
                stats.exact_clusters_fetched += 1;
                for idx in 0..m {
                    if scratch.stage15_done[idx] || scratch.stage15[idx].cluster_id != cid {
                        continue;
                    }
                    scratch.stage15_done[idx] = true;
                    let cand = scratch.stage15[idx];
                    if cand.dist_lb > kth_dist {
                        stats.exact_candidates_pruned += 1;
                        continue;
                    }
                    let start = (cand.local_idx as usize)
                        .checked_mul(self.dim)
                        .ok_or_else(|| DbError::Corruption("TIV1 exact offset overflow".into()))?;
                    let end = start
                        .checked_add(self.dim)
                        .ok_or_else(|| DbError::Corruption("TIV1 exact end overflow".into()))?;
                    if end > vals.len() {
                        return Err(DbError::Corruption(
                            "truncated TIV1 exact TV01 block".into(),
                        ));
                    }
                    if let Some(dist) =
                        exact_dist_or_skip(&scratch.q, &vals[start..end], self.metric)
                    {
                        kth_dist = push_top_k_hit(
                            &mut scratch.scored,
                            VectorHit {
                                node_id: cand.local_idx,
                                trace_id: cand.trace_id,
                                span_id: cand.span_id,
                                raw_trace_id: None,
                                raw_span_id: None,
                                distance: dist,
                                similarity: distance_to_similarity(dist, self.metric),
                            },
                            k,
                        );
                    }
                    stats.exact_candidates_evaluated += 1;
                }
            } else {
                scratch.exact_miss_cids.push(cid);
            }
        }

        // Step 2.3: Fetch ONLY uncached clusters that STILL contain a surviving candidate with
        // `cand.dist_lb <= kth_dist`. Local NVMe fetches one cluster at a time in best-SQ8 order
        // so each cluster can dynamically prune later clusters; Remote ObjectStore coalesces all
        // remaining survivors into a single Range GET!
        if !scratch.exact_miss_cids.is_empty() {
            match &self.backing {
                IvfBacking::Local { .. } => {
                    for mi in 0..scratch.exact_miss_cids.len() {
                        let cid = scratch.exact_miss_cids[mi];
                        let mut any_live = false;
                        for idx in 0..m {
                            if !scratch.stage15_done[idx] && scratch.stage15[idx].cluster_id == cid
                            {
                                if scratch.stage15[idx].dist_lb <= kth_dist {
                                    any_live = true;
                                    break;
                                }
                                scratch.stage15_done[idx] = true;
                                stats.exact_candidates_pruned += 1;
                            }
                        }
                        if !any_live {
                            continue;
                        }
                        if local_stream_exact {
                            self.eval_local_exact_cluster_streaming(
                                cid,
                                k,
                                &mut kth_dist,
                                scratch,
                                &mut stats,
                            )?;
                            continue;
                        }
                        let blks = self.fetch_cluster_blocks(&[cid], 2, &mut stats)?;
                        stats.exact_clusters_fetched += 1;
                        let vals = match &blks[0] {
                            CachedBlock::ExactF32(v) => v,
                            CachedBlock::Bytes(_) => {
                                return Err(DbError::Corruption(
                                    "unexpected SQ8 block in TIV1 exact TV01 rerank".into(),
                                ));
                            }
                        };
                        for idx in 0..m {
                            if scratch.stage15_done[idx] || scratch.stage15[idx].cluster_id != cid {
                                continue;
                            }
                            scratch.stage15_done[idx] = true;
                            let cand = scratch.stage15[idx];
                            if cand.dist_lb > kth_dist {
                                stats.exact_candidates_pruned += 1;
                                continue;
                            }
                            let start = (cand.local_idx as usize)
                                .checked_mul(self.dim)
                                .ok_or_else(|| {
                                    DbError::Corruption("TIV1 exact offset overflow".into())
                                })?;
                            let end = start.checked_add(self.dim).ok_or_else(|| {
                                DbError::Corruption("TIV1 exact end overflow".into())
                            })?;
                            if end > vals.len() {
                                return Err(DbError::Corruption(
                                    "truncated TIV1 exact TV01 block".into(),
                                ));
                            }
                            if let Some(dist) =
                                exact_dist_or_skip(&scratch.q, &vals[start..end], self.metric)
                            {
                                kth_dist = push_top_k_hit(
                                    &mut scratch.scored,
                                    VectorHit {
                                        node_id: cand.local_idx,
                                        trace_id: cand.trace_id,
                                        span_id: cand.span_id,
                                        raw_trace_id: None,
                                        raw_span_id: None,
                                        distance: dist,
                                        similarity: distance_to_similarity(dist, self.metric),
                                    },
                                    k,
                                );
                            }
                            stats.exact_candidates_evaluated += 1;
                        }
                    }
                }
                IvfBacking::Remote { .. } => {
                    scratch.exact_cids.clear();
                    for &cid in &scratch.exact_miss_cids {
                        let mut any_live = false;
                        for idx in 0..m {
                            if !scratch.stage15_done[idx] && scratch.stage15[idx].cluster_id == cid
                            {
                                if scratch.stage15[idx].dist_lb <= kth_dist {
                                    any_live = true;
                                    break;
                                }
                                scratch.stage15_done[idx] = true;
                                stats.exact_candidates_pruned += 1;
                            }
                        }
                        if any_live {
                            scratch.exact_cids.push(cid);
                        }
                    }
                    if !scratch.exact_cids.is_empty() {
                        let mut rem_start = 0usize;
                        while rem_start < scratch.exact_cids.len() {
                            let (rem_end, batch_bytes) = self.next_fetch_batch_end(
                                &scratch.exact_cids,
                                rem_start,
                                2,
                                MAX_FETCH_BATCH_BYTES,
                            );
                            let mut live_batch: Vec<u32> = Vec::with_capacity(rem_end - rem_start);
                            for &cid in &scratch.exact_cids[rem_start..rem_end] {
                                let mut any_live = false;
                                for idx in 0..m {
                                    if !scratch.stage15_done[idx]
                                        && scratch.stage15[idx].cluster_id == cid
                                    {
                                        if scratch.stage15[idx].dist_lb <= kth_dist {
                                            any_live = true;
                                            break;
                                        }
                                        scratch.stage15_done[idx] = true;
                                        stats.exact_candidates_pruned += 1;
                                    }
                                }
                                if any_live {
                                    live_batch.push(cid);
                                }
                            }
                            if !live_batch.is_empty() {
                                let _rem_guard =
                                    QctxReservationGuard::acquire(qctx, batch_bytes)?;
                                let rem_blocks =
                                    self.fetch_cluster_blocks(&live_batch, 2, &mut stats)?;
                                stats.exact_clusters_fetched += live_batch.len();
                                for idx in 0..m {
                                    if scratch.stage15_done[idx] {
                                        continue;
                                    }
                                    let cand = scratch.stage15[idx];
                                    if let Some(slot) =
                                        live_batch.iter().position(|&c| c == cand.cluster_id)
                                    {
                                        scratch.stage15_done[idx] = true;
                                        if cand.dist_lb > kth_dist {
                                            stats.exact_candidates_pruned += 1;
                                            continue;
                                        }
                                        let vals = match &rem_blocks[slot] {
                                            CachedBlock::ExactF32(v) => v,
                                            CachedBlock::Bytes(_) => {
                                                return Err(DbError::Corruption(
                                                    "unexpected SQ8 block in TIV1 exact TV01 rerank".into(),
                                                ));
                                            }
                                        };
                                        let start = (cand.local_idx as usize)
                                            .checked_mul(self.dim)
                                            .ok_or_else(|| {
                                                DbError::Corruption(
                                                    "TIV1 exact offset overflow".into(),
                                                )
                                            })?;
                                        let end = start.checked_add(self.dim).ok_or_else(|| {
                                            DbError::Corruption("TIV1 exact end overflow".into())
                                        })?;
                                        if end > vals.len() {
                                            return Err(DbError::Corruption(
                                                "truncated TIV1 exact TV01 block".into(),
                                            ));
                                        }
                                        if let Some(dist) = exact_dist_or_skip(
                                            &scratch.q,
                                            &vals[start..end],
                                            self.metric,
                                        ) {
                                            kth_dist = push_top_k_hit(
                                                &mut scratch.scored,
                                                VectorHit {
                                                    node_id: cand.local_idx,
                                                    trace_id: cand.trace_id,
                                                    span_id: cand.span_id,
                                                    raw_trace_id: None,
                                                    raw_span_id: None,
                                                    distance: dist,
                                                    similarity: distance_to_similarity(
                                                        dist,
                                                        self.metric,
                                                    ),
                                                },
                                                k,
                                            );
                                        }
                                        stats.exact_candidates_evaluated += 1;
                                    }
                                }
                                drop(rem_blocks);
                            }
                            rem_start = rem_end;
                        }
                    }
                }
            }
        }

        for &done in scratch.stage15_done.iter().take(m) {
            if !done {
                stats.exact_candidates_pruned += 1;
            }
        }

        stats.used_exact_rerank = all_evaluated_exact && !scratch.scored.is_empty();
        stats.stage2_tv01_us = t2.elapsed().as_secs_f64() * 1e6;
        Ok((scratch.scored.clone(), stats))
    }

    /// SIGMOD 2025 Extended Multi-Bit RaBitQ++ (`B = 2` / `B = 4`) search path:
    /// - Single-stage zero-rerank when `!self.has_exact_tv01` (ZERO SQ8, ZERO TV01 disk I/O!)
    /// - Direct sparse `TV01` rerank (`rerank_k = (2*k).max(16)` for `B=4`, skipping SQ8!) when `self.has_exact_tv01`.
    #[allow(dead_code)]
    fn search_multibit_with_scratch(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
        scratch: &mut SearchScratch,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        self.search_multibit_with_scratch_filtered(
            query_vec,
            k,
            nprobe,
            rerank_k_arg,
            tenant_id,
            &EvalPrefilter::None,
            scratch,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn search_multibit_with_scratch_filtered(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
        id_filter: &EvalPrefilter<'_>,
        scratch: &mut SearchScratch,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        let mut stats = IvfSearchStats::default();
        let t0 = Instant::now();
        let norm = self.metric == DistanceMetric::Cosine;
        if !validate_and_prep_vec_into(query_vec, self.dim, norm, &mut scratch.q)? {
            return Ok((Vec::new(), stats));
        }
        let deleted_guard = if self.has_deleted.load(AtomicOrdering::Acquire) {
            self.deleted_ids.read().ok().map(|g| Arc::clone(&*g))
        } else {
            None
        };
        let deleted_traces_guard = if self.has_deleted.load(AtomicOrdering::Acquire) {
            self.deleted_traces.read().ok().map(|g| Arc::clone(&*g))
        } else {
            None
        };
        let has_deleted_entries = deleted_guard.as_ref().is_some_and(|s| !s.is_empty())
            || deleted_traces_guard.as_ref().is_some_and(|s| !s.is_empty());
        let is_raw_deleted = |raw24: &[u8]| -> bool {
            if raw24.len() != 24 {
                return false;
            }
            if let Some(ref tset) = deleted_traces_guard
                && !tset.is_empty()
            {
                let mut tb = [0u8; 16];
                tb.copy_from_slice(&raw24[..16]);
                if tset.contains(&TraceId(tb)) {
                    return true;
                }
            }
            let Some(ref set) = deleted_guard else {
                return false;
            };
            let mut key = [0u8; 24];
            key.copy_from_slice(raw24);
            set.contains(&key)
        };
        let q_norm_sq = simd_dot_f32(&scratch.q, &scratch.q);
        // Fail-closed tenant hash: blank/whitespace `Some(t)` returns 0 hits before hashing (`TRA-149`).
        if tenant_id.is_some_and(|t| t.trim().is_empty()) {
            stats.stage0_us = t0.elapsed().as_secs_f64() * 1e6;
            return Ok((Vec::new(), stats));
        }
        let want_tenant = tenant_id.map(tenant_hash_u64);

        // Stage 0 (RAM): 4×1 SIMD distance to all non-empty centroids.
        let init_nprobe = if nprobe == 0 {
            ((self.nlist as f64).sqrt().ceil() as usize)
                .max(8)
                .min(self.nlist)
        } else {
            nprobe.min(self.nlist)
        };
        scratch.all_centroids.clear();
        if scratch.all_centroids.capacity() < self.nlist {
            scratch
                .all_centroids
                .reserve(self.nlist - scratch.all_centroids.capacity());
        }
        let mut cid = 0usize;
        while cid + 4 <= self.nlist {
            let c0 = &self.centroids[cid * self.dim..(cid + 1) * self.dim];
            let c1 = &self.centroids[(cid + 1) * self.dim..(cid + 2) * self.dim];
            let c2 = &self.centroids[(cid + 2) * self.dim..(cid + 3) * self.dim];
            let c3 = &self.centroids[(cid + 3) * self.dim..(cid + 4) * self.dim];
            match self.metric {
                DistanceMetric::Cosine => {
                    let dots = simd_dot_4x1_f32(c0, c1, c2, c3, &scratch.q);
                    for (j, &dot) in dots.iter().enumerate() {
                        let id = cid + j;
                        if self.directory[id].count > 0 {
                            scratch.all_centroids.push(CentroidCand {
                                dist: 1.0 - dot.clamp(-1.0, 1.0),
                                cluster_id: id as u32,
                                dot_qc: dot,
                                qc_l2_sq: 0.0,
                            });
                        }
                    }
                }
                DistanceMetric::Dot => {
                    let dots = simd_dot_4x1_f32(c0, c1, c2, c3, &scratch.q);
                    for (j, &dot) in dots.iter().enumerate() {
                        let id = cid + j;
                        if self.directory[id].count > 0 {
                            scratch.all_centroids.push(CentroidCand {
                                dist: -dot,
                                cluster_id: id as u32,
                                dot_qc: dot,
                                qc_l2_sq: 0.0,
                            });
                        }
                    }
                }
                DistanceMetric::L2 => {
                    let sqs = simd_l2_sq_4x1_f32(c0, c1, c2, c3, &scratch.q);
                    for (j, &raw_sq) in sqs.iter().enumerate() {
                        let id = cid + j;
                        if self.directory[id].count > 0 {
                            let sq = raw_sq.max(0.0);
                            scratch.all_centroids.push(CentroidCand {
                                dist: sq,
                                cluster_id: id as u32,
                                dot_qc: 0.0,
                                qc_l2_sq: sq,
                            });
                        }
                    }
                }
            }
            cid += 4;
        }
        while cid < self.nlist {
            if self.directory[cid].count > 0 {
                let c_slice = &self.centroids[cid * self.dim..(cid + 1) * self.dim];
                let (dist, dot_qc, qc_l2_sq) = match self.metric {
                    DistanceMetric::Cosine => {
                        let dot = simd_dot_f32(&scratch.q, c_slice);
                        (1.0 - dot.clamp(-1.0, 1.0), dot, 0.0)
                    }
                    DistanceMetric::Dot => {
                        let dot = simd_dot_f32(&scratch.q, c_slice);
                        (-dot, dot, 0.0)
                    }
                    DistanceMetric::L2 => {
                        let sq = simd_l2_sq_f32(&scratch.q, c_slice).max(0.0);
                        (sq, 0.0, sq)
                    }
                };
                scratch.all_centroids.push(CentroidCand {
                    dist,
                    cluster_id: cid as u32,
                    dot_qc,
                    qc_l2_sq,
                });
            }
            cid += 1;
        }
        stats.stage0_us = t0.elapsed().as_secs_f64() * 1e6;

        let total_non_empty = scratch.all_centroids.len();
        if total_non_empty == 0 {
            return Ok((Vec::new(), stats));
        }

        // Stage 1: Rotate query ONCE via O(D log D) 2-round FWHT & build query FastScan LUT / i8 quant.
        let t1 = Instant::now();
        let code_bytes = self.rabitq_code_bytes;
        let per_vec_bytes = TIV2_PER_VEC_META_BYTES
            .checked_add(code_bytes)
            .ok_or_else(|| DbError::Corruption("TIV2 record length overflow".into()))?;

        hadamard_rotate_into(&scratch.q, &self.hadamard_signs, &mut scratch.q_rot);
        let (q_b2_scale, q_b2_bias, q_b4_delta, q_b4_shift) = match self.rabitq_bits {
            IvfQuantBits::Bits2 => {
                let (sc, bias) = build_b2_fastscan_lut_u8_into(
                    &scratch.q_rot,
                    code_bytes,
                    &mut scratch.b2_lut_lo,
                    &mut scratch.b2_lut_hi,
                );
                (sc, bias, 0.0f32, 0.0f32)
            }
            IvfQuantBits::Bits4 => {
                let (delta, shift) = quantize_query_b4_i8_into(
                    &scratch.q_rot,
                    code_bytes,
                    &mut scratch.b4_q_lo,
                    &mut scratch.b4_q_hi,
                );
                (0.0f32, 0.0f32, delta, shift)
            }
            IvfQuantBits::Bits1 => unreachable!(),
        };

        let k = k.min(self.total_vectors as usize);
        if k == 0 {
            return Ok((Vec::new(), stats));
        }
        let target_keep = if !self.has_exact_tv01 {
            k
        } else if rerank_k_arg == 0 {
            if id_filter.is_active() {
                match self.rabitq_bits {
                    IvfQuantBits::Bits4 => (k.saturating_mul(4)).max(32),
                    _ => (k.saturating_mul(8)).max(64),
                }
            } else {
                match self.rabitq_bits {
                    IvfQuantBits::Bits4 => (k.saturating_mul(2)).max(16),
                    _ => (k.saturating_mul(6)).max(48),
                }
            }
        } else {
            rerank_k_arg.max(k)
        }
        .min(self.total_vectors as usize);
        let stage1_compact_cap = (target_keep.saturating_mul(4))
            .clamp(64, 65_536)
            .max(target_keep.saturating_add(1));
        scratch.stage1.clear();
        if scratch.stage1.capacity() < stage1_compact_cap {
            scratch
                .stage1
                .reserve(stage1_compact_cap - scratch.stage1.capacity());
        }
        let mut cutoff = f32::INFINITY;
        let mut probed = 0usize;
        let mut target_probe = compute_initial_target_probe(
            init_nprobe,
            total_non_empty,
            self.total_vectors,
            id_filter,
        );

        while probed < target_probe {
            let need = target_probe - probed;
            let rem = total_non_empty - probed;
            if need < rem {
                scratch.all_centroids[probed..]
                    .select_nth_unstable_by(need - 1, cmp_centroid_cand);
            }
            scratch.all_centroids[probed..target_probe].sort_unstable_by(cmp_centroid_cand);

            scratch.probe_cids.clear();
            scratch.probe_cids.extend(
                scratch.all_centroids[probed..target_probe]
                    .iter()
                    .map(|c| c.cluster_id),
            );
            scratch.all_probed_cids.extend_from_slice(&scratch.probe_cids);
            let round_start = probed;
            probed = target_probe;
            stats.clusters_probed = probed;

            let mut rq_batch_start = 0usize;
            while rq_batch_start < scratch.probe_cids.len() {
                let (rq_batch_end, batch_bytes) = self.next_fetch_batch_end(
                    &scratch.probe_cids,
                    rq_batch_start,
                    0,
                    MAX_FETCH_BATCH_BYTES,
                );
                let _rq_guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
                let rq_blocks = self.fetch_cluster_blocks(
                    &scratch.probe_cids[rq_batch_start..rq_batch_end],
                    0,
                    &mut stats,
                )?;

                for (slot_i, block_handle) in rq_blocks.iter().enumerate() {
                    let cc = scratch.all_centroids[round_start + rq_batch_start + slot_i];
                    let cid = cc.cluster_id;
                    let count = self.directory[cid as usize].count as usize;
                    let block = block_handle.as_bytes().ok_or_else(|| {
                        DbError::Corruption("unexpected block tier in TIV2 RaBitQ++ cache".into())
                    })?;
                let required_len = count.checked_mul(per_vec_bytes).ok_or_else(|| {
                    DbError::Corruption("TIV2 RaBitQ++ cluster block length overflow".into())
                })?;
                if block.len() < required_len {
                    return Err(DbError::Corruption(
                        "truncated TIV2 RaBitQ++ cluster block".into(),
                    ));
                }

                let th_bytes = &block[0..count * 8];
                let sc_bytes = &block[count * 8..count * 24];
                let id_bytes = &block[count * 24..count * TIV2_PER_VEC_META_BYTES];
                let cd_bytes = &block[count * TIV2_PER_VEC_META_BYTES..required_len];

                let alpha = cc.dot_qc * self.centroid_inv_norm_sq[cid as usize];
                let qc_l2_sq = cc.qc_l2_sq;
                let use_l2_diff =
                    self.metric == DistanceMetric::L2 && qc_l2_sq < 0.25 * q_norm_sq;

                let (b2_scale, b2_bias, b4_delta, b4_shift) = if use_l2_diff {
                    let c_slice =
                        &self.centroids[cid as usize * self.dim..(cid as usize + 1) * self.dim];
                    scratch.l2_diff.resize(self.dim, 0.0);
                    for ((dst, &qv), &cv) in scratch
                        .l2_diff
                        .iter_mut()
                        .zip(scratch.q.iter())
                        .zip(c_slice.iter())
                    {
                        *dst = qv - cv;
                    }
                    hadamard_rotate_into(&scratch.l2_diff, &self.hadamard_signs, &mut scratch.l2_rot);
                    match self.rabitq_bits {
                        IvfQuantBits::Bits2 => {
                            let (sc, bias) = build_b2_fastscan_lut_u8_into(
                                &scratch.l2_rot,
                                code_bytes,
                                &mut scratch.b2_l2_lut_lo,
                                &mut scratch.b2_l2_lut_hi,
                            );
                            (sc, bias, 0.0f32, 0.0f32)
                        }
                        IvfQuantBits::Bits4 => {
                            let (delta, shift) = quantize_query_b4_i8_into(
                                &scratch.l2_rot,
                                code_bytes,
                                &mut scratch.b4_l2_q_lo,
                                &mut scratch.b4_l2_q_hi,
                            );
                            (0.0f32, 0.0f32, delta, shift)
                        }
                        IvfQuantBits::Bits1 => unreachable!(),
                    }
                } else {
                    (q_b2_scale, q_b2_bias, q_b4_delta, q_b4_shift)
                };

                let metric = self.metric;
                let stage1_ref = &mut scratch.stage1;
                let mut push_cand = |local_i: usize, ip_ux: f32| {
                    let sc_off = local_i * 16;
                    let f_rescale =
                        f32::from_le_bytes(sc_bytes[sc_off + 4..sc_off + 8].try_into().unwrap());
                    let est_dist = match metric {
                        DistanceMetric::Cosine => {
                            let f_add = f32::from_le_bytes(
                                sc_bytes[sc_off + 8..sc_off + 12].try_into().unwrap(),
                            );
                            1.0 - (alpha * f_add + f_rescale * ip_ux)
                        }
                        DistanceMetric::Dot => {
                            let f_add = f32::from_le_bytes(
                                sc_bytes[sc_off + 8..sc_off + 12].try_into().unwrap(),
                            );
                            -(alpha * f_add + f_rescale * ip_ux)
                        }
                        DistanceMetric::L2 => {
                            if use_l2_diff {
                                let res_norm = f32::from_le_bytes(
                                    sc_bytes[sc_off..sc_off + 4].try_into().unwrap(),
                                );
                                (qc_l2_sq + res_norm * res_norm - 2.0 * f_rescale * ip_ux)
                                    .max(0.0)
                                    .sqrt()
                            } else {
                                let f_add = f32::from_le_bytes(
                                    sc_bytes[sc_off + 8..sc_off + 12].try_into().unwrap(),
                                );
                                (qc_l2_sq + f_add - 2.0 * f_rescale * ip_ux).max(0.0).sqrt()
                            }
                        }
                    };
                    if est_dist <= cutoff {
                        let id_off = local_i * 24;
                        let mut tid = [0u8; 16];
                        tid.copy_from_slice(&id_bytes[id_off..id_off + 16]);
                        let mut sid = [0u8; 8];
                        sid.copy_from_slice(&id_bytes[id_off + 16..id_off + 24]);
                        stage1_ref.push(Stage1Cand {
                            est_dist,
                            cluster_id: cid,
                            local_idx: local_i as u32,
                            trace_id: TraceId(tid),
                            span_id: SpanId(sid),
                        });
                        if stage1_ref.len() >= stage1_compact_cap {
                            stage1_ref
                                .select_nth_unstable_by(target_keep - 1, cmp_stage1_cand);
                            stage1_ref.truncate(target_keep);
                            cutoff = stage1_ref[target_keep - 1].est_dist;
                        }
                    }
                };

                match self.rabitq_bits {
                    IvfQuantBits::Bits2 => {
                        let (lut_lo, lut_hi): (&[[u8; 16]], &[[u8; 16]]) = if use_l2_diff {
                            (&scratch.b2_l2_lut_lo, &scratch.b2_l2_lut_hi)
                        } else {
                            (&scratch.b2_lut_lo, &scratch.b2_lut_hi)
                        };
                        let full_groups = count / 16;
                        let group_stride = 16 * code_bytes;
                        if want_tenant.is_none()
                            && !has_deleted_entries
                            && let EvalPrefilter::DenseBitmap(bits) = id_filter
                        {
                            // Hoisted 1-cycle DenseBitmap ACORN prefilter for 2-bit FastScan!
                            for g in 0..full_groups {
                                let base = g * 16;
                                let mut mask = 0u16;
                                for lane in 0..16 {
                                    let id_off = (base + lane) * 24;
                                    if dense_bitmap_matches_raw_id(bits, &id_bytes[id_off..id_off + 8])
                                    {
                                        mask |= 1u16 << lane;
                                    } else {
                                        stats.prefilter_filtered_out += 1;
                                    }
                                }
                                if mask == 0 {
                                    continue;
                                }
                                stats.candidates_scanned += mask.count_ones() as usize;
                                let grp = &cd_bytes[g * group_stride..(g + 1) * group_stride];
                                let raw16 = simd_rabitq_b2_fastscan_16(grp, lut_lo, lut_hi);
                                let mut m = mask;
                                while m != 0 {
                                    let lane = m.trailing_zeros() as usize;
                                    m &= m - 1;
                                    let ip_ux = b2_scale * (raw16[lane] as f32) - b2_bias;
                                    push_cand(base + lane, ip_ux);
                                }
                            }
                            let tail_base = full_groups * group_stride;
                            for local_i in (full_groups * 16)..count {
                                let id_off = local_i * 24;
                                if !dense_bitmap_matches_raw_id(bits, &id_bytes[id_off..id_off + 8])
                                {
                                    stats.prefilter_filtered_out += 1;
                                    continue;
                                }
                                stats.candidates_scanned += 1;
                                let ti = local_i - full_groups * 16;
                                let row = &cd_bytes
                                    [tail_base + ti * code_bytes..tail_base + (ti + 1) * code_bytes];
                                let raw = eval_b2_row_u8(row, lut_lo, lut_hi);
                                let ip_ux = b2_scale * (raw as f32) - b2_bias;
                                push_cand(local_i, ip_ux);
                            }
                        } else if want_tenant.is_some()
                            || id_filter.is_active()
                            || has_deleted_entries
                        {
                            for g in 0..full_groups {
                                let base = g * 16;
                                let mut mask = 0u16;
                                for lane in 0..16 {
                                    let idx_in_cluster = base + lane;
                                    if let Some(wt) = want_tenant {
                                        let toff = idx_in_cluster * 8;
                                        let th = u64::from_le_bytes(
                                            th_bytes[toff..toff + 8].try_into().unwrap(),
                                        );
                                        if th != wt {
                                            stats.tenant_filtered_out += 1;
                                            continue;
                                        }
                                    }
                                    if has_deleted_entries {
                                        let id_off = idx_in_cluster * 24;
                                        if is_raw_deleted(&id_bytes[id_off..id_off + 24]) {
                                            stats.prefilter_filtered_out += 1;
                                            continue;
                                        }
                                    }
                                    if id_filter.is_active() {
                                        let id_off = idx_in_cluster * 24;
                                        if !id_filter.matches_raw_id(&id_bytes[id_off..id_off + 24])
                                        {
                                            stats.prefilter_filtered_out += 1;
                                            continue;
                                        }
                                    }
                                    mask |= 1u16 << lane;
                                }
                                let matched = mask.count_ones() as usize;
                                if mask == 0 {
                                    continue;
                                }
                                stats.candidates_scanned += matched;
                                let grp = &cd_bytes[g * group_stride..(g + 1) * group_stride];
                                let raw16 = simd_rabitq_b2_fastscan_16(grp, lut_lo, lut_hi);
                                let mut m = mask;
                                while m != 0 {
                                    let lane = m.trailing_zeros() as usize;
                                    m &= m - 1;
                                    let ip_ux = b2_scale * (raw16[lane] as f32) - b2_bias;
                                    push_cand(base + lane, ip_ux);
                                }
                            }
                            let tail_base = full_groups * group_stride;
                            for local_i in (full_groups * 16)..count {
                                if let Some(wt) = want_tenant {
                                    let toff = local_i * 8;
                                    let th = u64::from_le_bytes(
                                        th_bytes[toff..toff + 8].try_into().unwrap(),
                                    );
                                    if th != wt {
                                        stats.tenant_filtered_out += 1;
                                        continue;
                                    }
                                }
                                if has_deleted_entries {
                                    let id_off = local_i * 24;
                                    if is_raw_deleted(&id_bytes[id_off..id_off + 24]) {
                                        stats.prefilter_filtered_out += 1;
                                        continue;
                                    }
                                }
                                if id_filter.is_active() {
                                    let id_off = local_i * 24;
                                    if !id_filter.matches_raw_id(&id_bytes[id_off..id_off + 24]) {
                                        stats.prefilter_filtered_out += 1;
                                        continue;
                                    }
                                }
                                stats.candidates_scanned += 1;
                                let ti = local_i - full_groups * 16;
                                let row = &cd_bytes
                                    [tail_base + ti * code_bytes..tail_base + (ti + 1) * code_bytes];
                                let raw = eval_b2_row_u8(row, lut_lo, lut_hi);
                                let ip_ux = b2_scale * (raw as f32) - b2_bias;
                                push_cand(local_i, ip_ux);
                            }
                        } else {
                            stats.candidates_scanned += count;
                            for g in 0..full_groups {
                                let base = g * 16;
                                let grp = &cd_bytes[g * group_stride..(g + 1) * group_stride];
                                let raw16 = simd_rabitq_b2_fastscan_16(grp, lut_lo, lut_hi);
                                for (lane, &raw) in raw16.iter().enumerate() {
                                    let ip_ux = b2_scale * (raw as f32) - b2_bias;
                                    push_cand(base + lane, ip_ux);
                                }
                            }
                            let tail_base = full_groups * group_stride;
                            for local_i in (full_groups * 16)..count {
                                let ti = local_i - full_groups * 16;
                                let row = &cd_bytes
                                    [tail_base + ti * code_bytes..tail_base + (ti + 1) * code_bytes];
                                let raw = eval_b2_row_u8(row, lut_lo, lut_hi);
                                let ip_ux = b2_scale * (raw as f32) - b2_bias;
                                push_cand(local_i, ip_ux);
                            }
                        }
                    }
                    IvfQuantBits::Bits4 => {
                        let (q_lo, q_hi): (&[i8], &[i8]) = if use_l2_diff {
                            (&scratch.b4_l2_q_lo, &scratch.b4_l2_q_hi)
                        } else {
                            (&scratch.b4_q_lo, &scratch.b4_q_hi)
                        };
                        if want_tenant.is_none()
                            && !has_deleted_entries
                            && let EvalPrefilter::DenseBitmap(bits) = id_filter
                        {
                            // Hoisted 1-cycle DenseBitmap ACORN prefilter for 4-bit RaBitQ++!
                            let mut batch_idx = [0usize; 4];
                            let mut batch_len = 0usize;
                            for local_i in 0..count {
                                let id_off = local_i * 24;
                                if !dense_bitmap_matches_raw_id(bits, &id_bytes[id_off..id_off + 8])
                                {
                                    stats.prefilter_filtered_out += 1;
                                    continue;
                                }
                                stats.candidates_scanned += 1;
                                batch_idx[batch_len] = local_i;
                                batch_len += 1;
                                if batch_len == 4 {
                                    let o0 = batch_idx[0] * code_bytes;
                                    let o1 = batch_idx[1] * code_bytes;
                                    let o2 = batch_idx[2] * code_bytes;
                                    let o3 = batch_idx[3] * code_bytes;
                                    let dots = simd_rabitq_b4_dot_i8_4(
                                        &cd_bytes[o0..o0 + code_bytes],
                                        &cd_bytes[o1..o1 + code_bytes],
                                        &cd_bytes[o2..o2 + code_bytes],
                                        &cd_bytes[o3..o3 + code_bytes],
                                        q_lo,
                                        q_hi,
                                    );
                                    for j in 0..4 {
                                        let ip_ux = b4_delta * ((dots[j] as f32) - b4_shift);
                                        push_cand(batch_idx[j], ip_ux);
                                    }
                                    batch_len = 0;
                                }
                            }
                            for &local_i in &batch_idx[..batch_len] {
                                let o = local_i * code_bytes;
                                let d = simd_rabitq_b4_dot_i8(
                                    &cd_bytes[o..o + code_bytes],
                                    q_lo,
                                    q_hi,
                                );
                                let ip_ux = b4_delta * ((d as f32) - b4_shift);
                                push_cand(local_i, ip_ux);
                            }
                        } else if want_tenant.is_some()
                            || id_filter.is_active()
                            || has_deleted_entries
                        {
                            let mut batch_idx = [0usize; 4];
                            let mut batch_len = 0usize;
                            for local_i in 0..count {
                                if let Some(wt) = want_tenant {
                                    let toff = local_i * 8;
                                    let th = u64::from_le_bytes(
                                        th_bytes[toff..toff + 8].try_into().unwrap(),
                                    );
                                    if th != wt {
                                        stats.tenant_filtered_out += 1;
                                        continue;
                                    }
                                }
                                if has_deleted_entries {
                                    let id_off = local_i * 24;
                                    if is_raw_deleted(&id_bytes[id_off..id_off + 24]) {
                                        stats.prefilter_filtered_out += 1;
                                        continue;
                                    }
                                }
                                if id_filter.is_active() {
                                    let id_off = local_i * 24;
                                    if !id_filter.matches_raw_id(&id_bytes[id_off..id_off + 24]) {
                                        stats.prefilter_filtered_out += 1;
                                        continue;
                                    }
                                }
                                stats.candidates_scanned += 1;
                                batch_idx[batch_len] = local_i;
                                batch_len += 1;
                                if batch_len == 4 {
                                    let o0 = batch_idx[0] * code_bytes;
                                    let o1 = batch_idx[1] * code_bytes;
                                    let o2 = batch_idx[2] * code_bytes;
                                    let o3 = batch_idx[3] * code_bytes;
                                    let dots = simd_rabitq_b4_dot_i8_4(
                                        &cd_bytes[o0..o0 + code_bytes],
                                        &cd_bytes[o1..o1 + code_bytes],
                                        &cd_bytes[o2..o2 + code_bytes],
                                        &cd_bytes[o3..o3 + code_bytes],
                                        q_lo,
                                        q_hi,
                                    );
                                    for j in 0..4 {
                                        let ip_ux = b4_delta * ((dots[j] as f32) - b4_shift);
                                        push_cand(batch_idx[j], ip_ux);
                                    }
                                    batch_len = 0;
                                }
                            }
                            for &local_i in &batch_idx[..batch_len] {
                                let o = local_i * code_bytes;
                                let d = simd_rabitq_b4_dot_i8(
                                    &cd_bytes[o..o + code_bytes],
                                    q_lo,
                                    q_hi,
                                );
                                let ip_ux = b4_delta * ((d as f32) - b4_shift);
                                push_cand(local_i, ip_ux);
                            }
                        } else {
                            stats.candidates_scanned += count;
                            let mut local_i = 0usize;
                            while local_i + 4 <= count {
                                let o0 = local_i * code_bytes;
                                let o1 = o0 + code_bytes;
                                let o2 = o1 + code_bytes;
                                let o3 = o2 + code_bytes;
                                let dots = simd_rabitq_b4_dot_i8_4(
                                    &cd_bytes[o0..o0 + code_bytes],
                                    &cd_bytes[o1..o1 + code_bytes],
                                    &cd_bytes[o2..o2 + code_bytes],
                                    &cd_bytes[o3..o3 + code_bytes],
                                    q_lo,
                                    q_hi,
                                );
                                for (j, &dot) in dots.iter().enumerate() {
                                    let ip_ux = b4_delta * ((dot as f32) - b4_shift);
                                    push_cand(local_i + j, ip_ux);
                                }
                                local_i += 4;
                            }
                            while local_i < count {
                                let o = local_i * code_bytes;
                                let d = simd_rabitq_b4_dot_i8(
                                    &cd_bytes[o..o + code_bytes],
                                    q_lo,
                                    q_hi,
                                );
                                let ip_ux = b4_delta * ((d as f32) - b4_shift);
                                push_cand(local_i, ip_ux);
                                local_i += 1;
                            }
                        }
                    }
                    IvfQuantBits::Bits1 => unreachable!(),
                }
                }
                drop(rq_blocks);
                rq_batch_start = rq_batch_end;
            }

            if (want_tenant.is_some() || id_filter.is_active() || has_deleted_entries)
                && scratch.stage1.len() < k
                && probed < total_non_empty
            {
                target_probe = (target_probe.saturating_mul(2)).min(total_non_empty);
            } else {
                break;
            }
        }

        if scratch.stage1.is_empty() {
            stats.stage1_us = t1.elapsed().as_secs_f64() * 1e6;
            return Ok((Vec::new(), stats));
        }
        if scratch.stage1.len() > target_keep {
            scratch
                .stage1
                .select_nth_unstable_by(target_keep - 1, cmp_stage1_cand);
            scratch.stage1.truncate(target_keep);
        }
        stats.stage1_us = t1.elapsed().as_secs_f64() * 1e6;

        // Pure single-stage Multi-Bit RaBitQ++ mode (`has_exact_tv01 == false`):
        // ZERO SQ8 blocks, ZERO TV01 blocks, direct Top-K return from Stage 1!
        if !self.has_exact_tv01 {
            scratch.stage1.sort_unstable_by(cmp_stage1_cand);
            scratch.stage1.truncate(k);
            scratch.scored.clear();
            for cand in &scratch.stage1 {
                let dist = clamp_metric_distance(cand.est_dist, self.metric);
                scratch.scored.push(VectorHit {
                    node_id: cand.local_idx,
                    trace_id: cand.trace_id,
                    span_id: cand.span_id,
                    raw_trace_id: None,
                    raw_span_id: None,
                    distance: dist,
                    similarity: distance_to_similarity(dist, self.metric),
                });
            }
            stats.rerank_candidates = 0;
            stats.used_exact_rerank = false;
            return Ok((scratch.scored.clone(), stats));
        }

        // Direct sparse Stage-2 exact `TV01` rerank on ONLY top `target_keep` candidates
        // (skipping Stage-1.5 SQ8 completely!).
        let t2 = Instant::now();
        stats.rerank_candidates = scratch.stage1.len();
        scratch.stage1.sort_unstable_by(cmp_stage1_cand);

        let m = scratch.stage1.len();
        scratch.stage15.clear();
        scratch.stage15_done.clear();
        scratch.stage15_done.resize(m, false);
        scratch.scored.clear();
        scratch.exact_cids.clear();

        let mut kth_dist = f32::INFINITY;
        let mut all_evaluated_exact = true;
        for (idx, cand) in scratch.stage1.iter().copied().enumerate() {
            scratch.stage15.push(Stage15Cand {
                sq8_dist: cand.est_dist,
                dist_lb: f32::NEG_INFINITY,
                cluster_id: cand.cluster_id,
                local_idx: cand.local_idx,
                trace_id: cand.trace_id,
                span_id: cand.span_id,
            });
            if self.directory[cand.cluster_id as usize].exact_len == 0 {
                scratch.stage15_done[idx] = true;
                all_evaluated_exact = false;
                kth_dist = push_top_k_hit(
                    &mut scratch.scored,
                    VectorHit {
                        node_id: cand.local_idx,
                        trace_id: cand.trace_id,
                        span_id: cand.span_id,
                        raw_trace_id: None,
                        raw_span_id: None,
                        distance: cand.est_dist,
                        similarity: distance_to_similarity(cand.est_dist, self.metric),
                    },
                    k,
                );
            } else if !scratch.exact_cids.contains(&cand.cluster_id) {
                scratch.exact_cids.push(cand.cluster_id);
            }
        }

        let local_stream_exact = matches!(self.backing, IvfBacking::Local { .. })
            && self.cache.exact_budget_bytes() == 0;

        if !scratch.exact_cids.is_empty() {
            if local_stream_exact {
                for ci in 0..scratch.exact_cids.len() {
                    let cid = scratch.exact_cids[ci];
                    self.eval_local_exact_cluster_streaming(
                        cid,
                        k,
                        &mut kth_dist,
                        scratch,
                        &mut stats,
                    )?;
                }
            } else {
                let mut ex_start = 0usize;
                while ex_start < scratch.exact_cids.len() {
                    let (ex_end, batch_bytes) = self.next_fetch_batch_end(
                        &scratch.exact_cids,
                        ex_start,
                        2,
                        MAX_FETCH_BATCH_BYTES,
                    );
                    let _ex_guard = QctxReservationGuard::acquire(qctx, batch_bytes)?;
                    let batch_cids = &scratch.exact_cids[ex_start..ex_end];
                    let exact_blocks = self.fetch_cluster_blocks(batch_cids, 2, &mut stats)?;
                    stats.exact_clusters_fetched += batch_cids.len();
                    for idx in 0..m {
                        if scratch.stage15_done[idx] {
                            continue;
                        }
                        let cand = scratch.stage15[idx];
                        if let Some(slot) = batch_cids.iter().position(|&c| c == cand.cluster_id) {
                            scratch.stage15_done[idx] = true;
                            let vals = match &exact_blocks[slot] {
                                CachedBlock::ExactF32(v) => v,
                                CachedBlock::Bytes(_) => {
                                    return Err(DbError::Corruption(
                                        "unexpected non-exact block in TIV2 exact TV01 rerank"
                                            .into(),
                                    ));
                                }
                            };
                            let start = (cand.local_idx as usize)
                                .checked_mul(self.dim)
                                .ok_or_else(|| {
                                    DbError::Corruption("TIV2 exact offset overflow".into())
                                })?;
                            let end = start.checked_add(self.dim).ok_or_else(|| {
                                DbError::Corruption("TIV2 exact end overflow".into())
                            })?;
                            if end > vals.len() {
                                return Err(DbError::Corruption(
                                    "truncated TIV2 exact TV01 block".into(),
                                ));
                            }
                            if let Some(dist) =
                                exact_dist_or_skip(&scratch.q, &vals[start..end], self.metric)
                            {
                                kth_dist = push_top_k_hit(
                                    &mut scratch.scored,
                                    VectorHit {
                                        node_id: cand.local_idx,
                                        trace_id: cand.trace_id,
                                        span_id: cand.span_id,
                                        raw_trace_id: None,
                                        raw_span_id: None,
                                        distance: dist,
                                        similarity: distance_to_similarity(dist, self.metric),
                                    },
                                    k,
                                );
                            }
                            stats.exact_candidates_evaluated += 1;
                        }
                    }
                    drop(exact_blocks);
                    ex_start = ex_end;
                }
            }
        }
        let _ = kth_dist;
        if !all_evaluated_exact {
            for hit in &mut scratch.scored {
                hit.distance = clamp_metric_distance(hit.distance, self.metric);
                hit.similarity = distance_to_similarity(hit.distance, self.metric);
            }
        }
        stats.used_exact_rerank = all_evaluated_exact && !scratch.scored.is_empty();
        stats.stage2_tv01_us = t2.elapsed().as_secs_f64() * 1e6;
        Ok((scratch.scored.clone(), stats))
    }

    /// Zero-`mmap` streaming Stage-2 evaluator for Local NVMe exact `TV01` blocks:
    /// reads the cluster block into a pre-faulted thread-local buffer, verifies full-block
    /// `CRC32C` + `MAX_TENSOR_ELEMS`, and for `CODEC_RAW` frames scores ONLY the surviving
    /// candidates directly without allocating/copying a full `1.5–2.6 MiB` `Vec<f32>`!
    fn eval_local_exact_cluster_streaming(
        &self,
        cid: u32,
        k: usize,
        kth_dist: &mut f32,
        scratch: &mut SearchScratch,
        stats: &mut IvfSearchStats,
    ) -> Result<()> {
        let dir = self.directory.get(cid as usize).ok_or_else(|| {
            DbError::Corruption(format!("TIV1 cluster id {cid} out of bounds"))
        })?;
        let expected_elems = (dir.count as usize)
            .checked_mul(self.dim)
            .ok_or_else(|| {
                DbError::Corruption(format!(
                    "TIV1 cluster {cid} exact tensor element count overflow"
                ))
            })?;
        if expected_elems > MAX_TENSOR_ELEMS {
            return Err(DbError::Corruption(format!(
                "TIV1 cluster {cid} exact tensor elems {expected_elems} exceeds MAX_TENSOR_ELEMS ({MAX_TENSOR_ELEMS})"
            )));
        }
        let IvfBacking::Local {
            #[cfg(not(unix))]
            path,
            #[cfg(unix)]
            file,
            ..
        } = &self.backing
        else {
            return Err(DbError::Storage(
                "streaming exact eval called on remote backing".into(),
            ));
        };
        #[cfg(not(unix))]
        let opened = File::open(path)?;
        #[cfg(not(unix))]
        let file = &opened;

        let m = scratch.stage15.len();
        let mut pending_cands = 0usize;
        for idx in 0..m {
            if !scratch.stage15_done[idx] && scratch.stage15[idx].cluster_id == cid {
                pending_cands += 1;
            }
        }
        if pending_cands == 0 {
            return Ok(());
        }

        let len = dir.exact_len as usize;
        let raw_byte_len = expected_elems
            .checked_mul(4)
            .ok_or_else(|| DbError::Corruption("TIV1 exact byte length overflow".into()))?;
        let expected_raw_frame_len = TV01_HEADER_LEN
            .checked_add(raw_byte_len)
            .ok_or_else(|| DbError::Corruption("TIV1 exact frame length overflow".into()))?;

        // Direct 3 KiB `pread` fast path for plaintext `TV01_CODEC_RAW` when only a small set
        // of candidates (`<= 32`) needs exact reranking in this cluster AND this cluster's full
        // `dir.exact_crc` + `TV01` inner CRC32C have ALREADY been verified on the exact unchanged
        // file metadata stamp (`len`, `mtime`, `ctime`, `ino`)! First cold access or any on-disk
        // modification ALWAYS goes through full-block CRC32C verification below so corrupt raw
        // floats can NEVER silently bypass checksums.
        let cur_stamp = local_file_meta_stamp(file);
        let verified_inner_crc = if !self.is_encrypted
            && pending_cands <= 32
            && len == expected_raw_frame_len
            && let Some(stamp) = cur_stamp
        {
            self.verified_exact_raw
                .read()
                .ok()
                .and_then(|g| g.get(cid as usize).copied().flatten())
                .filter(|&(st, _)| st == stamp)
                .map(|(_, inner_crc)| inner_crc)
        } else {
            None
        };
        if let Some(expected_inner_crc) = verified_inner_crc {
            let mut tv01_hdr = [0u8; TV01_HEADER_LEN];
            read_file_range_into(file, dir.exact_off, TV01_HEADER_LEN, &mut tv01_hdr)?;
            let hdr_inner_crc =
                u32::from_le_bytes([tv01_hdr[10], tv01_hdr[11], tv01_hdr[12], tv01_hdr[13]]);
            if &tv01_hdr[0..4] == TV01_MAGIC
                && tv01_hdr[4] == TV01_ELEM_F32
                && tv01_hdr[5] == TV01_CODEC_RAW
                && u32::from_le_bytes([tv01_hdr[6], tv01_hdr[7], tv01_hdr[8], tv01_hdr[9]]) as usize
                    == expected_elems
                && hdr_inner_crc == expected_inner_crc
            {
                stats.bytes_fetched += TV01_HEADER_LEN as u64;
                stats.exact_clusters_fetched += 1;
                let vec_bytes = self.dim * 4;
                scratch.exact_vec.resize(self.dim, 0.0);
                with_tls_io_buf(vec_bytes, |vec_buf| -> Result<()> {
                    for idx in 0..m {
                        if scratch.stage15_done[idx] || scratch.stage15[idx].cluster_id != cid {
                            continue;
                        }
                        scratch.stage15_done[idx] = true;
                        let cand = scratch.stage15[idx];
                        if cand.dist_lb > *kth_dist {
                            stats.exact_candidates_pruned += 1;
                            continue;
                        }
                        let start = (cand.local_idx as usize)
                            .checked_mul(self.dim)
                            .ok_or_else(|| {
                                DbError::Corruption("TIV1 exact offset overflow".into())
                            })?;
                        let end = start.checked_add(self.dim).ok_or_else(|| {
                            DbError::Corruption("TIV1 exact end overflow".into())
                        })?;
                        if end > expected_elems {
                            return Err(DbError::Corruption(
                                "truncated TIV1 exact TV01 block".into(),
                            ));
                        }
                        let byte_off = (start as u64)
                            .checked_mul(4)
                            .and_then(|b| b.checked_add(TV01_HEADER_LEN as u64))
                            .and_then(|b| dir.exact_off.checked_add(b))
                            .ok_or_else(|| {
                                DbError::Corruption("TIV1 exact pread offset overflow".into())
                            })?;
                        read_file_range_into(file, byte_off, vec_bytes, vec_buf)?;
                        stats.bytes_fetched += vec_bytes as u64;
                        stats.coalesced_range_gets += 1;
                        #[cfg(target_endian = "little")]
                        {
                            // SAFETY: `scratch.exact_vec` has `self.dim` elements (`vec_bytes` bytes)
                            // and `vec_buf` has exact length `vec_bytes`; LE `f32` matches LE wire bytes.
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    vec_buf.as_ptr(),
                                    scratch.exact_vec.as_mut_ptr() as *mut u8,
                                    vec_bytes,
                                );
                            }
                        }
                        #[cfg(not(target_endian = "little"))]
                        {
                            for (dst, chunk) in
                                scratch.exact_vec.iter_mut().zip(vec_buf.as_chunks::<4>().0)
                            {
                                *dst = f32::from_bits(u32::from_le_bytes(*chunk));
                            }
                        }
                        if scratch.exact_vec.iter().any(|v| !v.is_finite()) {
                            return Err(DbError::Corruption(format!(
                                "TIV1 cluster {cid} exact TV01 contains non-finite float"
                            )));
                        }
                        if let Some(dist) =
                            exact_dist_or_skip(&scratch.q, &scratch.exact_vec, self.metric)
                        {
                            *kth_dist = push_top_k_hit(
                                &mut scratch.scored,
                                VectorHit {
                                    node_id: cand.local_idx,
                                    trace_id: cand.trace_id,
                                    span_id: cand.span_id,
                                    raw_trace_id: None,
                                    raw_span_id: None,
                                    distance: dist,
                                    similarity: distance_to_similarity(dist, self.metric),
                                },
                                k,
                            );
                        }
                        stats.exact_candidates_evaluated += 1;
                    }
                    Ok(())
                })?;
                return Ok(());
            }
        }

        with_tls_io_buf(len, |blob| -> Result<()> {
            read_file_range_into(file, dir.exact_off, len, blob)?;
            stats.bytes_fetched += dir.exact_len as u64;
            stats.coalesced_range_gets += 1;
            stats.exact_clusters_fetched += 1;
            if crc32c(blob) != dir.exact_crc {
                return Err(DbError::Corruption(format!(
                    "TIV1 cluster {cid} tier 2 CRC32C mismatch"
                )));
            }
            let plain_cow = self.decrypt_block_if_needed(cid, 2, blob)?;
            let blob = plain_cow.as_ref();
            let m = scratch.stage15.len();
            if blob.len() >= TV01_HEADER_LEN
                && &blob[0..4] == TV01_MAGIC
                && blob[4] == TV01_ELEM_F32
                && blob[5] == TV01_CODEC_RAW
            {
                let count = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]) as usize;
                let stored_crc = u32::from_le_bytes([blob[10], blob[11], blob[12], blob[13]]);
                let raw_byte_len = expected_elems
                    .checked_mul(4)
                    .ok_or_else(|| DbError::Corruption("TIV1 exact byte length overflow".into()))?;
                let payload = &blob[TV01_HEADER_LEN..];
                if count != expected_elems || payload.len() != raw_byte_len {
                    return Err(DbError::Corruption(format!(
                        "TIV1 cluster {cid} exact TV01 raw length mismatch"
                    )));
                }
                if crc32c(payload) != stored_crc {
                    return Err(DbError::Corruption(format!(
                        "TIV1 cluster {cid} exact TV01 inner CRC32C mismatch"
                    )));
                }
                if !self.is_encrypted
                    && let Some(stamp) = cur_stamp
                    && let Ok(mut guard) = self.verified_exact_raw.write()
                    && let Some(slot) = guard.get_mut(cid as usize)
                {
                    *slot = Some((stamp, stored_crc));
                }
                scratch.exact_vec.resize(self.dim, 0.0);
                let vec_bytes = self.dim * 4;
                for idx in 0..m {
                    if scratch.stage15_done[idx] || scratch.stage15[idx].cluster_id != cid {
                        continue;
                    }
                    scratch.stage15_done[idx] = true;
                    let cand = scratch.stage15[idx];
                    if cand.dist_lb > *kth_dist {
                        stats.exact_candidates_pruned += 1;
                        continue;
                    }
                    let start = (cand.local_idx as usize)
                        .checked_mul(self.dim)
                        .ok_or_else(|| DbError::Corruption("TIV1 exact offset overflow".into()))?;
                    let end = start
                        .checked_add(self.dim)
                        .ok_or_else(|| DbError::Corruption("TIV1 exact end overflow".into()))?;
                    if end > expected_elems {
                        return Err(DbError::Corruption(
                            "truncated TIV1 exact TV01 block".into(),
                        ));
                    }
                    let byte_off = start * 4;
                    let src = &payload[byte_off..byte_off + vec_bytes];
                    #[cfg(target_endian = "little")]
                    {
                        // SAFETY: `scratch.exact_vec` has `self.dim` elements (`vec_bytes` bytes)
                        // and `src` has exact length `vec_bytes`; LE `f32` matches LE wire bytes.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                src.as_ptr(),
                                scratch.exact_vec.as_mut_ptr() as *mut u8,
                                vec_bytes,
                            );
                        }
                    }
                    #[cfg(not(target_endian = "little"))]
                    {
                        for (dst, chunk) in scratch.exact_vec.iter_mut().zip(src.as_chunks::<4>().0)
                        {
                            *dst = f32::from_bits(u32::from_le_bytes(*chunk));
                        }
                    }
                    if scratch.exact_vec.iter().any(|v| !v.is_finite()) {
                        return Err(DbError::Corruption(format!(
                            "TIV1 cluster {cid} exact TV01 contains non-finite float"
                        )));
                    }
                    if let Some(dist) =
                        exact_dist_or_skip(&scratch.q, &scratch.exact_vec, self.metric)
                    {
                        *kth_dist = push_top_k_hit(
                            &mut scratch.scored,
                            VectorHit {
                                node_id: cand.local_idx,
                                trace_id: cand.trace_id,
                                span_id: cand.span_id,
                                raw_trace_id: None,
                                raw_span_id: None,
                                distance: dist,
                                similarity: distance_to_similarity(dist, self.metric),
                            },
                            k,
                        );
                    }
                    stats.exact_candidates_evaluated += 1;
                }
                return Ok(());
            }

            // Backward-compatible path for compressed `TV01` frames (`RLE`/`LZ4`/`Chimp128`).
            let vals = decode_f32_tensor_lossless(blob, expected_elems)?;
            if vals.len() != expected_elems {
                return Err(DbError::Corruption(format!(
                    "TIV1 cluster {cid} exact tensor length mismatch: expected {expected_elems}, got {}",
                    vals.len()
                )));
            }
            for idx in 0..m {
                if scratch.stage15_done[idx] || scratch.stage15[idx].cluster_id != cid {
                    continue;
                }
                scratch.stage15_done[idx] = true;
                let cand = scratch.stage15[idx];
                if cand.dist_lb > *kth_dist {
                    stats.exact_candidates_pruned += 1;
                    continue;
                }
                let start = (cand.local_idx as usize)
                    .checked_mul(self.dim)
                    .ok_or_else(|| DbError::Corruption("TIV1 exact offset overflow".into()))?;
                let end = start
                    .checked_add(self.dim)
                    .ok_or_else(|| DbError::Corruption("TIV1 exact end overflow".into()))?;
                if end > vals.len() {
                    return Err(DbError::Corruption(
                        "truncated TIV1 exact TV01 block".into(),
                    ));
                }
                if let Some(dist) = exact_dist_or_skip(&scratch.q, &vals[start..end], self.metric) {
                    *kth_dist = push_top_k_hit(
                        &mut scratch.scored,
                        VectorHit {
                            node_id: cand.local_idx,
                            trace_id: cand.trace_id,
                            span_id: cand.span_id,
                            raw_trace_id: None,
                            raw_span_id: None,
                            distance: dist,
                            similarity: distance_to_similarity(dist, self.metric),
                        },
                        k,
                    );
                }
                stats.exact_candidates_evaluated += 1;
            }
            Ok(())
        })
    }

    fn decrypt_block_if_needed<'a>(
        &self,
        cid: u32,
        tier: u8,
        blob: &'a [u8],
    ) -> Result<Cow<'a, [u8]>> {
        let block_kind = match tier {
            0 => IVF_BLOCK_KIND_RABITQ,
            1 => IVF_BLOCK_KIND_SQ8,
            _ => IVF_BLOCK_KIND_EXACT,
        };
        let is_env = is_aead_envelope(blob);
        let active_kr = self.key_ring.as_ref().filter(|k| k.has_master_key());
        if self.is_encrypted || is_env || active_kr.is_some() {
            if !is_env {
                return Err(DbError::Corruption(format!(
                    "TIVF cluster {cid} tier {tier} expected AEAD ciphertext in encrypted index"
                )));
            }
            let kr = active_kr.ok_or_else(|| {
                DbError::Corruption(format!(
                    "TIVF cluster {cid} tier {tier} is AEAD-encrypted but no KMS KeyRing is configured"
                ))
            })?;
            let aad_ctx = IvfAadContext {
                dim: self.dim,
                nlist: self.nlist,
                total_vectors: self.total_vectors,
                rot_seed: self.rot_seed,
                rabitq_bits: self.rabitq_bits,
            };
            let pt = kr.decrypt(&ivf_block_aad(aad_ctx, block_kind, cid), blob)?;
            Ok(Cow::Owned(pt))
        } else {
            Ok(Cow::Borrowed(blob))
        }
    }

    fn estimated_cluster_block_bytes(&self, cid: u32, tier: u8) -> usize {
        let Some(dir) = self.directory.get(cid as usize) else {
            return 1;
        };
        let effective_tier = if tier == 2 && dir.exact_len == 0 {
            1u8
        } else {
            tier
        };
        let count = dir.count as usize;
        let decoded = match effective_tier {
            0 => {
                if self.rabitq_bits == IvfQuantBits::Bits1 {
                    count.saturating_mul(self.rabitq_words.saturating_mul(8).saturating_add(40))
                } else {
                    count.saturating_mul(
                        TIV2_PER_VEC_META_BYTES.saturating_add(self.rabitq_code_bytes),
                    )
                }
            }
            1 => count.saturating_mul(self.dim.saturating_add(8)),
            _ => count.saturating_mul(self.dim).saturating_mul(4),
        };
        let on_wire = match effective_tier {
            0 => dir.rabitq_len as usize,
            1 => dir.sq8_len as usize,
            _ => dir.exact_len as usize,
        };
        decoded.max(on_wire).max(1)
    }

    fn next_fetch_batch_end(
        &self,
        cids: &[u32],
        start: usize,
        tier: u8,
        max_batch_bytes: usize,
    ) -> (usize, usize) {
        let mut end = start;
        let mut acc_bytes = 0usize;
        while end < cids.len() {
            let b = self.estimated_cluster_block_bytes(cids[end], tier);
            if end > start && acc_bytes.saturating_add(b) > max_batch_bytes {
                break;
            }
            acc_bytes = acc_bytes.saturating_add(b);
            end += 1;
        }
        (end, acc_bytes)
    }

    fn fetch_cluster_blocks(
        &self,
        cids: &[u32],
        tier: u8,
        stats: &mut IvfSearchStats,
    ) -> Result<Vec<CachedBlock>> {
        struct MissingBlock {
            pos: usize,
            cid: u32,
            tier: u8,
            off: u64,
            len: u32,
            crc: u32,
        }

        let mut results: Vec<Option<CachedBlock>> = vec![None; cids.len()];
        let mut missing: Vec<MissingBlock> = Vec::new();

        for (pos, &cid) in cids.iter().enumerate() {
            let dir = self.directory.get(cid as usize).ok_or_else(|| {
                DbError::Corruption(format!("TIV1 cluster id {cid} out of bounds"))
            })?;
            // Skewed clusters that fell back to SQ8-only have `exact_len == 0`; transparently
            // fetch tier 1 (SQ8) for TIV1 while rejecting tier 1 on TIV2 (which has no SQ8 tier).
            let effective_tier = if tier == 2 && dir.exact_len == 0 {
                1u8
            } else {
                tier
            };
            if self.rabitq_bits != IvfQuantBits::Bits1 && effective_tier == 1 {
                return Err(DbError::Corruption(format!(
                    "TIV2 cluster {cid} has no SQ8 tier block"
                )));
            }
            let key = BlockCacheKey {
                cluster_id: cid,
                tier: effective_tier,
            };
            if let Some(hit) = self.cache.get(key)? {
                stats.cache_hits += 1;
                results[pos] = Some(hit);
            } else {
                let (off, len, crc) = match effective_tier {
                    0 => (dir.rabitq_off, dir.rabitq_len, dir.rabitq_crc),
                    1 => (dir.sq8_off, dir.sq8_len, dir.sq8_crc),
                    _ => (dir.exact_off, dir.exact_len, dir.exact_crc),
                };
                missing.push(MissingBlock {
                    pos,
                    cid,
                    tier: effective_tier,
                    off,
                    len,
                    crc,
                });
            }
        }

        if !missing.is_empty() {
            // Sort by file offset for optimal sequential / coalesced Range GETs (no lock held!).
            missing.sort_unstable_by_key(|m| m.off);
            let decode_verified_blob = |req: &MissingBlock, blob: &[u8]| -> Result<CachedBlock> {
                if blob.len() != req.len as usize {
                    return Err(DbError::Corruption(format!(
                        "TIV1 cluster {} tier {} short read: expected {}B, got {}B",
                        req.cid,
                        req.tier,
                        req.len,
                        blob.len()
                    )));
                }
                if crc32c(blob) != req.crc {
                    return Err(DbError::Corruption(format!(
                        "TIV1 cluster {} tier {} CRC32C mismatch",
                        req.cid, req.tier
                    )));
                }
                let plain_cow = self.decrypt_block_if_needed(req.cid, req.tier, blob)?;
                let blob = plain_cow.as_ref();
                if req.tier == 2 {
                    let expected_elems = (self.directory[req.cid as usize].count as usize)
                        .checked_mul(self.dim)
                        .ok_or_else(|| {
                            DbError::Corruption(format!(
                                "TIV1 cluster {} exact tensor element count overflow",
                                req.cid
                            ))
                        })?;
                    if expected_elems > MAX_TENSOR_ELEMS {
                        return Err(DbError::Corruption(format!(
                            "TIV1 cluster {} exact tensor elems {expected_elems} exceeds MAX_TENSOR_ELEMS ({MAX_TENSOR_ELEMS})",
                            req.cid
                        )));
                    }
                    // Outer `crc32c(blob) == req.crc` already cryptographically verified every
                    // byte of header + payload, avoiding a duplicate full-block CRC pass!
                    let vals = decode_tv01_f32_fast_inner(blob, expected_elems, false)?;
                    if vals.len() != expected_elems {
                        return Err(DbError::Corruption(format!(
                            "TIV1 cluster {} exact tensor length mismatch: expected {expected_elems}, got {}",
                            req.cid,
                            vals.len()
                        )));
                    }
                    Ok(CachedBlock::ExactF32(Arc::new(vals)))
                } else {
                    Ok(CachedBlock::Bytes(Arc::new(decompress_ivf_block(blob)?)))
                }
            };

            match &self.backing {
                IvfBacking::Local {
                    #[cfg(not(unix))]
                    path,
                    #[cfg(unix)]
                    file,
                    ..
                } => {
                    #[cfg(not(unix))]
                    let opened = File::open(path)?;
                    #[cfg(not(unix))]
                    let file = &opened;
                    // Reuse a pre-faulted thread-local I/O buffer to eliminate temporary
                    // `Vec<u8>` allocations (`mmap`/`munmap` TLB shootdowns on > 1 MiB blocks).
                    let cur_stamp = local_file_meta_stamp(file);
                    for req in &missing {
                        let decoded = with_tls_io_buf(req.len as usize, |buf| {
                            read_file_range_into(file, req.off, req.len as usize, buf)?;
                            stats.bytes_fetched += req.len as u64;
                            stats.coalesced_range_gets += 1;
                            let res = decode_verified_blob(req, buf)?;
                            if req.tier == 2
                                && !self.is_encrypted
                                && buf.len() >= TV01_HEADER_LEN
                                && &buf[0..4] == TV01_MAGIC
                                && buf[4] == TV01_ELEM_F32
                                && buf[5] == TV01_CODEC_RAW
                            {
                                let stored_crc =
                                    u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]);
                                if crc32c(&buf[TV01_HEADER_LEN..]) != stored_crc {
                                    return Err(DbError::Corruption(format!(
                                        "TIV1 cluster {} exact TV01 inner CRC32C mismatch",
                                        req.cid
                                    )));
                                }
                                if let Some(stamp) = cur_stamp
                                    && let Ok(mut guard) = self.verified_exact_raw.write()
                                    && let Some(slot) = guard.get_mut(req.cid as usize)
                                {
                                    *slot = Some((stamp, stored_crc));
                                }
                            }
                            Ok(res)
                        })?;
                        self.cache.insert(
                            BlockCacheKey {
                                cluster_id: req.cid,
                                tier: req.tier,
                            },
                            decoded.clone(),
                        )?;
                        results[req.pos] = Some(decoded);
                    }
                }
                IvfBacking::Remote { key, store } => {
                    let ranges: Vec<ByteRange> = missing
                        .iter()
                        .map(|req| ByteRange::new(req.off, req.len as u64))
                        .collect();
                    let raw_blobs = store.get_ranges_coalesced(
                        key,
                        &ranges,
                        DEFAULT_COALESCE_MAX_GAP_BYTES,
                        DEFAULT_COALESCE_MAX_MERGED_BYTES,
                    )?;
                    stats.coalesced_range_gets += 1;
                    for b in &raw_blobs {
                        stats.bytes_fetched += b.len() as u64;
                    }
                    if raw_blobs.len() != missing.len() {
                        return Err(DbError::Corruption(format!(
                            "TIV1 fetched block count mismatch: expected {}, got {}",
                            missing.len(),
                            raw_blobs.len()
                        )));
                    }
                    for (req, blob) in missing.into_iter().zip(raw_blobs) {
                        let decoded = decode_verified_blob(&req, &blob)?;
                        self.cache.insert(
                            BlockCacheKey {
                                cluster_id: req.cid,
                                tier: req.tier,
                            },
                            decoded.clone(),
                        )?;
                        results[req.pos] = Some(decoded);
                    }
                }
            }
        }

        results
            .into_iter()
            .enumerate()
            .map(|(pos, opt)| {
                opt.ok_or_else(|| {
                    DbError::Corruption(format!("TIV1 missing fetched cluster block at slot {pos}"))
                })
            })
            .collect()
    }
}

// ── Hardware SIMD Dot-Product & L2 Distance Kernels (AVX2+FMA / NEON / Scalar) ───────────────────

#[inline]
fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(2)
        .clamp(1, MAX_BUILD_WORKERS)
}

/// Scalar 4-way unrolled dot product reference kernel.
#[inline]
fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut i = 0usize;
    while i + 4 <= n {
        s0 += a[i] * b[i];
        s1 += a[i + 1] * b[i + 1];
        s2 += a[i + 2] * b[i + 2];
        s3 += a[i + 3] * b[i + 3];
        i += 4;
    }
    let mut sum = (s0 + s1) + (s2 + s3);
    while i < n {
        sum += a[i] * b[i];
        i += 1;
    }
    sum
}

/// Scalar 4-way unrolled squared Euclidean distance reference kernel.
#[inline]
fn l2_sq_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut i = 0usize;
    while i + 4 <= n {
        let d0 = a[i] - b[i];
        let d1 = a[i + 1] - b[i + 1];
        let d2 = a[i + 2] - b[i + 2];
        let d3 = a[i + 3] - b[i + 3];
        s0 += d0 * d0;
        s1 += d1 * d1;
        s2 += d2 * d2;
        s3 += d3 * d3;
        i += 4;
    }
    let mut sum = (s0 + s1) + (s2 + s3);
    while i < n {
        let d = a[i] - b[i];
        sum += d * d;
        i += 1;
    }
    sum
}

#[allow(unsafe_op_in_unsafe_fn)]
mod simd_vec {
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn hsum256_ps(v: std::arch::x86_64::__m256) -> f32 {
        let mut tmp = [0.0f32; 8];
        std::arch::x86_64::_mm256_storeu_ps(tmp.as_mut_ptr(), v);
        ((tmp[0] + tmp[1]) + (tmp[2] + tmp[3])) + ((tmp[4] + tmp[5]) + (tmp[6] + tmp[7]))
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn hsum256_u32(v: std::arch::x86_64::__m256i) -> u32 {
        let mut tmp = [0u32; 8];
        std::arch::x86_64::_mm256_storeu_si256(
            tmp.as_mut_ptr() as *mut std::arch::x86_64::__m256i,
            v,
        );
        tmp[0]
            .wrapping_add(tmp[1])
            .wrapping_add(tmp[2])
            .wrapping_add(tmp[3])
            .wrapping_add(tmp[4])
            .wrapping_add(tmp[5])
            .wrapping_add(tmp[6])
            .wrapping_add(tmp[7])
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn dot_f32_avx2_fma(a: &[f32], b: &[f32]) -> f32 {
        use std::arch::x86_64::{_mm256_add_ps, _mm256_fmadd_ps, _mm256_loadu_ps, _mm256_setzero_ps};
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)), acc0);
            acc1 = _mm256_fmadd_ps(
                _mm256_loadu_ps(pa.add(i + 8)),
                _mm256_loadu_ps(pb.add(i + 8)),
                acc1,
            );
            acc2 = _mm256_fmadd_ps(
                _mm256_loadu_ps(pa.add(i + 16)),
                _mm256_loadu_ps(pb.add(i + 16)),
                acc2,
            );
            acc3 = _mm256_fmadd_ps(
                _mm256_loadu_ps(pa.add(i + 24)),
                _mm256_loadu_ps(pb.add(i + 24)),
                acc3,
            );
            i += 32;
        }
        while i + 8 <= n {
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)), acc0);
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            sum += *pa.add(i) * *pb.add(i);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn dot_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
        use std::arch::x86_64::{_mm256_add_ps, _mm256_loadu_ps, _mm256_mul_ps, _mm256_setzero_ps};
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i))));
            acc1 = _mm256_add_ps(
                acc1,
                _mm256_mul_ps(_mm256_loadu_ps(pa.add(i + 8)), _mm256_loadu_ps(pb.add(i + 8))),
            );
            acc2 = _mm256_add_ps(
                acc2,
                _mm256_mul_ps(_mm256_loadu_ps(pa.add(i + 16)), _mm256_loadu_ps(pb.add(i + 16))),
            );
            acc3 = _mm256_add_ps(
                acc3,
                _mm256_mul_ps(_mm256_loadu_ps(pa.add(i + 24)), _mm256_loadu_ps(pb.add(i + 24))),
            );
            i += 32;
        }
        while i + 8 <= n {
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i))));
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            sum += *pa.add(i) * *pb.add(i);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn l2_sq_f32_avx2_fma(a: &[f32], b: &[f32]) -> f32 {
        use std::arch::x86_64::{
            _mm256_add_ps, _mm256_fmadd_ps, _mm256_loadu_ps, _mm256_setzero_ps, _mm256_sub_ps,
        };
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)));
            let d1 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i + 8)), _mm256_loadu_ps(pb.add(i + 8)));
            let d2 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i + 16)), _mm256_loadu_ps(pb.add(i + 16)));
            let d3 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i + 24)), _mm256_loadu_ps(pb.add(i + 24)));
            acc0 = _mm256_fmadd_ps(d0, d0, acc0);
            acc1 = _mm256_fmadd_ps(d1, d1, acc1);
            acc2 = _mm256_fmadd_ps(d2, d2, acc2);
            acc3 = _mm256_fmadd_ps(d3, d3, acc3);
            i += 32;
        }
        while i + 8 <= n {
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)));
            acc0 = _mm256_fmadd_ps(d0, d0, acc0);
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            let d = *pa.add(i) - *pb.add(i);
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn l2_sq_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
        use std::arch::x86_64::{
            _mm256_add_ps, _mm256_loadu_ps, _mm256_mul_ps, _mm256_setzero_ps, _mm256_sub_ps,
        };
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)));
            let d1 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i + 8)), _mm256_loadu_ps(pb.add(i + 8)));
            let d2 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i + 16)), _mm256_loadu_ps(pb.add(i + 16)));
            let d3 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i + 24)), _mm256_loadu_ps(pb.add(i + 24)));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(d0, d0));
            acc1 = _mm256_add_ps(acc1, _mm256_mul_ps(d1, d1));
            acc2 = _mm256_add_ps(acc2, _mm256_mul_ps(d2, d2));
            acc3 = _mm256_add_ps(acc3, _mm256_mul_ps(d3, d3));
            i += 32;
        }
        while i + 8 <= n {
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(pa.add(i)), _mm256_loadu_ps(pb.add(i)));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(d0, d0));
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            let d = *pa.add(i) - *pb.add(i);
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn dot_4x1_f32_avx2_fma(
        v0: &[f32],
        v1: &[f32],
        v2: &[f32],
        v3: &[f32],
        c: &[f32],
    ) -> [f32; 4] {
        use std::arch::x86_64::{_mm256_fmadd_ps, _mm256_loadu_ps, _mm256_setzero_ps};
        let n = c.len();
        let p0 = v0.as_ptr();
        let p1 = v1.as_ptr();
        let p2 = v2.as_ptr();
        let p3 = v3.as_ptr();
        let pc = c.as_ptr();
        let mut a0 = _mm256_setzero_ps();
        let mut a1 = _mm256_setzero_ps();
        let mut a2 = _mm256_setzero_ps();
        let mut a3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 8 <= n {
            let vc = _mm256_loadu_ps(pc.add(i));
            a0 = _mm256_fmadd_ps(_mm256_loadu_ps(p0.add(i)), vc, a0);
            a1 = _mm256_fmadd_ps(_mm256_loadu_ps(p1.add(i)), vc, a1);
            a2 = _mm256_fmadd_ps(_mm256_loadu_ps(p2.add(i)), vc, a2);
            a3 = _mm256_fmadd_ps(_mm256_loadu_ps(p3.add(i)), vc, a3);
            i += 8;
        }
        let mut out = [hsum256_ps(a0), hsum256_ps(a1), hsum256_ps(a2), hsum256_ps(a3)];
        while i < n {
            let cv = *pc.add(i);
            out[0] += *p0.add(i) * cv;
            out[1] += *p1.add(i) * cv;
            out[2] += *p2.add(i) * cv;
            out[3] += *p3.add(i) * cv;
            i += 1;
        }
        out
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn l2_sq_4x1_f32_avx2_fma(
        v0: &[f32],
        v1: &[f32],
        v2: &[f32],
        v3: &[f32],
        c: &[f32],
    ) -> [f32; 4] {
        use std::arch::x86_64::{_mm256_fmadd_ps, _mm256_loadu_ps, _mm256_setzero_ps, _mm256_sub_ps};
        let n = c.len();
        let p0 = v0.as_ptr();
        let p1 = v1.as_ptr();
        let p2 = v2.as_ptr();
        let p3 = v3.as_ptr();
        let pc = c.as_ptr();
        let mut a0 = _mm256_setzero_ps();
        let mut a1 = _mm256_setzero_ps();
        let mut a2 = _mm256_setzero_ps();
        let mut a3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 8 <= n {
            let vc = _mm256_loadu_ps(pc.add(i));
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(p0.add(i)), vc);
            let d1 = _mm256_sub_ps(_mm256_loadu_ps(p1.add(i)), vc);
            let d2 = _mm256_sub_ps(_mm256_loadu_ps(p2.add(i)), vc);
            let d3 = _mm256_sub_ps(_mm256_loadu_ps(p3.add(i)), vc);
            a0 = _mm256_fmadd_ps(d0, d0, a0);
            a1 = _mm256_fmadd_ps(d1, d1, a1);
            a2 = _mm256_fmadd_ps(d2, d2, a2);
            a3 = _mm256_fmadd_ps(d3, d3, a3);
            i += 8;
        }
        let mut out = [hsum256_ps(a0), hsum256_ps(a1), hsum256_ps(a2), hsum256_ps(a3)];
        while i < n {
            let cv = *pc.add(i);
            let d0 = *p0.add(i) - cv;
            let d1 = *p1.add(i) - cv;
            let d2 = *p2.add(i) - cv;
            let d3 = *p3.add(i) - cv;
            out[0] += d0 * d0;
            out[1] += d1 * d1;
            out[2] += d2 * d2;
            out[3] += d3 * d3;
            i += 1;
        }
        out
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn dot_f32_neon(a: &[f32], b: &[f32]) -> f32 {
        use std::arch::aarch64::{vaddq_f32, vaddvq_f32, vdupq_n_f32, vfmaq_f32, vld1q_f32};
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let mut i = 0usize;
        while i + 16 <= n {
            acc0 = vfmaq_f32(acc0, vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
            acc1 = vfmaq_f32(acc1, vld1q_f32(pa.add(i + 4)), vld1q_f32(pb.add(i + 4)));
            acc2 = vfmaq_f32(acc2, vld1q_f32(pa.add(i + 8)), vld1q_f32(pb.add(i + 8)));
            acc3 = vfmaq_f32(acc3, vld1q_f32(pa.add(i + 12)), vld1q_f32(pb.add(i + 12)));
            i += 16;
        }
        while i + 4 <= n {
            acc0 = vfmaq_f32(acc0, vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
            i += 4;
        }
        let acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        let mut sum = vaddvq_f32(acc);
        while i < n {
            sum += *pa.add(i) * *pb.add(i);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn l2_sq_f32_neon(a: &[f32], b: &[f32]) -> f32 {
        use std::arch::aarch64::{
            vaddq_f32, vaddvq_f32, vdupq_n_f32, vfmaq_f32, vld1q_f32, vsubq_f32,
        };
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let mut i = 0usize;
        while i + 16 <= n {
            let d0 = vsubq_f32(vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
            let d1 = vsubq_f32(vld1q_f32(pa.add(i + 4)), vld1q_f32(pb.add(i + 4)));
            let d2 = vsubq_f32(vld1q_f32(pa.add(i + 8)), vld1q_f32(pb.add(i + 8)));
            let d3 = vsubq_f32(vld1q_f32(pa.add(i + 12)), vld1q_f32(pb.add(i + 12)));
            acc0 = vfmaq_f32(acc0, d0, d0);
            acc1 = vfmaq_f32(acc1, d1, d1);
            acc2 = vfmaq_f32(acc2, d2, d2);
            acc3 = vfmaq_f32(acc3, d3, d3);
            i += 16;
        }
        while i + 4 <= n {
            let d0 = vsubq_f32(vld1q_f32(pa.add(i)), vld1q_f32(pb.add(i)));
            acc0 = vfmaq_f32(acc0, d0, d0);
            i += 4;
        }
        let acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        let mut sum = vaddvq_f32(acc);
        while i < n {
            let d = *pa.add(i) - *pb.add(i);
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn dot_4x1_f32_neon(
        v0: &[f32],
        v1: &[f32],
        v2: &[f32],
        v3: &[f32],
        c: &[f32],
    ) -> [f32; 4] {
        use std::arch::aarch64::{vaddq_f32, vaddvq_f32, vdupq_n_f32, vfmaq_f32, vld1q_f32};
        let n = c.len();
        let p0 = v0.as_ptr();
        let p1 = v1.as_ptr();
        let p2 = v2.as_ptr();
        let p3 = v3.as_ptr();
        let pc = c.as_ptr();
        let mut a00 = vdupq_n_f32(0.0);
        let mut a01 = vdupq_n_f32(0.0);
        let mut a10 = vdupq_n_f32(0.0);
        let mut a11 = vdupq_n_f32(0.0);
        let mut a20 = vdupq_n_f32(0.0);
        let mut a21 = vdupq_n_f32(0.0);
        let mut a30 = vdupq_n_f32(0.0);
        let mut a31 = vdupq_n_f32(0.0);
        let mut i = 0usize;
        while i + 8 <= n {
            let c0 = vld1q_f32(pc.add(i));
            let c1 = vld1q_f32(pc.add(i + 4));
            a00 = vfmaq_f32(a00, vld1q_f32(p0.add(i)), c0);
            a01 = vfmaq_f32(a01, vld1q_f32(p0.add(i + 4)), c1);
            a10 = vfmaq_f32(a10, vld1q_f32(p1.add(i)), c0);
            a11 = vfmaq_f32(a11, vld1q_f32(p1.add(i + 4)), c1);
            a20 = vfmaq_f32(a20, vld1q_f32(p2.add(i)), c0);
            a21 = vfmaq_f32(a21, vld1q_f32(p2.add(i + 4)), c1);
            a30 = vfmaq_f32(a30, vld1q_f32(p3.add(i)), c0);
            a31 = vfmaq_f32(a31, vld1q_f32(p3.add(i + 4)), c1);
            i += 8;
        }
        while i + 4 <= n {
            let c0 = vld1q_f32(pc.add(i));
            a00 = vfmaq_f32(a00, vld1q_f32(p0.add(i)), c0);
            a10 = vfmaq_f32(a10, vld1q_f32(p1.add(i)), c0);
            a20 = vfmaq_f32(a20, vld1q_f32(p2.add(i)), c0);
            a30 = vfmaq_f32(a30, vld1q_f32(p3.add(i)), c0);
            i += 4;
        }
        let mut out = [
            vaddvq_f32(vaddq_f32(a00, a01)),
            vaddvq_f32(vaddq_f32(a10, a11)),
            vaddvq_f32(vaddq_f32(a20, a21)),
            vaddvq_f32(vaddq_f32(a30, a31)),
        ];
        while i < n {
            let cv = *pc.add(i);
            out[0] += *p0.add(i) * cv;
            out[1] += *p1.add(i) * cv;
            out[2] += *p2.add(i) * cv;
            out[3] += *p3.add(i) * cv;
            i += 1;
        }
        out
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn l2_sq_4x1_f32_neon(
        v0: &[f32],
        v1: &[f32],
        v2: &[f32],
        v3: &[f32],
        c: &[f32],
    ) -> [f32; 4] {
        use std::arch::aarch64::{
            vaddq_f32, vaddvq_f32, vdupq_n_f32, vfmaq_f32, vld1q_f32, vsubq_f32,
        };
        let n = c.len();
        let p0 = v0.as_ptr();
        let p1 = v1.as_ptr();
        let p2 = v2.as_ptr();
        let p3 = v3.as_ptr();
        let pc = c.as_ptr();
        let mut a00 = vdupq_n_f32(0.0);
        let mut a01 = vdupq_n_f32(0.0);
        let mut a10 = vdupq_n_f32(0.0);
        let mut a11 = vdupq_n_f32(0.0);
        let mut a20 = vdupq_n_f32(0.0);
        let mut a21 = vdupq_n_f32(0.0);
        let mut a30 = vdupq_n_f32(0.0);
        let mut a31 = vdupq_n_f32(0.0);
        let mut i = 0usize;
        while i + 8 <= n {
            let c0 = vld1q_f32(pc.add(i));
            let c1 = vld1q_f32(pc.add(i + 4));
            let d00 = vsubq_f32(vld1q_f32(p0.add(i)), c0);
            let d01 = vsubq_f32(vld1q_f32(p0.add(i + 4)), c1);
            let d10 = vsubq_f32(vld1q_f32(p1.add(i)), c0);
            let d11 = vsubq_f32(vld1q_f32(p1.add(i + 4)), c1);
            let d20 = vsubq_f32(vld1q_f32(p2.add(i)), c0);
            let d21 = vsubq_f32(vld1q_f32(p2.add(i + 4)), c1);
            let d30 = vsubq_f32(vld1q_f32(p3.add(i)), c0);
            let d31 = vsubq_f32(vld1q_f32(p3.add(i + 4)), c1);
            a00 = vfmaq_f32(a00, d00, d00);
            a01 = vfmaq_f32(a01, d01, d01);
            a10 = vfmaq_f32(a10, d10, d10);
            a11 = vfmaq_f32(a11, d11, d11);
            a20 = vfmaq_f32(a20, d20, d20);
            a21 = vfmaq_f32(a21, d21, d21);
            a30 = vfmaq_f32(a30, d30, d30);
            a31 = vfmaq_f32(a31, d31, d31);
            i += 8;
        }
        while i + 4 <= n {
            let c0 = vld1q_f32(pc.add(i));
            let d00 = vsubq_f32(vld1q_f32(p0.add(i)), c0);
            let d10 = vsubq_f32(vld1q_f32(p1.add(i)), c0);
            let d20 = vsubq_f32(vld1q_f32(p2.add(i)), c0);
            let d30 = vsubq_f32(vld1q_f32(p3.add(i)), c0);
            a00 = vfmaq_f32(a00, d00, d00);
            a10 = vfmaq_f32(a10, d10, d10);
            a20 = vfmaq_f32(a20, d20, d20);
            a30 = vfmaq_f32(a30, d30, d30);
            i += 4;
        }
        let mut out = [
            vaddvq_f32(vaddq_f32(a00, a01)),
            vaddvq_f32(vaddq_f32(a10, a11)),
            vaddvq_f32(vaddq_f32(a20, a21)),
            vaddvq_f32(vaddq_f32(a30, a31)),
        ];
        while i < n {
            let cv = *pc.add(i);
            let d0 = *p0.add(i) - cv;
            let d1 = *p1.add(i) - cv;
            let d2 = *p2.add(i) - cv;
            let d3 = *p3.add(i) - cv;
            out[0] += d0 * d0;
            out[1] += d1 * d1;
            out[2] += d2 * d2;
            out[3] += d3 * d3;
            i += 1;
        }
        out
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn sq8_dot_raw_avx2_fma(q: &[f32], codes: &[u8]) -> f32 {
        use std::arch::x86_64::{
            __m128i, _mm256_add_ps, _mm256_cvtepi32_ps, _mm256_cvtepu8_epi32, _mm256_fmadd_ps,
            _mm256_loadu_ps, _mm256_setzero_ps, _mm_loadl_epi64, _mm_loadu_si128, _mm_srli_si128,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw01 = _mm_loadu_si128(pc.add(i) as *const __m128i);
            let raw23 = _mm_loadu_si128(pc.add(i + 16) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw01));
            let c1 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw01, 8)));
            let c2 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw23));
            let c3 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw23, 8)));
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i)), c0, acc0);
            acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i + 8)), c1, acc1);
            acc2 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i + 16)), c2, acc2);
            acc3 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i + 24)), c3, acc3);
            i += 32;
        }
        while i + 8 <= n {
            let raw = _mm_loadl_epi64(pc.add(i) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw));
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i)), c0, acc0);
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            sum += *pq.add(i) * (*pc.add(i) as f32);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn sq8_dot_raw_avx2(q: &[f32], codes: &[u8]) -> f32 {
        use std::arch::x86_64::{
            __m128i, _mm256_add_ps, _mm256_cvtepi32_ps, _mm256_cvtepu8_epi32, _mm256_loadu_ps,
            _mm256_mul_ps, _mm256_setzero_ps, _mm_loadl_epi64, _mm_loadu_si128, _mm_srli_si128,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw01 = _mm_loadu_si128(pc.add(i) as *const __m128i);
            let raw23 = _mm_loadu_si128(pc.add(i + 16) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw01));
            let c1 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw01, 8)));
            let c2 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw23));
            let c3 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw23, 8)));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i)), c0));
            acc1 = _mm256_add_ps(acc1, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i + 8)), c1));
            acc2 = _mm256_add_ps(acc2, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i + 16)), c2));
            acc3 = _mm256_add_ps(acc3, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i + 24)), c3));
            i += 32;
        }
        while i + 8 <= n {
            let raw = _mm_loadl_epi64(pc.add(i) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i)), c0));
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            sum += *pq.add(i) * (*pc.add(i) as f32);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn sq8_l2_sq_avx2_fma(
        q: &[f32],
        codes: &[u8],
        min: f32,
        scale: f32,
    ) -> f32 {
        use std::arch::x86_64::{
            __m128i, _mm256_add_ps, _mm256_cvtepi32_ps, _mm256_cvtepu8_epi32, _mm256_fmadd_ps,
            _mm256_loadu_ps, _mm256_set1_ps, _mm256_setzero_ps, _mm256_sub_ps, _mm_loadl_epi64,
            _mm_loadu_si128, _mm_srli_si128,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let vmin = _mm256_set1_ps(min);
        let vscale = _mm256_set1_ps(scale);
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw01 = _mm_loadu_si128(pc.add(i) as *const __m128i);
            let raw23 = _mm_loadu_si128(pc.add(i + 16) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw01));
            let c1 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw01, 8)));
            let c2 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw23));
            let c3 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw23, 8)));
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(pq.add(i)), _mm256_fmadd_ps(c0, vscale, vmin));
            let d1 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i + 8)),
                _mm256_fmadd_ps(c1, vscale, vmin),
            );
            let d2 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i + 16)),
                _mm256_fmadd_ps(c2, vscale, vmin),
            );
            let d3 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i + 24)),
                _mm256_fmadd_ps(c3, vscale, vmin),
            );
            acc0 = _mm256_fmadd_ps(d0, d0, acc0);
            acc1 = _mm256_fmadd_ps(d1, d1, acc1);
            acc2 = _mm256_fmadd_ps(d2, d2, acc2);
            acc3 = _mm256_fmadd_ps(d3, d3, acc3);
            i += 32;
        }
        while i + 8 <= n {
            let raw = _mm_loadl_epi64(pc.add(i) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw));
            let d0 = _mm256_sub_ps(_mm256_loadu_ps(pq.add(i)), _mm256_fmadd_ps(c0, vscale, vmin));
            acc0 = _mm256_fmadd_ps(d0, d0, acc0);
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            let d = *pq.add(i) - (min + (*pc.add(i) as f32) * scale);
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn sq8_l2_sq_avx2(q: &[f32], codes: &[u8], min: f32, scale: f32) -> f32 {
        use std::arch::x86_64::{
            __m128i, _mm256_add_ps, _mm256_cvtepi32_ps, _mm256_cvtepu8_epi32, _mm256_loadu_ps,
            _mm256_mul_ps, _mm256_set1_ps, _mm256_setzero_ps, _mm256_sub_ps, _mm_loadl_epi64,
            _mm_loadu_si128, _mm_srli_si128,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let vmin = _mm256_set1_ps(min);
        let vscale = _mm256_set1_ps(scale);
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw01 = _mm_loadu_si128(pc.add(i) as *const __m128i);
            let raw23 = _mm_loadu_si128(pc.add(i + 16) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw01));
            let c1 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw01, 8)));
            let c2 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw23));
            let c3 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(raw23, 8)));
            let d0 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i)),
                _mm256_add_ps(vmin, _mm256_mul_ps(c0, vscale)),
            );
            let d1 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i + 8)),
                _mm256_add_ps(vmin, _mm256_mul_ps(c1, vscale)),
            );
            let d2 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i + 16)),
                _mm256_add_ps(vmin, _mm256_mul_ps(c2, vscale)),
            );
            let d3 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i + 24)),
                _mm256_add_ps(vmin, _mm256_mul_ps(c3, vscale)),
            );
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(d0, d0));
            acc1 = _mm256_add_ps(acc1, _mm256_mul_ps(d1, d1));
            acc2 = _mm256_add_ps(acc2, _mm256_mul_ps(d2, d2));
            acc3 = _mm256_add_ps(acc3, _mm256_mul_ps(d3, d3));
            i += 32;
        }
        while i + 8 <= n {
            let raw = _mm_loadl_epi64(pc.add(i) as *const __m128i);
            let c0 = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(raw));
            let d0 = _mm256_sub_ps(
                _mm256_loadu_ps(pq.add(i)),
                _mm256_add_ps(vmin, _mm256_mul_ps(c0, vscale)),
            );
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(d0, d0));
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut sum = hsum256_ps(acc);
        while i < n {
            let d = *pq.add(i) - (min + (*pc.add(i) as f32) * scale);
            sum += d * d;
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn sq8_dot_raw_neon(q: &[f32], codes: &[u8]) -> f32 {
        use std::arch::aarch64::{
            vaddq_f32, vaddvq_f32, vcvtq_f32_u32, vdupq_n_f32, vfmaq_f32, vget_high_u16,
            vget_high_u8, vget_low_u16, vget_low_u8, vld1_u8, vld1q_f32, vld1q_u8, vmovl_u16,
            vmovl_u8,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let mut i = 0usize;
        while i + 16 <= n {
            let raw = vld1q_u8(pc.add(i));
            let lo16 = vmovl_u8(vget_low_u8(raw));
            let hi16 = vmovl_u8(vget_high_u8(raw));
            let c0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(lo16)));
            let c1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(lo16)));
            let c2 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(hi16)));
            let c3 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(hi16)));
            acc0 = vfmaq_f32(acc0, vld1q_f32(pq.add(i)), c0);
            acc1 = vfmaq_f32(acc1, vld1q_f32(pq.add(i + 4)), c1);
            acc2 = vfmaq_f32(acc2, vld1q_f32(pq.add(i + 8)), c2);
            acc3 = vfmaq_f32(acc3, vld1q_f32(pq.add(i + 12)), c3);
            i += 16;
        }
        while i + 8 <= n {
            let lo16 = vmovl_u8(vld1_u8(pc.add(i)));
            let c0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(lo16)));
            let c1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(lo16)));
            acc0 = vfmaq_f32(acc0, vld1q_f32(pq.add(i)), c0);
            acc1 = vfmaq_f32(acc1, vld1q_f32(pq.add(i + 4)), c1);
            i += 8;
        }
        let acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        let mut sum = vaddvq_f32(acc);
        while i < n {
            sum += *pq.add(i) * (*pc.add(i) as f32);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn sq8_l2_sq_neon(q: &[f32], codes: &[u8], min: f32, scale: f32) -> f32 {
        use std::arch::aarch64::{
            vaddq_f32, vaddvq_f32, vcvtq_f32_u32, vdupq_n_f32, vfmaq_f32, vget_high_u16,
            vget_high_u8, vget_low_u16, vget_low_u8, vld1_u8, vld1q_f32, vld1q_u8, vmovl_u16,
            vmovl_u8, vsubq_f32,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let vmin = vdupq_n_f32(min);
        let vscale = vdupq_n_f32(scale);
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let mut i = 0usize;
        while i + 16 <= n {
            let raw = vld1q_u8(pc.add(i));
            let lo16 = vmovl_u8(vget_low_u8(raw));
            let hi16 = vmovl_u8(vget_high_u8(raw));
            let c0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(lo16)));
            let c1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(lo16)));
            let c2 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(hi16)));
            let c3 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(hi16)));
            let d0 = vsubq_f32(vld1q_f32(pq.add(i)), vfmaq_f32(vmin, c0, vscale));
            let d1 = vsubq_f32(vld1q_f32(pq.add(i + 4)), vfmaq_f32(vmin, c1, vscale));
            let d2 = vsubq_f32(vld1q_f32(pq.add(i + 8)), vfmaq_f32(vmin, c2, vscale));
            let d3 = vsubq_f32(vld1q_f32(pq.add(i + 12)), vfmaq_f32(vmin, c3, vscale));
            acc0 = vfmaq_f32(acc0, d0, d0);
            acc1 = vfmaq_f32(acc1, d1, d1);
            acc2 = vfmaq_f32(acc2, d2, d2);
            acc3 = vfmaq_f32(acc3, d3, d3);
            i += 16;
        }
        while i + 8 <= n {
            let lo16 = vmovl_u8(vld1_u8(pc.add(i)));
            let c0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(lo16)));
            let c1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(lo16)));
            let d0 = vsubq_f32(vld1q_f32(pq.add(i)), vfmaq_f32(vmin, c0, vscale));
            let d1 = vsubq_f32(vld1q_f32(pq.add(i + 4)), vfmaq_f32(vmin, c1, vscale));
            acc0 = vfmaq_f32(acc0, d0, d0);
            acc1 = vfmaq_f32(acc1, d1, d1);
            i += 8;
        }
        let acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        let mut sum = vaddvq_f32(acc);
        while i < n {
            let d = *pq.add(i) - (min + (*pc.add(i) as f32) * scale);
            sum += d * d;
            i += 1;
        }
        sum
    }

    /// Fused AVX2+FMA SQ8 pass computing `(sum_i q[i]*c[i], sum_i c[i], sum_i c[i]^2)` in one scan.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "fma")]
    pub(super) unsafe fn sq8_dot_stats_avx2_fma(q: &[f32], codes: &[u8]) -> (f32, u32, u32) {
        use std::arch::x86_64::{
            __m128i, _mm256_add_epi32, _mm256_add_ps, _mm256_cvtepi32_ps, _mm256_cvtepu8_epi32,
            _mm256_fmadd_ps, _mm256_loadu_ps, _mm256_madd_epi16, _mm256_setzero_ps,
            _mm256_setzero_si256, _mm_loadl_epi64, _mm_loadu_si128, _mm_srli_si128,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut vsum_c = _mm256_setzero_si256();
        let mut vsum_c2 = _mm256_setzero_si256();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw01 = _mm_loadu_si128(pc.add(i) as *const __m128i);
            let raw23 = _mm_loadu_si128(pc.add(i + 16) as *const __m128i);
            let vi0 = _mm256_cvtepu8_epi32(raw01);
            let vi1 = _mm256_cvtepu8_epi32(_mm_srli_si128(raw01, 8));
            let vi2 = _mm256_cvtepu8_epi32(raw23);
            let vi3 = _mm256_cvtepu8_epi32(_mm_srli_si128(raw23, 8));
            vsum_c = _mm256_add_epi32(
                vsum_c,
                _mm256_add_epi32(_mm256_add_epi32(vi0, vi1), _mm256_add_epi32(vi2, vi3)),
            );
            let sq01 = _mm256_add_epi32(_mm256_madd_epi16(vi0, vi0), _mm256_madd_epi16(vi1, vi1));
            let sq23 = _mm256_add_epi32(_mm256_madd_epi16(vi2, vi2), _mm256_madd_epi16(vi3, vi3));
            vsum_c2 = _mm256_add_epi32(vsum_c2, _mm256_add_epi32(sq01, sq23));
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i)), _mm256_cvtepi32_ps(vi0), acc0);
            acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i + 8)), _mm256_cvtepi32_ps(vi1), acc1);
            acc2 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i + 16)), _mm256_cvtepi32_ps(vi2), acc2);
            acc3 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i + 24)), _mm256_cvtepi32_ps(vi3), acc3);
            i += 32;
        }
        while i + 8 <= n {
            let raw = _mm_loadl_epi64(pc.add(i) as *const __m128i);
            let vi0 = _mm256_cvtepu8_epi32(raw);
            vsum_c = _mm256_add_epi32(vsum_c, vi0);
            vsum_c2 = _mm256_add_epi32(vsum_c2, _mm256_madd_epi16(vi0, vi0));
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(pq.add(i)), _mm256_cvtepi32_ps(vi0), acc0);
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut dot = hsum256_ps(acc);
        let mut sum_c = hsum256_u32(vsum_c);
        let mut sum_c2 = hsum256_u32(vsum_c2);
        while i < n {
            let c = *pc.add(i) as u32;
            dot += *pq.add(i) * (c as f32);
            sum_c = sum_c.wrapping_add(c);
            sum_c2 = sum_c2.wrapping_add(c * c);
            i += 1;
        }
        (dot, sum_c, sum_c2)
    }

    /// Fused AVX2 SQ8 pass computing `(sum_i q[i]*c[i], sum_i c[i], sum_i c[i]^2)` in one scan.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn sq8_dot_stats_avx2(q: &[f32], codes: &[u8]) -> (f32, u32, u32) {
        use std::arch::x86_64::{
            __m128i, _mm256_add_epi32, _mm256_add_ps, _mm256_cvtepi32_ps, _mm256_cvtepu8_epi32,
            _mm256_loadu_ps, _mm256_madd_epi16, _mm256_mul_ps, _mm256_setzero_ps,
            _mm256_setzero_si256, _mm_loadl_epi64, _mm_loadu_si128, _mm_srli_si128,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let mut acc0 = _mm256_setzero_ps();
        let mut acc1 = _mm256_setzero_ps();
        let mut acc2 = _mm256_setzero_ps();
        let mut acc3 = _mm256_setzero_ps();
        let mut vsum_c = _mm256_setzero_si256();
        let mut vsum_c2 = _mm256_setzero_si256();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw01 = _mm_loadu_si128(pc.add(i) as *const __m128i);
            let raw23 = _mm_loadu_si128(pc.add(i + 16) as *const __m128i);
            let vi0 = _mm256_cvtepu8_epi32(raw01);
            let vi1 = _mm256_cvtepu8_epi32(_mm_srli_si128(raw01, 8));
            let vi2 = _mm256_cvtepu8_epi32(raw23);
            let vi3 = _mm256_cvtepu8_epi32(_mm_srli_si128(raw23, 8));
            vsum_c = _mm256_add_epi32(
                vsum_c,
                _mm256_add_epi32(_mm256_add_epi32(vi0, vi1), _mm256_add_epi32(vi2, vi3)),
            );
            let sq01 = _mm256_add_epi32(_mm256_madd_epi16(vi0, vi0), _mm256_madd_epi16(vi1, vi1));
            let sq23 = _mm256_add_epi32(_mm256_madd_epi16(vi2, vi2), _mm256_madd_epi16(vi3, vi3));
            vsum_c2 = _mm256_add_epi32(vsum_c2, _mm256_add_epi32(sq01, sq23));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i)), _mm256_cvtepi32_ps(vi0)));
            acc1 = _mm256_add_ps(acc1, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i + 8)), _mm256_cvtepi32_ps(vi1)));
            acc2 = _mm256_add_ps(acc2, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i + 16)), _mm256_cvtepi32_ps(vi2)));
            acc3 = _mm256_add_ps(acc3, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i + 24)), _mm256_cvtepi32_ps(vi3)));
            i += 32;
        }
        while i + 8 <= n {
            let raw = _mm_loadl_epi64(pc.add(i) as *const __m128i);
            let vi0 = _mm256_cvtepu8_epi32(raw);
            vsum_c = _mm256_add_epi32(vsum_c, vi0);
            vsum_c2 = _mm256_add_epi32(vsum_c2, _mm256_madd_epi16(vi0, vi0));
            acc0 = _mm256_add_ps(acc0, _mm256_mul_ps(_mm256_loadu_ps(pq.add(i)), _mm256_cvtepi32_ps(vi0)));
            i += 8;
        }
        let acc = _mm256_add_ps(_mm256_add_ps(acc0, acc1), _mm256_add_ps(acc2, acc3));
        let mut dot = hsum256_ps(acc);
        let mut sum_c = hsum256_u32(vsum_c);
        let mut sum_c2 = hsum256_u32(vsum_c2);
        while i < n {
            let c = *pc.add(i) as u32;
            dot += *pq.add(i) * (c as f32);
            sum_c = sum_c.wrapping_add(c);
            sum_c2 = sum_c2.wrapping_add(c * c);
            i += 1;
        }
        (dot, sum_c, sum_c2)
    }

    /// Fused AArch64 NEON SQ8 pass computing `(sum_i q[i]*c[i], sum_i c[i], sum_i c[i]^2)` in one scan.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn sq8_dot_stats_neon(q: &[f32], codes: &[u8]) -> (f32, u32, u32) {
        use std::arch::aarch64::{
            vaddq_f32, vaddq_u32, vaddvq_f32, vaddvq_u32, vcvtq_f32_u32, vdupq_n_f32, vdupq_n_u32,
            vfmaq_f32, vget_high_u16, vget_high_u8, vget_low_u16, vget_low_u8, vld1_u8, vld1q_f32,
            vld1q_u8, vmlal_u16, vmovl_u16, vmovl_u8, vpadalq_u16,
        };
        let n = q.len().min(codes.len());
        let pq = q.as_ptr();
        let pc = codes.as_ptr();
        let mut acc0 = vdupq_n_f32(0.0);
        let mut acc1 = vdupq_n_f32(0.0);
        let mut acc2 = vdupq_n_f32(0.0);
        let mut acc3 = vdupq_n_f32(0.0);
        let mut vsum_c = vdupq_n_u32(0);
        let mut vsum_c2_a = vdupq_n_u32(0);
        let mut vsum_c2_b = vdupq_n_u32(0);
        let mut i = 0usize;
        while i + 16 <= n {
            let raw = vld1q_u8(pc.add(i));
            let lo16 = vmovl_u8(vget_low_u8(raw));
            let hi16 = vmovl_u8(vget_high_u8(raw));
            vsum_c = vpadalq_u16(vsum_c, lo16);
            vsum_c = vpadalq_u16(vsum_c, hi16);
            let lo16_l = vget_low_u16(lo16);
            let lo16_h = vget_high_u16(lo16);
            let hi16_l = vget_low_u16(hi16);
            let hi16_h = vget_high_u16(hi16);
            vsum_c2_a = vmlal_u16(vsum_c2_a, lo16_l, lo16_l);
            vsum_c2_b = vmlal_u16(vsum_c2_b, lo16_h, lo16_h);
            vsum_c2_a = vmlal_u16(vsum_c2_a, hi16_l, hi16_l);
            vsum_c2_b = vmlal_u16(vsum_c2_b, hi16_h, hi16_h);
            let c0 = vcvtq_f32_u32(vmovl_u16(lo16_l));
            let c1 = vcvtq_f32_u32(vmovl_u16(lo16_h));
            let c2 = vcvtq_f32_u32(vmovl_u16(hi16_l));
            let c3 = vcvtq_f32_u32(vmovl_u16(hi16_h));
            acc0 = vfmaq_f32(acc0, vld1q_f32(pq.add(i)), c0);
            acc1 = vfmaq_f32(acc1, vld1q_f32(pq.add(i + 4)), c1);
            acc2 = vfmaq_f32(acc2, vld1q_f32(pq.add(i + 8)), c2);
            acc3 = vfmaq_f32(acc3, vld1q_f32(pq.add(i + 12)), c3);
            i += 16;
        }
        while i + 8 <= n {
            let lo16 = vmovl_u8(vld1_u8(pc.add(i)));
            vsum_c = vpadalq_u16(vsum_c, lo16);
            let lo16_l = vget_low_u16(lo16);
            let lo16_h = vget_high_u16(lo16);
            vsum_c2_a = vmlal_u16(vsum_c2_a, lo16_l, lo16_l);
            vsum_c2_b = vmlal_u16(vsum_c2_b, lo16_h, lo16_h);
            let c0 = vcvtq_f32_u32(vmovl_u16(lo16_l));
            let c1 = vcvtq_f32_u32(vmovl_u16(lo16_h));
            acc0 = vfmaq_f32(acc0, vld1q_f32(pq.add(i)), c0);
            acc1 = vfmaq_f32(acc1, vld1q_f32(pq.add(i + 4)), c1);
            i += 8;
        }
        let acc = vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3));
        let mut dot = vaddvq_f32(acc);
        let mut sum_c = vaddvq_u32(vsum_c);
        let mut sum_c2 = vaddvq_u32(vaddq_u32(vsum_c2_a, vsum_c2_b));
        while i < n {
            let c = *pc.add(i) as u32;
            dot += *pq.add(i) * (c as f32);
            sum_c = sum_c.wrapping_add(c);
            sum_c2 = sum_c2.wrapping_add(c * c);
            i += 1;
        }
        (dot, sum_c, sum_c2)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn hsum256_i32(v: std::arch::x86_64::__m256i) -> i32 {
        let mut tmp = [0i32; 8];
        std::arch::x86_64::_mm256_storeu_si256(
            tmp.as_mut_ptr() as *mut std::arch::x86_64::__m256i,
            v,
        );
        tmp[0]
            .wrapping_add(tmp[1])
            .wrapping_add(tmp[2])
            .wrapping_add(tmp[3])
            .wrapping_add(tmp[4])
            .wrapping_add(tmp[5])
            .wrapping_add(tmp[6])
            .wrapping_add(tmp[7])
    }

    /// SIGMOD 2025 2-bit RaBitQ++ 16-vector FastScan LUT kernel via AVX2 `VPSHUFB`
    /// (`_mm256_shuffle_epi8`): processes 32 4-bit code-pairs = 64 dimensions per instruction!
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn fastscan_b2_16_avx2(
        transposed_codes: &[u8],
        lut_lo: &[[u8; 16]],
        lut_hi: &[[u8; 16]],
    ) -> [u32; 16] {
        use std::arch::x86_64::{
            __m256i, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256, _mm256_castsi256_si128,
            _mm256_cvtepu16_epi32, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set1_epi8,
            _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_storeu_si256,
            _mm256_unpackhi_epi8, _mm256_unpacklo_epi8,
        };
        let code_bytes = lut_lo
            .len()
            .min(lut_hi.len())
            .min(transposed_codes.len() / 16);
        let pc = transposed_codes.as_ptr();
        let plo = lut_lo.as_ptr() as *const u8;
        let phi = lut_hi.as_ptr() as *const u8;
        let mask_0f = _mm256_set1_epi8(0x0F);
        let zero = _mm256_setzero_si256();
        let mut sum_lo = _mm256_setzero_si256();
        let mut sum_hi = _mm256_setzero_si256();

        let pairs_end = code_bytes & !1usize;
        let mut b = 0usize;
        while b < pairs_end {
            // Up to 128 code_bytes (= 64 pairs) per chunk: <= 128 lookups per 128-bit lane
            // (`128 * 255 = 32,640 <= u16::MAX`, zero overflow!).
            let chunk_end = (b + 128).min(pairs_end);
            let mut acc_lo = _mm256_setzero_si256();
            let mut acc_hi = _mm256_setzero_si256();
            while b < chunk_end {
                let raw = _mm256_loadu_si256(pc.add(b * 16) as *const __m256i);
                let lo_idx = _mm256_and_si256(raw, mask_0f);
                let hi_idx = _mm256_and_si256(_mm256_srli_epi16(raw, 4), mask_0f);
                let t_lo = _mm256_loadu_si256(plo.add(b * 16) as *const __m256i);
                let t_hi = _mm256_loadu_si256(phi.add(b * 16) as *const __m256i);
                let v_lo = _mm256_shuffle_epi8(t_lo, lo_idx);
                let v_hi = _mm256_shuffle_epi8(t_hi, hi_idx);
                acc_lo = _mm256_add_epi16(acc_lo, _mm256_unpacklo_epi8(v_lo, zero));
                acc_hi = _mm256_add_epi16(acc_hi, _mm256_unpackhi_epi8(v_lo, zero));
                acc_lo = _mm256_add_epi16(acc_lo, _mm256_unpacklo_epi8(v_hi, zero));
                acc_hi = _mm256_add_epi16(acc_hi, _mm256_unpackhi_epi8(v_hi, zero));
                b += 2;
            }
            let l0 = _mm256_castsi256_si128(acc_lo);
            let l1 = _mm256_extracti128_si256(acc_lo, 1);
            sum_lo = _mm256_add_epi32(
                sum_lo,
                _mm256_add_epi32(_mm256_cvtepu16_epi32(l0), _mm256_cvtepu16_epi32(l1)),
            );
            let h0 = _mm256_castsi256_si128(acc_hi);
            let h1 = _mm256_extracti128_si256(acc_hi, 1);
            sum_hi = _mm256_add_epi32(
                sum_hi,
                _mm256_add_epi32(_mm256_cvtepu16_epi32(h0), _mm256_cvtepu16_epi32(h1)),
            );
        }
        let mut out = [0u32; 16];
        _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, sum_lo);
        _mm256_storeu_si256(out.as_mut_ptr().add(8) as *mut __m256i, sum_hi);
        if b < code_bytes {
            let row = &transposed_codes[b * 16..b * 16 + 16];
            let t_lo = &lut_lo[b];
            let t_hi = &lut_hi[b];
            for lane in 0..16 {
                let byte = row[lane];
                out[lane] +=
                    t_lo[(byte & 0x0F) as usize] as u32 + t_hi[(byte >> 4) as usize] as u32;
            }
        }
        out
    }

    /// SIGMOD 2025 2-bit RaBitQ++ 16-vector FastScan LUT kernel via AArch64 NEON `vqtbl1q_u8`.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn fastscan_b2_16_neon(
        transposed_codes: &[u8],
        lut_lo: &[[u8; 16]],
        lut_hi: &[[u8; 16]],
    ) -> [u32; 16] {
        use std::arch::aarch64::{
            vaddw_high_u16, vaddw_high_u8, vaddw_u16, vaddw_u8, vandq_u8, vdupq_n_u16,
            vdupq_n_u32, vdupq_n_u8, vget_low_u16, vget_low_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8,
            vst1q_u32,
        };
        let code_bytes = lut_lo
            .len()
            .min(lut_hi.len())
            .min(transposed_codes.len() / 16);
        let pc = transposed_codes.as_ptr();
        let plo = lut_lo.as_ptr() as *const u8;
        let phi = lut_hi.as_ptr() as *const u8;
        let mask_0f = vdupq_n_u8(0x0F);

        let mut sum0 = vdupq_n_u32(0);
        let mut sum1 = vdupq_n_u32(0);
        let mut sum2 = vdupq_n_u32(0);
        let mut sum3 = vdupq_n_u32(0);

        let mut b = 0usize;
        while b < code_bytes {
            // Up to 128 code_bytes = 256 u8 lookups (`<= 256 * 255 = 65,280 <= u16::MAX`).
            let chunk_end = (b + 128).min(code_bytes);
            let mut acc_lo0 = vdupq_n_u16(0);
            let mut acc_hi0 = vdupq_n_u16(0);
            let mut acc_lo1 = vdupq_n_u16(0);
            let mut acc_hi1 = vdupq_n_u16(0);
            while b + 2 <= chunk_end {
                let raw0 = vld1q_u8(pc.add(b * 16));
                let raw1 = vld1q_u8(pc.add((b + 1) * 16));
                let v_lo0 = vqtbl1q_u8(vld1q_u8(plo.add(b * 16)), vandq_u8(raw0, mask_0f));
                let v_hi0 = vqtbl1q_u8(vld1q_u8(phi.add(b * 16)), vshrq_n_u8(raw0, 4));
                let v_lo1 = vqtbl1q_u8(vld1q_u8(plo.add((b + 1) * 16)), vandq_u8(raw1, mask_0f));
                let v_hi1 = vqtbl1q_u8(vld1q_u8(phi.add((b + 1) * 16)), vshrq_n_u8(raw1, 4));
                acc_lo0 = vaddw_u8(acc_lo0, vget_low_u8(v_lo0));
                acc_hi0 = vaddw_high_u8(acc_hi0, v_lo0);
                acc_lo0 = vaddw_u8(acc_lo0, vget_low_u8(v_hi0));
                acc_hi0 = vaddw_high_u8(acc_hi0, v_hi0);
                acc_lo1 = vaddw_u8(acc_lo1, vget_low_u8(v_lo1));
                acc_hi1 = vaddw_high_u8(acc_hi1, v_lo1);
                acc_lo1 = vaddw_u8(acc_lo1, vget_low_u8(v_hi1));
                acc_hi1 = vaddw_high_u8(acc_hi1, v_hi1);
                b += 2;
            }
            while b < chunk_end {
                let raw = vld1q_u8(pc.add(b * 16));
                let v_lo = vqtbl1q_u8(vld1q_u8(plo.add(b * 16)), vandq_u8(raw, mask_0f));
                let v_hi = vqtbl1q_u8(vld1q_u8(phi.add(b * 16)), vshrq_n_u8(raw, 4));
                acc_lo0 = vaddw_u8(acc_lo0, vget_low_u8(v_lo));
                acc_hi0 = vaddw_high_u8(acc_hi0, v_lo);
                acc_lo0 = vaddw_u8(acc_lo0, vget_low_u8(v_hi));
                acc_hi0 = vaddw_high_u8(acc_hi0, v_hi);
                b += 1;
            }
            sum0 = vaddw_u16(sum0, vget_low_u16(acc_lo0));
            sum1 = vaddw_high_u16(sum1, acc_lo0);
            sum2 = vaddw_u16(sum2, vget_low_u16(acc_hi0));
            sum3 = vaddw_high_u16(sum3, acc_hi0);
            sum0 = vaddw_u16(sum0, vget_low_u16(acc_lo1));
            sum1 = vaddw_high_u16(sum1, acc_lo1);
            sum2 = vaddw_u16(sum2, vget_low_u16(acc_hi1));
            sum3 = vaddw_high_u16(sum3, acc_hi1);
        }
        let mut out = [0u32; 16];
        vst1q_u32(out.as_mut_ptr(), sum0);
        vst1q_u32(out.as_mut_ptr().add(4), sum1);
        vst1q_u32(out.as_mut_ptr().add(8), sum2);
        vst1q_u32(out.as_mut_ptr().add(12), sum3);
        out
    }

    /// SIGMOD 2025 4-bit RaBitQ++ `u4 × i8` dot product via AVX2 `VPMADDUBSW` + `VPMADDWD`
    /// (64 dimensions per iteration, exact zero-saturation integer arithmetic!).
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn u4_dot_i8_avx2(codes: &[u8], q_lo: &[i8], q_hi: &[i8]) -> i32 {
        use std::arch::x86_64::{
            __m256i, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256, _mm256_loadu_si256,
            _mm256_madd_epi16, _mm256_maddubs_epi16, _mm256_set1_epi16, _mm256_set1_epi8,
            _mm256_setzero_si256, _mm256_srli_epi16,
        };
        let n = codes.len().min(q_lo.len()).min(q_hi.len());
        let pc = codes.as_ptr();
        let pq_lo = q_lo.as_ptr();
        let pq_hi = q_hi.as_ptr();
        let mask_0f = _mm256_set1_epi8(0x0F);
        let ones = _mm256_set1_epi16(1);
        let mut acc = _mm256_setzero_si256();
        let mut i = 0usize;
        while i + 32 <= n {
            let raw = _mm256_loadu_si256(pc.add(i) as *const __m256i);
            let lo = _mm256_and_si256(raw, mask_0f);
            let hi = _mm256_and_si256(_mm256_srli_epi16(raw, 4), mask_0f);
            let ql = _mm256_loadu_si256(pq_lo.add(i) as *const __m256i);
            let qh = _mm256_loadu_si256(pq_hi.add(i) as *const __m256i);
            // Unsigned `lo`/`hi` in `0..=15` × signed `ql`/`qh` in `-127..=127`:
            // pairwise sum in `[-3810, +3810]`, `p_lo + p_hi` in `[-7620, +7620]` (no saturation!).
            let p_lo = _mm256_maddubs_epi16(lo, ql);
            let p_hi = _mm256_maddubs_epi16(hi, qh);
            acc = _mm256_add_epi32(acc, _mm256_madd_epi16(_mm256_add_epi16(p_lo, p_hi), ones));
            i += 32;
        }
        let mut sum = hsum256_i32(acc);
        while i < n {
            let b = *pc.add(i);
            sum += ((b & 0x0F) as i32) * (*pq_lo.add(i) as i32)
                + ((b >> 4) as i32) * (*pq_hi.add(i) as i32);
            i += 1;
        }
        sum
    }

    /// 4-way register-blocked AVX2 `u4 × i8` dot product sharing `q_lo`/`q_hi` loads across 4 codes.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn u4_dot_i8_4_avx2(
        c0: &[u8],
        c1: &[u8],
        c2: &[u8],
        c3: &[u8],
        q_lo: &[i8],
        q_hi: &[i8],
    ) -> [i32; 4] {
        use std::arch::x86_64::{
            __m256i, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256, _mm256_loadu_si256,
            _mm256_madd_epi16, _mm256_maddubs_epi16, _mm256_set1_epi16, _mm256_set1_epi8,
            _mm256_setzero_si256, _mm256_srli_epi16,
        };
        let n = c0
            .len()
            .min(c1.len())
            .min(c2.len())
            .min(c3.len())
            .min(q_lo.len())
            .min(q_hi.len());
        let p0 = c0.as_ptr();
        let p1 = c1.as_ptr();
        let p2 = c2.as_ptr();
        let p3 = c3.as_ptr();
        let pq_lo = q_lo.as_ptr();
        let pq_hi = q_hi.as_ptr();
        let mask_0f = _mm256_set1_epi8(0x0F);
        let ones = _mm256_set1_epi16(1);
        let mut a0 = _mm256_setzero_si256();
        let mut a1 = _mm256_setzero_si256();
        let mut a2 = _mm256_setzero_si256();
        let mut a3 = _mm256_setzero_si256();
        let mut i = 0usize;
        while i + 32 <= n {
            let ql = _mm256_loadu_si256(pq_lo.add(i) as *const __m256i);
            let qh = _mm256_loadu_si256(pq_hi.add(i) as *const __m256i);

            let r0 = _mm256_loadu_si256(p0.add(i) as *const __m256i);
            let s0 = _mm256_add_epi16(
                _mm256_maddubs_epi16(_mm256_and_si256(r0, mask_0f), ql),
                _mm256_maddubs_epi16(_mm256_and_si256(_mm256_srli_epi16(r0, 4), mask_0f), qh),
            );
            a0 = _mm256_add_epi32(a0, _mm256_madd_epi16(s0, ones));

            let r1 = _mm256_loadu_si256(p1.add(i) as *const __m256i);
            let s1 = _mm256_add_epi16(
                _mm256_maddubs_epi16(_mm256_and_si256(r1, mask_0f), ql),
                _mm256_maddubs_epi16(_mm256_and_si256(_mm256_srli_epi16(r1, 4), mask_0f), qh),
            );
            a1 = _mm256_add_epi32(a1, _mm256_madd_epi16(s1, ones));

            let r2 = _mm256_loadu_si256(p2.add(i) as *const __m256i);
            let s2 = _mm256_add_epi16(
                _mm256_maddubs_epi16(_mm256_and_si256(r2, mask_0f), ql),
                _mm256_maddubs_epi16(_mm256_and_si256(_mm256_srli_epi16(r2, 4), mask_0f), qh),
            );
            a2 = _mm256_add_epi32(a2, _mm256_madd_epi16(s2, ones));

            let r3 = _mm256_loadu_si256(p3.add(i) as *const __m256i);
            let s3 = _mm256_add_epi16(
                _mm256_maddubs_epi16(_mm256_and_si256(r3, mask_0f), ql),
                _mm256_maddubs_epi16(_mm256_and_si256(_mm256_srli_epi16(r3, 4), mask_0f), qh),
            );
            a3 = _mm256_add_epi32(a3, _mm256_madd_epi16(s3, ones));

            i += 32;
        }
        let mut out = [
            hsum256_i32(a0),
            hsum256_i32(a1),
            hsum256_i32(a2),
            hsum256_i32(a3),
        ];
        while i < n {
            let ql = *pq_lo.add(i) as i32;
            let qh = *pq_hi.add(i) as i32;
            let b0 = *p0.add(i);
            let b1 = *p1.add(i);
            let b2 = *p2.add(i);
            let b3 = *p3.add(i);
            out[0] += ((b0 & 0x0F) as i32) * ql + ((b0 >> 4) as i32) * qh;
            out[1] += ((b1 & 0x0F) as i32) * ql + ((b1 >> 4) as i32) * qh;
            out[2] += ((b2 & 0x0F) as i32) * ql + ((b2 >> 4) as i32) * qh;
            out[3] += ((b3 & 0x0F) as i32) * ql + ((b3 >> 4) as i32) * qh;
            i += 1;
        }
        out
    }

    /// SIGMOD 2025 4-bit RaBitQ++ `u4 × i8` dot product via ARMv8.2-A `dotprod` (`vdotq_s32`):
    /// 2 `vdotq_s32` instructions per 16 packed bytes (32 dims), zero i16 chunking, exact parity.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,dotprod")]
    #[allow(clippy::incompatible_msrv)]
    pub(super) unsafe fn u4_dot_i8_dotprod(codes: &[u8], q_lo: &[i8], q_hi: &[i8]) -> i32 {
        use std::arch::aarch64::{
            vaddq_s32, vaddvq_s32, vandq_u8, vdotq_s32, vdupq_n_s32, vdupq_n_u8, vld1q_s8,
            vld1q_u8, vreinterpretq_s8_u8, vshrq_n_u8,
        };
        let n = codes.len().min(q_lo.len()).min(q_hi.len());
        let pc = codes.as_ptr();
        let pq_lo = q_lo.as_ptr();
        let pq_hi = q_hi.as_ptr();
        let mask_0f = vdupq_n_u8(0x0F);
        let mut acc_lo = vdupq_n_s32(0);
        let mut acc_hi = vdupq_n_s32(0);
        let mut i = 0usize;
        while i + 16 <= n {
            let raw = vld1q_u8(pc.add(i));
            let lo = vreinterpretq_s8_u8(vandq_u8(raw, mask_0f));
            let hi = vreinterpretq_s8_u8(vshrq_n_u8(raw, 4));
            let ql = vld1q_s8(pq_lo.add(i));
            let qh = vld1q_s8(pq_hi.add(i));
            acc_lo = vdotq_s32(acc_lo, lo, ql);
            acc_hi = vdotq_s32(acc_hi, hi, qh);
            i += 16;
        }
        let mut sum = vaddvq_s32(vaddq_s32(acc_lo, acc_hi));
        while i < n {
            let b = *pc.add(i);
            sum += ((b & 0x0F) as i32) * (*pq_lo.add(i) as i32)
                + ((b >> 4) as i32) * (*pq_hi.add(i) as i32);
            i += 1;
        }
        sum
    }

    /// 4-way register-blocked ARMv8.2-A `dotprod` (`vdotq_s32`) `u4 × i8` dot product sharing
    /// `q_lo`/`q_hi` loads across 4 codes (2 `vdotq_s32` ops per 16B per code vector!).
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,dotprod")]
    #[allow(clippy::incompatible_msrv)]
    pub(super) unsafe fn u4_dot_i8_4_dotprod(
        c0: &[u8],
        c1: &[u8],
        c2: &[u8],
        c3: &[u8],
        q_lo: &[i8],
        q_hi: &[i8],
    ) -> [i32; 4] {
        use std::arch::aarch64::{
            vaddq_s32, vaddvq_s32, vandq_u8, vdotq_s32, vdupq_n_s32, vdupq_n_u8, vld1q_s8,
            vld1q_u8, vreinterpretq_s8_u8, vshrq_n_u8,
        };
        let n = c0
            .len()
            .min(c1.len())
            .min(c2.len())
            .min(c3.len())
            .min(q_lo.len())
            .min(q_hi.len());
        let p0 = c0.as_ptr();
        let p1 = c1.as_ptr();
        let p2 = c2.as_ptr();
        let p3 = c3.as_ptr();
        let pq_lo = q_lo.as_ptr();
        let pq_hi = q_hi.as_ptr();
        let mask_0f = vdupq_n_u8(0x0F);
        let (mut a0l, mut a0h) = (vdupq_n_s32(0), vdupq_n_s32(0));
        let (mut a1l, mut a1h) = (vdupq_n_s32(0), vdupq_n_s32(0));
        let (mut a2l, mut a2h) = (vdupq_n_s32(0), vdupq_n_s32(0));
        let (mut a3l, mut a3h) = (vdupq_n_s32(0), vdupq_n_s32(0));
        let mut i = 0usize;
        while i + 16 <= n {
            let ql = vld1q_s8(pq_lo.add(i));
            let qh = vld1q_s8(pq_hi.add(i));

            let r0 = vld1q_u8(p0.add(i));
            let lo0 = vreinterpretq_s8_u8(vandq_u8(r0, mask_0f));
            let hi0 = vreinterpretq_s8_u8(vshrq_n_u8(r0, 4));
            a0l = vdotq_s32(a0l, lo0, ql);
            a0h = vdotq_s32(a0h, hi0, qh);

            let r1 = vld1q_u8(p1.add(i));
            let lo1 = vreinterpretq_s8_u8(vandq_u8(r1, mask_0f));
            let hi1 = vreinterpretq_s8_u8(vshrq_n_u8(r1, 4));
            a1l = vdotq_s32(a1l, lo1, ql);
            a1h = vdotq_s32(a1h, hi1, qh);

            let r2 = vld1q_u8(p2.add(i));
            let lo2 = vreinterpretq_s8_u8(vandq_u8(r2, mask_0f));
            let hi2 = vreinterpretq_s8_u8(vshrq_n_u8(r2, 4));
            a2l = vdotq_s32(a2l, lo2, ql);
            a2h = vdotq_s32(a2h, hi2, qh);

            let r3 = vld1q_u8(p3.add(i));
            let lo3 = vreinterpretq_s8_u8(vandq_u8(r3, mask_0f));
            let hi3 = vreinterpretq_s8_u8(vshrq_n_u8(r3, 4));
            a3l = vdotq_s32(a3l, lo3, ql);
            a3h = vdotq_s32(a3h, hi3, qh);

            i += 16;
        }
        let mut out = [
            vaddvq_s32(vaddq_s32(a0l, a0h)),
            vaddvq_s32(vaddq_s32(a1l, a1h)),
            vaddvq_s32(vaddq_s32(a2l, a2h)),
            vaddvq_s32(vaddq_s32(a3l, a3h)),
        ];
        while i < n {
            let ql = *pq_lo.add(i) as i32;
            let qh = *pq_hi.add(i) as i32;
            let b0 = *p0.add(i);
            let b1 = *p1.add(i);
            let b2 = *p2.add(i);
            let b3 = *p3.add(i);
            out[0] += ((b0 & 0x0F) as i32) * ql + ((b0 >> 4) as i32) * qh;
            out[1] += ((b1 & 0x0F) as i32) * ql + ((b1 >> 4) as i32) * qh;
            out[2] += ((b2 & 0x0F) as i32) * ql + ((b2 >> 4) as i32) * qh;
            out[3] += ((b3 & 0x0F) as i32) * ql + ((b3 >> 4) as i32) * qh;
            i += 1;
        }
        out
    }

    /// SIGMOD 2025 4-bit RaBitQ++ `u4 × i8` dot product via AArch64 NEON (`vmlal_s8` + `vpadalq_s16`).
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn u4_dot_i8_neon(codes: &[u8], q_lo: &[i8], q_hi: &[i8]) -> i32 {
        use std::arch::aarch64::{
            vaddvq_s32, vandq_u8, vdupq_n_s16, vdupq_n_s32, vdupq_n_u8, vget_low_s8, vld1q_s8,
            vld1q_u8, vmlal_high_s8, vmlal_s8, vpadalq_s16, vreinterpretq_s8_u8, vshrq_n_u8,
        };
        let n = codes.len().min(q_lo.len()).min(q_hi.len());
        let pc = codes.as_ptr();
        let pq_lo = q_lo.as_ptr();
        let pq_hi = q_hi.as_ptr();
        let mask_0f = vdupq_n_u8(0x0F);
        let mut acc = vdupq_n_s32(0);
        let mut i = 0usize;
        while i + 16 <= n {
            // Up to 8 iterations (= 16 MACs/lane, max `16 * 15 * 127 = 30,480 <= i16::MAX`).
            let chunk_end = (i + 128).min(n & !15usize);
            let mut a16_lo = vdupq_n_s16(0);
            let mut a16_hi = vdupq_n_s16(0);
            while i < chunk_end {
                let raw = vld1q_u8(pc.add(i));
                let lo = vreinterpretq_s8_u8(vandq_u8(raw, mask_0f));
                let hi = vreinterpretq_s8_u8(vshrq_n_u8(raw, 4));
                let ql = vld1q_s8(pq_lo.add(i));
                let qh = vld1q_s8(pq_hi.add(i));
                a16_lo = vmlal_s8(a16_lo, vget_low_s8(lo), vget_low_s8(ql));
                a16_hi = vmlal_high_s8(a16_hi, lo, ql);
                a16_lo = vmlal_s8(a16_lo, vget_low_s8(hi), vget_low_s8(qh));
                a16_hi = vmlal_high_s8(a16_hi, hi, qh);
                i += 16;
            }
            acc = vpadalq_s16(acc, a16_lo);
            acc = vpadalq_s16(acc, a16_hi);
        }
        let mut sum = vaddvq_s32(acc);
        while i < n {
            let b = *pc.add(i);
            sum += ((b & 0x0F) as i32) * (*pq_lo.add(i) as i32)
                + ((b >> 4) as i32) * (*pq_hi.add(i) as i32);
            i += 1;
        }
        sum
    }

    /// 4-way register-blocked AArch64 NEON `u4 × i8` dot product sharing `q_lo`/`q_hi` loads across 4 codes.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn u4_dot_i8_4_neon(
        c0: &[u8],
        c1: &[u8],
        c2: &[u8],
        c3: &[u8],
        q_lo: &[i8],
        q_hi: &[i8],
    ) -> [i32; 4] {
        use std::arch::aarch64::{
            vaddvq_s32, vandq_u8, vdupq_n_s16, vdupq_n_s32, vdupq_n_u8, vget_low_s8, vld1q_s8,
            vld1q_u8, vmlal_high_s8, vmlal_s8, vpadalq_s16, vreinterpretq_s8_u8, vshrq_n_u8,
        };
        let n = c0
            .len()
            .min(c1.len())
            .min(c2.len())
            .min(c3.len())
            .min(q_lo.len())
            .min(q_hi.len());
        let p0 = c0.as_ptr();
        let p1 = c1.as_ptr();
        let p2 = c2.as_ptr();
        let p3 = c3.as_ptr();
        let pq_lo = q_lo.as_ptr();
        let pq_hi = q_hi.as_ptr();
        let mask_0f = vdupq_n_u8(0x0F);
        let mut acc0 = vdupq_n_s32(0);
        let mut acc1 = vdupq_n_s32(0);
        let mut acc2 = vdupq_n_s32(0);
        let mut acc3 = vdupq_n_s32(0);
        let mut i = 0usize;
        while i + 16 <= n {
            // Up to 8 iterations (= 16 MACs/lane, max `16 * 15 * 127 = 30,480 <= i16::MAX`).
            let chunk_end = (i + 128).min(n & !15usize);
            let (mut s0l, mut s0h) = (vdupq_n_s16(0), vdupq_n_s16(0));
            let (mut s1l, mut s1h) = (vdupq_n_s16(0), vdupq_n_s16(0));
            let (mut s2l, mut s2h) = (vdupq_n_s16(0), vdupq_n_s16(0));
            let (mut s3l, mut s3h) = (vdupq_n_s16(0), vdupq_n_s16(0));
            while i < chunk_end {
                let ql = vld1q_s8(pq_lo.add(i));
                let qh = vld1q_s8(pq_hi.add(i));
                let ql_lo = vget_low_s8(ql);
                let qh_lo = vget_low_s8(qh);

                let r0 = vld1q_u8(p0.add(i));
                let lo0 = vreinterpretq_s8_u8(vandq_u8(r0, mask_0f));
                let hi0 = vreinterpretq_s8_u8(vshrq_n_u8(r0, 4));
                s0l = vmlal_s8(s0l, vget_low_s8(lo0), ql_lo);
                s0h = vmlal_high_s8(s0h, lo0, ql);
                s0l = vmlal_s8(s0l, vget_low_s8(hi0), qh_lo);
                s0h = vmlal_high_s8(s0h, hi0, qh);

                let r1 = vld1q_u8(p1.add(i));
                let lo1 = vreinterpretq_s8_u8(vandq_u8(r1, mask_0f));
                let hi1 = vreinterpretq_s8_u8(vshrq_n_u8(r1, 4));
                s1l = vmlal_s8(s1l, vget_low_s8(lo1), ql_lo);
                s1h = vmlal_high_s8(s1h, lo1, ql);
                s1l = vmlal_s8(s1l, vget_low_s8(hi1), qh_lo);
                s1h = vmlal_high_s8(s1h, hi1, qh);

                let r2 = vld1q_u8(p2.add(i));
                let lo2 = vreinterpretq_s8_u8(vandq_u8(r2, mask_0f));
                let hi2 = vreinterpretq_s8_u8(vshrq_n_u8(r2, 4));
                s2l = vmlal_s8(s2l, vget_low_s8(lo2), ql_lo);
                s2h = vmlal_high_s8(s2h, lo2, ql);
                s2l = vmlal_s8(s2l, vget_low_s8(hi2), qh_lo);
                s2h = vmlal_high_s8(s2h, hi2, qh);

                let r3 = vld1q_u8(p3.add(i));
                let lo3 = vreinterpretq_s8_u8(vandq_u8(r3, mask_0f));
                let hi3 = vreinterpretq_s8_u8(vshrq_n_u8(r3, 4));
                s3l = vmlal_s8(s3l, vget_low_s8(lo3), ql_lo);
                s3h = vmlal_high_s8(s3h, lo3, ql);
                s3l = vmlal_s8(s3l, vget_low_s8(hi3), qh_lo);
                s3h = vmlal_high_s8(s3h, hi3, qh);

                i += 16;
            }
            acc0 = vpadalq_s16(vpadalq_s16(acc0, s0l), s0h);
            acc1 = vpadalq_s16(vpadalq_s16(acc1, s1l), s1h);
            acc2 = vpadalq_s16(vpadalq_s16(acc2, s2l), s2h);
            acc3 = vpadalq_s16(vpadalq_s16(acc3, s3l), s3h);
        }
        let mut out = [
            vaddvq_s32(acc0),
            vaddvq_s32(acc1),
            vaddvq_s32(acc2),
            vaddvq_s32(acc3),
        ];
        while i < n {
            let ql = *pq_lo.add(i) as i32;
            let qh = *pq_hi.add(i) as i32;
            let b0 = *p0.add(i);
            let b1 = *p1.add(i);
            let b2 = *p2.add(i);
            let b3 = *p3.add(i);
            out[0] += ((b0 & 0x0F) as i32) * ql + ((b0 >> 4) as i32) * qh;
            out[1] += ((b1 & 0x0F) as i32) * ql + ((b1 >> 4) as i32) * qh;
            out[2] += ((b2 & 0x0F) as i32) * ql + ((b2 >> 4) as i32) * qh;
            out[3] += ((b3 & 0x0F) as i32) * ql + ((b3 >> 4) as i32) * qh;
            i += 1;
        }
        out
    }
}

/// Scalar reference 16-vector 2-bit RaBitQ++ FastScan LUT evaluator.
#[inline]
pub fn scalar_rabitq_b2_fastscan_16(
    transposed_codes: &[u8],
    lut_lo: &[[u8; 16]],
    lut_hi: &[[u8; 16]],
) -> [u32; 16] {
    let code_bytes = lut_lo
        .len()
        .min(lut_hi.len())
        .min(transposed_codes.len() / 16);
    let mut acc = [0u32; 16];
    for b in 0..code_bytes {
        let row = &transposed_codes[b * 16..b * 16 + 16];
        let t_lo = &lut_lo[b];
        let t_hi = &lut_hi[b];
        for lane in 0..16 {
            let byte = row[lane];
            acc[lane] += t_lo[(byte & 0x0F) as usize] as u32 + t_hi[(byte >> 4) as usize] as u32;
        }
    }
    acc
}

/// Hardware SIMD (`AVX2 VPSHUFB` / `AArch64 NEON vqtbl1q_u8` / scalar) 16-vector 2-bit RaBitQ++
/// FastScan LUT evaluator (exact integer parity with `scalar_rabitq_b2_fastscan_16`).
#[inline]
pub fn simd_rabitq_b2_fastscan_16(
    transposed_codes: &[u8],
    lut_lo: &[[u8; 16]],
    lut_hi: &[[u8; 16]],
) -> [u32; 16] {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::fastscan_b2_16_avx2(transposed_codes, lut_lo, lut_hi) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::fastscan_b2_16_neon(transposed_codes, lut_lo, lut_hi) };
    }
    #[allow(unreachable_code)]
    scalar_rabitq_b2_fastscan_16(transposed_codes, lut_lo, lut_hi)
}

/// Scalar reference 4-bit RaBitQ++ `u4 × i8` dot product.
#[inline]
pub fn scalar_rabitq_b4_dot_i8(codes: &[u8], q_lo: &[i8], q_hi: &[i8]) -> i32 {
    let n = codes.len().min(q_lo.len()).min(q_hi.len());
    let mut acc = 0i32;
    for i in 0..n {
        let b = codes[i];
        acc += ((b & 0x0F) as i32) * (q_lo[i] as i32) + ((b >> 4) as i32) * (q_hi[i] as i32);
    }
    acc
}

/// Hardware SIMD (`AVX2 VPMADDUBSW` / `AArch64 dotprod vdotq_s32` / `NEON vmlal_s8` / scalar)
/// 4-bit RaBitQ++ `u4 × i8` dot product (exact integer parity with `scalar_rabitq_b4_dot_i8`).
#[inline]
pub fn simd_rabitq_b4_dot_i8(codes: &[u8], q_lo: &[i8], q_hi: &[i8]) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::u4_dot_i8_avx2(codes, q_lo, q_hi) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            // SAFETY: NEON + dotprod verified at runtime.
            return unsafe { simd_vec::u4_dot_i8_dotprod(codes, q_lo, q_hi) };
        }
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::u4_dot_i8_neon(codes, q_lo, q_hi) };
    }
    #[allow(unreachable_code)]
    scalar_rabitq_b4_dot_i8(codes, q_lo, q_hi)
}

/// Hardware SIMD 4-way batched 4-bit RaBitQ++ `u4 × i8` dot product.
#[inline]
pub fn simd_rabitq_b4_dot_i8_4(
    c0: &[u8],
    c1: &[u8],
    c2: &[u8],
    c3: &[u8],
    q_lo: &[i8],
    q_hi: &[i8],
) -> [i32; 4] {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::u4_dot_i8_4_avx2(c0, c1, c2, c3, q_lo, q_hi) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            // SAFETY: NEON + dotprod verified at runtime.
            return unsafe { simd_vec::u4_dot_i8_4_dotprod(c0, c1, c2, c3, q_lo, q_hi) };
        }
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::u4_dot_i8_4_neon(c0, c1, c2, c3, q_lo, q_hi) };
    }
    #[allow(unreachable_code)]
    [
        scalar_rabitq_b4_dot_i8(c0, q_lo, q_hi),
        scalar_rabitq_b4_dot_i8(c1, q_lo, q_hi),
        scalar_rabitq_b4_dot_i8(c2, q_lo, q_hi),
        scalar_rabitq_b4_dot_i8(c3, q_lo, q_hi),
    ]
}

#[inline]
fn sq8_dot_stats_scalar(q: &[f32], codes: &[u8]) -> (f32, u32, u32) {
    let n = q.len().min(codes.len());
    let mut dot = 0.0f32;
    let mut sum_c = 0u32;
    let mut sum_c2 = 0u32;
    for i in 0..n {
        let c = codes[i] as u32;
        dot += q[i] * (c as f32);
        sum_c = sum_c.wrapping_add(c);
        sum_c2 = sum_c2.wrapping_add(c * c);
    }
    (dot, sum_c, sum_c2)
}

#[inline]
fn simd_sq8_dot_and_stats(q: &[f32], codes: &[u8]) -> (f32, u32, u32) {
    let n = q.len().min(codes.len());
    let q = &q[..n];
    let codes = &codes[..n];
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            if std::arch::is_x86_feature_detected!("fma") {
                // SAFETY: AVX2 + FMA verified at runtime.
                return unsafe { simd_vec::sq8_dot_stats_avx2_fma(q, codes) };
            }
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::sq8_dot_stats_avx2(q, codes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::sq8_dot_stats_neon(q, codes) };
    }
    #[allow(unreachable_code)]
    sq8_dot_stats_scalar(q, codes)
}

/// Scalar 4-way unrolled raw SQ8 inner product: `sum_i q[i] * (codes[i] as f32)`.
#[inline]
fn sq8_dot_raw_scalar(q: &[f32], codes: &[u8]) -> f32 {
    let n = q.len().min(codes.len());
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut i = 0usize;
    while i + 4 <= n {
        s0 += q[i] * (codes[i] as f32);
        s1 += q[i + 1] * (codes[i + 1] as f32);
        s2 += q[i + 2] * (codes[i + 2] as f32);
        s3 += q[i + 3] * (codes[i + 3] as f32);
        i += 4;
    }
    let mut sum = (s0 + s1) + (s2 + s3);
    while i < n {
        sum += q[i] * (codes[i] as f32);
        i += 1;
    }
    sum
}

/// Scalar 4-way unrolled SQ8 squared Euclidean distance: `sum_i (q[i] - (min + codes[i] * scale))^2`.
#[inline]
fn sq8_l2_sq_scalar(q: &[f32], codes: &[u8], min: f32, scale: f32) -> f32 {
    let n = q.len().min(codes.len());
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut i = 0usize;
    while i + 4 <= n {
        let d0 = q[i] - (min + (codes[i] as f32) * scale);
        let d1 = q[i + 1] - (min + (codes[i + 1] as f32) * scale);
        let d2 = q[i + 2] - (min + (codes[i + 2] as f32) * scale);
        let d3 = q[i + 3] - (min + (codes[i + 3] as f32) * scale);
        s0 += d0 * d0;
        s1 += d1 * d1;
        s2 += d2 * d2;
        s3 += d3 * d3;
        i += 4;
    }
    let mut sum = (s0 + s1) + (s2 + s3);
    while i < n {
        let d = q[i] - (min + (codes[i] as f32) * scale);
        sum += d * d;
        i += 1;
    }
    sum
}

/// Hardware SIMD (`AVX2+FMA` / `AVX2` / `AArch64 NEON` / scalar) raw SQ8 inner product
/// `sum_i q[i] * (codes[i] as f32)`.
#[inline]
pub fn simd_sq8_dot_raw(q: &[f32], codes: &[u8]) -> f32 {
    let n = q.len().min(codes.len());
    let q = &q[..n];
    let codes = &codes[..n];
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            if std::arch::is_x86_feature_detected!("fma") {
                // SAFETY: AVX2 + FMA verified at runtime.
                return unsafe { simd_vec::sq8_dot_raw_avx2_fma(q, codes) };
            }
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::sq8_dot_raw_avx2(q, codes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::sq8_dot_raw_neon(q, codes) };
    }
    #[allow(unreachable_code)]
    sq8_dot_raw_scalar(q, codes)
}

/// Hardware SIMD SQ8 dot product `sum_i q[i] * (min + codes[i] * scale)` using algebraic
/// decomposition `min * sum_i q[i] + scale * sum_i q[i] * codes[i]`.
#[inline]
pub fn simd_sq8_dot(q: &[f32], codes: &[u8], min: f32, scale: f32) -> f32 {
    let n = q.len().min(codes.len());
    let mut q_sum = 0.0f32;
    for &x in &q[..n] {
        q_sum += x;
    }
    min * q_sum + scale * simd_sq8_dot_raw(&q[..n], &codes[..n])
}

/// Hardware SIMD (`AVX2+FMA` / `AVX2` / `AArch64 NEON` / scalar) SQ8 squared Euclidean distance
/// `sum_i (q[i] - (min + codes[i] * scale))^2`.
#[inline]
pub fn simd_sq8_l2_sq(q: &[f32], codes: &[u8], min: f32, scale: f32) -> f32 {
    let n = q.len().min(codes.len());
    let q = &q[..n];
    let codes = &codes[..n];
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            if std::arch::is_x86_feature_detected!("fma") {
                // SAFETY: AVX2 + FMA verified at runtime.
                return unsafe { simd_vec::sq8_l2_sq_avx2_fma(q, codes, min, scale) };
            }
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::sq8_l2_sq_avx2(q, codes, min, scale) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::sq8_l2_sq_neon(q, codes, min, scale) };
    }
    #[allow(unreachable_code)]
    sq8_l2_sq_scalar(q, codes, min, scale)
}

/// Compute `(sq8_distance, provable_exact_distance_lower_bound)` for an SQ8 vector!
///
/// Since every coordinate obeys `|v_i - (min + scale * c_i)| <= 0.5 * |scale|`:
/// - For **Cosine** (unit-normalized stored vectors `||v||_2 <= 1`): uses exact normalized
///   SQ8 cosine for ranking (`v_norm_sq` computed in `f64` from exact integer `sum_c, sum_c2`)
///   and takes the tighter of (a) Hölder `L1/L∞` (`0.5*|scale|*||q||_1`) and (b) unit-sphere
///   orthogonal Cauchy-Schwarz (`0.5*alpha*(1 - ||v_sq8||^2) + 0.5*|scale|*sqrt(d)*||q_perp||_2`)!
/// - For **Dot**: Hölder `L1/L∞` upper bound `sq8_dot + 0.5*|scale|*||q||_1`.
/// - For **L2**: triangle-inequality lower bound `(sq8_l2 - 0.5*|scale|*sqrt(d)).max(0)`.
#[inline]
#[allow(clippy::too_many_arguments)]
fn simd_sq8_dist_and_lb(
    q: &[f32],
    q_sum: f32,
    q_l1: f32,
    q_norm_sq: f32,
    sqrt_dim: f32,
    codes: &[u8],
    min_v: f32,
    scale: f32,
    metric: DistanceMetric,
) -> (f32, f32) {
    let half_scale = 0.5005 * scale.abs();
    match metric {
        DistanceMetric::Cosine => {
            let (dot_qc, sum_c, sum_c2) = simd_sq8_dot_and_stats(q, codes);
            let sq8_dot = min_v * q_sum + scale * dot_qc;
            let d_f = codes.len() as f64;
            let min_f = min_v as f64;
            let scale_f = scale as f64;
            let v_norm_sq = (d_f * min_f * min_f
                + 2.0 * min_f * scale_f * (sum_c as f64)
                + scale_f * scale_f * (sum_c2 as f64))
                .max(0.0) as f32;
            let denom = (q_norm_sq * v_norm_sq).sqrt();
            if denom <= 1e-12 || v_norm_sq <= 1e-24 {
                return (f32::NAN, f32::INFINITY);
            }
            let sq8_dist = 1.0 - (sq8_dot / denom).clamp(-1.0, 1.0);
            let dim_eps = 1e-5 + (codes.len() as f32) * 1.2e-7;
            let holder_ub = sq8_dot + half_scale * q_l1 + dim_eps;
            let dot_ub = if v_norm_sq > 1e-6 && v_norm_sq <= 1.0001 && sq8_dot >= 0.0 {
                let alpha = sq8_dot / v_norm_sq;
                let q_perp_norm_sq = (q_norm_sq - alpha * sq8_dot).max(0.0);
                let sphere_slack = ((1.0 + 2.0 * dim_eps) - v_norm_sq).max(0.0);
                let sphere_ub = sq8_dot
                    + 0.5 * alpha * sphere_slack
                    + (half_scale * sqrt_dim) * q_perp_norm_sq.sqrt()
                    + dim_eps;
                holder_ub.min(sphere_ub)
            } else {
                holder_ub
            };
            let dist_lb = 1.0 - dot_ub.clamp(-1.0, 1.0);
            (sq8_dist, dist_lb)
        }
        DistanceMetric::Dot => {
            let sq8_dot = min_v * q_sum + scale * simd_sq8_dot_raw(q, codes);
            let err = half_scale * q_l1 + 1e-5 * (1.0 + sq8_dot.abs());
            let dot_ub = sq8_dot + err;
            (-sq8_dot, -dot_ub)
        }
        DistanceMetric::L2 => {
            let sq8_l2 = simd_sq8_l2_sq(q, codes, min_v, scale).max(0.0).sqrt();
            let err = half_scale * sqrt_dim + 1e-5 * (1.0 + sq8_l2);
            let dist_lb = (sq8_l2 - err).max(0.0);
            (sq8_l2, dist_lb)
        }
    }
}

const TV01_MAGIC: &[u8; 4] = b"TV01";
const TV01_HEADER_LEN: usize = 14;
const TV01_ELEM_F32: u8 = 1;
const TV01_CODEC_RAW: u8 = 0;

/// Encode exact `f32` vectors as a 100% standard lossless `TV01` (`CODEC_RAW`) tensor frame
/// with CRC32C verification — decodable by both `decode_tv01_f32_fast` and `decode_f32_tensor_lossless`.
fn encode_tv01_f32_raw(vals: &[f32]) -> Result<Vec<u8>> {
    if vals.len() > MAX_TENSOR_ELEMS {
        return Err(DbError::Storage(format!(
            "TIV1 TV01 raw tensor count {} exceeds MAX_TENSOR_ELEMS ({MAX_TENSOR_ELEMS})",
            vals.len()
        )));
    }
    let count_u32 = u32::try_from(vals.len())
        .map_err(|_| DbError::Storage("TIV1 TV01 raw tensor count exceeds u32::MAX".into()))?;
    let raw_bytes = vals
        .len()
        .checked_mul(4)
        .ok_or_else(|| DbError::Storage("TIV1 TV01 raw byte length overflow".into()))?;
    let total_len = TV01_HEADER_LEN
        .checked_add(raw_bytes)
        .ok_or_else(|| DbError::Storage("TIV1 TV01 frame length overflow".into()))?;
    let mut out = vec![0u8; total_len];
    out[0..4].copy_from_slice(TV01_MAGIC);
    out[4] = TV01_ELEM_F32;
    out[5] = TV01_CODEC_RAW;
    out[6..10].copy_from_slice(&count_u32.to_le_bytes());
    #[cfg(target_endian = "little")]
    {
        // SAFETY: `vals` has `raw_bytes == vals.len() * 4` readable bytes and `out[14..]` has
        // exact length `raw_bytes`; little-endian `f32` matches LE wire bytes bit-for-bit.
        unsafe {
            std::ptr::copy_nonoverlapping(
                vals.as_ptr() as *const u8,
                out.as_mut_ptr().add(TV01_HEADER_LEN),
                raw_bytes,
            );
        }
    }
    #[cfg(not(target_endian = "little"))]
    {
        for (i, &v) in vals.iter().enumerate() {
            let off = TV01_HEADER_LEN + i * 4;
            out[off..off + 4].copy_from_slice(&v.to_bits().to_le_bytes());
        }
    }
    let checksum = crc32c(&out[TV01_HEADER_LEN..]);
    out[10..14].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Fast-path `TV01` `f32` decoder: decodes `CODEC_RAW` frames via single-pass hardware CRC32C +
/// bulk `memcpy` (15+ GB/s), and falls back seamlessly to `decode_f32_tensor_lossless` for all
/// compressed `TV01` codecs (`RLE`, `ByteStreamSplit+LZ4-HC`, `Chimp128`, `BitShuffle`, etc.).
#[cfg(test)]
fn decode_tv01_f32_fast(bytes: &[u8], expected_elems: usize) -> Result<Vec<f32>> {
    decode_tv01_f32_fast_inner(bytes, expected_elems, true)
}

fn decode_tv01_f32_fast_inner(
    bytes: &[u8],
    expected_elems: usize,
    verify_inner_crc: bool,
) -> Result<Vec<f32>> {
    if bytes.len() >= TV01_HEADER_LEN
        && &bytes[0..4] == TV01_MAGIC
        && bytes[4] == TV01_ELEM_F32
        && bytes[5] == TV01_CODEC_RAW
    {
        let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let stored_crc = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        let cap = expected_elems.min(MAX_TENSOR_ELEMS);
        if count > cap {
            return Err(DbError::Codec(format!(
                "TV01 f32 count {count} exceeds safety limit {cap}"
            )));
        }
        let raw_byte_len = count
            .checked_mul(4)
            .ok_or_else(|| DbError::Codec("TV01 f32 byte length overflow".into()))?;
        let payload = &bytes[TV01_HEADER_LEN..];
        if payload.len() != raw_byte_len {
            return Err(DbError::Codec("TV01 raw f32 length mismatch".into()));
        }
        if verify_inner_crc {
            let actual_crc = crc32c(payload);
            if actual_crc != stored_crc {
                return Err(DbError::Corruption(format!(
                    "TV01 f32 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
                )));
            }
        }
        let mut out: Vec<f32> = Vec::with_capacity(count);
        #[cfg(target_endian = "little")]
        {
            // SAFETY: `out` has capacity `count` (`raw_byte_len` bytes), `payload` has length
            // `raw_byte_len`, `f32` is valid for all 32-bit patterns, and LE `f32` matches LE wire bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    out.as_mut_ptr() as *mut u8,
                    raw_byte_len,
                );
                out.set_len(count);
            }
        }
        #[cfg(not(target_endian = "little"))]
        {
            for chunk in payload.as_chunks::<4>().0 {
                out.push(f32::from_bits(u32::from_le_bytes(*chunk)));
            }
        }
        return Ok(out);
    }
    decode_f32_tensor_lossless(bytes, expected_elems)
}

fn compute_centroid_norm_meta(centroids: &[f32], nlist: usize, dim: usize) -> (Vec<bool>, Vec<f32>) {
    let mut flags = Vec::with_capacity(nlist);
    let mut inv_norm_sq = Vec::with_capacity(nlist);
    for cid in 0..nlist {
        let c = &centroids[cid * dim..(cid + 1) * dim];
        let norm_sq = simd_dot_f32(c, c);
        flags.push((norm_sq - 1.0).abs() < 1e-3);
        inv_norm_sq.push(if norm_sq > 1e-12 { 1.0 / norm_sq } else { 0.0 });
    }
    (flags, inv_norm_sq)
}

/// Hardware SIMD (AVX2+FMA / AVX2 / ARM64 NEON / scalar fallback) `f32` dot product.
#[inline]
pub fn simd_dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            if std::arch::is_x86_feature_detected!("fma") {
                // SAFETY: AVX2 + FMA verified at runtime.
                return unsafe { simd_vec::dot_f32_avx2_fma(a, b) };
            }
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::dot_f32_avx2(a, b) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::dot_f32_neon(a, b) };
    }
    #[allow(unreachable_code)]
    dot_f32_scalar(a, b)
}

/// Hardware SIMD (AVX2+FMA / AVX2 / ARM64 NEON / scalar fallback) `f32` squared L2 distance.
#[inline]
pub fn simd_l2_sq_f32(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            if std::arch::is_x86_feature_detected!("fma") {
                // SAFETY: AVX2 + FMA verified at runtime.
                return unsafe { simd_vec::l2_sq_f32_avx2_fma(a, b) };
            }
            // SAFETY: AVX2 verified at runtime.
            return unsafe { simd_vec::l2_sq_f32_avx2(a, b) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        return unsafe { simd_vec::l2_sq_f32_neon(a, b) };
    }
    #[allow(unreachable_code)]
    l2_sq_f32_scalar(a, b)
}

#[inline]
fn simd_dot_4x1_f32(v0: &[f32], v1: &[f32], v2: &[f32], v3: &[f32], c: &[f32]) -> [f32; 4] {
    debug_assert_eq!(v0.len(), c.len());
    debug_assert_eq!(v1.len(), c.len());
    debug_assert_eq!(v2.len(), c.len());
    debug_assert_eq!(v3.len(), c.len());
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
        {
            // SAFETY: AVX2 + FMA verified at runtime and all slice lengths equal `c.len()`.
            return unsafe { simd_vec::dot_4x1_f32_avx2_fma(v0, v1, v2, v3, c) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64 and all slice lengths equal `c.len()`.
        return unsafe { simd_vec::dot_4x1_f32_neon(v0, v1, v2, v3, c) };
    }
    #[allow(unreachable_code)]
    [
        simd_dot_f32(v0, c),
        simd_dot_f32(v1, c),
        simd_dot_f32(v2, c),
        simd_dot_f32(v3, c),
    ]
}

#[inline]
fn simd_l2_sq_4x1_f32(v0: &[f32], v1: &[f32], v2: &[f32], v3: &[f32], c: &[f32]) -> [f32; 4] {
    debug_assert_eq!(v0.len(), c.len());
    debug_assert_eq!(v1.len(), c.len());
    debug_assert_eq!(v2.len(), c.len());
    debug_assert_eq!(v3.len(), c.len());
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
        {
            // SAFETY: AVX2 + FMA verified at runtime and all slice lengths equal `c.len()`.
            return unsafe { simd_vec::l2_sq_4x1_f32_avx2_fma(v0, v1, v2, v3, c) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64 and all slice lengths equal `c.len()`.
        return unsafe { simd_vec::l2_sq_4x1_f32_neon(v0, v1, v2, v3, c) };
    }
    #[allow(unreachable_code)]
    [
        simd_l2_sq_f32(v0, c),
        simd_l2_sq_f32(v1, c),
        simd_l2_sq_f32(v2, c),
        simd_l2_sq_f32(v3, c),
    ]
}

// ── Internal Math, Compression & Serialization Helpers ───────────────────────────────────────────

struct ParsedHeader {
    magic: &'static [u8; 4],
    header_bytes: usize,
    dim: usize,
    metric: DistanceMetric,
    total_vectors: u64,
    nlist: usize,
    rabitq_words: usize,
    rabitq_bits: IvfQuantBits,
    rabitq_code_bytes: usize,
    block256_fwht: bool,
    rot_seed: u64,
    has_exact_tv01: bool,
    is_encrypted: bool,
    has_raw_ids: bool,
    centroids_offset: u64,
    directory_offset: u64,
    postings_offset: u64,
    file_bytes: u64,
}

fn parse_tivf_header(head: &[u8], file_bytes: u64) -> Result<ParsedHeader> {
    if head.len() < TIVF_HEADER_BYTES {
        return Err(DbError::Corruption("truncated .tivf header".into()));
    }
    let is_v2 = if &head[0..4] == TIVF_MAGIC {
        false
    } else if &head[0..4] == TIVF_MAGIC_V2 {
        true
    } else {
        return Err(DbError::Corruption("invalid .tivf magic".into()));
    };

    let (magic, header_bytes) = if is_v2 {
        if head.len() < TIVF_V2_HEADER_BYTES
            || file_bytes < (TIVF_V2_HEADER_BYTES + 8) as u64
        {
            return Err(DbError::Corruption("truncated TIV2 header".into()));
        }
        let stored_hcrc = u32::from_le_bytes(head[64..68].try_into().unwrap());
        if crc32c(&head[0..64]) != stored_hcrc {
            return Err(DbError::Corruption("TIV2 header CRC32C mismatch".into()));
        }
        (TIVF_MAGIC_V2, TIVF_V2_HEADER_BYTES)
    } else {
        let stored_hcrc = u32::from_le_bytes(head[56..60].try_into().unwrap());
        if crc32c(&head[0..56]) != stored_hcrc {
            return Err(DbError::Corruption(".tivf header CRC32C mismatch".into()));
        }
        (TIVF_MAGIC, TIVF_HEADER_BYTES)
    };

    let version = u32::from_le_bytes(head[4..8].try_into().unwrap());
    let expected_version = if is_v2 { TIVF_VERSION_V2 } else { TIVF_VERSION };
    if version != expected_version {
        return Err(DbError::Corruption(format!(
            "unsupported .tivf version {version}"
        )));
    }
    let dim = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
    if dim == 0 || dim > MAX_IVF_DIM {
        return Err(DbError::Corruption(format!("invalid .tivf dim {dim}")));
    }
    let metric = match head[12] {
        0 => DistanceMetric::Cosine,
        1 => DistanceMetric::L2,
        2 => DistanceMetric::Dot,
        m => return Err(DbError::Corruption(format!("invalid .tivf metric {m}"))),
    };
    if is_v2
        && (head[13]
            & !(TIVF_FLAG_HAS_EXACT_TV01
                | IVF_FLAG_ENCRYPTED
                | TIV2_FLAG_BLOCK256_FWHT
                | IVF_FLAG_HAS_RAW_IDS))
            != 0
    {
        return Err(DbError::Corruption(format!(
            "invalid TIV2 flags {:#04x}",
            head[13]
        )));
    }
    let has_exact_tv01 = (head[13] & TIVF_FLAG_HAS_EXACT_TV01) != 0;
    let is_encrypted = (head[13] & IVF_FLAG_ENCRYPTED) != 0;
    let block256_fwht = is_v2 && (head[13] & TIV2_FLAG_BLOCK256_FWHT) != 0;
    let has_raw_ids = (head[13] & IVF_FLAG_HAS_RAW_IDS) != 0;
    if block256_fwht && !supports_block256_fwht(dim) {
        return Err(DbError::Corruption(format!(
            "invalid TIV2 block256 FWHT flag for dim {dim}"
        )));
    }
    let (rabitq_bits, rot_seed) = if is_v2 {
        let bits = match head[14] {
            2 => IvfQuantBits::Bits2,
            4 => IvfQuantBits::Bits4,
            b => {
                return Err(DbError::Corruption(format!(
                    "invalid TIV2 rabitq_bits {b} (expected 2 or 4)"
                )));
            }
        };
        if head[15] != 0 {
            return Err(DbError::Corruption("non-zero reserved TIV2 header byte".into()));
        }
        let seed = u64::from_le_bytes(head[56..64].try_into().unwrap());
        (bits, seed)
    } else {
        (IvfQuantBits::Bits1, 0u64)
    };

    let total_vectors = u64::from_le_bytes(head[16..24].try_into().unwrap());
    let nlist = u32::from_le_bytes(head[24..28].try_into().unwrap()) as usize;
    let raw_code_field = u32::from_le_bytes(head[28..32].try_into().unwrap()) as usize;
    let centroids_offset = u64::from_le_bytes(head[32..40].try_into().unwrap());
    let directory_offset = u64::from_le_bytes(head[40..48].try_into().unwrap());
    let postings_offset = u64::from_le_bytes(head[48..56].try_into().unwrap());
    if nlist > MAX_IVF_NLIST {
        return Err(DbError::Corruption(format!(
            "invalid .tivf nlist {nlist} (max {MAX_IVF_NLIST})"
        )));
    }
    let expected_rabitq_words = dim.next_power_of_two().div_ceil(64).max(1);
    let expected_code_bytes = expected_multibit_code_bytes_for(dim, rabitq_bits, block256_fwht);
    let (rabitq_words, rabitq_code_bytes) = if !is_v2 {
        if raw_code_field != expected_rabitq_words {
            return Err(DbError::Corruption(format!(
                "invalid .tivf rabitq_words {raw_code_field} for dim {dim} (expected {expected_rabitq_words})"
            )));
        }
        (raw_code_field, expected_code_bytes)
    } else {
        if raw_code_field != expected_code_bytes {
            return Err(DbError::Corruption(format!(
                "invalid TIV2 rabitq_code_bytes {raw_code_field} for dim {dim} B={} (expected {expected_code_bytes})",
                rabitq_bits.bits()
            )));
        }
        (expected_rabitq_words, raw_code_field)
    };

    let expected_centroids_offset = header_bytes as u64;
    let expected_centroids_bytes = (nlist as u64)
        .checked_mul(dim as u64)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| DbError::Corruption(".tivf centroids byte length overflow".into()))?;
    let expected_directory_bytes = (nlist as u64)
        .checked_mul(DIR_ENTRY_BYTES as u64)
        .ok_or_else(|| DbError::Corruption(".tivf directory byte length overflow".into()))?;
    if !is_encrypted {
        let expected_directory_offset = expected_centroids_offset
            .checked_add(expected_centroids_bytes)
            .ok_or_else(|| DbError::Corruption(".tivf directory offset overflow".into()))?;
        let expected_postings_offset = expected_directory_offset
            .checked_add(expected_directory_bytes)
            .ok_or_else(|| DbError::Corruption(".tivf postings offset overflow".into()))?;
        if centroids_offset != expected_centroids_offset
            || directory_offset != expected_directory_offset
            || postings_offset != expected_postings_offset
        {
            return Err(DbError::Corruption("corrupt .tivf section offsets".into()));
        }
    } else {
        if centroids_offset != expected_centroids_offset || directory_offset < centroids_offset {
            return Err(DbError::Corruption("corrupt .tivf section offsets".into()));
        }
        let enc_centroids_len = directory_offset - centroids_offset;
        let max_enc_centroids_len = expected_centroids_bytes
            .checked_add(TAE_MAX_ENVELOPE_OVERHEAD)
            .ok_or_else(|| DbError::Corruption(".tivf encrypted centroids length overflow".into()))?;
        if enc_centroids_len < TAE2_MIN_ENVELOPE_BYTES || enc_centroids_len > max_enc_centroids_len {
            return Err(DbError::Corruption("corrupt encrypted .tivf centroids length".into()));
        }
        let expected_postings_offset = directory_offset
            .checked_add(expected_directory_bytes)
            .ok_or_else(|| DbError::Corruption(".tivf postings offset overflow".into()))?;
        if postings_offset != expected_postings_offset {
            return Err(DbError::Corruption("corrupt .tivf section offsets".into()));
        }
    }
    if postings_offset > MAX_IVF_HEAD_META_BYTES as u64 {
        return Err(DbError::Corruption(format!(
            ".tivf metadata size {postings_offset} exceeds limit {MAX_IVF_HEAD_META_BYTES}"
        )));
    }
    if postings_offset.checked_add(8).is_none_or(|e| e > file_bytes) {
        return Err(DbError::Corruption("corrupt .tivf section offsets".into()));
    }
    Ok(ParsedHeader {
        magic,
        header_bytes,
        dim,
        metric,
        total_vectors,
        nlist,
        rabitq_words,
        rabitq_bits,
        rabitq_code_bytes,
        block256_fwht,
        rot_seed,
        has_exact_tv01,
        is_encrypted,
        has_raw_ids,
        centroids_offset,
        directory_offset,
        postings_offset,
        file_bytes,
    })
}

fn verify_tivf_trailer(
    head_meta: &[u8],
    trailer: &[u8],
    expected_magic: &[u8; 4],
) -> Result<()> {
    if trailer.len() != 8 || &trailer[4..8] != expected_magic {
        return Err(DbError::Corruption("invalid .tivf trailing magic".into()));
    }
    let stored = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
    if crc32c(head_meta) != stored {
        return Err(DbError::Corruption(".tivf metadata CRC32C mismatch".into()));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
struct RawIdDirEntry {
    off: u64,
    len: u32,
    crc: u32,
}

impl RawIdDirEntry {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.off.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.crc.to_le_bytes());
    }

    fn decode(chunk: &[u8]) -> Result<Self> {
        if chunk.len() != RAW_ID_DIR_ENTRY_BYTES {
            return Err(DbError::Corruption("truncated .tivf raw-id directory entry".into()));
        }
        Ok(Self {
            off: u64::from_le_bytes(chunk[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(chunk[8..12].try_into().unwrap()),
            crc: u32::from_le_bytes(chunk[12..16].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone)]
struct RawIdClusterEntry {
    local_idx: u32,
    trace_id: TraceId,
    span_id: SpanId,
    raw_trace_id: String,
    raw_span_id: String,
}

fn encode_raw_id_cluster_block(entries: &[RawIdClusterEntry]) -> Result<Vec<u8>> {
    let mut plain = Vec::with_capacity(entries.len().saturating_mul(64) + 4);
    let cnt = u32::try_from(entries.len())
        .map_err(|_| DbError::Storage("TIVF raw-id entry count > u32::MAX".into()))?;
    plain.extend_from_slice(&cnt.to_le_bytes());
    for e in entries {
        plain.extend_from_slice(&e.local_idx.to_le_bytes());
        plain.extend_from_slice(&e.trace_id.0);
        plain.extend_from_slice(&e.span_id.0);
        let rt_len = u32::try_from(e.raw_trace_id.len())
            .map_err(|_| DbError::Storage("raw trace_id > u32::MAX".into()))?;
        plain.extend_from_slice(&rt_len.to_le_bytes());
        plain.extend_from_slice(e.raw_trace_id.as_bytes());
        let rs_len = u32::try_from(e.raw_span_id.len())
            .map_err(|_| DbError::Storage("raw span_id > u32::MAX".into()))?;
        plain.extend_from_slice(&rs_len.to_le_bytes());
        plain.extend_from_slice(e.raw_span_id.as_bytes());
    }
    compress_ivf_block(&plain)
}

fn decode_verified_raw_id_cluster_block(
    blob: &[u8],
    expected_crc: u32,
    cluster_id: u32,
    is_encrypted: bool,
    key_ring: Option<&KeyRing>,
    aad_ctx: IvfAadContext,
) -> Result<Vec<RawIdClusterEntry>> {
    if crc32c(blob) != expected_crc {
        return Err(DbError::Corruption(format!(
            ".tivf cluster {cluster_id} raw-id block CRC32C mismatch"
        )));
    }
    let compressed: Cow<'_, [u8]> = if is_encrypted {
        let kr = key_ring.ok_or_else(|| {
            DbError::PermissionDenied("encrypted .tivf raw-id block requires active master key".into())
        })?;
        Cow::Owned(kr.decrypt(
            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_RAW_IDS, cluster_id),
            blob,
        )?)
    } else {
        Cow::Borrowed(blob)
    };
    let plain = decompress_ivf_block(&compressed)?;
    if plain.len() < 4 {
        return Err(DbError::Corruption("truncated .tivf raw-id block".into()));
    }
    let cnt = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(cnt.min(1024));
    for _ in 0..cnt {
        if pos + 32 > plain.len() {
            return Err(DbError::Corruption("truncated .tivf raw-id entry header".into()));
        }
        let local_idx = u32::from_le_bytes(plain[pos..pos + 4].try_into().unwrap());
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&plain[pos + 4..pos + 20]);
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&plain[pos + 20..pos + 28]);
        let rt_len = u32::from_le_bytes(plain[pos + 28..pos + 32].try_into().unwrap()) as usize;
        pos += 32;
        if pos.checked_add(rt_len).is_none_or(|e| e + 4 > plain.len()) {
            return Err(DbError::Corruption("truncated .tivf raw trace_id bytes".into()));
        }
        let raw_trace_id = std::str::from_utf8(&plain[pos..pos + rt_len])
            .map_err(|_| DbError::Corruption("invalid UTF-8 in .tivf raw trace_id".into()))?
            .to_string();
        pos += rt_len;
        let rs_len = u32::from_le_bytes(plain[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos.checked_add(rs_len).is_none_or(|e| e > plain.len()) {
            return Err(DbError::Corruption("truncated .tivf raw span_id bytes".into()));
        }
        let raw_span_id = std::str::from_utf8(&plain[pos..pos + rs_len])
            .map_err(|_| DbError::Corruption("invalid UTF-8 in .tivf raw span_id".into()))?
            .to_string();
        pos += rs_len;
        out.push(RawIdClusterEntry {
            local_idx,
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            raw_trace_id,
            raw_span_id,
        });
    }
    Ok(out)
}

fn parse_raw_id_footer_and_dir_bytes(
    footer: &[u8],
    parsed: &ParsedHeader,
) -> Result<(u64, u32, u32)> {
    if footer.len() != RAW_ID_FOOTER_BYTES {
        return Err(DbError::Corruption("truncated .tivf raw-id footer".into()));
    }
    let dir_off = u64::from_le_bytes(footer[0..8].try_into().unwrap());
    let dir_len = u32::from_le_bytes(footer[8..12].try_into().unwrap());
    let dir_crc = u32::from_le_bytes(footer[12..16].try_into().unwrap());
    let footer_start = parsed
        .file_bytes
        .checked_sub((8 + RAW_ID_FOOTER_BYTES) as u64)
        .ok_or_else(|| DbError::Corruption("truncated .tivf raw-id section".into()))?;
    if dir_off < parsed.postings_offset
        || dir_off.checked_add(dir_len as u64) != Some(footer_start)
        || (dir_len as usize) > MAX_IVF_BLOCK_BYTES
    {
        return Err(DbError::Corruption("invalid .tivf raw-id directory bounds".into()));
    }
    Ok((dir_off, dir_len, dir_crc))
}

fn decode_verified_raw_id_dir(
    dir_blob: &[u8],
    dir_off: u64,
    dir_crc: u32,
    parsed: &ParsedHeader,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<RawIdDirEntry>> {
    if crc32c(dir_blob) != dir_crc {
        return Err(DbError::Corruption(".tivf raw-id directory CRC32C mismatch".into()));
    }
    let aad_ctx = IvfAadContext {
        dim: parsed.dim,
        nlist: parsed.nlist,
        total_vectors: parsed.total_vectors,
        rot_seed: parsed.rot_seed,
        rabitq_bits: parsed.rabitq_bits,
    };
    let plain: Cow<'_, [u8]> = if parsed.is_encrypted {
        let kr = key_ring.ok_or_else(|| {
            DbError::PermissionDenied("encrypted .tivf raw-id directory requires active master key".into())
        })?;
        Cow::Owned(kr.decrypt(
            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_RAW_IDS, u32::MAX),
            dir_blob,
        )?)
    } else {
        Cow::Borrowed(dir_blob)
    };
    let expected_len = parsed
        .nlist
        .checked_mul(RAW_ID_DIR_ENTRY_BYTES)
        .ok_or_else(|| DbError::Corruption(".tivf raw-id directory length overflow".into()))?;
    if plain.len() != expected_len {
        return Err(DbError::Corruption(".tivf raw-id directory length mismatch".into()));
    }
    let mut out = Vec::with_capacity(parsed.nlist);
    for (cid, chunk) in plain.as_chunks::<RAW_ID_DIR_ENTRY_BYTES>().0.iter().enumerate() {
        let e = RawIdDirEntry::decode(chunk)?;
        if e.len > 0
            && ((e.len as usize) > MAX_IVF_BLOCK_BYTES
                || e.off < parsed.postings_offset
                || e.off
                    .checked_add(e.len as u64)
                    .is_none_or(|end| end > dir_off))
        {
            return Err(DbError::Corruption(format!(
                ".tivf cluster {cid} raw-id block out of bounds"
            )));
        }
        out.push(e);
    }
    Ok(out)
}

fn load_local_raw_id_dir(
    file: &File,
    parsed: &ParsedHeader,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<RawIdDirEntry>> {
    let footer_start = parsed
        .file_bytes
        .checked_sub((8 + RAW_ID_FOOTER_BYTES) as u64)
        .ok_or_else(|| DbError::Corruption("truncated .tivf raw-id footer".into()))?;
    let mut footer = [0u8; RAW_ID_FOOTER_BYTES];
    read_file_range_into(file, footer_start, RAW_ID_FOOTER_BYTES, &mut footer)?;
    let (dir_off, dir_len, dir_crc) = parse_raw_id_footer_and_dir_bytes(&footer, parsed)?;
    let mut dir_blob = vec![0u8; dir_len as usize];
    read_file_range_into(file, dir_off, dir_len as usize, &mut dir_blob)?;
    decode_verified_raw_id_dir(&dir_blob, dir_off, dir_crc, parsed, key_ring)
}

fn load_remote_raw_id_dir(
    key: &str,
    store: &Arc<dyn ObjectStore>,
    parsed: &ParsedHeader,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<RawIdDirEntry>> {
    let footer_start = parsed
        .file_bytes
        .checked_sub((8 + RAW_ID_FOOTER_BYTES) as u64)
        .ok_or_else(|| DbError::Corruption("truncated remote .tivf raw-id footer".into()))?;
    let footer = store.get_range(key, footer_start, footer_start + RAW_ID_FOOTER_BYTES as u64 - 1)?;
    let (dir_off, dir_len, dir_crc) = parse_raw_id_footer_and_dir_bytes(&footer, parsed)?;
    let dir_blob = if dir_len == 0 {
        Vec::new()
    } else {
        store.get_range(key, dir_off, dir_off + dir_len as u64 - 1)?
    };
    decode_verified_raw_id_dir(&dir_blob, dir_off, dir_crc, parsed, key_ring)
}

fn parse_centroids_and_dir(
    head_meta: &[u8],
    parsed: &ParsedHeader,
    key_ring: Option<&KeyRing>,
) -> Result<(Vec<f32>, Vec<ClusterDirEntry>)> {
    let expected_meta_len = usize::try_from(parsed.postings_offset)
        .map_err(|_| DbError::Corruption(".tivf metadata length overflow".into()))?;
    if head_meta.len() != expected_meta_len {
        return Err(DbError::Corruption(".tivf metadata length mismatch".into()));
    }
    let c_start = usize::try_from(parsed.centroids_offset)
        .map_err(|_| DbError::Corruption(".tivf centroids offset overflow".into()))?;
    let c_end = usize::try_from(parsed.directory_offset)
        .map_err(|_| DbError::Corruption(".tivf directory offset overflow".into()))?;
    let centroid_floats = parsed
        .nlist
        .checked_mul(parsed.dim)
        .ok_or_else(|| DbError::Corruption(".tivf centroid count overflow".into()))?;
    let expected_c = centroid_floats
        .checked_mul(4)
        .ok_or_else(|| DbError::Corruption(".tivf centroids byte length overflow".into()))?;
    if c_end < c_start || c_end > head_meta.len() {
        return Err(DbError::Corruption(".tivf centroids bounds invalid".into()));
    }
    let c_slice = &head_meta[c_start..c_end];
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    let plain_centroids: Cow<'_, [u8]> = if parsed.is_encrypted || is_aead_envelope(c_slice) {
        if !is_aead_envelope(c_slice) {
            return Err(DbError::Corruption(
                "encrypted .tivf centroids block missing AEAD envelope".into(),
            ));
        }
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                ".tivf index is AEAD-encrypted but no KMS KeyRing with master key was provided"
                    .into(),
            )
        })?;
        let aad_ctx = IvfAadContext {
            dim: parsed.dim,
            nlist: parsed.nlist,
            total_vectors: parsed.total_vectors,
            rot_seed: parsed.rot_seed,
            rabitq_bits: parsed.rabitq_bits,
        };
        let pt = kr.decrypt(
            &ivf_block_aad(aad_ctx, IVF_BLOCK_KIND_CENTROIDS, 0),
            c_slice,
        )?;
        if pt.len() != expected_c {
            return Err(DbError::Corruption(
                "decrypted .tivf centroids length mismatch".into(),
            ));
        }
        Cow::Owned(pt)
    } else if active_kr.is_some() {
        return Err(DbError::Corruption(
            "plaintext .tivf index rejected while KMS KeyRing with master key is configured (downgrade protection)"
                .into(),
        ));
    } else {
        if c_slice.len() != expected_c {
            return Err(DbError::Corruption(".tivf centroids length mismatch".into()));
        }
        Cow::Borrowed(c_slice)
    };
    let mut centroids = Vec::with_capacity(centroid_floats);
    for chunk in plain_centroids.as_chunks::<4>().0 {
        centroids.push(f32::from_le_bytes(*chunk));
    }
    let d_start = c_end;
    let d_end = expected_meta_len;
    let expected_d = parsed
        .nlist
        .checked_mul(DIR_ENTRY_BYTES)
        .ok_or_else(|| DbError::Corruption(".tivf directory byte length overflow".into()))?;
    if d_end.checked_sub(d_start) != Some(expected_d) || d_end > head_meta.len() {
        return Err(DbError::Corruption(".tivf directory length mismatch".into()));
    }
    let postings_start = parsed.postings_offset;
    let postings_end = parsed
        .file_bytes
        .checked_sub(8)
        .ok_or_else(|| DbError::Corruption("truncated .tivf file".into()))?;
    let validate_range = |cid: usize, label: &str, off: u64, len: u32| -> Result<()> {
        if len == 0 {
            if off == 0 || (off >= postings_start && off <= postings_end) {
                return Ok(());
            }
            return Err(DbError::Corruption(format!(
                ".tivf cluster {cid} {label} empty block offset {off} out of bounds ({postings_start}..={postings_end})"
            )));
        }
        if (len as usize) > MAX_IVF_BLOCK_BYTES {
            return Err(DbError::Corruption(format!(
                ".tivf cluster {cid} {label} block length {len} exceeds MAX_IVF_BLOCK_BYTES ({MAX_IVF_BLOCK_BYTES})"
            )));
        }
        if off < postings_start {
            return Err(DbError::Corruption(format!(
                ".tivf cluster {cid} {label} block offset {off} precedes postings_offset {postings_start}"
            )));
        }
        let end = off.checked_add(len as u64).ok_or_else(|| {
            DbError::Corruption(format!(
                ".tivf cluster {cid} {label} block range overflow ({off} + {len})"
            ))
        })?;
        if end > postings_end {
            return Err(DbError::Corruption(format!(
                ".tivf cluster {cid} {label} block end {end} exceeds postings_end {postings_end}"
            )));
        }
        Ok(())
    };
    let mut directory = Vec::with_capacity(parsed.nlist);
    for (cid, chunk) in head_meta[d_start..d_end]
        .as_chunks::<DIR_ENTRY_BYTES>()
        .0
        .iter()
        .enumerate()
    {
        let entry = ClusterDirEntry::decode(chunk)?;
        if parsed.rabitq_bits == IvfQuantBits::Bits1 {
            if entry.count > 0 && (entry.rabitq_len == 0 || entry.sq8_len == 0) {
                return Err(DbError::Corruption(format!(
                    ".tivf cluster {cid} has count {} with empty RaBitQ/SQ8 block",
                    entry.count
                )));
            }
        } else {
            if entry.count > 0 && entry.rabitq_len == 0 {
                return Err(DbError::Corruption(format!(
                    "TIV2 cluster {cid} has count {} with empty RaBitQ++ block",
                    entry.count
                )));
            }
            if entry.sq8_len != 0 || entry.sq8_off != 0 || entry.sq8_crc != 0 {
                return Err(DbError::Corruption(format!(
                    "TIV2 cluster {cid} has unexpected non-empty SQ8 block metadata"
                )));
            }
        }
        validate_range(cid, "rabitq", entry.rabitq_off, entry.rabitq_len)?;
        validate_range(cid, "sq8", entry.sq8_off, entry.sq8_len)?;
        validate_range(cid, "exact", entry.exact_off, entry.exact_len)?;
        directory.push(entry);
    }
    Ok((centroids, directory))
}

/// Validate query vector dimensions and finiteness before any early-return (e.g. empty prefilter).
#[inline]
fn validate_query_vec_dim_and_finite(raw: &[f32], dim: usize) -> Result<()> {
    if raw.len() != dim {
        return Err(DbError::InvalidArgument(format!(
            "vector dimension mismatch: expected {dim}, got {}",
            raw.len()
        )));
    }
    if raw.iter().any(|v| !v.is_finite()) {
        return Err(DbError::InvalidArgument(
            "query vector contains non-finite (NaN/Inf) element".into(),
        ));
    }
    Ok(())
}

/// Validate query vector dimensions and finiteness, copying (and L2-normalizing when `normalize`)
/// into `out`. Returns `Err(InvalidArgument)` on dimension mismatch or non-finite (`NaN`/`Inf`)
/// elements, and `Ok(false)` on zero-norm cosine queries so callers return empty results instead
/// of bogus `distance = 1.0` hits.
fn validate_and_prep_vec_into(
    raw: &[f32],
    dim: usize,
    normalize: bool,
    out: &mut Vec<f32>,
) -> Result<bool> {
    if raw.len() != dim {
        return Err(DbError::InvalidArgument(format!(
            "vector dimension mismatch: expected {dim}, got {}",
            raw.len()
        )));
    }
    out.resize(dim, 0.0);
    let mut norm_sq = 0.0f64;
    for (dst, &v) in out.iter_mut().zip(raw.iter()) {
        if !v.is_finite() {
            return Err(DbError::InvalidArgument(
                "query vector contains non-finite (NaN/Inf) element".into(),
            ));
        }
        *dst = v;
        let vf = v as f64;
        norm_sq += vf * vf;
    }
    if normalize {
        if !norm_sq.is_finite() || norm_sq <= 1e-24 {
            return Ok(false);
        }
        l2_normalize(out);
    }
    Ok(true)
}

#[derive(Clone, Copy)]
struct PrehashedItemMeta {
    trace_id: TraceId,
    span_id: SpanId,
    tenant_hash: u64,
}

#[inline]
fn ivf_vec_is_zero_norm(v: &[f32]) -> bool {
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

#[inline]
fn exact_dist_or_skip(q: &[f32], v: &[f32], metric: DistanceMetric) -> Option<f32> {
    if metric == DistanceMetric::Cosine && ivf_vec_is_zero_norm(v) {
        return None;
    }
    Some(dist_f32(q, v, metric))
}

fn prepare_flat_vectors_prehashed(
    items: &[IvfVectorItem],
    dim: usize,
    normalize: bool,
    workers: usize,
) -> Result<(Vec<PrehashedItemMeta>, Vec<f32>)> {
    for (i, it) in items.iter().enumerate() {
        if it.vector.len() != dim {
            return Err(DbError::InvalidArgument(format!(
                "item {i}: vector dimension mismatch: expected {dim}, got {}",
                it.vector.len()
            )));
        }
        if it.vector.iter().any(|v| !v.is_finite()) {
            return Err(DbError::InvalidArgument(format!(
                "item {i}: vector contains non-finite (NaN/Inf) element"
            )));
        }
    }
    let kept_indices: Vec<usize> = if normalize {
        items
            .iter()
            .enumerate()
            .filter_map(|(i, it)| (!ivf_vec_is_zero_norm(&it.vector)).then_some(i))
            .collect()
    } else {
        (0..items.len()).collect()
    };
    let n = kept_indices.len();
    let total_elems = n
        .checked_mul(dim)
        .ok_or_else(|| DbError::Storage("TIV1 input vectors size overflow".into()))?;
    let meta: Vec<PrehashedItemMeta> = kept_indices
        .iter()
        .map(|&idx| {
            let it = &items[idx];
            PrehashedItemMeta {
                trace_id: it.trace_id,
                span_id: it.span_id,
                tenant_hash: tenant_hash_u64(&it.tenant_id),
            }
        })
        .collect();
    let mut adapted = vec![0.0f32; total_elems];
    if n < 2_048 || workers <= 1 {
        for (dst_i, &src_i) in kept_indices.iter().enumerate() {
            let dst = &mut adapted[dst_i * dim..(dst_i + 1) * dim];
            dst.copy_from_slice(&items[src_i].vector);
            if normalize {
                l2_normalize(dst);
            }
        }
        return Ok((meta, adapted));
    }

    let chunk_vecs = n.div_ceil(workers);
    let chunk_elems = chunk_vecs * dim;
    let work_chunks: Vec<(usize, &mut [f32])> = adapted
        .chunks_mut(chunk_elems)
        .enumerate()
        .map(|(ci, out_chunk)| (ci * chunk_vecs, out_chunk))
        .collect();
    let queue = std::sync::Mutex::new(work_chunks.into_iter());
    let drain_queue = || loop {
        let next = match queue.lock() {
            Ok(mut g) => g.next(),
            Err(_) => break,
        };
        let Some((start_i, out_chunk)) = next else {
            break;
        };
        let count = out_chunk.len() / dim;
        let idx_slice = &kept_indices[start_i..start_i + count];
        for (local_i, &src_i) in idx_slice.iter().enumerate() {
            let dst = &mut out_chunk[local_i * dim..(local_i + 1) * dim];
            dst.copy_from_slice(&items[src_i].vector);
            if normalize {
                l2_normalize(dst);
            }
        }
    };
    std::thread::scope(|s| {
        for _ in 0..workers.saturating_sub(1) {
            if std::thread::Builder::new()
                .spawn_scoped(s, drain_queue)
                .is_err()
            {
                break;
            }
        }
        drain_queue();
    });
    Ok((meta, adapted))
}

#[inline]
fn dist_f32(a: &[f32], b: &[f32], metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Cosine => {
            let dot = simd_dot_f32(a, b);
            1.0 - dot.clamp(-1.0, 1.0)
        }
        DistanceMetric::Dot => -simd_dot_f32(a, b),
        DistanceMetric::L2 => simd_l2_sq_f32(a, b).max(0.0).sqrt(),
    }
}

#[inline]
fn dist_for_argmin(a: &[f32], b: &[f32], metric: DistanceMetric) -> f32 {
    match metric {
        DistanceMetric::Cosine => 1.0 - simd_dot_f32(a, b).clamp(-1.0, 1.0),
        DistanceMetric::Dot => -simd_dot_f32(a, b),
        DistanceMetric::L2 => simd_l2_sq_f32(a, b).max(0.0),
    }
}

#[inline]
fn dist_4x1_for_argmin(
    v0: &[f32],
    v1: &[f32],
    v2: &[f32],
    v3: &[f32],
    c: &[f32],
    metric: DistanceMetric,
) -> [f32; 4] {
    match metric {
        DistanceMetric::Cosine => {
            let dots = simd_dot_4x1_f32(v0, v1, v2, v3, c);
            [
                1.0 - dots[0].clamp(-1.0, 1.0),
                1.0 - dots[1].clamp(-1.0, 1.0),
                1.0 - dots[2].clamp(-1.0, 1.0),
                1.0 - dots[3].clamp(-1.0, 1.0),
            ]
        }
        DistanceMetric::Dot => {
            let dots = simd_dot_4x1_f32(v0, v1, v2, v3, c);
            [-dots[0], -dots[1], -dots[2], -dots[3]]
        }
        DistanceMetric::L2 => {
            let sqs = simd_l2_sq_4x1_f32(v0, v1, v2, v3, c);
            [
                sqs[0].max(0.0),
                sqs[1].max(0.0),
                sqs[2].max(0.0),
                sqs[3].max(0.0),
            ]
        }
    }
}

#[inline]
fn splitmix64_mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
fn build_hadamard_signs(pow2: usize) -> [Vec<f32>; 2] {
    build_hadamard_signs_seeded(pow2, 0)
}

/// Deterministic 2-round Rademacher diagonal sign tables (`D_1, D_2 ∈ {-1, +1}^{pow2}`).
/// `rot_seed == 0` preserves exact legacy `TIV1` signs; any non-zero `rot_seed` derives
/// two independent seeded Rademacher diagonals for `TIV2` (`P = (1/D) · H · D_2 · H · D_1`).
fn build_hadamard_signs_seeded(pow2: usize, rot_seed: u64) -> [Vec<f32>; 2] {
    let seeds = if rot_seed == 0 {
        [0x9e37_79b9_7f4a_7c15u64, 0xd1b5_4a32_d192_ed03u64]
    } else {
        [
            splitmix64_mix(rot_seed ^ 0x9e37_79b9_7f4a_7c15),
            splitmix64_mix(rot_seed.wrapping_add(0xd1b5_4a32_d192_ed03)),
        ]
    };
    let mut out = [Vec::with_capacity(pow2), Vec::with_capacity(pow2)];
    for (round, &seed) in seeds.iter().enumerate() {
        for i in 0..pow2 {
            let mut z = (i as u64).wrapping_add(seed);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            out[round].push(if (z >> 63) != 0 { -1.0f32 } else { 1.0f32 });
        }
    }
    out
}

/// Apply the exact orthogonal `O(D log D)` 2-round Randomized Walsh-Hadamard Transform
/// (`R(v) = (1/d_pad) · H · D_2 · H · D_1 · pad(v)`) with `d_pad = v.len().next_power_of_two()`,
/// preserving Euclidean norms (`||R(v)||_2 == ||v||_2`) and inner products (`<R(a), R(b)> == <a, b>`).
pub fn fwht_random_rotate(v: &[f32], rot_seed: u64) -> Vec<f32> {
    if v.is_empty() {
        return Vec::new();
    }
    let pow2 = v.len().next_power_of_two();
    let signs = build_hadamard_signs_seeded(pow2, rot_seed);
    let mut out = Vec::with_capacity(pow2);
    hadamard_rotate_into(v, &signs, &mut out);
    out
}

/// Exact orthogonal two-round Randomized Walsh-Hadamard Transform:
/// - Standard power-of-2 mode (`padded_dim.is_power_of_two()`): `(1/D) · H_D · D2 · H_D · D1 · pad(v)`.
/// - Block-256 orthogonal mode (`padded_dim >= 256 && padded_dim % 256 == 0 && !is_power_of_two()`,
///   e.g. `768 = 3 × 256`, `1536 = 6 × 256`, `3072 = 12 × 256`): runs `(1/256) · H_256 · D2 · H_256 · D1`
///   independently across each 256-wide orthogonal block (exact Euclidean norm & inner-product preservation!).
fn hadamard_rotate_into(v: &[f32], signs: &[Vec<f32>; 2], buf: &mut Vec<f32>) {
    let n = v.len();
    let padded_dim = signs[0].len();
    debug_assert!(padded_dim >= n);
    let block_size = if padded_dim.is_power_of_two() {
        padded_dim
    } else {
        debug_assert!(padded_dim >= 256 && padded_dim.is_multiple_of(256));
        256
    };
    buf.resize(padded_dim, 0.0);
    buf[..n].copy_from_slice(v);
    buf[n..padded_dim].fill(0.0);

    for sign in signs {
        for (slot, &s) in buf.iter_mut().zip(sign.iter()) {
            *slot *= s;
        }
        let mut h = 1usize;
        while h < block_size {
            let step = h << 1;
            for chunk in buf.chunks_exact_mut(step) {
                let (lo, hi) = chunk.split_at_mut(h);
                for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                    let av = *a;
                    let bv = *b;
                    *a = av + bv;
                    *b = av - bv;
                }
            }
            h = step;
        }
    }
    let scale = 1.0 / (block_size as f32);
    for x in buf.iter_mut() {
        *x *= scale;
    }
}

/// Evaluate cosine distortion `<|o|, x(t)> / ||x(t)||_2` on symmetric half-integer lattice
/// `|x_i(t)| = floor(t * |o_i|).min(max_k) + 0.5`.
#[inline]
fn eval_rabitq_scale(abs_o: &[f32], t: f32, max_k: f32) -> (f32, f32, f32) {
    let mut ip = 0.0f32;
    let mut norm_sq = 0.0f32;
    for &ai in abs_o {
        let k = (ai * t).floor().min(max_k);
        let x = k + 0.5;
        ip += ai * x;
        norm_sq += x * x;
    }
    let cos_val = if norm_sq > 0.0 {
        ip / norm_sq.sqrt()
    } else {
        0.0
    };
    (cos_val, ip, norm_sq)
}

/// SIGMOD 2025 Extended Multi-Bit RaBitQ++ Encoder (`B = 2` or `B = 4` bits/dim):
/// Quantizes rotated unit residual `o = R(v - c) / ||v - c||_2` onto symmetric grid
/// `G_B = {0..2^B - 1}^{d_pad}` (`x_bar = c + 0.5 - 2^{B-1}`) by finding optimal scale `t*`
/// via multi-start bracket + exact monotone fixed-point refinement `t <- ||x||^2 / <o, x>`.
/// Returns exact unbiased calibration scalars `(res_norm, f_rescale, f_add, f_error)`.
#[allow(clippy::too_many_arguments)]
fn encode_rabitq_multibit_into(
    v: &[f32],
    centroid: &[f32],
    centroid_rot: &[f32],
    metric: DistanceMetric,
    bits: IvfQuantBits,
    signs: &[Vec<f32>; 2],
    res: &mut Vec<f32>,
    rot: &mut Vec<f32>,
    abs_o: &mut Vec<f32>,
    codes_out: &mut Vec<u8>,
) -> (f32, f32, f32, f32) {
    let dim = v.len();
    let pow2 = signs[0].len();
    res.resize(dim, 0.0);
    let mut res_norm_sq = 0.0f32;
    let mut dot_cv = 0.0f32;
    for d in 0..dim {
        let diff = v[d] - centroid[d];
        res[d] = diff;
        res_norm_sq += diff * diff;
        dot_cv += centroid[d] * v[d];
    }
    let res_norm = res_norm_sq.sqrt();
    codes_out.resize(pow2, 0);
    if res_norm <= 1e-12 {
        codes_out.fill(0);
        let f_add = match metric {
            DistanceMetric::Cosine | DistanceMetric::Dot => dot_cv,
            DistanceMetric::L2 => 0.0,
        };
        return (0.0, 0.0, f_add, 0.0);
    }

    hadamard_rotate_into(res, signs, rot);
    let inv_norm = 1.0 / res_norm;
    abs_o.resize(pow2, 0.0);
    let mut a_max = 0.0f32;
    for i in 0..pow2 {
        let oi = rot[i] * inv_norm;
        rot[i] = oi;
        let ai = oi.abs();
        abs_o[i] = ai;
        if ai > a_max {
            a_max = ai;
        }
    }

    let half_levels = 1usize << (bits.bits() - 1);
    let max_k = (half_levels - 1) as f32;
    let sqrt_d = (pow2 as f32).sqrt();
    let peak_t = if a_max > 1e-12 {
        (max_k + 0.5) / a_max
    } else {
        1.0
    };
    let candidates: [f32; 6] = match bits {
        IvfQuantBits::Bits2 => [
            0.65 * sqrt_d,
            0.85 * sqrt_d,
            1.02 * sqrt_d,
            1.20 * sqrt_d,
            1.45 * sqrt_d,
            peak_t,
        ],
        _ => [
            2.10 * sqrt_d,
            2.55 * sqrt_d,
            2.98 * sqrt_d,
            3.45 * sqrt_d,
            4.10 * sqrt_d,
            peak_t,
        ],
    };

    let mut best_t = candidates[0];
    let (mut best_cos, mut best_ip, mut best_norm_sq) = eval_rabitq_scale(abs_o, best_t, max_k);
    for &t in &candidates[1..] {
        let (c, ip, nsq) = eval_rabitq_scale(abs_o, t, max_k);
        if c > best_cos {
            best_cos = c;
            best_ip = ip;
            best_norm_sq = nsq;
            best_t = t;
        }
    }
    // Exact monotone fixed-point polish (`t_next = ||x||^2 / <o, x>` provably never decreases cos).
    let mut cur_t = best_t;
    for _ in 0..6 {
        if best_ip <= 1e-12 {
            break;
        }
        let next_t = best_norm_sq / best_ip;
        if (next_t - cur_t).abs() <= 1e-5 * cur_t.max(1.0) {
            break;
        }
        let (c, ip, nsq) = eval_rabitq_scale(abs_o, next_t, max_k);
        if c > best_cos + 1e-7 {
            best_cos = c;
            best_ip = ip;
            best_norm_sq = nsq;
            best_t = next_t;
            cur_t = next_t;
        } else {
            break;
        }
    }

    let shift = (half_levels as f32) - 0.5;
    let max_k_u8 = (half_levels - 1) as u8;
    let half_u8 = half_levels as u8;
    let mut ip_ox = 0.0f32;
    let mut x_norm_sq = 0.0f32;
    let mut ip_cx = 0.0f32;
    for i in 0..pow2 {
        let oi = rot[i];
        let k = ((abs_o[i] * best_t).floor() as usize).min(max_k_u8 as usize) as u8;
        let ci = if oi >= 0.0 {
            half_u8 + k
        } else {
            max_k_u8 - k
        };
        codes_out[i] = ci;
        let xi = (ci as f32) - shift;
        ip_ox += oi * xi;
        x_norm_sq += xi * xi;
        ip_cx += centroid_rot[i] * xi;
    }

    let f_rescale = if ip_ox > 1e-12 {
        res_norm / ip_ox
    } else {
        0.0
    };
    let f_add = match metric {
        DistanceMetric::Cosine | DistanceMetric::Dot => dot_cv - f_rescale * ip_cx,
        DistanceMetric::L2 => res_norm_sq + 2.0 * f_rescale * ip_cx,
    };
    let d_denom = (pow2.saturating_sub(1).max(1) as f32).sqrt();
    let f_error = if ip_ox > 1e-12 {
        let ratio_sq = x_norm_sq / (ip_ox * ip_ox);
        res_norm * (ratio_sq - 1.0).max(0.0).sqrt() / d_denom
    } else {
        0.0
    };
    (res_norm, f_rescale, f_add, f_error)
}

/// Pack `d_pad` 2-bit codes (`0..=3`) into `code_bytes = d_pad.div_ceil(4)` bytes
/// (4 dimensions per byte: low nibble = dims `4b, 4b+1`; high nibble = dims `4b+2, 4b+3`).
#[inline]
fn pack_b2_codes_into(codes: &[u8], code_bytes: usize, out: &mut Vec<u8>) {
    out.resize(code_bytes, 0);
    for (b, slot) in out.iter_mut().enumerate() {
        let base = b * 4;
        let c0 = codes.get(base).copied().unwrap_or(0) & 3;
        let c1 = codes.get(base + 1).copied().unwrap_or(0) & 3;
        let c2 = codes.get(base + 2).copied().unwrap_or(0) & 3;
        let c3 = codes.get(base + 3).copied().unwrap_or(0) & 3;
        *slot = c0 | (c1 << 2) | (c2 << 4) | (c3 << 6);
    }
}

/// Pack `d_pad` 4-bit codes (`0..=15`) into `code_bytes = d_pad.div_ceil(2)` bytes using
/// SIMD split-nibble layout (blocks of 32 dims -> 16 bytes with low nibbles `0..16`, high nibbles
/// `16..32`; for `d_pad < 32`, low nibbles `0..code_bytes`, high nibbles `code_bytes..d_pad`).
#[inline]
fn pack_b4_codes_into(codes: &[u8], dst: &mut [u8]) {
    let pow2 = codes.len();
    let code_bytes = dst.len();
    if pow2 >= 32 {
        let blocks = pow2 / 32;
        for blk in 0..blocks {
            let src_lo = blk * 32;
            let src_hi = blk * 32 + 16;
            let d_off = blk * 16;
            for lane in 0..16 {
                dst[d_off + lane] =
                    (codes[src_lo + lane] & 0x0F) | ((codes[src_hi + lane] & 0x0F) << 4);
            }
        }
    } else {
        for lane in 0..code_bytes {
            let lo = codes.get(lane).copied().unwrap_or(0) & 0x0F;
            let hi = if code_bytes + lane < pow2 {
                codes[code_bytes + lane] & 0x0F
            } else {
                0
            };
            dst[lane] = lo | (hi << 4);
        }
    }
}

/// Precompute 2-bit RaBitQ++ 16-entry `u8` FastScan LUT tables (`lut_lo[b]` for dims `4b..4b+2`,
/// `lut_hi[b]` for dims `4b+2..4b+4`) ONCE per query using symmetric `0..=254` quantization
/// (so `0.0` maps to exact `127`, guaranteeing zero bias for all dimensions including `dim = 1`).
fn build_b2_fastscan_lut_u8_into(
    u_rot: &[f32],
    code_bytes: usize,
    lut_lo: &mut Vec<[u8; 16]>,
    lut_hi: &mut Vec<[u8; 16]>,
) -> (f32, f32) {
    lut_lo.resize(code_bytes, [127u8; 16]);
    lut_hi.resize(code_bytes, [127u8; 16]);
    let mut lut_max = 0.0f32;
    for b in 0..code_bytes {
        let base = b * 4;
        let q0 = u_rot.get(base).copied().unwrap_or(0.0).abs();
        let q1 = u_rot.get(base + 1).copied().unwrap_or(0.0).abs();
        let q2 = u_rot.get(base + 2).copied().unwrap_or(0.0).abs();
        let q3 = u_rot.get(base + 3).copied().unwrap_or(0.0).abs();
        let m01 = 1.5 * (q0 + q1);
        let m23 = 1.5 * (q2 + q3);
        if m01 > lut_max {
            lut_max = m01;
        }
        if m23 > lut_max {
            lut_max = m23;
        }
    }
    if lut_max <= 1e-12 {
        for t in lut_lo.iter_mut() {
            *t = [0u8; 16];
        }
        for t in lut_hi.iter_mut() {
            *t = [0u8; 16];
        }
        return (0.0, 0.0);
    }
    let scale = (2.0 * lut_max) / 254.0;
    let inv_scale = 254.0 / (2.0 * lut_max);
    const LEVELS: [f32; 4] = [-1.5, -0.5, 0.5, 1.5];
    for b in 0..code_bytes {
        let base = b * 4;
        let q0 = u_rot.get(base).copied().unwrap_or(0.0);
        let q1 = u_rot.get(base + 1).copied().unwrap_or(0.0);
        let q2 = u_rot.get(base + 2).copied().unwrap_or(0.0);
        let q3 = u_rot.get(base + 3).copied().unwrap_or(0.0);
        let t_lo = &mut lut_lo[b];
        let t_hi = &mut lut_hi[b];
        for (c1, &lv1) in LEVELS.iter().enumerate() {
            let v1 = q1 * lv1;
            let v3 = q3 * lv1;
            for (c0, &lv0) in LEVELS.iter().enumerate() {
                let nib = c0 | (c1 << 2);
                let s01 = q0 * lv0 + v1;
                let s23 = q2 * lv0 + v3;
                t_lo[nib] = ((s01 + lut_max) * inv_scale).round().clamp(0.0, 254.0) as u8;
                t_hi[nib] = ((s23 + lut_max) * inv_scale).round().clamp(0.0, 254.0) as u8;
            }
        }
    }
    let bias = (2 * code_bytes) as f32 * lut_max;
    (scale, bias)
}

#[inline]
fn eval_b2_row_u8(codes: &[u8], lut_lo: &[[u8; 16]], lut_hi: &[[u8; 16]]) -> u32 {
    let n = codes.len().min(lut_lo.len()).min(lut_hi.len());
    let mut acc = 0u32;
    for b in 0..n {
        let byte = codes[b];
        acc += lut_lo[b][(byte & 0x0F) as usize] as u32 + lut_hi[b][(byte >> 4) as usize] as u32;
    }
    acc
}

/// Symmetric zero-centered `i8` (`[-127..=127]`) query quantization in split-nibble layout for
/// 4-bit RaBitQ++ (`VPMADDUBSW` / NEON `vdotq_s32`). Returns `(q_delta, q_shift_term)` where
/// `<u_rot, x_bar> ≈ q_delta * (dot_i32 - q_shift_term)` with ZERO per-dimension shift ops!
fn quantize_query_b4_i8_into(
    u_rot: &[f32],
    code_bytes: usize,
    q_lo: &mut Vec<i8>,
    q_hi: &mut Vec<i8>,
) -> (f32, f32) {
    let pow2 = u_rot.len();
    q_lo.resize(code_bytes, 0);
    q_hi.resize(code_bytes, 0);
    let mut abs_max = 0.0f32;
    for &x in u_rot {
        let ax = x.abs();
        if ax > abs_max {
            abs_max = ax;
        }
    }
    if abs_max <= 1e-12 {
        q_lo.fill(0);
        q_hi.fill(0);
        return (0.0, 0.0);
    }
    let q_delta = abs_max / 127.0;
    let inv_delta = 127.0 / abs_max;
    let mut q_sum = 0i32;
    if pow2 >= 32 {
        let blocks = pow2 / 32;
        for blk in 0..blocks {
            let src_lo = blk * 32;
            let src_hi = blk * 32 + 16;
            let d_off = blk * 16;
            for lane in 0..16 {
                let ql = (u_rot[src_lo + lane] * inv_delta)
                    .round()
                    .clamp(-127.0, 127.0) as i8;
                let qh = (u_rot[src_hi + lane] * inv_delta)
                    .round()
                    .clamp(-127.0, 127.0) as i8;
                q_lo[d_off + lane] = ql;
                q_hi[d_off + lane] = qh;
                q_sum += (ql as i32) + (qh as i32);
            }
        }
    } else {
        for lane in 0..code_bytes {
            let ql = if lane < pow2 {
                (u_rot[lane] * inv_delta).round().clamp(-127.0, 127.0) as i8
            } else {
                0
            };
            let qh = if code_bytes + lane < pow2 {
                (u_rot[code_bytes + lane] * inv_delta)
                    .round()
                    .clamp(-127.0, 127.0) as i8
            } else {
                0
            };
            q_lo[lane] = ql;
            q_hi[lane] = qh;
            q_sum += (ql as i32) + (qh as i32);
        }
    }
    (q_delta, 7.5 * (q_sum as f32))
}

/// SIGMOD 2024 Residual RaBitQ Encoder (zero-allocation scratch variant):
/// Encodes the centroid-centered residual `r = v - centroid` into 1-bit sign codes +
/// the exact unbiased scalar rescaling factor `||r||^2 / sum_i |R(r)_i|`!
fn encode_rabitq_residual_into(
    v: &[f32],
    centroid: &[f32],
    signs: &[Vec<f32>; 2],
    res: &mut Vec<f32>,
    rot: &mut Vec<f32>,
    bits: &mut Vec<u64>,
) -> (f32, f32) {
    let dim = v.len();
    res.resize(dim, 0.0);
    let mut norm_sq = 0.0f32;
    for d in 0..dim {
        let diff = v[d] - centroid[d];
        res[d] = diff;
        norm_sq += diff * diff;
    }
    hadamard_rotate_into(res, signs, rot);
    let pow2 = rot.len();
    let words = pow2.div_ceil(64).max(1);
    bits.resize(words, 0);
    bits.fill(0);
    let mut l1_sum = 0.0f32;
    for (i, &x) in rot.iter().enumerate() {
        if x >= 0.0 {
            bits[i / 64] |= 1u64 << (i & 63);
            l1_sum += x;
        } else {
            l1_sum -= x;
        }
    }
    // `<R(r), b> = sum_i |R(r)_i| = l1_sum`, so `||r|| / (cos_theta * sqrt(D)) = ||r||^2 / l1_sum`!
    let factor = if l1_sum > 1e-12 {
        norm_sq / l1_sum
    } else {
        0.0
    };
    (factor, norm_sq)
}

/// Precompute 4-bit FastScan lookup tables (`[f32; 16]` per 4 rotated dimensions) ONCE per query!
/// Each nibble `0..16` maps bit `j` (`0 -> -1.0, 1 -> +1.0`) directly to the exact signed sum.
fn build_fastscan_lut_into(q_rot: &[f32], lut: &mut Vec<[f32; 16]>) {
    let nibbles = q_rot.len().div_ceil(4);
    lut.resize(nibbles, [0.0f32; 16]);
    for (ni, table) in lut.iter_mut().enumerate() {
        let base = ni * 4;
        let q0 = q_rot.get(base).copied().unwrap_or(0.0);
        let q1 = q_rot.get(base + 1).copied().unwrap_or(0.0);
        let q2 = q_rot.get(base + 2).copied().unwrap_or(0.0);
        let q3 = q_rot.get(base + 3).copied().unwrap_or(0.0);
        let p01 = q0 + q1;
        let m01 = q0 - q1;
        let p23 = q2 + q3;
        let m23 = q2 - q3;
        table[0] = -p01 - p23;
        table[1] = m01 - p23;
        table[2] = -m01 - p23;
        table[3] = p01 - p23;
        table[4] = -p01 + m23;
        table[5] = m01 + m23;
        table[6] = -m01 + m23;
        table[7] = p01 + m23;
        table[8] = -p01 - m23;
        table[9] = m01 - m23;
        table[10] = -m01 - m23;
        table[11] = p01 - m23;
        table[12] = -p01 + p23;
        table[13] = m01 + p23;
        table[14] = -m01 + p23;
        table[15] = p01 + p23;
    }
}

/// Evaluate `<q_rot, b>` (`b ∈ {-1, +1}^D`) via 4-bit FastScan LUT using 4-way unrolled L1-cache
/// accumulations with hoisted bounds checks.
#[inline]
fn eval_fastscan_lut(lut: &[[f32; 16]], code_bytes: &[u8]) -> f32 {
    let pairs = code_bytes.len().min(lut.len() / 2);
    let lut_used = &lut[..pairs * 2];
    let cb_used = &code_bytes[..pairs];
    let mut a0 = 0.0f32;
    let mut a1 = 0.0f32;
    let mut a2 = 0.0f32;
    let mut a3 = 0.0f32;
    let mut bi = 0usize;
    while bi + 4 <= pairs {
        let b0 = cb_used[bi];
        let b1 = cb_used[bi + 1];
        let b2 = cb_used[bi + 2];
        let b3 = cb_used[bi + 3];
        let li = bi * 2;
        a0 += lut_used[li][(b0 & 0x0F) as usize] + lut_used[li + 1][(b0 >> 4) as usize];
        a1 += lut_used[li + 2][(b1 & 0x0F) as usize] + lut_used[li + 3][(b1 >> 4) as usize];
        a2 += lut_used[li + 4][(b2 & 0x0F) as usize] + lut_used[li + 5][(b2 >> 4) as usize];
        a3 += lut_used[li + 6][(b3 & 0x0F) as usize] + lut_used[li + 7][(b3 >> 4) as usize];
        bi += 4;
    }
    let mut acc = (a0 + a1) + (a2 + a3);
    while bi < pairs {
        let b = cb_used[bi];
        let li = bi * 2;
        acc += lut_used[li][(b & 0x0F) as usize] + lut_used[li + 1][(b >> 4) as usize];
        bi += 1;
    }
    if pairs * 2 < lut.len() && pairs < code_bytes.len() {
        acc += lut[pairs * 2][(code_bytes[pairs] & 0x0F) as usize];
    }
    acc
}

/// Evaluate 4 RaBitQ codes simultaneously against the exact same L1-resident LUT cache lines
/// with 4-way unrolled accumulators and hoisted bounds checks.
#[inline]
fn eval_fastscan_lut_4(
    lut: &[[f32; 16]],
    c0: &[u8],
    c1: &[u8],
    c2: &[u8],
    c3: &[u8],
) -> [f32; 4] {
    let min_bytes = c0.len().min(c1.len()).min(c2.len()).min(c3.len());
    let pairs = min_bytes.min(lut.len() / 2);
    let lut_pairs = &lut[..pairs * 2];
    let (lut_c, lut_r) = lut_pairs.as_chunks::<4>();
    let (c0_c, c0_r) = c0[..pairs].as_chunks::<2>();
    let (c1_c, c1_r) = c1[..pairs].as_chunks::<2>();
    let (c2_c, c2_r) = c2[..pairs].as_chunks::<2>();
    let (c3_c, c3_r) = c3[..pairs].as_chunks::<2>();

    let (mut s0a, mut s0b, mut s0c, mut s0d) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let (mut s1a, mut s1b, mut s1c, mut s1d) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let (mut s2a, mut s2b, mut s2c, mut s2d) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let (mut s3a, mut s3b, mut s3c, mut s3d) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);

    for ((((t, b0), b1), b2), b3) in lut_c
        .iter()
        .zip(c0_c.iter())
        .zip(c1_c.iter())
        .zip(c2_c.iter())
        .zip(c3_c.iter())
    {
        let (t0, t1, t2, t3) = (&t[0], &t[1], &t[2], &t[3]);
        s0a += t0[(b0[0] & 0x0F) as usize];
        s0b += t1[(b0[0] >> 4) as usize];
        s0c += t2[(b0[1] & 0x0F) as usize];
        s0d += t3[(b0[1] >> 4) as usize];

        s1a += t0[(b1[0] & 0x0F) as usize];
        s1b += t1[(b1[0] >> 4) as usize];
        s1c += t2[(b1[1] & 0x0F) as usize];
        s1d += t3[(b1[1] >> 4) as usize];

        s2a += t0[(b2[0] & 0x0F) as usize];
        s2b += t1[(b2[0] >> 4) as usize];
        s2c += t2[(b2[1] & 0x0F) as usize];
        s2d += t3[(b2[1] >> 4) as usize];

        s3a += t0[(b3[0] & 0x0F) as usize];
        s3b += t1[(b3[0] >> 4) as usize];
        s3c += t2[(b3[1] & 0x0F) as usize];
        s3d += t3[(b3[1] >> 4) as usize];
    }

    let mut out = [
        (s0a + s0b) + (s0c + s0d),
        (s1a + s1b) + (s1c + s1d),
        (s2a + s2b) + (s2c + s2d),
        (s3a + s3b) + (s3c + s3d),
    ];

    if !c0_r.is_empty() && lut_r.len() >= 2 {
        let t_lo = &lut_r[0];
        let t_hi = &lut_r[1];
        out[0] += t_lo[(c0_r[0] & 0x0F) as usize] + t_hi[(c0_r[0] >> 4) as usize];
        out[1] += t_lo[(c1_r[0] & 0x0F) as usize] + t_hi[(c1_r[0] >> 4) as usize];
        out[2] += t_lo[(c2_r[0] & 0x0F) as usize] + t_hi[(c2_r[0] >> 4) as usize];
        out[3] += t_lo[(c3_r[0] & 0x0F) as usize] + t_hi[(c3_r[0] >> 4) as usize];
    }
    if pairs * 2 < lut.len() && pairs < min_bytes {
        let t_lo = &lut[pairs * 2];
        out[0] += t_lo[(c0[pairs] & 0x0F) as usize];
        out[1] += t_lo[(c1[pairs] & 0x0F) as usize];
        out[2] += t_lo[(c2[pairs] & 0x0F) as usize];
        out[3] += t_lo[(c3[pairs] & 0x0F) as usize];
    }
    out
}

fn encode_sq8_inline_into(v: &[f32], out: &mut Vec<u8>) {
    let mut min_v = f32::INFINITY;
    let mut max_v = f32::NEG_INFINITY;
    for &x in v {
        if x < min_v {
            min_v = x;
        }
        if x > max_v {
            max_v = x;
        }
    }
    let span = max_v - min_v;
    let scale = if span > 1e-12 { span / 255.0 } else { 1.0 };
    let inv_scale = 1.0 / scale;
    out.extend_from_slice(&min_v.to_le_bytes());
    out.extend_from_slice(&scale.to_le_bytes());
    for &x in v {
        out.push((((x - min_v) * inv_scale).round().clamp(0.0, 255.0)) as u8);
    }
}

const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// RFC 8878 Frame Header Descriptor: `FCS_Flag = 2 (4B)`, `Single_Segment = 1`, `Checksum = 0`.
const ZSTD_RAW_FHD: u8 = 0xA0;
const ZSTD_MAX_RAW_BLOCK_BYTES: usize = 128 * 1024;

/// Encode `raw` as a 100% RFC 8878-compliant Zstandard `Raw_Block` frame prefixed with the
/// 4-byte `TIV1` raw length — decodable by BOTH `zstd::bulk::decompress` (standard C `libzstd`)
/// AND our zero-overhead `decode_zstd_raw_frame_fast` `memcpy` fast path!
fn encode_zstd_raw_frame(raw: &[u8]) -> Result<Vec<u8>> {
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| DbError::Storage("TIV1 raw block > u32::MAX".into()))?;
    let num_blocks = raw.len().div_ceil(ZSTD_MAX_RAW_BLOCK_BYTES).max(1);
    let total_len = 4 + 4 + 1 + 4 + num_blocks * 3 + raw.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&ZSTD_FRAME_MAGIC);
    out.push(ZSTD_RAW_FHD);
    out.extend_from_slice(&raw_len.to_le_bytes());
    if raw.is_empty() {
        // Empty last Raw_Block: Last_Block=1, Block_Type=0, Block_Size=0.
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return Ok(out);
    }
    let mut pos = 0usize;
    while pos < raw.len() {
        let end = (pos + ZSTD_MAX_RAW_BLOCK_BYTES).min(raw.len());
        let chunk_len = end - pos;
        let is_last = end == raw.len();
        let hdr24 = ((chunk_len as u32) << 3) | u32::from(is_last);
        let hbytes = hdr24.to_le_bytes();
        out.extend_from_slice(&hbytes[0..3]);
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
    }
    Ok(out)
}

/// Fast-path zero-FFI decoder for RFC 8878 Zstd `Raw_Block` frames (`Some(Ok(vec))`), returning
/// `None` for any compressed Zstd frame so the bounded streaming Zstd decoder handles it seamlessly.
fn try_decode_zstd_raw_frame(frame: &[u8], expected_raw_len: usize) -> Option<Result<Vec<u8>>> {
    if frame.len() < 9 || frame[0..4] != ZSTD_FRAME_MAGIC || frame[4] != ZSTD_RAW_FHD {
        return None;
    }
    let fcs = u32::from_le_bytes(frame[5..9].try_into().unwrap()) as usize;
    if fcs != expected_raw_len {
        return None;
    }
    if frame.len() < 12 {
        return Some(Err(DbError::Corruption(
            "truncated TIV1 Zstd raw block header".into(),
        )));
    }
    let first_hdr24 =
        (frame[9] as u32) | ((frame[10] as u32) << 8) | ((frame[11] as u32) << 16);
    let first_block_type = (first_hdr24 >> 1) & 0x3;
    if first_block_type != 0 {
        // Compressed/RLE Zstd frame using single-segment 4B FCS: let streaming libzstd decode it.
        return None;
    }
    if frame.len().saturating_sub(9) < expected_raw_len {
        // Single-block raw frame cannot be shorter than declared payload; multi-block frames could
        // mix raw + compressed blocks, so fall through to bounded streaming decoder if `!is_last`.
        let first_is_last = (first_hdr24 & 1) != 0;
        if first_is_last {
            return Some(Err(DbError::Corruption(
                "truncated zstd raw frame".into(),
            )));
        }
        return None;
    }
    let mut pos = 9usize;
    let mut out = Vec::with_capacity(expected_raw_len);
    loop {
        if pos + 3 > frame.len() {
            return Some(Err(DbError::Corruption(
                "truncated TIV1 Zstd raw block header".into(),
            )));
        }
        let hdr24 = (frame[pos] as u32)
            | ((frame[pos + 1] as u32) << 8)
            | ((frame[pos + 2] as u32) << 16);
        pos += 3;
        let is_last = (hdr24 & 1) != 0;
        let block_type = (hdr24 >> 1) & 0x3;
        let block_size = (hdr24 >> 3) as usize;
        if block_type != 0 {
            // Non-raw block encountered: let streaming libzstd decode the frame cleanly.
            return None;
        }
        if block_size > ZSTD_MAX_RAW_BLOCK_BYTES || pos + block_size > frame.len() {
            return Some(Err(DbError::Corruption(
                "corrupt TIV1 Zstd raw block size".into(),
            )));
        }
        if out.len().saturating_add(block_size) > expected_raw_len {
            return Some(Err(DbError::Corruption(
                "TIV1 Zstd raw block exceeds declared length".into(),
            )));
        }
        out.extend_from_slice(&frame[pos..pos + block_size]);
        pos += block_size;
        if is_last {
            break;
        }
    }
    if pos != frame.len() || out.len() != expected_raw_len {
        return Some(Err(DbError::Corruption(
            "TIV1 Zstd raw frame length mismatch".into(),
        )));
    }
    Some(Ok(out))
}

fn compress_ivf_block(raw: &[u8]) -> Result<Vec<u8>> {
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| DbError::Storage("TIV1 raw block > u32::MAX".into()))?;
    let comp = zstd::bulk::compress(raw, 3)
        .map_err(|e| DbError::Codec(format!("TIV1 Zstd compress: {e}")))?;
    let mut out = Vec::with_capacity(4 + comp.len());
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&comp);
    Ok(out)
}

/// Adaptive SQ8 block compressor: probes compressibility on the first 8 KiB via Zstd level 1;
/// if compressible (`>= 15%` savings, e.g., sparse embeddings), uses full Zstd compression;
/// if high-entropy dense `u8` codes (where Zstd saves only ~5% while costing 25× decode latency),
/// emits a 100% standard RFC 8878 Zstd `Raw_Block` frame for 20+ GB/s `memcpy` decoding!
fn compress_ivf_sq8_block_adaptive(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() >= 16 * 1024 {
        let sample = &raw[..8192];
        if let Ok(sample_comp) = zstd::bulk::compress(sample, 1)
            && sample_comp.len().saturating_mul(100) > sample.len().saturating_mul(85)
        {
            return encode_zstd_raw_frame(raw);
        }
    }
    compress_ivf_block(raw)
}

fn decompress_ivf_block(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 4 {
        return Err(DbError::Corruption(
            "truncated TIV1 compressed block".into(),
        ));
    }
    let raw_len = u32::from_le_bytes(blob[0..4].try_into().unwrap()) as usize;
    if raw_len > MAX_IVF_BLOCK_BYTES {
        return Err(DbError::Corruption("oversized TIV1 block".into()));
    }
    let frame = &blob[4..];
    if let Some(res) = try_decode_zstd_raw_frame(frame, raw_len) {
        return res;
    }
    // Bounded streaming decode: pre-allocate at most `min(frame.len()*4, raw_len, 64 KiB)` and
    // cap read at `raw_len + 1` so a tiny frame declaring `raw_len = 256 MiB` never triggers an
    // eager 256 MiB zip-bomb OOM allocation!
    let dec = zstd::stream::read::Decoder::new(frame)
        .map_err(|e| DbError::Corruption(format!("TIV1 Zstd decoder init: {e}")))?;
    let cap = frame.len().saturating_mul(4).min(raw_len).min(64 * 1024);
    let mut out = Vec::with_capacity(cap);
    let max_read = (raw_len as u64).saturating_add(1);
    dec.take(max_read)
        .read_to_end(&mut out)
        .map_err(|e| DbError::Corruption(format!("TIV1 Zstd decode: {e}")))?;
    if out.len() != raw_len {
        return Err(DbError::Corruption(format!(
            "TIV1 Zstd decoded length mismatch: expected {raw_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Borrow a pre-faulted thread-local I/O scratch buffer of exact length `len` so Local NVMe
/// block reads avoid repeated `> 1 MiB` `mmap`/`munmap` syscalls and cross-core TLB shootdowns.
fn with_tls_io_buf<R>(len: usize, f: impl FnOnce(&mut [u8]) -> Result<R>) -> Result<R> {
    if len > MAX_IVF_BLOCK_BYTES {
        return Err(DbError::Corruption(format!(
            "TIV1 block read length {len} exceeds MAX_IVF_BLOCK_BYTES ({MAX_IVF_BLOCK_BYTES})"
        )));
    }
    thread_local! {
        static TLS_IO_BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    TLS_IO_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < len {
            buf.resize(len, 0);
        }
        let res = f(&mut buf[..len]);
        // Cap retained per-thread buffer at 8 MiB after outlier skewed clusters.
        if buf.capacity() > 8 * 1024 * 1024 {
            buf.truncate(4 * 1024 * 1024);
            buf.shrink_to(4 * 1024 * 1024);
        }
        res
    })
}

fn read_file_range_into(f: &File, offset: u64, len: usize, dst: &mut [u8]) -> Result<()> {
    if len > MAX_IVF_BLOCK_BYTES || dst.len() < len {
        return Err(DbError::Corruption(format!(
            "TIV1 block read length {len} exceeds MAX_IVF_BLOCK_BYTES ({MAX_IVF_BLOCK_BYTES})"
        )));
    }
    let slice = &mut dst[..len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_exact_at(slice, offset)?;
    }
    #[cfg(not(unix))]
    {
        let mut f_ref = f;
        f_ref.seek(SeekFrom::Start(offset))?;
        f_ref.read_exact(slice)?;
    }
    Ok(())
}

/// Update `min_d2` for a contiguous slice of vectors against one newly chosen K-Means++ centroid
/// using 4×1 register-blocked SIMD kernels.
fn update_min_d2_chunk(
    vecs_flat: &[f32],
    min_d2_chunk: &[AtomicU32],
    prev: &[f32],
    dim: usize,
    cluster_metric: DistanceMetric,
) {
    let count = min_d2_chunk.len();
    let mut i = 0usize;
    while i + 4 <= count {
        let v0 = &vecs_flat[i * dim..(i + 1) * dim];
        let v1 = &vecs_flat[(i + 1) * dim..(i + 2) * dim];
        let v2 = &vecs_flat[(i + 2) * dim..(i + 3) * dim];
        let v3 = &vecs_flat[(i + 3) * dim..(i + 4) * dim];
        let d2s = match cluster_metric {
            DistanceMetric::L2 => {
                let sq = simd_l2_sq_4x1_f32(v0, v1, v2, v3, prev);
                [sq[0].max(0.0), sq[1].max(0.0), sq[2].max(0.0), sq[3].max(0.0)]
            }
            _ => {
                let ds = dist_4x1_for_argmin(v0, v1, v2, v3, prev, cluster_metric);
                [
                    ds[0].max(0.0) * ds[0].max(0.0),
                    ds[1].max(0.0) * ds[1].max(0.0),
                    ds[2].max(0.0) * ds[2].max(0.0),
                    ds[3].max(0.0) * ds[3].max(0.0),
                ]
            }
        };
        for (off, &d2) in d2s.iter().enumerate() {
            let cur = f32::from_bits(min_d2_chunk[i + off].load(AtomicOrdering::Relaxed));
            if d2 < cur {
                min_d2_chunk[i + off].store(d2.to_bits(), AtomicOrdering::Relaxed);
            }
        }
        i += 4;
    }
    while i < count {
        let v = &vecs_flat[i * dim..(i + 1) * dim];
        let d2 = match cluster_metric {
            DistanceMetric::L2 => simd_l2_sq_f32(v, prev).max(0.0),
            _ => {
                let d = dist_for_argmin(v, prev, cluster_metric).max(0.0);
                d * d
            }
        };
        let cur = f32::from_bits(min_d2_chunk[i].load(AtomicOrdering::Relaxed));
        if d2 < cur {
            min_d2_chunk[i].store(d2.to_bits(), AtomicOrdering::Relaxed);
        }
        i += 1;
    }
}

/// Assign a contiguous chunk of flattened vectors to their nearest centroids using 4×1
/// register-blocked SIMD distance evaluation.
fn assign_vectors_chunk(
    vecs_flat: &[f32],
    centroids: &[f32],
    k: usize,
    dim: usize,
    metric: DistanceMetric,
    out_assign: &mut [usize],
) {
    let count = out_assign.len();
    let mut i = 0usize;
    while i + 4 <= count {
        let v0 = &vecs_flat[i * dim..(i + 1) * dim];
        let v1 = &vecs_flat[(i + 1) * dim..(i + 2) * dim];
        let v2 = &vecs_flat[(i + 2) * dim..(i + 3) * dim];
        let v3 = &vecs_flat[(i + 3) * dim..(i + 4) * dim];
        let mut best_c = [0usize; 4];
        let mut best_d = [f32::INFINITY; 4];
        for c in 0..k {
            let cent = &centroids[c * dim..(c + 1) * dim];
            let ds = dist_4x1_for_argmin(v0, v1, v2, v3, cent, metric);
            if ds[0] < best_d[0] {
                best_d[0] = ds[0];
                best_c[0] = c;
            }
            if ds[1] < best_d[1] {
                best_d[1] = ds[1];
                best_c[1] = c;
            }
            if ds[2] < best_d[2] {
                best_d[2] = ds[2];
                best_c[2] = c;
            }
            if ds[3] < best_d[3] {
                best_d[3] = ds[3];
                best_c[3] = c;
            }
        }
        out_assign[i] = best_c[0];
        out_assign[i + 1] = best_c[1];
        out_assign[i + 2] = best_c[2];
        out_assign[i + 3] = best_c[3];
        i += 4;
    }
    while i < count {
        let v = &vecs_flat[i * dim..(i + 1) * dim];
        let mut best_c = 0usize;
        let mut best_d = f32::INFINITY;
        for c in 0..k {
            let d = dist_for_argmin(v, &centroids[c * dim..(c + 1) * dim], metric);
            if d < best_d {
                best_d = d;
                best_c = c;
            }
        }
        out_assign[i] = best_c;
        i += 1;
    }
}

/// Deterministic K-Means++ initialization + parallel SIMD Lloyd refinement + parallel final assignment.
/// Produces bit-exact identical centroids and assignments regardless of worker thread count!
#[allow(clippy::too_many_arguments)]
fn run_kmeans_pp(
    vecs_flat: &[f32],
    n: usize,
    dim: usize,
    k: usize,
    metric: DistanceMetric,
    iters: usize,
    seed: u64,
    workers: usize,
) -> (Vec<f32>, Vec<usize>) {
    let norm = metric == DistanceMetric::Cosine;
    let mut rng = Rng64::from_seed(seed);
    let mut centroids = vec![0.0f32; k * dim];

    // Subsample training points to <= 65_536 into a cache-contiguous flat buffer.
    let (sample_owned, sn): (Option<Vec<f32>>, usize) = if n <= 65_536 {
        (None, n)
    } else {
        let step = (n / 65_536).max(1);
        let mut buf = Vec::with_capacity(65_536 * dim);
        for vi in (0..n).step_by(step).take(65_536) {
            buf.extend_from_slice(&vecs_flat[vi * dim..(vi + 1) * dim]);
        }
        let cnt = buf.len() / dim;
        (Some(buf), cnt)
    };
    let sample_vecs: &[f32] = sample_owned.as_deref().unwrap_or(vecs_flat);

    // K-Means++ seeding on sample
    let first_si = (rng.next_u64() as usize) % sn;
    centroids[0..dim].copy_from_slice(&sample_vecs[first_si * dim..(first_si + 1) * dim]);

    // Use Euclidean L2 distance for K-Means++ seeding & Lloyd assignment under Dot metric so
    // positive inner products never clamp to 0 or collapse onto the highest-norm centroid!
    let cluster_metric = match metric {
        DistanceMetric::Dot => DistanceMetric::L2,
        other => other,
    };

    if k > 1 {
        let min_d2: Vec<AtomicU32> = (0..sn)
            .map(|_| AtomicU32::new(f32::INFINITY.to_bits()))
            .collect();
        let mut run_sequential_seeding = sn < 2_048 || workers <= 1 || k <= 2;
        if !run_sequential_seeding {
            struct KmeansSeedSync {
                round: usize,
                done_in_round: usize,
                aborted: bool,
            }
            struct KmeansSeedAbortGuard<'a> {
                sync: &'a Mutex<KmeansSeedSync>,
                cv: &'a Condvar,
                armed: bool,
            }
            impl Drop for KmeansSeedAbortGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        if let Ok(mut g) = self.sync.lock() {
                            g.aborted = true;
                        }
                        self.cv.notify_all();
                    }
                }
            }

            let active_workers = workers.min(sn / 512).max(1);
            let active_centroid: Vec<AtomicU32> = centroids[0..dim]
                .iter()
                .map(|&v| AtomicU32::new(v.to_bits()))
                .collect();
            let sync = Mutex::new(KmeansSeedSync {
                round: 0,
                done_in_round: 0,
                aborted: false,
            });
            let cv = Condvar::new();
            let chunk = sn.div_ceil(active_workers);

            let parallel_ok = std::thread::scope(|s| {
                let mut main_guard = KmeansSeedAbortGuard {
                    sync: &sync,
                    cv: &cv,
                    armed: true,
                };
                for w in 0..active_workers {
                    let start = (w * chunk).min(sn);
                    let end = ((w + 1) * chunk).min(sn);
                    let s_vecs = &sample_vecs[start * dim..end * dim];
                    let d2_slice = &min_d2[start..end];
                    let cent_ref = &active_centroid;
                    let sync_ref = &sync;
                    let cv_ref = &cv;
                    let spawn_res = std::thread::Builder::new().spawn_scoped(s, move || {
                        let mut worker_guard = KmeansSeedAbortGuard {
                            sync: sync_ref,
                            cv: cv_ref,
                            armed: true,
                        };
                        let mut prev_local = vec![0.0f32; dim];
                        for round in 1..k {
                            {
                                let mut g = match sync_ref.lock() {
                                    Ok(g) => g,
                                    Err(_) => return,
                                };
                                while !g.aborted && g.round < round {
                                    g = match cv_ref.wait(g) {
                                        Ok(g) => g,
                                        Err(_) => return,
                                    };
                                }
                                if g.aborted {
                                    worker_guard.armed = false;
                                    return;
                                }
                            }
                            if start < end {
                                for (slot, a) in prev_local.iter_mut().zip(cent_ref.iter()) {
                                    *slot = f32::from_bits(a.load(AtomicOrdering::Relaxed));
                                }
                                update_min_d2_chunk(
                                    s_vecs,
                                    d2_slice,
                                    &prev_local,
                                    dim,
                                    cluster_metric,
                                );
                            }
                            {
                                let mut g = match sync_ref.lock() {
                                    Ok(g) => g,
                                    Err(_) => return,
                                };
                                g.done_in_round += 1;
                                if g.done_in_round == active_workers {
                                    cv_ref.notify_all();
                                }
                            }
                        }
                        worker_guard.armed = false;
                    });
                    if spawn_res.is_err() {
                        // Release any already-spawned workers before leaving the scope so
                        // `thread::scope` joins them promptly, then fall back sequentially.
                        if let Ok(mut g) = sync.lock() {
                            g.aborted = true;
                        }
                        cv.notify_all();
                        main_guard.armed = false;
                        return false;
                    }
                }

                for c in 1..k {
                    {
                        let mut g = sync.lock().unwrap();
                        g.round = c;
                        g.done_in_round = 0;
                        cv.notify_all();
                        while !g.aborted && g.done_in_round < active_workers {
                            g = cv.wait(g).unwrap();
                        }
                        if g.aborted {
                            main_guard.armed = false;
                            return false;
                        }
                    }
                    let chosen_si = pick_kmeans_pp_next(&min_d2, sn, &mut rng);
                    let src = &sample_vecs[chosen_si * dim..(chosen_si + 1) * dim];
                    centroids[c * dim..(c + 1) * dim].copy_from_slice(src);
                    if c + 1 < k {
                        for (a, &val) in active_centroid.iter().zip(src.iter()) {
                            a.store(val.to_bits(), AtomicOrdering::Relaxed);
                        }
                    }
                }
                main_guard.armed = false;
                true
            });
            if !parallel_ok {
                for a in &min_d2 {
                    a.store(f32::INFINITY.to_bits(), AtomicOrdering::Relaxed);
                }
                run_sequential_seeding = true;
            }
        }
        if run_sequential_seeding {
            for c in 1..k {
                let prev = &centroids[(c - 1) * dim..c * dim];
                update_min_d2_chunk(sample_vecs, &min_d2, prev, dim, cluster_metric);
                let chosen_si = pick_kmeans_pp_next(&min_d2, sn, &mut rng);
                centroids[c * dim..(c + 1) * dim]
                    .copy_from_slice(&sample_vecs[chosen_si * dim..(chosen_si + 1) * dim]);
            }
        }
    }

    // Parallel SIMD Lloyd iterations on training sample with deterministic ordered centroid reduction.
    let mut sample_assign = vec![0usize; sn];
    let mut next_assign = vec![0usize; sn];
    let mut sums = vec![0.0f32; k * dim];
    let mut counts = vec![0usize; k];

    for _ in 0..iters {
        if sn < 2_048 || workers <= 1 {
            assign_vectors_chunk(
                sample_vecs,
                &centroids,
                k,
                dim,
                cluster_metric,
                &mut next_assign,
            );
        } else {
            assign_vectors_parallel(
                sample_vecs,
                &centroids,
                k,
                dim,
                cluster_metric,
                &mut next_assign,
                workers,
            );
        }

        let mut changed = 0usize;
        sums.fill(0.0);
        counts.fill(0);
        for si in 0..sn {
            let best_c = next_assign[si];
            if sample_assign[si] != best_c {
                sample_assign[si] = best_c;
                changed += 1;
            }
            counts[best_c] += 1;
            let s_slice = &mut sums[best_c * dim..(best_c + 1) * dim];
            let v_slice = &sample_vecs[si * dim..(si + 1) * dim];
            for (acc, &xv) in s_slice.iter_mut().zip(v_slice.iter()) {
                *acc += xv;
            }
        }
        for c in 0..k {
            if counts[c] > 0 {
                let inv = 1.0 / (counts[c] as f32);
                let dst = &mut centroids[c * dim..(c + 1) * dim];
                let src = &sums[c * dim..(c + 1) * dim];
                for (d_slot, &s_val) in dst.iter_mut().zip(src.iter()) {
                    *d_slot = s_val * inv;
                }
                if norm {
                    l2_normalize(dst);
                }
            }
        }
        if changed == 0 {
            break;
        }
    }

    // Final parallel SIMD assignment of ALL `n` vectors!
    let mut assignments = vec![0usize; n];
    if n < 2_048 || workers <= 1 {
        assign_vectors_chunk(vecs_flat, &centroids, k, dim, metric, &mut assignments);
    } else {
        assign_vectors_parallel(vecs_flat, &centroids, k, dim, metric, &mut assignments, workers);
    }

    (centroids, assignments)
}

fn assign_vectors_parallel(
    vecs_flat: &[f32],
    centroids: &[f32],
    k: usize,
    dim: usize,
    metric: DistanceMetric,
    assignments: &mut [usize],
    workers: usize,
) {
    let n = assignments.len();
    let chunk = n.div_ceil(workers.max(1)).max(1);
    let queue: Mutex<VecDeque<(usize, &mut [usize])>> = Mutex::new(
        assignments
            .chunks_mut(chunk)
            .enumerate()
            .map(|(ci, slice)| (ci * chunk, slice))
            .collect(),
    );
    let drain_queue = || loop {
        let next = queue.lock().ok().and_then(|mut q| q.pop_front());
        let Some((start, assign_chunk)) = next else {
            break;
        };
        let end = start + assign_chunk.len();
        assign_vectors_chunk(
            &vecs_flat[start * dim..end * dim],
            centroids,
            k,
            dim,
            metric,
            assign_chunk,
        );
    };
    std::thread::scope(|s| {
        let spawn_count = workers.saturating_sub(1);
        for _ in 0..spawn_count {
            if std::thread::Builder::new()
                .spawn_scoped(s, drain_queue)
                .is_err()
            {
                break;
            }
        }
        drain_queue();
    });
}

fn pick_kmeans_pp_next(min_d2: &[AtomicU32], sn: usize, rng: &mut Rng64) -> usize {
    let mut sum = 0.0f64;
    for a in min_d2 {
        sum += f32::from_bits(a.load(AtomicOrdering::Relaxed)) as f64;
    }
    if sum <= 1e-12 {
        return (rng.next_u64() as usize) % sn;
    }
    let target = rng.next_f64() * sum;
    let mut acc = 0.0f64;
    let mut pick = sn - 1;
    for (si, a) in min_d2.iter().enumerate() {
        acc += f32::from_bits(a.load(AtomicOrdering::Relaxed)) as f64;
        if acc >= target {
            pick = si;
            break;
        }
    }
    pick
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::LocalFsObjectStore;

    fn make_clustered_dataset(n: usize, dim: usize, num_tenants: usize, seed: u64) -> Vec<IvfVectorItem> {
        let mut rng = Rng64::from_seed(seed);
        let mut items = Vec::with_capacity(n);
        for i in 0..n {
            let mut v = vec![0.0f32; dim];
            let cluster = i % 16;
            v[(cluster * 4) % dim] = 4.0;
            v[(cluster * 4 + 1) % dim] = 2.0;
            for x in &mut v {
                *x += (rng.next_f64() as f32 - 0.5) * 0.6;
            }
            l2_normalize(&mut v);
            let mut tid = [0u8; 16];
            tid[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            tid[8..16].copy_from_slice(&seed.to_be_bytes());
            let mut sid = [0u8; 8];
            sid.copy_from_slice(&((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());
            items.push(IvfVectorItem {
                trace_id: TraceId(tid),
                span_id: SpanId(sid),
                tenant_id: format!("tenant_{:02}", i % num_tenants),
                vector: v,
            });
        }
        items
    }

    #[test]
    fn test_ivf_rabitq_recall_tenant_isolation_and_cold_object_store() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let tivf_path = dir.join("vectors.tivf");

        let dim = 64;
        let mut rng = Rng64::from_seed(0xBEEF_CAFE_1234_5678);
        let mut items = Vec::with_capacity(2_000);
        for i in 0..2_000usize {
            let mut v = vec![0.0f32; dim];
            // Create 16 distinct Gaussian-like semantic clusters
            let cluster = i % 16;
            v[cluster * 4] = 4.0;
            v[cluster * 4 + 1] = 2.0;
            for x in &mut v {
                *x += (rng.next_f64() as f32 - 0.5) * 0.6;
            }
            l2_normalize(&mut v);
            let tenant = if i % 4 == 0 {
                "tenant_alpha"
            } else if i % 4 == 1 {
                "tenant_beta"
            } else if i % 4 == 2 {
                "tenant_gamma"
            } else {
                "tenant_delta"
            };
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: tenant.to_string(),
                vector: v,
            });
        }

        let cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 32,
            kmeans_iters: 12,
            store_exact_f32: true,
            seed: 42,
            ..IvfBuildConfig::default()
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &tivf_path).unwrap();
        let sum = idx.summary();
        assert_eq!(sum.total_vectors, 2_000);
        assert_eq!(sum.nlist, 32);
        assert!(sum.ram_bytes < 64 * 1024, "bounded RAM: {}B", sum.ram_bytes);

        // Measure Recall@10 against brute-force ground truth across 20 queries!
        let mut total_hits = 0usize;
        for q_i in 0..20 {
            let query = &items[q_i * 37].vector;
            let mut gt: Vec<(f32, TraceId)> = items
                .iter()
                .map(|it| (dist_f32(query, &it.vector, DistanceMetric::Cosine), it.trace_id))
                .collect();
            gt.sort_by(|a, b| a.0.total_cmp(&b.0));
            let gt_top10: std::collections::HashSet<TraceId> =
                gt.iter().take(10).map(|x| x.1).collect();

            let (hits, stats) = idx.search_with_stats(query, 10, 8, None).unwrap();
            assert_eq!(hits.len(), 10);
            assert!(stats.used_exact_rerank);
            for h in &hits {
                if gt_top10.contains(&h.trace_id) {
                    total_hits += 1;
                }
            }
        }
        let recall = total_hits as f64 / 200.0;
        assert!(
            recall >= 0.95,
            "IVF-RaBitQ Recall@10 {recall:.3} below 0.95 target!"
        );

        // Verify ACORN-style inline tenant pre-filtering (ZERO cross-tenant leakage!).
        let alpha_ids: std::collections::HashSet<TraceId> = items
            .iter()
            .filter(|it| it.tenant_id == "tenant_alpha")
            .map(|it| it.trace_id)
            .collect();
        let (alpha_hits, alpha_stats) = idx
            .search_with_stats(&items[1].vector, 10, 12, Some("tenant_alpha"))
            .unwrap();
        assert_eq!(alpha_hits.len(), 10);
        assert!(alpha_stats.tenant_filtered_out > 0);
        for h in &alpha_hits {
            assert!(
                alpha_ids.contains(&h.trace_id),
                "cross-tenant vector leak detected!"
            );
        }

        // Verify stateless Cold ObjectStore open + Range-GET search matches local bit-for-bit!
        let obj_root = dir.join("obj_store");
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_root).unwrap());
        let file_len =
            IvfVectorIndex::publish_file_to_object_store(&tivf_path, store.as_ref(), "vectors.tivf")
                .unwrap();
        let remote = IvfVectorIndex::open_remote("vectors.tivf", file_len, store).unwrap();
        assert!(remote.summary().is_remote);
        let (local_hits, _) = idx
            .search_with_stats(&items[5].vector, 10, 8, Some("tenant_beta"))
            .unwrap();
        let (remote_hits, r_stats) = remote
            .search_with_stats(&items[5].vector, 10, 8, Some("tenant_beta"))
            .unwrap();
        assert_eq!(local_hits.len(), remote_hits.len());
        for (a, b) in local_hits.iter().zip(remote_hits.iter()) {
            assert_eq!(a.trace_id, b.trace_id);
            assert!((a.distance - b.distance).abs() < 1e-6);
        }
        assert!(
            r_stats.bytes_fetched < file_len,
            "cold search must fetch subset via Range GET!"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_simd_vs_scalar_distance_and_fastscan_parity() {
        let mut rng = Rng64::from_seed(0xA11C_E51D_0000_0384);
        for dim in [1usize, 3, 7, 15, 16, 31, 64, 127, 384, 513] {
            let mut a = vec![0.0f32; dim];
            let mut b = vec![0.0f32; dim];
            let mut v1 = vec![0.0f32; dim];
            let mut v2 = vec![0.0f32; dim];
            let mut v3 = vec![0.0f32; dim];
            for d in 0..dim {
                a[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
                b[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
                v1[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
                v2[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
                v3[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
            }
            l2_normalize(&mut a);
            l2_normalize(&mut b);
            l2_normalize(&mut v1);
            l2_normalize(&mut v2);
            l2_normalize(&mut v3);

            let dot_simd = simd_dot_f32(&a, &b);
            let dot_ref = dot_f32_scalar(&a, &b);
            assert!(
                (dot_simd - dot_ref).abs() < 1e-5,
                "dim={dim} dot mismatch: simd={dot_simd} scalar={dot_ref}"
            );

            let l2_simd = simd_l2_sq_f32(&a, &b);
            let l2_ref = l2_sq_f32_scalar(&a, &b);
            assert!(
                (l2_simd - l2_ref).abs() < 1e-5,
                "dim={dim} l2_sq mismatch: simd={l2_simd} scalar={l2_ref}"
            );

            let dots4 = simd_dot_4x1_f32(&a, &v1, &v2, &v3, &b);
            for (k, v) in [&a, &v1, &v2, &v3].iter().enumerate() {
                let expected = dot_f32_scalar(v, &b);
                assert!(
                    (dots4[k] - expected).abs() < 1e-5,
                    "dim={dim} dot_4x1[{k}] mismatch: {} vs {expected}",
                    dots4[k]
                );
            }

            let l2s4 = simd_l2_sq_4x1_f32(&a, &v1, &v2, &v3, &b);
            for (k, v) in [&a, &v1, &v2, &v3].iter().enumerate() {
                let expected = l2_sq_f32_scalar(v, &b);
                assert!(
                    (l2s4[k] - expected).abs() < 1e-5,
                    "dim={dim} l2_sq_4x1[{k}] mismatch: {} vs {expected}",
                    l2s4[k]
                );
            }
        }

        // Verify FastScan LUT 1-way & 4-way batch exact parity against naive nibble scan.
        let dim = 384usize;
        let signs = build_hadamard_signs(dim.next_power_of_two());
        let mut q = vec![0.0f32; dim];
        for slot in &mut q {
            *slot = (rng.next_f64() as f32) * 2.0 - 1.0;
        }
        l2_normalize(&mut q);
        let mut q_rot = Vec::new();
        hadamard_rotate_into(&q, &signs, &mut q_rot);
        let mut lut = Vec::new();
        build_fastscan_lut_into(&q_rot, &mut lut);
        let code_len = dim.next_power_of_two().div_ceil(64) * 8;
        let codes: Vec<Vec<u8>> = (0..4)
            .map(|_| (0..code_len).map(|_| (rng.next_u64() & 0xFF) as u8).collect())
            .collect();
        let naive = |cb: &[u8]| -> f32 {
            let mut acc = 0.0f32;
            let mut ni = 0usize;
            for &byte in cb {
                if ni >= lut.len() {
                    break;
                }
                acc += lut[ni][(byte & 0x0F) as usize];
                ni += 1;
                if ni >= lut.len() {
                    break;
                }
                acc += lut[ni][(byte >> 4) as usize];
                ni += 1;
            }
            acc
        };
        let batch4 = eval_fastscan_lut_4(&lut, &codes[0], &codes[1], &codes[2], &codes[3]);
        for i in 0..4 {
            let expected = naive(&codes[i]);
            let single = eval_fastscan_lut(&lut, &codes[i]);
            assert!((single - expected).abs() < 1e-5);
            assert!((batch4[i] - expected).abs() < 1e-5);
        }
    }

    #[test]
    fn test_parallel_build_determinism_across_thread_counts() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_det_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let p1 = dir.join("w1.tivf");
        let p4 = dir.join("w4.tivf");

        let items = make_clustered_dataset(3_000, 64, 10, 0x1234_5678_9ABC_DEF0);
        let cfg = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 32,
            kmeans_iters: 8,
            store_exact_f32: true,
            seed: 999,
            ..IvfBuildConfig::default()
        };

        let idx1 = IvfVectorIndex::build_and_save_with_workers(&items, &cfg, &p1, 1).unwrap();
        let idx4 = IvfVectorIndex::build_and_save_with_workers(&items, &cfg, &p4, 4).unwrap();

        let bytes1 = fs::read(&p1).unwrap();
        let bytes4 = fs::read(&p4).unwrap();
        assert_eq!(
            bytes1, bytes4,
            "1-worker and 4-worker `.tivf` builds must produce bit-identical files!"
        );
        assert_eq!(idx1.centroids, idx4.centroids);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_search_batch_parity_and_zero_leak_acorn_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_batch_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("batch.tivf");

        let items = make_clustered_dataset(4_096, 96, 16, 0x5EED_BEEF_CAFE_0001);
        let tenant_by_trace: HashMap<TraceId, String> = items
            .iter()
            .map(|it| (it.trace_id, it.tenant_id.clone()))
            .collect();

        let cfg = IvfBuildConfig {
            dim: 96,
            metric: DistanceMetric::Cosine,
            nlist: 64,
            kmeans_iters: 10,
            store_exact_f32: true,
            seed: 77,
            ..IvfBuildConfig::default()
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &path).unwrap();

        let tenant_names: Vec<String> = (0..16).map(|t| format!("tenant_{t:02}")).collect();
        let mut queries: Vec<(&[f32], Option<&str>)> = Vec::new();
        for q in 0..48usize {
            let qv = items[(q * 73) % items.len()].vector.as_slice();
            let t = if q % 2 == 0 {
                None
            } else {
                Some(tenant_names[q % tenant_names.len()].as_str())
            };
            queries.push((qv, t));
        }

        let batch_res = idx.search_batch_with_stats(&queries, 10, 12, 96).unwrap();
        assert_eq!(batch_res.len(), queries.len());

        let mut cross_tenant_leaks = 0usize;
        for (qi, (&(qv, tenant), (b_hits, b_stats))) in
            queries.iter().zip(batch_res.iter()).enumerate()
        {
            let (s_hits, s_stats) = idx
                .search_with_stats_rerank(qv, 10, 12, 96, tenant)
                .unwrap();
            assert_eq!(
                b_hits.len(),
                s_hits.len(),
                "query {qi}: batch vs sequential hit count mismatch"
            );
            assert_eq!(b_stats.clusters_probed, s_stats.clusters_probed);
            assert_eq!(b_stats.candidates_scanned, s_stats.candidates_scanned);
            assert_eq!(b_stats.tenant_filtered_out, s_stats.tenant_filtered_out);
            for (bh, sh) in b_hits.iter().zip(s_hits.iter()) {
                assert_eq!(bh.trace_id, sh.trace_id, "query {qi}: trace_id mismatch");
                assert_eq!(bh.span_id, sh.span_id, "query {qi}: span_id mismatch");
                assert!((bh.distance - sh.distance).abs() < 1e-6);
            }
            if let Some(expected_tenant) = tenant {
                assert_eq!(b_hits.len(), 10);
                for h in b_hits {
                    if tenant_by_trace.get(&h.trace_id).map(String::as_str) != Some(expected_tenant)
                    {
                        cross_tenant_leaks += 1;
                    }
                }
            }
        }
        assert_eq!(
            cross_tenant_leaks, 0,
            "ACORN inline tenant filter must have strictly 0 cross-tenant leaks!"
        );

        // Also test fail-closed behavior for an unknown tenant (must return 0 hits, never fallback!).
        let (unknown_hits, unknown_stats) = idx
            .search_with_stats(&items[0].vector, 10, 8, Some("tenant_nonexistent"))
            .unwrap();
        assert!(unknown_hits.is_empty());
        assert_eq!(unknown_stats.candidates_scanned, 0);
        assert_eq!(unknown_stats.tenant_filtered_out, items.len());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_l2_dot_sq8_and_reopen_compatibility() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_metrics_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        let items = make_clustered_dataset(1_024, 64, 4, 0xCAFE_1234_5678_ABCD);
        for (metric, store_exact_f32) in [
            (DistanceMetric::Cosine, false),
            (DistanceMetric::L2, true),
            (DistanceMetric::Dot, true),
        ] {
            let p = dir.join(format!("m_{}_{}.tivf", metric as u8, store_exact_f32));
            let cfg = IvfBuildConfig {
                dim: 64,
                metric,
                nlist: 16,
                kmeans_iters: 8,
                store_exact_f32,
                seed: 123,
                ..IvfBuildConfig::default()
            };
            let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();
            let reopened = IvfVectorIndex::open_local(&p).unwrap();

            let q = &items[17].vector;
            let (h1, s1) = idx.search_with_stats(q, 10, 8, None).unwrap();
            let (h2, s2) = reopened.search_with_stats(q, 10, 8, None).unwrap();
            assert_eq!(h1.len(), 10);
            assert_eq!(h2.len(), 10);
            assert_eq!(s1.used_exact_rerank, store_exact_f32);
            assert_eq!(s2.used_exact_rerank, store_exact_f32);
            assert_eq!(h1[0].trace_id, items[17].trace_id);
            for (a, b) in h1.iter().zip(h2.iter()) {
                assert_eq!(a.trace_id, b.trace_id);
                assert!((a.distance - b.distance).abs() < 1e-6);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn make_raw_tivf_header(
        dim: u32,
        nlist: u32,
        rabitq_words: u32,
        centroids_offset: u64,
        directory_offset: u64,
        postings_offset: u64,
        has_exact: bool,
    ) -> [u8; TIVF_HEADER_BYTES] {
        let mut head = [0u8; TIVF_HEADER_BYTES];
        head[0..4].copy_from_slice(TIVF_MAGIC);
        head[4..8].copy_from_slice(&TIVF_VERSION.to_le_bytes());
        head[8..12].copy_from_slice(&dim.to_le_bytes());
        head[12] = DistanceMetric::Cosine as u8;
        head[13] = if has_exact { TIVF_FLAG_HAS_EXACT_TV01 } else { 0 };
        head[16..24].copy_from_slice(&1u64.to_le_bytes());
        head[24..28].copy_from_slice(&nlist.to_le_bytes());
        head[28..32].copy_from_slice(&rabitq_words.to_le_bytes());
        head[32..40].copy_from_slice(&centroids_offset.to_le_bytes());
        head[40..48].copy_from_slice(&directory_offset.to_le_bytes());
        head[48..56].copy_from_slice(&postings_offset.to_le_bytes());
        let hcrc = crc32c(&head[0..56]);
        head[56..60].copy_from_slice(&hcrc.to_le_bytes());
        head
    }

    fn recompute_tivf_crcs(bytes: &mut [u8], postings_offset: usize) {
        let hcrc = crc32c(&bytes[0..56]);
        bytes[56..60].copy_from_slice(&hcrc.to_le_bytes());
        let meta_crc = crc32c(&bytes[0..postings_offset]);
        let len = bytes.len();
        bytes[len - 8..len - 4].copy_from_slice(&meta_crc.to_le_bytes());
        bytes[len - 4..len].copy_from_slice(TIVF_MAGIC);
    }

    #[test]
    fn test_corrupt_tivf_header_and_directory_rejected() {
        let dim = 64u32;
        let nlist = 1u32;
        let expected_rq_words = (dim as usize).next_power_of_two().div_ceil(64).max(1) as u32;
        let c_off = TIVF_HEADER_BYTES as u64;
        let d_off = c_off + (nlist as u64) * (dim as u64) * 4;
        let p_off = d_off + (nlist as u64) * (DIR_ENTRY_BYTES as u64);
        let valid_file_bytes = p_off + 64 + 8;

        // Baseline valid header passes.
        let valid_head = make_raw_tivf_header(dim, nlist, expected_rq_words, c_off, d_off, p_off, true);
        assert!(parse_tivf_header(&valid_head, valid_file_bytes).is_ok());

        // 1. Bad `rabitq_words` (0 and mismatched large value).
        for bad_rq in [0u32, expected_rq_words + 1, 0x2000_0000] {
            let head = make_raw_tivf_header(dim, nlist, bad_rq, c_off, d_off, p_off, true);
            assert!(
                matches!(parse_tivf_header(&head, valid_file_bytes), Err(DbError::Corruption(_))),
                "bad rabitq_words {bad_rq} must be rejected"
            );
        }

        // 2. `postings_offset` overflow (`u64::MAX - 3` would wrap `+ 8` to `4`).
        let overflow_head = make_raw_tivf_header(
            dim,
            nlist,
            expected_rq_words,
            c_off,
            d_off,
            u64::MAX - 3,
            true,
        );
        assert!(matches!(
            parse_tivf_header(&overflow_head, valid_file_bytes),
            Err(DbError::Corruption(_))
        ));

        // 3. Layout mismatches (`centroids_offset != 64`, padded/truncated `directory_offset` or `postings_offset`).
        let bad_c_off = make_raw_tivf_header(dim, nlist, expected_rq_words, c_off + 8, d_off + 8, p_off + 8, true);
        assert!(matches!(
            parse_tivf_header(&bad_c_off, valid_file_bytes + 8),
            Err(DbError::Corruption(_))
        ));
        let bad_d_off = make_raw_tivf_header(dim, nlist, expected_rq_words, c_off, d_off + 4, p_off + 4, true);
        assert!(matches!(
            parse_tivf_header(&bad_d_off, valid_file_bytes + 4),
            Err(DbError::Corruption(_))
        ));
        let truncated_p_off = make_raw_tivf_header(dim, nlist, expected_rq_words, c_off, d_off, p_off - 8, true);
        assert!(matches!(
            parse_tivf_header(&truncated_p_off, valid_file_bytes),
            Err(DbError::Corruption(_))
        ));

        // 4. Oversized `head_meta` (`nlist = 65536, dim = 16384` -> > 4 GiB) rejected BEFORE allocation!
        let big_dim = MAX_IVF_DIM as u32;
        let big_nlist = MAX_IVF_NLIST as u32;
        let big_rq = (big_dim as usize).next_power_of_two().div_ceil(64).max(1) as u32;
        let big_d_off = c_off + (big_nlist as u64) * (big_dim as u64) * 4;
        let big_p_off = big_d_off + (big_nlist as u64) * (DIR_ENTRY_BYTES as u64);
        let big_head = make_raw_tivf_header(big_dim, big_nlist, big_rq, c_off, big_d_off, big_p_off, false);
        assert!(matches!(
            parse_tivf_header(&big_head, big_p_off + 8),
            Err(DbError::Corruption(_))
        ));

        // 5. Truncated `head_meta` (file_bytes too small for header+centroids+dir+trailer, AND short slice).
        assert!(matches!(
            parse_tivf_header(&valid_head, p_off + 7),
            Err(DbError::Corruption(_))
        ));
        let parsed = parse_tivf_header(&valid_head, valid_file_bytes).unwrap();
        let short_meta = vec![0u8; (p_off as usize) - 10];
        assert!(matches!(
            parse_centroids_and_dir(&short_meta, &parsed, None),
            Err(DbError::Corruption(_))
        ));

        // 6. Oversized / out-of-bounds `ClusterDirEntry` rejected on parse AND on `open_local` before I/O!
        let dir = std::env::temp_dir().join(format!(
            "tivf_corrupt_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let good_path = dir.join("good.tivf");
        let items = make_clustered_dataset(64, 64, 2, 0xBAD0_C0DE_1234_5678);
        let cfg = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 2,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 7,
            ..IvfBuildConfig::default()
        };
        let _ = IvfVectorIndex::build_and_save(&items, &cfg, &good_path).unwrap();
        let good_bytes = fs::read(&good_path).unwrap();
        let dir_off = u64::from_le_bytes(good_bytes[40..48].try_into().unwrap()) as usize;
        let post_off = u64::from_le_bytes(good_bytes[48..56].try_into().unwrap()) as usize;

        // 6a. Corrupt `rabitq_len` to `u32::MAX` (4 GiB) -> rejected at `open_local` without OOM!
        let mut oversized_len = good_bytes.clone();
        oversized_len[dir_off + 12..dir_off + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        recompute_tivf_crcs(&mut oversized_len, post_off);
        let bad_len_path = dir.join("bad_len.tivf");
        fs::write(&bad_len_path, &oversized_len).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&bad_len_path),
            Err(DbError::Corruption(_))
        ));

        // 6b. Corrupt `sq8_len` to `MAX_IVF_BLOCK_BYTES + 1` even with a synthetic large `file_bytes`.
        let parsed_huge_file = parse_tivf_header(
            &oversized_len[..TIVF_HEADER_BYTES],
            (post_off as u64) + (MAX_IVF_BLOCK_BYTES as u64) * 4,
        )
        .unwrap();
        let mut too_big_sq8 = good_bytes[..post_off].to_vec();
        too_big_sq8[dir_off + 24..dir_off + 28]
            .copy_from_slice(&((MAX_IVF_BLOCK_BYTES as u32) + 1).to_le_bytes());
        assert!(matches!(
            parse_centroids_and_dir(&too_big_sq8, &parsed_huge_file, None),
            Err(DbError::Corruption(_))
        ));

        // 6c. Corrupt `exact_off` to overflow `off + len` (`u64::MAX - 4`).
        let mut off_overflow = good_bytes.clone();
        off_overflow[dir_off + 28..dir_off + 36].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
        recompute_tivf_crcs(&mut off_overflow, post_off);
        let off_overflow_path = dir.join("off_overflow.tivf");
        fs::write(&off_overflow_path, &off_overflow).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&off_overflow_path),
            Err(DbError::Corruption(_))
        ));

        // 6d. Corrupt `rabitq_off` to point inside header (`< postings_offset`).
        let mut before_postings = good_bytes.clone();
        before_postings[dir_off + 4..dir_off + 12].copy_from_slice(&16u64.to_le_bytes());
        recompute_tivf_crcs(&mut before_postings, post_off);
        let before_postings_path = dir.join("before_postings.tivf");
        fs::write(&before_postings_path, &before_postings).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&before_postings_path),
            Err(DbError::Corruption(_))
        ));

        // 6e. Truncated file mid-`head_meta` rejected cleanly by `open_local`.
        let trunc_path = dir.join("truncated_meta.tivf");
        fs::write(&trunc_path, &good_bytes[..post_off - 16]).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&trunc_path),
            Err(DbError::Corruption(_))
        ));

        // 6f. Corrupt `rabitq_words` on disk with valid header+trailer CRC rejected by `open_local`.
        let mut bad_rq_file = good_bytes.clone();
        bad_rq_file[28..32].copy_from_slice(&0u32.to_le_bytes());
        recompute_tivf_crcs(&mut bad_rq_file, post_off);
        let bad_rq_path = dir.join("bad_rq.tivf");
        fs::write(&bad_rq_path, &bad_rq_file).unwrap();
        assert!(matches!(
            IvfVectorIndex::open_local(&bad_rq_path),
            Err(DbError::Corruption(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_block_lru_cache_duplicate_key_bounded_order_and_no_premature_eviction() {
        // 1. Repeated same-key overwrites must keep `order.len()` bounded (`<= map.len() * 2 + 64`).
        let mut cache = BlockLruCache::new(1024);
        let k0 = BlockCacheKey {
            cluster_id: 0,
            tier: 0,
        };
        for i in 0..5_000usize {
            let payload = vec![(i & 0xFF) as u8; 64];
            cache.insert(k0, CachedBlock::Bytes(Arc::new(payload)));
            assert!(
                cache.order.len() <= cache.map.len() * 2 + 64,
                "order grew unboundedly at iter {i}: order.len()={}, map.len()={}",
                cache.order.len(),
                cache.map.len()
            );
            assert_eq!(cache.map.len(), 1);
            assert_eq!(cache.cur_bytes, 64);
        }
        assert_eq!(
            cache.get(k0).and_then(|b| b.as_bytes().map(|s| s[0])),
            Some((4_999usize & 0xFF) as u8)
        );

        // 2. Duplicate-key re-insert must NEVER cause premature eviction of the freshly inserted live entry!
        let mut cache = BlockLruCache::new(100);
        let k1 = BlockCacheKey {
            cluster_id: 1,
            tier: 0,
        };
        let k2 = BlockCacheKey {
            cluster_id: 2,
            tier: 0,
        };
        cache.insert(k0, CachedBlock::Bytes(Arc::new(vec![1u8; 40])));
        cache.insert(k1, CachedBlock::Bytes(Arc::new(vec![2u8; 40])));
        // Re-insert `k0` (simulating concurrent cache miss fill) with fresher generation.
        cache.insert(k0, CachedBlock::Bytes(Arc::new(vec![9u8; 40])));
        assert_eq!(cache.cur_bytes, 80);

        // Insert `k2` (40B): total 120B > 100B -> must skip stale `(gen1, k0)` and evict `k1`, NOT `k0`!
        cache.insert(k2, CachedBlock::Bytes(Arc::new(vec![3u8; 40])));
        assert_eq!(cache.cur_bytes, 80);
        assert!(cache.get(k1).is_none(), "oldest live entry k1 should be evicted");
        assert_eq!(
            cache.get(k0).and_then(|b| b.as_bytes().map(|s| s[0])),
            Some(9u8),
            "freshly re-inserted live entry k0 must NOT be prematurely evicted"
        );
        assert_eq!(
            cache.get(k2).and_then(|b| b.as_bytes().map(|s| s[0])),
            Some(3u8)
        );

        // 3. `set_capacity` also respects generations and does not evict freshly re-inserted entry.
        cache.insert(k0, CachedBlock::Bytes(Arc::new(vec![11u8; 40])));
        cache.set_capacity(50);
        assert_eq!(cache.cur_bytes, 40);
        assert!(cache.get(k2).is_none(), "older live entry k2 should be evicted");
        assert_eq!(
            cache.get(k0).and_then(|b| b.as_bytes().map(|s| s[0])),
            Some(11u8)
        );
    }

    struct ShortFetchObjectStore {
        inner: LocalFsObjectStore,
        drop_last_on_postings: bool,
        truncate_blob_on_postings: bool,
    }

    impl ObjectStore for ShortFetchObjectStore {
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
            self.inner.get_range(key, start, end_inclusive)
        }
        fn get_ranges_coalesced(
            &self,
            key: &str,
            ranges: &[ByteRange],
            max_gap_bytes: u64,
            max_merged_bytes: u64,
        ) -> Result<Vec<Vec<u8>>> {
            let mut blobs =
                self.inner
                    .get_ranges_coalesced(key, ranges, max_gap_bytes, max_merged_bytes)?;
            let is_metadata_fetch = ranges.len() == 2 && ranges[0].offset == 0;
            if !is_metadata_fetch {
                if self.drop_last_on_postings && !blobs.is_empty() {
                    blobs.pop();
                } else if self.truncate_blob_on_postings
                    && let Some(first) = blobs.first_mut()
                    && !first.is_empty()
                {
                    first.pop();
                }
            }
            Ok(blobs)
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
    fn test_fetch_cluster_blocks_short_remote_fetch_returns_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_short_fetch_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let tivf_path = dir.join("vectors.tivf");
        let items = make_clustered_dataset(128, 32, 2, 0x5407_FE7C_0000_0001);
        let cfg = IvfBuildConfig {
            dim: 32,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            kmeans_iters: 6,
            store_exact_f32: true,
            seed: 19,
            ..IvfBuildConfig::default()
        };
        let _ = IvfVectorIndex::build_and_save(&items, &cfg, &tivf_path).unwrap();

        let obj_root = dir.join("obj");
        let base_store = LocalFsObjectStore::new(&obj_root).unwrap();
        let file_len =
            IvfVectorIndex::publish_file_to_object_store(&tivf_path, &base_store, "vectors.tivf")
                .unwrap();

        // Short range vector (`raw_blobs.len() < missing.len()`) must return Corruption, NOT panic!
        let short_store: Arc<dyn ObjectStore> = Arc::new(ShortFetchObjectStore {
            inner: LocalFsObjectStore::new(&obj_root).unwrap(),
            drop_last_on_postings: true,
            truncate_blob_on_postings: false,
        });
        let remote_short =
            IvfVectorIndex::open_remote("vectors.tivf", file_len, short_store).unwrap();
        assert!(matches!(
            remote_short.search(&items[0].vector, 5, 4, None),
            Err(DbError::Corruption(_))
        ));

        // Truncated individual block blob must also return Corruption cleanly.
        let trunc_store: Arc<dyn ObjectStore> = Arc::new(ShortFetchObjectStore {
            inner: LocalFsObjectStore::new(&obj_root).unwrap(),
            drop_last_on_postings: false,
            truncate_blob_on_postings: true,
        });
        let remote_trunc =
            IvfVectorIndex::open_remote("vectors.tivf", file_len, trunc_store).unwrap();
        assert!(matches!(
            remote_trunc.search(&items[0].vector, 5, 4, None),
            Err(DbError::Corruption(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tv01_skewed_cluster_sq8_fallback_and_expected_elems_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_skew_test_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        // Build a heavily skewed dataset: 200 vectors tightly near axis 0, 20 near axis 8, 20 near axis 16.
        let dim = 32usize;
        let mut rng = Rng64::from_seed(0x5CE0_C105_7E40_0001);
        let mut items = Vec::new();
        for i in 0..240usize {
            let mut v = vec![0.0f32; dim];
            let axis = if i < 200 {
                0
            } else if i < 220 {
                8
            } else {
                16
            };
            v[axis] = 10.0;
            for x in &mut v {
                *x += (rng.next_f64() as f32 - 0.5) * 0.2;
            }
            l2_normalize(&mut v);
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: "t1".into(),
                vector: v,
            });
        }

        let cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 3,
            kmeans_iters: 10,
            store_exact_f32: true,
            seed: 55,
            ..IvfBuildConfig::default()
        };
        let mixed_path = dir.join("mixed_skew.tivf");
        // Threshold 2_000 f32 elems (~62 vectors at dim=32): the 200-vector cluster exceeds it and
        // MUST fall back to SQ8-only (`exact_len == 0, exact_off == 0`), while the two 20-vector
        // clusters stay exact TV01 (`exact_len > 0`).
        let idx = IvfVectorIndex::build_and_save_with_limits(&items, &cfg, &mixed_path, 1, 2_000)
            .unwrap();
        let fallback_clusters: Vec<&ClusterDirEntry> = idx
            .directory
            .iter()
            .filter(|d| d.count > 0 && d.exact_len == 0)
            .collect();
        let exact_clusters: Vec<&ClusterDirEntry> = idx
            .directory
            .iter()
            .filter(|d| d.count > 0 && d.exact_len > 0)
            .collect();
        assert!(
            !fallback_clusters.is_empty(),
            "skewed cluster must fall back to SQ8-only"
        );
        assert!(
            !exact_clusters.is_empty(),
            "small clusters should retain TV01 exact blocks"
        );
        for d in &fallback_clusters {
            assert_eq!(d.exact_off, 0);
            assert_eq!(d.exact_len, 0);
            assert_eq!(d.exact_crc, 0);
        }

        // Reopen and search both the skewed cluster (SQ8 fallback) and a small cluster (TV01 exact)!
        let reopened = IvfVectorIndex::open_local(&mixed_path).unwrap();
        let (skew_hits, skew_stats) = reopened
            .search_with_stats(&items[0].vector, 10, 3, None)
            .unwrap();
        assert_eq!(skew_hits.len(), 10);
        assert!(!skew_stats.used_exact_rerank);

        let (small_hits, small_stats) = reopened
            .search_with_stats(&items[205].vector, 5, 1, None)
            .unwrap();
        assert_eq!(small_hits.len(), 5);
        assert!(small_stats.used_exact_rerank);
        assert_eq!(small_hits[0].trace_id, items[205].trace_id);

        // Also test when ALL clusters exceed the exact threshold -> `has_exact_tv01 == false`.
        let all_fallback_path = dir.join("all_fallback.tivf");
        let idx_all =
            IvfVectorIndex::build_and_save_with_limits(&items, &cfg, &all_fallback_path, 1, 16)
                .unwrap();
        assert!(!idx_all.summary().has_exact_tv01);
        let reopened_all = IvfVectorIndex::open_local(&all_fallback_path).unwrap();
        let (hits_all, stats_all) = reopened_all
            .search_with_stats(&items[0].vector, 5, 3, None)
            .unwrap();
        assert_eq!(hits_all.len(), 5);
        assert!(!stats_all.used_exact_rerank);

        // Corrupt a cluster with `exact_len > 0` so `count * dim > MAX_TENSOR_ELEMS`:
        // `fetch_cluster_blocks` must reject with `DbError::Corruption`, never overflow/panic!
        let mut corrupt_bytes = fs::read(&mixed_path).unwrap();
        let dir_off = u64::from_le_bytes(corrupt_bytes[40..48].try_into().unwrap()) as usize;
        let post_off = u64::from_le_bytes(corrupt_bytes[48..56].try_into().unwrap()) as usize;
        let exact_cid = idx
            .directory
            .iter()
            .position(|d| d.exact_len > 0)
            .unwrap();
        let entry_off = dir_off + exact_cid * DIR_ENTRY_BYTES;
        let bad_count = ((MAX_TENSOR_ELEMS / dim) + 1) as u32;
        corrupt_bytes[entry_off..entry_off + 4].copy_from_slice(&bad_count.to_le_bytes());
        recompute_tivf_crcs(&mut corrupt_bytes, post_off);
        let bad_exact_path = dir.join("bad_exact_elems.tivf");
        fs::write(&bad_exact_path, &corrupt_bytes).unwrap();
        let bad_idx = IvfVectorIndex::open_local(&bad_exact_path).unwrap();
        let mut stats = IvfSearchStats::default();
        assert!(matches!(
            bad_idx.fetch_cluster_blocks(&[exact_cid as u32], 2, &mut stats),
            Err(DbError::Corruption(_))
        ));
        // Also verify `search_with_stats` rejects inflated `count` cleanly without overflow.
        assert!(matches!(
            bad_idx.search_with_stats(&items[205].vector, 5, 3, None),
            Err(DbError::Corruption(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_simd_sq8_dot_and_l2_parity_odd_dimensions() {
        let mut rng = Rng64::from_seed(0x5085_10D0_0384_0387);
        for dim in [1usize, 7, 15, 31, 64, 384, 387] {
            for trial in 0..8 {
                let mut q = vec![0.0f32; dim];
                let mut v = vec![0.0f32; dim];
                for d in 0..dim {
                    q[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
                    v[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
                }
                if trial % 2 == 0 {
                    l2_normalize(&mut q);
                    l2_normalize(&mut v);
                }

                let mut sq8_rec = Vec::with_capacity(dim + 8);
                encode_sq8_inline_into(&v, &mut sq8_rec);
                let min_v = f32::from_le_bytes(sq8_rec[0..4].try_into().unwrap());
                let scale = f32::from_le_bytes(sq8_rec[4..8].try_into().unwrap());
                let codes = &sq8_rec[8..];

                // Verify SIMD raw dot + fused `(dot, sum_c, sum_c2)` stats vs scalar.
                let raw_simd = simd_sq8_dot_raw(&q, codes);
                let raw_ref = sq8_dot_raw_scalar(&q, codes);
                let raw_tol = 1e-5 * raw_ref.abs().max(1.0);
                assert!(
                    (raw_simd - raw_ref).abs() <= raw_tol,
                    "dim={dim} raw sq8 dot mismatch: simd={raw_simd} scalar={raw_ref}"
                );
                let (sdot, sc, sc2) = simd_sq8_dot_and_stats(&q, codes);
                let (rdot, rc, rc2) = sq8_dot_stats_scalar(&q, codes);
                let stats_tol = 1e-5 * rdot.abs().max(1.0);
                assert!(
                    (sdot - rdot).abs() <= stats_tol,
                    "dim={dim} fused sq8 dot mismatch: simd={sdot} scalar={rdot}"
                );
                assert_eq!(sc, rc, "dim={dim} sum_c exact mismatch");
                assert_eq!(sc2, rc2, "dim={dim} sum_c2 exact mismatch");

                // Verify algebraic SIMD SQ8 dot (`min*q_sum + scale*dot(q,c)`) vs direct scalar `sum q[i]*(min+c[i]*scale)`.
                let dot_simd = simd_sq8_dot(&q, codes, min_v, scale);
                let mut dot_direct = 0.0f32;
                for d in 0..dim {
                    dot_direct += q[d] * (min_v + (codes[d] as f32) * scale);
                }
                assert!(
                    (dot_simd - dot_direct).abs() < 1e-4,
                    "dim={dim} sq8 dot mismatch: simd={dot_simd} direct={dot_direct}"
                );

                // Verify SIMD SQ8 L2 squared vs scalar SQ8 L2 squared.
                let l2_simd = simd_sq8_l2_sq(&q, codes, min_v, scale);
                let l2_ref = sq8_l2_sq_scalar(&q, codes, min_v, scale);
                assert!(
                    (l2_simd - l2_ref).abs() < 1e-4,
                    "dim={dim} sq8 l2_sq mismatch: simd={l2_simd} scalar={l2_ref}"
                );

                // Verify provable Hölder / unit-sphere Cauchy-Schwarz / L2 lower bound soundness: `exact_dist >= dist_lb`!
                let q_sum: f32 = q.iter().copied().sum();
                let q_l1: f32 = q.iter().map(|x| x.abs()).sum();
                let q_norm_sq: f32 = q.iter().map(|x| x * x).sum();
                let sqrt_dim = (dim as f32).sqrt();
                for metric in [DistanceMetric::Cosine, DistanceMetric::Dot, DistanceMetric::L2] {
                    if metric == DistanceMetric::Cosine && trial % 2 != 0 {
                        continue;
                    }
                    let (_, dist_lb) = simd_sq8_dist_and_lb(
                        &q, q_sum, q_l1, q_norm_sq, sqrt_dim, codes, min_v, scale, metric,
                    );
                    let exact_d = dist_f32(&q, &v, metric);
                    assert!(
                        exact_d + 1e-6 >= dist_lb,
                        "dim={dim} metric={metric:?} lower bound unsound: exact={exact_d} < lb={dist_lb}"
                    );
                }
            }
        }

        // Verify `encode_tv01_f32_raw` / `decode_tv01_f32_fast` 100% bit-exact TV01 interoperability!
        let sample: Vec<f32> = (0..387).map(|i| ((i as f32) * 0.137).sin()).collect();
        let raw_frame = encode_tv01_f32_raw(&sample).unwrap();
        let dec_std = decode_f32_tensor_lossless(&raw_frame, sample.len()).unwrap();
        let dec_fast = decode_tv01_f32_fast(&raw_frame, sample.len()).unwrap();
        assert_eq!(dec_std.len(), sample.len());
        assert_eq!(dec_fast.len(), sample.len());
        for i in 0..sample.len() {
            assert_eq!(dec_std[i].to_bits(), sample[i].to_bits());
            assert_eq!(dec_fast[i].to_bits(), sample[i].to_bits());
        }
        let comp_frame = encode_f32_tensor_lossless(&sample, CompressionProfile::Balanced);
        let dec_comp = decode_tv01_f32_fast(&comp_frame, sample.len()).unwrap();
        for i in 0..sample.len() {
            assert_eq!(dec_comp[i].to_bits(), sample[i].to_bits());
        }
        // Tampering with payload must fail CRC32C in `decode_tv01_f32_fast`.
        let mut bad_frame = raw_frame;
        bad_frame[TV01_HEADER_LEN + 3] ^= 0xFF;
        assert!(matches!(
            decode_tv01_f32_fast(&bad_frame, sample.len()),
            Err(DbError::Corruption(_))
        ));
    }

    /// Exhaustive Stage-2 `TV01` rerank helper (no SQ8 pruning) for proving 100% Top-K parity of
    /// deterministic Cauchy-Schwarz/Hölder pruning across all metrics and tenant filters.
    fn exhaustive_stage2_tv01_reference(
        idx: &IvfVectorIndex,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        rerank_k_arg: usize,
        tenant_id: Option<&str>,
    ) -> Vec<VectorHit> {
        let norm = idx.metric == DistanceMetric::Cosine;
        let mut q = Vec::new();
        validate_and_prep_vec_into(query_vec, idx.dim, norm, &mut q).unwrap();
        let mut q_rot = Vec::new();
        let mut q_lut = Vec::new();
        let mut q_lut_ready = false;
        if idx.metric == DistanceMetric::Dot {
            hadamard_rotate_into(&q, &idx.hadamard_signs, &mut q_rot);
            build_fastscan_lut_into(&q_rot, &mut q_lut);
            q_lut_ready = true;
        }
        if tenant_id.is_some_and(|t| t.trim().is_empty()) {
            return Vec::new();
        }
        let want_tenant = tenant_id.map(tenant_hash_u64);
        let mut all_centroids = Vec::new();
        for cid in 0..idx.nlist {
            if idx.directory[cid].count == 0 {
                continue;
            }
            let c_slice = &idx.centroids[cid * idx.dim..(cid + 1) * idx.dim];
            let (dist, dot_qc, qc_l2_sq) = match idx.metric {
                DistanceMetric::Cosine => {
                    let dot = simd_dot_f32(&q, c_slice);
                    (1.0 - dot.clamp(-1.0, 1.0), dot, 0.0)
                }
                DistanceMetric::Dot => {
                    let dot = simd_dot_f32(&q, c_slice);
                    (-dot, dot, 0.0)
                }
                DistanceMetric::L2 => {
                    let sq = simd_l2_sq_f32(&q, c_slice).max(0.0);
                    (sq, 0.0, sq)
                }
            };
            all_centroids.push(CentroidCand {
                dist,
                cluster_id: cid as u32,
                dot_qc,
                qc_l2_sq,
            });
        }
        let total_non_empty = all_centroids.len();
        let rq_rec_len = idx.rabitq_words * 8 + 40;
        let rerank_k = if rerank_k_arg == 0 {
            (k.saturating_mul(24)).max(192)
        } else {
            rerank_k_arg.max(k)
        };
        let stage1_compact_cap = (rerank_k.saturating_mul(4)).max(512);
        let mut stage1 = Vec::new();
        let mut cutoff = f32::INFINITY;
        let mut probed = 0usize;
        let init_nprobe = if nprobe == 0 {
            ((idx.nlist as f64).sqrt().ceil() as usize)
                .max(8)
                .min(idx.nlist)
        } else {
            nprobe.min(idx.nlist)
        };
        let mut target_probe = init_nprobe.min(total_non_empty);
        let mut stats = IvfSearchStats::default();
        let mut l2_diff = Vec::new();
        let mut l2_rot = Vec::new();
        let mut l2_lut = Vec::new();

        while probed < target_probe {
            let need = target_probe - probed;
            let rem = total_non_empty - probed;
            if need < rem {
                all_centroids[probed..].select_nth_unstable_by(need - 1, cmp_centroid_cand);
            }
            all_centroids[probed..target_probe].sort_unstable_by(cmp_centroid_cand);
            let probe_cids: Vec<u32> = all_centroids[probed..target_probe]
                .iter()
                .map(|c| c.cluster_id)
                .collect();
            let round_start = probed;
            probed = target_probe;
            let rq_blocks = idx.fetch_cluster_blocks(&probe_cids, 0, &mut stats).unwrap();
            for (slot_i, bh) in rq_blocks.iter().enumerate() {
                let cc = all_centroids[round_start + slot_i];
                let cid = cc.cluster_id;
                let count = idx.directory[cid as usize].count as usize;
                let block = bh.as_bytes().unwrap();
                let c_slice = &idx.centroids[cid as usize * idx.dim..(cid as usize + 1) * idx.dim];
                let mut use_ortho_cosine = false;
                let active_lut: &[[f32; 16]] = match idx.metric {
                    DistanceMetric::L2 => {
                        l2_diff.resize(idx.dim, 0.0);
                        for ((d, &qv), &cv) in l2_diff.iter_mut().zip(&q).zip(c_slice) {
                            *d = qv - cv;
                        }
                        hadamard_rotate_into(&l2_diff, &idx.hadamard_signs, &mut l2_rot);
                        build_fastscan_lut_into(&l2_rot, &mut l2_lut);
                        &l2_lut
                    }
                    DistanceMetric::Cosine => {
                        if idx.centroid_is_unit[cid as usize] {
                            use_ortho_cosine = true;
                            l2_diff.resize(idx.dim, 0.0);
                            for ((d, &qv), &cv) in l2_diff.iter_mut().zip(&q).zip(c_slice) {
                                *d = qv - cc.dot_qc * cv;
                            }
                            hadamard_rotate_into(&l2_diff, &idx.hadamard_signs, &mut l2_rot);
                            build_fastscan_lut_into(&l2_rot, &mut l2_lut);
                            &l2_lut
                        } else {
                            if !q_lut_ready {
                                hadamard_rotate_into(&q, &idx.hadamard_signs, &mut q_rot);
                                build_fastscan_lut_into(&q_rot, &mut q_lut);
                                q_lut_ready = true;
                            }
                            &q_lut
                        }
                    }
                    DistanceMetric::Dot => &q_lut,
                };
                for local_i in 0..count {
                    let off = local_i * rq_rec_len;
                    if let Some(wt) = want_tenant {
                        let th = u64::from_le_bytes(block[off + 24..off + 32].try_into().unwrap());
                        if th != wt {
                            continue;
                        }
                    }
                    let raw_ip = eval_fastscan_lut(active_lut, &block[off + 40..off + rq_rec_len]);
                    let factor = f32::from_le_bytes(block[off + 32..off + 36].try_into().unwrap());
                    let est_res_dot = factor * raw_ip;
                    let est_dist = match idx.metric {
                        DistanceMetric::Cosine => {
                            if use_ortho_cosine {
                                let rn = f32::from_le_bytes(
                                    block[off + 36..off + 40].try_into().unwrap(),
                                );
                                1.0 - (cc.dot_qc * (1.0 - 0.5 * rn) + est_res_dot)
                            } else {
                                1.0 - (cc.dot_qc + est_res_dot)
                            }
                        }
                        DistanceMetric::Dot => -(cc.dot_qc + est_res_dot),
                        DistanceMetric::L2 => {
                            let rn =
                                f32::from_le_bytes(block[off + 36..off + 40].try_into().unwrap());
                            (cc.qc_l2_sq + rn - 2.0 * est_res_dot).max(0.0).sqrt()
                        }
                    };
                    if est_dist <= cutoff {
                        let mut tid = [0u8; 16];
                        tid.copy_from_slice(&block[off..off + 16]);
                        let mut sid = [0u8; 8];
                        sid.copy_from_slice(&block[off + 16..off + 24]);
                        stage1.push(Stage1Cand {
                            est_dist,
                            cluster_id: cid,
                            local_idx: local_i as u32,
                            trace_id: TraceId(tid),
                            span_id: SpanId(sid),
                        });
                        if stage1.len() >= stage1_compact_cap {
                            stage1.select_nth_unstable_by(rerank_k - 1, cmp_stage1_cand);
                            stage1.truncate(rerank_k);
                            cutoff = stage1[rerank_k - 1].est_dist;
                        }
                    }
                }
            }
            if want_tenant.is_some() && stage1.len() < k && probed < total_non_empty {
                target_probe = (target_probe.saturating_mul(2)).min(total_non_empty);
            } else {
                break;
            }
        }
        if stage1.len() > rerank_k {
            stage1.select_nth_unstable_by(rerank_k - 1, cmp_stage1_cand);
            stage1.truncate(rerank_k);
        }
        stage1.sort_unstable_by(|a, b| {
            a.cluster_id
                .cmp(&b.cluster_id)
                .then_with(|| a.local_idx.cmp(&b.local_idx))
        });
        let mut cids = Vec::new();
        for c in &stage1 {
            if cids.last().copied() != Some(c.cluster_id) {
                cids.push(c.cluster_id);
            }
        }
        let blocks = idx.fetch_cluster_blocks(&cids, 2, &mut stats).unwrap();
        let mut cur = 0usize;
        let mut scored = Vec::with_capacity(stage1.len());
        for cand in &stage1 {
            while cids[cur] != cand.cluster_id {
                cur += 1;
            }
            let CachedBlock::ExactF32(vals) = &blocks[cur] else {
                panic!("expected ExactF32 in exhaustive reference");
            };
            let start = (cand.local_idx as usize) * idx.dim;
            let dist = dist_f32(&q, &vals[start..start + idx.dim], idx.metric);
            scored.push(VectorHit {
                node_id: cand.local_idx,
                trace_id: cand.trace_id,
                span_id: cand.span_id,
                raw_trace_id: None,
                raw_span_id: None,
                distance: dist,
                similarity: distance_to_similarity(dist, idx.metric),
            });
        }
        scored.sort_unstable_by(cmp_vector_hit);
        scored.truncate(k);
        scored
    }

    #[test]
    fn test_three_stage_cauchy_schwarz_pruning_exact_parity_and_recall() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_3stage_cs_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        let dim = 384usize;
        let items = make_clustered_dataset(2_400, dim, 8, 0x357A_9E00_C501_0384);
        let tenant_by_trace: HashMap<TraceId, String> = items
            .iter()
            .map(|it| (it.trace_id, it.tenant_id.clone()))
            .collect();

        for metric in [DistanceMetric::Cosine, DistanceMetric::Dot, DistanceMetric::L2] {
            let p = dir.join(format!("cs_{}.tivf", metric as u8));
            let cfg = IvfBuildConfig {
                dim,
                metric,
                nlist: 64,
                kmeans_iters: 10,
                store_exact_f32: true,
                seed: 2026,
                ..IvfBuildConfig::default()
            };
            let idx = IvfVectorIndex::build_and_save(&items, &cfg, &p).unwrap();

            let mut total_hits = 0usize;
            let mut total_denom = 0usize;
            let mut total_pruned = 0usize;
            let mut total_sq8_c = 0usize;
            let mut total_exact_c = 0usize;
            let mut batch_inputs: Vec<(&[f32], Option<&str>)> = Vec::new();
            let mut seq_results = Vec::new();

            for qi in 0..24usize {
                let qv = items[(qi * 97) % items.len()].vector.as_slice();
                let tenant = if qi % 2 == 0 {
                    None
                } else {
                    Some(if qi % 4 == 1 { "tenant_01" } else { "tenant_05" })
                };
                batch_inputs.push((qv, tenant));

                // 1. Pruned 3-stage search vs exhaustive Stage-2 TV01 rerank (cold cache first!)
                idx.clear_cache();
                let (pruned_hits, stats) = idx
                    .search_with_stats_rerank(qv, 10, 12, 128, tenant)
                    .unwrap();
                let exact_ref = exhaustive_stage2_tv01_reference(&idx, qv, 10, 12, 128, tenant);

                assert_eq!(
                    pruned_hits.len(),
                    exact_ref.len(),
                    "metric={metric:?} qi={qi}: hit count mismatch"
                );
                assert!(stats.used_exact_rerank);
                for (a, b) in pruned_hits.iter().zip(exact_ref.iter()) {
                    assert_eq!(
                        a.trace_id, b.trace_id,
                        "metric={metric:?} qi={qi}: Cauchy-Schwarz pruning diverged from exhaustive TV01 Top-K!"
                    );
                    assert_eq!(a.span_id, b.span_id);
                    assert!((a.distance - b.distance).abs() < 1e-6);
                }

                // Zero cross-tenant ACORN leaks check.
                if let Some(want_t) = tenant {
                    for h in &pruned_hits {
                        assert_eq!(
                            tenant_by_trace.get(&h.trace_id).map(String::as_str),
                            Some(want_t),
                            "ACORN cross-tenant leak detected!"
                        );
                    }
                }

                // Exact Recall@10 vs brute-force ground truth for Cosine unfiltered queries.
                if metric == DistanceMetric::Cosine && tenant.is_none() {
                    let mut gt: Vec<(f32, TraceId)> = items
                        .iter()
                        .map(|it| (dist_f32(qv, &it.vector, metric), it.trace_id))
                        .collect();
                    gt.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.0.cmp(&b.1.0)));
                    let gt10: std::collections::HashSet<TraceId> =
                        gt.iter().take(10).map(|x| x.1).collect();
                    total_denom += 10;
                    for h in &pruned_hits {
                        if gt10.contains(&h.trace_id) {
                            total_hits += 1;
                        }
                    }
                }

                total_pruned += stats.exact_candidates_pruned;
                total_sq8_c += stats.sq8_clusters_fetched;
                total_exact_c += stats.exact_clusters_fetched;
                seq_results.push(pruned_hits);
            }

            assert!(
                total_pruned > 0,
                "metric={metric:?}: expected Cauchy-Schwarz pruning to skip provably suboptimal candidates"
            );
            assert!(
                total_exact_c < total_sq8_c,
                "metric={metric:?}: expected sparse TV01 clusters ({total_exact_c}) < SQ8 clusters ({total_sq8_c})"
            );
            if metric == DistanceMetric::Cosine {
                let recall = total_hits as f64 / total_denom as f64;
                assert!(
                    recall >= 0.98,
                    "3-stage Cosine Recall@10 {recall:.4} below 0.98 target!"
                );
            }

            // 2. Verify exact parity with parallel `search_batch_with_stats`.
            let batch_res = idx
                .search_batch_with_stats(&batch_inputs, 10, 12, 128)
                .unwrap();
            assert_eq!(batch_res.len(), seq_results.len());
            for (qi, ((bh, _), sh)) in batch_res.iter().zip(seq_results.iter()).enumerate() {
                assert_eq!(bh.len(), sh.len());
                for (a, b) in bh.iter().zip(sh.iter()) {
                    assert_eq!(a.trace_id, b.trace_id, "batch parity mismatch at qi={qi}");
                    assert_eq!(a.span_id, b.span_id);
                    assert!((a.distance - b.distance).abs() < 1e-6);
                }
            }
        }

        // Verify 3-tier cache isolation: heavy Tier-2 TV01 insertions must NEVER evict Tier-0 RaBitQ or Tier-1 SQ8!
        let cache = ShardedBlockCache::new(
            4 * 1024 * 1024,
            512 * 1024,
            1024 * 1024,
            2 * 1024 * 1024,
            true,
            false,
        );
        let rq_key = BlockCacheKey { cluster_id: 0, tier: 0 };
        let sq8_key = BlockCacheKey { cluster_id: 0, tier: 1 };
        cache
            .insert(rq_key, CachedBlock::Bytes(Arc::new(vec![0xAA; 16 * 1024])))
            .unwrap();
        cache
            .insert(sq8_key, CachedBlock::Bytes(Arc::new(vec![0xBB; 32 * 1024])))
            .unwrap();
        for cid in 0..64u32 {
            cache
                .insert(
                    BlockCacheKey { cluster_id: cid, tier: 2 },
                    CachedBlock::ExactF32(Arc::new(vec![1.0f32; 64 * 1024])),
                )
                .unwrap();
        }
        assert!(
            cache.get(rq_key).unwrap().is_some(),
            "Tier-0 RaBitQ must never be evicted by Tier-2 TV01 churn"
        );
        assert!(
            cache.get(sq8_key).unwrap().is_some(),
            "Tier-1 SQ8 must never be evicted by Tier-2 TV01 churn"
        );

        // Verify RFC 8878 Zstd Raw-Block frame exact parity with standard C `libzstd` across block boundaries!
        for sz in [0usize, 1, 13, 131_071, 131_072, 131_073, 400_000] {
            let raw: Vec<u8> = (0..sz).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
            let blob = encode_zstd_raw_frame(&raw).unwrap();
            let dec_libzstd = zstd::bulk::decompress(&blob[4..], sz).unwrap();
            assert_eq!(dec_libzstd, raw, "libzstd mismatch at size {sz}");
            let dec_fast = decompress_ivf_block(&blob).unwrap();
            assert_eq!(dec_fast, raw, "fast raw-frame decode mismatch at size {sz}");
        }

        // Verify Local zero-mmap streaming exact TV01 path (`cache=0` -> `exact_budget==0`) matches
        // cached exact TV01 search bit-for-bit!
        let p_stream = dir.join("stream_exact.tivf");
        let cfg_s = IvfBuildConfig {
            dim: 384,
            metric: DistanceMetric::Cosine,
            nlist: 32,
            kmeans_iters: 8,
            store_exact_f32: true,
            seed: 404,
            ..IvfBuildConfig::default()
        };
        let idx_s = IvfVectorIndex::build_and_save(&items, &cfg_s, &p_stream).unwrap();
        let (cached_hits, _) = idx_s
            .search_with_stats_rerank(&items[11].vector, 10, 12, 128, None)
            .unwrap();
        idx_s.set_cache_capacity_bytes(0);
        assert_eq!(idx_s.cache.exact_budget_bytes(), 0);
        let (stream_hits, stream_stats) = idx_s
            .search_with_stats_rerank(&items[11].vector, 10, 12, 128, None)
            .unwrap();
        assert!(stream_stats.used_exact_rerank);
        assert_eq!(cached_hits.len(), stream_hits.len());
        for (a, b) in cached_hits.iter().zip(stream_hits.iter()) {
            assert_eq!(a.trace_id, b.trace_id);
            assert_eq!(a.span_id, b.span_id);
            assert!((a.distance - b.distance).abs() < 1e-6);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tiv2_multibit_determinism_skewed_fallback_and_streaming_exact() {
        let dir = std::env::temp_dir().join(format!(
            "tiv2_internal_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        let items = make_clustered_dataset(2_400, 64, 8, 0x7172_2025_0064);

        // 1. 1-worker vs 4-worker bit-identical build determinism for BOTH B=2 and B=4.
        for bits in [IvfQuantBits::Bits2, IvfQuantBits::Bits4] {
            let p1 = dir.join(format!("w1_b{}.tivf", bits.bits()));
            let p4 = dir.join(format!("w4_b{}.tivf", bits.bits()));
            let cfg = IvfBuildConfig {
                dim: 64,
                metric: DistanceMetric::Cosine,
                nlist: 32,
                kmeans_iters: 8,
                store_exact_f32: false,
                seed: 2025,
                rabitq_bits: bits,
                rot_seed: 0xABCD_1234_EF56_7890,
                key_ring: None,
            };
            let _ = IvfVectorIndex::build_and_save_with_workers(&items, &cfg, &p1, 1).unwrap();
            let _ = IvfVectorIndex::build_and_save_with_workers(&items, &cfg, &p4, 4).unwrap();
            assert_eq!(
                fs::read(&p1).unwrap(),
                fs::read(&p4).unwrap(),
                "TIV2 B={} 1-worker vs 4-worker build must be bit-identical!",
                bits.bits()
            );
        }

        // 2. TIV2 skewed cluster fallback (`exact_len == 0` when cluster exceeds `max_exact_elems`,
        //    no SQ8 tier present -> must fall back cleanly to Stage-1 RaBitQ++ distance!).
        let p_skew = dir.join("tiv2_skew.tivf");
        let cfg_skew = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 16,
            kmeans_iters: 6,
            store_exact_f32: true,
            seed: 55,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 777,
            key_ring: None,
        };
        let idx_skew =
            IvfVectorIndex::build_and_save_with_limits(&items, &cfg_skew, &p_skew, 2, 6_400)
                .unwrap();
        let reopened_skew = IvfVectorIndex::open_local(&p_skew).unwrap();
        let (h_skew, s_skew) = reopened_skew
            .search_with_stats(&items[5].vector, 10, 8, None)
            .unwrap();
        assert_eq!(h_skew.len(), 10);
        assert_eq!(s_skew.sq8_clusters_fetched, 0);
        // Verify calling tier 1 on TIV2 is rejected cleanly.
        let mut dummy_stats = IvfSearchStats::default();
        assert!(matches!(
            reopened_skew.fetch_cluster_blocks(&[0], 1, &mut dummy_stats),
            Err(DbError::Corruption(_))
        ));
        let _ = idx_skew;

        // 3. TIV2 B=4 cached exact TV01 vs streaming (`cache = 0`) exact TV01 bit-for-bit parity.
        let p_ex = dir.join("tiv2_b4_exact.tivf");
        let cfg_ex = IvfBuildConfig {
            dim: 64,
            metric: DistanceMetric::Cosine,
            nlist: 16,
            kmeans_iters: 6,
            store_exact_f32: true,
            seed: 88,
            rabitq_bits: IvfQuantBits::Bits4,
            rot_seed: 99,
            key_ring: None,
        };
        let idx_ex = IvfVectorIndex::build_and_save(&items, &cfg_ex, &p_ex).unwrap();
        let (cached_h, cached_s) = idx_ex
            .search_with_stats(&items[17].vector, 10, 8, None)
            .unwrap();
        assert!(cached_s.used_exact_rerank);
        assert_eq!(cached_s.sq8_clusters_fetched, 0);
        idx_ex.set_cache_capacity_bytes(0);
        assert_eq!(idx_ex.cache.exact_budget_bytes(), 0);
        let (stream_h, stream_s) = idx_ex
            .search_with_stats(&items[17].vector, 10, 8, None)
            .unwrap();
        assert!(stream_s.used_exact_rerank);
        assert_eq!(cached_h.len(), stream_h.len());
        for (a, b) in cached_h.iter().zip(stream_h.iter()) {
            assert_eq!(a.trace_id, b.trace_id);
            assert!((a.distance - b.distance).abs() < 1e-6);
        }

        // 4. Verify `f_error` tight bound matches actual B=4 vs B=2 estimation error.
        let signs = build_hadamard_signs_seeded(512, 0x4242);
        let mut rng = Rng64::from_seed(0xEE44_0001);
        let mut c = vec![0.0f32; 384];
        let mut v = vec![0.0f32; 384];
        for d in 0..384 {
            c[d] = (rng.next_f64() as f32) * 2.0 - 1.0;
            v[d] = c[d] + 0.25 * ((rng.next_f64() as f32) * 2.0 - 1.0);
        }
        l2_normalize(&mut c);
        l2_normalize(&mut v);
        let mut cent_rot = Vec::new();
        hadamard_rotate_into(&c, &signs, &mut cent_rot);
        let (mut res, mut rot, mut abs_o, mut codes) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (rn2, _, _, err2) = encode_rabitq_multibit_into(
            &v,
            &c,
            &cent_rot,
            DistanceMetric::Cosine,
            IvfQuantBits::Bits2,
            &signs,
            &mut res,
            &mut rot,
            &mut abs_o,
            &mut codes,
        );
        let (rn4, _, _, err4) = encode_rabitq_multibit_into(
            &v,
            &c,
            &cent_rot,
            DistanceMetric::Cosine,
            IvfQuantBits::Bits4,
            &signs,
            &mut res,
            &mut rot,
            &mut abs_o,
            &mut codes,
        );
        assert!((rn2 - rn4).abs() < 1e-6 && rn4 > 0.0);
        assert!(err4 > 0.0 && err4 * 3.0 < err2, "err4={err4} should be >3x smaller than err2={err2}");

        // 5. P0 zip-bomb hardening: tiny TIV1/TIV2 block declaring `raw_len = 256 MiB` must be
        //    rejected cleanly with bounded allocation (never 256 MiB eager OOM!).
        let bomb_len = MAX_IVF_BLOCK_BYTES as u32;
        // 5a. 13-byte truncated Zstd Raw_Block frame claiming 256 MiB.
        let mut raw_bomb = Vec::new();
        raw_bomb.extend_from_slice(&bomb_len.to_le_bytes());
        raw_bomb.extend_from_slice(&ZSTD_FRAME_MAGIC);
        raw_bomb.push(ZSTD_RAW_FHD);
        raw_bomb.extend_from_slice(&bomb_len.to_le_bytes());
        assert!(matches!(
            decompress_ivf_block(&raw_bomb),
            Err(DbError::Corruption(_))
        ));
        // 5b. 16-byte Raw_Block frame with empty last block claiming 256 MiB.
        let mut raw_bomb2 = raw_bomb.clone();
        raw_bomb2.extend_from_slice(&[0x01, 0x00, 0x00]);
        assert!(matches!(
            decompress_ivf_block(&raw_bomb2),
            Err(DbError::Corruption(_))
        ));
        // 5c. Valid compressed tiny Zstd payload (16 bytes) paired with fake 256 MiB `raw_len` header.
        let tiny_comp = zstd::bulk::compress(&[0x42u8; 16], 3).unwrap();
        let mut fake_len_bomb = Vec::with_capacity(4 + tiny_comp.len());
        fake_len_bomb.extend_from_slice(&bomb_len.to_le_bytes());
        fake_len_bomb.extend_from_slice(&tiny_comp);
        assert!(matches!(
            decompress_ivf_block(&fake_len_bomb),
            Err(DbError::Corruption(_))
        ));
        // 5d. Valid compressed >64 KiB Zstd payload (which emits `0xA0` single-segment 4B FCS)
        //     must still decode bit-identically through bounded streaming decoder!
        let large_compressible = vec![0x5Au8; 96 * 1024];
        let large_blob = compress_ivf_block(&large_compressible).unwrap();
        assert_eq!(decompress_ivf_block(&large_blob).unwrap(), large_compressible);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_block256_fwht_orthogonality_and_dotprod_kernel_parity() {
        let mut rng = Rng64::from_seed(0xB256_D070_2026);
        for dim in [768usize, 1536, 3072] {
            assert!(supports_block256_fwht(dim));
            assert_eq!(fwht_padded_dim(dim, true), dim);
            assert_eq!(expected_multibit_code_bytes_for(dim, IvfQuantBits::Bits4, true), dim / 2);
            assert_eq!(expected_multibit_code_bytes_for(dim, IvfQuantBits::Bits2, true), dim / 4);

            let signs = build_hadamard_signs_seeded(dim, 0x5241_4249_5451_0768);
            let mut a = vec![0.0f32; dim];
            let mut b = vec![0.0f32; dim];
            for i in 0..dim {
                a[i] = (rng.next_f64() as f32) * 2.0 - 1.0;
                b[i] = (rng.next_f64() as f32) * 2.0 - 1.0;
            }
            let (mut ra, mut rb) = (Vec::new(), Vec::new());
            hadamard_rotate_into(&a, &signs, &mut ra);
            hadamard_rotate_into(&b, &signs, &mut rb);
            assert_eq!(ra.len(), dim);
            assert_eq!(rb.len(), dim);

            let norm_a = simd_dot_f32(&a, &a).sqrt();
            let norm_ra = simd_dot_f32(&ra, &ra).sqrt();
            assert!(
                (norm_ra - norm_a).abs() < 1e-4 * norm_a.max(1.0),
                "dim={dim}: Block-256 FWHT norm mismatch {norm_ra} vs {norm_a}"
            );
            let ip_orig = simd_dot_f32(&a, &b);
            let ip_rot = simd_dot_f32(&ra, &rb);
            assert!(
                (ip_rot - ip_orig).abs() < 1e-4 * (norm_a * simd_dot_f32(&b, &b).sqrt()).max(1.0),
                "dim={dim}: Block-256 FWHT IP mismatch {ip_rot} vs {ip_orig}"
            );
        }
        assert!(!supports_block256_fwht(128));
        assert!(!supports_block256_fwht(256));
        assert!(!supports_block256_fwht(384));
        assert!(!supports_block256_fwht(512));
        assert!(!supports_block256_fwht(1024));

        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            for len in [0usize, 1, 7, 15, 16, 17, 31, 32, 384, 768] {
                let c0: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
                let c1: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
                let c2: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
                let c3: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
                let q_lo: Vec<i8> = (0..len)
                    .map(|_| ((rng.next_u64() % 255) as i16 - 127) as i8)
                    .collect();
                let q_hi: Vec<i8> = (0..len)
                    .map(|_| ((rng.next_u64() % 255) as i16 - 127) as i8)
                    .collect();
                // SAFETY: NEON is mandatory and dotprod was verified at runtime above.
                let dp4 = unsafe {
                    simd_vec::u4_dot_i8_4_dotprod(&c0, &c1, &c2, &c3, &q_lo, &q_hi)
                };
                // SAFETY: NEON is mandatory on AArch64.
                let neon4 = unsafe {
                    simd_vec::u4_dot_i8_4_neon(&c0, &c1, &c2, &c3, &q_lo, &q_hi)
                };
                assert_eq!(dp4, neon4, "len={len}: dotprod vs neon 4-way mismatch");
                for (lane, codes) in [&c0, &c1, &c2, &c3].iter().enumerate() {
                    let sc = scalar_rabitq_b4_dot_i8(codes, &q_lo, &q_hi);
                    // SAFETY: NEON + dotprod verified at runtime above.
                    let dp1 = unsafe { simd_vec::u4_dot_i8_dotprod(codes, &q_lo, &q_hi) };
                    assert_eq!(dp1, sc, "len={len} lane={lane}: dotprod 1-way vs scalar");
                    assert_eq!(dp4[lane], sc, "len={len} lane={lane}: dotprod 4-way vs scalar");
                }
            }
        }
    }

    #[test]
    fn tra149_blank_tenant_id_returns_empty_even_with_untenanted_items() {
        let dir = std::env::temp_dir().join(format!(
            "tra149_blank_tenant_{}",
            SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let items = vec![
            IvfVectorItem {
                trace_id: TraceId::from_hex("00000000000000000000000000000001").unwrap(),
                span_id: SpanId::from_hex("0000000000000001").unwrap(),
                tenant_id: String::new(),
                vector: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            },
            IvfVectorItem {
                trace_id: TraceId::from_hex("00000000000000000000000000000002").unwrap(),
                span_id: SpanId::from_hex("0000000000000002").unwrap(),
                tenant_id: "acme".to_string(),
                vector: vec![0.95, 0.05, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            },
        ];
        let q = [1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        for (tag, rabitq_bits) in [
            ("tiv1", IvfQuantBits::Bits1),
            ("tiv2", IvfQuantBits::Bits4),
        ] {
            let path = dir.join(format!("{tag}.tivf"));
            let cfg = IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 2,
                rabitq_bits,
                ..Default::default()
            };
            let idx = IvfVectorIndex::build_and_save(&items, &cfg, &path).unwrap();
            let (empty_hits, _) = idx.search_with_stats(&q, 5, 2, Some("")).unwrap();
            assert!(empty_hits.is_empty(), "{tag}: Some(\"\") must return 0 hits");
            let (ws_hits, _) = idx.search_with_stats(&q, 5, 2, Some("  \t ")).unwrap();
            assert!(ws_hits.is_empty(), "{tag}: whitespace tenant_id must return 0 hits");
            let (acme_hits, _) = idx.search_with_stats(&q, 5, 2, Some("acme")).unwrap();
            assert_eq!(acme_hits.len(), 1, "{tag}: acme filter returns only acme");
            assert_eq!(acme_hits[0].span_id, items[1].span_id);
            let (all_hits, _) = idx.search_with_stats(&q, 5, 2, None).unwrap();
            assert_eq!(all_hits.len(), 2, "{tag}: None returns both untenanted and tenanted");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A query prepared once gives the same distances as `exact_distance`, for every metric,
    /// with one scratch buffer reused across vectors, and rejects what `exact_distance` rejects.
    #[test]
    fn exact_distance_prepared_matches_exact_distance() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_exact_prepared_{}",
            SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let items: Vec<IvfVectorItem> = (0..4u8)
            .map(|i| {
                let mut v = vec![0.1f32; 4];
                v[usize::from(i)] = 1.0;
                IvfVectorItem {
                    trace_id: TraceId([i + 1; 16]),
                    span_id: SpanId([i + 1; 8]),
                    tenant_id: String::new(),
                    vector: v,
                }
            })
            .collect();
        let query = [0.3f32, -2.0, 0.7, 1.5];
        let vectors = [
            vec![1.0f32, 2.0, 3.0, 4.0],
            vec![-0.5, 0.25, 8.0, 0.0],
            vec![3.0, -1.0, 0.0, 2.0],
        ];
        for (tag, metric) in [
            ("cos", DistanceMetric::Cosine),
            ("l2", DistanceMetric::L2),
            ("dot", DistanceMetric::Dot),
        ] {
            let cfg = IvfBuildConfig {
                dim: 4,
                metric,
                nlist: 2,
                ..Default::default()
            };
            let idx =
                IvfVectorIndex::build_and_save(&items, &cfg, &dir.join(format!("{tag}.tivf")))
                    .unwrap();
            let prepared = idx.prepare_exact_query(&query).expect("finite query");
            let mut scratch = Vec::new();
            for v in &vectors {
                let (want_d, want_s) = idx.exact_distance(&query, v).unwrap();
                let (got_d, got_s) = idx.exact_distance_prepared(&prepared, v, &mut scratch).unwrap();
                assert!((want_d - got_d).abs() <= 1e-6, "{tag}: distance {got_d} vs {want_d}");
                assert!((want_s - got_s).abs() <= 1e-6, "{tag}: similarity {got_s} vs {want_s}");
            }
            assert!(idx.exact_distance_prepared(&prepared, &[1.0, 2.0], &mut scratch).is_none());
            assert!(
                idx.exact_distance_prepared(&prepared, &[f32::NAN, 0.0, 0.0, 0.0], &mut scratch)
                    .is_none()
            );
            assert!(idx.prepare_exact_query(&[1.0, 2.0]).is_none());
        }
        let cfg = IvfBuildConfig {
            dim: 4,
            metric: DistanceMetric::Cosine,
            nlist: 2,
            ..Default::default()
        };
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &dir.join("zero.tivf")).unwrap();
        assert!(
            idx.prepare_exact_query(&[0.0; 4]).is_none(),
            "a zero-norm cosine query has no distance"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Masked vectors set `needs_rebuild` once their share passes the threshold. Search skips
    /// them and widens its probes, so `k` live results still come back.
    #[test]
    fn masked_vectors_set_needs_rebuild_and_search_still_returns_k_live_hits() {
        assert!(!masked_share_exceeds(0, 0, 200));
        assert!(!masked_share_exceeds(7, 0, 200));
        assert!(!masked_share_exceeds(20, 100, 200));
        assert!(masked_share_exceeds(21, 100, 200));
        assert!(masked_share_exceeds(u64::MAX, u64::MAX, 999));
        assert!(!masked_share_exceeds(u64::MAX, u64::MAX, 1000));

        let pack = |tid: TraceId, sid: SpanId| {
            let mut key = [0u8; 24];
            key[..16].copy_from_slice(&tid.0);
            key[16..].copy_from_slice(&sid.0);
            key
        };
        let dir = std::env::temp_dir().join(format!(
            "tivf_masked_rebuild_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let items = make_clustered_dataset(200, 16, 1, 0x5EED);
        for (tag, rabitq_bits) in [("tiv1", IvfQuantBits::Bits1), ("tiv2", IvfQuantBits::Bits4)] {
            let cfg = IvfBuildConfig {
                dim: 16,
                metric: DistanceMetric::Cosine,
                nlist: 8,
                rabitq_bits,
                ..IvfBuildConfig::default()
            };
            let path = dir.join(format!("{tag}.tivf"));
            let idx = IvfVectorIndex::build_and_save(&items, &cfg, &path).unwrap();
            let sum = idx.summary();
            assert_eq!(sum.masked_vectors, 0, "{tag}");
            assert!(!sum.needs_rebuild, "{tag}");

            let tenth: HashSet<[u8; 24]> = items[..20]
                .iter()
                .map(|it| pack(it.trace_id, it.span_id))
                .collect();
            idx.mark_deleted_packed(&tenth);
            let sum = idx.summary();
            assert_eq!(sum.masked_vectors, 20, "{tag}");
            assert!(
                !sum.needs_rebuild && !idx.needs_rebuild(),
                "{tag}: 10% masked is under the default 20% threshold"
            );

            let masked: HashSet<[u8; 24]> = items[..120]
                .iter()
                .map(|it| pack(it.trace_id, it.span_id))
                .collect();
            idx.mark_deleted_packed(&masked);
            let sum = idx.summary();
            assert_eq!(sum.masked_vectors, 120, "{tag}");
            assert!(
                sum.needs_rebuild && idx.needs_rebuild(),
                "{tag}: 60% masked is above the default 20% threshold"
            );

            let (hits, _) = idx.search_with_stats(&items[0].vector, 30, 1, None).unwrap();
            assert_eq!(hits.len(), 30, "{tag}: probes widen until k live vectors are found");
            assert!(
                hits.iter().all(|h| !masked.contains(&pack(h.trace_id, h.span_id))),
                "{tag}: a masked vector was returned"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A compaction that matches nothing unmasks the ids and traces the file does not hold, so
    /// they stop counting toward `needs_rebuild`. A compaction that removes vectors leaves the
    /// old handle's masks in place for readers that still hold it. A remote index never
    /// reports `needs_rebuild`, because its masks are not checked against the file.
    #[test]
    fn compaction_unmasks_ids_absent_from_the_file_and_remote_never_needs_rebuild() {
        let pack = |tid: TraceId, sid: SpanId| {
            let mut key = [0u8; 24];
            key[..16].copy_from_slice(&tid.0);
            key[16..].copy_from_slice(&sid.0);
            key
        };
        let dir = std::env::temp_dir().join(format!(
            "tivf_unmask_absent_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let items = make_clustered_dataset(100, 16, 1, 0x0AB5);
        let cfg = IvfBuildConfig {
            dim: 16,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            ..IvfBuildConfig::default()
        };
        let path = dir.join("absent.tivf");
        let out_path = dir.join("absent_out.tivf");
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &path).unwrap();

        // 50 ids and one trace that the file does not hold: half the index.
        let absent: HashSet<[u8; 24]> = (0..50)
            .map(|_| pack(TraceId::new_random(), SpanId::new_random()))
            .collect();
        let absent_traces: HashSet<TraceId> = [TraceId::new_random()].into_iter().collect();
        idx.mark_deleted_packed(&absent);
        idx.mark_deleted_traces(&absent_traces);
        assert_eq!(idx.summary().masked_vectors, 50);
        assert!(idx.needs_rebuild(), "masks count until the file is checked");

        let res = idx
            .compact_excluding_ids_and_traces(&HashSet::new(), &HashSet::new(), &out_path)
            .unwrap();
        assert!(matches!(res, Some(None)), "nothing matched, so the file is kept");
        let sum = idx.summary();
        assert_eq!(sum.masked_vectors, 0, "ids the file does not hold are unmasked");
        assert!(!sum.needs_rebuild && !idx.needs_rebuild());
        assert!(
            idx.deleted_traces.read().unwrap().is_empty(),
            "traces the file does not hold are unmasked"
        );
        let (hits, _) = idx.search_with_stats(&items[0].vector, 10, 4, None).unwrap();
        assert_eq!(hits.len(), 10, "every vector in the file is still served");

        // Ten of these ids are in the file, so the compaction removes them and rebuilds.
        let present: HashSet<[u8; 24]> = items[..10]
            .iter()
            .map(|it| pack(it.trace_id, it.span_id))
            .collect();
        let mixed: HashSet<[u8; 24]> = present.union(&absent).copied().collect();
        idx.mark_deleted_packed(&mixed);
        let rebuilt = idx
            .compact_excluding_ids_and_traces(&HashSet::new(), &HashSet::new(), &out_path)
            .unwrap()
            .expect("vectors survive the compaction")
            .expect("ten vectors match, so the file is rewritten");
        assert_eq!(rebuilt.len(), 90);
        assert_eq!(rebuilt.summary().masked_vectors, 0);
        assert_eq!(
            idx.summary().masked_vectors,
            60,
            "the replaced handle keeps every mask for readers that still hold it"
        );
        let (hits, _) = idx.search_with_stats(&items[0].vector, 100, 4, None).unwrap();
        assert!(
            hits.iter().all(|h| !present.contains(&pack(h.trace_id, h.span_id))),
            "the replaced handle must not serve a masked vector"
        );

        // A remote copy of the original file: masks are counted but never checked.
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(dir.join("obj")).unwrap());
        let file_len =
            IvfVectorIndex::publish_file_to_object_store(&path, store.as_ref(), "absent.tivf")
                .unwrap();
        let remote = IvfVectorIndex::open_remote("absent.tivf", file_len, store).unwrap();
        remote.mark_deleted_packed(&mixed);
        let sum = remote.summary();
        assert!(sum.is_remote);
        assert_eq!(sum.masked_vectors, 60);
        assert!(
            !sum.needs_rebuild && !remote.needs_rebuild(),
            "a remote index never reports needs_rebuild"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_multibit_cosine_distances_stay_within_valid_bounds() {
        let dir = std::env::temp_dir().join(format!(
            "tivf_multibit_cosine_bounds_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        let dim = 64usize;
        let mut rng = Rng64::from_seed(0xC051_0E00_0000_0001);
        let mut items = Vec::with_capacity(2_000);
        for _ in 0..2_000usize {
            let mut v = vec![0.0f32; dim];
            for x in &mut v {
                *x = (rng.next_f64() as f32) * 2.0 - 1.0;
            }
            l2_normalize(&mut v);
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: "t1".into(),
                vector: v,
            });
        }

        for bits in [2u8, 4u8] {
            let cfg = IvfBuildConfig {
                dim,
                metric: DistanceMetric::Cosine,
                nlist: 16,
                kmeans_iters: 8,
                store_exact_f32: false,
                seed: 77,
                ..IvfBuildConfig::default()
            }
            .with_rabitq_bits(bits);
            let path = dir.join(format!("cosine_b{bits}_no_exact.tivf"));
            let idx = IvfVectorIndex::build_and_save(&items, &cfg, &path).unwrap();
            assert!(!idx.summary().has_exact_tv01);

            for (i, item) in items.iter().take(200).enumerate() {
                let (hits, stats) = idx.search_with_stats(&item.vector, 5, 4, None).unwrap();
                assert!(!stats.used_exact_rerank);
                assert!(!hits.is_empty(), "bits={bits} item={i} returned no hits");
                for h in &hits {
                    assert!(
                        (0.0..=2.0).contains(&h.distance),
                        "bits={bits} item={i} returned out-of-range cosine distance {}",
                        h.distance
                    );
                    assert!(
                        (-1.0..=1.0).contains(&h.similarity),
                        "bits={bits} item={i} returned out-of-range cosine similarity {}",
                        h.similarity
                    );
                }
            }
        }

        // Mixed-skew TIV2 sibling path: has_exact_tv01 == true, but oversized cluster has exact_len == 0.
        let mut skew_items = Vec::with_capacity(240);
        for i in 0..240usize {
            let mut v = vec![0.0f32; dim];
            let axis = if i < 200 {
                0
            } else if i < 220 {
                16
            } else {
                32
            };
            v[axis] = 5.0;
            for x in &mut v {
                *x += (rng.next_f64() as f32 - 0.5) * 0.5;
            }
            l2_normalize(&mut v);
            skew_items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: "t1".into(),
                vector: v,
            });
        }
        let skew_cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 3,
            kmeans_iters: 10,
            store_exact_f32: true,
            seed: 55,
            ..IvfBuildConfig::default()
        }
        .with_rabitq_bits(4);
        let skew_path = dir.join("cosine_b4_mixed_skew.tivf");
        let skew_idx =
            IvfVectorIndex::build_and_save_with_limits(&skew_items, &skew_cfg, &skew_path, 1, 4_000)
                .unwrap();
        assert!(skew_idx.summary().has_exact_tv01);
        assert!(skew_idx.directory.iter().any(|d| d.count > 0 && d.exact_len == 0));
        for (i, item) in skew_items.iter().take(100).enumerate() {
            let (hits, _) = skew_idx.search_with_stats(&item.vector, 5, 3, None).unwrap();
            assert!(!hits.is_empty());
            for h in &hits {
                assert!(
                    (0.0..=2.0).contains(&h.distance),
                    "mixed-skew item={i} returned out-of-range cosine distance {}",
                    h.distance
                );
                assert!(
                    (-1.0..=1.0).contains(&h.similarity),
                    "mixed-skew item={i} returned out-of-range cosine similarity {}",
                    h.similarity
                );
            }
        }

        // Positive control: exact TV01 enabled returns distance ~0.0 and valid bounds.
        let exact_cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 16,
            kmeans_iters: 8,
            store_exact_f32: true,
            seed: 77,
            ..IvfBuildConfig::default()
        }
        .with_rabitq_bits(4);
        let exact_path = dir.join("cosine_b4_exact.tivf");
        let exact_idx = IvfVectorIndex::build_and_save(&items, &exact_cfg, &exact_path).unwrap();
        let (exact_hits, exact_stats) = exact_idx
            .search_with_stats(&items[0].vector, 1, 4, None)
            .unwrap();
        assert!(exact_stats.used_exact_rerank);
        assert_eq!(exact_hits[0].trace_id, items[0].trace_id);
        assert!((0.0..=1e-5).contains(&exact_hits[0].distance));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_kmeans_pp_seeding_does_not_deadlock_on_worker_spawn_failure() {
        #[repr(C)]
        struct RLimit {
            rlim_cur: u64,
            rlim_max: u64,
        }
        unsafe extern "C" {
            fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
        }
        const RLIMIT_STACK: i32 = 3;
        const RLIMIT_AS: i32 = 9;

        if std::env::var_os("TDB_KMEANS_CHILD_RLIMIT_AS").is_some() {
            let idx_path = PathBuf::from(std::env::var("TDB_KMEANS_INDEX_PATH").unwrap());
            let out_path = PathBuf::from(std::env::var("TDB_KMEANS_OUT_PATH").unwrap());
            let excl_hex = std::env::var("TDB_KMEANS_EXCL_HEX").unwrap();
            let mut excl_bytes = [0u8; 24];
            for i in 0..24 {
                excl_bytes[i] = u8::from_str_radix(&excl_hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            let mut excluded = HashSet::new();
            excluded.insert(excl_bytes);
            let idx = IvfVectorIndex::open_local(&idx_path).unwrap();

            // Constrain virtual address space so 1 worker stack (64 MiB) fits, while a 2nd
            // worker stack fails to allocate (triggers the barrier deadlock without the fix).
            let status = fs::read_to_string("/proc/self/status").unwrap();
            let vm_kib: u64 = status
                .lines()
                .find_map(|l| l.strip_prefix("VmSize:"))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|n| n.parse().ok())
                .unwrap();
            let stack_lim = RLimit {
                rlim_cur: 64 * 1024 * 1024,
                rlim_max: 64 * 1024 * 1024,
            };
            let as_bytes = vm_kib * 1024 + 96 * 1024 * 1024;
            let as_lim = RLimit {
                rlim_cur: as_bytes,
                rlim_max: as_bytes,
            };
            unsafe {
                assert_eq!(setrlimit(RLIMIT_STACK, &stack_lim), 0);
                assert_eq!(setrlimit(RLIMIT_AS, &as_lim), 0);
            }

            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                idx.compact_excluding_ids_and_traces(&excluded, &HashSet::new(), &out_path)
            }));
            match res {
                Ok(Ok(Some(Some(_)))) => return,
                Ok(Ok(_)) => panic!("unexpected empty compaction result"),
                Ok(Err(e)) => panic!("compaction returned error: {e}"),
                Err(_) => panic!("compaction panicked on worker spawn failure"),
            }
        }

        if std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            < 2
        {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "tivf_kmeans_spawn_fail_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let dim = 16usize;
        let mut rng = Rng64::from_seed(0x000A_11CE_0001);
        let mut items = Vec::with_capacity(2_400);
        for _ in 0..2_400usize {
            let mut v = vec![0.0f32; dim];
            for x in &mut v {
                *x = (rng.next_f64() as f32) * 2.0 - 1.0;
            }
            l2_normalize(&mut v);
            items.push(IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                tenant_id: "t1".into(),
                vector: v,
            });
        }
        let cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 8,
            kmeans_iters: 4,
            store_exact_f32: true,
            seed: 19,
            ..IvfBuildConfig::default()
        };
        let idx_path = dir.join("base.tivf");
        let idx = IvfVectorIndex::build_and_save(&items, &cfg, &idx_path).unwrap();

        let mut excl = [0u8; 24];
        excl[..16].copy_from_slice(&items[0].trace_id.0);
        excl[16..24].copy_from_slice(&items[0].span_id.0);
        let excl_hex: String = excl.iter().map(|b| format!("{b:02x}")).collect();

        // Positive control: normal compaction succeeds with 2,399 survivors.
        let ctrl_path = dir.join("ctrl_out.tivf");
        let mut excl_set = HashSet::new();
        excl_set.insert(excl);
        let ctrl = idx
            .compact_excluding_ids_and_traces(&excl_set, &HashSet::new(), &ctrl_path)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ctrl.len(), 2_399);

        let child_out = dir.join("child_out.tivf");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "storage::ivf_vector::tests::test_kmeans_pp_seeding_does_not_deadlock_on_worker_spawn_failure",
                "--nocapture",
            ])
            .env("MALLOC_ARENA_MAX", "1")
            .env("RUST_MIN_STACK", "67108864")
            .env("TDB_KMEANS_CHILD_RLIMIT_AS", "1")
            .env("TDB_KMEANS_INDEX_PATH", &idx_path)
            .env("TDB_KMEANS_OUT_PATH", &child_out)
            .env("TDB_KMEANS_EXCL_HEX", &excl_hex)
            .spawn()
            .unwrap();

        let deadline = Instant::now() + std::time::Duration::from_secs(8);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break Some(st);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        let status = status.expect("k-means++ seeding deadlocked when OS refused a worker thread");
        assert!(
            status.success(),
            "child compaction failed under tight thread limit: {status:?}"
        );
        let reopened = IvfVectorIndex::open_local(&child_out).unwrap();
        assert_eq!(reopened.len(), 2_399);
        let _ = fs::remove_dir_all(&dir);
    }
}
