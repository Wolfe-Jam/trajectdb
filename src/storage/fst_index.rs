//! Row-ID-Aligned Object-Storage FST + 128-Row Block-Bitpacked Inverted Index (`.tidx` / `TIX1`).
//!
//! Designed for petabyte-scale object-storage search with bounded RAM and sub-millisecond lookups:
//! - **Direct Row-ID alignment (`row_idx: u32`)**: postings store exact physical `.tseg` row indices
//!   (zero doc-ID translation table; intersects straight into `.tseg` 64-row SIMD masks and `.tdv`
//!   Roaring Deletion Vectors).
//! - **Dual-granularity indexing (zero 32K Bloom saturation)**:
//!   - Prefix `0x00`: Unified all-text case-folded word tokens (alphanumeric + `_`, len `2..=64`)
//!   - Prefix `0x01`: Core & payload word tokens
//!   - Prefix `0x02`: Attribute key & value word tokens
//!   - Prefix `0x03`: Core & payload ASCII 3-gram tokens
//!   - Prefix `0x04`: Attribute key & value ASCII 3-gram tokens
//! - **Front-coded 64-term dictionary blocks + tiny in-RAM Sparse FST Anchor Index**:
//!   `SegmentFstIndex::open` loads ONLY the 80B header + sparse anchor table (~1 anchor per 64 terms)
//!   + compact Roaring overflow bitmaps.
//! - **128-row Frame-of-Reference (FOR) Block-Bitpacked Delta Postings with 8B/block Skip Table**:
//!   Galloping / skip-pointer intersection jumps straight past non-overlapping 128-row blocks
//!   without decompressing them.
//! - **Coalesced Range Reads (`coalesce_byte_ranges`)**: merges scattered dictionary/posting byte
//!   ranges within `max_gap_bytes` (default `64 KiB`) into minimal contiguous HTTP Range GETs.
//! - **100% Mathematical Soundness**: spans exceeding per-span text/trigram budgets (or with
//!   unresolved Merkle-DAG blob refs during compaction) are recorded in `RoaringBitmap32` overflow
//!   sets and ALWAYS unioned into candidate results (zero false negatives!).

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock, RwLock};

use crate::codec::json::JsonValue;
use crate::codec::varint;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};
use crate::model::span::Span;
use crate::storage::deletion_vec::{DeletionVector, RoaringBitmap32};
use crate::storage::kernel_io::MmapRegion;
use crate::storage::merkle_dag::MerkleDagStore;
use crate::storage::object_store::{ByteRange, ObjectStore};

/// Legacy plaintext `.tidx` magic bytes (`v1`, pre-Unicode-3-gram-folding).
pub const TIX1_MAGIC: &[u8; 4] = b"TIX1";
/// Current plaintext `.tidx` magic bytes (`v2`, Rust `char::to_lowercase()` Unicode case-folding).
pub const TIX2_MAGIC: &[u8; 4] = b"TIX2";
/// Active file header & trailing magic bytes for newly written plaintext `.tidx` sidecars (`TIX2`).
pub const TIX_MAGIC: &[u8; 4] = TIX2_MAGIC;
/// File header & trailing magic bytes for KMS/KeyRing AEAD-encrypted `.tidx` envelopes wrapping `TIX1`/`TIX2`.
pub const TIXE_MAGIC: &[u8; 4] = b"TIXE";
/// Legacy on-disk `.tidx` binary format version (`TIX1`, read-compatible).
pub const TIX_VERSION_V1: u32 = 1;
/// Current on-disk `TIX2` / `TIXE` binary format version (Unicode case-folded 3-grams).
pub const TIX_VERSION: u32 = 2;

#[inline]
fn is_plaintext_tix_magic(magic: &[u8]) -> bool {
    magic == TIX2_MAGIC || magic == TIX1_MAGIC
}

/// Returns `true` when `needle` can be accelerated by a `TIX2` `.tidx` 3-gram index:
/// either ASCII `len >= 3`, OR non-ASCII whose Rust `str::to_lowercase()` folds to ASCII `len >= 3`
/// (e.g. Kelvin sign `"\u{212A}elvin"` -> `"kelvin"`).
#[inline]
pub fn is_unicode_fold_queryable(needle: &str) -> bool {
    if needle.is_ascii() {
        needle.len() >= 3
    } else {
        let folded = needle.to_lowercase();
        folded.is_ascii() && folded.len() >= 3
    }
}
/// Active header flags stored at bytes `20..24` of `TIX2` headers (legacy files have `flags = 0`).
/// Bit 0: dictionary blocks carry a 1-byte compression tag (`0 = raw`, `1 = Zstd(3)`).
const TIX_FLAG_ZSTD_DICT_BLOCKS: u32 = 1 << 0;
/// Bit 1: redundant `NS_ALL_WORD` (`0x00`) namespace is omitted; `AllText` word queries coalesce
/// `NS_CORE_WORD` (`0x01`) ∪ `NS_ATTR_WORD` (`0x02`) directly (cuts `.tidx` size ~40% with 100% parity!).
const TIX_FLAG_NO_ALL_WORD_NS: u32 = 1 << 1;
/// Bit 2: posting lists carry a 1-byte compression tag (`0 = raw FOR`, `1 = u32 raw_len + Zstd(3)`),
/// cutting `.tidx` posting storage ~2.3–2.5× while preserving 100% backward compatibility with legacy files!
const TIX_FLAG_ZSTD_POSTINGS: u32 = 1 << 2;
/// Bit 3: footer carries compact Zstd-compressed sorted lists of dense trigrams (`df > row_count / 16`)
/// omitted from postings (slashing `.tidx` trigram storage ~15× with 0 false negatives & 0 overflow!).
const TIX_FLAG_DENSE_TRIGRAMS: u32 = 1 << 3;

/// Fixed plaintext `TIX1` header byte size (`0..80`).
pub const TIX_HEADER_BYTES: usize = 80;
/// Fixed trailer byte size (`file_crc32c: u32` + magic `4B`).
pub const TIX_TRAILER_BYTES: usize = 8;
/// Fixed encrypted `TIXE` header byte size (`magic[4] + version[4] + seg_id[8] + sealed_len[8]`).
pub const TIXE_HEADER_BYTES: usize = 24;
/// Fixed encrypted `TIXE` trailer byte size (`outer_crc32c[4] + b"TIXE"[4]`).
pub const TIXE_TRAILER_BYTES: usize = 8;

/// Number of sorted terms per front-coded dictionary block.
pub const DICT_BLOCK_TERMS: usize = 64;
/// Number of sorted `row_idx: u32` postings per FOR-bitpacked delta block.
pub const POSTING_BLOCK_SIZE: usize = 128;

/// Namespace byte for unified all-text word tokens (core + payload + attributes).
pub const NS_ALL_WORD: u8 = 0x00;
/// Namespace byte for core & payload word tokens.
pub const NS_CORE_WORD: u8 = 0x01;
/// Namespace byte for attribute key/value word tokens.
pub const NS_ATTR_WORD: u8 = 0x02;
/// Namespace byte for core & payload ASCII 3-gram tokens.
pub const NS_CORE_TRIGRAM: u8 = 0x03;
/// Namespace byte for attribute key/value ASCII 3-gram tokens.
pub const NS_ATTR_TRIGRAM: u8 = 0x04;

/// Default gap threshold (`64 KiB`) for coalescing adjacent S3/NVMe byte-range reads.
pub const DEFAULT_COALESCE_GAP_BYTES: u64 = 64 * 1024;
/// Default maximum merged range size (`4 MiB`) for a single coalesced Range GET.
pub const DEFAULT_COALESCE_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Default per-span unique trigram cap per namespace before recording row in `overflow_rows`.
/// Sized at `8,192` so real `174–207 KiB` multi-turn LLM spans stay completely indexed in `.tidx`
/// (`~0%` overflow!) while preserving 100% mathematical soundness via `overflow_rows` bitmaps for
/// ultra-high-entropy payloads!
pub const DEFAULT_MAX_TRIGRAMS_PER_SPAN: usize = 8_192;
/// Default per-span unique word token cap per namespace before recording row in `overflow_rows`.
pub const DEFAULT_MAX_WORDS_PER_SPAN: usize = 8_192;
/// Default per-span raw text byte budget (`256 KiB`) per namespace before recording row in `overflow_rows`.
pub const DEFAULT_MAX_TEXT_BYTES_PER_SPAN: usize = 262_144;

/// Maximum number of rarest unique trigrams fetched & intersected for a single substring query
/// (after verifying ALL unique trigrams exist in the dictionary).
const MAX_INTERSECT_TRIGRAMS: usize = 8;
/// Minimum indexed word token length in bytes.
const MIN_WORD_LEN: usize = 2;
/// Maximum indexed word token length in bytes.
const MAX_WORD_LEN: usize = 64;

// Zip-bomb & corrupt-file safety ceilings.
pub const MAX_TIDX_FILE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB

std::thread_local! {
    /// Per-thread override for the `.tidx` reader/writer size cap (0 = use `MAX_TIDX_FILE_BYTES`).
    /// Thread-local so parallel tests in the same process never interfere with one another.
    static MAX_TIDX_FILE_BYTES_OVERRIDE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Active `.tidx` sidecar size cap shared by both readers and writers.
#[inline]
pub fn max_tidx_file_bytes() -> u64 {
    let ov = MAX_TIDX_FILE_BYTES_OVERRIDE.with(std::cell::Cell::get);
    if ov > 0 { ov } else { MAX_TIDX_FILE_BYTES }
}

/// Marker embedded in errors returned when a freshly built `.tidx` exceeds [`max_tidx_file_bytes`].
pub(crate) const TIDX_CAP_EXCEEDED_MARKER: &str = "tidx_size_cap_exceeded";

/// Return `true` when `err` indicates a `.tidx` sidecar exceeded [`max_tidx_file_bytes`].
/// Uses `Storage` / `Corruption` error classes (never `PayloadTooLarge`) so Multi-Raft apply
/// halts rather than recording a node-local flush failure as a deterministic client error.
pub(crate) fn is_tidx_cap_exceeded(err: &DbError) -> bool {
    matches!(
        err,
        DbError::Storage(msg) | DbError::Corruption(msg) if msg.contains(TIDX_CAP_EXCEEDED_MARKER)
    )
}

/// RAII test helper that temporarily lowers the shared `.tidx` reader/writer size cap on the
/// current thread.
#[doc(hidden)]
pub struct MaxTidxCapGuard(u64);

impl Drop for MaxTidxCapGuard {
    fn drop(&mut self) {
        MAX_TIDX_FILE_BYTES_OVERRIDE.with(|c| c.set(self.0));
    }
}

/// Override the shared `.tidx` reader/writer cap on the current thread for tests; restored
/// automatically on drop.
#[doc(hidden)]
pub fn override_max_tidx_file_bytes_for_test(cap: u64) -> MaxTidxCapGuard {
    let prev = MAX_TIDX_FILE_BYTES_OVERRIDE.with(|c| c.replace(cap));
    MaxTidxCapGuard(prev)
}
const MAX_TERM_COUNT: u64 = 50_000_000;
const MAX_DICT_BLOCKS: u32 = 1_000_000;
const MAX_DICT_BLOCK_BYTES: u32 = 2 * 1024 * 1024; // 2 MiB
const MAX_TERM_LEN: usize = 128;
const MAX_FOOTER_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const MAX_POSTING_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

/// Maximum number of raw 64-term dictionary blocks cached in RAM per remote `.tidx` segment.
const DICT_BLOCK_CACHE_MAX_BLOCKS: usize = 256;
/// Maximum cumulative bytes of raw dictionary blocks cached in RAM per remote `.tidx` segment (`4 MiB`).
const DICT_BLOCK_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;

static TIDX_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ── Fast Seeded Non-Cryptographic Hasher for In-Memory Index Build (Zero External Crates) ───────

#[inline]
fn next_fx_seed() -> u64 {
    static PROCESS_SEED: OnceLock<u64> = OnceLock::new();
    static MAP_COUNTER: AtomicU64 = AtomicU64::new(1);
    let base = *PROCESS_SEED.get_or_init(|| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x9e37_79b9_7f4a_7c15);
        h.finish()
    });
    let c = MAP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let mut z = base ^ c.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[derive(Clone, Copy)]
struct FxBuildHasher {
    seed: u64,
}

impl Default for FxBuildHasher {
    #[inline]
    fn default() -> Self {
        Self {
            seed: next_fx_seed(),
        }
    }
}

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher(self.seed)
    }
}

struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        h ^= h >> 33;
        h
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        while bytes.len() >= 8 {
            let v = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let v = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64;
            h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(K);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(K);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(K);
    }
}

type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
type FxHashSet<K> = std::collections::HashSet<K, FxBuildHasher>;

// ── Public Sidecar Path & Scope Helpers ──────────────────────────────────────────────────────────

/// Compute canonical `.tidx` sidecar path for a `.tseg` segment (`seg_00000001.tseg` -> `seg_00000001.tidx`).
pub fn tidx_path_for_segment(seg_path: &Path) -> PathBuf {
    if seg_path.extension().and_then(|e| e.to_str()) == Some("tseg") {
        seg_path.with_extension("tidx")
    } else {
        let mut os = seg_path.as_os_str().to_os_string();
        os.push(".tidx");
        PathBuf::from(os)
    }
}

/// Compute canonical remote S3 object key for a `.tidx` sidecar alongside a `.tseg` object key.
pub fn tidx_key_for_segment_key(seg_key: &str) -> String {
    if let Some(stem) = seg_key.strip_suffix(".tseg") {
        format!("{stem}.tidx")
    } else {
        format!("{seg_key}.tidx")
    }
}

/// Search namespace scope for FST inverted index candidate queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FstQueryScope {
    /// Searches BOTH core/payload text AND span attributes (`SEARCH_TEXT`).
    AllText,
    /// Searches ONLY core & payload columns (`name`, `model`, `output_text`, `input_messages`, `tool_args`, etc.).
    CoreAndPayload,
    /// Searches ONLY span `attributes` keys and values (`ANY_ATTR_CONTAINS` / `attributes->k ILIKE`).
    AttributesOnly,
}

// ── S3 / NVMe Byte-Range Coalescing ──────────────────────────────────────────────────────────────

/// A single contiguous byte range merged from one or more logical `(offset, len)` sub-requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescedRange {
    /// Start byte offset in the `.tidx` file/object.
    pub offset: u64,
    /// Total contiguous byte length to read (`>= 1`).
    pub len: u64,
    /// Sub-ranges packed inside this coalesced read: `(original_index, rel_offset_in_merged, sub_len)`.
    pub sub_ranges: Vec<(usize, usize, usize)>,
}

impl CoalescedRange {
    /// Inclusive end byte offset (`offset + len - 1`), ready for `ObjectStore::get_range`.
    #[inline]
    pub fn end_inclusive(&self) -> u64 {
        self.offset.saturating_add(self.len).saturating_sub(1)
    }
}

/// Telemetry counters returned by range-coalesced FST lookups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangeReadStats {
    pub logical_ranges: usize,
    pub coalesced_gets: usize,
    pub bytes_fetched: u64,
}

/// Merge nearby `(offset, len)` byte ranges separated by at most `max_gap_bytes` (capped at
/// `max_merged_bytes` per coalesced GET) into minimal contiguous reads!
///
/// Zero-length input ranges are omitted from the output; overlapping or duplicate ranges are
/// seamlessly deduplicated into the enclosing coalesced span.
pub fn coalesce_byte_ranges(
    ranges: &[(u64, u64)],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Vec<CoalescedRange> {
    let mut items: Vec<(usize, u64, u64)> = ranges
        .iter()
        .enumerate()
        .filter_map(|(idx, &(off, len))| if len > 0 { Some((idx, off, len)) } else { None })
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    items.sort_by_key(|&(_, off, len)| (off, len));

    let mut out = Vec::new();
    let (first_idx, first_off, first_len) = items[0];
    let mut cur_start = first_off;
    let mut cur_end = first_off.saturating_add(first_len);
    let mut cur_subs = vec![(first_idx, 0usize, first_len as usize)];

    for (orig_idx, off, len) in items.into_iter().skip(1) {
        let next_end = off.saturating_add(len);
        let gap = off.saturating_sub(cur_end);
        let cand_end = cur_end.max(next_end);
        let cand_len = cand_end.saturating_sub(cur_start);
        let within_cap = max_merged_bytes == 0 || cand_len <= max_merged_bytes;

        if gap <= max_gap_bytes && within_cap {
            let rel = (off - cur_start) as usize;
            cur_subs.push((orig_idx, rel, len as usize));
            cur_end = cand_end;
        } else {
            out.push(CoalescedRange {
                offset: cur_start,
                len: cur_end.saturating_sub(cur_start),
                sub_ranges: cur_subs,
            });
            cur_start = off;
            cur_end = next_end;
            cur_subs = vec![(orig_idx, 0usize, len as usize)];
        }
    }

    out.push(CoalescedRange {
        offset: cur_start,
        len: cur_end.saturating_sub(cur_start),
        sub_ranges: cur_subs,
    });
    out
}

// ── 128-Row FOR Block-Bitpacked Delta Postings + Skip-Pointer Intersection ───────────────────────

#[derive(Debug, Clone, Copy)]
struct PostingBlockSkip {
    max_row_id: u32,
    count: u16,
    bit_width: u8,
    payload_off: usize,
    payload_len: usize,
}

/// Encode strictly ascending `row_ids` into 128-row Frame-of-Reference (FOR) Block-Bitpacked
/// Delta blocks preceded by a compact 8B/block skip table for galloping intersection.
pub fn encode_for_postings(row_ids: &[u32], out: &mut Vec<u8>) {
    if row_ids.is_empty() {
        varint::encode_u64(0, out);
        return;
    }
    let block_count = row_ids.len().div_ceil(POSTING_BLOCK_SIZE);
    varint::encode_u64(block_count as u64, out);

    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(block_count);
    let mut deltas_buf: Vec<u32> = Vec::with_capacity(POSTING_BLOCK_SIZE);

    for chunk in row_ids.chunks(POSTING_BLOCK_SIZE) {
        let count = chunk.len();
        let first_row = chunk[0];
        let max_row = chunk[count - 1];

        deltas_buf.clear();
        let mut max_delta = 0u32;
        for w in chunk.windows(2) {
            debug_assert!(w[1] > w[0], "postings must be strictly ascending");
            let d = (w[1] - w[0]) - 1;
            deltas_buf.push(d);
            max_delta |= d;
        }
        let bit_width: u8 = if max_delta == 0 {
            0
        } else {
            (32 - max_delta.leading_zeros()) as u8
        };

        let packed_bytes = (deltas_buf.len() * (bit_width as usize)).div_ceil(8);
        let payload_len = 4 + packed_bytes;
        debug_assert!(payload_len <= u16::MAX as usize);

        // Emit 8-byte skip entry: max_row_id (4B) + count_m1 (1B) + bit_width (1B) + payload_len (2B)
        out.extend_from_slice(&max_row.to_le_bytes());
        out.push((count - 1) as u8);
        out.push(bit_width);
        out.extend_from_slice(&(payload_len as u16).to_le_bytes());

        // Build block payload: first_row_id (4B) + packed_deltas
        let mut blk = Vec::with_capacity(payload_len);
        blk.extend_from_slice(&first_row.to_le_bytes());
        if bit_width > 0 && !deltas_buf.is_empty() {
            bitpack_u32_lsb(&deltas_buf, bit_width, &mut blk);
        }
        debug_assert_eq!(blk.len(), payload_len);
        payloads.push(blk);
    }

    for blk in payloads {
        out.extend_from_slice(&blk);
    }
}

#[inline]
fn bitpack_u32_lsb(vals: &[u32], bit_width: u8, out: &mut Vec<u8>) {
    let bw = bit_width as u32;
    let mask: u64 = (1u64 << bw) - 1;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &v in vals {
        acc |= ((v as u64) & mask) << bits;
        bits += bw;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
}

fn parse_for_skip_table(
    raw: &[u8],
    row_count: u32,
) -> Result<Vec<PostingBlockSkip>> {
    let mut pos = 0usize;
    let block_count_u64 = varint::decode_u64(raw, &mut pos)?;
    if block_count_u64 == 0 {
        if pos != raw.len() {
            return Err(DbError::Corruption("TIX1 trailing bytes in empty posting list".into()));
        }
        return Ok(Vec::new());
    }
    let max_blocks = (row_count as u64).div_ceil(POSTING_BLOCK_SIZE as u64).max(1);
    if block_count_u64 > max_blocks {
        return Err(DbError::Corruption(format!(
            "TIX1 posting block_count {block_count_u64} exceeds max {max_blocks}"
        )));
    }
    let block_count = block_count_u64 as usize;
    let skip_bytes = block_count
        .checked_mul(8)
        .ok_or_else(|| DbError::Corruption("TIX1 skip table byte overflow".into()))?;
    let payload_start = pos
        .checked_add(skip_bytes)
        .ok_or_else(|| DbError::Corruption("TIX1 skip table offset overflow".into()))?;
    if payload_start > raw.len() {
        return Err(DbError::Corruption("TIX1 truncated posting skip table".into()));
    }

    let mut skips = Vec::with_capacity(block_count);
    let mut payload_cursor = payload_start;
    let mut prev_max: Option<u32> = None;

    for i in 0..block_count {
        let off = pos + i * 8;
        let max_row_id = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let count = (raw[off + 4] as u16) + 1;
        let bit_width = raw[off + 5];
        let payload_len = u16::from_le_bytes(raw[off + 6..off + 8].try_into().unwrap()) as usize;

        if count as usize > POSTING_BLOCK_SIZE {
            return Err(DbError::Corruption("TIX1 posting block count > 128".into()));
        }
        if bit_width > 32 {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid posting bit_width {bit_width}"
            )));
        }
        if row_count > 0 && max_row_id >= row_count {
            return Err(DbError::Corruption(format!(
                "TIX1 posting max_row_id {max_row_id} >= row_count {row_count}"
            )));
        }
        if let Some(pm) = prev_max
            && max_row_id <= pm
        {
            return Err(DbError::Corruption(
                "TIX1 posting block max_row_id not strictly ascending".into(),
            ));
        }
        prev_max = Some(max_row_id);

        let expected_packed = ((count as usize - 1) * (bit_width as usize)).div_ceil(8);
        let expected_len = 4 + expected_packed;
        if payload_len != expected_len {
            return Err(DbError::Corruption(format!(
                "TIX1 posting block payload_len {payload_len} != expected {expected_len}"
            )));
        }
        let next_cursor = payload_cursor
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Corruption("TIX1 posting block offset overflow".into()))?;
        if next_cursor > raw.len() {
            return Err(DbError::Corruption("TIX1 truncated posting block payload".into()));
        }
        skips.push(PostingBlockSkip {
            max_row_id,
            count,
            bit_width,
            payload_off: payload_cursor,
            payload_len,
        });
        payload_cursor = next_cursor;
    }

    if payload_cursor != raw.len() {
        return Err(DbError::Corruption(
            "TIX1 trailing unparsed bytes in posting list".into(),
        ));
    }
    Ok(skips)
}

fn decode_for_block(
    blk_bytes: &[u8],
    sk: &PostingBlockSkip,
    row_count: u32,
    out: &mut Vec<u32>,
) -> Result<()> {
    out.clear();
    if blk_bytes.len() < 4 {
        return Err(DbError::Corruption("TIX1 truncated FOR block header".into()));
    }
    let first_row = u32::from_le_bytes(blk_bytes[0..4].try_into().unwrap());
    if row_count > 0 && first_row >= row_count {
        return Err(DbError::Corruption("TIX1 FOR block first_row out of bounds".into()));
    }
    let count = sk.count as usize;
    out.reserve(count);
    out.push(first_row);

    let mut cur = first_row;
    let delta_count = count - 1;
    if delta_count > 0 {
        if sk.bit_width == 0 {
            for _ in 0..delta_count {
                cur = cur
                    .checked_add(1)
                    .ok_or_else(|| DbError::Corruption("TIX1 FOR block row_id overflow".into()))?;
                out.push(cur);
            }
        } else {
            let packed = &blk_bytes[4..];
            let bw = sk.bit_width as u32;
            let mask: u64 = (1u64 << bw) - 1;
            let mut acc: u64 = 0;
            let mut bits: u32 = 0;
            let mut bpos = 0usize;
            for _ in 0..delta_count {
                while bits < bw {
                    if bpos >= packed.len() {
                        return Err(DbError::Corruption("TIX1 truncated bitpacked deltas".into()));
                    }
                    acc |= (packed[bpos] as u64) << bits;
                    bpos += 1;
                    bits += 8;
                }
                let delta_m1 = (acc & mask) as u32;
                acc >>= bw;
                bits -= bw;
                cur = cur
                    .checked_add(1)
                    .and_then(|v| v.checked_add(delta_m1))
                    .ok_or_else(|| DbError::Corruption("TIX1 FOR delta overflow".into()))?;
                out.push(cur);
            }
        }
    }

    if cur != sk.max_row_id {
        return Err(DbError::Corruption(format!(
            "TIX1 FOR block decoded max {cur} != skip max_row_id {}",
            sk.max_row_id
        )));
    }
    Ok(())
}

/// Encode a posting list with optional Zstd(3) framing (`TIX_FLAG_ZSTD_POSTINGS`), reusing a
/// single `ZSTD_CCtx` across the entire segment build to avoid 200k+ context allocs per `.tidx`!
fn encode_for_postings_framed(
    row_ids: &[u32],
    tmp: &mut Vec<u8>,
    out: &mut Vec<u8>,
    zstd_comp: &mut Option<zstd::bulk::Compressor<'_>>,
) {
    tmp.clear();
    encode_for_postings(row_ids, tmp);
    if tmp.len() >= 128 {
        let compressed = match zstd_comp.as_mut() {
            Some(c) => c.compress(tmp).ok(),
            None => zstd::bulk::compress(tmp, 3).ok(),
        };
        if let Some(z) = compressed
            && 5 + z.len() < 1 + tmp.len()
        {
            out.push(1);
            out.extend_from_slice(&(tmp.len() as u32).to_le_bytes());
            out.extend_from_slice(&z);
            return;
        }
    }
    out.push(0);
    out.extend_from_slice(tmp);
}

/// Unwrap raw or Zstd-framed posting bytes into standard FOR-encoded posting bytes.
fn unwrap_posting_bytes(raw: &[u8], framed: bool) -> Result<std::borrow::Cow<'_, [u8]>> {
    if !framed {
        return Ok(std::borrow::Cow::Borrowed(raw));
    }
    if raw.is_empty() {
        return Err(DbError::Corruption("TIX2 empty framed posting list".into()));
    }
    match raw[0] {
        0 => Ok(std::borrow::Cow::Borrowed(&raw[1..])),
        1 => {
            if raw.len() < 5 {
                return Err(DbError::Corruption("TIX2 truncated Zstd posting header".into()));
            }
            let expected = u32::from_le_bytes(raw[1..5].try_into().unwrap()) as usize;
            if expected as u64 > MAX_POSTING_BYTES {
                return Err(DbError::Corruption(format!(
                    "TIX2 Zstd posting decompressed size {expected} exceeds safety ceiling"
                )));
            }
            let dec = crate::codec::compress::zstd_decompress_bounded(&raw[5..], expected)
                .map_err(|e| {
                    DbError::Corruption(format!("TIX2 Zstd posting decompression failed: {e}"))
                })?;
            if dec.len() != expected {
                return Err(DbError::Corruption(format!(
                    "TIX2 Zstd posting size mismatch: expected {expected}, got {}",
                    dec.len()
                )));
            }
            Ok(std::borrow::Cow::Owned(dec))
        }
        other => Err(DbError::Corruption(format!(
            "TIX2 invalid posting compression tag {other}"
        ))),
    }
}

/// Fully decode a FOR block-bitpacked posting list into sorted `row_idx: u32` values.
pub fn decode_for_postings(raw: &[u8], row_count: u32) -> Result<Vec<u32>> {
    let skips = parse_for_skip_table(raw, row_count)?;
    let total: usize = skips.iter().map(|s| s.count as usize).sum();
    let mut out = Vec::with_capacity(total.min(row_count as usize));
    let mut blk_buf = Vec::with_capacity(POSTING_BLOCK_SIZE);
    let mut prev_last: Option<u32> = None;
    for sk in &skips {
        decode_for_block(
            &raw[sk.payload_off..sk.payload_off + sk.payload_len],
            sk,
            row_count,
            &mut blk_buf,
        )?;
        if let Some(pl) = prev_last
            && blk_buf[0] <= pl
        {
            return Err(DbError::Corruption(
                "TIX1 posting blocks overlap or not strictly ascending".into(),
            ));
        }
        prev_last = blk_buf.last().copied();
        out.extend_from_slice(&blk_buf);
    }
    Ok(out)
}

/// Galloping / skip-pointer intersection of sorted `candidates` against a compressed 128-row
/// FOR-bitpacked posting list `p_raw`.
///
/// Skips non-overlapping 128-row blocks in O(log B) WITHOUT decompressing them, and resolves
/// contiguous `bit_width == 0` runs and block boundary hits in O(1) with zero unpacking!
pub fn intersect_sorted_with_for_postings(
    candidates: &[u32],
    p_raw: &[u8],
    row_count: u32,
) -> Result<(Vec<u32>, usize)> {
    if candidates.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let skips = parse_for_skip_table(p_raw, row_count)?;
    if skips.is_empty() {
        return Ok((Vec::new(), 0));
    }

    let mut out = Vec::with_capacity(candidates.len());
    let mut b_idx = 0usize;
    let mut cached_blk_idx: Option<usize> = None;
    let mut blk_buf = Vec::with_capacity(POSTING_BLOCK_SIZE);
    let mut blocks_decompressed = 0usize;

    for &cand in candidates {
        // Galloping search forward in skip table for first block with `max_row_id >= cand`.
        if b_idx < skips.len() && skips[b_idx].max_row_id < cand {
            let mut step = 1usize;
            let mut lo = b_idx + 1;
            let mut hi = (b_idx + step).min(skips.len());
            while hi < skips.len() && skips[hi].max_row_id < cand {
                lo = hi + 1;
                step <<= 1;
                hi = (b_idx + step).min(skips.len());
            }
            let slice = &skips[lo..hi];
            b_idx = lo + slice.partition_point(|s| s.max_row_id < cand);
        }
        if b_idx >= skips.len() {
            break;
        }

        let sk = &skips[b_idx];
        let blk_bytes = &p_raw[sk.payload_off..sk.payload_off + sk.payload_len];
        let first_row = u32::from_le_bytes(blk_bytes[0..4].try_into().unwrap());
        if first_row > sk.max_row_id {
            return Err(DbError::Corruption(
                "TIX1 FOR block first_row > max_row_id".into(),
            ));
        }

        if cand < first_row {
            // Candidate falls strictly before this block — skip without decompressing!
            continue;
        }
        if cand == first_row || cand == sk.max_row_id {
            out.push(cand);
            continue;
        }
        if sk.count <= 2 {
            // Only `first_row` and `max_row_id` exist in this block; neither equaled `cand`.
            continue;
        }
        if sk.bit_width == 0 {
            // Contiguous run `[first_row ..= max_row_id]`: O(1) match without unpacking!
            if first_row.checked_add(sk.count as u32 - 1) != Some(sk.max_row_id) {
                return Err(DbError::Corruption(
                    "TIX1 inconsistent bit_width=0 FOR block bounds".into(),
                ));
            }
            out.push(cand);
            continue;
        }

        if cached_blk_idx != Some(b_idx) {
            decode_for_block(blk_bytes, sk, row_count, &mut blk_buf)?;
            cached_blk_idx = Some(b_idx);
            blocks_decompressed += 1;
        }
        if blk_buf.binary_search(&cand).is_ok() {
            out.push(cand);
        }
    }

    Ok((out, blocks_decompressed))
}

// ── Front-Coded 64-Term Dictionary Block Codec ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
struct DictTermMeta {
    doc_freq: u32,
    posting_rel_offset: u64,
    posting_byte_len: u64,
}

fn encode_dict_block(
    entries: &[(Vec<u8>, DictTermMeta)],
    zstd_compress: bool,
    zstd_comp: &mut Option<zstd::bulk::Compressor<'_>>,
) -> Vec<u8> {
    debug_assert!(!entries.is_empty() && entries.len() <= DICT_BLOCK_TERMS);
    let mut raw = Vec::with_capacity(entries.len() * 18 + 8);
    raw.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut prev: &[u8] = &[];
    for (term, meta) in entries {
        let shared = prev
            .iter()
            .zip(term.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = &term[shared..];
        varint::encode_u64(shared as u64, &mut raw);
        varint::encode_u64(suffix.len() as u64, &mut raw);
        raw.extend_from_slice(suffix);
        varint::encode_u64(meta.doc_freq as u64, &mut raw);
        varint::encode_u64(meta.posting_rel_offset, &mut raw);
        varint::encode_u64(meta.posting_byte_len, &mut raw);
        prev = term.as_slice();
    }
    let mut out = if zstd_compress {
        let compressed = if raw.len() >= 128 {
            match zstd_comp.as_mut() {
                Some(c) => c.compress(&raw).ok(),
                None => zstd::bulk::compress(&raw, 3).ok(),
            }
        } else {
            None
        };
        if let Some(z) = compressed
            && 5 + z.len() < 1 + raw.len()
        {
            let mut buf = Vec::with_capacity(5 + z.len() + 4);
            buf.push(1u8);
            buf.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            buf.extend_from_slice(&z);
            buf
        } else {
            let mut buf = Vec::with_capacity(1 + raw.len() + 4);
            buf.push(0u8);
            buf.extend_from_slice(&raw);
            buf
        }
    } else {
        raw
    };
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_dict_block_and_find(
    blk_raw: &[u8],
    postings_len: u64,
    row_count: u32,
    targets: &[&[u8]],
    zstd_flagged: bool,
) -> Result<Vec<Option<DictTermMeta>>> {
    if blk_raw.len() < 6 {
        return Err(DbError::Corruption("TIX1 truncated dictionary block".into()));
    }
    let outer_body = &blk_raw[..blk_raw.len() - 4];
    let stored_crc = u32::from_le_bytes(blk_raw[blk_raw.len() - 4..].try_into().unwrap());
    let computed_crc = crc32c(outer_body);
    if stored_crc != computed_crc {
        return Err(DbError::Corruption(format!(
            "TIX1 dictionary block CRC32C mismatch (stored={stored_crc:#010x}, computed={computed_crc:#010x})"
        )));
    }

    let decompressed_owned: Vec<u8>;
    let body: &[u8] = if zstd_flagged {
        let (&tag, rest) = outer_body
            .split_first()
            .ok_or_else(|| DbError::Corruption("TIX2 empty flagged dictionary block".into()))?;
        match tag {
            0 => rest,
            1 => {
                if rest.len() < 4 {
                    return Err(DbError::Corruption("TIX2 truncated Zstd dict header".into()));
                }
                let orig_len = u32::from_le_bytes(rest[0..4].try_into().unwrap()) as usize;
                if orig_len > MAX_DICT_BLOCK_BYTES as usize {
                    return Err(DbError::Corruption(format!(
                        "TIX2 Zstd dict block orig_len {orig_len} exceeds cap {MAX_DICT_BLOCK_BYTES}"
                    )));
                }
                decompressed_owned =
                    crate::codec::compress::zstd_decompress_bounded(&rest[4..], orig_len)
                        .map_err(|e| DbError::Corruption(format!("TIX2 Zstd dict decode error: {e}")))?;
                if decompressed_owned.len() != orig_len {
                    return Err(DbError::Corruption(format!(
                        "TIX2 Zstd dict decoded len {} != {orig_len}",
                        decompressed_owned.len()
                    )));
                }
                &decompressed_owned
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "TIX2 unknown dictionary block compression tag {other}"
                )));
            }
        }
    } else {
        outer_body
    };
    if body.len() < 2 {
        return Err(DbError::Corruption("TIX1 truncated dictionary block body".into()));
    }

    let entry_count = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
    if entry_count == 0 || entry_count > DICT_BLOCK_TERMS {
        return Err(DbError::Corruption(format!(
            "TIX1 invalid dictionary block entry_count {entry_count}"
        )));
    }

    let mut pos = 2usize;
    let mut cur_term: Vec<u8> = Vec::with_capacity(MAX_TERM_LEN);
    let mut prev_term: Vec<u8> = Vec::with_capacity(MAX_TERM_LEN);
    let mut results = vec![None; targets.len()];

    for idx in 0..entry_count {
        let shared = varint::decode_u64(body, &mut pos)? as usize;
        let suffix_len = varint::decode_u64(body, &mut pos)? as usize;
        if idx == 0 && shared != 0 {
            return Err(DbError::Corruption(
                "TIX1 first dict block entry has non-zero shared prefix".into(),
            ));
        }
        if shared > prev_term.len() {
            return Err(DbError::Corruption(
                "TIX1 front-coded shared prefix exceeds previous term".into(),
            ));
        }
        let full_len = shared
            .checked_add(suffix_len)
            .ok_or_else(|| DbError::Corruption("TIX1 term length overflow".into()))?;
        if full_len == 0 || full_len > MAX_TERM_LEN {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid term length {full_len}"
            )));
        }
        let suf_end = pos
            .checked_add(suffix_len)
            .ok_or_else(|| DbError::Corruption("TIX1 term suffix offset overflow".into()))?;
        if suf_end > body.len() {
            return Err(DbError::Corruption("TIX1 truncated term suffix".into()));
        }

        cur_term.clear();
        cur_term.extend_from_slice(&prev_term[..shared]);
        cur_term.extend_from_slice(&body[pos..suf_end]);
        pos = suf_end;

        if idx > 0 && cur_term <= prev_term {
            return Err(DbError::Corruption(
                "TIX1 dictionary block terms not strictly ascending".into(),
            ));
        }

        let doc_freq_u64 = varint::decode_u64(body, &mut pos)?;
        let posting_rel_offset = varint::decode_u64(body, &mut pos)?;
        let posting_byte_len = varint::decode_u64(body, &mut pos)?;

        if doc_freq_u64 == 0 || (row_count > 0 && doc_freq_u64 > row_count as u64) {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid doc_freq {doc_freq_u64} (row_count={row_count})"
            )));
        }
        if posting_byte_len == 0 || posting_byte_len > MAX_POSTING_BYTES {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid posting_byte_len {posting_byte_len}"
            )));
        }
        let p_end = posting_rel_offset
            .checked_add(posting_byte_len)
            .ok_or_else(|| DbError::Corruption("TIX1 posting offset overflow".into()))?;
        if p_end > postings_len {
            return Err(DbError::Corruption(
                "TIX1 posting slice exceeds postings region".into(),
            ));
        }

        for (t_idx, &target) in targets.iter().enumerate() {
            if results[t_idx].is_none() && cur_term.as_slice() == target {
                results[t_idx] = Some(DictTermMeta {
                    doc_freq: doc_freq_u64 as u32,
                    posting_rel_offset,
                    posting_byte_len,
                });
            }
        }

        prev_term.clear();
        prev_term.extend_from_slice(&cur_term);
    }

    if pos != body.len() {
        return Err(DbError::Corruption(
            "TIX1 trailing bytes in dictionary block".into(),
        ));
    }
    Ok(results)
}

// ── TIX1 Header, Sparse Anchor Table & SegmentFstIndex Handle ────────────────────────────────────

/// Parsed 80-byte `TIX1` / `TIX2` file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TidxHeader {
    pub version: u32,
    pub seg_id: u64,
    pub row_count: u32,
    pub flags: u32,
    pub term_count: u64,
    pub dict_offset: u64,
    pub dict_len: u64,
    pub postings_offset: u64,
    pub postings_len: u64,
    pub footer_offset: u64,
    pub footer_len: u64,
}

impl TidxHeader {
    #[inline]
    pub fn expected_magic(&self) -> &'static [u8; 4] {
        if self.version == TIX_VERSION_V1 {
            TIX1_MAGIC
        } else {
            TIX2_MAGIC
        }
    }

    fn encode(&self) -> [u8; TIX_HEADER_BYTES] {
        let mut buf = [0u8; TIX_HEADER_BYTES];
        buf[0..4].copy_from_slice(self.expected_magic());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..16].copy_from_slice(&self.seg_id.to_le_bytes());
        buf[16..20].copy_from_slice(&self.row_count.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flags.to_le_bytes());
        buf[24..32].copy_from_slice(&self.term_count.to_le_bytes());
        buf[32..40].copy_from_slice(&self.dict_offset.to_le_bytes());
        buf[40..48].copy_from_slice(&self.dict_len.to_le_bytes());
        buf[48..56].copy_from_slice(&self.postings_offset.to_le_bytes());
        buf[56..64].copy_from_slice(&self.postings_len.to_le_bytes());
        buf[64..72].copy_from_slice(&self.footer_offset.to_le_bytes());
        buf[72..80].copy_from_slice(&self.footer_len.to_le_bytes());
        buf
    }

    fn decode(head: &[u8]) -> Result<Self> {
        if head.len() < TIX_HEADER_BYTES {
            return Err(DbError::Corruption("TIX truncated 80-byte header".into()));
        }
        let magic = &head[0..4];
        let ver = u32::from_le_bytes(head[4..8].try_into().unwrap());
        let valid_pair = (magic == TIX2_MAGIC && ver == TIX_VERSION)
            || (magic == TIX1_MAGIC && ver == TIX_VERSION_V1);
        if !valid_pair {
            if !is_plaintext_tix_magic(magic) {
                return Err(DbError::Corruption("invalid TIX1/TIX2 magic bytes".into()));
            }
            return Err(DbError::Corruption(format!("unsupported TIX version {ver}")));
        }
        let seg_id = u64::from_le_bytes(head[8..16].try_into().unwrap());
        let row_count = u32::from_le_bytes(head[16..20].try_into().unwrap());
        let flags = u32::from_le_bytes(head[20..24].try_into().unwrap());
        let term_count = u64::from_le_bytes(head[24..32].try_into().unwrap());
        let dict_offset = u64::from_le_bytes(head[32..40].try_into().unwrap());
        let dict_len = u64::from_le_bytes(head[40..48].try_into().unwrap());
        let postings_offset = u64::from_le_bytes(head[48..56].try_into().unwrap());
        let postings_len = u64::from_le_bytes(head[56..64].try_into().unwrap());
        let footer_offset = u64::from_le_bytes(head[64..72].try_into().unwrap());
        let footer_len = u64::from_le_bytes(head[72..80].try_into().unwrap());

        if term_count > MAX_TERM_COUNT {
            return Err(DbError::Corruption(format!(
                "TIX1 term_count {term_count} exceeds safety cap {MAX_TERM_COUNT}"
            )));
        }
        if !(16..=MAX_FOOTER_BYTES).contains(&footer_len) {
            return Err(DbError::Corruption(format!(
                "TIX1 footer_len {footer_len} out of safe bounds"
            )));
        }

        let dict_end = dict_offset
            .checked_add(dict_len)
            .ok_or_else(|| DbError::Corruption("TIX1 dict range overflow".into()))?;
        let post_end = postings_offset
            .checked_add(postings_len)
            .ok_or_else(|| DbError::Corruption("TIX1 postings range overflow".into()))?;
        let foot_end = footer_offset
            .checked_add(footer_len)
            .ok_or_else(|| DbError::Corruption("TIX1 footer range overflow".into()))?;
        let expected_file_len = foot_end
            .checked_add(TIX_TRAILER_BYTES as u64)
            .ok_or_else(|| DbError::Corruption("TIX1 file size overflow".into()))?;

        let cap = max_tidx_file_bytes();
        if expected_file_len > cap {
            return Err(DbError::Corruption(format!(
                "TIX1 total size {expected_file_len} exceeds safety cap {cap}"
            )));
        }
        if dict_offset < TIX_HEADER_BYTES as u64
            || dict_end > postings_offset
            || post_end > footer_offset
        {
            return Err(DbError::Corruption(
                "TIX1 overlapping or out-of-order section offsets".into(),
            ));
        }

        Ok(Self {
            version: ver,
            seg_id,
            row_count,
            flags,
            term_count,
            dict_offset,
            dict_len,
            postings_offset,
            postings_len,
            footer_offset,
            footer_len,
        })
    }

    #[inline]
    fn expected_file_len(&self) -> u64 {
        self.footer_offset + self.footer_len + TIX_TRAILER_BYTES as u64
    }
}

#[derive(Debug, Clone)]
struct DictBlockAnchor {
    /// First sorted term in this 64-term dictionary block.
    first_term: Vec<u8>,
    /// Absolute file offset of this block inside `[dict_offset .. dict_offset + dict_len)`.
    block_offset: u64,
    /// Exact byte length of this block (including trailing 4B block CRC32C).
    block_len: u32,
}

type TidxRemoteFallback = Arc<RwLock<Option<(String, Arc<dyn ObjectStore>)>>>;

/// Compact, bounded per-segment cache of CRC-verified 64-term dictionary blocks
/// (capped at `DICT_BLOCK_CACHE_MAX_BLOCKS` blocks and `DICT_BLOCK_CACHE_MAX_BYTES` total bytes)
/// so repeated or multi-needle remote fulltext queries avoid re-fetching overlapping blocks.
#[derive(Default)]
struct DictBlockCache {
    blocks: HashMap<u32, Arc<Vec<u8>>>,
    order: VecDeque<u32>,
    total_bytes: usize,
}

impl DictBlockCache {
    #[inline]
    fn get(&self, block_idx: u32) -> Option<Arc<Vec<u8>>> {
        self.blocks.get(&block_idx).cloned()
    }

    fn insert(&mut self, block_idx: u32, raw: Arc<Vec<u8>>) {
        let len = raw.len();
        if len > DICT_BLOCK_CACHE_MAX_BYTES || self.blocks.contains_key(&block_idx) {
            return;
        }
        while self.blocks.len() >= DICT_BLOCK_CACHE_MAX_BLOCKS
            || self.total_bytes.saturating_add(len) > DICT_BLOCK_CACHE_MAX_BYTES
        {
            let Some(oldest) = self.order.pop_front() else {
                self.blocks.clear();
                self.total_bytes = 0;
                break;
            };
            if let Some(evicted) = self.blocks.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            }
        }
        self.blocks.insert(block_idx, raw);
        self.order.push_back(block_idx);
        self.total_bytes = self.total_bytes.saturating_add(len);
    }
}

#[derive(Clone)]
enum TidxBacking {
    Local {
        path: PathBuf,
        mmap: Option<Arc<MmapRegion>>,
    },
    Remote {
        remote_key: String,
        store: Arc<dyn ObjectStore>,
    },
    Memory {
        bytes: Arc<Vec<u8>>,
        remote_key: Option<String>,
        encrypted: bool,
    },
}

/// Returns `true` if `bytes` begins with the `TIXE` AEAD-encrypted `.tidx` envelope header.
#[inline]
pub fn is_encrypted_tidx_envelope(bytes: &[u8]) -> bool {
    bytes.len() >= TIXE_HEADER_BYTES + TIXE_TRAILER_BYTES && &bytes[0..4] == TIXE_MAGIC
}

/// Wrap plaintext `TIX1` bytes inside an authenticated `TIXE` envelope encrypted via `KeyRing`
/// (NIST AES-256-GCM `TAE2` bound to AAD `tidx:{seg_id}` + outer `CRC32C` + `TIXE` magic).
pub fn seal_tidx_envelope(seg_id: u64, tix1_bytes: &[u8], key_ring: &KeyRing) -> Result<Vec<u8>> {
    let aad = format!("tidx:{seg_id}");
    let sealed = key_ring.encrypt(aad.as_bytes(), tix1_bytes)?;
    let total_len = TIXE_HEADER_BYTES
        .checked_add(sealed.len())
        .and_then(|v| v.checked_add(TIXE_TRAILER_BYTES))
        .ok_or_else(|| DbError::Storage("TIXE envelope size overflow".into()))?;
    let cap = max_tidx_file_bytes();
    if (total_len as u64) > cap {
        return Err(DbError::Storage(format!(
            "{TIDX_CAP_EXCEEDED_MARKER}: TIXE envelope size {total_len} exceeds safety cap {cap}"
        )));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(TIXE_MAGIC);
    out.extend_from_slice(&TIX_VERSION.to_le_bytes());
    out.extend_from_slice(&seg_id.to_le_bytes());
    out.extend_from_slice(&(sealed.len() as u64).to_le_bytes());
    out.extend_from_slice(&sealed);
    let outer_crc = crc32c(&out);
    out.extend_from_slice(&outer_crc.to_le_bytes());
    out.extend_from_slice(TIXE_MAGIC);
    Ok(out)
}

/// Verify and decrypt a `TIXE` envelope using `key_ring`, returning `(seg_id, plaintext_tix1_bytes)`.
pub fn open_tidx_envelope(envelope: &[u8], key_ring: &KeyRing) -> Result<(u64, Vec<u8>)> {
    let len = envelope.len();
    if len < TIXE_HEADER_BYTES + TIXE_TRAILER_BYTES {
        return Err(DbError::Corruption(format!(
            "truncated TIXE envelope ({len} bytes)"
        )));
    }
    let cap = max_tidx_file_bytes();
    if (len as u64) > cap {
        return Err(DbError::Corruption(format!(
            "TIXE envelope exceeds max allowed size ({len} > {cap})"
        )));
    }
    if &envelope[0..4] != TIXE_MAGIC || &envelope[len - 4..len] != TIXE_MAGIC {
        return Err(DbError::Corruption("invalid TIXE magic bytes".into()));
    }
    let ver = u32::from_le_bytes(envelope[4..8].try_into().unwrap());
    if ver != TIX_VERSION && ver != TIX_VERSION_V1 {
        return Err(DbError::Corruption(format!(
            "unsupported TIXE version {ver}"
        )));
    }
    let payload = &envelope[..len - TIXE_TRAILER_BYTES];
    let stored_crc =
        u32::from_le_bytes(envelope[len - TIXE_TRAILER_BYTES..len - 4].try_into().unwrap());
    let computed_crc = crc32c(payload);
    if stored_crc != computed_crc {
        return Err(DbError::Corruption(format!(
            "TIXE outer CRC32C mismatch (stored={stored_crc:#010x}, computed={computed_crc:#010x})"
        )));
    }
    let seg_id = u64::from_le_bytes(envelope[8..16].try_into().unwrap());
    let sealed_len = u64::from_le_bytes(envelope[16..24].try_into().unwrap());
    let expected_len = (TIXE_HEADER_BYTES as u64)
        .checked_add(sealed_len)
        .and_then(|v| v.checked_add(TIXE_TRAILER_BYTES as u64))
        .ok_or_else(|| DbError::Corruption("TIXE sealed_len overflow".into()))?;
    if expected_len != len as u64 {
        return Err(DbError::Corruption(format!(
            "TIXE envelope size mismatch: header expects {expected_len}, got {len}"
        )));
    }
    let sealed = &envelope[TIXE_HEADER_BYTES..TIXE_HEADER_BYTES + sealed_len as usize];
    let aad = format!("tidx:{seg_id}");
    let plaintext = key_ring.decrypt(aad.as_bytes(), sealed)?;
    Ok((seg_id, plaintext))
}

/// Handle to a Row-ID-Aligned `.tidx` FST + Block-Bitpacked Inverted Index sidecar.
///
/// Keeps ONLY the 80-byte header, tiny sparse block-anchor index (~1 entry per 64 terms),
/// and compact Roaring overflow bitmaps in RAM — dictionary blocks and posting lists are
/// fetched strictly on demand via zero-copy `mmap`/`pread` or coalesced S3 Range GETs
/// (or decrypted in-memory when KMS `TIXE` at-rest encryption is active).
#[derive(Clone)]
pub struct SegmentFstIndex {
    header: TidxHeader,
    file_size_bytes: u64,
    anchors: Vec<DictBlockAnchor>,
    core_overflow_rows: RoaringBitmap32,
    attr_overflow_rows: RoaringBitmap32,
    core_dense_trigrams: Vec<u32>,
    attr_dense_trigrams: Vec<u32>,
    backing: TidxBacking,
    remote_fallback: TidxRemoteFallback,
    dict_block_cache: Arc<RwLock<DictBlockCache>>,
}

impl std::fmt::Debug for SegmentFstIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentFstIndex")
            .field("seg_id", &self.header.seg_id)
            .field("row_count", &self.header.row_count)
            .field("term_count", &self.header.term_count)
            .field("dict_blocks", &self.anchors.len())
            .field("core_overflow", &self.core_overflow_rows.cardinality())
            .field("attr_overflow", &self.attr_overflow_rows.cardinality())
            .field("file_size_bytes", &self.file_size_bytes)
            .field("is_remote", &self.is_remote())
            .field("is_encrypted", &self.is_encrypted())
            .finish()
    }
}

impl SegmentFstIndex {
    /// Build a `.tidx` FST inverted index from physical-row-ordered `spans` (with optional
    /// `MerkleDagStore` access for offloaded payloads) and persist it atomically to `path`.
    pub fn build_and_save(
        path: &Path,
        seg_id: u64,
        spans: &[&Span],
        merkle: Option<&MerkleDagStore>,
    ) -> Result<Self> {
        Self::build_and_save_with_keyring(path, seg_id, spans, merkle, None)
    }

    /// Build a `.tidx` FST inverted index and persist it atomically to `path`, wrapping it in a
    /// KMS/KeyRing AEAD-encrypted `TIXE` envelope whenever `key_ring` is `Some(...)`.
    pub fn build_and_save_with_keyring(
        path: &Path,
        seg_id: u64,
        spans: &[&Span],
        merkle: Option<&MerkleDagStore>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let rh = merkle.map(|m| m.read_handle());
        Self::build_and_save_with_keyring_handle(path, seg_id, spans, rh.as_ref(), key_ring)
    }

    /// Lock-free variant taking an owned/borrowed `MerkleReadHandle` (for off-lock background flushes!).
    pub fn build_and_save_with_keyring_handle(
        path: &Path,
        seg_id: u64,
        spans: &[&Span],
        read_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        Self::build_and_save_with_keyring_handle_workers(
            path,
            seg_id,
            spans,
            read_handle,
            key_ring,
            0,
        )
    }

    /// Lock-free variant with explicit per-segment worker cap (`max_workers == 0` chooses auto).
    /// Used by `trajectdb rebuild-fst` to coordinate segment-level and intra-segment parallelism
    /// without oversubscribing CPU cores or RAM!
    pub fn build_and_save_with_keyring_handle_workers(
        path: &Path,
        seg_id: u64,
        spans: &[&Span],
        read_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        key_ring: Option<&KeyRing>,
        max_workers: usize,
    ) -> Result<Self> {
        let tix1_bytes =
            Self::build_bytes_with_handle_workers(seg_id, spans, read_handle, max_workers)?;
        Self::save_prebuilt_with_keyring(path, seg_id, tix1_bytes, key_ring)
    }

    /// Persist an in-memory `.tidx` image from [`Self::build_bytes_with_handle_workers_flagged`]
    /// atomically to `path` (sealed in a `TIXE` envelope when `key_ring` is `Some(...)`).
    pub fn save_prebuilt_with_keyring(
        path: &Path,
        seg_id: u64,
        tix1_bytes: Vec<u8>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let cap = max_tidx_file_bytes();
        if let Some(kr) = key_ring {
            let sealed = seal_tidx_envelope(seg_id, &tix1_bytes, kr)?;
            if (sealed.len() as u64) > cap {
                return Err(DbError::Storage(format!(
                    "{TIDX_CAP_EXCEEDED_MARKER}: .tidx envelope size {} exceeds max allowed size {cap}",
                    sealed.len()
                )));
            }
            save_atomic_bytes(path, &sealed)?;
            Self::from_decrypted_tix1(tix1_bytes, None, true)
        } else {
            if (tix1_bytes.len() as u64) > cap {
                return Err(DbError::Storage(format!(
                    "{TIDX_CAP_EXCEEDED_MARKER}: .tidx size {} exceeds max allowed size {cap}",
                    tix1_bytes.len()
                )));
            }
            save_atomic_bytes(path, &tix1_bytes)?;
            Self::open(path)
        }
    }

    /// Build a `.tidx` `TIX2` binary image in memory from physical-row-ordered `spans`.
    pub fn build_bytes(
        seg_id: u64,
        spans: &[&Span],
        merkle: Option<&MerkleDagStore>,
    ) -> Result<Vec<u8>> {
        let rh = merkle.map(|m| m.read_handle());
        Self::build_bytes_with_handle(seg_id, spans, rh.as_ref())
    }

    /// **Pack-Locality + Multi-Core Parallel Indexing:** sorts span indexing order by primary Merkle
    /// solid-block `(pack_id, block_offset)` so each `4 MiB` solid Zstd block is decompressed AT MOST
    /// ONCE (eliminating 100× solid-block cache thrashing on `trace_id`-sorted segments!), then runs
    /// up to 16 parallel `TidxBuilder` workers over contiguous pack-aligned slices and merges postings!
    pub fn build_bytes_with_handle(
        seg_id: u64,
        spans: &[&Span],
        read_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    ) -> Result<Vec<u8>> {
        Self::build_bytes_with_handle_workers(seg_id, spans, read_handle, 0)
    }

    /// Pack-locality + multi-core parallel `.tidx` builder with explicit worker cap (`0` = auto).
    pub fn build_bytes_with_handle_workers(
        seg_id: u64,
        spans: &[&Span],
        read_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        max_workers: usize,
    ) -> Result<Vec<u8>> {
        Self::build_bytes_with_handle_workers_flagged(seg_id, spans, read_handle, max_workers)
            .map(|(bytes, _)| bytes)
    }

    /// [`Self::build_bytes_with_handle_workers`] that also reports whether the indexed text
    /// (inline AND Merkle-offloaded) holds an uppercase-expanding character, or whether an
    /// offloaded payload was skipped. Segment writers OR this into
    /// `SegmentZoneMap.has_upper_case_expansion`, because ingest clears offloaded payloads from
    /// the spans a segment is built from (TRA-81).
    pub fn build_bytes_with_handle_workers_flagged(
        seg_id: u64,
        spans: &[&Span],
        read_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        max_workers: usize,
    ) -> Result<(Vec<u8>, bool)> {
        let row_count = u32::try_from(spans.len()).map_err(|_| {
            DbError::InvalidArgument("segment span count exceeds u32::MAX for .tidx".into())
        })?;

        // Sort span indexing order by primary Merkle solid-block `(pack_id, block_offset)` for 99.9% cache hits!
        let mut order: Vec<usize> = (0..spans.len()).collect();
        if let Some(rh) = read_handle
            && spans.len() >= 16
        {
            let mut keyed: Vec<((u32, u64), usize)> = Vec::with_capacity(spans.len());
            for (idx, sp) in spans.iter().enumerate() {
                let mut loc = (u32::MAX, u64::MAX);
                if let Some(h) = sp.output_blob_ref
                    && let Some(l) = rh.chunk_pack_location(h)
                {
                    loc = l;
                } else if let Some(h) = sp.tool_args_ref
                    && let Some(l) = rh.chunk_pack_location(h)
                {
                    loc = l;
                } else if let Some(h) = sp.tool_result_ref
                    && let Some(l) = rh.chunk_pack_location(h)
                {
                    loc = l;
                } else {
                    for v in sp.attributes.values() {
                        if let JsonValue::String(st) = v
                            && let Some(hex) = st
                                .strip_prefix(crate::engine::ATTR_CDC_STR_PREFIX)
                                .or_else(|| st.strip_prefix(crate::engine::ATTR_CDC_JSON_PREFIX))
                            && let Ok(h) = crate::model::ids::Hash256::from_hex(hex)
                            && let Some(l) = rh.chunk_pack_location(h)
                        {
                            loc = l;
                            break;
                        }
                    }
                }
                keyed.push((loc, idx));
            }
            keyed.sort_unstable_by_key(|&(loc, idx)| (loc, idx));
            order = keyed.into_iter().map(|(_, idx)| idx).collect();
        }

        let workers = if max_workers == 1 || spans.len() < 256 {
            1
        } else {
            let cap = if max_workers > 0 {
                max_workers.clamp(1, 16)
            } else {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .clamp(2, 4)
            };
            cap.min((spans.len() / 64).max(1))
        };

        let total_rows = spans.len();
        let merged = if workers <= 1 {
            let mut builder = TidxBuilder::new(total_rows, total_rows);
            for &idx in &order {
                builder.index_span(idx as u32, spans[idx], read_handle);
            }
            builder
        } else {
            let chunk_sz = order.len().div_ceil(workers);
            let rh_ref = read_handle;
            let mut parts: Vec<TidxBuilder> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for chunk in order.chunks(chunk_sz) {
                    handles.push(scope.spawn(move || {
                        let mut b = TidxBuilder::new(chunk.len(), total_rows);
                        for &idx in chunk {
                            b.index_span(idx as u32, spans[idx], rh_ref);
                        }
                        b
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("parallel TidxBuilder worker panicked"))
                    .collect()
            });
            let mut acc = parts.remove(0);
            for p in parts {
                acc.merge_from(p);
            }
            acc
        };
        let upper_case_expansion = merged.upper_case_expansion;
        Ok((merged.finish(seg_id, row_count)?, upper_case_expansion))
    }

    /// O(1)-RAM open of a local `.tidx` file: loads ONLY the 80B header, tiny sparse anchor footer,
    /// and overflow bitmaps, verifying magic, bounds, and `footer_crc32c`!
    /// Verify raw `.tidx` bytes in memory (full-file CRC32C and optional `TIXE` AEAD decryption).
    pub fn verify_bytes_with_keyring(bytes: &[u8], key_ring: Option<&KeyRing>) -> Result<()> {
        if bytes.len() < 4 {
            return Err(DbError::Corruption(format!(
                "truncated .tidx object ({} bytes)",
                bytes.len()
            )));
        }
        if &bytes[0..4] == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(
                    ".tidx object is TIXE AEAD-encrypted but no encryption key_ring was configured"
                        .into(),
                )
            })?;
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(bytes, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, None, true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "TIXE seg_id mismatch: outer={outer_seg_id}, inner={}",
                    idx.seg_id()
                )));
            }
            return Ok(());
        }
        if !is_plaintext_tix_magic(&bytes[0..4]) {
            return Err(DbError::Corruption(
                "invalid .tidx magic bytes (expected TIX2, TIX1, or TIXE)".into(),
            ));
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(
                "plaintext TIX1 .tidx rejected while at-rest encryption is configured".into(),
            ));
        }
        let _ = Self::from_decrypted_tix1(bytes.to_vec(), None, true)?;
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_internal(path.as_ref(), false, None)
    }

    /// Open a local `.tidx` file with optional KMS/KeyRing AEAD decryption (`TIXE`) and downgrade
    /// protection (rejects plaintext `TIX1` when `key_ring.is_some()`!).
    pub fn open_with_keyring(path: impl AsRef<Path>, key_ring: Option<&KeyRing>) -> Result<Self> {
        Self::open_internal(path.as_ref(), false, key_ring)
    }

    /// Open a local `.tidx` file AND verify full-file `file_crc32c` by streaming 64 KiB chunks
    /// (zero heap bloat; catches any 1-bit flip anywhere in dictionary or postings!).
    pub fn open_verified(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_internal(path.as_ref(), true, None)
    }

    /// Open a local `.tidx` file with full-file CRC32C verification + optional `KeyRing` decryption.
    pub fn open_verified_with_keyring(
        path: impl AsRef<Path>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        Self::open_internal(path.as_ref(), true, key_ring)
    }

    /// Open a local `.tidx` sidecar if present, returning `Ok(None)` cleanly if absent (legacy `.tseg`).
    pub fn open_optional(path: impl AsRef<Path>, verify_full_crc: bool) -> Result<Option<Self>> {
        Self::open_optional_with_keyring(path, verify_full_crc, None)
    }

    /// Open a local `.tidx` sidecar if present (supporting `TIXE` AEAD envelopes when `key_ring` is
    /// configured), returning `Ok(None)` cleanly if absent.
    pub fn open_optional_with_keyring(
        path: impl AsRef<Path>,
        verify_full_crc: bool,
        key_ring: Option<&KeyRing>,
    ) -> Result<Option<Self>> {
        let path = path.as_ref();
        match fs::metadata(path) {
            Ok(_) => Self::open_internal(path, verify_full_crc, key_ring).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn open_internal(
        path: &Path,
        verify_full_crc: bool,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let mut f = File::open(path)?;
        let file_len = f.metadata()?.len();
        if file_len < (TIXE_HEADER_BYTES + TIXE_TRAILER_BYTES) as u64 {
            return Err(DbError::Corruption(format!(
                "truncated .tidx file {:?} ({file_len} bytes)",
                path
            )));
        }
        let cap = max_tidx_file_bytes();
        if file_len > cap {
            return Err(DbError::Corruption(format!(
                ".tidx file {:?} exceeds max allowed size ({file_len} > {cap})",
                path
            )));
        }

        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)?;
        if &magic == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(format!(
                    ".tidx file {:?} is TIXE AEAD-encrypted but no encryption key_ring was configured",
                    path
                ))
            })?;
            f.seek(SeekFrom::Start(0))?;
            let mut raw = vec![0u8; file_len as usize];
            f.read_exact(&mut raw)?;
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(&raw, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, None, true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "TIXE seg_id mismatch in {:?}: outer={outer_seg_id}, inner={}",
                    path,
                    idx.seg_id()
                )));
            }
            return Ok(idx);
        }

        if !is_plaintext_tix_magic(&magic) {
            return Err(DbError::Corruption(format!(
                "invalid .tidx magic bytes in {:?} (expected TIX2, TIX1, or TIXE)",
                path
            )));
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(format!(
                "plaintext TIX1 .tidx {:?} rejected while at-rest encryption is configured (downgrade protection)",
                path
            )));
        }
        if file_len < (TIX_HEADER_BYTES + TIX_TRAILER_BYTES) as u64 {
            return Err(DbError::Corruption(format!(
                "truncated TIX1 file {:?} ({file_len} bytes)",
                path
            )));
        }

        let mut head = [0u8; TIX_HEADER_BYTES];
        head[0..4].copy_from_slice(&magic);
        f.read_exact(&mut head[4..])?;
        let header = TidxHeader::decode(&head)?;
        if header.expected_file_len() != file_len {
            return Err(DbError::Corruption(format!(
                "TIX1 file size mismatch for {:?}: header expects {}, file has {file_len}",
                path,
                header.expected_file_len()
            )));
        }

        let tail_total = header.footer_len as usize + TIX_TRAILER_BYTES;
        let mut foot_and_tail = vec![0u8; tail_total];
        f.seek(SeekFrom::Start(header.footer_offset))?;
        f.read_exact(&mut foot_and_tail)?;

        let (anchors, core_overflow_rows, attr_overflow_rows, core_dense_trigrams, attr_dense_trigrams) =
            parse_footer_and_trailer(&head, &header, &foot_and_tail)?;

        if verify_full_crc {
            verify_stream_file_crc(&mut f, file_len, header.expected_magic())?;
        }

        crate::storage::kernel_io::hint_segment_read(&f);
        // SAFETY: `.tidx` sidecar files are immutable write-once artifacts created atomically
        // via temp-file rename and never modified or truncated in place.
        let mmap = unsafe { MmapRegion::map_file_readonly(&f, file_len as usize) }
            .ok()
            .map(Arc::new);

        Ok(Self {
            header,
            file_size_bytes: file_len,
            anchors,
            core_overflow_rows,
            attr_overflow_rows,
            core_dense_trigrams,
            attr_dense_trigrams,
            backing: TidxBacking::Local {
                path: path.to_path_buf(),
                mmap,
            },
            remote_fallback: Arc::new(RwLock::new(None)),
            dict_block_cache: Arc::new(RwLock::new(DictBlockCache::default())),
        })
    }

    /// Open a remote S3/ObjectStore `.tidx` using ONLY TWO tiny byte-range GETs (80B header +
    /// footer/trailer — zero full-object download, zero `HEAD` RPC needed!).
    pub fn open_remote(remote_key: String, store: Arc<dyn ObjectStore>) -> Result<Self> {
        Self::open_remote_with_keyring(remote_key, store, None)
    }

    /// Open a remote S3/ObjectStore `.tidx` with optional KMS `KeyRing` decryption (`TIXE`) and
    /// downgrade protection.
    pub fn open_remote_with_keyring(
        remote_key: String,
        store: Arc<dyn ObjectStore>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let head = store.get_range(&remote_key, 0, (TIX_HEADER_BYTES - 1) as u64)?;
        if head.len() < 4 {
            return Err(DbError::Corruption(format!(
                "short remote .tidx header read for '{remote_key}' ({} bytes)",
                head.len()
            )));
        }
        if &head[0..4] == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(format!(
                    "remote .tidx '{remote_key}' is TIXE AEAD-encrypted but no encryption key_ring was configured"
                ))
            })?;
            if head.len() < TIXE_HEADER_BYTES {
                return Err(DbError::Corruption(format!(
                    "short remote TIXE header for '{remote_key}' ({} bytes)",
                    head.len()
                )));
            }
            let sealed_len = u64::from_le_bytes(head[16..24].try_into().unwrap());
            let expected_len = (TIXE_HEADER_BYTES as u64)
                .checked_add(sealed_len)
                .and_then(|v| v.checked_add(TIXE_TRAILER_BYTES as u64))
                .ok_or_else(|| DbError::Corruption("remote TIXE sealed_len overflow".into()))?;
            let cap = max_tidx_file_bytes();
            if expected_len > cap {
                return Err(DbError::Corruption(format!(
                    "remote TIXE '{remote_key}' size {expected_len} exceeds safety cap {cap}"
                )));
            }
            let raw = store.get_range(&remote_key, 0, expected_len - 1)?;
            if raw.len() as u64 != expected_len {
                return Err(DbError::Corruption(format!(
                    "short remote TIXE read for '{remote_key}': expected {expected_len}, got {}",
                    raw.len()
                )));
            }
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(&raw, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, Some(remote_key.clone()), true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "remote TIXE seg_id mismatch for '{remote_key}': outer={outer_seg_id}, inner={}",
                    idx.seg_id()
                )));
            }
            return Ok(idx);
        }

        if !is_plaintext_tix_magic(&head[0..4]) {
            return Err(DbError::Corruption(format!(
                "invalid remote .tidx magic for '{remote_key}'"
            )));
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(format!(
                "plaintext remote TIX1 '{remote_key}' rejected while at-rest encryption is configured (downgrade protection)"
            )));
        }
        if head.len() != TIX_HEADER_BYTES {
            return Err(DbError::Corruption(format!(
                "short remote TIX1 header read for '{remote_key}' ({} bytes)",
                head.len()
            )));
        }
        let header = TidxHeader::decode(&head)?;
        let file_len = header.expected_file_len();
        let expected_tail = usize::try_from(header.footer_len)
            .ok()
            .and_then(|v| v.checked_add(TIX_TRAILER_BYTES))
            .ok_or_else(|| {
                DbError::Corruption(format!(
                    "remote TIX footer size overflow for '{remote_key}'"
                ))
            })?;
        if header.footer_offset >= file_len
            || file_len.saturating_sub(header.footer_offset) != expected_tail as u64
        {
            return Err(DbError::Corruption(format!(
                "invalid remote TIX footer bounds for '{remote_key}'"
            )));
        }
        let foot_and_tail = store.get_range(&remote_key, header.footer_offset, file_len - 1)?;
        if foot_and_tail.len() != expected_tail {
            return Err(DbError::Corruption(format!(
                "short remote TIX1 footer read for '{remote_key}' ({} != {expected_tail})",
                foot_and_tail.len()
            )));
        }
        let (anchors, core_overflow_rows, attr_overflow_rows, core_dense_trigrams, attr_dense_trigrams) =
            parse_footer_and_trailer(&head, &header, &foot_and_tail)?;

        let remote_fallback = Arc::new(RwLock::new(Some((remote_key.clone(), store.clone()))));
        Ok(Self {
            header,
            file_size_bytes: file_len,
            anchors,
            core_overflow_rows,
            attr_overflow_rows,
            core_dense_trigrams,
            attr_dense_trigrams,
            backing: TidxBacking::Remote { remote_key, store },
            remote_fallback,
            dict_block_cache: Arc::new(RwLock::new(DictBlockCache::default())),
        })
    }

    /// Open a remote `.tidx` sidecar if present in `store`, returning `Ok(None)` cleanly on 404.
    pub fn open_remote_optional(
        remote_key: String,
        store: Arc<dyn ObjectStore>,
    ) -> Result<Option<Self>> {
        Self::open_remote_optional_with_keyring(remote_key, store, None)
    }

    /// Open a remote `.tidx` sidecar if present in `store` (supporting `TIXE` encryption when
    /// `key_ring` is configured), returning `Ok(None)` cleanly on 404.
    pub fn open_remote_optional_with_keyring(
        remote_key: String,
        store: Arc<dyn ObjectStore>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Option<Self>> {
        match Self::open_remote_with_keyring(remote_key, store, key_ring) {
            Ok(idx) => Ok(Some(idx)),
            Err(DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Parse & full-file CRC32C-verify an in-memory `TIX1` byte buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::from_bytes_with_keyring(bytes, None)
    }

    /// Parse & verify an in-memory `TIX1` or KMS-encrypted `TIXE` byte buffer.
    pub fn from_bytes_with_keyring(bytes: Vec<u8>, key_ring: Option<&KeyRing>) -> Result<Self> {
        if bytes.len() >= 4 && &bytes[0..4] == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(
                    "TIXE AEAD-encrypted buffer requires encryption key_ring".into(),
                )
            })?;
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(&bytes, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, None, true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "TIXE seg_id mismatch: outer={outer_seg_id}, inner={}",
                    idx.seg_id()
                )));
            }
            return Ok(idx);
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(
                "plaintext TIX1 buffer rejected while at-rest encryption is configured (downgrade protection)".into(),
            ));
        }
        Self::from_decrypted_tix1(bytes, None, false)
    }

    fn from_decrypted_tix1(
        bytes: Vec<u8>,
        remote_key: Option<String>,
        encrypted: bool,
    ) -> Result<Self> {
        let file_len = bytes.len() as u64;
        if file_len < (TIX_HEADER_BYTES + TIX_TRAILER_BYTES) as u64 {
            return Err(DbError::Corruption(format!(
                "truncated TIX1 buffer ({file_len} bytes)"
            )));
        }
        let cap = max_tidx_file_bytes();
        if file_len > cap {
            return Err(DbError::Corruption(format!(
                "TIX1 buffer exceeds max allowed size ({file_len} > {cap})"
            )));
        }
        let head = &bytes[..TIX_HEADER_BYTES];
        let header = TidxHeader::decode(head)?;
        if header.expected_file_len() != file_len {
            return Err(DbError::Corruption(format!(
                "TIX1 buffer size mismatch: header expects {}, got {file_len}",
                header.expected_file_len()
            )));
        }
        let payload = &bytes[..bytes.len() - TIX_TRAILER_BYTES];
        let stored_file_crc = u32::from_le_bytes(
            bytes[bytes.len() - TIX_TRAILER_BYTES..bytes.len() - 4]
                .try_into()
                .unwrap(),
        );
        let computed_file_crc = crc32c(payload);
        if stored_file_crc != computed_file_crc {
            return Err(DbError::Corruption(format!(
                "TIX1 full-file CRC32C mismatch (stored={stored_file_crc:#010x}, computed={computed_file_crc:#010x})"
            )));
        }

        let foot_slice = &bytes[header.footer_offset as usize..];
        let (anchors, core_overflow_rows, attr_overflow_rows, core_dense_trigrams, attr_dense_trigrams) =
            parse_footer_and_trailer(head, &header, foot_slice)?;

        Ok(Self {
            header,
            file_size_bytes: file_len,
            anchors,
            core_overflow_rows,
            attr_overflow_rows,
            core_dense_trigrams,
            attr_dense_trigrams,
            backing: TidxBacking::Memory {
                bytes: Arc::new(bytes),
                remote_key,
                encrypted,
            },
            remote_fallback: Arc::new(RwLock::new(None)),
            dict_block_cache: Arc::new(RwLock::new(DictBlockCache::default())),
        })
    }

    /// Stream-verify the trailing full-file `CRC32C` checksum over the backing `.tidx` file/object.
    pub fn verify_file_crc(&self) -> Result<()> {
        match &self.backing {
            TidxBacking::Local { path, .. } => {
                let mut f = File::open(path)?;
                let len = f.metadata()?.len();
                if len != self.file_size_bytes {
                    return Err(DbError::Corruption(
                        "TIX1 backing file size changed unexpectedly".into(),
                    ));
                }
                verify_stream_file_crc(&mut f, len, self.header.expected_magic())
            }
            TidxBacking::Memory { bytes: buf, .. } => {
                let payload = &buf[..buf.len() - TIX_TRAILER_BYTES];
                let stored = u32::from_le_bytes(
                    buf[buf.len() - TIX_TRAILER_BYTES..buf.len() - 4]
                        .try_into()
                        .unwrap(),
                );
                let computed = crc32c(payload);
                if stored != computed {
                    return Err(DbError::Corruption(format!(
                        "TIX1 CRC32C mismatch (stored={stored:#010x}, computed={computed:#010x})"
                    )));
                }
                Ok(())
            }
            TidxBacking::Remote { remote_key, store } => {
                let buf = store.get(remote_key)?;
                if buf.len() as u64 != self.file_size_bytes {
                    return Err(DbError::Corruption(
                        "TIX1 remote object size mismatch".into(),
                    ));
                }
                let payload = &buf[..buf.len() - TIX_TRAILER_BYTES];
                let stored = u32::from_le_bytes(
                    buf[buf.len() - TIX_TRAILER_BYTES..buf.len() - 4]
                        .try_into()
                        .unwrap(),
                );
                let computed = crc32c(payload);
                if stored != computed {
                    return Err(DbError::Corruption(format!(
                        "TIX1 remote CRC32C mismatch (stored={stored:#010x}, computed={computed:#010x})"
                    )));
                }
                Ok(())
            }
        }
    }

    #[inline]
    pub fn header(&self) -> &TidxHeader {
        &self.header
    }

    /// Format version of this `.tidx` sidecar (`1` = legacy `TIX1`, `2` = Unicode-folded `TIX2`).
    #[inline]
    pub fn format_version(&self) -> u32 {
        self.header.version
    }

    #[inline]
    pub fn seg_id(&self) -> u64 {
        self.header.seg_id
    }

    #[inline]
    pub fn row_count(&self) -> u32 {
        self.header.row_count
    }

    #[inline]
    pub fn term_count(&self) -> u64 {
        self.header.term_count
    }

    #[inline]
    pub fn dict_block_count(&self) -> usize {
        self.anchors.len()
    }

    /// Number of raw 64-term dictionary blocks currently cached in RAM for this segment.
    #[inline]
    pub fn dict_block_cache_len(&self) -> usize {
        self.dict_block_cache
            .read()
            .map(|c| c.blocks.len())
            .unwrap_or(0)
    }

    /// Total bytes of raw dictionary blocks currently cached in RAM for this segment.
    #[inline]
    pub fn dict_block_cache_bytes(&self) -> usize {
        self.dict_block_cache
            .read()
            .map(|c| c.total_bytes)
            .unwrap_or(0)
    }

    #[inline]
    pub fn file_size_bytes(&self) -> u64 {
        self.file_size_bytes
    }

    #[inline]
    pub fn core_overflow_rows(&self) -> &RoaringBitmap32 {
        &self.core_overflow_rows
    }

    #[inline]
    pub fn attr_overflow_rows(&self) -> &RoaringBitmap32 {
        &self.attr_overflow_rows
    }

    /// Total unique rows recorded in either core or attribute overflow sets.
    pub fn overflow_row_count(&self) -> u64 {
        if self.core_overflow_rows.is_empty() {
            return self.attr_overflow_rows.cardinality();
        }
        if self.attr_overflow_rows.is_empty() {
            return self.core_overflow_rows.cardinality();
        }
        let mut combined = self.core_overflow_rows.clone();
        combined.union_with(&self.attr_overflow_rows);
        combined.cardinality()
    }

    #[inline]
    pub fn is_remote(&self) -> bool {
        matches!(
            self.backing,
            TidxBacking::Remote { .. }
                | TidxBacking::Memory {
                    remote_key: Some(_),
                    ..
                }
        )
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        matches!(self.backing, TidxBacking::Memory { encrypted: true, .. })
    }

    #[inline]
    pub fn remote_key(&self) -> Option<&str> {
        match &self.backing {
            TidxBacking::Remote { remote_key, .. } => Some(remote_key.as_str()),
            TidxBacking::Memory { remote_key, .. } => remote_key.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn set_remote_fallback(&self, key: String, store: Arc<dyn ObjectStore>) {
        if let Ok(mut g) = self.remote_fallback.write() {
            *g = Some((key, store));
        }
    }

    pub(crate) fn with_remote_backing(&self, key: String, store: Arc<dyn ObjectStore>) -> Self {
        let fb = Arc::new(RwLock::new(Some((key.clone(), store.clone()))));
        let backing = match &self.backing {
            // Encrypted `.tidx` keeps its authenticated decrypted `TIX1` image in RAM while
            // tracking its remote object key (never tries to range-read raw `TIXE` ciphertext!).
            TidxBacking::Memory {
                bytes,
                encrypted: true,
                ..
            } => TidxBacking::Memory {
                bytes: bytes.clone(),
                remote_key: Some(key),
                encrypted: true,
            },
            _ => TidxBacking::Remote {
                remote_key: key,
                store,
            },
        };
        Self {
            header: self.header,
            file_size_bytes: self.file_size_bytes,
            anchors: self.anchors.clone(),
            core_overflow_rows: self.core_overflow_rows.clone(),
            attr_overflow_rows: self.attr_overflow_rows.clone(),
            core_dense_trigrams: self.core_dense_trigrams.clone(),
            attr_dense_trigrams: self.attr_dense_trigrams.clone(),
            backing,
            remote_fallback: fb,
            dict_block_cache: Arc::clone(&self.dict_block_cache),
        }
    }

    /// Binary search the tiny in-RAM Sparse FST Anchor table (`O(log B)`, `<1 us`) to find the
    /// unique 64-term dictionary block that can contain `term`.
    #[inline]
    fn locate_dict_block(&self, term: &[u8]) -> Option<usize> {
        if self.anchors.is_empty() {
            return None;
        }
        let pos = self
            .anchors
            .partition_point(|a| a.first_term.as_slice() <= term);
        if pos == 0 { None } else { Some(pos - 1) }
    }

    /// Read a contiguous byte slice `[offset .. offset + len)` from the underlying backing
    /// (zero-copy `mmap`, thread-safe `pread`, remote `ObjectStore::get_range`, or in-memory slice).
    fn read_backing_range(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| DbError::Corruption("TIX1 range read offset overflow".into()))?;
        if end > self.file_size_bytes {
            return Err(DbError::Corruption(format!(
                "TIX1 range read [{offset}..{end}) exceeds file size {}",
                self.file_size_bytes
            )));
        }

        match &self.backing {
            TidxBacking::Memory { bytes: buf, .. } => {
                Ok(buf[offset as usize..end as usize].to_vec())
            }
            TidxBacking::Remote { remote_key, store } => {
                let got = store.get_range(remote_key, offset, end - 1)?;
                if got.len() as u64 != len {
                    return Err(DbError::Corruption(format!(
                        "short remote TIX1 range read for '{remote_key}': expected {len}, got {}",
                        got.len()
                    )));
                }
                Ok(got)
            }
            TidxBacking::Local { path, mmap } => {
                if let Some(mm) = mmap
                    && let Some(slice) = mm.slice(offset, len as usize)
                {
                    return Ok(slice.to_vec());
                }
                match read_local_file_range(path, offset, len as usize) {
                    Ok(buf) => Ok(buf),
                    Err(DbError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some((rkey, store)) =
                            self.remote_fallback.read().ok().and_then(|g| g.clone())
                        {
                            let got = store.get_range(&rkey, offset, end - 1)?;
                            if got.len() as u64 != len {
                                return Err(DbError::Corruption(format!(
                                    "short remote fallback TIX1 range read: expected {len}, got {}",
                                    got.len()
                                )));
                            }
                            Ok(got)
                        } else {
                            Err(DbError::NotFound(format!(
                                "TIX1 sidecar {:?} missing locally with no remote fallback",
                                path
                            )))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Batch-read multiple byte ranges `[offset .. offset + len)`. On cold remote ObjectStore
    /// (`TidxBacking::Remote`), fans out in parallel via `store.get_ranges_coalesced(...)` over
    /// pooled Keep-Alive TLS 1.3 connections instead of executing serial HTTP Range GETs!
    fn read_backing_ranges(&self, ranges: &[(u64, u64)]) -> Result<Vec<Vec<u8>>> {
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        if ranges.len() >= 2
            && let TidxBacking::Remote { remote_key, store } = &self.backing
        {
            let mut brs = Vec::with_capacity(ranges.len());
            for &(offset, len) in ranges {
                let end = offset.checked_add(len).ok_or_else(|| {
                    DbError::Corruption("TIX1 batch range read offset overflow".into())
                })?;
                if end > self.file_size_bytes {
                    return Err(DbError::Corruption(format!(
                        "TIX1 range read [{offset}..{end}) exceeds file size {}",
                        self.file_size_bytes
                    )));
                }
                brs.push(ByteRange::new(offset, len));
            }
            let bufs =
                store.get_ranges_coalesced(remote_key, &brs, 0, DEFAULT_COALESCE_MAX_BYTES)?;
            if bufs.len() != ranges.len() {
                return Err(DbError::Corruption(format!(
                    "remote TIX1 batch read for '{remote_key}' returned {} slices, expected {}",
                    bufs.len(),
                    ranges.len()
                )));
            }
            return Ok(bufs);
        }
        let mut out = Vec::with_capacity(ranges.len());
        for &(off, len) in ranges {
            out.push(self.read_backing_range(off, len)?);
        }
        Ok(out)
    }

    /// Parallel-capable dictionary block lookup over this index's backing store, backed by a
    /// bounded per-segment dictionary-block cache (`<= 256` blocks / `<= 4 MiB`) on remote stores
    /// so repeated or multi-needle fulltext queries avoid re-fetching overlapping 64-term blocks.
    fn lookup_dict_metas_backing(
        &self,
        terms: &[Vec<u8>],
        stats: &mut RangeReadStats,
    ) -> Result<Vec<Option<DictTermMeta>>> {
        let mut metas = vec![None; terms.len()];
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok(metas);
        }
        let mut block_to_terms: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut block_pos: FxHashMap<usize, usize> = FxHashMap::default();
        for (t_idx, term) in terms.iter().enumerate() {
            if let Some(b_idx) = self.locate_dict_block(term) {
                if let Some(&slot) = block_pos.get(&b_idx) {
                    block_to_terms[slot].1.push(t_idx);
                } else {
                    let slot = block_to_terms.len();
                    block_pos.insert(b_idx, slot);
                    block_to_terms.push((b_idx, vec![t_idx]));
                }
            }
        }
        if block_to_terms.is_empty() {
            return Ok(metas);
        }

        let zstd_flagged = (self.header.flags & TIX_FLAG_ZSTD_DICT_BLOCKS) != 0;
        let use_cache = matches!(self.backing, TidxBacking::Remote { .. });
        let mut cached_hits: Vec<(usize, Arc<Vec<u8>>)> = Vec::new();
        let mut missing_slots: Vec<usize> = Vec::with_capacity(block_to_terms.len());

        if use_cache {
            if let Ok(cache) = self.dict_block_cache.read() {
                for (slot_idx, &(b_idx, _)) in block_to_terms.iter().enumerate() {
                    if let Some(raw) = cache.get(b_idx as u32) {
                        cached_hits.push((slot_idx, raw));
                    } else {
                        missing_slots.push(slot_idx);
                    }
                }
            } else {
                missing_slots.extend(0..block_to_terms.len());
            }
        } else {
            missing_slots.extend(0..block_to_terms.len());
        }

        for (slot_idx, raw) in cached_hits {
            let (_, ref t_indices) = block_to_terms[slot_idx];
            let targets: Vec<&[u8]> = t_indices.iter().map(|&i| terms[i].as_slice()).collect();
            let found = decode_dict_block_and_find(
                &raw,
                self.header.postings_len,
                self.header.row_count,
                &targets,
                zstd_flagged,
            )?;
            for (&t_idx, meta_opt) in t_indices.iter().zip(found) {
                metas[t_idx] = meta_opt;
            }
        }

        if missing_slots.is_empty() {
            return Ok(metas);
        }

        let dict_ranges: Vec<(u64, u64)> = missing_slots
            .iter()
            .map(|&slot_idx| {
                let b_idx = block_to_terms[slot_idx].0;
                let a = &self.anchors[b_idx];
                (a.block_offset, a.block_len as u64)
            })
            .collect();
        let coalesced = coalesce_byte_ranges(
            &dict_ranges,
            DEFAULT_COALESCE_GAP_BYTES,
            DEFAULT_COALESCE_MAX_BYTES,
        );
        stats.logical_ranges += dict_ranges.len();
        stats.coalesced_gets += coalesced.len();
        let reqs: Vec<(u64, u64)> = coalesced.iter().map(|cr| (cr.offset, cr.len)).collect();
        let bufs = self.read_backing_ranges(&reqs)?;
        let mut newly_fetched: Vec<(u32, Arc<Vec<u8>>)> = Vec::new();
        for (cr, buf) in coalesced.iter().zip(bufs.iter()) {
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short coalesced TIX1 dict block read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for &(miss_idx, rel, sub_len) in &cr.sub_ranges {
                let slot_idx = missing_slots[miss_idx];
                let (b_idx, ref t_indices) = block_to_terms[slot_idx];
                let block_slice = &buf[rel..rel + sub_len];
                let targets: Vec<&[u8]> = t_indices.iter().map(|&i| terms[i].as_slice()).collect();
                let found = decode_dict_block_and_find(
                    block_slice,
                    self.header.postings_len,
                    self.header.row_count,
                    &targets,
                    zstd_flagged,
                )?;
                if use_cache {
                    newly_fetched.push((b_idx as u32, Arc::new(block_slice.to_vec())));
                }
                for (&t_idx, meta_opt) in t_indices.iter().zip(found) {
                    metas[t_idx] = meta_opt;
                }
            }
        }
        if use_cache
            && !newly_fetched.is_empty()
            && let Ok(mut cache) = self.dict_block_cache.write()
        {
            for (b_idx, raw) in newly_fetched {
                cache.insert(b_idx, raw);
            }
        }
        Ok(metas)
    }

    /// Coalesced, parallel-capable posting-list fetch over this index's backing store.
    fn fetch_raw_postings_batch(
        &self,
        metas: &[DictTermMeta],
        stats: &mut RangeReadStats,
    ) -> Result<Vec<Vec<u8>>> {
        if metas.is_empty() {
            return Ok(Vec::new());
        }
        let mut raw_ranges: Vec<(u64, u64)> = Vec::with_capacity(metas.len());
        for m in metas {
            let abs_off = self
                .header
                .postings_offset
                .checked_add(m.posting_rel_offset)
                .ok_or_else(|| DbError::Corruption("TIX1 posting offset overflow".into()))?;
            raw_ranges.push((abs_off, m.posting_byte_len));
        }
        let coalesced = coalesce_byte_ranges(
            &raw_ranges,
            DEFAULT_COALESCE_GAP_BYTES,
            DEFAULT_COALESCE_MAX_BYTES,
        );
        stats.logical_ranges += raw_ranges.len();
        stats.coalesced_gets += coalesced.len();
        let post_reqs: Vec<(u64, u64)> = coalesced.iter().map(|cr| (cr.offset, cr.len)).collect();
        let fetched_bufs = self.read_backing_ranges(&post_reqs)?;
        let mut posting_bufs: Vec<Vec<u8>> = vec![Vec::new(); metas.len()];
        for (cr, buf) in coalesced.iter().zip(fetched_bufs.iter()) {
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short TIX1 posting range read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for &(orig_idx, rel, sub_len) in &cr.sub_ranges {
                posting_bufs[orig_idx] = buf[rel..rel + sub_len].to_vec();
            }
        }
        Ok(posting_bufs)
    }

    /// Fetch trigram group posting lists and/or exact-word posting lists in ONE single coalesced
    /// parallel round. When `allow_word_shortcut` is true, a namespace has zero overflow rows,
    /// and `rarest_trigram.doc_freq == word_meta.doc_freq`, skips fetching all trigram postings
    /// for that namespace and reuses the exact-word posting list directly (100% set equality).
    #[allow(clippy::too_many_arguments)]
    fn fetch_trigram_groups_and_words(
        &self,
        tri_groups: &[&[Option<DictTermMeta>]],
        word_metas: &[Option<DictTermMeta>],
        ns_overflow_empty: &[bool],
        allow_word_shortcut: bool,
        include_verified_words: bool,
        all_dense_any: bool,
        stats: &mut RangeReadStats,
    ) -> Result<(Vec<u32>, Vec<u32>)> {
        enum GroupPlan {
            Empty,
            Trigrams(usize, usize),
            WordSlot(usize),
        }

        let mut all_metas_to_fetch: Vec<DictTermMeta> = Vec::new();
        let mut group_plans: Vec<GroupPlan> = Vec::with_capacity(tri_groups.len());
        // Track word metas queued for fetching keyed by namespace slot index so each word posting
        // is fetched and decoded AT MOST ONCE even when reused by a trigram shortcut.
        let mut word_fetch_idx: Vec<Option<usize>> = vec![None; word_metas.len()];
        let mut word_meta_list: Vec<DictTermMeta> = Vec::new();
        let mut word_plan_positions: Vec<usize> = Vec::new();

        if !all_dense_any {
            for (g_idx, &grp) in tri_groups.iter().enumerate() {
                let mut present: Vec<DictTermMeta> = Vec::with_capacity(grp.len());
                let mut missing = false;
                for &m in grp {
                    match m {
                        Some(meta) => present.push(meta),
                        None => {
                            missing = true;
                            break;
                        }
                    }
                }
                if missing || present.is_empty() {
                    group_plans.push(GroupPlan::Empty);
                    continue;
                }
                present.sort_by_key(|m| (m.doc_freq, m.posting_byte_len));
                if allow_word_shortcut
                    && ns_overflow_empty.get(g_idx).copied().unwrap_or(false)
                    && let Some(Some(wm)) = word_metas.get(g_idx)
                    && present[0].doc_freq == wm.doc_freq
                {
                    let w_slot = if let Some(existing) = word_fetch_idx[g_idx] {
                        existing
                    } else {
                        let slot = word_meta_list.len();
                        word_meta_list.push(*wm);
                        word_fetch_idx[g_idx] = Some(slot);
                        slot
                    };
                    group_plans.push(GroupPlan::WordSlot(w_slot));
                    continue;
                }
                if present.len() > MAX_INTERSECT_TRIGRAMS {
                    present.truncate(MAX_INTERSECT_TRIGRAMS);
                }
                let start = all_metas_to_fetch.len();
                all_metas_to_fetch.extend_from_slice(&present);
                group_plans.push(GroupPlan::Trigrams(start, all_metas_to_fetch.len()));
            }
        }

        if include_verified_words {
            for (g_idx, wm_opt) in word_metas.iter().enumerate() {
                if let Some(wm) = wm_opt
                    && word_fetch_idx[g_idx].is_none()
                {
                    let slot = word_meta_list.len();
                    word_meta_list.push(*wm);
                    word_fetch_idx[g_idx] = Some(slot);
                }
            }
        }

        for wm in &word_meta_list {
            word_plan_positions.push(all_metas_to_fetch.len());
            all_metas_to_fetch.push(*wm);
        }

        let posting_bufs = self.fetch_raw_postings_batch(&all_metas_to_fetch, stats)?;
        let zstd_post = (self.header.flags & TIX_FLAG_ZSTD_POSTINGS) != 0;

        // Decode each fetched exact-word posting list at most once.
        let mut decoded_words: Vec<Vec<u32>> = Vec::with_capacity(word_plan_positions.len());
        for &pos in &word_plan_positions {
            let unwrapped = unwrap_posting_bytes(&posting_bufs[pos], zstd_post)?;
            decoded_words.push(decode_for_postings(&unwrapped, self.header.row_count)?);
        }

        let non_overflow = if all_dense_any {
            (0..self.header.row_count).collect()
        } else {
            let mut union_out: Vec<u32> = Vec::new();
            for plan in group_plans {
                let cands = match plan {
                    GroupPlan::Empty => continue,
                    GroupPlan::WordSlot(w_slot) => decoded_words[w_slot].clone(),
                    GroupPlan::Trigrams(gs, ge) => {
                        if gs == ge {
                            continue;
                        }
                        let first_unwrapped = unwrap_posting_bytes(&posting_bufs[gs], zstd_post)?;
                        let mut cands =
                            decode_for_postings(&first_unwrapped, self.header.row_count)?;
                        for p_buf in &posting_bufs[gs + 1..ge] {
                            if cands.is_empty() {
                                break;
                            }
                            let unwrapped = unwrap_posting_bytes(p_buf, zstd_post)?;
                            let (next_cands, _) = intersect_sorted_with_for_postings(
                                &cands,
                                &unwrapped,
                                self.header.row_count,
                            )?;
                            cands = next_cands;
                        }
                        cands
                    }
                };
                if union_out.is_empty() {
                    union_out = cands;
                } else if !cands.is_empty() {
                    union_out = union_sorted_u32(&union_out, &cands);
                }
            }
            union_out
        };

        let mut verified_words: Vec<u32> = Vec::new();
        if include_verified_words {
            for rows in decoded_words {
                if verified_words.is_empty() {
                    verified_words = rows;
                } else if !rows.is_empty() {
                    verified_words = union_sorted_u32(&verified_words, &rows);
                }
            }
        }
        Ok((non_overflow, verified_words))
    }

    /// Query exact posting lists for arbitrary namespace-prefixed `terms` using ONLY coalesced
    /// byte-range reads supplied by `read_range(offset, len) -> Result<Vec<u8>>`.
    ///
    /// Executes at most two coalesced read rounds:
    /// 1. Coalesced read of ONLY the needed 64-term dictionary blocks.
    /// 2. Coalesced read of ONLY the matched terms' posting lists.
    pub fn query_terms_from_ranges<F>(
        &self,
        terms: &[Vec<u8>],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
        mut read_range: F,
    ) -> Result<(Vec<Option<Vec<u32>>>, RangeReadStats)>
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>>,
    {
        let mut stats = RangeReadStats::default();
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok((vec![None; terms.len()], stats));
        }

        // Round 1: map each term to its unique dictionary block and coalesce dict block reads.
        let metas = self.lookup_dict_metas_from_ranges(
            terms,
            max_gap_bytes,
            max_merged_bytes,
            &mut read_range,
            &mut stats,
        )?;

        // Round 2: coalesce posting list reads for all matched terms.
        let mut post_requests: Vec<(usize, u64, u64)> = Vec::new();
        for (i, m) in metas.iter().enumerate() {
            if let Some(meta) = m {
                let abs_off = self
                    .header
                    .postings_offset
                    .checked_add(meta.posting_rel_offset)
                    .ok_or_else(|| DbError::Corruption("TIX1 posting abs offset overflow".into()))?;
                post_requests.push((i, abs_off, meta.posting_byte_len));
            }
        }

        let mut results: Vec<Option<Vec<u32>>> = vec![None; terms.len()];
        if post_requests.is_empty() {
            return Ok((results, stats));
        }

        let raw_ranges: Vec<(u64, u64)> = post_requests.iter().map(|&(_, o, l)| (o, l)).collect();
        let coalesced = coalesce_byte_ranges(&raw_ranges, max_gap_bytes, max_merged_bytes);
        stats.logical_ranges += raw_ranges.len();
        stats.coalesced_gets += coalesced.len();

        for cr in coalesced {
            let buf = read_range(cr.offset, cr.len)?;
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short coalesced TIX1 posting read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            let zstd_post = (self.header.flags & TIX_FLAG_ZSTD_POSTINGS) != 0;
            for (req_idx, rel, sub_len) in cr.sub_ranges {
                let (term_idx, _, _) = post_requests[req_idx];
                let unwrapped = unwrap_posting_bytes(&buf[rel..rel + sub_len], zstd_post)?;
                let decoded = decode_for_postings(&unwrapped, self.header.row_count)?;
                results[term_idx] = Some(decoded);
            }
        }

        Ok((results, stats))
    }

    fn lookup_dict_metas_from_ranges<F>(
        &self,
        terms: &[Vec<u8>],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
        read_range: &mut F,
        stats: &mut RangeReadStats,
    ) -> Result<Vec<Option<DictTermMeta>>>
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>>,
    {
        let mut metas = vec![None; terms.len()];
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok(metas);
        }

        // Group term indices by their unique candidate dictionary block.
        let mut block_to_terms: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut block_pos: FxHashMap<usize, usize> = FxHashMap::default();
        for (t_idx, term) in terms.iter().enumerate() {
            if let Some(b_idx) = self.locate_dict_block(term) {
                if let Some(&slot) = block_pos.get(&b_idx) {
                    block_to_terms[slot].1.push(t_idx);
                } else {
                    let slot = block_to_terms.len();
                    block_pos.insert(b_idx, slot);
                    block_to_terms.push((b_idx, vec![t_idx]));
                }
            }
        }
        if block_to_terms.is_empty() {
            return Ok(metas);
        }

        let dict_ranges: Vec<(u64, u64)> = block_to_terms
            .iter()
            .map(|&(b_idx, _)| {
                let a = &self.anchors[b_idx];
                (a.block_offset, a.block_len as u64)
            })
            .collect();
        let coalesced = coalesce_byte_ranges(&dict_ranges, max_gap_bytes, max_merged_bytes);
        stats.logical_ranges += dict_ranges.len();
        stats.coalesced_gets += coalesced.len();

        for cr in coalesced {
            let buf = read_range(cr.offset, cr.len)?;
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short coalesced TIX1 dict block read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for (slot_idx, rel, sub_len) in cr.sub_ranges {
                let (_, ref t_indices) = block_to_terms[slot_idx];
                let targets: Vec<&[u8]> = t_indices.iter().map(|&i| terms[i].as_slice()).collect();
                let found = decode_dict_block_and_find(
                    &buf[rel..rel + sub_len],
                    self.header.postings_len,
                    self.header.row_count,
                    &targets,
                    (self.header.flags & TIX_FLAG_ZSTD_DICT_BLOCKS) != 0,
                )?;
                for (&t_idx, meta_opt) in t_indices.iter().zip(found) {
                    metas[t_idx] = meta_opt;
                }
            }
        }
        Ok(metas)
    }

    /// Score a namespace-prefixed trigram `[ns, b0, b1, b2]` by universal information-theoretic
    /// character-class rarity (digits > symbols > rare letters > common English vowels/consonants).
    #[inline]
    fn trigram_entropy_score(term: &[u8]) -> u32 {
        let bytes = if term.len() >= 4 { &term[1..4] } else { term };
        let mut score = 0u32;
        for &b in bytes {
            score += match b {
                b'0'..=b'9' => 12,
                b'a' | b'e' | b'i' | b'o' | b'n' | b'r' | b's' | b't' => 0,
                b'l' | b'c' | b'u' | b'd' | b'm' | b'h' | b'g' => 1,
                b'p' | b'b' | b'f' | b'y' | b'w' | b'v' | b'k' => 3,
                b'j' | b'q' | b'x' | b'z' => 6,
                _ => 5, // underscores, hyphens, dots, punctuation
            };
        }
        score
    }

    /// Select up to `k` maximally-discriminating, spatially-spread trigram indices for Stage-1
    /// dictionary pruning (eliminates 85-95% of `.tidx` dict block reads on non-matching segments!).
    fn select_probe_indices(terms: &[Vec<u8>], k: usize) -> Vec<usize> {
        let n = terms.len();
        if n <= k {
            return (0..n).collect();
        }
        let mut ranked: Vec<(u32, usize)> = terms
            .iter()
            .enumerate()
            .map(|(i, t)| (Self::trigram_entropy_score(t), i))
            .collect();
        // Prefer higher entropy, then later/end positions (suffixes carry discriminating IDs/codes)
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let mut chosen: Vec<usize> = Vec::with_capacity(k);
        // First pass: prefer indices at least 3 positions apart so probes test disjoint characters
        for &(_, idx) in &ranked {
            if chosen.len() >= k {
                break;
            }
            if chosen.iter().all(|&c| c.abs_diff(idx) >= 3) {
                chosen.push(idx);
            }
        }
        for &(_, idx) in &ranked {
            if chosen.len() >= k {
                break;
            }
            if !chosen.contains(&idx) {
                chosen.push(idx);
            }
        }
        chosen.sort_unstable();
        chosen
    }

    /// 2-Stage Information-Theoretic Trigram + Optional Exact-Word Dictionary Resolution:
    /// - On local SSD (`!self.is_remote()`), probes ONLY the 2 highest-entropy trigrams (or all
    ///   trigrams when `< 5`) FIRST and ONLY looks up `word_term` if ALL probes exist — saving a
    ///   full Zstd dict-block decompression on 95%+ of non-matching local segments!
    /// - On Cold S3/GCS (`self.is_remote()`), batches Stage-1 probes + `word_term` into ONE
    ///   coalesced `lookup_dict_metas_backing` round-trip.
    /// - If ANY probe trigram is absent -> immediate O(1) empty return (`0` further dict/posting reads!).
    /// - If `min_df == word_meta.doc_freq` -> skips Stage 2 completely with 100% exact precision!
    fn resolve_trigrams_and_word_two_stage(
        &self,
        terms: &[Vec<u8>],
        word_term: Option<&Vec<u8>>,
        stats: &mut RangeReadStats,
    ) -> Result<(Vec<Option<DictTermMeta>>, Option<DictTermMeta>)> {
        if terms.is_empty() {
            let wm = if let Some(wt) = word_term {
                self.lookup_dict_metas_backing(std::slice::from_ref(wt), stats)?
                    .into_iter()
                    .next()
                    .flatten()
            } else {
                None
            };
            return Ok((Vec::new(), wm));
        }
        let is_remote = self.is_remote();
        if terms.len() < 5 {
            if !is_remote {
                // Local SSD: check trigrams FIRST; skip `word_term` dict block if any trigram is absent!
                let tri_metas = self.lookup_dict_metas_backing(terms, stats)?;
                if tri_metas.iter().any(Option::is_none) {
                    return Ok((tri_metas, None));
                }
                let wm = if let Some(wt) = word_term {
                    self.lookup_dict_metas_backing(std::slice::from_ref(wt), stats)?
                        .into_iter()
                        .next()
                        .flatten()
                } else {
                    None
                };
                return Ok((tri_metas, wm));
            }
            let mut combined: Vec<Vec<u8>> = terms.to_vec();
            let tri_len = combined.len();
            if let Some(wt) = word_term {
                combined.push(wt.clone());
            }
            let metas = self.lookup_dict_metas_backing(&combined, stats)?;
            let wm = if word_term.is_some() {
                metas[tri_len]
            } else {
                None
            };
            return Ok((metas[..tri_len].to_vec(), wm));
        }

        let probe_k = if is_remote { 3 } else { 2 };
        let probe_idxs = Self::select_probe_indices(terms, probe_k);
        let mut stage1_terms: Vec<Vec<u8>> = Vec::with_capacity(probe_idxs.len() + usize::from(is_remote));
        for &idx in &probe_idxs {
            stage1_terms.push(terms[idx].clone());
        }
        let probe_len = stage1_terms.len();
        if is_remote && let Some(wt) = word_term {
            stage1_terms.push(wt.clone());
        }
        let s1_metas = self.lookup_dict_metas_backing(&stage1_terms, stats)?;

        // If ANY mandatory probe trigram is missing from the segment dictionary -> guaranteed 0 matches!
        let mut min_df = u32::MAX;
        for &m in &s1_metas[..probe_len] {
            match m {
                Some(meta) => {
                    if meta.doc_freq < min_df {
                        min_df = meta.doc_freq;
                    }
                }
                None => return Ok((vec![None], None)),
            }
        }

        let word_meta = if is_remote {
            if word_term.is_some() {
                s1_metas[probe_len]
            } else {
                None
            }
        } else if let Some(wt) = word_term {
            // Local SSD: all Stage-1 probes matched -> now resolve `word_term`!
            self.lookup_dict_metas_backing(std::slice::from_ref(wt), stats)?
                .into_iter()
                .next()
                .flatten()
        } else {
            None
        };

        // Mathematical exact-precision Stage-2 skip:
        // Every row containing the whole word `word_term` MUST contain every probe trigram,
        // so `word_rows ⊆ probe_rows`. Therefore if the rarest probe trigram has
        // `min_df == word_meta.doc_freq`, then `probe_rows == word_rows` with ZERO false
        // positives — we can skip Stage 2 completely with 100% precision!
        if let Some(wm) = word_meta
            && min_df == wm.doc_freq
        {
            return Ok((s1_metas[..probe_len].to_vec(), word_meta));
        }

        // Stage 2 (common phrases): look up remaining trigrams to find the rarest `MAX_INTERSECT_TRIGRAMS`.
        let mut rest_terms: Vec<Vec<u8>> = Vec::with_capacity(terms.len() - probe_len);
        for (idx, t) in terms.iter().enumerate() {
            if !probe_idxs.contains(&idx) {
                rest_terms.push(t.clone());
            }
        }
        let s2_metas = self.lookup_dict_metas_backing(&rest_terms, stats)?;
        let mut all_metas = Vec::with_capacity(probe_len + s2_metas.len());
        all_metas.extend_from_slice(&s1_metas[..probe_len]);
        all_metas.extend(s2_metas);
        Ok((all_metas, word_meta))
    }

    /// Combined Core + Attr 2-stage dictionary resolution for `FstQueryScope::AllText`:
    /// merges BOTH Core and Attr Stage-1 probes into ONE `lookup_dict_metas_backing` call
    /// (1 round-trip instead of 2 sequential round-trips on Cold S3/GCS!), and on local SSD
    /// defers `NS_CORE_WORD`/`NS_ATTR_WORD` lookups until a namespace's trigram probes all hit!
    #[allow(clippy::type_complexity)]
    fn resolve_all_text_two_stage(
        &self,
        core_terms: &[Vec<u8>],
        attr_terms: &[Vec<u8>],
        core_wt: Option<&Vec<u8>>,
        attr_wt: Option<&Vec<u8>>,
        stats: &mut RangeReadStats,
    ) -> Result<(
        (Vec<Option<DictTermMeta>>, Option<DictTermMeta>),
        (Vec<Option<DictTermMeta>>, Option<DictTermMeta>),
    )> {
        let is_remote = self.is_remote();
        let probe_k = if is_remote { 3 } else { 2 };
        let plan_probes = |terms: &[Vec<u8>]| -> Vec<usize> {
            if terms.is_empty() {
                Vec::new()
            } else if terms.len() < 5 {
                (0..terms.len()).collect()
            } else {
                Self::select_probe_indices(terms, probe_k)
            }
        };
        let core_probe_idxs = plan_probes(core_terms);
        let attr_probe_idxs = plan_probes(attr_terms);

        let mut stage1_terms: Vec<Vec<u8>> =
            Vec::with_capacity(core_probe_idxs.len() + attr_probe_idxs.len() + 2);
        let core_tri_start = 0usize;
        for &idx in &core_probe_idxs {
            stage1_terms.push(core_terms[idx].clone());
        }
        let core_tri_end = stage1_terms.len();
        let attr_tri_start = core_tri_end;
        for &idx in &attr_probe_idxs {
            stage1_terms.push(attr_terms[idx].clone());
        }
        let attr_tri_end = stage1_terms.len();

        let core_wt_slot = if (is_remote || core_terms.is_empty())
            && let Some(wt) = core_wt
        {
            let slot = stage1_terms.len();
            stage1_terms.push(wt.clone());
            Some(slot)
        } else {
            None
        };
        let attr_wt_slot = if (is_remote || attr_terms.is_empty())
            && let Some(wt) = attr_wt
        {
            let slot = stage1_terms.len();
            stage1_terms.push(wt.clone());
            Some(slot)
        } else {
            None
        };

        // ONE combined Stage-1 dictionary lookup across Core + Attr!
        let s1_metas = self.lookup_dict_metas_backing(&stage1_terms, stats)?;

        let eval_s1 = |slice: &[Option<DictTermMeta>], non_empty: bool| -> (bool, u32) {
            if !non_empty {
                return (false, u32::MAX);
            }
            let mut min_df = u32::MAX;
            for &m in slice {
                match m {
                    Some(meta) => {
                        if meta.doc_freq < min_df {
                            min_df = meta.doc_freq;
                        }
                    }
                    None => return (false, u32::MAX),
                }
            }
            (true, min_df)
        };

        let (core_s1_ok, core_min_df) =
            eval_s1(&s1_metas[core_tri_start..core_tri_end], !core_terms.is_empty());
        let (attr_s1_ok, attr_min_df) =
            eval_s1(&s1_metas[attr_tri_start..attr_tri_end], !attr_terms.is_empty());

        let mut core_wm = if core_terms.is_empty() || core_s1_ok {
            core_wt_slot.and_then(|s| s1_metas[s])
        } else {
            None
        };
        let mut attr_wm = if attr_terms.is_empty() || attr_s1_ok {
            attr_wt_slot.and_then(|s| s1_metas[s])
        } else {
            None
        };

        // On local SSD, look up deferred exact-word term(s) ONLY for namespaces whose probes all hit.
        let need_defer_core_wt = core_wt.is_some() && core_wt_slot.is_none() && core_s1_ok;
        let need_defer_attr_wt = attr_wt.is_some() && attr_wt_slot.is_none() && attr_s1_ok;
        if need_defer_core_wt || need_defer_attr_wt {
            let mut wt_terms: Vec<Vec<u8>> = Vec::with_capacity(2);
            let c_pos = if need_defer_core_wt {
                let p = wt_terms.len();
                wt_terms.push(core_wt.unwrap().clone());
                Some(p)
            } else {
                None
            };
            let a_pos = if need_defer_attr_wt {
                let p = wt_terms.len();
                wt_terms.push(attr_wt.unwrap().clone());
                Some(p)
            } else {
                None
            };
            let wt_metas = self.lookup_dict_metas_backing(&wt_terms, stats)?;
            if let Some(p) = c_pos {
                core_wm = wt_metas[p];
            }
            if let Some(p) = a_pos {
                attr_wm = wt_metas[p];
            }
        }

        let need_core_s2 = core_s1_ok
            && core_probe_idxs.len() < core_terms.len()
            && !core_wm.is_some_and(|wm| core_min_df == wm.doc_freq);
        let need_attr_s2 = attr_s1_ok
            && attr_probe_idxs.len() < attr_terms.len()
            && !attr_wm.is_some_and(|wm| attr_min_df == wm.doc_freq);

        let mut core_metas: Vec<Option<DictTermMeta>> = if core_terms.is_empty() {
            Vec::new()
        } else if !core_s1_ok {
            vec![None]
        } else {
            s1_metas[core_tri_start..core_tri_end].to_vec()
        };
        let mut attr_metas: Vec<Option<DictTermMeta>> = if attr_terms.is_empty() {
            Vec::new()
        } else if !attr_s1_ok {
            vec![None]
        } else {
            s1_metas[attr_tri_start..attr_tri_end].to_vec()
        };

        // Combined Stage 2 (if either namespace needs remaining trigrams for a common phrase).
        if need_core_s2 || need_attr_s2 {
            let mut s2_terms: Vec<Vec<u8>> = Vec::new();
            let c2_start = 0usize;
            if need_core_s2 {
                for (idx, t) in core_terms.iter().enumerate() {
                    if !core_probe_idxs.contains(&idx) {
                        s2_terms.push(t.clone());
                    }
                }
            }
            let c2_end = s2_terms.len();
            if need_attr_s2 {
                for (idx, t) in attr_terms.iter().enumerate() {
                    if !attr_probe_idxs.contains(&idx) {
                        s2_terms.push(t.clone());
                    }
                }
            }
            let s2_metas = self.lookup_dict_metas_backing(&s2_terms, stats)?;
            if need_core_s2 {
                core_metas.extend_from_slice(&s2_metas[c2_start..c2_end]);
            }
            if need_attr_s2 {
                attr_metas.extend_from_slice(&s2_metas[c2_end..]);
            }
        }

        Ok(((core_metas, core_wm), (attr_metas, attr_wm)))
    }

    /// Intersect an `AND` list of namespace-prefixed terms using 2-stage rare-trigram pruning,
    /// rarest-first fetching, and 128-row FOR skip-pointer galloping intersection.
    fn intersect_terms_raw(
        &self,
        terms: &[Vec<u8>],
        max_fetch_terms: usize,
        stats: &mut RangeReadStats,
    ) -> Result<Vec<u32>> {
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok(Vec::new());
        }
        let (metas, _) = self.resolve_trigrams_and_word_two_stage(terms, None, stats)?;
        self.intersect_resolved_metas(&metas, max_fetch_terms, stats)
    }

    fn intersect_resolved_metas(
        &self,
        metas: &[Option<DictTermMeta>],
        max_fetch_terms: usize,
        stats: &mut RangeReadStats,
    ) -> Result<Vec<u32>> {
        if metas.is_empty() {
            return Ok(Vec::new());
        }
        // If ANY mandatory term is missing from the dictionary -> exact 0 non-overflow matches!
        let mut present: Vec<DictTermMeta> = Vec::with_capacity(metas.len());
        for &m in metas {
            match m {
                Some(meta) => present.push(meta),
                None => return Ok(Vec::new()),
            }
        }

        // Order rarest-first by `doc_freq ASC` so we intersect the smallest posting list first!
        present.sort_by_key(|m| (m.doc_freq, m.posting_byte_len));
        if max_fetch_terms > 0 && present.len() > max_fetch_terms {
            present.truncate(max_fetch_terms);
        }

        // Fetch selected posting lists in ONE coalesced range-read round.
        let mut raw_ranges: Vec<(u64, u64)> = Vec::with_capacity(present.len());
        for m in &present {
            let abs_off = self
                .header
                .postings_offset
                .checked_add(m.posting_rel_offset)
                .ok_or_else(|| DbError::Corruption("TIX1 posting offset overflow".into()))?;
            raw_ranges.push((abs_off, m.posting_byte_len));
        }

        let coalesced = coalesce_byte_ranges(
            &raw_ranges,
            DEFAULT_COALESCE_GAP_BYTES,
            DEFAULT_COALESCE_MAX_BYTES,
        );
        stats.logical_ranges += raw_ranges.len();
        stats.coalesced_gets += coalesced.len();

        let mut posting_bufs: Vec<Vec<u8>> = vec![Vec::new(); present.len()];
        let post_reqs: Vec<(u64, u64)> = coalesced.iter().map(|cr| (cr.offset, cr.len)).collect();
        let fetched_bufs = self.read_backing_ranges(&post_reqs)?;
        for (cr, buf) in coalesced.iter().zip(fetched_bufs.iter()) {
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short TIX1 posting range read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for &(orig_idx, rel, sub_len) in &cr.sub_ranges {
                posting_bufs[orig_idx] = buf[rel..rel + sub_len].to_vec();
            }
        }

        // Decode rarest posting list first, then gallop-intersect against remaining compressed lists!
        let zstd_post = (self.header.flags & TIX_FLAG_ZSTD_POSTINGS) != 0;
        let first_unwrapped = unwrap_posting_bytes(&posting_bufs[0], zstd_post)?;
        let mut candidates = decode_for_postings(&first_unwrapped, self.header.row_count)?;
        for p_buf in posting_bufs.iter().skip(1) {
            if candidates.is_empty() {
                break;
            }
            let unwrapped = unwrap_posting_bytes(p_buf, zstd_post)?;
            let (next_cands, _) =
                intersect_sorted_with_for_postings(&candidates, &unwrapped, self.header.row_count)?;
            candidates = next_cands;
        }
        Ok(candidates)
    }

    fn overflow_rows_for_scope(&self, scope: FstQueryScope) -> Vec<u32> {
        match scope {
            FstQueryScope::CoreAndPayload => self.core_overflow_rows.iter(),
            FstQueryScope::AttributesOnly => self.attr_overflow_rows.iter(),
            FstQueryScope::AllText => {
                if self.core_overflow_rows.is_empty() {
                    self.attr_overflow_rows.iter()
                } else if self.attr_overflow_rows.is_empty() {
                    self.core_overflow_rows.iter()
                } else {
                    union_sorted_u32(
                        &self.core_overflow_rows.iter(),
                        &self.attr_overflow_rows.iter(),
                    )
                }
            }
        }
    }

    /// 100% mathematically sound substring candidate lookup (`SEARCH_TEXT` / `CONTAINS` / `ILIKE`).
    ///
    /// - Returns `Ok(None)` when `needle` is empty, `< 3` bytes, or non-ASCII (caller falls back to
    ///   full segment scan — guarantees 0 false negatives for Unicode case-folding & 1–2B needles).
    /// - Returns `Ok(Some(sorted_candidate_row_ids))` guaranteed to be a 100% sound superset of all
    ///   matching physical `row_idx: u32` rows (intersects 3-gram postings via 128-row skip pointers
    ///   and ALWAYS unions `overflow_rows`!).
    pub fn search_substring_rows(
        &self,
        needle: &str,
        scope: FstQueryScope,
    ) -> Result<Option<Vec<u32>>> {
        let (rows, _) = self.search_substring_rows_with_stats(needle, scope)?;
        Ok(rows)
    }

    /// Zero-false-positive exact whole-word lookup (`NS_CORE_WORD` / `NS_ATTR_WORD`) for a single
    /// pure ASCII `[a-z0-9_]` word (`2..=MAX_WORD_LEN`). Every returned `row_idx` is 100% mathematically
    /// verified to contain `word` (allowing `SEARCH_TEXT('<word>')` to skip Merkle decompression!).
    /// Returns `Ok((None, stats))` if `word` is not a single eligible ASCII word.
    pub fn search_exact_word_rows(
        &self,
        word: &str,
        scope: FstQueryScope,
    ) -> Result<(Option<Vec<u32>>, RangeReadStats)> {
        self.search_exact_word_rows_any(&[(word, scope)])
    }

    /// Coalesced zero-false-positive exact whole-word `OR` union lookup across one or more
    /// `(word, scope)` pairs in at most 2 coalesced byte-range read rounds (dictionary + postings).
    /// Returns `Ok((Some(sorted_union_rows), stats))` when every eligible word is checked (even if
    /// 0 rows match); returns `Ok((None, stats))` if `words` is empty or NO entry is an eligible
    /// pure ASCII `[a-z0-9_]` word (`2..=MAX_WORD_LEN`).
    pub fn search_exact_word_rows_any(
        &self,
        words: &[(&str, FstQueryScope)],
    ) -> Result<(Option<Vec<u32>>, RangeReadStats)> {
        let mut stats = RangeReadStats::default();
        if words.is_empty() {
            return Ok((None, stats));
        }
        let mut terms: Vec<Vec<u8>> = Vec::with_capacity(words.len() * 2);
        let mut any_eligible = false;
        for &(word, scope) in words {
            if word.len() < 2
                || word.len() > MAX_WORD_LEN
                || !word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                continue;
            }
            any_eligible = true;
            let low = word.to_ascii_lowercase();
            let wb = low.as_bytes();
            let push_ns = |ns: u8, out: &mut Vec<Vec<u8>>| {
                let mut k = Vec::with_capacity(1 + wb.len());
                k.push(ns);
                k.extend_from_slice(wb);
                if !out.contains(&k) {
                    out.push(k);
                }
            };
            match scope {
                FstQueryScope::CoreAndPayload => push_ns(NS_CORE_WORD, &mut terms),
                FstQueryScope::AttributesOnly => push_ns(NS_ATTR_WORD, &mut terms),
                FstQueryScope::AllText => {
                    push_ns(NS_CORE_WORD, &mut terms);
                    push_ns(NS_ATTR_WORD, &mut terms);
                }
            }
        }
        if !any_eligible {
            return Ok((None, stats));
        }
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok((Some(Vec::new()), stats));
        }

        // Round 1: parallel coalesced & cached dictionary lookup (`dict_block_cache` hits = 0 RTT!).
        let metas = self.lookup_dict_metas_backing(&terms, &mut stats)?;
        let present: Vec<DictTermMeta> = metas.into_iter().flatten().collect();
        if present.is_empty() {
            return Ok((Some(Vec::new()), stats));
        }

        // Round 2: parallel coalesced posting-list fetch in ONE round.
        let posting_bufs = self.fetch_raw_postings_batch(&present, &mut stats)?;
        let zstd_post = (self.header.flags & TIX_FLAG_ZSTD_POSTINGS) != 0;
        let mut acc: Vec<u32> = Vec::new();
        for p_buf in &posting_bufs {
            let unwrapped = unwrap_posting_bytes(p_buf, zstd_post)?;
            let rows = decode_for_postings(&unwrapped, self.header.row_count)?;
            if rows.is_empty() {
                continue;
            }
            if acc.is_empty() {
                acc = rows;
            } else {
                acc = union_sorted_u32(&acc, &rows);
            }
        }
        Ok((Some(acc), stats))
    }

    /// 100% mathematically sound substring candidate lookup returning `(exact_trigram_rows, overflow_rows)`
    /// separately so unordered `LIMIT K` queries can scan exact trigram hits FIRST before ever hydrating
    /// multi-MB overflow spans!
    #[allow(clippy::type_complexity)]
    pub fn search_substring_rows_partitioned(
        &self,
        needle: &str,
        scope: FstQueryScope,
    ) -> Result<(Option<(Vec<u32>, Vec<u32>)>, RangeReadStats)> {
        let mut stats = RangeReadStats::default();
        if self.header.version < TIX_VERSION
            && (!needle.is_ascii()
                || needle
                    .bytes()
                    .any(|b| matches!(b, b'k' | b'K' | b'i' | b'I')))
        {
            return Ok((None, stats));
        }

        let folded_owned: String;
        let effective_needle: &str = if needle.is_ascii() {
            if needle.len() < 3 {
                return Ok((None, stats));
            }
            needle
        } else {
            folded_owned = needle.to_lowercase();
            if !folded_owned.is_ascii() || folded_owned.len() < 3 {
                return Ok((None, stats));
            }
            &folded_owned
        };

        let unique_tris = extract_unique_ascii_trigrams(effective_needle);
        if unique_tris.is_empty() {
            return Ok((None, stats));
        }

        let exact_word_low: Option<String> = if (MIN_WORD_LEN..=MAX_WORD_LEN)
            .contains(&effective_needle.len())
            && effective_needle
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            Some(effective_needle.to_ascii_lowercase())
        } else {
            None
        };
        let make_word_term = |ns: u8, w: &str| -> Vec<u8> {
            let wb = w.as_bytes();
            let mut k = Vec::with_capacity(1 + wb.len());
            k.push(ns);
            k.extend_from_slice(wb);
            k
        };

        let build_sparse_ns_terms = |ns: u8, dense: &[u32]| -> (Vec<Vec<u8>>, bool) {
            let mut out = Vec::with_capacity(unique_tris.len());
            for tri in &unique_tris {
                let packed = ((tri[0] as u32) << 16) | ((tri[1] as u32) << 8) | (tri[2] as u32);
                if dense.binary_search(&packed).is_ok() {
                    continue;
                }
                out.push(vec![ns, tri[0], tri[1], tri[2]]);
            }
            let all_dense = out.is_empty();
            (out, all_dense)
        };

        let core_ov_empty = self.core_overflow_rows.is_empty();
        let attr_ov_empty = self.attr_overflow_rows.is_empty();
        let non_overflow = match scope {
            FstQueryScope::CoreAndPayload => {
                let (terms, all_dense) =
                    build_sparse_ns_terms(NS_CORE_TRIGRAM, &self.core_dense_trigrams);
                if all_dense {
                    (0..self.header.row_count).collect()
                } else {
                    let wt = exact_word_low
                        .as_deref()
                        .map(|w| make_word_term(NS_CORE_WORD, w));
                    let (tri_metas, word_meta) =
                        self.resolve_trigrams_and_word_two_stage(&terms, wt.as_ref(), &mut stats)?;
                    self.fetch_trigram_groups_and_words(
                        &[&tri_metas],
                        &[word_meta],
                        &[core_ov_empty],
                        wt.is_some(),
                        false,
                        false,
                        &mut stats,
                    )?
                    .0
                }
            }
            FstQueryScope::AttributesOnly => {
                let (terms, all_dense) =
                    build_sparse_ns_terms(NS_ATTR_TRIGRAM, &self.attr_dense_trigrams);
                if all_dense {
                    (0..self.header.row_count).collect()
                } else {
                    let wt = exact_word_low
                        .as_deref()
                        .map(|w| make_word_term(NS_ATTR_WORD, w));
                    let (tri_metas, word_meta) =
                        self.resolve_trigrams_and_word_two_stage(&terms, wt.as_ref(), &mut stats)?;
                    self.fetch_trigram_groups_and_words(
                        &[&tri_metas],
                        &[word_meta],
                        &[attr_ov_empty],
                        wt.is_some(),
                        false,
                        false,
                        &mut stats,
                    )?
                    .0
                }
            }
            FstQueryScope::AllText => {
                let (core_terms, core_all_dense) =
                    build_sparse_ns_terms(NS_CORE_TRIGRAM, &self.core_dense_trigrams);
                let (attr_terms, attr_all_dense) =
                    build_sparse_ns_terms(NS_ATTR_TRIGRAM, &self.attr_dense_trigrams);
                if core_all_dense || attr_all_dense {
                    (0..self.header.row_count).collect()
                } else {
                    let core_wt = exact_word_low
                        .as_deref()
                        .map(|w| make_word_term(NS_CORE_WORD, w));
                    let attr_wt = exact_word_low
                        .as_deref()
                        .map(|w| make_word_term(NS_ATTR_WORD, w));
                    let ((core_metas, core_wm), (attr_metas, attr_wm)) = self
                        .resolve_all_text_two_stage(
                            &core_terms,
                            &attr_terms,
                            core_wt.as_ref(),
                            attr_wt.as_ref(),
                            &mut stats,
                        )?;
                    // Coalesce Core + Attr posting fetches into ONE parallel round!
                    self.fetch_trigram_groups_and_words(
                        &[&core_metas, &attr_metas],
                        &[core_wm, attr_wm],
                        &[core_ov_empty, attr_ov_empty],
                        exact_word_low.is_some(),
                        false,
                        false,
                        &mut stats,
                    )?
                    .0
                }
            }
        };

        let overflow = self.overflow_rows_for_scope(scope);
        Ok((Some((non_overflow, overflow)), stats))
    }

    /// Fused single-pass substring + exact whole-word `.tidx` lookup:
    /// coalesces trigram dictionary blocks AND exact-word dictionary block(s) into ONE dictionary
    /// read round, and trigram postings AND exact-word posting(s) into ONE postings read round!
    /// Eliminates the second `.tidx` pass on `SEARCH_TEXT('<word>')` and `ANY_ATTR_CONTAINS('<word>')`
    /// while remaining 100% sound for substring matches (`'foo'` inside `'foobar'`).
    #[allow(clippy::type_complexity)]
    pub fn search_substring_and_exact_word_partitioned(
        &self,
        needle: &str,
        scope: FstQueryScope,
        exact_word_low: Option<&str>,
    ) -> Result<(Option<(Vec<u32>, Vec<u32>, Option<Vec<u32>>)>, RangeReadStats)> {
        let Some(word_low) = exact_word_low else {
            let (res, stats) = self.search_substring_rows_partitioned(needle, scope)?;
            return Ok((res.map(|(e, o)| (e, o, None)), stats));
        };
        let mut stats = RangeReadStats::default();
        if self.header.version < TIX_VERSION
            && (!needle.is_ascii()
                || needle
                    .bytes()
                    .any(|b| matches!(b, b'k' | b'K' | b'i' | b'I')))
        {
            return Ok((None, stats));
        }
        let folded_owned: String;
        let effective_needle: &str = if needle.is_ascii() {
            if needle.len() < 3 {
                return Ok((None, stats));
            }
            needle
        } else {
            folded_owned = needle.to_lowercase();
            if !folded_owned.is_ascii() || folded_owned.len() < 3 {
                return Ok((None, stats));
            }
            &folded_owned
        };
        let unique_tris = extract_unique_ascii_trigrams(effective_needle);
        if unique_tris.is_empty() || self.anchors.is_empty() {
            return Ok((
                Some((Vec::new(), self.overflow_rows_for_scope(scope), Some(Vec::new()))),
                stats,
            ));
        }
        let build_sparse_ns_terms = |ns: u8, dense: &[u32]| -> (Vec<Vec<u8>>, bool) {
            let mut out = Vec::with_capacity(unique_tris.len());
            for tri in &unique_tris {
                let packed = ((tri[0] as u32) << 16) | ((tri[1] as u32) << 8) | (tri[2] as u32);
                if dense.binary_search(&packed).is_ok() {
                    continue;
                }
                out.push(vec![ns, tri[0], tri[1], tri[2]]);
            }
            let all_dense = out.is_empty();
            (out, all_dense)
        };

        let wb = word_low.as_bytes();
        let make_word_term = |ns: u8| -> Vec<u8> {
            let mut k = Vec::with_capacity(1 + wb.len());
            k.push(ns);
            k.extend_from_slice(wb);
            k
        };
        let allow_word_shortcut = word_low.len() >= 3
            && word_low.len() <= MAX_WORD_LEN
            && word_low
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && word_low.eq_ignore_ascii_case(effective_needle);
        let core_ov_empty = self.core_overflow_rows.is_empty();
        let attr_ov_empty = self.attr_overflow_rows.is_empty();

        let (non_overflow, verified_words) = match scope {
            FstQueryScope::CoreAndPayload => {
                let (terms, all_dense) =
                    build_sparse_ns_terms(NS_CORE_TRIGRAM, &self.core_dense_trigrams);
                let wt = make_word_term(NS_CORE_WORD);
                let (tri_metas, word_meta) =
                    self.resolve_trigrams_and_word_two_stage(&terms, Some(&wt), &mut stats)?;
                self.fetch_trigram_groups_and_words(
                    &[&tri_metas],
                    &[word_meta],
                    &[core_ov_empty],
                    allow_word_shortcut,
                    true,
                    all_dense,
                    &mut stats,
                )?
            }
            FstQueryScope::AttributesOnly => {
                let (terms, all_dense) =
                    build_sparse_ns_terms(NS_ATTR_TRIGRAM, &self.attr_dense_trigrams);
                let wt = make_word_term(NS_ATTR_WORD);
                let (tri_metas, word_meta) =
                    self.resolve_trigrams_and_word_two_stage(&terms, Some(&wt), &mut stats)?;
                self.fetch_trigram_groups_and_words(
                    &[&tri_metas],
                    &[word_meta],
                    &[attr_ov_empty],
                    allow_word_shortcut,
                    true,
                    all_dense,
                    &mut stats,
                )?
            }
            FstQueryScope::AllText => {
                let (core_terms, core_all_dense) =
                    build_sparse_ns_terms(NS_CORE_TRIGRAM, &self.core_dense_trigrams);
                let (attr_terms, attr_all_dense) =
                    build_sparse_ns_terms(NS_ATTR_TRIGRAM, &self.attr_dense_trigrams);
                let core_wt = make_word_term(NS_CORE_WORD);
                let attr_wt = make_word_term(NS_ATTR_WORD);
                let ((core_metas, core_wm), (attr_metas, attr_wm)) = self
                    .resolve_all_text_two_stage(
                        &core_terms,
                        &attr_terms,
                        Some(&core_wt),
                        Some(&attr_wt),
                        &mut stats,
                    )?;
                self.fetch_trigram_groups_and_words(
                    &[&core_metas, &attr_metas],
                    &[core_wm, attr_wm],
                    &[core_ov_empty, attr_ov_empty],
                    allow_word_shortcut,
                    true,
                    core_all_dense || attr_all_dense,
                    &mut stats,
                )?
            }
        };

        let overflow = self.overflow_rows_for_scope(scope);
        Ok((Some((non_overflow, overflow, Some(verified_words))), stats))
    }

    /// Same as `search_substring_rows`, also returning coalesced range-read telemetry.
    pub fn search_substring_rows_with_stats(
        &self,
        needle: &str,
        scope: FstQueryScope,
    ) -> Result<(Option<Vec<u32>>, RangeReadStats)> {
        let (part, stats) = self.search_substring_rows_partitioned(needle, scope)?;
        let merged = part.map(|(non_overflow, overflow)| {
            if overflow.is_empty() {
                non_overflow
            } else {
                union_sorted_u32(&non_overflow, &overflow)
            }
        });
        Ok((merged, stats))
    }

    /// Exact whole-word AND token intersection (`O(log V)` single-term lookup with zero substring
    /// false positives for tokenized queries / BM25 pre-filtering), always unioned with `overflow_rows`
    /// for 100% soundness.
    pub fn search_word_tokens(
        &self,
        words: &[&str],
        scope: FstQueryScope,
    ) -> Result<Vec<u32>> {
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let mut norm_words: Vec<Vec<u8>> = Vec::with_capacity(words.len());
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut impossible = false;
        for &w in words {
            let norm = w.to_lowercase();
            let nb = norm.into_bytes();
            if nb.len() < MIN_WORD_LEN || nb.len() > MAX_WORD_LEN {
                impossible = true;
                break;
            }
            if seen.insert(nb.clone()) {
                norm_words.push(nb);
            }
        }

        let mut stats = RangeReadStats::default();
        let non_overflow = if impossible || norm_words.is_empty() {
            Vec::new()
        } else if scope == FstQueryScope::AllText
            && (self.header.flags & TIX_FLAG_NO_ALL_WORD_NS) != 0
        {
            // Coalesce `NS_CORE_WORD` + `NS_ATTR_WORD` in ONE round and compute
            // `∩_i (core(w_i) ∪ attr(w_i))` — 100% identical to `NS_ALL_WORD` with zero duplicate storage!
            let k = norm_words.len();
            let mut combined_terms = Vec::with_capacity(k * 2);
            for w in &norm_words {
                let mut ck = Vec::with_capacity(1 + w.len());
                ck.push(NS_CORE_WORD);
                ck.extend_from_slice(w);
                combined_terms.push(ck);
            }
            for w in &norm_words {
                let mut ak = Vec::with_capacity(1 + w.len());
                ak.push(NS_ATTR_WORD);
                ak.extend_from_slice(w);
                combined_terms.push(ak);
            }
            let all_metas = self.lookup_dict_metas_backing(&combined_terms, &mut stats)?;
            let mut any_missing = false;
            let mut per_word_metas: Vec<(Option<DictTermMeta>, Option<DictTermMeta>)> =
                Vec::with_capacity(k);
            for i in 0..k {
                let cm = all_metas[i];
                let am = all_metas[k + i];
                if cm.is_none() && am.is_none() {
                    any_missing = true;
                    break;
                }
                per_word_metas.push((cm, am));
            }
            if any_missing {
                Vec::new()
            } else {
                // Sort rarest words first by combined `doc_freq`
                per_word_metas.sort_by_key(|(cm, am)| {
                    cm.map_or(0u64, |m| m.doc_freq as u64)
                        + am.map_or(0u64, |m| m.doc_freq as u64)
                });
                let zstd_post = (self.header.flags & TIX_FLAG_ZSTD_POSTINGS) != 0;
                let mut acc: Option<Vec<u32>> = None;
                for (cm, am) in per_word_metas {
                    let mut pair_metas = Vec::with_capacity(2);
                    if let Some(m) = cm {
                        pair_metas.push(m);
                    }
                    if let Some(m) = am {
                        pair_metas.push(m);
                    }
                    // Coalesce `NS_CORE_WORD` + `NS_ATTR_WORD` postings into ONE parallel round!
                    let bufs = self.fetch_raw_postings_batch(&pair_metas, &mut stats)?;
                    let mut word_rows: Vec<u32> = Vec::new();
                    for p_buf in &bufs {
                        let unwrapped = unwrap_posting_bytes(p_buf, zstd_post)?;
                        let rows = decode_for_postings(&unwrapped, self.header.row_count)?;
                        if word_rows.is_empty() {
                            word_rows = rows;
                        } else if !rows.is_empty() {
                            word_rows = union_sorted_u32(&word_rows, &rows);
                        }
                    }
                    acc = Some(match acc {
                        None => word_rows,
                        Some(prev) => intersect_sorted_u32(&prev, &word_rows),
                    });
                    if acc.as_ref().is_some_and(Vec::is_empty) {
                        break;
                    }
                }
                acc.unwrap_or_default()
            }
        } else {
            let ns = match scope {
                FstQueryScope::AllText => NS_ALL_WORD,
                FstQueryScope::CoreAndPayload => NS_CORE_WORD,
                FstQueryScope::AttributesOnly => NS_ATTR_WORD,
            };
            let terms: Vec<Vec<u8>> = norm_words
                .into_iter()
                .map(|w| {
                    let mut key = Vec::with_capacity(1 + w.len());
                    key.push(ns);
                    key.extend_from_slice(&w);
                    key
                })
                .collect();
            self.intersect_terms_raw(&terms, 0, &mut stats)?
        };
        let overflow = self.overflow_rows_for_scope(scope);
        Ok(if overflow.is_empty() {
            non_overflow
        } else {
            union_sorted_u32(&non_overflow, &overflow)
        })
    }
}

// ── Streaming Builder (`TidxBuilder`) ────────────────────────────────────────────────────────────

struct TidxBuilder {
    core_words: FxHashMap<Vec<u8>, Vec<u32>>,
    attr_words: FxHashMap<Vec<u8>, Vec<u32>>,
    core_trigrams: FxHashMap<u32, Vec<u32>>,
    attr_trigrams: FxHashMap<u32, Vec<u32>>,
    /// Online dense-trigram sets (`df > dense_tri_thresh`): immediately drop `Vec<u32>` postings
    /// the instant a trigram crosses the density threshold (cuts peak RAM ~20× on 131K–262K segments!).
    core_dense_set: FxHashSet<u32>,
    attr_dense_set: FxHashSet<u32>,
    dense_tri_thresh: usize,
    core_overflow: RoaringBitmap32,
    attr_overflow: RoaringBitmap32,
    word_scratch: Vec<u8>,
    folded_scratch: Vec<u8>,
    /// `true` once any text fed into this index holds a character whose uppercase mapping
    /// expands or crosses the ASCII boundary, or once an offloaded payload was skipped (a later
    /// `rebuild-fst` may index it). Feeds `SegmentZoneMap.has_upper_case_expansion` (TRA-81).
    upper_case_expansion: bool,
}

struct SpanBudgetState {
    bytes_scanned: usize,
    words_added: usize,
    trigrams_added: usize,
    overflowed: bool,
}

impl SpanBudgetState {
    #[inline]
    fn new() -> Self {
        Self {
            bytes_scanned: 0,
            words_added: 0,
            trigrams_added: 0,
            overflowed: false,
        }
    }
}

impl TidxBuilder {
    fn new(expected_spans: usize, total_segment_rows: usize) -> Self {
        let cap_hint = expected_spans.min(8_192);
        let dense_tri_thresh = if total_segment_rows >= 1024 {
            total_segment_rows / 32
        } else {
            usize::MAX
        };
        Self {
            core_words: FxHashMap::with_capacity_and_hasher(cap_hint, Default::default()),
            attr_words: FxHashMap::with_capacity_and_hasher(cap_hint / 4 + 16, Default::default()),
            core_trigrams: FxHashMap::with_capacity_and_hasher(cap_hint.max(256), Default::default()),
            attr_trigrams: FxHashMap::with_capacity_and_hasher(256, Default::default()),
            core_dense_set: FxHashSet::default(),
            attr_dense_set: FxHashSet::default(),
            dense_tri_thresh,
            core_overflow: RoaringBitmap32::new(),
            attr_overflow: RoaringBitmap32::new(),
            word_scratch: Vec::with_capacity(MAX_WORD_LEN),
            folded_scratch: Vec::with_capacity(256),
            upper_case_expansion: false,
        }
    }

    #[inline]
    fn note_upper_case_expansion(&mut self, text: &str) {
        if !self.upper_case_expansion
            && crate::storage::columnar_seg::str_has_upper_case_expansion(text)
        {
            self.upper_case_expansion = true;
        }
    }

    fn index_span(
        &mut self,
        row_idx: u32,
        s: &Span,
        merkle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    ) {
        // 1. Core & Payload namespace (`NS_CORE_WORD`, `NS_CORE_TRIGRAM`)
        let mut core_state = SpanBudgetState::new();

        let trace_hex = s.trace_id.to_hex();
        let span_hex = s.span_id.to_hex();
        let parent_hex = s.parent_span_id.map(|p| p.to_hex());

        for field in [
            trace_hex.as_str(),
            span_hex.as_str(),
            parent_hex.as_deref().unwrap_or(""),
            s.raw_trace_id().unwrap_or(""),
            s.raw_span_id().unwrap_or(""),
            s.raw_parent_span_id().unwrap_or(""),
            s.session_id.as_str(),
            s.conversation_id.as_str(),
            s.user_id.as_str(),
            s.agent_name.as_str(),
            s.agent_version.as_str(),
            s.generation_id.as_str(),
            s.rollout_group_id.as_str(),
            s.embodiment_id.as_str(),
            s.name.as_str(),
            s.operation_name.as_str(),
            s.kind.as_str(),
            s.provider.as_str(),
            s.model.as_str(),
            s.status.as_str(),
            s.status_message.as_str(),
            s.finish_reason.as_str(),
            s.tool_name.as_str(),
            s.mcp_method.as_str(),
            s.mcp_resource_uri.as_str(),
            s.experiment_id.as_str(),
            s.dataset_item_id.as_str(),
        ] {
            if core_state.overflowed {
                break;
            }
            if !field.is_empty() {
                self.feed_core_text(row_idx, field, &mut core_state);
            }
        }

        // Tags & SpanEvents
        for tag in &s.tags {
            if core_state.overflowed {
                break;
            }
            if !tag.is_empty() {
                self.feed_core_text(row_idx, tag, &mut core_state);
            }
        }
        for ev in &s.events {
            if core_state.overflowed {
                break;
            }
            if !ev.name.is_empty() {
                self.feed_core_text(row_idx, &ev.name, &mut core_state);
            }
            for (k, v) in &ev.attributes {
                if core_state.overflowed {
                    break;
                }
                self.feed_core_text(row_idx, k, &mut core_state);
                self.feed_json_into_core(row_idx, v, &mut core_state);
            }
        }

        // Heavy payload fields (inline OR Merkle-DAG offloaded — O(1) length check skips decompressing
        // >256 KiB overflow blobs while still allowing smaller sibling fields to be indexed for Pass-0!).
        let mut any_core_skipped = false;
        if !core_state.overflowed {
            if !s.output_text.is_empty() {
                self.feed_core_text(row_idx, &s.output_text, &mut core_state);
            } else if let Some(h) = s.output_blob_ref {
                let rem = DEFAULT_MAX_TEXT_BYTES_PER_SPAN.saturating_sub(core_state.bytes_scanned);
                if let Some(m) = merkle
                    && matches!(m.blob_raw_len(h), Ok(Some(rl)) if (rl as usize) <= rem)
                    && let Ok(b) = m.read_blob(h)
                {
                    let txt = String::from_utf8_lossy(&b);
                    self.feed_core_text(row_idx, &txt, &mut core_state);
                } else {
                    any_core_skipped = true;
                }
            }
        }

        if !core_state.overflowed {
            if !s.tool_args.is_empty() {
                self.feed_core_text(row_idx, &s.tool_args, &mut core_state);
            } else if let Some(h) = s.tool_args_ref {
                let rem = DEFAULT_MAX_TEXT_BYTES_PER_SPAN.saturating_sub(core_state.bytes_scanned);
                if let Some(m) = merkle
                    && matches!(m.blob_raw_len(h), Ok(Some(rl)) if (rl as usize) <= rem)
                    && let Ok(b) = m.read_blob(h)
                {
                    let txt = String::from_utf8_lossy(&b);
                    self.feed_core_text(row_idx, &txt, &mut core_state);
                } else {
                    any_core_skipped = true;
                }
            }
        }

        if !core_state.overflowed {
            if !s.tool_result.is_empty() {
                self.feed_core_text(row_idx, &s.tool_result, &mut core_state);
            } else if let Some(h) = s.tool_result_ref {
                let rem = DEFAULT_MAX_TEXT_BYTES_PER_SPAN.saturating_sub(core_state.bytes_scanned);
                if let Some(m) = merkle
                    && matches!(m.blob_raw_len(h), Ok(Some(rl)) if (rl as usize) <= rem)
                    && let Ok(b) = m.read_blob(h)
                {
                    let txt = String::from_utf8_lossy(&b);
                    self.feed_core_text(row_idx, &txt, &mut core_state);
                } else {
                    any_core_skipped = true;
                }
            }
        }

        if !core_state.overflowed {
            if !s.input_messages.is_empty() {
                for msg in &s.input_messages {
                    if core_state.overflowed {
                        break;
                    }
                    self.feed_chat_message(row_idx, msg, &mut core_state);
                }
            } else if let Some(h) = s.context_dag_head {
                let rem = DEFAULT_MAX_TEXT_BYTES_PER_SPAN.saturating_sub(core_state.bytes_scanned);
                if let Some(m) = merkle
                    && let Ok(Some(msgs)) = m.reconstruct_messages_bounded(h, rem)
                {
                    for msg in &msgs {
                        if core_state.overflowed {
                            break;
                        }
                        self.feed_chat_message(row_idx, msg, &mut core_state);
                    }
                } else {
                    any_core_skipped = true;
                }
            }
        }

        if core_state.overflowed || any_core_skipped {
            self.core_overflow.insert(row_idx);
        }
        if any_core_skipped {
            self.upper_case_expansion = true;
        }

        // 2. Attributes namespace (`NS_ATTR_WORD`, `NS_ATTR_TRIGRAM`)
        //    Index inline small attributes FIRST, then offloaded non-`attributes_extra` payloads
        //    (e.g. `input`, `output`), then `attributes_extra` LAST. Never `break` on one huge
        //    offloaded blob (mark `overflowed = true` for soundness and keep indexing smaller
        //    sibling attributes so Pass-0 exact-word lookups still succeed!).
        if !s.attributes.is_empty() {
            let mut attr_state = SpanBudgetState::new();
            let mut deferred_cdc: Vec<(&str, &str)> = Vec::new();
            let mut deferred_extra: Vec<(&str, &str)> = Vec::new();
            for (k, v) in &s.attributes {
                if k.starts_with("__trajectdb_raw_")
                    || (crate::model::ids::is_internal_raw_id_attr(k)
                        && k != crate::model::ids::ATTR_WAN_TENANT_PROVENANCE)
                {
                    continue;
                }
                if k == "input"
                    && s.input_messages.len() == 1
                    && v.as_str() == Some(s.input_messages[0].content.as_str())
                {
                    continue;
                }
                if !k.is_empty() {
                    self.feed_attr_text(row_idx, k, &mut attr_state);
                }
                if let JsonValue::String(st) = v
                    && let Some(hex) = st
                        .strip_prefix(crate::engine::ATTR_CDC_STR_PREFIX)
                        .or_else(|| st.strip_prefix(crate::engine::ATTR_CDC_JSON_PREFIX))
                {
                    if k.eq_ignore_ascii_case("attributes_extra") {
                        deferred_extra.push((k.as_str(), hex));
                    } else {
                        deferred_cdc.push((k.as_str(), hex));
                    }
                } else {
                    self.feed_json_into_attr(row_idx, v, &mut attr_state);
                }
            }
            let mut any_skipped_blob = false;
            for (_, hex) in deferred_cdc.into_iter().chain(deferred_extra) {
                let rem = DEFAULT_MAX_TEXT_BYTES_PER_SPAN.saturating_sub(attr_state.bytes_scanned);
                if rem == 0
                    || attr_state.trigrams_added >= DEFAULT_MAX_TRIGRAMS_PER_SPAN
                    || attr_state.words_added >= DEFAULT_MAX_WORDS_PER_SPAN
                {
                    any_skipped_blob = true;
                    break;
                }
                if let Some(m) = merkle
                    && let Ok(h) = crate::model::ids::Hash256::from_hex(hex)
                    && !m.fastcdc_large_manifest_exceeds(&h, rem)
                    && matches!(m.fastcdc_blob_raw_len(&h), Ok(Some(rl)) if rl <= rem as u64)
                    && let Ok(Some(bytes)) = m.get_blob_fastcdc(&h, rem)
                {
                    let prev_ov = attr_state.overflowed;
                    attr_state.overflowed = false;
                    let txt = String::from_utf8_lossy(&bytes);
                    self.feed_attr_text(row_idx, &txt, &mut attr_state);
                    attr_state.overflowed |= prev_ov;
                } else {
                    any_skipped_blob = true;
                }
            }
            if attr_state.overflowed || any_skipped_blob {
                self.attr_overflow.insert(row_idx);
            }
            if any_skipped_blob {
                self.upper_case_expansion = true;
            }
        }
    }

    fn feed_chat_message(
        &mut self,
        row_idx: u32,
        msg: &crate::model::span::ChatMessage,
        state: &mut SpanBudgetState,
    ) {
        if !msg.role.is_empty() {
            self.feed_core_text(row_idx, &msg.role, state);
        }
        if !state.overflowed && !msg.content.is_empty() {
            self.feed_core_text(row_idx, &msg.content, state);
        }
        if !state.overflowed
            && let Some(ref name) = msg.name
            && !name.is_empty()
        {
            self.feed_core_text(row_idx, name, state);
        }
        if !state.overflowed
            && let Some(ref tcid) = msg.tool_call_id
            && !tcid.is_empty()
        {
            self.feed_core_text(row_idx, tcid, state);
        }
        for tc in &msg.tool_calls {
            if state.overflowed {
                break;
            }
            if !tc.id.is_empty() {
                self.feed_core_text(row_idx, &tc.id, state);
            }
            if !state.overflowed && !tc.name.is_empty() {
                self.feed_core_text(row_idx, &tc.name, state);
            }
            if !state.overflowed && !tc.arguments.is_empty() {
                self.feed_core_text(row_idx, &tc.arguments, state);
            }
        }
    }

    fn feed_json_into_core(
        &mut self,
        row_idx: u32,
        v: &JsonValue,
        state: &mut SpanBudgetState,
    ) {
        if state.overflowed {
            return;
        }
        match v {
            JsonValue::Null => {}
            JsonValue::String(s) => {
                if !s.is_empty() {
                    self.feed_core_text(row_idx, s, state);
                }
            }
            JsonValue::Int(i) => {
                let s = i.to_string();
                self.feed_core_text(row_idx, &s, state);
            }
            JsonValue::UInt(u) => {
                let s = u.to_string();
                self.feed_core_text(row_idx, &s, state);
            }
            JsonValue::Float(f) => {
                let s = crate::codec::json::format_f64_shortest(*f);
                self.feed_core_text(row_idx, &s, state);
            }
            JsonValue::Bool(b) => {
                self.feed_core_text(row_idx, if *b { "true" } else { "false" }, state);
            }
            JsonValue::Array(arr) => {
                for x in arr {
                    if state.overflowed {
                        break;
                    }
                    self.feed_json_into_core(row_idx, x, state);
                }
            }
            JsonValue::Object(map) => {
                for (k, val) in map {
                    if state.overflowed {
                        break;
                    }
                    if !k.is_empty() {
                        self.feed_core_text(row_idx, k, state);
                    }
                    self.feed_json_into_core(row_idx, val, state);
                }
            }
        }
    }

    fn feed_json_into_attr(
        &mut self,
        row_idx: u32,
        v: &JsonValue,
        state: &mut SpanBudgetState,
    ) {
        if state.overflowed {
            return;
        }
        match v {
            JsonValue::Null => {}
            JsonValue::String(s) => {
                if !s.is_empty() {
                    self.feed_attr_text(row_idx, s, state);
                }
            }
            JsonValue::Int(i) => {
                let s = i.to_string();
                self.feed_attr_text(row_idx, &s, state);
            }
            JsonValue::UInt(u) => {
                let s = u.to_string();
                self.feed_attr_text(row_idx, &s, state);
            }
            JsonValue::Float(f) => {
                let s = crate::codec::json::format_f64_shortest(*f);
                self.feed_attr_text(row_idx, &s, state);
            }
            JsonValue::Bool(b) => {
                self.feed_attr_text(row_idx, if *b { "true" } else { "false" }, state);
            }
            JsonValue::Array(arr) => {
                for x in arr {
                    if state.overflowed {
                        break;
                    }
                    self.feed_json_into_attr(row_idx, x, state);
                }
            }
            JsonValue::Object(map) => {
                for (k, val) in map {
                    if state.overflowed {
                        break;
                    }
                    if !k.is_empty() {
                        self.feed_attr_text(row_idx, k, state);
                    }
                    self.feed_json_into_attr(row_idx, val, state);
                }
            }
        }
    }

    #[inline]
    fn feed_core_text(&mut self, row_idx: u32, text: &str, state: &mut SpanBudgetState) {
        self.note_upper_case_expansion(text);
        feed_text_into_maps(
            row_idx,
            text,
            state,
            &mut self.core_words,
            &mut self.core_trigrams,
            &mut self.core_dense_set,
            self.dense_tri_thresh,
            &mut self.word_scratch,
            &mut self.folded_scratch,
        );
    }

    #[inline]
    fn feed_attr_text(&mut self, row_idx: u32, text: &str, state: &mut SpanBudgetState) {
        self.note_upper_case_expansion(text);
        feed_text_into_maps(
            row_idx,
            text,
            state,
            &mut self.attr_words,
            &mut self.attr_trigrams,
            &mut self.attr_dense_set,
            self.dense_tri_thresh,
            &mut self.word_scratch,
            &mut self.folded_scratch,
        );
    }

    fn merge_from(&mut self, other: TidxBuilder) {
        self.upper_case_expansion |= other.upper_case_expansion;
        for (k, mut v) in other.core_words {
            self.core_words.entry(k).or_default().append(&mut v);
        }
        for (k, mut v) in other.attr_words {
            self.attr_words.entry(k).or_default().append(&mut v);
        }
        for tri in other.core_dense_set {
            self.core_trigrams.remove(&tri);
            self.core_dense_set.insert(tri);
        }
        for tri in other.attr_dense_set {
            self.attr_trigrams.remove(&tri);
            self.attr_dense_set.insert(tri);
        }
        let dthresh = self.dense_tri_thresh;
        for (k, mut v) in other.core_trigrams {
            if self.core_dense_set.contains(&k) {
                continue;
            }
            let entry = self.core_trigrams.entry(k).or_default();
            entry.append(&mut v);
            if entry.len() > dthresh {
                self.core_trigrams.remove(&k);
                self.core_dense_set.insert(k);
            }
        }
        for (k, mut v) in other.attr_trigrams {
            if self.attr_dense_set.contains(&k) {
                continue;
            }
            let entry = self.attr_trigrams.entry(k).or_default();
            entry.append(&mut v);
            if entry.len() > dthresh {
                self.attr_trigrams.remove(&k);
                self.attr_dense_set.insert(k);
            }
        }
        for r in other.core_overflow.iter() {
            self.core_overflow.insert(r);
        }
        for r in other.attr_overflow.iter() {
            self.attr_overflow.insert(r);
        }
    }

    fn finish(mut self, seg_id: u64, row_count: u32) -> Result<Vec<u8>> {
        // Sort each namespace independently & guarantee every posting list is strictly sorted & deduped!
        let normalize_postings = |rows: &mut Vec<u32>| {
            if !rows.is_sorted() {
                rows.sort_unstable();
            }
            rows.dedup();
        };
        let mut core_words: Vec<(Vec<u8>, Vec<u32>)> = self.core_words.into_iter().collect();
        core_words.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for (_, rows) in &mut core_words {
            normalize_postings(rows);
        }

        let mut attr_words: Vec<(Vec<u8>, Vec<u32>)> = self.attr_words.into_iter().collect();
        attr_words.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for (_, rows) in &mut attr_words {
            normalize_postings(rows);
        }

        let mut core_tris: Vec<(u32, Vec<u32>)> = self.core_trigrams.into_iter().collect();
        core_tris.sort_unstable_by_key(|&(k, _)| k);
        for (_, rows) in &mut core_tris {
            normalize_postings(rows);
        }

        let mut attr_tris: Vec<(u32, Vec<u32>)> = self.attr_trigrams.into_iter().collect();
        attr_tris.sort_unstable_by_key(|&(k, _)| k);
        for (_, rows) in &mut attr_tris {
            normalize_postings(rows);
        }

        let mut dict_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
        let mut postings_buf: Vec<u8> = Vec::with_capacity(128 * 1024);
        let mut anchors: Vec<DictBlockAnchor> = Vec::new();
        let mut cur_block: Vec<(Vec<u8>, DictTermMeta)> = Vec::with_capacity(DICT_BLOCK_TERMS);
        let mut term_count: u64 = 0;

        let mut zstd_comp = zstd::bulk::Compressor::new(3).ok();
        let flush_block = |cur_block: &mut Vec<(Vec<u8>, DictTermMeta)>,
                           dict_buf: &mut Vec<u8>,
                           anchors: &mut Vec<DictBlockAnchor>,
                           zstd_comp: &mut Option<zstd::bulk::Compressor<'_>>| {
            if cur_block.is_empty() {
                return;
            }
            let first_term = cur_block[0].0.clone();
            let block_rel_offset = dict_buf.len() as u64;
            let encoded = encode_dict_block(cur_block, true, zstd_comp);
            let block_len = encoded.len() as u32;
            dict_buf.extend_from_slice(&encoded);
            anchors.push(DictBlockAnchor {
                first_term,
                block_offset: (TIX_HEADER_BYTES as u64) + block_rel_offset,
                block_len,
            });
            cur_block.clear();
        };

        let mut post_tmp: Vec<u8> = Vec::with_capacity(4096);
        let mut emit_term = |term_key: Vec<u8>, rows: &[u32]| {
            if rows.is_empty() {
                return;
            }
            let posting_rel_offset = postings_buf.len() as u64;
            encode_for_postings_framed(rows, &mut post_tmp, &mut postings_buf, &mut zstd_comp);
            let posting_byte_len = (postings_buf.len() as u64) - posting_rel_offset;
            cur_block.push((
                term_key,
                DictTermMeta {
                    doc_freq: rows.len() as u32,
                    posting_rel_offset,
                    posting_byte_len,
                },
            ));
            term_count += 1;
            if cur_block.len() == DICT_BLOCK_TERMS {
                flush_block(&mut cur_block, &mut dict_buf, &mut anchors, &mut zstd_comp);
            }
        };

        // 0x01: Core & Payload Word Tokens (`NS_ALL_WORD` omitted via `TIX_FLAG_NO_ALL_WORD_NS`!)
        for (w, rows) in core_words {
            let mut key = Vec::with_capacity(1 + w.len());
            key.push(NS_CORE_WORD);
            key.extend_from_slice(&w);
            emit_term(key, &rows);
        }

        // 0x02: Attribute Word Tokens
        for (w, rows) in attr_words {
            let mut key = Vec::with_capacity(1 + w.len());
            key.push(NS_ATTR_WORD);
            key.extend_from_slice(&w);
            emit_term(key, &rows);
        }

        // 0x03: Core & Payload 3-Grams (omit dense >3.125% trigrams into compact footer list!)
        let dense_tri_thresh = if row_count >= 1024 {
            (row_count as usize) / 32
        } else {
            usize::MAX
        };
        let mut core_dense_trigrams: Vec<u32> = self.core_dense_set.into_iter().collect();
        for (tri, rows) in core_tris {
            if rows.len() > dense_tri_thresh {
                core_dense_trigrams.push(tri);
                continue;
            }
            let key = vec![
                NS_CORE_TRIGRAM,
                ((tri >> 16) & 0xFF) as u8,
                ((tri >> 8) & 0xFF) as u8,
                (tri & 0xFF) as u8,
            ];
            emit_term(key, &rows);
        }
        core_dense_trigrams.sort_unstable();
        core_dense_trigrams.dedup();

        // 0x04: Attribute 3-Grams (omit dense >3.125% trigrams into compact footer list!)
        let mut attr_dense_trigrams: Vec<u32> = self.attr_dense_set.into_iter().collect();
        for (tri, rows) in attr_tris {
            if rows.len() > dense_tri_thresh {
                attr_dense_trigrams.push(tri);
                continue;
            }
            let key = vec![
                NS_ATTR_TRIGRAM,
                ((tri >> 16) & 0xFF) as u8,
                ((tri >> 8) & 0xFF) as u8,
                (tri & 0xFF) as u8,
            ];
            emit_term(key, &rows);
        }
        attr_dense_trigrams.sort_unstable();
        attr_dense_trigrams.dedup();

        flush_block(&mut cur_block, &mut dict_buf, &mut anchors, &mut zstd_comp);

        // Optimize overflow Roaring bitmaps before serializing into footer.
        self.core_overflow.run_optimize();
        self.attr_overflow.run_optimize();

        let core_ov_bytes = DeletionVector {
            seg_id,
            revision: 0,
            bitmap: self.core_overflow,
        }
        .encode();
        let attr_ov_bytes = DeletionVector {
            seg_id,
            revision: 0,
            bitmap: self.attr_overflow,
        }
        .encode();

        // Assemble footer body (anchors + overflow bitmaps) + 4B footer_crc32c
        let mut footer_body = Vec::with_capacity(
            12 + anchors.len() * 24 + core_ov_bytes.len() + attr_ov_bytes.len(),
        );
        footer_body.extend_from_slice(&(anchors.len() as u32).to_le_bytes());
        for a in &anchors {
            footer_body.extend_from_slice(&(a.first_term.len() as u16).to_le_bytes());
            footer_body.extend_from_slice(&a.first_term);
            footer_body.extend_from_slice(&a.block_offset.to_le_bytes());
            footer_body.extend_from_slice(&a.block_len.to_le_bytes());
        }
        footer_body.extend_from_slice(&(core_ov_bytes.len() as u32).to_le_bytes());
        footer_body.extend_from_slice(&core_ov_bytes);
        footer_body.extend_from_slice(&(attr_ov_bytes.len() as u32).to_le_bytes());
        footer_body.extend_from_slice(&attr_ov_bytes);
        encode_dense_trigrams_footer(&core_dense_trigrams, &mut footer_body);
        encode_dense_trigrams_footer(&attr_dense_trigrams, &mut footer_body);

        let dict_offset = TIX_HEADER_BYTES as u64;
        let dict_len = dict_buf.len() as u64;
        let postings_offset = dict_offset + dict_len;
        let postings_len = postings_buf.len() as u64;
        let footer_offset = postings_offset + postings_len;
        let footer_len = (footer_body.len() + 4) as u64;

        let header = TidxHeader {
            version: TIX_VERSION,
            seg_id,
            row_count,
            flags: TIX_FLAG_ZSTD_DICT_BLOCKS
                | TIX_FLAG_NO_ALL_WORD_NS
                | TIX_FLAG_ZSTD_POSTINGS
                | TIX_FLAG_DENSE_TRIGRAMS,
            term_count,
            dict_offset,
            dict_len,
            postings_offset,
            postings_len,
            footer_offset,
            footer_len,
        };
        let head_bytes = header.encode();
        // `footer_crc32c` covers `header || footer_body` so O(1) header+footer open detects ANY tamper!
        let footer_crc = crc32c_append(crc32c(&head_bytes), &footer_body);

        let total_len = (footer_offset + footer_len + TIX_TRAILER_BYTES as u64) as usize;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&head_bytes);
        out.extend_from_slice(&dict_buf);
        out.extend_from_slice(&postings_buf);
        out.extend_from_slice(&footer_body);
        out.extend_from_slice(&footer_crc.to_le_bytes());
        let file_crc = crc32c(&out);
        out.extend_from_slice(&file_crc.to_le_bytes());
        out.extend_from_slice(TIX_MAGIC);

        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }
}

// ── Text Tokenization & Trigram Extraction Helpers ───────────────────────────────────────────────

#[inline]
fn push_posting_dedup_online(
    map: &mut FxHashMap<u32, Vec<u32>>,
    dense_set: &mut FxHashSet<u32>,
    dense_thresh: usize,
    key: u32,
    row_idx: u32,
) -> bool {
    if dense_set.contains(&key) {
        return false;
    }
    let vec = map.entry(key).or_default();
    if vec.last().copied() != Some(row_idx) {
        vec.push(row_idx);
        if vec.len() > dense_thresh {
            map.remove(&key);
            dense_set.insert(key);
        }
        true
    } else {
        false
    }
}

#[inline]
fn push_word_dedup(map: &mut FxHashMap<Vec<u8>, Vec<u32>>, word: &[u8], row_idx: u32) -> bool {
    if let Some(vec) = map.get_mut(word) {
        if vec.last().copied() != Some(row_idx) {
            vec.push(row_idx);
            true
        } else {
            false
        }
    } else {
        map.insert(word.to_vec(), vec![row_idx]);
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn feed_text_into_maps(
    row_idx: u32,
    text: &str,
    state: &mut SpanBudgetState,
    words_map: &mut FxHashMap<Vec<u8>, Vec<u32>>,
    tris_map: &mut FxHashMap<u32, Vec<u32>>,
    dense_set: &mut FxHashSet<u32>,
    dense_thresh: usize,
    word_scratch: &mut Vec<u8>,
    folded_scratch: &mut Vec<u8>,
) {
    if state.overflowed || text.is_empty() {
        return;
    }
    let mut overflow_after_prefix = false;
    let text: &str = if state.bytes_scanned.saturating_add(text.len()) > DEFAULT_MAX_TEXT_BYTES_PER_SPAN {
        overflow_after_prefix = true;
        let rem = DEFAULT_MAX_TEXT_BYTES_PER_SPAN.saturating_sub(state.bytes_scanned);
        if rem < 32 {
            state.overflowed = true;
            return;
        }
        // Index the leading UTF-8-aligned, word-boundary-trimmed prefix so Pass-0 exact word
        // lookups still hit early tokens in oversized fields while `overflowed = true` guarantees
        // 100% mathematical soundness (0 false negatives for tail tokens!).
        let mut end = rem.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let bytes = text.as_bytes();
        if end < text.len()
            && end > 0
            && (bytes[end - 1].is_ascii_alphanumeric() || bytes[end - 1] == b'_')
            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
        {
            while end > 0 && (bytes[end - 1].is_ascii_alphanumeric() || bytes[end - 1] == b'_') {
                end -= 1;
            }
        }
        if end == 0 {
            state.overflowed = true;
            return;
        }
        &text[..end]
    } else {
        text
    };
    state.bytes_scanned += text.len();

    word_scratch.clear();
    let mut hit_token_budget = false;
    if text.is_ascii() {
        let bytes = text.as_bytes();
        // 1. ASCII fast-path case-folded word token extraction FIRST (alphanumeric + `_`, 2..=64)
        //    so even if a high-entropy span exceeds `DEFAULT_MAX_TRIGRAMS_PER_SPAN`, its words
        //    STILL populate `NS_*_WORD` for zero-Merkle Pass-0 whole-word proofs!
        let emit_word_and_parts = |w: &[u8],
                                   words_map: &mut FxHashMap<Vec<u8>, Vec<u32>>,
                                   state: &mut SpanBudgetState|
         -> bool {
            if w.len() >= MIN_WORD_LEN && push_word_dedup(words_map, w, row_idx) {
                state.words_added += 1;
                if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                    return false;
                }
            }
            if w.contains(&b'_') {
                for part in w.split(|&c| c == b'_') {
                    if part.len() >= MIN_WORD_LEN
                        && part.len() < w.len()
                        && push_word_dedup(words_map, part, row_idx)
                    {
                        state.words_added += 1;
                        if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                            return false;
                        }
                    }
                }
            }
            true
        };
        let mut too_long = false;
        let mut words_full = state.words_added > DEFAULT_MAX_WORDS_PER_SPAN;
        if !words_full {
            for &b in bytes {
                if b.is_ascii_alphanumeric() || b == b'_' {
                    if word_scratch.len() < MAX_WORD_LEN {
                        word_scratch.push(b.to_ascii_lowercase());
                    } else {
                        too_long = true;
                    }
                } else {
                    if !too_long && !emit_word_and_parts(word_scratch, words_map, state) {
                        words_full = true;
                        break;
                    }
                    word_scratch.clear();
                    too_long = false;
                }
            }
            if !words_full && !too_long && !emit_word_and_parts(word_scratch, words_map, state) {
                words_full = true;
            }
        }
        if words_full {
            hit_token_budget = true;
        }

        // 2. ASCII fast-path 3-gram extraction (independent of word budget!).
        if bytes.len() >= 3 && state.trigrams_added <= DEFAULT_MAX_TRIGRAMS_PER_SPAN {
            for w in bytes.windows(3) {
                let c0 = w[0].to_ascii_lowercase() as u32;
                let c1 = w[1].to_ascii_lowercase() as u32;
                let c2 = w[2].to_ascii_lowercase() as u32;
                let packed = (c0 << 16) | (c1 << 8) | c2;
                if push_posting_dedup_online(tris_map, dense_set, dense_thresh, packed, row_idx) {
                    state.trigrams_added += 1;
                    if state.trigrams_added > DEFAULT_MAX_TRIGRAMS_PER_SPAN {
                        hit_token_budget = true;
                        break;
                    }
                }
            }
        }
    } else {
        // Non-ASCII path: fold consistently with Rust `char::to_lowercase()` (matching `executor.rs`
        // `str::to_lowercase()`!) so non-ASCII characters that lowercase to ASCII (e.g. Kelvin sign
        // '\u{212A}' -> 'k', Turkish dotted 'İ' -> "i\u{0307}") index their exact ASCII 3-grams!
        folded_scratch.clear();
        let mut enc = [0u8; 4];
        for c in text.chars() {
            if c.is_ascii() {
                folded_scratch.push((c as u8).to_ascii_lowercase());
            } else {
                for lc in c.to_lowercase() {
                    let s = lc.encode_utf8(&mut enc);
                    folded_scratch.extend_from_slice(s.as_bytes());
                }
            }
        }

        // 1. Unicode case-folded word token extraction FIRST (independent of trigram budget!).
        let emit_word_and_parts = |w: &[u8],
                                   words_map: &mut FxHashMap<Vec<u8>, Vec<u32>>,
                                   state: &mut SpanBudgetState|
         -> bool {
            if w.len() >= MIN_WORD_LEN && push_word_dedup(words_map, w, row_idx) {
                state.words_added += 1;
                if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                    return false;
                }
            }
            if w.contains(&b'_') {
                for part in w.split(|&c| c == b'_') {
                    if part.len() >= MIN_WORD_LEN
                        && part.len() < w.len()
                        && push_word_dedup(words_map, part, row_idx)
                    {
                        state.words_added += 1;
                        if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                            return false;
                        }
                    }
                }
            }
            true
        };
        let mut too_long = false;
        let mut words_full = state.words_added > DEFAULT_MAX_WORDS_PER_SPAN;
        if !words_full {
            for c in text.chars() {
                if c.is_alphanumeric() || c == '_' {
                    if c.is_ascii() {
                        if word_scratch.len() < MAX_WORD_LEN {
                            word_scratch.push((c as u8).to_ascii_lowercase());
                        } else {
                            too_long = true;
                        }
                    } else {
                        for lc in c.to_lowercase() {
                            let s = lc.encode_utf8(&mut enc);
                            if word_scratch.len() + s.len() <= MAX_WORD_LEN {
                                word_scratch.extend_from_slice(s.as_bytes());
                            } else {
                                too_long = true;
                            }
                        }
                    }
                } else {
                    if !too_long && !emit_word_and_parts(word_scratch, words_map, state) {
                        words_full = true;
                        break;
                    }
                    word_scratch.clear();
                    too_long = false;
                }
            }
            if !words_full && !too_long && !emit_word_and_parts(word_scratch, words_map, state) {
                words_full = true;
            }
        }
        if words_full {
            hit_token_budget = true;
        }

        // 2. ASCII 3-gram extraction over Unicode case-folded UTF-8 bytes
        if folded_scratch.len() >= 3 && state.trigrams_added <= DEFAULT_MAX_TRIGRAMS_PER_SPAN {
            for w in folded_scratch.windows(3) {
                let (b0, b1, b2) = (w[0], w[1], w[2]);
                if (b0 | b1 | b2) < 0x80 {
                    let packed = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
                    if push_posting_dedup_online(tris_map, dense_set, dense_thresh, packed, row_idx)
                    {
                        state.trigrams_added += 1;
                        if state.trigrams_added > DEFAULT_MAX_TRIGRAMS_PER_SPAN {
                            hit_token_budget = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    if overflow_after_prefix || hit_token_budget {
        state.overflowed = true;
    }
}

/// Extract deduplicated lowercased ASCII 3-grams from `needle` (caller guarantees ASCII & len >= 3).
fn extract_unique_ascii_trigrams(needle: &str) -> Vec<[u8; 3]> {
    let b = needle.as_bytes();
    if b.len() < 3 {
        return Vec::new();
    }
    let mut tris: Vec<[u8; 3]> = b
        .windows(3)
        .map(|w| {
            [
                w[0].to_ascii_lowercase(),
                w[1].to_ascii_lowercase(),
                w[2].to_ascii_lowercase(),
            ]
        })
        .collect();
    tris.sort_unstable();
    tris.dedup();
    tris
}

// ── Footer Parsing, CRC Streaming, Atomic Persistence & Set Algebra ──────────────────────────────

fn encode_dense_trigrams_footer(tris: &[u32], out: &mut Vec<u8>) {
    if tris.is_empty() {
        out.extend_from_slice(&0u32.to_le_bytes());
        return;
    }
    let mut raw = Vec::with_capacity(tris.len() * 3);
    for &t in tris {
        raw.push(((t >> 16) & 0xFF) as u8);
        raw.push(((t >> 8) & 0xFF) as u8);
        raw.push((t & 0xFF) as u8);
    }
    if let Ok(z) = zstd::bulk::compress(&raw, 3)
        && 5 + z.len() < 1 + raw.len()
    {
        let payload_len = (5 + z.len()) as u32;
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.push(1);
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&z);
        return;
    }
    let payload_len = (1 + raw.len()) as u32;
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.push(0);
    out.extend_from_slice(&raw);
}

fn decode_dense_trigrams_footer(buf: &[u8], pos: &mut usize) -> Result<Vec<u32>> {
    let end_u32 = pos
        .checked_add(4)
        .ok_or_else(|| DbError::Corruption("TIX2 dense trigram len overflow".into()))?;
    if end_u32 > buf.len() {
        return Err(DbError::Corruption("TIX2 truncated dense trigram len".into()));
    }
    let blen = u32::from_le_bytes(buf[*pos..end_u32].try_into().unwrap()) as usize;
    *pos = end_u32;
    if blen == 0 {
        return Ok(Vec::new());
    }
    let body_end = pos
        .checked_add(blen)
        .ok_or_else(|| DbError::Corruption("TIX2 dense trigram body overflow".into()))?;
    if body_end > buf.len() {
        return Err(DbError::Corruption("TIX2 truncated dense trigram body".into()));
    }
    let body = &buf[*pos..body_end];
    *pos = body_end;
    let raw: std::borrow::Cow<'_, [u8]> = match body[0] {
        0 => std::borrow::Cow::Borrowed(&body[1..]),
        1 => {
            if body.len() < 5 {
                return Err(DbError::Corruption("TIX2 truncated dense trigram zstd header".into()));
            }
            let expected = u32::from_le_bytes(body[1..5].try_into().unwrap()) as usize;
            if expected as u64 > MAX_FOOTER_BYTES || !expected.is_multiple_of(3) {
                return Err(DbError::Corruption("TIX2 invalid dense trigram decompressed len".into()));
            }
            let dec = crate::codec::compress::zstd_decompress_bounded(&body[5..], expected)
                .map_err(|e| {
                    DbError::Corruption(format!("TIX2 dense trigram zstd failed: {e}"))
                })?;
            if dec.len() != expected {
                return Err(DbError::Corruption("TIX2 dense trigram size mismatch".into()));
            }
            std::borrow::Cow::Owned(dec)
        }
        other => {
            return Err(DbError::Corruption(format!(
                "TIX2 invalid dense trigram tag {other}"
            )));
        }
    };
    if !raw.len().is_multiple_of(3) {
        return Err(DbError::Corruption("TIX2 dense trigram byte len not multiple of 3".into()));
    }
    let mut out = Vec::with_capacity(raw.len() / 3);
    let (chunks, _) = raw.as_chunks::<3>();
    for ch in chunks {
        out.push(((ch[0] as u32) << 16) | ((ch[1] as u32) << 8) | (ch[2] as u32));
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn parse_footer_and_trailer(
    head: &[u8],
    header: &TidxHeader,
    foot_and_tail: &[u8],
) -> Result<(
    Vec<DictBlockAnchor>,
    RoaringBitmap32,
    RoaringBitmap32,
    Vec<u32>,
    Vec<u32>,
)> {
    let foot_len = header.footer_len as usize;
    if foot_and_tail.len() != foot_len + TIX_TRAILER_BYTES {
        return Err(DbError::Corruption("TIX1 footer+trailer length mismatch".into()));
    }
    let trailer = &foot_and_tail[foot_len..];
    if &trailer[4..8] != header.expected_magic() {
        return Err(DbError::Corruption("invalid TIX1/TIX2 trailing magic".into()));
    }

    let foot_body = &foot_and_tail[..foot_len - 4];
    let stored_foot_crc =
        u32::from_le_bytes(foot_and_tail[foot_len - 4..foot_len].try_into().unwrap());
    let computed_foot_crc = crc32c_append(crc32c(head), foot_body);
    if stored_foot_crc != computed_foot_crc {
        return Err(DbError::Corruption(format!(
            "TIX1 footer CRC32C mismatch (stored={stored_foot_crc:#010x}, computed={computed_foot_crc:#010x})"
        )));
    }

    let mut pos = 0usize;
    if foot_body.len() < 4 {
        return Err(DbError::Corruption("TIX1 truncated anchor count".into()));
    }
    let block_count = u32::from_le_bytes(foot_body[0..4].try_into().unwrap());
    pos += 4;
    if block_count > MAX_DICT_BLOCKS {
        return Err(DbError::Corruption(format!(
            "TIX1 anchor block_count {block_count} exceeds safety cap {MAX_DICT_BLOCKS}"
        )));
    }
    // Zip-bomb guard: each anchor entry occupies at least 15 bytes (`2 + >=1 + 8 + 4`).
    let min_anchor_bytes = (block_count as usize)
        .checked_mul(15)
        .and_then(|v| pos.checked_add(v))
        .ok_or_else(|| DbError::Corruption("TIX1 anchor table size overflow".into()))?;
    if min_anchor_bytes > foot_body.len() {
        return Err(DbError::Corruption(
            "TIX1 truncated anchor table (possible zip-bomb header)".into(),
        ));
    }

    let dict_end = header.dict_offset + header.dict_len;
    let mut anchors = Vec::with_capacity(block_count as usize);
    let mut prev_term: Option<Vec<u8>> = None;

    for _ in 0..block_count {
        if pos + 2 > foot_body.len() {
            return Err(DbError::Corruption("TIX1 truncated anchor term len".into()));
        }
        let tlen = u16::from_le_bytes(foot_body[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if tlen == 0 || tlen > MAX_TERM_LEN {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid anchor term len {tlen}"
            )));
        }
        let rec_end = pos
            .checked_add(tlen)
            .and_then(|v| v.checked_add(12))
            .ok_or_else(|| DbError::Corruption("TIX1 anchor record overflow".into()))?;
        if rec_end > foot_body.len() {
            return Err(DbError::Corruption("TIX1 truncated anchor record".into()));
        }
        let term = foot_body[pos..pos + tlen].to_vec();
        pos += tlen;
        let block_offset = u64::from_le_bytes(foot_body[pos..pos + 8].try_into().unwrap());
        let block_len = u32::from_le_bytes(foot_body[pos + 8..pos + 12].try_into().unwrap());
        pos += 12;

        if let Some(ref prev) = prev_term
            && term <= *prev
        {
            return Err(DbError::Corruption(
                "TIX1 anchor keys not strictly ascending".into(),
            ));
        }
        if !(6..=MAX_DICT_BLOCK_BYTES).contains(&block_len) {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid dict block_len {block_len}"
            )));
        }
        let b_end = block_offset
            .checked_add(block_len as u64)
            .ok_or_else(|| DbError::Corruption("TIX1 dict block end overflow".into()))?;
        if block_offset < header.dict_offset || b_end > dict_end {
            return Err(DbError::Corruption(
                "TIX1 dict block bounds outside dictionary section".into(),
            ));
        }
        prev_term = Some(term.clone());
        anchors.push(DictBlockAnchor {
            first_term: term,
            block_offset,
            block_len,
        });
    }

    let core_ov = decode_len_prefixed_roaring(foot_body, &mut pos)?;
    let attr_ov = decode_len_prefixed_roaring(foot_body, &mut pos)?;
    let (core_dense, attr_dense) = if (header.flags & TIX_FLAG_DENSE_TRIGRAMS) != 0 {
        let cd = decode_dense_trigrams_footer(foot_body, &mut pos)?;
        let ad = decode_dense_trigrams_footer(foot_body, &mut pos)?;
        (cd, ad)
    } else {
        (Vec::new(), Vec::new())
    };
    if pos != foot_body.len() {
        return Err(DbError::Corruption(format!(
            "TIX1 trailing unparsed footer bytes ({pos} != {})",
            foot_body.len()
        )));
    }
    Ok((anchors, core_ov, attr_ov, core_dense, attr_dense))
}

fn decode_len_prefixed_roaring(buf: &[u8], pos: &mut usize) -> Result<RoaringBitmap32> {
    let end_u32 = pos
        .checked_add(4)
        .ok_or_else(|| DbError::Corruption("TIX1 overflow bitmap len overflow".into()))?;
    if end_u32 > buf.len() {
        return Err(DbError::Corruption("TIX1 truncated overflow bitmap len".into()));
    }
    let blen = u32::from_le_bytes(buf[*pos..end_u32].try_into().unwrap()) as usize;
    *pos = end_u32;
    let body_end = pos
        .checked_add(blen)
        .ok_or_else(|| DbError::Corruption("TIX1 overflow bitmap end overflow".into()))?;
    if body_end > buf.len() {
        return Err(DbError::Corruption("TIX1 truncated overflow bitmap body".into()));
    }
    let dv = DeletionVector::decode(&buf[*pos..body_end])?;
    *pos = body_end;
    Ok(dv.bitmap)
}

fn verify_stream_file_crc(
    f: &mut File,
    file_len: u64,
    expected_magic: &[u8; 4],
) -> Result<()> {
    let payload_len = file_len
        .checked_sub(TIX_TRAILER_BYTES as u64)
        .ok_or_else(|| DbError::Corruption("TIX1 file shorter than trailer".into()))?;
    f.seek(SeekFrom::Start(0))?;
    let mut crc = 0u32;
    let mut remaining = payload_len;
    let mut chunk = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(chunk.len());
        f.read_exact(&mut chunk[..to_read])?;
        crc = crc32c_append(crc, &chunk[..to_read]);
        remaining -= to_read as u64;
    }
    let mut trailer = [0u8; TIX_TRAILER_BYTES];
    f.read_exact(&mut trailer)?;
    if &trailer[4..8] != expected_magic {
        return Err(DbError::Corruption("invalid TIX1/TIX2 trailing magic".into()));
    }
    let stored = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
    if stored != crc {
        return Err(DbError::Corruption(format!(
            "TIX1 full-file CRC32C mismatch (stored={stored:#010x}, computed={crc:#010x})"
        )));
    }
    Ok(())
}

fn read_local_file_range(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_exact_at(&mut buf, offset)?;
    }
    #[cfg(not(unix))]
    {
        let mut f = f;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buf)?;
    }
    Ok(buf)
}

fn save_atomic_bytes(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let seq = TIDX_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let pid = std::process::id();
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{pid}.{seq}"));
    let tmp_path = PathBuf::from(tmp_os);

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_data()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = crate::storage::kernel_io::sync_dir(parent);
    }
    Ok(())
}

/// Linear-time deduplicating union of two strictly ascending `u32` slices.
pub(crate) fn union_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// Linear-time intersection of two strictly ascending `u32` slices.
pub(crate) fn intersect_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

// ── Unit Tests ───────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_for_postings_roundtrip_and_skip_intersection() {
        // Dense contiguous run (bit_width = 0) + sparse scattered rows across 50 blocks!
        let mut dense: Vec<u32> = (0..1_024).collect();
        for i in 0..4_000u32 {
            dense.push(2_000 + i * 3);
        }
        let mut encoded = Vec::new();
        encode_for_postings(&dense, &mut encoded);

        let decoded = decode_for_postings(&encoded, 20_000).unwrap();
        assert_eq!(decoded, dense);

        // Intersect sparse 5-row candidates -> must skip nearly ALL 40 blocks without unpacking!
        let cands = vec![10, 500, 1_500, 2_003, 13_997];
        let (hits, decompressed) =
            intersect_sorted_with_for_postings(&cands, &encoded, 20_000).unwrap();
        assert_eq!(hits, vec![10, 500, 2_003, 13_997]);
        // Rows 10 & 500 are in bit_width=0 runs (0 unpacks!), 1500 is before block (0 unpacks!),
        // 13997 is block max_row_id (0 unpacks!), leaving at most 1 block unpacked!
        assert!(
            decompressed <= 2,
            "skip-pointer intersection unpacked too many blocks: {decompressed}"
        );
    }

    #[test]
    fn test_coalesce_byte_ranges_clusters_and_cap() {
        let ranges = vec![
            (10_000, 1_000),
            (15_000, 2_000),
            (500_000, 500),
            (12_000, 800),
            (504_000, 1_200),
        ];
        let coalesced = coalesce_byte_ranges(&ranges, 64 * 1024, 4 * 1024 * 1024);
        assert_eq!(coalesced.len(), 2);
        assert_eq!(coalesced[0].offset, 10_000);
        assert_eq!(coalesced[0].len, 7_000);
        assert_eq!(coalesced[0].sub_ranges.len(), 3);
        assert_eq!(coalesced[1].offset, 500_000);
        assert_eq!(coalesced[1].len, 5_200);
        assert_eq!(coalesced[1].sub_ranges.len(), 2);
    }

    #[test]
    fn test_fst_local_stage1_skips_word_dict_and_alltext_single_roundtrip() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::codec::json::JsonValue;
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::{Span, SpanKind};
        use crate::storage::object_store::{ByteRange, InMemoryObjectStore, ObjectStore};

        struct BatchCountingStore {
            inner: InMemoryObjectStore,
            batch_calls: AtomicUsize,
            single_calls: AtomicUsize,
        }
        impl ObjectStore for BatchCountingStore {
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
                self.single_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.get_range(key, start, end_inclusive)
            }
            fn get_ranges_coalesced(
                &self,
                key: &str,
                ranges: &[ByteRange],
                max_gap_bytes: u64,
                max_merged_bytes: u64,
            ) -> Result<Vec<Vec<u8>>> {
                self.batch_calls.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .get_ranges_coalesced(key, ranges, max_gap_bytes, max_merged_bytes)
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

        let tid = TraceId::new_random();
        let mut spans: Vec<Span> = Vec::with_capacity(400);
        for i in 0..400u64 {
            let sid = SpanId::new_random();
            let out_txt = if i == 123 {
                "found unique_core_token_q9x inside output".to_string()
            } else {
                format!("standard answer number_{i}")
            };
            let raw = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"span_op_{i}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"input":"prompt payload token_{i} common_context_stream","output":"{out_txt}"}}"#,
                tid.to_hex(),
                sid.to_hex(),
                1_000_000 + i * 1_000,
                1_000_500 + i * 1_000,
            );
            let mut sp = Span::from_json(&crate::codec::json::parse(&raw).unwrap()).unwrap();
            sp.kind = SpanKind::Llm;
            if i == 277 {
                sp.attributes.insert(
                    "audit_tag".into(),
                    JsonValue::String("needle_elephant_audit_z77".into()),
                );
            } else {
                sp.attributes.insert(
                    "audit_tag".into(),
                    JsonValue::String(format!("regular_tag_{i}")),
                );
            }
            spans.push(sp);
        }
        let span_refs: Vec<&Span> = spans.iter().collect();
        let tidx_bytes = SegmentFstIndex::build_bytes(7, &span_refs, None).unwrap();

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_fst_stage1_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tidx_path = dir.join("seg_00000007.tidx");
        std::fs::write(&tidx_path, &tidx_bytes).unwrap();

        let local_idx = SegmentFstIndex::open(&tidx_path).unwrap();
        assert!(!local_idx.is_remote());

        // 1. Local SSD miss on long needle: skips `NS_ATTR_WORD` dict block (<= 2 logical dict blocks!).
        let (miss_res, miss_stats) = local_idx
            .search_substring_and_exact_word_partitioned(
                "needle_nonexistent_token_w88",
                FstQueryScope::AttributesOnly,
                Some("needle_nonexistent_token_w88"),
            )
            .unwrap();
        let (m_exact, m_over, m_ver) = miss_res.unwrap();
        assert!(m_exact.is_empty() && m_over.is_empty() && m_ver.unwrap().is_empty());
        assert!(
            miss_stats.logical_ranges <= 2,
            "local SSD Stage-1 miss should probe <=2 trigrams and skip word dict block, got {}",
            miss_stats.logical_ranges
        );

        // 2. Local SSD hits in Core, Attr, and AllText!
        let (core_hit, _) = local_idx
            .search_substring_and_exact_word_partitioned(
                "unique_core_token_q9x",
                FstQueryScope::AllText,
                Some("unique_core_token_q9x"),
            )
            .unwrap();
        let (ce, co, cv) = core_hit.unwrap();
        assert_eq!(ce, vec![123]);
        assert!(co.is_empty());
        assert_eq!(cv.unwrap(), vec![123]);

        let (attr_hit, _) = local_idx
            .search_substring_and_exact_word_partitioned(
                "needle_elephant_audit_z77",
                FstQueryScope::AllText,
                Some("needle_elephant_audit_z77"),
            )
            .unwrap();
        let (ae, ao, av) = attr_hit.unwrap();
        assert_eq!(ae, vec![277]);
        assert!(ao.is_empty());
        assert_eq!(av.unwrap(), vec![277]);

        // 3. Remote Cold S3/GCS `AllText`: Core + Attr Stage-1 probes run in ONE batch roundtrip!
        let store = Arc::new(BatchCountingStore {
            inner: InMemoryObjectStore::new(),
            batch_calls: AtomicUsize::new(0),
            single_calls: AtomicUsize::new(0),
        });
        store.put("seg_7.tidx", &tidx_bytes).unwrap();
        let remote_idx =
            SegmentFstIndex::open_remote("seg_7.tidx".into(), store.clone()).unwrap();
        assert!(remote_idx.is_remote());

        store.batch_calls.store(0, Ordering::Relaxed);
        store.single_calls.store(0, Ordering::Relaxed);
        let (rmiss, _) = remote_idx
            .search_substring_and_exact_word_partitioned(
                "needle_nonexistent_token_w88",
                FstQueryScope::AllText,
                Some("needle_nonexistent_token_w88"),
            )
            .unwrap();
        let (rme, rmo, rmv) = rmiss.unwrap();
        assert!(rme.is_empty() && rmo.is_empty() && rmv.unwrap().is_empty());
        let total_rtts =
            store.batch_calls.load(Ordering::Relaxed) + store.single_calls.load(Ordering::Relaxed);
        assert!(
            total_rtts <= 1,
            "remote AllText Stage-1 miss must combine Core+Attr into <=1 roundtrip, got {total_rtts}"
        );

        // Remote AllText hit parity!
        let (rhit, _) = remote_idx
            .search_substring_and_exact_word_partitioned(
                "needle_elephant_audit_z77",
                FstQueryScope::AllText,
                Some("needle_elephant_audit_z77"),
            )
            .unwrap();
        let (rhe, rho, rhv) = rhit.unwrap();
        assert_eq!(rhe, vec![277]);
        assert!(rho.is_empty());
        assert_eq!(rhv.unwrap(), vec![277]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remote_dict_block_cache_reuses_blocks_enforces_caps_and_exact_word_parity() {
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::SpanKind;
        use crate::storage::object_store::InMemoryObjectStore;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingStore {
            inner: InMemoryObjectStore,
            range_rtts: AtomicUsize,
        }
        impl ObjectStore for CountingStore {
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
                self.range_rtts.fetch_add(1, Ordering::Relaxed);
                self.inner.get_range(key, start, end_inclusive)
            }
            fn get_ranges_coalesced(
                &self,
                key: &str,
                ranges: &[ByteRange],
                max_gap_bytes: u64,
                max_merged_bytes: u64,
            ) -> Result<Vec<Vec<u8>>> {
                self.range_rtts.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .get_ranges_coalesced(key, ranges, max_gap_bytes, max_merged_bytes)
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

        // Build a segment with:
        // - exact-only word `cobalt_exact_k9` on rows 10 and 20
        // - exact word `amber` on row 30 AND substring `amberlight` on row 31 (tests min_df > word_df soundness!)
        let mut spans = Vec::with_capacity(120);
        for i in 0..120u64 {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let out_txt = match i {
                10 | 20 => "result mentions cobalt_exact_k9 cleanly",
                30 => "status amber confirmed",
                31 => "status amberlight extended",
                _ => "normal execution trace message",
            };
            let raw = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"op_{i}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"input":"shared input token_{i}","output":"{out_txt}"}}"#,
                tid.to_hex(),
                sid.to_hex(),
                1_000_000 + i * 1_000,
                1_000_500 + i * 1_000,
            );
            let mut sp = Span::from_json(&crate::codec::json::parse(&raw).unwrap()).unwrap();
            sp.kind = SpanKind::Llm;
            if i == 55 {
                sp.attributes
                    .insert("env_flag".into(), JsonValue::String("cobalt_exact_k9".into()));
            }
            spans.push(sp);
        }
        let span_refs: Vec<&Span> = spans.iter().collect();
        let tidx_bytes = SegmentFstIndex::build_bytes(99, &span_refs, None).unwrap();

        let store = Arc::new(CountingStore {
            inner: InMemoryObjectStore::new(),
            range_rtts: AtomicUsize::new(0),
        });
        store.put("seg_99.tidx", &tidx_bytes).unwrap();

        // 1. Open remote & verify TIXE downgrade protection + encrypted round-trip!
        let kr = KeyRing::new(1, [0x5Au8; 32]);
        assert!(
            SegmentFstIndex::open_remote_with_keyring(
                "seg_99.tidx".into(),
                store.clone(),
                Some(&kr),
            )
            .is_err(),
            "plaintext remote TIX2 must be rejected when KeyRing is configured"
        );
        let sealed = seal_tidx_envelope(99, &tidx_bytes, &kr).unwrap();
        store.put("seg_99_enc.tidx", &sealed).unwrap();
        let enc_idx = SegmentFstIndex::open_remote_with_keyring(
            "seg_99_enc.tidx".into(),
            store.clone(),
            Some(&kr),
        )
        .unwrap();
        assert!(enc_idx.is_encrypted());
        assert_eq!(
            enc_idx
                .search_exact_word_rows("cobalt_exact_k9", FstQueryScope::AllText)
                .unwrap()
                .0
                .unwrap(),
            vec![10, 20, 55]
        );
        // Without KeyRing, TIXE must fail closed!
        assert!(
            SegmentFstIndex::open_remote_with_keyring("seg_99_enc.tidx".into(), store.clone(), None)
                .is_err()
        );

        // 2. Remote plaintext TIX2 dict-block caching eliminates repeat remote dict RTTs!
        let remote = SegmentFstIndex::open_remote("seg_99.tidx".into(), store.clone()).unwrap();
        assert_eq!(remote.dict_block_cache_len(), 0);

        // First cold miss populates dictionary blocks into cache (<= 1 RTT).
        store.range_rtts.store(0, Ordering::Relaxed);
        let (m1, _) = remote
            .search_substring_and_exact_word_partitioned(
                "nonexistent_probe_xyz9",
                FstQueryScope::AllText,
                Some("nonexistent_probe_xyz9"),
            )
            .unwrap();
        assert!(m1.unwrap().0.is_empty());
        let cold_miss_rtts = store.range_rtts.load(Ordering::Relaxed);
        assert!(cold_miss_rtts <= 1);
        assert!(remote.dict_block_cache_len() > 0);
        assert!(remote.dict_block_cache_bytes() > 0);

        // Repeat the exact same miss -> 0 remote RTTs because dictionary blocks are cached!
        store.range_rtts.store(0, Ordering::Relaxed);
        let (m2, s2) = remote
            .search_substring_and_exact_word_partitioned(
                "nonexistent_probe_xyz9",
                FstQueryScope::AllText,
                Some("nonexistent_probe_xyz9"),
            )
            .unwrap();
        assert!(m2.unwrap().0.is_empty());
        assert_eq!(store.range_rtts.load(Ordering::Relaxed), 0);
        assert_eq!(s2.coalesced_gets, 0);

        // 3. Exact-word shortcut fetches ONLY 1 posting per matched namespace when min_df == word_df,
        //    and stays 100% sound for substring matches (`amber` matches BOTH 30 and 31)!
        let (exact_only, _) = remote
            .search_substring_and_exact_word_partitioned(
                "cobalt_exact_k9",
                FstQueryScope::AllText,
                Some("cobalt_exact_k9"),
            )
            .unwrap();
        let (ce, co, cv) = exact_only.unwrap();
        assert_eq!(ce, vec![10, 20, 55]);
        assert!(co.is_empty());
        assert_eq!(cv.unwrap(), vec![10, 20, 55]);

        let (sub_part, _) = remote
            .search_substring_and_exact_word_partitioned(
                "amber",
                FstQueryScope::CoreAndPayload,
                Some("amber"),
            )
            .unwrap();
        let (ae, ao, av) = sub_part.unwrap();
        assert_eq!(ae, vec![30, 31], "substring 'amber' must include 'amberlight' (row 31)");
        assert!(ao.is_empty());
        assert_eq!(av.unwrap(), vec![30], "exact word 'amber' must match only row 30");

        // Repeat exact-word lookup hits dict cache -> only 1 posting round-trip!
        store.range_rtts.store(0, Ordering::Relaxed);
        let (w_rows, _) = remote
            .search_exact_word_rows("cobalt_exact_k9", FstQueryScope::AllText)
            .unwrap();
        assert_eq!(w_rows.unwrap(), vec![10, 20, 55]);
        assert_eq!(
            store.range_rtts.load(Ordering::Relaxed),
            1,
            "warm dict-cache exact-word lookup should take exactly 1 coalesced posting RTT"
        );

        // `search_word_tokens` parity for AllText!
        assert_eq!(
            remote
                .search_word_tokens(&["cobalt_exact_k9"], FstQueryScope::AllText)
                .unwrap(),
            vec![10, 20, 55]
        );

        // 4. DictBlockCache strictly enforces BOTH block-count (<= 256) and byte (<= 4 MiB) bounds!
        let mut cache = DictBlockCache::default();
        for i in 0..400u32 {
            cache.insert(i, Arc::new(vec![0xABu8; 1024]));
        }
        assert!(cache.blocks.len() <= DICT_BLOCK_CACHE_MAX_BLOCKS);
        assert!(cache.total_bytes <= DICT_BLOCK_CACHE_MAX_BYTES);
        assert!(cache.get(0).is_none(), "oldest block must be evicted");
        assert!(cache.get(399).is_some(), "newest block must remain cached");

        let mut byte_cache = DictBlockCache::default();
        for i in 0..20u32 {
            byte_cache.insert(i, Arc::new(vec![0xCDu8; 512 * 1024]));
        }
        assert!(byte_cache.blocks.len() <= DICT_BLOCK_CACHE_MAX_BLOCKS);
        assert!(byte_cache.total_bytes <= DICT_BLOCK_CACHE_MAX_BYTES);
        assert_eq!(byte_cache.blocks.len(), 8); // 8 * 512 KiB = 4 MiB exact ceiling
    }

    #[test]
    fn test_tidx_word_map_shared_prefix_scaling() {
        use crate::model::ids::{SpanId, TraceId};
        use std::time::{Duration, Instant};

        let make_spans = |shared_prefix: bool| -> Vec<Span> {
            let mut spans = Vec::with_capacity(8);
            let mut word_id = 0u32;
            for row in 0..8usize {
                let raw = format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"s_{row}","kind":"LLM","status":"OK","start_ns":{},"end_ns":{}}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                    1_000_000 + (row as u64) * 1_000,
                    1_000_500 + (row as u64) * 1_000,
                );
                let mut sp = Span::from_json(&crate::codec::json::parse(&raw).unwrap()).unwrap();
                let mut text = String::with_capacity(4096 * 9);
                for j in 0..4096usize {
                    if j > 0 {
                        text.push(' ');
                    }
                    if shared_prefix {
                        text.push_str(&format!("aaa{:05x}", word_id));
                    } else {
                        text.push_str(&format!("{:05x}aaa", word_id));
                    }
                    word_id += 1;
                }
                sp.output_text = text;
                spans.push(sp);
            }
            spans
        };

        // Positive control: 32,768 distinct 8-byte words with varied leading bytes.
        let varied_spans = make_spans(false);
        let varied_refs: Vec<&Span> = varied_spans.iter().collect();
        let t0 = Instant::now();
        let varied_bytes = SegmentFstIndex::build_bytes(101, &varied_refs, None).unwrap();
        let varied_elapsed = t0.elapsed();
        let varied_idx = SegmentFstIndex::from_bytes(varied_bytes).unwrap();
        assert_eq!(
            varied_idx
                .search_exact_word_rows("00000aaa", FstQueryScope::AllText)
                .unwrap()
                .0,
            Some(vec![0])
        );
        assert_eq!(
            varied_idx
                .search_exact_word_rows("07fffaaa", FstQueryScope::AllText)
                .unwrap()
                .0,
            Some(vec![7])
        );

        // Shared 3-byte prefix: 32,768 distinct 8-byte words ("aaa00000".."aaa07fff").
        let map: FxHashMap<Vec<u8>, Vec<u32>> = FxHashMap::default();
        let map2: FxHashMap<Vec<u8>, Vec<u32>> = FxHashMap::default();
        assert_ne!(
            map.hasher().hash_one(b"aaa00000"),
            map2.hasher().hash_one(b"aaa00000"),
            "independent word maps should receive distinct per-map seeds"
        );
        let bh = map.hasher();
        let mut low16_buckets = std::collections::HashSet::new();
        for i in 0..1024u32 {
            let w = format!("aaa{:05x}", i);
            let h = bh.hash_one(w.as_bytes());
            low16_buckets.insert(h & 0xFFFF);
        }
        assert!(
            low16_buckets.len() >= 512,
            "8-byte words sharing a 3-byte prefix must spread across low hash bits (got {} unique 16-bit buckets out of 1024)",
            low16_buckets.len()
        );

        let prefixed_spans = make_spans(true);
        let prefixed_refs: Vec<&Span> = prefixed_spans.iter().collect();
        let t1 = Instant::now();
        let prefixed_bytes = SegmentFstIndex::build_bytes(102, &prefixed_refs, None).unwrap();
        let prefixed_elapsed = t1.elapsed();
        let prefixed_idx = SegmentFstIndex::from_bytes(prefixed_bytes).unwrap();
        assert_eq!(
            prefixed_idx
                .search_exact_word_rows("aaa00000", FstQueryScope::AllText)
                .unwrap()
                .0,
            Some(vec![0])
        );
        assert_eq!(
            prefixed_idx
                .search_exact_word_rows("aaa07fff", FstQueryScope::AllText)
                .unwrap()
                .0,
            Some(vec![7])
        );

        assert!(
            prefixed_elapsed <= varied_elapsed.saturating_mul(4) + Duration::from_millis(200),
            "shared-prefix 8-byte words should index near linear parity with varied-prefix words (prefixed={prefixed_elapsed:?}, varied={varied_elapsed:?})"
        );
    }
}
