//! Content-Addressed Merkle-DAG Prefix-Deduplicated Chunk Store.
//!
//! Solves the O(N^2) context prefix blowup of multi-turn AI agents:
//! - Every unique message or payload blob is BLAKE3-hashed and stored once (LZ4-compressed in packfiles).
//! - Each conversation turn stores a single 32-byte `dag_node` hash chained to its parent prefix node:
//!   `chunk_hash(m_i) = BLAKE3(0x00 || canonical_json(m_i))`
//!   `dag_node(i)     = BLAKE3(0x01 || parent_dag_node || chunk_hash(m_i))`
//! - Reconstructs full conversation histories in microseconds and provides native Prompt-Cache Hit
//!   & Invalidation Diagnostics (pinpointing exact cache-bust steps and invalidated token counts).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};

use crate::codec::base64::{hex_decode, hex_encode};
use crate::codec::compress::{
    compress_with_codec, detect_media_format, frame_codec, CompressionCodec, CompressionProfile,
    MediaFormat, FRAME_HEADER_LEN, FRAME_MAGIC,
};
use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::codec::media::{
    decode_blob_lossless, decode_frame_delta_lossless, decode_raw_image_lossless,
    encode_blob_lossless, encode_frame_delta_lossless, encode_raw_image_lossless, fastcdc_split,
    DecodedRawImage, PixelFormat, DELTA_HEADER_LEN, IMAGE_HEADER_LEN, IMAGE_MAGIC,
    MAX_IMAGE_PIXELS,
};
use crate::crypto::aead::KeyRing;
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};
use crate::model::ids::{Hash256, SpanId, TraceId};
use crate::model::pricing::approx_tokens;
use crate::model::span::ChatMessage;
use crate::storage::disk_index::DiskHashIndex;
use crate::storage::object_store::{
    ByteRange, ObjectStore, DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};

mod reclaim;
pub(crate) use reclaim::{span_merkle_refs, MerkleRoots};

pub const DEFAULT_MAX_RAM_INDEX_ENTRIES: usize = 262_144;
const DEFAULT_DISK_INDEX_CACHE_BYTES: usize = 8 * 1024 * 1024;
const CHUNK_LOC_VSIZE: usize = 20;
const DAG_NODE_VSIZE: usize = 77;

/// First-class Merkle-DAG edge type linking a compacted range of turns to its summary node.
pub const EDGE_COMPACTION_SUMMARY: &str = "compaction_summary";
/// Binary wire tag for `EDGE_COMPACTION_SUMMARY` domain separation.
pub const EDGE_COMPACTION_SUMMARY_TAG: u8 = 0xC1;
/// Hard safety limit on nested compaction chain depth (and per-trace compaction chain length).
pub const MAX_COMPACTION_CHAIN_DEPTH: usize = 1024;

const COMPACTION_EDGE_LOG_MAGIC: &[u8; 4] = b"TCE1";
const COMPACTION_EDGE_HEADER_LEN: usize = 48;
const COMPACTION_FLAG_ENCRYPTED: u32 = 1 << 0;
const COMPACTION_KIND_EDGE: u32 = 0;
const COMPACTION_KIND_TRACE_HEAD: u32 = 1 << 1;
const COMPACTION_KIND_MASK: u32 = 0x06;
const COMPACTION_BINARY_VERSION: u8 = 1;
const MAX_COMPACTION_EDGE_RECORD_BYTES: usize = 16 * 1024 * 1024;
const MAX_COMPACTED_TURN_HASHES: usize = 131_072;
const MAX_COMPACTION_METADATA_ENTRIES: usize = 256;
const MAX_COMPACTION_STRING_LEN: usize = 65_536;
const MAX_COMPACTION_ID_LEN: usize = 512;
const DEFAULT_COMPACTION_INDEX_MIN_BYTES: usize = 256 * 1024 * 1024;
const DEFAULT_COMPACTION_INDEX_MAX_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Size the default compaction edge index memory budget from host / cgroup RAM (`RAM / 32`,
/// clamped to `[256 MiB, 2 GiB]`, falling back to `256 MiB` if system memory cannot be read).
pub fn default_compaction_index_max_bytes() -> usize {
    let host_mem: Option<u64> = fs::read_to_string("/proc/meminfo").ok().and_then(|txt| {
        txt.lines().find_map(|line| {
            let rest = line.strip_prefix("MemTotal:")?;
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            kb.checked_mul(1024)
        })
    });
    let cgroup_mem: Option<u64> = fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| {
            fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
        });
    let effective_mem = match (host_mem, cgroup_mem) {
        (Some(h), Some(c)) if c > 0 && c < h => Some(c),
        (Some(h), _) => Some(h),
        (None, Some(c)) if c > 0 && c < (1u64 << 50) => Some(c),
        _ => None,
    };
    let Some(mem) = effective_mem else {
        return DEFAULT_COMPACTION_INDEX_MIN_BYTES;
    };
    let share = (mem / 32).min(usize::MAX as u64) as usize;
    share.clamp(
        DEFAULT_COMPACTION_INDEX_MIN_BYTES,
        DEFAULT_COMPACTION_INDEX_MAX_BYTES,
    )
}

/// Maximum target size for one batched remote `.tpak` Merkle packfile (`64 MiB`).
pub const MAX_REMOTE_TPAK_BYTES: usize = 64 * 1024 * 1024;
/// Maximum RAM allowed for in-memory pending remote Merkle upload copies (`64 MiB`).
/// Above this ceiling, RAM copies are dropped because the exact bytes are already durable on
/// local disk and will be streamed in bounded windows from the persisted watermark.
pub const MAX_PENDING_REMOTE_RAM_BYTES: usize = 64 * 1024 * 1024;
const REMOTE_PUBLISHED_WATERMARK_FILE: &str = "remote_published_watermark.meta";
const REMOTE_DAG_WINDOW_BYTES: u64 = ((MAX_REMOTE_TPAK_BYTES as u64) / 109) * 109;
const REMOTE_TPAK_MAGIC: &[u8; 4] = b"TPAK";
const REMOTE_TPAK_VERSION: u32 = 1;
const REMOTE_TIDX_MAGIC: &[u8; 4] = b"MTIX";
const REMOTE_TIDX_VERSION: u32 = 1;
const REMOTE_TIDX_VERSION_V2: u32 = 2;
/// Maximum number of local `.pak` files loaded into RAM per streaming `publish_remote_packs` wave
/// (~512 MiB ceiling even when publishing multi-terabyte shards!).
const REMOTE_PUBLISH_PACK_WINDOW: usize = 8;
const CHECKPOINT_META_MAGIC: &[u8; 4] = b"MCKP";
const CHECKPOINT_META_VERSION: u32 = 1;
const CHECKPOINT_META_LEN: usize = 48;

pub(crate) const FASTCDC_MANIFEST_MAGIC: &[u8; 4] = b"FM01";
pub(crate) const IMAGE_DELTA_ENVELOPE_MAGIC: &[u8; 4] = b"FD01";
const IMAGE_DELTA_ENVELOPE_HEADER_LEN: usize = 46;
const MAX_IMAGE_DELTA_DEPTH: usize = 32;
const FASTCDC_MIN_CHUNK: usize = 4096;
const FASTCDC_AVG_CHUNK: usize = 16384;
const FASTCDC_MAX_CHUNK: usize = 65536;
const FASTCDC_LARGE_MIN_CHUNK: usize = 16384;
const FASTCDC_LARGE_AVG_CHUNK: usize = 65536;
const FASTCDC_LARGE_MAX_CHUNK: usize = 262144;

/// Compute the deterministic FastCDC chunk count for `data` under the standard chunking
/// parameters without inspecting persisted chunk state.
pub fn fastcdc_chunk_count(data: &[u8]) -> usize {
    if data.is_empty() {
        0
    } else if data.len() <= FASTCDC_AVG_CHUNK {
        1
    } else {
        fastcdc_split(data, FASTCDC_MIN_CHUNK, FASTCDC_AVG_CHUNK, FASTCDC_MAX_CHUNK).len()
    }
}

/// Sentinel 32-byte header marker identifying a solid-block Zstd pack entry inside `pack_*.pak`.
/// Combines global content-addressed BLAKE3 deduplication with multi-megabyte cross-chunk Zstd
/// compression (25×–35× compression on real LLM JSON telemetry while preserving O(1) dedup!).
pub(crate) const SOLID_BLOCK_SENTINEL: [u8; 32] = *b"TDB_SOLID_BLOCK_V1\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
/// Sentinel 32-byte header marker identifying a **Trained Zstd-Dictionary Seekable-Frame** solid
/// block (`v1.2.0` `ZDF2`): trains a shared `64–112 KiB` Zstd dictionary across the prefix-sorted
/// `8–16 MiB` batch while packing chunks into independently seekable `64 KiB` frames so random
/// point-reads and Cold S3/GCS Range GETs decompress ONLY `~64 KiB` instead of `16 MiB` (~250× less)!
pub(crate) const SOLID_DICT_BLOCK_SENTINEL: [u8; 32] =
    *b"TDB_SOLID_DICT_V2\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
/// Sub-header magic inside `SOLID_DICT_BLOCK_SENTINEL` payloads.
const ZDF2_MAGIC: &[u8; 4] = b"ZDF2";
/// Fixed byte size of the `ZDF2` payload header (`magic..meta_crc32c`).
const ZDF2_HEADER_LEN: usize = 60;
/// Fixed byte size of one `ZDF2` frame-table entry (`raw_start`, `raw_len`, `comp_off`, `comp_len`, `crc`).
const ZDF2_FRAME_ENTRY_LEN: usize = 20;
/// Target uncompressed bytes per independently seekable dictionary-compressed frame (`64 KiB`).
pub const SEEKABLE_FRAME_TARGET_BYTES: usize = 64 * 1024;
/// Minimum uncompressed batch bytes before emitting a seekable `ZDF2` trained-dict block (`128 KiB`).
const SEEKABLE_DICT_MIN_RAW_BYTES: usize = 128 * 1024;
/// Safety ceiling on frame count inside a single `ZDF2` block.
const MAX_SEEKABLE_FRAMES: usize = 65_536;
/// Safety ceiling on uncompressed Zstd dictionary size (`2 MiB`, supporting `<= 1 MiB` raw-content prefix dicts).
const MAX_DICT_RAW_BYTES: usize = 2 * 1024 * 1024;
/// Max cached `SeekableDictBlockMeta` entries (`frame_table + digested DecoderDictionary`).
const DICT_META_CACHE_MAX_ENTRIES: usize = 256;
/// Remote Cold-S3 prefetch window (`160 KiB`) when probing huge (`> 1 MiB` compressed) blocks.
const REMOTE_DICT_PREFETCH_BYTES: u64 = 160 * 1024;
/// Remote Cold-S3 threshold (`1 MiB` compressed): for `ZDF2` blocks whose entire compressed size
/// fits inside `<= 1 MiB` (e.g., `8 MiB` LLM blocks compressed `15×–30×` to `~300–600 KiB`), fetch
/// the compressed block in ONE single Range GET, cache it **compressed** inside `dict_meta_cache`
/// (`~18×` smaller RAM than caching decompressed `8 MiB` blocks!), and decode ONLY the needed
/// `64–512 KiB` frame in `~0.10 ms` — eliminating multi-RTT Cold S3/GCS latency!
const REMOTE_COMPRESSED_CACHE_MAX_BYTES: u64 = 1024 * 1024;
/// High bit on `ChunkLocation::pack_id` indicating a chunk stored inside a solid Zstd block.
const SOLID_PACK_BIT: u32 = 0x8000_0000;
/// High bit on `TID2` `.idx` 64-bit offset indicating a solid-block chunk entry.
const IDX_SOLID_OFFSET_BIT: u64 = 1u64 << 63;
/// Target uncompressed bytes per solid Zstd-LDM block (`8 MiB` in `Balanced` mode).
pub const SOLID_BLOCK_TARGET_BYTES: usize = 8 * 1024 * 1024;
/// Target uncompressed bytes per solid Zstd-LDM block in `MaxRatio` archival mode (`16 MiB`).
pub const SOLID_BLOCK_MAX_RATIO_TARGET_BYTES: usize = 16 * 1024 * 1024;
/// Safety ceiling on a single solid Zstd block's uncompressed size (`64 MiB`).
pub(crate) const MAX_SOLID_BLOCK_RAW_BYTES: usize = 64 * 1024 * 1024;
/// Byte-bounded LRU cache for recently decompressed solid Zstd blocks (`512 MiB` = 32 × `16 MiB`
/// solid blocks so parallel `.tidx`/query workers NEVER thrash the solid block cache!).
const SOLID_BLOCK_CACHE_MAX_BYTES: usize = 512 * 1024 * 1024;

/// Pre-compressed solid Zstd-LDM block built 100% lock-free in parallel Phase 1 before acquiring
/// `DbInner::write()`, then committed sequentially in O(1) syscall time.
pub struct PrecompressedSolidBlock {
    pub toc_entries: Vec<(Hash256, u32, u32)>,
    pub raw_len: u32,
    pub record_bytes: Vec<u8>,
}

/// Compress a solid Merkle block with Zstd Long-Distance Matching (`windowLog = 26` -> `64 MiB`),
/// emitting standard Zstd frames transparently decoded by every existing `zstd::bulk::decompress`
/// reader (`windowLogMax = 27` = `128 MiB`).
fn compress_solid_zstd_ldm(raw_concat: &[u8], zstd_level: i32) -> Result<Vec<u8>> {
    if raw_concat.is_empty() {
        return Ok(Vec::new());
    }
    if raw_concat.len() >= 128 * 1024
        && let Ok(mut comp) = zstd::bulk::Compressor::new(zstd_level)
    {
        let wlog = if raw_concat.len() > 16 * 1024 * 1024 { 26 } else { 25 };
        comp.set_parameter(zstd::zstd_safe::CParameter::EnableLongDistanceMatching(true))
            .map_err(|e| DbError::Codec(format!("solid Merkle Zstd LDM enable error: {e}")))?;
        comp.set_parameter(zstd::zstd_safe::CParameter::WindowLog(wlog))
            .map_err(|e| DbError::Codec(format!("solid Merkle Zstd windowLog({wlog}) error: {e}")))?;
        return comp
            .compress(raw_concat)
            .map_err(|e| DbError::Codec(format!("solid Merkle Zstd-LDM encode error: {e}")));
    }
    zstd::bulk::compress(raw_concat, zstd_level)
        .map_err(|e| DbError::Codec(format!("solid Merkle Zstd encode error: {e}")))
}

/// Encode and prefix-sorted Zstd-LDM-compress (and optionally AEAD-encrypt) a batch of unique
/// `(Hash256, raw_bytes)` chunks into a self-contained solid-block `.pak` record completely off-lock.
pub fn build_precompressed_solid_block(
    chunks: &[(Hash256, Vec<u8>)],
    zstd_level: i32,
    key_ring: Option<&KeyRing>,
) -> Result<PrecompressedSolidBlock> {
    if chunks.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot build empty solid Merkle block".into(),
        ));
    }
    let total_raw: usize = chunks.iter().map(|(_, b)| b.len()).sum();
    if total_raw > MAX_SOLID_BLOCK_RAW_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "solid Merkle block raw size {total_raw} exceeds safety cap {MAX_SOLID_BLOCK_RAW_BYTES}"
        )));
    }
    // Losslessly cluster chunks by their first 64 bytes + length so structurally similar JSON
    // messages, system prompts, and tool schemas sit immediately adjacent inside the Zstd-LDM window!
    let mut order: Vec<usize> = (0..chunks.len()).collect();
    if order.len() > 1 {
        order.sort_unstable_by(|&a, &b| {
            let ba = chunks[a].1.as_slice();
            let bb = chunks[b].1.as_slice();
            let pa = &ba[..ba.len().min(64)];
            let pb = &bb[..bb.len().min(64)];
            pa.cmp(pb).then_with(|| ba.len().cmp(&bb.len()))
        });
    }
    let mut raw_concat = Vec::with_capacity(total_raw);
    let mut toc_entries = Vec::with_capacity(chunks.len());
    for idx in order {
        let (h, bytes) = &chunks[idx];
        let off = raw_concat.len() as u32;
        raw_concat.extend_from_slice(bytes);
        toc_entries.push((*h, off, bytes.len() as u32));
    }
    encode_solid_block_record(&raw_concat, toc_entries, zstd_level, key_ring)
}

/// Legacy v1 monolithic solid-block builder (`TDB_SOLID_BLOCK_V1`) retained for backward-compat
/// verification and A/B point-read benchmarking against `v1.2.0` `ZDF2` seekable dict blocks.
pub fn build_precompressed_solid_block_v1(
    chunks: &[(Hash256, Vec<u8>)],
    zstd_level: i32,
    key_ring: Option<&KeyRing>,
) -> Result<PrecompressedSolidBlock> {
    if chunks.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot build empty solid Merkle block".into(),
        ));
    }
    let total_raw: usize = chunks.iter().map(|(_, b)| b.len()).sum();
    if total_raw > MAX_SOLID_BLOCK_RAW_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "solid Merkle block raw size {total_raw} exceeds safety cap {MAX_SOLID_BLOCK_RAW_BYTES}"
        )));
    }
    let mut order: Vec<usize> = (0..chunks.len()).collect();
    if order.len() > 1 {
        order.sort_unstable_by(|&a, &b| {
            let ba = chunks[a].1.as_slice();
            let bb = chunks[b].1.as_slice();
            let pa = &ba[..ba.len().min(64)];
            let pb = &bb[..bb.len().min(64)];
            pa.cmp(pb).then_with(|| ba.len().cmp(&bb.len()))
        });
    }
    let mut raw_concat = Vec::with_capacity(total_raw);
    let mut toc_entries = Vec::with_capacity(chunks.len());
    for idx in order {
        let (h, bytes) = &chunks[idx];
        let off = raw_concat.len() as u32;
        raw_concat.extend_from_slice(bytes);
        toc_entries.push((*h, off, bytes.len() as u32));
    }
    encode_solid_block_record_v1(&raw_concat, toc_entries, zstd_level, key_ring)
}

/// Metadata entry for one independently seekable `64 KiB` Zstd-dict frame inside a `ZDF2` block.
#[derive(Debug, Clone, Copy)]
struct SeekableFrameEntry {
    raw_start: u32,
    raw_len: u32,
    comp_off: u32,
    comp_len: u32,
    frame_crc32c: u32,
}

/// Cached per-block metadata (`frame_table` + digested `DecoderDictionary`) for a `ZDF2` seekable
/// trained-dictionary solid Merkle block.
struct SeekableDictBlockMeta {
    block_raw_len: u32,
    frames_rel_off: u32,
    aad_hash: [u8; 32],
    frames: Vec<SeekableFrameEntry>,
    ddict: Option<zstd::dict::DecoderDictionary<'static>>,
    /// Optional compressed frames slice (`<= 1 MiB`) retained on Cold S3/GCS reads so sibling
    /// frames in the same solid block decode on demand in `~0.10 ms` with ZERO extra HTTP RTTs
    /// while using `~18×` less RAM than caching uncompressed `8 MiB` solid blocks!
    compressed_frames: Option<Arc<Vec<u8>>>,
}

impl SeekableDictBlockMeta {
    #[inline]
    fn find_frame(&self, inner_off: u32) -> Option<usize> {
        let idx = self
            .frames
            .partition_point(|f| f.raw_start.saturating_add(f.raw_len) <= inner_off);
        if idx < self.frames.len() {
            let f = &self.frames[idx];
            if inner_off >= f.raw_start && inner_off < f.raw_start.saturating_add(f.raw_len) {
                return Some(idx);
            }
        }
        None
    }
}

#[inline]
fn zdf2_frame_aad(aad_hash: &[u8; 32], frame_idx: usize) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[0..32].copy_from_slice(aad_hash);
    aad[32..36].copy_from_slice(&(frame_idx as u32).to_le_bytes());
    aad
}

/// Parse ONLY the TOC entries at the tail of a `SOLID_DICT_BLOCK_SENTINEL` (`ZDF2`) payload
/// without decompressing any frames or dictionaries.
pub(crate) fn parse_seekable_dict_block_toc(payload: &[u8]) -> Result<Vec<(Hash256, u32, u32)>> {
    if payload.len() < ZDF2_HEADER_LEN || &payload[0..4] != ZDF2_MAGIC {
        return Err(DbError::Corruption("truncated or invalid ZDF2 header".into()));
    }
    let toc_rel_off = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
    if toc_rel_off < ZDF2_HEADER_LEN || toc_rel_off + 4 > payload.len() {
        return Err(DbError::Corruption("invalid ZDF2 toc_rel_off".into()));
    }
    let toc_slice = &payload[toc_rel_off..];
    let toc_count = u32::from_le_bytes(toc_slice[0..4].try_into().unwrap()) as usize;
    let toc_bytes = toc_count
        .checked_mul(40)
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| DbError::Corruption("ZDF2 TOC length overflow".into()))?;
    if toc_bytes > toc_slice.len() {
        return Err(DbError::Corruption("truncated ZDF2 TOC".into()));
    }
    let mut entries = Vec::with_capacity(toc_count);
    for i in 0..toc_count {
        let base = 4 + i * 40;
        let mut ch = [0u8; 32];
        ch.copy_from_slice(&toc_slice[base..base + 32]);
        let inner_off = u32::from_le_bytes(toc_slice[base + 32..base + 36].try_into().unwrap());
        let clen = u32::from_le_bytes(toc_slice[base + 36..base + 40].try_into().unwrap());
        entries.push((Hash256(ch), inner_off, clen));
    }
    Ok(entries)
}

/// Parse & CRC32C/AEAD-verify the `ZDF2` metadata header (`frame_table` + trained Zstd dictionary)
/// from a payload prefix buffer containing at least `frames_rel_off` bytes.
fn parse_seekable_dict_meta(
    label: &str,
    block_raw_len: u32,
    payload_prefix: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<SeekableDictBlockMeta> {
    if block_raw_len as usize > MAX_SOLID_BLOCK_RAW_BYTES {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 block_raw_len {block_raw_len} exceeds safety cap"
        )));
    }
    if payload_prefix.len() < ZDF2_HEADER_LEN || &payload_prefix[0..4] != ZDF2_MAGIC {
        return Err(DbError::Corruption(format!(
            "{label}: invalid or truncated ZDF2 header"
        )));
    }
    let toc_rel_off = u32::from_le_bytes(payload_prefix[4..8].try_into().unwrap()) as usize;
    let frames_rel_off = u32::from_le_bytes(payload_prefix[8..12].try_into().unwrap()) as usize;
    let dict_raw_len = u32::from_le_bytes(payload_prefix[12..16].try_into().unwrap()) as usize;
    let dict_comp_len = u32::from_le_bytes(payload_prefix[16..20].try_into().unwrap()) as usize;
    let frame_count = u32::from_le_bytes(payload_prefix[20..24].try_into().unwrap()) as usize;
    let mut aad_hash = [0u8; 32];
    aad_hash.copy_from_slice(&payload_prefix[24..56]);
    let stored_meta_crc = u32::from_le_bytes(payload_prefix[56..60].try_into().unwrap());

    if frame_count == 0 || frame_count > MAX_SEEKABLE_FRAMES {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame_count {frame_count} out of safe bounds"
        )));
    }
    if dict_raw_len > MAX_DICT_RAW_BYTES {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 dict_raw_len {dict_raw_len} exceeds cap {MAX_DICT_RAW_BYTES}"
        )));
    }
    let table_bytes = frame_count
        .checked_mul(ZDF2_FRAME_ENTRY_LEN)
        .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frame table overflow")))?;
    let expected_frames_off = ZDF2_HEADER_LEN
        .checked_add(table_bytes)
        .and_then(|v| v.checked_add(dict_comp_len))
        .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frames_rel_off overflow")))?;
    if frames_rel_off != expected_frames_off || toc_rel_off < frames_rel_off {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 header offsets inconsistent (frames_rel_off={frames_rel_off}, expected={expected_frames_off}, toc_rel_off={toc_rel_off})"
        )));
    }
    if payload_prefix.len() < frames_rel_off {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 metadata prefix truncated ({} < {frames_rel_off})",
            payload_prefix.len()
        )));
    }

    let calc_meta_crc = crc32c_append(
        crc32c(&payload_prefix[0..56]),
        &payload_prefix[ZDF2_HEADER_LEN..frames_rel_off],
    );
    if calc_meta_crc != stored_meta_crc {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 metadata CRC32C mismatch"
        )));
    }

    let mut frames = Vec::with_capacity(frame_count);
    let mut expected_raw_start = 0u32;
    let frames_body_len = toc_rel_off - frames_rel_off;
    for fi in 0..frame_count {
        let base = ZDF2_HEADER_LEN + fi * ZDF2_FRAME_ENTRY_LEN;
        let raw_start =
            u32::from_le_bytes(payload_prefix[base..base + 4].try_into().unwrap());
        let raw_len =
            u32::from_le_bytes(payload_prefix[base + 4..base + 8].try_into().unwrap());
        let comp_off =
            u32::from_le_bytes(payload_prefix[base + 8..base + 12].try_into().unwrap());
        let comp_len =
            u32::from_le_bytes(payload_prefix[base + 12..base + 16].try_into().unwrap());
        let frame_crc32c =
            u32::from_le_bytes(payload_prefix[base + 16..base + 20].try_into().unwrap());
        if raw_start != expected_raw_start {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} non-contiguous raw_start {raw_start} != {expected_raw_start}"
            )));
        }
        expected_raw_start = expected_raw_start
            .checked_add(raw_len)
            .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 raw_len overflow")))?;
        let comp_end = (comp_off as usize)
            .checked_add(comp_len as usize)
            .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 comp range overflow")))?;
        if comp_end > frames_body_len {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} comp range {comp_end} exceeds frames_body_len {frames_body_len}"
            )));
        }
        frames.push(SeekableFrameEntry {
            raw_start,
            raw_len,
            comp_off,
            comp_len,
            frame_crc32c,
        });
    }
    if expected_raw_start != block_raw_len {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame raw total {expected_raw_start} != block_raw_len {block_raw_len}"
        )));
    }

    let dict_start = ZDF2_HEADER_LEN + table_bytes;
    let dict_stored = &payload_prefix[dict_start..frames_rel_off];
    let ddict = if dict_raw_len > 0 {
        if dict_stored.is_empty() {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 dict_raw_len={dict_raw_len} but dict_comp_len=0"
            )));
        }
        let dict_dec: Vec<u8>;
        let dict_zstd: &[u8] = if let Some(kr) = key_ring {
            if !crate::crypto::aead::is_aead_envelope(dict_stored) {
                return Err(DbError::Corruption(
                    "plaintext ZDF2 dictionary rejected while KMS KeyRing is configured (downgrade protection)".into(),
                ));
            }
            dict_dec = kr.decrypt(&aad_hash, dict_stored)?;
            &dict_dec
        } else if crate::crypto::aead::is_aead_envelope(dict_stored) {
            return Err(DbError::Corruption(
                "ZDF2 dictionary is AEAD-encrypted but no KMS KeyRing was configured".into(),
            ));
        } else {
            dict_stored
        };
        let dict_raw =
            crate::codec::compress::zstd_decompress_bounded(dict_zstd, dict_raw_len).map_err(
                |e| DbError::Corruption(format!("{label}: ZDF2 dictionary Zstd decode error: {e}")),
            )?;
        if dict_raw.len() != dict_raw_len {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 dictionary decoded len {} != {dict_raw_len}",
                dict_raw.len()
            )));
        }
        let prepared = zstd::dict::DecoderDictionary::try_copy(&dict_raw).map_err(|e| {
            DbError::Corruption(format!("{label}: ZDF2 invalid Zstd dictionary: {e}"))
        })?;
        Some(prepared)
    } else {
        if !dict_stored.is_empty() {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 dict_raw_len=0 but dict_comp_len={}",
                dict_stored.len()
            )));
        }
        None
    };

    Ok(SeekableDictBlockMeta {
        block_raw_len,
        frames_rel_off: frames_rel_off as u32,
        aad_hash,
        frames,
        ddict,
        compressed_frames: None,
    })
}

/// Verify per-frame CRC32C, KMS AEAD downgrade protection, and Zstd-dict decompress ONE
/// `64 KiB` seekable frame from a `ZDF2` block.
fn decode_seekable_dict_frame(
    label: &str,
    meta: &SeekableDictBlockMeta,
    frame_idx: usize,
    stored_frame: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<Vec<u8>> {
    let f = meta.frames.get(frame_idx).ok_or_else(|| {
        DbError::Corruption(format!("{label}: ZDF2 frame_idx {frame_idx} out of bounds"))
    })?;
    if stored_frame.len() != f.comp_len as usize {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame {frame_idx} len {} != expected {}",
            stored_frame.len(),
            f.comp_len
        )));
    }
    if crc32c(stored_frame) != f.frame_crc32c {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame {frame_idx} CRC32C mismatch"
        )));
    }
    let decrypted: Vec<u8>;
    let zstd_slice: &[u8] = if let Some(kr) = key_ring {
        if !crate::crypto::aead::is_aead_envelope(stored_frame) {
            return Err(DbError::Corruption(
                "plaintext ZDF2 frame rejected while KMS KeyRing is configured (downgrade protection)".into(),
            ));
        }
        let aad = zdf2_frame_aad(&meta.aad_hash, frame_idx);
        decrypted = kr.decrypt(&aad, stored_frame)?;
        &decrypted
    } else if crate::crypto::aead::is_aead_envelope(stored_frame) {
        return Err(DbError::Corruption(
            "ZDF2 frame is AEAD-encrypted but no KMS KeyRing was configured".into(),
        ));
    } else {
        stored_frame
    };
    let raw_len = f.raw_len as usize;
    if raw_len == 0 {
        return Ok(Vec::new());
    }
    let decoded = crate::codec::compress::zstd_decompress_bounded_with_dict(
        zstd_slice,
        raw_len,
        meta.ddict.as_ref(),
    )
    .map_err(|e| DbError::Corruption(format!("{label}: ZDF2 frame {frame_idx} Zstd decode error: {e}")))?;
    if decoded.len() != raw_len {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame {frame_idx} decoded len {} != expected {raw_len}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// Full verification & reconstruction of a `SOLID_DICT_BLOCK_SENTINEL` (`ZDF2`) payload
/// (used by offline integrity scrubber & full-block decode paths).
#[allow(clippy::type_complexity)]
pub(crate) fn decode_seekable_dict_block_full(
    label: &str,
    payload: &[u8],
    expected_raw_len: usize,
    key_ring: Option<&KeyRing>,
) -> Result<(Vec<(Hash256, u32, u32)>, Vec<u8>)> {
    let block_raw_len = u32::try_from(expected_raw_len)
        .map_err(|_| DbError::Corruption(format!("{label}: ZDF2 raw_len exceeds u32::MAX")))?;
    let meta = parse_seekable_dict_meta(label, block_raw_len, payload, key_ring)?;
    let toc = parse_seekable_dict_block_toc(payload)?;
    let frames_base = meta.frames_rel_off as usize;
    let mut full_raw = Vec::with_capacity(expected_raw_len.min(64 * 1024));
    for (fi, f) in meta.frames.iter().enumerate() {
        let start = frames_base + (f.comp_off as usize);
        let end = start + (f.comp_len as usize);
        if end > payload.len() {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} out of payload bounds"
            )));
        }
        let decoded = decode_seekable_dict_frame(label, &meta, fi, &payload[start..end], key_ring)?;
        full_raw.extend_from_slice(&decoded);
    }
    if full_raw.len() != expected_raw_len {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 full decoded len {} != expected {expected_raw_len}",
            full_raw.len()
        )));
    }
    Ok((toc, full_raw))
}

/// Legacy v1 monolithic solid-block encoder (`SOLID_BLOCK_SENTINEL`), kept for small blocks
/// (`< 128 KiB`) and explicit v1 backward-compatibility verification.
pub(crate) fn encode_solid_block_record_v1(
    raw_concat: &[u8],
    toc_entries: Vec<(Hash256, u32, u32)>,
    zstd_level: i32,
    key_ring: Option<&KeyRing>,
) -> Result<PrecompressedSolidBlock> {
    let raw_len = u32::try_from(raw_concat.len())
        .map_err(|_| DbError::PayloadTooLarge("solid Merkle block exceeds u32::MAX".into()))?;
    let zstd_bytes = compress_solid_zstd_ldm(raw_concat, zstd_level)?;
    let comp_payload = if let Some(kr) = key_ring {
        // Bind AEAD AAD to the first chunk's BLAKE3 hash so blocks can never be swapped.
        let aad = toc_entries
            .first()
            .map(|(h, _, _)| h.0)
            .unwrap_or(SOLID_BLOCK_SENTINEL);
        kr.encrypt(&aad, &zstd_bytes)?
    } else {
        zstd_bytes
    };
    let toc_count = u32::try_from(toc_entries.len())
        .map_err(|_| DbError::PayloadTooLarge("solid Merkle TOC count exceeds u32::MAX".into()))?;
    let payload_len = 4usize
        .checked_add(toc_entries.len().saturating_mul(40))
        .and_then(|v| v.checked_add(comp_payload.len()))
        .ok_or_else(|| DbError::PayloadTooLarge("solid Merkle record length overflow".into()))?;
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| DbError::PayloadTooLarge("solid Merkle record exceeds u32::MAX".into()))?;

    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&toc_count.to_le_bytes());
    for &(h, inner_off, clen) in &toc_entries {
        payload.extend_from_slice(&h.0);
        payload.extend_from_slice(&inner_off.to_le_bytes());
        payload.extend_from_slice(&clen.to_le_bytes());
    }
    payload.extend_from_slice(&comp_payload);
    let checksum = crc32c(&payload);

    let mut record_bytes = Vec::with_capacity(44 + payload.len());
    record_bytes.extend_from_slice(&SOLID_BLOCK_SENTINEL);
    record_bytes.extend_from_slice(&raw_len.to_le_bytes());
    record_bytes.extend_from_slice(&payload_len_u32.to_le_bytes());
    record_bytes.extend_from_slice(&checksum.to_le_bytes());
    record_bytes.extend_from_slice(&payload);

    Ok(PrecompressedSolidBlock {
        toc_entries,
        raw_len,
        record_bytes,
    })
}

/// Encode a prefix-sorted chunk batch as a **Trained Zstd-Dictionary `64 KiB` Seekable-Frame**
/// (`SOLID_DICT_BLOCK_SENTINEL` / `ZDF2`) record when `raw_concat >= 128 KiB` and `>= 4` chunks
/// span `>= 2` frames; otherwise falls back seamlessly to `encode_solid_block_record_v1`.
fn encode_solid_block_record(
    raw_concat: &[u8],
    toc_entries: Vec<(Hash256, u32, u32)>,
    zstd_level: i32,
    key_ring: Option<&KeyRing>,
) -> Result<PrecompressedSolidBlock> {
    if raw_concat.len() < SEEKABLE_DICT_MIN_RAW_BYTES || toc_entries.len() < 4 {
        return encode_solid_block_record_v1(raw_concat, toc_entries, zstd_level, key_ring);
    }

    // Adaptive seekable frame sizing:
    // - Small chunks (`<= 4 KiB` avg): `64 KiB` frames (`~16–64` chunks/frame, minimal read amp)
    // - Large multi-turn LLM payloads (`> 4 KiB` avg): scale up to `512 KiB` frames (`~16–32`
    //   prefix-sorted adjacent turns per frame) so cross-turn prefix dedup achieves `~27×`
    //   compression while point reads still decompress `~16×` less data in `~0.10 ms`!
    let avg_chunk_len = raw_concat.len() / toc_entries.len().max(1);
    let frame_target = if avg_chunk_len <= 4 * 1024 {
        SEEKABLE_FRAME_TARGET_BYTES
    } else {
        avg_chunk_len
            .saturating_mul(24)
            .clamp(SEEKABLE_FRAME_TARGET_BYTES, 512 * 1024)
    };

    // Verify contiguous ascending layout so every chunk fits whole inside a single seekable frame.
    let mut cursor = 0usize;
    let mut frame_ranges: Vec<(usize, usize)> = Vec::new();
    let mut frame_start = 0usize;
    for &(_, inner_off, clen) in &toc_entries {
        let off = inner_off as usize;
        let len = clen as usize;
        if off != cursor || off.saturating_add(len) > raw_concat.len() {
            return encode_solid_block_record_v1(raw_concat, toc_entries, zstd_level, key_ring);
        }
        let cur_frame_len = cursor - frame_start;
        if cur_frame_len > 0 && cur_frame_len.saturating_add(len) > frame_target {
            frame_ranges.push((frame_start, cursor));
            frame_start = cursor;
        }
        cursor += len;
    }
    if cursor != raw_concat.len() {
        return encode_solid_block_record_v1(raw_concat, toc_entries, zstd_level, key_ring);
    }
    if cursor > frame_start {
        frame_ranges.push((frame_start, cursor));
    }
    if frame_ranges.len() < 2 || frame_ranges.len() > MAX_SEEKABLE_FRAMES {
        return encode_solid_block_record_v1(raw_concat, toc_entries, zstd_level, key_ring);
    }

    // Build per-block shared Zstd dictionary:
    // - Large multi-MB blocks (`>= 1 MiB`, `>= 4` frames): zero-training raw-content prefix
    //   dictionary (`<= 1 MiB`, sampled across prefix-sorted frames). `6×` faster to build than
    //   `ZDICT_trainFromBuffer` AND preserves full multi-KB system prompts / JSON schemas across
    //   all frames (`27×+` compression on real multi-turn LLM payloads)!
    // - Smaller blocks (`< 1 MiB`): fast `zstd::dict::from_samples` (`8–112 KiB`).
    let dict_raw: Vec<u8> = if raw_concat.len() >= 1024 * 1024 && frame_ranges.len() >= 4 {
        let dict_cap = (raw_concat.len() / 8).clamp(64 * 1024, 1024 * 1024);
        let target_slices = (dict_cap / (64 * 1024)).max(4);
        let stride = (frame_ranges.len() / target_slices).max(1);
        let mut buf = Vec::with_capacity(dict_cap);
        for &(f0, f1) in frame_ranges.iter().step_by(stride) {
            let take = (f1 - f0).min(64 * 1024);
            if buf.len().saturating_add(take) <= dict_cap {
                buf.extend_from_slice(&raw_concat[f0..f0 + take]);
            }
        }
        buf
    } else {
        const MAX_TRAIN_SAMPLES: usize = 128;
        const MAX_SAMPLE_CHUNK_BYTES: usize = 16 * 1024;
        const MAX_TOTAL_SAMPLE_BYTES: usize = 2 * 1024 * 1024;
        let step = (toc_entries.len() / MAX_TRAIN_SAMPLES).max(1);
        let mut samples: Vec<&[u8]> = Vec::with_capacity(MAX_TRAIN_SAMPLES.min(toc_entries.len()));
        let mut total_sample_bytes = 0usize;
        let mut si = 0usize;
        while si < toc_entries.len() && samples.len() < MAX_TRAIN_SAMPLES {
            let (_, off, len) = toc_entries[si];
            let take = (len as usize).min(MAX_SAMPLE_CHUNK_BYTES);
            if take >= 32 && total_sample_bytes.saturating_add(take) <= MAX_TOTAL_SAMPLE_BYTES {
                samples.push(&raw_concat[off as usize..off as usize + take]);
                total_sample_bytes += take;
            }
            si += step;
        }
        if samples.len() >= 8 && total_sample_bytes >= 32 * 1024 {
            let dict_target = (total_sample_bytes / 10)
                .min(raw_concat.len() / 16)
                .clamp(8 * 1024, 112 * 1024);
            match zstd::dict::from_samples(&samples, dict_target) {
                Ok(d) if !d.is_empty() && d.len() <= MAX_DICT_RAW_BYTES => d,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        }
    };

    let aad_hash = toc_entries
        .first()
        .map(|(h, _, _)| h.0)
        .unwrap_or(SOLID_DICT_BLOCK_SENTINEL);

    let dict_raw_len = dict_raw.len() as u32;
    let dict_stored: Vec<u8> = if !dict_raw.is_empty() {
        let mut dcomp = zstd::bulk::Compressor::new(zstd_level.max(3))
            .map_err(|e| DbError::Codec(format!("ZDF2 dict compressor init error: {e}")))?;
        let _ = dcomp.long_distance_matching(true);
        let dz = dcomp
            .compress(&dict_raw)
            .map_err(|e| DbError::Codec(format!("ZDF2 dict Zstd compress error: {e}")))?;
        if let Some(kr) = key_ring {
            kr.encrypt(&aad_hash, &dz)?
        } else {
            dz
        }
    } else {
        Vec::new()
    };

    let cdict = if !dict_raw.is_empty() {
        Some(
            zstd::dict::EncoderDictionary::try_copy(&dict_raw, zstd_level).map_err(|e| {
                DbError::Codec(format!("ZDF2 EncoderDictionary build error: {e}"))
            })?,
        )
    } else {
        None
    };

    let mut comp = match &cdict {
        Some(cd) => zstd::bulk::Compressor::with_prepared_dictionary(cd)
            .map_err(|e| DbError::Codec(format!("ZDF2 Compressor init error: {e}")))?,
        None => zstd::bulk::Compressor::new(zstd_level)
            .map_err(|e| DbError::Codec(format!("ZDF2 Compressor init error: {e}")))?,
    };
    if frame_target >= 256 * 1024 {
        let _ = comp.long_distance_matching(true);
    }

    let mut frame_entries: Vec<SeekableFrameEntry> = Vec::with_capacity(frame_ranges.len());
    let mut frames_body: Vec<u8> = Vec::with_capacity(raw_concat.len() / 4);
    for (fi, &(fstart, fend)) in frame_ranges.iter().enumerate() {
        let fslice = &raw_concat[fstart..fend];
        let fzstd = comp
            .compress(fslice)
            .map_err(|e| DbError::Codec(format!("ZDF2 frame {fi} Zstd compress error: {e}")))?;
        let fstored = if let Some(kr) = key_ring {
            let faad = zdf2_frame_aad(&aad_hash, fi);
            kr.encrypt(&faad, &fzstd)?
        } else {
            fzstd
        };
        let comp_off = u32::try_from(frames_body.len())
            .map_err(|_| DbError::PayloadTooLarge("ZDF2 frames_body exceeds u32::MAX".into()))?;
        let comp_len = u32::try_from(fstored.len())
            .map_err(|_| DbError::PayloadTooLarge("ZDF2 frame exceeds u32::MAX".into()))?;
        let frame_crc32c = crc32c(&fstored);
        frames_body.extend_from_slice(&fstored);
        frame_entries.push(SeekableFrameEntry {
            raw_start: fstart as u32,
            raw_len: (fend - fstart) as u32,
            comp_off,
            comp_len,
            frame_crc32c,
        });
    }

    let raw_len = u32::try_from(raw_concat.len())
        .map_err(|_| DbError::PayloadTooLarge("ZDF2 block raw_len exceeds u32::MAX".into()))?;
    let table_bytes = frame_entries.len() * ZDF2_FRAME_ENTRY_LEN;
    let frames_rel_off = ZDF2_HEADER_LEN
        .checked_add(table_bytes)
        .and_then(|v| v.checked_add(dict_stored.len()))
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 frames_rel_off overflow".into()))?;
    let toc_rel_off = frames_rel_off
        .checked_add(frames_body.len())
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 toc_rel_off overflow".into()))?;
    let toc_bytes = 4usize
        .checked_add(toc_entries.len().saturating_mul(40))
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 TOC length overflow".into()))?;
    let payload_len = toc_rel_off
        .checked_add(toc_bytes)
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 payload length overflow".into()))?;
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| DbError::PayloadTooLarge("ZDF2 payload exceeds u32::MAX".into()))?;

    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(ZDF2_MAGIC);
    payload.extend_from_slice(&(toc_rel_off as u32).to_le_bytes());
    payload.extend_from_slice(&(frames_rel_off as u32).to_le_bytes());
    payload.extend_from_slice(&dict_raw_len.to_le_bytes());
    payload.extend_from_slice(&(dict_stored.len() as u32).to_le_bytes());
    payload.extend_from_slice(&(frame_entries.len() as u32).to_le_bytes());
    payload.extend_from_slice(&aad_hash);
    payload.extend_from_slice(&0u32.to_le_bytes()); // placeholder for meta_crc32c at [56..60]
    for f in &frame_entries {
        payload.extend_from_slice(&f.raw_start.to_le_bytes());
        payload.extend_from_slice(&f.raw_len.to_le_bytes());
        payload.extend_from_slice(&f.comp_off.to_le_bytes());
        payload.extend_from_slice(&f.comp_len.to_le_bytes());
        payload.extend_from_slice(&f.frame_crc32c.to_le_bytes());
    }
    payload.extend_from_slice(&dict_stored);
    let meta_crc = crc32c_append(
        crc32c(&payload[0..56]),
        &payload[ZDF2_HEADER_LEN..frames_rel_off],
    );
    payload[56..60].copy_from_slice(&meta_crc.to_le_bytes());

    payload.extend_from_slice(&frames_body);
    payload.extend_from_slice(&(toc_entries.len() as u32).to_le_bytes());
    for &(h, inner_off, clen) in &toc_entries {
        payload.extend_from_slice(&h.0);
        payload.extend_from_slice(&inner_off.to_le_bytes());
        payload.extend_from_slice(&clen.to_le_bytes());
    }
    debug_assert_eq!(payload.len(), payload_len);
    let checksum = crc32c(&payload);

    let mut record_bytes = Vec::with_capacity(44 + payload.len());
    record_bytes.extend_from_slice(&SOLID_DICT_BLOCK_SENTINEL);
    record_bytes.extend_from_slice(&raw_len.to_le_bytes());
    record_bytes.extend_from_slice(&payload_len_u32.to_le_bytes());
    record_bytes.extend_from_slice(&checksum.to_le_bytes());
    record_bytes.extend_from_slice(&payload);

    Ok(PrecompressedSolidBlock {
        toc_entries,
        raw_len,
        record_bytes,
    })
}

/// Pre-hashed, intra-batch deduplicated, and parallel-compressed Merkle + WAL payload produced
/// 100% lock-free in Phase 1 outside `DbInner::write()`!
pub struct PreparedMerkleBatch {
    pub solid_blocks: Vec<PrecompressedSolidBlock>,
    pub passthrough_chunks: Vec<(Hash256, Vec<u8>)>,
    pub dag_nodes: Vec<DagNode>,
    pub encoded_bins: Vec<Vec<u8>>,
    pub logical_bytes_delta: u64,
    pub msg_refs_delta: u64,
    pub deduped_msg_refs_delta: u64,
}

/// 100% lock-free parallel Phase 1 Merkle FastCDC + BLAKE3 + Solid-Block Zstd(3) + `encode_bin()`
/// preparation across CPU cores BEFORE acquiring `DbInner::write()`!
pub fn prepare_spans_merkle_parallel(
    spans: &mut [crate::model::span::Span],
    read_handle: &MerkleReadHandle,
    zstd_level: i32,
    key_ring: Option<&KeyRing>,
    attr_intern_min_bytes: usize,
    attr_cdc_str_prefix: &str,
    attr_cdc_json_prefix: &str,
) -> Result<PreparedMerkleBatch> {
    use crate::codec::json::JsonValue;

    struct WorkerOut {
        solid_chunks: Vec<(Hash256, Vec<u8>)>,
        passthrough_chunks: Vec<(Hash256, Vec<u8>)>,
        dag_nodes: Vec<DagNode>,
        encoded_bins: Vec<Vec<u8>>,
        logical_bytes_delta: u64,
        msg_refs_delta: u64,
        deduped_msg_refs_delta: u64,
    }

    let solid_target_bytes = if zstd_level >= 4 {
        SOLID_BLOCK_MAX_RATIO_TARGET_BYTES
    } else {
        SOLID_BLOCK_TARGET_BYTES
    };

    let process_slice = |slice: &mut [crate::model::span::Span]| -> Result<WorkerOut> {
        let mut out = WorkerOut {
            solid_chunks: Vec::new(),
            passthrough_chunks: Vec::new(),
            dag_nodes: Vec::new(),
            encoded_bins: Vec::with_capacity(slice.len()),
            logical_bytes_delta: 0,
            msg_refs_delta: 0,
            deduped_msg_refs_delta: 0,
        };
        let mut local_seen_chunks: HashSet<Hash256> = HashSet::new();
        let mut local_seen_nodes: HashSet<Hash256> = HashSet::new();

        for sp in slice.iter_mut() {
            if !sp.input_messages.is_empty() {
                let mut parent: Option<Hash256> = None;
                for (idx, msg) in sp.input_messages.iter().enumerate() {
                    let (node, bytes) = DagNode::for_message(msg, parent, (idx + 1) as u32);
                    let chunk_hash = node.chunk_hash;

                    out.msg_refs_delta += 1;
                    out.logical_bytes_delta += bytes.len() as u64;
                    if local_seen_chunks.contains(&chunk_hash)
                        || read_handle.contains_chunk_fast(&chunk_hash)?
                    {
                        out.deduped_msg_refs_delta += 1;
                    } else {
                        local_seen_chunks.insert(chunk_hash);
                        if detect_media_format(&bytes).is_already_compressed() {
                            out.passthrough_chunks.push((chunk_hash, bytes));
                        } else {
                            out.solid_chunks.push((chunk_hash, bytes));
                        }
                    }

                    if !local_seen_nodes.contains(&node.node_hash)
                        && read_handle.get_dag_node(node.node_hash)?.is_none()
                    {
                        local_seen_nodes.insert(node.node_hash);
                        out.dag_nodes.push(node);
                    }
                    parent = Some(node.node_hash);
                }
                sp.context_dag_head = parent;
                sp.context_depth = sp.input_messages.len() as u32;
            }

            let mut intern_field = |text: &mut String| -> Result<Option<Hash256>> {
                if text.is_empty() {
                    return Ok(None);
                }
                let raw_vec = std::mem::take(text).into_bytes();
                let mut h = Blake3Hasher::new();
                h.update(&[0x00]);
                h.update(&raw_vec);
                let hash = Hash256(h.finalize());
                out.logical_bytes_delta += raw_vec.len() as u64;
                if !local_seen_chunks.contains(&hash) && !read_handle.contains_chunk_fast(&hash)? {
                    local_seen_chunks.insert(hash);
                    if detect_media_format(&raw_vec).is_already_compressed()
                        || raw_vec.len() >= solid_target_bytes
                    {
                        out.passthrough_chunks.push((hash, raw_vec));
                    } else {
                        out.solid_chunks.push((hash, raw_vec));
                    }
                }
                Ok(Some(hash))
            };

            if !sp.output_text.is_empty() {
                sp.output_blob_ref = intern_field(&mut sp.output_text)?;
            }
            if !sp.tool_args.is_empty() {
                sp.tool_args_ref = intern_field(&mut sp.tool_args)?;
            }
            if !sp.tool_result.is_empty() {
                sp.tool_result_ref = intern_field(&mut sp.tool_result)?;
            }

            for (ak, av) in sp.attributes.iter_mut() {
                // Same inline keys as the inline offload path, so identity, scope and
                // LWW rank never depend on which path a batch took.
                if crate::model::span::inline_identity_attr(ak) {
                    continue;
                }
                let (raw_bytes, prefix): (Option<Vec<u8>>, &str) = match av {
                    JsonValue::String(s)
                        if s.len() >= attr_intern_min_bytes
                            && !s.starts_with(attr_cdc_str_prefix)
                            && !s.starts_with(attr_cdc_json_prefix) =>
                    {
                        (Some(std::mem::take(s).into_bytes()), attr_cdc_str_prefix)
                    }
                    JsonValue::Object(_) | JsonValue::Array(_) => {
                        let raw = av.to_canonical_string();
                        if raw.len() >= attr_intern_min_bytes {
                            (Some(raw.into_bytes()), attr_cdc_json_prefix)
                        } else {
                            (None, "")
                        }
                    }
                    _ => (None, ""),
                };
                let Some(data) = raw_bytes else {
                    continue;
                };
                let mut bh = Blake3Hasher::new();
                bh.update(&[0x02]);
                bh.update(&data);
                let blob_hash = Hash256(bh.finalize());

                if local_seen_chunks.contains(&blob_hash)
                    || read_handle.contains_chunk_fast(&blob_hash)?
                {
                    out.logical_bytes_delta += data.len() as u64;
                } else {
                    let media_fmt = detect_media_format(&data);
                    let ranges: Vec<(usize, usize)> = if data.is_empty() {
                        Vec::new()
                    } else if data.len() <= FASTCDC_LARGE_AVG_CHUNK {
                        vec![(0, data.len())]
                    } else {
                        fastcdc_split(
                            &data,
                            FASTCDC_LARGE_MIN_CHUNK,
                            FASTCDC_LARGE_AVG_CHUNK,
                            FASTCDC_LARGE_MAX_CHUNK,
                        )
                    };
                    let mut chunk_hashes = Vec::with_capacity(ranges.len());
                    for (off, len) in ranges {
                        let slice = &data[off..off + len];
                        let mut ch = Blake3Hasher::new();
                        ch.update(&[0x00]);
                        ch.update(slice);
                        let chunk_hash = Hash256(ch.finalize());
                        out.logical_bytes_delta += len as u64;
                        if !local_seen_chunks.contains(&chunk_hash)
                            && !read_handle.contains_chunk_fast(&chunk_hash)?
                        {
                            local_seen_chunks.insert(chunk_hash);
                            if media_fmt.is_already_compressed() {
                                out.passthrough_chunks.push((chunk_hash, slice.to_vec()));
                            } else {
                                out.solid_chunks.push((chunk_hash, slice.to_vec()));
                            }
                        }
                        chunk_hashes.push(chunk_hash);
                    }
                    let mut manifest = Vec::with_capacity(16 + chunk_hashes.len() * 32);
                    manifest.extend_from_slice(FASTCDC_MANIFEST_MAGIC);
                    manifest.extend_from_slice(&(data.len() as u64).to_le_bytes());
                    let chunk_count_u32 = u32::try_from(chunk_hashes.len()).map_err(|_| {
                        DbError::PayloadTooLarge("FastCDC chunk count exceeds u32::MAX".into())
                    })?;
                    manifest.extend_from_slice(&chunk_count_u32.to_le_bytes());
                    for ch in &chunk_hashes {
                        manifest.extend_from_slice(&ch.0);
                    }
                    local_seen_chunks.insert(blob_hash);
                    out.solid_chunks.push((blob_hash, manifest));
                }
                *av = JsonValue::String(format!("{prefix}{}", blob_hash.to_hex()));
            }

            sp.input_messages.clear();
            sp.output_text.clear();
            sp.tool_args.clear();
            sp.tool_result.clear();
            out.encoded_bins.push(sp.encode_bin());
        }
        Ok(out)
    };

    let worker_count = if spans.len() >= 2 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 16)
            .min(spans.len())
    } else {
        1
    };

    let worker_outs: Vec<WorkerOut> = if worker_count <= 1 {
        vec![process_slice(spans)?]
    } else {
        // Dynamic work-stealing over small 8-span tiles so one 2 MiB outlier span never stalls
        // the other 15 cores, while preserving exact original span order for `encoded_bins`!
        let tile_sz = (spans.len() / (worker_count * 4)).clamp(1, 8);
        let tile_count = spans.len().div_ceil(tile_sz);
        let tiles: std::sync::Mutex<std::collections::VecDeque<(usize, &mut [crate::model::span::Span])>> =
            std::sync::Mutex::new(spans.chunks_mut(tile_sz).enumerate().collect());
        let mut ordered_outs: Vec<Option<WorkerOut>> = (0..tile_count).map(|_| None).collect();
        let apply_ctx = crate::cluster::apply_level::capture_apply_context();
        let results_vec = std::thread::scope(|scope| -> Result<Vec<Vec<(usize, WorkerOut)>>> {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                let tiles_ref = &tiles;
                handles.push(scope.spawn(move || -> Result<Vec<(usize, WorkerOut)>> {
                    crate::cluster::apply_level::with_apply_context(apply_ctx, || {
                        let mut local = Vec::new();
                        loop {
                            let next = tiles_ref.lock().ok().and_then(|mut q| q.pop_front());
                            let Some((idx, chunk)) = next else {
                                break;
                            };
                            local.push((idx, process_slice(chunk)?));
                        }
                        Ok(local)
                    })
                }));
            }
            let mut all = Vec::with_capacity(handles.len());
            for h in handles {
                let res = h
                    .join()
                    .map_err(|_| DbError::Storage("parallel Merkle prep worker panicked".into()))?;
                all.push(res?);
            }
            Ok(all)
        })?;
        for batch in results_vec {
            for (idx, wo) in batch {
                ordered_outs[idx] = Some(wo);
            }
        }
        ordered_outs.into_iter().flatten().collect()
    };

    // Merge worker outputs with exact global intra-batch deduplication & span ordering!
    let mut global_seen_chunks: HashSet<Hash256> = HashSet::new();
    let mut global_seen_nodes: HashSet<Hash256> = HashSet::new();
    let mut passthrough_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
    let mut dag_nodes: Vec<DagNode> = Vec::new();
    let mut encoded_bins: Vec<Vec<u8>> = Vec::with_capacity(spans.len());
    let mut logical_bytes_delta = 0u64;
    let mut msg_refs_delta = 0u64;
    let mut deduped_msg_refs_delta = 0u64;

    let mut all_solid_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();

    for wo in worker_outs {
        logical_bytes_delta = logical_bytes_delta.saturating_add(wo.logical_bytes_delta);
        msg_refs_delta = msg_refs_delta.saturating_add(wo.msg_refs_delta);
        deduped_msg_refs_delta = deduped_msg_refs_delta.saturating_add(wo.deduped_msg_refs_delta);
        encoded_bins.extend(wo.encoded_bins);
        for (h, raw) in wo.passthrough_chunks {
            if global_seen_chunks.insert(h) {
                passthrough_chunks.push((h, raw));
            }
        }
        for node in wo.dag_nodes {
            if global_seen_nodes.insert(node.node_hash) {
                dag_nodes.push(node);
            }
        }
        for (h, raw) in wo.solid_chunks {
            if global_seen_chunks.insert(h) {
                all_solid_chunks.push((h, raw));
            }
        }
    }
    // Globally cluster all unique solid chunks across the batch by 64B prefix + length BEFORE
    // slicing into 8–16 MiB Zstd-LDM solid blocks so structurally identical prompts/tools/schemas
    // pack tightly into the same solid window!
    if all_solid_chunks.len() > 1 {
        all_solid_chunks.sort_unstable_by(|a, b| {
            let ba = a.1.as_slice();
            let bb = b.1.as_slice();
            let pa = &ba[..ba.len().min(64)];
            let pb = &bb[..bb.len().min(64)];
            pa.cmp(pb).then_with(|| ba.len().cmp(&bb.len()))
        });
    }
    let mut solid_buckets: Vec<Vec<(Hash256, Vec<u8>)>> = Vec::new();
    let mut cur_bucket: Vec<(Hash256, Vec<u8>)> = Vec::new();
    let mut cur_bucket_bytes = 0usize;
    for (h, raw) in all_solid_chunks {
        let rlen = raw.len();
        if !cur_bucket.is_empty()
            && cur_bucket_bytes.saturating_add(rlen) > solid_target_bytes
        {
            solid_buckets.push(std::mem::take(&mut cur_bucket));
            cur_bucket_bytes = 0;
        }
        cur_bucket_bytes = cur_bucket_bytes.saturating_add(rlen);
        cur_bucket.push((h, raw));
        if cur_bucket_bytes >= solid_target_bytes {
            solid_buckets.push(std::mem::take(&mut cur_bucket));
            cur_bucket_bytes = 0;
        }
    }
    if !cur_bucket.is_empty() {
        solid_buckets.push(cur_bucket);
    }

    // Compress solid Zstd-LDM blocks with bounded concurrency (<= 2 workers per call) so
    // multi-shard bulk ingest never spawns dozens of simultaneous 32–64 MiB WindowLog CCtxs!
    let solid_blocks: Vec<PrecompressedSolidBlock> = if solid_buckets.len() <= 1 {
        let mut out = Vec::with_capacity(solid_buckets.len());
        for b in solid_buckets {
            out.push(build_precompressed_solid_block(&b, zstd_level, key_ring)?);
        }
        out
    } else {
        let total_buckets = solid_buckets.len();
        let compress_workers = total_buckets.min(2);
        let queue = std::sync::Mutex::new(
            solid_buckets
                .into_iter()
                .enumerate()
                .collect::<std::collections::VecDeque<_>>(),
        );
        let results: Vec<Result<Vec<(usize, PrecompressedSolidBlock)>>> =
            std::thread::scope(|scope| {
                let qref = &queue;
                let handles: Vec<_> = (0..compress_workers)
                    .map(|_| {
                        scope.spawn(move || -> Result<Vec<(usize, PrecompressedSolidBlock)>> {
                            let mut local = Vec::new();
                            loop {
                                let next = {
                                    let mut g = qref.lock().unwrap_or_else(|e| e.into_inner());
                                    g.pop_front()
                                };
                                let Some((idx, bucket)) = next else {
                                    break;
                                };
                                let blk =
                                    build_precompressed_solid_block(&bucket, zstd_level, key_ring)?;
                                local.push((idx, blk));
                            }
                            Ok(local)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            Err(DbError::Storage(
                                "parallel solid Zstd compression worker panicked".into(),
                            ))
                        })
                    })
                    .collect()
            });
        let mut indexed = Vec::with_capacity(total_buckets);
        for r in results {
            indexed.extend(r?);
        }
        indexed.sort_unstable_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, blk)| blk).collect()
    };

    Ok(PreparedMerkleBatch {
        solid_blocks,
        passthrough_chunks,
        dag_nodes,
        encoded_bins,
        logical_bytes_delta,
        msg_refs_delta,
        deduped_msg_refs_delta,
    })
}

/// Fast case-insensitive byte substring search (`needle_lower` must already be lowercase UTF-8).
/// Uses a zero-allocation ASCII loop on ASCII haystacks and falls back to Unicode `to_lowercase()`
/// when `haystack` contains non-ASCII bytes so Kelvin sign (`\u{212A}` -> `'k'`), Turkish `'İ'`,
/// etc. never drop matches on flushed Merkle/FastCDC payloads.
#[inline]
pub(crate) fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if !haystack.is_ascii()
        && let Ok(ns) = std::str::from_utf8(needle_lower)
    {
        return match std::str::from_utf8(haystack) {
            Ok(hs) => hs.to_lowercase().contains(ns),
            Err(_) => String::from_utf8_lossy(haystack).to_lowercase().contains(ns),
        };
    }
    if haystack.len() < nlen {
        return false;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let end = haystack.len() - nlen + 1;
    let mut i = 0usize;
    while i < end {
        let b = haystack[i];
        if b == first || b == first_upper {
            let mut matched = true;
            for j in 1..nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// `true` when a raw-byte miss of `needle_lower` in a message chunk proves that no decoded value
/// of the chunk contains it either. The caller has already searched the raw bytes for the needle.
///
/// Message chunks are written by `ChatMessage::canonical_bytes`. Its string escaper
/// (`json::write_escaped_str`) writes `"` and `\` as `\"` and `\\`; U+0008, U+000C, line feed,
/// carriage return and tab as `\b`, `\f`, `\n`, `\r` and `\t`; other characters below U+0020 as
/// `\u00xx`; and every other character, `/` included, as itself. The JSON parser refuses a raw
/// control character inside a string. So in a chunk with no `\u` sequence, a value that contains an
/// ASCII needle holds the needle's escaped form in the raw bytes, character for character; for a
/// needle without `"`, `\` or control characters the escaped form is the needle itself. A miss of
/// both forms is therefore definite.
///
/// Other JSON writers may also write `/` as `\/` and any character as `\uXXXX`. A chunk with a
/// `\u` sequence always goes to decoding, and so does a chunk with a `\/` pair when the needle
/// contains `/`.
fn raw_message_miss_is_definite(chunk: &[u8], needle_lower: &[u8]) -> bool {
    if !needle_lower.is_ascii() || chunk.windows(2).any(|w| w == b"\\u") {
        return false;
    }
    if needle_lower.contains(&b'/') && chunk.windows(2).any(|w| w == b"\\/") {
        return false;
    }
    if !needle_lower
        .iter()
        .any(|&b| b < 0x20 || matches!(b, b'"' | b'\\'))
    {
        return true;
    }
    // An ASCII needle is valid UTF-8, and its escaped form is lowercase ASCII like the needle.
    let Ok(needle) = std::str::from_utf8(needle_lower) else {
        return false;
    };
    let mut quoted = String::with_capacity(needle.len() + 16);
    json::write_escaped_str(needle, &mut quoted);
    let escaped = &quoted.as_bytes()[1..quoted.len() - 1];
    !contains_ascii_ci(chunk, escaped)
}

/// `true` when one of the searchable field values of `msg` contains `needle_lower`.
///
/// The fields are `role`, `content`, `name`, `tool_call_id` and each tool call's `id`, `name` and
/// `arguments`: the same set that the inline span matcher, the row projection and the `.tidx`
/// text index search. JSON keys and `parts` are not searchable.
pub(crate) fn chat_message_values_contain_ascii_ci(msg: &ChatMessage, needle_lower: &[u8]) -> bool {
    let hit = |s: &str| contains_ascii_ci(s.as_bytes(), needle_lower);
    hit(&msg.role)
        || hit(&msg.content)
        || msg.name.as_deref().is_some_and(hit)
        || msg.tool_call_id.as_deref().is_some_and(hit)
        || msg
            .tool_calls
            .iter()
            .any(|tc| hit(&tc.id) || hit(&tc.name) || hit(&tc.arguments))
}

/// Value-only ASCII-case-insensitive search over one stored message chunk.
///
/// The raw bytes serve as a negative prefilter when `raw_message_miss_is_definite` allows it.
/// Otherwise the chunk is decoded exactly as message hydration decodes it
/// (`ChatMessage::from_json_owned`), so JSON keys, `parts` and escape sequences never match, and
/// an escaped character in a value (`"`, `\`, a newline) does. A chunk that is not valid JSON keeps
/// the raw byte match.
pub(crate) fn message_chunk_values_contain_ascii_ci(chunk: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let raw_hit = contains_ascii_ci(chunk, needle_lower);
    if !raw_hit && raw_message_miss_is_definite(chunk, needle_lower) {
        return false;
    }
    let decoded = std::str::from_utf8(chunk)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .and_then(ChatMessage::from_json_owned);
    match decoded {
        Some(msg) => chat_message_values_contain_ascii_ci(&msg, needle_lower),
        None => raw_hit,
    }
}

/// Metadata returned when storing a FastCDC-chunked multimodal blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlobInfo {
    pub blob_hash: Hash256,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub chunk_count: usize,
    pub deduped_chunks: usize,
    pub media_format: &'static str,
}

/// Metadata returned when storing a bit-exact lossless raw image or temporal frame delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredImageInfo {
    pub media_hash: Hash256,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub codec: &'static str,
    pub is_delta: bool,
}

/// Stable string label for a detected `MediaFormat`.
pub fn media_format_str(fmt: MediaFormat) -> &'static str {
    match fmt {
        MediaFormat::Unknown => "unknown",
        MediaFormat::Jpeg => "jpeg",
        MediaFormat::Png => "png",
        MediaFormat::Webp => "webp",
        MediaFormat::Gif => "gif",
        MediaFormat::IsoBmff => "iso_bmff",
        MediaFormat::Pdf => "pdf",
        MediaFormat::Flac => "flac",
        MediaFormat::OggOpus => "ogg_opus",
        MediaFormat::Mp3 => "mp3",
        MediaFormat::Gzip => "gzip",
        MediaFormat::Zstd => "zstd",
        MediaFormat::ZipOrParquet => "zip_or_parquet",
    }
}

/// Transparently decode either a `TC01` adaptive lossless frame or a legacy LZ4 chunk frame.
pub(crate) fn decode_chunk_payload(payload: &[u8], expected_raw_len: usize) -> Result<Vec<u8>> {
    let raw = if payload.len() >= FRAME_HEADER_LEN && &payload[..4] == FRAME_MAGIC {
        decode_blob_lossless(payload, expected_raw_len)?
    } else {
        lz4::decompress_bounded(payload, expected_raw_len)?
    };
    if raw.len() != expected_raw_len {
        return Err(DbError::Corruption(format!(
            "chunk decoded length {} != expected {expected_raw_len}",
            raw.len()
        )));
    }
    Ok(raw)
}

fn image_codec_label(encoded: &[u8], is_delta: bool) -> &'static str {
    if is_delta {
        let inner_off = IMAGE_DELTA_ENVELOPE_HEADER_LEN + DELTA_HEADER_LEN;
        let inner = encoded.get(inner_off..).and_then(frame_codec);
        match inner {
            Some(CompressionCodec::Raw) => "fd01_td01_raw",
            Some(CompressionCodec::Rle) => "fd01_td01_rle",
            Some(CompressionCodec::Lz4Fast) => "fd01_td01_lz4_fast",
            Some(CompressionCodec::Lz4Hc) => "fd01_td01_lz4_hc",
            Some(CompressionCodec::Rans) => "fd01_td01_rans",
            Some(CompressionCodec::LzRans) => "fd01_td01_lz_rans",
            Some(CompressionCodec::DeltaRans) => "fd01_td01_delta_rans",
            Some(CompressionCodec::BwtMtfRleRans) => "fd01_td01_bwt_mtf_rle_rans",
            Some(CompressionCodec::Zstd) => "fd01_td01_zstd",
            None => "fd01_td01",
        }
    } else {
        let inner = encoded.get(IMAGE_HEADER_LEN..).and_then(frame_codec);
        match inner {
            Some(CompressionCodec::Raw) => "ti01_raw",
            Some(CompressionCodec::Rle) => "ti01_rle",
            Some(CompressionCodec::Lz4Fast) => "ti01_lz4_fast",
            Some(CompressionCodec::Lz4Hc) => "ti01_lz4_hc",
            Some(CompressionCodec::Rans) => "ti01_rans",
            Some(CompressionCodec::LzRans) => "ti01_lz_rans",
            Some(CompressionCodec::DeltaRans) => "ti01_delta_rans",
            Some(CompressionCodec::BwtMtfRleRans) => "ti01_bwt_mtf_rle_rans",
            Some(CompressionCodec::Zstd) => "ti01_zstd",
            None => "ti01",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkLocation {
    pack_id: u32,
    offset: u64,
    compressed_len: u32,
    raw_len: u32,
}

impl ChunkLocation {
    #[inline]
    fn encode_fixed(&self) -> [u8; CHUNK_LOC_VSIZE] {
        let mut buf = [0u8; CHUNK_LOC_VSIZE];
        buf[0..4].copy_from_slice(&self.pack_id.to_le_bytes());
        buf[4..12].copy_from_slice(&self.offset.to_le_bytes());
        buf[12..16].copy_from_slice(&self.compressed_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.raw_len.to_le_bytes());
        buf
    }

    #[inline]
    fn decode_fixed(buf: &[u8; CHUNK_LOC_VSIZE]) -> Self {
        Self {
            pack_id: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            offset: u64::from_le_bytes(buf[4..12].try_into().unwrap()),
            compressed_len: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            raw_len: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DagNode {
    pub node_hash: Hash256,
    pub parent_hash: Option<Hash256>,
    pub chunk_hash: Hash256,
    pub depth: u32,
    pub approx_tokens: u32,
}

impl DagNode {
    pub(crate) fn for_message(msg: &ChatMessage, parent_hash: Option<Hash256>, depth: u32) -> (Self, Vec<u8>) {
        let bytes = msg.canonical_bytes();
        let mut ch = Blake3Hasher::new();
        ch.update(&[0x00]);
        ch.update(&bytes);
        let chunk_hash = Hash256(ch.finalize());
        let mut nh = Blake3Hasher::new();
        nh.update(&[0x01]);
        nh.update(&parent_hash.unwrap_or(Hash256::ZERO).0);
        nh.update(&chunk_hash.0);
        let node = Self {
            node_hash: Hash256(nh.finalize()),
            parent_hash,
            chunk_hash,
            depth,
            approx_tokens: approx_tokens(&msg.content) as u32 + 4,
        };
        (node, bytes)
    }

    pub(crate) fn inline_head(messages: &[ChatMessage]) -> Option<Hash256> {
        Self::inline_heads(messages).last()
    }

    pub(crate) fn inline_heads(messages: &[ChatMessage]) -> impl Iterator<Item = Hash256> + '_ {
        messages.iter().enumerate().scan(None, |parent, (i, msg)| {
            *parent = Some(Self::for_message(msg, *parent, (i + 1) as u32).0.node_hash);
            *parent
        })
    }

    #[inline]
    fn encode_fixed(&self) -> [u8; DAG_NODE_VSIZE] {
        let mut buf = [0u8; DAG_NODE_VSIZE];
        match self.parent_hash {
            Some(p) => {
                buf[0] = 1;
                buf[1..33].copy_from_slice(&p.0);
            }
            None => {
                buf[0] = 0;
            }
        }
        buf[33..65].copy_from_slice(&self.chunk_hash.0);
        buf[65..69].copy_from_slice(&self.depth.to_le_bytes());
        buf[69..73].copy_from_slice(&self.approx_tokens.to_le_bytes());
        let crc = crc32c(&buf[0..73]);
        buf[73..77].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    #[inline]
    fn decode_fixed(node_hash: Hash256, buf: &[u8; DAG_NODE_VSIZE]) -> Result<Self> {
        let stored_crc = u32::from_le_bytes(buf[73..77].try_into().unwrap());
        if crc32c(&buf[0..73]) != stored_crc {
            return Err(DbError::Corruption(format!(
                "disk index DAG node {} CRC32C mismatch",
                node_hash.to_hex()
            )));
        }
        let parent_hash = match buf[0] {
            0 => None,
            1 => {
                let mut ph = [0u8; 32];
                ph.copy_from_slice(&buf[1..33]);
                Some(Hash256(ph))
            }
            v => {
                return Err(DbError::Corruption(format!(
                    "disk index DAG node {} invalid has_parent flag {v}",
                    node_hash.to_hex()
                )));
            }
        };
        let mut ch = [0u8; 32];
        ch.copy_from_slice(&buf[33..65]);
        let depth = u32::from_le_bytes(buf[65..69].try_into().unwrap());
        let approx_tokens = u32::from_le_bytes(buf[69..73].try_into().unwrap());
        Ok(Self {
            node_hash,
            parent_hash,
            chunk_hash: Hash256(ch),
            depth,
            approx_tokens,
        })
    }
}

/// First-class Merkle-DAG compaction edge (`EDGE_COMPACTION_SUMMARY`) linking a range of
/// compacted conversation turns to their summary node while preserving 100% lossless history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionEdge {
    /// Canonical BLAKE3 digest over all semantic fields of this edge.
    pub edge_id: [u8; 32],
    pub trace_id: String,
    pub tenant_id: String,
    pub compaction_seq: u32,
    pub pre_compaction_head: [u8; 32],
    /// Exact chronological ordered list of DAG node hashes compacted by this event.
    pub compacted_turn_hashes: Vec<[u8; 32]>,
    pub summary_node_hash: [u8; 32],
    pub post_compaction_first_hash: Option<[u8; 32]>,
    pub pre_tokens: u64,
    pub summary_tokens: u64,
    pub timestamp_ns: i64,
    /// Compaction strategy identifier (e.g. `"sliding_summary"`, `"hierarchical_rollup"`, `"tool_prune"`).
    pub strategy: String,
    pub metadata: BTreeMap<String, String>,
}

impl CompactionEdge {
    /// Compute the deterministic canonical BLAKE3 `edge_id` for a `CompactionEdge`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_edge_id(
        trace_id: &str,
        tenant_id: &str,
        compaction_seq: u32,
        pre_compaction_head: &[u8; 32],
        compacted_turn_hashes: &[[u8; 32]],
        summary_node_hash: &[u8; 32],
        post_compaction_first_hash: Option<&[u8; 32]>,
        pre_tokens: u64,
        summary_tokens: u64,
        timestamp_ns: i64,
        strategy: &str,
        metadata: &BTreeMap<String, String>,
    ) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb:edge:compaction_summary:v1\0");
        h.update(&[EDGE_COMPACTION_SUMMARY_TAG]);
        h.update(&(trace_id.len() as u32).to_le_bytes());
        h.update(trace_id.as_bytes());
        h.update(&(tenant_id.len() as u32).to_le_bytes());
        h.update(tenant_id.as_bytes());
        h.update(&compaction_seq.to_le_bytes());
        h.update(pre_compaction_head);
        h.update(&(compacted_turn_hashes.len() as u32).to_le_bytes());
        for th in compacted_turn_hashes {
            h.update(th);
        }
        h.update(summary_node_hash);
        match post_compaction_first_hash {
            Some(p) => {
                h.update(&[1u8]);
                h.update(p);
            }
            None => {
                h.update(&[0u8]);
            }
        }
        h.update(&pre_tokens.to_le_bytes());
        h.update(&summary_tokens.to_le_bytes());
        h.update(&timestamp_ns.to_le_bytes());
        h.update(&(strategy.len() as u32).to_le_bytes());
        h.update(strategy.as_bytes());
        h.update(&(metadata.len() as u32).to_le_bytes());
        for (k, v) in metadata {
            h.update(&(k.len() as u32).to_le_bytes());
            h.update(k.as_bytes());
            h.update(&(v.len() as u32).to_le_bytes());
            h.update(v.as_bytes());
        }
        h.finalize()
    }

    /// Construct a `CompactionEdge` and automatically populate its canonical BLAKE3 `edge_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        trace_id: impl Into<String>,
        tenant_id: impl Into<String>,
        compaction_seq: u32,
        pre_compaction_head: [u8; 32],
        compacted_turn_hashes: Vec<[u8; 32]>,
        summary_node_hash: [u8; 32],
        post_compaction_first_hash: Option<[u8; 32]>,
        pre_tokens: u64,
        summary_tokens: u64,
        timestamp_ns: i64,
        strategy: impl Into<String>,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let trace_id = trace_id.into();
        let tenant_id = tenant_id.into();
        let strategy = strategy.into();
        let edge_id = Self::compute_edge_id(
            &trace_id,
            &tenant_id,
            compaction_seq,
            &pre_compaction_head,
            &compacted_turn_hashes,
            &summary_node_hash,
            post_compaction_first_hash.as_ref(),
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            &strategy,
            &metadata,
        );
        Self {
            edge_id,
            trace_id,
            tenant_id,
            compaction_seq,
            pre_compaction_head,
            compacted_turn_hashes,
            summary_node_hash,
            post_compaction_first_hash,
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            strategy,
            metadata,
        }
    }

    /// Recompute the canonical `edge_id` for `self`.
    pub fn compute_canonical_id(&self) -> [u8; 32] {
        Self::compute_edge_id(
            &self.trace_id,
            &self.tenant_id,
            self.compaction_seq,
            &self.pre_compaction_head,
            &self.compacted_turn_hashes,
            &self.summary_node_hash,
            self.post_compaction_first_hash.as_ref(),
            self.pre_tokens,
            self.summary_tokens,
            self.timestamp_ns,
            &self.strategy,
            &self.metadata,
        )
    }

    /// Returns `true` iff `self.edge_id` matches the canonical BLAKE3 digest of its fields.
    pub fn verify_edge_id(&self) -> bool {
        self.edge_id == self.compute_canonical_id()
    }

    /// Deterministic bounded binary encoding for `compaction_edges.log` and wire replication.
    pub fn encode_binary(&self) -> Result<Vec<u8>> {
        if self.trace_id.len() > MAX_COMPACTION_STRING_LEN
            || self.tenant_id.len() > MAX_COMPACTION_STRING_LEN
            || self.strategy.len() > MAX_COMPACTION_STRING_LEN
        {
            return Err(DbError::PayloadTooLarge(
                "CompactionEdge string field exceeds safety bound".into(),
            ));
        }
        if self.compacted_turn_hashes.len() > MAX_COMPACTED_TURN_HASHES {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge compacted_turn_hashes count {} exceeds limit {MAX_COMPACTED_TURN_HASHES}",
                self.compacted_turn_hashes.len()
            )));
        }
        if self.metadata.len() > MAX_COMPACTION_METADATA_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge metadata entry count {} exceeds limit {MAX_COMPACTION_METADATA_ENTRIES}",
                self.metadata.len()
            )));
        }
        let mut buf = Vec::with_capacity(
            160 + self.trace_id.len()
                + self.tenant_id.len()
                + self.strategy.len()
                + self.compacted_turn_hashes.len() * 32,
        );
        buf.push(COMPACTION_BINARY_VERSION);
        buf.push(EDGE_COMPACTION_SUMMARY_TAG);
        buf.extend_from_slice(&self.edge_id);
        write_len_str(&mut buf, &self.trace_id)?;
        write_len_str(&mut buf, &self.tenant_id)?;
        buf.extend_from_slice(&self.compaction_seq.to_le_bytes());
        buf.extend_from_slice(&self.pre_compaction_head);
        buf.extend_from_slice(&(self.compacted_turn_hashes.len() as u32).to_le_bytes());
        for th in &self.compacted_turn_hashes {
            buf.extend_from_slice(th);
        }
        buf.extend_from_slice(&self.summary_node_hash);
        match self.post_compaction_first_hash {
            Some(p) => {
                buf.push(1);
                buf.extend_from_slice(&p);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.pre_tokens.to_le_bytes());
        buf.extend_from_slice(&self.summary_tokens.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_ns.to_le_bytes());
        write_len_str(&mut buf, &self.strategy)?;
        buf.extend_from_slice(&(self.metadata.len() as u32).to_le_bytes());
        for (k, v) in &self.metadata {
            write_len_str(&mut buf, k)?;
            write_len_str(&mut buf, v)?;
        }
        Ok(buf)
    }

    /// Decode a `CompactionEdge` from its bounded deterministic binary representation.
    pub fn decode_binary(buf: &[u8]) -> Result<Self> {
        let mut cur = 0usize;
        if buf.len() < 34 {
            return Err(DbError::Corruption("truncated CompactionEdge binary record".into()));
        }
        let ver = buf[cur];
        cur += 1;
        if ver != COMPACTION_BINARY_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported CompactionEdge binary version {ver}"
            )));
        }
        let tag = buf[cur];
        cur += 1;
        if tag != EDGE_COMPACTION_SUMMARY_TAG {
            return Err(DbError::Corruption(format!(
                "invalid CompactionEdge wire tag 0x{tag:02x}"
            )));
        }
        let edge_id = read_hash32(buf, &mut cur)?;
        let trace_id = read_len_str(buf, &mut cur)?;
        let tenant_id = read_len_str(buf, &mut cur)?;
        let compaction_seq = read_u32_le(buf, &mut cur)?;
        let pre_compaction_head = read_hash32(buf, &mut cur)?;
        let turn_count = read_u32_le(buf, &mut cur)? as usize;
        if turn_count > MAX_COMPACTED_TURN_HASHES {
            return Err(DbError::Corruption(format!(
                "CompactionEdge turn count {turn_count} exceeds cap {MAX_COMPACTED_TURN_HASHES}"
            )));
        }
        let needed = turn_count
            .checked_mul(32)
            .ok_or_else(|| DbError::Corruption("CompactionEdge turn array overflow".into()))?;
        if cur.saturating_add(needed) > buf.len() {
            return Err(DbError::Corruption("truncated CompactionEdge turn hashes".into()));
        }
        let mut compacted_turn_hashes = Vec::with_capacity(turn_count);
        for _ in 0..turn_count {
            compacted_turn_hashes.push(read_hash32(buf, &mut cur)?);
        }
        let summary_node_hash = read_hash32(buf, &mut cur)?;
        let has_post = read_u8(buf, &mut cur)?;
        let post_compaction_first_hash = match has_post {
            0 => None,
            1 => Some(read_hash32(buf, &mut cur)?),
            other => {
                return Err(DbError::Corruption(format!(
                    "invalid CompactionEdge has_post flag {other}"
                )));
            }
        };
        let pre_tokens = read_u64_le(buf, &mut cur)?;
        let summary_tokens = read_u64_le(buf, &mut cur)?;
        let timestamp_ns = read_i64_le(buf, &mut cur)?;
        let strategy = read_len_str(buf, &mut cur)?;
        let meta_count = read_u32_le(buf, &mut cur)? as usize;
        if meta_count > MAX_COMPACTION_METADATA_ENTRIES {
            return Err(DbError::Corruption(format!(
                "CompactionEdge metadata count {meta_count} exceeds cap {MAX_COMPACTION_METADATA_ENTRIES}"
            )));
        }
        let mut metadata = BTreeMap::new();
        for _ in 0..meta_count {
            let k = read_len_str(buf, &mut cur)?;
            let v = read_len_str(buf, &mut cur)?;
            metadata.insert(k, v);
        }
        if cur != buf.len() {
            return Err(DbError::Corruption(format!(
                "trailing bytes in CompactionEdge binary record ({cur} != {})",
                buf.len()
            )));
        }
        let edge = Self {
            edge_id,
            trace_id,
            tenant_id,
            compaction_seq,
            pre_compaction_head,
            compacted_turn_hashes,
            summary_node_hash,
            post_compaction_first_hash,
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            strategy,
            metadata,
        };
        if !edge.verify_edge_id() {
            return Err(DbError::Corruption(
                "CompactionEdge edge_id BLAKE3 verification mismatch".into(),
            ));
        }
        Ok(edge)
    }

    /// Serialize to canonical `JsonValue` for SQL/HTTP/MCP surfaces.
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "edge_type".into(),
            JsonValue::String(EDGE_COMPACTION_SUMMARY.to_string()),
        );
        m.insert("edge_id".into(), JsonValue::String(hex_encode(&self.edge_id)));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "compaction_seq".into(),
            JsonValue::Int(self.compaction_seq as i64),
        );
        m.insert(
            "pre_compaction_head".into(),
            JsonValue::String(hex_encode(&self.pre_compaction_head)),
        );
        m.insert(
            "compacted_turn_hashes".into(),
            JsonValue::Array(
                self.compacted_turn_hashes
                    .iter()
                    .map(|h| JsonValue::String(hex_encode(h)))
                    .collect(),
            ),
        );
        m.insert(
            "summary_node_hash".into(),
            JsonValue::String(hex_encode(&self.summary_node_hash)),
        );
        m.insert(
            "post_compaction_first_hash".into(),
            match self.post_compaction_first_hash {
                Some(h) => JsonValue::String(hex_encode(&h)),
                None => JsonValue::Null,
            },
        );
        m.insert("pre_tokens".into(), JsonValue::Int(self.pre_tokens as i64));
        m.insert(
            "summary_tokens".into(),
            JsonValue::Int(self.summary_tokens as i64),
        );
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns));
        m.insert("strategy".into(), JsonValue::String(self.strategy.clone()));
        let mut meta = BTreeMap::new();
        for (k, v) in &self.metadata {
            meta.insert(k.clone(), JsonValue::String(v.clone()));
        }
        m.insert("metadata".into(), JsonValue::Object(meta));
        JsonValue::Object(m)
    }

    /// Deserialize a `CompactionEdge` from `JsonValue` (computing `edge_id` when omitted).
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let id_cap = if crate::cluster::apply_level::legacy_compaction_id_cap_active() {
            MAX_COMPACTION_STRING_LEN
        } else {
            MAX_COMPACTION_ID_LEN
        };
        let trace_id = v
            .get("trace_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("missing compaction edge trace_id".into()))?
            .to_string();
        if trace_id.len() > id_cap {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge trace_id length {} exceeds cap {id_cap}",
                trace_id.len()
            )));
        }
        let tenant_id = v
            .get("tenant_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("missing compaction edge tenant_id".into()))?
            .to_string();
        if tenant_id.len() > id_cap {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge tenant_id length {} exceeds cap {id_cap}",
                tenant_id.len()
            )));
        }
        let compaction_seq = v
            .get("compaction_seq")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::InvalidArgument("missing compaction_seq".into()))?;
        let compaction_seq = u32::try_from(compaction_seq)
            .map_err(|_| DbError::InvalidArgument("compaction_seq out of u32 range".into()))?;
        let pre_compaction_head = parse_hex32_field(v, "pre_compaction_head")?;
        let summary_node_hash = parse_hex32_field(v, "summary_node_hash")?;
        let post_compaction_first_hash = match v.get("post_compaction_first_hash") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) if s.is_empty() => None,
            Some(JsonValue::String(s)) => Some(parse_hex32_str(s, "post_compaction_first_hash")?),
            _ => {
                return Err(DbError::InvalidArgument(
                    "invalid post_compaction_first_hash".into(),
                ));
            }
        };
        let arr = v
            .get("compacted_turn_hashes")
            .and_then(|x| x.as_array())
            .ok_or_else(|| {
                DbError::InvalidArgument("missing compacted_turn_hashes array".into())
            })?;
        if arr.len() > MAX_COMPACTED_TURN_HASHES {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge compacted_turn_hashes {} exceeds cap {MAX_COMPACTED_TURN_HASHES}",
                arr.len()
            )));
        }
        let mut compacted_turn_hashes = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                DbError::InvalidArgument("compacted_turn_hashes must contain hex strings".into())
            })?;
            compacted_turn_hashes.push(parse_hex32_str(s, "compacted_turn_hashes")?);
        }
        let pre_tokens = v
            .get("pre_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let summary_tokens = v
            .get("summary_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let timestamp_ns = v
            .get("timestamp_ns")
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        let strategy = v
            .get("strategy")
            .and_then(|x| x.as_str())
            .unwrap_or("sliding_summary")
            .to_string();
        if strategy.len() > id_cap {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge strategy length {} exceeds cap {id_cap}",
                strategy.len()
            )));
        }
        let mut metadata = BTreeMap::new();
        if let Some(obj) = v.get("metadata").and_then(|x| x.as_object()) {
            if obj.len() > MAX_COMPACTION_METADATA_ENTRIES {
                return Err(DbError::PayloadTooLarge(format!(
                    "CompactionEdge metadata count {} exceeds cap {MAX_COMPACTION_METADATA_ENTRIES}",
                    obj.len()
                )));
            }
            for (k, val) in obj {
                let s = match val {
                    JsonValue::String(s) => s.clone(),
                    other => other.to_canonical_string(),
                };
                if k.len() > MAX_COMPACTION_STRING_LEN || s.len() > MAX_COMPACTION_STRING_LEN {
                    return Err(DbError::PayloadTooLarge(
                        "CompactionEdge metadata entry exceeds string cap".into(),
                    ));
                }
                metadata.insert(k.clone(), s);
            }
        }
        let mut edge = Self::new(
            trace_id,
            tenant_id,
            compaction_seq,
            pre_compaction_head,
            compacted_turn_hashes,
            summary_node_hash,
            post_compaction_first_hash,
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            strategy,
            metadata,
        );
        if let Some(id_str) = v.get("edge_id").and_then(|x| x.as_str())
            && !id_str.is_empty()
        {
            let supplied = parse_hex32_str(id_str, "edge_id")?;
            if supplied != edge.edge_id {
                return Err(DbError::InvalidArgument(
                    "supplied edge_id does not match canonical CompactionEdge BLAKE3 digest".into(),
                ));
            }
            edge.edge_id = supplied;
        }
        Ok(edge)
    }
}

fn parse_hex32_str(s: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = hex_decode(s.trim())
        .map_err(|e| DbError::InvalidArgument(format!("invalid hex for {field}: {e}")))?;
    if bytes.len() != 32 {
        return Err(DbError::InvalidArgument(format!(
            "{field} must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex32_field(v: &JsonValue, field: &str) -> Result<[u8; 32]> {
    let s = v
        .get(field)
        .and_then(|x| x.as_str())
        .ok_or_else(|| DbError::InvalidArgument(format!("missing {field}")))?;
    parse_hex32_str(s, field)
}

#[inline]
fn write_len_str(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.len() > MAX_COMPACTION_STRING_LEN {
        return Err(DbError::PayloadTooLarge(format!(
            "compaction string len {} exceeds cap {MAX_COMPACTION_STRING_LEN}",
            s.len()
        )));
    }
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

#[inline]
fn read_u8(buf: &[u8], cur: &mut usize) -> Result<u8> {
    if *cur >= buf.len() {
        return Err(DbError::Corruption("truncated compaction binary u8".into()));
    }
    let v = buf[*cur];
    *cur += 1;
    Ok(v)
}

#[inline]
fn read_u32_le(buf: &[u8], cur: &mut usize) -> Result<u32> {
    if cur.saturating_add(4) > buf.len() {
        return Err(DbError::Corruption("truncated compaction binary u32".into()));
    }
    let v = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap());
    *cur += 4;
    Ok(v)
}

#[inline]
fn read_u64_le(buf: &[u8], cur: &mut usize) -> Result<u64> {
    if cur.saturating_add(8) > buf.len() {
        return Err(DbError::Corruption("truncated compaction binary u64".into()));
    }
    let v = u64::from_le_bytes(buf[*cur..*cur + 8].try_into().unwrap());
    *cur += 8;
    Ok(v)
}

#[inline]
fn read_i64_le(buf: &[u8], cur: &mut usize) -> Result<i64> {
    if cur.saturating_add(8) > buf.len() {
        return Err(DbError::Corruption("truncated compaction binary i64".into()));
    }
    let v = i64::from_le_bytes(buf[*cur..*cur + 8].try_into().unwrap());
    *cur += 8;
    Ok(v)
}

#[inline]
fn read_hash32(buf: &[u8], cur: &mut usize) -> Result<[u8; 32]> {
    if cur.saturating_add(32) > buf.len() {
        return Err(DbError::Corruption("truncated compaction binary hash32".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[*cur..*cur + 32]);
    *cur += 32;
    Ok(out)
}

#[inline]
fn read_len_str(buf: &[u8], cur: &mut usize) -> Result<String> {
    let len = read_u32_le(buf, cur)? as usize;
    if len > MAX_COMPACTION_STRING_LEN {
        return Err(DbError::Corruption(format!(
            "compaction binary string len {len} exceeds cap {MAX_COMPACTION_STRING_LEN}"
        )));
    }
    if cur.saturating_add(len) > buf.len() {
        return Err(DbError::Corruption("truncated compaction binary string".into()));
    }
    let s = std::str::from_utf8(&buf[*cur..*cur + len])
        .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in compaction record: {e}")))?
        .to_string();
    *cur += len;
    Ok(s)
}

#[inline]
fn compaction_frame_aad(kind_flags: u32, aad_tag: &[u8; 32]) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[0..4].copy_from_slice(COMPACTION_EDGE_LOG_MAGIC);
    aad[4..8].copy_from_slice(&kind_flags.to_le_bytes());
    aad[8..40].copy_from_slice(aad_tag);
    aad
}

#[inline]
fn trace_head_aad_tag(tenant_id: &str, trace_id: &str, head: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb:trace_head:v1\0");
    h.update(&(tenant_id.len() as u32).to_le_bytes());
    h.update(tenant_id.as_bytes());
    h.update(&(trace_id.len() as u32).to_le_bytes());
    h.update(trace_id.as_bytes());
    h.update(head);
    h.finalize()
}

fn encode_trace_head_binary(trace_id: &str, tenant_id: &str, head: &[u8; 32]) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(48 + trace_id.len() + tenant_id.len());
    buf.push(COMPACTION_BINARY_VERSION);
    write_len_str(&mut buf, trace_id)?;
    write_len_str(&mut buf, tenant_id)?;
    buf.extend_from_slice(head);
    Ok(buf)
}

fn decode_trace_head_binary(buf: &[u8]) -> Result<(String, String, [u8; 32])> {
    let mut cur = 0usize;
    let ver = read_u8(buf, &mut cur)?;
    if ver != COMPACTION_BINARY_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported trace_head binary version {ver}"
        )));
    }
    let trace_id = read_len_str(buf, &mut cur)?;
    let tenant_id = read_len_str(buf, &mut cur)?;
    let head = read_hash32(buf, &mut cur)?;
    if cur != buf.len() {
        return Err(DbError::Corruption("trailing bytes in trace_head record".into()));
    }
    Ok((trace_id, tenant_id, head))
}

fn encode_compaction_log_frame(
    kind_flags: u32,
    aad_tag: &[u8; 32],
    plaintext: &[u8],
    key_ring: Option<&KeyRing>,
    require_encryption: bool,
) -> Result<Vec<u8>> {
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    if require_encryption && active_kr.is_none() {
        return Err(DbError::PermissionDenied(
            "refusing to write plaintext compaction_edges.log while KMS encryption is required and KeyRing is locked"
                .into(),
        ));
    }
    let (flags, payload): (u32, Vec<u8>) = if let Some(kr) = active_kr {
        let aad = compaction_frame_aad(kind_flags, aad_tag);
        let sealed = kr.encrypt(&aad, plaintext)?;
        (kind_flags | COMPACTION_FLAG_ENCRYPTED, sealed)
    } else {
        (kind_flags, plaintext.to_vec())
    };
    if payload.len() > MAX_COMPACTION_EDGE_RECORD_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "compaction log record {} exceeds cap {MAX_COMPACTION_EDGE_RECORD_BYTES}",
            payload.len()
        )));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| DbError::PayloadTooLarge("compaction log payload exceeds u32::MAX".into()))?;
    let mut frame = Vec::with_capacity(COMPACTION_EDGE_HEADER_LEN + payload.len());
    frame.extend_from_slice(COMPACTION_EDGE_LOG_MAGIC);
    frame.extend_from_slice(&flags.to_le_bytes());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(aad_tag);
    let crc = crc32c_append(crc32c(&frame[0..44]), &payload);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

struct CompactionEdgeIndex {
    edges_by_id: HashMap<[u8; 32], CompactionEdge>,
    by_trace: HashMap<Arc<str>, Vec<[u8; 32]>>,
    trace_owner_tenant: HashMap<Arc<str>, Arc<str>>,
    trace_heads: HashMap<Arc<str>, [u8; 32]>,
    by_trace_summary: HashMap<Arc<str>, HashMap<[u8; 32], [u8; 32]>>,
    /// Maps `trace_id -> (compacted_hash -> edge_id)` using an interned `Arc<str>` trace key so
    /// each compacted turn hash costs O(1) memory regardless of `trace_id` length.
    compacted_by_edge: HashMap<Arc<str>, HashMap<[u8; 32], [u8; 32]>>,
    by_trace_referenced: HashMap<Arc<str>, HashSet<[u8; 32]>>,
    summary_depth: HashMap<Arc<str>, HashMap<[u8; 32], usize>>,
    approx_mem_bytes: usize,
    max_mem_bytes: usize,
    per_tenant_max_mem_bytes: usize,
    tenant_mem_bytes: HashMap<Arc<str>, usize>,
}

impl Default for CompactionEdgeIndex {
    fn default() -> Self {
        let total = default_compaction_index_max_bytes();
        Self {
            edges_by_id: HashMap::new(),
            by_trace: HashMap::new(),
            trace_owner_tenant: HashMap::new(),
            trace_heads: HashMap::new(),
            by_trace_summary: HashMap::new(),
            compacted_by_edge: HashMap::new(),
            by_trace_referenced: HashMap::new(),
            summary_depth: HashMap::new(),
            approx_mem_bytes: 0,
            max_mem_bytes: total,
            per_tenant_max_mem_bytes: (total / 4).max(1),
            tenant_mem_bytes: HashMap::new(),
        }
    }
}

impl CompactionEdgeIndex {
    #[inline]
    fn effective_per_tenant_cap(&self) -> usize {
        self.per_tenant_max_mem_bytes.min(self.max_mem_bytes).max(1)
    }

    fn intern_trace_id(&self, trace_id: &str) -> Arc<str> {
        if let Some((existing, _)) = self.trace_owner_tenant.get_key_value(trace_id) {
            Arc::clone(existing)
        } else {
            Arc::<str>::from(trace_id)
        }
    }

    fn intern_tenant_id(&self, tenant_id: &str) -> Arc<str> {
        if let Some((existing, _)) = self.tenant_mem_bytes.get_key_value(tenant_id) {
            Arc::clone(existing)
        } else {
            Arc::<str>::from(tenant_id)
        }
    }

    fn estimate_edge_mem_bytes(edge: &CompactionEdge, is_new_trace: bool) -> usize {
        let meta_bytes: usize = edge
            .metadata
            .iter()
            .map(|(k, v)| k.len() + v.len() + 64)
            .sum();
        let edge_bytes = 256usize
            .saturating_add(edge.trace_id.len())
            .saturating_add(edge.tenant_id.len())
            .saturating_add(edge.strategy.len())
            .saturating_add(meta_bytes)
            // Vec<[u8; 32]> (32 B) + compacted_by_edge entry (~96 B) + by_trace_referenced (~48 B)
            .saturating_add(edge.compacted_turn_hashes.len().saturating_mul(176));
        if is_new_trace {
            edge_bytes
                .saturating_add(edge.trace_id.len())
                .saturating_add(edge.tenant_id.len())
                .saturating_add(512)
        } else {
            edge_bytes
        }
    }

    pub(crate) fn recompute_approx_mem_bytes(&mut self) {
        let mut total = 0usize;
        let mut by_tenant: HashMap<Arc<str>, usize> = HashMap::new();
        for (trace, owner) in &self.trace_owner_tenant {
            let sz = trace
                .len()
                .saturating_add(owner.len())
                .saturating_add(512);
            total = total.saturating_add(sz);
            let entry = by_tenant.entry(Arc::clone(owner)).or_insert(0);
            *entry = entry.saturating_add(sz);
        }
        for edge in self.edges_by_id.values() {
            let sz = Self::estimate_edge_mem_bytes(edge, false);
            total = total.saturating_add(sz);
            if let Some(owner) = self.trace_owner_tenant.get(edge.trace_id.as_str()) {
                let entry = by_tenant.entry(Arc::clone(owner)).or_insert(0);
                *entry = entry.saturating_add(sz);
            } else {
                let entry = by_tenant
                    .entry(Arc::<str>::from(edge.tenant_id.as_str()))
                    .or_insert(0);
                *entry = entry.saturating_add(sz);
            }
        }
        self.approx_mem_bytes = total;
        self.tenant_mem_bytes = by_tenant;
    }

    fn check_mem_budget(&self, tenant_id: &str, delta_mem: usize) -> Result<()> {
        if delta_mem == 0 {
            return Ok(());
        }
        let tenant_used = self.tenant_mem_bytes.get(tenant_id).copied().unwrap_or(0);
        let tenant_cap = self.effective_per_tenant_cap();
        if tenant_used.saturating_add(delta_mem) > tenant_cap {
            return Err(DbError::PayloadTooLarge(format!(
                "compaction edge index per-tenant memory budget exceeded for tenant '{tenant_id}' ({tenant_used} + {delta_mem} > {tenant_cap} bytes)"
            )));
        }
        if self.approx_mem_bytes.saturating_add(delta_mem) > self.max_mem_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "compaction edge index memory budget exceeded ({} + {} > {} bytes)",
                self.approx_mem_bytes, delta_mem, self.max_mem_bytes
            )));
        }
        Ok(())
    }

    fn pre_check_edge_and_head(
        &self,
        edge: &CompactionEdge,
        trace_head: Option<[u8; 32]>,
    ) -> Result<()> {
        if edge.trace_id.len() > MAX_COMPACTION_ID_LEN
            || edge.tenant_id.len() > MAX_COMPACTION_ID_LEN
            || edge.strategy.len() > MAX_COMPACTION_ID_LEN
        {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge identifier field exceeds cap ({MAX_COMPACTION_ID_LEN} bytes)"
            )));
        }
        let mut canon = edge.clone();
        canon.edge_id = canon.compute_canonical_id();
        if self.edges_by_id.contains_key(&canon.edge_id) {
            return Ok(());
        }
        let is_new_trace = !self.trace_owner_tenant.contains_key(edge.trace_id.as_str());
        let delta_mem = Self::estimate_edge_mem_bytes(edge, is_new_trace);
        let _ = trace_head;
        self.check_mem_budget(&edge.tenant_id, delta_mem)
    }

    fn validate_and_insert_edge(
        &mut self,
        edge: CompactionEdge,
    ) -> Result<(CompactionEdge, bool)> {
        let enforce_id_cap_512 = !crate::cluster::apply_level::legacy_compaction_id_cap_active();
        let enforce_mem_budget = !crate::cluster::apply_level::is_in_replicated_apply_scope();
        self.validate_and_insert_edge_with_limits(edge, enforce_id_cap_512, enforce_mem_budget)
    }

    fn validate_and_insert_edge_with_limits(
        &mut self,
        mut edge: CompactionEdge,
        enforce_id_cap_512: bool,
        enforce_mem_budget: bool,
    ) -> Result<(CompactionEdge, bool)> {
        if edge.tenant_id.trim().is_empty() {
            return Err(DbError::PermissionDenied(
                "tenant_id must not be empty when recording a CompactionEdge".into(),
            ));
        }
        if edge.trace_id.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "trace_id must not be empty when recording a CompactionEdge".into(),
            ));
        }
        let id_cap = if enforce_id_cap_512 {
            MAX_COMPACTION_ID_LEN
        } else {
            MAX_COMPACTION_STRING_LEN
        };
        if edge.trace_id.len() > id_cap
            || edge.tenant_id.len() > id_cap
            || edge.strategy.len() > id_cap
        {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge identifier field exceeds cap ({id_cap} bytes)"
            )));
        }
        if edge.compacted_turn_hashes.is_empty() {
            return Err(DbError::InvalidArgument(
                "CompactionEdge must compact at least one turn hash".into(),
            ));
        }
        if edge.compacted_turn_hashes.len() > MAX_COMPACTED_TURN_HASHES {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge compacted_turn_hashes {} exceeds cap {MAX_COMPACTED_TURN_HASHES}",
                edge.compacted_turn_hashes.len()
            )));
        }
        if edge.metadata.len() > MAX_COMPACTION_METADATA_ENTRIES {
            return Err(DbError::PayloadTooLarge(format!(
                "CompactionEdge metadata count {} exceeds cap {MAX_COMPACTION_METADATA_ENTRIES}",
                edge.metadata.len()
            )));
        }
        if edge.summary_node_hash == [0u8; 32] {
            return Err(DbError::InvalidArgument(
                "CompactionEdge summary_node_hash must not be zero".into(),
            ));
        }
        if edge.pre_compaction_head == [0u8; 32] {
            return Err(DbError::InvalidArgument(
                "CompactionEdge pre_compaction_head must not be zero".into(),
            ));
        }
        if edge.post_compaction_first_hash == Some([0u8; 32]) {
            return Err(DbError::InvalidArgument(
                "CompactionEdge post_compaction_first_hash must not be zero".into(),
            ));
        }

        // Verify or fill canonical BLAKE3 edge_id.
        let computed_id = edge.compute_canonical_id();
        if edge.edge_id == [0u8; 32] {
            edge.edge_id = computed_id;
        } else if edge.edge_id != computed_id {
            return Err(DbError::InvalidArgument(
                "CompactionEdge edge_id does not match canonical BLAKE3 digest".into(),
            ));
        }

        // Idempotent replay check.
        if let Some(existing) = self.edges_by_id.get(&edge.edge_id) {
            if existing.tenant_id != edge.tenant_id {
                return Err(DbError::PermissionDenied(format!(
                    "compaction edge {} belongs to another tenant",
                    hex_encode(&edge.edge_id)
                )));
            }
            return Ok((existing.clone(), false));
        }

        // Strict fail-closed tenant ownership check per trace.
        let is_new_trace = !self.trace_owner_tenant.contains_key(edge.trace_id.as_str());
        if let Some(owner) = self.trace_owner_tenant.get(edge.trace_id.as_str())
            && owner.as_ref() != edge.tenant_id.as_str()
        {
            return Err(DbError::PermissionDenied(format!(
                "trace '{}' belongs to another tenant; cross-tenant compaction write denied",
                edge.trace_id
            )));
        }

        let delta_mem = Self::estimate_edge_mem_bytes(&edge, is_new_trace);
        if enforce_mem_budget {
            self.check_mem_budget(&edge.tenant_id, delta_mem)?;
        }

        // Self-referential cycle & duplicate-turn checks.
        if edge.summary_node_hash == edge.pre_compaction_head {
            return Err(DbError::InvalidArgument(
                "self-referential compaction edge rejected: summary_node_hash == pre_compaction_head"
                    .into(),
            ));
        }
        let trace_compacted = self.compacted_by_edge.get(edge.trace_id.as_str());
        let mut seen_turns: HashSet<[u8; 32]> =
            HashSet::with_capacity(edge.compacted_turn_hashes.len());
        for &th in &edge.compacted_turn_hashes {
            if th == [0u8; 32] {
                return Err(DbError::InvalidArgument(
                    "CompactionEdge compacted_turn_hashes contains zero hash".into(),
                ));
            }
            if th == edge.summary_node_hash {
                return Err(DbError::InvalidArgument(
                    "self-referential compaction edge rejected: summary_node_hash appears in compacted_turn_hashes"
                        .into(),
                ));
            }
            if !seen_turns.insert(th) {
                return Err(DbError::InvalidArgument(
                    "CompactionEdge compacted_turn_hashes contains duplicate turn hash".into(),
                ));
            }
            if let Some(prev_eid) = trace_compacted.and_then(|m| m.get(&th)) {
                return Err(DbError::InvalidArgument(format!(
                    "diamond compaction edge rejected: turn/summary hash {} in trace '{}' was already compacted by edge {}",
                    hex_encode(&th),
                    edge.trace_id,
                    hex_encode(prev_eid)
                )));
            }
        }
        if let Some(post) = edge.post_compaction_first_hash
            && (post == edge.summary_node_hash
                || post == edge.pre_compaction_head
                || seen_turns.contains(&post))
        {
            return Err(DbError::InvalidArgument(
                "cyclic compaction edge rejected: post_compaction_first_hash references compacted range or summary"
                    .into(),
            ));
        }

        let trace_summaries = self.by_trace_summary.get(edge.trace_id.as_str());
        if trace_summaries.is_some_and(|m| m.contains_key(&edge.summary_node_hash)) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate summary_node_hash {} in trace '{}'",
                hex_encode(&edge.summary_node_hash),
                edge.trace_id
            )));
        }

        let existing_ids = self.by_trace.get(edge.trace_id.as_str());
        let existing_count = existing_ids.map_or(0, Vec::len);
        if existing_count >= MAX_COMPACTION_CHAIN_DEPTH {
            return Err(DbError::InvalidArgument(format!(
                "compaction chain depth exceeds MAX_COMPACTION_CHAIN_DEPTH ({MAX_COMPACTION_CHAIN_DEPTH}) for trace '{}'",
                edge.trace_id
            )));
        }
        if let Some(ids) = existing_ids {
            for eid in ids {
                if let Some(ex) = self.edges_by_id.get(eid)
                    && ex.compaction_seq == edge.compaction_seq
                {
                    return Err(DbError::InvalidArgument(format!(
                        "duplicate compaction_seq {} for trace '{}'",
                        edge.compaction_seq, edge.trace_id
                    )));
                }
            }
        }

        // Fast-path chronological DAG validation vs full iterative Kahn cycle & depth verification.
        let referenced = self.by_trace_referenced.get(edge.trace_id.as_str());
        let summary_unreferenced =
            referenced.is_none_or(|set| !set.contains(&edge.summary_node_hash));
        let post_unreferenced = match edge.post_compaction_first_hash {
            None => true,
            Some(p) => {
                referenced.is_none_or(|set| !set.contains(&p))
                    && !trace_summaries.is_some_and(|m| m.contains_key(&p))
            }
        };

        let computed_depth = if summary_unreferenced && post_unreferenced {
            let mut max_child_depth = 0usize;
            if let Some(depths) = self.summary_depth.get(edge.trace_id.as_str()) {
                if let Some(&d) = depths.get(&edge.pre_compaction_head) {
                    max_child_depth = max_child_depth.max(d);
                }
                for &th in &edge.compacted_turn_hashes {
                    if let Some(&d) = depths.get(&th) {
                        max_child_depth = max_child_depth.max(d);
                    }
                }
            }
            let d = max_child_depth.saturating_add(1);
            if d > MAX_COMPACTION_CHAIN_DEPTH {
                return Err(DbError::InvalidArgument(format!(
                    "compaction chain depth {d} exceeds MAX_COMPACTION_CHAIN_DEPTH ({MAX_COMPACTION_CHAIN_DEPTH})"
                )));
            }
            Some(d)
        } else {
            None
        };

        // Out-of-order insertion: run full iterative Kahn topological sort over all edges in trace.
        let updated_depths: Option<Vec<([u8; 32], usize)>> = if computed_depth.is_none() {
            let mut all_trace_edges: Vec<&CompactionEdge> = Vec::with_capacity(existing_count + 1);
            if let Some(ids) = existing_ids {
                for eid in ids {
                    if let Some(e) = self.edges_by_id.get(eid) {
                        all_trace_edges.push(e);
                    }
                }
            }
            all_trace_edges.push(&edge);
            let m = all_trace_edges.len();
            let mut sum_to_idx: HashMap<[u8; 32], usize> = HashMap::with_capacity(m);
            let mut post_to_idx: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
            for (i, e) in all_trace_edges.iter().enumerate() {
                sum_to_idx.insert(e.summary_node_hash, i);
                if let Some(p) = e.post_compaction_first_hash {
                    post_to_idx.entry(p).or_default().push(i);
                }
            }
            // Build directed graph: edge i -> j means compaction i depends on compaction j
            // (so j must come strictly before i in topological order!).
            // Track both full dependency graph (for cycles) and direct summary nesting (for depth).
            let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); m];
            let mut out_deg: Vec<usize> = vec![0; m];
            let mut nest_deps: Vec<Vec<usize>> = vec![Vec::new(); m];
            for (i, e) in all_trace_edges.iter().enumerate() {
                let mut seen_dep: HashSet<usize> = HashSet::new();
                let mut seen_nest: HashSet<usize> = HashSet::new();
                let mut consider_target = |t: [u8; 32]| {
                    if let Some(&j) = sum_to_idx.get(&t) {
                        if seen_nest.insert(j) {
                            nest_deps[i].push(j);
                        }
                        if seen_dep.insert(j) {
                            rev_adj[j].push(i);
                            out_deg[i] += 1;
                        }
                    }
                    if let Some(js) = post_to_idx.get(&t) {
                        for &j in js {
                            if seen_dep.insert(j) {
                                rev_adj[j].push(i);
                                out_deg[i] += 1;
                            }
                        }
                    }
                };
                consider_target(e.pre_compaction_head);
                for &th in &e.compacted_turn_hashes {
                    consider_target(th);
                }
            }

            let mut queue: Vec<usize> = Vec::with_capacity(m);
            for (i, &deg) in out_deg.iter().enumerate() {
                if deg == 0 {
                    queue.push(i);
                }
            }
            let mut depths = vec![1usize; m];
            let mut visited = 0usize;
            let mut q_head = 0usize;
            while q_head < queue.len() {
                let j = queue[q_head];
                q_head += 1;
                visited += 1;
                let mut d = 1usize;
                for &dep in &nest_deps[j] {
                    d = d.max(depths[dep].saturating_add(1));
                }
                if d > MAX_COMPACTION_CHAIN_DEPTH {
                    return Err(DbError::InvalidArgument(format!(
                        "compaction chain depth {d} exceeds MAX_COMPACTION_CHAIN_DEPTH ({MAX_COMPACTION_CHAIN_DEPTH})"
                    )));
                }
                depths[j] = d;
                for &parent_i in &rev_adj[j] {
                    out_deg[parent_i] -= 1;
                    if out_deg[parent_i] == 0 {
                        queue.push(parent_i);
                    }
                }
            }
            if visited != m {
                return Err(DbError::InvalidArgument(format!(
                    "cyclic compaction edge rejected in trace '{}'",
                    edge.trace_id
                )));
            }
            let pairs: Vec<([u8; 32], usize)> = all_trace_edges
                .iter()
                .enumerate()
                .map(|(i, e)| (e.summary_node_hash, depths[i]))
                .collect();
            Some(pairs)
        } else {
            None
        };

        // Commit into in-memory indexes using one interned `Arc<str>` key per trace.
        let trace_key = self.intern_trace_id(&edge.trace_id);
        let edge_id = edge.edge_id;
        let summary_hash = edge.summary_node_hash;
        self.trace_owner_tenant
            .entry(Arc::clone(&trace_key))
            .or_insert_with(|| Arc::<str>::from(edge.tenant_id.as_str()));
        {
            let ref_set = self
                .by_trace_referenced
                .entry(Arc::clone(&trace_key))
                .or_default();
            ref_set.insert(edge.pre_compaction_head);
            for &th in &edge.compacted_turn_hashes {
                ref_set.insert(th);
            }
            if let Some(p) = edge.post_compaction_first_hash {
                ref_set.insert(p);
            }
        }
        self.by_trace_summary
            .entry(Arc::clone(&trace_key))
            .or_default()
            .insert(summary_hash, edge_id);
        {
            let compacted_map = self
                .compacted_by_edge
                .entry(Arc::clone(&trace_key))
                .or_default();
            compacted_map.reserve(edge.compacted_turn_hashes.len());
            for &th in &edge.compacted_turn_hashes {
                compacted_map.insert(th, edge_id);
            }
        }
        if let Some(d) = computed_depth {
            self.summary_depth
                .entry(Arc::clone(&trace_key))
                .or_default()
                .insert(summary_hash, d);
        } else if let Some(pairs) = updated_depths {
            let depth_map = self
                .summary_depth
                .entry(Arc::clone(&trace_key))
                .or_default();
            for (sh, d) in pairs {
                depth_map.insert(sh, d);
            }
        }
        self.edges_by_id.insert(edge_id, edge.clone());
        let trace_list = self.by_trace.entry(trace_key).or_default();
        trace_list.push(edge_id);
        trace_list.sort_by(|a, b| {
            let ea = &self.edges_by_id[a];
            let eb = &self.edges_by_id[b];
            ea.compaction_seq
                .cmp(&eb.compaction_seq)
                .then_with(|| ea.timestamp_ns.cmp(&eb.timestamp_ns))
                .then_with(|| ea.edge_id.cmp(&eb.edge_id))
        });
        let tenant_key = self.intern_tenant_id(&edge.tenant_id);
        self.approx_mem_bytes = self.approx_mem_bytes.saturating_add(delta_mem);
        let t_used = self.tenant_mem_bytes.entry(tenant_key).or_insert(0);
        *t_used = t_used.saturating_add(delta_mem);

        Ok((edge, true))
    }

    fn set_trace_head(&mut self, trace_id: &str, tenant_id: &str, head: [u8; 32]) -> Result<()> {
        let enforce_id_cap_512 = !crate::cluster::apply_level::legacy_compaction_id_cap_active();
        let enforce_mem_budget = !crate::cluster::apply_level::is_in_replicated_apply_scope();
        self.set_trace_head_with_limits(
            trace_id,
            tenant_id,
            head,
            enforce_id_cap_512,
            enforce_mem_budget,
        )
    }

    fn set_trace_head_with_limits(
        &mut self,
        trace_id: &str,
        tenant_id: &str,
        head: [u8; 32],
        enforce_id_cap_512: bool,
        enforce_mem_budget: bool,
    ) -> Result<()> {
        if tenant_id.trim().is_empty() {
            return Err(DbError::PermissionDenied(
                "tenant_id must not be empty when recording a trace head".into(),
            ));
        }
        if trace_id.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "trace_id must not be empty when recording a trace head".into(),
            ));
        }
        let id_cap = if enforce_id_cap_512 {
            MAX_COMPACTION_ID_LEN
        } else {
            MAX_COMPACTION_STRING_LEN
        };
        if trace_id.len() > id_cap || tenant_id.len() > id_cap {
            return Err(DbError::PayloadTooLarge(format!(
                "trace head identifier exceeds cap ({id_cap} bytes)"
            )));
        }
        if head == [0u8; 32] {
            return Err(DbError::InvalidArgument(
                "trace head hash must not be zero".into(),
            ));
        }
        let is_new_trace = !self.trace_owner_tenant.contains_key(trace_id);
        if let Some(owner) = self.trace_owner_tenant.get(trace_id)
            && owner.as_ref() != tenant_id
        {
            return Err(DbError::PermissionDenied(format!(
                "trace '{trace_id}' belongs to another tenant; cross-tenant head update denied"
            )));
        }
        let delta_mem = if is_new_trace {
            trace_id.len().saturating_add(tenant_id.len()).saturating_add(512)
        } else {
            0
        };
        if enforce_mem_budget && delta_mem > 0 {
            self.check_mem_budget(tenant_id, delta_mem)?;
        }
        let trace_key = self.intern_trace_id(trace_id);
        let tenant_key = self.intern_tenant_id(tenant_id);
        self.trace_owner_tenant
            .entry(Arc::clone(&trace_key))
            .or_insert_with(|| Arc::clone(&tenant_key));
        self.trace_heads.insert(trace_key, head);
        if delta_mem > 0 {
            self.approx_mem_bytes = self.approx_mem_bytes.saturating_add(delta_mem);
            let t_used = self.tenant_mem_bytes.entry(tenant_key).or_insert(0);
            *t_used = t_used.saturating_add(delta_mem);
        }
        Ok(())
    }

    fn trace_head(&self, trace_id: &str, tenant_id: &str) -> Result<Option<[u8; 32]>> {
        if tenant_id.trim().is_empty() {
            return Err(DbError::PermissionDenied(
                "tenant_id must not be empty for trace head lookup".into(),
            ));
        }
        if let Some(owner) = self.trace_owner_tenant.get(trace_id)
            && owner.as_ref() != tenant_id
        {
            return Err(DbError::PermissionDenied(format!(
                "trace '{trace_id}' belongs to another tenant; cross-tenant read denied"
            )));
        }
        Ok(self.trace_heads.get(trace_id).copied())
    }

    fn edges_for_trace(&self, trace_id: &str, tenant_id: &str) -> Result<Vec<CompactionEdge>> {
        if tenant_id.trim().is_empty() {
            return Err(DbError::PermissionDenied(
                "tenant_id must not be empty for compaction edge queries".into(),
            ));
        }
        if let Some(owner) = self.trace_owner_tenant.get(trace_id)
            && owner.as_ref() != tenant_id
        {
            return Err(DbError::PermissionDenied(format!(
                "trace '{trace_id}' belongs to another tenant; cross-tenant compaction read denied"
            )));
        }
        let Some(ids) = self.by_trace.get(trace_id) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(ids.len());
        for eid in ids {
            if let Some(edge) = self.edges_by_id.get(eid) {
                if edge.tenant_id != tenant_id {
                    return Err(DbError::PermissionDenied(format!(
                        "trace '{trace_id}' compaction edge belongs to another tenant"
                    )));
                }
                out.push(edge.clone());
            }
        }
        Ok(out)
    }

    fn all_edges(&self, tenant_filter: Option<&str>) -> Result<Vec<CompactionEdge>> {
        if let Some(t) = tenant_filter
            && t.trim().is_empty()
        {
            return Err(DbError::PermissionDenied(
                "tenant_filter must not be empty".into(),
            ));
        }
        let mut out: Vec<CompactionEdge> = self
            .edges_by_id
            .values()
            .filter(|e| tenant_filter.is_none_or(|t| e.tenant_id == t))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.tenant_id
                .cmp(&b.tenant_id)
                .then_with(|| a.trace_id.cmp(&b.trace_id))
                .then_with(|| a.compaction_seq.cmp(&b.compaction_seq))
                .then_with(|| a.timestamp_ns.cmp(&b.timestamp_ns))
                .then_with(|| a.edge_id.cmp(&b.edge_id))
        });
        Ok(out)
    }

    fn get_edge(&self, edge_id: &[u8; 32], tenant_id: &str) -> Result<Option<CompactionEdge>> {
        if tenant_id.trim().is_empty() {
            return Err(DbError::PermissionDenied(
                "tenant_id must not be empty for compaction edge lookup".into(),
            ));
        }
        let Some(edge) = self.edges_by_id.get(edge_id) else {
            return Ok(None);
        };
        if edge.tenant_id != tenant_id {
            return Err(DbError::PermissionDenied(format!(
                "compaction edge {} belongs to another tenant",
                hex_encode(edge_id)
            )));
        }
        Ok(Some(edge.clone()))
    }
}

fn parse_compaction_edges_log_bytes(
    data: &[u8],
    key_ring: Option<&KeyRing>,
    index: &mut CompactionEdgeIndex,
) -> Result<usize> {
    let active_kr = key_ring.filter(|kr| kr.has_master_key());

    let mut pos = 0usize;
    let mut valid_end = 0usize;
    while pos + COMPACTION_EDGE_HEADER_LEN <= data.len() {
        let hdr = &data[pos..pos + COMPACTION_EDGE_HEADER_LEN];
        if &hdr[0..4] != COMPACTION_EDGE_LOG_MAGIC {
            // Only tolerate all-zero trailing preallocation padding with no subsequent frame magic.
            if data[pos] == 0 && data[pos..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(DbError::Corruption(format!(
                "corrupt compaction_edges.log header magic at offset {pos}"
            )));
        }
        let flags = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let payload_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        if payload_len > MAX_COMPACTION_EDGE_RECORD_BYTES {
            return Err(DbError::Corruption(format!(
                "corrupt compaction_edges.log payload_len {payload_len} exceeds cap {MAX_COMPACTION_EDGE_RECORD_BYTES} at offset {pos}"
            )));
        }
        let Some(frame_end) = pos
            .checked_add(COMPACTION_EDGE_HEADER_LEN)
            .and_then(|v| v.checked_add(payload_len))
        else {
            return Err(DbError::Corruption(format!(
                "corrupt compaction_edges.log frame length overflow at offset {pos}"
            )));
        };
        if frame_end > data.len() {
            // Distinguish genuine EOF torn tail from mid-file length tampering (subsequent TCE1 magic present).
            let has_later_magic = data[pos + COMPACTION_EDGE_LOG_MAGIC.len()..]
                .windows(COMPACTION_EDGE_LOG_MAGIC.len())
                .any(|w| w == COMPACTION_EDGE_LOG_MAGIC);
            if has_later_magic {
                return Err(DbError::Corruption(format!(
                    "compaction_edges.log mid-file length tamper at offset {pos} (frame_end={frame_end} > len={})",
                    data.len()
                )));
            }
            // Genuine EOF torn tail write -> caller may truncate cleanly.
            break;
        }
        let mut aad_tag = [0u8; 32];
        aad_tag.copy_from_slice(&hdr[12..44]);
        let stored_crc = u32::from_le_bytes(hdr[44..48].try_into().unwrap());
        let payload = &data[pos + COMPACTION_EDGE_HEADER_LEN..frame_end];
        let calc_crc = crc32c_append(crc32c(&hdr[0..44]), payload);
        if calc_crc != stored_crc {
            return Err(DbError::Corruption(format!(
                "compaction_edges.log CRC32C mismatch at offset {pos} (stored=0x{stored_crc:08x}, calc=0x{calc_crc:08x})"
            )));
        }

        let is_enc_flag = (flags & COMPACTION_FLAG_ENCRYPTED) != 0;
        let kind_flags = flags & COMPACTION_KIND_MASK;
        let plaintext: Vec<u8>;
        let raw_slice: &[u8] = if let Some(kr) = active_kr {
            if !is_enc_flag || !crate::crypto::aead::is_aead_envelope(payload) {
                return Err(DbError::Corruption(
                    "plaintext compaction_edges.log record rejected while KMS KeyRing master key is configured (downgrade protection)"
                        .into(),
                ));
            }
            let aad = compaction_frame_aad(kind_flags, &aad_tag);
            plaintext = kr.decrypt(&aad, payload)?;
            &plaintext
        } else if is_enc_flag || crate::crypto::aead::is_aead_envelope(payload) {
            return Err(DbError::Corruption(
                "compaction_edges.log record is AEAD-encrypted but no KMS KeyRing master key was configured"
                    .into(),
            ));
        } else {
            payload
        };

        match kind_flags {
            COMPACTION_KIND_EDGE => {
                let edge = CompactionEdge::decode_binary(raw_slice)?;
                if edge.edge_id != aad_tag {
                    return Err(DbError::Corruption(
                        "compaction_edges.log frame AAD edge_id mismatch".into(),
                    ));
                }
                let _ = index.validate_and_insert_edge_with_limits(edge, false, false)?;
            }
            COMPACTION_KIND_TRACE_HEAD => {
                let (trace_id, tenant_id, head) = decode_trace_head_binary(raw_slice)?;
                let expected_tag = trace_head_aad_tag(&tenant_id, &trace_id, &head);
                if expected_tag != aad_tag {
                    return Err(DbError::Corruption(
                        "compaction_edges.log trace_head frame AAD mismatch".into(),
                    ));
                }
                index.set_trace_head_with_limits(&trace_id, &tenant_id, head, false, false)?;
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "unknown compaction_edges.log record kind 0x{other:x}"
                )));
            }
        }

        pos = frame_end;
        valid_end = pos;
    }

    if valid_end < data.len() {
        let rem = &data[valid_end..];
        if rem.len() < COMPACTION_EDGE_HEADER_LEN {
            let prefix_len = rem.len().min(COMPACTION_EDGE_LOG_MAGIC.len());
            let is_torn_magic = rem[..prefix_len] == COMPACTION_EDGE_LOG_MAGIC[..prefix_len];
            let is_zero_pad = rem.iter().all(|&b| b == 0);
            if !is_torn_magic && !is_zero_pad {
                return Err(DbError::Corruption(format!(
                    "corrupt trailing bytes in compaction_edges.log at offset {valid_end}"
                )));
            }
        }
    }

    Ok(valid_end)
}

/// Returns `true` when `live_bytes` (e.g. rewritten by KMS key rotation) decodes cleanly under
/// `key_ring` and semantically contains every compaction edge and trace-head owner present in
/// `tape_bytes`, so tape restore can safely keep the newer live `compaction_edges.log` instead of
/// failing on ciphertext divergence (`TRA-19`).
pub(crate) fn compaction_edges_log_is_semantic_subset(
    tape_bytes: &[u8],
    live_bytes: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<bool> {
    let mut tape_idx = CompactionEdgeIndex::default();
    let tape_valid = parse_compaction_edges_log_bytes(tape_bytes, key_ring, &mut tape_idx)?;
    if tape_valid != tape_bytes.len() {
        return Ok(false);
    }
    let mut live_idx = CompactionEdgeIndex::default();
    let live_valid = parse_compaction_edges_log_bytes(live_bytes, key_ring, &mut live_idx)?;
    if live_valid != live_bytes.len() {
        return Ok(false);
    }
    for (edge_id, tape_edge) in &tape_idx.edges_by_id {
        let Some(live_edge) = live_idx.edges_by_id.get(edge_id) else {
            return Ok(false);
        };
        if tape_edge.encode_binary()? != live_edge.encode_binary()? {
            return Ok(false);
        }
    }
    for (trace_id, tape_tenant) in &tape_idx.trace_owner_tenant {
        let Some(live_tenant) = live_idx.trace_owner_tenant.get(trace_id) else {
            return Ok(false);
        };
        if live_tenant != tape_tenant {
            return Ok(false);
        }
    }
    for trace_id in tape_idx.trace_heads.keys() {
        if !live_idx.trace_heads.contains_key(trace_id) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn load_compaction_edges_log(
    path: &Path,
    key_ring: Option<&KeyRing>,
    index: &mut CompactionEdgeIndex,
) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let mut f = File::open(path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let replayed = data.len() as u64;
    let valid_end = parse_compaction_edges_log_bytes(&data, key_ring, index)?;

    if valid_end < data.len() {
        let tf = OpenOptions::new().write(true).open(path)?;
        tf.set_len(valid_end as u64)?;
        tf.sync_data()?;
    }

    Ok(replayed)
}

fn rollback_inserted_compaction_edge(idx: &mut CompactionEdgeIndex, edge: &CompactionEdge) {
    idx.edges_by_id.remove(&edge.edge_id);
    if let Some(summaries) = idx.by_trace_summary.get_mut(edge.trace_id.as_str()) {
        summaries.remove(&edge.summary_node_hash);
        if summaries.is_empty() {
            idx.by_trace_summary.remove(edge.trace_id.as_str());
        }
    }
    if let Some(compacted) = idx.compacted_by_edge.get_mut(edge.trace_id.as_str()) {
        for &th in &edge.compacted_turn_hashes {
            compacted.remove(&th);
        }
        if compacted.is_empty() {
            idx.compacted_by_edge.remove(edge.trace_id.as_str());
        }
    }
    if let Some(depths) = idx.summary_depth.get_mut(edge.trace_id.as_str()) {
        depths.remove(&edge.summary_node_hash);
        if depths.is_empty() {
            idx.summary_depth.remove(edge.trace_id.as_str());
        }
    }
    if let Some(list) = idx.by_trace.get_mut(edge.trace_id.as_str()) {
        list.retain(|id| *id != edge.edge_id);
        if list.is_empty() {
            idx.by_trace.remove(edge.trace_id.as_str());
            idx.by_trace_referenced.remove(edge.trace_id.as_str());
            if !idx.trace_heads.contains_key(edge.trace_id.as_str()) {
                idx.trace_owner_tenant.remove(edge.trace_id.as_str());
            }
        }
    }
    idx.recompute_approx_mem_bytes();
}

#[derive(Debug, Default, Clone)]
pub struct MerkleDagStats {
    pub unique_chunks: usize,
    pub unique_dag_nodes: usize,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub total_message_refs: u64,
    pub deduplicated_message_refs: u64,
    pub ram_index_entries: usize,
    pub disk_index_entries: u64,
    /// Bytes of packfile + `dag_nodes.log` replayed on `open()` (0 when booted from a fresh `checkpoint.meta`!).
    pub replayed_log_bytes: u64,
}

impl MerkleDagStats {
    pub fn dedup_savings_ratio(&self) -> f64 {
        if self.total_physical_bytes == 0 {
            1.0
        } else {
            (self.total_logical_bytes as f64) / (self.total_physical_bytes as f64)
        }
    }
}

#[derive(Debug, Clone)]
pub struct CacheStepDiagnosis {
    pub span_id: SpanId,
    pub step_index: u32,
    pub total_messages: u32,
    pub total_tokens: u64,
    pub shared_prefix_messages: u32,
    pub shared_prefix_tokens: u64,
    pub cache_hit_rate: f64,
    pub cache_busted: bool,
    pub bust_reason: Option<String>,
    pub invalidated_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct PromptCacheReport {
    pub turns_analyzed: usize,
    pub total_prompt_tokens: u64,
    pub total_reusable_prefix_tokens: u64,
    pub overall_prefix_reuse_rate: f64,
    pub cache_bust_count: usize,
    pub steps: Vec<CacheStepDiagnosis>,
}

/// Telemetry returned by [`MerkleReadHandle::search_dag_heads_ascii_ci`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MerkleDagSearchStats {
    /// Total logical DAG node evaluations across all input `(trace_id, head)` chains.
    /// Always satisfies `nodes_visited == unique_chunks_scanned + duplicate_chunks_skipped`.
    pub nodes_visited: u64,
    /// Number of distinct `chunk_hash` blobs actually decompressed & scanned.
    pub unique_chunks_scanned: u64,
    /// Number of DAG node evaluations resolved without decompressing/scanning a blob
    /// (via `node_hit` prefix memoization, cross-branch `chunk_hit` memoization, or ancestor-hit short-circuit).
    pub duplicate_chunks_skipped: u64,
}

struct MerkleReadIndex {
    chunks: HashMap<Hash256, ChunkLocation>,
    nodes: HashMap<Hash256, DagNode>,
    /// Quarantined chunk hashes whose on-disk pack frame failed integrity verification during open.
    /// Reads for these hashes fail loudly with `DbError::Corruption` instead of returning `NotFound`
    /// or silently serving corrupt bytes, while unaffected chunks remain readable.
    corrupted_chunks: HashMap<Hash256, String>,
    /// Unflushed solid-block staging buffer (immediately readable & deduplicatable before disk flush!).
    staged_raw: Vec<u8>,
    staged_entries: Vec<(Hash256, u32, u32)>,
    staged_index: HashMap<Hash256, (usize, usize)>,
    /// True byte- and entry-bounded LRU cache (`hash -> (payload, last_access_tick)`).
    blob_cache: HashMap<Hash256, (Vec<u8>, u64)>,
    /// Ordered `(last_access_tick, hash)` index for O(log N) exact LRU eviction from `blob_cache`.
    blob_cache_lru: std::collections::BTreeSet<(u64, Hash256)>,
    /// Byte-bounded LRU cache of decompressed solid Zstd blocks (`(pack_id, offset) -> (Arc<raw>, tick)`).
    #[allow(clippy::type_complexity)]
    solid_block_cache: HashMap<(u32, u64), (Arc<Vec<u8>>, u64)>,
    /// Bounded LRU cache of parsed `ZDF2` seekable-frame metadata + digested `DecoderDictionary`s.
    #[allow(clippy::type_complexity)]
    dict_meta_cache: HashMap<(u32, u64), (Arc<SeekableDictBlockMeta>, u64)>,
    /// Byte-bounded LRU cache of individual decompressed `64 KiB` `ZDF2` frames
    /// (`(pack_id, block_offset, frame_idx) -> (Arc<raw_frame>, tick)`).
    #[allow(clippy::type_complexity)]
    solid_frame_cache: HashMap<(u32, u64, u32), (Arc<Vec<u8>>, u64)>,
    /// Cumulative uncompressed bytes decompressed from solid/seekable Merkle blocks (observability).
    solid_bytes_decompressed: AtomicU64,
    /// Cumulative individual `64 KiB` `ZDF2` seekable frames decompressed (observability).
    dict_frames_decompressed: AtomicU64,
    /// Cumulative payload chunk reads issued through `read_blob` / `read_blobs_batch` (observability).
    chunk_reads: AtomicU64,
    lru_tick: u64,
    cache_bytes: usize,
    max_cache_entries: usize,
    max_cache_bytes: usize,
    solid_cache_bytes: usize,
    max_solid_cache_bytes: usize,
}

impl MerkleReadIndex {
    fn cache_insert(&mut self, hash: Hash256, data: Vec<u8>) {
        let len = data.len();
        if len > 256 * 1024 || len > self.max_cache_bytes {
            return;
        }
        self.lru_tick = self.lru_tick.wrapping_add(1);
        let tick = self.lru_tick;
        if let Some((old, old_tick)) = self.blob_cache.insert(hash, (data, tick)) {
            self.blob_cache_lru.remove(&(old_tick, hash));
            self.cache_bytes = self.cache_bytes.saturating_sub(old.len());
        }
        self.blob_cache_lru.insert((tick, hash));
        self.cache_bytes = self.cache_bytes.saturating_add(len);
        // Evict strictly the oldest (least-recently-used) entries until within both caps!
        while self.blob_cache.len() > self.max_cache_entries
            || self.cache_bytes > self.max_cache_bytes
        {
            let Some((_, victim)) = self.blob_cache_lru.pop_first() else {
                break;
            };
            if let Some((evicted, _)) = self.blob_cache.remove(&victim) {
                self.cache_bytes = self.cache_bytes.saturating_sub(evicted.len());
            }
        }
    }

    fn solid_cache_insert(&mut self, key: (u32, u64), block: Arc<Vec<u8>>) {
        let len = block.len();
        if len > self.max_solid_cache_bytes {
            return;
        }
        self.lru_tick = self.lru_tick.wrapping_add(1);
        let tick = self.lru_tick;
        if let Some((old, _)) = self.solid_block_cache.insert(key, (block, tick)) {
            self.solid_cache_bytes = self.solid_cache_bytes.saturating_sub(old.len());
        }
        self.solid_cache_bytes = self.solid_cache_bytes.saturating_add(len);
        while self.solid_cache_bytes > self.max_solid_cache_bytes {
            let oldest_blk = self
                .solid_block_cache
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(&k, (_, t))| (k, *t));
            let oldest_frm = self
                .solid_frame_cache
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(&k, (_, t))| (k, *t));
            match (oldest_blk, oldest_frm) {
                (Some((bk, bt)), Some((fk, ft))) => {
                    if bt <= ft {
                        if let Some((evicted, _)) = self.solid_block_cache.remove(&bk) {
                            self.solid_cache_bytes =
                                self.solid_cache_bytes.saturating_sub(evicted.len());
                        }
                    } else if let Some((evicted, _)) = self.solid_frame_cache.remove(&fk) {
                        self.solid_cache_bytes =
                            self.solid_cache_bytes.saturating_sub(evicted.len());
                    }
                }
                (Some((bk, _)), None) => {
                    if let Some((evicted, _)) = self.solid_block_cache.remove(&bk) {
                        self.solid_cache_bytes =
                            self.solid_cache_bytes.saturating_sub(evicted.len());
                    }
                }
                (None, Some((fk, _))) => {
                    if let Some((evicted, _)) = self.solid_frame_cache.remove(&fk) {
                        self.solid_cache_bytes =
                            self.solid_cache_bytes.saturating_sub(evicted.len());
                    }
                }
                (None, None) => break,
            }
        }
    }

    fn dict_meta_cache_insert(&mut self, key: (u32, u64), meta: Arc<SeekableDictBlockMeta>) {
        self.lru_tick = self.lru_tick.wrapping_add(1);
        let tick = self.lru_tick;
        self.dict_meta_cache.insert(key, (meta, tick));
        while self.dict_meta_cache.len() > DICT_META_CACHE_MAX_ENTRIES {
            let Some((&victim, _)) = self.dict_meta_cache.iter().min_by_key(|(_, (_, t))| *t)
            else {
                break;
            };
            self.dict_meta_cache.remove(&victim);
        }
    }

    fn solid_frame_cache_insert(&mut self, key: (u32, u64, u32), frame: Arc<Vec<u8>>) {
        let len = frame.len();
        if len > self.max_solid_cache_bytes {
            return;
        }
        self.lru_tick = self.lru_tick.wrapping_add(1);
        let tick = self.lru_tick;
        if let Some((old, _)) = self.solid_frame_cache.insert(key, (frame, tick)) {
            self.solid_cache_bytes = self.solid_cache_bytes.saturating_sub(old.len());
        }
        self.solid_cache_bytes = self.solid_cache_bytes.saturating_add(len);
        while self.solid_cache_bytes > self.max_solid_cache_bytes {
            let oldest_blk = self
                .solid_block_cache
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(&k, (_, t))| (k, *t));
            let oldest_frm = self
                .solid_frame_cache
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(&k, (_, t))| (k, *t));
            match (oldest_blk, oldest_frm) {
                (Some((bk, bt)), Some((fk, ft))) => {
                    if bt <= ft {
                        if let Some((evicted, _)) = self.solid_block_cache.remove(&bk) {
                            self.solid_cache_bytes =
                                self.solid_cache_bytes.saturating_sub(evicted.len());
                        }
                    } else if let Some((evicted, _)) = self.solid_frame_cache.remove(&fk) {
                        self.solid_cache_bytes =
                            self.solid_cache_bytes.saturating_sub(evicted.len());
                    }
                }
                (Some((bk, _)), None) => {
                    if let Some((evicted, _)) = self.solid_block_cache.remove(&bk) {
                        self.solid_cache_bytes =
                            self.solid_cache_bytes.saturating_sub(evicted.len());
                    }
                }
                (None, Some((fk, _))) => {
                    if let Some((evicted, _)) = self.solid_frame_cache.remove(&fk) {
                        self.solid_cache_bytes =
                            self.solid_cache_bytes.saturating_sub(evicted.len());
                    }
                }
                (None, None) => break,
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RemoteChunkLoc {
    /// Bit 31 (`SOLID_PACK_BIT`) set => chunk lives inside a remote solid Zstd block at `offset`
    /// in `pack_(pack_id & !SOLID_PACK_BIT).tpak`, with `comp_len` storing `inner_off` inside
    /// the decompressed solid block and `raw_len` storing the chunk's raw byte length.
    /// Bit 31 clear => standalone chunk record at `offset` with `comp_len` payload bytes.
    pack_id: u32,
    offset: u64,
    raw_len: u32,
    comp_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct RemoteSolidBlockLoc {
    offset: u64,
    block_raw_len: u32,
    block_comp_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct RemoteDagLoc {
    pack_id: u32,
    offset: u64,
}

/// Maximum cached remote `DagNode` entries per `RemotePackDirectory` (~5 MiB ceiling).
const REMOTE_DAG_CACHE_MAX_ENTRIES: usize = 65_536;
/// Maximum contiguous byte span prefetched around a cold remote `DagNode` (`64 KiB`).
const REMOTE_DAG_PREFETCH_MAX_BYTES: u64 = 64 * 1024;
/// Maximum parallel pack / `.tidx` worker threads during cold remote Merkle hydration.
const REMOTE_MERKLE_PARALLEL_CONCURRENCY: usize = 16;

#[derive(Default)]
struct RemotePackRefreshState {
    in_flight: bool,
    generation: u64,
    last_loaded: usize,
}

#[derive(Default)]
struct RemotePackRefreshGate {
    state: Mutex<RemotePackRefreshState>,
    condvar: Condvar,
}

struct RefreshFlightGuard<'a> {
    gate: &'a RemotePackRefreshGate,
    completed_loaded: Option<usize>,
}

impl Drop for RefreshFlightGuard<'_> {
    fn drop(&mut self) {
        let mut st = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        st.in_flight = false;
        st.generation = st.generation.wrapping_add(1);
        st.last_loaded = self.completed_loaded.unwrap_or(0);
        self.gate.condvar.notify_all();
    }
}

fn spawn_remote_pack_dir_prewarm_impl(
    remote_store: &Option<(Arc<dyn ObjectStore>, String)>,
    remote_packs: &Arc<RwLock<RemotePackDirectory>>,
    remote_refresh_gate: &Arc<RemotePackRefreshGate>,
    remote_prewarm_started: &Arc<AtomicBool>,
    shutdown: &Arc<AtomicBool>,
    prelisted_tidx_keys: Option<Vec<(u32, String)>>,
) {
    let Some((store, prefix)) = remote_store.as_ref() else {
        return;
    };
    if shutdown.load(Ordering::Acquire) {
        return;
    }
    if remote_prewarm_started
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let dir_weak: Weak<RwLock<RemotePackDirectory>> = Arc::downgrade(remote_packs);
    let gate_weak: Weak<RemotePackRefreshGate> = Arc::downgrade(remote_refresh_gate);
    let shutdown_bg = Arc::clone(shutdown);
    let store_bg = Arc::clone(store);
    let prefix_bg = prefix.clone();
    let spawn_res = std::thread::Builder::new()
        .name("trajectdb-merkle-prewarm".into())
        .spawn(move || {
            if shutdown_bg.load(Ordering::Acquire) {
                return;
            }
            let (Some(dir_lock), Some(gate)) = (dir_weak.upgrade(), gate_weak.upgrade()) else {
                return;
            };
            let _ = refresh_remote_pack_dir_inner(
                &dir_lock,
                &gate,
                store_bg.as_ref(),
                &prefix_bg,
                prelisted_tidx_keys,
                Some(&shutdown_bg),
                true,
            );
        });
    if spawn_res.is_err() {
        remote_prewarm_started.store(false, Ordering::Release);
    }
}

#[derive(Default)]
struct RemotePackDirectory {
    loaded_pack_ids: HashSet<u32>,
    chunks: HashMap<Hash256, RemoteChunkLoc>,
    nodes: HashMap<Hash256, RemoteDagLoc>,
    /// `(real_pack_id, block_offset) -> (block_raw_len, block_comp_len)` for MTIX v2 solid blocks.
    solid_blocks: HashMap<(u32, u64), (u32, u32)>,
    /// Sorted DAG record byte offsets per remote pack for single-RTT contiguous DAG window prefetch.
    pack_dag_offsets: HashMap<u32, Vec<u64>>,
    /// Bounded cache of CRC-verified remote `DagNode`s so repeated cold prefix walks hit RAM in O(1).
    dag_cache: HashMap<Hash256, DagNode>,
}

impl RemotePackDirectory {
    fn insert_pack(
        &mut self,
        pid: u32,
        chunk_locs: Vec<(Hash256, RemoteChunkLoc)>,
        dag_locs: Vec<(Hash256, RemoteDagLoc)>,
        solid_blocks: Vec<RemoteSolidBlockLoc>,
    ) {
        if !self.loaded_pack_ids.insert(pid) {
            return;
        }
        for sb in solid_blocks {
            self.solid_blocks
                .insert((pid, sb.offset), (sb.block_raw_len, sb.block_comp_len));
        }
        for (h, loc) in chunk_locs {
            self.chunks.insert(h, loc);
        }
        let mut dag_offsets = Vec::with_capacity(dag_locs.len());
        for (h, loc) in dag_locs {
            dag_offsets.push(loc.offset);
            self.nodes.insert(h, loc);
        }
        dag_offsets.sort_unstable();
        dag_offsets.dedup();
        if !dag_offsets.is_empty() {
            self.pack_dag_offsets.insert(pid, dag_offsets);
        }
    }
}

/// Query-local index of stateless messages. Never populate the shared chunk cache or
/// write to local packs when reading a stateless trace.
#[derive(Default)]
struct InlinePromptDag {
    nodes: HashMap<Hash256, DagNode>,
    chunks: HashMap<Hash256, Vec<u8>>,
}

/// Lock-free (with respect to `DbInner`) cloneable handle for hydrating spans from local packfiles,
/// bounded disk-backed Merkle indexes, or remote S3 ObjectStore WITHOUT holding the global database lock!
#[derive(Clone)]
pub struct MerkleReadHandle {
    inline: Option<Arc<InlinePromptDag>>,
    dir: PathBuf,
    index: Arc<RwLock<MerkleReadIndex>>,
    compaction_edges: Arc<RwLock<CompactionEdgeIndex>>,
    chunk_disk_idx: Arc<DiskHashIndex<CHUNK_LOC_VSIZE>>,
    node_disk_idx: Arc<DiskHashIndex<DAG_NODE_VSIZE>>,
    key_ring: Option<KeyRing>,
    remote_store: Option<(Arc<dyn ObjectStore>, String)>,
    remote_packs: Arc<RwLock<RemotePackDirectory>>,
    remote_refresh_gate: Arc<RemotePackRefreshGate>,
    remote_prewarm_started: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
}

impl MerkleReadHandle {
    /// Build prefix hashes for the spans supplied by this analysis. The caller decides
    /// which filters run before indexing. This handle resolves the resulting heads.
    /// Keep canonical message bytes only if the caller will hydrate chunks.
    pub(crate) fn index_inline_prompts<'a>(
        &mut self,
        spans: impl IntoIterator<Item = &'a mut crate::model::span::Span>,
        retain_chunks: bool,
    ) {
        let mut dag = InlinePromptDag::default();
        for sp in spans {
            if sp.input_messages.is_empty() {
                continue;
            }
            let mut parent = None;
            for (i, msg) in sp.input_messages.iter().enumerate() {
                let (node, bytes) = DagNode::for_message(msg, parent, (i + 1) as u32);
                parent = Some(node.node_hash);
                if retain_chunks {
                    dag.chunks.entry(node.chunk_hash).or_insert(bytes);
                }
                dag.nodes.entry(node.node_hash).or_insert(node);
            }
            sp.context_dag_head = parent;
            sp.context_depth = sp.input_messages.len() as u32;
        }
        self.inline = (!dag.nodes.is_empty()).then(|| Arc::new(dag));
    }

    /// Query ordered compaction edges for `trace_id` with strict fail-closed tenant verification.
    pub fn compaction_edges_for_trace(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<CompactionEdge>> {
        let guard = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.edges_for_trace(trace_id, tenant_id)
    }

    /// Return all persisted compaction edges, optionally scoped to `tenant_filter`.
    pub fn all_compaction_edges(&self, tenant_filter: Option<&str>) -> Result<Vec<CompactionEdge>> {
        let guard = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.all_edges(tenant_filter)
    }

    /// Look up a single `CompactionEdge` by `edge_id` with strict fail-closed tenant verification.
    pub fn get_compaction_edge(
        &self,
        edge_id: &[u8; 32],
        tenant_id: &str,
    ) -> Result<Option<CompactionEdge>> {
        let guard = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.get_edge(edge_id, tenant_id)
    }

    /// Look up the latest recorded Merkle-DAG head hash for `trace_id` (fail-closed tenant check).
    pub fn trace_head(&self, trace_id: &str, tenant_id: &str) -> Result<Option<[u8; 32]>> {
        let guard = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.trace_head(trace_id, tenant_id)
    }

    /// Total number of compaction edges currently indexed across all traces.
    pub fn compaction_edge_count(&self) -> usize {
        self.compaction_edges
            .read()
            .map(|g| g.edges_by_id.len())
            .unwrap_or(0)
    }

    /// Lock-free O(1) check whether a chunk hash is already persisted or staged (used by parallel Phase 1 ingest!).
    pub fn contains_chunk_fast(&self, hash: &Hash256) -> Result<bool> {
        {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if idx.corrupted_chunks.contains_key(hash) {
                return Ok(false);
            }
            if idx.staged_index.contains_key(hash) || idx.chunks.contains_key(hash) {
                return Ok(true);
            }
        }
        self.chunk_disk_idx.contains(&hash.0)
    }

    /// Lock-free O(1) check whether a server Merkle DAG node hash (domain `0x01`) is already
    /// persisted in RAM or in the on-disk node index.
    pub fn contains_node_fast(&self, hash: &Hash256) -> Result<bool> {
        let in_ram = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .nodes
            .contains_key(hash);
        if in_ram {
            return Ok(true);
        }
        self.node_disk_idx.contains(&hash.0)
    }

    pub fn has_remote_store(&self) -> bool {
        self.remote_store.is_some()
    }

    /// Idempotently spawn a non-blocking background thread to pre-warm the remote Merkle
    /// `pack_*.tidx` directory so the first cold query avoids listing and fetching `.tidx` files.
    pub fn spawn_remote_pack_dir_prewarm(&self) {
        spawn_remote_pack_dir_prewarm_impl(
            &self.remote_store,
            &self.remote_packs,
            &self.remote_refresh_gate,
            &self.remote_prewarm_started,
            &self.shutdown,
            None,
        );
    }

    pub fn key_ring_clone(&self) -> Option<KeyRing> {
        self.key_ring.clone()
    }

    /// Cumulative uncompressed bytes decompressed from solid/seekable Merkle blocks.
    pub fn solid_bytes_decompressed(&self) -> u64 {
        self.index
            .read()
            .map(|g| g.solid_bytes_decompressed.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Cumulative individual `64 KiB` `ZDF2` seekable frames decompressed.
    pub fn dict_frames_decompressed(&self) -> u64 {
        self.index
            .read()
            .map(|g| g.dict_frames_decompressed.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Cumulative payload chunk reads issued via `read_blob` / `read_blobs_batch` (0 for DAG-only metadata walks).
    pub fn chunk_reads(&self) -> u64 {
        self.index
            .read()
            .map(|g| g.chunk_reads.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Clear in-RAM solid-block, `ZDF2` metadata, `ZDF2` frame, and blob LRU caches (used by cold
    /// point-read benchmarks & integration tests to verify true zero-cache seekable reads).
    pub fn clear_solid_caches(&self) {
        if let Ok(mut idx) = self.index.write() {
            idx.blob_cache.clear();
            idx.blob_cache_lru.clear();
            idx.cache_bytes = 0;
            idx.solid_block_cache.clear();
            idx.dict_meta_cache.clear();
            idx.solid_frame_cache.clear();
            idx.solid_cache_bytes = 0;
            idx.solid_bytes_decompressed.store(0, Ordering::Relaxed);
            idx.dict_frames_decompressed.store(0, Ordering::Relaxed);
            idx.chunk_reads.store(0, Ordering::Relaxed);
        }
    }

    /// O(1) packfile location lookup `(real_pack_id, block_offset)` for locality-sorted scans
    /// (e.g., sorting `.tidx` FST span indexing by solid-block offset so every 4 MiB Zstd block
    /// is decompressed at most once!).
    pub fn chunk_pack_location(&self, hash: Hash256) -> Option<(u32, u64)> {
        self.lookup_chunk_location(hash)
            .ok()
            .flatten()
            .map(|loc| (loc.pack_id & !SOLID_PACK_BIT, loc.offset))
    }

    /// O(1) ZERO-I/O lower-bound check for large-chunk FastCDC `FM01` manifests (`ATTR_CDC_*`):
    /// since every chunk except the last is `>= FASTCDC_LARGE_MIN_CHUNK` (16 KiB), a manifest of
    /// length `16 + 32 * N` guarantees raw length `>= (N - 1) * 16_384 + 1`. Returns `true`
    /// immediately WITHOUT reading or decompressing any solid block when that lower bound exceeds `max_bytes`!
    pub fn fastcdc_large_manifest_exceeds(&self, blob_hash: &Hash256, max_bytes: usize) -> bool {
        let Ok(Some(mlen)) = self.blob_raw_len(*blob_hash) else {
            return false;
        };
        let mlen = mlen as usize;
        if mlen < 16 || !(mlen - 16).is_multiple_of(32) {
            return false;
        }
        let n_chunks = (mlen - 16) / 32;
        n_chunks >= 2 && (n_chunks - 1).saturating_mul(FASTCDC_LARGE_MIN_CHUNK) >= max_bytes
    }

    fn lookup_chunk_location(&self, hash: Hash256) -> Result<Option<ChunkLocation>> {
        let hot = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .chunks
            .get(&hash)
            .copied();
        if hot.is_some() {
            return Ok(hot);
        }
        if let Some(raw) = self.chunk_disk_idx.get(&hash.0)? {
            return Ok(Some(ChunkLocation::decode_fixed(&raw)));
        }
        Ok(None)
    }

    /// Verify sentinel, CRC32C, KMS AEAD downgrade protection, and Zstd-decompress a complete
    /// on-disk / remote solid block record (`[44-byte header][TOC][compressed payload]`).
    fn decode_solid_block_bytes(&self, label: &str, buf: &[u8]) -> Result<Vec<u8>> {
        if buf.len() < 48 {
            return Err(DbError::Corruption(format!("{label}: truncated solid block")));
        }
        if buf[0..32] != SOLID_BLOCK_SENTINEL {
            return Err(DbError::Corruption(format!(
                "{label}: invalid solid block sentinel"
            )));
        }
        let block_raw_len = u32::from_le_bytes(buf[32..36].try_into().unwrap()) as usize;
        let payload_len = u32::from_le_bytes(buf[36..40].try_into().unwrap()) as usize;
        let stored_crc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        if block_raw_len > MAX_SOLID_BLOCK_RAW_BYTES {
            return Err(DbError::Corruption(format!(
                "{label}: solid block raw_len {block_raw_len} exceeds safety cap {MAX_SOLID_BLOCK_RAW_BYTES}"
            )));
        }
        if payload_len < 4 || 44 + payload_len != buf.len() {
            return Err(DbError::Corruption(format!(
                "{label}: solid block payload length mismatch ({} vs {})",
                buf.len(),
                44 + payload_len
            )));
        }
        let payload = &buf[44..];
        if crc32c(payload) != stored_crc {
            return Err(DbError::Corruption(format!("{label}: solid block CRC32C mismatch")));
        }
        let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        let toc_bytes = toc_count
            .checked_mul(40)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| DbError::Corruption("solid block TOC overflow".into()))?;
        if toc_bytes > payload.len() {
            return Err(DbError::Corruption("solid block TOC truncated".into()));
        }
        let aad = if toc_count > 0 {
            let mut a = [0u8; 32];
            a.copy_from_slice(&payload[4..36]);
            a
        } else {
            SOLID_BLOCK_SENTINEL
        };
        let comp = &payload[toc_bytes..];
        let decrypted: Vec<u8>;
        let zstd_slice: &[u8] = if let Some(kr) = self.key_ring.as_ref() {
            if !crate::crypto::aead::is_aead_envelope(comp) {
                return Err(DbError::Corruption(
                    "plaintext solid Merkle block rejected while KMS KeyRing is configured (downgrade protection)".into(),
                ));
            }
            decrypted = kr.decrypt(&aad, comp)?;
            &decrypted
        } else if crate::crypto::aead::is_aead_envelope(comp) {
            return Err(DbError::Corruption(
                "solid Merkle block is AEAD-encrypted but no KMS KeyRing was configured".into(),
            ));
        } else {
            comp
        };
        if block_raw_len == 0 {
            Ok(Vec::new())
        } else {
            let decoded =
                crate::codec::compress::zstd_decompress_bounded(zstd_slice, block_raw_len)
                    .map_err(|e| DbError::Corruption(format!("solid Merkle Zstd decode error: {e}")))?;
            if decoded.len() != block_raw_len {
                return Err(DbError::Corruption(format!(
                    "solid Merkle decoded length {} != expected {block_raw_len}",
                    decoded.len()
                )));
            }
            Ok(decoded)
        }
    }

    fn slice_solid_block(block: &[u8], hash: Hash256, inner_off: usize, raw_len: usize) -> Result<Vec<u8>> {
        let end = inner_off
            .checked_add(raw_len)
            .ok_or_else(|| DbError::Corruption("solid Merkle chunk slice overflow".into()))?;
        if end > block.len() {
            return Err(DbError::Corruption(format!(
                "solid Merkle chunk {} slice {}..{} exceeds block len {}",
                hash.to_hex(),
                inner_off,
                end,
                block.len()
            )));
        }
        Ok(block[inner_off..end].to_vec())
    }

    fn slice_seekable_frame(
        frame: &[u8],
        f: &SeekableFrameEntry,
        hash: Hash256,
        inner_off: usize,
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        let rel = inner_off.checked_sub(f.raw_start as usize).ok_or_else(|| {
            DbError::Corruption(format!(
                "ZDF2 chunk {} inner_off {inner_off} < frame raw_start {}",
                hash.to_hex(),
                f.raw_start
            ))
        })?;
        let end = rel
            .checked_add(raw_len)
            .ok_or_else(|| DbError::Corruption("ZDF2 chunk slice overflow".into()))?;
        if end > frame.len() {
            return Err(DbError::Corruption(format!(
                "ZDF2 chunk {} slice {rel}..{end} exceeds frame len {}",
                hash.to_hex(),
                frame.len()
            )));
        }
        Ok(frame[rel..end].to_vec())
    }

    /// Point-read ONE chunk from a local solid block (`SOLID_BLOCK_SENTINEL` v1 OR `ZDF2`
    /// trained-dictionary `64 KiB` seekable-frame v2). For `ZDF2`, reads & decompresses ONLY the
    /// single `64 KiB` frame containing `inner_off` instead of the full `8–16 MiB` block!
    fn read_solid_chunk(
        &self,
        real_pack_id: u32,
        block_offset: u64,
        hash: Hash256,
        inner_off: usize,
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        let block_key = (real_pack_id, block_offset);
        let cached_meta: Option<Arc<SeekableDictBlockMeta>> = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some((blk, _)) = idx.solid_block_cache.get(&block_key) {
                return Self::slice_solid_block(blk, hash, inner_off, raw_len);
            }
            if let Some((meta, _)) = idx.dict_meta_cache.get(&block_key) {
                if let Some(fi) = meta.find_frame(inner_off as u32)
                    && let Some((frm, _)) =
                        idx.solid_frame_cache
                            .get(&(real_pack_id, block_offset, fi as u32))
                {
                    return Self::slice_seekable_frame(frm, &meta.frames[fi], hash, inner_off, raw_len);
                }
                Some(Arc::clone(meta))
            } else {
                None
            }
        };

        let label = format!("pack_{real_pack_id:06}.pak@{block_offset}");
        let mut f = File::open(pack_path(&self.dir, real_pack_id))?;

        let meta = if let Some(m) = cached_meta {
            m
        } else {
            f.seek(SeekFrom::Start(block_offset))?;
            let mut hdr = [0u8; 44];
            f.read_exact(&mut hdr)?;
            let block_raw_len = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
            let payload_len = u32::from_le_bytes(hdr[36..40].try_into().unwrap()) as usize;
            if payload_len > MAX_SOLID_BLOCK_RAW_BYTES.saturating_add(16 * 1024 * 1024) {
                return Err(DbError::Corruption(format!(
                    "{label} solid block payload_len {payload_len} exceeds safety cap"
                )));
            }
            if hdr[0..32] == SOLID_DICT_BLOCK_SENTINEL {
                if payload_len < ZDF2_HEADER_LEN {
                    return Err(DbError::Corruption(format!(
                        "{label}: truncated ZDF2 payload_len {payload_len}"
                    )));
                }
                let mut zhdr = [0u8; ZDF2_HEADER_LEN];
                f.read_exact(&mut zhdr)?;
                let frames_rel_off = u32::from_le_bytes(zhdr[8..12].try_into().unwrap()) as usize;
                if frames_rel_off < ZDF2_HEADER_LEN || frames_rel_off > payload_len {
                    return Err(DbError::Corruption(format!(
                        "{label}: invalid ZDF2 frames_rel_off {frames_rel_off} (payload_len={payload_len})"
                    )));
                }
                let mut meta_buf = vec![0u8; frames_rel_off];
                meta_buf[0..ZDF2_HEADER_LEN].copy_from_slice(&zhdr);
                if frames_rel_off > ZDF2_HEADER_LEN {
                    f.read_exact(&mut meta_buf[ZDF2_HEADER_LEN..])?;
                }
                let parsed = Arc::new(parse_seekable_dict_meta(
                    &label,
                    block_raw_len,
                    &meta_buf,
                    self.key_ring.as_ref(),
                )?);
                if let Ok(mut idx) = self.index.write() {
                    idx.dict_meta_cache_insert(block_key, Arc::clone(&parsed));
                }
                parsed
            } else {
                // Legacy v1 monolithic solid block (`SOLID_BLOCK_SENTINEL`)
                let mut full = vec![0u8; 44 + payload_len];
                full[0..44].copy_from_slice(&hdr);
                f.read_exact(&mut full[44..])?;
                let raw_block = self.decode_solid_block_bytes(&label, &full)?;
                let arc_block = Arc::new(raw_block);
                if let Ok(mut idx) = self.index.write() {
                    idx.solid_bytes_decompressed
                        .fetch_add(arc_block.len() as u64, Ordering::Relaxed);
                    idx.solid_cache_insert(block_key, Arc::clone(&arc_block));
                }
                return Self::slice_solid_block(&arc_block, hash, inner_off, raw_len);
            }
        };

        let fi = meta.find_frame(inner_off as u32).ok_or_else(|| {
            DbError::Corruption(format!(
                "{label}: ZDF2 inner_off {inner_off} outside block_raw_len {}",
                meta.block_raw_len
            ))
        })?;
        let fe = meta.frames[fi];
        let frame_abs_off = block_offset
            .checked_add(44)
            .and_then(|v| v.checked_add(meta.frames_rel_off as u64))
            .and_then(|v| v.checked_add(fe.comp_off as u64))
            .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frame offset overflow")))?;
        f.seek(SeekFrom::Start(frame_abs_off))?;
        let mut stored_frame = vec![0u8; fe.comp_len as usize];
        f.read_exact(&mut stored_frame)?;
        let decoded_frame = decode_seekable_dict_frame(
            &label,
            &meta,
            fi,
            &stored_frame,
            self.key_ring.as_ref(),
        )?;
        let arc_frame = Arc::new(decoded_frame);
        if let Ok(mut idx) = self.index.write() {
            idx.solid_bytes_decompressed
                .fetch_add(arc_frame.len() as u64, Ordering::Relaxed);
            idx.dict_frames_decompressed.fetch_add(1, Ordering::Relaxed);
            idx.solid_frame_cache_insert((real_pack_id, block_offset, fi as u32), Arc::clone(&arc_frame));
        }
        Self::slice_seekable_frame(&arc_frame, &fe, hash, inner_off, raw_len)
    }

    /// Point-read ONE chunk from a remote Cold-S3/GCS `.tpak` solid block (`SOLID_BLOCK_SENTINEL` v1
    /// OR `ZDF2` seekable trained-dictionary v2). For `ZDF2`, fetches ONLY the `~30 KiB` metadata
    /// once (cached) + the single `~4–8 KiB` target frame instead of downloading `8–16 MiB`!
    #[allow(clippy::too_many_arguments)]
    fn read_remote_solid_chunk(
        &self,
        store: &dyn ObjectStore,
        prefix: &str,
        real_pack_id: u32,
        block_offset: u64,
        hash: Hash256,
        inner_off: usize,
        raw_len: usize,
    ) -> Result<Vec<u8>> {
        let cache_key = (real_pack_id | SOLID_PACK_BIT, block_offset);
        let cached_meta: Option<Arc<SeekableDictBlockMeta>> = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some((blk, _)) = idx.solid_block_cache.get(&cache_key) {
                return Self::slice_solid_block(blk, hash, inner_off, raw_len);
            }
            if let Some((meta, _)) = idx.dict_meta_cache.get(&cache_key) {
                if let Some(fi) = meta.find_frame(inner_off as u32)
                    && let Some((frm, _)) = idx.solid_frame_cache.get(&(
                        real_pack_id | SOLID_PACK_BIT,
                        block_offset,
                        fi as u32,
                    ))
                {
                    return Self::slice_seekable_frame(frm, &meta.frames[fi], hash, inner_off, raw_len);
                }
                Some(Arc::clone(meta))
            } else {
                None
            }
        };

        let tpak_key = remote_pack_key(prefix, real_pack_id);
        let label = format!("{tpak_key}@{block_offset}");

        if let Some(meta) = cached_meta {
            let fi = meta.find_frame(inner_off as u32).ok_or_else(|| {
                DbError::Corruption(format!(
                    "{label}: ZDF2 inner_off {inner_off} outside block_raw_len {}",
                    meta.block_raw_len
                ))
            })?;
            let fe = meta.frames[fi];
            let fetched_remote: Vec<u8>;
            let stored_frame: &[u8] = if let Some(ref cf) = meta.compressed_frames
                && (fe.comp_off as usize)
                    .checked_add(fe.comp_len as usize)
                    .is_some_and(|end| end <= cf.len())
            {
                &cf[fe.comp_off as usize..(fe.comp_off as usize + fe.comp_len as usize)]
            } else if fe.comp_len == 0 {
                &[]
            } else {
                let frame_abs_off = block_offset
                    .checked_add(44)
                    .and_then(|v| v.checked_add(meta.frames_rel_off as u64))
                    .and_then(|v| v.checked_add(fe.comp_off as u64))
                    .ok_or_else(|| {
                        DbError::Corruption(format!("{label}: ZDF2 frame offset overflow"))
                    })?;
                fetched_remote = store.get_range(
                    &tpak_key,
                    frame_abs_off,
                    frame_abs_off + (fe.comp_len as u64) - 1,
                )?;
                &fetched_remote
            };
            let decoded_frame = decode_seekable_dict_frame(
                &label,
                &meta,
                fi,
                stored_frame,
                self.key_ring.as_ref(),
            )?;
            let arc_frame = Arc::new(decoded_frame);
            if let Ok(mut idx) = self.index.write() {
                idx.solid_bytes_decompressed
                    .fetch_add(arc_frame.len() as u64, Ordering::Relaxed);
                idx.dict_frames_decompressed.fetch_add(1, Ordering::Relaxed);
                idx.solid_frame_cache_insert(
                    (real_pack_id | SOLID_PACK_BIT, block_offset, fi as u32),
                    Arc::clone(&arc_frame),
                );
            }
            return Self::slice_seekable_frame(&arc_frame, &fe, hash, inner_off, raw_len);
        }

        let mut dims = self
            .remote_packs
            .read()
            .ok()
            .and_then(|g| g.solid_blocks.get(&(real_pack_id, block_offset)).copied());
        if dims.is_none() {
            dims = refresh_remote_pack_dir_for_miss(
                &self.remote_packs,
                &self.remote_refresh_gate,
                store,
                prefix,
                |g| g.solid_blocks.get(&(real_pack_id, block_offset)).copied(),
            );
        }
        let (block_raw_len, block_comp_len) = dims.ok_or_else(|| {
            DbError::Corruption(format!(
                "remote solid block pack_{real_pack_id:08}.tpak@{block_offset} missing metadata in .tidx"
            ))
        })?;
        let rec_len = 44u64
            .checked_add(block_comp_len as u64)
            .ok_or_else(|| DbError::Corruption("remote solid block length overflow".into()))?;
        let prefetch_len = if rec_len <= REMOTE_COMPRESSED_CACHE_MAX_BYTES {
            rec_len
        } else {
            rec_len.min(REMOTE_DICT_PREFETCH_BYTES)
        };
        let mut buf = store.get_range(&tpak_key, block_offset, block_offset + prefetch_len - 1)?;
        if buf.len() < 44 {
            return Err(DbError::Corruption(format!(
                "{label}: truncated remote solid block header"
            )));
        }

        if buf[0..32] == SOLID_DICT_BLOCK_SENTINEL {
            if buf.len() < 44 + ZDF2_HEADER_LEN {
                return Err(DbError::Corruption(format!(
                    "{label}: truncated remote ZDF2 header"
                )));
            }
            let frames_rel_off = u32::from_le_bytes(buf[44 + 8..44 + 12].try_into().unwrap()) as usize;
            let meta_end_in_rec = 44usize
                .checked_add(frames_rel_off)
                .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frames_rel_off overflow")))?;
            if meta_end_in_rec as u64 > rec_len {
                return Err(DbError::Corruption(format!(
                    "{label}: ZDF2 frames_rel_off {frames_rel_off} exceeds block_comp_len {block_comp_len}"
                )));
            }
            if meta_end_in_rec > buf.len() {
                let tail_start = block_offset + (buf.len() as u64);
                let tail_end = block_offset + (meta_end_in_rec as u64) - 1;
                let extra = store.get_range(&tpak_key, tail_start, tail_end)?;
                buf.extend_from_slice(&extra);
            }
            let mut meta_owned = parse_seekable_dict_meta(
                &label,
                block_raw_len,
                &buf[44..meta_end_in_rec],
                self.key_ring.as_ref(),
            )?;
            if buf.len() as u64 == rec_len && rec_len <= REMOTE_COMPRESSED_CACHE_MAX_BYTES {
                let toc_rel_off =
                    u32::from_le_bytes(buf[44 + 4..44 + 8].try_into().unwrap()) as usize;
                let frames_end = 44usize.saturating_add(toc_rel_off).min(buf.len());
                if frames_end >= meta_end_in_rec {
                    meta_owned.compressed_frames =
                        Some(Arc::new(buf[meta_end_in_rec..frames_end].to_vec()));
                }
            }
            let meta = Arc::new(meta_owned);
            if let Ok(mut idx) = self.index.write() {
                idx.dict_meta_cache_insert(cache_key, Arc::clone(&meta));
            }
            let fi = meta.find_frame(inner_off as u32).ok_or_else(|| {
                DbError::Corruption(format!(
                    "{label}: ZDF2 inner_off {inner_off} outside block_raw_len {block_raw_len}"
                ))
            })?;
            let fe = meta.frames[fi];
            let f_rec_start = meta_end_in_rec
                .checked_add(fe.comp_off as usize)
                .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frame start overflow")))?;
            let f_rec_end = f_rec_start
                .checked_add(fe.comp_len as usize)
                .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frame end overflow")))?;
            let fetched_frame: Vec<u8>;
            let frame_slice: &[u8] = if f_rec_end <= buf.len() {
                &buf[f_rec_start..f_rec_end]
            } else {
                let abs_start = block_offset + (f_rec_start as u64);
                let abs_end = block_offset + (f_rec_end as u64) - 1;
                fetched_frame = store.get_range(&tpak_key, abs_start, abs_end)?;
                &fetched_frame
            };
            let decoded_frame = decode_seekable_dict_frame(
                &label,
                &meta,
                fi,
                frame_slice,
                self.key_ring.as_ref(),
            )?;
            let arc_frame = Arc::new(decoded_frame);
            if let Ok(mut idx) = self.index.write() {
                idx.solid_bytes_decompressed
                    .fetch_add(arc_frame.len() as u64, Ordering::Relaxed);
                idx.dict_frames_decompressed.fetch_add(1, Ordering::Relaxed);
                idx.solid_frame_cache_insert(
                    (real_pack_id | SOLID_PACK_BIT, block_offset, fi as u32),
                    Arc::clone(&arc_frame),
                );
            }
            return Self::slice_seekable_frame(&arc_frame, &fe, hash, inner_off, raw_len);
        }

        // Legacy v1 monolithic remote solid block (`SOLID_BLOCK_SENTINEL`)
        if (buf.len() as u64) < rec_len {
            let tail_start = block_offset + (buf.len() as u64);
            let tail_end = block_offset + rec_len - 1;
            let rest = store.get_range(&tpak_key, tail_start, tail_end)?;
            buf.extend_from_slice(&rest);
        }
        let raw_block = self.decode_solid_block_bytes(&label, &buf)?;
        if raw_block.len() != block_raw_len as usize {
            return Err(DbError::Corruption(format!(
                "{label} decoded len {} != expected {block_raw_len}",
                raw_block.len()
            )));
        }
        let arc_block = Arc::new(raw_block);
        if let Ok(mut idx) = self.index.write() {
            idx.solid_bytes_decompressed
                .fetch_add(arc_block.len() as u64, Ordering::Relaxed);
            idx.solid_cache_insert(cache_key, Arc::clone(&arc_block));
        }
        Self::slice_solid_block(&arc_block, hash, inner_off, raw_len)
    }

    pub fn get_dag_node(&self, hash: Hash256) -> Result<Option<DagNode>> {
        if let Some(node) = self.inline.as_ref().and_then(|dag| dag.nodes.get(&hash)) {
            return Ok(Some(*node));
        }
        let hot = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .nodes
            .get(&hash)
            .copied();
        if hot.is_some() {
            return Ok(hot);
        }
        if let Some(raw) = self.node_disk_idx.get(&hash.0)? {
            return Ok(Some(DagNode::decode_fixed(hash, &raw)?));
        }
        Ok(None)
    }

    fn decode_chunk_bytes(&self, hash: Hash256, raw_len: u32, stored_crc: u32, comp: &[u8]) -> Result<Vec<u8>> {
        if crc32c(comp) != stored_crc {
            return Err(DbError::Corruption(format!(
                "chunk {} CRC32C mismatch on read",
                hash.to_hex()
            )));
        }
        let decrypted: Vec<u8>;
        let lz4_bytes: &[u8] = if let Some(kr) = self.key_ring.as_ref() {
            if !crate::crypto::aead::is_aead_envelope(comp) {
                return Err(DbError::Corruption(format!(
                    "plaintext Merkle chunk {} rejected while KMS KeyRing is configured (downgrade protection)",
                    hash.to_hex()
                )));
            }
            decrypted = kr.decrypt(&hash.0, comp)?;
            &decrypted
        } else if crate::crypto::aead::is_aead_envelope(comp) {
            return Err(DbError::Corruption(
                "Merkle chunk is AEAD-encrypted but no KMS KeyRing was configured".into(),
            ));
        } else {
            comp
        };
        decode_chunk_payload(lz4_bytes, raw_len as usize).map_err(|e| match e {
            DbError::Corruption(msg) => {
                DbError::Corruption(format!("chunk {}: {msg}", hash.to_hex()))
            }
            other => other,
        })
    }

    fn decode_remote_chunk_record_capped(
        &self,
        hash: Hash256,
        buf: &[u8],
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        if buf.len() < 44 || &buf[0..32] != hash.0.as_slice() {
            return Err(DbError::Corruption(format!(
                "remote Merkle chunk {} header/hash mismatch",
                hash.to_hex()
            )));
        }
        let rlen = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        if let Some(limit) = max_bytes
            && (rlen as usize) > limit
        {
            return Err(DbError::PayloadTooLarge(format!(
                "media blob {} size {} bytes exceeds {} byte read cap",
                hash.to_hex(),
                rlen,
                limit
            )));
        }
        let clen = u32::from_le_bytes(buf[36..40].try_into().unwrap()) as usize;
        let scrc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        if 44 + clen != buf.len() {
            return Err(DbError::Corruption(format!(
                "remote Merkle chunk {} truncated",
                hash.to_hex()
            )));
        }
        self.decode_chunk_bytes(hash, rlen, scrc, &buf[44..])
    }

    fn decode_remote_chunk_record(&self, hash: Hash256, buf: &[u8]) -> Result<Vec<u8>> {
        self.decode_remote_chunk_record_capped(hash, buf, None)
    }

    /// Batch-hydrate multiple content-addressed blobs in exact caller order.
    ///
    /// In cold `--object-store-primary` mode (no local `.pak` files), groups remote chunks by
    /// `.tpak` packfile, issues coalesced + parallel `store.get_ranges_coalesced(...)` calls per
    /// pack, and fans out across distinct packfiles in parallel via `std::thread::scope` over
    /// pooled TLS 1.3 keep-alive connections!
    pub fn read_blobs_batch(&self, hashes: &[Hash256]) -> Result<Vec<Vec<u8>>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        if hashes.len() == 1 {
            return Ok(vec![self.read_blob(hashes[0])?]);
        }

        let mut results: Vec<Option<Vec<u8>>> = vec![None; hashes.len()];
        let mut pending: HashMap<Hash256, Vec<usize>> = HashMap::new();
        let mut local_locs: Vec<(Hash256, ChunkLocation)> = Vec::new();
        let mut disk_or_remote: Vec<Hash256> = Vec::new();

        // Pass 1: resolve hot staged/cached blobs under ONE read lock.
        {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx.chunk_reads
                .fetch_add(hashes.len() as u64, Ordering::Relaxed);
            for (i, &h) in hashes.iter().enumerate() {
                if let Some(bytes) = self.inline.as_ref().and_then(|dag| dag.chunks.get(&h)) {
                    results[i] = Some(bytes.clone());
                    continue;
                }
                if let Some(err_detail) = idx.corrupted_chunks.get(&h) {
                    return Err(DbError::Corruption(err_detail.clone()));
                }
                if let Some(&(off, len)) = idx.staged_index.get(&h) {
                    results[i] = Some(idx.staged_raw[off..off + len].to_vec());
                    continue;
                }
                if let Some((cached, _)) = idx.blob_cache.get(&h) {
                    results[i] = Some(cached.clone());
                    continue;
                }
                let slots = pending.entry(h).or_default();
                if slots.is_empty() {
                    if let Some(&loc) = idx.chunks.get(&h) {
                        local_locs.push((h, loc));
                    } else {
                        disk_or_remote.push(h);
                    }
                }
                slots.push(i);
            }
        }

        // Pass 2: check bounded disk hash index for any non-RAM local entries.
        let mut remote_missing: Vec<Hash256> = Vec::new();
        for h in disk_or_remote {
            if let Some(raw) = self.chunk_disk_idx.get(&h.0)? {
                local_locs.push((h, ChunkLocation::decode_fixed(&raw)));
            } else {
                remote_missing.push(h);
            }
        }

        // Pass 3: hydrate local packfile blobs sorted by (pack_id, offset) for solid-block locality.
        if !local_locs.is_empty() {
            local_locs.sort_unstable_by_key(|(_, loc)| (loc.pack_id & !SOLID_PACK_BIT, loc.offset));
            for (h, _) in local_locs {
                let blob = self.read_blob(h)?;
                if let Some(slots) = pending.remove(&h) {
                    for idx in slots {
                        results[idx] = Some(blob.clone());
                    }
                }
            }
        }

        // Pass 4: cold remote `.tpak` coalesced + parallel batch hydration!
        if !remote_missing.is_empty() {
            let Some((ref store, ref prefix)) = self.remote_store else {
                return Err(DbError::NotFound(format!(
                    "chunk {}",
                    remote_missing[0].to_hex()
                )));
            };

            let mut loc_map: Vec<(Hash256, Option<RemoteChunkLoc>)> = {
                let g = self
                    .remote_packs
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                remote_missing
                    .iter()
                    .map(|&h| (h, g.chunks.get(&h).copied()))
                    .collect()
            };
            if loc_map.iter().any(|(_, loc)| loc.is_none()) {
                let outcome = refresh_remote_pack_dir_inner(
                    &self.remote_packs,
                    &self.remote_refresh_gate,
                    store.as_ref(),
                    prefix,
                    None,
                    None,
                    false,
                )
                .ok();
                {
                    let g = self
                        .remote_packs
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    for (h, loc) in &mut loc_map {
                        if loc.is_none() {
                            *loc = g.chunks.get(h).copied();
                        }
                    }
                }
                if outcome.is_some_and(|o| o.waited_on_existing)
                    && loc_map.iter().any(|(_, loc)| loc.is_none())
                {
                    let _ = refresh_remote_pack_dir_inner(
                        &self.remote_packs,
                        &self.remote_refresh_gate,
                        store.as_ref(),
                        prefix,
                        None,
                        None,
                        false,
                    );
                    let g = self
                        .remote_packs
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    for (h, loc) in &mut loc_map {
                        if loc.is_none() {
                            *loc = g.chunks.get(h).copied();
                        }
                    }
                }
            }

            let mut by_pack: BTreeMap<u32, Vec<(Hash256, RemoteChunkLoc)>> = BTreeMap::new();
            let mut legacy_hashes: Vec<Hash256> = Vec::new();
            for (h, loc) in loc_map {
                match loc {
                    Some(rloc) => by_pack
                        .entry(rloc.pack_id & !SOLID_PACK_BIT)
                        .or_default()
                        .push((h, rloc)),
                    None => legacy_hashes.push(h),
                }
            }

            let fetch_pack_entries = |real_pack_id: u32,
                                      entries: &[(Hash256, RemoteChunkLoc)]|
             -> Result<Vec<(Hash256, Vec<u8>)>> {
                let tpak_key = remote_pack_key(prefix, real_pack_id);
                let mut decoded = Vec::with_capacity(entries.len());
                let mut standalone: Vec<(Hash256, RemoteChunkLoc)> = Vec::new();
                // Group uncached solid chunks by `block_offset` so each solid block / `ZDF2` frame
                // is fetched & decompressed ONCE across the entire batch!
                let mut solid_by_off: BTreeMap<u64, Vec<(Hash256, usize, usize)>> = BTreeMap::new();
                type DictFrameGroup = (Arc<SeekableDictBlockMeta>, Vec<(Hash256, usize, usize)>);
                let mut dict_frames_by_key: BTreeMap<(u64, usize), DictFrameGroup> = BTreeMap::new();

                {
                    let idx_r = self
                        .index
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    for &(h, rloc) in entries {
                        if (rloc.pack_id & SOLID_PACK_BIT) != 0 {
                            let cache_key = (real_pack_id | SOLID_PACK_BIT, rloc.offset);
                            if let Some((blk, _)) = idx_r.solid_block_cache.get(&cache_key) {
                                decoded.push((
                                    h,
                                    Self::slice_solid_block(
                                        blk,
                                        h,
                                        rloc.comp_len as usize,
                                        rloc.raw_len as usize,
                                    )?,
                                ));
                            } else if let Some((meta, _)) = idx_r.dict_meta_cache.get(&cache_key)
                                && let Some(fi) = meta.find_frame(rloc.comp_len)
                            {
                                let fkey = (real_pack_id | SOLID_PACK_BIT, rloc.offset, fi as u32);
                                if let Some((frm, _)) = idx_r.solid_frame_cache.get(&fkey) {
                                    decoded.push((
                                        h,
                                        Self::slice_seekable_frame(
                                            frm,
                                            &meta.frames[fi],
                                            h,
                                            rloc.comp_len as usize,
                                            rloc.raw_len as usize,
                                        )?,
                                    ));
                                } else {
                                    dict_frames_by_key
                                        .entry((rloc.offset, fi))
                                        .or_insert_with(|| (Arc::clone(meta), Vec::new()))
                                        .1
                                        .push((h, rloc.comp_len as usize, rloc.raw_len as usize));
                                }
                            } else {
                                solid_by_off.entry(rloc.offset).or_default().push((
                                    h,
                                    rloc.comp_len as usize,
                                    rloc.raw_len as usize,
                                ));
                            }
                        } else {
                            standalone.push((h, rloc));
                        }
                    }
                }

                type SolidFetchPlan = (u64, u32, u32, Vec<(Hash256, usize, usize)>);
                let mut solid_blocks_to_fetch: Vec<SolidFetchPlan> =
                    Vec::with_capacity(solid_by_off.len());
                if !solid_by_off.is_empty() {
                    let dims_map: Vec<SolidFetchPlan> = {
                        let g = self
                            .remote_packs
                            .read()
                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                        let mut out = Vec::with_capacity(solid_by_off.len());
                        for (off, members) in solid_by_off {
                            let &(block_raw_len, block_comp_len) =
                                g.solid_blocks.get(&(real_pack_id, off)).ok_or_else(|| {
                                    DbError::Corruption(format!(
                                        "remote solid block {tpak_key}@{off} missing metadata in .tidx"
                                    ))
                                })?;
                            out.push((off, block_raw_len, block_comp_len, members));
                        }
                        out
                    };
                    for (off, block_raw_len, block_comp_len, members) in dims_map {
                        // Sparse point-hydration from a large block: probe via `read_remote_solid_chunk`
                        // on the first member (128 KiB prefetch for ZDF2 meta+dict) so remaining
                        // members coalesce ONLY their ~4 KiB frames instead of pulling 16 MiB!
                        if members.len() <= 16
                            && (block_comp_len as u64) > REMOTE_COMPRESSED_CACHE_MAX_BYTES
                        {
                            let (h0, off0, len0) = members[0];
                            decoded.push((
                                h0,
                                self.read_remote_solid_chunk(
                                    store.as_ref(),
                                    prefix,
                                    real_pack_id,
                                    off,
                                    h0,
                                    off0,
                                    len0,
                                )?,
                            ));
                            if members.len() > 1 {
                                let cache_key = (real_pack_id | SOLID_PACK_BIT, off);
                                let mut fallback_members: Vec<(Hash256, usize, usize)> = Vec::new();
                                {
                                    let idx_r = self
                                        .index
                                        .read()
                                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                    for &(h, inner_off, raw_len) in &members[1..] {
                                        if let Some((blk, _)) =
                                            idx_r.solid_block_cache.get(&cache_key)
                                        {
                                            decoded.push((
                                                h,
                                                Self::slice_solid_block(
                                                    blk, h, inner_off, raw_len,
                                                )?,
                                            ));
                                        } else if let Some((meta, _)) =
                                            idx_r.dict_meta_cache.get(&cache_key)
                                            && let Some(fi) = meta.find_frame(inner_off as u32)
                                        {
                                            let fkey =
                                                (real_pack_id | SOLID_PACK_BIT, off, fi as u32);
                                            if let Some((frm, _)) =
                                                idx_r.solid_frame_cache.get(&fkey)
                                            {
                                                decoded.push((
                                                    h,
                                                    Self::slice_seekable_frame(
                                                        frm,
                                                        &meta.frames[fi],
                                                        h,
                                                        inner_off,
                                                        raw_len,
                                                    )?,
                                                ));
                                            } else {
                                                dict_frames_by_key
                                                    .entry((off, fi))
                                                    .or_insert_with(|| {
                                                        (Arc::clone(meta), Vec::new())
                                                    })
                                                    .1
                                                    .push((h, inner_off, raw_len));
                                            }
                                        } else {
                                            fallback_members.push((h, inner_off, raw_len));
                                        }
                                    }
                                }
                                for (h, inner_off, raw_len) in fallback_members {
                                    decoded.push((
                                        h,
                                        self.read_remote_solid_chunk(
                                            store.as_ref(),
                                            prefix,
                                            real_pack_id,
                                            off,
                                            h,
                                            inner_off,
                                            raw_len,
                                        )?,
                                    ));
                                }
                            }
                        } else {
                            solid_blocks_to_fetch.push((off, block_raw_len, block_comp_len, members));
                        }
                    }
                }

                type FrameCacheEntry = ((u32, u64, u32), Arc<Vec<u8>>);
                let mut newly_cached_frames: Vec<FrameCacheEntry> = Vec::new();
                let mut decomp_bytes_delta = 0u64;
                let mut dict_frames_delta = 0u64;

                // Decode any frames whose compressed ZDF2 block is already cached in RAM (`0` HTTP GETs!).
                let mut dict_frame_jobs: Vec<((u64, usize), DictFrameGroup)> =
                    Vec::with_capacity(dict_frames_by_key.len());
                for ((off, fi), (meta, members)) in dict_frames_by_key {
                    let fe = meta.frames[fi];
                    if let Some(ref cf) = meta.compressed_frames
                        && (fe.comp_off as usize)
                            .checked_add(fe.comp_len as usize)
                            .is_some_and(|end| end <= cf.len())
                    {
                        let label = format!("{tpak_key}@{off}");
                        let raw_frame = decode_seekable_dict_frame(
                            &label,
                            &meta,
                            fi,
                            &cf[fe.comp_off as usize..(fe.comp_off as usize + fe.comp_len as usize)],
                            self.key_ring.as_ref(),
                        )?;
                        decomp_bytes_delta += raw_frame.len() as u64;
                        dict_frames_delta += 1;
                        let arc_frame = Arc::new(raw_frame);
                        for (h, inner_off, raw_len) in members {
                            decoded.push((
                                h,
                                Self::slice_seekable_frame(&arc_frame, &fe, h, inner_off, raw_len)?,
                            ));
                        }
                        newly_cached_frames.push((
                            (real_pack_id | SOLID_PACK_BIT, off, fi as u32),
                            arc_frame,
                        ));
                    } else {
                        dict_frame_jobs.push(((off, fi), (meta, members)));
                    }
                }

                let total_ranges =
                    standalone.len() + dict_frame_jobs.len() + solid_blocks_to_fetch.len();
                if total_ranges == 0 {
                    if (!newly_cached_frames.is_empty() || decomp_bytes_delta > 0)
                        && let Ok(mut idx_w) = self.index.write()
                    {
                        if decomp_bytes_delta > 0 {
                            idx_w
                                .solid_bytes_decompressed
                                .fetch_add(decomp_bytes_delta, Ordering::Relaxed);
                        }
                        if dict_frames_delta > 0 {
                            idx_w
                                .dict_frames_decompressed
                                .fetch_add(dict_frames_delta, Ordering::Relaxed);
                        }
                        for (k, frm) in newly_cached_frames {
                            idx_w.solid_frame_cache_insert(k, frm);
                        }
                    }
                    return Ok(decoded);
                }

                let mut ranges = Vec::with_capacity(total_ranges);
                for (_, rloc) in &standalone {
                    let rec_len = 44u64.checked_add(rloc.comp_len as u64).ok_or_else(|| {
                        DbError::Corruption("remote tpak chunk length overflow".into())
                    })?;
                    ranges.push(ByteRange::new(rloc.offset, rec_len));
                }
                for &((off, fi), (ref meta, _)) in &dict_frame_jobs {
                    let fe = meta.frames[fi];
                    let frame_abs_off = off
                        .checked_add(44)
                        .and_then(|v| v.checked_add(meta.frames_rel_off as u64))
                        .and_then(|v| v.checked_add(fe.comp_off as u64))
                        .ok_or_else(|| {
                            DbError::Corruption("remote ZDF2 frame offset overflow".into())
                        })?;
                    ranges.push(ByteRange::new(frame_abs_off, fe.comp_len as u64));
                }
                for &(off, _, block_comp_len, _) in &solid_blocks_to_fetch {
                    let rec_len = 44u64.checked_add(block_comp_len as u64).ok_or_else(|| {
                        DbError::Corruption("remote solid block length overflow".into())
                    })?;
                    ranges.push(ByteRange::new(off, rec_len));
                }

                let raw_slices = store.get_ranges_coalesced(
                    &tpak_key,
                    &ranges,
                    DEFAULT_COALESCE_MAX_GAP_BYTES,
                    DEFAULT_COALESCE_MAX_MERGED_BYTES,
                )?;
                if raw_slices.len() != total_ranges {
                    return Err(DbError::Corruption(format!(
                        "remote tpak '{tpak_key}' returned {} slices, expected {total_ranges}",
                        raw_slices.len()
                    )));
                }

                for ((h, _), buf) in standalone.iter().zip(raw_slices.iter().take(standalone.len())) {
                    decoded.push((*h, self.decode_remote_chunk_record(*h, buf)?));
                }

                type SolidCacheEntry = ((u32, u64), Arc<Vec<u8>>);
                type MetaCacheEntry = ((u32, u64), Arc<SeekableDictBlockMeta>);
                let mut newly_cached_blocks: Vec<SolidCacheEntry> =
                    Vec::with_capacity(solid_blocks_to_fetch.len());
                let mut newly_cached_metas: Vec<MetaCacheEntry> = Vec::new();

                let frame_slice_start = standalone.len();
                for (((off, fi), (meta, members)), buf) in dict_frame_jobs
                    .iter()
                    .zip(raw_slices.iter().skip(frame_slice_start).take(dict_frame_jobs.len()))
                {
                    let label = format!("{tpak_key}@{off}");
                    let raw_frame = decode_seekable_dict_frame(
                        &label,
                        meta,
                        *fi,
                        buf,
                        self.key_ring.as_ref(),
                    )?;
                    decomp_bytes_delta += raw_frame.len() as u64;
                    dict_frames_delta += 1;
                    let arc_frame = Arc::new(raw_frame);
                    let fe = meta.frames[*fi];
                    for &(h, inner_off, raw_len) in members {
                        decoded.push((
                            h,
                            Self::slice_seekable_frame(&arc_frame, &fe, h, inner_off, raw_len)?,
                        ));
                    }
                    newly_cached_frames.push((
                        (real_pack_id | SOLID_PACK_BIT, *off, *fi as u32),
                        arc_frame,
                    ));
                }

                let solid_slice_start = frame_slice_start + dict_frame_jobs.len();
                for ((off, block_raw_len, _, members), buf) in solid_blocks_to_fetch
                    .iter()
                    .zip(raw_slices.iter().skip(solid_slice_start))
                {
                    let label = format!("{tpak_key}@{off}");
                    if buf.len() >= 44 && buf[0..32] == SOLID_DICT_BLOCK_SENTINEL {
                        let stored_crc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
                        let payload = &buf[44..];
                        if crc32c(payload) != stored_crc {
                            return Err(DbError::Corruption(format!(
                                "{label}: remote ZDF2 block CRC32C mismatch"
                            )));
                        }
                        let mut meta_owned = parse_seekable_dict_meta(
                            &label,
                            *block_raw_len,
                            payload,
                            self.key_ring.as_ref(),
                        )?;
                        let frames_base = meta_owned.frames_rel_off as usize;
                        if buf.len() as u64 <= REMOTE_COMPRESSED_CACHE_MAX_BYTES
                            && payload.len() >= 16
                        {
                            let toc_rel_off =
                                u32::from_le_bytes(payload[12..16].try_into().unwrap()) as usize;
                            let frames_end = toc_rel_off.min(payload.len());
                            if frames_end >= frames_base {
                                meta_owned.compressed_frames =
                                    Some(Arc::new(payload[frames_base..frames_end].to_vec()));
                            }
                        }
                        let meta = Arc::new(meta_owned);
                        let mut by_fi: BTreeMap<usize, Vec<(Hash256, usize, usize)>> =
                            BTreeMap::new();
                        for &(h, inner_off, raw_len) in members {
                            let fi = meta.find_frame(inner_off as u32).ok_or_else(|| {
                                DbError::Corruption(format!(
                                    "{label}: ZDF2 inner_off {inner_off} outside block_raw_len {block_raw_len}"
                                ))
                            })?;
                            by_fi.entry(fi).or_default().push((h, inner_off, raw_len));
                        }
                        for (fi, fmembers) in by_fi {
                            let fe = meta.frames[fi];
                            let fstart = frames_base + (fe.comp_off as usize);
                            let fend = fstart + (fe.comp_len as usize);
                            let raw_frame = decode_seekable_dict_frame(
                                &label,
                                &meta,
                                fi,
                                &payload[fstart..fend],
                                self.key_ring.as_ref(),
                            )?;
                            decomp_bytes_delta += raw_frame.len() as u64;
                            dict_frames_delta += 1;
                            let arc_frame = Arc::new(raw_frame);
                            for (h, inner_off, raw_len) in fmembers {
                                decoded.push((
                                    h,
                                    Self::slice_seekable_frame(
                                        &arc_frame, &fe, h, inner_off, raw_len,
                                    )?,
                                ));
                            }
                            newly_cached_frames.push((
                                (real_pack_id | SOLID_PACK_BIT, *off, fi as u32),
                                arc_frame,
                            ));
                        }
                        newly_cached_metas.push(((real_pack_id | SOLID_PACK_BIT, *off), meta));
                    } else {
                        let raw_block = self.decode_solid_block_bytes(&label, buf)?;
                        if raw_block.len() != *block_raw_len as usize {
                            return Err(DbError::Corruption(format!(
                                "remote solid block {tpak_key}@{off} decoded len {} != expected {block_raw_len}",
                                raw_block.len()
                            )));
                        }
                        decomp_bytes_delta += raw_block.len() as u64;
                        let arc_block = Arc::new(raw_block);
                        for &(h, inner_off, raw_len) in members {
                            decoded.push((
                                h,
                                Self::slice_solid_block(&arc_block, h, inner_off, raw_len)?,
                            ));
                        }
                        newly_cached_blocks
                            .push(((real_pack_id | SOLID_PACK_BIT, *off), arc_block));
                    }
                }
                if (!newly_cached_blocks.is_empty()
                    || !newly_cached_frames.is_empty()
                    || !newly_cached_metas.is_empty()
                    || decomp_bytes_delta > 0)
                    && let Ok(mut idx_w) = self.index.write()
                {
                    if decomp_bytes_delta > 0 {
                        idx_w
                            .solid_bytes_decompressed
                            .fetch_add(decomp_bytes_delta, Ordering::Relaxed);
                    }
                    if dict_frames_delta > 0 {
                        idx_w
                            .dict_frames_decompressed
                            .fetch_add(dict_frames_delta, Ordering::Relaxed);
                    }
                    for (k, m) in newly_cached_metas {
                        idx_w.dict_meta_cache_insert(k, m);
                    }
                    for (k, frm) in newly_cached_frames {
                        idx_w.solid_frame_cache_insert(k, frm);
                    }
                    for (k, blk) in newly_cached_blocks {
                        idx_w.solid_cache_insert(k, blk);
                    }
                }
                Ok(decoded)
            };

            let mut fetched_blobs: Vec<(Hash256, Vec<u8>)> =
                Vec::with_capacity(remote_missing.len());

            let pack_jobs: Vec<(u32, Vec<(Hash256, RemoteChunkLoc)>)> =
                by_pack.into_iter().collect();
            if pack_jobs.len() == 1 {
                let (pid, entries) = &pack_jobs[0];
                fetched_blobs.extend(fetch_pack_entries(*pid, entries)?);
            } else if pack_jobs.len() >= 2 {
                let concurrency = pack_jobs.len().min(REMOTE_MERKLE_PARALLEL_CONCURRENCY);
                let next_idx = AtomicUsize::new(0);
                let cancel = AtomicBool::new(false);
                let out_mutex: Mutex<Vec<(Hash256, Vec<u8>)>> =
                    Mutex::new(Vec::with_capacity(remote_missing.len()));
                let first_err: Mutex<Option<DbError>> = Mutex::new(None);

                std::thread::scope(|scope| {
                    for _ in 0..concurrency {
                        let jobs_ref = &pack_jobs;
                        let next_ref = &next_idx;
                        let cancel_ref = &cancel;
                        let out_ref = &out_mutex;
                        let err_ref = &first_err;
                        let fetch_fn = &fetch_pack_entries;
                        scope.spawn(move || {
                            loop {
                                if cancel_ref.load(Ordering::Acquire) {
                                    break;
                                }
                                let ji = next_ref.fetch_add(1, Ordering::Relaxed);
                                if ji >= jobs_ref.len() {
                                    break;
                                }
                                let (pid, ref entries) = jobs_ref[ji];
                                match fetch_fn(pid, entries) {
                                    Ok(batch) => {
                                        if let Ok(mut out_g) = out_ref.lock() {
                                            out_g.extend(batch);
                                        }
                                    }
                                    Err(e) => {
                                        cancel_ref.store(true, Ordering::Release);
                                        if let Ok(mut eg) = err_ref.lock()
                                            && eg.is_none()
                                        {
                                            *eg = Some(e);
                                        }
                                        break;
                                    }
                                }
                            }
                        });
                    }
                });

                if let Some(e) = first_err.into_inner().ok().flatten() {
                    return Err(e);
                }
                if let Ok(batch) = out_mutex.into_inner() {
                    fetched_blobs.extend(batch);
                }
            }

            if legacy_hashes.len() == 1 {
                let h = legacy_hashes[0];
                let key = format!("{prefix}/chunks/{}.blk", h.to_hex());
                let buf = store.get(&key)?;
                fetched_blobs.push((h, self.decode_remote_chunk_record(h, &buf)?));
            } else if legacy_hashes.len() >= 2 {
                let concurrency = legacy_hashes.len().min(REMOTE_MERKLE_PARALLEL_CONCURRENCY);
                let next_idx = AtomicUsize::new(0);
                let cancel = AtomicBool::new(false);
                let out_mutex: Mutex<Vec<(Hash256, Vec<u8>)>> =
                    Mutex::new(Vec::with_capacity(legacy_hashes.len()));
                let first_err: Mutex<Option<DbError>> = Mutex::new(None);

                std::thread::scope(|scope| {
                    for _ in 0..concurrency {
                        let legacy_ref = &legacy_hashes;
                        let next_ref = &next_idx;
                        let cancel_ref = &cancel;
                        let out_ref = &out_mutex;
                        let err_ref = &first_err;
                        scope.spawn(move || {
                            loop {
                                if cancel_ref.load(Ordering::Acquire) {
                                    break;
                                }
                                let ji = next_ref.fetch_add(1, Ordering::Relaxed);
                                if ji >= legacy_ref.len() {
                                    break;
                                }
                                let h = legacy_ref[ji];
                                let key = format!("{prefix}/chunks/{}.blk", h.to_hex());
                                match store
                                    .get(&key)
                                    .and_then(|buf| self.decode_remote_chunk_record(h, &buf))
                                {
                                    Ok(raw) => {
                                        if let Ok(mut out_g) = out_ref.lock() {
                                            out_g.push((h, raw));
                                        }
                                    }
                                    Err(e) => {
                                        cancel_ref.store(true, Ordering::Release);
                                        if let Ok(mut eg) = err_ref.lock()
                                            && eg.is_none()
                                        {
                                            *eg = Some(e);
                                        }
                                        break;
                                    }
                                }
                            }
                        });
                    }
                });

                if let Some(e) = first_err.into_inner().ok().flatten() {
                    return Err(e);
                }
                if let Ok(batch) = out_mutex.into_inner() {
                    fetched_blobs.extend(batch);
                }
            }

            if let Ok(mut idx) = self.index.write() {
                for (h, raw) in &fetched_blobs {
                    if raw.len() <= 256 * 1024 {
                        idx.cache_insert(*h, raw.clone());
                    }
                }
            }
            for (h, raw) in fetched_blobs {
                if let Some(slots) = pending.remove(&h) {
                    for idx in slots {
                        results[idx] = Some(raw.clone());
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(hashes.len());
        for (i, slot) in results.into_iter().enumerate() {
            out.push(slot.ok_or_else(|| {
                DbError::NotFound(format!("chunk {}", hashes[i].to_hex()))
            })?);
        }
        Ok(out)
    }

    fn check_blob_size(len: usize, max_bytes: usize) -> Result<()> {
        if len > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "blob size {len} exceeds read limit of {max_bytes} bytes"
            )));
        }
        Ok(())
    }

    pub fn read_blob(&self, hash: Hash256) -> Result<Vec<u8>> {
        self.read_blob_bounded(hash, usize::MAX)
    }

    /// Read a blob only if its stored uncompressed length is at most `max_bytes`, checking
    /// length before allocating on both local and remote ObjectStore paths.
    pub fn read_blob_capped(&self, hash: Hash256, max_bytes: usize) -> Result<Vec<u8>> {
        self.read_blob_bounded(hash, max_bytes)
    }

    /// Check the chunk's raw length before copying cached bytes or loading its payload.
    pub fn read_blob_bounded(&self, hash: Hash256, max_bytes: usize) -> Result<Vec<u8>> {
        if let Some(bytes) = self.inline.as_ref().and_then(|dag| dag.chunks.get(&hash)) {
            Self::check_blob_size(bytes.len(), max_bytes)?;
            return Ok(bytes.clone());
        }
        let local_loc = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx.chunk_reads.fetch_add(1, Ordering::Relaxed);
            if let Some(err_detail) = idx.corrupted_chunks.get(&hash) {
                return Err(DbError::Corruption(err_detail.clone()));
            }
            if let Some(&(off, len)) = idx.staged_index.get(&hash) {
                Self::check_blob_size(len, max_bytes)?;
                return Ok(idx.staged_raw[off..off + len].to_vec());
            }
            if let Some((cached, _)) = idx.blob_cache.get(&hash) {
                Self::check_blob_size(cached.len(), max_bytes)?;
                let hit = cached.clone();
                drop(idx);
                if let Ok(mut w) = self.index.write() {
                    w.lru_tick = w.lru_tick.wrapping_add(1);
                    let tick = w.lru_tick;
                    if let Some((_, t)) = w.blob_cache.get_mut(&hash) {
                        let old_tick = *t;
                        *t = tick;
                        w.blob_cache_lru.remove(&(old_tick, hash));
                        w.blob_cache_lru.insert((tick, hash));
                    }
                }
                return Ok(hit);
            }
            idx.chunks.get(&hash).copied()
        };
        let local_loc = match local_loc {
            Some(loc) => Some(loc),
            None => self
                .chunk_disk_idx
                .get(&hash.0)?
                .map(|raw| ChunkLocation::decode_fixed(&raw)),
        };

        if let Some(loc) = local_loc {
            Self::check_blob_size(loc.raw_len as usize, max_bytes)?;
        }
        if let Some(loc) = local_loc
            && (loc.pack_id & SOLID_PACK_BIT) != 0
        {
            let real_pack_id = loc.pack_id & !SOLID_PACK_BIT;
            return self.read_solid_chunk(
                real_pack_id,
                loc.offset,
                hash,
                loc.compressed_len as usize,
                loc.raw_len as usize,
            );
        }

        let raw = if let Some(loc) = local_loc {
            let mut f = File::open(pack_path(&self.dir, loc.pack_id))?;
            f.seek(SeekFrom::Start(loc.offset + 40))?;
            let mut crc_and_comp = vec![0u8; 4 + loc.compressed_len as usize];
            f.read_exact(&mut crc_and_comp)?;
            let scrc = u32::from_le_bytes(crc_and_comp[0..4].try_into().unwrap());
            self.decode_chunk_bytes(hash, loc.raw_len, scrc, &crc_and_comp[4..])?
        } else if let Some((ref store, ref prefix)) = self.remote_store {
            let mut packed_loc = self
                .remote_packs
                .read()
                .ok()
                .and_then(|g| g.chunks.get(&hash).copied());
            if packed_loc.is_none() {
                packed_loc = refresh_remote_pack_dir_for_miss(
                    &self.remote_packs,
                    &self.remote_refresh_gate,
                    store.as_ref(),
                    prefix,
                    |g| g.chunks.get(&hash).copied(),
                );
            }
            if let Some(rloc) = packed_loc {
                Self::check_blob_size(rloc.raw_len as usize, max_bytes)?;
            }
            if let Some(rloc) = packed_loc
                && (rloc.pack_id & SOLID_PACK_BIT) != 0
            {
                let real_pack_id = rloc.pack_id & !SOLID_PACK_BIT;
                return self.read_remote_solid_chunk(
                    store.as_ref(),
                    prefix,
                    real_pack_id,
                    rloc.offset,
                    hash,
                    rloc.comp_len as usize,
                    rloc.raw_len as usize,
                );
            }
            let buf = if let Some(rloc) = packed_loc {
                let tpak_key = remote_pack_key(prefix, rloc.pack_id);
                let rec_len = 44u64
                    .checked_add(rloc.comp_len as u64)
                    .ok_or_else(|| DbError::Corruption("remote tpak chunk length overflow".into()))?;
                let end_inclusive = rloc
                    .offset
                    .checked_add(rec_len.saturating_sub(1))
                    .ok_or_else(|| DbError::Corruption("remote tpak chunk offset overflow".into()))?;
                store.get_range(&tpak_key, rloc.offset, end_inclusive)?
            } else {
                // 100% backwards-compatible fallback to legacy per-chunk `{prefix}/chunks/{hash}.blk`
                let key = format!("{prefix}/chunks/{}.blk", hash.to_hex());
                store.get(&key)?
            };
            self.decode_remote_chunk_record_capped(hash, &buf, Some(max_bytes))?
        } else {
            return Err(DbError::NotFound(format!("chunk {}", hash.to_hex())));
        };

        // Populate byte-bounded LRU blob_cache so repeated hydrations of shared prompt prefixes hit RAM!
        if raw.len() <= 256 * 1024
            && let Ok(mut idx) = self.index.write()
        {
            idx.cache_insert(hash, raw.clone());
        }
        Ok(raw)
    }

    pub fn read_blob_optional(&self, hash: Hash256) -> Result<Option<Vec<u8>>> {
        match self.read_blob(hash) {
            Ok(v) => Ok(Some(v)),
            Err(DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Lightweight metadata fingerprint of local chunk packfiles and `dag_nodes.log`
    /// (`(filename, len, modified_ns)`) so readiness probes detect truncated, emptied, or deleted
    /// packfiles immediately without re-scanning `.tseg` files when nothing on disk changed.
    pub fn local_pack_fingerprint(&self) -> Vec<(String, u64, u128)> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if ((name.starts_with("pack_") && name.ends_with(".pak"))
                    || name == "dag_nodes.log")
                    && let Ok(meta) = entry.metadata()
                {
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    out.push((name.to_string(), meta.len(), mtime_ns));
                }
            }
        }
        out.sort();
        out
    }

    /// Verify that a content-addressed chunk exists AND that its backing local `pack_*.pak`
    /// file exists and covers the chunk's byte range (or is present in inline/staged/remote
    /// storage). Uses `pack_len_cache` to avoid repeated `stat` syscalls per pack file.
    pub fn verify_chunk_accessible(
        &self,
        hash: Hash256,
        pack_len_cache: &mut HashMap<u32, Option<u64>>,
    ) -> Result<Option<String>> {
        if self
            .inline
            .as_ref()
            .is_some_and(|dag| dag.chunks.contains_key(&hash))
        {
            return Ok(None);
        }
        let local_loc = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if idx.staged_index.contains_key(&hash) {
                return Ok(None);
            }
            idx.chunks.get(&hash).copied()
        };
        let local_loc = match local_loc {
            Some(loc) => Some(loc),
            None => self
                .chunk_disk_idx
                .get(&hash.0)?
                .map(|raw| ChunkLocation::decode_fixed(&raw)),
        };
        if let Some(loc) = local_loc {
            let real_pack_id = loc.pack_id & !SOLID_PACK_BIT;
            let pack_len = *pack_len_cache.entry(real_pack_id).or_insert_with(|| {
                fs::metadata(pack_path(&self.dir, real_pack_id))
                    .ok()
                    .map(|m| m.len())
            });
            let Some(file_len) = pack_len else {
                return Ok(Some(format!(
                    "chunk {} references missing pack file '{}'",
                    hash.to_hex(),
                    pack_path(&self.dir, real_pack_id).display()
                )));
            };
            let min_end = if (loc.pack_id & SOLID_PACK_BIT) != 0 {
                loc.offset.checked_add(44)
            } else {
                loc.offset
                    .checked_add(44)
                    .and_then(|v| v.checked_add(loc.compressed_len as u64))
            };
            if min_end.is_none_or(|end| end > file_len) {
                return Ok(Some(format!(
                    "chunk {} truncated/missing in pack file '{}' (file_len={file_len}, offset={})",
                    hash.to_hex(),
                    pack_path(&self.dir, real_pack_id).display(),
                    loc.offset
                )));
            }
            return Ok(None);
        }
        if let Some((ref store, ref prefix)) = self.remote_store {
            let in_remote_packs = self
                .remote_packs
                .read()
                .ok()
                .is_some_and(|g| g.chunks.contains_key(&hash));
            if in_remote_packs {
                return Ok(None);
            }
            if refresh_remote_pack_dir_for_miss(
                &self.remote_packs,
                &self.remote_refresh_gate,
                store.as_ref(),
                prefix,
                |g| g.chunks.get(&hash).copied(),
            )
            .is_some()
            {
                return Ok(None);
            }
            let key = format!("{prefix}/chunks/{}.blk", hash.to_hex());
            if store.get(&key).is_ok() {
                return Ok(None);
            }
        }
        Ok(Some(format!(
            "missing referenced span chunk {} (not found in '{}')",
            hash.to_hex(),
            self.dir.display()
        )))
    }

    /// Reconstruct a FastCDC multi-chunk multimodal blob from its `FM01` manifest,
    /// enforcing `raw_len <= max_bytes` BEFORE allocation and verifying exact BLAKE3(`0x02 || data`).
    pub fn get_blob_fastcdc(
        &self,
        blob_hash: &Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let Some(manifest) = self.read_blob_optional(*blob_hash)? else {
            return Ok(None);
        };
        if manifest.len() < 16 || &manifest[0..4] != FASTCDC_MANIFEST_MAGIC {
            return Err(DbError::Corruption(format!(
                "blob {} invalid FM01 manifest header",
                blob_hash.to_hex()
            )));
        }
        let raw_len = u64::from_le_bytes(manifest[4..12].try_into().unwrap());
        let chunk_count = u32::from_le_bytes(manifest[12..16].try_into().unwrap()) as usize;
        let expected_manifest_len = chunk_count
            .checked_mul(32)
            .and_then(|v| v.checked_add(16))
            .ok_or_else(|| DbError::Corruption("FM01 manifest length overflow".into()))?;
        if manifest.len() != expected_manifest_len {
            return Err(DbError::Corruption(format!(
                "blob {} FM01 manifest length {} != expected {expected_manifest_len}",
                blob_hash.to_hex(),
                manifest.len()
            )));
        }
        if raw_len > max_bytes as u64 {
            return Err(DbError::PayloadTooLarge(format!(
                "blob {} size {raw_len} exceeds limit {max_bytes}",
                blob_hash.to_hex()
            )));
        }
        let raw_len_usize = usize::try_from(raw_len)
            .map_err(|_| DbError::PayloadTooLarge("blob size exceeds addressable memory".into()))?;
        let mut chunk_hashes = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            let base = 16 + i * 32;
            let mut ch = [0u8; 32];
            ch.copy_from_slice(&manifest[base..base + 32]);
            chunk_hashes.push(Hash256(ch));
        }
        let chunks = self.read_blobs_batch(&chunk_hashes)?;
        let mut out = Vec::with_capacity(raw_len_usize);
        for chunk in chunks {
            let new_len = out.len().checked_add(chunk.len()).ok_or_else(|| {
                DbError::Corruption("FM01 reassembled blob length overflow".into())
            })?;
            if new_len > raw_len_usize {
                return Err(DbError::Corruption(format!(
                    "blob {} reassembled chunks exceed declared raw_len {raw_len_usize}",
                    blob_hash.to_hex()
                )));
            }
            out.extend_from_slice(&chunk);
        }
        if out.len() != raw_len_usize {
            return Err(DbError::Corruption(format!(
                "blob {} reassembled length {} != declared {raw_len_usize}",
                blob_hash.to_hex(),
                out.len()
            )));
        }
        let mut hasher = Blake3Hasher::new();
        hasher.update(&[0x02]);
        hasher.update(&out);
        if hasher.finalize() != blob_hash.0 {
            return Err(DbError::Corruption(format!(
                "blob {} BLAKE3(0x02 || data) mismatch after FastCDC reassembly",
                blob_hash.to_hex()
            )));
        }
        Ok(Some(out))
    }

    /// Reconstruct a bit-exact lossless raw image (`TI01` keyframe or `FD01`/`TD01` temporal delta chain),
    /// iteratively resolving up to 32 delta hops with zero recursion and strict pixel bounds.
    pub fn get_raw_image_lossless(
        &self,
        media_hash: &Hash256,
        max_pixels: usize,
    ) -> Result<Option<DecodedRawImage>> {
        let cap_pixels = max_pixels.min(MAX_IMAGE_PIXELS);
        let mut curr = *media_hash;
        let mut delta_stack: Vec<(u32, u32, PixelFormat, Vec<u8>)> = Vec::new();
        let mut visited: HashSet<Hash256> = HashSet::new();

        loop {
            if !visited.insert(curr) {
                return Err(DbError::Corruption(format!(
                    "cycle detected in FD01 image delta chain at {}",
                    curr.to_hex()
                )));
            }
            let raw = match self.read_blob_optional(curr)? {
                Some(b) => b,
                None if delta_stack.is_empty() => return Ok(None),
                None => {
                    return Err(DbError::Corruption(format!(
                        "missing reference frame {} in FD01 delta chain",
                        curr.to_hex()
                    )));
                }
            };

            if raw.len() >= IMAGE_HEADER_LEN && &raw[..4] == IMAGE_MAGIC {
                let mut img = decode_raw_image_lossless(&raw, cap_pixels)?;
                while let Some((w, h, fmt, td01)) = delta_stack.pop() {
                    if img.width != w || img.height != h || img.format != fmt {
                        return Err(DbError::Corruption(
                            "FD01 delta chain dimension/format mismatch".into(),
                        ));
                    }
                    img.pixels = decode_frame_delta_lossless(&img.pixels, &td01)?;
                }
                // End-to-end cryptographic verification against requested `media_hash`
                let mut hasher = Blake3Hasher::new();
                hasher.update(&[0x03]);
                hasher.update(&img.width.to_le_bytes());
                hasher.update(&img.height.to_le_bytes());
                hasher.update(&[img.format as u8]);
                hasher.update(&img.pixels);
                if hasher.finalize() != media_hash.0 {
                    return Err(DbError::Corruption(format!(
                        "image {} BLAKE3(0x03) mismatch after reconstruction",
                        media_hash.to_hex()
                    )));
                }
                return Ok(Some(img));
            } else if raw.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC
            {
                if delta_stack.len() >= MAX_IMAGE_DELTA_DEPTH {
                    return Err(DbError::Corruption(format!(
                        "FD01 image delta chain exceeds max depth {MAX_IMAGE_DELTA_DEPTH}"
                    )));
                }
                let mut prev = [0u8; 32];
                prev.copy_from_slice(&raw[4..36]);
                let chain_depth = raw[36] as usize;
                if chain_depth == 0 || chain_depth > MAX_IMAGE_DELTA_DEPTH {
                    return Err(DbError::Corruption(format!(
                        "invalid FD01 chain_depth {chain_depth}"
                    )));
                }
                let width = u32::from_le_bytes(raw[37..41].try_into().unwrap());
                let height = u32::from_le_bytes(raw[41..45].try_into().unwrap());
                let fmt = PixelFormat::from_u8(raw[45]).ok_or_else(|| {
                    DbError::Codec(format!("unknown FD01 pixel format {}", raw[45]))
                })?;
                let num_pixels = (width as usize)
                    .checked_mul(height as usize)
                    .ok_or_else(|| DbError::Codec("FD01 image dimensions overflow".into()))?;
                if num_pixels > cap_pixels {
                    return Err(DbError::PayloadTooLarge(format!(
                        "FD01 pixel count {num_pixels} exceeds limit {cap_pixels}"
                    )));
                }
                delta_stack.push((
                    width,
                    height,
                    fmt,
                    raw[IMAGE_DELTA_ENVELOPE_HEADER_LEN..].to_vec(),
                ));
                curr = Hash256(prev);
            } else {
                return Err(DbError::Codec(format!(
                    "chunk {} is not a valid TI01 or FD01 lossless image",
                    curr.to_hex()
                )));
            }
        }
    }

    /// Resolve a single 77-byte `DagNode` across hot RAM index -> 64-partition `DiskHashIndex` ->
    /// remote `dag_cache` / `.tpak` 64 KiB prefetch window / legacy `.dag` object WITHOUT reading
    /// or decompressing any payload chunk!
    pub fn resolve_dag_node(&self, h: Hash256) -> Result<Option<DagNode>> {
        if let Some(n) = self.get_dag_node(h)? {
            return Ok(Some(n));
        }
        let Some((ref store, ref prefix)) = self.remote_store else {
            return Ok(None);
        };
        if let Some(cached) = self
            .remote_packs
            .read()
            .ok()
            .and_then(|g| g.dag_cache.get(&h).copied())
        {
            return Ok(Some(cached));
        }
        let mut packed_loc = self
            .remote_packs
            .read()
            .ok()
            .and_then(|g| g.nodes.get(&h).copied());
        if packed_loc.is_none() {
            packed_loc = refresh_remote_pack_dir_for_miss(
                &self.remote_packs,
                &self.remote_refresh_gate,
                store.as_ref(),
                prefix,
                |g| g.nodes.get(&h).copied(),
            );
        }
        if let Some(rloc) = packed_loc {
            let tpak_key = remote_pack_key(prefix, rloc.pack_id);
            // Prefetch up to 64 KiB of adjacent DAG records in the SAME `.tpak` in
            // ONE single HTTP Range GET so multi-turn prefix walks resolve in 1 RTT!
            let window_offsets: Vec<u64> = self
                .remote_packs
                .read()
                .ok()
                .and_then(|g| {
                    let offs = g.pack_dag_offsets.get(&rloc.pack_id)?;
                    let pos = offs.binary_search(&rloc.offset).ok()?;
                    let mut lo = pos;
                    let mut hi = pos;
                    while lo > 0 {
                        let cand = offs[lo - 1];
                        if rloc.offset.saturating_sub(cand) <= 48 * 1024 && hi - (lo - 1) < 512 {
                            lo -= 1;
                        } else {
                            break;
                        }
                    }
                    while hi + 1 < offs.len() {
                        let cand = offs[hi + 1];
                        let span = cand.saturating_add(109).saturating_sub(offs[lo]);
                        if span <= REMOTE_DAG_PREFETCH_MAX_BYTES && (hi + 1) - lo < 512 {
                            hi += 1;
                        } else {
                            break;
                        }
                    }
                    Some(offs[lo..=hi].to_vec())
                })
                .unwrap_or_else(|| vec![rloc.offset]);

            let min_off = window_offsets[0];
            let max_off = *window_offsets.last().unwrap_or(&rloc.offset);
            let end_inclusive = max_off
                .checked_add(108)
                .ok_or_else(|| DbError::Corruption("remote tpak dag offset overflow".into()))?;
            let buf = store.get_range(&tpak_key, min_off, end_inclusive)?;

            let target_rel = usize::try_from(rloc.offset - min_off)
                .map_err(|_| DbError::Corruption("remote tpak dag window offset overflow".into()))?;
            let target_slice = buf.get(target_rel..target_rel + 109).ok_or_else(|| {
                DbError::Corruption(format!(
                    "remote DAG node {} truncated in prefetch window",
                    h.to_hex()
                ))
            })?;
            let target_node = decode_remote_dag_record(h, target_slice)?;

            let mut prefetched = Vec::with_capacity(window_offsets.len());
            prefetched.push(target_node);
            for off in window_offsets {
                if off == rloc.offset {
                    continue;
                }
                if let Ok(rel) = usize::try_from(off - min_off)
                    && let Some(slice) = buf.get(rel..rel + 109)
                    && let Ok(dn) = decode_remote_dag_record_any(slice)
                {
                    prefetched.push(dn);
                }
            }
            if let Ok(mut g) = self.remote_packs.write() {
                if g.dag_cache.len().saturating_add(prefetched.len()) > REMOTE_DAG_CACHE_MAX_ENTRIES
                {
                    g.dag_cache.clear();
                }
                for dn in prefetched {
                    g.dag_cache.insert(dn.node_hash, dn);
                }
            }
            return Ok(Some(target_node));
        }

        // 100% backwards-compatible fallback to legacy per-node `{prefix}/dag/{hash}.dag`
        let key = format!("{prefix}/dag/{}.dag", h.to_hex());
        let rec = match store.get(&key) {
            Ok(bytes) => bytes,
            Err(DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let dn = decode_remote_dag_record(h, &rec)?;
        if let Ok(mut g) = self.remote_packs.write() {
            if g.dag_cache.len() >= REMOTE_DAG_CACHE_MAX_ENTRIES {
                g.dag_cache.clear();
            }
            g.dag_cache.insert(dn.node_hash, dn);
        }
        Ok(Some(dn))
    }

    pub fn node_chain(&self, head: Hash256) -> Result<Vec<DagNode>> {
        let mut chain = Vec::new();
        let mut curr = Some(head);
        let mut guard = 0usize;
        while let Some(h) = curr {
            guard += 1;
            if guard > 100_000 {
                return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
            }
            let Some(node) = self.resolve_dag_node(h)? else {
                return Err(DbError::NotFound(format!("DAG node {}", h.to_hex())));
            };
            chain.push(node);
            curr = node.parent_hash;
        }
        chain.reverse();
        Ok(chain)
    }

    /// O(1) lookup of a chunk's uncompressed byte length without reading or decompressing its payload.
    pub fn blob_raw_len(&self, hash: Hash256) -> Result<Option<u32>> {
        if let Some(bytes) = self.inline.as_ref().and_then(|dag| dag.chunks.get(&hash)) {
            return Ok(Some(bytes.len() as u32));
        }
        let local_loc = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(&(_, len)) = idx.staged_index.get(&hash) {
                return Ok(Some(len as u32));
            }
            if let Some((cached, _)) = idx.blob_cache.get(&hash) {
                return Ok(Some(cached.len() as u32));
            }
            idx.chunks.get(&hash).copied()
        };
        if let Some(loc) = local_loc {
            return Ok(Some(loc.raw_len));
        }
        if let Some(loc) = self.lookup_chunk_location(hash)? {
            return Ok(Some(loc.raw_len));
        }
        if let Some((ref store, ref prefix)) = self.remote_store {
            let mut packed_loc = self
                .remote_packs
                .read()
                .ok()
                .and_then(|g| g.chunks.get(&hash).copied());
            if packed_loc.is_none() {
                packed_loc = refresh_remote_pack_dir_for_miss(
                    &self.remote_packs,
                    &self.remote_refresh_gate,
                    store.as_ref(),
                    prefix,
                    |g| g.chunks.get(&hash).copied(),
                );
            }
            if let Some(rloc) = packed_loc {
                return Ok(Some(rloc.raw_len));
            }
        }
        Ok(None)
    }

    /// Streaming zero-hydration ASCII-case-insensitive check over a single Merkle blob.
    /// `needle_lower` MUST already be ASCII lowercase.
    pub fn blob_contains_ascii_ci(&self, hash: Hash256, needle_lower: &[u8]) -> Result<bool> {
        if needle_lower.is_empty() {
            return Ok(true);
        }
        let bytes = if crate::cluster::apply_level::replicated_node_local_halt_active() {
            self.read_blob(hash)
                .map_err(crate::engine::map_replicated_hydration_error)?
        } else {
            let Some(bytes) = self.read_blob_optional(hash)? else {
                return Ok(false);
            };
            bytes
        };
        Ok(contains_ascii_ci(&bytes, needle_lower))
    }

    /// Streaming chunk-by-chunk ASCII-case-insensitive search over a FastCDC `FM01` multi-chunk blob.
    /// Reads one `64 KiB` chunk at a time (carrying a `needle.len() - 1` boundary overlap window) and
    /// stops on the VERY FIRST matching chunk without hydrating multi-MB payloads into RAM!
    pub fn fastcdc_blob_contains_ascii_ci(
        &self,
        blob_hash: &Hash256,
        needle_lower: &[u8],
    ) -> Result<bool> {
        if needle_lower.is_empty() {
            return Ok(true);
        }
        let replicated = crate::cluster::apply_level::replicated_node_local_halt_active();
        let manifest = if replicated {
            self.read_blob(*blob_hash)
                .map_err(crate::engine::map_replicated_hydration_error)?
        } else {
            let Some(manifest) = self.read_blob_optional(*blob_hash)? else {
                return Ok(false);
            };
            manifest
        };
        if manifest.len() < 16 || &manifest[0..4] != FASTCDC_MANIFEST_MAGIC {
            if replicated {
                return Err(crate::engine::map_replicated_hydration_error(
                    DbError::Corruption("invalid FM01 manifest header".into()),
                ));
            }
            return Ok(false);
        }
        let chunk_count = u32::from_le_bytes(manifest[12..16].try_into().unwrap()) as usize;
        let expected_len = chunk_count.saturating_mul(32).saturating_add(16);
        if manifest.len() != expected_len {
            if replicated {
                return Err(crate::engine::map_replicated_hydration_error(
                    DbError::Corruption("invalid FM01 manifest length".into()),
                ));
            }
            return Ok(false);
        }
        let overlap = needle_lower.len().saturating_mul(4);
        let mut tail: Vec<u8> = Vec::with_capacity(overlap);
        let mut boundary_buf: Vec<u8> = Vec::with_capacity(overlap.saturating_mul(2));

        for i in 0..chunk_count {
            let base = 16 + i * 32;
            let mut ch = [0u8; 32];
            ch.copy_from_slice(&manifest[base..base + 32]);
            let chunk = if replicated {
                self.read_blob(Hash256(ch))
                    .map_err(crate::engine::map_replicated_hydration_error)?
            } else {
                let Some(chunk) = self.read_blob_optional(Hash256(ch))? else {
                    continue;
                };
                chunk
            };
            if !tail.is_empty() && overlap > 0 {
                boundary_buf.clear();
                boundary_buf.extend_from_slice(&tail);
                let take = overlap.min(chunk.len());
                boundary_buf.extend_from_slice(&chunk[..take]);
                if contains_ascii_ci(&boundary_buf, needle_lower) {
                    return Ok(true);
                }
            }
            if contains_ascii_ci(&chunk, needle_lower) {
                return Ok(true);
            }
            if overlap > 0 {
                tail.clear();
                let start = chunk.len().saturating_sub(overlap);
                tail.extend_from_slice(&chunk[start..]);
            }
        }
        Ok(false)
    }

    /// Streaming zero-JSON-parse ASCII-case-insensitive check across a Merkle-DAG message chain.
    pub fn messages_contain_ascii_ci(&self, head: Hash256, needle_lower: &[u8]) -> Result<bool> {
        if needle_lower.is_empty() {
            return Ok(true);
        }
        let chain = self
            .node_chain(head)
            .map_err(crate::engine::map_replicated_hydration_error)?;
        for node in chain {
            if self.blob_contains_ascii_ci(node.chunk_hash, needle_lower)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Value-only ASCII-case-insensitive check over one stored message chunk: `true` when the
    /// message's `role`, `content`, `name`, `tool_call_id` or a tool call's `id`, `name` or
    /// `arguments` contains the needle. JSON keys, `parts` and escape sequences never match.
    /// `needle_lower` MUST already be ASCII lowercase.
    pub fn message_chunk_values_contain_ascii_ci(
        &self,
        chunk_hash: Hash256,
        needle_lower: &[u8],
    ) -> Result<bool> {
        if needle_lower.is_empty() {
            return Ok(true);
        }
        let bytes = if crate::cluster::apply_level::replicated_node_local_halt_active() {
            self.read_blob(chunk_hash)
                .map_err(crate::engine::map_replicated_hydration_error)?
        } else {
            let Some(bytes) = self.read_blob_optional(chunk_hash)? else {
                return Ok(false);
            };
            bytes
        };
        Ok(message_chunk_values_contain_ascii_ci(&bytes, needle_lower))
    }

    /// Value-only form of [`Self::messages_contain_ascii_ci`]: `true` when any message of the
    /// chain matches [`Self::message_chunk_values_contain_ascii_ci`]. This is the check that
    /// `SEARCH_TEXT` uses on offloaded messages, so it agrees with the inline messages of an
    /// unflushed span. `needle_lower` MUST already be ASCII lowercase.
    pub fn messages_contain_values_ascii_ci(
        &self,
        head: Hash256,
        needle_lower: &[u8],
    ) -> Result<bool> {
        if needle_lower.is_empty() {
            return Ok(true);
        }
        let chain = self
            .node_chain(head)
            .map_err(crate::engine::map_replicated_hydration_error)?;
        for node in chain {
            if self.message_chunk_values_contain_ascii_ci(node.chunk_hash, needle_lower)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Value-only form of [`Self::search_dag_heads_ascii_ci`], with the same memoization.
    /// Matches exactly the heads for which [`Self::messages_contain_values_ascii_ci`] is `true`.
    pub fn search_dag_heads_values_ascii_ci(
        &self,
        heads: &[(TraceId, Hash256)],
        needle: &[u8],
    ) -> Result<(Vec<TraceId>, MerkleDagSearchStats)> {
        self.search_dag_heads_with(heads, needle, true)
    }

    /// DAG-memoized compressed-domain ASCII-case-insensitive search across a fleet of
    /// `(trace_id, context_dag_head)` pairs.
    ///
    /// Walks the 77-byte `DagNode` parent pointers and memoizes both:
    /// - `chunk_hit: HashMap<Hash256, bool>` so every unique `chunk_hash` is decompressed & scanned
    ///   **at most once** across the entire fleet (even across diverging branches that share identical
    ///   messages), and
    /// - `node_hit: HashMap<Hash256, bool>` so shared prefix subtrees are resolved in O(1) without
    ///   re-walking ancestors or decompressing downstream chunks after an ancestor hit.
    ///
    /// Guarantees 100% bit-exact parity with per-trace [`Self::messages_contain_ascii_ci`].
    pub fn search_dag_heads_ascii_ci(
        &self,
        heads: &[(TraceId, Hash256)],
        needle: &[u8],
    ) -> Result<(Vec<TraceId>, MerkleDagSearchStats)> {
        self.search_dag_heads_with(heads, needle, false)
    }

    /// Shared walk of [`Self::search_dag_heads_ascii_ci`] (raw chunk bytes) and
    /// [`Self::search_dag_heads_values_ascii_ci`] (`values_only`: message field values).
    fn search_dag_heads_with(
        &self,
        heads: &[(TraceId, Hash256)],
        needle: &[u8],
        values_only: bool,
    ) -> Result<(Vec<TraceId>, MerkleDagSearchStats)> {
        let mut stats = MerkleDagSearchStats::default();
        if heads.is_empty() {
            return Ok((Vec::new(), stats));
        }

        let mut matched: Vec<TraceId> = Vec::new();
        let mut matched_set: HashSet<TraceId> = HashSet::new();
        if needle.is_empty() {
            for &(trace_id, _) in heads {
                if matched_set.insert(trace_id) {
                    matched.push(trace_id);
                }
            }
            return Ok((matched, stats));
        }

        let needle_lower: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
        let mut chunk_hit: HashMap<Hash256, bool> = HashMap::new();
        let mut node_hit: HashMap<Hash256, bool> = HashMap::new();
        let mut node_chain_len: HashMap<Hash256, u64> = HashMap::new();
        let mut path: Vec<DagNode> = Vec::new();

        for &(trace_id, head) in heads {
            // Fast path: head prefix already memoized across the fleet.
            if let Some(&hit) = node_hit.get(&head) {
                let len = node_chain_len.get(&head).copied().unwrap_or(1);
                stats.nodes_visited += len;
                stats.duplicate_chunks_skipped += len;
                if hit && matched_set.insert(trace_id) {
                    matched.push(trace_id);
                }
                continue;
            }

            // Walk parent pointers upward ONLY until root or an already-memoized prefix node.
            path.clear();
            let mut curr = Some(head);
            let mut guard = 0usize;
            let mut ancestor_hit = false;
            let mut ancestor_len = 0u64;

            while let Some(h) = curr {
                if let Some(&hit) = node_hit.get(&h) {
                    ancestor_hit = hit;
                    ancestor_len = node_chain_len.get(&h).copied().unwrap_or(1);
                    break;
                }
                guard += 1;
                if guard > 100_000 {
                    return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
                }
                let Some(node) = self
                    .resolve_dag_node(h)
                    .map_err(crate::engine::map_replicated_hydration_error)?
                else {
                    return Err(crate::engine::map_replicated_hydration_error(
                        DbError::NotFound(format!("DAG node {}", h.to_hex())),
                    ));
                };
                curr = node.parent_hash;
                path.push(node);
            }

            if ancestor_len > 0 {
                stats.nodes_visited += ancestor_len;
                stats.duplicate_chunks_skipped += ancestor_len;
            }

            // Propagate topologically root-to-head:
            //   node_hit[u] = node_hit[parent(u)] || chunk_hit[u.chunk_hash]
            let mut running_hit = ancestor_hit;
            let mut running_len = ancestor_len;
            for node in path.iter().rev() {
                stats.nodes_visited += 1;
                running_len += 1;
                if running_hit {
                    // Ancestor prefix already matched -> skip chunk decompression entirely!
                    stats.duplicate_chunks_skipped += 1;
                    node_hit.insert(node.node_hash, true);
                    node_chain_len.insert(node.node_hash, running_len);
                    continue;
                }
                let c_hit = if let Some(&cached) = chunk_hit.get(&node.chunk_hash) {
                    stats.duplicate_chunks_skipped += 1;
                    cached
                } else {
                    stats.unique_chunks_scanned += 1;
                    let scanned = if values_only {
                        self.message_chunk_values_contain_ascii_ci(node.chunk_hash, &needle_lower)?
                    } else {
                        self.blob_contains_ascii_ci(node.chunk_hash, &needle_lower)?
                    };
                    chunk_hit.insert(node.chunk_hash, scanned);
                    scanned
                };
                running_hit = c_hit;
                node_hit.insert(node.node_hash, running_hit);
                node_chain_len.insert(node.node_hash, running_len);
            }

            if running_hit && matched_set.insert(trace_id) {
                matched.push(trace_id);
            }
        }

        Ok((matched, stats))
    }

    /// Read ONLY the compact `FM01` FastCDC manifest header to inspect the total uncompressed
    /// blob length in O(1) without decompressing any data chunks.
    pub fn fastcdc_blob_raw_len(&self, blob_hash: &Hash256) -> Result<Option<u64>> {
        let Some(manifest) = self.read_blob_optional(*blob_hash)? else {
            return Ok(None);
        };
        if manifest.len() < 16 || &manifest[0..4] != FASTCDC_MANIFEST_MAGIC {
            return Ok(None);
        }
        let raw_len = u64::from_le_bytes(manifest[4..12].try_into().unwrap());
        Ok(Some(raw_len))
    }

    /// Reconstruct conversation messages ONLY if their total raw byte size fits within `max_bytes`
    /// (checks `blob_raw_len` in O(1) BEFORE reading/decompressing any chunks — returns `Ok(None)`
    /// immediately when the chain exceeds `max_bytes`!).
    pub fn reconstruct_messages_bounded(
        &self,
        head: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<ChatMessage>>> {
        let mut chain = Vec::new();
        let mut cur = Some(head);
        let mut total = 0usize;
        let mut seen = HashSet::new();
        while let Some(h) = cur {
            if !seen.insert(h) {
                return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
            }
            let Some(node) = self.resolve_dag_node(h)? else {
                return Err(DbError::NotFound(format!("DAG node {}", h.to_hex())));
            };
            // Every stored message chunk is a JSON object (>= 2 bytes `{}`), so if the
            // remaining chain depth alone exceeds `max_bytes`, bail out without walking
            // tens of thousands of ancestors.
            if node.depth > 0
                && total.saturating_add((node.depth as usize).saturating_mul(2)) > max_bytes
            {
                return Ok(None);
            }
            let Some(rl) = self.blob_raw_len(node.chunk_hash)? else {
                return Ok(None);
            };
            total = total.saturating_add(rl as usize);
            if total > max_bytes {
                return Ok(None);
            }
            cur = node.parent_hash;
            chain.push(node);
        }
        chain.reverse();
        let chunk_hashes: Vec<Hash256> = chain.iter().map(|n| n.chunk_hash).collect();
        let blobs = self.read_blobs_batch(&chunk_hashes)?;
        let mut msgs = Vec::with_capacity(blobs.len());
        for bytes in blobs {
            let s = std::str::from_utf8(&bytes)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in message chunk: {e}")))?;
            let val = json::parse(s)?;
            if let Some(m) = ChatMessage::from_json_owned(val) {
                msgs.push(m);
            }
        }
        Ok(Some(msgs))
    }

    pub fn reconstruct_messages(&self, head: Hash256) -> Result<Vec<ChatMessage>> {
        let chain = self.node_chain(head)?;
        let chunk_hashes: Vec<Hash256> = chain.iter().map(|n| n.chunk_hash).collect();
        let blobs = self.read_blobs_batch(&chunk_hashes)?;
        let mut msgs = Vec::with_capacity(blobs.len());
        for bytes in blobs {
            let s = std::str::from_utf8(&bytes)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in message chunk: {e}")))?;
            let val = json::parse(s)?;
            if let Some(m) = ChatMessage::from_json_owned(val) {
                msgs.push(m);
            }
        }
        Ok(msgs)
    }
}

/// Complete on-disk solid Zstd block record ready for zero-recompression passthrough into a
/// remote `.tpak` packfile (retains the full 2.5×–3.5× cross-chunk Zstd compression in GCS/S3!).
#[derive(Debug, Clone)]
struct PendingRemoteSolidBlock {
    record_bytes: Vec<u8>,
    block_raw_len: u32,
    block_comp_len: u32,
    toc_entries: Vec<(Hash256, u32, u32)>,
}

/// Off-lock batched remote Merkle upload payload (holds solid blocks + standalone chunks + DAG
/// records to be packed into 64 MiB `.tpak` + `.tidx` packfiles and uploaded to `ObjectStore`
/// 8-way in parallel with ZERO DB lock held and ZERO solid-block recompression!).
pub struct PendingRemoteMerkleBatch {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    first_pack_id: u32,
    next_pack_id_after_attempt: u32,
    pack_id_initialized: bool,
    solid_blocks: Vec<PendingRemoteSolidBlock>,
    chunks: Vec<(Hash256, Vec<u8>)>,
    dags: Vec<(Hash256, [u8; 109])>,
    local_dir: PathBuf,
    local_pack_reads: Vec<(u32, u64, u64)>,
    local_dag_read: Option<(u64, u64)>,
    restore_payloads_to_ram_on_error: bool,
    has_more_local_windows: bool,
    uploaded_packs: Vec<DecodedRemotePack>,
    pub_pack_id: u32,
    pub_pack_offset: u64,
    pub_dag_offset: u64,
}

fn estimate_remote_pack_count(
    solid_blocks: &[PendingRemoteSolidBlock],
    chunks: &[(Hash256, Vec<u8>)],
    dag_count: usize,
) -> u32 {
    let mut packs = 0u32;
    let mut cur_len = 12usize;
    let mut push_item = |item_len: usize| {
        if cur_len > 12 && cur_len.saturating_add(item_len).saturating_add(4) > MAX_REMOTE_TPAK_BYTES
        {
            packs = packs.saturating_add(1);
            cur_len = 12;
        }
        cur_len = cur_len.saturating_add(item_len);
    };
    for sb in solid_blocks {
        if sb.record_bytes.len() >= 48 && !sb.toc_entries.is_empty() {
            push_item(sb.record_bytes.len());
        }
    }
    for (_, buf) in chunks {
        if buf.len() >= 44 {
            push_item(buf.len());
        }
    }
    for _ in 0..dag_count {
        push_item(109);
    }
    if cur_len > 12 {
        packs = packs.saturating_add(1);
    }
    packs.max(1)
}

type DecodedRemotePack = (
    u32,
    Vec<(Hash256, RemoteChunkLoc)>,
    Vec<(Hash256, RemoteDagLoc)>,
    Vec<RemoteSolidBlockLoc>,
);

/// Receipt returned after off-lock `.tpak` + `.tidx` upload completes; recorded into `MerkleDagStore`
/// under a brief lock in Phase 3.
pub struct UploadedRemoteMerkleBatch {
    pub packs_uploaded: usize,
    pub puts_issued: usize,
    next_pack_id: u32,
    pack_id_initialized: bool,
    pub_pack_id: u32,
    pub_pack_offset: u64,
    pub_dag_offset: u64,
    loaded_packs: Vec<DecodedRemotePack>,
}

fn discover_max_remote_pack_id(
    store: &dyn ObjectStore,
    prefix: &str,
) -> Result<(u32, Vec<(u32, String)>)> {
    let keys = store.list(&format!("{prefix}/merkle/packs/"))?;
    let mut max_id = 0u32;
    let mut existing_tidx_keys: Vec<(u32, String)> = Vec::new();
    for k in keys {
        if let Some(pid) = parse_remote_pack_id_from_key(&k, ".tidx") {
            max_id = max_id.max(pid);
            existing_tidx_keys.push((pid, k));
        } else if let Some(pid) = parse_remote_pack_id_from_key(&k, ".tpak") {
            max_id = max_id.max(pid);
        }
    }
    Ok((max_id, existing_tidx_keys))
}

/// Compute the sibling path for the remote published watermark file outside `chunks/` so
/// `chunks/` stays strictly restricted to known pack/log/marker files (`LocalRepack`, `VACUUM`,
/// GDPR purge, and rollback compatibility). For `<data_dir>/chunks` this resolves to
/// `<data_dir>/remote_published_watermark.meta`; for standalone non-`chunks` test directories
/// such as `<base>/writer` and `<base>/reader` it scopes the sibling filename by directory name
/// so adjacent stores under the same parent never share a watermark file.
fn remote_published_watermark_path(dir: &Path) -> PathBuf {
    let dir_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("chunks");
    let file_name = if dir_name == "chunks" {
        REMOTE_PUBLISHED_WATERMARK_FILE.to_string()
    } else {
        format!(".{dir_name}.{REMOTE_PUBLISHED_WATERMARK_FILE}")
    };
    match dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

fn write_remote_published_watermark(
    dir: &Path,
    prefix: &str,
    pack_id: u32,
    pack_offset: u64,
    dag_offset: u64,
    last_remote_pack_id: u32,
) -> Result<()> {
    let body = format!(
        "version=1\nprefix={prefix}\npack_id={pack_id}\npack_offset={pack_offset}\ndag_offset={dag_offset}\nlast_remote_pack_id={last_remote_pack_id}\n"
    );
    let final_path = remote_published_watermark_path(dir);
    let final_name = final_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(REMOTE_PUBLISHED_WATERMARK_FILE);
    let tmp_path = final_path.with_file_name(format!("{final_name}.tmp.{}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    if let Some(parent) = final_path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::storage::kernel_io::sync_dir(parent)?;
    }
    Ok(())
}

fn read_remote_published_watermark(dir: &Path, expected_prefix: &str) -> Option<(u32, u64, u64, u32)> {
    let path = remote_published_watermark_path(dir);
    let text = fs::read_to_string(path).ok()?;
    let mut version = None;
    let mut prefix = None;
    let mut pack_id = None;
    let mut pack_offset = None;
    let mut dag_offset = None;
    let mut last_remote_pack_id = Some(0u32);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("version=") {
            version = v.trim().parse::<u32>().ok();
        } else if let Some(v) = line.strip_prefix("prefix=") {
            prefix = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("pack_id=") {
            pack_id = v.trim().parse::<u32>().ok();
        } else if let Some(v) = line.strip_prefix("pack_offset=") {
            pack_offset = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("dag_offset=") {
            dag_offset = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("last_remote_pack_id=") {
            last_remote_pack_id = v.trim().parse::<u32>().ok();
        }
    }
    if version != Some(1) || prefix.as_deref() != Some(expected_prefix) {
        return None;
    }
    Some((pack_id?, pack_offset?, dag_offset?, last_remote_pack_id?))
}

pub(crate) fn remove_remote_published_watermark(dir: &Path) {
    let path = remote_published_watermark_path(dir);
    if path.exists() {
        let _ = fs::remove_file(&path);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = crate::storage::kernel_io::sync_dir(parent);
        }
    }
    // Also remove any legacy in-dir watermark file if present from a prior dev build.
    let legacy = dir.join(REMOTE_PUBLISHED_WATERMARK_FILE);
    if legacy != path && legacy.exists() {
        let _ = fs::remove_file(&legacy);
        let _ = crate::storage::kernel_io::sync_dir(dir);
    }
}

impl PendingRemoteMerkleBatch {
    /// Whether additional bounded local pack or DAG windows remain unpublished beyond this batch.
    pub fn has_more_local_windows(&self) -> bool {
        self.has_more_local_windows
    }

    /// Pack pending solid blocks, standalone chunks & DAG nodes into 64 MiB `.tpak` + compact
    /// `MTIX` v1/v2 `.tidx` packfiles and upload to `ObjectStore` 8-way in parallel completely OFF
    /// any database lock (retains full 4 MiB solid Zstd compression in GCS/S3!). Any local pack
    /// or DAG slices planned in `take_pending_remote_batch` are read here off-lock in bounded
    /// ranges so callers never stall on disk I/O while holding the database write lock.
    pub fn upload(
        mut self,
    ) -> std::result::Result<UploadedRemoteMerkleBatch, Box<(DbError, PendingRemoteMerkleBatch)>> {
        if self.solid_blocks.is_empty()
            && self.chunks.is_empty()
            && self.dags.is_empty()
            && self.local_pack_reads.is_empty()
            && self.local_dag_read.is_none()
        {
            return Ok(UploadedRemoteMerkleBatch {
                packs_uploaded: 0,
                puts_issued: 0,
                next_pack_id: self.first_pack_id,
                pack_id_initialized: self.pack_id_initialized,
                pub_pack_id: self.pub_pack_id,
                pub_pack_offset: self.pub_pack_offset,
                pub_dag_offset: self.pub_dag_offset,
                loaded_packs: Vec::new(),
            });
        }

        // Perform bounded local pack & DAG file reads completely off the engine write lock.
        let planned_pack_reads = std::mem::take(&mut self.local_pack_reads);
        for &(pid, start_off, end_off) in &planned_pack_reads {
            if let Err(e) = read_raw_records_from_pack_range(
                &self.local_dir,
                pid,
                start_off,
                end_off,
                &mut self.solid_blocks,
                &mut self.chunks,
            ) {
                self.local_pack_reads = planned_pack_reads;
                return Err(Box::new((e, self)));
            }
        }
        let planned_dag_read = self.local_dag_read.take();
        if let Some((start_off, end_off)) = planned_dag_read {
            let dag_path = self.local_dir.join("dag_nodes.log");
            if dag_path.exists()
                && let Err(e) =
                    read_raw_dags_from_log_range(&dag_path, start_off, end_off, &mut self.dags)
            {
                self.local_dag_read = Some((start_off, end_off));
                return Err(Box::new((e, self)));
            }
        }

        if self.solid_blocks.is_empty() && self.chunks.is_empty() && self.dags.is_empty() {
            return Ok(UploadedRemoteMerkleBatch {
                packs_uploaded: 0,
                puts_issued: 0,
                next_pack_id: self.first_pack_id,
                pack_id_initialized: self.pack_id_initialized,
                pub_pack_id: self.pub_pack_id,
                pub_pack_offset: self.pub_pack_offset,
                pub_dag_offset: self.pub_dag_offset,
                loaded_packs: Vec::new(),
            });
        }

        // Refuse uploads until a remote pack-directory LIST has succeeded at least once so
        // restarts never allocate an already-occupied pack ID.
        if !self.pack_id_initialized {
            match discover_max_remote_pack_id(self.store.as_ref(), &self.prefix) {
                Ok((max_id, _)) => {
                    self.first_pack_id = self.first_pack_id.max(max_id.saturating_add(1));
                    self.pack_id_initialized = true;
                }
                Err(e) => return Err(Box::new((e, self))),
            }
        }

        // Deduplicate chunks (solid blocks first so they preserve cross-chunk Zstd compression!)
        // and DAG nodes within this batch while preserving order.
        let mut seen_chunks: HashSet<Hash256> = HashSet::with_capacity(
            self.chunks.len()
                + self
                    .solid_blocks
                    .iter()
                    .map(|b| b.toc_entries.len())
                    .sum::<usize>(),
        );
        let solid_blocks = std::mem::take(&mut self.solid_blocks);
        let standalone_chunks = std::mem::take(&mut self.chunks);
        let mut seen_dags: HashSet<Hash256> = HashSet::with_capacity(self.dags.len());
        let unique_dags: Vec<(Hash256, [u8; 109])> = self
            .dags
            .drain(..)
            .filter(|(h, _)| seen_dags.insert(*h))
            .collect();

        // Partition into 64 MiB-bounded packs: (pack_id, tpak_bytes, tidx_bytes, ...)
        struct BuiltPack {
            pack_id: u32,
            tpak_bytes: Vec<u8>,
            tidx_bytes: Vec<u8>,
            chunk_locs: Vec<(Hash256, RemoteChunkLoc)>,
            dag_locs: Vec<(Hash256, RemoteDagLoc)>,
            solid_locs: Vec<RemoteSolidBlockLoc>,
            raw_solid_blocks: Vec<PendingRemoteSolidBlock>,
            raw_chunks: Vec<(Hash256, Vec<u8>)>,
            raw_dags: Vec<(Hash256, [u8; 109])>,
        }

        impl BuiltPack {
            fn rebind_pack_id(&mut self, new_pack_id: u32) {
                self.pack_id = new_pack_id;
                self.tpak_bytes[8..12].copy_from_slice(&new_pack_id.to_le_bytes());
                let body_len = self.tpak_bytes.len() - 4;
                let tpak_crc = crc32c(&self.tpak_bytes[..body_len]);
                self.tpak_bytes[body_len..].copy_from_slice(&tpak_crc.to_le_bytes());
                for (_, loc) in &mut self.chunk_locs {
                    loc.pack_id = (loc.pack_id & SOLID_PACK_BIT) | new_pack_id;
                }
                for (_, loc) in &mut self.dag_locs {
                    loc.pack_id = new_pack_id;
                }
                self.tidx_bytes = encode_remote_pack_tidx(
                    new_pack_id,
                    &self.chunk_locs,
                    &self.dag_locs,
                    &self.solid_locs,
                );
            }
        }

        let finalize_pack = |pack_id: u32,
                             mut tpak: Vec<u8>,
                             mut chunk_locs: Vec<(Hash256, RemoteChunkLoc)>,
                             mut dag_locs: Vec<(Hash256, RemoteDagLoc)>,
                             solid_locs: Vec<RemoteSolidBlockLoc>,
                             raw_solid_blocks: Vec<PendingRemoteSolidBlock>,
                             raw_chunks: Vec<(Hash256, Vec<u8>)>,
                             raw_dags: Vec<(Hash256, [u8; 109])>|
         -> BuiltPack {
            let tpak_crc = crc32c(&tpak);
            tpak.extend_from_slice(&tpak_crc.to_le_bytes());

            chunk_locs.sort_by_key(|(h, _)| h.0);
            dag_locs.sort_by_key(|(h, _)| h.0);
            let tidx_bytes =
                encode_remote_pack_tidx(pack_id, &chunk_locs, &dag_locs, &solid_locs);
            BuiltPack {
                pack_id,
                tpak_bytes: tpak,
                tidx_bytes,
                chunk_locs,
                dag_locs,
                solid_locs,
                raw_solid_blocks,
                raw_chunks,
                raw_dags,
            }
        };

        let start_pack_buf = |pack_id: u32| -> Vec<u8> {
            let mut buf = Vec::with_capacity(64 * 1024);
            buf.extend_from_slice(REMOTE_TPAK_MAGIC);
            buf.extend_from_slice(&REMOTE_TPAK_VERSION.to_le_bytes());
            buf.extend_from_slice(&pack_id.to_le_bytes());
            buf
        };

        let mut packs: Vec<BuiltPack> = Vec::new();
        let keep_raw = self.restore_payloads_to_ram_on_error;
        let mut cur_pack_id = self.first_pack_id.max(1);
        let mut cur_tpak = start_pack_buf(cur_pack_id);
        let mut cur_chunk_locs: Vec<(Hash256, RemoteChunkLoc)> = Vec::new();
        let mut cur_dag_locs: Vec<(Hash256, RemoteDagLoc)> = Vec::new();
        let mut cur_solid_locs: Vec<RemoteSolidBlockLoc> = Vec::new();
        let mut cur_raw_solid_blocks: Vec<PendingRemoteSolidBlock> = Vec::new();
        let mut cur_raw_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
        let mut cur_raw_dags: Vec<(Hash256, [u8; 109])> = Vec::new();

        for sb in solid_blocks {
            if sb.record_bytes.len() < 48 || sb.toc_entries.is_empty() {
                continue;
            }
            if !sb.toc_entries.iter().any(|(h, _, _)| !seen_chunks.contains(h)) {
                continue;
            }
            if cur_tpak.len() > 12
                && cur_tpak.len() + sb.record_bytes.len() + 4 > MAX_REMOTE_TPAK_BYTES
            {
                packs.push(finalize_pack(
                    cur_pack_id,
                    cur_tpak,
                    cur_chunk_locs,
                    cur_dag_locs,
                    cur_solid_locs,
                    cur_raw_solid_blocks,
                    cur_raw_chunks,
                    cur_raw_dags,
                ));
                cur_pack_id = cur_pack_id.saturating_add(1);
                cur_tpak = start_pack_buf(cur_pack_id);
                cur_chunk_locs = Vec::new();
                cur_dag_locs = Vec::new();
                cur_solid_locs = Vec::new();
                cur_raw_solid_blocks = Vec::new();
                cur_raw_chunks = Vec::new();
                cur_raw_dags = Vec::new();
            }
            let block_offset = cur_tpak.len() as u64;
            cur_tpak.extend_from_slice(&sb.record_bytes);
            cur_solid_locs.push(RemoteSolidBlockLoc {
                offset: block_offset,
                block_raw_len: sb.block_raw_len,
                block_comp_len: sb.block_comp_len,
            });
            for &(ch, inner_off, raw_len) in &sb.toc_entries {
                if seen_chunks.insert(ch) {
                    cur_chunk_locs.push((
                        ch,
                        RemoteChunkLoc {
                            pack_id: cur_pack_id | SOLID_PACK_BIT,
                            offset: block_offset,
                            raw_len,
                            comp_len: inner_off,
                        },
                    ));
                }
            }
            if keep_raw {
                cur_raw_solid_blocks.push(sb);
            }
        }

        for (h, buf) in standalone_chunks {
            if buf.len() < 44 || !seen_chunks.insert(h) {
                continue;
            }
            if cur_tpak.len() > 12 && cur_tpak.len() + buf.len() + 4 > MAX_REMOTE_TPAK_BYTES {
                packs.push(finalize_pack(
                    cur_pack_id,
                    cur_tpak,
                    cur_chunk_locs,
                    cur_dag_locs,
                    cur_solid_locs,
                    cur_raw_solid_blocks,
                    cur_raw_chunks,
                    cur_raw_dags,
                ));
                cur_pack_id = cur_pack_id.saturating_add(1);
                cur_tpak = start_pack_buf(cur_pack_id);
                cur_chunk_locs = Vec::new();
                cur_dag_locs = Vec::new();
                cur_solid_locs = Vec::new();
                cur_raw_solid_blocks = Vec::new();
                cur_raw_chunks = Vec::new();
                cur_raw_dags = Vec::new();
            }
            let offset = cur_tpak.len() as u64;
            let raw_len = u32::from_le_bytes(buf[32..36].try_into().unwrap());
            let comp_len = u32::from_le_bytes(buf[36..40].try_into().unwrap());
            cur_tpak.extend_from_slice(&buf);
            cur_chunk_locs.push((
                h,
                RemoteChunkLoc {
                    pack_id: cur_pack_id,
                    offset,
                    raw_len,
                    comp_len,
                },
            ));
            if keep_raw {
                cur_raw_chunks.push((h, buf));
            }
        }

        for (h, rec) in unique_dags {
            if cur_tpak.len() > 12 && cur_tpak.len() + 109 + 4 > MAX_REMOTE_TPAK_BYTES {
                packs.push(finalize_pack(
                    cur_pack_id,
                    cur_tpak,
                    cur_chunk_locs,
                    cur_dag_locs,
                    cur_solid_locs,
                    cur_raw_solid_blocks,
                    cur_raw_chunks,
                    cur_raw_dags,
                ));
                cur_pack_id = cur_pack_id.saturating_add(1);
                cur_tpak = start_pack_buf(cur_pack_id);
                cur_chunk_locs = Vec::new();
                cur_dag_locs = Vec::new();
                cur_solid_locs = Vec::new();
                cur_raw_solid_blocks = Vec::new();
                cur_raw_chunks = Vec::new();
                cur_raw_dags = Vec::new();
            }
            let offset = cur_tpak.len() as u64;
            cur_tpak.extend_from_slice(&rec);
            cur_dag_locs.push((
                h,
                RemoteDagLoc {
                    pack_id: cur_pack_id,
                    offset,
                },
            ));
            if keep_raw {
                cur_raw_dags.push((h, rec));
            }
        }

        if !cur_chunk_locs.is_empty() || !cur_dag_locs.is_empty() {
            packs.push(finalize_pack(
                cur_pack_id,
                cur_tpak,
                cur_chunk_locs,
                cur_dag_locs,
                cur_solid_locs,
                cur_raw_solid_blocks,
                cur_raw_chunks,
                cur_raw_dags,
            ));
            cur_pack_id = cur_pack_id.saturating_add(1);
        }

        if packs.is_empty() {
            return Ok(UploadedRemoteMerkleBatch {
                packs_uploaded: 0,
                puts_issued: 0,
                next_pack_id: cur_pack_id,
                pack_id_initialized: self.pack_id_initialized,
                pub_pack_id: self.pub_pack_id,
                pub_pack_offset: self.pub_pack_offset,
                pub_dag_offset: self.pub_dag_offset,
                loaded_packs: Vec::new(),
            });
        }

        let put_if_none_match_with_retry = |key: &str, data: &[u8]| -> Result<bool> {
            let mut last_err = None;
            for attempt in 0..3u64 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(50 * attempt));
                }
                match self.store.put_if_none_match(key, data) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {
                        // If a prior attempt in this retry loop returned an ambiguous transport
                        // error, the object may have committed before the HTTP 200 was lost.
                        // Verify byte-for-byte; a failed read-back is retried rather than
                        // misclassified as another writer's conflict.
                        if attempt > 0 {
                            match self.store.get(key) {
                                Ok(existing) if existing == data => return Ok(true),
                                Ok(_) => return Ok(false),
                                Err(e) => {
                                    last_err = Some(e);
                                    continue;
                                }
                            }
                        }
                        return Ok(false);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap())
        };

        let next_available_id = AtomicU32::new(cur_pack_id);
        let puts_issued_total = AtomicUsize::new(0);
        const MAX_PACK_ID_CONFLICT_RETRIES: usize = 16;

        let upload_one_pack = |pack: &mut BuiltPack| -> Result<()> {
            for _attempt in 0..MAX_PACK_ID_CONFLICT_RETRIES {
                let tpak_key = remote_pack_key(&self.prefix, pack.pack_id);
                let tidx_key = remote_pack_tidx_key(&self.prefix, pack.pack_id);
                puts_issued_total.fetch_add(1, Ordering::Relaxed);
                let created_tpak = put_if_none_match_with_retry(&tpak_key, &pack.tpak_bytes)?;
                if created_tpak {
                    puts_issued_total.fetch_add(1, Ordering::Relaxed);
                    match put_if_none_match_with_retry(&tidx_key, &pack.tidx_bytes) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {
                            // `Ok(false)` means `tidx_key` already exists in object storage; NEVER
                            // delete `tpak_key` here because a live `.tidx` may reference it.
                        }
                        Err(e) => {
                            // Clean up our uncommitted `.tpak` ONLY when `tidx_key` is confirmed
                            // absent (`Ok(false)`). If `exists(&tidx_key)` returns `Ok(true)` or
                            // `Err(_)` (ambiguous), keep `tpak_key` intact so a committed `.tidx`
                            // is never orphaned.
                            if matches!(self.store.exists(&tidx_key), Ok(false)) {
                                let _ = self.store.delete(&tpak_key);
                            }
                            return Err(e);
                        }
                    }
                }
                // Existing object at this pack ID: refresh the remote high-water mark and move
                // to an unused pack ID without overwriting sealed packs.
                let (max_id, _) = discover_max_remote_pack_id(self.store.as_ref(), &self.prefix)?;
                let floor = max_id
                    .max(pack.pack_id)
                    .saturating_add(1);
                next_available_id.fetch_max(floor, Ordering::AcqRel);
                let new_id = next_available_id.fetch_add(1, Ordering::AcqRel);
                pack.rebind_pack_id(new_id);
            }
            Err(DbError::Storage(format!(
                "remote merkle pack upload exceeded {MAX_PACK_ID_CONFLICT_RETRIES} pack ID conflict retries"
            )))
        };

        // Upload `.tpak` payload FIRST, then `.tidx` pack directory using conditional
        // `put_if_none_match` (up to 8 packs in parallel) so readers never see a dangling `.tidx`
        // and sealed remote packs are never overwritten.
        let pack_count = packs.len();
        let pack_slots: Vec<Mutex<BuiltPack>> = packs.into_iter().map(Mutex::new).collect();
        let uploaded_flags: Vec<AtomicBool> =
            (0..pack_count).map(|_| AtomicBool::new(false)).collect();
        let first_err: Mutex<Option<DbError>> = Mutex::new(None);
        let cancel = AtomicBool::new(false);

        if pack_count == 1 {
            let mut p = pack_slots[0].lock().unwrap();
            match upload_one_pack(&mut p) {
                Ok(()) => uploaded_flags[0].store(true, Ordering::Release),
                Err(e) => {
                    *first_err.lock().unwrap() = Some(e);
                }
            }
        } else {
            let concurrency = pack_count.min(REMOTE_MERKLE_PARALLEL_CONCURRENCY);
            let next_idx = AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..concurrency {
                    let slots_ref = &pack_slots;
                    let flags_ref = &uploaded_flags;
                    let next_ref = &next_idx;
                    let cancel_ref = &cancel;
                    let err_ref = &first_err;
                    let upload_fn = &upload_one_pack;
                    scope.spawn(move || {
                        loop {
                            if cancel_ref.load(Ordering::Acquire) {
                                break;
                            }
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= slots_ref.len() {
                                break;
                            }
                            let mut p = slots_ref[idx].lock().unwrap();
                            match upload_fn(&mut p) {
                                Ok(()) => flags_ref[idx].store(true, Ordering::Release),
                                Err(e) => {
                                    cancel_ref.store(true, Ordering::Release);
                                    if let Ok(mut eg) = err_ref.lock()
                                        && eg.is_none()
                                    {
                                        *eg = Some(e);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });
        }

        let packs: Vec<BuiltPack> = pack_slots
            .into_iter()
            .map(|m| m.into_inner().unwrap())
            .collect();

        if let Some(e) = first_err.into_inner().ok().flatten() {
            let mut rem_solids = Vec::new();
            let mut rem_chunks = Vec::new();
            let mut rem_dags = Vec::new();
            let mut next_free_id = next_available_id.load(Ordering::Acquire).max(cur_pack_id);
            for (i, pack) in packs.into_iter().enumerate() {
                next_free_id = next_free_id.max(pack.pack_id.saturating_add(1));
                if uploaded_flags[i].load(Ordering::Acquire) {
                    self.uploaded_packs.push((
                        pack.pack_id,
                        pack.chunk_locs,
                        pack.dag_locs,
                        pack.solid_locs,
                    ));
                } else {
                    rem_solids.extend(pack.raw_solid_blocks);
                    rem_chunks.extend(pack.raw_chunks);
                    rem_dags.extend(pack.raw_dags);
                }
            }
            self.first_pack_id = self.first_pack_id.max(next_free_id);
            self.next_pack_id_after_attempt =
                self.next_pack_id_after_attempt.max(next_free_id);
            self.solid_blocks = rem_solids;
            self.chunks = rem_chunks;
            self.dags = rem_dags;
            return Err(Box::new((e, self)));
        }

        let mut loaded_packs = Vec::with_capacity(pack_count);
        for pack in packs {
            loaded_packs.push((
                pack.pack_id,
                pack.chunk_locs,
                pack.dag_locs,
                pack.solid_locs,
            ));
        }
        let puts_issued = puts_issued_total.load(Ordering::Relaxed);

        Ok(UploadedRemoteMerkleBatch {
            packs_uploaded: loaded_packs.len(),
            puts_issued,
            next_pack_id: next_available_id.load(Ordering::Acquire),
            pack_id_initialized: self.pack_id_initialized,
            pub_pack_id: self.pub_pack_id,
            pub_pack_offset: self.pub_pack_offset,
            pub_dag_offset: self.pub_dag_offset,
            loaded_packs,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CorruptedPackFrame {
    pub pack_id: u32,
    pub offset: u64,
    pub frame_len: u64,
    pub detail: String,
    pub affected_chunks: Vec<Hash256>,
}

pub struct MerkleDagStore {
    dir: PathBuf,
    reclaim: reclaim::ReclaimState,
    active_pack_id: u32,
    active_pack: File,
    active_pack_len: u64,
    pack_dirty: bool,
    dag_log: File,
    dag_dirty: bool,
    pending_dag_buf: Vec<u8>,
    compaction_log: File,
    compaction_log_dirty: bool,
    compaction_edges: Arc<RwLock<CompactionEdgeIndex>>,
    solid_batch_depth: usize,
    index: Arc<RwLock<MerkleReadIndex>>,
    corrupted_frames: Vec<CorruptedPackFrame>,
    chunk_disk_idx: Arc<DiskHashIndex<CHUNK_LOC_VSIZE>>,
    node_disk_idx: Arc<DiskHashIndex<DAG_NODE_VSIZE>>,
    max_ram_index_entries: usize,
    key_ring: Option<KeyRing>,
    require_encryption: bool,
    compression_profile: CompressionProfile,
    /// Optional remote ObjectStore + prefix for stateless S3-primary batched `.tpak`/`.tidx` chunks & DAG nodes!
    remote_store: Option<(Arc<dyn ObjectStore>, String)>,
    remote_packs: Arc<RwLock<RemotePackDirectory>>,
    remote_refresh_gate: Arc<RemotePackRefreshGate>,
    remote_prewarm_started: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    next_remote_pack_id: u32,
    remote_pack_id_initialized: bool,
    remote_published_pack_id: u32,
    remote_published_pack_offset: u64,
    remote_published_dag_offset: u64,
    pending_remote_solid_blocks: Vec<PendingRemoteSolidBlock>,
    pending_remote_chunks: Vec<(Hash256, Vec<u8>)>,
    pending_remote_dags: Vec<(Hash256, [u8; 109])>,
    /// Earliest local `(pack_id, offset)` held in `pending_remote_solid_blocks`/`pending_remote_chunks`.
    pending_ram_start_pack: Option<(u32, u64)>,
    /// Earliest local `dag_nodes.log` offset held in `pending_remote_dags`.
    pending_ram_start_dag: Option<u64>,
    /// Approximate RAM currently held by pending remote upload copies.
    pending_remote_ram_bytes: usize,
    /// Upper bound on `pending_remote_ram_bytes` before spilling to disk-backed windowed publish.
    max_pending_remote_ram_bytes: usize,
    /// When `true`, RAM upload copies were dropped above `max_pending_remote_ram_bytes`; pending
    /// data remains durable on local disk and will publish in bounded windows from the watermark.
    pending_remote_ram_spilled: bool,
    pub stats: MerkleDagStats,
}

/// Fixed local Merkle store end-position captured at the start of a flush so bounded
/// remote-upload windowing terminates once every byte accepted before flush start has been
/// published, even while concurrent ingest continues appending new local packs or DAG records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemotePublishEndBound {
    pub pack_id: u32,
    pub pack_offset: u64,
    pub dag_offset: u64,
}

impl MerkleDagStore {
    /// Snapshot the current local pack and DAG log end positions so a flush's remote upload loop
    /// can advance strictly up to this fixed bound without chasing concurrent ingest.
    pub fn snapshot_remote_publish_end_bound(&mut self) -> Result<RemotePublishEndBound> {
        if !self.pending_dag_buf.is_empty() {
            self.flush_local_batch(false)?;
        }
        let dag_offset = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(RemotePublishEndBound {
            pack_id: self.active_pack_id,
            pack_offset: self.active_pack_len,
            dag_offset,
        })
    }
}

impl MerkleDagStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(dir, None)
    }

    pub fn open_with_encryption(
        dir: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_with_keyring(dir, KeyRing::from_optional_key(encryption_key))
    }

    pub fn open_with_keyring(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::open_with_max_ram_index_entries(dir, key_ring, DEFAULT_MAX_RAM_INDEX_ENTRIES)
    }

    /// Open a `MerkleDagStore` with an explicit upper bound on hot in-RAM index entries
    /// (`chunks.len() + nodes.len() <= max_ram_index_entries`). Cold entries spill transparently
    /// into 64-partition disk-backed `DiskHashIndex`es under `<dir>/merkle_idx/{chunks,nodes}`,
    /// and a valid `merkle_idx/checkpoint.meta` enables O(tail) fast boot by seeking directly
    /// past already-indexed packfiles and `dag_nodes.log` offsets!
    pub fn open_with_max_ram_index_entries(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        max_ram_index_entries: usize,
    ) -> Result<Self> {
        Self::open_with_pin_recovery(dir, key_ring, max_ram_index_entries, true)
    }

    /// Like [`Self::open_with_max_ram_index_entries`]. With `repair_pins`, a writer truncates a
    /// torn final record of the standalone pin log after validating every earlier record; a
    /// read-only opener passes `false` and ignores that tail without changing the file.
    pub(crate) fn open_with_pin_recovery(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        max_ram_index_entries: usize,
        repair_pins: bool,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let max_ram = max_ram_index_entries.max(1);
        let idx_root = dir.join("merkle_idx");
        let chunk_disk_idx = Arc::new(DiskHashIndex::<CHUNK_LOC_VSIZE>::open(
            idx_root.join("chunks"),
            DEFAULT_DISK_INDEX_CACHE_BYTES,
        )?);
        let node_disk_idx = Arc::new(DiskHashIndex::<DAG_NODE_VSIZE>::open(
            idx_root.join("nodes"),
            DEFAULT_DISK_INDEX_CACHE_BYTES,
        )?);

        let mut chunks: HashMap<Hash256, ChunkLocation> = HashMap::new();
        let mut corrupted_chunks: HashMap<Hash256, String> = HashMap::new();
        let mut corrupted_frames: Vec<CorruptedPackFrame> = Vec::new();
        let mut stats = MerkleDagStats::default();

        let mut pack_ids = list_pack_ids(&dir)?;
        pack_ids.sort_unstable();
        let dag_path = dir.join("dag_nodes.log");
        let dag_disk_len = if dag_path.exists() {
            fs::metadata(&dag_path)?.len()
        } else {
            0
        };

        // Check for valid CRC32C-verified `merkle_idx/checkpoint.meta` for O(tail) fast boot!
        let valid_checkpoint = read_checkpoint_meta(&dir).filter(|cp| {
            let has_disk_entries =
                chunk_disk_idx.disk_entry_count() > 0 || node_disk_idx.disk_entry_count() > 0;
            let offsets_zero = cp.indexed_pack_offset == 0 && cp.indexed_dag_offset == 0;
            if !has_disk_entries && !offsets_zero {
                return false;
            }
            if cp.indexed_dag_offset > dag_disk_len {
                return false;
            }
            if cp.indexed_pack_id == 0 {
                return cp.indexed_pack_offset == 0;
            }
            let p = pack_path(&dir, cp.indexed_pack_id);
            match fs::metadata(&p) {
                Ok(m) => cp.indexed_pack_offset <= m.len(),
                Err(_) => cp.indexed_pack_id == 1 && cp.indexed_pack_offset == 0 && pack_ids.is_empty(),
            }
        });

        let mut replayed_log_bytes = 0u64;
        if let Some(cp) = valid_checkpoint {
            stats.total_physical_bytes = cp.total_physical_bytes;
            stats.total_logical_bytes = cp.total_logical_bytes;
        }

        // Scan existing packfiles (skipping packs & offsets already checkpointed in `DiskHashIndex`!).
        for (idx, &pid) in pack_ids.iter().enumerate() {
            let is_last = idx + 1 == pack_ids.len();
            if let Some(cp) = valid_checkpoint {
                if pid < cp.indexed_pack_id {
                    continue;
                }
                let start_offset = if pid == cp.indexed_pack_id {
                    cp.indexed_pack_offset
                } else {
                    0
                };
                replayed_log_bytes = replayed_log_bytes.saturating_add(
                    scan_packfile_from_offset(
                        &dir,
                        pid,
                        is_last,
                        repair_pins,
                        start_offset,
                        key_ring.as_ref(),
                        &mut chunks,
                        &chunk_disk_idx,
                        max_ram,
                        &mut stats,
                        &mut corrupted_chunks,
                        &mut corrupted_frames,
                    )?,
                );
            } else {
                replayed_log_bytes = replayed_log_bytes.saturating_add(scan_packfile_from_offset(
                    &dir,
                    pid,
                    is_last,
                    repair_pins,
                    0,
                    key_ring.as_ref(),
                    &mut chunks,
                    &chunk_disk_idx,
                    max_ram,
                    &mut stats,
                    &mut corrupted_chunks,
                    &mut corrupted_frames,
                )?);
            }
        }

        let (active_pack_id, active_pack, active_pack_len) = if let Some(&last_id) = pack_ids.last()
        {
            let p = pack_path(&dir, last_id);
            let mut f = OpenOptions::new().read(true).write(true).open(&p)?;
            let len = f.seek(SeekFrom::End(0))?;
            (last_id, f, len)
        } else {
            let p = pack_path(&dir, 1);
            let f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&p)?;
            (1, f, 0)
        };

        // Load Merkle-DAG nodes log (seeking directly past `indexed_dag_offset` when checkpointed!).
        let mut nodes: HashMap<Hash256, DagNode> = HashMap::new();
        if dag_path.exists() {
            let dag_start_offset = valid_checkpoint.map_or(0, |cp| cp.indexed_dag_offset);
            let (dag_records, dag_replayed) = load_dag_nodes_from_offset(
                &dag_path,
                dag_start_offset,
                repair_pins,
                &mut nodes,
                &mut chunks,
                &chunk_disk_idx,
                &node_disk_idx,
                max_ram,
                &mut corrupted_frames,
            )?;
            stats.total_physical_bytes += dag_records * 109;
            replayed_log_bytes = replayed_log_bytes.saturating_add(dag_replayed);
        }
        if chunks.len().saturating_add(nodes.len()) > max_ram {
            spill_maps_to_disk(&mut chunks, &mut nodes, &chunk_disk_idx, &node_disk_idx, max_ram)?;
        }

        let disk_chunks = chunk_disk_idx.disk_entry_count();
        let disk_nodes = node_disk_idx.disk_entry_count();
        stats.unique_chunks = (disk_chunks as usize).saturating_add(chunks.len());
        stats.unique_dag_nodes = (disk_nodes as usize).saturating_add(nodes.len());
        stats.ram_index_entries = chunks.len().saturating_add(nodes.len());
        stats.disk_index_entries = disk_chunks.saturating_add(disk_nodes);
        stats.replayed_log_bytes = replayed_log_bytes;

        let dag_log = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&dag_path)?;

        let compaction_log_path = dir.join("compaction_edges.log");
        let mut compaction_idx = CompactionEdgeIndex::default();
        let compaction_replayed =
            load_compaction_edges_log(&compaction_log_path, key_ring.as_ref(), &mut compaction_idx)?;
        stats.replayed_log_bytes = stats.replayed_log_bytes.saturating_add(compaction_replayed);
        let compaction_log = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&compaction_log_path)?;

        Ok(Self {
            reclaim: reclaim::ReclaimState::load(&dir, repair_pins)?,
            dir,
            active_pack_id,
            active_pack,
            active_pack_len,
            pack_dirty: false,
            dag_log,
            dag_dirty: false,
            pending_dag_buf: Vec::with_capacity(16 * 1024),
            compaction_log,
            compaction_log_dirty: false,
            compaction_edges: Arc::new(RwLock::new(compaction_idx)),
            solid_batch_depth: 0,
            index: Arc::new(RwLock::new(MerkleReadIndex {
                chunks,
                nodes,
                corrupted_chunks,
                staged_raw: Vec::new(),
                staged_entries: Vec::new(),
                staged_index: HashMap::new(),
                blob_cache: HashMap::new(),
                blob_cache_lru: std::collections::BTreeSet::new(),
                solid_block_cache: HashMap::new(),
                dict_meta_cache: HashMap::new(),
                solid_frame_cache: HashMap::new(),
                solid_bytes_decompressed: AtomicU64::new(0),
                dict_frames_decompressed: AtomicU64::new(0),
                chunk_reads: AtomicU64::new(0),
                lru_tick: 0,
                cache_bytes: 0,
                max_cache_entries: 4096,
                max_cache_bytes: 64 * 1024 * 1024,
                solid_cache_bytes: 0,
                max_solid_cache_bytes: SOLID_BLOCK_CACHE_MAX_BYTES,
            })),
            corrupted_frames,
            chunk_disk_idx,
            node_disk_idx,
            max_ram_index_entries: max_ram,
            require_encryption: key_ring.as_ref().is_some_and(KeyRing::has_master_key),
            key_ring,
            compression_profile: CompressionProfile::Balanced,
            remote_store: None,
            remote_packs: Arc::new(RwLock::new(RemotePackDirectory::default())),
            remote_refresh_gate: Arc::new(RemotePackRefreshGate::default()),
            remote_prewarm_started: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            next_remote_pack_id: 1,
            remote_pack_id_initialized: false,
            remote_published_pack_id: 0,
            remote_published_pack_offset: 0,
            remote_published_dag_offset: 0,
            pending_remote_solid_blocks: Vec::new(),
            pending_remote_chunks: Vec::new(),
            pending_remote_dags: Vec::new(),
            pending_ram_start_pack: None,
            pending_ram_start_dag: None,
            pending_remote_ram_bytes: 0,
            max_pending_remote_ram_bytes: MAX_PENDING_REMOTE_RAM_BYTES,
            pending_remote_ram_spilled: false,
            stats,
        })
    }

    /// Corrupted pack or DAG frames detected and quarantined during open (never truncated).
    pub fn corrupted_frames(&self) -> &[CorruptedPackFrame] {
        &self.corrupted_frames
    }

    /// Bytes of packfiles + `dag_nodes.log` replayed during `MerkleDagStore::open`
    /// (`0` when booted from an up-to-date `merkle_idx/checkpoint.meta`!).
    pub fn replayed_log_bytes(&self) -> u64 {
        self.stats.replayed_log_bytes
    }

    /// Builder method configuring the upper bound on in-RAM hot index entries (immediately spills
    /// excess hot entries to the disk-backed 64-partition index if already above `max_entries`).
    pub fn with_max_ram_index_entries(mut self, max_entries: usize) -> Self {
        let _ = self.set_max_ram_index_entries(max_entries);
        self
    }

    /// Builder method configuring the decompressed solid-block LRU cache cap in bytes.
    pub fn with_solid_block_cache_bytes(self, max_bytes: usize) -> Self {
        if let Ok(mut idx) = self.index.write() {
            idx.max_solid_cache_bytes = max_bytes.max(16 * 1024 * 1024);
        }
        self
    }

    /// Dynamically adjust `max_ram_index_entries`, spilling excess entries to disk immediately.
    pub fn set_max_ram_index_entries(&mut self, max_entries: usize) -> Result<()> {
        self.max_ram_index_entries = max_entries.max(1);
        self.spill_if_needed()
    }

    pub fn max_ram_index_entries(&self) -> usize {
        self.max_ram_index_entries
    }

    /// Release cached decompressed solid blocks from RAM without affecting durable pack files.
    pub fn clear_solid_block_cache(&self) {
        if let Ok(mut idx) = self.index.write() {
            idx.solid_block_cache.clear();
            idx.solid_cache_bytes = 0;
        }
    }

    /// Current number of chunk + DAG node index entries held in hot RAM.
    pub fn ram_index_entries(&self) -> usize {
        self.index
            .read()
            .map(|idx| idx.chunks.len().saturating_add(idx.nodes.len()))
            .unwrap_or(self.stats.ram_index_entries)
    }

    /// Total number of chunk + DAG node index entries spilled to the 64-partition `DiskHashIndex`.
    pub fn disk_index_entries(&self) -> u64 {
        self.chunk_disk_idx
            .disk_entry_count()
            .saturating_add(self.node_disk_idx.disk_entry_count())
    }

    /// Force-spill all current hot RAM index entries into `DiskHashIndex`es and atomically persist
    /// `merkle_idx/checkpoint.meta` so subsequent `MerkleDagStore::open` seeks directly past all
    /// indexed bytes (`O(tail)` fast boot)!
    pub fn spill_ram_index_to_disk(&mut self) -> Result<()> {
        // Ensure active packfile and pending DAG buffer are flushed to disk BEFORE checkpointing
        // offsets so `checkpoint.meta` NEVER points ahead of durable log bytes!
        self.flush_local_batch(true)?;

        let (chunk_batch, node_batch) = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cb: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = idx
                .chunks
                .iter()
                .map(|(h, loc)| (h.0, loc.encode_fixed()))
                .collect();
            let nb: Vec<([u8; 32], [u8; DAG_NODE_VSIZE])> = idx
                .nodes
                .iter()
                .map(|(h, node)| (h.0, node.encode_fixed()))
                .collect();
            (cb, nb)
        };
        // Crash/concurrency safety: write to DiskHashIndex FIRST while entries are still in hot RAM,
        // so concurrent lock-free readers NEVER miss a key during spill!
        if !chunk_batch.is_empty() {
            self.chunk_disk_idx.insert_batch(&chunk_batch)?;
        }
        if !node_batch.is_empty() {
            self.node_disk_idx.insert_batch(&node_batch)?;
        }
        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for (k, _) in &chunk_batch {
                idx_w.chunks.remove(&Hash256(*k));
            }
            for (k, _) in &node_batch {
                idx_w.nodes.remove(&Hash256(*k));
            }
            let target_cap = self.max_ram_index_entries.min(4_096);
            if idx_w.chunks.capacity() > target_cap.saturating_mul(2) {
                idx_w.chunks.shrink_to(target_cap);
            }
            if idx_w.nodes.capacity() > target_cap.saturating_mul(2) {
                idx_w.nodes.shrink_to(target_cap);
            }
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.refresh_index_stats(ram_chunks, ram_nodes);

        // Atomically persist `merkle_idx/checkpoint.meta` (temp + fsync + rename + CRC32C)
        // when all hot entries have been committed to `DiskHashIndex` and no quarantined pack
        // corruptions exist (so future opens keep re-discovering quarantined chunks).
        if ram_chunks == 0 && ram_nodes == 0 && self.corrupted_frames.is_empty() {
            let dag_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
            write_checkpoint_meta(
                &self.dir,
                &MerkleIndexCheckpoint {
                    indexed_pack_id: self.active_pack_id,
                    indexed_pack_offset: self.active_pack_len,
                    indexed_dag_offset: dag_len,
                    total_physical_bytes: self.stats.total_physical_bytes,
                    total_logical_bytes: self.stats.total_logical_bytes,
                },
            )?;
        }
        Ok(())
    }

    fn spill_if_needed(&mut self) -> Result<()> {
        let ram_len = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx.chunks.len().saturating_add(idx.nodes.len())
        };
        if ram_len > self.max_ram_index_entries {
            self.spill_ram_index_to_disk()?;
        }
        Ok(())
    }

    fn refresh_index_stats(&mut self, ram_chunks: usize, ram_nodes: usize) {
        let disk_chunks = self.chunk_disk_idx.disk_entry_count();
        let disk_nodes = self.node_disk_idx.disk_entry_count();
        self.stats.unique_chunks = (disk_chunks as usize).saturating_add(ram_chunks);
        self.stats.unique_dag_nodes = (disk_nodes as usize).saturating_add(ram_nodes);
        self.stats.ram_index_entries = ram_chunks.saturating_add(ram_nodes);
        self.stats.disk_index_entries = disk_chunks.saturating_add(disk_nodes);
    }

    fn contains_chunk(&self, hash: &Hash256) -> Result<bool> {
        let in_ram = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if idx.corrupted_chunks.contains_key(hash) {
                return Ok(false);
            }
            idx.staged_index.contains_key(hash) || idx.chunks.contains_key(hash)
        };
        if in_ram {
            return Ok(true);
        }
        self.chunk_disk_idx.contains(&hash.0)
    }

    #[inline]
    pub fn use_solid_blocks(&self) -> bool {
        self.remote_store.is_none() && self.compression_profile != CompressionProfile::Fast
    }

    #[inline]
    pub fn solid_zstd_level(&self) -> i32 {
        match self.compression_profile {
            CompressionProfile::MaxRatio => 4,
            _ => 3,
        }
    }

    #[inline]
    pub fn solid_block_target_bytes(&self) -> usize {
        match self.compression_profile {
            CompressionProfile::MaxRatio => SOLID_BLOCK_MAX_RATIO_TARGET_BYTES,
            CompressionProfile::Balanced => SOLID_BLOCK_TARGET_BYTES,
            CompressionProfile::Fast => 4 * 1024 * 1024,
        }
    }

    pub fn begin_solid_batch(&mut self) {
        self.solid_batch_depth = self.solid_batch_depth.saturating_add(1);
    }

    pub fn end_solid_batch(&mut self) -> Result<()> {
        self.solid_batch_depth = self.solid_batch_depth.saturating_sub(1);
        if self.solid_batch_depth == 0 {
            let _ = self.flush_solid_staging()?;
        }
        Ok(())
    }

    fn contains_node(&self, hash: &Hash256) -> Result<bool> {
        let in_ram = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .nodes
            .contains_key(hash);
        if in_ram {
            return Ok(true);
        }
        self.node_disk_idx.contains(&hash.0)
    }

    pub fn with_profile(mut self, profile: CompressionProfile) -> Self {
        self.compression_profile = profile;
        self
    }

    pub fn set_compression_profile(&mut self, profile: CompressionProfile) {
        self.compression_profile = profile;
    }

    pub fn compression_profile(&self) -> CompressionProfile {
        self.compression_profile
    }

    /// Obtain a lightweight lock-free `MerkleReadHandle` so queries can drop `DbInner` read lock
    /// BEFORE performing local packfile, disk-index, or remote S3 Merkle-DAG hydration!
    pub fn read_handle(&self) -> MerkleReadHandle {
        MerkleReadHandle {
            inline: None,
            dir: self.dir.clone(),
            index: self.index.clone(),
            compaction_edges: self.compaction_edges.clone(),
            chunk_disk_idx: self.chunk_disk_idx.clone(),
            node_disk_idx: self.node_disk_idx.clone(),
            key_ring: self.key_ring.clone(),
            remote_store: self.remote_store.clone(),
            remote_packs: self.remote_packs.clone(),
            remote_refresh_gate: self.remote_refresh_gate.clone(),
            remote_prewarm_started: self.remote_prewarm_started.clone(),
            shutdown: self.shutdown.clone(),
        }
    }

    /// Configure total and per-tenant memory budgets for the in-memory compaction edge index.
    pub fn set_compaction_index_budget(
        &mut self,
        max_bytes: usize,
        per_tenant_max_bytes: Option<usize>,
    ) {
        if let Ok(mut idx) = self.compaction_edges.write() {
            idx.max_mem_bytes = max_bytes.max(1024);
            idx.per_tenant_max_mem_bytes = per_tenant_max_bytes
                .unwrap_or_else(|| (idx.max_mem_bytes / 4).max(1024))
                .min(idx.max_mem_bytes)
                .max(1024);
        }
    }

    /// Return `(approx_mem_bytes, max_mem_bytes, effective_per_tenant_cap)` for metrics & status.
    pub fn compaction_index_mem_stats(&self) -> (usize, usize, usize) {
        self.compaction_edges
            .read()
            .map(|idx| {
                (
                    idx.approx_mem_bytes,
                    idx.max_mem_bytes,
                    idx.effective_per_tenant_cap(),
                )
            })
            .unwrap_or((
                0,
                default_compaction_index_max_bytes(),
                default_compaction_index_max_bytes() / 4,
            ))
    }

    /// Read-only leader pre-proposal validation of compaction identifier caps and memory budgets.
    pub fn pre_check_compaction_record(
        &self,
        edge: &CompactionEdge,
        trace_head: Option<[u8; 32]>,
    ) -> Result<()> {
        let idx = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        idx.pre_check_edge_and_head(edge, trace_head)
    }

    /// Persist a first-class [`CompactionEdge`] (`EDGE_COMPACTION_SUMMARY`) into the
    /// crash-safe, CRC32C-framed (and KMS AEAD-encrypted when a master key is active)
    /// `compaction_edges.log` and update the thread-safe in-memory compaction index.
    ///
    /// Enforces strict fail-closed tenant isolation, cycle rejection, and
    /// [`MAX_COMPACTION_CHAIN_DEPTH`] (`1024`).
    pub fn record_compaction_edge(&mut self, edge: CompactionEdge) -> Result<CompactionEdge> {
        // Validate & stage in-memory under write lock; only commit on durable log write!
        // Compute encoded frame before mutating the index if already idempotent, or validate first.
        let mut idx = self
            .compaction_edges
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (canonical, is_new) = idx.validate_and_insert_edge(edge)?;
        if !is_new {
            return Ok(canonical);
        }
        let encoded = match canonical.encode_binary().and_then(|raw| {
            encode_compaction_log_frame(
                COMPACTION_KIND_EDGE,
                &canonical.edge_id,
                &raw,
                self.key_ring.as_ref(),
                self.require_encryption,
            )
        }) {
            Ok(frame) => frame,
            Err(e) => {
                // Roll back index mutation on encode/encryption failure.
                rollback_inserted_compaction_edge(&mut idx, &canonical);
                return Err(e);
            }
        };
        let orig_len = self.compaction_log.metadata()?.len();
        if let Err(e) = self.compaction_log.write_all(&encoded) {
            let _ = self.compaction_log.set_len(orig_len);
            let _ = self.compaction_log.seek(SeekFrom::End(0));
            rollback_inserted_compaction_edge(&mut idx, &canonical);
            return Err(e.into());
        }
        self.compaction_log_dirty = true;
        self.stats.total_physical_bytes = self
            .stats
            .total_physical_bytes
            .saturating_add(encoded.len() as u64);
        Ok(canonical)
    }

    /// Persist the latest Merkle-DAG head hash for `(trace_id, tenant_id)` in `compaction_edges.log`
    /// so `rehydrate_trajectory(dag, trace_id, tenant_id, mode)` can resolve post-compaction turns
    /// even across restarts.
    pub fn record_trace_head(
        &mut self,
        trace_id: &str,
        tenant_id: &str,
        head: [u8; 32],
    ) -> Result<()> {
        let mut idx = self
            .compaction_edges
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let prev_head = idx.trace_heads.get(trace_id).copied();
        let had_owner = idx.trace_owner_tenant.contains_key(trace_id);
        idx.set_trace_head(trace_id, tenant_id, head)?;
        let aad_tag = trace_head_aad_tag(tenant_id, trace_id, &head);
        let frame = match encode_trace_head_binary(trace_id, tenant_id, &head).and_then(|raw| {
            encode_compaction_log_frame(
                COMPACTION_KIND_TRACE_HEAD,
                &aad_tag,
                &raw,
                self.key_ring.as_ref(),
                self.require_encryption,
            )
        }) {
            Ok(f) => f,
            Err(e) => {
                if let Some(ph) = prev_head {
                    let tk = idx.intern_trace_id(trace_id);
                    idx.trace_heads.insert(tk, ph);
                } else {
                    idx.trace_heads.remove(trace_id);
                }
                if !had_owner {
                    idx.trace_owner_tenant.remove(trace_id);
                }
                idx.recompute_approx_mem_bytes();
                return Err(e);
            }
        };
        let orig_len = self.compaction_log.metadata()?.len();
        if let Err(e) = self.compaction_log.write_all(&frame) {
            let _ = self.compaction_log.set_len(orig_len);
            let _ = self.compaction_log.seek(SeekFrom::End(0));
            if let Some(ph) = prev_head {
                let tk = idx.intern_trace_id(trace_id);
                idx.trace_heads.insert(tk, ph);
            } else {
                idx.trace_heads.remove(trace_id);
            }
            if !had_owner {
                idx.trace_owner_tenant.remove(trace_id);
            }
            idx.recompute_approx_mem_bytes();
            return Err(e.into());
        }
        self.compaction_log_dirty = true;
        self.stats.total_physical_bytes = self
            .stats
            .total_physical_bytes
            .saturating_add(frame.len() as u64);
        // Validated additions cannot revive erased roots. Replacing a head,
        // however, can remove the last live reference to a pending prefix.
        drop(idx);
        if prev_head.is_some_and(|prev| prev != head) && self.has_erased_payloads() {
            self.invalidate_visibility();
        }
        Ok(())
    }

    /// Return the latest recorded Merkle-DAG head for `trace_id` (strict fail-closed tenant check).
    pub fn trace_head(&self, trace_id: &str, tenant_id: &str) -> Result<Option<[u8; 32]>> {
        self.read_handle().trace_head(trace_id, tenant_id)
    }

    /// Return all compaction edges for `trace_id` ordered by `compaction_seq` ascending.
    /// Enforces strict fail-closed tenant isolation (`PermissionDenied` on cross-tenant read).
    pub fn compaction_edges_for_trace(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<CompactionEdge>> {
        self.read_handle()
            .compaction_edges_for_trace(trace_id, tenant_id)
    }

    /// Return all persisted compaction edges, optionally filtered to a single tenant.
    pub fn all_compaction_edges(&self, tenant_filter: Option<&str>) -> Result<Vec<CompactionEdge>> {
        self.read_handle().all_compaction_edges(tenant_filter)
    }

    /// Look up one compaction edge by `edge_id` with fail-closed tenant verification.
    pub fn get_compaction_edge(
        &self,
        edge_id: &[u8; 32],
        tenant_id: &str,
    ) -> Result<Option<CompactionEdge>> {
        self.read_handle().get_compaction_edge(edge_id, tenant_id)
    }

    /// Total number of compaction edges stored in this `MerkleDagStore`.
    pub fn compaction_edge_count(&self) -> usize {
        self.read_handle().compaction_edge_count()
    }

    /// Convenience alias for `intern_blob`.
    pub fn put_chunk_bytes(&mut self, data: &[u8]) -> Result<Hash256> {
        self.intern_blob(data)
    }

    /// Convenience alias for `read_blob`.
    pub fn get_chunk_bytes(&self, hash: Hash256) -> Result<Vec<u8>> {
        self.read_blob(hash)
    }

    /// Look up a single `DagNode` across hot RAM index -> 64-partition `DiskHashIndex`.
    pub fn get_dag_node(&self, hash: Hash256) -> Result<Option<DagNode>> {
        self.read_handle().get_dag_node(hash)
    }

    /// Explicitly insert a `DagNode` into the Merkle-DAG log and bounded hot/disk index.
    pub fn put_dag_node(
        &mut self,
        parent_hash: Option<Hash256>,
        chunk_hash: Hash256,
        depth: u32,
        approx_tokens: u32,
    ) -> Result<DagNode> {
        let mut nh = Blake3Hasher::new();
        nh.update(&[0x01]);
        nh.update(&parent_hash.unwrap_or(Hash256::ZERO).0);
        nh.update(&chunk_hash.0);
        let node_hash = Hash256(nh.finalize());

        if let Some(existing) = self.get_dag_node(node_hash)? {
            return Ok(existing);
        }
        let node = DagNode {
            node_hash,
            parent_hash,
            chunk_hash,
            depth,
            approx_tokens,
        };
        self.append_dag_node(&node)?;
        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx_w.nodes.insert(node_hash, node);
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.refresh_index_stats(ram_chunks, ram_nodes);
        self.spill_if_needed()?;
        Ok(node)
    }

    /// Attach a remote `ObjectStore` + prefix so chunks & DAG nodes are published as batched 64 MiB
    /// `.tpak` + `.tidx` packfiles (`{prefix}/merkle/packs/pack_{id:08}.{tpak,tidx}`) and readable
    /// by stateless pods via byte-range GETs (with legacy `.blk`/`.dag` read fallback)!
    pub fn attach_remote_store(&mut self, store: Arc<dyn ObjectStore>, prefix: impl Into<String>) {
        let clean = prefix.into().trim_matches('/').to_string();
        let eff_prefix = if clean.is_empty() {
            "trajectdb".to_string()
        } else {
            clean
        };
        self.remote_prewarm_started.store(false, Ordering::Release);
        self.remote_pack_id_initialized = false;
        // Discover highest existing remote pack ID so restarts never overwrite sealed remote packs,
        // and capture existing `.tidx` keys to overlap background pre-warming with pod boot!
        let mut existing_tidx_keys: Vec<(u32, String)> = Vec::new();
        let mut discovered_max_id: Option<u32> = None;
        match discover_max_remote_pack_id(store.as_ref(), &eff_prefix) {
            Ok((max_id, tidx_keys)) => {
                self.next_remote_pack_id = self.next_remote_pack_id.max(max_id.saturating_add(1));
                self.remote_pack_id_initialized = true;
                existing_tidx_keys = tidx_keys;
                discovered_max_id = Some(max_id);
            }
            Err(e) => {
                eprintln!(
                    "[trajectdb] remote merkle pack list failed during attach (uploads deferred until list succeeds): {e}"
                );
            }
        }
        // Restore persisted remote published watermark for this prefix when valid against local
        // pack/DAG file bounds (and when the remote prefix was not confirmed empty after prior
        // uploads), so quiet restarts avoid re-scanning and re-uploading already-published packs.
        if let Some((wm_pack_id, wm_pack_off, wm_dag_off, wm_last_remote_id)) =
            read_remote_published_watermark(&self.dir, &eff_prefix)
        {
            let remote_confirmed_empty =
                discovered_max_id == Some(0) && wm_last_remote_id > 0;
            let pack_bounds_ok = wm_pack_id < self.active_pack_id
                || (wm_pack_id == self.active_pack_id && wm_pack_off <= self.active_pack_len);
            let actual_dag_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
            let dag_bounds_ok = wm_dag_off <= actual_dag_len;
            if !remote_confirmed_empty && pack_bounds_ok && dag_bounds_ok {
                self.remote_published_pack_id = wm_pack_id;
                self.remote_published_pack_offset = wm_pack_off;
                self.remote_published_dag_offset = wm_dag_off;
            }
        }
        self.remote_store = Some((store, eff_prefix));
        if !existing_tidx_keys.is_empty() {
            spawn_remote_pack_dir_prewarm_impl(
                &self.remote_store,
                &self.remote_packs,
                &self.remote_refresh_gate,
                &self.remote_prewarm_started,
                &self.shutdown,
                Some(existing_tidx_keys),
            );
        }
    }

    /// Idempotently spawn a non-blocking background thread to pre-warm the remote Merkle
    /// `pack_*.tidx` directory (at most once per attached remote store; uses `Weak` references
    /// and a shutdown check so dropping `MerkleDagStore` never blocks or leaks).
    pub fn spawn_remote_pack_dir_prewarm(&self) {
        spawn_remote_pack_dir_prewarm_impl(
            &self.remote_store,
            &self.remote_packs,
            &self.remote_refresh_gate,
            &self.remote_prewarm_started,
            &self.shutdown,
            None,
        );
    }

    /// Bytes that [`Self::upgrade_to_tde_key_ring`] stages on disk before replacing plaintext
    /// packfiles and index files. Zero once a master encryption key is active.
    pub(crate) fn tde_upgrade_staging_bytes(&self) -> u64 {
        if self.require_encryption || self.key_ring.as_ref().is_some_and(KeyRing::has_master_key) {
            return 0;
        }
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let is_pack_or_idx = name
                    .strip_prefix("pack_")
                    .and_then(|s| s.split_once('.'))
                    .is_some_and(|(id, ext)| {
                        id.parse::<u32>().is_ok() && matches!(ext, "pak" | "idx")
                    });
                if (is_pack_or_idx || name == "compaction_edges.log")
                    && let Ok(meta) = entry.metadata()
                    && meta.is_file()
                {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        if let Ok(idx) = self.index.read() {
            total = total.saturating_add(idx.staged_raw.len() as u64);
        }
        if self.chunk_disk_idx.disk_entry_count() > 0 || checkpoint_meta_path(&self.dir).exists() {
            let chunks_idx_dir = self.dir.join("merkle_idx").join("chunks");
            if let Ok(entries) = fs::read_dir(&chunks_idx_dir) {
                for entry in entries.flatten() {
                    if let Ok(meta) = entry.metadata()
                        && meta.is_file()
                    {
                        total = total.saturating_add(meta.len());
                    }
                }
            }
        }
        total
    }

    /// Upgrade a plaintext `MerkleDagStore` to whole-DB TDE by atomically re-encrypting every
    /// existing `chunks/pack_*.pak` record (standalone chunks, v1 solid blocks, and ZDF2 seekable
    /// dictionary/frame blocks) under `ring`, updating `ChunkLocation`s, `.idx` sidecars,
    /// `merkle_idx/chunks`, `checkpoint.meta`, and `compaction_edges.log`, and activating
    /// `self.key_ring = Some(ring)` with `self.require_encryption = true`.
    ///
    /// All sealed replacement files are staged and fsynced in a sibling temporary directory before
    /// any live file is replaced; any I/O or integrity error during staging removes the staging
    /// directory and leaves all existing plaintext packfiles and in-memory state intact.
    pub fn upgrade_to_tde_key_ring(&mut self, ring: KeyRing) -> Result<()> {
        if !ring.has_master_key() {
            return Err(DbError::PermissionDenied(
                "refusing to upgrade MerkleDagStore without an active master encryption key"
                    .into(),
            ));
        }
        if self.require_encryption || self.key_ring.as_ref().is_some_and(KeyRing::has_master_key) {
            return self.set_key_ring(Some(ring));
        }
        // Flush any in-memory staged solid chunks, pack writes, DAG log, and pins while still in
        // plaintext mode so every committed chunk is durable on disk prior to staging.
        self.flush_local_batch(true)?;

        let mut pack_ids = list_pack_ids(&self.dir)?;
        pack_ids.sort_unstable();
        let mut non_empty_packs = Vec::new();
        for &pid in &pack_ids {
            let len = fs::metadata(pack_path(&self.dir, pid))?.len();
            if len > 0 {
                non_empty_packs.push(pid);
            }
        }
        if non_empty_packs.is_empty() {
            return self.set_key_ring(Some(ring));
        }

        let had_valid_lww_seal = reclaim::lww_epoch_seal_valid(&self.dir)?;
        let had_disk_chunks = self.chunk_disk_idx.disk_entry_count() > 0;
        let had_checkpoint = checkpoint_meta_path(&self.dir).exists();
        let dag_log_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);

        struct TempDirGuard(Option<PathBuf>);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }

        static TDE_UPGRADE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TDE_UPGRADE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = format!("{}.{seq}", std::process::id());
        let stage_parent = self
            .dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&self.dir);
        let dir_tag = self
            .dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("chunks");
        let stage_dir = stage_parent.join(format!(".{dir_tag}-tde-upgrade-{nonce}"));
        fs::create_dir_all(&stage_dir)?;
        let _stage_guard = TempDirGuard(Some(stage_dir.clone()));

        let mut staged_packs: Vec<(u32, PathBuf, u64)> = Vec::with_capacity(non_empty_packs.len());
        let mut staged_idxs: Vec<(u32, PathBuf)> = Vec::new();
        let mut new_locations: HashMap<Hash256, ChunkLocation> = HashMap::new();
        let mut new_total_pack_bytes = 0u64;
        let mut new_active_pack_len = 0u64;

        for &pid in &non_empty_packs {
            let src_path = pack_path(&self.dir, pid);
            let dst_pack = stage_dir.join(format!("pack_{pid:06}.pak"));
            let mut pack_entries: Vec<(Hash256, ChunkLocation)> = Vec::new();
            let out_len = reencrypt_packfile_to_staged(
                &src_path,
                &dst_pack,
                pid,
                &ring,
                &mut new_locations,
                &mut pack_entries,
            )?;
            new_total_pack_bytes = new_total_pack_bytes.saturating_add(out_len);
            if pid == self.active_pack_id {
                new_active_pack_len = out_len;
            } else {
                let idx_bytes = encode_pack_idx_v2(&mut pack_entries);
                let dst_idx = stage_dir.join(format!("pack_{pid:06}.idx"));
                {
                    let mut f = File::create(&dst_idx)?;
                    f.write_all(&idx_bytes)?;
                    f.sync_data()?;
                }
                staged_idxs.push((pid, dst_idx));
            }
            staged_packs.push((pid, dst_pack, out_len));
        }

        // Stage sealed `compaction_edges.log` before touching any live packfile.
        let staged_compaction_path =
            if let Some(buf) = self.encode_compaction_edges_log_bytes(Some(&ring), true)? {
                let dst = stage_dir.join("compaction_edges.log");
                {
                    let mut f = File::create(&dst)?;
                    f.write_all(&buf)?;
                    f.sync_data()?;
                }
                Some(dst)
            } else {
                None
            };

        // Stage rebuilt `merkle_idx/chunks` when disk-backed chunk indexing or checkpointing is active.
        let use_disk_chunk_idx =
            had_disk_chunks || had_checkpoint || new_locations.len() > self.max_ram_index_entries;
        let staged_chunks_idx_dir = if use_disk_chunk_idx {
            let idx_dir = stage_dir.join("chunks_idx");
            let staged_idx = DiskHashIndex::<CHUNK_LOC_VSIZE>::open(
                &idx_dir,
                DEFAULT_DISK_INDEX_CACHE_BYTES,
            )?;
            let mut batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> =
                Vec::with_capacity(new_locations.len().min(65_536));
            for (h, loc) in &new_locations {
                batch.push((h.0, loc.encode_fixed()));
                if batch.len() >= 65_536 {
                    staged_idx.insert_batch(&batch)?;
                    batch.clear();
                }
            }
            if !batch.is_empty() {
                staged_idx.insert_batch(&batch)?;
            }
            drop(staged_idx);
            Some(idx_dir)
        } else {
            None
        };

        // If `checkpoint.meta` was active and no quarantined corruptions exist, flush any hot
        // DAG nodes to `node_disk_idx` (append-only, safe on rollback) and stage updated
        // `checkpoint.meta` pointing to the re-encrypted pack offsets.
        let mut spilled_node_keys: Vec<[u8; 32]> = Vec::new();
        let staged_checkpoint_path = if had_checkpoint && self.corrupted_frames.is_empty() {
            let node_batch: Vec<([u8; 32], [u8; DAG_NODE_VSIZE])> = {
                let idx = self
                    .index
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                idx.nodes
                    .iter()
                    .map(|(h, node)| (h.0, node.encode_fixed()))
                    .collect()
            };
            if !node_batch.is_empty() {
                self.node_disk_idx.insert_batch(&node_batch)?;
                spilled_node_keys = node_batch.into_iter().map(|(k, _)| k).collect();
            }
            let cp_bytes = encode_checkpoint_meta_bytes(&MerkleIndexCheckpoint {
                indexed_pack_id: self.active_pack_id,
                indexed_pack_offset: new_active_pack_len,
                indexed_dag_offset: dag_log_len,
                total_physical_bytes: new_total_pack_bytes.saturating_add(dag_log_len),
                total_logical_bytes: self.stats.total_logical_bytes,
            });
            let dst = stage_dir.join("checkpoint.meta");
            {
                let mut f = File::create(&dst)?;
                f.write_all(&cp_bytes)?;
                f.sync_data()?;
            }
            Some(dst)
        } else {
            None
        };

        crate::storage::kernel_io::sync_dir(&stage_dir)?;

        // Commit phase: replace live packfiles, sidecar indexes, disk chunk index, checkpoint,
        // and compaction log atomically. On Windows, close open handles before renaming over them.
        #[cfg(windows)]
        {
            let null = File::open(r"\\.\NUL")?;
            let compaction_null = null.try_clone()?;
            self.active_pack = null;
            if staged_compaction_path.is_some() {
                self.compaction_log = compaction_null;
            }
        }

        for (pid, staged_pack, _) in &staged_packs {
            fs::rename(staged_pack, pack_path(&self.dir, *pid))?;
        }
        for (pid, staged_idx) in &staged_idxs {
            fs::rename(staged_idx, pack_idx_path(&self.dir, *pid))?;
        }
        let active_idx = pack_idx_path(&self.dir, self.active_pack_id);
        if active_idx.exists() {
            let _ = fs::remove_file(&active_idx);
        }

        let new_chunk_disk_idx = if let Some(staged_idx_dir) = staged_chunks_idx_dir {
            let idx_root = self.dir.join("merkle_idx");
            fs::create_dir_all(&idx_root)?;
            let live_chunks_idx = idx_root.join("chunks");
            let old_chunks_idx = stage_dir.join("chunks_idx_old");
            if live_chunks_idx.exists() {
                fs::rename(&live_chunks_idx, &old_chunks_idx)?;
            }
            fs::rename(&staged_idx_dir, &live_chunks_idx)?;
            let _ = crate::storage::kernel_io::sync_dir(&idx_root);
            Some(Arc::new(DiskHashIndex::<CHUNK_LOC_VSIZE>::open(
                &live_chunks_idx,
                DEFAULT_DISK_INDEX_CACHE_BYTES,
            )?))
        } else {
            None
        };

        if let Some(staged_cp) = staged_checkpoint_path {
            fs::rename(&staged_cp, checkpoint_meta_path(&self.dir))?;
            let _ = crate::storage::kernel_io::sync_dir(self.dir.join("merkle_idx"));
        } else if had_checkpoint {
            let _ = fs::remove_file(checkpoint_meta_path(&self.dir));
            let _ = crate::storage::kernel_io::sync_dir(self.dir.join("merkle_idx"));
        }

        if let Some(staged_compaction) = staged_compaction_path {
            let log_path = self.dir.join("compaction_edges.log");
            fs::rename(&staged_compaction, &log_path)?;
            self.compaction_log = OpenOptions::new()
                .create(true)
                .read(true)
                .append(true)
                .open(&log_path)?;
            self.compaction_log_dirty = false;
        }

        crate::storage::kernel_io::sync_dir(&self.dir)?;

        let active_path = pack_path(&self.dir, self.active_pack_id);
        let mut reopened_active = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&active_path)?;
        let actual_active_len = reopened_active.seek(SeekFrom::End(0))?;
        self.active_pack = reopened_active;
        self.active_pack_len = actual_active_len;
        self.pack_dirty = false;

        if let Some(fresh_disk_idx) = new_chunk_disk_idx {
            self.chunk_disk_idx = fresh_disk_idx;
        }
        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if use_disk_chunk_idx {
                idx_w.chunks.clear();
                for k in &spilled_node_keys {
                    idx_w.nodes.remove(&Hash256(*k));
                }
            } else {
                idx_w.chunks = new_locations;
            }
            // Clear all decoded/frame/dict/blob caches because pack offsets and encryption
            // state changed.
            idx_w.blob_cache.clear();
            idx_w.cache_bytes = 0;
            idx_w.solid_block_cache.clear();
            idx_w.dict_meta_cache.clear();
            idx_w.solid_frame_cache.clear();
            idx_w.solid_cache_bytes = 0;
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.stats.total_physical_bytes = new_total_pack_bytes.saturating_add(dag_log_len);
        self.refresh_index_stats(ram_chunks, ram_nodes);
        self.pending_remote_solid_blocks.clear();
        self.pending_remote_chunks.clear();
        self.pending_remote_dags.clear();
        self.pending_ram_start_pack = None;
        self.pending_ram_start_dag = None;
        self.pending_remote_ram_bytes = 0;
        self.pending_remote_ram_spilled = false;
        self.remote_published_pack_id = 0;
        self.remote_published_pack_offset = 0;
        remove_remote_published_watermark(&self.dir);
        self.key_ring = Some(ring);
        self.require_encryption = true;

        if had_valid_lww_seal {
            reclaim::write_lww_epoch_seal(&self.dir)?;
        }
        Ok(())
    }

    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) -> Result<()> {
        let new_has_master = key_ring.as_ref().is_some_and(KeyRing::has_master_key);
        if self.require_encryption && !new_has_master {
            return Err(DbError::PermissionDenied(
                "refusing to strip or lock KMS KeyRing on encrypted MerkleDagStore (downgrade protection)"
                    .into(),
            ));
        }
        let prev_kr = self.key_ring.clone();
        let prev_req = self.require_encryption;
        if new_has_master {
            self.require_encryption = true;
        }
        self.key_ring = key_ring;

        if self.require_encryption
            && let Err(e) = self.rewrite_compaction_edges_log_atomic()
        {
            self.key_ring = prev_kr;
            self.require_encryption = prev_req;
            return Err(e);
        }
        Ok(())
    }

    fn encode_compaction_edges_log_bytes(
        &self,
        key_ring: Option<&KeyRing>,
        require_encryption: bool,
    ) -> Result<Option<Vec<u8>>> {
        type TraceHeadSnapshot = (String, String, [u8; 32]);
        let log_path = self.dir.join("compaction_edges.log");
        let (edges, heads): (Vec<CompactionEdge>, Vec<TraceHeadSnapshot>) = {
            let idx = self
                .compaction_edges
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let edges = idx.all_edges(None)?;
            let mut heads: Vec<(String, String, [u8; 32])> = idx
                .trace_heads
                .iter()
                .filter_map(|(tid, head)| {
                    idx.trace_owner_tenant
                        .get(tid)
                        .map(|tenant| (tid.to_string(), tenant.to_string(), *head))
                })
                .collect();
            heads.sort_by(|a, b| a.0.cmp(&b.0));
            (edges, heads)
        };

        let existing_len = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        if edges.is_empty() && heads.is_empty() && existing_len == 0 {
            return Ok(None);
        }

        let mut buf = Vec::new();
        for edge in &edges {
            let raw = edge.encode_binary()?;
            let frame = encode_compaction_log_frame(
                COMPACTION_KIND_EDGE,
                &edge.edge_id,
                &raw,
                key_ring,
                require_encryption,
            )?;
            buf.extend_from_slice(&frame);
        }
        for (trace_id, tenant_id, head) in &heads {
            let aad_tag = trace_head_aad_tag(tenant_id, trace_id, head);
            let raw = encode_trace_head_binary(trace_id, tenant_id, head)?;
            let frame = encode_compaction_log_frame(
                COMPACTION_KIND_TRACE_HEAD,
                &aad_tag,
                &raw,
                key_ring,
                require_encryption,
            )?;
            buf.extend_from_slice(&frame);
        }
        Ok(Some(buf))
    }

    fn rewrite_compaction_edges_log_atomic(&mut self) -> Result<()> {
        static COMPACTION_REWRITE_SEQ: AtomicU64 = AtomicU64::new(1);
        let log_path = self.dir.join("compaction_edges.log");
        let Some(buf) =
            self.encode_compaction_edges_log_bytes(self.key_ring.as_ref(), self.require_encryption)?
        else {
            return Ok(());
        };

        let seq = COMPACTION_REWRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .dir
            .join(format!(".tmp.compaction_edges.{}.{seq}.log", std::process::id()));
        let write_res: Result<()> = (|| {
            {
                let mut f = File::create(&tmp_path)?;
                f.write_all(&buf)?;
                f.sync_data()?;
            }
            fs::rename(&tmp_path, &log_path)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        let _ = crate::storage::kernel_io::sync_dir(&self.dir);
        self.compaction_log = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&log_path)?;
        self.compaction_log_dirty = false;
        Ok(())
    }

    /// Intern an arbitrary payload blob (output text, tool args, tool result, multimodal asset).
    pub fn intern_blob(&mut self, data: &[u8]) -> Result<Hash256> {
        let (hash, _, _) = self.intern_blob_with_dedup(data)?;
        Ok(hash)
    }

    /// Intern a payload blob and return `(hash, was_deduplicated, newly_written_physical_bytes)`.
    pub fn intern_blob_with_dedup(&mut self, data: &[u8]) -> Result<(Hash256, bool, u64)> {
        let mut h = Blake3Hasher::new();
        h.update(&[0x00]);
        h.update(data);
        let hash = Hash256(h.finalize());

        self.stats.total_logical_bytes += data.len() as u64;
        if self.contains_chunk(&hash)? {
            return Ok((hash, true, 0));
        }
        let phys_before = self.stats.total_physical_bytes;
        self.write_chunk(hash, data)?;
        let phys_delta = self.stats.total_physical_bytes.saturating_sub(phys_before);
        Ok((hash, false, phys_delta))
    }

    /// Read and decompress a content-addressed blob (falls back to remote ObjectStore in stateless mode!).
    pub fn read_blob(&self, hash: Hash256) -> Result<Vec<u8>> {
        self.read_handle().read_blob(hash)
    }

    /// Batch-hydrate multiple content-addressed blobs in exact caller order, coalescing and
    /// parallelizing cold remote `.tpak` reads over `ObjectStore::get_ranges_coalesced`.
    pub fn read_blobs_batch(&self, hashes: &[Hash256]) -> Result<Vec<Vec<u8>>> {
        self.read_handle().read_blobs_batch(hashes)
    }

    /// Inspect the `TC01` lossless codec tag stored on disk for a local unencrypted chunk.
    pub fn chunk_codec(&self, hash: Hash256) -> Result<Option<CompressionCodec>> {
        if self.key_ring.is_some() {
            return Ok(None);
        }
        {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if idx.staged_index.contains_key(&hash) {
                return Ok(Some(CompressionCodec::Zstd));
            }
        }
        let Some(loc) = self.read_handle().lookup_chunk_location(hash)? else {
            return Ok(None);
        };
        if (loc.pack_id & SOLID_PACK_BIT) != 0 {
            return Ok(Some(CompressionCodec::Zstd));
        }
        if (loc.compressed_len as usize) < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let mut f = File::open(pack_path(&self.dir, loc.pack_id))?;
        f.seek(SeekFrom::Start(loc.offset + 44))?;
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        f.read_exact(&mut hdr)?;
        Ok(frame_codec(&hdr))
    }

    /// Store an arbitrary multimodal blob with shift-invariant **FastCDC** content-defined chunking
    /// (`4 KiB / 16 KiB / 64 KiB`, or single chunk when `<= 16 KiB`), automatic magic-byte bypass for
    /// already-compressed media, content-addressed deduplication, and an `FM01` manifest keyed by
    /// `BLAKE3(0x02 || data)`.
    pub fn put_blob_fastcdc(&mut self, data: &[u8]) -> Result<StoredBlobInfo> {
        self.put_blob_fastcdc_params(data, FASTCDC_MIN_CHUNK, FASTCDC_AVG_CHUNK, FASTCDC_MAX_CHUNK)
    }

    /// Store a large text/JSON attribute payload using 64 KiB average FastCDC chunks (16 KiB..256 KiB):
    /// gives Zstd a 4× wider LZ77 compression window while preserving multi-turn prefix dedup and
    /// cutting chunk-index metadata overhead by 4×.
    pub fn put_blob_fastcdc_large(&mut self, data: &[u8]) -> Result<StoredBlobInfo> {
        self.put_blob_fastcdc_params(
            data,
            FASTCDC_LARGE_MIN_CHUNK,
            FASTCDC_LARGE_AVG_CHUNK,
            FASTCDC_LARGE_MAX_CHUNK,
        )
    }

    fn put_blob_fastcdc_params(
        &mut self,
        data: &[u8],
        min_chunk: usize,
        avg_chunk: usize,
        max_chunk: usize,
    ) -> Result<StoredBlobInfo> {
        let mut h = Blake3Hasher::new();
        h.update(&[0x02]);
        h.update(data);
        let blob_hash = Hash256(h.finalize());

        let media_fmt = detect_media_format(data);
        // O(1) exact-duplicate fast-path: skip FastCDC chunking & per-chunk hashing completely
        // when the exact same multi-hundred-KiB prompt/attribute blob is already persisted!
        if self.contains_chunk(&blob_hash)? {
            self.stats.total_logical_bytes += data.len() as u64;
            return Ok(StoredBlobInfo {
                blob_hash,
                raw_bytes: data.len() as u64,
                stored_bytes: 0,
                chunk_count: 1,
                deduped_chunks: 1,
                media_format: media_format_str(media_fmt),
            });
        }
        let ranges: Vec<(usize, usize)> = if data.is_empty() {
            Vec::new()
        } else if data.len() <= avg_chunk {
            vec![(0, data.len())]
        } else {
            fastcdc_split(data, min_chunk, avg_chunk, max_chunk)
        };

        let mut chunk_hashes = Vec::with_capacity(ranges.len());
        let mut deduped_chunks = 0usize;
        let mut stored_bytes = 0u64;
        let use_solid = self.use_solid_blocks() && !media_fmt.is_already_compressed();

        for (off, len) in ranges {
            let slice = &data[off..off + len];
            let mut ch = Blake3Hasher::new();
            ch.update(&[0x00]);
            ch.update(slice);
            let chunk_hash = Hash256(ch.finalize());

            self.stats.total_logical_bytes += len as u64;
            let exists = self.contains_chunk(&chunk_hash)?;
            if exists {
                deduped_chunks += 1;
            } else if media_fmt.is_already_compressed() {
                stored_bytes += self.write_chunk_raw_passthrough(chunk_hash, slice)?;
            } else if use_solid {
                stored_bytes += self.stage_chunk_for_solid(chunk_hash, slice)?;
            } else {
                let compressed = encode_blob_lossless(slice, self.compression_profile);
                stored_bytes += self.write_chunk_compressed(chunk_hash, slice, compressed)?;
            }
            chunk_hashes.push(chunk_hash);
        }

        // Persist compact FM01 manifest keyed by `blob_hash` for automatic restart durability
        let manifest_exists = self.contains_chunk(&blob_hash)?;
        if !manifest_exists {
            let mut manifest = Vec::with_capacity(16 + chunk_hashes.len() * 32);
            manifest.extend_from_slice(FASTCDC_MANIFEST_MAGIC);
            manifest.extend_from_slice(&(data.len() as u64).to_le_bytes());
            let chunk_count_u32 = u32::try_from(chunk_hashes.len())
                .map_err(|_| DbError::PayloadTooLarge("FastCDC chunk count exceeds u32::MAX".into()))?;
            manifest.extend_from_slice(&chunk_count_u32.to_le_bytes());
            for ch in &chunk_hashes {
                manifest.extend_from_slice(&ch.0);
            }
            if self.use_solid_blocks() {
                stored_bytes += self.stage_chunk_for_solid(blob_hash, &manifest)?;
            } else {
                stored_bytes += self.write_chunk_raw_passthrough(blob_hash, &manifest)?;
            }
        }

        if self.solid_batch_depth == 0 {
            stored_bytes += self.flush_solid_staging()?;
        }

        Ok(StoredBlobInfo {
            blob_hash,
            raw_bytes: data.len() as u64,
            stored_bytes,
            chunk_count: chunk_hashes.len(),
            deduped_chunks,
            media_format: media_format_str(media_fmt),
        })
    }

    /// Reconstruct a FastCDC multimodal blob by `blob_hash`, enforcing `raw_len <= max_bytes`
    /// BEFORE allocation.
    pub fn get_blob_fastcdc(
        &self,
        blob_hash: &Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.read_handle().get_blob_fastcdc(blob_hash, max_bytes)
    }

    /// Store raw pixels 100% bit-exact losslessly as either a `TI01` keyframe (`YCoCg-R` + adaptive
    /// PNG spatial predictors + `TC01`) or a compact `FD01`/`TD01` temporal frame delta when
    /// `prev_frame_hash` is provided, chain depth `< 32`, dimensions/format match, and the delta is
    /// strictly smaller than the keyframe. Keyed by `BLAKE3(0x03 || width || height || fmt || pixels)`.
    pub fn put_raw_image_lossless(
        &mut self,
        width: u32,
        height: u32,
        fmt: PixelFormat,
        pixels: &[u8],
        prev_frame_hash: Option<&Hash256>,
    ) -> Result<StoredImageInfo> {
        // Validate dimensions/buffer and encode lossless TI01 keyframe
        let keyframe = encode_raw_image_lossless(width, height, fmt, pixels, self.compression_profile)?;

        let mut hasher = Blake3Hasher::new();
        hasher.update(&[0x03]);
        hasher.update(&width.to_le_bytes());
        hasher.update(&height.to_le_bytes());
        hasher.update(&[fmt as u8]);
        hasher.update(pixels);
        let media_hash = Hash256(hasher.finalize());

        self.stats.total_logical_bytes += pixels.len() as u64;

        // Deduplicate identical frames (and guarantee zero self-reference delta cycles!)
        let already_exists = self.contains_chunk(&media_hash)?;
        if already_exists {
            let existing = self.read_blob(media_hash)?;
            let is_delta = existing.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                && &existing[..4] == IMAGE_DELTA_ENVELOPE_MAGIC;
            let codec = image_codec_label(&existing, is_delta);
            return Ok(StoredImageInfo {
                media_hash,
                raw_bytes: pixels.len() as u64,
                stored_bytes: existing.len() as u64,
                codec,
                is_delta,
            });
        }

        let mut chosen = keyframe;
        let mut is_delta = false;

        if let Some(&prev_hash) = prev_frame_hash
            && prev_hash != media_hash
            && let Some(prev_raw) = self.read_handle().read_blob_optional(prev_hash)?
        {
            let prev_depth: Option<u8> = if prev_raw.len() >= IMAGE_HEADER_LEN
                && &prev_raw[..4] == IMAGE_MAGIC
            {
                Some(0)
            } else if prev_raw.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                && &prev_raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC
            {
                Some(prev_raw[36])
            } else {
                None
            };

            if let Some(pd) = prev_depth
                && (pd as usize) < MAX_IMAGE_DELTA_DEPTH
                && let Ok(Some(prev_img)) =
                    self.read_handle().get_raw_image_lossless(&prev_hash, MAX_IMAGE_PIXELS)
                && prev_img.width == width
                && prev_img.height == height
                && prev_img.format == fmt
            {
                let td01 = encode_frame_delta_lossless(
                    &prev_img.pixels,
                    pixels,
                    self.compression_profile,
                )?;
                let fd01_len = IMAGE_DELTA_ENVELOPE_HEADER_LEN + td01.len();
                if fd01_len < chosen.len() {
                    let mut fd01 = Vec::with_capacity(fd01_len);
                    fd01.extend_from_slice(IMAGE_DELTA_ENVELOPE_MAGIC);
                    fd01.extend_from_slice(&prev_hash.0);
                    fd01.push(pd + 1);
                    fd01.extend_from_slice(&width.to_le_bytes());
                    fd01.extend_from_slice(&height.to_le_bytes());
                    fd01.push(fmt as u8);
                    fd01.extend_from_slice(&td01);
                    chosen = fd01;
                    is_delta = true;
                }
            }
        }

        let codec = image_codec_label(&chosen, is_delta);
        let stored_bytes = chosen.len() as u64;
        self.write_chunk_raw_passthrough(media_hash, &chosen)?;

        Ok(StoredImageInfo {
            media_hash,
            raw_bytes: pixels.len() as u64,
            stored_bytes,
            codec,
            is_delta,
        })
    }

    /// Reconstruct a bit-exact lossless raw image (iteratively resolving any `FD01` delta chain
    /// with strict max depth `<= 32`).
    pub fn get_raw_image_lossless(
        &self,
        media_hash: &Hash256,
        max_pixels: usize,
    ) -> Result<Option<DecodedRawImage>> {
        self.read_handle()
            .get_raw_image_lossless(media_hash, max_pixels)
    }

    /// Intern an ordered conversation history into the Merkle-DAG, returning `(head_hash, depth)`.
    /// Shared prefixes across turns or across different agents require zero duplicate payload writes!
    pub fn intern_messages(&mut self, messages: &[ChatMessage]) -> Result<(Option<Hash256>, u32)> {
        if messages.is_empty() {
            return Ok((None, 0));
        }
        let was_unbatched = self.solid_batch_depth == 0;
        self.solid_batch_depth = self.solid_batch_depth.saturating_add(1);
        let mut parent: Option<Hash256> = None;
        for (idx, msg) in messages.iter().enumerate() {
            let (node, bytes) = DagNode::for_message(msg, parent, (idx + 1) as u32);
            let chunk_hash = node.chunk_hash;
            self.stats.total_message_refs += 1;
            self.stats.total_logical_bytes += bytes.len() as u64;
            let has_chunk = self.contains_chunk(&chunk_hash)?;
            if has_chunk {
                self.stats.deduplicated_message_refs += 1;
            } else {
                self.write_chunk(chunk_hash, &bytes)?;
            }

            let node_hash = node.node_hash;
            let has_node = self.contains_node(&node_hash)?;
            if !has_node {
                self.append_dag_node(&node)?;
                let (ram_chunks, ram_nodes) = {
                    let mut idx_w = self
                        .index
                        .write()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    idx_w.nodes.insert(node_hash, node);
                    (idx_w.chunks.len(), idx_w.nodes.len())
                };
                self.refresh_index_stats(ram_chunks, ram_nodes);
                self.spill_if_needed()?;
            }
            parent = Some(node_hash);
        }
        self.solid_batch_depth = self.solid_batch_depth.saturating_sub(1);
        // Flush all staged chunks + DAG node records in ONE batched syscall (zero per-message fsyncs!)
        if was_unbatched {
            self.flush_batch(false)?;
        }
        Ok((parent, messages.len() as u32))
    }

    /// Intern a single `ChatMessage` node directly on top of an already-interned `parent` node
    /// hash (O(1) per unique node without re-walking or cloning prefix turns). Callers batching
    /// many nodes should bracket with `begin_solid_batch` / `end_solid_batch` or call
    /// `flush_batch(false)` afterwards.
    pub fn intern_dag_node_for_message(
        &mut self,
        msg: &ChatMessage,
        parent: Option<Hash256>,
        depth: u32,
    ) -> Result<Hash256> {
        let (node, bytes) = DagNode::for_message(msg, parent, depth);
        let chunk_hash = node.chunk_hash;
        self.stats.total_message_refs += 1;
        self.stats.total_logical_bytes += bytes.len() as u64;
        if self.contains_chunk(&chunk_hash)? {
            self.stats.deduplicated_message_refs += 1;
        } else {
            self.write_chunk(chunk_hash, &bytes)?;
        }

        let node_hash = node.node_hash;
        if !self.contains_node(&node_hash)? {
            self.append_dag_node(&node)?;
            let (ram_chunks, ram_nodes) = {
                let mut idx_w = self
                    .index
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                idx_w.nodes.insert(node_hash, node);
                (idx_w.chunks.len(), idx_w.nodes.len())
            };
            self.refresh_index_stats(ram_chunks, ram_nodes);
            self.spill_if_needed()?;
        }
        Ok(node_hash)
    }

    /// Reconstruct the full chronological `Vec<ChatMessage>` from a Merkle-DAG head hash.
    pub fn reconstruct_messages(&self, head: Hash256) -> Result<Vec<ChatMessage>> {
        self.read_handle().reconstruct_messages(head)
    }

    pub fn blob_raw_len(&self, hash: Hash256) -> Result<Option<u32>> {
        self.read_handle().blob_raw_len(hash)
    }

    pub fn fastcdc_blob_raw_len(&self, blob_hash: &Hash256) -> Result<Option<u64>> {
        self.read_handle().fastcdc_blob_raw_len(blob_hash)
    }

    pub fn reconstruct_messages_bounded(
        &self,
        head: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<ChatMessage>>> {
        self.read_handle().reconstruct_messages_bounded(head, max_bytes)
    }

    /// Get ordered list of `DagNode`s from root to `head` (no blob I/O needed!).
    pub fn node_chain(&self, head: Hash256) -> Result<Vec<DagNode>> {
        self.read_handle().node_chain(head)
    }

    /// DAG-memoized compressed-domain ASCII-case-insensitive search across a fleet of
    /// `(trace_id, context_dag_head)` pairs.
    pub fn search_dag_heads_ascii_ci(
        &self,
        heads: &[(TraceId, Hash256)],
        needle: &[u8],
    ) -> Result<(Vec<TraceId>, MerkleDagSearchStats)> {
        self.read_handle().search_dag_heads_ascii_ci(heads, needle)
    }

    /// Value-only form of [`Self::search_dag_heads_ascii_ci`]: message field values only, never
    /// JSON keys, `parts` or escape sequences.
    pub fn search_dag_heads_values_ascii_ci(
        &self,
        heads: &[(TraceId, Hash256)],
        needle: &[u8],
    ) -> Result<(Vec<TraceId>, MerkleDagSearchStats)> {
        self.read_handle().search_dag_heads_values_ascii_ci(heads, needle)
    }

    /// Analyze prompt-cache reuse and detect exact prefix-cache invalidations across an agent trace!
    /// Operates directly on the 80-byte Merkle-DAG node graph without decompressing message bodies.
    pub fn analyze_prefix_reuse(&self, turns: &[(SpanId, u32, Hash256)]) -> Result<PromptCacheReport> {
        self.read_handle().analyze_prefix_reuse(turns)
    }
}

impl MerkleReadHandle {
    pub(crate) fn analyze_prefix_reuse(&self, turns: &[(SpanId, u32, Hash256)]) -> Result<PromptCacheReport> {
        let mut steps = Vec::with_capacity(turns.len());
        let mut prev_chain: Vec<DagNode> = Vec::new();
        let mut total_prompt_tokens = 0u64;
        let mut total_reusable_tokens = 0u64;
        let mut cache_bust_count = 0usize;

        for (i, &(span_id, step_index, head)) in turns.iter().enumerate() {
            let chain = self.node_chain(head)?;
            let turn_tokens: u64 = chain.iter().map(|n| n.approx_tokens as u64).sum();
            total_prompt_tokens += turn_tokens;

            if i == 0 {
                steps.push(CacheStepDiagnosis {
                    span_id,
                    step_index,
                    total_messages: chain.len() as u32,
                    total_tokens: turn_tokens,
                    shared_prefix_messages: 0,
                    shared_prefix_tokens: 0,
                    cache_hit_rate: 0.0,
                    cache_busted: false,
                    bust_reason: None,
                    invalidated_tokens: 0,
                });
                prev_chain = chain;
                continue;
            }

            let min_len = prev_chain.len().min(chain.len());
            let mut shared = 0usize;
            while shared < min_len && prev_chain[shared].node_hash == chain[shared].node_hash {
                shared += 1;
            }
            let shared_tokens: u64 = chain[..shared].iter().map(|n| n.approx_tokens as u64).sum();
            let prev_tokens: u64 = prev_chain.iter().map(|n| n.approx_tokens as u64).sum();
            total_reusable_tokens += shared_tokens;

            let cache_hit_rate = if turn_tokens > 0 {
                (shared_tokens as f64) / (turn_tokens as f64)
            } else {
                0.0
            };

            // A cache bust occurs when the new turn failed to preserve the entire previous prompt prefix
            let cache_busted = shared < prev_chain.len();
            let invalidated_tokens = prev_tokens.saturating_sub(shared_tokens);
            let bust_reason = if cache_busted {
                cache_bust_count += 1;
                if shared == 0 {
                    Some(format!(
                        "Prefix diverged at message[0] (system prompt or root context mutated); invalidated ~{invalidated_tokens} cached tokens"
                    ))
                } else if chain.len() < prev_chain.len() {
                    Some(format!(
                        "History truncated/summarized at message[{shared}] ({} -> {} msgs); invalidated ~{invalidated_tokens} cached tokens",
                        prev_chain.len(),
                        chain.len()
                    ))
                } else {
                    Some(format!(
                        "Earlier turn rewritten at message[{shared}]; invalidated ~{invalidated_tokens} cached tokens"
                    ))
                }
            } else {
                None
            };

            steps.push(CacheStepDiagnosis {
                span_id,
                step_index,
                total_messages: chain.len() as u32,
                total_tokens: turn_tokens,
                shared_prefix_messages: shared as u32,
                shared_prefix_tokens: shared_tokens,
                cache_hit_rate,
                cache_busted,
                bust_reason,
                invalidated_tokens,
            });
            prev_chain = chain;
        }

        let overall_rate = if total_prompt_tokens > 0 {
            (total_reusable_tokens as f64) / (total_prompt_tokens as f64)
        } else {
            0.0
        };

        Ok(PromptCacheReport {
            turns_analyzed: turns.len(),
            total_prompt_tokens,
            total_reusable_prefix_tokens: total_reusable_tokens,
            overall_prefix_reuse_rate: overall_rate,
            cache_bust_count,
            steps,
        })
    }

}

impl MerkleDagStore {
    /// Flush local staged solid chunks & DAG nodes and optionally fsync local `active_pack`
    /// strictly BEFORE `dag_log` WITHOUT performing any remote `ObjectStore` network I/O.
    pub fn flush_local_batch(&mut self, sync: bool) -> Result<()> {
        if sync || self.solid_batch_depth == 0 {
            let _ = self.flush_solid_staging()?;
        }
        if sync && self.pack_dirty {
            self.active_pack.sync_data()?;
            self.pack_dirty = false;
        }
        if !self.pending_dag_buf.is_empty() {
            let orig_len = self.dag_log.metadata()?.len();
            let write_res = self
                .dag_log
                .write_all(&self.pending_dag_buf)
                .and_then(|_| if sync { self.dag_log.sync_data() } else { Ok(()) });
            if let Err(e) = write_res {
                let _ = self.dag_log.set_len(orig_len);
                let _ = self.dag_log.seek(SeekFrom::End(0));
                return Err(e.into());
            }
            self.pending_dag_buf.clear();
            self.dag_dirty = !sync;
        } else if sync && self.dag_dirty {
            self.dag_log.sync_data()?;
            self.dag_dirty = false;
        }
        if sync && self.compaction_log_dirty {
            self.compaction_log.sync_data()?;
            self.compaction_log_dirty = false;
        }
        self.flush_pins()?;
        if sync {
            self.commit_durable_erased_unmarks()?;
        }
        Ok(())
    }

    /// Whether this store has local Merkle solid blocks, chunks, or DAG records not yet
    /// published to its attached remote `ObjectStore`.
    pub fn has_pending_remote_writes(&self) -> bool {
        if self.remote_store.is_none() {
            return false;
        }
        if !self.pending_remote_solid_blocks.is_empty()
            || !self.pending_remote_chunks.is_empty()
            || !self.pending_remote_dags.is_empty()
            || !self.pending_dag_buf.is_empty()
        {
            return true;
        }
        let has_unpublished_pack_bytes = if self.remote_published_pack_id == 0 {
            self.active_pack_id > 1 || self.active_pack_len > 0
        } else {
            self.active_pack_id > self.remote_published_pack_id
                || (self.active_pack_id == self.remote_published_pack_id
                    && self.active_pack_len > self.remote_published_pack_offset)
        };
        if has_unpublished_pack_bytes {
            return true;
        }
        self.dag_log.metadata().map(|m| m.len()).unwrap_or(0) > self.remote_published_dag_offset
    }

    /// Fsync local packfile + `dag_nodes.log` ONLY (zero S3 network I/O; used in Phase 1 of
    /// off-lock `TrajectDb::flush()` before releasing the global DB write lock!).
    pub fn sync_local_only(&mut self) -> Result<()> {
        self.flush_local_batch(true)
    }

    /// Approximate RAM currently held by pending remote Merkle upload buffers.
    pub fn pending_remote_ram_bytes(&self) -> usize {
        self.pending_remote_ram_bytes
    }

    /// Remove any persisted remote published watermark file so the next open or attach
    /// republishes from local disk in bounded windows (e.g. after tape chunk restore).
    pub fn reset_persisted_remote_watermark(dir: &Path) {
        remove_remote_published_watermark(dir);
    }

    fn spill_pending_remote_ram_to_disk(&mut self) {
        self.pending_remote_solid_blocks.clear();
        self.pending_remote_solid_blocks.shrink_to(0);
        self.pending_remote_chunks.clear();
        self.pending_remote_chunks.shrink_to(0);
        self.pending_remote_dags.clear();
        self.pending_remote_dags.shrink_to(0);
        self.pending_ram_start_pack = None;
        self.pending_ram_start_dag = None;
        self.pending_remote_ram_bytes = 0;
        self.pending_remote_ram_spilled = true;
    }

    fn buffer_pending_remote_solid(
        &mut self,
        pack_id: u32,
        record_offset: u64,
        block: PendingRemoteSolidBlock,
    ) {
        if self.remote_store.is_none() || self.pending_remote_ram_spilled {
            return;
        }
        let add = block.record_bytes.len().saturating_add(64);
        if self.pending_remote_ram_bytes.saturating_add(add) > self.max_pending_remote_ram_bytes {
            self.spill_pending_remote_ram_to_disk();
            return;
        }
        if self.pending_ram_start_pack.is_none() {
            self.pending_ram_start_pack = Some((pack_id, record_offset));
        }
        self.pending_remote_ram_bytes = self.pending_remote_ram_bytes.saturating_add(add);
        self.pending_remote_solid_blocks.push(block);
    }

    fn buffer_pending_remote_chunk(
        &mut self,
        pack_id: u32,
        record_offset: u64,
        hash: Hash256,
        buf: Vec<u8>,
    ) {
        if self.remote_store.is_none() || self.pending_remote_ram_spilled {
            return;
        }
        let add = buf.len().saturating_add(64);
        if self.pending_remote_ram_bytes.saturating_add(add) > self.max_pending_remote_ram_bytes {
            self.spill_pending_remote_ram_to_disk();
            return;
        }
        if self.pending_ram_start_pack.is_none() {
            self.pending_ram_start_pack = Some((pack_id, record_offset));
        }
        self.pending_remote_ram_bytes = self.pending_remote_ram_bytes.saturating_add(add);
        self.pending_remote_chunks.push((hash, buf));
    }

    fn buffer_pending_remote_dag(
        &mut self,
        dag_record_offset: u64,
        node_hash: Hash256,
        rec: [u8; 109],
    ) {
        if self.remote_store.is_none() || self.pending_remote_ram_spilled {
            return;
        }
        let add = 160usize;
        if self.pending_remote_ram_bytes.saturating_add(add) > self.max_pending_remote_ram_bytes {
            self.spill_pending_remote_ram_to_disk();
            return;
        }
        if self.pending_ram_start_dag.is_none() {
            self.pending_ram_start_dag = Some(dag_record_offset);
        }
        self.pending_remote_ram_bytes = self.pending_remote_ram_bytes.saturating_add(add);
        self.pending_remote_dags.push((node_hash, rec));
    }

    /// Collect unpublished remote solid blocks, chunks & DAG nodes into a bounded
    /// `PendingRemoteMerkleBatch` under a brief lock so the caller can release the DB lock BEFORE
    /// reading local packs from disk and uploading `.tpak` + `.tidx` packfiles to `ObjectStore`!
    pub fn take_pending_remote_batch(&mut self) -> Result<Option<PendingRemoteMerkleBatch>> {
        self.take_pending_remote_batch_bounded(None)
    }

    /// Same as [`Self::take_pending_remote_batch`], bounded at an optional `end_bound` captured
    /// when a flush started so continuous concurrent ingest cannot make one flush loop forever.
    pub fn take_pending_remote_batch_bounded(
        &mut self,
        end_bound: Option<RemotePublishEndBound>,
    ) -> Result<Option<PendingRemoteMerkleBatch>> {
        let Some((store, prefix)) = self.remote_store.clone() else {
            return Ok(None);
        };
        if !self.pending_dag_buf.is_empty() {
            self.flush_local_batch(false)?;
        }
        let dag_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
        let tip_pack_pos = (self.active_pack_id, self.active_pack_len);
        let target_pack_pos = end_bound.map_or(tip_pack_pos, |b| {
            (b.pack_id, b.pack_offset).min(tip_pack_pos)
        });
        let target_dag_len = end_bound.map_or(dag_len, |b| b.dag_offset.min(dag_len));

        // If concurrent ingest has already appended past `end_bound`, preserve the newer
        // post-bound RAM buffers for the next flush and plan strictly up to `end_bound` from disk.
        let preserve_post_bound_ram_pack = tip_pack_pos > target_pack_pos;
        let preserve_post_bound_ram_dag = dag_len > target_dag_len;

        let (ram_start_pack, mut solid_blocks, mut chunks) = if preserve_post_bound_ram_pack {
            (None, Vec::new(), Vec::new())
        } else {
            let start = self.pending_ram_start_pack.take();
            let sb = std::mem::take(&mut self.pending_remote_solid_blocks);
            let ch = std::mem::take(&mut self.pending_remote_chunks);
            (start, sb, ch)
        };
        let (ram_start_dag, mut dags) = if preserve_post_bound_ram_dag {
            (None, Vec::new())
        } else {
            let start = self.pending_ram_start_dag.take();
            let dg = std::mem::take(&mut self.pending_remote_dags);
            (start, dg)
        };
        if !preserve_post_bound_ram_pack && !preserve_post_bound_ram_dag {
            self.pending_remote_ram_bytes = 0;
        }

        let wm_pack_pos = if self.remote_published_pack_id == 0 {
            (1u32, 0u64)
        } else {
            (
                self.remote_published_pack_id,
                self.remote_published_pack_offset,
            )
        };

        // Close any disk gap between the persisted watermark and the earliest RAM-buffered record
        // (for example, a blob accepted before a crash or tape restore followed by a new span
        // before the first flush) or after spilling above the RAM cap: drop RAM copies and plan
        // bounded disk reads from the watermark so no accepted byte is ever skipped past the
        // watermark.
        let need_disk_pack_window = if target_pack_pos <= wm_pack_pos {
            false
        } else if preserve_post_bound_ram_pack
            || self.pending_remote_ram_spilled
            || (solid_blocks.is_empty() && chunks.is_empty())
        {
            true
        } else {
            ram_start_pack.is_none_or(|start| start > wm_pack_pos)
        };
        let need_disk_dag_window = if target_dag_len <= self.remote_published_dag_offset {
            false
        } else if preserve_post_bound_ram_dag
            || self.pending_remote_ram_spilled
            || dags.is_empty()
        {
            true
        } else {
            ram_start_dag.is_none_or(|start| start > self.remote_published_dag_offset)
        };

        let mut local_pack_reads: Vec<(u32, u64, u64)> = Vec::new();
        let mut local_dag_read: Option<(u64, u64)> = None;
        let (mut pub_pack_id, mut pub_pack_offset) = if target_pack_pos <= wm_pack_pos {
            wm_pack_pos
        } else {
            target_pack_pos
        };
        let mut pub_dag_offset = target_dag_len.max(self.remote_published_dag_offset);
        let mut more_pack_windows = false;
        let mut more_dag_windows = false;

        if need_disk_pack_window {
            solid_blocks.clear();
            chunks.clear();
            let mut pack_ids: Vec<u32> = list_pack_ids(&self.dir)?
                .into_iter()
                .filter(|&pid| pid >= wm_pack_pos.0 && pid <= target_pack_pos.0)
                .collect();
            pack_ids.sort_unstable();
            let mut window_len = 0usize;
            let mut planned_bytes = 0u64;
            for &pid in pack_ids.iter().take(REMOTE_PUBLISH_PACK_WINDOW) {
                let start_off = if pid == wm_pack_pos.0 {
                    wm_pack_pos.1
                } else {
                    0
                };
                let end_off = if pid == target_pack_pos.0 {
                    target_pack_pos.1
                } else if pid == self.active_pack_id {
                    self.active_pack_len
                } else {
                    let p = pack_path(&self.dir, pid);
                    fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
                };
                let delta = end_off.saturating_sub(start_off);
                if window_len > 0
                    && planned_bytes.saturating_add(delta) > MAX_REMOTE_TPAK_BYTES as u64
                {
                    break;
                }
                if end_off > start_off {
                    local_pack_reads.push((pid, start_off, end_off));
                    planned_bytes = planned_bytes.saturating_add(delta);
                }
                window_len += 1;
            }
            more_pack_windows = pack_ids.len() > window_len;
            let window = &pack_ids[..window_len];
            if let Some(&last_pid) = window.last() {
                if !more_pack_windows || last_pid >= target_pack_pos.0 {
                    pub_pack_id = target_pack_pos.0;
                    pub_pack_offset = target_pack_pos.1;
                } else {
                    pub_pack_id = last_pid.saturating_add(1);
                    pub_pack_offset = 0;
                }
            }
        }
        if need_disk_dag_window {
            dags.clear();
            let dag_path = self.dir.join("dag_nodes.log");
            if dag_path.exists() {
                let max_end = self
                    .remote_published_dag_offset
                    .saturating_add(REMOTE_DAG_WINDOW_BYTES);
                let end_off = target_dag_len.min(max_end);
                more_dag_windows = target_dag_len > end_off;
                if end_off > self.remote_published_dag_offset {
                    local_dag_read = Some((self.remote_published_dag_offset, end_off));
                    pub_dag_offset = end_off;
                }
            }
        }

        if solid_blocks.is_empty()
            && chunks.is_empty()
            && dags.is_empty()
            && local_pack_reads.is_empty()
            && local_dag_read.is_none()
        {
            return Ok(None);
        }

        let local_pack_bytes: usize = local_pack_reads
            .iter()
            .map(|(_, s, e)| e.saturating_sub(*s) as usize)
            .sum();
        let local_dag_bytes: usize = local_dag_read
            .map_or(0, |(s, e)| e.saturating_sub(s) as usize);
        let total_bytes: usize = solid_blocks
            .iter()
            .map(|b| b.record_bytes.len())
            .sum::<usize>()
            .saturating_add(chunks.iter().map(|(_, b)| b.len()).sum::<usize>())
            .saturating_add(dags.len().saturating_mul(109))
            .saturating_add(local_pack_bytes)
            .saturating_add(local_dag_bytes);
        let est_packs = estimate_remote_pack_count(&solid_blocks, &chunks, dags.len())
            .max((total_bytes / MAX_REMOTE_TPAK_BYTES).saturating_add(1) as u32);
        let first_pack_id = self.next_remote_pack_id.max(1);
        self.next_remote_pack_id = first_pack_id.saturating_add(est_packs);
        let restore_payloads_to_ram_on_error =
            !need_disk_pack_window && !need_disk_dag_window;

        Ok(Some(PendingRemoteMerkleBatch {
            store,
            prefix,
            first_pack_id,
            next_pack_id_after_attempt: self.next_remote_pack_id,
            pack_id_initialized: self.remote_pack_id_initialized,
            solid_blocks,
            chunks,
            dags,
            local_dir: self.dir.clone(),
            local_pack_reads,
            local_dag_read,
            restore_payloads_to_ram_on_error,
            has_more_local_windows: more_pack_windows || more_dag_windows,
            uploaded_packs: Vec::new(),
            pub_pack_id,
            pub_pack_offset,
            pub_dag_offset,
        }))
    }

    /// Phase 3 commit after `PendingRemoteMerkleBatch::upload` succeeds off-lock.
    pub fn record_uploaded_remote_batch(&mut self, uploaded: UploadedRemoteMerkleBatch) {
        if uploaded.pack_id_initialized {
            self.remote_pack_id_initialized = true;
        }
        self.next_remote_pack_id = self.next_remote_pack_id.max(uploaded.next_pack_id);
        let mut watermark_changed = false;
        if uploaded.pub_pack_id > self.remote_published_pack_id
            || (uploaded.pub_pack_id == self.remote_published_pack_id
                && uploaded.pub_pack_offset > self.remote_published_pack_offset)
        {
            self.remote_published_pack_id = uploaded.pub_pack_id;
            self.remote_published_pack_offset = uploaded.pub_pack_offset;
            watermark_changed = true;
        }
        if uploaded.pub_dag_offset > self.remote_published_dag_offset {
            self.remote_published_dag_offset = uploaded.pub_dag_offset;
            watermark_changed = true;
        }
        if self.pending_remote_ram_spilled {
            let dag_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
            let packs_caught_up = self.remote_published_pack_id > self.active_pack_id
                || (self.remote_published_pack_id == self.active_pack_id
                    && self.remote_published_pack_offset >= self.active_pack_len);
            if packs_caught_up && self.remote_published_dag_offset >= dag_len {
                self.pending_remote_ram_spilled = false;
            }
        }
        if let Ok(mut dir) = self.remote_packs.write() {
            for (pid, chunk_locs, dag_locs, solid_locs) in uploaded.loaded_packs {
                dir.insert_pack(pid, chunk_locs, dag_locs, solid_locs);
            }
        }
        if watermark_changed
            && let Some((_, ref prefix)) = self.remote_store
        {
            let last_remote_id = self.next_remote_pack_id.saturating_sub(1);
            if let Err(e) = write_remote_published_watermark(
                &self.dir,
                prefix,
                self.remote_published_pack_id,
                self.remote_published_pack_offset,
                self.remote_published_dag_offset,
                last_remote_id,
            ) {
                eprintln!(
                    "[trajectdb] failed to persist remote merkle watermark: {e}"
                );
            }
        }
    }

    /// Restore any un-uploaded solid blocks/chunks/DAGs if an off-lock remote upload failed so the
    /// next flush retries cleanly without reusing pack IDs that were already allocated or uploaded.
    /// Always records pack-ID initialization, advances `next_remote_pack_id`, and indexes any
    /// packs that succeeded before returning early on disk-backed or RAM-capped spill paths.
    pub fn restore_failed_remote_batch(&mut self, mut failed: PendingRemoteMerkleBatch) {
        if failed.pack_id_initialized {
            self.remote_pack_id_initialized = true;
        }
        self.next_remote_pack_id = self
            .next_remote_pack_id
            .max(failed.next_pack_id_after_attempt)
            .max(failed.first_pack_id);
        if !failed.uploaded_packs.is_empty()
            && let Ok(mut dir) = self.remote_packs.write()
        {
            for (pid, chunk_locs, dag_locs, solid_locs) in failed.uploaded_packs {
                dir.insert_pack(pid, chunk_locs, dag_locs, solid_locs);
            }
        }
        if !failed.restore_payloads_to_ram_on_error || self.pending_remote_ram_spilled {
            self.spill_pending_remote_ram_to_disk();
            return;
        }
        let restore_bytes: usize = failed
            .solid_blocks
            .iter()
            .map(|b| b.record_bytes.len().saturating_add(64))
            .sum::<usize>()
            .saturating_add(
                failed
                    .chunks
                    .iter()
                    .map(|(_, b)| b.len().saturating_add(64))
                    .sum::<usize>(),
            )
            .saturating_add(failed.dags.len().saturating_mul(160));
        if self.pending_remote_ram_bytes.saturating_add(restore_bytes)
            > self.max_pending_remote_ram_bytes
        {
            self.spill_pending_remote_ram_to_disk();
            return;
        }
        let wm_pack_pos = if self.remote_published_pack_id == 0 {
            (1u32, 0u64)
        } else {
            (
                self.remote_published_pack_id,
                self.remote_published_pack_offset,
            )
        };
        if (!failed.solid_blocks.is_empty() || !failed.chunks.is_empty())
            && self
                .pending_ram_start_pack
                .is_none_or(|cur| wm_pack_pos < cur)
        {
            self.pending_ram_start_pack = Some(wm_pack_pos);
        }
        if !failed.dags.is_empty()
            && self
                .pending_ram_start_dag
                .is_none_or(|cur| self.remote_published_dag_offset < cur)
        {
            self.pending_ram_start_dag = Some(self.remote_published_dag_offset);
        }
        failed
            .solid_blocks
            .append(&mut self.pending_remote_solid_blocks);
        self.pending_remote_solid_blocks = failed.solid_blocks;
        failed.chunks.append(&mut self.pending_remote_chunks);
        self.pending_remote_chunks = failed.chunks;
        failed.dags.append(&mut self.pending_remote_dags);
        self.pending_remote_dags = failed.dags;
        self.pending_remote_ram_bytes = self
            .pending_remote_ram_bytes
            .saturating_add(restore_bytes);
    }

    /// Publish all pending chunks & DAG nodes to the attached remote `ObjectStore` as batched 64 MiB
    /// solid-block `.tpak` + `.tidx` packfiles (8-way parallel upload + bounded O(1) streaming RAM
    /// across multi-GiB shards!). Returns the number of remote packfiles uploaded.
    pub fn publish_remote_packs(&mut self) -> Result<usize> {
        self.sync_local_only()?;
        if self.remote_store.is_none() {
            return Ok(0);
        }

        let mut total_uploaded = 0usize;
        while let Some(batch) = self.take_pending_remote_batch()? {
            match batch.upload() {
                Ok(uploaded) => {
                    total_uploaded += uploaded.packs_uploaded;
                    self.record_uploaded_remote_batch(uploaded);
                }
                Err(boxed) => {
                    let (e, remaining) = *boxed;
                    self.restore_failed_remote_batch(remaining);
                    return Err(e);
                }
            }
        }

        Ok(total_uploaded)
    }

    /// Flush any staged DAG nodes in one batched write syscall, optionally fsyncing `active_pack`
    /// strictly BEFORE `dag_log` for crash-safe local pointer ordering (zero remote object-store
    /// network I/O; remote `.tpak` + `.tidx` publication runs off-lock via
    /// `take_pending_remote_batch` or explicit `publish_remote_packs`).
    pub fn flush_batch(&mut self, sync: bool) -> Result<()> {
        self.flush_local_batch(sync)
    }

    pub fn sync(&mut self) -> Result<()> {
        self.sync_local_only()
    }

    fn write_chunk(&mut self, hash: Hash256, raw: &[u8]) -> Result<()> {
        if self.use_solid_blocks() && !detect_media_format(raw).is_already_compressed() {
            let _ = self.stage_chunk_for_solid(hash, raw)?;
            if self.solid_batch_depth == 0 {
                let _ = self.flush_solid_staging()?;
            }
            return Ok(());
        }
        let compressed = encode_blob_lossless(raw, self.compression_profile);
        let _ = self.write_chunk_compressed(hash, raw, compressed)?;
        Ok(())
    }

    fn stage_chunk_for_solid(&mut self, hash: Hash256, raw: &[u8]) -> Result<u64> {
        let target_bytes = self.solid_block_target_bytes();
        let should_flush = {
            let mut idx = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if idx.staged_index.contains_key(&hash)
                || (idx.chunks.contains_key(&hash) && !idx.corrupted_chunks.contains_key(&hash))
            {
                return Ok(0);
            }
            // If adding this chunk would overflow MAX_SOLID_BLOCK_RAW_BYTES, flush first.
            let over_cap = !idx.staged_raw.is_empty()
                && idx.staged_raw.len().saturating_add(raw.len()) > MAX_SOLID_BLOCK_RAW_BYTES;
            if over_cap {
                drop(idx);
                let flushed = self.flush_solid_staging()?;
                let mut idx2 = self
                    .index
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let off = idx2.staged_raw.len();
                idx2.staged_raw.extend_from_slice(raw);
                idx2.staged_entries.push((hash, off as u32, raw.len() as u32));
                idx2.staged_index.insert(hash, (off, raw.len()));
                let hit_target = idx2.staged_raw.len() >= target_bytes;
                drop(idx2);
                if hit_target {
                    return Ok(flushed.saturating_add(self.flush_solid_staging()?));
                }
                return Ok(flushed);
            }
            let off = idx.staged_raw.len();
            idx.staged_raw.extend_from_slice(raw);
            idx.staged_entries.push((hash, off as u32, raw.len() as u32));
            idx.staged_index.insert(hash, (off, raw.len()));
            idx.staged_raw.len() >= target_bytes
        };
        if should_flush {
            self.flush_solid_staging()
        } else {
            Ok(0)
        }
    }

    /// Compress and append any staged solid-block chunks to `active_pack` as ONE prefix-sorted
    /// solid Zstd-LDM block, atomically promoting all staged chunk hashes into `chunks` +
    /// `solid_block_cache` with zero read gap for concurrent readers!
    pub fn flush_solid_staging(&mut self) -> Result<u64> {
        let (raw_concat, toc_entries) = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if idx.staged_entries.is_empty() {
                return Ok(0);
            }
            (idx.staged_raw.clone(), idx.staged_entries.clone())
        };
        let (sorted_raw, sorted_toc) = if toc_entries.len() > 1 {
            let mut order: Vec<usize> = (0..toc_entries.len()).collect();
            order.sort_unstable_by(|&a, &b| {
                let (_, oa, la) = toc_entries[a];
                let (_, ob, lb) = toc_entries[b];
                let sa = &raw_concat[oa as usize..(oa as usize + la as usize)];
                let sb = &raw_concat[ob as usize..(ob as usize + lb as usize)];
                let pa = &sa[..sa.len().min(64)];
                let pb = &sb[..sb.len().min(64)];
                pa.cmp(pb).then_with(|| sa.len().cmp(&sb.len()))
            });
            let mut sraw = Vec::with_capacity(raw_concat.len());
            let mut stoc = Vec::with_capacity(toc_entries.len());
            for i in order {
                let (h, old_off, len) = toc_entries[i];
                let new_off = sraw.len() as u32;
                sraw.extend_from_slice(&raw_concat[old_off as usize..(old_off as usize + len as usize)]);
                stoc.push((h, new_off, len));
            }
            (sraw, stoc)
        } else {
            (raw_concat, toc_entries)
        };
        let level = self.solid_zstd_level();
        let pre = encode_solid_block_record(&sorted_raw, sorted_toc, level, self.key_ring.as_ref())?;
        let entry_len = self.write_solid_block_record(&pre, Some(Arc::new(sorted_raw)), true)?;
        Ok(entry_len)
    }

    /// Commit a list of pre-compressed solid Zstd blocks built 100% lock-free in parallel Phase 1!
    /// Skips any block whose chunks were already committed concurrently; updates stats & index cleanly.
    pub fn commit_precompressed_solid_blocks(
        &mut self,
        blocks: Vec<PrecompressedSolidBlock>,
        logical_bytes_delta: u64,
        msg_refs_delta: u64,
        deduped_msg_refs_delta: u64,
    ) -> Result<()> {
        self.stats.total_logical_bytes = self.stats.total_logical_bytes.saturating_add(logical_bytes_delta);
        self.stats.total_message_refs = self.stats.total_message_refs.saturating_add(msg_refs_delta);
        self.stats.deduplicated_message_refs = self
            .stats
            .deduplicated_message_refs
            .saturating_add(deduped_msg_refs_delta);
        for block in blocks {
            if block.toc_entries.is_empty() {
                continue;
            }
            // Fast check: skip the entire block if every single chunk already exists.
            let mut any_new = false;
            for &(h, _, _) in &block.toc_entries {
                if !self.contains_chunk(&h)? {
                    any_new = true;
                    break;
                }
            }
            if !any_new {
                continue;
            }
            let _ = self.write_solid_block_record(&block, None, false)?;
        }
        Ok(())
    }

    /// Commit pre-hashed passthrough (already-compressed media) chunks from parallel Phase 1!
    pub fn commit_passthrough_chunks(&mut self, chunks: Vec<(Hash256, Vec<u8>)>) -> Result<()> {
        for (h, raw) in chunks {
            if !self.contains_chunk(&h)? {
                let _ = self.write_chunk_raw_passthrough(h, &raw)?;
            }
        }
        Ok(())
    }

    /// Commit a list of pre-hashed `DagNode`s built 100% lock-free in parallel Phase 1!
    pub fn commit_prepared_dag_nodes(&mut self, nodes: Vec<DagNode>) -> Result<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        let mut added = Vec::new();
        for node in nodes {
            if !self.contains_node(&node.node_hash)? {
                self.append_dag_node(&node)?;
                added.push(node);
            }
        }
        if !added.is_empty() {
            let (ram_chunks, ram_nodes) = {
                let mut idx_w = self
                    .index
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                for node in added {
                    idx_w.nodes.insert(node.node_hash, node);
                }
                (idx_w.chunks.len(), idx_w.nodes.len())
            };
            self.refresh_index_stats(ram_chunks, ram_nodes);
            self.spill_if_needed()?;
        }
        Ok(())
    }

    fn rotate_pack_if_needed(&mut self, entry_len: u64) -> Result<()> {
        if self.active_pack_len + entry_len > 64 * 1024 * 1024 && self.active_pack_len > 0 {
            self.active_pack.sync_data()?;
            self.pack_dirty = false;
            let prev_pack_id = self.active_pack_id;
            if !self
                .corrupted_frames
                .iter()
                .any(|cf| cf.pack_id == prev_pack_id)
            {
                write_pack_idx_from_packfile(&self.dir, prev_pack_id)?;
            } else {
                let _ = fs::remove_file(pack_idx_path(&self.dir, prev_pack_id));
            }
            let next_pack_id = prev_pack_id
                .checked_add(1)
                .ok_or_else(|| DbError::Storage("merkle pack id overflow".into()))?;
            let p = pack_path(&self.dir, next_pack_id);
            let existed = p.exists();
            let new_pack = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&p)?;
            if let Err(e) = crate::storage::kernel_io::sync_dir(&self.dir) {
                drop(new_pack);
                if !existed {
                    let _ = fs::remove_file(&p);
                }
                return Err(e.into());
            }
            self.active_pack_id = next_pack_id;
            self.active_pack = new_pack;
            self.active_pack_len = 0;
        }
        Ok(())
    }

    fn write_solid_block_record(
        &mut self,
        pre: &PrecompressedSolidBlock,
        decompressed_cache: Option<Arc<Vec<u8>>>,
        clear_staging: bool,
    ) -> Result<u64> {
        let entry_len = pre.record_bytes.len() as u64;
        self.rotate_pack_if_needed(entry_len)?;
        let block_offset = self.active_pack_len;
        if let Err(e) = self.active_pack.write_all(&pre.record_bytes) {
            let _ = self.active_pack.set_len(block_offset);
            let _ = self.active_pack.seek(SeekFrom::Start(block_offset));
            return Err(e.into());
        }
        self.active_pack_len += entry_len;
        self.pack_dirty = true;
        if self.remote_store.is_some() && pre.record_bytes.len() >= 48 {
            let block_raw_len =
                u32::from_le_bytes(pre.record_bytes[32..36].try_into().unwrap());
            let block_comp_len =
                u32::from_le_bytes(pre.record_bytes[36..40].try_into().unwrap());
            self.buffer_pending_remote_solid(
                self.active_pack_id,
                block_offset,
                PendingRemoteSolidBlock {
                    record_bytes: pre.record_bytes.clone(),
                    block_raw_len,
                    block_comp_len,
                    toc_entries: pre.toc_entries.clone(),
                },
            );
        }
        let solid_pack_id = self.active_pack_id | SOLID_PACK_BIT;
        let real_pack_id = self.active_pack_id;

        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for &(h, inner_off, raw_len) in &pre.toc_entries {
                let cleared = idx_w.corrupted_chunks.remove(&h).is_some();
                let loc = ChunkLocation {
                    pack_id: solid_pack_id,
                    offset: block_offset,
                    compressed_len: inner_off,
                    raw_len,
                };
                if cleared {
                    idx_w.chunks.insert(h, loc);
                } else {
                    idx_w.chunks.entry(h).or_insert(loc);
                }
            }
            if let Some(arc_raw) = decompressed_cache {
                idx_w.solid_cache_insert((real_pack_id, block_offset), arc_raw);
            }
            if clear_staging {
                idx_w.staged_raw.clear();
                idx_w.staged_entries.clear();
                idx_w.staged_index.clear();
                if idx_w.staged_raw.capacity() > SOLID_BLOCK_TARGET_BYTES * 2 {
                    idx_w.staged_raw.shrink_to(SOLID_BLOCK_TARGET_BYTES);
                }
            }
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        for &(h, _, _) in &pre.toc_entries {
            self.queue_erased_journal_unmark(&h);
        }
        self.stats.total_physical_bytes += entry_len;
        self.refresh_index_stats(ram_chunks, ram_nodes);
        self.spill_if_needed()?;
        Ok(entry_len)
    }

    fn write_chunk_raw_passthrough(&mut self, hash: Hash256, raw: &[u8]) -> Result<u64> {
        let compressed = compress_with_codec(raw, CompressionCodec::Raw);
        self.write_chunk_compressed(hash, raw, compressed)
    }

    fn write_chunk_compressed(
        &mut self,
        hash: Hash256,
        raw: &[u8],
        compressed: Vec<u8>,
    ) -> Result<u64> {
        let comp = if let Some(ref kr) = self.key_ring {
            kr.encrypt(&hash.0, &compressed)?
        } else {
            compressed
        };
        let entry_len = 44 + comp.len() as u64;
        // Rotate packfile at 64 MiB: write compact sorted `.idx` sidecar from sealed packfile + fsync dir!
        self.rotate_pack_if_needed(entry_len)?;

        let offset = self.active_pack_len;
        let checksum = crc32c(&comp);
        let mut buf = Vec::with_capacity(entry_len as usize);
        buf.extend_from_slice(&hash.0);
        buf.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf.extend_from_slice(&comp);

        if let Err(e) = self.active_pack.write_all(&buf) {
            let _ = self.active_pack.set_len(offset);
            let _ = self.active_pack.seek(SeekFrom::Start(offset));
            return Err(e.into());
        }
        self.active_pack_len += entry_len;
        self.pack_dirty = true;
        if self.remote_store.is_some() {
            self.buffer_pending_remote_chunk(self.active_pack_id, offset, hash, buf);
        }

        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx_w.corrupted_chunks.remove(&hash);
            idx_w.chunks.insert(
                hash,
                ChunkLocation {
                    pack_id: self.active_pack_id,
                    offset,
                    compressed_len: comp.len() as u32,
                    raw_len: raw.len() as u32,
                },
            );
            idx_w.cache_insert(hash, raw.to_vec());
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.queue_erased_journal_unmark(&hash);
        self.stats.total_physical_bytes += entry_len;
        self.refresh_index_stats(ram_chunks, ram_nodes);
        self.spill_if_needed()?;
        Ok(entry_len)
    }

    fn append_dag_node(&mut self, node: &DagNode) -> Result<()> {
        // Fixed 109-byte record: [node_hash:32][has_parent:1][parent_hash:32][chunk_hash:32][depth:4][tokens:4][crc32c:4]
        let mut rec = [0u8; 109];
        rec[0..32].copy_from_slice(&node.node_hash.0);
        match node.parent_hash {
            Some(p) => {
                rec[32] = 1;
                rec[33..65].copy_from_slice(&p.0);
            }
            None => rec[32] = 0,
        }
        rec[65..97].copy_from_slice(&node.chunk_hash.0);
        rec[97..101].copy_from_slice(&node.depth.to_le_bytes());
        rec[101..105].copy_from_slice(&node.approx_tokens.to_le_bytes());
        let crc = crc32c(&rec[0..105]);
        rec[105..109].copy_from_slice(&crc.to_le_bytes());
        let dag_record_offset = self
            .dag_log
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0)
            .saturating_add(self.pending_dag_buf.len() as u64);
        self.pending_dag_buf.extend_from_slice(&rec);
        if self.remote_store.is_some() {
            self.buffer_pending_remote_dag(dag_record_offset, node.node_hash, rec);
        }
        self.queue_erased_journal_unmark(&node.node_hash);
        self.stats.total_physical_bytes += 109;
        Ok(())
    }
}

impl Drop for MerkleDagStore {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.solid_batch_depth = 0;
        let _ = self.flush_batch(!self.reclaim.pending_erased_unmarks.is_empty());
    }
}

fn pack_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("pack_{id:06}.pak"))
}

fn pack_idx_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("pack_{id:06}.idx"))
}

/// Spill hot startup maps to `DiskHashIndex`es and clear them to keep startup RAM strictly bounded.
fn spill_maps_to_disk(
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    nodes: &mut HashMap<Hash256, DagNode>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    node_disk_idx: &DiskHashIndex<DAG_NODE_VSIZE>,
    max_ram: usize,
) -> Result<()> {
    if !chunks.is_empty() {
        let batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = chunks
            .iter()
            .map(|(h, loc)| (h.0, loc.encode_fixed()))
            .collect();
        chunk_disk_idx.insert_batch(&batch)?;
        chunks.clear();
        chunks.shrink_to(max_ram.min(4_096));
    }
    if !nodes.is_empty() {
        let batch: Vec<([u8; 32], [u8; DAG_NODE_VSIZE])> = nodes
            .iter()
            .map(|(h, node)| (h.0, node.encode_fixed()))
            .collect();
        node_disk_idx.insert_batch(&batch)?;
        nodes.clear();
        nodes.shrink_to(max_ram.min(4_096));
    }
    Ok(())
}

/// Write a compact sorted `.idx` sidecar (`48B/entry + CRC32C`, `TID2` supporting both legacy
/// single chunks and solid Zstd block chunks) directly from a sealed packfile header/TOC scan
/// WITHOUT decompressing any payloads!
fn write_pack_idx_from_packfile(dir: &Path, pack_id: u32) -> Result<()> {
    let p = pack_path(dir, pack_id);
    let mut f = File::open(&p)?;
    let file_len = f.metadata()?.len();
    let mut entries: Vec<(Hash256, ChunkLocation)> = Vec::new();
    let mut pos = 0u64;
    let mut hdr = [0u8; 44];
    while pos + 44 <= file_len {
        f.seek(SeekFrom::Start(pos))?;
        f.read_exact(&mut hdr)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&hdr[0..32]);
        let raw_len = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
        let comp_len = u32::from_le_bytes(hdr[36..40].try_into().unwrap());
        let Some(end) = pos.checked_add(44).and_then(|v| v.checked_add(comp_len as u64)) else {
            break;
        };
        if end > file_len {
            break;
        }
        if h == SOLID_BLOCK_SENTINEL {
            if comp_len < 4 {
                break;
            }
            let mut cnt_buf = [0u8; 4];
            f.read_exact(&mut cnt_buf)?;
            let toc_count = u32::from_le_bytes(cnt_buf) as usize;
            let toc_bytes = toc_count.saturating_mul(40);
            if 4 + toc_bytes > comp_len as usize {
                break;
            }
            let mut toc = vec![0u8; toc_bytes];
            f.read_exact(&mut toc)?;
            let solid_pid = pack_id | SOLID_PACK_BIT;
            for i in 0..toc_count {
                let base = i * 40;
                let mut ch = [0u8; 32];
                ch.copy_from_slice(&toc[base..base + 32]);
                let inner_off = u32::from_le_bytes(toc[base + 32..base + 36].try_into().unwrap());
                let chunk_raw = u32::from_le_bytes(toc[base + 36..base + 40].try_into().unwrap());
                entries.push((
                    Hash256(ch),
                    ChunkLocation {
                        pack_id: solid_pid,
                        offset: pos,
                        compressed_len: inner_off,
                        raw_len: chunk_raw,
                    },
                ));
            }
        } else if h == SOLID_DICT_BLOCK_SENTINEL {
            if (comp_len as usize) < ZDF2_HEADER_LEN {
                break;
            }
            let mut zhdr = [0u8; ZDF2_HEADER_LEN];
            f.read_exact(&mut zhdr)?;
            if &zhdr[0..4] != ZDF2_MAGIC {
                break;
            }
            let toc_rel_off = u32::from_le_bytes(zhdr[4..8].try_into().unwrap()) as usize;
            if toc_rel_off < ZDF2_HEADER_LEN || toc_rel_off + 4 > comp_len as usize {
                break;
            }
            f.seek(SeekFrom::Start(pos + 44 + (toc_rel_off as u64)))?;
            let mut cnt_buf = [0u8; 4];
            f.read_exact(&mut cnt_buf)?;
            let toc_count = u32::from_le_bytes(cnt_buf) as usize;
            let toc_bytes = toc_count.saturating_mul(40);
            if toc_rel_off.saturating_add(4).saturating_add(toc_bytes) > comp_len as usize {
                break;
            }
            let mut toc = vec![0u8; toc_bytes];
            f.read_exact(&mut toc)?;
            let solid_pid = pack_id | SOLID_PACK_BIT;
            for i in 0..toc_count {
                let base = i * 40;
                let mut ch = [0u8; 32];
                ch.copy_from_slice(&toc[base..base + 32]);
                let inner_off = u32::from_le_bytes(toc[base + 32..base + 36].try_into().unwrap());
                let chunk_raw = u32::from_le_bytes(toc[base + 36..base + 40].try_into().unwrap());
                entries.push((
                    Hash256(ch),
                    ChunkLocation {
                        pack_id: solid_pid,
                        offset: pos,
                        compressed_len: inner_off,
                        raw_len: chunk_raw,
                    },
                ));
            }
        } else {
            entries.push((
                Hash256(h),
                ChunkLocation {
                    pack_id,
                    offset: pos,
                    compressed_len: comp_len,
                    raw_len,
                },
            ));
        }
        pos = end;
    }
    let buf = encode_pack_idx_v2(&mut entries);
    let tmp = dir.join(format!("pack_{pack_id:06}.idx.tmp"));
    let dst = pack_idx_path(dir, pack_id);
    {
        let mut out = File::create(&tmp)?;
        out.write_all(&buf)?;
        out.sync_data()?;
    }
    fs::rename(&tmp, &dst)?;
    if let Ok(df) = crate::storage::kernel_io::DirSync::open(dir) {
        df.sync_all()?;
    }
    Ok(())
}

fn encode_pack_idx_v2(entries: &mut [(Hash256, ChunkLocation)]) -> Vec<u8> {
    entries.sort_by_key(|(h, _)| h.0);
    let mut buf = Vec::with_capacity(12 + entries.len() * 48);
    buf.extend_from_slice(b"TID2");
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for &(h, loc) in entries.iter() {
        buf.extend_from_slice(&h.0);
        let enc_off = if (loc.pack_id & SOLID_PACK_BIT) != 0 {
            loc.offset | IDX_SOLID_OFFSET_BIT
        } else {
            loc.offset
        };
        buf.extend_from_slice(&enc_off.to_le_bytes());
        buf.extend_from_slice(&loc.raw_len.to_le_bytes());
        buf.extend_from_slice(&loc.compressed_len.to_le_bytes());
    }
    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

/// Re-encrypt a plaintext legacy v1 monolithic solid block (`SOLID_BLOCK_SENTINEL`) under `ring`
/// without decompressing its Zstd payload, preserving TOC offsets and raw chunk lengths.
#[allow(clippy::type_complexity)]
fn reencrypt_solid_block_v1_record(
    label: &str,
    raw_len: u32,
    payload: &[u8],
    ring: &KeyRing,
) -> Result<(Vec<u8>, Vec<(Hash256, u32, u32)>)> {
    if raw_len as usize > MAX_SOLID_BLOCK_RAW_BYTES {
        return Err(DbError::Corruption(format!(
            "{label}: solid block raw_len {raw_len} exceeds safety cap {MAX_SOLID_BLOCK_RAW_BYTES}"
        )));
    }
    if payload.len() < 4 {
        return Err(DbError::Corruption(format!(
            "{label}: truncated solid block header"
        )));
    }
    let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
    let toc_bytes = toc_count
        .checked_mul(40)
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| DbError::Corruption(format!("{label}: solid block TOC overflow")))?;
    if toc_bytes > payload.len() {
        return Err(DbError::Corruption(format!(
            "{label}: truncated solid block TOC"
        )));
    }
    let mut toc_entries = Vec::with_capacity(toc_count);
    for i in 0..toc_count {
        let base = 4 + i * 40;
        let mut ch = [0u8; 32];
        ch.copy_from_slice(&payload[base..base + 32]);
        let inner_off = u32::from_le_bytes(payload[base + 32..base + 36].try_into().unwrap());
        let chunk_raw = u32::from_le_bytes(payload[base + 36..base + 40].try_into().unwrap());
        toc_entries.push((Hash256(ch), inner_off, chunk_raw));
    }
    let aad = toc_entries
        .first()
        .map(|(h, _, _)| h.0)
        .unwrap_or(SOLID_BLOCK_SENTINEL);
    let zstd_slice = &payload[toc_bytes..];
    if crate::crypto::aead::is_aead_envelope(zstd_slice) {
        return Err(DbError::Corruption(format!(
            "{label}: solid block payload is already AEAD-encrypted"
        )));
    }
    let enc_comp = ring.encrypt(&aad, zstd_slice)?;
    let new_payload_len = toc_bytes
        .checked_add(enc_comp.len())
        .ok_or_else(|| DbError::PayloadTooLarge("solid Merkle record length overflow".into()))?;
    let new_payload_len_u32 = u32::try_from(new_payload_len)
        .map_err(|_| DbError::PayloadTooLarge("solid Merkle record exceeds u32::MAX".into()))?;

    let mut new_payload = Vec::with_capacity(new_payload_len);
    new_payload.extend_from_slice(&payload[0..toc_bytes]);
    new_payload.extend_from_slice(&enc_comp);
    let checksum = crc32c(&new_payload);

    let mut record_bytes = Vec::with_capacity(44 + new_payload.len());
    record_bytes.extend_from_slice(&SOLID_BLOCK_SENTINEL);
    record_bytes.extend_from_slice(&raw_len.to_le_bytes());
    record_bytes.extend_from_slice(&new_payload_len_u32.to_le_bytes());
    record_bytes.extend_from_slice(&checksum.to_le_bytes());
    record_bytes.extend_from_slice(&new_payload);
    Ok((record_bytes, toc_entries))
}

/// Re-encrypt a plaintext `ZDF2` seekable trained-dictionary solid block
/// (`SOLID_DICT_BLOCK_SENTINEL`) under `ring` without decompressing its dictionary or frames,
/// sealing both the dictionary (bound to `aad_hash`) and every seekable frame (bound to
/// `zdf2_frame_aad(&aad_hash, frame_idx)`), and recomputing frame/header/record checksums.
#[allow(clippy::type_complexity)]
fn reencrypt_zdf2_block_record(
    label: &str,
    raw_len: u32,
    payload: &[u8],
    ring: &KeyRing,
) -> Result<(Vec<u8>, Vec<(Hash256, u32, u32)>)> {
    if raw_len as usize > MAX_SOLID_BLOCK_RAW_BYTES {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 block_raw_len {raw_len} exceeds safety cap"
        )));
    }
    if payload.len() < ZDF2_HEADER_LEN || &payload[0..4] != ZDF2_MAGIC {
        return Err(DbError::Corruption(format!(
            "{label}: invalid or truncated ZDF2 header"
        )));
    }
    let toc_rel_off = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
    let frames_rel_off = u32::from_le_bytes(payload[8..12].try_into().unwrap()) as usize;
    let dict_raw_len = u32::from_le_bytes(payload[12..16].try_into().unwrap());
    let dict_comp_len = u32::from_le_bytes(payload[16..20].try_into().unwrap()) as usize;
    let frame_count = u32::from_le_bytes(payload[20..24].try_into().unwrap()) as usize;
    let mut aad_hash = [0u8; 32];
    aad_hash.copy_from_slice(&payload[24..56]);
    let stored_meta_crc = u32::from_le_bytes(payload[56..60].try_into().unwrap());

    if frame_count == 0 || frame_count > MAX_SEEKABLE_FRAMES {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame_count {frame_count} out of safe bounds"
        )));
    }
    if dict_raw_len as usize > MAX_DICT_RAW_BYTES {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 dict_raw_len {dict_raw_len} exceeds cap {MAX_DICT_RAW_BYTES}"
        )));
    }
    let table_bytes = frame_count
        .checked_mul(ZDF2_FRAME_ENTRY_LEN)
        .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frame table overflow")))?;
    let expected_frames_off = ZDF2_HEADER_LEN
        .checked_add(table_bytes)
        .and_then(|v| v.checked_add(dict_comp_len))
        .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frames_rel_off overflow")))?;
    if frames_rel_off != expected_frames_off || toc_rel_off < frames_rel_off || toc_rel_off > payload.len() {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 header offsets inconsistent"
        )));
    }
    let calc_meta_crc = crc32c_append(
        crc32c(&payload[0..56]),
        &payload[ZDF2_HEADER_LEN..frames_rel_off],
    );
    if calc_meta_crc != stored_meta_crc {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 metadata CRC32C mismatch"
        )));
    }

    let toc_entries = parse_seekable_dict_block_toc(payload)?;
    let toc_slice = &payload[toc_rel_off..];

    let dict_start = ZDF2_HEADER_LEN + table_bytes;
    let dict_plain = &payload[dict_start..frames_rel_off];
    let new_dict_stored = if dict_raw_len > 0 {
        if dict_plain.is_empty() {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 dict_raw_len={dict_raw_len} but dict_comp_len=0"
            )));
        }
        if crate::crypto::aead::is_aead_envelope(dict_plain) {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 dictionary is already AEAD-encrypted"
            )));
        }
        ring.encrypt(&aad_hash, dict_plain)?
    } else {
        if !dict_plain.is_empty() {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 dict_raw_len=0 but dict_comp_len={}",
                dict_plain.len()
            )));
        }
        Vec::new()
    };

    let frames_body_len = toc_rel_off - frames_rel_off;
    let mut new_frame_entries: Vec<SeekableFrameEntry> = Vec::with_capacity(frame_count);
    let mut new_frames_body: Vec<u8> = Vec::with_capacity(frames_body_len + frame_count * 48);
    let mut expected_raw_start = 0u32;

    for fi in 0..frame_count {
        let base = ZDF2_HEADER_LEN + fi * ZDF2_FRAME_ENTRY_LEN;
        let raw_start = u32::from_le_bytes(payload[base..base + 4].try_into().unwrap());
        let f_raw_len = u32::from_le_bytes(payload[base + 4..base + 8].try_into().unwrap());
        let comp_off = u32::from_le_bytes(payload[base + 8..base + 12].try_into().unwrap()) as usize;
        let f_comp_len = u32::from_le_bytes(payload[base + 12..base + 16].try_into().unwrap()) as usize;
        let f_crc = u32::from_le_bytes(payload[base + 16..base + 20].try_into().unwrap());

        if raw_start != expected_raw_start {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} non-contiguous raw_start {raw_start} != {expected_raw_start}"
            )));
        }
        expected_raw_start = expected_raw_start
            .checked_add(f_raw_len)
            .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 raw_len overflow")))?;
        let comp_end = comp_off
            .checked_add(f_comp_len)
            .ok_or_else(|| DbError::Corruption(format!("{label}: ZDF2 frame range overflow")))?;
        if comp_end > frames_body_len {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} exceeds frames_body_len"
            )));
        }
        let fplain = &payload[frames_rel_off + comp_off..frames_rel_off + comp_end];
        if crc32c(fplain) != f_crc {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} CRC32C mismatch"
            )));
        }
        if crate::crypto::aead::is_aead_envelope(fplain) {
            return Err(DbError::Corruption(format!(
                "{label}: ZDF2 frame {fi} is already AEAD-encrypted"
            )));
        }
        let faad = zdf2_frame_aad(&aad_hash, fi);
        let fenc = ring.encrypt(&faad, fplain)?;
        let new_comp_off = u32::try_from(new_frames_body.len())
            .map_err(|_| DbError::PayloadTooLarge("ZDF2 frames_body exceeds u32::MAX".into()))?;
        let new_comp_len = u32::try_from(fenc.len())
            .map_err(|_| DbError::PayloadTooLarge("ZDF2 frame exceeds u32::MAX".into()))?;
        let new_frame_crc = crc32c(&fenc);
        new_frames_body.extend_from_slice(&fenc);
        new_frame_entries.push(SeekableFrameEntry {
            raw_start,
            raw_len: f_raw_len,
            comp_off: new_comp_off,
            comp_len: new_comp_len,
            frame_crc32c: new_frame_crc,
        });
    }
    if expected_raw_start != raw_len {
        return Err(DbError::Corruption(format!(
            "{label}: ZDF2 frame raw total {expected_raw_start} != block_raw_len {raw_len}"
        )));
    }

    let new_frames_rel_off = ZDF2_HEADER_LEN
        .checked_add(table_bytes)
        .and_then(|v| v.checked_add(new_dict_stored.len()))
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 frames_rel_off overflow".into()))?;
    let new_toc_rel_off = new_frames_rel_off
        .checked_add(new_frames_body.len())
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 toc_rel_off overflow".into()))?;
    let new_payload_len = new_toc_rel_off
        .checked_add(toc_slice.len())
        .ok_or_else(|| DbError::PayloadTooLarge("ZDF2 payload length overflow".into()))?;
    let new_payload_len_u32 = u32::try_from(new_payload_len)
        .map_err(|_| DbError::PayloadTooLarge("ZDF2 payload exceeds u32::MAX".into()))?;
    let new_dict_comp_len_u32 = u32::try_from(new_dict_stored.len())
        .map_err(|_| DbError::PayloadTooLarge("ZDF2 dict exceeds u32::MAX".into()))?;

    let mut new_payload = Vec::with_capacity(new_payload_len);
    new_payload.extend_from_slice(ZDF2_MAGIC);
    new_payload.extend_from_slice(&(new_toc_rel_off as u32).to_le_bytes());
    new_payload.extend_from_slice(&(new_frames_rel_off as u32).to_le_bytes());
    new_payload.extend_from_slice(&dict_raw_len.to_le_bytes());
    new_payload.extend_from_slice(&new_dict_comp_len_u32.to_le_bytes());
    new_payload.extend_from_slice(&(new_frame_entries.len() as u32).to_le_bytes());
    new_payload.extend_from_slice(&aad_hash);
    new_payload.extend_from_slice(&0u32.to_le_bytes());
    for f in &new_frame_entries {
        new_payload.extend_from_slice(&f.raw_start.to_le_bytes());
        new_payload.extend_from_slice(&f.raw_len.to_le_bytes());
        new_payload.extend_from_slice(&f.comp_off.to_le_bytes());
        new_payload.extend_from_slice(&f.comp_len.to_le_bytes());
        new_payload.extend_from_slice(&f.frame_crc32c.to_le_bytes());
    }
    new_payload.extend_from_slice(&new_dict_stored);
    let new_meta_crc = crc32c_append(
        crc32c(&new_payload[0..56]),
        &new_payload[ZDF2_HEADER_LEN..new_frames_rel_off],
    );
    new_payload[56..60].copy_from_slice(&new_meta_crc.to_le_bytes());
    new_payload.extend_from_slice(&new_frames_body);
    new_payload.extend_from_slice(toc_slice);
    debug_assert_eq!(new_payload.len(), new_payload_len);
    let checksum = crc32c(&new_payload);

    let mut record_bytes = Vec::with_capacity(44 + new_payload.len());
    record_bytes.extend_from_slice(&SOLID_DICT_BLOCK_SENTINEL);
    record_bytes.extend_from_slice(&raw_len.to_le_bytes());
    record_bytes.extend_from_slice(&new_payload_len_u32.to_le_bytes());
    record_bytes.extend_from_slice(&checksum.to_le_bytes());
    record_bytes.extend_from_slice(&new_payload);
    Ok((record_bytes, toc_entries))
}

/// Validate and re-encrypt every record in a plaintext `pack_NNNNNN.pak` into `dst_path` under
/// `ring`, recording updated `ChunkLocation`s into `new_locations` and `pack_entries`, and
/// fsyncing `dst_path` before returning its exact byte length.
fn reencrypt_packfile_to_staged(
    src_path: &Path,
    dst_path: &Path,
    pack_id: u32,
    ring: &KeyRing,
    new_locations: &mut HashMap<Hash256, ChunkLocation>,
    pack_entries: &mut Vec<(Hash256, ChunkLocation)>,
) -> Result<u64> {
    let data = fs::read(src_path)?;
    let pack_name = format!("pack_{pack_id:06}.pak");
    let mut out_writer = std::io::BufWriter::new(File::create(dst_path)?);
    let mut pos = 0usize;
    let mut out_offset = 0u64;

    while pos < data.len() {
        if pos + 44 > data.len() {
            return Err(DbError::Corruption(format!(
                "{pack_name}: truncated frame header at offset {pos}"
            )));
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let raw_len = u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap());
        let comp_len = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let end = pos
            .checked_add(44)
            .and_then(|v| v.checked_add(comp_len as usize))
            .ok_or_else(|| {
                DbError::Corruption(format!("{pack_name}: frame length overflow at offset {pos}"))
            })?;
        if end > data.len() {
            return Err(DbError::Corruption(format!(
                "{pack_name}: truncated frame payload at offset {pos} (comp_len={comp_len})"
            )));
        }
        let payload = &data[pos + 44..end];
        if crc32c(payload) != expected_crc {
            return Err(DbError::Corruption(format!(
                "{pack_name}: frame CRC32C mismatch at offset {pos}"
            )));
        }
        let label = format!("{pack_name}@{pos}");
        if h == SOLID_BLOCK_SENTINEL {
            let (record_bytes, toc_entries) =
                reencrypt_solid_block_v1_record(&label, raw_len, payload, ring)?;
            out_writer.write_all(&record_bytes)?;
            let solid_pid = pack_id | SOLID_PACK_BIT;
            for (ch, inner_off, chunk_raw) in toc_entries {
                let loc = ChunkLocation {
                    pack_id: solid_pid,
                    offset: out_offset,
                    compressed_len: inner_off,
                    raw_len: chunk_raw,
                };
                pack_entries.push((ch, loc));
                new_locations.insert(ch, loc);
            }
            out_offset = out_offset
                .checked_add(record_bytes.len() as u64)
                .ok_or_else(|| DbError::PayloadTooLarge("packfile offset overflow".into()))?;
        } else if h == SOLID_DICT_BLOCK_SENTINEL {
            let (record_bytes, toc_entries) =
                reencrypt_zdf2_block_record(&label, raw_len, payload, ring)?;
            out_writer.write_all(&record_bytes)?;
            let solid_pid = pack_id | SOLID_PACK_BIT;
            for (ch, inner_off, chunk_raw) in toc_entries {
                let loc = ChunkLocation {
                    pack_id: solid_pid,
                    offset: out_offset,
                    compressed_len: inner_off,
                    raw_len: chunk_raw,
                };
                pack_entries.push((ch, loc));
                new_locations.insert(ch, loc);
            }
            out_offset = out_offset
                .checked_add(record_bytes.len() as u64)
                .ok_or_else(|| DbError::PayloadTooLarge("packfile offset overflow".into()))?;
        } else {
            if crate::crypto::aead::is_aead_envelope(payload) {
                return Err(DbError::Corruption(format!(
                    "{label}: chunk {} is already AEAD-encrypted",
                    Hash256(h).to_hex()
                )));
            }
            let enc = ring.encrypt(&h, payload)?;
            let new_comp_len = u32::try_from(enc.len())
                .map_err(|_| DbError::PayloadTooLarge("encrypted chunk exceeds u32::MAX".into()))?;
            let new_crc = crc32c(&enc);
            let mut hdr = [0u8; 44];
            hdr[0..32].copy_from_slice(&h);
            hdr[32..36].copy_from_slice(&raw_len.to_le_bytes());
            hdr[36..40].copy_from_slice(&new_comp_len.to_le_bytes());
            hdr[40..44].copy_from_slice(&new_crc.to_le_bytes());
            out_writer.write_all(&hdr)?;
            out_writer.write_all(&enc)?;
            let ch = Hash256(h);
            let loc = ChunkLocation {
                pack_id,
                offset: out_offset,
                compressed_len: new_comp_len,
                raw_len,
            };
            pack_entries.push((ch, loc));
            new_locations.insert(ch, loc);
            out_offset = out_offset
                .checked_add(44u64.saturating_add(enc.len() as u64))
                .ok_or_else(|| DbError::PayloadTooLarge("packfile offset overflow".into()))?;
        }
        pos = end;
    }

    let out_file = out_writer.into_inner().map_err(|e| e.into_error())?;
    out_file.sync_data()?;
    Ok(out_offset)
}

fn verify_pack_frame_crc_at(path: &Path, offset: u64) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if offset.saturating_add(44) > file_len {
        return false;
    }
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }
    let mut hdr = [0u8; 44];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    let comp_len = u32::from_le_bytes(hdr[36..40].try_into().unwrap()) as usize;
    let expected_crc = u32::from_le_bytes(hdr[40..44].try_into().unwrap());
    let Some(end) = offset.checked_add(44).and_then(|v| v.checked_add(comp_len as u64)) else {
        return false;
    };
    if end > file_len {
        return false;
    }
    let mut payload = vec![0u8; comp_len];
    if f.read_exact(&mut payload).is_err() {
        return false;
    }
    crc32c(&payload) == expected_crc
}

#[allow(clippy::too_many_arguments)]
fn try_load_pack_idx(
    dir: &Path,
    pack_id: u32,
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    max_ram: usize,
    stats: &mut MerkleDagStats,
    corrupted_chunks: &mut HashMap<Hash256, String>,
) -> Result<bool> {
    let p = pack_idx_path(dir, pack_id);
    let Ok(data) = fs::read(&p) else {
        return Ok(false);
    };
    if data.len() < 12 || (&data[0..4] != b"TIDX" && &data[0..4] != b"TID2") {
        return Ok(false);
    }
    let is_v2 = &data[0..4] == b"TID2";
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Ok(false);
    }
    let count = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let Some(expected_len) = count
        .checked_mul(48)
        .and_then(|v| v.checked_add(12))
    else {
        return Ok(false);
    };
    if expected_len != data.len() {
        return Ok(false);
    }
    let pak_path = pack_path(dir, pack_id);
    let mut verified_offsets: HashMap<u64, bool> = HashMap::new();
    for i in 0..count {
        let base = 8 + i * 48;
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[base..base + 32]);
        let enc_offset = u64::from_le_bytes(data[base + 32..base + 40].try_into().unwrap());
        let (eff_pack_id, offset) = if is_v2 && (enc_offset & IDX_SOLID_OFFSET_BIT) != 0 {
            (pack_id | SOLID_PACK_BIT, enc_offset & !IDX_SOLID_OFFSET_BIT)
        } else {
            (pack_id, enc_offset)
        };
        let raw_len = u32::from_le_bytes(data[base + 40..base + 44].try_into().unwrap());
        let compressed_len = u32::from_le_bytes(data[base + 44..base + 48].try_into().unwrap());
        let h256 = Hash256(h);
        let is_quarantined = corrupted_chunks.contains_key(&h256);
        let cleared_quarantine = if is_quarantined {
            let healthy = *verified_offsets
                .entry(offset)
                .or_insert_with(|| verify_pack_frame_crc_at(&pak_path, offset));
            if healthy {
                corrupted_chunks.remove(&h256);
                true
            } else {
                false
            }
        } else {
            false
        };
        if is_quarantined && !cleared_quarantine {
            continue;
        }
        if cleared_quarantine || !chunk_disk_idx.contains(&h)? {
            chunks.insert(
                h256,
                ChunkLocation {
                    pack_id: eff_pack_id,
                    offset,
                    compressed_len,
                    raw_len,
                },
            );
            if chunks.len() > max_ram {
                let batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = chunks
                    .iter()
                    .map(|(k, loc)| (k.0, loc.encode_fixed()))
                    .collect();
                chunk_disk_idx.insert_batch(&batch)?;
                chunks.clear();
                chunks.shrink_to(max_ram.min(4_096));
            }
        }
        if !is_v2 {
            stats.total_physical_bytes += (44 + compressed_len) as u64;
        }
        stats.total_logical_bytes += raw_len as u64;
    }
    if is_v2 {
        let pak_len = fs::metadata(pack_path(dir, pack_id))
            .map(|m| m.len())
            .unwrap_or(0);
        stats.total_physical_bytes += pak_len;
    }
    Ok(true)
}

fn list_pack_ids(dir: &Path) -> Result<Vec<u32>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("pack_").and_then(|s| s.strip_suffix(".pak"))
            && let Ok(id) = rest.parse::<u32>() {
                ids.push(id);
            }
    }
    Ok(ids)
}

fn remote_pack_key(prefix: &str, pack_id: u32) -> String {
    format!("{prefix}/merkle/packs/pack_{pack_id:08}.tpak")
}

fn remote_pack_tidx_key(prefix: &str, pack_id: u32) -> String {
    format!("{prefix}/merkle/packs/pack_{pack_id:08}.tidx")
}

fn parse_remote_pack_id_from_key(key: &str, suffix: &str) -> Option<u32> {
    let fname = key.rsplit('/').next()?;
    let inner = fname.strip_prefix("pack_")?.strip_suffix(suffix)?;
    inner.parse::<u32>().ok()
}

fn encode_remote_pack_tidx(
    pack_id: u32,
    chunks: &[(Hash256, RemoteChunkLoc)],
    dags: &[(Hash256, RemoteDagLoc)],
    solid_blocks: &[RemoteSolidBlockLoc],
) -> Vec<u8> {
    if solid_blocks.is_empty() {
        let mut buf = Vec::with_capacity(24 + chunks.len() * 48 + dags.len() * 40);
        buf.extend_from_slice(REMOTE_TIDX_MAGIC);
        buf.extend_from_slice(&REMOTE_TIDX_VERSION.to_le_bytes());
        buf.extend_from_slice(&pack_id.to_le_bytes());
        buf.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(dags.len() as u32).to_le_bytes());
        for (h, loc) in chunks {
            buf.extend_from_slice(&h.0);
            buf.extend_from_slice(&loc.offset.to_le_bytes());
            buf.extend_from_slice(&loc.raw_len.to_le_bytes());
            buf.extend_from_slice(&loc.comp_len.to_le_bytes());
        }
        for (h, loc) in dags {
            buf.extend_from_slice(&h.0);
            buf.extend_from_slice(&loc.offset.to_le_bytes());
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        return buf;
    }

    let mut off_to_idx: HashMap<u64, u32> = HashMap::with_capacity(solid_blocks.len());
    for (idx, sb) in solid_blocks.iter().enumerate() {
        off_to_idx.insert(sb.offset, idx as u32);
    }
    let mut standalone: Vec<&(Hash256, RemoteChunkLoc)> = Vec::new();
    let mut solid_chunks: Vec<(Hash256, u32, u32, u32)> = Vec::with_capacity(chunks.len());
    for entry in chunks {
        if (entry.1.pack_id & SOLID_PACK_BIT) != 0 {
            if let Some(&bidx) = off_to_idx.get(&entry.1.offset) {
                solid_chunks.push((entry.0, bidx, entry.1.comp_len, entry.1.raw_len));
            }
        } else {
            standalone.push(entry);
        }
    }

    let mut buf = Vec::with_capacity(
        32 + standalone.len() * 48
            + dags.len() * 40
            + solid_blocks.len() * 16
            + solid_chunks.len() * 44,
    );
    buf.extend_from_slice(REMOTE_TIDX_MAGIC);
    buf.extend_from_slice(&REMOTE_TIDX_VERSION_V2.to_le_bytes());
    buf.extend_from_slice(&pack_id.to_le_bytes());
    buf.extend_from_slice(&(standalone.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(dags.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(solid_blocks.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(solid_chunks.len() as u32).to_le_bytes());
    for (h, loc) in standalone {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&loc.offset.to_le_bytes());
        buf.extend_from_slice(&loc.raw_len.to_le_bytes());
        buf.extend_from_slice(&loc.comp_len.to_le_bytes());
    }
    for (h, loc) in dags {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&loc.offset.to_le_bytes());
    }
    for sb in solid_blocks {
        buf.extend_from_slice(&sb.offset.to_le_bytes());
        buf.extend_from_slice(&sb.block_raw_len.to_le_bytes());
        buf.extend_from_slice(&sb.block_comp_len.to_le_bytes());
    }
    for (h, bidx, inner_off, raw_len) in solid_chunks {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&bidx.to_le_bytes());
        buf.extend_from_slice(&inner_off.to_le_bytes());
        buf.extend_from_slice(&raw_len.to_le_bytes());
    }
    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

fn decode_remote_pack_tidx(data: &[u8]) -> Result<DecodedRemotePack> {
    if data.len() < 24 || &data[0..4] != REMOTE_TIDX_MAGIC {
        return Err(DbError::Corruption("invalid remote Merkle .tidx magic".into()));
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if ver != REMOTE_TIDX_VERSION && ver != REMOTE_TIDX_VERSION_V2 {
        return Err(DbError::Corruption(format!(
            "unsupported remote Merkle .tidx version {ver}"
        )));
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Err(DbError::Corruption(
            "remote Merkle .tidx CRC32C mismatch".into(),
        ));
    }
    let pack_id = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let dag_count = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let (solid_block_count, solid_chunk_count, header_len) = if ver == REMOTE_TIDX_VERSION_V2 {
        if data.len() < 32 {
            return Err(DbError::Corruption("truncated remote Merkle .tidx v2 header".into()));
        }
        (
            u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize,
            u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize,
            28usize,
        )
    } else {
        (0usize, 0usize, 20usize)
    };
    let expected_len = (header_len + 4)
        .checked_add(
            chunk_count
                .checked_mul(48)
                .ok_or_else(|| DbError::Corruption("remote Merkle .tidx chunk overflow".into()))?,
        )
        .and_then(|v| dag_count.checked_mul(40).and_then(|d| v.checked_add(d)))
        .and_then(|v| solid_block_count.checked_mul(16).and_then(|d| v.checked_add(d)))
        .and_then(|v| solid_chunk_count.checked_mul(44).and_then(|d| v.checked_add(d)))
        .ok_or_else(|| DbError::Corruption("remote Merkle .tidx length overflow".into()))?;
    if expected_len != data.len() {
        return Err(DbError::Corruption(format!(
            "remote Merkle .tidx length {} != expected {expected_len}",
            data.len()
        )));
    }
    let mut pos = header_len;
    let mut chunks = Vec::with_capacity(chunk_count.saturating_add(solid_chunk_count));
    for _ in 0..chunk_count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let offset = u64::from_le_bytes(data[pos + 32..pos + 40].try_into().unwrap());
        let raw_len = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let comp_len = u32::from_le_bytes(data[pos + 44..pos + 48].try_into().unwrap());
        pos += 48;
        chunks.push((
            Hash256(h),
            RemoteChunkLoc {
                pack_id,
                offset,
                raw_len,
                comp_len,
            },
        ));
    }
    let mut dags = Vec::with_capacity(dag_count);
    for _ in 0..dag_count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let offset = u64::from_le_bytes(data[pos + 32..pos + 40].try_into().unwrap());
        pos += 40;
        dags.push((Hash256(h), RemoteDagLoc { pack_id, offset }));
    }
    let mut solid_blocks = Vec::with_capacity(solid_block_count);
    for _ in 0..solid_block_count {
        let offset = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        let block_raw_len = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
        let block_comp_len = u32::from_le_bytes(data[pos + 12..pos + 16].try_into().unwrap());
        pos += 16;
        solid_blocks.push(RemoteSolidBlockLoc {
            offset,
            block_raw_len,
            block_comp_len,
        });
    }
    let solid_pid = pack_id | SOLID_PACK_BIT;
    for _ in 0..solid_chunk_count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let block_idx = u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap()) as usize;
        let inner_off = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap());
        let raw_len = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        pos += 44;
        let sb = solid_blocks.get(block_idx).ok_or_else(|| {
            DbError::Corruption(format!(
                "remote Merkle .tidx solid block_idx {block_idx} out of bounds ({})",
                solid_blocks.len()
            ))
        })?;
        chunks.push((
            Hash256(h),
            RemoteChunkLoc {
                pack_id: solid_pid,
                offset: sb.offset,
                raw_len,
                comp_len: inner_off,
            },
        ));
    }
    Ok((pack_id, chunks, dags, solid_blocks))
}

fn decode_remote_dag_record(expected_hash: Hash256, rec: &[u8]) -> Result<DagNode> {
    if rec.len() != 109 {
        return Err(DbError::Corruption(format!(
            "remote DAG node {} invalid size {}",
            expected_hash.to_hex(),
            rec.len()
        )));
    }
    if rec[32] > 1 {
        return Err(DbError::Corruption(format!(
            "remote DAG node {} invalid parent flag {}",
            expected_hash.to_hex(),
            rec[32]
        )));
    }
    let expected_crc = u32::from_le_bytes(rec[105..109].try_into().unwrap());
    if crc32c(&rec[0..105]) != expected_crc {
        return Err(DbError::Corruption(format!(
            "remote DAG node {} CRC32C mismatch",
            expected_hash.to_hex()
        )));
    }
    let mut nh = [0u8; 32];
    nh.copy_from_slice(&rec[0..32]);
    if nh != expected_hash.0 {
        return Err(DbError::Corruption(format!(
            "remote DAG node hash mismatch: expected {}, got {}",
            expected_hash.to_hex(),
            Hash256(nh).to_hex()
        )));
    }
    let parent_hash = if rec[32] == 1 {
        let mut ph = [0u8; 32];
        ph.copy_from_slice(&rec[33..65]);
        Some(Hash256(ph))
    } else {
        None
    };
    let mut ch = [0u8; 32];
    ch.copy_from_slice(&rec[65..97]);
    let mut hasher = Blake3Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(&parent_hash.unwrap_or(Hash256::ZERO).0);
    hasher.update(&ch);
    let computed = hasher.finalize();
    if computed != expected_hash.0 {
        return Err(DbError::Corruption(format!(
            "remote DAG node {} BLAKE3 commitment mismatch (computed {})",
            expected_hash.to_hex(),
            Hash256(computed).to_hex()
        )));
    }
    let depth = u32::from_le_bytes(rec[97..101].try_into().unwrap());
    let approx_tokens = u32::from_le_bytes(rec[101..105].try_into().unwrap());
    Ok(DagNode {
        node_hash: Hash256(nh),
        parent_hash,
        chunk_hash: Hash256(ch),
        depth,
        approx_tokens,
    })
}

fn decode_remote_dag_record_any(rec: &[u8]) -> Result<DagNode> {
    if rec.len() != 109 || rec[32] > 1 {
        return Err(DbError::Corruption(format!(
            "remote DAG node invalid size or parent flag (len={})",
            rec.len()
        )));
    }
    let mut nh = [0u8; 32];
    nh.copy_from_slice(&rec[0..32]);
    decode_remote_dag_record(Hash256(nh), rec)
}

struct RefreshRemotePackOutcome {
    loaded_count: usize,
    waited_on_existing: bool,
}

fn refresh_remote_pack_dir_for_miss<T, F>(
    dir_lock: &RwLock<RemotePackDirectory>,
    gate: &RemotePackRefreshGate,
    store: &dyn ObjectStore,
    prefix: &str,
    mut lookup: F,
) -> Option<T>
where
    F: FnMut(&RemotePackDirectory) -> Option<T>,
{
    let outcome =
        refresh_remote_pack_dir_inner(dir_lock, gate, store, prefix, None, None, false).ok();
    let found = dir_lock.read().ok().and_then(|g| lookup(&g));
    if found.is_some() {
        return found;
    }
    // If we coalesced behind an earlier refresh whose listing predated a newly published pack,
    // run at most ONE fresh single-flight refresh before concluding the key is absent.
    if outcome.is_some_and(|o| o.waited_on_existing) {
        let _ = refresh_remote_pack_dir_inner(dir_lock, gate, store, prefix, None, None, false);
        return dir_lock.read().ok().and_then(|g| lookup(&g));
    }
    None
}

#[allow(dead_code)]
fn refresh_remote_pack_dir(
    dir_lock: &RwLock<RemotePackDirectory>,
    gate: &RemotePackRefreshGate,
    store: &dyn ObjectStore,
    prefix: &str,
) -> Result<usize> {
    refresh_remote_pack_dir_inner(dir_lock, gate, store, prefix, None, None, false)
        .map(|o| o.loaded_count)
}

fn refresh_remote_pack_dir_inner(
    dir_lock: &RwLock<RemotePackDirectory>,
    gate: &RemotePackRefreshGate,
    store: &dyn ObjectStore,
    prefix: &str,
    prelisted_tidx_keys: Option<Vec<(u32, String)>>,
    shutdown: Option<&AtomicBool>,
    skip_if_in_flight: bool,
) -> Result<RefreshRemotePackOutcome> {
    if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
        return Ok(RefreshRemotePackOutcome {
            loaded_count: 0,
            waited_on_existing: false,
        });
    }

    // Single-flight deduplication gate: ONLY ONE thread executes `list()` + parallel `.tidx`
    // downloads at a time; concurrent query threads wait on the Condvar instead of storming GCS.
    {
        let mut st = gate.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.in_flight {
            if skip_if_in_flight {
                return Ok(RefreshRemotePackOutcome {
                    loaded_count: 0,
                    waited_on_existing: true,
                });
            }
            let wait_gen = st.generation;
            while st.in_flight && st.generation == wait_gen {
                if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                    return Ok(RefreshRemotePackOutcome {
                        loaded_count: 0,
                        waited_on_existing: true,
                    });
                }
                st = gate.condvar.wait(st).unwrap_or_else(|p| p.into_inner());
            }
            return Ok(RefreshRemotePackOutcome {
                loaded_count: st.last_loaded,
                waited_on_existing: true,
            });
        }
        st.in_flight = true;
    }

    let mut flight_guard = RefreshFlightGuard {
        gate,
        completed_loaded: None,
    };

    let already_loaded: HashSet<u32> = dir_lock
        .read()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        .loaded_pack_ids
        .clone();

    let mut to_fetch: Vec<(u32, String)> = if let Some(prelisted) = prelisted_tidx_keys {
        prelisted
            .into_iter()
            .filter(|(pid, _)| !already_loaded.contains(pid))
            .collect()
    } else {
        let list_pref = format!("{prefix}/merkle/packs/");
        let keys = store.list(&list_pref)?;
        let mut pending = Vec::new();
        for key in keys {
            if let Some(pid) = parse_remote_pack_id_from_key(&key, ".tidx")
                && !already_loaded.contains(&pid)
            {
                pending.push((pid, key));
            }
        }
        pending
    };

    if to_fetch.is_empty() || shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
        flight_guard.completed_loaded = Some(0);
        return Ok(RefreshRemotePackOutcome {
            loaded_count: 0,
            waited_on_existing: false,
        });
    }
    to_fetch.sort_unstable_by_key(|(pid, _)| *pid);
    to_fetch.dedup_by_key(|(pid, _)| *pid);

    let parsed: Vec<DecodedRemotePack> = if to_fetch.len() == 1 {
        if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
            flight_guard.completed_loaded = Some(0);
            return Ok(RefreshRemotePackOutcome {
                loaded_count: 0,
                waited_on_existing: false,
            });
        }
        let raw = store.get(&to_fetch[0].1)?;
        vec![decode_remote_pack_tidx(&raw)?]
    } else {
        let concurrency = to_fetch.len().clamp(1, REMOTE_MERKLE_PARALLEL_CONCURRENCY);
        let next_idx = AtomicUsize::new(0);
        let cancel = AtomicBool::new(false);
        let slots: Vec<Mutex<Option<DecodedRemotePack>>> =
            (0..to_fetch.len()).map(|_| Mutex::new(None)).collect();
        let first_err: Mutex<Option<DbError>> = Mutex::new(None);

        std::thread::scope(|scope| {
            for _ in 0..concurrency {
                let to_fetch_ref = &to_fetch;
                let next_ref = &next_idx;
                let cancel_ref = &cancel;
                let slots_ref = &slots;
                let err_ref = &first_err;
                scope.spawn(move || {
                    loop {
                        if cancel_ref.load(Ordering::Acquire)
                            || shutdown.is_some_and(|s| s.load(Ordering::Acquire))
                        {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= to_fetch_ref.len() {
                            break;
                        }
                        match store
                            .get(&to_fetch_ref[idx].1)
                            .and_then(|raw| decode_remote_pack_tidx(&raw))
                        {
                            Ok(dec) => {
                                if let Ok(mut s) = slots_ref[idx].lock() {
                                    *s = Some(dec);
                                }
                            }
                            Err(e) => {
                                cancel_ref.store(true, Ordering::Release);
                                if let Ok(mut eg) = err_ref.lock()
                                    && eg.is_none()
                                {
                                    *eg = Some(e);
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });

        if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
            flight_guard.completed_loaded = Some(0);
            return Ok(RefreshRemotePackOutcome {
                loaded_count: 0,
                waited_on_existing: false,
            });
        }
        if let Some(e) = first_err.into_inner().ok().flatten() {
            return Err(e);
        }
        let mut out = Vec::with_capacity(to_fetch.len());
        for s in slots {
            if let Some(dec) = s.into_inner().ok().flatten() {
                out.push(dec);
            }
        }
        out
    };

    if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
        flight_guard.completed_loaded = Some(0);
        return Ok(RefreshRemotePackOutcome {
            loaded_count: 0,
            waited_on_existing: false,
        });
    }

    let loaded_count = parsed.len();
    {
        let mut g = dir_lock
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for (pid, chunks, dags, solid_blocks) in parsed {
            g.insert_pack(pid, chunks, dags, solid_blocks);
        }
    }
    flight_guard.completed_loaded = Some(loaded_count);
    drop(flight_guard);
    Ok(RefreshRemotePackOutcome {
        loaded_count,
        waited_on_existing: false,
    })
}

/// Zero-recompression bounded-range reader for local `pack_NNNNNN.pak` files: reads ONLY
/// `[start_offset..end_offset]` so concurrent appends past `end_offset` are never read and
/// memory remains bounded to the planned window.
fn read_raw_records_from_pack_range(
    dir: &Path,
    pack_id: u32,
    start_offset: u64,
    end_offset: u64,
    out_solids: &mut Vec<PendingRemoteSolidBlock>,
    out_chunks: &mut Vec<(Hash256, Vec<u8>)>,
) -> Result<()> {
    if end_offset <= start_offset {
        return Ok(());
    }
    let path = pack_path(dir, pack_id);
    if !path.exists() {
        return Ok(());
    }
    let mut f = File::open(&path)?;
    let file_len = f.metadata()?.len();
    let clamped_end = end_offset.min(file_len);
    if start_offset >= clamped_end {
        return Ok(());
    }
    f.seek(SeekFrom::Start(start_offset))?;
    read_raw_pack_records(f.take(clamped_end - start_offset), out_solids, out_chunks)
}

fn read_raw_pack_records(
    mut reader: impl Read,
    out_solids: &mut Vec<PendingRemoteSolidBlock>,
    out_chunks: &mut Vec<(Hash256, Vec<u8>)>,
) -> Result<()> {
    let mut data = Vec::new();
    reader.read_to_end(&mut data)?;
    let mut pos = 0usize;
    while pos + 44 <= data.len() {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let raw_len = u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap()) as usize;
        let comp_len = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let Some(end) = pos.checked_add(44).and_then(|v| v.checked_add(comp_len)) else {
            break;
        };
        if end > data.len() || crc32c(&data[pos + 44..end]) != expected_crc {
            break;
        }
        if h == SOLID_BLOCK_SENTINEL {
            let payload = &data[pos + 44..end];
            if payload.len() >= 4 && raw_len <= MAX_SOLID_BLOCK_RAW_BYTES {
                let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                let toc_bytes = toc_count.saturating_mul(40).saturating_add(4);
                if toc_bytes <= payload.len() && toc_count > 0 {
                    let mut toc_entries = Vec::with_capacity(toc_count);
                    for i in 0..toc_count {
                        let base = 4 + i * 40;
                        let mut ch = [0u8; 32];
                        ch.copy_from_slice(&payload[base..base + 32]);
                        let inner_off =
                            u32::from_le_bytes(payload[base + 32..base + 36].try_into().unwrap());
                        let clen =
                            u32::from_le_bytes(payload[base + 36..base + 40].try_into().unwrap());
                        toc_entries.push((Hash256(ch), inner_off, clen));
                    }
                    out_solids.push(PendingRemoteSolidBlock {
                        record_bytes: data[pos..end].to_vec(),
                        block_raw_len: raw_len as u32,
                        block_comp_len: comp_len as u32,
                        toc_entries,
                    });
                }
            }
        } else if h == SOLID_DICT_BLOCK_SENTINEL {
            let payload = &data[pos + 44..end];
            if raw_len <= MAX_SOLID_BLOCK_RAW_BYTES
                && let Ok(toc_entries) = parse_seekable_dict_block_toc(payload)
                && !toc_entries.is_empty()
            {
                out_solids.push(PendingRemoteSolidBlock {
                    record_bytes: data[pos..end].to_vec(),
                    block_raw_len: raw_len as u32,
                    block_comp_len: comp_len as u32,
                    toc_entries,
                });
            }
        } else {
            out_chunks.push((Hash256(h), data[pos..end].to_vec()));
        }
        pos = end;
    }
    Ok(())
}

fn read_raw_dags_from_log(
    path: &Path,
    start_offset: u64,
    out: &mut Vec<(Hash256, [u8; 109])>,
) -> Result<()> {
    read_raw_dags_from_log_range(path, start_offset, u64::MAX, out)
}

fn read_raw_dags_from_log_range(
    path: &Path,
    start_offset: u64,
    end_offset: u64,
    out: &mut Vec<(Hash256, [u8; 109])>,
) -> Result<()> {
    if end_offset <= start_offset {
        return Ok(());
    }
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let clamped_end = end_offset.min(file_len);
    if start_offset >= clamped_end {
        return Ok(());
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.take(clamped_end - start_offset).read_to_end(&mut data)?;
    let mut pos = 0usize;
    while pos + 109 <= data.len() {
        let rec_slice = &data[pos..pos + 109];
        let expected = u32::from_le_bytes(rec_slice[105..109].try_into().unwrap());
        if crc32c(&rec_slice[0..105]) != expected {
            break;
        }
        let mut nh = [0u8; 32];
        nh.copy_from_slice(&rec_slice[0..32]);
        let mut rec = [0u8; 109];
        rec.copy_from_slice(rec_slice);
        out.push((Hash256(nh), rec));
        pos += 109;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct MerkleIndexCheckpoint {
    indexed_pack_id: u32,
    indexed_pack_offset: u64,
    indexed_dag_offset: u64,
    total_physical_bytes: u64,
    total_logical_bytes: u64,
}

fn checkpoint_meta_path(dir: &Path) -> PathBuf {
    dir.join("merkle_idx").join("checkpoint.meta")
}

fn encode_checkpoint_meta_bytes(cp: &MerkleIndexCheckpoint) -> [u8; CHECKPOINT_META_LEN] {
    let mut buf = [0u8; CHECKPOINT_META_LEN];
    buf[0..4].copy_from_slice(CHECKPOINT_META_MAGIC);
    buf[4..8].copy_from_slice(&CHECKPOINT_META_VERSION.to_le_bytes());
    buf[8..12].copy_from_slice(&cp.indexed_pack_id.to_le_bytes());
    buf[12..20].copy_from_slice(&cp.indexed_pack_offset.to_le_bytes());
    buf[20..28].copy_from_slice(&cp.indexed_dag_offset.to_le_bytes());
    buf[28..36].copy_from_slice(&cp.total_physical_bytes.to_le_bytes());
    buf[36..44].copy_from_slice(&cp.total_logical_bytes.to_le_bytes());
    let crc = crc32c(&buf[0..44]);
    buf[44..48].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn write_checkpoint_meta(dir: &Path, cp: &MerkleIndexCheckpoint) -> Result<()> {
    let idx_dir = dir.join("merkle_idx");
    fs::create_dir_all(&idx_dir)?;
    let buf = encode_checkpoint_meta_bytes(cp);

    let tmp_path = idx_dir.join("checkpoint.meta.tmp");
    let final_path = checkpoint_meta_path(dir);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&buf)?;
        f.sync_data()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    let _ = crate::storage::kernel_io::sync_dir(&idx_dir);
    Ok(())
}

fn read_checkpoint_meta(dir: &Path) -> Option<MerkleIndexCheckpoint> {
    let data = fs::read(checkpoint_meta_path(dir)).ok()?;
    if data.len() != CHECKPOINT_META_LEN || &data[0..4] != CHECKPOINT_META_MAGIC {
        return None;
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().ok()?);
    if ver != CHECKPOINT_META_VERSION {
        return None;
    }
    let stored_crc = u32::from_le_bytes(data[44..48].try_into().ok()?);
    if crc32c(&data[0..44]) != stored_crc {
        return None;
    }
    Some(MerkleIndexCheckpoint {
        indexed_pack_id: u32::from_le_bytes(data[8..12].try_into().ok()?),
        indexed_pack_offset: u64::from_le_bytes(data[12..20].try_into().ok()?),
        indexed_dag_offset: u64::from_le_bytes(data[20..28].try_into().ok()?),
        total_physical_bytes: u64::from_le_bytes(data[28..36].try_into().ok()?),
        total_logical_bytes: u64::from_le_bytes(data[36..44].try_into().ok()?),
    })
}

/// Linear-time prefix-CRC index for resynchronizing past a mid-pack corrupted frame header
/// without quadratic hashing even on repetitive payloads.
struct PackTailCrcIndex {
    prefixes: Vec<u32>,
    shifts: [[u32; 32]; 32],
}

impl PackTailCrcIndex {
    const BLOCK: usize = 256;

    fn apply(matrix: &[u32; 32], mut crc: u32) -> u32 {
        let mut out = 0;
        while crc != 0 {
            out ^= matrix[crc.trailing_zeros() as usize];
            crc &= crc - 1;
        }
        out
    }

    fn new(raw: &[u8]) -> Self {
        let mut prefixes = Vec::with_capacity(raw.len() / Self::BLOCK + 1);
        let mut crc = 0u32;
        prefixes.push(crc);
        for block in raw.as_chunks::<{ Self::BLOCK }>().0 {
            crc = crc32c_append(crc, block);
            prefixes.push(crc);
        }
        let mut shifts = [[0u32; 32]; 32];
        let zero = crc32c(&[0]);
        shifts[0] = std::array::from_fn(|bit| crc32c_append(1 << bit, &[0]) ^ zero);
        for i in 1..shifts.len() {
            let prev = &shifts[i - 1];
            shifts[i] = std::array::from_fn(|bit| Self::apply(prev, prev[bit]));
        }
        Self { prefixes, shifts }
    }

    fn range(&self, raw: &[u8], start: usize, end: usize) -> u32 {
        let prefix = |offset: usize| {
            let block = offset / Self::BLOCK;
            crc32c_append(self.prefixes[block], &raw[block * Self::BLOCK..offset])
        };
        let mut lhs = prefix(start);
        let mut len = end - start;
        while len != 0 {
            lhs = Self::apply(&self.shifts[len.trailing_zeros() as usize], lhs);
            len &= len - 1;
        }
        prefix(end) ^ lhs
    }
}

/// Check whether `data[pos..]` starts with a structurally valid, CRC32C-verified pack frame,
/// returning `Some(frame_end)` if valid.
pub(crate) fn is_valid_pack_frame_at(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 44 > data.len() {
        return None;
    }
    let comp_len = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().ok()?) as usize;
    let end = pos.checked_add(44)?.checked_add(comp_len)?;
    if end > data.len() {
        return None;
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&data[pos..pos + 32]);
    let raw_len = u32::from_le_bytes(data[pos + 32..pos + 36].try_into().ok()?) as usize;
    let payload = &data[pos + 44..end];
    if h == SOLID_BLOCK_SENTINEL {
        if raw_len > MAX_SOLID_BLOCK_RAW_BYTES || payload.len() < 4 {
            return None;
        }
        let toc_count = u32::from_le_bytes(payload[0..4].try_into().ok()?) as usize;
        if toc_count.saturating_mul(40).saturating_add(4) > payload.len() {
            return None;
        }
    } else if h == SOLID_DICT_BLOCK_SENTINEL {
        if raw_len > MAX_SOLID_BLOCK_RAW_BYTES
            || payload.len() < ZDF2_HEADER_LEN
            || &payload[0..4] != ZDF2_MAGIC
        {
            return None;
        }
    } else if comp_len == 0 {
        return None;
    }
    let expected_crc = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().ok()?);
    if crc32c(payload) != expected_crc {
        return None;
    }
    if h == SOLID_DICT_BLOCK_SENTINEL && parse_seekable_dict_block_toc(payload).is_err() {
        return None;
    }
    Some(end)
}

/// Search `data[search_from..]` for the next valid pack frame after a corrupted frame header or
/// payload. Requires either a chained valid next frame (`2^-64` false-positive rate) or an
/// EOF-aligned structurally/content-verified frame.
pub(crate) fn find_next_valid_pack_frame(data: &[u8], search_from: usize) -> Option<usize> {
    if search_from + 44 > data.len() {
        return None;
    }
    let mut checksum_budget = data.len().saturating_sub(search_from).saturating_mul(2);
    let mut index: Option<PackTailCrcIndex> = None;
    let limit = data.len().saturating_sub(44);
    for cand in search_from..=limit {
        let comp_len = u32::from_le_bytes(data[cand + 36..cand + 40].try_into().unwrap()) as usize;
        if comp_len == 0 {
            continue;
        }
        let Some(end) = cand.checked_add(44).and_then(|v| v.checked_add(comp_len)) else {
            continue;
        };
        if end > data.len() {
            continue;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[cand..cand + 32]);
        let raw_len = u32::from_le_bytes(data[cand + 32..cand + 36].try_into().unwrap()) as usize;
        let payload = &data[cand + 44..end];
        if h == SOLID_BLOCK_SENTINEL {
            if raw_len > MAX_SOLID_BLOCK_RAW_BYTES || payload.len() < 4 {
                continue;
            }
            let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            if toc_count.saturating_mul(40).saturating_add(4) > payload.len() {
                continue;
            }
        } else if h == SOLID_DICT_BLOCK_SENTINEL
            && (raw_len > MAX_SOLID_BLOCK_RAW_BYTES
                || payload.len() < ZDF2_HEADER_LEN
                || &payload[0..4] != ZDF2_MAGIC)
        {
            continue;
        }
        let expected_crc = u32::from_le_bytes(data[cand + 40..cand + 44].try_into().unwrap());
        let actual_crc = if comp_len <= PackTailCrcIndex::BLOCK || comp_len <= checksum_budget {
            checksum_budget = checksum_budget.saturating_sub(comp_len);
            crc32c(payload)
        } else {
            let tail = &data[search_from..];
            let idx = index.get_or_insert_with(|| PackTailCrcIndex::new(tail));
            idx.range(tail, cand + 44 - search_from, end - search_from)
        };
        if actual_crc != expected_crc {
            continue;
        }
        if h == SOLID_DICT_BLOCK_SENTINEL && parse_seekable_dict_block_toc(payload).is_err() {
            continue;
        }
        if end < data.len() {
            if is_valid_pack_frame_at(data, end).is_some() {
                return Some(cand);
            }
        } else {
            // Reaches exact EOF: confirm sentinel, AEAD envelope, or content-hash match.
            if h == SOLID_BLOCK_SENTINEL
                || h == SOLID_DICT_BLOCK_SENTINEL
                || crate::crypto::aead::is_aead_envelope(payload)
            {
                return Some(cand);
            }
            if let Ok(raw) = decode_chunk_payload(payload, raw_len) {
                let mut bh = Blake3Hasher::new();
                bh.update(&[0x00]);
                bh.update(&raw);
                if bh.finalize() == h
                    || (raw.len() >= 16 && &raw[..4] == FASTCDC_MANIFEST_MAGIC)
                    || (raw.len() >= 4
                        && (&raw[..4] == b"TI01" || &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC))
                {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Inspect a `ZDF2` seekable solid block whose outer CRC32C failed: verify the ZDF2 metadata
/// header, per-frame CRCs, and each candidate TOC entry's decoded chunk bytes against its stored
/// content hash so unaffected verified chunks remain readable while any entry in a damaged frame
/// or with a damaged TOC offset/length/hash is quarantined rather than served as wrong bytes.
#[allow(clippy::type_complexity)]
fn inspect_corrupted_zdf2_block(
    payload: &[u8],
    block_raw_len: u32,
    key_ring: Option<&KeyRing>,
) -> (Vec<(Hash256, u32, u32)>, Vec<Hash256>) {
    let Ok(toc_entries) = parse_seekable_dict_block_toc(payload) else {
        return (Vec::new(), Vec::new());
    };
    let all_hashes = || toc_entries.iter().map(|(h, _, _)| *h).collect::<Vec<_>>();
    if block_raw_len as usize > MAX_SOLID_BLOCK_RAW_BYTES
        || payload.len() < ZDF2_HEADER_LEN
        || &payload[0..4] != ZDF2_MAGIC
    {
        return (Vec::new(), all_hashes());
    }
    let toc_rel_off = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
    let frames_rel_off = u32::from_le_bytes(payload[8..12].try_into().unwrap()) as usize;
    if frames_rel_off < ZDF2_HEADER_LEN
        || toc_rel_off < frames_rel_off
        || toc_rel_off > payload.len()
    {
        return (Vec::new(), all_hashes());
    }
    // Parse and verify metadata CRC, frame table, and dictionary (including AEAD key if encrypted).
    // If metadata or decryption cannot be verified, quarantine every TOC entry.
    let Ok(meta) =
        parse_seekable_dict_meta("zdf2_salvage", block_raw_len, &payload[..frames_rel_off], key_ring)
    else {
        return (Vec::new(), all_hashes());
    };

    let frames_body = &payload[frames_rel_off..toc_rel_off];
    let frame_count = meta.frames.len();
    let mut frame_ok_flags: Vec<bool> = Vec::with_capacity(frame_count);
    for f in &meta.frames {
        let comp_off = f.comp_off as usize;
        let comp_len = f.comp_len as usize;
        let ok = comp_off
            .checked_add(comp_len)
            .filter(|&e| e <= frames_body.len())
            .is_some_and(|e| crc32c(&frames_body[comp_off..e]) == f.frame_crc32c);
        frame_ok_flags.push(ok);
    }
    let all_frames_ok = frame_ok_flags.iter().all(|&ok| ok);
    // Lazily decode good frames on demand so every salvaged TOC entry is content-hash verified.
    let mut decoded_frames: Vec<Option<Option<Vec<u8>>>> = vec![None; frame_count];

    let mut healthy = Vec::with_capacity(toc_entries.len());
    let mut healthy_set: HashSet<Hash256> = HashSet::with_capacity(toc_entries.len());
    let mut bad = Vec::new();
    let mut recovered_bad: Vec<Hash256> = Vec::new();

    for (ch, inner_off, chunk_raw) in toc_entries {
        if chunk_raw == 0 || ch.0 == [0u8; 32] {
            if ch.0 != [0u8; 32] {
                bad.push(ch);
            }
            continue;
        }
        let Some(chunk_end) = inner_off.checked_add(chunk_raw) else {
            bad.push(ch);
            continue;
        };
        if chunk_end > block_raw_len {
            bad.push(ch);
            continue;
        }
        let Some(fi) = meta.find_frame(inner_off) else {
            bad.push(ch);
            continue;
        };
        let fe = meta.frames[fi];
        let fend = fe.raw_start.saturating_add(fe.raw_len);
        if !frame_ok_flags[fi] || inner_off < fe.raw_start || chunk_end > fend {
            bad.push(ch);
            continue;
        }
        if decoded_frames[fi].is_none() {
            let comp_off = fe.comp_off as usize;
            let comp_end = comp_off + fe.comp_len as usize;
            let dec = decode_seekable_dict_frame(
                "zdf2_salvage",
                &meta,
                fi,
                &frames_body[comp_off..comp_end],
                key_ring,
            )
            .ok();
            decoded_frames[fi] = Some(dec);
        }
        let Some(Some(ref frame_bytes)) = decoded_frames[fi] else {
            bad.push(ch);
            continue;
        };
        let rel = (inner_off - fe.raw_start) as usize;
        let rel_end = rel + chunk_raw as usize;
        if rel_end > frame_bytes.len() {
            bad.push(ch);
            continue;
        }
        let raw = &frame_bytes[rel..rel_end];
        let mut bh = Blake3Hasher::new();
        bh.update(&[0x00]);
        bh.update(raw);
        let computed = Hash256(bh.finalize());
        if computed == ch {
            healthy_set.insert(ch);
            healthy.push((ch, inner_off, chunk_raw));
            continue;
        }
        // Only when a frame CRC actually failed (so the outer CRC mismatch is explained by
        // frame damage rather than TOC corruption), allow well-formed FM01 manifests whose
        // key is the reassembled blob hash rather than the manifest hash.
        if !all_frames_ok
            && raw.len() >= 16
            && &raw[..4] == FASTCDC_MANIFEST_MAGIC
        {
            let chunk_count =
                u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
            if chunk_count
                .checked_mul(32)
                .and_then(|n| n.checked_add(16))
                == Some(raw.len())
            {
                healthy_set.insert(ch);
                healthy.push((ch, inner_off, chunk_raw));
                continue;
            }
        }
        // Content hash mismatch: the TOC entry's offset, length, or 32-byte hash is corrupt.
        // Quarantine the TOC hash AND, if the 32-byte hash itself was the flipped field while
        // offset/length remained valid, also quarantine the computed hash of the decoded slice
        // so readers see Corruption instead of NotFound.
        bad.push(ch);
        if computed.0 != [0u8; 32] && computed != ch {
            recovered_bad.push(computed);
        }
    }
    for h in recovered_bad {
        if !healthy_set.contains(&h) && !bad.contains(&h) {
            bad.push(h);
        }
    }
    (healthy, bad)
}

/// Return `true` when the byte suffix starting at `start` matches the EOF crash-tail heuristic:
/// - truncated header (`t + 44 > data.len()`) or frame length past EOF (`next > data.len()`),
/// - trailing all-zero bytes, OR
/// - a length-complete final frame (`next == data.len()`) whose CRC-failing payload ends in `>= 16`
///   trailing zero bytes (or all zeros). For `ZDF2` solid blocks (`SOLID_DICT_BLOCK_SENTINEL`),
///   where the unchecksummed TOC lives at the tail of `payload`, a `>= 16`-byte trailing zero run
///   reaching EOF into the TOC (or an unparseable/zeroed TOC) is treated as a torn crash tail;
///   only a `ZDF2` block whose TOC is intact and untouched before the zero run with intact
///   interior frames returns `false` so per-frame quarantine is preserved.
fn tail_ends_incomplete_pack(data: &[u8], start: usize, key_ring: Option<&KeyRing>) -> bool {
    let mut t = start;
    while t < data.len() {
        if data[t] == 0 && data[t..].iter().all(|&b| b == 0) {
            return true;
        }
        if t + 44 > data.len() {
            return true;
        }
        let clen = u32::from_le_bytes(data[t + 36..t + 40].try_into().unwrap()) as usize;
        let Some(next) = t.checked_add(44).and_then(|v| v.checked_add(clen)) else {
            return true;
        };
        if next > data.len() {
            return true;
        }
        if next == data.len() {
            let payload = &data[t + 44..next];
            let trailing_zeros = payload.iter().rev().take_while(|&&b| b == 0).count();
            let has_unwritten_zero_suffix =
                !payload.is_empty() && (trailing_zeros == payload.len() || trailing_zeros >= 16);
            if has_unwritten_zero_suffix {
                let mut h = [0u8; 32];
                h.copy_from_slice(&data[t..t + 32]);
                if h == SOLID_DICT_BLOCK_SENTINEL {
                    let toc_intact_before_zeros = parse_seekable_dict_block_toc(payload)
                        .ok()
                        .filter(|entries| !entries.is_empty())
                        .is_some_and(|entries| {
                            let toc_rel_off =
                                u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
                            let toc_end = toc_rel_off
                                .saturating_add(4)
                                .saturating_add(entries.len().saturating_mul(40));
                            let zero_start = payload.len().saturating_sub(trailing_zeros);
                            toc_end <= zero_start
                                && entries.iter().all(|(ch, _, chunk_raw)| {
                                    *chunk_raw > 0 && ch.0 != [0u8; 32]
                                })
                        });
                    if toc_intact_before_zeros {
                        let raw_len = u32::from_le_bytes(data[t + 32..t + 36].try_into().unwrap());
                        if !inspect_corrupted_zdf2_block(payload, raw_len, key_ring)
                            .0
                            .is_empty()
                        {
                            return false;
                        }
                    }
                }
                return true;
            }
            return false;
        }
        t = next;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_packfile_from_offset(
    dir: &Path,
    pack_id: u32,
    is_active: bool,
    repair_tail: bool,
    start_offset: u64,
    key_ring: Option<&KeyRing>,
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    max_ram: usize,
    stats: &mut MerkleDagStats,
    corrupted_chunks: &mut HashMap<Hash256, String>,
    corrupted_frames: &mut Vec<CorruptedPackFrame>,
) -> Result<u64> {
    // Fast O(entries) sidecar `.idx` path for sealed historical packs when starting from offset 0.
    if start_offset == 0
        && !is_active
        && try_load_pack_idx(
            dir,
            pack_id,
            chunks,
            chunk_disk_idx,
            max_ram,
            stats,
            corrupted_chunks,
        )?
    {
        let idx_len = fs::metadata(pack_idx_path(dir, pack_id))
            .map(|m| m.len())
            .unwrap_or(0);
        return Ok(idx_len);
    }
    let path = pack_path(dir, pack_id);
    let mut f = File::open(&path)?;
    let file_len = f.metadata()?.len();
    if start_offset >= file_len {
        return Ok(0);
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let replayed = data.len() as u64;
    let pack_name = format!("pack_{pack_id:06}.pak");
    let mut pos = 0usize;
    let mut torn_tail_rel: Option<usize> = None;

    let spill_chunks_if_needed = |chunks: &mut HashMap<Hash256, ChunkLocation>| -> Result<()> {
        if chunks.len() > max_ram {
            let batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = chunks
                .iter()
                .map(|(k, loc)| (k.0, loc.encode_fixed()))
                .collect();
            chunk_disk_idx.insert_batch(&batch)?;
            chunks.clear();
            chunks.shrink_to(max_ram.min(4_096));
        }
        Ok(())
    };

    let mut verified_existing_frames: HashMap<(u32, u64), bool> = HashMap::new();
    let mut quarantine_chunk_if_unbacked = |h256: Hash256,
                                            cur_abs_pos: u64,
                                            err_msg: String,
                                            chunks: &HashMap<Hash256, ChunkLocation>,
                                            corrupted_chunks: &mut HashMap<Hash256, String>,
                                            affected: &mut Vec<Hash256>|
     -> Result<()> {
        let existing_loc = if let Some(&loc) = chunks.get(&h256) {
            Some(loc)
        } else {
            chunk_disk_idx
                .get(&h256.0)?
                .map(|raw| ChunkLocation::decode_fixed(&raw))
        };
        let has_intact_elsewhere = !corrupted_chunks.contains_key(&h256)
            && existing_loc.is_some_and(|loc| {
                let existing_pack_id = loc.pack_id & !SOLID_PACK_BIT;
                if existing_pack_id == pack_id && loc.offset == cur_abs_pos {
                    return false;
                }
                *verified_existing_frames
                    .entry((existing_pack_id, loc.offset))
                    .or_insert_with(|| {
                        verify_pack_frame_crc_at(&pack_path(dir, existing_pack_id), loc.offset)
                    })
            });
        if !has_intact_elsewhere {
            corrupted_chunks.insert(h256, err_msg);
        }
        affected.push(h256);
        Ok(())
    };

    while pos < data.len() {
        let abs_pos = start_offset.saturating_add(pos as u64);
        if data[pos] == 0 && data[pos..].iter().all(|&b| b == 0) {
            if is_active && repair_tail {
                torn_tail_rel = Some(pos);
            } else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (data.len() - pos) as u64,
                    detail: format!(
                        "{pack_name}: {} unexpected trailing zero bytes at offset {abs_pos}",
                        data.len() - pos
                    ),
                    affected_chunks: Vec::new(),
                });
            }
            break;
        }
        if pos + 44 > data.len() {
            if is_active && repair_tail {
                torn_tail_rel = Some(pos);
            } else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (data.len() - pos) as u64,
                    detail: format!(
                        "{pack_name}: truncated frame header ({} trailing bytes) at offset {abs_pos}",
                        data.len() - pos
                    ),
                    affected_chunks: Vec::new(),
                });
            }
            break;
        }

        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let raw_len = u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap());
        let comp_len = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let end_opt = pos
            .checked_add(44)
            .and_then(|v| v.checked_add(comp_len as usize));

        if end_opt.is_none_or(|e| e > data.len()) {
            // Distinguish a mid-pack corrupted `comp_len` (followed by valid frames) from a
            // genuine power-loss torn final frame at EOF.
            if let Some(next_pos) = find_next_valid_pack_frame(&data, pos + 1) {
                let resync_abs = start_offset.saturating_add(next_pos as u64);
                let detail = format!(
                    "{pack_name}: corrupt frame length (comp_len={comp_len}) at offset {abs_pos} (resynced at offset {resync_abs})"
                );
                let mut affected = Vec::new();
                if h == SOLID_BLOCK_SENTINEL {
                    if next_pos > pos + 44 {
                        let recovered_payload = &data[pos + 44..next_pos];
                        if recovered_payload.len() >= 4 {
                            let toc_count = u32::from_le_bytes(
                                recovered_payload[0..4].try_into().unwrap(),
                            ) as usize;
                            let toc_bytes = toc_count.saturating_mul(40).saturating_add(4);
                            if toc_bytes <= recovered_payload.len() {
                                for i in 0..toc_count {
                                    let base = 4 + i * 40;
                                    let mut ch = [0u8; 32];
                                    ch.copy_from_slice(&recovered_payload[base..base + 32]);
                                    let h256 = Hash256(ch);
                                    quarantine_chunk_if_unbacked(
                                        h256,
                                        abs_pos,
                                        format!("{detail} (corrupted chunk {})", h256.to_hex()),
                                        chunks,
                                        corrupted_chunks,
                                        &mut affected,
                                    )?;
                                }
                            }
                        }
                    }
                } else if h == SOLID_DICT_BLOCK_SENTINEL {
                    if next_pos > pos + 44
                        && let Ok(toc_entries) =
                            parse_seekable_dict_block_toc(&data[pos + 44..next_pos])
                    {
                        for (ch, _, _) in toc_entries {
                            quarantine_chunk_if_unbacked(
                                ch,
                                abs_pos,
                                format!("{detail} (corrupted chunk {})", ch.to_hex()),
                                chunks,
                                corrupted_chunks,
                                &mut affected,
                            )?;
                        }
                    }
                } else {
                    let h256 = Hash256(h);
                    quarantine_chunk_if_unbacked(
                        h256,
                        abs_pos,
                        detail.clone(),
                        chunks,
                        corrupted_chunks,
                        &mut affected,
                    )?;
                }
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (next_pos - pos) as u64,
                    detail,
                    affected_chunks: affected,
                });
                pos = next_pos;
                continue;
            }
            if is_active && repair_tail {
                torn_tail_rel = Some(pos);
            } else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (data.len() - pos) as u64,
                    detail: format!(
                        "{pack_name}: truncated chunk frame (comp_len={comp_len}) at offset {abs_pos}"
                    ),
                    affected_chunks: Vec::new(),
                });
            }
            break;
        }

        let end = end_opt.unwrap();
        let payload = &data[pos + 44..end];
        if crc32c(payload) != expected_crc {
            // Check whether `data[pos..]` matches an EOF crash tail on the active pack: zero valid
            // frames follow `pos` AND `tail_ends_incomplete_pack` sees an incomplete frame,
            // all-zero tail, or a length-complete final frame ending in `>= 16` trailing zero bytes
            // (including a `ZDF2` block whose trailing TOC is unparseable or overlapped by that
            // zero suffix). Otherwise keep the pack length intact, quarantine affected chunks, and
            // report corruption loudly.
            let has_valid_after = (end < data.len() && is_valid_pack_frame_at(&data, end).is_some())
                || find_next_valid_pack_frame(&data, pos + 1).is_some();
            if is_active
                && repair_tail
                && !has_valid_after
                && tail_ends_incomplete_pack(&data, pos, key_ring)
            {
                torn_tail_rel = Some(pos);
                break;
            }
            let frame_len = (end - pos) as u64;
            let detail = format!(
                "{pack_name}: chunk CRC32C mismatch at offset {abs_pos} (frame_len={frame_len})"
            );
            let mut affected = Vec::new();
            if h == SOLID_DICT_BLOCK_SENTINEL {
                let (healthy, bad) = inspect_corrupted_zdf2_block(payload, raw_len, key_ring);
                let solid_pid = pack_id | SOLID_PACK_BIT;
                for (ch, inner_off, chunk_raw) in healthy {
                    corrupted_chunks.remove(&ch);
                    if !chunk_disk_idx.contains(&ch.0)? {
                        chunks.insert(
                            ch,
                            ChunkLocation {
                                pack_id: solid_pid,
                                offset: abs_pos,
                                compressed_len: inner_off,
                                raw_len: chunk_raw,
                            },
                        );
                        spill_chunks_if_needed(chunks)?;
                    }
                }
                for ch in bad {
                    quarantine_chunk_if_unbacked(
                        ch,
                        abs_pos,
                        format!("{detail} (corrupted chunk {})", ch.to_hex()),
                        chunks,
                        corrupted_chunks,
                        &mut affected,
                    )?;
                }
            } else if h == SOLID_BLOCK_SENTINEL {
                if payload.len() >= 4 {
                    let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                    let toc_bytes = toc_count.saturating_mul(40).saturating_add(4);
                    if toc_bytes <= payload.len() {
                        for i in 0..toc_count {
                            let base = 4 + i * 40;
                            let mut ch = [0u8; 32];
                            ch.copy_from_slice(&payload[base..base + 32]);
                            let h256 = Hash256(ch);
                            quarantine_chunk_if_unbacked(
                                h256,
                                abs_pos,
                                format!("{detail} (corrupted chunk {})", h256.to_hex()),
                                chunks,
                                corrupted_chunks,
                                &mut affected,
                            )?;
                        }
                    }
                }
            } else {
                let h256 = Hash256(h);
                quarantine_chunk_if_unbacked(
                    h256,
                    abs_pos,
                    format!("{detail} (corrupted chunk {})", h256.to_hex()),
                    chunks,
                    corrupted_chunks,
                    &mut affected,
                )?;
            }
            corrupted_frames.push(CorruptedPackFrame {
                pack_id,
                offset: abs_pos,
                frame_len,
                detail,
                affected_chunks: affected,
            });
            if end == data.len() || is_valid_pack_frame_at(&data, end).is_some() {
                pos = end;
                continue;
            }
            if let Some(next_pos) = find_next_valid_pack_frame(&data, pos + 1) {
                pos = next_pos;
                continue;
            }
            break;
        }

        let block_abs_offset = abs_pos;
        if h == SOLID_BLOCK_SENTINEL {
            if payload.len() < 4 {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (end - pos) as u64,
                    detail: format!("{pack_name}: corrupt solid block header at offset {abs_pos}"),
                    affected_chunks: Vec::new(),
                });
                pos = end;
                continue;
            }
            let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            let toc_bytes = toc_count.saturating_mul(40).saturating_add(4);
            if toc_bytes > payload.len() {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (end - pos) as u64,
                    detail: format!("{pack_name}: truncated solid block TOC at offset {abs_pos}"),
                    affected_chunks: Vec::new(),
                });
                pos = end;
                continue;
            }
            let solid_pid = pack_id | SOLID_PACK_BIT;
            for i in 0..toc_count {
                let base = 4 + i * 40;
                let mut ch = [0u8; 32];
                ch.copy_from_slice(&payload[base..base + 32]);
                let inner_off =
                    u32::from_le_bytes(payload[base + 32..base + 36].try_into().unwrap());
                let chunk_raw =
                    u32::from_le_bytes(payload[base + 36..base + 40].try_into().unwrap());
                let h256 = Hash256(ch);
                let cleared = corrupted_chunks.remove(&h256).is_some();
                if cleared || !chunk_disk_idx.contains(&ch)? {
                    chunks.insert(
                        h256,
                        ChunkLocation {
                            pack_id: solid_pid,
                            offset: block_abs_offset,
                            compressed_len: inner_off,
                            raw_len: chunk_raw,
                        },
                    );
                    spill_chunks_if_needed(chunks)?;
                }
            }
        } else if h == SOLID_DICT_BLOCK_SENTINEL {
            let Ok(toc_entries) = parse_seekable_dict_block_toc(payload) else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id,
                    offset: abs_pos,
                    frame_len: (end - pos) as u64,
                    detail: format!("{pack_name}: corrupt ZDF2 TOC at offset {abs_pos}"),
                    affected_chunks: Vec::new(),
                });
                pos = end;
                continue;
            };
            let solid_pid = pack_id | SOLID_PACK_BIT;
            for (ch, inner_off, chunk_raw) in toc_entries {
                let cleared = corrupted_chunks.remove(&ch).is_some();
                if cleared || !chunk_disk_idx.contains(&ch.0)? {
                    chunks.insert(
                        ch,
                        ChunkLocation {
                            pack_id: solid_pid,
                            offset: block_abs_offset,
                            compressed_len: inner_off,
                            raw_len: chunk_raw,
                        },
                    );
                    spill_chunks_if_needed(chunks)?;
                }
            }
        } else {
            let h256 = Hash256(h);
            let cleared = corrupted_chunks.remove(&h256).is_some();
            if cleared || !chunk_disk_idx.contains(&h)? {
                chunks.insert(
                    h256,
                    ChunkLocation {
                        pack_id,
                        offset: block_abs_offset,
                        compressed_len: comp_len,
                        raw_len,
                    },
                );
                spill_chunks_if_needed(chunks)?;
            }
        }
        stats.total_physical_bytes += (44 + comp_len) as u64;
        stats.total_logical_bytes += raw_len as u64;
        pos = end;
    }

    if let Some(rel) = torn_tail_rel {
        let abs_valid_end = start_offset.saturating_add(rel as u64);
        // Truncate the detected EOF crash tail (single- or multi-frame) on the active packfile.
        let f = OpenOptions::new().write(true).open(&path)?;
        f.set_len(abs_valid_end)?;
        f.sync_data()?;
    }
    Ok(replayed)
}

fn is_valid_dag_record_at(data: &[u8], pos: usize) -> bool {
    if pos + 109 > data.len() {
        return false;
    }
    let rec = &data[pos..pos + 109];
    if rec[32] > 1 {
        return false;
    }
    let expected = u32::from_le_bytes(rec[105..109].try_into().unwrap());
    if crc32c(&rec[0..105]) != expected {
        return false;
    }
    let mut bh = Blake3Hasher::new();
    bh.update(&[0x01]);
    if rec[32] != 0 {
        bh.update(&rec[33..65]);
    } else {
        bh.update(&[0u8; 32]);
    }
    bh.update(&rec[65..97]);
    bh.finalize() == rec[0..32]
}

fn find_next_valid_dag_record(data: &[u8], search_from: usize) -> Option<usize> {
    if search_from + 109 > data.len() {
        return None;
    }
    let limit = data.len() - 109;
    (search_from..=limit).find(|&cand| is_valid_dag_record_at(data, cand))
}

#[allow(clippy::too_many_arguments)]
fn load_dag_nodes_from_offset(
    path: &Path,
    start_offset: u64,
    repair_tail: bool,
    nodes: &mut HashMap<Hash256, DagNode>,
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    node_disk_idx: &DiskHashIndex<DAG_NODE_VSIZE>,
    max_ram: usize,
    corrupted_frames: &mut Vec<CorruptedPackFrame>,
) -> Result<(u64, u64)> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if start_offset >= file_len {
        return Ok((0, 0));
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let replayed = data.len() as u64;
    let mut pos = 0usize;
    let mut record_count = 0u64;
    let mut torn_tail_rel: Option<usize> = None;
    while pos < data.len() {
        let abs_pos = start_offset.saturating_add(pos as u64);
        if data[pos] == 0 && data[pos..].iter().all(|&b| b == 0) {
            if repair_tail {
                torn_tail_rel = Some(pos);
            } else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id: 0,
                    offset: abs_pos,
                    frame_len: (data.len() - pos) as u64,
                    detail: format!(
                        "dag_nodes.log: {} unexpected trailing zero bytes at offset {abs_pos}",
                        data.len() - pos
                    ),
                    affected_chunks: Vec::new(),
                });
            }
            break;
        }
        if pos + 109 > data.len() {
            // Always trim a genuine partial final record at EOF on writer open (even if an earlier
            // mid-log record was quarantined) so future 109-byte appends never land misaligned!
            if repair_tail {
                torn_tail_rel = Some(pos);
            } else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id: 0,
                    offset: abs_pos,
                    frame_len: (data.len() - pos) as u64,
                    detail: format!(
                        "dag_nodes.log: {} unexpected trailing bytes at offset {abs_pos}",
                        data.len() - pos
                    ),
                    affected_chunks: Vec::new(),
                });
            }
            break;
        }
        let rec = &data[pos..pos + 109];
        let expected = u32::from_le_bytes(rec[105..109].try_into().unwrap());
        if crc32c(&rec[0..105]) != expected {
            // Resync to the next valid CRC32C + BLAKE3-verified 109-byte DAG record (fast O(1)
            // check at `pos + 109` for aligned bit-flips, falling back to byte-granularity scan).
            let next_valid = if is_valid_dag_record_at(&data, pos + 109) {
                Some(pos + 109)
            } else {
                find_next_valid_dag_record(&data, pos + 1)
            };
            if let Some(next_pos) = next_valid {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id: 0,
                    offset: abs_pos,
                    frame_len: (next_pos - pos) as u64,
                    detail: format!("dag_nodes.log: CRC32C error at offset {abs_pos}"),
                    affected_chunks: Vec::new(),
                });
                pos = next_pos;
                continue;
            }
            // No valid records follow `pos`:
            // - If the tail ends in a partial record (`!rem_len.is_multiple_of(109)`) or an
            //   unwritten zeroed tail (`>= 16` trailing zero bytes in the final 109-byte record,
            //   which covers CRC + metadata + part of the BLAKE3 hash), treat it as an EOF crash
            //   tail and truncate cleanly back to `pos` on writer open so new appends land aligned.
            // - Otherwise (complete 109-byte record(s) at EOF without a `>= 16`-byte trailing zero
            //   suffix whose CRC failed), keep the log length intact and report corruption loudly.
            let rem_len = data.len() - pos;
            let final_rec_zero_tail = rem_len >= 109
                && data[data.len() - 109..]
                    .iter()
                    .rev()
                    .take_while(|&&b| b == 0)
                    .count()
                    >= 16;
            let ends_with_partial_or_zeros = !rem_len.is_multiple_of(109) || final_rec_zero_tail;
            if repair_tail && ends_with_partial_or_zeros {
                torn_tail_rel = Some(pos);
            } else {
                corrupted_frames.push(CorruptedPackFrame {
                    pack_id: 0,
                    offset: abs_pos,
                    frame_len: rem_len as u64,
                    detail: format!("dag_nodes.log: CRC32C error at offset {abs_pos}"),
                    affected_chunks: Vec::new(),
                });
            }
            break;
        }
        let mut nh = [0u8; 32];
        nh.copy_from_slice(&rec[0..32]);
        let parent_hash = if rec[32] != 0 {
            let mut ph = [0u8; 32];
            ph.copy_from_slice(&rec[33..65]);
            Some(Hash256(ph))
        } else {
            None
        };
        let mut ch = [0u8; 32];
        ch.copy_from_slice(&rec[65..97]);
        let depth = u32::from_le_bytes(rec[97..101].try_into().unwrap());
        let approx_tokens = u32::from_le_bytes(rec[101..105].try_into().unwrap());
        if !node_disk_idx.contains(&nh)? {
            nodes.insert(
                Hash256(nh),
                DagNode {
                    node_hash: Hash256(nh),
                    parent_hash,
                    chunk_hash: Hash256(ch),
                    depth,
                    approx_tokens,
                },
            );
            if chunks.len().saturating_add(nodes.len()) > max_ram {
                spill_maps_to_disk(chunks, nodes, chunk_disk_idx, node_disk_idx, max_ram)?;
            }
        }
        record_count += 1;
        pos += 109;
    }
    if let Some(rel) = torn_tail_rel {
        let abs_valid_end = start_offset.saturating_add(rel as u64);
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(abs_valid_end)?;
        f.sync_data()?;
    }
    Ok((record_count, replayed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_prompt_index_retains_only_requested_payloads() {
        let dir = std::env::temp_dir().join(format!("inline_index_{}", SpanId::new_random().to_hex()));
        let store = MerkleDagStore::open(&dir).unwrap();
        let mut handle = store.read_handle();
        let mut spans = [crate::Span {
            input_messages: vec![
                ChatMessage::new("system", "instructions"),
                ChatMessage::from_json(&json::parse(
                    r#"{"role":"user","parts":[{"type":"text","content":"hello"},{"type":"uri","uri":"file:///item"}]}"#,
                ).unwrap()).unwrap(),
            ],
            ..Default::default()
        }];
        let expected = DagNode::inline_head(&spans[0].input_messages).unwrap();
        handle.index_inline_prompts(&mut spans, false);
        let index = handle.inline.as_ref().unwrap();
        assert_eq!(index.nodes.len(), 2);
        assert!(index.chunks.is_empty());
        assert_eq!(spans[0].context_dag_head, Some(expected));
        handle.index_inline_prompts(&mut spans, true);
        assert_eq!(handle.inline.as_ref().unwrap().chunks.len(), 2);
        assert_eq!(handle.reconstruct_messages(expected).unwrap(), spans[0].input_messages);
        // Rebuilding this local index for metadata must also free any old payloads.
        handle.index_inline_prompts(&mut spans, false);
        assert!(handle.inline.as_ref().unwrap().chunks.is_empty());
        drop(handle);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_merkle_dag_prefix_dedup_and_cache_analysis() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_test_{}",
            SpanId::new_random().to_hex()
        ));
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let sys_prompt = ChatMessage::new(
            "system",
            "You are an autonomous Rust engineering agent. ".repeat(80),
        );
        let mut history = vec![sys_prompt.clone()];
        let mut turns = Vec::new();

        for step in 0..25u32 {
            history.push(ChatMessage::new("user", format!("Step {step} observation: {}", "data ".repeat(30))));
            let (head, depth) = store.intern_messages(&history).unwrap();
            assert_eq!(depth, history.len() as u32);
            turns.push((SpanId::new_random(), step, head.unwrap()));
            history.push(ChatMessage::new("assistant", format!("Thought {step}: calling bash tool")));
        }

        // Verify massive O(N^2) -> O(N) compression!
        assert!(
            store.stats.dedup_savings_ratio() > 10.0,
            "expected >10x savings on 25-turn agent, got {:.2}x",
            store.stats.dedup_savings_ratio()
        );

        // Verify lossless reconstruction
        let last_head = turns.last().unwrap().2;
        let reconstructed = store.reconstruct_messages(last_head).unwrap();
        assert_eq!(reconstructed.len(), 50); // 1 sys + 25 user + 24 assistant
        assert_eq!(reconstructed[0].role, "system");

        // Now simulate a prompt-cache bust by mutating system prompt on turn 25
        let mut busted = history.clone();
        busted[0] = ChatMessage::new("system", "MUTATED SYSTEM PROMPT");
        let (bust_head, _) = store.intern_messages(&busted).unwrap();
        turns.push((SpanId::new_random(), 25, bust_head.unwrap()));

        let report = store.analyze_prefix_reuse(&turns).unwrap();
        assert_eq!(report.cache_bust_count, 1);
        assert!(report.steps.last().unwrap().cache_busted);
        assert!(report.steps.last().unwrap().bust_reason.as_ref().unwrap().contains("message[0]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merkle_legacy_lz4_compat_and_image_delta_depth_cap() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_compat_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Hand-craft a legacy raw-LZ4 chunk entry inside pack_000001.pak
        let legacy_raw = b"legacy pre-TC01 merkle chunk payload repeated repeated repeated".repeat(16);
        let mut h = Blake3Hasher::new();
        h.update(&[0x00]);
        h.update(&legacy_raw);
        let legacy_hash = Hash256(h.finalize());
        let legacy_comp = lz4::compress(&legacy_raw);
        let mut entry = Vec::with_capacity(44 + legacy_comp.len());
        entry.extend_from_slice(&legacy_hash.0);
        entry.extend_from_slice(&(legacy_raw.len() as u32).to_le_bytes());
        entry.extend_from_slice(&(legacy_comp.len() as u32).to_le_bytes());
        entry.extend_from_slice(&crc32c(&legacy_comp).to_le_bytes());
        entry.extend_from_slice(&legacy_comp);
        fs::write(pack_path(&dir, 1), &entry).unwrap();

        // 2. Open MerkleDagStore, read legacy LZ4 chunk AND write new TC01 chunk + 34-frame image chain
        let mut store = MerkleDagStore::open(&dir).unwrap();
        assert_eq!(store.read_blob(legacy_hash).unwrap(), legacy_raw);

        let new_raw = b"new TC01 adaptive chunk payload repeated repeated repeated".repeat(16);
        let new_hash = store.intern_blob(&new_raw).unwrap();
        assert_eq!(store.read_blob(new_hash).unwrap(), new_raw);

        // 3. 34-frame image chain: frame 0 = TI01, frames 1..=32 = FD01, frame 33 = forced TI01 keyframe!
        // Use a textured 64x64 background so TI01 keyframe is ~12 KiB while 1-pixel FD01 delta is <120 B.
        let mut s: u64 = 0x1234_5678_9ABC_DEF0;
        let mut px: Vec<u8> = (0..64 * 64 * 4)
            .map(|_| {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (s >> 56) as u8
            })
            .collect();
        let mut prev_hash = None;
        let mut infos = Vec::new();
        for step in 0..34usize {
            // Mutate 1 unique pixel per frame so hashes differ and deltas stay tiny
            let idx = (step * 4) % px.len();
            px[idx] = px[idx].wrapping_add(13);
            let info = store
                .put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &px, prev_hash.as_ref())
                .unwrap();
            prev_hash = Some(info.media_hash);
            infos.push((info, px.clone()));
        }
        assert!(!infos[0].0.is_delta, "frame 0 must be keyframe");
        assert!(infos[1].0.is_delta, "frame 1 should be delta");
        assert!(infos[32].0.is_delta, "frame 32 (depth 32) should still be delta");
        assert!(!infos[33].0.is_delta, "frame 33 must reset to TI01 keyframe (depth cap 32)");

        let last_dec = store
            .get_raw_image_lossless(&infos[33].0.media_hash, 64 * 64)
            .unwrap()
            .unwrap();
        assert_eq!(last_dec.pixels, infos[33].1);
        let d32_dec = store
            .get_raw_image_lossless(&infos[32].0.media_hash, 64 * 64)
            .unwrap()
            .unwrap();
        assert_eq!(d32_dec.pixels, infos[32].1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remote_solid_tpak_v2_compression_parity_and_kms_roundtrip() {
        use crate::storage::object_store::LocalFsObjectStore;

        let base = std::env::temp_dir().join(format!(
            "trajectdb_solid_remote_v2_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let writer_dir = base.join("writer");
        let reader_dir = base.join("reader");
        let obj_dir = base.join("objstore");
        let key_ring = KeyRing::from_optional_key(Some([0x42u8; 32]));

        // 1. Write 200 realistic repetitive JSON blobs into local solid Zstd blocks BEFORE attach
        //    (matches `bulk-convert` followed by `bulk-convert --publish-only`!)
        let mut writer = MerkleDagStore::open_with_keyring(&writer_dir, key_ring.clone()).unwrap();
        writer.begin_solid_batch();
        let mut pairs: Vec<(Hash256, Vec<u8>)> = Vec::with_capacity(200);
        for i in 0..200usize {
            let payload = format!(
                r#"{{"role":"assistant","turn":{i},"tool":"search_docs","body":"{}","sig":"{i:06}"}}"#,
                "repeated_llm_json_context_window_segment_".repeat(48)
            )
            .into_bytes();
            let h = writer.intern_blob(&payload).unwrap();
            pairs.push((h, payload));
        }
        writer.end_solid_batch().unwrap();
        writer.sync_local_only().unwrap();
        let local_pak_bytes = fs::metadata(pack_path(&writer_dir, 1)).unwrap().len();

        // 2. Attach LocalFsObjectStore and publish via streaming solid-block passthrough!
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        writer.attach_remote_store(Arc::clone(&store), "tenant_a/shard_0");
        let packs_uploaded = writer.publish_remote_packs().unwrap();
        assert_eq!(packs_uploaded, 1);

        let tpak_bytes = store
            .get(&remote_pack_key("tenant_a/shard_0", 1))
            .unwrap();
        let tidx_bytes = store
            .get(&remote_pack_tidx_key("tenant_a/shard_0", 1))
            .unwrap();
        assert_eq!(&tidx_bytes[0..4], REMOTE_TIDX_MAGIC);
        assert_eq!(
            u32::from_le_bytes(tidx_bytes[4..8].try_into().unwrap()),
            REMOTE_TIDX_VERSION_V2,
            "solid-block remote pack must emit MTIX v2"
        );
        // Zero-recompression passthrough: `.tpak` must match local `.pak` size + 16 B framing!
        assert_eq!(
            tpak_bytes.len() as u64,
            local_pak_bytes + 16,
            "remote solid .tpak must not recompress/bloat local solid .pak!"
        );
        drop(writer);

        // 3. Cold stateless reader (EMPTY local dir) with matching KMS KeyRing verifies every chunk!
        let mut reader = MerkleDagStore::open_with_keyring(&reader_dir, key_ring).unwrap();
        reader.attach_remote_store(Arc::clone(&store), "tenant_a/shard_0");
        let hashes: Vec<Hash256> = pairs.iter().map(|(h, _)| *h).collect();
        let batch_out = reader.read_blobs_batch(&hashes).unwrap();
        assert_eq!(batch_out.len(), pairs.len());
        for ((h, want), got) in pairs.iter().zip(batch_out.iter()) {
            assert_eq!(got, want);
            assert_eq!(reader.blob_raw_len(*h).unwrap(), Some(want.len() as u32));
        }
        // Single-blob read also succeeds identically via remote solid-block cache & Range GET
        assert_eq!(reader.read_blob(pairs[42].0).unwrap(), pairs[42].1);

        // 4. Cold reader WITHOUT KeyRing must reject AEAD-encrypted remote solid block cleanly!
        let reader_no_kms_dir = base.join("reader_no_kms");
        let mut reader_no_kms = MerkleDagStore::open(&reader_no_kms_dir).unwrap();
        reader_no_kms.attach_remote_store(Arc::clone(&store), "tenant_a/shard_0");
        assert!(reader_no_kms.read_blob(pairs[0].0).is_err());

        // 5. Legacy MTIX v1 encode/decode remains 100% backwards-compatible!
        let h_v1 = pairs[0].0;
        let v1_tidx = encode_remote_pack_tidx(
            7,
            &[(
                h_v1,
                RemoteChunkLoc {
                    pack_id: 7,
                    offset: 12,
                    raw_len: 123,
                    comp_len: 45,
                },
            )],
            &[],
            &[],
        );
        assert_eq!(
            u32::from_le_bytes(v1_tidx[4..8].try_into().unwrap()),
            REMOTE_TIDX_VERSION
        );
        let (dec_pid, dec_chunks, dec_dags, dec_solids) =
            decode_remote_pack_tidx(&v1_tidx).unwrap();
        assert_eq!(dec_pid, 7);
        assert_eq!(dec_chunks.len(), 1);
        assert!(dec_dags.is_empty());
        assert!(dec_solids.is_empty());
        assert_eq!(dec_chunks[0].0, h_v1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_search_dag_heads_ascii_ci_parity_and_fleet_memoization() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_dag_search_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        store.begin_solid_batch();

        // 4-turn shared prefix across ALL 50 GRPO traces (system prompt + tool schemas + task + plan).
        let shared_prefix = vec![
            ChatMessage::new(
                "system",
                format!(
                    "SYS_PREFIX_ANCHOR You are a frontier coding agent. {}",
                    "policy_rule_block ".repeat(60)
                ),
            ),
            ChatMessage::new(
                "user",
                format!("Tool schema catalog v1.3: {}", "schema_field ".repeat(50)),
            ),
            ChatMessage::new(
                "assistant",
                format!("Acknowledged tool schemas. {}", "plan_context ".repeat(40)),
            ),
            ChatMessage::new(
                "user",
                format!("Fix flaky lock ordering bug #4092. {}", "issue_body ".repeat(40)),
            ),
        ];

        // Shared cross-branch tool error chunk (same `chunk_hash`, different `node_hash`es!).
        let shared_err_msg = ChatMessage::new(
            "tool",
            "CROSS_BRANCH_TIMEOUT: connection reset by peer on worker shard",
        );

        let mut heads: Vec<(TraceId, Hash256)> = Vec::with_capacity(50);
        for i in 0..50usize {
            let tid = TraceId::new_random();
            let mut msgs = shared_prefix.clone();
            if i < 20 {
                // 20 traces share a common 5th turn AND branch on turn 6 (testing both `node_hit` and `chunk_hit`).
                msgs.push(ChatMessage::new(
                    "assistant",
                    format!("Branch group {} exploring patch candidate", i % 4),
                ));
                if i % 2 == 0 {
                    msgs.push(shared_err_msg.clone());
                } else {
                    msgs.push(ChatMessage::new(
                        "tool",
                        format!("pytest passed on attempt {i} with UNIQUE_HIT_{}", i % 5),
                    ));
                }
            } else if i < 35 {
                // 15 traces share the exact same 5-turn head (tests O(1) `node_hit` head memoization).
                msgs.push(ChatMessage::new(
                    "assistant",
                    "Identical rollout final answer with SHARED_LEAF_TOKEN",
                ));
            } else {
                // 15 traces have unique 5th turns; only 3 match RARE_NEEDLE.
                let body = if i % 5 == 0 {
                    format!("Trace {i}: discovered Rare_Needle_Alpha in stack trace")
                } else {
                    format!("Trace {i}: standard execution output without marker")
                };
                msgs.push(ChatMessage::new("assistant", body));
            }
            let (head, _) = store.intern_messages(&msgs).unwrap();
            heads.push((tid, head.unwrap()));
        }
        store.end_solid_batch().unwrap();
        store.sync_local_only().unwrap();

        let handle = store.read_handle();

        // Helper proving 100% bit-exact parity against per-trace `messages_contain_ascii_ci`
        // AND exact chunk-read accounting!
        let verify_needle = |needle: &[u8]| -> (Vec<TraceId>, MerkleDagSearchStats) {
            let needle_lower: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
            let expected: Vec<TraceId> = heads
                .iter()
                .filter(|&&(_, h)| handle.messages_contain_ascii_ci(h, &needle_lower).unwrap())
                .map(|&(tid, _)| tid)
                .collect();

            handle.clear_solid_caches();
            let (got, stats) = handle.search_dag_heads_ascii_ci(&heads, needle).unwrap();
            let actual_chunk_reads = handle.chunk_reads();

            assert_eq!(
                got,
                expected,
                "parity mismatch for needle {:?}",
                String::from_utf8_lossy(needle)
            );
            assert_eq!(
                stats.nodes_visited,
                stats.unique_chunks_scanned + stats.duplicate_chunks_skipped,
                "conservation identity failed for needle {:?}",
                String::from_utf8_lossy(needle)
            );
            assert_eq!(
                actual_chunk_reads,
                stats.unique_chunks_scanned,
                "every unique_chunks_scanned must correspond 1:1 to actual chunk reads"
            );
            (got, stats)
        };

        // 1. Needle NOT present anywhere -> forces full fleet scan; shared 4-turn prefix (4 chunks)
        //    + shared branches + shared cross-branch chunk scanned AT MOST ONCE!
        //    Total logical nodes: 20*6 + 30*5 = 270.
        //    Unique chunks: 4 (prefix) + 4 (branch groups) + 1 (shared_err) + 10 (odd pytests)
        //                   + 1 (shared leaf) + 15 (unique turns) = 35!
        let (none_hits, none_stats) = verify_needle(b"definitely_not_in_any_trace_xyz");
        assert!(none_hits.is_empty());
        assert_eq!(none_stats.nodes_visited, 270);
        assert_eq!(none_stats.unique_chunks_scanned, 35);
        assert_eq!(none_stats.duplicate_chunks_skipped, 235);
        assert!(
            none_stats.unique_chunks_scanned * 5 < none_stats.nodes_visited,
            "expected unique_chunks_scanned ({}) << nodes_visited ({})",
            none_stats.unique_chunks_scanned,
            none_stats.nodes_visited
        );

        // 2. Needle in shared root turn 0 (mixed-case) -> matches ALL 50 traces with ONLY 1 chunk scan!
        let (root_hits, root_stats) = verify_needle(b"sys_Prefix_Anchor");
        assert_eq!(root_hits.len(), 50);
        assert_eq!(root_stats.nodes_visited, 270);
        assert_eq!(root_stats.unique_chunks_scanned, 1);
        assert_eq!(root_stats.duplicate_chunks_skipped, 269);

        // 3. Needle in cross-branch shared chunk (`chunk_hit` memoized across 4 distinct branches!)
        let (err_hits, err_stats) = verify_needle(b"cross_branch_timeout");
        assert_eq!(err_hits.len(), 10);
        assert_eq!(err_stats.nodes_visited, 270);
        assert_eq!(err_stats.unique_chunks_scanned, 35);

        // 4. Needle in rare unique late turns (mixed-case ASCII CI)
        let (rare_hits, rare_stats) = verify_needle(b"RARE_NEEDLE_ALPHA");
        assert_eq!(rare_hits.len(), 3);
        assert_eq!(rare_stats.unique_chunks_scanned, 35);

        // 5. Needle in shared leaf head (15 traces share same head)
        let (leaf_hits, _) = verify_needle(b"shared_leaf_token");
        assert_eq!(leaf_hits.len(), 15);

        // 6. Empty needle matches every trace with 0 chunk scans (parity with messages_contain_ascii_ci)
        let (empty_hits, empty_stats) = verify_needle(b"");
        assert_eq!(empty_hits.len(), 50);
        assert_eq!(empty_stats.unique_chunks_scanned, 0);

        // 7. Duplicate TraceId across multiple turn heads deduplicates cleanly in first-match order
        let dup_tid = heads[0].0;
        let dup_heads = vec![(dup_tid, heads[0].1), (dup_tid, heads[25].1)];
        let (dup_got, _) = handle
            .search_dag_heads_ascii_ci(&dup_heads, b"sys_prefix_anchor")
            .unwrap();
        assert_eq!(dup_got, vec![dup_tid]);

        // 8. Missing DagNode propagates DbError::NotFound (parity with messages_contain_ascii_ci)
        let missing = Hash256([0xAB; 32]);
        assert!(matches!(
            handle.search_dag_heads_ascii_ci(&[(TraceId::new_random(), missing)], b"abc"),
            Err(DbError::NotFound(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_search_dag_heads_ascii_ci_remote_cold_store_parity() {
        use crate::storage::object_store::LocalFsObjectStore;

        let base = std::env::temp_dir().join(format!(
            "trajectdb_merkle_remote_search_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let writer_dir = base.join("writer");
        let reader_dir = base.join("reader");
        let obj_dir = base.join("obj");

        let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
        writer.begin_solid_batch();
        let prefix = vec![
            ChatMessage::new("system", "Remote fleet system prompt ".repeat(40)),
            ChatMessage::new("user", "Shared task specification ".repeat(40)),
        ];
        let mut heads = Vec::new();
        for i in 0..12usize {
            let mut m = prefix.clone();
            m.push(ChatMessage::new(
                "assistant",
                if i % 3 == 0 {
                    format!("Remote hit {i}: MAGIC_REMOTE_MATCH")
                } else {
                    format!("Remote miss {i}: normal step")
                },
            ));
            let (h, _) = writer.intern_messages(&m).unwrap();
            heads.push((TraceId::new_random(), h.unwrap()));
        }
        writer.end_solid_batch().unwrap();
        writer.sync_local_only().unwrap();

        let obj_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        writer.attach_remote_store(Arc::clone(&obj_store), "fleet/s0");
        writer.publish_remote_packs().unwrap();
        drop(writer);

        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&obj_store), "fleet/s0");
        let handle = reader.read_handle();
        let (got, stats) = handle
            .search_dag_heads_ascii_ci(&heads, b"magic_remote_match")
            .unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(stats.nodes_visited, 36);
        assert_eq!(stats.unique_chunks_scanned, 14); // 2 shared prefix + 12 unique leaves
        assert_eq!(stats.duplicate_chunks_skipped, 22);

        let expected: Vec<TraceId> = heads
            .iter()
            .filter(|&&(_, h)| {
                handle
                    .messages_contain_ascii_ci(h, b"magic_remote_match")
                    .unwrap()
            })
            .map(|&(tid, _)| tid)
            .collect();
        assert_eq!(got, expected);

        let _ = fs::remove_dir_all(&base);
    }

    fn values_hit(msg: &ChatMessage, needle: &[u8]) -> bool {
        message_chunk_values_contain_ascii_ci(&msg.canonical_bytes(), needle)
    }

    #[test]
    fn message_values_search_ignores_keys_and_parts_and_decodes_escapes() {
        use crate::model::span::ToolCall;

        // JSON keys are in every stored chunk but are not searchable values.
        let plain = ChatMessage::new("user", "hello there");
        let raw = plain.canonical_bytes();
        let keys: [&[u8]; 2] = [b"role", b"content"];
        for key in keys {
            assert!(contains_ascii_ci(&raw, key), "fixture: raw chunk holds the key");
            assert!(!values_hit(&plain, key), "key {:?} must not match", String::from_utf8_lossy(key));
        }
        assert!(values_hit(&plain, b"user"));
        assert!(values_hit(&plain, b"hello there"));
        assert!(values_hit(&plain, b""), "an empty needle matches like the raw scan");

        let mut call = ChatMessage::new("assistant", "calling");
        call.name = Some("AgentSmith".into());
        call.tool_call_id = Some("call_zz9".into());
        call.tool_calls = vec![ToolCall {
            id: "c1".into(),
            name: "Lookup".into(),
            arguments: r#"{"q":"kiwi"}"#.into(),
        }];
        let call_keys: [&[u8]; 3] = [b"tool_calls", b"arguments", b"tool_call_id"];
        for key in call_keys {
            assert!(!values_hit(&call, key), "key {:?} must not match", String::from_utf8_lossy(key));
        }
        let call_values: [&[u8]; 5] = [b"agentsmith", b"call_zz9", b"c1", b"lookup", b"kiwi"];
        for value in call_values {
            assert!(values_hit(&call, value), "value {:?} must match", String::from_utf8_lossy(value));
        }
        // The arguments value holds `"q"`; the stored chunk holds it escaped as `\"q\"`.
        assert!(!contains_ascii_ci(&call.canonical_bytes(), b"\"q\""));
        assert!(values_hit(&call, b"\"q\""), "an escaped quote in a value must match");

        let quoted = ChatMessage::new("user", "a\"b");
        assert!(!contains_ascii_ci(&quoted.canonical_bytes(), b"a\"b"));
        assert!(values_hit(&quoted, b"a\"b"));
        let lines = ChatMessage::new("user", "line1\nline2\tend");
        assert!(values_hit(&lines, b"1\nl"));
        assert!(values_hit(&lines, b"2\te"));
        assert!(!values_hit(&lines, b"1\\nl"), "the escape sequence itself is not a value");
        let path = ChatMessage::new("user", "C:\\temp\\kiwi");
        assert!(values_hit(&path, b"c:\\temp\\kiwi"));
        assert!(!values_hit(&path, b"\\\\temp"), "a doubled escape backslash is not a value");
        let unicode = ChatMessage::new("user", "Zürich KIWI");
        assert!(values_hit(&unicode, b"rich kiwi"));
        // A control character is stored as `\u0001`; the escape text never matches.
        let control = ChatMessage::new("user", "x\u{1}y");
        assert!(contains_ascii_ci(&control.canonical_bytes(), b"u0001"));
        assert!(!values_hit(&control, b"u0001"));
        assert!(values_hit(&control, b"x\x01y"));

        // `parts` are not searchable (inline, row and `.tidx` paths skip them too).
        let with_parts = ChatMessage::from_json(
            &json::parse(
                r#"{"role":"user","content":"plain","parts":[{"type":"text","content":"partsonlyword"}]}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let parts_raw = with_parts.canonical_bytes();
        assert!(contains_ascii_ci(&parts_raw, b"partsonlyword"));
        assert!(!values_hit(&with_parts, b"partsonlyword"));
        assert!(!values_hit(&with_parts, b"parts"));
        assert!(values_hit(&with_parts, b"plain"));

        // A chunk that is not JSON keeps the raw byte match.
        assert!(message_chunk_values_contain_ascii_ci(b"not json kiwi", b"kiwi"));
        assert!(!message_chunk_values_contain_ascii_ci(b"not json kiwi", b"zzz"));
    }

    /// A raw-byte miss skips decoding for needles with `/`, `"`, `\` or control characters too,
    /// unless the chunk may spell a matching value another way (`\/` or a `\u` escape).
    #[test]
    fn raw_miss_is_definite_unless_the_chunk_can_spell_the_needle_another_way() {
        // `/` is stored as itself, so a path needle needs no decoding when the chunk has no `\/`.
        let url = ChatMessage::new("user", "GET /api/v2/items");
        let raw = url.canonical_bytes();
        assert!(raw_message_miss_is_definite(&raw, b"api/v1"));
        assert!(!values_hit(&url, b"api/v1"));
        assert!(values_hit(&url, b"api/v2"));
        // Another writer's `\/` decodes to `/`, so that chunk is decoded.
        let escaped_slash: &[u8] = br#"{"content":"GET \/api\/v1\/items","role":"user"}"#;
        assert!(!raw_message_miss_is_definite(escaped_slash, b"api/v1"));
        assert!(message_chunk_values_contain_ascii_ci(escaped_slash, b"api/v1"));
        assert!(raw_message_miss_is_definite(escaped_slash, b"zzz"), "no `/` in the needle");

        // `"`, `\` and control characters are looked up in their escaped form.
        let quoted = ChatMessage::new("user", "say \"hi\" to C:\\temp\nnow");
        let raw = quoted.canonical_bytes();
        assert!(raw_message_miss_is_definite(&raw, b"\"bye\""));
        assert!(!values_hit(&quoted, b"\"bye\""));
        assert!(!raw_message_miss_is_definite(&raw, b"\"hi\""));
        assert!(values_hit(&quoted, b"\"hi\""));
        assert!(!raw_message_miss_is_definite(&raw, b"c:\\temp\nnow"));
        assert!(values_hit(&quoted, b"c:\\temp\nnow"));
        assert!(raw_message_miss_is_definite(&raw, b"temp\nlater"));
        assert!(!values_hit(&quoted, b"temp\nlater"));
        // A `\u` escape (here `\u0022` for `"`) always sends the chunk to decoding.
        let unicode_quote: &[u8] = br#"{"content":"say \u0022hi\u0022","role":"user"}"#;
        assert!(!raw_message_miss_is_definite(unicode_quote, b"\"hi\""));
        assert!(message_chunk_values_contain_ascii_ci(unicode_quote, b"\"hi\""));
    }

    /// Seeded property test: over 10,000 random messages (escapes, non-ASCII text, JSON-key words
    /// inside values, tool calls and `parts`), the value-only search of the stored chunks equals a
    /// direct check of the message fields, per chunk, per chain and through the fleet search.
    #[test]
    fn message_values_search_matches_message_fields_on_random_messages() {
        use crate::model::span::ToolCall;

        struct XorShift(u64);
        impl XorShift {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn below(&mut self, n: usize) -> usize {
                (self.next() % n as u64) as usize
            }
        }
        const WORDS: [&str; 22] = [
            "role", "content", "name", "tool_calls", "arguments", "parts", "id", "kiwi",
            "Lookup", "alpha", "BETA", "x\"y", "back\\slash", "line\nbreak", "tab\there",
            "Zürich", "naïve", "path/to", "\u{1}ctl", "emoji\u{1F600}", "{\"q\":1}", "Role_Admin",
        ];
        const ROLES: [&str; 5] = ["user", "assistant", "system", "tool", "Role_Admin"];
        let needles: [&[u8]; 17] = [
            b"role", b"content", b"name", b"tool_calls", b"arguments", b"parts", b"type", b"kiwi",
            b"lookup", b"x\"y", b"\\slash", b"e\nb", b"b\th", b"rich", b"path/to", b"ctl",
            b"\"q\":",
        ];
        fn text(rng: &mut XorShift) -> String {
            let n = rng.below(5);
            let mut out = String::new();
            for i in 0..n {
                if i > 0 {
                    out.push_str([" ", "_", ""][rng.below(3)]);
                }
                out.push_str(WORDS[rng.below(WORDS.len())]);
            }
            out
        }
        fn field_hit(s: &str, needle: &[u8]) -> bool {
            s.to_lowercase().contains(std::str::from_utf8(needle).unwrap())
        }
        fn oracle(m: &ChatMessage, needle: &[u8]) -> bool {
            field_hit(&m.role, needle)
                || field_hit(&m.content, needle)
                || m.name.as_deref().is_some_and(|s| field_hit(s, needle))
                || m.tool_call_id.as_deref().is_some_and(|s| field_hit(s, needle))
                || m.tool_calls.iter().any(|tc| {
                    field_hit(&tc.id, needle) || field_hit(&tc.name, needle) || field_hit(&tc.arguments, needle)
                })
        }

        let mut rng = XorShift(0x5EED_7A33_6000_0001);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_values_search_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        store.begin_solid_batch();
        let mut conversations: Vec<(TraceId, Hash256, Vec<ChatMessage>)> = Vec::new();
        let mut total = 0usize;
        while total < 10_000 {
            let len = 1 + rng.below(4);
            let mut msgs = Vec::with_capacity(len);
            for _ in 0..len {
                let mut m = ChatMessage::new(ROLES[rng.below(ROLES.len())], text(&mut rng));
                if rng.below(4) == 0 {
                    m.name = Some(text(&mut rng));
                }
                if rng.below(4) == 0 {
                    m.tool_call_id = Some(text(&mut rng));
                }
                for _ in 0..rng.below(3) {
                    m.tool_calls.push(ToolCall {
                        id: text(&mut rng),
                        name: text(&mut rng),
                        arguments: text(&mut rng),
                    });
                }
                if rng.below(5) == 0 {
                    let mut part = BTreeMap::new();
                    part.insert("type".to_string(), JsonValue::String("text".into()));
                    part.insert("content".to_string(), JsonValue::String(text(&mut rng)));
                    m.parts = Some(Arc::from(vec![JsonValue::Object(part)]));
                }
                // Per chunk: the stored form decodes to the same message, and the value-only
                // search of its bytes equals the direct field check.
                let bytes = m.canonical_bytes();
                let decoded =
                    ChatMessage::from_json_owned(json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap())
                        .unwrap();
                assert_eq!(decoded, m, "canonical chunk must round-trip");
                for needle in needles {
                    assert_eq!(
                        message_chunk_values_contain_ascii_ci(&bytes, needle),
                        oracle(&m, needle),
                        "chunk {:?} needle {:?}",
                        String::from_utf8_lossy(&bytes),
                        String::from_utf8_lossy(needle)
                    );
                }
                msgs.push(m);
            }
            total += len;
            let (head, _) = store.intern_messages(&msgs).unwrap();
            conversations.push((TraceId::new_random(), head.unwrap(), msgs));
        }
        store.end_solid_batch().unwrap();
        store.sync_local_only().unwrap();
        let handle = store.read_handle();
        let heads: Vec<(TraceId, Hash256)> = conversations.iter().map(|(t, h, _)| (*t, *h)).collect();

        for needle in needles {
            let mut expected = Vec::new();
            for (tid, head, msgs) in &conversations {
                let want = msgs.iter().any(|m| oracle(m, needle));
                assert_eq!(
                    handle.messages_contain_values_ascii_ci(*head, needle).unwrap(),
                    want,
                    "chain needle {:?}",
                    String::from_utf8_lossy(needle)
                );
                if want && !expected.contains(tid) {
                    expected.push(*tid);
                }
            }
            let (got, stats) = handle.search_dag_heads_values_ascii_ci(&heads, needle).unwrap();
            assert_eq!(got, expected, "fleet needle {:?}", String::from_utf8_lossy(needle));
            assert_eq!(
                stats.nodes_visited,
                stats.unique_chunks_scanned + stats.duplicate_chunks_skipped
            );
        }
        // The key-name needles match only where a value holds the word: never on every chain.
        let key_needles: [&[u8]; 4] = [b"role", b"content", b"tool_calls", b"arguments"];
        for needle in key_needles {
            let (got, _) = handle.search_dag_heads_values_ascii_ci(&heads, needle).unwrap();
            assert!(
                got.len() < heads.len(),
                "{:?} must not match every chain",
                String::from_utf8_lossy(needle)
            );
        }
        let (got, _) = handle.search_dag_heads_values_ascii_ci(&heads, b"type").unwrap();
        assert!(got.is_empty(), "`type` occurs only as a `parts` key");

        let _ = fs::remove_dir_all(&dir);
    }

    struct CountingDelayedRemoteStore {
        inner: crate::storage::object_store::InMemoryObjectStore,
        list_calls: AtomicUsize,
        tidx_get_calls: AtomicUsize,
        list_delay_ms: AtomicU64,
        tidx_delay_ms: AtomicU64,
    }

    impl CountingDelayedRemoteStore {
        fn new(list_delay_ms: u64, tidx_delay_ms: u64) -> Self {
            Self {
                inner: crate::storage::object_store::InMemoryObjectStore::new(),
                list_calls: AtomicUsize::new(0),
                tidx_get_calls: AtomicUsize::new(0),
                list_delay_ms: AtomicU64::new(list_delay_ms),
                tidx_delay_ms: AtomicU64::new(tidx_delay_ms),
            }
        }
    }

    impl ObjectStore for CountingDelayedRemoteStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            if key.ends_with(".tidx") {
                self.tidx_get_calls.fetch_add(1, Ordering::SeqCst);
                let d = self.tidx_delay_ms.load(Ordering::Acquire);
                if d > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(d));
                }
            }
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
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            let d = self.list_delay_ms.load(Ordering::Acquire);
            if d > 0 {
                std::thread::sleep(std::time::Duration::from_millis(d));
            }
            self.inner.list(prefix)
        }
    }

    #[test]
    fn test_refresh_remote_pack_dir_single_flight_eliminates_thundering_herd() {
        let base = std::env::temp_dir().join(format!(
            "trajectdb_merkle_single_flight_{}",
            SpanId::new_random().to_hex()
        ));
        let writer_dir = base.join("writer");
        let reader_dir = base.join("reader");
        let _ = fs::remove_dir_all(&base);

        let counting = Arc::new(CountingDelayedRemoteStore::new(40, 35));
        let obj_store: Arc<dyn ObjectStore> = counting.clone();

        // Attach remote store to cold reader BEFORE packs exist so `remote_packs` starts empty.
        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&obj_store), "sf/s0");

        // Publish 4 separate remote packs from an independent writer.
        let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
        writer.attach_remote_store(Arc::clone(&obj_store), "sf/s0");
        let mut expected_blobs: Vec<(Hash256, Vec<u8>)> = Vec::new();
        for pack_round in 0..4usize {
            for j in 0..4usize {
                let payload = format!("single_flight_pack_{pack_round}_chunk_{j}_payload")
                    .into_bytes();
                let h = writer.intern_blob(&payload).unwrap();
                expected_blobs.push((h, payload));
            }
            let uploaded = writer.publish_remote_packs().unwrap();
            assert_eq!(uploaded, 1);
        }
        drop(writer);

        // Reset counters before launching 8 concurrent cold worker threads on a barrier!
        counting.list_calls.store(0, Ordering::SeqCst);
        counting.tidx_get_calls.store(0, Ordering::SeqCst);

        let handle = reader.read_handle();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|s| {
            for tid in 0..8usize {
                let rh = handle.clone();
                let b = Arc::clone(&barrier);
                let (h, want) = expected_blobs[tid % expected_blobs.len()].clone();
                s.spawn(move || {
                    b.wait();
                    let got = rh.read_blob(h).unwrap();
                    assert_eq!(got, want);
                });
            }
        });

        assert_eq!(
            counting.list_calls.load(Ordering::SeqCst),
            1,
            "8 concurrent cold readers must coalesce into EXACTLY 1 remote pack list()"
        );
        assert_eq!(
            counting.tidx_get_calls.load(Ordering::SeqCst),
            4,
            "8 concurrent cold readers must fetch each of the 4 pack_*.tidx files EXACTLY ONCE"
        );
        assert_eq!(
            REMOTE_MERKLE_PARALLEL_CONCURRENCY, 16,
            "cold remote Merkle parallel concurrency must be 16"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_spawn_remote_pack_dir_prewarm_idempotent_nonblocking_and_drop_safe() {
        let base = std::env::temp_dir().join(format!(
            "trajectdb_merkle_prewarm_{}",
            SpanId::new_random().to_hex()
        ));
        let writer_dir = base.join("writer");
        let reader_dir = base.join("reader");
        let reader_drop_dir = base.join("reader_drop");
        let _ = fs::remove_dir_all(&base);

        let counting = Arc::new(CountingDelayedRemoteStore::new(15, 15));
        let obj_store: Arc<dyn ObjectStore> = counting.clone();

        // Attach reader BEFORE publishing so we test explicit `spawn_remote_pack_dir_prewarm()`.
        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&obj_store), "pw/s0");

        let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
        writer.attach_remote_store(Arc::clone(&obj_store), "pw/s0");
        let b1 = b"prewarm_pack_1_blob_alpha".to_vec();
        let h1 = writer.intern_blob(&b1).unwrap();
        assert_eq!(writer.publish_remote_packs().unwrap(), 1);
        let b2 = b"prewarm_pack_2_blob_beta".to_vec();
        let h2 = writer.intern_blob(&b2).unwrap();
        assert_eq!(writer.publish_remote_packs().unwrap(), 1);

        counting.list_calls.store(0, Ordering::SeqCst);
        counting.tidx_get_calls.store(0, Ordering::SeqCst);

        // Repeated calls to `spawn_remote_pack_dir_prewarm` are non-blocking and idempotent!
        for _ in 0..5 {
            reader.spawn_remote_pack_dir_prewarm();
        }
        // Wait briefly for background pre-warm to finish loading both packs.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let loaded = reader
                .remote_packs
                .read()
                .map(|g| g.loaded_pack_ids.len())
                .unwrap_or(0);
            if loaded >= 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(reader.remote_packs.read().unwrap().loaded_pack_ids.len(), 2);
        assert_eq!(counting.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(counting.tidx_get_calls.load(Ordering::SeqCst), 2);

        // Cold blobs in packs 1 & 2 resolve immediately with ZERO additional list/.tidx GETs!
        assert_eq!(reader.read_blob(h1).unwrap(), b1);
        assert_eq!(reader.read_blob(h2).unwrap(), b2);
        assert_eq!(counting.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(counting.tidx_get_calls.load(Ordering::SeqCst), 2);

        // Publish a 3rd pack AFTER prewarm finished -> miss triggers incremental refresh cleanly!
        let b3 = b"post_prewarm_pack_3_blob_gamma".to_vec();
        let h3 = writer.intern_blob(&b3).unwrap();
        assert_eq!(writer.publish_remote_packs().unwrap(), 1);
        assert_eq!(reader.read_blob(h3).unwrap(), b3);
        assert_eq!(counting.tidx_get_calls.load(Ordering::SeqCst), 3);

        // Dropping `MerkleDagStore` while a slow pre-warm is running MUST NOT block or hang!
        counting.tidx_delay_ms.store(1_500, Ordering::Release);
        let mut slow_reader = MerkleDagStore::open(&reader_drop_dir).unwrap();
        slow_reader.attach_remote_store(Arc::clone(&obj_store), "pw/s0");
        let t_drop = std::time::Instant::now();
        drop(slow_reader);
        assert!(
            t_drop.elapsed() < std::time::Duration::from_millis(250),
            "dropping MerkleDagStore during slow prewarm must not block, took {:?}",
            t_drop.elapsed()
        );

        drop(writer);
        drop(reader);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_compaction_edge_persistence_kms_tenant_and_cycle_guard() {
        let dir_plain = std::env::temp_dir().join(format!(
            "trajectdb_compaction_plain_{}",
            SpanId::new_random().to_hex()
        ));
        let dir_kms = std::env::temp_dir().join(format!(
            "trajectdb_compaction_kms_{}",
            SpanId::new_random().to_hex()
        ));
        let h = |seed: u8| -> [u8; 32] { crate::crypto::blake3::hash(&[seed; 16]) };

        // 1. Plaintext persistence + reload + fail-closed tenant check + cycle guard.
        {
            let mut store = MerkleDagStore::open(&dir_plain).unwrap();
            let mut meta = BTreeMap::new();
            meta.insert("reason".into(), "window_80pct".into());
            let edge1 = CompactionEdge::new(
                "trace-alpha",
                "tenant-a",
                1,
                h(2),
                vec![h(1), h(2)],
                h(10),
                Some(h(3)),
                4000,
                400,
                1_700_000_000_000,
                "sliding_summary",
                meta,
            );
            let stored = store.record_compaction_edge(edge1.clone()).unwrap();
            assert_eq!(stored.edge_id, edge1.edge_id);
            assert!(stored.verify_edge_id());
            store.record_trace_head("trace-alpha", "tenant-a", h(4)).unwrap();

            // Self-referential edge rejected
            let self_loop = CompactionEdge::new(
                "trace-alpha",
                "tenant-a",
                2,
                h(10),
                vec![h(10)],
                h(10),
                None,
                500,
                100,
                1_700_000_000_001,
                "sliding_summary",
                BTreeMap::new(),
            );
            assert!(store.record_compaction_edge(self_loop).is_err());

            // Multi-hop cycle rejected (edge1 has summary=h(10) -> [h(1), h(2)]; trying summary=h(1) -> [h(10)])
            let cycle = CompactionEdge::new(
                "trace-alpha",
                "tenant-a",
                2,
                h(10),
                vec![h(10)],
                h(1),
                None,
                500,
                100,
                1_700_000_000_002,
                "sliding_summary",
                BTreeMap::new(),
            );
            assert!(store.record_compaction_edge(cycle).is_err());

            // Cross-tenant read & write fail closed
            assert!(matches!(
                store.compaction_edges_for_trace("trace-alpha", "tenant-b"),
                Err(DbError::PermissionDenied(_))
            ));
            let xtenant = CompactionEdge::new(
                "trace-alpha",
                "tenant-b",
                2,
                h(3),
                vec![h(3)],
                h(11),
                None,
                100,
                50,
                1_700_000_000_003,
                "sliding_summary",
                BTreeMap::new(),
            );
            assert!(matches!(
                store.record_compaction_edge(xtenant),
                Err(DbError::PermissionDenied(_))
            ));
            store.sync().unwrap();
        }
        // Reopen plaintext and verify exact recovery + torn tail tolerance
        {
            let log_path = dir_plain.join("compaction_edges.log");
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(b"TCE1_TORN_TAIL_BYTES").unwrap();
            let store = MerkleDagStore::open(&dir_plain).unwrap();
            let edges = store
                .compaction_edges_for_trace("trace-alpha", "tenant-a")
                .unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].summary_node_hash, h(10));
            assert_eq!(
                store.trace_head("trace-alpha", "tenant-a").unwrap(),
                Some(h(4))
            );
        }

        // 2. KMS AEAD TDE persistence + ciphertext verification + downgrade protection.
        let kr = KeyRing::new(1, [0xA5u8; 32]);
        {
            let mut store = MerkleDagStore::open_with_keyring(&dir_kms, Some(kr.clone())).unwrap();
            let edge = CompactionEdge::new(
                "secret-trace-99",
                "tenant-kms",
                1,
                h(20),
                vec![h(19), h(20)],
                h(30),
                Some(h(21)),
                9000,
                900,
                1_700_000_100_000,
                "hierarchical_rollup",
                BTreeMap::new(),
            );
            store.record_compaction_edge(edge).unwrap();
            store.sync().unwrap();
        }
        let raw_bytes = fs::read(dir_kms.join("compaction_edges.log")).unwrap();
        assert!(
            !raw_bytes
                .windows(b"secret-trace-99".len())
                .any(|w| w == b"secret-trace-99"),
            "KMS-encrypted compaction_edges.log must not leak plaintext trace_id"
        );
        // Opening without KeyRing must fail closed
        assert!(MerkleDagStore::open(&dir_kms).is_err());
        // Opening with wrong key must fail closed
        let wrong_kr = KeyRing::new(1, [0x5Au8; 32]);
        assert!(MerkleDagStore::open_with_keyring(&dir_kms, Some(wrong_kr)).is_err());
        // Opening with correct KeyRing succeeds cleanly
        let reopened = MerkleDagStore::open_with_keyring(&dir_kms, Some(kr.clone())).unwrap();
        let loaded = reopened
            .compaction_edges_for_trace("secret-trace-99", "tenant-kms")
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].strategy, "hierarchical_rollup");
        // Downgrade protection: opening plaintext dir WITH a master-key KeyRing must fail closed!
        assert!(MerkleDagStore::open_with_keyring(&dir_plain, Some(kr)).is_err());

        let _ = fs::remove_dir_all(&dir_plain);
        let _ = fs::remove_dir_all(&dir_kms);
    }

    #[test]
    fn test_upgrade_to_tde_key_ring_reencrypts_all_record_types_and_indexes() {
        let root = std::env::temp_dir().join(format!(
            "tdb_merkle_tde_upgrade_all_{}",
            SpanId::new_random().to_hex()
        ));
        let chunks_dir = root.join("chunks");
        let _ = fs::remove_dir_all(&root);

        let raw_marker = b"MERKLE_UNIT_STANDALONE_PNG_MARKER_001";
        let v1_marker = b"MERKLE_UNIT_SOLID_V1_MARKER_002";
        let zdf2_marker = b"MERKLE_UNIT_ZDF2_DICT_MARKER_003";
        let edge_trace = "merkle-unit-compaction-trace-004";

        let mut store = MerkleDagStore::open_with_max_ram_index_entries(&chunks_dir, None, 16).unwrap();

        // 1. Standalone raw-passthrough chunk (PNG header skips solid packing).
        let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        png_bytes.extend_from_slice(raw_marker);
        png_bytes.extend_from_slice(&[0x33u8; 2048]);
        let png_hash = store.intern_blob(&png_bytes).unwrap();

        // 2. Explicit v1 monolithic solid block (`SOLID_BLOCK_SENTINEL`).
        let mut v1_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
        for i in 0..4u32 {
            let mut body = Vec::new();
            body.extend_from_slice(v1_marker);
            body.extend_from_slice(format!("_item_{i}_").as_bytes());
            body.extend_from_slice(&vec![b'V'; 4096]);
            let mut h = Blake3Hasher::new();
            h.update(&[0x00]);
            h.update(&body);
            v1_chunks.push((Hash256(h.finalize()), body));
        }
        let v1_block = build_precompressed_solid_block_v1(&v1_chunks, 3, None).unwrap();
        assert_eq!(&v1_block.record_bytes[0..32], &SOLID_BLOCK_SENTINEL);
        store
            .commit_precompressed_solid_blocks(vec![v1_block], 0, 0, 0)
            .unwrap();

        // 3. ZDF2 seekable trained-dictionary solid block (`SOLID_DICT_BLOCK_SENTINEL`, >= 128 KiB, >= 2 frames, non-empty dict).
        let mut zdf2_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
        for i in 0..64u32 {
            let mut body = Vec::new();
            body.extend_from_slice(b"{\"role\":\"assistant\",\"prefix\":\"shared_dictionary_context_");
            body.extend_from_slice(zdf2_marker);
            body.extend_from_slice(format!("\",\"turn\":{i},\"text\":\"").as_bytes());
            for j in 0..260u32 {
                body.extend_from_slice(
                    format!("token_{}_{} ", i, j.wrapping_mul(13) % 97).as_bytes(),
                );
            }
            body.extend_from_slice(b"\"}");
            let mut h = Blake3Hasher::new();
            h.update(&[0x00]);
            h.update(&body);
            zdf2_chunks.push((Hash256(h.finalize()), body));
        }
        let zdf2_block = build_precompressed_solid_block(&zdf2_chunks, 3, None).unwrap();
        assert_eq!(&zdf2_block.record_bytes[0..32], &SOLID_DICT_BLOCK_SENTINEL);
        let zdf2_dict_raw_len =
            u32::from_le_bytes(zdf2_block.record_bytes[44 + 12..44 + 16].try_into().unwrap());
        assert!(zdf2_dict_raw_len > 0, "precondition: ZDF2 block carries a trained dictionary");
        store
            .commit_precompressed_solid_blocks(vec![zdf2_block], 0, 0, 0)
            .unwrap();

        // 4. Record a plaintext compaction edge and spill to `merkle_idx` + `checkpoint.meta`.
        let mut edge_head = [0u8; 32];
        edge_head[0] = 0x7E;
        let edge = CompactionEdge::new(
            edge_trace,
            "tenant-upgrade",
            1,
            edge_head,
            vec![edge_head],
            [0x8Au8; 32],
            None,
            1200,
            200,
            1_700_000_000_000,
            "summary",
            BTreeMap::new(),
        );
        store.record_compaction_edge(edge).unwrap();
        store.spill_ram_index_to_disk().unwrap();
        assert!(checkpoint_meta_path(&chunks_dir).exists());

        // Precondition: plaintext PNG marker is present in packfile prior to upgrade.
        let before_pack = fs::read(pack_path(&chunks_dir, 1)).unwrap();
        assert!(
            before_pack
                .windows(raw_marker.len())
                .any(|w| w == raw_marker)
        );
        assert!(store.tde_upgrade_staging_bytes() >= before_pack.len() as u64);

        // Upgrade in place to master TDE KeyRing.
        let kr = KeyRing::new(1, [0x6Bu8; 32]);
        store.upgrade_to_tde_key_ring(kr.clone()).unwrap();
        assert_eq!(store.tde_upgrade_staging_bytes(), 0);

        let verify_reads = |s: &MerkleDagStore| {
            assert_eq!(s.read_blob(png_hash).unwrap(), png_bytes);
            for (h, expected) in &v1_chunks {
                assert_eq!(s.read_blob(*h).unwrap(), *expected);
            }
            for (h, expected) in &zdf2_chunks {
                assert_eq!(s.read_blob(*h).unwrap(), *expected);
            }
            let edges = s
                .compaction_edges_for_trace(edge_trace, "tenant-upgrade")
                .unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].strategy, "summary");
        };

        // Immediate reads (with caches cleared by upgrade) must decrypt all 3 formats cleanly.
        verify_reads(&store);

        // Zero plaintext markers remain in packfiles or compaction_edges.log on disk.
        let after_pack = fs::read(pack_path(&chunks_dir, 1)).unwrap();
        for marker in [raw_marker.as_slice(), v1_marker.as_slice(), zdf2_marker.as_slice()] {
            assert!(
                !after_pack.windows(marker.len()).any(|w| w == marker),
                "plaintext marker remained in re-encrypted packfile"
            );
        }
        let after_compaction = fs::read(chunks_dir.join("compaction_edges.log")).unwrap();
        assert!(
            !after_compaction
                .windows(edge_trace.len())
                .any(|w| w == edge_trace.as_bytes())
        );
        drop(store);

        // Reopen with KeyRing: fast boot via updated `checkpoint.meta` and full decryption.
        let reopened = MerkleDagStore::open_with_max_ram_index_entries(
            &chunks_dir,
            Some(kr),
            16,
        )
        .unwrap();
        assert_eq!(
            reopened.replayed_log_bytes(),
            after_compaction.len() as u64,
            "updated checkpoint.meta must skip replaying packfiles on reopen"
        );
        verify_reads(&reopened);
        drop(reopened);

        // Reopen without KeyRing must refuse encrypted compaction log / chunks.
        assert!(MerkleDagStore::open(&chunks_dir).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_upgrade_to_tde_key_ring_rollback_on_corrupt_pack_leaves_existing_packs_readable() {
        let root = std::env::temp_dir().join(format!(
            "tdb_merkle_tde_rollback_{}",
            SpanId::new_random().to_hex()
        ));
        let chunks_dir = root.join("chunks");
        let _ = fs::remove_dir_all(&root);

        let mut store = MerkleDagStore::open(&chunks_dir).unwrap();
        let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        png_bytes.extend_from_slice(b"ROLLBACK_PLAINTEXT_BLOB_MARKER");
        let h1 = store.intern_blob(&png_bytes).unwrap();
        store.sync().unwrap();
        let pack1_before = fs::read(pack_path(&chunks_dir, 1)).unwrap();

        // Plant a corrupt second packfile so staging fails mid-upgrade after pack 1 succeeds.
        fs::write(pack_path(&chunks_dir, 2), b"truncated_corrupt_pack_header").unwrap();

        let kr = KeyRing::new(1, [0x7Cu8; 32]);
        let err = store.upgrade_to_tde_key_ring(kr).unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err:?}");

        // Existing pack 1 and live store state remain untouched and readable in plaintext.
        assert!(store.key_ring.is_none());
        assert!(!store.require_encryption);
        assert_eq!(fs::read(pack_path(&chunks_dir, 1)).unwrap(), pack1_before);
        store.read_handle().clear_solid_caches();
        assert_eq!(store.read_blob(h1).unwrap(), png_bytes);

        // No leftover staging directory in parent root.
        let leftover: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("tde-upgrade"))
            .collect();
        assert!(leftover.is_empty(), "staging dir was not cleaned up: {leftover:?}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_compaction_edge_oversized_trace_id_rejected_and_positive_control() {
        let root = std::env::temp_dir().join(format!(
            "tdb_merkle_compaction_cap_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&root);
        let mut store = MerkleDagStore::open(&root).unwrap();

        // Positive control: normal trace_id succeeds and survives reopen.
        let valid_turns = vec![[0x11u8; 32], [0x22u8; 32]];
        let valid_edge = CompactionEdge::new(
            "trace-normal-001",
            "tenant-a",
            1,
            [0x01u8; 32],
            valid_turns,
            [0x33u8; 32],
            None,
            100,
            20,
            1_000,
            "summary",
            BTreeMap::new(),
        );
        let stored = store.record_compaction_edge(valid_edge).unwrap();
        assert_eq!(
            store
                .compaction_edges_for_trace("trace-normal-001", "tenant-a")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(stored.trace_id, "trace-normal-001");

        // Oversized trace_id (65,536 bytes) with many turns must be rejected cleanly.
        let mut many_turns = Vec::with_capacity(500);
        for i in 0..500u32 {
            let mut h = [0u8; 32];
            h[0..4].copy_from_slice(&(i + 1).to_le_bytes());
            h[31] = 0xAA;
            many_turns.push(h);
        }
        let huge_trace = "t".repeat(65_536);
        let oversized = CompactionEdge::new(
            huge_trace.clone(),
            "tenant-a",
            1,
            [0x44u8; 32],
            many_turns.clone(),
            [0x55u8; 32],
            None,
            5_000,
            100,
            2_000,
            "summary",
            BTreeMap::new(),
        );
        let json_val = oversized.to_json();
        let json_res = CompactionEdge::from_json(&json_val);
        assert!(
            matches!(json_res, Err(DbError::PayloadTooLarge(_))),
            "CompactionEdge::from_json must reject oversized trace_id with PayloadTooLarge, got {json_res:?}"
        );
        let rec_res = store.record_compaction_edge(oversized.clone());
        assert!(
            matches!(rec_res, Err(DbError::PayloadTooLarge(_))),
            "record_compaction_edge must reject oversized trace_id with PayloadTooLarge, got {rec_res:?}"
        );
        let head_res = store.record_trace_head(&huge_trace, "tenant-a", [0x66u8; 32]);
        assert!(
            matches!(head_res, Err(DbError::PayloadTooLarge(_))),
            "record_trace_head must reject oversized trace_id with PayloadTooLarge, got {head_res:?}"
        );

        // Pre-upgrade log replay with a legacy 65,536-byte trace_id and 500 turns must use
        // O(1) trace_id storage via nested Arc<str> maps rather than copying trace_id per turn.
        let raw_bin = oversized.encode_binary().unwrap();
        let frame = encode_compaction_log_frame(
            COMPACTION_KIND_EDGE,
            &oversized.edge_id,
            &raw_bin,
            None,
            false,
        )
        .unwrap();
        let mut legacy_idx = CompactionEdgeIndex::default();
        let parsed = parse_compaction_edges_log_bytes(&frame, None, &mut legacy_idx).unwrap();
        assert_eq!(parsed, frame.len());
        assert_eq!(legacy_idx.compacted_by_edge.len(), 1);
        assert_eq!(
            legacy_idx
                .compacted_by_edge
                .get(huge_trace.as_str())
                .map(HashMap::len),
            Some(500)
        );
        assert!(
            legacy_idx.approx_mem_bytes < 512 * 1024,
            "nested trace index must keep memory bounded instead of cloning trace_id per turn (approx_mem_bytes={})",
            legacy_idx.approx_mem_bytes
        );

        // Compaction index memory budget enforcement.
        let mut bounded_idx = CompactionEdgeIndex {
            max_mem_bytes: 2048,
            ..Default::default()
        };
        let small_edge = CompactionEdge::new(
            "trace-budget-ok",
            "tenant-a",
            1,
            [0x71u8; 32],
            vec![[0x72u8; 32]],
            [0x73u8; 32],
            None,
            10,
            5,
            3_000,
            "summary",
            BTreeMap::new(),
        );
        assert!(bounded_idx.validate_and_insert_edge(small_edge).is_ok());
        let big_edge = CompactionEdge::new(
            "trace-budget-over",
            "tenant-a",
            1,
            [0x81u8; 32],
            many_turns,
            [0x82u8; 32],
            None,
            5_000,
            100,
            4_000,
            "summary",
            BTreeMap::new(),
        );
        let budget_res = bounded_idx.validate_and_insert_edge(big_edge);
        assert!(
            matches!(budget_res, Err(DbError::PayloadTooLarge(_))),
            "index budget cap must reject writes exceeding max_mem_bytes, got {budget_res:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_remote_pack_startup_list_failure_preserves_existing_packs() {
        struct FailListRemoteStore {
            inner: crate::storage::object_store::InMemoryObjectStore,
            fail_list_remaining: AtomicUsize,
        }

        impl ObjectStore for FailListRemoteStore {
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
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list(&self, prefix: &str) -> Result<Vec<String>> {
                loop {
                    let cur = self.fail_list_remaining.load(Ordering::SeqCst);
                    if cur == 0 {
                        break;
                    }
                    if self
                        .fail_list_remaining
                        .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        return Err(DbError::Storage("injected transient S3 LIST error".into()));
                    }
                }
                self.inner.list(prefix)
            }
        }

        let base = std::env::temp_dir().join(format!(
            "tdb_merkle_list_fail_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir1 = base.join("writer1");
        let dir2 = base.join("writer2");
        let dir3 = base.join("writer3");
        let reader_dir = base.join("reader");

        let mock = Arc::new(FailListRemoteStore {
            inner: crate::storage::object_store::InMemoryObjectStore::new(),
            fail_list_remaining: AtomicUsize::new(0),
        });
        let store: Arc<dyn ObjectStore> = mock.clone();
        let prefix = "shard_list_test/s0";

        // Positive control: publish packs 1..=3 cleanly.
        let mut writer1 = MerkleDagStore::open(&dir1).unwrap();
        writer1.attach_remote_store(Arc::clone(&store), prefix);
        let mut old_blobs = Vec::new();
        for i in 1..=3u32 {
            let data = format!("original-pack-{i}-payload-content").into_bytes();
            let h = writer1.intern_blob(&data).unwrap();
            assert_eq!(writer1.publish_remote_packs().unwrap(), 1);
            old_blobs.push((h, data));
        }
        drop(writer1);

        let pack1_tpak_before = store.get(&remote_pack_key(prefix, 1)).unwrap();
        let pack1_tidx_before = store.get(&remote_pack_tidx_key(prefix, 1)).unwrap();
        let pack3_tpak_before = store.get(&remote_pack_key(prefix, 3)).unwrap();

        // Case 1: Single LIST failure at startup, then remote recovers before publish.
        mock.fail_list_remaining.store(1, Ordering::SeqCst);
        let mut writer2 = MerkleDagStore::open(&dir2).unwrap();
        writer2.attach_remote_store(Arc::clone(&store), prefix);

        let new_data = b"post-restart-pack-4-payload-content".to_vec();
        let new_hash = writer2.intern_blob(&new_data).unwrap();
        assert_eq!(writer2.publish_remote_packs().unwrap(), 1);
        drop(writer2);

        assert_eq!(
            store.get(&remote_pack_key(prefix, 1)).unwrap(),
            pack1_tpak_before,
            "pack_00000001.tpak must NOT be overwritten after startup LIST failure"
        );
        assert_eq!(
            store.get(&remote_pack_tidx_key(prefix, 1)).unwrap(),
            pack1_tidx_before,
            "pack_00000001.tidx must NOT be overwritten after startup LIST failure"
        );
        assert_eq!(
            store.get(&remote_pack_key(prefix, 3)).unwrap(),
            pack3_tpak_before
        );
        assert!(store.exists(&remote_pack_key(prefix, 4)).unwrap());

        // Case 2: Persistent LIST failures must refuse upload without overwriting existing packs,
        // then succeed once LIST recovers.
        mock.fail_list_remaining.store(2, Ordering::SeqCst);
        let mut writer3 = MerkleDagStore::open(&dir3).unwrap();
        writer3.attach_remote_store(Arc::clone(&store), prefix);
        let data5 = b"post-recovery-pack-5-payload-content".to_vec();
        let hash5 = writer3.intern_blob(&data5).unwrap();
        assert!(
            writer3.publish_remote_packs().is_err(),
            "publish must refuse uploading while remote pack LIST has never succeeded"
        );
        assert_eq!(store.get(&remote_pack_key(prefix, 1)).unwrap(), pack1_tpak_before);
        // Now LIST succeeds; retry lands cleanly at pack 5.
        assert_eq!(writer3.publish_remote_packs().unwrap(), 1);
        assert!(store.exists(&remote_pack_key(prefix, 5)).unwrap());

        // Case 3: Conditional put_if_none_match conflict when another writer occupies pack 6
        // after startup LIST already succeeded -> preserves pack 6 and advances to pack 7!
        let external_pack6 = b"external-writer-sealed-pack-6".to_vec();
        store
            .put(&remote_pack_key(prefix, 6), &external_pack6)
            .unwrap();
        let data7 = b"conflict-advanced-pack-7-payload".to_vec();
        let hash7 = writer3.intern_blob(&data7).unwrap();
        assert_eq!(writer3.publish_remote_packs().unwrap(), 1);
        assert_eq!(
            store.get(&remote_pack_key(prefix, 6)).unwrap(),
            external_pack6,
            "existing pack 6 must not be overwritten on conditional PUT conflict"
        );
        assert!(store.exists(&remote_pack_key(prefix, 7)).unwrap());
        drop(writer3);

        // Cold reader reads ALL original packs 1..=3 plus packs 4, 5, and 7 cleanly!
        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&store), prefix);
        for (h, expected) in &old_blobs {
            assert_eq!(reader.read_blob(*h).unwrap(), *expected);
        }
        assert_eq!(reader.read_blob(new_hash).unwrap(), new_data);
        assert_eq!(reader.read_blob(hash5).unwrap(), data5);
        assert_eq!(reader.read_blob(hash7).unwrap(), data7);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_corrupt_later_duplicate_copy_keeps_intact_earlier_chunk_readable() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_merkle_healthy_then_corrupt_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);

        let hash_chunk = |raw: &[u8]| -> Hash256 {
            let mut h = Blake3Hasher::new();
            h.update(&[0x00]);
            h.update(raw);
            Hash256(h.finalize())
        };

        let shared_s = b"shared_system_prompt_payload_for_duplicate_copy_test_0001".repeat(64);
        let uniq_a = b"unique_output_alpha_payload_for_block_one_0001".repeat(64);
        let uniq_b = b"unique_output_beta_payload_for_block_two_0002".repeat(64);
        let uniq_c = b"unique_output_gamma_payload_for_block_three_0003".repeat(64);

        let h_s = hash_chunk(&shared_s);
        let h_a = hash_chunk(&uniq_a);
        let h_b = hash_chunk(&uniq_b);
        let h_c = hash_chunk(&uniq_c);

        let b1 = build_precompressed_solid_block_v1(
            &[(h_s, shared_s.clone()), (h_a, uniq_a.clone())],
            3,
            None,
        )
        .unwrap();
        let b2 = build_precompressed_solid_block_v1(
            &[(h_s, shared_s.clone()), (h_b, uniq_b.clone())],
            3,
            None,
        )
        .unwrap();
        let b3 = build_precompressed_solid_block_v1(&[(h_c, uniq_c.clone())], 3, None).unwrap();

        let b1_len = b1.record_bytes.len();
        let b2_len = b2.record_bytes.len();

        {
            let mut store = MerkleDagStore::open(&dir).unwrap();
            store
                .commit_precompressed_solid_blocks(vec![b1, b2, b3], 0, 0, 0)
                .unwrap();
            store.sync().unwrap();
            assert_eq!(store.read_blob(h_s).unwrap(), shared_s);
            assert_eq!(store.read_blob(h_a).unwrap(), uniq_a);
            assert_eq!(store.read_blob(h_b).unwrap(), uniq_b);
            assert_eq!(store.read_blob(h_c).unwrap(), uniq_c);
        }

        let p1 = pack_path(&dir, 1);
        let mut pack_bytes = fs::read(&p1).unwrap();
        let flip_idx = b1_len + 44 + 4 + 2 * 40 + 4;
        assert!(flip_idx < b1_len + b2_len);
        pack_bytes[flip_idx] ^= 0xFF;
        fs::write(&p1, &pack_bytes).unwrap();

        {
            let mut reopened = MerkleDagStore::open(&dir).unwrap();
            assert!(
                !reopened.corrupted_frames().is_empty(),
                "damaged B2 frame must still be recorded in corrupted_frames"
            );
            assert_eq!(
                reopened
                    .read_blob(h_s)
                    .expect("intact earlier copy of S must remain readable"),
                shared_s
            );
            assert_eq!(reopened.read_blob(h_a).unwrap(), uniq_a);
            assert_eq!(reopened.read_blob(h_c).unwrap(), uniq_c);
            assert!(
                matches!(reopened.read_blob(h_b), Err(DbError::Corruption(_))),
                "chunk unique to damaged B2 must stay quarantined"
            );

            // Re-ingesting quarantined chunk b must repair it instead of deduplicating away.
            assert!(!reopened.read_handle().contains_chunk_fast(&h_b).unwrap());
            let h_b2 = reopened.intern_blob(&uniq_b).unwrap();
            assert_eq!(h_b2, h_b);
            reopened.sync().unwrap();
            assert_eq!(reopened.read_blob(h_b).unwrap(), uniq_b);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_solid_block_reingest_repairs_quarantined_chunk_with_stale_index_entry() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_solid_reingest_repair_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let payload = b"solid-block repairable payload for bit-rot recovery test 0123456789".repeat(8);
        // 1. Store the chunk in a solid-block-enabled store (Balanced profile) and seal it.
        let hash = {
            let mut store = MerkleDagStore::open(&dir).unwrap();
            assert!(store.use_solid_blocks(), "test requires solid-block mode");
            let stored = store.intern_blob(&payload).unwrap();
            store.sync().unwrap();
            stored
        };

        // 2. Flip a byte inside the solid-block payload on disk so the frame CRC fails on reopen.
        let p1 = pack_path(&dir, 1);
        let mut raw = fs::read(&p1).unwrap();
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0xFF;
        fs::write(&p1, &raw).unwrap();

        // 3. Reopen: the chunk is quarantined. Also verify repair succeeds even when `idx.chunks`
        //    retains a stale ChunkLocation alongside `idx.corrupted_chunks` (as occurs when an
        //    earlier indexed frame was bit-rotted or loaded from an index sidecar).
        let mut store = MerkleDagStore::open(&dir).unwrap();
        assert!(matches!(
            store.read_handle().read_blob(hash),
            Err(DbError::Corruption(_))
        ));
        {
            let mut idx = store.index.write().unwrap();
            assert!(
                idx.corrupted_chunks.contains_key(&hash),
                "bit-rotted solid chunk must be quarantined on open"
            );
            idx.chunks.insert(
                hash,
                ChunkLocation {
                    pack_id: SOLID_PACK_BIT,
                    offset: 0,
                    compressed_len: 0,
                    raw_len: payload.len() as u32,
                },
            );
        }

        // 4. Re-ingest the exact payload through solid-block staging (`stage_chunk_for_solid`).
        let repaired = store.intern_blob(&payload).unwrap();
        assert_eq!(repaired, hash);
        store.sync().unwrap();

        // Immediate read must succeed with intact bytes.
        assert_eq!(store.read_handle().read_blob(hash).unwrap(), payload);
        drop(store);

        // 5. Reopen from disk and confirm the repaired solid copy remains readable durably.
        let reopened = MerkleDagStore::open(&dir).unwrap();
        assert_eq!(reopened.read_handle().read_blob(hash).unwrap(), payload);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    struct PartialFailPutObjectStore {
        inner: crate::storage::object_store::InMemoryObjectStore,
        fail_put_once_suffix: Mutex<Option<String>>,
        fail_put_remaining: AtomicUsize,
        put_keys: Mutex<Vec<String>>,
    }

    impl PartialFailPutObjectStore {
        fn new() -> Self {
            Self {
                inner: crate::storage::object_store::InMemoryObjectStore::new(),
                fail_put_once_suffix: Mutex::new(None),
                fail_put_remaining: AtomicUsize::new(0),
                put_keys: Mutex::new(Vec::new()),
            }
        }
    }

    impl ObjectStore for PartialFailPutObjectStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            let should_fail = {
                let g = self.fail_put_once_suffix.lock().unwrap();
                g.as_deref().is_some_and(|suf| key.ends_with(suf))
            };
            if should_fail
                && self
                    .fail_put_remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                        v.checked_sub(1)
                    })
                    .is_ok()
            {
                return Err(DbError::Storage(format!(
                    "injected PUT failure for {key}"
                )));
            }
            self.put_keys.lock().unwrap().push(key.to_string());
            self.inner.put(key, data)
        }

        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            let should_fail = {
                let g = self.fail_put_once_suffix.lock().unwrap();
                g.as_deref().is_some_and(|suf| key.ends_with(suf))
            };
            if should_fail
                && self
                    .fail_put_remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                        v.checked_sub(1)
                    })
                    .is_ok()
            {
                std::thread::sleep(std::time::Duration::from_millis(60));
                return Err(DbError::Storage(format!(
                    "injected conditional PUT failure for {key}"
                )));
            }
            self.put_keys.lock().unwrap().push(key.to_string());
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
    fn test_partial_failed_remote_merkle_upload_does_not_reuse_uploaded_pack_id() {
        let base = std::env::temp_dir().join(format!(
            "tdb_merkle_partial_upload_id_{}",
            SpanId::new_random().to_hex()
        ));
        let writer_dir = base.join("writer");
        let reader_dir = base.join("reader");
        let _ = fs::remove_dir_all(&base);

        let fault_store = Arc::new(PartialFailPutObjectStore::new());
        let obj_store: Arc<dyn ObjectStore> = fault_store.clone();
        let prefix = "partial_upload/s0";

        let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
        writer.attach_remote_store(Arc::clone(&obj_store), prefix);
        // Keep all three ~32 MiB blobs in RAM so this test exercises the RAM-buffered multi-pack
        // partial-upload recovery path without spilling to disk-backed windowing.
        writer.max_pending_remote_ram_bytes = 256 * 1024 * 1024;

        let blob_len = 32 * 1024 * 1024 + 4096;
        let make_blob = |tag: u8| -> Vec<u8> {
            let mut v = vec![tag; blob_len];
            v[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
            v[blob_len - 1] = tag.wrapping_add(17);
            v
        };
        let b1 = make_blob(0x11);
        let b2 = make_blob(0x22);
        let b3 = make_blob(0x33);
        let h1 = writer.intern_blob(&b1).unwrap();
        let h2 = writer.intern_blob(&b2).unwrap();
        let h3 = writer.intern_blob(&b3).unwrap();
        writer.sync_local_only().unwrap();

        *fault_store.fail_put_once_suffix.lock().unwrap() = Some("pack_00000001.tpak".into());
        fault_store.fail_put_remaining.store(3, Ordering::SeqCst);

        let batch1 = writer
            .take_pending_remote_batch()
            .unwrap()
            .expect("pending remote batch expected");
        match batch1.upload() {
            Ok(_) => panic!("first upload must fail on injected pack 1 .tpak error"),
            Err(boxed) => {
                let (_err, remaining) = *boxed;
                writer.restore_failed_remote_batch(remaining);
            }
        }

        let uploaded_in_pass1: HashSet<String> = fault_store
            .inner
            .list(&format!("{prefix}/merkle/packs/"))
            .unwrap()
            .into_iter()
            .collect();
        assert!(
            uploaded_in_pass1.contains(&remote_pack_key(prefix, 3)),
            "precondition: pack 3 must have uploaded during partial first attempt; got {uploaded_in_pass1:?}"
        );
        fault_store.put_keys.lock().unwrap().clear();

        let batch2 = writer
            .take_pending_remote_batch()
            .unwrap()
            .expect("remaining pending records must be retried");
        assert!(
            batch2.first_pack_id > 3,
            "retry batch must not reuse pack ID <= 3 that already uploaded; got first_pack_id={}",
            batch2.first_pack_id
        );
        let uploaded2 = batch2.upload().map_err(|b| b.0).unwrap();
        writer.record_uploaded_remote_batch(uploaded2);
        let retry_puts = fault_store.put_keys.lock().unwrap().clone();
        for key in &retry_puts {
            assert!(
                !uploaded_in_pass1.contains(key),
                "retry must never target already-uploaded key {key}; retry_puts={retry_puts:?}"
            );
        }
        drop(writer);

        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&obj_store), prefix);
        assert_eq!(reader.read_blob(h1).expect("blob 1 must exist remotely").len(), blob_len);
        assert_eq!(reader.read_blob(h2).expect("blob 2 must exist remotely").len(), blob_len);
        assert_eq!(
            reader
                .read_blob(h3)
                .expect("blob 3 uploaded in pack 3 must not be overwritten by retry")
                .len(),
            blob_len
        );
        assert_eq!(reader.read_blob(h3).unwrap()[8], 0x33);

        drop(reader);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_partial_failed_disk_window_remote_merkle_upload_does_not_reuse_uploaded_pack_id() {
        let base = std::env::temp_dir().join(format!(
            "tdb_merkle_partial_disk_win_{}",
            SpanId::new_random().to_hex()
        ));
        let writer_dir = base.join("writer");
        let reader_dir = base.join("reader");
        let _ = fs::remove_dir_all(&base);

        let fault_store = Arc::new(PartialFailPutObjectStore::new());
        let obj_store: Arc<dyn ObjectStore> = fault_store.clone();
        let prefix = "partial_disk_win/s0";

        let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
        writer.attach_remote_store(Arc::clone(&obj_store), prefix);
        // Force spill to disk-backed windowing so `restore_payloads_to_ram_on_error == false`.
        writer.max_pending_remote_ram_bytes = 8 * 1024;

        // `b1` (`64 MiB - 4 KiB`) fills local pack 1 just under 64 MiB; `b2` (`1 MiB`) rolls into
        // local pack 2 so window 1 covers ONLY local pack 1 (`has_more_local_windows == true`).
        // Appending 60 DAG nodes (`6,540 B > 4 KiB`) causes window 1's disk-backed `upload()`
        // (`local_pack_reads = [pack 1]` + `local_dag_read`) to split across two remote `.tpak`
        // packs (`pack 1` and `pack 2`).
        let b1_len = 64 * 1024 * 1024 - 4096;
        let b2_len = 1024 * 1024;
        let make_blob = |len: usize, tag: u8| -> Vec<u8> {
            let mut v = vec![tag; len];
            v[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
            v[len - 1] = tag.wrapping_add(29);
            v
        };
        let b1 = make_blob(b1_len, 0x41);
        let b2 = make_blob(b2_len, 0x42);
        let h1 = writer.intern_blob(&b1).unwrap();
        let h2 = writer.intern_blob(&b2).unwrap();
        let msgs: Vec<ChatMessage> = (0..60)
            .map(|i| ChatMessage::new("user", format!("disk-window-dag-msg-{i}")))
            .collect();
        let (dag_head_opt, _) = writer.intern_messages(&msgs).unwrap();
        let dag_head = dag_head_opt.expect("dag head expected");
        writer.sync_local_only().unwrap();
        assert!(
            writer.pending_remote_ram_spilled,
            "precondition: writer must have spilled pending remote uploads to disk"
        );
        assert!(
            writer.active_pack_id >= 2,
            "precondition: second blob must roll into local pack 2"
        );

        *fault_store.fail_put_once_suffix.lock().unwrap() = Some("pack_00000001.tpak".into());
        fault_store.fail_put_remaining.store(3, Ordering::SeqCst);

        let batch1 = writer
            .take_pending_remote_batch()
            .unwrap()
            .expect("disk-backed first window expected");
        assert!(
            !batch1.restore_payloads_to_ram_on_error && !batch1.local_pack_reads.is_empty(),
            "precondition: first window must be disk-backed"
        );
        assert!(
            batch1.has_more_local_windows(),
            "precondition: local pack 2 must remain in a subsequent window"
        );
        let wm_before = (
            writer.remote_published_pack_id,
            writer.remote_published_pack_offset,
            writer.remote_published_dag_offset,
        );
        match batch1.upload() {
            Ok(_) => panic!("first disk-backed window must fail on injected pack 1 .tpak error"),
            Err(boxed) => {
                let (_err, remaining) = *boxed;
                writer.restore_failed_remote_batch(remaining);
            }
        }
        assert_eq!(
            (
                writer.remote_published_pack_id,
                writer.remote_published_pack_offset,
                writer.remote_published_dag_offset,
            ),
            wm_before,
            "failed partial disk-backed upload must not advance published watermark position"
        );

        let uploaded_in_pass1: HashSet<String> = fault_store
            .inner
            .list(&format!("{prefix}/merkle/packs/"))
            .unwrap()
            .into_iter()
            .collect();
        assert!(
            uploaded_in_pass1.contains(&remote_pack_key(prefix, 2)),
            "precondition: pack 2 must have uploaded during partial first disk window; got {uploaded_in_pass1:?}"
        );
        assert!(
            writer.remote_pack_id_initialized,
            "restore_failed_remote_batch must record pack_id_initialized even on disk-backed early return"
        );
        assert!(
            writer.next_remote_pack_id > 2,
            "restore_failed_remote_batch must advance next_remote_pack_id past pack 2; got {}",
            writer.next_remote_pack_id
        );
        fault_store.put_keys.lock().unwrap().clear();

        // Retry window 1: must allocate pack IDs strictly > 2, never touch pack 2, and advance
        // the watermark ONLY through window 1 (leaving local pack 2 pending for window 2).
        let batch2 = writer
            .take_pending_remote_batch()
            .unwrap()
            .expect("disk-backed retry of window 1 expected");
        assert!(
            batch2.first_pack_id > 2,
            "disk-backed retry must not reuse uploaded pack ID <= 2; got first_pack_id={}",
            batch2.first_pack_id
        );
        let uploaded2 = batch2.upload().map_err(|b| b.0).unwrap();
        writer.record_uploaded_remote_batch(uploaded2);
        let retry_puts = fault_store.put_keys.lock().unwrap().clone();
        for key in &retry_puts {
            assert!(
                !uploaded_in_pass1.contains(key),
                "disk-backed retry must never target already-uploaded key {key}; retry_puts={retry_puts:?}"
            );
        }
        assert!(
            writer.has_pending_remote_writes(),
            "watermark after window 1 must stop at window 1 end, leaving local pack 2 pending"
        );

        // Drain remaining window(s) (local pack 2 containing b2 + message chunks).
        while let Some(batch) = writer.take_pending_remote_batch().unwrap() {
            let uploaded = batch.upload().map_err(|b| b.0).unwrap();
            writer.record_uploaded_remote_batch(uploaded);
        }
        assert!(
            !writer.has_pending_remote_writes(),
            "all local windows must be published after draining remaining windows"
        );
        drop(writer);

        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&obj_store), prefix);
        assert_eq!(reader.read_blob(h1).expect("blob 1 readable").len(), b1_len);
        assert_eq!(reader.read_blob(h2).expect("blob 2 readable").len(), b2_len);
        assert_eq!(reader.read_blob(h1).unwrap()[8], 0x41);
        assert_eq!(reader.read_blob(h2).unwrap()[8], 0x42);
        assert_eq!(
            reader
                .reconstruct_messages(dag_head)
                .expect("DAG messages readable from remote packs")
                .len(),
            60
        );

        drop(reader);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_pending_remote_ram_cap_spills_to_disk_and_publishes_all_blobs() {
        let base = std::env::temp_dir().join(format!(
            "tdb_merkle_ram_cap_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("writer");
        let reader_dir = base.join("reader");
        let store: Arc<dyn ObjectStore> = Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let prefix = "shard_ram_cap/s0";

        let mut writer = MerkleDagStore::open(&dir).unwrap();
        writer.attach_remote_store(Arc::clone(&store), prefix);
        // Set a small RAM cap so we deterministically cross the threshold and spill to disk.
        writer.max_pending_remote_ram_bytes = 8 * 1024;

        let mut blobs = Vec::new();
        for i in 0..16u32 {
            let mut data = vec![0u8; 4096];
            for (j, b) in data.iter_mut().enumerate() {
                *b = ((i.wrapping_mul(131) as usize).wrapping_add(j.wrapping_mul(17))) as u8;
            }
            let h = writer.intern_blob(&data).unwrap();
            blobs.push((h, data));
            assert!(
                writer.pending_remote_ram_bytes() <= 8 * 1024,
                "pending remote RAM buffer must never exceed max_pending_remote_ram_bytes"
            );
        }
        assert!(
            writer.pending_remote_ram_spilled,
            "exceeding RAM cap must spill pending upload copies to local disk"
        );
        assert_eq!(writer.pending_remote_ram_bytes(), 0);
        assert!(writer.has_pending_remote_writes());

        // Publish must stream all spilled blobs from local packs to the remote store.
        assert!(writer.publish_remote_packs().unwrap() >= 1);
        assert!(!writer.has_pending_remote_writes());
        assert!(!writer.pending_remote_ram_spilled);
        drop(writer);

        let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
        reader.attach_remote_store(Arc::clone(&store), prefix);
        for (h, expected) in &blobs {
            assert_eq!(reader.read_blob(*h).unwrap(), *expected);
        }
        let _ = fs::remove_dir_all(&base);
    }
}
