//! Deep End-to-End Storage Integrity Scrubber (`VERIFY INTEGRITY`).
//!
//! Actively detects silent disk bit-rot across every on-disk structure:
//! - Columnar `.tseg` segments (magic + full-file CRC32C)
//! - Merkle-DAG packfiles `.pak` (per-chunk CRC32C + decompress + full BLAKE3 content re-hash!)
//! - Merkle-DAG node log `dag_nodes.log` (per-record CRC32C)
//! - Eval LSM `.tsst` SSTables (magic + full-file CRC32C)
//! - BM25 `.tidx` & HNSW `.thnsw` secondary indexes (CRC32C)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::codec::json::JsonValue;
use crate::codec::media::{
    decode_frame_delta_lossless, decode_raw_image_lossless, PixelFormat, IMAGE_HEADER_LEN,
    IMAGE_MAGIC, MAX_IMAGE_PIXELS,
};
use crate::crypto::aead;
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::crc32c::crc32c;
use crate::storage::columnar_seg::{
    is_active_segment_guard, parse_segments_manifest_strict, ColumnarSegment,
    ParsedSegmentsManifest,
};
use crate::storage::eval_lsm::{is_active_sst_guard, parse_lsm_manifest_strict, ParsedLsmManifest};
use crate::storage::fulltext::FullTextIndex;
use crate::storage::merkle_dag::{
    decode_chunk_payload, decode_seekable_dict_block_full, find_next_valid_pack_frame,
    is_valid_pack_frame_at, FASTCDC_MANIFEST_MAGIC, IMAGE_DELTA_ENVELOPE_MAGIC,
    MAX_SOLID_BLOCK_RAW_BYTES, SOLID_BLOCK_SENTINEL, SOLID_DICT_BLOCK_SENTINEL,
};
use crate::storage::vector::HnswIndex;

#[derive(Debug, Default, Clone)]
pub struct ScrubReport {
    pub segments_checked: usize,
    pub chunks_blake3_verified: usize,
    pub dag_nodes_checked: usize,
    pub eval_ssts_checked: usize,
    pub indexes_checked: usize,
    pub corruptions_found: Vec<String>,
    pub shredded_columns: Vec<String>,
}

impl ScrubReport {
    pub fn is_healthy(&self) -> bool {
        self.corruptions_found.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("healthy".into(), JsonValue::Bool(self.is_healthy()));
        m.insert("segments_checked".into(), JsonValue::Int(self.segments_checked as i64));
        m.insert("chunks_blake3_verified".into(), JsonValue::Int(self.chunks_blake3_verified as i64));
        m.insert("dag_nodes_checked".into(), JsonValue::Int(self.dag_nodes_checked as i64));
        m.insert("eval_ssts_checked".into(), JsonValue::Int(self.eval_ssts_checked as i64));
        m.insert("indexes_checked".into(), JsonValue::Int(self.indexes_checked as i64));
        m.insert(
            "corruptions".into(),
            JsonValue::Array(
                self.corruptions_found
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        if !self.shredded_columns.is_empty() {
            m.insert(
                "shredded_columns".into(),
                JsonValue::Array(
                    self.shredded_columns
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                ),
            );
        }
        JsonValue::Object(m)
    }

    pub fn render_ascii(&self) -> String {
        let shredded_section = if self.shredded_columns.is_empty() {
            String::new()
        } else {
            format!(
                "Shredded columns (key retired): {}\n  - {}\n",
                self.shredded_columns.len(),
                self.shredded_columns.join("\n  - ")
            )
        };
        format!(
            "=== TrajectDB Deep Storage Integrity Scrub ===\n\
             Status:                  {}\n\
             Columnar .tseg checked:  {}\n\
             Chunks BLAKE3 verified:  {}\n\
             DAG nodes CRC32C checked:{}\n\
             Eval .tsst checked:      {}\n\
             Secondary indexes:       {}\n\
             Corruptions detected:    {}\n{}{}",
            if self.is_healthy() { "HEALTHY (0 bit-rot errors)" } else { "CORRUPTED" },
            self.segments_checked,
            self.chunks_blake3_verified,
            self.dag_nodes_checked,
            self.eval_ssts_checked,
            self.indexes_checked,
            self.corruptions_found.len(),
            shredded_section,
            if self.corruptions_found.is_empty() {
                String::new()
            } else {
                format!("Details:\n  - {}\n", self.corruptions_found.join("\n  - "))
            }
        )
    }
}

/// Scrub every file in `data_dir`, verifying CRC32C checksums and BLAKE3 chunk hashes.
pub fn scrub_directory(data_dir: &Path) -> ScrubReport {
    scrub_directory_with_key(data_dir, None)
}

/// Scrub every file in `data_dir`, using `encryption_key` when at-rest AEAD encryption is enabled.
pub fn scrub_directory_with_key(data_dir: &Path, encryption_key: Option<[u8; 32]>) -> ScrubReport {
    scrub_directory_with_keyring(data_dir, aead::KeyRing::from_optional_key(encryption_key))
}

/// Scrub every file in `data_dir` using a live rotatable KMS `KeyRing` (verifies historical & rotated key IDs!).
pub fn scrub_directory_with_keyring(data_dir: &Path, key_ring: Option<aead::KeyRing>) -> ScrubReport {
    scrub_directory_with_keyring_cancellable(data_dir, key_ring, None).0
}

/// Cancellable variant of [`scrub_directory_with_keyring`]. Returns `(report, cancelled)`.
/// When `cancel` becomes `true`, stops between files/sections so shutdown never stalls.
pub fn scrub_directory_with_keyring_cancellable(
    data_dir: &Path,
    key_ring: Option<aead::KeyRing>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> (ScrubReport, bool) {
    let is_cancelled = || {
        cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
    };
    let mut rep = ScrubReport::default();
    if is_cancelled() {
        return (rep, true);
    }

    // 1. Scrub columnar segments (.tseg) + cross-check segments/MANIFEST (bracketed pre/post
    //    reads so concurrent OPTIMIZE / flush / deferred-unlink never produce false positives!)
    let segs_dir = data_dir.join("segments");
    let mut valid_local_segs: Vec<PathBuf> = Vec::new();
    let segs_manifest_path = segs_dir.join("MANIFEST");
    let read_segs_manifest = || -> Option<std::result::Result<ParsedSegmentsManifest, String>> {
        match fs::read_to_string(&segs_manifest_path) {
            Ok(content) => Some(parse_segments_manifest_strict(&content).map_err(|e| e.to_string())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => Some(Err(format!("read error: {err}"))),
        }
    };
    let pre_segs_manifest = read_segs_manifest();
    let mut disk_tseg_files: Vec<String> = Vec::new();
    let mut corrupt_tseg_files: HashSet<String> = HashSet::new();
    match fs::read_dir(&segs_dir) {
        Ok(entries) => {
            for e in entries {
                if is_cancelled() {
                    return (rep, true);
                }
                match e {
                    Ok(ent) => {
                        let p = ent.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("tseg") {
                            let fname_opt = p.file_name().and_then(|n| n.to_str()).map(String::from);
                            match ColumnarSegment::open_with_keyring(&p, key_ring.clone()) {
                                Ok(_) => {
                                    rep.segments_checked += 1;
                                    valid_local_segs.push(p.clone());
                                    if let Some(fname) = fname_opt {
                                        disk_tseg_files.push(fname);
                                    }
                                }
                                Err(crate::error::DbError::Io(ref ioe))
                                    if ioe.kind() == std::io::ErrorKind::NotFound =>
                                {
                                    // Concurrently retired/unlinked by OPTIMIZE or compaction.
                                    continue;
                                }
                                Err(err) => {
                                    rep.segments_checked += 1;
                                    if let Some(fname) = fname_opt {
                                        disk_tseg_files.push(fname.clone());
                                        corrupt_tseg_files.insert(fname);
                                    }
                                    rep.corruptions_found
                                        .push(format!("{:?}: {err}", p.file_name().unwrap()));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        rep.corruptions_found
                            .push(format!("segments dir entry read error: {err}"));
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            rep.corruptions_found
                .push(format!("segments dir read error: {err}"));
        }
    }
    disk_tseg_files.sort();
    let disk_tseg_set: HashSet<&str> = disk_tseg_files.iter().map(String::as_str).collect();
    let post_segs_manifest = read_segs_manifest();
    match post_segs_manifest {
        Some(Ok(post)) => {
            let mut tracked: HashSet<String> = HashSet::new();
            for fname in &post.local_seg_fnames {
                tracked.insert(fname.clone());
            }
            for (fname, _, _) in &post.pending_cold {
                tracked.insert(fname.clone());
            }
            if let Some(Ok(ref pre)) = pre_segs_manifest {
                for fname in &pre.local_seg_fnames {
                    tracked.insert(fname.clone());
                }
                for (fname, _, _) in &pre.pending_cold {
                    tracked.insert(fname.clone());
                }
            }
            // Confirm any apparent missing `.tseg` against disk + a fresh MANIFEST read to avoid
            // false positives when a concurrent OPTIMIZE/compaction publishes between reads.
            let mut refreshed: Option<ParsedSegmentsManifest> = None;
            for fname in &post.local_seg_fnames {
                if !disk_tseg_set.contains(fname.as_str()) && !segs_dir.join(fname).exists() {
                    if refreshed.is_none()
                        && let Some(Ok(r)) = read_segs_manifest()
                    {
                        refreshed = Some(r);
                    }
                    let still_referenced = refreshed
                        .as_ref()
                        .is_none_or(|r| r.local_seg_fnames.iter().any(|f| f == fname));
                    if still_referenced && !segs_dir.join(fname).exists() {
                        rep.corruptions_found.push(format!(
                            "segments/MANIFEST: missing .tseg referenced in MANIFEST: {fname}"
                        ));
                    }
                }
            }
            // Check for orphaned `.tseg` files not tracked by pre/post MANIFEST and not owned by
            // any live/staged/pending-unlink segment guard in this process.
            for fname in &disk_tseg_files {
                if tracked.contains(fname)
                    || corrupt_tseg_files.contains(fname)
                    || is_active_segment_guard(&segs_dir, fname)
                    || !segs_dir.join(fname).exists()
                {
                    continue;
                }
                if refreshed.is_none()
                    && let Some(Ok(r)) = read_segs_manifest()
                {
                    refreshed = Some(r);
                }
                let tracked_now = refreshed.as_ref().is_some_and(|r| {
                    r.local_seg_fnames.iter().any(|f| f == fname)
                        || r.pending_cold.iter().any(|(f, _, _)| f == fname)
                });
                if !tracked_now
                    && !is_active_segment_guard(&segs_dir, fname)
                    && segs_dir.join(fname).exists()
                {
                    rep.corruptions_found.push(format!(
                        "segments/{fname}: orphaned .tseg file not referenced in segments/MANIFEST"
                    ));
                }
            }
        }
        Some(Err(err)) => {
            rep.corruptions_found
                .push(format!("segments/MANIFEST: {err}"));
        }
        None => {
            let unreported_orphans: Vec<&str> = disk_tseg_files
                .iter()
                .filter(|f| {
                    !corrupt_tseg_files.contains(f.as_str())
                        && !is_active_segment_guard(&segs_dir, f.as_str())
                        && segs_dir.join(f.as_str()).exists()
                })
                .map(String::as_str)
                .collect();
            if !unreported_orphans.is_empty() {
                rep.corruptions_found.push(format!(
                    "segments/MANIFEST: missing MANIFEST while {} orphaned .tseg file(s) exist on disk (first: {})",
                    unreported_orphans.len(),
                    unreported_orphans[0]
                ));
            }
        }
    }

    // 2. Scrub Merkle-DAG packfiles (CRC32C + optional KMS KeyRing decrypt + TC01/LZ4/Solid-Zstd decompress + BLAKE3 check!)
    if is_cancelled() {
        return (rep, true);
    }
    let chunks_dir = data_dir.join("chunks");
    let mut chunk_locs: HashMap<[u8; 32], ScrubChunkLoc> = HashMap::new();
    let mut pending_fm01: Vec<(String, usize, [u8; 32], Vec<u8>)> = Vec::new();
    let mut pending_images: Vec<(String, usize, [u8; 32])> = Vec::new();
    match fs::read_dir(&chunks_dir) {
        Ok(entries) => {
            for e in entries {
                if is_cancelled() {
                    return (rep, true);
                }
                let ent = match e {
                    Ok(ent) => ent,
                    Err(err) => {
                        rep.corruptions_found
                            .push(format!("chunks dir entry read error: {err}"));
                        continue;
                    }
                };
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) != Some("pak") {
                    continue;
                }
                let fname = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let mut f = match File::open(&p) {
                    Ok(f) => f,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        rep.corruptions_found
                            .push(format!("{fname:?}: open error: {err}"));
                        continue;
                    }
                };
                let mut data = Vec::new();
                if let Err(err) = f.read_to_end(&mut data) {
                    rep.corruptions_found
                        .push(format!("{fname:?}: read error: {err}"));
                    continue;
                }
                let mut pos = 0usize;
                let mut broke_truncated = false;
                while pos + 44 <= data.len() {
                    let mut stored_hash = [0u8; 32];
                    stored_hash.copy_from_slice(&data[pos..pos + 32]);
                    let raw_len =
                        u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap()) as usize;
                    let comp_len =
                        u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap()) as usize;
                    let stored_crc =
                        u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
                    let Some(end) = pos.checked_add(44).and_then(|v| v.checked_add(comp_len)) else {
                        rep.corruptions_found
                            .push(format!("{fname:?}: chunk length overflow at {pos}"));
                        if let Some(next_pos) = find_next_valid_pack_frame(&data, pos + 1) {
                            pos = next_pos;
                            continue;
                        }
                        broke_truncated = true;
                        break;
                    };
                    if end > data.len() {
                        rep.corruptions_found
                            .push(format!("{fname:?}: truncated chunk at {pos}"));
                        if let Some(next_pos) = find_next_valid_pack_frame(&data, pos + 1) {
                            pos = next_pos;
                            continue;
                        }
                        broke_truncated = true;
                        break;
                    }
                        let comp = &data[pos + 44..end];
                        if crc32c(comp) != stored_crc {
                            rep.corruptions_found
                                .push(format!("{fname:?}: chunk CRC32C mismatch at {pos}"));
                            if end < data.len() && is_valid_pack_frame_at(&data, end).is_none()
                                && let Some(next_pos) = find_next_valid_pack_frame(&data, pos + 1)
                            {
                                pos = next_pos;
                                continue;
                            }
                        } else if stored_hash == SOLID_BLOCK_SENTINEL {
                            if raw_len > MAX_SOLID_BLOCK_RAW_BYTES || comp.len() < 4 {
                                rep.corruptions_found.push(format!(
                                    "{fname:?}: corrupt solid block header at {pos}"
                                ));
                            } else {
                                let toc_count =
                                    u32::from_le_bytes(comp[0..4].try_into().unwrap()) as usize;
                                let toc_bytes = toc_count.saturating_mul(40).saturating_add(4);
                                if toc_bytes > comp.len() {
                                    rep.corruptions_found.push(format!(
                                        "{fname:?}: truncated solid block TOC at {pos}"
                                    ));
                                } else {
                                    let aad = if toc_count > 0 {
                                        let mut a = [0u8; 32];
                                        a.copy_from_slice(&comp[4..36]);
                                        a
                                    } else {
                                        SOLID_BLOCK_SENTINEL
                                    };
                                    let enc_body = &comp[toc_bytes..];
                                    let plain_zstd: std::result::Result<Vec<u8>, String> =
                                        match key_ring.as_ref() {
                                            Some(kr) => {
                                                if !aead::is_aead_envelope(enc_body) {
                                                    Err("plaintext solid block rejected while KMS KeyRing is configured".into())
                                                } else {
                                                    kr.decrypt(&aad, enc_body)
                                                        .map_err(|e| format!("AEAD error: {e}"))
                                                }
                                            }
                                            None => {
                                                if aead::is_aead_envelope(enc_body) {
                                                    Err("encrypted solid block encountered without KMS KeyRing".into())
                                                } else {
                                                    Ok(enc_body.to_vec())
                                                }
                                            }
                                        };
                                    match plain_zstd.and_then(|zb| {
                                        if raw_len == 0 {
                                            Ok(Vec::new())
                                        } else {
                                            crate::codec::compress::zstd_decompress_bounded(&zb, raw_len)
                                                .map_err(|e| format!("solid Zstd error: {e}"))
                                        }
                                    }) {
                                        Err(err) => rep.corruptions_found
                                            .push(format!("{fname:?}: {err} at {pos}")),
                                        Ok(raw_block) if raw_block.len() != raw_len => {
                                            rep.corruptions_found.push(format!(
                                                "{fname:?}: solid block decoded len {} != {raw_len} at {pos}",
                                                raw_block.len()
                                            ));
                                        }
                                        Ok(raw_block) => {
                                            for i in 0..toc_count {
                                                let base = 4 + i * 40;
                                                let mut ch = [0u8; 32];
                                                ch.copy_from_slice(&comp[base..base + 32]);
                                                let inner_off = u32::from_le_bytes(
                                                    comp[base + 32..base + 36].try_into().unwrap(),
                                                )
                                                    as usize;
                                                let clen = u32::from_le_bytes(
                                                    comp[base + 36..base + 40].try_into().unwrap(),
                                                )
                                                    as usize;
                                                let Some(cend) = inner_off.checked_add(clen) else {
                                                    rep.corruptions_found.push(format!(
                                                        "{fname:?}: solid chunk slice overflow at {pos}"
                                                    ));
                                                    continue;
                                                };
                                                if cend > raw_block.len() {
                                                    rep.corruptions_found.push(format!(
                                                        "{fname:?}: solid chunk slice out of bounds at {pos}"
                                                    ));
                                                    continue;
                                                }
                                                chunk_locs.insert(
                                                    ch,
                                                    ScrubChunkLoc::Solid {
                                                        path: p.clone(),
                                                        block_offset: pos as u64,
                                                        block_raw_len: raw_len,
                                                        payload_len: comp_len,
                                                        inner_off,
                                                        raw_len: clen,
                                                    },
                                                );
                                                let raw = &raw_block[inner_off..cend];
                                                let mut h = Blake3Hasher::new();
                                                h.update(&[0x00]);
                                                h.update(raw);
                                                if h.finalize() == ch {
                                                    rep.chunks_blake3_verified += 1;
                                                } else if raw.len() >= 16
                                                    && &raw[..4] == FASTCDC_MANIFEST_MAGIC
                                                {
                                                    pending_fm01.push((
                                                        fname.clone(),
                                                        pos,
                                                        ch,
                                                        raw.to_vec(),
                                                    ));
                                                } else if (raw.len() >= IMAGE_HEADER_LEN
                                                    && &raw[..4] == IMAGE_MAGIC)
                                                    || (raw.len() >= 46
                                                        && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC)
                                                {
                                                    pending_images.push((fname.clone(), pos, ch));
                                                } else {
                                                    rep.corruptions_found.push(format!(
                                                        "{fname:?}: solid chunk BLAKE3 bit-rot at offset {pos}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if stored_hash == SOLID_DICT_BLOCK_SENTINEL {
                            if raw_len > MAX_SOLID_BLOCK_RAW_BYTES {
                                rep.corruptions_found.push(format!(
                                    "{fname:?}: corrupt ZDF2 seekable dict block raw_len {raw_len} at {pos}"
                                ));
                            } else {
                                let lbl = format!("{fname:?}@{pos}");
                                match decode_seekable_dict_block_full(
                                    &lbl,
                                    comp,
                                    raw_len,
                                    key_ring.as_ref(),
                                ) {
                                    Err(err) => rep.corruptions_found.push(format!(
                                        "{fname:?}: ZDF2 error {err} at {pos}"
                                    )),
                                    Ok((toc_entries, raw_block)) => {
                                        for (ch_h, inner_off_u32, clen_u32) in toc_entries {
                                            let ch = ch_h.0;
                                            let inner_off = inner_off_u32 as usize;
                                            let clen = clen_u32 as usize;
                                            let Some(cend) = inner_off.checked_add(clen) else {
                                                rep.corruptions_found.push(format!(
                                                    "{fname:?}: ZDF2 chunk slice overflow at {pos}"
                                                ));
                                                continue;
                                            };
                                            if cend > raw_block.len() {
                                                rep.corruptions_found.push(format!(
                                                    "{fname:?}: ZDF2 chunk slice out of bounds at {pos}"
                                                ));
                                                continue;
                                            }
                                            chunk_locs.insert(
                                                ch,
                                                ScrubChunkLoc::Solid {
                                                    path: p.clone(),
                                                    block_offset: pos as u64,
                                                    block_raw_len: raw_len,
                                                    payload_len: comp_len,
                                                    inner_off,
                                                    raw_len: clen,
                                                },
                                            );
                                            let raw = &raw_block[inner_off..cend];
                                            let mut h = Blake3Hasher::new();
                                            h.update(&[0x00]);
                                            h.update(raw);
                                            if h.finalize() == ch {
                                                rep.chunks_blake3_verified += 1;
                                            } else if raw.len() >= 16
                                                && &raw[..4] == FASTCDC_MANIFEST_MAGIC
                                            {
                                                pending_fm01.push((
                                                    fname.clone(),
                                                    pos,
                                                    ch,
                                                    raw.to_vec(),
                                                ));
                                            } else if (raw.len() >= IMAGE_HEADER_LEN
                                                && &raw[..4] == IMAGE_MAGIC)
                                                || (raw.len() >= 46
                                                    && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC)
                                            {
                                                pending_images.push((fname.clone(), pos, ch));
                                            } else {
                                                rep.corruptions_found.push(format!(
                                                    "{fname:?}: ZDF2 chunk BLAKE3 bit-rot at offset {pos}"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            let plain_comp: std::result::Result<Vec<u8>, String> =
                                match key_ring.as_ref() {
                                    Some(kr) => {
                                        if !aead::is_aead_envelope(comp) {
                                            Err("plaintext chunk rejected while KMS KeyRing is configured".into())
                                        } else {
                                            kr.decrypt(&stored_hash, comp)
                                                .map_err(|e| format!("AEAD error: {e}"))
                                        }
                                    }
                                    None => {
                                        if aead::is_aead_envelope(comp) {
                                            Err("encrypted chunk encountered without KMS KeyRing".into())
                                        } else {
                                            Ok(comp.to_vec())
                                        }
                                    }
                                };
                            match plain_comp {
                                Err(err) => rep.corruptions_found
                                    .push(format!("{fname:?}: {err} at {pos}")),
                                Ok(comp_bytes) => match decode_chunk_payload(&comp_bytes, raw_len) {
                                    Ok(raw) => {
                                        chunk_locs.insert(
                                            stored_hash,
                                            ScrubChunkLoc::Single {
                                                path: p.clone(),
                                                offset: pos as u64,
                                                raw_len,
                                                comp_len,
                                            },
                                        );
                                        let mut h = Blake3Hasher::new();
                                        h.update(&[0x00]);
                                        h.update(&raw);
                                        if h.finalize() == stored_hash {
                                            rep.chunks_blake3_verified += 1;
                                        } else if raw.len() >= 16
                                            && &raw[..4] == FASTCDC_MANIFEST_MAGIC
                                        {
                                            pending_fm01.push((fname.clone(), pos, stored_hash, raw));
                                        } else if (raw.len() >= IMAGE_HEADER_LEN
                                            && &raw[..4] == IMAGE_MAGIC)
                                            || (raw.len() >= 46
                                                && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC)
                                        {
                                            pending_images.push((fname.clone(), pos, stored_hash));
                                        } else {
                                            rep.corruptions_found.push(format!(
                                                "{fname:?}: BLAKE3 bit-rot detected at offset {pos}"
                                            ));
                                        }
                                    }
                                    Err(err) => rep.corruptions_found.push(format!(
                                        "{fname:?}: chunk decode error at {pos}: {err}"
                                    )),
                                },
                            }
                        }
                    pos = end;
                }
                if !broke_truncated && pos < data.len() {
                    rep.corruptions_found.push(format!(
                        "{fname:?}: {} unexpected trailing bytes at {pos}",
                        data.len() - pos
                    ));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            rep.corruptions_found
                .push(format!("chunks dir read error: {err}"));
        }
    }

    // Verify FastCDC FM01 manifests (0x02 || reassembled_chunks) read-only without buffering full blob
    let mut solid_cache: Option<(PathBuf, u64, Vec<u8>)> = None;
    for (fname, pos, expected_hash, manifest) in pending_fm01 {
        if is_cancelled() {
            return (rep, true);
        }
        let raw_len = u64::from_le_bytes(manifest[4..12].try_into().unwrap());
        let chunk_count = u32::from_le_bytes(manifest[12..16].try_into().unwrap()) as usize;
        if manifest.len() != 16 + chunk_count.saturating_mul(32) {
            rep.corruptions_found.push(format!(
                "{fname:?}: corrupt FM01 manifest size at offset {pos}"
            ));
            continue;
        }
        let mut hasher = Blake3Hasher::new();
        hasher.update(&[0x02]);
        let mut total_bytes = 0u64;
        let mut ok = true;
        for i in 0..chunk_count {
            let mut ch = [0u8; 32];
            ch.copy_from_slice(&manifest[16 + i * 32..16 + (i + 1) * 32]);
            match read_scrub_chunk(&chunk_locs, &ch, key_ring.as_ref(), &mut solid_cache) {
                Ok(bytes) => {
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    hasher.update(&bytes);
                }
                Err(err) => {
                    rep.corruptions_found.push(format!(
                        "{fname:?}: FM01 chunk read error at offset {pos}: {err}"
                    ));
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            if total_bytes != raw_len || hasher.finalize() != expected_hash {
                rep.corruptions_found.push(format!(
                    "{fname:?}: FM01 BLAKE3(0x02) bit-rot detected at offset {pos}"
                ));
            } else {
                rep.chunks_blake3_verified += 1;
            }
        }
    }

    // Verify TI01 / FD01 lossless images (0x03 || width || height || fmt || pixels) iteratively
    for (fname, pos, expected_hash) in pending_images {
        if is_cancelled() {
            return (rep, true);
        }
        match verify_scrub_image(&chunk_locs, expected_hash, key_ring.as_ref(), &mut solid_cache) {
            Ok(()) => rep.chunks_blake3_verified += 1,
            Err(err) => rep.corruptions_found.push(format!(
                "{fname:?}: lossless image bit-rot at offset {pos}: {err}"
            )),
        }
    }

    // 3. Scrub dag_nodes.log (retry briefly only if the file is actively growing mid-append
    //    so concurrent live writers never trigger a false partial-record alert; stationary torn
    //    tails are always reported).
    if is_cancelled() {
        return (rep, true);
    }
    let mut dag_nodes: DagNodeMap = HashMap::new();
    let dag_log = chunks_dir.join("dag_nodes.log");
    let dag_read = (|| -> std::io::Result<Vec<u8>> {
        let mut data = fs::read(&dag_log)?;
        for _ in 0..4 {
            if !data.len().is_multiple_of(109) {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let after_len = fs::metadata(&dag_log)
                .map(|m| m.len())
                .unwrap_or(data.len() as u64);
            if after_len == data.len() as u64 {
                break;
            }
            data = fs::read(&dag_log)?;
        }
        Ok(data)
    })();
    match dag_read {
        Ok(data) => {
            let mut pos = 0usize;
            while pos + 109 <= data.len() {
                let rec = &data[pos..pos + 109];
                let stored = u32::from_le_bytes(rec[105..109].try_into().unwrap());
                if crc32c(&rec[0..105]) != stored {
                    rep.corruptions_found
                        .push(format!("dag_nodes.log: CRC32C error at {pos}"));
                } else if rec[32] <= 1 {
                    let mut nh = [0u8; 32];
                    nh.copy_from_slice(&rec[0..32]);
                    let parent = if rec[32] == 1 {
                        let mut ph = [0u8; 32];
                        ph.copy_from_slice(&rec[33..65]);
                        Some(ph)
                    } else {
                        None
                    };
                    let mut ch = [0u8; 32];
                    ch.copy_from_slice(&rec[65..97]);
                    dag_nodes.insert(nh, (ch, parent));
                }
                rep.dag_nodes_checked += 1;
                pos += 109;
            }
            if pos < data.len() {
                rep.corruptions_found.push(format!(
                    "dag_nodes.log: {} unexpected trailing bytes at {pos}",
                    data.len() - pos
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            rep.corruptions_found
                .push(format!("dag_nodes.log: read error: {err}"));
        }
    }

    // 3b. Verify every content-addressed chunk and DAG node referenced by live local .tseg
    //     segments (listed in segments/MANIFEST when present) exists in intact local packfiles /
    //     dag_nodes.log.
    if is_cancelled() {
        return (rep, true);
    }
    let live_local_segs: Vec<PathBuf> = match fs::read_to_string(data_dir.join("segments/MANIFEST"))
    {
        Ok(manifest) => {
            let live_names: HashSet<&str> = manifest
                .lines()
                .filter_map(|line| line.trim().strip_prefix("seg="))
                .collect();
            if live_names.is_empty() {
                Vec::new()
            } else {
                valid_local_segs
                    .iter()
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| live_names.contains(n))
                    })
                    .cloned()
                    .collect()
            }
        }
        Err(_) => valid_local_segs.clone(),
    };
    scrub_span_chunk_references(
        &live_local_segs,
        &chunk_locs,
        &dag_nodes,
        key_ring.as_ref(),
        &mut rep.corruptions_found,
        cancel,
    );

    // 4. Scrub Eval LSM .tsst files + cross-check eval_lsm/LSM_MANIFEST (bracketed pre/post reads)
    if is_cancelled() {
        return (rep, true);
    }
    let lsm_dir = data_dir.join("eval_lsm");
    let lsm_manifest_path = lsm_dir.join("LSM_MANIFEST");
    let read_lsm_manifest = || -> Option<std::result::Result<ParsedLsmManifest, String>> {
        match fs::read_to_string(&lsm_manifest_path) {
            Ok(content) => Some(parse_lsm_manifest_strict(&content).map_err(|e| e.to_string())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => Some(Err(format!("read error: {err}"))),
        }
    };
    let pre_lsm_manifest = read_lsm_manifest();
    let mut disk_tsst_files: Vec<String> = Vec::new();
    let mut corrupt_tsst_files: HashSet<String> = HashSet::new();
    match fs::read_dir(&lsm_dir) {
        Ok(entries) => {
            for e in entries {
                if is_cancelled() {
                    return (rep, true);
                }
                match e {
                    Ok(ent) => {
                        let p = ent.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("tsst") {
                            let fname_opt = p.file_name().and_then(|n| n.to_str()).map(String::from);
                            match fs::read(&p) {
                                Ok(data) if data.len() >= 12 && &data[0..4] == b"TSST" => {
                                    rep.eval_ssts_checked += 1;
                                    let stored =
                                        u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
                                    if crc32c(&data[..data.len() - 4]) != stored {
                                        if let Some(fname) = fname_opt {
                                            disk_tsst_files.push(fname.clone());
                                            corrupt_tsst_files.insert(fname);
                                        }
                                        rep.corruptions_found.push(format!(
                                            "{:?}: SSTable CRC32C mismatch",
                                            p.file_name().unwrap()
                                        ));
                                    } else if let Some(fname) = fname_opt {
                                        disk_tsst_files.push(fname);
                                    }
                                }
                                Ok(_) => {
                                    rep.eval_ssts_checked += 1;
                                    if let Some(fname) = fname_opt {
                                        disk_tsst_files.push(fname.clone());
                                        corrupt_tsst_files.insert(fname);
                                    }
                                    rep.corruptions_found.push(format!(
                                        "{:?}: invalid .tsst header",
                                        p.file_name().unwrap()
                                    ));
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    continue;
                                }
                                Err(err) => {
                                    rep.eval_ssts_checked += 1;
                                    if let Some(fname) = fname_opt {
                                        disk_tsst_files.push(fname.clone());
                                        corrupt_tsst_files.insert(fname);
                                    }
                                    rep.corruptions_found.push(format!(
                                        "{:?}: read error: {err}",
                                        p.file_name().unwrap()
                                    ));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        rep.corruptions_found
                            .push(format!("eval_lsm dir entry read error: {err}"));
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            rep.corruptions_found
                .push(format!("eval_lsm dir read error: {err}"));
        }
    }
    disk_tsst_files.sort();
    let disk_tsst_set: HashSet<&str> = disk_tsst_files.iter().map(String::as_str).collect();
    let post_lsm_manifest = read_lsm_manifest();
    match post_lsm_manifest {
        Some(Ok(post)) => {
            let mut tracked: HashSet<String> = HashSet::new();
            for (_, _, fname) in &post.local_ssts {
                tracked.insert(fname.clone());
            }
            for r in &post.pending_remote {
                tracked.insert(r.filename.clone());
            }
            if let Some(Ok(ref pre)) = pre_lsm_manifest {
                for (_, _, fname) in &pre.local_ssts {
                    tracked.insert(fname.clone());
                }
                for r in &pre.pending_remote {
                    tracked.insert(r.filename.clone());
                }
            }
            let mut refreshed: Option<ParsedLsmManifest> = None;
            for (_, _, fname) in &post.local_ssts {
                if !disk_tsst_set.contains(fname.as_str()) && !lsm_dir.join(fname).exists() {
                    if refreshed.is_none()
                        && let Some(Ok(r)) = read_lsm_manifest()
                    {
                        refreshed = Some(r);
                    }
                    let still_referenced = refreshed
                        .as_ref()
                        .is_none_or(|r| r.local_ssts.iter().any(|(_, _, f)| f == fname));
                    if still_referenced && !lsm_dir.join(fname).exists() {
                        rep.corruptions_found.push(format!(
                            "eval_lsm/LSM_MANIFEST: missing .tsst referenced in LSM_MANIFEST: {fname}"
                        ));
                    }
                }
            }
            for fname in &disk_tsst_files {
                if tracked.contains(fname)
                    || corrupt_tsst_files.contains(fname)
                    || is_active_sst_guard(&lsm_dir, fname)
                    || !lsm_dir.join(fname).exists()
                {
                    continue;
                }
                if refreshed.is_none()
                    && let Some(Ok(r)) = read_lsm_manifest()
                {
                    refreshed = Some(r);
                }
                let tracked_now = refreshed.as_ref().is_some_and(|r| {
                    r.local_ssts.iter().any(|(_, _, f)| f == fname)
                        || r.pending_remote.iter().any(|e| e.filename == *fname)
                });
                if !tracked_now
                    && !is_active_sst_guard(&lsm_dir, fname)
                    && lsm_dir.join(fname).exists()
                {
                    rep.corruptions_found.push(format!(
                        "eval_lsm/{fname}: orphaned .tsst file not referenced in eval_lsm/LSM_MANIFEST"
                    ));
                }
            }
        }
        Some(Err(err)) => {
            rep.corruptions_found
                .push(format!("eval_lsm/LSM_MANIFEST: {err}"));
        }
        None => {
            let unreported_orphans: Vec<&str> = disk_tsst_files
                .iter()
                .filter(|f| {
                    !corrupt_tsst_files.contains(f.as_str())
                        && !is_active_sst_guard(&lsm_dir, f.as_str())
                        && lsm_dir.join(f.as_str()).exists()
                })
                .map(String::as_str)
                .collect();
            if !unreported_orphans.is_empty() {
                rep.corruptions_found.push(format!(
                    "eval_lsm/LSM_MANIFEST: missing LSM_MANIFEST while {} orphaned .tsst file(s) exist on disk (first: {})",
                    unreported_orphans.len(),
                    unreported_orphans[0]
                ));
            }
        }
    }

    // 5. Scrub secondary indexes (supports both plaintext and AEAD-encrypted TAE2/TAE3 envelopes!)
    if is_cancelled() {
        return (rep, true);
    }
    let tidx = data_dir.join("indexes/fulltext.tidx");
    if tidx.exists() {
        rep.indexes_checked += 1;
        if let Err(err) = scrub_secondary_index(
            &tidx,
            "fulltext.tidx",
            SECONDARY_FULLTEXT_AAD,
            key_ring.as_ref(),
            FullTextIndex::from_bytes,
        ) {
            rep.corruptions_found.push(err);
        }
    }
    let thnsw = data_dir.join("indexes/vectors.thnsw");
    if thnsw.exists() {
        rep.indexes_checked += 1;
        if let Err(err) = scrub_secondary_index(
            &thnsw,
            "vectors.thnsw",
            SECONDARY_HNSW_AAD,
            key_ring.as_ref(),
            |bytes| match HnswIndex::from_bytes(bytes) {
                Ok(_) => Ok(()),
                Err(_) if HnswIndex::graph_over_load_limit(bytes) => Ok(()),
                Err(err) => Err(err),
            },
        ) {
            rep.corruptions_found.push(err);
        }
    }

    // 6. Scrub custom tables (`custom_tables/` catalog, manifests, `.ctseg` segments, `.wal`, and quarantined `.corrupt.` files)
    if is_cancelled() {
        return (rep, true);
    }
    let shredded_keys = match load_completed_shredded_key_names(data_dir, key_ring.as_ref()) {
        Ok(set) => set,
        Err(err) => {
            rep.corruptions_found.push(format!("kms/shredded_keys: {err}"));
            HashSet::new()
        }
    };
    if crate::storage::custom_tables::scrub_custom_tables_dir_with_shredded(
        data_dir,
        key_ring.as_ref(),
        &shredded_keys,
        &mut rep.segments_checked,
        &mut rep.corruptions_found,
        &mut rep.shredded_columns,
        cancel,
    ) {
        return (rep, true);
    }

    (rep, false)
}

const SHREDDED_KEYS_AAD: &[u8] = b"trajectdb:shredded_keys:v1";

fn load_completed_shredded_key_names(
    data_dir: &Path,
    key_ring: Option<&aead::KeyRing>,
) -> std::result::Result<HashSet<String>, String> {
    let kms_dir = data_dir.join("kms");
    let enc_path = kms_dir.join("shredded_keys.tae2");
    let plain_path = kms_dir.join("shredded_keys.json");
    let has_master = key_ring.is_some_and(aead::KeyRing::has_master_key);

    let mut raw_bytes = if enc_path.exists() {
        let sealed = fs::read(&enc_path).map_err(|e| format!("read shredded_keys.tae2: {e}"))?;
        let kr = key_ring
            .filter(|k| k.has_master_key())
            .ok_or_else(|| {
                "encrypted kms/shredded_keys.tae2 present but KeyRing has no master key".to_string()
            })?;
        kr.decrypt(SHREDDED_KEYS_AAD, &sealed)
            .map_err(|e| format!("decrypt shredded_keys.tae2: {e}"))?
    } else if plain_path.exists() {
        if has_master {
            return Err(
                "plaintext downgrade rejected: unencrypted kms/shredded_keys.json under active KMS KeyRing"
                    .to_string(),
            );
        }
        fs::read(&plain_path).map_err(|e| format!("read shredded_keys.json: {e}"))?
    } else {
        return Ok(HashSet::new());
    };

    let parsed = std::str::from_utf8(&raw_bytes)
        .map_err(|_| "shredded_keys file is not valid UTF-8".to_string())
        .and_then(|s| crate::codec::json::parse(s).map_err(|e| e.to_string()));
    if has_master {
        aead::zeroize_bytes(&mut raw_bytes);
    }
    let val = parsed?;
    let mut completed = HashSet::new();
    if let Some(arr) = val.get("records").and_then(|v| v.as_array()) {
        for item in arr {
            let pending = item
                .get("pending")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !pending
                && let Some(name) = item.get("key_name").and_then(|v| v.as_str())
                && !name.is_empty()
            {
                completed.insert(name.to_string());
            }
        }
    }
    Ok(completed)
}

const SECONDARY_FULLTEXT_AAD: &[u8] = b"trajectdb:idx:fulltext";
const SECONDARY_HNSW_AAD: &[u8] = b"trajectdb:idx:hnsw";

fn decode_hex32_scrub(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    let b = hex.as_bytes();
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn encode_hex32_scrub(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

type DagNodeMap = HashMap<[u8; 32], ([u8; 32], Option<[u8; 32]>)>;

fn scrub_span_chunk_references(
    seg_paths: &[PathBuf],
    chunk_locs: &HashMap<[u8; 32], ScrubChunkLoc>,
    dag_nodes: &DagNodeMap,
    key_ring: Option<&aead::KeyRing>,
    corruptions: &mut Vec<String>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) {
    let mut seen_chunks: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_nodes: HashSet<[u8; 32]> = HashSet::new();
    let mut reported = 0usize;
    const MAX_REPORTED_PER_SCRUB: usize = 32;

    for seg_path in seg_paths {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
            return;
        }
        let seg_name = seg_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| seg_path.display().to_string());
        let Ok(seg) = ColumnarSegment::open_with_keyring(seg_path, key_ring.cloned()) else {
            continue;
        };
        if seg.is_cold_remote() {
            continue;
        }
        let scan_res = seg.for_each_row_group_filtered(
            |_| true,
            |batch| {
                for sp in &batch {
                    for h in [sp.output_blob_ref, sp.tool_args_ref, sp.tool_result_ref]
                        .into_iter()
                        .flatten()
                    {
                        if seen_chunks.insert(h.0)
                            && !chunk_locs.contains_key(&h.0)
                            && reported < MAX_REPORTED_PER_SCRUB
                        {
                            corruptions.push(format!(
                                "{seg_name}: missing referenced span chunk {} in chunks/pack_*.pak",
                                encode_hex32_scrub(&h.0)
                            ));
                            reported += 1;
                        }
                    }
                    if let Some(head) = sp.context_dag_head {
                        let mut cur = Some(head.0);
                        while let Some(nh) = cur {
                            if !seen_nodes.insert(nh) {
                                break;
                            }
                            match dag_nodes.get(&nh) {
                                Some(&(ch, parent)) => {
                                    if seen_chunks.insert(ch)
                                        && !chunk_locs.contains_key(&ch)
                                        && reported < MAX_REPORTED_PER_SCRUB
                                    {
                                        corruptions.push(format!(
                                            "{seg_name}: missing referenced span chunk {} (from DAG node {}) in chunks/pack_*.pak",
                                            encode_hex32_scrub(&ch),
                                            encode_hex32_scrub(&nh)
                                        ));
                                        reported += 1;
                                    }
                                    cur = parent;
                                }
                                None => {
                                    if reported < MAX_REPORTED_PER_SCRUB {
                                        corruptions.push(format!(
                                            "{seg_name}: missing referenced span DAG node {} in chunks/dag_nodes.log",
                                            encode_hex32_scrub(&nh)
                                        ));
                                        reported += 1;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    for val in sp.attributes.values() {
                        if let Some(s) = val.as_str()
                            && let Some(hex) = s
                                .strip_prefix("__tdb_cdc__:")
                                .or_else(|| s.strip_prefix("__tdb_cdc_json__:"))
                        {
                            match decode_hex32_scrub(hex.trim()) {
                                Some(mh) => {
                                    if seen_chunks.insert(mh)
                                        && !chunk_locs.contains_key(&mh)
                                        && reported < MAX_REPORTED_PER_SCRUB
                                    {
                                        corruptions.push(format!(
                                            "{seg_name}: missing referenced span attribute chunk {} in chunks/pack_*.pak",
                                            encode_hex32_scrub(&mh)
                                        ));
                                        reported += 1;
                                    }
                                }
                                None => {
                                    if reported < MAX_REPORTED_PER_SCRUB {
                                        corruptions.push(format!(
                                            "{seg_name}: malformed span attribute chunk reference '{hex}'"
                                        ));
                                        reported += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(reported < MAX_REPORTED_PER_SCRUB)
            },
        );
        if let Err(err) = scan_res {
            corruptions.push(format!("{seg_name}: failed scanning span chunk references: {err}"));
        }
        if reported >= MAX_REPORTED_PER_SCRUB {
            break;
        }
    }
}

fn scrub_secondary_index<T, F>(
    path: &Path,
    label: &str,
    aad: &[u8],
    key_ring: Option<&aead::KeyRing>,
    loader: F,
) -> std::result::Result<(), String>
where
    F: FnOnce(&[u8]) -> crate::error::Result<T>,
{
    let raw = fs::read(path).map_err(|e| format!("{label}: read error: {e}"))?;
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    if aead::is_aead_envelope(&raw) {
        let kr = active_kr.ok_or_else(|| {
            format!("{label}: AEAD-encrypted index cannot be verified without KMS KeyRing")
        })?;
        let mut plain = kr
            .decrypt(aad, &raw)
            .map_err(|e| format!("{label}: AEAD decrypt/auth failed: {e}"))?;
        let res = loader(&plain)
            .map(|_| ())
            .map_err(|e| format!("{label}: decrypted index corrupt: {e}"));
        aead::zeroize_bytes(&mut plain);
        res
    } else if active_kr.is_some() {
        Err(format!(
            "{label}: plaintext or tampered index rejected while KMS KeyRing is configured"
        ))
    } else {
        loader(&raw).map(|_| ()).map_err(|e| format!("{label}: {e}"))
    }
}

enum ScrubChunkLoc {
    Single {
        path: PathBuf,
        offset: u64,
        raw_len: usize,
        comp_len: usize,
    },
    Solid {
        path: PathBuf,
        block_offset: u64,
        block_raw_len: usize,
        payload_len: usize,
        inner_off: usize,
        raw_len: usize,
    },
}

fn read_scrub_chunk(
    chunk_locs: &HashMap<[u8; 32], ScrubChunkLoc>,
    hash: &[u8; 32],
    key_ring: Option<&aead::KeyRing>,
    solid_cache: &mut Option<(PathBuf, u64, Vec<u8>)>,
) -> std::result::Result<Vec<u8>, String> {
    let Some(loc) = chunk_locs.get(hash) else {
        return Err("missing referenced chunk".into());
    };
    match loc {
        ScrubChunkLoc::Single {
            path,
            offset,
            raw_len,
            comp_len,
        } => {
            let mut f = File::open(path).map_err(|e| format!("open pack: {e}"))?;
            f.seek(SeekFrom::Start(offset + 40))
                .map_err(|e| format!("seek pack: {e}"))?;
            let mut buf = vec![0u8; 4 + *comp_len];
            f.read_exact(&mut buf)
                .map_err(|e| format!("read pack: {e}"))?;
            let stored_crc = u32::from_le_bytes(buf[0..4].try_into().unwrap());
            let comp = &buf[4..];
            if crc32c(comp) != stored_crc {
                return Err("referenced chunk CRC32C mismatch".into());
            }
            let plain = match key_ring {
                Some(kr) => kr.decrypt(hash, comp).map_err(|e| format!("AEAD error: {e}"))?,
                None => comp.to_vec(),
            };
            decode_chunk_payload(&plain, *raw_len).map_err(|e| format!("{e}"))
        }
        ScrubChunkLoc::Solid {
            path,
            block_offset,
            block_raw_len,
            payload_len,
            inner_off,
            raw_len,
        } => {
            let cache_hit = solid_cache
                .as_ref()
                .is_some_and(|(cp, co, _)| cp == path && *co == *block_offset);
            if !cache_hit {
                let mut f = File::open(path).map_err(|e| format!("open pack: {e}"))?;
                f.seek(SeekFrom::Start(*block_offset))
                    .map_err(|e| format!("seek solid pack: {e}"))?;
                let mut buf = vec![0u8; 44 + *payload_len];
                f.read_exact(&mut buf)
                    .map_err(|e| format!("read solid pack: {e}"))?;
                let stored_crc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
                let payload = &buf[44..];
                if crc32c(payload) != stored_crc {
                    return Err("referenced solid block CRC32C mismatch".into());
                }
                let raw_block = if buf[0..32] == SOLID_DICT_BLOCK_SENTINEL {
                    let (_, raw) = decode_seekable_dict_block_full(
                        &format!("{path:?}@{block_offset}"),
                        payload,
                        *block_raw_len,
                        key_ring,
                    )
                    .map_err(|e| format!("ZDF2 error: {e}"))?;
                    raw
                } else {
                    if payload.len() < 4 {
                        return Err("truncated solid block TOC".into());
                    }
                    let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                    let toc_bytes = toc_count.saturating_mul(40).saturating_add(4);
                    if toc_bytes > payload.len() {
                        return Err("solid block TOC overflow".into());
                    }
                    let aad = if toc_count > 0 {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&payload[4..36]);
                        a
                    } else {
                        SOLID_BLOCK_SENTINEL
                    };
                    let enc = &payload[toc_bytes..];
                    let plain = match key_ring {
                        Some(kr) => kr.decrypt(&aad, enc).map_err(|e| format!("AEAD error: {e}"))?,
                        None => enc.to_vec(),
                    };
                    if *block_raw_len == 0 {
                        Vec::new()
                    } else {
                        crate::codec::compress::zstd_decompress_bounded(&plain, *block_raw_len)
                            .map_err(|e| format!("solid Zstd error: {e}"))?
                    }
                };
                *solid_cache = Some((path.clone(), *block_offset, raw_block));
            }
            let (_, _, raw_block) = solid_cache.as_ref().unwrap();
            let end = inner_off.saturating_add(*raw_len);
            if end > raw_block.len() {
                return Err("solid chunk slice out of bounds".into());
            }
            Ok(raw_block[*inner_off..end].to_vec())
        }
    }
}

fn verify_scrub_image(
    chunk_locs: &HashMap<[u8; 32], ScrubChunkLoc>,
    media_hash: [u8; 32],
    key_ring: Option<&aead::KeyRing>,
    solid_cache: &mut Option<(PathBuf, u64, Vec<u8>)>,
) -> std::result::Result<(), String> {
    let mut curr = media_hash;
    let mut delta_stack: Vec<(u32, u32, PixelFormat, Vec<u8>)> = Vec::new();
    let mut visited: HashSet<[u8; 32]> = HashSet::new();

    loop {
        if !visited.insert(curr) {
            return Err("cycle in FD01 delta chain".into());
        }
        let raw = read_scrub_chunk(chunk_locs, &curr, key_ring, solid_cache)?;
        if raw.len() >= IMAGE_HEADER_LEN && &raw[..4] == IMAGE_MAGIC {
            let mut img = decode_raw_image_lossless(&raw, MAX_IMAGE_PIXELS)
                .map_err(|e| format!("TI01 decode: {e}"))?;
            while let Some((w, h, fmt, td01)) = delta_stack.pop() {
                if img.width != w || img.height != h || img.format != fmt {
                    return Err("FD01 chain dimension/format mismatch".into());
                }
                img.pixels = decode_frame_delta_lossless(&img.pixels, &td01)
                    .map_err(|e| format!("TD01 decode: {e}"))?;
            }
            let mut hasher = Blake3Hasher::new();
            hasher.update(&[0x03]);
            hasher.update(&img.width.to_le_bytes());
            hasher.update(&img.height.to_le_bytes());
            hasher.update(&[img.format as u8]);
            hasher.update(&img.pixels);
            if hasher.finalize() != media_hash {
                return Err("BLAKE3(0x03) hash mismatch".into());
            }
            return Ok(());
        } else if raw.len() >= 46 && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC {
            if delta_stack.len() >= 32 {
                return Err("FD01 delta chain depth exceeded 32".into());
            }
            let mut prev = [0u8; 32];
            prev.copy_from_slice(&raw[4..36]);
            let width = u32::from_le_bytes(raw[37..41].try_into().unwrap());
            let height = u32::from_le_bytes(raw[41..45].try_into().unwrap());
            let fmt = PixelFormat::from_u8(raw[45])
                .ok_or_else(|| format!("unknown FD01 pixel format {}", raw[45]))?;
            delta_stack.push((width, height, fmt, raw[46..].to_vec()));
            curr = prev;
        } else {
            return Err("invalid image chunk magic".into());
        }
    }
}
