//! A tape may outlive both the WAL archive and the deferred cold-store ledger.
//! Store only the same BLAKE3 digests used by segment Bloom filters, never raw IDs.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use super::{
    ColMask, ColumnarSegment, ColumnarStore, DecodedStringCol, LegacyUserIndex, SpanIdentity,
    SpanUserMatch, purge_identity,
};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::blake3::hash;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::TraceId;
use crate::storage::bloom::BloomFilter;

const FILE: &str = "tape_purges.ledger";
const MAGIC: &[u8; 8] = b"TPURG001";
const AAD: &[u8] = b"trajectdb:tape_purges:v1";
const USER: u8 = 1;
const TRACE: u8 = 2;
// USER is also written for SQL column equality and cannot imply an
// attribute fallback. Only canonical numeric DELETE USER gets this kind.
const INTEGER_USER: u8 = 3;
const RECORD_LEN: usize = 1 + 32 + 8; // kind, digest, local purge LSN
const FRAME_OVERHEAD: usize = 8; // 4-byte length + 4-byte CRC32C
const MAX_RECORD_BYTES: usize = 65_536;
// Kind and digest: the part of a plaintext record a torn frame is checked against.
const TARGET_PREFIX_LEN: usize = 1 + 32;
// A full-length final frame with a bad CRC counts as a torn append only when it ends in at
// least this many zero bytes. A nonzero local purge LSN has at most 7 zero high bytes, so a
// flipped byte in a written plaintext record never qualifies.
const MIN_TORN_ZERO_RUN: usize = 8;

/// Length of a record body written under `key_ring` now: RECORD_LEN bytes without a key
/// ring, and RECORD_LEN bytes sealed under its current key and cipher suite with one.
fn current_body_len(key_ring: Option<&KeyRing>) -> Result<usize> {
    Ok(match key_ring {
        None => RECORD_LEN,
        Some(kr) => kr.encrypt(AAD, &[0u8; RECORD_LEN])?.len(),
    })
}

fn trailing_zeros(bytes: &[u8]) -> usize {
    bytes.iter().rev().take_while(|&&b| b == 0).count()
}

/// On a plaintext ledger, the body bytes a torn final frame (`tail` starts at its header) kept
/// before its trailing zero run, at most the kind and digest. `None` with a key ring, or when
/// no body byte survived before the zero run.
fn torn_plaintext_prefix(tail: &[u8], key_ring: Option<&KeyRing>) -> Option<Vec<u8>> {
    if key_ring.is_some() {
        return None;
    }
    let body = tail.get(FRAME_OVERHEAD..)?;
    let kept = body.len() - trailing_zeros(body);
    (kept > 0).then(|| body[..kept.min(TARGET_PREFIX_LEN)].to_vec())
}

fn parse_valid_tape_frame(
    raw: &[u8],
    pos: usize,
    key_ring: Option<&KeyRing>,
) -> Option<usize> {
    let header = raw.get(pos..pos.checked_add(FRAME_OVERHEAD)?)?;
    let size = u32::from_le_bytes(header[0..4].try_into().ok()?) as usize;
    if !(RECORD_LEN..=MAX_RECORD_BYTES).contains(&size) {
        return None;
    }
    let checksum = u32::from_le_bytes(header[4..8].try_into().ok()?);
    let body_start = pos + FRAME_OVERHEAD;
    let frame_end = body_start.checked_add(size)?;
    let body = raw.get(body_start..frame_end)?;
    if crc32c(body) != checksum {
        return None;
    }
    let decrypted;
    let plain = match (key_ring, is_aead_envelope(body)) {
        (Some(kr), true) => {
            decrypted = kr.decrypt(AAD, body).ok()?;
            decrypted.as_slice()
        }
        (None, false) => body,
        _ => return None,
    };
    if plain.len() != RECORD_LEN || !matches!(plain[0], USER | INTEGER_USER | TRACE) {
        return None;
    }
    Some(frame_end)
}

fn user_purge_kind(id: &str) -> u8 {
    if SpanUserMatch::purge(id).legacy.is_some() { INTEGER_USER } else { USER }
}

/// A synced replacement ledger that readers cannot see yet. Dropping it without
/// `publish_tape_purges` removes the file, for example when activating the proposed
/// key fails (a duplicate key ID) or a later rotation step fails before installation.
pub(crate) struct StagedTapePurges {
    tmp: PathBuf,
}

impl Drop for StagedTapePurges {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp);
    }
}

#[derive(Default)]
struct Targets {
    cutoffs: HashMap<[u8; 32], u64>,
    latest: u64,
}

impl Targets {
    /// Whether `note` would change this set: no cutoff for `digest` at or above `lsn`.
    fn lacks(&self, digest: &[u8; 32], lsn: u64) -> bool {
        self.cutoffs.get(digest).is_none_or(|&old| old < lsn)
    }

    fn note(&mut self, digest: [u8; 32], lsn: u64) -> bool {
        if !self.lacks(&digest, lsn) {
            return false;
        }
        self.cutoffs.insert(digest, lsn);
        self.latest = self.latest.max(lsn);
        true
    }

    fn may_match(&self, bloom: &BloomFilter, min_lsn: u64, rows: usize) -> bool {
        // Never do more Bloom probes than a projected scan would do lookups.
        self.latest >= min_lsn
            && (self.cutoffs.len() > rows
                || self.cutoffs.iter().any(|(digest, &lsn)| {
                    lsn >= min_lsn && bloom.may_contain_digest(digest)
                }))
    }

    fn matches(&self, id: &[u8], min_lsn: u64) -> bool {
        self.cutoffs.get(&hash(id)).is_some_and(|&lsn| lsn >= min_lsn)
    }
}

/// A damaged final frame that a writable `load` found and left on disk. The engine open
/// commits the cut only when retained WAL notes a target the loaded ledger lacks (and, on a
/// plaintext ledger, one that `torn_prefix` matches); the snapshot rewrite then drops it.
struct PendingCut {
    /// End of the last valid frame.
    valid_end: usize,
    file_len: usize,
    /// Rule (d): the surviving kind and digest bytes of a torn plaintext frame.
    torn_prefix: Option<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct TapePurges {
    users: Targets,
    integer_users: Targets,
    traces: Targets,
    // Set by a writable `load` for a damaged final frame of an allowed shape. The file is
    // unchanged; appends, snapshots and rotations are refused until the open commits it.
    pending_cut: Option<PendingCut>,
    // Set while the file may hold a partial frame (an append whose rollback failed) or
    // an uncertain snapshot publication. Never append behind either; a writable reopen
    // repairs the tail. Unlike `pending_cut`, this is never set by `load`.
    needs_repair: bool,
}

impl TapePurges {
    /// Append one frame. The DB write lock excludes other appenders. If truncating a
    /// failed append is not durable, refuse later appends rather than burying a partial frame.
    fn append_frame(&mut self, file: &mut File, frame: &[u8]) -> Result<()> {
        let previous_len = file.metadata()?.len();
        if let Err(e) = file.write_all(frame).and_then(|()| file.sync_data()) {
            if let Err(rollback) = file.set_len(previous_len).and_then(|()| file.sync_data()) {
                self.needs_repair = true;
                return Err(DbError::Storage(format!(
                    "tape purge ledger append failed ({e}) and its rollback failed ({rollback}); reopen the database for writing"
                )));
            }
            return Err(e.into());
        }
        Ok(())
    }

    fn targets(&mut self, kind: u8) -> &mut Targets {
        match kind {
            USER => &mut self.users,
            INTEGER_USER => &mut self.integer_users,
            TRACE => &mut self.traces,
            _ => unreachable!(),
        }
    }

    /// The test `Targets::note` applies, without changing anything.
    fn ledger_lacks(&self, kind: u8, digest: &[u8; 32], lsn: u64) -> bool {
        let targets = match kind {
            USER => &self.users,
            INTEGER_USER => &self.integer_users,
            TRACE => &self.traces,
            _ => unreachable!(),
        };
        targets.lacks(digest, lsn)
    }

    /// Rule (d): a torn plaintext frame's surviving bytes must be a prefix of `kind || digest`.
    /// True for an encrypted or header-less tail, which keeps no comparable bytes.
    fn pending_cut_matches(&self, kind: u8, digest: &[u8; 32]) -> bool {
        let Some(cut) = &self.pending_cut else {
            return false;
        };
        cut.torn_prefix.as_ref().is_none_or(|prefix| {
            let mut target = [0u8; TARGET_PREFIX_LEN];
            target[0] = kind;
            target[1..].copy_from_slice(digest);
            target.starts_with(prefix)
        })
    }

    fn cut_covered_by(&self, kind: u8, digest: &[u8; 32], lsn: u64) -> bool {
        self.pending_cut.is_some()
            && self.ledger_lacks(kind, digest, lsn)
            && self.pending_cut_matches(kind, digest)
    }

    pub(super) fn load(
        dir: &Path,
        key_ring: Option<&KeyRing>,
        repair_tail: bool,
    ) -> Result<Option<Self>> {
        let path = dir.join(FILE);
        let mut raw = Vec::new();
        {
            let mut file = match File::open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            file.read_to_end(&mut raw)?;
        }
        if raw.len() < MAGIC.len() || &raw[..MAGIC.len()] != MAGIC {
            return Err(DbError::Corruption("bad tape purge ledger header".into()));
        }
        let mut log = Self::default();
        let mut pos = MAGIC.len();
        let mut valid_end = pos;
        // Body length of the last valid frame.
        let mut prev_body_len: Option<usize> = None;
        // Set when a writable open stops at a torn plaintext frame that kept body bytes.
        let mut torn_prefix: Option<Vec<u8>> = None;
        // A writable open stops (and leaves the bytes for the engine open to judge) only at a
        // damaged tail of at most one frame with one of these shapes: a short header, an
        // exact-length frame running past EOF, an all-zero tail, or an exact-length full frame
        // with a bad CRC that ends in a run of at least MIN_TORN_ZERO_RUN zero bytes reaching
        // EOF. Every other damaged tail fails closed, as does every damaged tail when read-only.
        while pos < raw.len() {
            if pos + FRAME_OVERHEAD > raw.len() {
                // Fewer than FRAME_OVERHEAD bytes: always within the one-frame cap.
                if repair_tail {
                    break;
                }
                return Err(DbError::Corruption(format!(
                    "truncated tape purge ledger frame header at byte {pos}"
                )));
            }
            let size = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            let checksum = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
            let frame_end_opt = pos
                .checked_add(FRAME_OVERHEAD)
                .and_then(|v| v.checked_add(size));
            if !(RECORD_LEN..=MAX_RECORD_BYTES).contains(&size) {
                // An unwritten (all-zero) tail no longer than one frame under the current key
                // or the frame before it. A longer zero run is not a single torn append.
                if repair_tail && raw[pos..].iter().all(|&b| b == 0) {
                    let frame = current_body_len(key_ring)?.max(prev_body_len.unwrap_or(0));
                    if raw.len() - pos <= FRAME_OVERHEAD + frame {
                        break;
                    }
                }
                return Err(DbError::Corruption(format!(
                    "corrupted tape purge ledger frame length at byte {pos} (size={size}, file_len={})",
                    raw.len()
                )));
            }
            if frame_end_opt.is_none_or(|end| end > raw.len()) {
                // Every frame body has one length (see write_tape_record): RECORD_LEN bytes
                // without a key ring, and RECORD_LEN bytes sealed under a key with one. The
                // envelope overhead is fixed per cipher suite, and a key rotation re-seals the
                // whole ledger under one key. The key ring's cipher suite can still change
                // without a re-seal, so a sealed body has the length of the frame before it or
                // the sealed length under the current key ring. A final frame that declares any
                // other in-range length is damage, not a torn append. Fail closed even on a
                // writable open.
                let current = current_body_len(key_ring)?;
                if size != current && (key_ring.is_none() || prev_body_len != Some(size)) {
                    return Err(DbError::Corruption(format!(
                        "corrupted tape purge ledger frame length at byte {pos} (size={size}, records are {current} bytes under the current key, file_len={})",
                        raw.len()
                    )));
                }
                // An exact-length frame running past EOF: a torn append, shorter than one frame.
                if repair_tail {
                    torn_prefix = torn_plaintext_prefix(&raw[pos..], key_ring);
                    break;
                }
                return Err(DbError::Corruption(format!(
                    "truncated tape purge ledger frame payload at byte {pos} (size={size}, file_len={})",
                    raw.len()
                )));
            }
            let frame_end = frame_end_opt.unwrap();
            let body = &raw[pos + FRAME_OVERHEAD..frame_end];
            if crc32c(body) != checksum {
                // A crash after the frame's length reached disk but before all of its body did:
                // an exact-length final frame that ends in a zero run reaching EOF. A flipped
                // byte, a frame with bytes after it, or any other length is media damage and
                // fails closed, even on a writable open.
                if repair_tail
                    && frame_end == raw.len()
                    && trailing_zeros(&raw[pos..]) >= MIN_TORN_ZERO_RUN
                {
                    let current = current_body_len(key_ring)?;
                    if size == current || (key_ring.is_some() && prev_body_len == Some(size)) {
                        torn_prefix = torn_plaintext_prefix(&raw[pos..], key_ring);
                        break;
                    }
                }
                return Err(DbError::Corruption(format!(
                    "tape purge ledger CRC mismatch at byte {pos} (frame_end={frame_end}, file_len={})",
                    raw.len()
                )));
            }
            // CRC32C passed: this frame was completely written, so any key,
            // encryption, length, or record-kind error must fail closed.
            let decrypted;
            let plain = match (key_ring, is_aead_envelope(body)) {
                (Some(kr), true) => {
                    decrypted = kr.decrypt(AAD, body)?;
                    decrypted.as_slice()
                }
                (None, false) => body,
                _ => return Err(DbError::Corruption("tape purge ledger encryption mismatch".into())),
            };
            if plain.len() != RECORD_LEN {
                return Err(DbError::Corruption("invalid tape purge record".into()));
            }
            let targets = match plain[0] {
                USER | INTEGER_USER | TRACE => log.targets(plain[0]),
                _ => return Err(DbError::Corruption("unknown tape purge target".into())),
            };
            let mut digest = [0; 32];
            digest.copy_from_slice(&plain[1..33]);
            let mut lsn = [0; 8];
            lsn.copy_from_slice(&plain[33..]);
            targets.note(digest, u64::from_le_bytes(lsn));
            prev_body_len = Some(size);
            pos = frame_end;
            valid_end = pos;
        }
        if valid_end < raw.len() {
            // Reject mid-file corruption when any valid frame still follows the damaged bytes.
            for offset in 1..raw.len().saturating_sub(valid_end) {
                if parse_valid_tape_frame(&raw, valid_end + offset, key_ring).is_some() {
                    return Err(DbError::Corruption(format!(
                        "mid-file tape purge ledger corruption at byte {valid_end}: valid frame found at byte {}",
                        valid_end + offset
                    )));
                }
            }
            // Never truncate here. Only the engine open can tell whether retained WAL still
            // holds the record the damaged frame was writing; it commits the cut or refuses.
            log.pending_cut = Some(PendingCut {
                valid_end,
                file_len: raw.len(),
                torn_prefix,
            });
        }
        Ok(Some(log))
    }

    pub(super) fn apply(&self, seg: &mut ColumnarSegment) -> Result<()> {
        let zm = &seg.zonemap;
        let min_lsn = zm.min_lsn;
        let count = zm.row_count as usize;
        // Empty user IDs are not inserted into the segment Bloom filter.
        let legacy = self.integer_users.latest >= min_lsn
            && !self.integer_users.cutoffs.is_empty()
            && !matches!(seg.legacy_users, LegacyUserIndex::Empty);
        let users = legacy
            || self.integer_users.may_match(&zm.user_bloom, min_lsn, count)
            || self.users.may_match(&zm.user_bloom, min_lsn, count)
            || (self.users.latest >= min_lsn
                && !self.users.cutoffs.is_empty()
                && self.users.matches(b"", min_lsn));
        let traces = self.traces.may_match(&zm.trace_bloom, min_lsn, count);
        if !users && !traces {
            return Ok(());
        }
        let mut mask = ColMask::default();
        if users {
            mask.add(ColMask::USER);
        }
        if traces {
            mask.add(ColMask::TRACE_ID);
        }
        let cols = seg.read_projected_columns(mask)?;
        if cols.row_count != count
            || (users && cols.user_ids.as_ref().is_none_or(|v| v.len() != count))
            || (traces && cols.trace_ids.as_ref().is_none_or(|v| v.len() != count))
        {
            return Err(DbError::Corruption("missing or short tape purge column".into()));
        }
        let mut rows = Vec::new();
        let mut scratch = Vec::new();
        let mut candidates = Vec::new();
        for i in 0..count {
            let by_user = if let Some(ids) = cols.user_ids.as_deref() {
                // Preserve the original column-only comparison. Only empty
                // legacy candidates need to decode the original typed attributes.
                let text;
                let value = match ids {
                    DecodedStringCol::Fsst(col) => {
                        col.table.decompress_into(col.compressed_slice(i), &mut scratch, 256 * 1024 * 1024)?;
                        scratch.as_slice()
                    }
                    _ => {
                        text = ids.get(i);
                        text.as_bytes()
                    }
                };
                if legacy && value.is_empty() && !seg.is_row_deleted(i) {
                    candidates.push(i);
                }
                let digest = hash(value);
                [&self.users, &self.integer_users].iter().any(|target| {
                    target.cutoffs.get(&digest).is_some_and(|&lsn| lsn >= min_lsn)
                })
            } else {
                false
            };
            let by_trace = cols.trace_ids.as_ref().and_then(|ids| ids.get(i))
                .is_some_and(|id| self.traces.matches(&id.0, min_lsn));
            if by_user || by_trace {
                rows.push(i as u32);
            }
        }
        if !candidates.is_empty() {
            let mut visited = 0;
            seg.visit_live_span_rows(&candidates, |row, sp| {
                visited += 1;
                if let SpanIdentity::Integer(id) = purge_identity(&sp)
                    && self.integer_users.matches(id.to_string().as_bytes(), min_lsn)
                {
                    rows.push(row as u32);
                }
            })?;
            if visited != candidates.len() {
                return Err(DbError::Corruption("incomplete legacy tape identity scan".into()));
            }
            rows.sort_unstable();
            rows.dedup();
        }
        seg.mark_deleted_rows(&rows)?;
        Ok(())
    }
}

impl ColumnarStore {
    /// Only writable local databases initialize a ledger. A missing file needs WAL migration.
    pub(crate) fn init_tape_purges(&mut self) -> bool {
        if self.tape_purges.is_some() {
            return false;
        }
        self.tape_purges = Some(TapePurges::default());
        true
    }

    /// A writable open found a damaged final ledger frame and left it on disk.
    pub(crate) fn has_pending_tape_cut(&self) -> bool {
        self.pending_tape_cut_offset().is_some()
    }

    /// Byte offset of the last valid frame end, while a damaged final frame awaits a decision.
    pub(crate) fn pending_tape_cut_offset(&self) -> Option<usize> {
        self.tape_purges
            .as_ref()
            .and_then(|log| log.pending_cut.as_ref())
            .map(|cut| cut.valid_end)
    }

    /// Whether a retained `DELETE USER` record covers the pending cut: the loaded ledger lacks
    /// it, and on a plaintext ledger the torn frame's surviving bytes match it.
    pub(crate) fn tape_cut_covered_by_user_purge(&self, user: &str, lsn: u64) -> bool {
        self.tape_purges.as_ref().is_some_and(|log| {
            log.cut_covered_by(user_purge_kind(user), &hash(user.as_bytes()), lsn)
        })
    }

    /// `tape_cut_covered_by_user_purge` for a simple SQL `user_id` equality delete.
    pub(crate) fn tape_cut_covered_by_column_delete(&self, user: &str, lsn: u64) -> bool {
        self.tape_purges
            .as_ref()
            .is_some_and(|log| log.cut_covered_by(USER, &hash(user.as_bytes()), lsn))
    }

    /// `tape_cut_covered_by_user_purge` for a trace purge or a simple SQL `trace_id` delete.
    pub(crate) fn tape_cut_covered_by_trace_purge(&self, trace: TraceId, lsn: u64) -> bool {
        self.tape_purges
            .as_ref()
            .is_some_and(|log| log.cut_covered_by(TRACE, &hash(&trace.0), lsn))
    }

    /// Accept the pending cut. Nothing changes on disk here: the caller must persist a full
    /// snapshot, which leaves the damaged bytes out, after it has re-noted the covering records.
    /// Returns `(valid_end, damaged byte count)` of the accepted cut. The caller passes it to
    /// `warn_tape_cut_repaired` only once that snapshot is on disk, so the log never reports a
    /// truncation that a failed replay or snapshot left undone.
    pub(crate) fn commit_tape_cut(&mut self) -> Option<(usize, usize)> {
        self.tape_purges
            .as_mut()
            .and_then(|log| log.pending_cut.take())
            .map(|cut| (cut.valid_end, cut.file_len - cut.valid_end))
    }

    /// Log a committed cut after the snapshot that leaves its damaged bytes out has published.
    pub(crate) fn warn_tape_cut_repaired(&self, (valid_end, truncated): (usize, usize)) {
        eprintln!(
            "[trajectdb-tape-purges] warning: repaired torn tail in {} at offset {valid_end}, truncated {truncated} bytes",
            self.dir.join(FILE).display()
        );
    }

    /// Refuse a purge, tape restore or key rotation while the ledger may end in a partial
    /// frame. Callers check this before recording any WAL or index side effects.
    pub(crate) fn ensure_tape_purges_ready(&self) -> Result<()> {
        if self
            .tape_purges
            .as_ref()
            .is_some_and(|log| log.needs_repair || log.pending_cut.is_some())
        {
            return Err(DbError::Storage(
                "tape purge ledger needs repair; reopen the database for writing".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn tape_span_delete_backfill_marker_path(&self) -> std::path::PathBuf {
        self.dir.join("tape_purges.span_delete_backfilled")
    }

    pub(crate) fn note_tape_user_purge(&mut self, user: &str, lsn: u64) -> bool {
        self.tape_purges.as_mut().is_some_and(|log| log.targets(user_purge_kind(user)).note(hash(user.as_bytes()), lsn))
    }

    pub(crate) fn note_tape_column_delete(&mut self, user: &str, lsn: u64) -> bool {
        self.tape_purges.as_mut().is_some_and(|log| log.users.note(hash(user.as_bytes()), lsn))
    }

    pub(crate) fn note_tape_trace_purge(&mut self, trace: TraceId, lsn: u64) -> bool {
        self.tape_purges.as_mut().is_some_and(|log| log.traces.note(hash(&trace.0), lsn))
    }

    #[cfg(test)]
    pub(crate) fn has_tape_trace_purge(&self, trace: TraceId) -> bool {
        self.tape_purges
            .as_ref()
            .is_some_and(|log| log.traces.cutoffs.contains_key(&hash(&trace.0)))
    }

    fn write_tape_record(
        &self,
        key_ring: Option<&KeyRing>,
        out: &mut impl Write,
        kind: u8,
        digest: &[u8; 32],
        lsn: u64,
    ) -> Result<()> {
        let mut plain = [0; RECORD_LEN];
        plain[0] = kind;
        plain[1..33].copy_from_slice(digest);
        plain[33..].copy_from_slice(&lsn.to_le_bytes());
        let encrypted;
        let body = if let Some(kr) = key_ring {
            encrypted = kr.encrypt(AAD, &plain)?;
            encrypted.as_slice()
        } else if self.require_encryption {
            return Err(DbError::PermissionDenied("missing tape purge ledger encryption key".into()));
        } else {
            plain.as_slice()
        };
        out.write_all(&(body.len() as u32).to_le_bytes())?;
        out.write_all(&crc32c(body).to_le_bytes())?;
        out.write_all(body)?;
        Ok(())
    }

    /// Write and sync a full snapshot of `log` sealed under `key_ring` next to the ledger.
    fn stage_tape_purges(
        &self,
        log: &TapePurges,
        key_ring: Option<&KeyRing>,
    ) -> Result<StagedTapePurges> {
        let tmp = self.dir.join(format!("{FILE}.tmp"));
        let file = File::create(&tmp)?;
        // From here on, any error drops `staged` and removes the partial file.
        let staged = StagedTapePurges { tmp };
        let mut out = BufWriter::new(file);
        out.write_all(MAGIC)?;
        for (kind, targets) in [(USER, &log.users), (INTEGER_USER, &log.integer_users), (TRACE, &log.traces)] {
            for (digest, &lsn) in &targets.cutoffs {
                self.write_tape_record(key_ring, &mut out, kind, digest, lsn)?;
            }
        }
        out.flush()?;
        out.get_ref().sync_all()?;
        Ok(staged)
    }

    /// Key rotation seals the ledger under the proposed key before any live key handle
    /// changes, so this expensive and fallible write cannot fail after activation. Pass
    /// an isolated ring: clones of the active ring share its keys. Returns `None` when there
    /// is no ledger or it holds only the key-independent magic header.
    pub(crate) fn stage_tape_rotation(&self, ring: &KeyRing) -> Result<Option<StagedTapePurges>> {
        self.ensure_tape_purges_ready()?;
        let Some(log) = &self.tape_purges else {
            return Ok(None);
        };
        if log.users.cutoffs.is_empty()
            && log.integer_users.cutoffs.is_empty()
            && log.traces.cutoffs.is_empty()
        {
            return Ok(None);
        }
        self.stage_tape_purges(log, Some(ring)).map(Some)
    }

    /// Replace the ledger with a staged snapshot. If the rename or directory sync fails,
    /// the file may be old or new, so later appends are refused until a writable reopen.
    pub(super) fn publish_tape_purges(&mut self, staged: StagedTapePurges) -> Result<()> {
        if let Some(log) = &mut self.tape_purges {
            log.needs_repair = true;
            fs::rename(&staged.tmp, self.dir.join(FILE))?;
            crate::storage::kernel_io::sync_dir(&self.dir)?;
            log.needs_repair = false;
        }
        Ok(())
    }

    /// Atomic snapshots are reserved for migration, missing WAL replay records and key rotation.
    pub(crate) fn persist_tape_purges(&mut self) -> Result<()> {
        // A snapshot would silently cut a damaged frame nobody has checked against the WAL.
        if self.has_pending_tape_cut() {
            return self.ensure_tape_purges_ready();
        }
        if let Some(log) = &self.tape_purges {
            let staged = self.stage_tape_purges(log, self.key_ring.as_ref())?;
            self.publish_tape_purges(staged)?;
        }
        Ok(())
    }

    /// One bounded append per live purge, before touching mounted rows. Never recreate
    /// a missing ledger here: that would discard all prior erasures on the next open.
    fn append_tape_purge(&mut self, kind: u8, id: &[u8], lsn: u64) -> Result<()> {
        if self.tape_purges.is_none() {
            return Ok(());
        }
        // A local storage fault, not a property of the purge: a replicated apply that
        // reaches here fails with `DbError::Storage` and halts rather than appending
        // behind a partial frame.
        self.ensure_tape_purges_ready()?;
        let digest = hash(id);
        let mut frame = Vec::with_capacity(FRAME_OVERHEAD + RECORD_LEN);
        self.write_tape_record(self.key_ring.as_ref(), &mut frame, kind, &digest, lsn)?;
        let mut file = OpenOptions::new().append(true).open(self.dir.join(FILE))?;
        if let Some(log) = &mut self.tape_purges {
            log.append_frame(&mut file, &frame)?;
            log.targets(kind).note(digest, lsn);
        }
        Ok(())
    }

    pub(crate) fn record_tape_user_purge(&mut self, user: &str, lsn: u64) -> Result<()> {
        self.append_tape_purge(user_purge_kind(user), user.as_bytes(), lsn)
    }

    pub(crate) fn record_tape_column_delete(&mut self, user: &str, lsn: u64) -> Result<()> {
        self.append_tape_purge(USER, user.as_bytes(), lsn)
    }

    pub(crate) fn record_tape_trace_purge(&mut self, trace: TraceId, lsn: u64) -> Result<()> {
        self.append_tape_purge(TRACE, &trace.0, lsn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_append_and_rollback_stop_later_purges() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("tape_rollback_{}", TraceId::new_random().to_hex()));
        let mut store = ColumnarStore::open(&dir)?;
        assert!(store.init_tape_purges());
        store.persist_tape_purges()?;
        store.ensure_tape_purges_ready()?;
        let path = dir.join(FILE);
        // A read-only descriptor fails both write_all and set_len, even as root. A fresh
        // writable descriptor would succeed, so only the latch can stop the next append.
        let mut file = File::open(&path)?;
        let log = store.tape_purges.as_mut().expect("initialized ledger");
        assert!(log.append_frame(&mut file, &[1]).is_err());
        assert!(store.ensure_tape_purges_ready().is_err());
        assert!(store.record_tape_user_purge("alice", 1).is_err());
        assert!(store.record_tape_column_delete("alice", 2).is_err());
        assert!(store.record_tape_trace_purge(TraceId::new_random(), 3).is_err());
        let ring = KeyRing::new(1, [0x31; 32]);
        assert!(store.stage_tape_rotation(&ring).is_err());
        assert_eq!(fs::read(&path)?, MAGIC.to_vec());
        assert!(!dir.join(format!("{FILE}.tmp")).exists());
        drop(file);
        drop(store);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn dropped_rotation_snapshot_leaves_the_ledger_unchanged() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("tape_stage_{}", TraceId::new_random().to_hex()));
        let mut store = ColumnarStore::open(&dir)?;
        assert!(store.init_tape_purges());
        store.persist_tape_purges()?;
        let ring = KeyRing::new(1, [0x32; 32]);
        // Only the magic header: nothing depends on the key, so nothing is staged.
        assert!(store.stage_tape_rotation(&ring)?.is_none());
        store.record_tape_user_purge("alice", 7)?;
        let path = dir.join(FILE);
        let before = fs::read(&path)?;
        let tmp = dir.join(format!("{FILE}.tmp"));
        let staged = store.stage_tape_rotation(&ring)?.expect("non-empty ledger is staged");
        assert!(tmp.exists());
        drop(staged);
        assert!(!tmp.exists());
        assert_eq!(fs::read(&path)?, before);
        // Publishing the staged copy replaces the plaintext record with a sealed one.
        let staged = store.stage_tape_rotation(&ring)?.expect("non-empty ledger is staged");
        store.publish_tape_purges(staged)?;
        assert!(!tmp.exists());
        let sealed = fs::read(&path)?;
        assert!(sealed.starts_with(MAGIC));
        assert!(is_aead_envelope(&sealed[MAGIC.len() + FRAME_OVERHEAD..]));
        store.ensure_tape_purges_ready()?;
        drop(store);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    // The key ring's cipher suite can change without a re-seal, so one ledger can hold sealed
    // frames of two lengths. A torn append sealed under the current suite becomes a pending cut
    // like any other torn append. A torn frame of any other in-range length is still refused.
    #[test]
    fn torn_frame_sealed_under_a_changed_cipher_suite_is_a_pending_cut() -> Result<()> {
        use crate::crypto::aead::CipherSuite;

        let name = format!("tape_suite_{}", TraceId::new_random().to_hex());
        let dir = std::env::temp_dir().join(name);
        fs::create_dir_all(&dir)?;
        let ring = KeyRing::new(1, [0x34; 32]);
        let frame = |kind: u8, id: &[u8], lsn: u64| -> Result<Vec<u8>> {
            let mut plain = [0; RECORD_LEN];
            plain[0] = kind;
            plain[1..33].copy_from_slice(&hash(id));
            plain[33..].copy_from_slice(&lsn.to_le_bytes());
            let body = ring.encrypt(AAD, &plain)?;
            let mut out = (body.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(&crc32c(&body).to_le_bytes());
            out.extend_from_slice(&body);
            Ok(out)
        };
        let mut intact = MAGIC.to_vec();
        intact.extend(frame(USER, b"alice", 1)?);
        ring.set_cipher_suite(CipherSuite::XChaCha20Poly1305)?;
        let torn = frame(TRACE, &[7; 16], 2)?;
        let first_body = intact.len() - MAGIC.len() - FRAME_OVERHEAD;
        let torn_body = torn.len() - FRAME_OVERHEAD;
        assert_ne!(first_body, torn_body, "the two suites seal a record to different lengths");
        let path = dir.join(FILE);
        let mut ledger = intact.clone();
        ledger.extend_from_slice(&torn[..torn.len() / 2]);

        // A read-only open refuses the torn tail and leaves the file unchanged.
        fs::write(&path, &ledger)?;
        assert!(TapePurges::load(&dir, Some(&ring), false).is_err());
        assert_eq!(fs::read(&path)?, ledger);

        // A torn frame whose length matches neither sealed length is damage, even when writable.
        let mut raised = ledger.clone();
        let at = intact.len();
        let other = torn_body + 256;
        assert_ne!(other, first_body);
        raised[at..at + 4].copy_from_slice(&(other as u32).to_le_bytes());
        fs::write(&path, &raised)?;
        assert!(TapePurges::load(&dir, Some(&ring), true).is_err());
        assert_eq!(fs::read(&path)?, raised);

        // A writable load keeps the record before the torn append and leaves the cut pending:
        // the file is unchanged until the engine open finds the record in retained WAL.
        fs::write(&path, &ledger)?;
        let log = TapePurges::load(&dir, Some(&ring), true)?.expect("the ledger exists");
        let cut = log.pending_cut.as_ref().expect("the torn append is a pending cut");
        assert_eq!(cut.valid_end, intact.len());
        assert_eq!(cut.file_len, ledger.len());
        assert!(cut.torn_prefix.is_none(), "a sealed frame keeps no comparable bytes");
        assert_eq!(log.users.cutoffs.get(&hash(b"alice")), Some(&1));
        assert_eq!(fs::read(&path)?, ledger);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    fn plain_frame(kind: u8, id: &[u8], lsn: u64) -> Vec<u8> {
        let mut plain = [0; RECORD_LEN];
        plain[0] = kind;
        plain[1..33].copy_from_slice(&hash(id));
        plain[33..].copy_from_slice(&lsn.to_le_bytes());
        let mut out = (plain.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&crc32c(&plain).to_le_bytes());
        out.extend_from_slice(&plain);
        out
    }

    // A plaintext frame torn after its header and part of its body keeps those bytes and zeros up
    // to its own length. Only a target whose kind and digest start with the surviving bytes, and
    // that the loaded ledger lacks, covers it. A pending cut refuses appends and snapshots.
    #[test]
    fn torn_plaintext_body_is_matched_against_its_surviving_prefix() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("tape_torn_body_{}", TraceId::new_random().to_hex()));
        fs::create_dir_all(&dir)?;
        let path = dir.join(FILE);
        let mut intact = MAGIC.to_vec();
        intact.extend(plain_frame(USER, b"alice", 1));
        let torn_frame = plain_frame(USER, b"bob", 2);
        let mut ledger = intact.clone();
        ledger.extend_from_slice(&torn_frame[..FRAME_OVERHEAD + 10]);
        ledger.resize(intact.len() + torn_frame.len(), 0);
        fs::write(&path, &ledger)?;

        // Read-only: refused, file unchanged.
        assert!(TapePurges::load(&dir, None, false).is_err());
        assert_eq!(fs::read(&path)?, ledger);

        let log = TapePurges::load(&dir, None, true)?.expect("the ledger exists");
        let cut = log.pending_cut.as_ref().expect("a torn body is a pending cut");
        assert_eq!(cut.valid_end, intact.len());
        let prefix = cut.torn_prefix.as_ref().expect("a plaintext torn body keeps its prefix");
        assert!(!prefix.is_empty() && prefix.len() <= 10);
        assert!(log.cut_covered_by(USER, &hash(b"bob"), 2));
        // Another digest, another kind, or a target the ledger already holds does not cover it.
        assert!(!log.cut_covered_by(USER, &hash(b"carol"), 2));
        assert!(!log.cut_covered_by(TRACE, &hash(b"bob"), 2));
        assert!(!log.cut_covered_by(USER, &hash(b"alice"), 1));
        assert_eq!(fs::read(&path)?, ledger);

        // A flipped byte instead of a zero run is media damage, even when writable.
        let mut flipped = intact.clone();
        flipped.extend_from_slice(&torn_frame);
        let last = flipped.len() - 1;
        flipped[last] ^= 0x55;
        fs::write(&path, &flipped)?;
        assert!(TapePurges::load(&dir, None, true).is_err());
        assert_eq!(fs::read(&path)?, flipped);

        // An all-zero tail longer than one frame is refused; one frame of zeros is a pending cut
        // with no prefix to compare.
        let mut long_zero = intact.clone();
        long_zero.resize(intact.len() + FRAME_OVERHEAD + RECORD_LEN + 1, 0);
        fs::write(&path, &long_zero)?;
        assert!(TapePurges::load(&dir, None, true).is_err());
        let mut zero_frame = intact.clone();
        zero_frame.resize(intact.len() + FRAME_OVERHEAD + RECORD_LEN, 0);
        fs::write(&path, &zero_frame)?;
        let log = TapePurges::load(&dir, None, true)?.expect("the ledger exists");
        assert!(log.pending_cut.as_ref().is_some_and(|cut| cut.torn_prefix.is_none()));
        assert_eq!(fs::read(&path)?, zero_frame);
        fs::remove_dir_all(&dir)?;

        // Through the store: appends and snapshots refuse while the cut is pending, and a
        // committed cut is dropped by the next snapshot.
        fs::create_dir_all(&dir)?;
        fs::write(&path, &ledger)?;
        let mut store = ColumnarStore::open(&dir)?;
        assert_eq!(store.pending_tape_cut_offset(), Some(intact.len()));
        assert!(store.tape_cut_covered_by_column_delete("bob", 2));
        assert!(!store.tape_cut_covered_by_column_delete("carol", 2));
        assert!(store.ensure_tape_purges_ready().is_err());
        assert!(store.record_tape_user_purge("carol", 3).is_err());
        assert!(store.persist_tape_purges().is_err());
        assert_eq!(fs::read(&path)?, ledger);
        assert_eq!(store.commit_tape_cut(), Some((intact.len(), ledger.len() - intact.len())));
        assert!(!store.has_pending_tape_cut());
        assert_eq!(store.commit_tape_cut(), None);
        store.persist_tape_purges()?;
        assert_eq!(fs::read(&path)?, intact);
        store.ensure_tape_purges_ready()?;
        drop(store);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
