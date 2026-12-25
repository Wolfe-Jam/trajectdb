//! Shared by local execution, recovery and follower WAL application. Capture
//! roots before dropping rows; re-mark from current rows under the vacuum gate.
use super::*;
use crate::storage::merkle_dag::MerkleRoots;

// Reserve one bit of the existing per-batch writer counter for the short
// publication drain. Never block a writer that already holds a read handle.
const DRAINING: usize = 1 << (usize::BITS - 1);

#[cfg(test)]
mod reclaim_lock_audit {
    use std::cell::Cell;

    #[derive(Clone, Copy, Debug, Default)]
    pub(super) struct ReclaimLockAudit {
        pub scans_under_lock: usize,
        pub scans_off_lock: usize,
        pub mid_lock_us: u64,
        pub publish_lock_us: u64,
    }

    thread_local! {
        static TRACE_ACTIVE: Cell<bool> = const { Cell::new(false) };
        static WRITE_LOCK_HELD: Cell<bool> = const { Cell::new(false) };
        static CUR_UNDER_LOCK: Cell<usize> = const { Cell::new(0) };
        static CUR_OFF_LOCK: Cell<usize> = const { Cell::new(0) };
        static LAST_AUDIT: Cell<ReclaimLockAudit> = Cell::new(ReclaimLockAudit::default());
    }

    pub(super) struct TraceScope {
        mid_lock_us: u64,
        publish_lock_us: u64,
    }

    impl TraceScope {
        pub(super) fn enter() -> Self {
            TRACE_ACTIVE.set(true);
            WRITE_LOCK_HELD.set(false);
            CUR_UNDER_LOCK.set(0);
            CUR_OFF_LOCK.set(0);
            Self {
                mid_lock_us: 0,
                publish_lock_us: 0,
            }
        }

        pub(super) fn set_mid_lock_us(&mut self, us: u64) {
            self.mid_lock_us = us;
        }

        pub(super) fn set_publish_lock_us(&mut self, us: u64) {
            self.publish_lock_us = us;
        }
    }

    impl Drop for TraceScope {
        fn drop(&mut self) {
            LAST_AUDIT.set(ReclaimLockAudit {
                scans_under_lock: CUR_UNDER_LOCK.get(),
                scans_off_lock: CUR_OFF_LOCK.get(),
                mid_lock_us: self.mid_lock_us,
                publish_lock_us: self.publish_lock_us,
            });
            TRACE_ACTIVE.set(false);
            WRITE_LOCK_HELD.set(false);
        }
    }

    pub(super) struct LockHoldGuard;

    impl LockHoldGuard {
        pub(super) fn enter() -> Self {
            WRITE_LOCK_HELD.set(true);
            Self
        }
    }

    impl Drop for LockHoldGuard {
        fn drop(&mut self) {
            WRITE_LOCK_HELD.set(false);
        }
    }

    pub(super) fn record_scan() {
        if TRACE_ACTIVE.get() {
            if WRITE_LOCK_HELD.get() {
                CUR_UNDER_LOCK.set(CUR_UNDER_LOCK.get() + 1);
            } else {
                CUR_OFF_LOCK.set(CUR_OFF_LOCK.get() + 1);
            }
        }
    }

    pub(super) fn last_audit() -> ReclaimLockAudit {
        LAST_AUDIT.get()
    }
}

#[cfg(test)]
mod exclusive_trace_scan_audit {
    use std::cell::Cell;

    thread_local! {
        static COMPUTES: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn reset() {
        COMPUTES.set(0);
    }

    pub(super) fn record_compute() {
        COMPUTES.set(COMPUTES.get() + 1);
    }

    pub(super) fn count() -> usize {
        COMPUTES.get()
    }
}

#[inline]
fn record_reclaim_scan() {
    #[cfg(test)]
    reclaim_lock_audit::record_scan();
}

struct WriterDrain<'a>(&'a AtomicUsize);

impl Drop for WriterDrain<'_> {
    fn drop(&mut self) {
        self.0.fetch_and(!DRAINING, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
pub(super) enum MerklePurgeTarget<'a> {
    User(&'a str),
    Trace(TraceId),
}

#[derive(Clone, Copy)]
pub(super) struct MerkleReplayPositions<'a> {
    pub(super) media_puts: &'a HashMap<String, u64>,
    pub(super) eval_latest: &'a HashMap<String, u64>,
    pub(super) cursor: u64,
}

#[derive(Clone, Copy)]
pub(super) struct MerkleExtraLinks<'a> {
    pub(super) exclusive_traces: Option<&'a HashSet<TraceId>>,
    pub(super) erased_spans: &'a HashSet<(TraceId, SpanId)>,
    pub(super) planned_media_keys: Option<&'a HashSet<String>>,
}

/// Extract composite `10:` (`MediaAsset`) and `20:` (`MediaTrack`) keys from a planned or
/// WAL-logged tombstone list so payload purging and media ACL revocation erase the exact same
/// rows that Eval LSM tombstones across live, replay, stateless-redrive, and follower paths.
pub(super) fn collect_planned_media_keys(tombstones: &[(String, u64)]) -> HashSet<String> {
    tombstones
        .iter()
        .filter(|(k, _)| k.starts_with("10:") || k.starts_with("20:"))
        .map(|(k, _)| k.clone())
        .collect()
}

/// Plan composite `4:<lsm_key>` checkpoint tombstones matching `target` (including remote-only
/// stateless spans passed via `extra_links`). Called before logging the durable `V3\0` GDPR
/// WAL record so crash replay and followers erase the exact same checkpoints as the live leader.
pub(super) fn plan_checkpoint_tombstones(
    lsm: &EvalLsmStore,
    target: MerklePurgeTarget<'_>,
    ver: u64,
    key_filter: PurgeKeyFilter<'_>,
    include_trace_linked: bool,
    extra_links: Option<MerkleExtraLinks<'_>>,
) -> Result<Vec<(String, u64)>> {
    let erased_spans: Option<&HashSet<(TraceId, SpanId)>> = extra_links.map(|e| e.erased_spans);
    let has_trace = matches!(target, MerklePurgeTarget::Trace(_));
    let has_spans = erased_spans.is_some_and(|s| !s.is_empty());
    if !has_trace && !has_spans {
        return Ok(Vec::new());
    }
    let erase_future_checkpoints =
        include_trace_linked && matches!(key_filter, PurgeKeyFilter::All);
    let mut out = Vec::new();
    for cp in lsm.all_checkpoints()? {
        let cp_ck = format!("4:{}", cp.lsm_key());
        if key_filter.is_checkpoint_protected(lsm, &cp_ck) {
            continue;
        }
        let version_eligible = if erase_future_checkpoints {
            true
        } else {
            cp.created_ns <= ver
        };
        let matched = matches!(target, MerklePurgeTarget::Trace(t) if t == cp.trace_id)
            || erased_spans.is_some_and(|s| s.contains(&(cp.trace_id, cp.span_id)));
        if version_eligible && matched {
            out.push((cp_ck, ver.max(cp.created_ns.saturating_add(1))));
        }
    }
    Ok(out)
}

pub(super) fn queue_extended_blobs_for_keys(
    lsm: &EvalLsmStore,
    merkle: &mut MerkleDagStore,
    keys: &[(String, u64)],
    recovery: Option<(&HashMap<String, u64>, u64)>,
) -> Result<()> {
    let mut roots = MerkleRoots::default();
    for (key, _) in keys {
        if recovery.is_some_and(|(eval_writes, cursor)| {
            eval_writes.get(key).is_some_and(|&lsn| lsn > cursor)
        }) {
            continue;
        }
        if let Some(raw_key) = key.strip_prefix("8:") {
            if let Some(frame) = lsm.get_sensor_frame(raw_key)? {
                roots.chunks.extend(frame.modal_blob_refs.values().copied());
            }
        } else if let Some(raw_key) = key.strip_prefix("4:")
            && let Some(cp) = lsm.get_checkpoint(raw_key)?
        {
            mark_checkpoint(&mut roots, &cp);
        }
    }
    if !roots.chunks.is_empty() || !roots.heads.is_empty() {
        merkle.queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())?;
    }
    Ok(())
}

/// Capture and queue Merkle roots (plus media ACL revocations) for any live rows in
/// `SensorFrame`, `Checkpoint`, `MediaAsset`, or `MediaTrack` that are about to be deleted by
/// keyed snapshot import tombstones. Must run before `EvalLsmStore::apply_snapshot_keys` deletes
/// those rows so erased modal, checkpoint, and media blobs become unreadable immediately and are
/// physically reclaimed on `VACUUM`.
pub(super) fn queue_snapshot_delete_blobs<'a>(
    lsm: &EvalLsmStore,
    merkle: &mut MerkleDagStore,
    acl: &MediaAclStore,
    deleted: impl Iterator<Item = (LsmNamespace, &'a str)>,
) -> Result<()> {
    let mut roots = MerkleRoots::default();
    let mut deleted_asset_keys: HashSet<String> = HashSet::new();
    let mut removed_assets: Vec<MediaAsset> = Vec::new();
    let mut removed_tracks: Vec<MediaTrack> = Vec::new();
    for (ns, key) in deleted {
        match ns {
            LsmNamespace::SensorFrame => {
                if let Some(frame) = lsm.get_sensor_frame(key)? {
                    roots.chunks.extend(frame.modal_blob_refs.values().copied());
                }
            }
            LsmNamespace::Checkpoint => {
                if let Some(cp) = lsm.get_checkpoint(key)? {
                    mark_checkpoint(&mut roots, &cp);
                }
            }
            LsmNamespace::MediaAsset => {
                if let Some(asset) = lsm.get_media_asset(key)? {
                    roots.chunks.insert(asset.blob_hash);
                    deleted_asset_keys.insert(key.to_owned());
                    removed_assets.push(asset);
                }
            }
            LsmNamespace::MediaTrack => {
                if let Some(track) = lsm.get_media_track(key)? {
                    mark_track(&mut roots, &track);
                    removed_tracks.push(track);
                }
            }
            _ => {}
        }
    }
    if !roots.chunks.is_empty() || !roots.heads.is_empty() {
        merkle.queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())?;
    }
    if !removed_assets.is_empty() || !removed_tracks.is_empty() {
        let mut kept = HashSet::new();
        if !removed_assets.is_empty() {
            for asset in lsm.all_media_assets()? {
                if !deleted_asset_keys.contains(&asset.lsm_key()) {
                    kept.insert(asset.blob_hash);
                }
            }
        }
        let asset_refs: Vec<(&MediaAsset, u64)> =
            removed_assets.iter().map(|a| (a, a.timestamp_ns)).collect();
        let track_refs: Vec<&MediaTrack> = removed_tracks.iter().collect();
        acl.revoke_assets(&asset_refs, &kept, &track_refs)?;
    }
    Ok(())
}

fn attribute_manifests(span: &Span) -> impl Iterator<Item = Result<Hash256>> + '_ {
    span.attributes.values().filter_map(|value| {
        let s = value.as_str()?;
        s.strip_prefix(ATTR_CDC_STR_PREFIX)
            .or_else(|| s.strip_prefix(ATTR_CDC_JSON_PREFIX))
            .map(|hex| {
                // This also runs on the pending-references ingest path. Decode
                // canonical markers on the stack, keeping normal errors for bad input.
                let bytes = hex.trim().as_bytes();
                if bytes.len() != 64 {
                    return Hash256::from_hex(hex);
                }
                let mut out = [0; 32];
                for (byte, &[a, b]) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
                    let Some(hi) = char::from(a).to_digit(16) else { return Hash256::from_hex(hex) };
                    let Some(lo) = char::from(b).to_digit(16) else { return Hash256::from_hex(hex) };
                    *byte = ((hi << 4) | lo) as u8;
                }
                Ok(Hash256(out))
            })
    })
}

pub(super) fn span_references(sp: &Span) -> impl Iterator<Item = Hash256> + '_ {
    [sp.context_dag_head, sp.output_blob_ref, sp.tool_args_ref, sp.tool_result_ref]
        .into_iter().flatten().chain(attribute_manifests(sp).flatten())
}

fn mark_span(roots: &mut MerkleRoots, span: &Span) -> Result<()> {
    roots.heads.extend(span.context_dag_head);
    roots.chunks.extend(span.output_blob_ref);
    roots.chunks.extend(span.tool_args_ref);
    roots.chunks.extend(span.tool_result_ref);
    for hash in attribute_manifests(span) {
        roots.manifests.insert(hash?);
    }
    Ok(())
}

fn mark_track(roots: &mut MerkleRoots, track: &MediaTrack) {
    roots.chunks.extend(track.last_keyframe_hash);
    for chunk in &track.chunks {
        roots.chunks.insert(chunk.blob_hash);
        roots.chunks.extend(chunk.keyframe_hash);
    }
}

fn mark_checkpoint(roots: &mut MerkleRoots, cp: &crate::model::eval::ReplayCheckpoint) {
    roots.heads.extend(cp.context_dag_head);
    roots.chunks.extend(cp.env_state_ref);
    roots.chunks.extend(cp.scratchpad_ref);
}

fn mark_segments(roots: &mut MerkleRoots, segments: Vec<Arc<ColumnarSegment>>) -> Result<()> {
    record_reclaim_scan();
    for seg in segments {
        seg.for_each_row_group_filtered(|_| true, |batch| {
            for sp in &batch {
                mark_span(roots, sp)?;
            }
            Ok(true)
        })?;
    }
    Ok(())
}

fn mark_eval_roots_from_snapshot(
    snap: &crate::storage::eval_lsm::EvalLsmLinkedSnapshot,
    roots: &mut MerkleRoots,
) -> Result<()> {
    record_reclaim_scan();
    for asset in snap.all_media_assets()? {
        roots.chunks.insert(asset.blob_hash);
    }
    for track in snap.all_media_tracks()? {
        mark_track(roots, &track);
    }
    for cp in snap.all_checkpoints()? {
        mark_checkpoint(roots, &cp);
    }
    for frame in snap.all_sensor_frames()? {
        roots.chunks.extend(frame.modal_blob_refs.into_values());
    }
    Ok(())
}

fn mark_wal_entries(roots: &mut MerkleRoots, entries: &[WalEntry]) -> Result<()> {
    record_reclaim_scan();
    for entry in entries {
        match entry.record_type {
            WalRecordType::Span => {
                if let Ok(sp) = Span::decode_bin(&entry.payload) {
                    mark_span(roots, &sp)?;
                }
            }
            WalRecordType::Checkpoint => {
                if let Ok(cp) = crate::model::eval::ReplayCheckpoint::decode_bin(&entry.payload) {
                    mark_checkpoint(roots, &cp);
                }
            }
            WalRecordType::SensorFrame => {
                if let Ok(frame) = SensorFrame::decode_bin(&entry.payload) {
                    roots.chunks.extend(frame.modal_blob_refs.into_values());
                }
            }
            WalRecordType::MediaAsset => {
                if let Ok(asset) = MediaAsset::decode_bin(&entry.payload) {
                    roots.chunks.insert(asset.blob_hash);
                }
            }
            WalRecordType::MediaTrack => {
                if let Ok(track) = MediaTrack::decode_bin(&entry.payload) {
                    mark_track(roots, &track);
                }
            }
            WalRecordType::MediaChunk => {
                if let Some((_, chunk)) = decode_media_chunk_wal(&entry.payload) {
                    roots.chunks.insert(chunk.blob_hash);
                    roots.chunks.extend(chunk.keyframe_hash);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn mark_snapshot_dir_roots(
    dir: &Path,
    key_ring: Option<&KeyRing>,
    roots: &mut MerkleRoots,
) -> Result<()> {
    record_reclaim_scan();
    let seg_dir = dir.join("segments");
    if seg_dir.is_dir() {
        let entries = match fs::read_dir(&seg_dir) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut segs = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("tseg") {
                continue;
            }
            match ColumnarSegment::open_with_keyring(&path, key_ring.cloned()) {
                Ok(seg) => segs.push(Arc::new(seg)),
                Err(DbError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        mark_segments(roots, segs)?;
    }
    let eval_dir = dir.join("eval_lsm");
    if eval_dir.join("LSM_MANIFEST").is_file() {
        match EvalLsmStore::open_with_keyring(&eval_dir, 64 * 1024 * 1024, key_ring.cloned()) {
            Ok(lsm) => {
                let snap = lsm.snapshot_linked_text_reader();
                mark_eval_roots_from_snapshot(&snap, roots)?;
            }
            Err(DbError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if dir.join("wal").is_dir() || dir.join("wal_archive").is_dir() {
        let wal_snap = crate::storage::wal::snapshot_wal_segments(dir)?;
        crate::storage::wal::visit_wal_segment_snapshot(dir, &wal_snap, key_ring, |entries| {
            mark_wal_entries(roots, &entries)
        })?;
    }
    Ok(())
}

impl DbInner {
    // A tape may be offline for the entire lifetime of a purge. Persist the
    // expanded closure before unlinking its segment, including retention offloads.
    pub(super) fn stage_tape_offload(
        &self, sid: u64, digest: Hash256, tape_path: &str, now: u64,
    ) -> Result<SegmentTierRecord> {
        let seg = self.columnar.segments.iter().find(|s| s.zonemap.segment_id == sid)
            .ok_or_else(|| DbError::NotFound(format!("missing tape segment {sid}")))?;
        let mut roots = MerkleRoots::default();
        mark_segments(&mut roots, vec![Arc::clone(seg)])?;
        self.merkle.save_tape_roots(sid, digest, roots)?;
        Ok(SegmentTierRecord {
            segment_id: sid,
            file_name: seg.path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            tier: StorageTier::ArchiveTape,
            min_start_ns: seg.zonemap.min_start_ns,
            max_start_ns: seg.zonemap.max_start_ns,
            size_bytes: seg.file_size_bytes,
            row_count: seg.zonemap.row_count,
            cold_key: self.tier_manager.records.get(&sid).and_then(|r| r.cold_key.clone()),
            tape_path: Some(tape_path.to_owned()),
            updated_ns: now,
        })
    }

    // Inventories alone are inert. Only publish records once every segment
    // has been decoded and pinned successfully.
    pub(super) fn install_tape_offloads(&mut self, staged: Vec<(SegmentTierRecord, Hash256)>) {
        if !staged.is_empty() {
            self.merkle.invalidate_visibility();
        }
        for (record, hash) in staged {
            self.tier_manager.tape_hashes.insert(record.segment_id, hash);
            self.tier_manager.records.insert(record.segment_id, record);
        }
    }

    fn mark_tapes(&self, roots: &mut MerkleRoots) -> Result<bool> {
        let mut offloaded: HashSet<_> = self.tier_manager.records.values()
            .filter(|r| r.tier == StorageTier::ArchiveTape).map(|r| r.segment_id).collect();
        if offloaded.is_empty() {
            return Ok(true);
        }
        for seg in &self.columnar.segments {
            offloaded.remove(&seg.zonemap.segment_id);
        }
        let mut complete = true;
        for sid in offloaded {
            // The offload digest identifies the segment its inventory must describe.
            complete &= match self.tier_manager.tape_hashes.get(&sid) {
                Some(digest) => self.merkle.mark_tape_roots(sid, digest, roots)?,
                None => false,
            };
        }
        Ok(complete)
    }

    pub(super) fn reference_checkpoint(&mut self, cp: &crate::model::eval::ReplayCheckpoint) {
        for hash in [cp.context_dag_head, cp.env_state_ref, cp.scratchpad_ref].into_iter().flatten() {
            self.merkle.reference_payload(&hash);
        }
    }

    pub(super) fn reference_track(&mut self, track: &MediaTrack) {
        if let Some(hash) = track.last_keyframe_hash {
            self.merkle.reference_payload(&hash);
        }
        for chunk in &track.chunks {
            self.merkle.reference_payload(&chunk.blob_hash);
            if let Some(hash) = chunk.keyframe_hash {
                self.merkle.reference_payload(&hash);
            }
        }
    }

    pub(super) fn reference_span(&mut self, sp: &Span) {
        for h in span_references(sp) {
            self.merkle.reference_payload(&h);
        }
    }

    pub(super) fn wal_payload_erased(&self, sp: &Span) -> bool {
        self.merkle.has_erased_payloads()
            && span_references(sp).any(|h| self.merkle.payload_erased(&h))
    }

    fn compaction_root_erased(&self, hashes: &[[u8; 32]]) -> bool {
        self.merkle.has_erased_payloads()
            && hashes.iter().any(|&h| self.merkle.payload_erased(&Hash256(h)))
    }

    // Archived spans can also be requested after a sweep, when the pending
    // journal is gone. Never mask a storage failure for an unpurged span.
    pub(super) fn wal_purged_identity<'a>(
        &'a self, sp: &Span, lsn: u64, batch: &mut Option<std::sync::MutexGuard<'a, WalPurges>>,
    ) -> Result<Option<String>> {
        let p: &mut WalPurges = match batch {
            Some(cache) => cache,
            None => batch.insert(self.wal_purges.lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?),
        };
        // Extend the same index across follower pages. A backwards seek or a
        // gap beyond our cached tail starts a new window (archives can expire).
        if lsn < p.start || lsn > p.through {
            *p = WalPurges { start: lsn, through: lsn, ..WalPurges::default() };
        }
        while p.through < self.wal.last_lsn() {
            let entries = self.wal.read_entries_since(p.through, 5000)?;
            let Some(last) = entries.last() else {
                // read_entries_since omits flush markers from the returned pages.
                p.through = self.wal.last_lsn();
                break;
            };
            if last.lsn <= p.through {
                break;
            }
            p.through = if entries.len() < 5000 { self.wal.last_lsn() } else { last.lsn };
            for entry in entries {
                match entry.record_type {
                    WalRecordType::GdprPurgeUser => {
                        if let Some(purge) = decode_gdpr_wal_payload(&entry.payload)? {
                            if purge.branch_only {
                                return Err(DbError::Corruption(
                                    "branch-only erase marker is invalid on GdprPurgeUser WAL record"
                                        .into(),
                                ));
                            }
                            p.users.insert(purge.target.to_owned(), entry.lsn);
                        }
                    }
                    WalRecordType::GdprPurgeTrace => {
                        if let Some(purge) = decode_gdpr_wal_payload(&entry.payload)?
                            && !purge.branch_only
                        {
                            p.traces.insert(TraceId::parse_lossless(purge.target).0, entry.lsn);
                        }
                    }
                    _ => {}
                }
            }
        }
        if p.users.get(&sp.user_id).is_some_and(|&v| v > lsn)
            || p.traces.get(&sp.trace_id).is_some_and(|&v| v > lsn)
        {
            return Ok(Some(sp.user_id.clone()));
        }
        // An identity-only WAL stub omits attributes. Carry the canonical
        // decimal ID so a lagging follower can still match the later purge.
        if let crate::model::span::SpanIdentity::Integer(id) =
            crate::storage::columnar_seg::purge_identity(sp)
        {
            let user = id.to_string();
            if p.users.get(&user).is_some_and(|&v| v > lsn) {
                return Ok(Some(user));
            }
        }
        Ok(None)
    }
}

pub(super) fn visibility_changed() -> DbError {
    DbError::ResourceExhausted("payload visibility changed during scan; retry".into())
}

#[derive(Default)]
pub(super) struct WalPurges {
    start: u64,
    through: u64,
    users: HashMap<String, u64>,
    traces: HashMap<TraceId, u64>,
}

#[derive(Default)]
struct PayloadPurge {
    roots: MerkleRoots,
    traces: HashSet<TraceId>,
    deleted_heads: HashMap<TraceId, HashSet<Hash256>>,
    shared_heads: HashMap<TraceId, HashSet<Hash256>>,
    spans: HashSet<(TraceId, SpanId)>,
}

struct LazyExclusiveTraces<'a> {
    target: MerklePurgeTarget<'a>,
    spans: Option<(&'a ColumnarStore, &'a [Arc<Span>])>,
    precomputed: Option<&'a HashSet<TraceId>>,
    computed: Option<HashSet<TraceId>>,
}

impl<'a> LazyExclusiveTraces<'a> {
    fn new(
        target: MerklePurgeTarget<'a>,
        spans: Option<(&'a ColumnarStore, &'a [Arc<Span>])>,
        precomputed: Option<&'a HashSet<TraceId>>,
    ) -> Self {
        Self {
            target,
            spans,
            precomputed,
            computed: None,
        }
    }

    fn contains(
        &mut self,
        trace_id: &TraceId,
        candidate_traces: &HashSet<TraceId>,
    ) -> Result<bool> {
        if trace_id.is_zero() || !candidate_traces.contains(trace_id) {
            return Ok(false);
        }
        if let Some(traces) = self.precomputed {
            return Ok(traces.contains(trace_id));
        }
        if let Some(traces) = self.computed.as_ref() {
            return Ok(traces.contains(trace_id));
        }
        #[cfg(test)]
        exclusive_trace_scan_audit::record_compute();
        let computed = match self.target {
            MerklePurgeTarget::Trace(_) => candidate_traces.clone(),
            MerklePurgeTarget::User(uid) => {
                let mut shared = HashSet::new();
                if let Some((columnar, memtable)) = self.spans {
                    let target = SpanUserMatch::purge(uid);
                    for sp in memtable {
                        if candidate_traces.contains(&sp.trace_id)
                            && !target.matches(sp)
                            && !span_is_deleted(sp)
                        {
                            shared.insert(sp.trace_id);
                        }
                    }
                    for seg in &columnar.segments {
                        if candidate_traces
                            .iter()
                            .any(|t| seg.zonemap.may_match_trace(t))
                        {
                            for sp in seg.read_all_spans()? {
                                if candidate_traces.contains(&sp.trace_id)
                                    && !target.matches(&sp)
                                    && !span_is_deleted(&sp)
                                {
                                    shared.insert(sp.trace_id);
                                }
                            }
                        }
                    }
                }
                candidate_traces
                    .iter()
                    .copied()
                    .filter(|t| !shared.contains(t))
                    .collect()
            }
        };
        let matched = computed.contains(trace_id);
        self.computed = Some(computed);
        Ok(matched)
    }
}

impl MerklePurgeTarget<'_> {
    fn matches_media(
        self,
        user: &str,
        trace: TraceId,
        include_trace_linked: bool,
        candidate_traces: &HashSet<TraceId>,
        exclusive_traces: &mut LazyExclusiveTraces<'_>,
    ) -> Result<bool> {
        match self {
            Self::User(id) => {
                if !user.is_empty() {
                    Ok(user == id)
                } else if include_trace_linked {
                    exclusive_traces.contains(&trace, candidate_traces)
                } else {
                    Ok(false)
                }
            }
            Self::Trace(id) => Ok(trace == id),
        }
    }

    fn capture(self, columnar: &ColumnarStore, memtable: &[Arc<Span>]) -> Result<PayloadPurge> {
        let mut purge = PayloadPurge::default();
        let user = match self {
            Self::User(id) => Some(SpanUserMatch::purge(id)),
            Self::Trace(id) => {
                purge.traces.insert(id);
                None
            }
        };
        let mut visit = |sp: &Span| -> Result<()> {
            if user.is_some_and(|target| target.matches(sp))
                || matches!(self, Self::Trace(tid) if tid == sp.trace_id)
            {
                purge.traces.insert(sp.trace_id);
                purge.spans.insert((sp.trace_id, sp.span_id));
                mark_span(&mut purge.roots, sp)?;
            }
            Ok(())
        };
        for sp in memtable {
            visit(sp)?;
        }
        for seg in &columnar.segments {
            let rows = match self {
                Self::Trace(id) => seg.read_trace_spans(&id)?,
                Self::User(_) if user.is_some_and(|target| !target.may_match(seg)) => continue,
                Self::User(_) => seg.read_all_spans()?,
            };
            for sp in rows {
                visit(&sp)?;
            }
        }
        Ok(purge)
    }
}

/// Controls which trace/user-linked keyed overlays (`media_assets`, `media_tracks`,
/// `checkpoints`) are protected from Merkle payload purge and `media_acl` revocation.
#[derive(Clone, Copy)]
pub(super) enum PurgeKeyFilter<'a> {
    /// Normal GDPR purge: every matching overlay is purged.
    All,
    /// Install-time snapshot trace reconciliation: protect keys present in `keep_keys` and, on a
    /// shared Multi-Raft database, any local key not exclusively owned by `shard_id`.
    Snapshot {
        keep_keys: &'a HashSet<String>,
        shard_id: Option<u32>,
    },
    /// Crash-recovery WAL replay of a snapshot trace reconciliation record (`floor == 0`):
    /// purge/revoke only assets and tracks explicitly listed in the V3 WAL record.
    OnlyKeys(&'a HashSet<String>),
}

impl PurgeKeyFilter<'_> {
    fn is_overlay_protected(&self, lsm: &EvalLsmStore, composite_key: &str) -> bool {
        match self {
            Self::All => false,
            Self::Snapshot {
                keep_keys,
                shard_id,
            } => {
                keep_keys.contains(composite_key)
                    || shard_id.is_some_and(|sid| {
                        lsm.is_shared_raft_store()
                            && !lsm.is_key_reconcilable_by_shard(sid, composite_key)
                    })
            }
            Self::OnlyKeys(allowed) => !allowed.contains(composite_key),
        }
    }

    fn is_checkpoint_protected(&self, lsm: &EvalLsmStore, composite_key: &str) -> bool {
        match self {
            Self::All => false,
            Self::OnlyKeys(allowed) => !allowed.contains(composite_key),
            Self::Snapshot {
                keep_keys,
                shard_id,
            } => {
                keep_keys.contains(composite_key)
                    || shard_id.is_some_and(|sid| {
                        lsm.is_shared_raft_store()
                            && !lsm.is_key_reconcilable_by_shard(sid, composite_key)
                    })
            }
        }
    }
}

impl MerklePurgeTarget<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn replay(
        self,
        spans: Option<(&ColumnarStore, &[Arc<Span>])>,
        lsm: &mut EvalLsmStore,
        merkle: &mut MerkleDagStore,
        acl: &MediaAclStore,
        ver: u64,
        recovery: Option<MerkleReplayPositions<'_>>,
        key_filter: PurgeKeyFilter<'_>,
        include_trace_linked: bool,
        extra_links: Option<MerkleExtraLinks<'_>>,
    ) -> Result<usize> {
        let mut purge = match spans {
            Some((columnar, memtable)) => self.capture(columnar, memtable)?,
            None => PayloadPurge::default(),
        };
        if let Some(extra) = extra_links {
            if let Some(traces) = extra.exclusive_traces {
                purge.traces.extend(traces.iter().copied());
            }
            purge.spans.extend(extra.erased_spans.iter().copied());
        }
        let planned_media_keys = extra_links.and_then(|e| e.planned_media_keys);
        let mut exclusive_traces = LazyExclusiveTraces::new(
            self,
            spans,
            extra_links.and_then(|e| e.exclusive_traces),
        );
        let assets = lsm.media_assets_for_purge()?;
        let all_tracks = lsm.all_media_tracks()?;
        let mut removed = Vec::new();
        let mut kept = HashSet::new();
        for (a, version) in &assets {
            let asset_ck = format!("10:{}", a.lsm_key());
            let kept_by_filter = key_filter.is_overlay_protected(lsm, &asset_ck);
            let planned_match =
                planned_media_keys.is_some_and(|keys| keys.contains(&asset_ck));
            let written_after = recovery.is_some_and(|r| {
                (!r.media_puts.is_empty()
                    && r.media_puts
                        .get(&MediaAclStore::asset_key(a))
                        .is_some_and(|&lsn| lsn > r.cursor))
                    || r.eval_latest
                        .get(&asset_ck)
                        .is_some_and(|&lsn| lsn > r.cursor)
            });
            let matched = if kept_by_filter || written_after {
                false
            } else if planned_match {
                true
            } else {
                self.matches_media(
                    &a.user_id,
                    a.trace_id,
                    include_trace_linked,
                    &purge.traces,
                    &mut exclusive_traces,
                )?
            };
            if matched {
                purge.roots.chunks.insert(a.blob_hash);
                removed.push((a, ver.max(*version).max(a.timestamp_ns)));
            } else {
                kept.insert(a.blob_hash);
            }
        }
        let mut tracks = Vec::new();
        for t in &all_tracks {
            let track_ck = format!("20:{}", t.lsm_key());
            let kept_by_filter = key_filter.is_overlay_protected(lsm, &track_ck);
            let written_after = recovery.is_some_and(|r| {
                r.eval_latest
                    .get(&track_ck)
                    .is_some_and(|&lsn| lsn > r.cursor)
            });
            if kept_by_filter || written_after {
                continue;
            }
            let planned_match =
                planned_media_keys.is_some_and(|keys| keys.contains(&track_ck));
            if planned_match
                || self.matches_media(
                    &t.user_id,
                    t.trace_id,
                    include_trace_linked,
                    &purge.traces,
                    &mut exclusive_traces,
                )?
            {
                tracks.push(t);
            }
        }
        for track in &tracks {
            mark_track(&mut purge.roots, track);
        }
        if include_trace_linked {
            let frames: Vec<_> = lsm
                .all_sensor_frames()?
                .into_iter()
                .filter(|f| !f.modal_blob_refs.is_empty())
                .collect();
            for frame in &frames {
                let frame_ck = format!("8:{}", frame.lsm_key());
                let kept_by_filter = key_filter.is_overlay_protected(lsm, &frame_ck);
                let written_after = recovery.is_some_and(|r| {
                    r.eval_latest.get(&frame_ck).is_some_and(|&lsn| lsn > r.cursor)
                });
                if kept_by_filter || written_after {
                    continue;
                }
                let matches_frame = match self {
                    Self::Trace(tid) => !tid.is_zero() && frame.trace_id == tid,
                    Self::User(uid) => {
                        if let Some(owner) =
                            frame.attributes.get("user_id").and_then(JsonValue::as_str)
                            && !owner.is_empty()
                        {
                            owner == uid
                        } else {
                            exclusive_traces.contains(&frame.trace_id, &purge.traces)?
                        }
                    }
                };
                if matches_frame {
                    purge
                        .roots
                        .chunks
                        .extend(frame.modal_blob_refs.values().copied());
                }
            }
        }
        let mut checkpoints = Vec::new();
        if !purge.traces.is_empty() || !purge.spans.is_empty() {
            let erase_future_checkpoints =
                include_trace_linked && matches!(key_filter, PurgeKeyFilter::All);
            for cp in lsm.all_checkpoints()? {
                let cp_ck = format!("4:{}", cp.lsm_key());
                if key_filter.is_checkpoint_protected(lsm, &cp_ck) {
                    continue;
                }
                let written_after = recovery.is_some_and(|r| {
                    r.eval_latest.get(&cp_ck).is_some_and(|&lsn| lsn > r.cursor)
                });
                let version_eligible = if erase_future_checkpoints {
                    !written_after
                } else {
                    cp.created_ns <= ver
                };
                if version_eligible
                    && (matches!(self, Self::Trace(t) if t == cp.trace_id)
                        || purge.spans.contains(&(cp.trace_id, cp.span_id)))
                {
                    mark_checkpoint(&mut purge.roots, &cp);
                    checkpoints.push((cp.lsm_key(), ver.max(cp.created_ns.saturating_add(1))));
                }
            }
        }
        // Attribute interning never grants a blob ACL. An existing grant on
        // the same manifest identifies an independent pre-registry upload.
        for hash in &purge.roots.manifests {
            if acl.has_entry(&hash.to_hex()) {
                merkle.pin_standalone(*hash)?;
            }
        }
        if let Self::User(uid) = self
            && let Some((columnar, memtable)) = spans
        {
            // Only inspect affected traces with recorded compactions. A trace
            // can contain spans for more than one user, including in other segments.
            let targets = merkle.compaction_targets(Some(&purge.traces))?;
            if !targets.is_empty() {
                let target = SpanUserMatch::purge(uid);
                let mut retain = |sp: &Span| {
                    if targets.contains(&sp.trace_id) {
                        let heads = if target.matches(sp) {
                            &mut purge.deleted_heads
                        } else {
                            &mut purge.shared_heads
                        };
                        heads.entry(sp.trace_id).or_default().extend(sp.context_dag_head);
                    }
                };
                for sp in memtable {
                    retain(sp);
                }
                for seg in &columnar.segments {
                    if targets.iter().any(|t| seg.zonemap.may_match_trace(t)) {
                        for sp in seg.read_all_spans()? {
                            retain(&sp);
                        }
                    }
                }
            }
        }
        // Chunks the user pushed through edge sync. Journal them with the purge
        // first, then drop the user's records, so a crash in between leaves them
        // protected and the WAL replay of this purge finishes the erasure. A
        // replay only drops records written before the purge's own LSN.
        let edge_owner = match self {
            Self::User(uid) => Some(MerkleDagStore::edge_owner_digest(uid)),
            Self::Trace(_) => None,
        };
        let edge_before = recovery.map(|r| r.cursor);
        if let Some(owner) = &edge_owner {
            purge.roots.chunks.extend(merkle.edge_owner_hashes(owner, edge_before));
        }
        merkle.queue_purge(
            purge.roots,
            &purge.traces,
            purge.deleted_heads,
            purge.shared_heads,
        )?;
        if let Some(owner) = &edge_owner {
            merkle.release_edge_owner(owner, edge_before)?;
        }
        // Revoke before losing the last mapping from an asset key to its hash.
        // Media assets and media tracks themselves are tombstoned by `eval_lsm.apply_purge` /
        // `replay_purge` using the V3 per-key erasure versions.
        acl.revoke_assets(&removed, &kept, &tracks)?;
        for (key, cp_ver) in &checkpoints {
            lsm.delete_checkpoint(key, *cp_ver)?;
        }
        // The span-to-user mapping is lost once the deletion vector commits.
        // Persist its checkpoint tombstones first, also during forward replay.
        if !checkpoints.is_empty() {
            lsm.flush()?;
        }
        Ok(checkpoints.len())
    }
}

#[derive(Default)]
pub(super) struct RemoteUserLinks {
    pub(super) exclusive_traces: HashSet<TraceId>,
    pub(super) other_user_traces: HashSet<TraceId>,
    pub(super) erased_spans: HashSet<(TraceId, SpanId)>,
    pub(super) other_user_spans: HashSet<(TraceId, SpanId)>,
}

impl TrajectDb {
    /// Read-only scan of remote stateless S3 segments to resolve the erased user's exclusive
    /// traces and `(trace_id, span_id)` pairs BEFORE planning or writing the atomic GDPR WAL
    /// batch (so planning or WAL failures never leave remote S3 spans mutated).
    pub(super) fn scan_remote_user_links(&self, uid: &str) -> Result<RemoteUserLinks> {
        let Some(s3) = self.stateless_s3() else {
            return Ok(RemoteUserLinks::default());
        };
        let target = SpanUserMatch::purge(uid);
        let mut matching_traces: HashSet<TraceId> = HashSet::new();
        let mut other_user_traces: HashSet<TraceId> = HashSet::new();
        let mut erased_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
        let mut other_user_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
        s3.scan_all_spans_read_only(|sp| {
            let erase = target.matches(sp);
            if !sp.trace_id.is_zero() {
                if erase {
                    matching_traces.insert(sp.trace_id);
                    if !sp.span_id.is_zero() {
                        erased_spans.insert((sp.trace_id, sp.span_id));
                    }
                } else if !span_is_deleted(sp) {
                    other_user_traces.insert(sp.trace_id);
                    if !sp.span_id.is_zero() {
                        other_user_spans.insert((sp.trace_id, sp.span_id));
                    }
                }
            }
            Ok(())
        })?;
        let exclusive_traces: HashSet<TraceId> = matching_traces
            .difference(&other_user_traces)
            .copied()
            .collect();
        erased_spans.retain(|k| !other_user_spans.contains(k));
        Ok(RemoteUserLinks {
            exclusive_traces,
            other_user_traces,
            erased_spans,
            other_user_spans,
        })
    }

    pub(super) fn begin_user_erasure(
        &self,
        db: &mut DbInner,
        uid: &str,
        mut wan_targets: Option<&mut Vec<crate::cluster::geo_replication::WanSpanDeleteTarget>>,
    ) -> Result<usize> {
        let target = SpanUserMatch::purge(uid);
        let Some(s3) = self.stateless_s3() else {
            return self.begin_span_erasure(db, |sp| Ok(target.matches(sp)));
        };
        // In stateless mode the local columnar store never sees the spans.
        // Use the manifest deletion scan itself to associate compaction heads
        // with users, including prefixes and surviving users of a mixed trace.
        // Unlike SQL DELETE, this scan also visits superseded revisions and
        // tombstones, so a user present only in hidden rows is still erased.
        let targets = db.merkle.compaction_targets(None)?;
        let wan_oidc_col = wan_targets
            .as_ref()
            .and_then(|_| self.configured_oidc_tenant_col());
        let mut purge = PayloadPurge::default();
        let count = s3.delete_spans_matching(
            |sp| {
                let erase = target.matches(sp);
                if erase
                    && let Some(out) = wan_targets.as_deref_mut()
                    && let Some(t) =
                        crate::cluster::geo_replication::WanSpanDeleteTarget::from_span_with_oidc(
                            sp,
                            wan_oidc_col.as_deref(),
                        )
                {
                    out.push(t);
                }
                if targets.contains(&sp.trace_id) {
                    let refs = if erase {
                        purge.traces.insert(sp.trace_id);
                        &mut purge.deleted_heads
                    } else {
                        &mut purge.shared_heads
                    };
                    let heads = refs.entry(sp.trace_id).or_default();
                    heads.extend(sp.context_dag_head);
                    heads.extend(crate::storage::merkle_dag::DagNode::inline_heads(
                        &sp.input_messages,
                    ));
                }
                Ok(erase)
            },
            || self.begin_span_view_rebuild(db),
        )?;
        if !purge.traces.is_empty() {
            db.merkle.queue_purge(
                purge.roots,
                &purge.traces,
                purge.deleted_heads,
                purge.shared_heads,
            )?;
        }
        Ok(count)
    }

    pub(super) fn enter_ingest_batch(&self) -> Result<usize> {
        loop {
            let previous = self.active_ingest_writers.fetch_add(1, Ordering::Acquire);
            if previous & DRAINING == 0 {
                return Ok(previous + 1);
            }
            self.active_ingest_writers.fetch_sub(1, Ordering::Release);
            drop(self.repack_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?);
            self.ensure_writable()?;
        }
    }

    // Scan at most once per request. A newer purge can invalidate the result;
    // never serve the stale snapshot or spin re-reading remote segments.
    pub(super) fn refresh_visibility(
        &self, db: std::sync::RwLockReadGuard<'_, DbInner>,
    ) -> Result<std::sync::RwLockWriteGuard<'_, DbInner>> {
        let pending = db.merkle.pending_references().ok_or_else(visibility_changed)?;
        let revision = db.merkle.visibility_revision();
        let handle = db.merkle.read_handle();
        let segments = db.columnar.snapshot_segments();
        let spans = db.snapshot_all_memtable();
        let eval_snap = db.eval_lsm.snapshot_linked_text_reader();
        let mut roots = MerkleRoots::default();
        db.mark_tapes(&mut roots)?;
        db.merkle.mark_store_roots(&mut roots)?;
        drop(db);
        mark_eval_roots_from_snapshot(&eval_snap, &mut roots)?;
        for sp in spans {
            mark_span(&mut roots, &sp)?;
        }
        mark_segments(&mut roots, segments)?;
        let live = roots.expand_with(&handle)?;
        let shared = pending.intersection(&live).copied().collect();
        drop(live);
        let mut db = self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.install_visibility(&handle, revision, shared);
        Ok(db)
    }

    pub(super) fn payload_reader(
        &self, relevant: impl Fn(&MerkleDagStore) -> bool,
    ) -> Result<std::sync::RwLockReadGuard<'_, DbInner>> {
        let db = self.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !db.merkle.needs_visibility() || !relevant(&db.merkle) {
            return Ok(db);
        }
        drop(self.refresh_visibility(db)?);
        let db = self.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.merkle.needs_visibility() && relevant(&db.merkle) {
            return Err(visibility_changed());
        }
        Ok(db)
    }

    // Check and append under the same write guard. Only release it for a
    // candidate requiring a scan, then keep the installation guard through append.
    pub(super) fn compaction_writer(
        &self, hashes: &[[u8; 32]],
    ) -> Result<std::sync::RwLockWriteGuard<'_, DbInner>> {
        let mut db = self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.merkle.needs_visibility() && db.compaction_root_erased(hashes) {
            drop(db);
            let reader = self.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db = if reader.merkle.needs_visibility() && reader.compaction_root_erased(hashes) {
                self.refresh_visibility(reader)?
            } else {
                drop(reader);
                self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?
            };
        }
        // TRA-19: the caller's writability check ran before this lock. A failed tape restore or
        // repack publish latches `forced_read_only` under this lock, so re-check on the guard
        // that the compaction-log append will actually use.
        self.ensure_writable()?;
        if db.compaction_root_erased(hashes) {
            if db.merkle.needs_visibility() {
                return Err(visibility_changed());
            }
            return Err(DbError::NotFound("context not found".into()));
        }
        Ok(db)
    }

    pub(super) fn purge_payloads(
        &self,
        db: &mut DbInner,
        target: MerklePurgeTarget<'_>,
        ver: u64,
        include_trace_linked: bool,
        extra_links: Option<MerkleExtraLinks<'_>>,
    ) -> Result<usize> {
        self.purge_payloads_except(
            db,
            target,
            ver,
            PurgeKeyFilter::All,
            include_trace_linked,
            extra_links,
        )
    }

    pub(super) fn purge_payloads_except(
        &self,
        db: &mut DbInner,
        target: MerklePurgeTarget<'_>,
        ver: u64,
        key_filter: PurgeKeyFilter<'_>,
        include_trace_linked: bool,
        extra_links: Option<MerkleExtraLinks<'_>>,
    ) -> Result<usize> {
        db.wal.sync()?;
        let memtable = match target {
            MerklePurgeTarget::Trace(id) => db.span_memtable.spans_for_trace(&id),
            MerklePurgeTarget::User(_) => db.snapshot_all_memtable(),
        };
        let count = target.replay(
            Some((&db.columnar, memtable.as_slice())),
            &mut db.eval_lsm,
            &mut db.merkle,
            &self.media_acl,
            ver,
            None,
            key_filter,
            include_trace_linked,
            extra_links,
        )?;
        self.dag_node_owners.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?.clear();
        self.dag_node_owners_hydrated.store(false, Ordering::Release);
        Ok(count)
    }

    fn reclaim_blocker(&self, db: &DbInner) -> Option<&'static str> {
        if self.merges_paused() {
            Some("paused")
        } else if db.columnar.has_pending_cold() || db.eval_lsm.has_pending_remote_ssts() {
            Some("deferred_detached")
        } else if self.branches.branch_count() != 0 {
            Some("deferred_branch")
        } else if db.merkle.read_handle().has_remote_store() {
            // These immutable packs are shared across writers, outside the
            // segment manifest CAS. Local roots cannot authorize their deletion.
            Some("deferred_remote")
        } else {
            None
        }
    }

    fn legacy_migration_inputs_fingerprint(
        data_dir: &Path,
        has_pending_cold: bool,
        has_pending_remote: bool,
    ) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        has_pending_cold.hash(&mut h);
        has_pending_remote.hash(&mut h);
        fn record_dir(dir: &Path, h: &mut std::collections::hash_map::DefaultHasher) {
            use std::hash::Hash;
            let mut entries = Vec::new();
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let name = entry.file_name();
                    let meta = fs::metadata(&p).ok();
                    let len = meta.as_ref().map_or(0, fs::Metadata::len);
                    let mtime = meta
                        .as_ref()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_nanos());
                    entries.push((name, p.is_dir(), len, mtime));
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.hash(h);
        }
        let pitr_base = data_dir.join("pitr_base");
        pitr_base.is_dir().hash(&mut h);
        if pitr_base.is_dir() {
            record_dir(&pitr_base, &mut h);
            record_dir(&pitr_base.join("segments"), &mut h);
            record_dir(&pitr_base.join("eval_lsm"), &mut h);
        }
        let backups_dir = data_dir.join("backups");
        backups_dir.is_dir().hash(&mut h);
        if backups_dir.is_dir() {
            let mut subdirs = Vec::new();
            if let Ok(rd) = fs::read_dir(&backups_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        subdirs.push(p);
                    }
                }
            }
            subdirs.sort();
            for p in subdirs {
                p.file_name().hash(&mut h);
                record_dir(&p, &mut h);
                record_dir(&p.join("segments"), &mut h);
                record_dir(&p.join("eval_lsm"), &mut h);
            }
        }
        let v = h.finish();
        if v == 0 { 1 } else { v }
    }

    /// Run the one-time legacy orphan upload scan on first writable open of a pre-upgrade store
    /// (or lazily during `VACUUM` once cold/remote storage attaches). Captures snapshot handles
    /// under a brief write lock and runs every memtable, eval-LSM, segment, WAL/archive,
    /// `pitr_base/`, local backup, pack, and `dag_nodes.log` scan completely off-lock.
    pub(super) fn run_legacy_upload_migration_if_needed(&self) -> Result<()> {
        if self.storage_root.join("legacy_uploads.migrated").try_exists()? {
            self.legacy_migration_failed_fp.store(0, Ordering::Release);
            return Ok(());
        }
        let (has_pending_cold, has_pending_remote) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (
                db.columnar.has_pending_cold(),
                db.eval_lsm.has_pending_remote_ssts(),
            )
        };
        if has_pending_cold || has_pending_remote {
            return Ok(());
        }
        let fp = Self::legacy_migration_inputs_fingerprint(
            &self.storage_root,
            has_pending_cold,
            has_pending_remote,
        );
        if self.legacy_migration_failed_fp.load(Ordering::Acquire) == fp {
            return Ok(());
        }
        let res = self.run_legacy_upload_migration_offlock();
        if res.is_err() {
            self.legacy_migration_failed_fp.store(fp, Ordering::Release);
        } else {
            self.legacy_migration_failed_fp.store(0, Ordering::Release);
        }
        res
    }

    fn run_legacy_upload_migration_offlock(&self) -> Result<()> {
        // Phase 1: capture immutable snapshot handles under a brief write lock (zero scans).
        let Some((
            data_dir,
            key_ring,
            memtable_spans,
            eval_snap,
            segments,
            wal_snapshot,
            acl_hashes,
            tape_roots,
            merkle_snap,
        )) = ({
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            #[cfg(test)]
            let _lock_guard = reclaim_lock_audit::LockHoldGuard::enter();
            if self.storage_root.join("legacy_uploads.migrated").try_exists()?
                || db.merkle.record_legacy_uploads_if_empty()?
                || db.columnar.has_pending_cold()
                || db.eval_lsm.has_pending_remote_ssts()
            {
                None
            } else {
                let mut tape_roots = MerkleRoots::default();
                if !db.mark_tapes(&mut tape_roots)? {
                    None
                } else {
                    db.wal.sync()?;
                    let data_dir = db.config.data_dir.clone();
                    let key_ring = db.config.resolved_key_ring();
                    let memtable_spans = db.snapshot_all_memtable();
                    let eval_snap = db.eval_lsm.snapshot_linked_text_reader();
                    let segments = db.columnar.snapshot_segments();
                    let wal_snapshot = crate::storage::wal::snapshot_wal_segments(&data_dir)?;
                    let acl_hashes = self.media_acl.all_registered_hashes()?;
                    let merkle_snap = db.merkle.snapshot_for_legacy_migration()?;
                    Some((
                        data_dir,
                        key_ring,
                        memtable_spans,
                        eval_snap,
                        segments,
                        wal_snapshot,
                        acl_hashes,
                        tape_roots,
                        merkle_snap,
                    ))
                }
            }
        })
        else {
            return Ok(());
        };

        // Phase 2: 100% off-lock root collection & pack/DAG classification.
        let mut live_roots = tape_roots;
        for sp in &memtable_spans {
            mark_span(&mut live_roots, sp)?;
        }
        mark_eval_roots_from_snapshot(&eval_snap, &mut live_roots)?;
        mark_segments(&mut live_roots, segments)?;

        let mut historical_roots = MerkleRoots::default();
        crate::storage::wal::visit_wal_segment_snapshot(
            &data_dir,
            &wal_snapshot,
            key_ring.as_ref(),
            |entries| mark_wal_entries(&mut historical_roots, &entries),
        )?;
        let pitr_base = data_dir.join("pitr_base");
        if pitr_base.is_dir() {
            mark_snapshot_dir_roots(&pitr_base, key_ring.as_ref(), &mut historical_roots)?;
        }
        let backups_dir = data_dir.join("backups");
        if backups_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&backups_dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join("BACKUP_MANIFEST.json").is_file() {
                    mark_snapshot_dir_roots(&p, key_ring.as_ref(), &mut historical_roots)?;
                }
            }
        }
        let plan = MerkleDagStore::plan_legacy_upload_migration_offlock(
            merkle_snap,
            live_roots,
            historical_roots,
            &acl_hashes,
        )?;

        // Phase 3: brief final write lock to commit journals and marker (zero scans).
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        #[cfg(test)]
        let _lock_guard = reclaim_lock_audit::LockHoldGuard::enter();
        if db.columnar.has_pending_cold() || db.eval_lsm.has_pending_remote_ssts() {
            return Ok(());
        }
        db.merkle.commit_legacy_upload_migration(plan)
    }

    pub(super) fn reclaim_payloads(&self) -> Result<&'static str> {
        let _repack = self.repack_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        #[cfg(test)]
        let mut _audit_scope = reclaim_lock_audit::TraceScope::enter();
        // Complete a deferred legacy orphan migration (e.g. after cold/remote storage attaches)
        // completely off-lock before deciding whether routine LWW drops may run. Errors stay
        // non-fatal so explicit GDPR purge sweeps are never blocked by an incomplete legacy
        // migration, and unchanged broken backups are backed off until backup metadata changes.
        if !self.storage_root.join("legacy_uploads.migrated").try_exists()?
            && let Err(e) = self.run_legacy_upload_migration_if_needed()
        {
            eprintln!("[trajectdb] non-fatal legacy upload migration error during VACUUM: {e}");
        }
        let (
            mut plan,
            mut roots,
            memtable_spans,
            eval_snap,
            segments,
            snap_generation,
            snap_wal_lsn,
            snap_acl_gen,
            snap_seg_ids,
            data_dir,
            key_ring,
            wal_snapshot,
            acl_hashes,
            legacy_uploads,
        ) = {
            let _publish = self.s3_publish_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            #[cfg(test)]
            let _lock_guard = reclaim_lock_audit::LockHoldGuard::enter();
            // TRA-19: VACUUM's writability check ran before this lock; every latch setter runs
            // under it, so re-check before `prepare_repack` syncs through the store's handles.
            self.ensure_writable()?;
            if !db.merkle.needs_reclaim() {
                return Ok("not_needed");
            }
            if let Some(reason) = self.reclaim_blocker(&db) {
                return Ok(reason);
            }
            let has_purge = db.merkle.purge_pending();
            let has_reclaim = db.merkle.reclaim_pending();
            let data_dir = db.config.data_dir.clone();
            let legacy_migrated = data_dir.join("legacy_uploads.migrated").try_exists()?;
            let include_lww = has_reclaim && legacy_migrated;
            if !has_purge && !include_lww {
                // Never run a routine-only LWW sweep before legacy orphan migration completes;
                // when a GDPR purge IS pending, proceed with the GDPR sweep without LWW drops.
                return Ok("deferred_changed");
            }
            let mut roots = MerkleRoots::default();
            if !db.mark_tapes(&mut roots)? {
                // An absent legacy segment might be superseded, not offloaded.
                // Never infer that its payloads are disposable or restore its rows.
                return Ok("deferred_tape");
            }
            let key_ring = db.config.resolved_key_ring();
            let (wal_snapshot, acl_hashes, legacy_uploads) = if include_lww {
                db.wal.sync()?;
                let wal_snap = crate::storage::wal::snapshot_wal_segments(&data_dir)?;
                let acls = self.media_acl.all_registered_hashes()?;
                let legacy = db.merkle.legacy_uploads().clone();
                (wal_snap, acls, legacy)
            } else {
                (Vec::new(), HashSet::new(), HashSet::new())
            };
            let memtable_spans = db.snapshot_all_memtable();
            let eval_snap = db.eval_lsm.snapshot_linked_text_reader();
            let segments = db.columnar.snapshot_segments();
            let snap_seg_ids: HashSet<u64> = segments
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            let snap_generation = db.data_generation.load(Ordering::Acquire);
            let snap_wal_lsn = db.wal.last_lsn();
            let snap_acl_gen = self.media_acl.generation();
            let plan = db.merkle.prepare_repack_with_lww(&mut roots, include_lww)?;
            (
                plan,
                roots,
                memtable_spans,
                eval_snap,
                segments,
                snap_generation,
                snap_wal_lsn,
                snap_acl_gen,
                snap_seg_ids,
                data_dir,
                key_ring,
                wal_snapshot,
                acl_hashes,
                legacy_uploads,
            )
        };
        // Test barrier once the inputs are captured and every lock is released.
        #[cfg(test)]
        self.pause_maintenance("reclaim");
        // No DB, publication, or memtable lock during eval-LSM, memtable, segment, WAL/PITR scans, or repack build.
        let mut lww_retention_deferred = false;
        let build_res = (|| -> Result<bool> {
            record_reclaim_scan();
            for sp in &memtable_spans {
                mark_span(&mut roots, sp)?;
            }
            mark_eval_roots_from_snapshot(&eval_snap, &mut roots)?;
            mark_segments(&mut roots, segments)?;
            let mut permanent_upload_roots = MerkleRoots::default();
            let mut transient_retention_roots = MerkleRoots::default();
            if plan.has_reclaim_roots() {
                permanent_upload_roots.chunks.extend(acl_hashes);
                permanent_upload_roots.chunks.extend(legacy_uploads);
                let retention_res = (|| -> Result<()> {
                    crate::storage::wal::visit_wal_segment_snapshot(
                        &data_dir,
                        &wal_snapshot,
                        key_ring.as_ref(),
                        |entries| mark_wal_entries(&mut transient_retention_roots, &entries),
                    )?;
                    let pitr_base = data_dir.join("pitr_base");
                    if pitr_base.is_dir() {
                        mark_snapshot_dir_roots(
                            &pitr_base,
                            key_ring.as_ref(),
                            &mut transient_retention_roots,
                        )?;
                    }
                    let backups_dir = data_dir.join("backups");
                    if backups_dir.is_dir()
                        && let Ok(entries) = fs::read_dir(&backups_dir)
                    {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_dir() && p.join("BACKUP_MANIFEST.json").is_file() {
                                mark_snapshot_dir_roots(
                                    &p,
                                    key_ring.as_ref(),
                                    &mut transient_retention_roots,
                                )?;
                            }
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = retention_res {
                    // Fail closed for routine LWW drops if a local backup or WAL/pitr_base
                    // snapshot cannot be read (for example, an older plaintext SSTable under
                    // an active key ring), while never blocking a pending GDPR purge sweep.
                    eprintln!(
                        "[trajectdb] deferring routine LWW reclaim because local retention scan failed: {e}"
                    );
                    plan.clear_reclaim_roots();
                    lww_retention_deferred = true;
                    if !plan.has_purge_pending() {
                        return Ok(false);
                    }
                }
            }
            plan.build_with_retention(roots, permanent_upload_roots, transient_retention_roots)
        })();
        let repacked = match build_res {
            Ok(repacked) => repacked,
            Err(e) => {
                // Preserve the original error even if cleanup must wait for recovery.
                let _ = plan.discard();
                return Err(e);
            }
        };
        if !repacked {
            return Ok(if lww_retention_deferred {
                "deferred_changed"
            } else {
                "not_needed"
            });
        }
        // Guard that clears `reclaim_watch` on any early exit before publication replaces `db.merkle`.
        struct ReclaimWatchGuard<'a> {
            db: &'a TrajectDb,
            armed: bool,
        }
        impl Drop for ReclaimWatchGuard<'_> {
            fn drop(&mut self) {
                if self.armed
                    && let Ok(mut db) = self.db.inner.write()
                {
                    db.merkle.clear_reclaim_watch();
                }
            }
        }
        let mut watch_guard = ReclaimWatchGuard {
            db: self,
            armed: false,
        };
        let mut mid_acl_gen = snap_acl_gen;
        let mut offlock_extra: HashSet<Hash256> = HashSet::new();
        if plan.has_reclaim_roots() && !plan.dropped_reclaim_set().is_empty() {
            // Brief lock: install `reclaim_watch` for the exact dropped set and grab only O(1)
            // snapshot handles (`eval_lsm` Arc clone + new-segment Arc clones + WAL LSN).
            // All delta scans run completely OFF-LOCK below.
            let mid_opt = {
                #[cfg(test)]
                let mid_start = std::time::Instant::now();
                let mut db = self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                #[cfg(test)]
                let _lock_guard = reclaim_lock_audit::LockHoldGuard::enter();
                if let Err(e) = self.ensure_writable() {
                    let _ = plan.discard();
                    return Err(e);
                }
                if self.reclaim_blocker(&db).is_some() || !db.merkle.repack_current(&plan)? {
                    plan.discard()?;
                    return Ok("deferred_changed");
                }
                let watch = Arc::new(plan.dropped_reclaim_set().clone());
                db.merkle.set_reclaim_watch(watch);
                watch_guard.armed = true;
                let cur_wal_lsn = db.wal.last_lsn();
                let cur_acl_gen = self.media_acl.generation();
                let cur_gen = db.data_generation.load(Ordering::Acquire);
                mid_acl_gen = cur_acl_gen;
                let out = if cur_gen != snap_generation
                    || cur_wal_lsn != snap_wal_lsn
                    || cur_acl_gen != snap_acl_gen
                {
                    if cur_wal_lsn != snap_wal_lsn
                        && let Err(e) = db.wal.sync()
                    {
                        let _ = plan.discard();
                        return Err(e);
                    }
                    let eval_now = db.eval_lsm.snapshot_linked_text_reader();
                    let new_segs: Vec<_> = db
                        .columnar
                        .segments
                        .iter()
                        .filter(|s| !snap_seg_ids.contains(&s.zonemap.segment_id))
                        .cloned()
                        .collect();
                    Some((cur_wal_lsn, cur_acl_gen, eval_now, new_segs))
                } else {
                    None
                };
                #[cfg(test)]
                _audit_scope.set_mid_lock_us(mid_start.elapsed().as_micros() as u64);
                out
            };
            if let Some((mid_wal_lsn, cur_acl_gen, mid_eval_snap, mid_new_segs)) = mid_opt {
                #[cfg(test)]
                self.pause_maintenance("reclaim_delta");
                let delta_res = (|| -> Result<Option<HashSet<Hash256>>> {
                    let mut delta = MerkleRoots::default();
                    if !mid_new_segs.is_empty() {
                        mark_segments(&mut delta, mid_new_segs)?;
                    }
                    mark_eval_roots_from_snapshot(&mid_eval_snap, &mut delta)?;
                    if mid_wal_lsn > snap_wal_lsn {
                        let mut saw_min = u64::MAX;
                        let mut saw_max = 0u64;
                        crate::storage::wal::visit_wal_segments_above(
                            &data_dir,
                            snap_wal_lsn,
                            u64::MAX,
                            key_ring.as_ref(),
                            |entries| {
                                let slice_buf: Vec<_> = entries
                                    .into_iter()
                                    .filter(|e| e.lsn > snap_wal_lsn && e.lsn <= mid_wal_lsn)
                                    .collect();
                                if let (Some(first), Some(last)) =
                                    (slice_buf.first(), slice_buf.last())
                                {
                                    saw_min = saw_min.min(first.lsn);
                                    saw_max = saw_max.max(last.lsn);
                                }
                                mark_wal_entries(&mut delta, &slice_buf)
                            },
                        )?;
                        if saw_min > snap_wal_lsn.saturating_add(1) || saw_max < mid_wal_lsn {
                            // Archive rotated across the off-lock build window; defer safely.
                            return Ok(None);
                        }
                    }
                    if cur_acl_gen != snap_acl_gen {
                        delta.chunks.extend(self.media_acl.all_registered_hashes()?);
                    }
                    Ok(Some(plan.expand_dropped_reclaim_intersect(delta)?))
                })();
                match delta_res {
                    Ok(Some(rescued)) => offlock_extra = rescued,
                    Ok(None) => {
                        plan.discard()?;
                        return Ok("deferred_changed");
                    }
                    Err(e) => {
                        let _ = plan.discard();
                        return Err(e);
                    }
                }
            }
        }
        self.active_ingest_writers.fetch_or(DRAINING, Ordering::AcqRel);
        let _drain = WriterDrain(&self.active_ingest_writers);
        for attempt in 0..=10 {
            let publish = self.s3_publish_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // Local scrubs read pack files by path, not through a
            // MerkleReadHandle. Treat them like other readers: bounded retries,
            // then defer. Never wait for one while holding the publication
            // lock, the flush gate or the DB lock.
            let publication = match self.merkle_generation.try_write() {
                Ok(guard) => Some(guard),
                Err(std::sync::TryLockError::WouldBlock) => None,
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    let err = DbError::LockPoisoned(e.to_string());
                    // Preserve the lock error even if cleanup must wait for recovery.
                    let _ = plan.discard();
                    return Err(err);
                }
            };
            #[cfg(test)]
            let publish_start = std::time::Instant::now();
            let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            #[cfg(test)]
            let _lock_guard = reclaim_lock_audit::LockHoldGuard::enter();
            // TRA-19: the read-only latch can be set while the repack is built off-lock (failed
            // tape restore, failed TDE transition). Never swap `chunks/` for a latched store.
            if let Err(e) = self.ensure_writable() {
                // Preserve the latch error even if cleanup must wait for recovery.
                let _ = plan.discard();
                return Err(e);
            }
            if self.reclaim_blocker(&db).is_some()
                || !db.merkle.repack_current(&plan)?
                || (plan.has_reclaim_roots() && self.media_acl.generation() != mid_acl_gen)
            {
                plan.discard()?;
                return Ok("deferred_changed");
            }
            // An off-lock writer may have already deduplicated against this
            // generation; readers may still use offsets into its pack files.
            if publication.is_some()
                && self.active_ingest_writers.load(Ordering::Acquire) == DRAINING
                && !db.merkle.repack_readers_active()
            {
                // Zero eval-LSM, segment, memtable, WAL, or ACL scans under the write lock:
                // only combine the off-lock intersection with any O(1) `reclaim_watch` hits.
                let mut rescued = std::mem::take(&mut offlock_extra);
                if let Some(late) = db.merkle.take_reclaim_rescued_roots() {
                    rescued.extend(late.chunks);
                }
                let extra_roots = (!rescued.is_empty()).then_some(MerkleRoots {
                    chunks: rescued,
                    ..Default::default()
                });
                let result = db.merkle.publish_repack_with_extra(
                    plan,
                    extra_roots,
                    &self.forced_read_only,
                );
                if result.is_ok() {
                    watch_guard.armed = false;
                }
                let handle = db.merkle.read_handle();
                db.columnar.set_merkle_handle(handle);
                #[cfg(test)]
                _audit_scope.set_publish_lock_us(publish_start.elapsed().as_micros() as u64);
                result?;
                self.clear_rebalance_export_snapshots();
                return Ok("reclaimed_local");
            }
            #[cfg(test)]
            drop(_lock_guard);
            drop(db);
            drop(_gate);
            drop(publication);
            drop(publish);
            if attempt < 10 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        plan.discard()?;
        Ok("deferred_busy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_wal_pages_and_validated_compactions_do_not_rescan() {
        let dir = std::env::temp_dir().join(format!("payload_pages_{}", SpanId::new_random()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let span = |trace_id, user: &str| Span {
            trace_id,
            span_id: SpanId::new_random(),
            user_id: user.into(),
            input_messages: vec![ChatMessage::new("system", "shared prefix")],
            output_text: format!("{user} only"),
            ..Span::default()
        };
        let bob = TraceId::new_random();
        let alice = TraceId::new_random();
        db.ingest_span(span(alice, "alice")).unwrap();
        let output = db.get_trace_spans(&alice).unwrap()[0].output_blob_ref.unwrap();
        let before_bob = db.wal_last_lsn();
        db.ingest_span(span(bob, "bob")).unwrap();
        let head = db.get_trace_spans(&bob).unwrap()[0].context_dag_head.unwrap();
        db.delete_user_data("alice").unwrap();
        let after_purge = db.wal_last_lsn();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(), span_id: SpanId::new_random(),
            output_text: "unrelated".into(), ..Span::default()
        }).unwrap();
        let needs_scan = || db.inner.read().unwrap().merkle.needs_visibility();
        assert!(needs_scan());
        assert!(db.wal_entries_since(db.wal_last_lsn(), 1).unwrap().is_empty());
        assert_eq!(db.wal_entries_since(after_purge, 1).unwrap().len(), 1);
        assert!(needs_scan());
        let page = db.wal_entries_since(before_bob, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert!(String::from_utf8_lossy(&page[0].payload).contains("shared prefix"));
        assert!(!needs_scan());

        let trace = bob.to_hex();
        let plan = db.inner.write().unwrap().merkle.prepare_repack(&mut MerkleRoots::default()).unwrap();
        for _ in 0..2 {
            db.record_compaction_trace_head(&trace, "default", head.0).unwrap();
            assert!(!needs_scan());
        }
        assert!(!db.inner.read().unwrap().merkle.repack_current(&plan).unwrap());
        plan.discard().unwrap();
        db.inner.write().unwrap().merkle.invalidate_visibility();
        db.record_compaction_edge(CompactionEdge::new(
            trace.clone(), "default", 1, head.0, vec![head.0], [5; 32], None,
            10, 2, 1, "summary", BTreeMap::new(),
        )).unwrap();
        assert!(!needs_scan());
        db.record_compaction_trace_head(&trace, "default", [5; 32]).unwrap();
        assert!(needs_scan());
        assert_eq!(db.reconstruct_messages(head).unwrap()[0].content, "shared prefix");

        // A committed dedup hit stays visible without another scan even
        // though the full journal still contains this address.
        assert!(db.read_multimodal_blob(output).is_err());
        for _ in 0..2 {
            db.ingest_span(Span {
                trace_id: TraceId::new_random(), span_id: SpanId::new_random(),
                user_id: "bob".into(), output_text: "alice only".into(), ..Span::default()
            }).unwrap();
            db.inner.write().unwrap().merkle.invalidate_visibility();
            assert!(db.inner.read().unwrap().merkle.pending_references().unwrap().contains(&output));
            assert_eq!(db.read_multimodal_blob(output).unwrap(), b"alice only");
            assert!(needs_scan());
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn vacuum_publish_rescues_concurrent_writes_off_lock_via_reclaim_watch() {
        let dir = std::env::temp_dir().join(format!("reclaim_watch_{}", SpanId::new_random()));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());

        // Seed eval LSM with media assets so any lock-held eval scan would scale with them.
        for i in 0..32u64 {
            let payload = format!("eval-asset-payload-{i}");
            let blob_hash = db.intern_multimodal_blob(payload.as_bytes()).unwrap();
            let asset = MediaAsset {
                asset_id: format!("eval_asset_{i}"),
                trace_id: TraceId::new_random(),
                span_id: Some(SpanId::new_random()),
                user_id: "asset_owner".into(),
                step_index: 0,
                timestamp_ns: 1_700_000_000_000_000_000 + i,
                modality: crate::multimodal::MediaModality::Screenshot,
                mime_type: "application/octet-stream".into(),
                blob_hash,
                byte_len: payload.len() as u64,
                width: None,
                height: None,
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "raw".into(),
                transcript: String::new(),
                caption: String::new(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            };
            db.inner.write().unwrap().eval_lsm.put_media_asset(&asset).unwrap();
        }

        let tid_x = TraceId::new_random();
        let sid_x = SpanId::new_random();
        let tid_y = TraceId::new_random();
        let sid_y = SpanId::new_random();
        let v1_out = "shared-v1-output-to-be-reused-during-vacuum-build-and-watch".to_string();
        let v1_watch = "v1-output-to-be-reused-during-watch-phase-after-mid-lock".to_string();
        let v1_x = Span {
            trace_id: tid_x,
            span_id: sid_x,
            name: "x_v1".into(),
            input_messages: vec![ChatMessage::new("assistant", "x-v1-unshared-suffix-to-reclaim")],
            output_text: v1_out.clone(),
            attributes: [("_version".into(), JsonValue::Int(1))].into(),
            start_ns: 1_700_000_000_000_000_100,
            end_ns: 1_700_000_000_000_000_200,
            ..Span::default()
        };
        let v1_y = Span {
            trace_id: tid_y,
            span_id: sid_y,
            name: "y_v1".into(),
            input_messages: vec![ChatMessage::new("assistant", "y-v1-unshared-suffix-to-reclaim")],
            output_text: v1_watch.clone(),
            attributes: [("_version".into(), JsonValue::Int(1))].into(),
            start_ns: 1_700_000_000_000_000_150,
            end_ns: 1_700_000_000_000_000_250,
            ..Span::default()
        };
        let v2_x = Span {
            trace_id: tid_x,
            span_id: sid_x,
            name: "x_v2".into(),
            input_messages: vec![ChatMessage::new("user", "x-v2-completely-new-message")],
            output_text: "x-v2-completely-new-output".into(),
            attributes: [("_version".into(), JsonValue::Int(2))].into(),
            start_ns: 1_700_000_000_000_000_300,
            end_ns: 1_700_000_000_000_000_400,
            ..Span::default()
        };
        let v2_y = Span {
            trace_id: tid_y,
            span_id: sid_y,
            name: "y_v2".into(),
            input_messages: vec![ChatMessage::new("user", "y-v2-completely-new-message")],
            output_text: "y-v2-completely-new-output".into(),
            attributes: [("_version".into(), JsonValue::Int(2))].into(),
            start_ns: 1_700_000_000_000_000_350,
            end_ns: 1_700_000_000_000_000_450,
            ..Span::default()
        };

        db.ingest_spans_lww(vec![v1_x, v1_y]).unwrap();
        let v1_head = db.get_trace_spans(&tid_x).unwrap()[0].context_dag_head.unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![v2_x.clone(), v2_y]).unwrap();
        db.flush().unwrap();
        db.query("OPTIMIZE TABLE spans").unwrap();

        // Roll archived WAL segments so v1 becomes eligible for reclamation.
        let archive = dir.join("wal_archive");
        if archive.is_dir() {
            let mut logs: Vec<PathBuf> = fs::read_dir(&archive)
                .unwrap()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("wal_") && n.ends_with(".log"))
                })
                .collect();
            logs.sort();
            for old in &logs[..logs.len().saturating_sub(1)] {
                fs::remove_file(old).unwrap();
            }
        }
        let pitr_base = dir.join("pitr_base");
        if pitr_base.is_dir() {
            fs::remove_dir_all(&pitr_base).unwrap();
        }

        let (entered_build, release_build) = db.maintenance_hook("reclaim");
        let (entered_delta, release_delta) = db.maintenance_hook("reclaim_delta");
        let db_bg = Arc::clone(&db);
        let vac_thread = std::thread::spawn(move || {
            let res = db_bg.vacuum();
            let audit = reclaim_lock_audit::last_audit();
            (res, audit)
        });

        // 1. During off-lock build, ingest a span reusing `v1_out` (caught by off-lock delta scan).
        entered_build
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let tid_delta = TraceId::new_random();
        db.ingest_span(Span {
            trace_id: tid_delta,
            span_id: SpanId::new_random(),
            name: "delta_reuse".into(),
            output_text: v1_out.clone(),
            ..Span::default()
        })
        .unwrap();
        release_build.send(()).unwrap();

        // 2. While `reclaim_watch` is armed (after mid lock), ingest a span reusing `v1_watch`
        //    (caught in O(1) by `reclaim_watch` without any lock-held eval/segment/WAL scan).
        entered_delta
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        assert!(db.inner.read().unwrap().merkle.reclaim_watch().is_some());
        let tid_watch = TraceId::new_random();
        db.ingest_span(Span {
            trace_id: tid_watch,
            span_id: SpanId::new_random(),
            name: "watch_reuse".into(),
            output_text: v1_watch.clone(),
            ..Span::default()
        })
        .unwrap();
        release_delta.send(()).unwrap();

        let (vac_res, audit) = vac_thread.join().unwrap();
        let vac = vac_res.unwrap();
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        // Prove zero eval-LSM, segment, memtable, WAL, or snapshot scans ran while holding
        // `self.inner.write()` during capture, mid-lock, or publish!
        assert_eq!(
            audit.scans_under_lock, 0,
            "reclaim_payloads must perform ZERO scans while holding DbInner::write(): {audit:?}"
        );
        assert!(
            audit.scans_off_lock >= 4,
            "expected off-lock scan instrumentation to observe build + delta scans, got: {audit:?}"
        );
        assert!(
            audit.mid_lock_us < 5_000_000 && audit.publish_lock_us < 5_000_000,
            "expected bounded non-scanning write-lock hold times, got: {audit:?}"
        );
        assert!(db.inner.read().unwrap().merkle.reclaim_watch().is_none());
        assert!(db.reconstruct_messages(v1_head).is_err());
        assert_eq!(
            db.get_trace_spans_hydrated(&tid_x).unwrap()[0].output_text,
            v2_x.output_text
        );
        assert_eq!(
            db.get_trace_spans_hydrated(&tid_delta).unwrap()[0].output_text,
            v1_out
        );
        assert_eq!(
            db.get_trace_spans_hydrated(&tid_watch).unwrap()[0].output_text,
            v1_watch
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reclaim_watch_rescues_all_non_group_commit_write_paths_during_purge_free_vacuum() {
        let dir =
            std::env::temp_dir().join(format!("reclaim_watch_all_writers_{}", SpanId::new_random()));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = Arc::new(TrajectDb::open(cfg.clone()).unwrap());

        // Create 6 superseded v1 spans: 5 will be reused during the purge-free `reclaim_delta`
        // watch window via the 5 non-group-commit write paths; the 6th stays unreferenced and
        // must be physically dropped.
        let mut ids = Vec::new();
        let mut v1_spans = Vec::new();
        let mut v2_spans = Vec::new();
        for i in 0..6u64 {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            ids.push((tid, sid));
            v1_spans.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("w{i}_v1"),
                input_messages: vec![ChatMessage::new("user", format!("w{i}-v1-msg-unique-payload"))],
                output_text: format!("w{i}-v1-output-unique-payload-for-watch-rescue"),
                attributes: [("_version".into(), JsonValue::Int(1))].into(),
                start_ns: 1_700_000_000_000_000_100 + i * 10,
                end_ns: 1_700_000_000_000_000_105 + i * 10,
                ..Span::default()
            });
            v2_spans.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("w{i}_v2"),
                input_messages: vec![ChatMessage::new("user", format!("w{i}-v2-brand-new-msg"))],
                output_text: format!("w{i}-v2-brand-new-output"),
                attributes: [("_version".into(), JsonValue::Int(2))].into(),
                start_ns: 1_700_000_000_000_000_500 + i * 10,
                end_ns: 1_700_000_000_000_000_505 + i * 10,
                ..Span::default()
            });
        }
        db.ingest_spans_lww(v1_spans).unwrap();
        let v1_outputs: Vec<Hash256> = ids
            .iter()
            .map(|(tid, _)| db.get_trace_spans(tid).unwrap()[0].output_blob_ref.unwrap())
            .collect();
        let v1_heads: Vec<Hash256> = ids
            .iter()
            .map(|(tid, _)| db.get_trace_spans(tid).unwrap()[0].context_dag_head.unwrap())
            .collect();
        db.flush().unwrap();
        db.ingest_spans_lww(v2_spans).unwrap();
        db.flush().unwrap();
        db.query("OPTIMIZE TABLE spans").unwrap();

        // Roll archived WAL & pitr_base so all 6 v1 payloads become reclaimable on a purge-free sweep.
        let archive = dir.join("wal_archive");
        if archive.is_dir() {
            let mut logs: Vec<PathBuf> = fs::read_dir(&archive)
                .unwrap()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("wal_") && n.ends_with(".log"))
                })
                .collect();
            logs.sort();
            for old in &logs[..logs.len().saturating_sub(1)] {
                fs::remove_file(old).unwrap();
            }
        }
        let pitr_base = dir.join("pitr_base");
        if pitr_base.is_dir() {
            fs::remove_dir_all(&pitr_base).unwrap();
        }
        assert!(
            !db.inner.read().unwrap().merkle.has_erased_payloads(),
            "sweep must be purge-free so only reclaim_watch guards concurrent writes"
        );

        let (entered_build, release_build) = db.maintenance_hook("reclaim");
        let (entered_delta, release_delta) = db.maintenance_hook("reclaim_delta");
        let db_bg = Arc::clone(&db);
        let vac_thread = std::thread::spawn(move || {
            let res = db_bg.vacuum();
            let audit = reclaim_lock_audit::last_audit();
            (res, audit)
        });

        // Trigger a benign write during build so the off-lock delta phase runs and pauses at `reclaim_delta`.
        entered_build
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "trigger_delta_window".into(),
            output_text: "unrelated-delta-trigger".into(),
            ..Span::default()
        })
        .unwrap();
        release_build.send(()).unwrap();

        entered_delta
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        assert!(db.inner.read().unwrap().merkle.has_reclaim_watch());
        assert!(!db.inner.read().unwrap().merkle.has_erased_payloads());

        let make_sensor = |id: &str, hash: Hash256| SensorFrame {
            frame_id: id.into(),
            embodiment_id: "bot_1".into(),
            episode_id: "ep_1".into(),
            trace_id: TraceId::new_random(),
            step_index: 0,
            timestamp_ns: 1_700_000_000_000_001_000,
            control_hz: 50.0,
            joint_positions: vec![],
            joint_velocities: vec![],
            joint_torques: vec![],
            ee_pose: [0.0; 7],
            action_chunk: vec![],
            modal_blob_refs: [("rgb".into(), hash)].into(),
            task_instruction: String::new(),
            vla_latency_ms: 1.0,
            safety_interlock_triggered: false,
            battery_pct: 99.0,
            thermal_c: 30.0,
            reward: None,
            is_terminal: false,
            attributes: BTreeMap::new(),
        };
        let make_track = |id: &str, hash: Hash256| MediaTrack {
            track_id: id.into(),
            trace_id: TraceId::new_random(),
            session_id: "sess_1".into(),
            user_id: "u_watch".into(),
            track_name: "screen".into(),
            modality: "SCREEN".into(),
            codec: "png".into(),
            sample_rate_hz: None,
            channels: None,
            width: Some(16),
            height: Some(16),
            fps: Some(1.0),
            start_ns: 1_700_000_000_000_001_000,
            total_duration_ms: 100,
            raw_bytes_total: 64,
            stored_bytes_total: 64,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: vec![],
            last_keyframe_hash: Some(hash),
            last_keyframe_dhash: None,
            attributes: BTreeMap::new(),
        };

        // Writer 1: direct `put_sensor_frame` reusing dropped `v1_outputs[0]`.
        db.put_sensor_frame(make_sensor("direct_sf", v1_outputs[0]))
            .unwrap();
        // Writer 2: direct `create_media_track` reusing dropped `v1_outputs[1]`.
        db.create_media_track(make_track("direct_mt", v1_outputs[1]))
            .unwrap();
        // Writer 3a: `apply_replicated_wal_entries` with binary `WalRecordType::Span`
        // (referencing dropped `v1_outputs[2]` and dropped DAG head `v1_heads[2]`).
        let repl_span_tid = TraceId::new_random();
        let repl_span = Span {
            trace_id: repl_span_tid,
            span_id: SpanId::new_random(),
            name: "repl_span_watch".into(),
            context_dag_head: Some(v1_heads[2]),
            context_depth: 1,
            output_blob_ref: Some(v1_outputs[2]),
            ..Span::default()
        };
        // Writer 3b: `apply_replicated_wal_entries` with hydrated `REPLICATED_HYDRATED_SPAN_MAGIC`
        // `WalRecordType::Span` reusing dropped `v1_outputs[2]` / `v1_heads[2]` via re-interning.
        let repl_hydrated_tid = TraceId::new_random();
        let repl_hydrated = Span {
            trace_id: repl_hydrated_tid,
            span_id: SpanId::new_random(),
            name: "repl_hydrated_span_watch".into(),
            input_messages: vec![ChatMessage::new("user", "w2-v1-msg-unique-payload")],
            output_text: "w2-v1-output-unique-payload-for-watch-rescue".into(),
            ..Span::default()
        };
        let mut hydrated_payload = REPLICATED_HYDRATED_SPAN_MAGIC.to_vec();
        hydrated_payload.extend_from_slice(repl_hydrated.to_internal_json().to_string().as_bytes());
        // Writer 4: `apply_replicated_wal_entries` with `WalRecordType::SensorFrame` reusing `v1_outputs[3]`.
        let repl_sf = make_sensor("repl_sf", v1_outputs[3]);
        // Writer 5: `apply_replicated_wal_entries` with `WalRecordType::MediaTrack` reusing `v1_outputs[4]`.
        let repl_mt = make_track("repl_mt", v1_outputs[4]);

        let wal_batch = vec![
            WalEntry {
                lsn: 1,
                record_type: WalRecordType::Span,
                payload: repl_span.encode_bin(),
            },
            WalEntry {
                lsn: 2,
                record_type: WalRecordType::Span,
                payload: hydrated_payload,
            },
            WalEntry {
                lsn: 3,
                record_type: WalRecordType::SensorFrame,
                payload: repl_sf.encode_bin(),
            },
            WalEntry {
                lsn: 4,
                record_type: WalRecordType::MediaTrack,
                payload: repl_mt.encode_bin(),
            },
        ];
        assert_eq!(db.apply_replicated_wal_entries(wal_batch).unwrap(), 4);

        release_delta.send(()).unwrap();
        let (vac_res, audit) = vac_thread.join().unwrap();
        let vac = vac_res.unwrap();
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(audit.scans_under_lock, 0);

        // Reopen to prove all 5 rescued payloads are physically durable in the new `chunks/`
        // generation, while the 6th unreferenced v1 span was physically reclaimed.
        drop(db);
        let reopened = TrajectDb::open(cfg).unwrap();
        for (idx, h) in v1_outputs.iter().take(5).enumerate() {
            let bytes = reopened
                .read_multimodal_blob(*h)
                .unwrap_or_else(|e| panic!("rescued writer {idx} blob {h:?} lost: {e}"));
            assert_eq!(
                String::from_utf8(bytes).unwrap(),
                format!("w{idx}-v1-output-unique-payload-for-watch-rescue")
            );
        }
        assert_eq!(
            reopened.reconstruct_messages(v1_heads[2]).unwrap()[0].content,
            "w2-v1-msg-unique-payload"
        );
        let got_repl = reopened.get_trace_spans_hydrated(&repl_span_tid).unwrap();
        assert_eq!(got_repl.len(), 1);
        assert_eq!(
            got_repl[0].output_text,
            "w2-v1-output-unique-payload-for-watch-rescue"
        );
        let got_hydrated = reopened
            .get_trace_spans_hydrated(&repl_hydrated_tid)
            .unwrap();
        assert_eq!(got_hydrated.len(), 1);
        assert_eq!(
            got_hydrated[0].output_text,
            "w2-v1-output-unique-payload-for-watch-rescue"
        );
        assert!(
            reopened.read_multimodal_blob(v1_outputs[5]).is_err(),
            "unreferenced 6th v1 span output must still be reclaimed"
        );
        assert!(
            reopened.reconstruct_messages(v1_heads[5]).is_err(),
            "unreferenced 6th v1 span DAG head must still be reclaimed"
        );
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn gdpr_purge_vacuum_not_blocked_by_missing_legacy_migration_or_unreadable_backup() {
        let dir = std::env::temp_dir().join(format!(
            "gdpr_not_blocked_by_lww_{}",
            SpanId::new_random()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        let tid_lww = TraceId::new_random();
        let sid_lww = SpanId::new_random();
        let tid_gdpr = TraceId::new_random();
        db.ingest_spans_lww(vec![
            Span {
                trace_id: tid_lww,
                span_id: sid_lww,
                name: "lww_v1".into(),
                output_text: "lww-v1-payload".into(),
                attributes: [("_version".into(), JsonValue::Int(1))].into(),
                ..Span::default()
            },
            Span {
                trace_id: tid_gdpr,
                span_id: SpanId::new_random(),
                name: "gdpr_target".into(),
                output_text: "gdpr-erased-secret-payload".into(),
                ..Span::default()
            },
        ])
        .unwrap();
        let gdpr_hash = db.get_trace_spans(&tid_gdpr).unwrap()[0]
            .output_blob_ref
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans_lww(vec![Span {
            trace_id: tid_lww,
            span_id: sid_lww,
            name: "lww_v2".into(),
            output_text: "lww-v2-payload".into(),
            attributes: [("_version".into(), JsonValue::Int(2))].into(),
            ..Span::default()
        }])
        .unwrap();
        db.flush().unwrap();
        db.query("OPTIMIZE TABLE spans").unwrap();

        // Place an unreadable backup under `backups/` and remove `legacy_uploads.migrated`.
        let bad_bak = dir.join("backups").join("corrupt_backup");
        fs::create_dir_all(bad_bak.join("segments")).unwrap();
        fs::write(bad_bak.join("BACKUP_MANIFEST.json"), b"{}").unwrap();
        fs::write(bad_bak.join("segments").join("seg_000001.tseg"), b"corrupt").unwrap();
        let _ = fs::remove_file(dir.join("legacy_uploads.migrated"));

        // Queue an explicit GDPR purge; VACUUM must NOT defer or abort, AND the legacy migration
        // attempt must run 100% off-lock (scans_under_lock == 0) and back off on repeated VACUUMs
        // while the unreadable backup remains unchanged!
        db.query(&format!("PURGE TRACE '{}'", tid_gdpr.to_hex()))
            .unwrap();
        let vac = db.vacuum().unwrap();
        let audit1 = reclaim_lock_audit::last_audit();
        assert_eq!(
            vac.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("reclaimed_local")
        );
        assert_eq!(
            audit1.scans_under_lock, 0,
            "deferred legacy migration during VACUUM must run 0 scans under the engine write lock"
        );
        assert!(db.read_multimodal_blob(gdpr_hash).is_err());
        assert!(!db.inner.read().unwrap().merkle.purge_pending());

        // Second VACUUM while the corrupt backup is unchanged: must skip re-scanning completely!
        let vac2 = db.vacuum().unwrap();
        let audit2 = reclaim_lock_audit::last_audit();
        assert_eq!(
            vac2.get("merkle_reclaim").and_then(JsonValue::as_str),
            Some("deferred_changed")
        );
        assert_eq!(audit2.scans_under_lock, 0);
        assert_eq!(
            audit2.scans_off_lock, 0,
            "unchanged unreadable backup must not repeat full-store migration scans on every VACUUM"
        );

        // Once the corrupt backup is removed, the next VACUUM completes migration off-lock.
        fs::remove_dir_all(&bad_bak).unwrap();
        let _vac3 = db.vacuum().unwrap();
        let audit3 = reclaim_lock_audit::last_audit();
        assert_eq!(
            audit3.scans_under_lock, 0,
            "completing deferred legacy migration during VACUUM must hold 0 scans under write lock"
        );
        assert!(
            audit3.scans_off_lock >= 2,
            "completing deferred legacy migration must execute scans off-lock"
        );
        assert!(dir.join("legacy_uploads.migrated").is_file());
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exclusive_traces_computed_lazily_only_for_candidate_unattributed_media_or_frames() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_lazy_exclusive_traces_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let now = now_unix_nanos();

        // Case 1: DELETE USER with flushed spans and zero media assets/tracks/frames must perform
        // 0 exclusive-trace segment scans under inner.write().
        let alice_tid = TraceId::new_random();
        let bob_tid = TraceId::new_random();
        db.ingest_spans(vec![
            Span {
                trace_id: alice_tid,
                span_id: SpanId::new_random(),
                name: "alice_span".into(),
                user_id: "alice".into(),
                start_ns: now,
                end_ns: now + 1000,
                ..Span::default()
            },
            Span {
                trace_id: bob_tid,
                span_id: SpanId::new_random(),
                name: "bob_span".into(),
                user_id: "bob".into(),
                start_ns: now + 10,
                end_ns: now + 1010,
                ..Span::default()
            },
        ])
        .unwrap();
        db.flush().unwrap();

        exclusive_trace_scan_audit::reset();
        db.delete_user_data("alice").unwrap();
        assert_eq!(
            exclusive_trace_scan_audit::count(),
            0,
            "DELETE USER without unattributed media or sensor frames must not scan segments for exclusive_traces"
        );

        // Case 2: Replay without precomputed exclusive_traces on a candidate trace that has
        // unattributed media on BOTH an exclusive trace and a shared trace computes
        // exclusive_traces lazily ONCE, erasing only the exclusive-trace asset.
        let carol_tid = TraceId::new_random();
        let shared_tid = TraceId::new_random();
        db.ingest_spans(vec![
            Span {
                trace_id: carol_tid,
                span_id: SpanId::new_random(),
                name: "carol_only".into(),
                user_id: "carol".into(),
                start_ns: now + 20,
                end_ns: now + 1020,
                ..Span::default()
            },
            Span {
                trace_id: shared_tid,
                span_id: SpanId::new_random(),
                name: "shared_carol".into(),
                user_id: "carol".into(),
                start_ns: now + 30,
                end_ns: now + 1030,
                ..Span::default()
            },
            Span {
                trace_id: shared_tid,
                span_id: SpanId::new_random(),
                name: "shared_dave".into(),
                user_id: "dave".into(),
                start_ns: now + 40,
                end_ns: now + 1040,
                ..Span::default()
            },
        ])
        .unwrap();
        db.flush().unwrap();

        let mk_asset = |id: &str, tid: TraceId| MediaAsset {
            asset_id: id.into(),
            trace_id: tid,
            span_id: None,
            user_id: String::new(),
            step_index: 0,
            timestamp_ns: now + 50,
            modality: crate::MediaModality::Screenshot,
            mime_type: "image/png".into(),
            blob_hash: Hash256::ZERO,
            byte_len: 0,
            width: None,
            height: None,
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: String::new(),
            transcript: String::new(),
            caption: String::new(),
            storage_tier: "hot".into(),
            attributes: BTreeMap::new(),
        };
        let carol_asset = db
            .put_media_blob_scoped(
                b"carol-unattr-lazy-scan-asset",
                mk_asset("asset_carol_lazy", carol_tid),
                &["team_c".into()],
            )
            .unwrap();
        let shared_asset = db
            .put_media_blob_scoped(
                b"shared-unattr-lazy-scan-asset",
                mk_asset("asset_shared_lazy", shared_tid),
                &["team_s".into()],
            )
            .unwrap();
        let bob_asset = db
            .put_media_blob_scoped(
                b"bob-unattr-lazy-scan-asset",
                mk_asset("asset_bob_lazy", bob_tid),
                &["team_b".into()],
            )
            .unwrap();

        // Direct replay with `extra_links = None` for an unrelated user whose trace set is empty
        // must still perform 0 exclusive-trace scans even though unattributed assets exist.
        exclusive_trace_scan_audit::reset();
        {
            let mut inner = db.inner.write().unwrap();
            let mem = inner.snapshot_all_memtable();
            let DbInner {
                columnar,
                eval_lsm,
                merkle,
                ..
            } = &mut *inner;
            MerklePurgeTarget::User("nonexistent_user")
                .replay(
                    Some((columnar, mem.as_slice())),
                    eval_lsm,
                    merkle,
                    &db.media_acl,
                    now + 60,
                    None,
                    PurgeKeyFilter::All,
                    true,
                    None,
                )
                .unwrap();
        }
        assert_eq!(
            exclusive_trace_scan_audit::count(),
            0,
            "replay must not scan for exclusive_traces when no unattributed media matches candidate traces"
        );

        // Direct replay with `extra_links = None` for `carol` must compute exclusive_traces
        // lazily exactly once (reused across carol_asset and shared_asset), revoking only
        // carol_asset while preserving shared_asset and bob_asset.
        exclusive_trace_scan_audit::reset();
        {
            let mut inner = db.inner.write().unwrap();
            let mem = inner.snapshot_all_memtable();
            let DbInner {
                columnar,
                eval_lsm,
                merkle,
                ..
            } = &mut *inner;
            MerklePurgeTarget::User("carol")
                .replay(
                    Some((columnar, mem.as_slice())),
                    eval_lsm,
                    merkle,
                    &db.media_acl,
                    now + 70,
                    None,
                    PurgeKeyFilter::All,
                    true,
                    None,
                )
                .unwrap();
        }
        assert_eq!(
            exclusive_trace_scan_audit::count(),
            1,
            "replay without precomputed links must compute exclusive_traces at most once across all candidate media"
        );
        assert!(!db.media_acl.has_entry(&carol_asset.blob_hash.to_hex()));
        assert!(db.media_acl.has_entry(&shared_asset.blob_hash.to_hex()));
        assert!(db.media_acl.has_entry(&bob_asset.blob_hash.to_hex()));

        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}
