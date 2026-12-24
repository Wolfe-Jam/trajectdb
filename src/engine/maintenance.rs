//! Routine local maintenance. Only acquisition of the snapshot and publication
//! of a validated replacement take the flush gate. FINAL stays exclusive.
use super::*;

const MAX_ATTEMPTS: usize = 4;

impl TrajectDb {
    pub(super) fn merge_hot_segments(&self) -> Result<usize> {
        // Reserved IDs must be encoded under the same TDE epoch as publication.
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut allow_reconcile = true;
        for _ in 0..MAX_ATTEMPTS {
            if self.is_shutting_down() {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let (plan, generation) = {
                let (_gate, mut db) = self.lock_for_lww_clear_decision()?;
                if self.merges_paused() {
                    return Ok(0);
                }
                let pins = self.branches.pinned_segment_refcounts();
                let barriers = self.active_iceberg_watermark_barriers();
                allow_reconcile &=
                    barriers.is_empty() && db.span_memtable.is_empty() && pins.is_empty();
                let plan = db.columnar.plan_hot_merge_with_barriers(
                    true,
                    allow_reconcile,
                    |id| pins.contains_key(&id),
                    &barriers,
                )?;
                (plan, db.data_generation.load(Ordering::Acquire))
            };
            let report = plan.report;
            if report.compacted == 0 {
                return Ok(0);
            }
            #[cfg(test)]
            self.pause_maintenance("merge");
            let mut output = plan.build_cancellable(Some(&self.shutdown_cancel))?;
            // Staged outputs now sit in segments/ without being in the catalog.
            #[cfg(test)]
            self.pause_maintenance("merge_built");

            // An in-flight S3 publication can move the underlying files out
            // of the hot set. Serialize publication, not the merge itself.
            let _publish = self
                .s3_publish_lock
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let (_gate, mut db) = self.lock_for_lww_clear_decision()?;
            if self.merges_paused() {
                return Ok(0);
            }
            let pins = self.branches.pinned_segment_refcounts();
            let current_barriers = self.active_iceberg_watermark_barriers();
            let barriers_conflict = plan.has_barrier_conflict(&current_barriers);
            let full_still_valid = current_barriers.is_empty()
                && pins.is_empty()
                && output.inputs.len() == db.columnar.segments.len()
                && !db.columnar.has_pending_cold()
                && db.span_memtable.is_empty()
                && db.flushing_span_memtable.is_empty()
                && generation == db.data_generation.load(Ordering::Acquire);
            if barriers_conflict
                || (report.fully_reconciled && output.dropped_tombstones > 0 && !full_still_valid)
            {
                // Either an Iceberg watermark barrier now splits a batch, or this
                // candidate dropped a winning tombstone while concurrent writes or
                // flushes landed. Retry with tombstone retention on.
                allow_reconcile = false;
                continue;
            }
            let Some(had_delta_tdv) =
                output.prepare_commit(&db.columnar, |id| pins.contains_key(&id))?
            else {
                // An input segment was retired, pinned, offloaded, or mutated by
                // a non-LWW delete. Retry on the fresh catalog snapshot.
                allow_reconcile = false;
                continue;
            };
            let reconciled = report.fully_reconciled && full_still_valid && !had_delta_tdv;

            let tier_updates: Vec<_> = output
                .segments
                .iter()
                .map(|s| {
                    let z = &s.zonemap;
                    let tier = output
                        .reclaimed_from
                        .get(&z.segment_id)
                        .and_then(|id| db.tier_manager.records.get(id))
                        .map(|rec| rec.tier);
                    (
                        z.segment_id,
                        s.path.file_name().unwrap().to_string_lossy().into_owned(),
                        z.min_start_ns,
                        z.max_start_ns,
                        s.file_size_bytes,
                        z.row_count,
                        tier,
                    )
                })
                .collect();
            let retired_ids: Vec<u64> = output
                .inputs
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            let new_ids: Vec<u64> = output
                .segments
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            let superseded_refs = std::mem::take(&mut output.superseded_refs);
            output.commit(&mut db.columnar)?;
            if !superseded_refs.is_empty()
                && let Err(e) = db.merkle.queue_reclaim_hashes(superseded_refs)
            {
                eprintln!("[trajectdb] non-fatal LWW reclaim queue error: {e}");
            }
            propagate_ivf_coverage_across_compaction(&db, &retired_ids, &new_ids);
            for seg in &output.inputs {
                db.tier_manager.records.remove(&seg.zonemap.segment_id);
            }
            for (id, name, min, max, bytes, rows, tier) in tier_updates {
                db.tier_manager
                    .register_hot_segment(id, name, min, max, bytes, rows);
                if let Some(tier) = tier
                    && let Some(rec) = db.tier_manager.records.get_mut(&id)
                {
                    rec.tier = tier;
                }
            }
            let had_unreconciled_lww = db.lww_read_dedup_needed.load(Ordering::Acquire);
            clear_lww_dedup_if_fully_reconciled(&db, reconciled);
            let cleared_unreconciled_lww =
                had_unreconciled_lww && !db.lww_read_dedup_needed.load(Ordering::Acquire);
            db.data_generation.fetch_add(1, Ordering::Release);
            db.tier_manager.save()?;
            drop(db);
            drop(_gate);
            // If compaction reconciled unreconciled LWW rows (from direct `ingest_spans`, WAL
            // shipping, PITR, or crash replay), a count-only MV coverage check can no longer prove
            // value equality against the compacted base rows.
            if cleared_unreconciled_lww && self.mv_catalog.has_spans_mvs() {
                self.mv_catalog.invalidate_span_coverage();
            }
            return Ok(report.compacted);
        }
        Err(DbError::Storage(
            "compaction inputs kept changing; retry maintenance".into(),
        ))
    }

    pub(super) fn merge_eval_ssts(&self, all: bool, respect_pause: bool) -> Result<usize> {
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for _ in 0..MAX_ATTEMPTS {
            if self.is_shutting_down() {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let mut plan = {
                let mut db = self
                    .inner
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if respect_pause && self.merges_paused() {
                    return Ok(0);
                }
                if all {
                    db.eval_lsm.flush_inner(false)?;
                }
                let Some(plan) = db.eval_lsm.plan_compaction(all) else {
                    return Ok(0);
                };
                plan
            };
            #[cfg(test)]
            self.pause_maintenance("eval");
            let built = plan.build_cancellable(Some(&self.shutdown_cancel));
            let _publish = self
                .s3_publish_lock
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if respect_pause && self.merges_paused() {
                return Ok(0);
            }
            // An intervening L0 flush or remote publication can also have
            // retired the files a local reader was in the middle of opening.
            if !plan.current(&db.eval_lsm) {
                continue;
            }
            built?;
            if self.is_shutting_down() {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let count = plan.commit(&mut db.eval_lsm)?;
            db.data_generation.fetch_add(1, Ordering::Release);
            return Ok(count);
        }
        Err(DbError::Storage(
            "evaluation SSTs kept changing; retry maintenance".into(),
        ))
    }
}

/// Files here are private until the source generation has been checked under
/// the gate. A stale build must never replace persisted indexes on reopen.
struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

enum IvfUpdate {
    Keep,
    Replace(Box<IvfVectorIndex>),
    Remove,
    Detach,
}

impl TrajectDb {
    pub(super) fn rebuild_vacuum_indexes(&self) -> Result<bool> {
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for _ in 0..MAX_ATTEMPTS {
            let (generation, sources, linked, ctx, root, keys, ivf, tombstones, watermark) = {
                let (_gate, db) = self.quiesce_bg_flush_and_lock_write()?;
                let ctx = QueryExecutionContext::new(None, db.config.max_query_memory_bytes, None);
                let ivf = db
                    .indexes
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                    .ivf_vector
                    .clone();
                let tombstones = if ivf.is_some() {
                    let mut set = HashSet::new();
                    let kr = db.config.resolved_key_ring();
                    db.for_each_active_lww_tombstone_key(kr.as_ref(), |key, _| {
                        set.insert(pack_ivf_id(key.trace_id, key.span_id));
                    })?;
                    set
                } else {
                    HashSet::new()
                };
                (
                    db.data_generation.load(Ordering::Acquire),
                    secondary_rebuild::Sources::capture(&db),
                    db.eval_lsm.linked_text_snapshot(&ctx)?,
                    ctx,
                    self.storage_root.clone(),
                    db.config.resolved_key_ring(),
                    ivf,
                    tombstones,
                    db.columnar.flushed_lsn,
                )
            };
            #[cfg(test)]
            self.pause_maintenance("index");
            let mut rebuilt = sources.build()?;
            let linked_result = sources.add_linked_text(&mut rebuilt, &linked, &ctx);
            if generation != self.data_generation.load(Ordering::Acquire) {
                continue;
            }
            linked_result?;
            let dir = root.join("indexes");
            fs::create_dir_all(&dir)?;
            let path = dir.join(format!(".vacuum-{}", TraceId::new_random().to_hex()));
            fs::create_dir(&path)?;
            let stage = Staging(path);
            save_secondary_fulltext_index(
                &rebuilt.fulltext,
                &stage.0.join("fulltext.tidx"),
                keys.as_ref(),
            )?;
            save_secondary_vector_index(
                &rebuilt.vector,
                &stage.0.join("vectors.thnsw"),
                keys.as_ref(),
            )?;
            let mut staged_partition_files: Vec<String> = Vec::with_capacity(rebuilt.vector_partitions.len());
            for (&dim, part) in &rebuilt.vector_partitions {
                if !part.is_empty() {
                    let fname = vector_partition_filename(dim);
                    save_secondary_vector_index(part, &stage.0.join(&fname), keys.as_ref())?;
                    staged_partition_files.push(fname);
                }
            }
            // The rebuilt sketches follow the current sketch input rule.
            fs::write(
                stage.0.join(SKETCH_INPUT_STAMP_FILE),
                sketch_input_stamp(&stage.0.join("vectors.thnsw"))?,
            )?;
            fs::write(
                stage.0.join(MULTIMODAL_SYNTH_ID_STAMP_FILE),
                multimodal_synth_id_stamp(
                    &stage.0.join("fulltext.tidx"),
                    &stage.0.join("vectors.thnsw"),
                )?,
            )?;
            fs::write(stage.0.join(VECTOR_PARTITIONS_MARKER_FILE), "1\n")?;
            fs::write(stage.0.join("watermark.lsn"), format!("{watermark}\n"))?;

            // Spans whose winning row is a delete, before the tombstones and the journal (which
            // also lists updated spans) are merged in. Their IDs leave the update delta below.
            let erased = if ivf.is_some() {
                rebuilt.excluded.clone()
            } else {
                HashSet::new()
            };
            rebuilt.excluded.extend(tombstones);
            let current_path = dir.join("vectors.tivf");
            let before = IvfVectorIndex::file_fingerprint(&current_path).ok();
            let mut traces = HashSet::new();
            let mut update = IvfUpdate::Keep;
            if let Some(prev) = &ivf {
                let journal = load_ivf_exclusions(&root, keys.as_ref())?;
                if journal.applied_fp.is_none() || journal.applied_fp != before {
                    rebuilt.excluded.extend(journal.excluded_ids);
                    traces.extend(journal.excluded_traces);
                }
                // A remote `.tivf` cannot be compacted locally. With exclusions it is detached
                // fail-closed (`Detach`), after the excluded IDs are masked and journaled under
                // the write lock below so that attaching it again masks them. As in
                // `reconcile_ivf_index_excluding`, it is detached also when that journal write
                // fails; the failure is logged with the detach warning.
                if prev.summary().is_remote {
                    if !rebuilt.excluded.is_empty() || !traces.is_empty() {
                        update = IvfUpdate::Detach;
                    }
                } else {
                    update = match prev.compact_excluding_ids_and_traces(
                        &rebuilt.excluded,
                        &traces,
                        &stage.0.join("vectors.tivf"),
                    )? {
                        Some(None) => IvfUpdate::Keep,
                        Some(Some(index)) => IvfUpdate::Replace(Box::new(index)),
                        None => IvfUpdate::Remove,
                    };
                }
            }
            let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            if generation != db.data_generation.load(Ordering::Acquire)
                || before != IvfVectorIndex::file_fingerprint(&current_path).ok()
            {
                continue;
            }
            if db.use_durable_lww_tombstones() {
                db.lww_tombstones.checkpoint(keys.as_ref(), true)?;
            }
            db.indexer.sync_barrier();
            let mut indexes = db
                .indexes
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // `Some` once the IDs excluded from a remote index were journaled (or that failed).
            let mut journaled = None;
            // `Keep` means the local file was scanned and holds none of these ids or traces (or
            // there were none), so masking them would hide nothing and only inflate
            // `masked_vectors` and `needs_rebuild`.
            if let Some(prev) = &ivf
                && !matches!(update, IvfUpdate::Keep)
            {
                prev.mark_deleted_packed(&rebuilt.excluded);
                prev.mark_deleted_traces(&traces);
                if prev.summary().is_remote && !self.read_only {
                    journaled = Some(journal_remote_ivf_exclusions(
                        &root,
                        &rebuilt.excluded,
                        &traces,
                        keys.as_ref(),
                    ));
                }
            }
            let next_ivf = match update {
                IvfUpdate::Keep => ivf,
                IvfUpdate::Detach => {
                    // A remote file cannot be compacted here. Vector search reports why it
                    // answers from HNSW, and `require_index` refuses instead. The detach happens
                    // also when the journal write failed (fail-closed).
                    note_ivf_dropped(&db.config.data_dir, IVF_REASON_REMOTE_DETACHED);
                    // Only a journal written here makes attaching the object again safe.
                    let reattach = if matches!(journaled, Some(Ok(()))) {
                        "The excluded IDs are journaled in ivf_exclusions_remote.bin, so \
                         attaching this object again masks them; if that journal was lost or \
                         deletes ran on an earlier release, build a new index instead"
                    } else {
                        "Do not attach the detached object again: it still holds the deleted \
                         vectors and can serve them"
                    };
                    eprintln!(
                        "[trajectdb] warning: VACUUM detached the remote IVF vector index because \
                         deletes or updates must exclude vectors from it; vector search answers \
                         from HNSW until a new IVF index is built, or an index built after these \
                         deletes is attached. {reattach}"
                    );
                    if let Some(Err(e)) = &journaled {
                        eprintln!(
                            "[trajectdb] warning: could not journal the vectors excluded from the \
                             remote IVF vector index VACUUM detached ({e}); attaching that object \
                             again can serve them"
                        );
                    }
                    None
                }
                IvfUpdate::Remove => {
                    fs::remove_file(&current_path)?;
                    let _ = clear_ivf_exclusions(&root);
                    let _ = clear_ivf_coverage(&root);
                    let _ = clear_ivf_centroids_stale(&root);
                    None
                }
                IvfUpdate::Replace(mut index) => {
                    index.publish_staged(&current_path)?;
                    Some(Arc::new(*index))
                }
            };
            let mut coverage = std::mem::take(&mut indexes.ivf_covered_segments);
            let mut stale_res = Ok(());
            if next_ivf.as_ref().is_none_or(|v| v.summary().is_remote) {
                coverage.clear();
            } else if let Ok(fp) = IvfVectorIndex::file_fingerprint(&current_path) {
                let _ = mark_ivf_exclusions_applied(&root, fp, keys.as_ref());
                let _ = save_ivf_coverage(&root, fp, &coverage);
                if next_ivf.as_ref().is_some_and(|v| v.has_stale_centroids()) {
                    stale_res = save_ivf_centroids_stale(&root, fp);
                } else {
                    let _ = clear_ivf_centroids_stale(&root);
                }
            }
            db.indexer.fulltext_full.store(
                rebuilt.fulltext.is_at_capacity(MAX_INMEM_FULLTEXT_DOCS),
                Ordering::Relaxed,
            );
            db.indexer.vector_full.store(
                rebuilt.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                Ordering::Relaxed,
            );
            // Updated spans whose vector the IVF index cannot return stay scored from HNSW or the
            // matching per-dimension HNSW partition, also after compaction removes their old
            // vector from the file. Erased spans are dropped first, since a linked record can keep
            // a vector under their ID in HNSW.
            let carried_delta = std::mem::take(&mut indexes.ivf_delta);
            let mut ivf_delta_tenants = std::mem::take(&mut indexes.ivf_delta_tenants);
            let carried_overflowed = indexes.ivf_delta_overflowed;
            let remote_dim = load_remote_ivf_descriptor_dim(&root, keys.as_ref());
            let ivf_delta = super::ivf_delta::retain_after_rebuild_with_partitions(
                carried_delta,
                &erased,
                &traces,
                next_ivf.as_deref(),
                remote_dim,
                &rebuilt.vector,
                &rebuilt.vector_partitions,
                false,
            );
            super::ivf_delta::prune_tenants(&mut ivf_delta_tenants, &ivf_delta);
            let ivf_delta_overflowed =
                carried_overflowed && (next_ivf.is_some() || remote_dim.is_some());
            let linked_vector_ids = std::mem::take(&mut indexes.linked_vector_ids);
            let mut multimodal_vector_tenants = HashMap::new();
            let _ = collect_multimodal_vector_tenants(&db.eval_lsm, &mut multimodal_vector_tenants);
            let remote_excluded_ids = std::mem::take(&mut indexes.remote_excluded_ids);
            let remote_excluded_traces = std::mem::take(&mut indexes.remote_excluded_traces);
            let old = std::mem::replace(
                &mut *indexes,
                SecondaryIndexes {
                    fulltext: rebuilt.fulltext,
                    fulltext_complete: rebuilt.complete,
                    vector: rebuilt.vector,
                    vector_partitions: rebuilt.vector_partitions,
                    vector_partition_dims: rebuilt.vector_partition_dims,
                    multimodal_vector_tenants,
                    skipped_explicit_dims: rebuilt.skipped_explicit_dims,
                    linked_vector_ids,
                    compression_profile: db.config.compression_profile,
                    remote_ivf_dim: remote_dim,
                    remote_excluded_ids,
                    remote_excluded_traces,
                    ivf_vector: next_ivf,
                    ivf_covered_segments: coverage,
                    sketches_current: true,
                    multimodal_synth_ids_current: true,
                    ivf_delta,
                    ivf_delta_tenants,
                    ivf_delta_overflowed,
                    ivf_delta_dirty: false,
                    dirty: true,
                    has_unpersisted_erasure: false,
                },
            );
            db.data_generation.fetch_add(1, Ordering::Release);
            // Publish staged partition files and remove any stale ones before updating watermark.
            for fname in &staged_partition_files {
                fs::rename(stage.0.join(fname), dir.join(fname))?;
            }
            prune_stale_vector_partition_files(&dir, &indexes.vector_partitions);
            let _ = save_skipped_explicit_dims(
                &dir,
                &indexes.skipped_explicit_dims,
                keys.as_ref(),
            );
            let _ = save_ivf_delta_for_indexes(
                &root,
                &indexes,
                watermark,
                keys.as_ref(),
            );
            // The watermark must never advance ahead of either backing file.
            for file in [
                "fulltext.tidx",
                "vectors.thnsw",
                SKETCH_INPUT_STAMP_FILE,
                MULTIMODAL_SYNTH_ID_STAMP_FILE,
                VECTOR_PARTITIONS_MARKER_FILE,
                "watermark.lsn",
            ] {
                fs::rename(stage.0.join(file), dir.join(file))?;
            }
            let _ = fs::remove_file(osp_secondary_exclusions_path(&root));
            crate::storage::kernel_io::sync_dir(dir)?;
            indexes.dirty = false;
            indexes.ivf_delta_dirty = false;
            drop(indexes);
            drop(db);
            drop(_gate);
            drop(old);
            stale_res?;
            return Ok(true);
        }
        // Continuous writes have priority. Keep the live indexes (including
        // every newly indexed row) and accurately report the deferred rebuild.
        Ok(false)
    }
}

#[cfg(test)]
impl TrajectDb {
    // Also the barrier for the Merkle reclaim scan in `merkle_purge` and for
    // the local integrity scrub in `verify_integrity_cancellable`.
    pub(super) fn pause_maintenance(&self, phase: &'static str) {
        tests::pause(self.instance_id, phase);
    }

    pub(super) fn maintenance_hook(
        &self,
        phase: &'static str,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        tests::hook(self, phase)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) fn pause_auto_eval(instance_id: u64) {
    tests::pause(instance_id, "auto_eval");
}

#[cfg(test)]
pub(super) fn observe_rollup_read(db: &TrajectDb) -> Result<()> {
    tests::observe_rollup_read(db)
}
