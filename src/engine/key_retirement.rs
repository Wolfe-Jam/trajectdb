//! Local named-key retirement. The existing sealed metadata file doubles as
//! the journal. A pending record reserves a name but cannot issue a receipt.
use super::*;

/// Marker installed with the files of a restore that still has to re-apply the named-key
/// retirements and later erasures of an erasure ledger. Relative to the data directory.
const ERASURE_REAPPLY_PENDING: &str = "kms/.erasure_reapply_pending";

/// Refuse to open a restored directory whose erasure re-application did not finish.
pub(super) fn refuse_pending_erasure_reapply(storage_root: &Path) -> Result<()> {
    if storage_root.join(ERASURE_REAPPLY_PENDING).try_exists()? {
        return Err(DbError::Storage(format!(
            "'{}' was restored with an erasure ledger and the named-key retirements and erasures were not all re-applied; run restore_from_backup_with_erasure_ledger again before opening it",
            storage_root.display()
        )));
    }
    Ok(())
}

/// `DELETE USER` and `PURGE TRACE` targets that the main WAL of a ledger directory recorded
/// above a backup's LSN, each once, in the order of their first record.
#[derive(Default)]
struct WalErasureHistory {
    /// `false` when the ledger directory has no WAL segment files.
    checked: bool,
    users: Vec<(String, Vec<BranchOverlayEraseWalMarker>)>,
    traces: Vec<(crate::model::ids::TraceId, Vec<BranchOverlayEraseWalMarker>)>,
    branch_only_traces: Vec<(crate::model::ids::TraceId, Vec<BranchOverlayEraseWalMarker>)>,
}

fn record_branch_overlay_markers(
    dst: &mut Vec<BranchOverlayEraseWalMarker>,
    markers: Vec<BranchOverlayEraseWalMarker>,
) {
    for marker in markers {
        if let Some(existing) = dst.iter_mut().find(|m| m.scope == marker.scope) {
            existing.catalog_seq = existing.catalog_seq.max(marker.catalog_seq);
        } else {
            dst.push(marker);
        }
    }
}

/// The ledger's named-key retirements, the later WAL erasures and the verified restore.
type StagedErasureRestore = (
    BTreeMap<String, ShreddedKeyRecord>,
    WalErasureHistory,
    BackupReport,
);

/// How many of the backup's last WAL LSNs are compared with the ledger directory's WAL.
const BACKUP_WAL_IDENTITY_LSNS: u64 = 64;

/// The LSN a copy restored from `backup_dir` continues after (the highest of its WAL records
/// and its columnar `flushed_lsn`, as open computes it), and the backup's WAL records among its
/// last `BACKUP_WAL_IDENTITY_LSNS` LSNs, in LSN order.
fn backup_wal_position(
    backup_dir: &Path,
    key_ring: &KeyRing,
) -> Result<(u64, Vec<crate::storage::wal::WalEntry>)> {
    let mut max_wal_lsn = 0u64;
    for sub in ["wal", "wal_archive"] {
        let dir = backup_dir.join(sub);
        if dir.exists() {
            for (_, path) in crate::storage::wal::list_wal_segments(&dir)? {
                max_wal_lsn = max_wal_lsn.max(crate::storage::wal::scan_segment_max_lsn(&path));
            }
        }
    }
    let tail_floor = max_wal_lsn.saturating_sub(BACKUP_WAL_IDENTITY_LSNS);
    // Decode only the segments that hold the last LSNs, one at a time. The backup's records are
    // only compared with the ledger's, and the restore verifies every backup file, so a segment
    // archived before at-rest encryption was enabled is read here too.
    let mut tail: Vec<crate::storage::wal::WalEntry> = Vec::new();
    crate::storage::wal::visit_wal_segments_above(
        backup_dir,
        tail_floor,
        u64::MAX,
        Some(key_ring),
        |entries| {
            for entry in entries {
                if entry.lsn > tail_floor && tail.last().is_none_or(|last| entry.lsn > last.lsn) {
                    tail.push(entry);
                }
            }
            Ok(())
        },
    )?;
    let mut lsn = tail.last().map_or(0, |entry| entry.lsn);
    let manifest = backup_dir.join("segments").join("MANIFEST");
    if manifest.is_file() {
        for line in fs::read_to_string(&manifest)?.lines() {
            if let Some(rest) = line.trim().strip_prefix("flushed_lsn=") {
                lsn = lsn.max(rest.parse::<u64>().unwrap_or(0));
            }
        }
    }
    Ok((lsn, tail))
}

/// The `DELETE USER` and `PURGE TRACE` records that the main WAL of `ledger_dir` holds above the
/// LSN of `backup_dir`, read one segment at a time. Refuses a history with a gap above that LSN,
/// a `PURGE TRACE` record above it without a purge timestamp, and, as signs of another database,
/// a history that ends before the backup's last WAL record or holds one of the backup's last WAL
/// LSNs with a different record. A ledger directory without WAL segment files gives an
/// unchecked, empty history, and the backup's WAL is then not read.
fn wal_erasures_after_backup(
    backup_dir: &Path,
    ledger_dir: &Path,
    key_ring: &KeyRing,
) -> Result<WalErasureHistory> {
    use crate::storage::wal::WalRecordType;
    if !crate::storage::wal::has_wal_segments(ledger_dir)? {
        return Ok(WalErasureHistory::default());
    }
    let (backup_lsn, backup_tail) = backup_wal_position(backup_dir, key_ring)?;
    let tail_start = backup_tail.first().map_or(backup_lsn, |entry| entry.lsn);
    let mut history = WalErasureHistory {
        checked: true,
        ..WalErasureHistory::default()
    };
    let mut seen_users: HashMap<String, usize> = HashMap::new();
    let mut seen_traces: HashMap<crate::model::ids::TraceId, usize> = HashMap::new();
    let mut seen_branch_only_traces: HashMap<crate::model::ids::TraceId, usize> = HashMap::new();
    // The highest LSN read so far. Segments are read in order and each holds ascending LSNs, so
    // a record at or below it repeats an LSN; the first copy is kept.
    let mut last_lsn = 0u64;
    let mut mismatch = false;
    let mut expected = backup_lsn.saturating_add(1);
    // The first refusal above the backup's LSN. It is returned only after the whole WAL has been
    // compared with the backup, so a ledger directory of another database is reported as such.
    let mut refusal: Option<DbError> = None;
    // Records at or below the backup's LSN are only compared with the backup, so a segment
    // archived before at-rest encryption was enabled may hold them. Every record above it is
    // acted on and must be authenticated.
    crate::storage::wal::visit_wal_segments_above(
        ledger_dir,
        tail_start.saturating_sub(1),
        backup_lsn,
        Some(key_ring),
        |entries| {
            for entry in entries {
                if entry.lsn <= last_lsn {
                    continue;
                }
                last_lsn = entry.lsn;
                // Compare only the LSNs both hold. A missing LSN above the backup is refused as
                // a gap below; one at or below it does not hide a later erasure.
                if let Ok(at) = backup_tail.binary_search_by_key(&entry.lsn, |backup| backup.lsn) {
                    let backup = &backup_tail[at];
                    mismatch |= backup.record_type != entry.record_type
                        || backup.payload != entry.payload;
                }
                if entry.lsn <= backup_lsn || refusal.is_some() {
                    continue;
                }
                if entry.lsn != expected {
                    refusal = Some(DbError::InvalidArgument(format!(
                        "the WAL in erasure ledger directory '{}' has no record at LSN {expected} (the next is at LSN {}), so the erasures run after the backup (LSN {backup_lsn}) cannot all be re-applied; pass a ledger directory whose wal/ and wal_archive/ hold every LSN after the backup, or a directory that holds only kms/shredded_keys.tae2 to re-apply the named-key shreds alone and then re-run the later DELETE USER and PURGE TRACE statements from your own records",
                        ledger_dir.display(),
                        entry.lsn
                    )));
                    continue;
                }
                expected = entry.lsn.saturating_add(1);
                let is_user = match entry.record_type {
                    WalRecordType::GdprPurgeUser => true,
                    WalRecordType::GdprPurgeTrace => false,
                    _ => continue,
                };
                let purge = match decode_gdpr_wal_payload(&entry.payload) {
                    Ok(Some(purge)) => purge,
                    Ok(None) => continue,
                    Err(err) => {
                        refusal = Some(err);
                        continue;
                    }
                };
                if is_user {
                    if purge.branch_only {
                        refusal = Some(DbError::Corruption(
                            "branch-only erase marker is invalid on GdprPurgeUser WAL record"
                                .into(),
                        ));
                        continue;
                    }
                    let uid = purge.target.to_owned();
                    let idx = *seen_users.entry(uid.clone()).or_insert_with(|| {
                        let i = history.users.len();
                        history.users.push((uid, Vec::new()));
                        i
                    });
                    record_branch_overlay_markers(
                        &mut history.users[idx].1,
                        purge.branch_overlay_markers,
                    );
                } else if matches!(purge.floor, None | Some(0)) {
                    // A Multi-Raft snapshot install writes a trace purge with floor 0 and then
                    // imports the trace's surviving spans again, and erasures replicated from a
                    // leader that did not stamp them carry no floor either. Re-running such a
                    // record as a full PURGE TRACE could erase spans that were never erased.
                    refusal = Some(DbError::InvalidArgument(format!(
                        "the WAL in erasure ledger directory '{}' holds a PURGE TRACE record at LSN {} for trace {} that carries no purge timestamp, as a Multi-Raft snapshot install writes before it imports the trace's surviving spans again; re-running it could erase spans that were never erased, so it is not re-applied. Pass a directory that holds only kms/shredded_keys.tae2 to re-apply the named-key shreds alone (or use restore_from_backup if the database never retired a named key), then re-run the later DELETE USER and PURGE TRACE statements from your own records",
                        ledger_dir.display(),
                        entry.lsn,
                        purge.target
                    )));
                } else if let Ok(trace_id) = crate::model::ids::TraceId::parse_flexible(purge.target)
                {
                    if purge.branch_only {
                        let idx = *seen_branch_only_traces.entry(trace_id).or_insert_with(|| {
                            let i = history.branch_only_traces.len();
                            history.branch_only_traces.push((trace_id, Vec::new()));
                            i
                        });
                        record_branch_overlay_markers(
                            &mut history.branch_only_traces[idx].1,
                            purge.branch_overlay_markers,
                        );
                    } else {
                        let idx = *seen_traces.entry(trace_id).or_insert_with(|| {
                            let i = history.traces.len();
                            history.traces.push((trace_id, Vec::new()));
                            i
                        });
                        record_branch_overlay_markers(
                            &mut history.traces[idx].1,
                            purge.branch_overlay_markers,
                        );
                    }
                }
            }
            Ok(())
        },
    )?;
    if let Some(last) = backup_tail.last()
        && (last_lsn < last.lsn || mismatch)
    {
        return Err(DbError::InvalidArgument(format!(
            "the WAL in erasure ledger directory '{}' does not match the backup, whose last WAL record is at LSN {}; pass the data directory the backup was taken from, or a directory that holds only its kms/shredded_keys.tae2 to re-apply the named-key shreds alone",
            ledger_dir.display(),
            last.lsn
        )));
    }
    match refusal {
        Some(err) => Err(err),
        None => Ok(history),
    }
}

impl ShreddedKeyRecord {
    pub(super) fn matches_receipt(&self, proof: &CryptoErasureProof) -> bool {
        !self.pending
            && self.key_name == proof.key_name
            && self.key_version == proof.key_version
            && self.cipher_suite == proof.cipher_suite
            && self.destroyed_key_fingerprint_blake3 == proof.destroyed_key_fingerprint_blake3
            && self.shredded_at_ns == proof.shredded_at_ns
            && self.affected_tables == proof.affected_tables
            && self.audit_chain_tip == proof.audit_chain_tip
    }
}

impl TrajectDb {
    /// Retire a name in this catalog. A retry completes an interrupted
    /// retirement, including one where the active slot has already gone.
    /// Pre-shred backups and independently held inputs remain outside scope.
    pub fn shred_named_encryption_key(&self, name: &str) -> Result<bool> {
        self.ensure_writable()?;
        self.require_audit_intent(None, "kms.shred_key")?;
        let guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let name = crate::crypto::aead::validate_named_key_name(name)?;
        let (ring, _) = self.ensure_named_key_ring()?;
        let Some(mut record) = self.reserve_and_remove(&guard, &ring, &name)? else {
            if let Some(current_step) = crate::cluster::multi_raft::peek_raft_apply_step() {
                let map = self
                    .shredded_keys
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if map
                    .get(&name)
                    .is_some_and(|rec| !rec.pending && rec.raft_apply == Some(current_step))
                {
                    return Ok(true);
                }
            }
            return Ok(false);
        };

        // A durable pending reservation survives failures in any of these
        // steps. Repeating the cleanup operations is safe on retry.
        // Gate only the flush_table loop on LEVEL_RETIRED_KEY_MAINTENANCE so level-1 SHRED
        // preserves pre-level-2 behavior; once durable retirement completes (`pending = false`),
        // mark the key in `custom_tables` unconditionally so the in-memory set matches the
        // durable ledger across restarts and subsequent level-2 maintenance entries.
        let allow_retired_maintenance = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_RETIRED_KEY_MAINTENANCE,
        );
        let was_retired = self.is_named_key_retired(&name);
        struct RetiredKeyRollback<'a> {
            ct: &'a crate::storage::custom_tables::CustomTableStore,
            name: &'a str,
            active: bool,
        }
        impl Drop for RetiredKeyRollback<'_> {
            fn drop(&mut self) {
                if self.active {
                    self.ct.unmark_retired_named_key(self.name);
                }
            }
        }
        let mut rollback = RetiredKeyRollback {
            ct: &self.custom_tables,
            name: &name,
            active: false,
        };
        if allow_retired_maintenance && !was_retired {
            self.custom_tables.mark_retired_named_key(&name);
            rollback.active = true;
        }
        self.custom_tables.try_purge_memtables_for_key(&name)?;
        if allow_retired_maintenance {
            // Flush affected tables so unencrypted & active-key columns are checkpointed into
            // `.ctseg` (omitting the shredded column) and custom-table WAL frames are truncated
            // cleanly.
            for table_name in &record.affected_tables {
                match self.custom_tables.flush_table(table_name) {
                    Ok(()) | Err(DbError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        {
            let db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.data_generation.fetch_add(1, Ordering::SeqCst);
            db.query_cache
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .clear();
        }
        record.memtables_zeroized = true;
        record.query_cache_invalidated = true;
        record.shredded_at_ns = now_unix_nanos();
        let actor = current_audit_actor();
        let audit = self.audit_logger.log_event(
            &actor,
            &actor,
            "*",
            "kms.crypto_erasure",
            format!(
                "key={name},version={},cipher={},tables={}",
                record.key_version,
                record.cipher_suite,
                record.affected_tables.len()
            ),
            "shredded",
        )?;
        record.audit_chain_tip = decode_hex_32(&audit.entry_hash)
            .ok_or_else(|| DbError::Storage("invalid audit receipt for erasure".into()))?;
        record.pending = false;
        record.raft_apply = crate::cluster::multi_raft::peek_raft_apply_step();
        self.save_retirement(&guard, &ring, record)?;
        rollback.active = false;
        self.custom_tables.mark_retired_named_key(&name);
        Ok(true)
    }

    fn reserve_and_remove(
        &self,
        guard: &std::sync::MutexGuard<'_, ()>,
        ring: &KeyRing,
        name: &str,
    ) -> Result<Option<ShreddedKeyRecord>> {
        if !ring.has_named_key(name)? {
            let map = self
                .shredded_keys
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            return Ok(map.get(name).filter(|record| record.pending).cloned());
        }
        let info = ring
            .list_named_keys()?
            .into_iter()
            .find(|key| key.name == name)
            .ok_or_else(|| DbError::NotFound(format!("encryption key '{name}' not found")))?;
        let affected_tables = self
            .custom_tables
            .list_tables()?
            .into_iter()
            .filter(|schema| {
                schema.columns.iter().any(|col| {
                    matches!(
                        &col.encryption,
                        Some(crate::storage::custom_tables::ColumnEncryption::NamedKey(k)) if k == name
                    )
                })
            })
            .map(|schema| schema.name)
            .collect();
        let record = ShreddedKeyRecord {
            pending: true,
            key_name: name.to_owned(),
            key_version: info.active_kid,
            cipher_suite: info.cipher_suite.as_str().to_owned(),
            destroyed_key_fingerprint_blake3: ring.named_key_public_fingerprint(name)?,
            affected_tables,
            affected_shard_ids: vec![0],
            shredded_at_ns: 0,
            memtables_zeroized: false,
            query_cache_invalidated: false,
            audit_chain_tip: [0; 32],
            raft_apply: None,
        };
        self.save_retirement(guard, ring, record.clone())?;
        // Commit the smaller vault before changing the live ring. If this
        // fails, both still have the old slot and SHRED can be retried.
        ring.commit_named_key_change(
            |staged| {
                if !staged.shred_named_key(name)? {
                    return Err(DbError::NotFound(format!(
                        "encryption key '{name}' not found"
                    )));
                }
                Ok(record.key_version)
            },
            |staged| self.persist_named_keys_if_master(guard, staged, &self.storage_root),
        )?;
        Ok(Some(record))
    }

    fn save_retirement(
        &self,
        _guard: &std::sync::MutexGuard<'_, ()>,
        ring: &KeyRing,
        record: ShreddedKeyRecord,
    ) -> Result<()> {
        let mut records = self
            .shredded_keys
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut staged = records.clone();
        staged.insert(record.key_name.clone(), record);
        persist_shredded_keys_file(&self.storage_root, Some(ring), true, &staged)?;
        // A directory sync failure must stop retirement before removing the
        // active slot. Completed receipts are only published after sync.
        crate::storage::kernel_io::sync_dir(self.storage_root.join("kms"))?;
        *records = staged;
        Ok(())
    }

    /// Restore a verified backup into `config.data_dir` and re-apply the named-key shreds
    /// recorded in the erasure ledger of the data directory `ledger_data_dir`, and the
    /// `DELETE USER` and `PURGE TRACE` statements its WAL recorded after the backup, before the
    /// restored copy serves any query.
    ///
    /// The ledger is that directory's sealed `kms/shredded_keys.tae2`; a plaintext
    /// `kms/shredded_keys.json` is refused. It is read and authenticated with the master key
    /// from `config` (`key_ring` or `encryption_key`) before anything is restored, so a ledger
    /// that fails authentication refuses the restore and leaves the target untouched. The
    /// backup and the ledger must be sealed under the same master key. A directory without
    /// `kms/shredded_keys.tae2` (a database that never retired a named key) is accepted when it
    /// holds WAL segment files, and then has no named-key shreds to re-apply; a directory with
    /// neither is refused.
    ///
    /// These are refused with `InvalidArgument` before the target is written: a `config`
    /// without a master key, a read-only or stateless `config`, and a ledger directory that is
    /// the target, contains it or sits inside it (the restore would replace the ledger). To
    /// restore over the live node, first copy its `kms/shredded_keys.tae2`, `wal/` and
    /// `wal_archive/` to the same paths under another directory outside the target and pass
    /// that directory.
    ///
    /// For every name in the ledger that the restored catalog has not already retired, the
    /// restored copy records a retirement and, when the restored vault still holds that key,
    /// removes it, as `SHRED ENCRYPTION KEY` does. Each re-application writes a
    /// `kms.crypto_erasure` audit event in the restored copy, so `PROVE ERASURE` there issues a
    /// receipt bound to the restore. A ledger record that was still pending is completed.
    ///
    /// `DELETE USER` and `PURGE TRACE` statements run after the backup are re-applied from the
    /// main WAL of the ledger directory (`wal/` and `wal_archive/`): every `DELETE USER` and
    /// `PURGE TRACE` record above the backup's LSN, including erasures this node applied as a
    /// replica, is run again on the restored copy, once per user ID or trace ID, before it
    /// serves any query. Erasures the backup already contains are not run again, so data written
    /// after them stays. The backup's LSN is the highest of its WAL records and its columnar
    /// `flushed_lsn`. These are refused with `InvalidArgument` before the target is written: a
    /// ledger WAL history that has a gap above the backup's LSN (for example older
    /// `wal_archive/` segments pruned by the archive caps), and a ledger WAL that ends before the
    /// backup's last WAL record or differs from the backup's last 64 WAL LSNs where both hold
    /// them, which means the ledger directory is not the database the backup was taken from. A
    /// `PURGE TRACE` record above the backup's LSN that carries no purge timestamp is refused the
    /// same way: a Multi-Raft snapshot install writes one for a trace whose surviving spans it
    /// then imports again, as do replicated erasures from a release that did not stamp them, so
    /// re-running it could erase spans that were never erased. Under a key ring, records at or
    /// below the backup's LSN may come from a whole-plaintext segment archived before at-rest
    /// encryption was enabled, and are only compared with the backup; every record above it must
    /// be encrypted. To re-apply only the named-key shreds after such a refusal, pass a directory
    /// that holds only `kms/shredded_keys.tae2` and re-run the later erasures by hand. A ledger
    /// directory with no WAL segment files, such as a copy of only `kms/shredded_keys.tae2`,
    /// re-applies the named-key shreds only and does not read the backup's WAL; the report then
    /// sets `erasure_history_checked` to `false` and a warning is logged.
    /// Erasures recorded after the ledger directory's last WAL record are not known to it.
    ///
    /// The restored files are installed together with a marker file,
    /// `kms/.erasure_reapply_pending`. [`Self::open`] refuses a directory that carries it; only
    /// the open this call makes itself proceeds. The marker is removed after the last
    /// retirement and erasure is saved and the restored copy's WAL, which holds the re-applied
    /// erasures, is synced to disk. If this call returns an error, or the process or the machine
    /// stops, before that, run this call again. Releases that predate the marker do not check it.
    ///
    /// [`Self::restore_from_backup`] re-applies nothing and logs a warning that says so.
    pub fn restore_from_backup_with_erasure_ledger(
        backup_dir: impl AsRef<Path>,
        ledger_data_dir: impl AsRef<Path>,
        config: DbConfig,
    ) -> Result<ErasureAwareRestoreReport> {
        let (ledger, history, restore) = Self::restore_marked_for_erasure_reapply(
            backup_dir.as_ref(),
            ledger_data_dir.as_ref(),
            &config,
        )?;
        if !history.checked {
            eprintln!(
                "[trajectdb] warning: erasure ledger directory '{}' has no WAL segments; DELETE USER and PURGE TRACE run after the backup are not re-applied to '{}'",
                ledger_data_dir.as_ref().display(),
                config.data_dir.display()
            );
        }
        let marker = config.data_dir.join(ERASURE_REAPPLY_PENDING);
        let db = TrajectDb::open_inner(config, true)?;
        let (erasures_reapplied, names_reserved) = db.reapply_shredded_key_records(ledger)?;
        for (user_id, branch_markers) in &history.users {
            if user_id.is_empty() {
                db.delete_user_data_legacy_empty()?;
            } else {
                db.delete_user_data_for_erasure_restore(user_id, branch_markers)?;
            }
        }
        for (trace_id, branch_markers) in &history.traces {
            if trace_id.is_zero() {
                db.purge_trace_legacy_zero()?;
            } else {
                db.purge_trace_for_erasure_restore(trace_id, branch_markers)?;
            }
        }
        for (trace_id, branch_markers) in &history.branch_only_traces {
            if !trace_id.is_zero() {
                db.purge_trace_branch_overlays_for_erasure_restore(trace_id, branch_markers)?;
            }
        }
        // Flush eval tombstones when a legacy zero-trace purge ran: WAL replay skips zero-trace
        // `GdprPurgeTrace` records for `dev` parity, so flushing before removing the marker keeps
        // those tombstones durable across reopen.
        if history.traces.iter().any(|(t, _)| t.is_zero()) {
            db.flush()?;
        }
        // Removing the marker is the commit point. The re-applied erasures are WAL records that
        // the configured sync mode may not have written to disk yet, and replay restores them
        // only from disk, so sync the WAL first.
        db.sync_wal()?;
        fs::remove_file(&marker)?;
        crate::storage::kernel_io::sync_dir(db.storage_root.join("kms"))?;
        drop(db);
        let mut distinct_traces: std::collections::HashSet<crate::model::ids::TraceId> =
            history.traces.iter().map(|(t, _)| *t).collect();
        distinct_traces.extend(history.branch_only_traces.iter().map(|(t, _)| *t));
        Ok(ErasureAwareRestoreReport {
            restore,
            erasures_reapplied,
            names_reserved,
            user_erasures_reapplied: history.users.len(),
            trace_purges_reapplied: distinct_traces.len(),
            erasure_history_checked: history.checked,
        })
    }

    // Checks every input and loads the ledger and the later WAL erasures before anything is
    // written, then restores the backup with the pending-reapply marker installed together
    // with the restored files.
    fn restore_marked_for_erasure_reapply(
        backup_dir: &Path,
        ledger_dir: &Path,
        config: &DbConfig,
    ) -> Result<StagedErasureRestore> {
        if config.read_only || config.stateless_s3.is_some() {
            return Err(DbError::InvalidArgument(
                "restore with an erasure ledger needs a writable local data directory; read-only and stateless configurations are refused".into(),
            ));
        }
        let key_ring = config
            .resolved_key_ring()
            .filter(KeyRing::has_master_key)
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "restore with an erasure ledger needs the master key (key_ring or encryption_key) that seals the backup and the ledger".into(),
                )
            })?;
        // Without the sealed ledger file the named-key ledger is empty, as in a database that
        // never retired a named key, and the WAL still carries the later erasures. A plaintext
        // ledger, or a directory with neither, is refused.
        let kms_dir = ledger_dir.join("kms");
        if !kms_dir.join("shredded_keys.tae2").is_file() {
            if kms_dir.join("shredded_keys.json").exists() {
                return Err(DbError::InvalidArgument(format!(
                    "erasure ledger directory '{}' holds a plaintext kms/shredded_keys.json, which is not accepted; the ledger must be the sealed kms/shredded_keys.tae2",
                    ledger_dir.display()
                )));
            }
            if !crate::storage::wal::has_wal_segments(ledger_dir)? {
                return Err(DbError::InvalidArgument(format!(
                    "no sealed erasure ledger (kms/shredded_keys.tae2) and no WAL segment files (wal/, wal_archive/) in '{}'",
                    ledger_dir.display()
                )));
            }
        }
        let ledger_canon = fs::canonicalize(ledger_dir)?;
        let target_canon = crate::storage::backup::resolve_canonical_best_effort(&config.data_dir)?;
        if ledger_canon.starts_with(&target_canon) || target_canon.starts_with(&ledger_canon) {
            return Err(DbError::InvalidArgument(format!(
                "erasure ledger directory '{}' overlaps restore target '{}', and the restore would replace the ledger; copy kms/shredded_keys.tae2, wal/ and wal_archive/ into a directory outside the target and pass that",
                ledger_dir.display(),
                config.data_dir.display()
            )));
        }
        let ledger = load_shredded_keys_file(ledger_dir, Some(&key_ring))?;
        let history = wal_erasures_after_backup(backup_dir, ledger_dir, &key_ring)?;
        let restore = crate::storage::backup::restore_backup_with_marker(
            backup_dir,
            &config.data_dir,
            Some(ERASURE_REAPPLY_PENDING),
        )?;
        Ok((ledger, history, restore))
    }

    // Returns (keys removed from the vault, names only reserved).
    fn reapply_shredded_key_records(
        &self,
        ledger: BTreeMap<String, ShreddedKeyRecord>,
    ) -> Result<(usize, usize)> {
        self.ensure_writable()?;
        self.require_audit_intent(None, "kms.shred_key")?;
        let guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (ring, _) = self.ensure_named_key_ring()?;
        let (mut reapplied, mut reserved) = (0usize, 0usize);
        for (name, ledger_record) in ledger {
            let has_key = ring.has_named_key(&name)?;
            let retired_here = self
                .shredded_keys
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .get(&name)
                .is_some_and(|record| !record.pending);
            if retired_here && !has_key {
                continue;
            }
            // Reserve the name durably before removing key material, as SHRED does.
            let mut record = ledger_record;
            record.pending = true;
            self.save_retirement(&guard, &ring, record.clone())?;
            if has_key {
                let version = record.key_version;
                ring.commit_named_key_change(
                    |staged| {
                        staged.shred_named_key(&name)?;
                        Ok(version)
                    },
                    |staged| self.persist_named_keys_if_master(&guard, staged, &self.storage_root),
                )?;
            }
            // As SHRED does, purge for every re-applied record, including a pending one whose
            // key is already gone, before the receipt records the memtables as zeroized.
            let allow_retired_maintenance = crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_RETIRED_KEY_MAINTENANCE,
            );
            struct ReapplyRetiredKeyRollback<'a> {
                ct: &'a crate::storage::custom_tables::CustomTableStore,
                name: &'a str,
                active: bool,
            }
            impl Drop for ReapplyRetiredKeyRollback<'_> {
                fn drop(&mut self) {
                    if self.active {
                        self.ct.unmark_retired_named_key(self.name);
                    }
                }
            }
            let mut rollback = ReapplyRetiredKeyRollback {
                ct: &self.custom_tables,
                name: &name,
                active: false,
            };
            if allow_retired_maintenance && !retired_here {
                self.custom_tables.mark_retired_named_key(&name);
                rollback.active = true;
            }
            self.custom_tables.try_purge_memtables_for_key(&name)?;
            if allow_retired_maintenance {
                for table_name in &record.affected_tables {
                    match self.custom_tables.flush_table(table_name) {
                        Ok(()) | Err(DbError::NotFound(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            record.memtables_zeroized = true;
            record.query_cache_invalidated = true;
            record.shredded_at_ns = now_unix_nanos();
            let actor = current_audit_actor();
            let audit = self.audit_logger.log_event(
                &actor,
                &actor,
                "*",
                "kms.crypto_erasure",
                format!(
                    "key={name},version={},cipher={},tables={},source=erasure_ledger",
                    record.key_version,
                    record.cipher_suite,
                    record.affected_tables.len()
                ),
                "reapplied",
            )?;
            record.audit_chain_tip = decode_hex_32(&audit.entry_hash)
                .ok_or_else(|| DbError::Storage("invalid audit receipt for erasure".into()))?;
            record.pending = false;
            self.save_retirement(&guard, &ring, record)?;
            rollback.active = false;
            self.custom_tables.mark_retired_named_key(&name);
            if has_key {
                reapplied += 1;
            } else {
                reserved += 1;
            }
        }
        if reapplied + reserved > 0 {
            let db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.data_generation.fetch_add(1, Ordering::SeqCst);
            db.query_cache
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .clear();
        }
        Ok((reapplied, reserved))
    }
}

/// Outcome of [`TrajectDb::restore_from_backup_with_erasure_ledger`].
#[derive(Debug, Clone)]
pub struct ErasureAwareRestoreReport {
    /// The verified restore.
    pub restore: BackupReport,
    /// Named keys that the restored vault still held and the ledger records as shredded;
    /// they were removed before the restored copy served any query.
    pub erasures_reapplied: usize,
    /// Ledger names the restored catalog had no key for; they are now reserved as retired.
    pub names_reserved: usize,
    /// User IDs whose `DELETE USER` the ledger directory's WAL recorded after the backup; each
    /// was erased again before the restored copy served any query.
    pub user_erasures_reapplied: usize,
    /// Trace IDs whose `PURGE TRACE` the ledger directory's WAL recorded after the backup; each
    /// was purged again before the restored copy served any query.
    pub trace_purges_reapplied: usize,
    /// `true` when the ledger directory had WAL segments and its history above the backup's
    /// LSN was read without a gap. `false` when it had no WAL segment files: then only the
    /// named-key shreds were re-applied.
    pub erasure_history_checked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tra99_signed_receipts_match_only_their_local_event() {
        // Two independent catalogs can retire the same display name. Use
        // their real, unmodified receipts to exercise the metadata comparison.
        let retire = || {
            let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, [0x31; 32]));
            let db = TrajectDb::open(cfg).unwrap();
            db.query("CREATE ENCRYPTION KEY 'sample'").unwrap();
            db.query("SHRED ENCRYPTION KEY 'sample'").unwrap();
            let proof = db.prove_erasure("sample").unwrap();
            let record = db.shredded_keys.read().unwrap()["sample"].clone();
            drop(db);
            fs::remove_dir_all(dir).unwrap();
            (record, proof)
        };
        let (first, a) = retire();
        let (second, b) = retire();
        assert!(first.matches_receipt(&a));
        assert!(second.matches_receipt(&b));
        assert!(!second.matches_receipt(&a));
        assert!(!first.matches_receipt(&b));
    }

    /// A restore that stops right after the restored files are installed, as a crash there
    /// would, leaves the marker in the target, so plain and read-only opens refuse it. Running
    /// the call again re-applies the shred and removes the marker.
    #[test]
    fn interrupted_erasure_reapply_blocks_plain_open_until_rerun() {
        fn config_for(path: &Path) -> DbConfig {
            let mut config = DbConfig::new(path);
            config.key_ring = Some(KeyRing::new(1, [0x27; 32]));
            config
        }
        let root = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let live = root.join("live");
        let backup = root.join("backup");
        {
            let db = TrajectDb::open(config_for(&live)).unwrap();
            db.query("CREATE ENCRYPTION KEY 'pii'").unwrap();
            db.query(
                "CREATE TABLE t (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE = MergeTree ORDER BY id",
            )
            .unwrap();
            db.query("INSERT INTO t VALUES (1, 'CANARY')").unwrap();
            db.custom_tables().flush_table("t").unwrap();
            db.backup_to(&backup).unwrap();
            db.query("SHRED ENCRYPTION KEY 'pii'").unwrap();
        }
        let target = root.join("restored");
        TrajectDb::restore_marked_for_erasure_reapply(&backup, &live, &config_for(&target))
            .unwrap();
        assert!(target.join(ERASURE_REAPPLY_PENDING).is_file());
        assert!(matches!(
            TrajectDb::open(config_for(&target)),
            Err(DbError::Storage(m)) if m.contains("erasure ledger")
        ));
        let mut read_only = config_for(&target);
        read_only.read_only = true;
        assert!(matches!(
            TrajectDb::open(read_only),
            Err(DbError::Storage(m)) if m.contains("erasure ledger")
        ));

        let report =
            TrajectDb::restore_from_backup_with_erasure_ledger(&backup, &live, config_for(&target))
                .unwrap();
        assert_eq!(report.erasures_reapplied, 1);
        assert!(!target.join(ERASURE_REAPPLY_PENDING).exists());
        let restored = TrajectDb::open(config_for(&target)).unwrap();
        assert!(restored.query("SELECT s FROM t").is_err());
        assert!(restored.list_named_encryption_keys().unwrap().is_empty());
        drop(restored);
        fs::remove_dir_all(root).unwrap();
    }

    /// A `PURGE TRACE` record without a purge timestamp above the backup, as a Multi-Raft
    /// snapshot install writes before it imports the trace's surviving spans again, refuses the
    /// restore before the target is written instead of being re-run as a full purge.
    #[test]
    fn untimestamped_trace_purge_after_backup_refuses_restore() {
        let key_ring = KeyRing::new(1, [0x29; 32]);
        let config_for = |path: &Path| {
            let mut config = DbConfig::new(path);
            config.key_ring = Some(key_ring.clone());
            config
        };
        let root = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let live = root.join("live");
        let backup = root.join("backup");
        let trace_id = TraceId::new_random();
        {
            let db = TrajectDb::open(config_for(&live)).unwrap();
            db.ingest_spans(vec![Span {
                trace_id,
                span_id: SpanId::new_random(),
                ..Span::default()
            }])
            .unwrap();
            db.backup_to(&backup).unwrap();
            // Snapshot reconciliation, with no keys still held by the leader.
            db.purge_trace_except(&trace_id, Some(&HashSet::new()))
                .unwrap();
        }
        let mut floors = Vec::new();
        crate::storage::wal::visit_wal_segments_above(&live, 0, 0, Some(&key_ring), |entries| {
            for entry in entries {
                if entry.record_type == crate::storage::wal::WalRecordType::GdprPurgeTrace {
                    floors.push(decode_gdpr_wal_payload(&entry.payload).unwrap().unwrap().floor);
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(floors, vec![Some(0)]);

        let target = root.join("restored");
        let result =
            TrajectDb::restore_from_backup_with_erasure_ledger(&backup, &live, config_for(&target));
        assert!(
            matches!(&result, Err(DbError::InvalidArgument(m)) if m.contains("carries no purge timestamp")),
            "an untimestamped trace purge must refuse the restore, got {result:?}"
        );
        assert!(!target.exists(), "a refused restore must not write the target");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tra99_retry_after_vault_commit_without_completed_receipt() {
        let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let open = || {
            let mut config = DbConfig::new(&dir);
            config.key_ring = Some(KeyRing::new(1, [0x18; 32]));
            TrajectDb::open(config).unwrap()
        };
        {
            let db = open();
            db.query("CREATE ENCRYPTION KEY 'sample'").unwrap();
            let guard = db.kms_vault_lock.lock().unwrap();
            let (ring, _) = db.ensure_named_key_ring().unwrap();
            let pending = db
                .reserve_and_remove(&guard, &ring, "sample")
                .unwrap()
                .unwrap();
            assert!(pending.pending);
            // End the process-lifetime scope before finalization.
        }
        {
            let db = open();
            assert!(db.list_named_encryption_keys().unwrap().is_empty());
            assert!(matches!(
                db.query("CREATE ENCRYPTION KEY 'sample'"),
                Err(DbError::InvalidArgument(m)) if m.contains("retired")
            ));
            assert!(matches!(
                db.prove_erasure("sample"),
                Err(DbError::InvalidArgument(m)) if m.contains("pending")
            ));
            db.query("SHRED ENCRYPTION KEY 'sample'").unwrap();
        }
        {
            let db = open();
            let receipt = db.prove_erasure("sample").unwrap();
            assert_eq!(receipt.key_version, 1);
            assert!(!db.shred_named_encryption_key("sample").unwrap());
            assert_eq!(
                db.prove_erasure("sample").unwrap().audit_chain_tip,
                receipt.audit_chain_tip
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// A process crash or restart mid-SHRED (after `reserve_and_remove` persisted a `pending = true`
    /// ledger record and removed the key from the vault, while custom-table WAL frames sealed under
    /// that key still sit on disk) must reopen cleanly via `wal_replay_retired_named_keys`, keep the
    /// pending key out of the post-open `retired_named_keys` maintenance set, preserve unencrypted
    /// columns, and allow retrying `SHRED ENCRYPTION KEY` to finalize the retirement.
    #[test]
    fn mid_shred_crash_restart_with_custom_table_wal_reopens_and_completes_shred() {
        let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let open = || {
            let mut config = DbConfig::new(&dir);
            config.key_ring = Some(KeyRing::new(1, [0x42; 32]));
            TrajectDb::open(config).unwrap()
        };
        {
            let db = open();
            db.query("CREATE ENCRYPTION KEY 'pii'").unwrap();
            db.query(
                "CREATE TABLE ct_mid_shred (id Int64, label String, secret String ENCRYPTED WITH KEY 'pii') ENGINE = MergeTree ORDER BY id",
            )
            .unwrap();
            db.query("INSERT INTO ct_mid_shred VALUES (1, 'alpha', 's1'), (2, 'beta', 's2')")
                .unwrap();
            // Simulate a crash right after vault key removal while the pending retirement record is
            // durable and the unflushed custom-table WAL still contains frames sealed under 'pii'.
            let guard = db.kms_vault_lock.lock().unwrap();
            let (ring, _) = db.ensure_named_key_ring().unwrap();
            let pending = db
                .reserve_and_remove(&guard, &ring, "pii")
                .unwrap()
                .expect("pending reservation created");
            assert!(pending.pending);
        }
        {
            // Reopen must succeed even though 'pii' is pending and no longer in the vault.
            let db = open();
            assert!(
                !db.is_named_key_retired("pii"),
                "pending retirement must not report as committed retired"
            );
            assert!(
                !db.custom_tables().is_retired_named_key("pii"),
                "pending retirement must not enter the post-open retired_named_keys maintenance set"
            );
            let visible = db
                .query("SELECT id, label FROM ct_mid_shred ORDER BY id")
                .unwrap();
            assert_eq!(visible.rows.len(), 2);
            assert_eq!(visible.rows[0][1].as_str(), Some("alpha"));
            assert_eq!(visible.rows[1][1].as_str(), Some("beta"));
            assert!(
                db.query("SELECT secret FROM ct_mid_shred").is_err(),
                "shredded column must remain unreadable after mid-SHRED reopen"
            );
            assert!(matches!(
                db.prove_erasure("pii"),
                Err(DbError::InvalidArgument(m)) if m.contains("pending")
            ));

            // Retrying SHRED completes the pending retirement and flushes affected tables.
            db.query("SHRED ENCRYPTION KEY 'pii'").unwrap();
            assert!(db.is_named_key_retired("pii"));
            assert!(db.custom_tables().is_retired_named_key("pii"));
            let receipt = db.prove_erasure("pii").unwrap();
            assert_eq!(receipt.key_version, 1);
        }
        {
            // A subsequent restart sees the committed retirement and keeps unencrypted columns.
            let db = open();
            assert!(db.is_named_key_retired("pii"));
            assert!(db.custom_tables().is_retired_named_key("pii"));
            let visible = db
                .query("SELECT id, label FROM ct_mid_shred ORDER BY id")
                .unwrap();
            assert_eq!(visible.rows.len(), 2);
            assert!(db.query("SELECT secret FROM ct_mid_shred").is_err());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shredded_key_record_raft_apply_json_roundtrip_and_compat() {
        let base = ShreddedKeyRecord {
            pending: false,
            key_name: "k".into(),
            key_version: 2,
            cipher_suite: "AES256_GCM".into(),
            destroyed_key_fingerprint_blake3: [0x11; 32],
            shredded_at_ns: 123_456_789,
            affected_tables: vec!["t".into()],
            affected_shard_ids: vec![0],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: [0x22; 32],
            raft_apply: None,
        };

        // When unset, `to_json` omits `raft_apply` and `from_json` reads `None`.
        let v_none = base.to_json();
        assert!(v_none.get("raft_apply").is_none());
        let parsed_none = ShreddedKeyRecord::from_json(&v_none).unwrap();
        assert_eq!(parsed_none.raft_apply, None);

        // When set, `to_json` writes `[shard_id, log_index, step]` and round-trips cleanly.
        let mut with_step = base.clone();
        with_step.raft_apply = Some((3, 42, 65_537));
        let v_some = with_step.to_json();
        assert_eq!(
            v_some.get("raft_apply"),
            Some(&JsonValue::Array(vec![
                JsonValue::Int(3),
                JsonValue::Int(42),
                JsonValue::Int(65_537),
            ]))
        );
        let parsed_some = ShreddedKeyRecord::from_json(&v_some).unwrap();
        assert_eq!(parsed_some.raft_apply, Some((3, 42, 65_537)));

        // Malformed or unexpected `raft_apply` values parse as `None` without failing open.
        let odd_values = [
            JsonValue::Null,
            JsonValue::Bool(true),
            JsonValue::Int(1),
            JsonValue::String("0,1,2".into()),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Array(vec![]),
            JsonValue::Array(vec![JsonValue::Int(0), JsonValue::Int(1)]),
            JsonValue::Array(vec![
                JsonValue::Int(0),
                JsonValue::Int(1),
                JsonValue::Int(2),
                JsonValue::Int(3),
            ]),
            JsonValue::Array(vec![JsonValue::Int(-1), JsonValue::Int(1), JsonValue::Int(1)]),
            JsonValue::Array(vec![JsonValue::Int(0), JsonValue::Int(-1), JsonValue::Int(1)]),
            JsonValue::Array(vec![JsonValue::Int(0), JsonValue::Int(1), JsonValue::Int(-1)]),
            JsonValue::Array(vec![
                JsonValue::Int(i64::from(u32::MAX) + 1),
                JsonValue::Int(1),
                JsonValue::Int(1),
            ]),
            JsonValue::Array(vec![
                JsonValue::Int(0),
                JsonValue::Int(1),
                JsonValue::Int(i64::from(u32::MAX) + 1),
            ]),
            JsonValue::Array(vec![
                JsonValue::String("0".into()),
                JsonValue::Int(1),
                JsonValue::Int(1),
            ]),
            JsonValue::Array(vec![
                JsonValue::Float(0.0),
                JsonValue::Int(1),
                JsonValue::Int(1),
            ]),
        ];
        for odd in odd_values {
            let mut obj = v_none.as_object().unwrap().clone();
            obj.insert("raft_apply".into(), odd);
            let parsed = ShreddedKeyRecord::from_json(&JsonValue::Object(obj)).unwrap();
            assert_eq!(parsed.raft_apply, None);
        }
    }
}
