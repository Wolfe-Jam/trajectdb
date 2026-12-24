//! A catalog lookup returns a handle, not a lock on the catalog. Writers
//! serialize per table. Readers pin an immutable state across callbacks and
//! disk I/O. Only whole-store replacements, key changes and backups need a
//! maintenance barrier. Lock order: maintenance, DDL, writer, publication.
use super::{DbError, HashMap, HashSet, PathBuf, Result, TableState, remove_ctseg_and_sidecars};
use std::{
    ops::{Deref, DerefMut},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
};

/// Shared count of table state changes (`TRA-392`). Every change to a published table state,
/// and every table added, renamed, dropped or replaced, bumps it once the change is visible.
/// Readers of the count may therefore assume that every change it counts is already in the
/// states they read afterwards.
type WriteCounter = Arc<AtomicU64>;

fn bump(writes: &AtomicU64) {
    writes.fetch_add(1, AtomicOrdering::AcqRel);
}

fn poison<T>(e: std::sync::PoisonError<T>) -> DbError {
    DbError::LockPoisoned(e.to_string())
}
fn missing(name: &str) -> DbError {
    DbError::NotFound(format!("custom table '{name}' not found"))
}

#[derive(Default)]
struct Pins {
    count: usize,
    retired: Vec<PathBuf>,
}

pub(super) struct Slot {
    // Rewrites and schema changes exclude one another. Appends may proceed
    // while a flush or compaction builds its immutable files.
    rewrite: Mutex<()>,
    building: std::sync::atomic::AtomicBool,
    writer: Mutex<()>,
    published: RwLock<Option<Arc<TableState>>>,
    pins: Mutex<Pins>,
    drained: Condvar,
    // Set once a caller waits, or is about to wait, for every pin of this slot to drop. A long
    // pin holder (a snapshot export) checks it and releases its pin early.
    release_requested: std::sync::atomic::AtomicBool,
    /// The registry's change counter.
    writes: WriteCounter,
}

impl Slot {
    #[cfg(test)]
    fn new(state: TableState) -> Self {
        Self::with_writes(state, WriteCounter::default())
    }

    fn with_writes(state: TableState, writes: WriteCounter) -> Self {
        Self {
            rewrite: Mutex::new(()),
            building: std::sync::atomic::AtomicBool::new(false),
            writer: Mutex::new(()),
            published: RwLock::new(Some(Arc::new(state))),
            pins: Mutex::default(),
            drained: Condvar::new(),
            release_requested: std::sync::atomic::AtomicBool::new(false),
            writes,
        }
    }

    fn request_release(&self) {
        self.release_requested
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Pin the slot's published state. Callers must already hold a maintenance read gate
    /// (for example via [`Ddl`] or [`Registry::lookup`]).
    pub(super) fn snapshot(self: &Arc<Self>) -> Result<Option<Snapshot>> {
        let published = self.published.read().map_err(poison)?;
        let Some(state) = published.as_ref() else {
            return Ok(None);
        };
        self.pins.lock().map_err(poison)?.count += 1;
        Ok(Some(Snapshot {
            slot: self.clone(),
            state: state.clone(),
        }))
    }

    // Caller has the DDL latch and this slot's writer lock. Stop new pins
    // before reusing directory paths. Never wait while holding the name map.
    fn drain(&self) {
        self.request_release();
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        while pins.count > 0 {
            pins = self.drained.wait(pins).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn publish(&self, mut state: TableState) {
        let retired = std::mem::take(&mut state.retired_files);
        *self.published.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(state));
        bump(&self.writes);
        if !retired.is_empty() {
            let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
            if pins.count > 0 {
                pins.retired.extend(retired);
            } else {
                drop(pins);
                for p in retired {
                    remove_ctseg_and_sidecars(&p);
                }
            }
        }
    }
}

pub(super) struct Snapshot {
    slot: Arc<Slot>,
    state: Arc<TableState>,
}
impl Deref for Snapshot {
    type Target = TableState;
    fn deref(&self) -> &TableState {
        &self.state
    }
}
impl Snapshot {
    /// Whether a DROP, RENAME or replacement of this table, or a whole-store maintenance
    /// operation, waits for this pin. A caller that holds a pin for long should drop it soon.
    pub fn release_requested(&self) -> bool {
        self.slot
            .release_requested
            .load(std::sync::atomic::Ordering::Acquire)
    }
}
impl Drop for Snapshot {
    fn drop(&mut self) {
        let mut pins = self.slot.pins.lock().unwrap_or_else(|e| e.into_inner());
        pins.count -= 1;
        if pins.count == 0 {
            for p in pins.retired.drain(..) {
                remove_ctseg_and_sidecars(&p);
            }
            self.slot.drained.notify_all();
        }
    }
}

#[derive(Default)]
struct Index {
    exact: HashMap<String, Arc<Slot>>,
    folded: HashMap<String, HashSet<String>>,
}
impl Index {
    fn insert(&mut self, name: String, state: TableState, writes: &WriteCounter) {
        self.folded
            .entry(name.to_ascii_lowercase())
            .or_default()
            .insert(name.clone());
        self.exact
            .insert(name, Arc::new(Slot::with_writes(state, writes.clone())));
    }
    fn remove(&mut self, name: &str) {
        let key = name.to_ascii_lowercase();
        if let Some(names) = self.folded.get_mut(&key) {
            names.remove(name);
            if names.is_empty() {
                self.folded.remove(&key);
            }
        }
        self.exact.remove(name);
    }
    fn find(&self, name: &str, fold: bool) -> Option<&Arc<Slot>> {
        self.exact.get(name).or_else(|| {
            if !fold {
                return None;
            }
            self.exact
                .get(self.folded.get(&name.to_ascii_lowercase())?.iter().next()?)
        })
    }
}

pub(super) struct Registry {
    names: RwLock<Index>,
    maintenance: RwLock<()>,
    ddl: Mutex<()>,
    // Whole-store maintenance operations waiting for, or draining under, the maintenance gate.
    maintenance_waiting: std::sync::atomic::AtomicUsize,
    // Bumped by an operation after which no export that started earlier may finish (a key purge).
    export_cancels: std::sync::atomic::AtomicU64,
    // Per-table writer pause set used only during the final off-lock catch-up stage of a TDE
    // upgrade so dirty tables can be staged off `tables.write()` without blocking unrelated tables.
    paused_writers: (Mutex<HashSet<String>>, Condvar),
    writes: WriteCounter,
}

pub(super) struct PausedWritersGuard<'a> {
    registry: &'a Registry,
    names: Vec<String>,
}

impl Drop for PausedWritersGuard<'_> {
    fn drop(&mut self) {
        if self.names.is_empty() {
            return;
        }
        let mut paused = self
            .registry
            .paused_writers
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for name in &self.names {
            paused.remove(name);
        }
        self.registry.paused_writers.1.notify_all();
    }
}

impl Registry {
    pub fn new(tables: HashMap<String, TableState>) -> Self {
        // Rows replayed from a table WAL at open sit in a memtable and are in no published
        // segment yet, so they start the count as one unpublished change.
        let replayed = tables.values().any(|state| !state.memtable.is_empty());
        let writes = WriteCounter::new(AtomicU64::new(u64::from(replayed)));
        let mut names = Index::default();
        for (name, state) in tables {
            names.insert(name, state, &writes);
        }
        Self {
            names: RwLock::new(names),
            maintenance: RwLock::new(()),
            ddl: Mutex::new(()),
            maintenance_waiting: std::sync::atomic::AtomicUsize::new(0),
            export_cancels: std::sync::atomic::AtomicU64::new(0),
            paused_writers: (Mutex::new(HashSet::new()), Condvar::new()),
            writes,
        }
    }

    /// Pause new [`Self::lease`] acquisitions for the specified table names only, without holding
    /// the maintenance gate or blocking reads/writes on any other table.
    pub fn pause_writers(&self, names: &[String]) -> PausedWritersGuard<'_> {
        let mut inserted = Vec::with_capacity(names.len());
        if !names.is_empty() {
            let mut paused = self
                .paused_writers
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for name in names {
                if paused.insert(name.clone()) {
                    inserted.push(name.clone());
                }
            }
        }
        PausedWritersGuard {
            registry: self,
            names: inserted,
        }
    }

    /// Number of table state changes since this registry was built, plus one if it was built
    /// with rows in a memtable, plus each [`Registry::count_change`]. A change is counted only
    /// after it is visible to [`Registry::read`] and [`Registry::lookup`].
    pub fn write_count(&self) -> u64 {
        self.writes.load(AtomicOrdering::Acquire)
    }

    /// Count one change that is not in any table state change counted so far, such as local
    /// state left unpublished before a restart.
    pub fn count_change(&self) {
        bump(&self.writes);
    }

    /// Whether a whole-store maintenance operation is waiting for pins to drop. A long pin
    /// holder (a snapshot export) checks this and releases its pin early.
    pub fn maintenance_requested(&self) -> bool {
        self.maintenance_waiting
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
    }

    /// Stop every export that started before this call: each one fails at its next check.
    pub fn cancel_exports(&self) {
        self.export_cancels
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Changes whenever [`Self::cancel_exports`] runs. An export reads it when it starts and
    /// stops once the value differs.
    pub fn export_cancel_generation(&self) -> u64 {
        self.export_cancels
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn lookup(&self, name: &str, fold: bool) -> Result<Option<Snapshot>> {
        let _gate = self.maintenance.read().map_err(poison)?;
        let slot = self.names.read().map_err(poison)?.find(name, fold).cloned();
        slot.map(|s| s.snapshot()).transpose().map(Option::flatten)
    }

    pub fn get(&self, name: &str) -> Result<Snapshot> {
        self.lookup(name, false)?.ok_or_else(|| missing(name))
    }

    pub fn read(&self) -> Result<HashMap<String, Snapshot>> {
        let _gate = self.maintenance.read().map_err(poison)?;
        let entries = self.names.read().map_err(poison)?.exact.clone();
        let mut out = HashMap::with_capacity(entries.len());
        for (name, slot) in entries {
            if let Some(snap) = slot.snapshot()? {
                out.insert(name.clone(), snap);
            }
        }
        Ok(out)
    }

    pub fn lease(&self, name: &str, fold: bool) -> Result<Lease<'_>> {
        {
            let mut paused = self.paused_writers.0.lock().map_err(poison)?;
            while !paused.is_empty()
                && (paused.contains(name)
                    || (fold && paused.iter().any(|p| p.eq_ignore_ascii_case(name))))
            {
                paused = self.paused_writers.1.wait(paused).map_err(poison)?;
            }
        }
        let gate = self.maintenance.read().map_err(poison)?;
        let slot = self
            .names
            .read()
            .map_err(poison)?
            .find(name, fold)
            .cloned()
            .ok_or_else(|| missing(name))?;
        Ok(Lease { _gate: gate, slot })
    }

    pub fn ddl(&self) -> Result<Ddl<'_>> {
        Ok(Ddl {
            registry: self,
            _gate: self.maintenance.read().map_err(poison)?,
            _ddl: self.ddl.lock().map_err(poison)?,
        })
    }

    pub fn approx_len(&self) -> usize {
        self.names.read().map(|n| n.exact.len()).unwrap_or(0)
    }

    /// Whether a whole-store maintenance operation holds the maintenance gate (tests only).
    #[cfg(test)]
    pub fn maintenance_locked(&self) -> bool {
        matches!(
            self.maintenance.try_read(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    pub fn flush_all(&self, mut flush: impl FnMut(&str, &Slot) -> Result<()>) -> Result<()> {
        let _gate = self.maintenance.read().map_err(poison)?;
        let entries = self.names.read().map_err(poison)?.exact.clone();
        for (name, slot) in entries {
            // A table dropped after this snapshot no longer needs a flush.
            if let Err(e) = flush(&name, &slot)
                && !matches!(e, DbError::NotFound(_))
            {
                return Err(e);
            }
        }
        Ok(())
    }

    // Explicit whole-store operation. Do not retain a guard on the name
    // index while waiting for snapshots or calling any I/O routine.
    pub fn write(&self) -> Result<Maintenance<'_>> {
        // Announced before waiting for the gate and kept until every pin has drained, so a pin
        // holder that checks `maintenance_requested` releases its pin instead of making this
        // operation, and every lookup queued behind the gate, wait for it.
        struct Waiting<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        self.maintenance_waiting
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let _waiting = Waiting(&self.maintenance_waiting);
        let gate = self.maintenance.write().map_err(poison)?;
        let entries = self.names.read().map_err(poison)?.exact.clone();
        let mut states = HashMap::with_capacity(entries.len());
        for (name, slot) in entries {
            slot.drain();
            let mut current = slot.published.write().map_err(poison)?;
            let state = current.take().ok_or_else(|| missing(&name))?;
            states.insert(name, Arc::unwrap_or_clone(state));
        }
        Ok(Maintenance {
            registry: self,
            _gate: Some(gate),
            states,
        })
    }
}

pub(super) struct Maintenance<'a> {
    registry: &'a Registry,
    _gate: Option<RwLockWriteGuard<'a, ()>>,
    states: HashMap<String, TableState>,
}
impl Deref for Maintenance<'_> {
    type Target = HashMap<String, TableState>;
    fn deref(&self) -> &Self::Target {
        &self.states
    }
}
impl DerefMut for Maintenance<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.states
    }
}
impl Drop for Maintenance<'_> {
    fn drop(&mut self) {
        let mut names = Index::default();
        let mut retired = Vec::new();
        for (name, mut state) in self.states.drain() {
            retired.append(&mut state.retired_files);
            names.insert(name, state, &self.registry.writes);
        }
        *self
            .registry
            .names
            .write()
            .unwrap_or_else(|e| e.into_inner()) = names;
        bump(&self.registry.writes);
        // Release the whole-store maintenance write gate before unlinking any retired files.
        drop(self._gate.take());
        #[cfg(test)]
        if !retired.is_empty() {
            MAINTENANCE_DROP_BEFORE_UNLINK.with(|hook| {
                if let Some(cb) = hook.borrow_mut().take() {
                    cb();
                }
            });
        }
        for p in retired {
            remove_ctseg_and_sidecars(&p);
        }
    }
}

pub(super) struct Ddl<'a> {
    registry: &'a Registry,
    _gate: RwLockReadGuard<'a, ()>,
    _ddl: MutexGuard<'a, ()>,
}
impl Ddl<'_> {
    pub fn find(&self, name: &str, fold: bool) -> Result<Option<Arc<Slot>>> {
        Ok(self
            .registry
            .names
            .read()
            .map_err(poison)?
            .find(name, fold)
            .cloned())
    }
    pub fn slots(&self) -> Result<Vec<(String, Arc<Slot>)>> {
        let mut out: Vec<(String, Arc<Slot>)> = self
            .registry
            .names
            .read()
            .map_err(poison)?
            .exact
            .iter()
            .map(|(name, slot)| (name.clone(), slot.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
    pub fn insert(&self, name: String, state: TableState) -> Result<()> {
        self.registry
            .names
            .write()
            .map_err(poison)?
            .insert(name, state, &self.registry.writes);
        bump(&self.registry.writes);
        Ok(())
    }
    pub fn replace(&self, name: &str, old: &Slot, replacement: Option<TableState>) -> Result<()> {
        {
            let mut index = self.registry.names.write().map_err(poison)?;
            // Before the name leaves the index: a pin holder that no longer finds the table
            // also sees that its pin is awaited.
            old.request_release();
            *old.published.write().map_err(poison)? = None;
            index.remove(name);
            if let Some(st) = replacement {
                index.insert(st.schema.name.clone(), st, &self.registry.writes);
            }
        }
        bump(&self.registry.writes);
        old.drain();
        Ok(())
    }
}
pub(super) struct Lease<'a> {
    _gate: RwLockReadGuard<'a, ()>,
    slot: Arc<Slot>,
}
impl Deref for Lease<'_> {
    type Target = Slot;
    fn deref(&self) -> &Slot {
        &self.slot
    }
}
impl Slot {
    pub fn lock(&self, name: &str) -> Result<(MutexGuard<'_, ()>, MutexGuard<'_, ()>)> {
        let rewrite = self.rewrite.lock().map_err(poison)?;
        let writer = self.lock_append(name)?;
        Ok((rewrite, writer))
    }

    pub fn lock_append(&self, name: &str) -> Result<MutexGuard<'_, ()>> {
        let writer = self.writer.lock().map_err(poison)?;
        if self.published.read().map_err(poison)?.is_none() {
            return Err(missing(name));
        }
        Ok(writer)
    }
    pub fn current(&self) -> Result<Arc<TableState>> {
        self.published
            .read()
            .map_err(poison)?
            .clone()
            .ok_or_else(|| DbError::NotFound("table removed".into()))
    }
    pub fn edit(&self, name: &str) -> Result<Edit<'_>> {
        let writer = self.lock(name)?;
        Ok(Edit {
            slot: self,
            _lock: writer,
            state: Some((*self.current()?).clone()),
        })
    }
    pub fn rewrite<T>(
        &self,
        name: &str,
        build: impl FnOnce(&mut TableState) -> Result<T>,
        reset_wal: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        use std::sync::atomic::Ordering;
        struct BuildingGuard<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for BuildingGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _rewrite = self.rewrite.lock().map_err(poison)?;
        let writer = self.lock_append(name)?;
        let snapshot = self.current()?;
        let start = snapshot.next_seq;
        self.building.store(true, Ordering::Release);
        let building_guard = BuildingGuard(&self.building);
        drop(writer);

        // No writer or publication latch while cloning, sorting, decoding or
        // persisting segments. New ordinary appends keep their own WAL frames.
        let mut staged = (*snapshot).clone();
        drop(snapshot);
        staged.defer_wal_reset = true;
        #[cfg(test)]
        super::REWRITE_STARTED.with(|hook| {
            if let Some(callback) = hook.take() {
                callback();
            }
        });
        let result = build(&mut staged);
        let _writer = self.writer.lock().map_err(poison)?;
        drop(building_guard);
        let value = result?;
        let current = self.current()?;
        staged.defer_wal_reset = false;
        let mut wal_reset_failed = false;
        if current.next_seq > start {
            // A durable manifest may cover only rows below the snapshot's
            // next sequence. Keep the complete WAL; replay skips its prefix.
            let offset = current.memtable.partition_point(|r| r.write_seq < start);
            staged
                .memtable
                .extend_from_slice(&current.memtable[offset..]);
            staged.next_seq = current.next_seq;
            staged.clean_deduped = false;
            staged.tde_encrypted_memtable |= current.tde_encrypted_memtable;
            // Keep the Raft steps of both sides: the appends' and the one the rebuild recorded
            // (a compaction applied from a Raft entry), so a replay of either stays skipped.
            let built_indices = std::mem::replace(
                &mut staged.applied_raft_indices,
                current.applied_raft_indices.clone(),
            );
            let built_steps = std::mem::replace(
                &mut staged.applied_raft_steps,
                current.applied_raft_steps.clone(),
            );
            for (shard_id, index) in built_indices {
                let slot = staged.applied_raft_indices.entry(shard_id).or_insert(index);
                *slot = (*slot).max(index);
            }
            for (shard_id, step) in built_steps {
                let slot = staged.applied_raft_steps.entry(shard_id).or_insert(step);
                *slot = (*slot).max(step);
            }
            // The op_id ledger must cover every batch published so far, or
            // a retry of an op_id appended during the build would insert
            // its rows a second time.
            staged.applied_op_ids = current.applied_op_ids.clone();
            staged.applied_op_id_order = current.applied_op_id_order.clone();
            staged.wal_frames = current.wal_frames;
            staged.wal_bytes = current.wal_bytes;
            wal_reset_failed = staged.wal_reset_pending || current.wal_reset_pending;
        } else if staged.wal_reset_pending && staged.memtable.is_empty() {
            if let Err(err) = reset_wal() {
                // The rewrite's manifest has already committed with the updated
                // `flushed_through_seq`. Keep `wal_reset_pending = true` so a later flush or
                // empty-memtable insert retries WAL truncation, and return success without
                // reverting published state.
                eprintln!(
                    "[trajectdb] WARN: custom table '{}' manifest committed, but deferred WAL reset failed ({err}); retrying later",
                    staged.schema.name
                );
                staged.wal_frames = current.wal_frames;
                staged.wal_bytes = current.wal_bytes;
                wal_reset_failed = true;
            }
        } else {
            // Either no WAL reset was requested, or `staged.memtable` still holds unflushed live
            // rows backed by the WAL — never truncate the WAL while the memtable is non-empty.
            if !staged.memtable.is_empty() {
                staged.wal_frames = current.wal_frames;
                staged.wal_bytes = current.wal_bytes;
                wal_reset_failed = staged.wal_reset_pending || current.wal_reset_pending;
            } else {
                wal_reset_failed = current.wal_reset_pending;
            }
        }
        staged.wal_reset_pending = wal_reset_failed;
        self.publish(staged);
        Ok(value)
    }

    pub fn append(
        &self,
        apply: impl FnOnce(&mut TableState) -> bool,
        flush: impl FnOnce(&mut TableState) -> Result<()>,
    ) -> Result<()> {
        let mut published = self.published.write().map_err(poison)?;
        let st = published.as_mut().expect("append holds the table writer");
        let should_flush = apply(Arc::make_mut(st));
        if should_flush && !self.building.load(std::sync::atomic::Ordering::Acquire) {
            let mut staged = (**st).clone();
            drop(published);
            // The appended rows are visible from here, whether or not the flush succeeds.
            bump(&self.writes);
            flush(&mut staged)?;
            self.publish(staged);
        } else {
            drop(published);
            bump(&self.writes);
        }
        Ok(())
    }
}

pub(super) struct Edit<'a> {
    slot: &'a Slot,
    _lock: (MutexGuard<'a, ()>, MutexGuard<'a, ()>),
    state: Option<TableState>,
}
impl Edit<'_> {
    /// Drop this edit without publishing changes or advancing the write counter.
    pub fn discard(mut self) {
        self.state = None;
    }
}
impl Deref for Edit<'_> {
    type Target = TableState;
    fn deref(&self) -> &TableState {
        self.state.as_ref().unwrap()
    }
}
impl DerefMut for Edit<'_> {
    fn deref_mut(&mut self) -> &mut TableState {
        self.state.as_mut().unwrap()
    }
}
impl Drop for Edit<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.slot.publish(state);
        }
    }
}

#[cfg(test)]
thread_local! {
    static MAINTENANCE_DROP_BEFORE_UNLINK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::super::{CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema};
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn slot_rewrite_error_and_panic_do_not_publish_or_wedge_building() {
        let schema = CustomTableSchema::new(
            "t_err",
            vec![CustomColDef::new("id", CustomColType::Int64)],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        let state = TableState::new(schema, Vec::new(), Vec::new(), 1, 1, 0, true, 0, 0);
        let slot = Slot::new(state);

        // 1. Error inside build must NOT publish partial mutations to staged state and MUST clear `building`.
        let err = slot.rewrite(
            "t_err",
            |staged| {
                staged.next_seq = 999;
                staged.wal_reset_pending = true;
                Err::<(), DbError>(DbError::Storage("simulated build I/O failure".into()))
            },
            || panic!("reset_wal must not run when build fails"),
        );
        assert!(err.is_err());
        assert!(!slot.building.load(Ordering::Acquire));
        assert_eq!(slot.current().unwrap().next_seq, 1);

        // 2. Panic inside build must clear `building` via RAII guard and keep published state intact.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = slot.rewrite::<()>(
                "t_err",
                |staged| {
                    staged.next_seq = 777;
                    panic!("simulated panic in build");
                },
                || Ok(()),
            );
        }));
        assert!(panicked.is_err());
        assert!(!slot.building.load(Ordering::Acquire));
        assert_eq!(slot.current().unwrap().next_seq, 1);
    }

    #[test]
    fn slot_rewrite_does_not_reset_wal_when_memtable_non_empty() {
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicBool;
        use crate::codec::json::JsonValue;

        let schema = CustomTableSchema::new(
            "t_nonempty",
            vec![CustomColDef::new("id", CustomColType::Int64)],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(1));
        let stored = super::super::StoredRow {
            write_seq: 1,
            data: Arc::new(row),
        };
        let mut state = TableState::new(schema, vec![stored], Vec::new(), 2, 1, 0, true, 1, 128);
        state.wal_reset_pending = true;
        let slot = Slot::new(state);

        let reset_called = AtomicBool::new(false);
        slot.rewrite(
            "t_nonempty",
            |_staged| Ok(()),
            || {
                reset_called.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
        assert!(
            !reset_called.load(Ordering::SeqCst),
            "Slot::rewrite must never reset WAL while staged.memtable still holds rows"
        );
        let cur = slot.current().unwrap();
        assert_eq!(cur.memtable.len(), 1);
        assert_eq!(cur.wal_frames, 1);
        assert_eq!(cur.wal_bytes, 128);
        assert!(cur.wal_reset_pending);
    }

    fn test_state(name: &str) -> TableState {
        let schema = CustomTableSchema::new(
            name,
            vec![CustomColDef::new("id", CustomColType::Int64)],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        TableState::new(schema, Vec::new(), Vec::new(), 1, 1, 0, true, 0, 0)
    }

    /// TRA-392: the change counter moves on every table state change an object-store publish
    /// has to carry, and stays put on reads and on a failed rewrite.
    #[test]
    fn write_count_tracks_state_changes_not_reads() {
        let mut initial = HashMap::new();
        initial.insert("t_a".to_string(), test_state("t_a"));
        let registry = Registry::new(initial);
        assert_eq!(registry.write_count(), 0, "opening counts no change");

        // Reads never count.
        let _ = registry.read().unwrap();
        let _ = registry.lookup("T_A", true).unwrap();
        let _ = registry.get("t_a").unwrap();
        assert_eq!(registry.write_count(), 0);

        // An append without a flush changes the published state in place.
        let lease = registry.lease("t_a", false).unwrap();
        {
            let _writer = lease.lock_append("t_a").unwrap();
            lease
                .append(
                    |st| {
                        st.next_seq += 1;
                        false
                    },
                    |_| panic!("no flush requested"),
                )
                .unwrap();
        }
        let after_append = registry.write_count();
        assert!(after_append > 0, "an append must count");
        assert_eq!(lease.current().unwrap().next_seq, 2);

        // An edit publishes when dropped.
        {
            let mut edit = lease.edit("t_a").unwrap();
            edit.next_seq += 1;
        }
        let after_edit = registry.write_count();
        assert!(after_edit > after_append, "an edit must count");

        // A rewrite that fails publishes nothing and counts nothing.
        let _ = lease.rewrite::<()>(
            "t_a",
            |_| Err(DbError::Storage("simulated".into())),
            || Ok(()),
        );
        assert_eq!(registry.write_count(), after_edit);
        drop(lease);

        // Adding, replacing and dropping tables count.
        {
            let ddl = registry.ddl().unwrap();
            ddl.insert("t_b".to_string(), test_state("t_b")).unwrap();
        }
        let after_insert = registry.write_count();
        assert!(after_insert > after_edit, "a new table must count");
        {
            let ddl = registry.ddl().unwrap();
            let slot = ddl.find("t_b", false).unwrap().unwrap();
            ddl.replace("t_b", &slot, None).unwrap();
        }
        let after_drop = registry.write_count();
        assert!(after_drop > after_insert, "a dropped table must count");
        assert!(registry.lookup("t_b", false).unwrap().is_none());

        // A whole-store maintenance pass counts once it puts the states back.
        drop(registry.write().unwrap());
        assert!(registry.write_count() > after_drop, "a maintenance pass must count");

        // Rows replayed into a memtable at open are not published yet.
        let mut replayed = test_state("t_wal");
        let mut row = super::super::CustomRow::new();
        row.insert("id".into(), crate::codec::json::JsonValue::Int(1));
        replayed.memtable.push(super::super::StoredRow {
            write_seq: 1,
            data: Arc::new(row),
        });
        let mut initial = HashMap::new();
        initial.insert("t_wal".to_string(), replayed);
        assert_eq!(Registry::new(initial).write_count(), 1);
    }

    #[test]
    fn edit_discard_leaves_state_and_write_count_unchanged() {
        let mut initial = HashMap::new();
        initial.insert("t_a".to_string(), test_state("t_a"));
        let registry = Registry::new(initial);
        let before = registry.write_count();
        let lease = registry.lease("t_a", false).unwrap();
        {
            let mut edit = lease.edit("t_a").unwrap();
            edit.next_seq = 999;
            edit.discard();
        }
        assert_eq!(registry.write_count(), before);
        assert_eq!(lease.current().unwrap().next_seq, 1);
    }

    #[test]
    fn maintenance_drop_unlinks_retired_files_and_releases_gate() {
        let dir = std::env::temp_dir().join(format!(
            "ct_reg_maint_drop_{}_{}",
            std::process::id(),
            super::super::now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let retired = dir.join("seg_000001.ctseg");
        std::fs::write(&retired, b"retired").unwrap();

        let mut initial = HashMap::new();
        initial.insert("t_a".to_string(), test_state("t_a"));
        let registry = std::sync::Arc::new(Registry::new(initial));
        let reg_in_hook = std::sync::Arc::clone(&registry);
        let retired_in_hook = retired.clone();
        let hook_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_ran_c = std::sync::Arc::clone(&hook_ran);
        MAINTENANCE_DROP_BEFORE_UNLINK.with(|hook| {
            hook.replace(Some(Box::new(move || {
                assert!(
                    !reg_in_hook.maintenance_locked(),
                    "whole-store maintenance gate must already be released before retired files are unlinked"
                );
                assert!(
                    retired_in_hook.exists(),
                    "retired file must still exist when the post-release pre-unlink hook fires"
                );
                hook_ran_c.store(true, std::sync::atomic::Ordering::SeqCst);
            })));
        });
        {
            let mut maint = registry.write().unwrap();
            assert!(registry.maintenance_locked());
            maint.get_mut("t_a").unwrap().retired_files.push(retired.clone());
        }
        assert!(hook_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!registry.maintenance_locked());
        assert!(!retired.exists(), "retired segment must be removed on maintenance drop");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
