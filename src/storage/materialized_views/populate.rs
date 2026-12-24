//! A private build, a pinned source snapshot and a bounded catch-up queue.
//! Only the snapshot cut and publication exclude writers of the same source.
use super::*;
use crate::query::executor::QueryExecutionContext;
use crate::storage::stateless_ingest::span_memory_bytes;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread::ThreadId;

#[derive(Default)]
struct GateCounters {
    readers: usize,
    writer: bool,
    /// Cuts waiting for the readers to leave. While one waits, new readers wait as well.
    waiting_cuts: usize,
    /// Reads held, per acquiring thread.
    holders: HashMap<ThreadId, usize>,
}

impl GateCounters {
    fn idle(&self) -> bool {
        self.readers == 0 && !self.writer && self.waiting_cuts == 0
    }
}

#[derive(Default)]
pub(super) struct Populations {
    serial: Mutex<()>,
    gates: Mutex<HashMap<MvSourceTable, GateCounters>>,
    gate_cv: Condvar,
    active: AtomicBool,
    queue: Mutex<Option<Queue>>,
}

pub(crate) struct SourceWriteGuard<'a> {
    populations: &'a Populations,
    source: MvSourceTable,
    /// The thread that took the read. The guard may be dropped on another thread.
    thread: ThreadId,
}

impl Drop for SourceWriteGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.populations.gates.lock()
            && let Some(c) = map.get_mut(&self.source)
        {
            c.readers = c.readers.saturating_sub(1);
            if let Some(held) = c.holders.get_mut(&self.thread) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    c.holders.remove(&self.thread);
                }
            }
            if c.idle() {
                map.remove(&self.source);
            }
            self.populations.gate_cv.notify_all();
        }
    }
}

pub(crate) struct SourceCutGuard<'a> {
    populations: &'a Populations,
    source: MvSourceTable,
}

impl Drop for SourceCutGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.populations.gates.lock()
            && let Some(c) = map.get_mut(&self.source)
        {
            c.writer = false;
            if c.idle() {
                map.remove(&self.source);
            }
            self.populations.gate_cv.notify_all();
        }
    }
}

enum Delta {
    Spans(Vec<Span>),
    Scores(Vec<EvalScore>),
    ScoreDeletes(Vec<(String, u64)>),
    Rows(Vec<CustomRow>, Option<(u64, u64)>, Option<String>),
}

struct Queue {
    source: MvSourceTable,
    ctx: QueryExecutionContext,
    bytes: usize,
    changes: Vec<Delta>,
    error: Option<DbError>,
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.ctx.release_memory(self.bytes);
    }
}

impl Populations {
    pub(super) fn any(&self) -> bool {
        self.active.load(AtomicOrdering::Acquire)
    }

    fn normalize_source(source: &MvSourceTable) -> MvSourceTable {
        match source {
            MvSourceTable::Custom(t) => MvSourceTable::Custom(t.to_ascii_lowercase()),
            other => other.clone(),
        }
    }

    /// A writer waits while a cut holds the source or waits for it. A thread that already
    /// holds a read on the source does not wait for a waiting cut: that cut cannot go ahead
    /// before the thread's first read is released, so waiting would deadlock.
    fn acquire_read(&self, source: &MvSourceTable) -> Result<SourceWriteGuard<'_>> {
        let key = Self::normalize_source(source);
        let thread = std::thread::current().id();
        let mut map = self
            .gates
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        while map.get(&key).is_some_and(|c| {
            c.writer || (c.waiting_cuts > 0 && !c.holders.contains_key(&thread))
        }) {
            map = self
                .gate_cv
                .wait(map)
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        }
        let c = map.entry(key.clone()).or_default();
        c.readers += 1;
        *c.holders.entry(thread).or_default() += 1;
        Ok(SourceWriteGuard {
            populations: self,
            source: key,
            thread,
        })
    }

    /// A waiting cut holds back new writers of the source, so steady overlapping writers
    /// cannot delay the cut or the publish until the DDL deadline. Holding them back adds no
    /// wait cycle for writers that take their locks in the documented order (see
    /// `TrajectDb::memtable_flush_gate`): `s3_publish_lock`, then the erasure gate, then this
    /// gate, then the memtable flush gate, then `inner`. A writer blocked here then holds none
    /// of the later locks, and a writer that already holds this gate never waits for it again
    /// (see `acquire_read`). One known path breaks that order, so the gate is not deadlock-free
    /// as a whole: the LWW tombstone phase holds this gate (spans) and the flush gate, then
    /// feeds rollup views through `rollup_ingest_guard`, a read of `tde_transition_lock`, while
    /// `rotate_encryption_key` takes `tde_transition_lock` before the flush gate. With rollup
    /// views, an LWW batch and a key rotation can deadlock on those two locks whether or not a
    /// cut is waiting here. The wait still gives up when the DDL is cancelled or passes its
    /// deadline.
    fn acquire_write(
        &self,
        source: &MvSourceTable,
        ctx: &QueryExecutionContext,
    ) -> Result<SourceCutGuard<'_>> {
        let key = Self::normalize_source(source);
        let mut map = self
            .gates
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        map.entry(key.clone()).or_default().waiting_cuts += 1;
        let waited = loop {
            if map
                .get(&key)
                .is_none_or(|c| !c.writer && c.readers == 0)
            {
                break Ok(());
            }
            if let Err(e) = ctx.check() {
                break Err(e);
            }
            match self
                .gate_cv
                .wait_timeout(map, std::time::Duration::from_millis(50))
            {
                Ok((guard, _)) => map = guard,
                Err(poisoned) => {
                    let e = DbError::LockPoisoned(poisoned.to_string());
                    map = poisoned.into_inner().0;
                    break Err(e);
                }
            }
        };
        let c = map.entry(key.clone()).or_default();
        c.waiting_cuts = c.waiting_cuts.saturating_sub(1);
        match waited {
            Ok(()) => {
                c.writer = true;
                Ok(SourceCutGuard {
                    populations: self,
                    source: key,
                })
            }
            Err(e) => {
                // Writers held back by this cut wait without a timeout: wake them.
                if c.idle() {
                    map.remove(&key);
                }
                self.gate_cv.notify_all();
                Err(e)
            }
        }
    }

    pub(super) fn active(&self, source: &MvSourceTable) -> bool {
        self.active.load(AtomicOrdering::Acquire)
            && self
                .queue
                .lock()
                .is_ok_and(|q| q.as_ref().is_some_and(|p| p.source == *source))
    }

    fn capture(
        &self,
        source: &MvSourceTable,
        size: impl FnOnce() -> usize,
        capture: impl FnOnce() -> Delta,
    ) {
        if !self.active.load(AtomicOrdering::Acquire) {
            return;
        }
        let Ok(mut guard) = self.queue.lock() else {
            return;
        };
        let Some(queue) = guard.as_mut() else { return };
        if queue.source != *source || queue.error.is_some() {
            return;
        }
        let bytes = size();
        // A cancelled or over-budget DDL never fails a committed source write.
        match queue.ctx.reserve_memory(bytes) {
            Ok(()) => {
                queue.bytes += bytes;
                queue.changes.push(capture());
            }
            Err(e) => queue.error = Some(e),
        }
    }

    pub(super) fn capture_spans(&self, spans: &[Span]) {
        self.capture(
            &MvSourceTable::Spans,
            || spans.iter().map(span_memory_bytes).sum(),
            || Delta::Spans(spans.to_vec()),
        );
    }

    pub(super) fn capture_scores(&self, scores: &[EvalScore]) {
        self.capture(
            &MvSourceTable::Scores,
            || {
                scores
                    .iter()
                    .map(|r| std::mem::size_of::<EvalScore>() + r.encode_bin().len())
                    .sum()
            },
            || Delta::Scores(scores.to_vec()),
        );
    }

    pub(super) fn capture_score_deletes(&self, deletes: &[(String, u64)]) {
        if deletes.is_empty() {
            return;
        }
        self.capture(
            &MvSourceTable::Scores,
            || deletes.iter().map(|(k, _)| 40 + k.len()).sum(),
            || Delta::ScoreDeletes(deletes.to_vec()),
        );
    }

    pub(super) fn capture_rows_with_seq<R: std::borrow::Borrow<CustomRow>>(
        &self,
        table: &str,
        rows: &[R],
        seq_range: Option<(u64, u64)>,
        table_uuid: Option<&str>,
    ) {
        if self.active.load(AtomicOrdering::Acquire) {
            let uid = table_uuid.map(str::to_string);
            self.capture(
                &MvSourceTable::Custom(table.into()),
                || {
                    rows.iter()
                        .map(|r| {
                            r.borrow()
                                .iter()
                                .map(|(k, v)| 96 + k.len() + v.to_canonical_string().len())
                                .sum::<usize>()
                        })
                        .sum()
                },
                || {
                    Delta::Rows(
                        rows.iter().map(|r| r.borrow().clone()).collect(),
                        seq_range,
                        uid,
                    )
                },
            );
        }
    }
}

pub(crate) struct Population<'a> {
    catalog: &'a MaterializedViewCatalog,
    _serial: MutexGuard<'a, ()>,
    previous: Option<u64>,
    if_not_exists: bool,
    local: bool,
    caller_role: Option<String>,
    caller_is_admin: bool,
    caller_tenant_scope: Option<String>,
    staging: PathBuf,
    mv: Option<LoadedMv>,
    ctx: &'a QueryExecutionContext,
    kr: Option<KeyRing>,
    buffer_bytes: usize,
}

impl MaterializedViewCatalog {
    pub(crate) fn source_write(&self, source: &MvSourceTable) -> Result<SourceWriteGuard<'_>> {
        self.populations.acquire_read(source)
    }
    /// Exclude every writer of `source` until the guard drops, without a catch-up queue.
    /// `CREATE ROLLUP VIEW` registers its view and pins its snapshot under this cut.
    pub(crate) fn source_cut(
        &self,
        source: &MvSourceTable,
        ctx: &QueryExecutionContext,
    ) -> Result<SourceCutGuard<'_>> {
        self.populations.acquire_write(source, ctx)
    }
    /// Outside a replicated apply, return `None` for a same-scope `IF NOT EXISTS` retry.
    /// A preceding POPULATE can publish the name while this one waits for the serial lock.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_population_at_step<'a>(
        &'a self,
        def: MaterializedViewDef,
        replace: bool,
        if_not_exists: bool,
        ctx: &'a QueryExecutionContext,
        raft_step: Option<(u32, u64, u32)>,
        caller_role: Option<&str>,
        caller_is_admin: bool,
        caller_tenant_scope: Option<&str>,
    ) -> Result<Option<Population<'a>>> {
        Self::validate_definition(&def)?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_SERIAL_LOCK_HOOK.with(|slot| slot.borrow_mut().take()) {
            hook(self);
        }
        let serial = self
            .populations
            .serial
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        ctx.check()?;
        // A replicated apply keeps the outcome its entry was proposed against.
        let local = !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none();
        let if_not_exists = if_not_exists && !replace && local;
        let previous = {
            let guard = self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let existing = guard.views.get(&def.name);
            if let Some(existing) = existing {
                if replace {
                    if local {
                        existing.def.check_owner_access(
                            caller_role,
                            caller_is_admin,
                            caller_tenant_scope,
                        )?;
                    }
                } else {
                    if local {
                        check_create_owner(
                            &def.name,
                            existing.def.owner_role.as_deref(),
                            existing.def.tenant_scope.as_deref(),
                            def.owner_role.as_deref(),
                            def.tenant_scope.as_deref(),
                        )?;
                    }
                    if if_not_exists {
                        return Ok(None);
                    }
                    return Err(DbError::InvalidArgument(format!(
                        "materialized view '{}' already exists",
                        def.name
                    )));
                }
            }
            existing.map(|m| m.generation)
        };
        let staging = self
            .states_dir
            .join(format!(".populate-{}.tmp", SpanId::new_random().to_hex()));
        fs::create_dir(&staging)?;
        let mut mv = LoadedMv::new(def);
        mv.legacy_canonical_def = self.canonical_non_finite_mode();
        if let Some((sid, ridx, step)) = raft_step {
            mv.record_raft_step(sid, ridx, step);
        }
        mv.wal_seq = now_unix_nanos();
        Ok(Some(Population {
            catalog: self,
            _serial: serial,
            previous,
            if_not_exists,
            local,
            caller_role: caller_role.map(str::to_string),
            caller_is_admin,
            caller_tenant_scope: caller_tenant_scope.map(str::to_string),
            staging,
            mv: Some(mv),
            ctx,
            kr: self.active_master_key_ring(),
            buffer_bytes: 0,
        }))
    }
}

impl<'a> Population<'a> {
    pub(crate) fn cut(&self) -> Result<SourceCutGuard<'a>> {
        let source = self.mv.as_ref().unwrap().def.source_table.clone();
        let p = &self.catalog.populations;
        let guard = p.acquire_write(&source, self.ctx)?;
        *p.queue
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))? = Some(Queue {
            source,
            ctx: self.ctx.clone(),
            changes: Vec::new(),
            bytes: 0,
            error: None,
        });
        p.active.store(true, AtomicOrdering::Release);
        Ok(guard)
    }

    fn spill(&mut self) -> Result<()> {
        let mv = self.mv.as_mut().unwrap();
        mv.wal_seq = mv.wal_seq.saturating_add(1);
        for old in mv
            .seen_store
            .spill(&self.staging, &mv.def.name, mv.wal_seq, self.kr.as_ref())?
        {
            remove_file_if_exists(&old)?;
        }
        self.ctx
            .release_memory(std::mem::take(&mut self.buffer_bytes));
        self.ctx.check()
    }

    pub(crate) fn spans(&mut self, spans: &[Span], winners: bool) -> Result<usize> {
        #[cfg(test)]
        fold_hook(self.ctx);
        let mut matched = 0;
        let mut remaining = spans;
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        while !remaining.is_empty() {
            self.ctx.check()?;
            let mv = self.mv.as_mut().unwrap();
            let n = remaining
                .len()
                .min(256)
                .min(SEEN_MEM_SPILL_THRESHOLD - mv.seen_store.mem_len());
            let (chunk, tail) = remaining.split_at(n);
            remaining = tail;
            let previous = if winners {
                HashMap::new()
            } else {
                mv.seen_store
                    .lookup_for_mv(chunk, mv.def.const_array_join_expansion_count())
                    .read(self.kr.as_ref())
                    .map_err(|(_, e)| e)?
            };
            let canonical_mode = self.catalog.canonical_non_finite_mode();
            for sp in chunk {
                if mv.ingest_span_tracked(
                    sp,
                    &previous,
                    &mut groups,
                    &mut seen,
                    canonical_mode,
                ) {
                    matched += 1;
                }
                for (k, r) in seen.drain(..) {
                    let bytes = 192 + k.len() + r.group_key.len() + r.contribs.len() * 16;
                    self.ctx.reserve_memory(bytes)?;
                    self.buffer_bytes += bytes;
                }
                groups.clear();
            }
            let budget = self.ctx.max_memory_bytes;
            if mv.seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD
                || (budget > 0 && self.buffer_bytes >= budget / 4)
            {
                self.spill()?;
            }
        }
        Ok(matched)
    }

    pub(crate) fn scores(&mut self, scores: &[EvalScore]) -> Result<usize> {
        #[cfg(test)]
        fold_hook(self.ctx);
        let mut matched = 0;
        let mut remaining = scores;
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        while !remaining.is_empty() {
            self.ctx.check()?;
            if self.mv.as_ref().unwrap().seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD {
                self.spill()?;
            }
            let mv = self.mv.as_mut().unwrap();
            let n = remaining
                .len()
                .min(256)
                .min(SEEN_MEM_SPILL_THRESHOLD - mv.seen_store.mem_len());
            let (chunk, tail) = remaining.split_at(n);
            remaining = tail;
            let keys: Vec<Vec<u8>> = chunk
                .iter()
                .filter(|s| mv.def.score_matches_live_scope(s))
                .map(|s| s.lsm_key().into_bytes())
                .collect();
            let previous = mv
                .seen_store
                .lookup_keys(&keys)
                .read(self.kr.as_ref())
                .map_err(|(_, e)| e)?;
            let canonical_mode = self.catalog.canonical_non_finite_mode();
            for score in chunk {
                if mv.ingest_score_tracked(
                    score,
                    &previous,
                    &mut groups,
                    &mut seen,
                    canonical_mode,
                ) {
                    matched += 1;
                }
                for (k, r) in seen.drain(..) {
                    let bytes = 192 + k.len() + r.group_key.len() + r.contribs.len() * 16;
                    self.ctx.reserve_memory(bytes)?;
                    self.buffer_bytes += bytes;
                }
                groups.clear();
            }
            let budget = self.ctx.max_memory_bytes;
            if mv.seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD
                || (budget > 0 && self.buffer_bytes >= budget / 4)
            {
                self.spill()?;
            }
        }
        Ok(matched)
    }

    pub(crate) fn score_deletes(&mut self, deletes: &[(String, u64)]) -> Result<usize> {
        let mut matched = 0;
        let mut remaining = deletes;
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        while !remaining.is_empty() {
            self.ctx.check()?;
            if self.mv.as_ref().unwrap().seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD {
                self.spill()?;
            }
            let mv = self.mv.as_mut().unwrap();
            let n = remaining
                .len()
                .min(256)
                .min(SEEN_MEM_SPILL_THRESHOLD - mv.seen_store.mem_len());
            let (chunk, tail) = remaining.split_at(n);
            remaining = tail;
            let keys: Vec<Vec<u8>> = chunk.iter().map(|(k, _)| k.as_bytes().to_vec()).collect();
            let previous = mv
                .seen_store
                .lookup_keys(&keys)
                .read(self.kr.as_ref())
                .map_err(|(_, e)| e)?;
            for (lsm_key, ver) in chunk {
                if mv.retract_score_tombstone(lsm_key, *ver, &previous, &mut groups, &mut seen) {
                    matched += 1;
                }
                for (k, r) in seen.drain(..) {
                    let bytes = 192 + k.len() + r.group_key.len() + r.contribs.len() * 16;
                    self.ctx.reserve_memory(bytes)?;
                    self.buffer_bytes += bytes;
                }
                groups.clear();
            }
        }
        Ok(matched)
    }

    pub(crate) fn set_custom_applied_cursor(&mut self, seq: u64, table_uuid: Option<String>) {
        if let Some(mv) = self.mv.as_mut() {
            mv.init_custom_cursor(seq, table_uuid);
        }
    }

    pub(crate) fn rows(&mut self, rows: &[CustomRow]) -> Result<usize> {
        #[cfg(test)]
        fold_hook(self.ctx);
        let mut count = 0;
        let mv = self.mv.as_mut().unwrap();
        let canonical_mode = self.catalog.canonical_non_finite_mode();
        for chunk in rows.chunks(256) {
            self.ctx.check()?;
            for row in chunk {
                count += usize::from(
                    mv.ingest_row_returning_key(&CustomRowAccessor(row), canonical_mode)
                        .is_some(),
                );
            }
        }
        Ok(count)
    }

    /// Return false when an ordinary `CREATE ... IF NOT EXISTS` won the name during staging.
    pub(crate) fn publish(mut self) -> Result<bool> {
        self.spill()?;
        let catalog = self.catalog;
        let p = &catalog.populations;
        let _cut = p.acquire_write(&self.mv.as_ref().unwrap().def.source_table, self.ctx)?;
        p.active.store(false, AtomicOrdering::Release);
        let mut queue = p
            .queue
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .take()
            .expect("registered population");
        // From here until registration a source change is neither queued nor applied to
        // the new view, so every writer of this source must wait on `_cut`.
        #[cfg(test)]
        if let Some(hook) = PUBLISH_HOOK.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
        if let Some(e) = queue.error.take() {
            return Err(e);
        }
        for delta in queue.changes.drain(..) {
            match delta {
                Delta::Spans(rows) => self.spans(&rows, false)?,
                Delta::Scores(rows) => self.scores(&rows)?,
                Delta::ScoreDeletes(deletes) => self.score_deletes(&deletes)?,
                Delta::Rows(rows, seq_range, table_uuid) => {
                    let count = self.rows(&rows)?;
                    if let Some((start_seq, end_seq)) = seq_range
                        && let Some(mv) = self.mv.as_mut()
                    {
                        mv.advance_custom_cursor_for_batch(
                            start_seq,
                            end_seq,
                            table_uuid.as_deref(),
                        );
                    }
                    count
                }
            };
        }
        self.spill()?;
        let mut mv = self.mv.take().unwrap();
        let name = mv.def.name.clone();
        let _io = catalog
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = catalog
            .score_io
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        {
            let guard = catalog
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match (self.previous.as_ref(), guard.views.get(&name)) {
                (None, None) => {}
                (None, Some(current)) if self.if_not_exists => {
                    check_create_owner(
                        &name,
                        current.def.owner_role.as_deref(),
                        current.def.tenant_scope.as_deref(),
                        mv.def.owner_role.as_deref(),
                        mv.def.tenant_scope.as_deref(),
                    )?;
                    return Ok(false);
                }
                (Some(old), Some(current)) if *old == current.generation => {
                    if self.local {
                        current.def.check_owner_access(
                            self.caller_role.as_deref(),
                            self.caller_is_admin,
                            self.caller_tenant_scope.as_deref(),
                        )?;
                    }
                    mv.wal_seq = mv.wal_seq.max(current.wal_seq.saturating_add(1));
                }
                _ => {
                    return Err(DbError::Conflict(
                        "materialized view changed during POPULATE".into(),
                    ));
                }
            }
        }
        mv.checkpoint_wal_seq = mv.wal_seq;
        let state = mv.encode_state_bin(catalog.canonical_non_finite_mode());
        self.ctx.check()?;
        let old = [catalog.state_path(&name), catalog.wal_path(&name)];
        for path in &old {
            if path.try_exists()? {
                fs::hard_link(path, self.staging.join(path.file_name().unwrap()))?;
            }
        }
        let mut installed = Vec::new();
        let publish = (|| -> Result<()> {
            for handle in &mut mv.seen_store.runs {
                let run = Arc::make_mut(handle);
                let path = mv_seen_sst_path(&catalog.states_dir, &name, run.seq);
                fs::hard_link(&run.path, &path)?;
                installed.push(path.clone());
                run.path = path;
            }
            catalog.write_mv_state_file(&name, &state)?;
            catalog.reset_wal(&name)?;
            catalog.persist_definition(&mv)
        })();
        if let Err(e) = publish {
            for path in &old {
                let saved = self.staging.join(path.file_name().unwrap());
                if saved.try_exists()? {
                    fs::rename(saved, path)?;
                } else {
                    remove_file_if_exists(path)?;
                }
            }
            for path in installed {
                remove_file_if_exists(&path)?;
            }
            return Err(e);
        }
        let _ = cleanup_mv_seen_sst_files(&catalog.states_dir, &name, &mv.seen_store.runs);
        let mut guard = catalog
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.remove(&name);
        if mv.def.source_table == MvSourceTable::Spans {
            catalog
                .span_coverage_valid
                .store(true, AtomicOrdering::Release);
        }
        guard.insert(mv);
        catalog.update_source_counts(&guard);
        Ok(true)
    }
}

impl Drop for Population<'_> {
    fn drop(&mut self) {
        let p = &self.catalog.populations;
        p.active.store(false, AtomicOrdering::Release);
        if let Ok(mut queue) = p.queue.lock() {
            queue.take();
        }
        self.ctx.release_memory(self.buffer_bytes);
        let _ = fs::remove_dir_all(&self.staging);
    }
}

#[cfg(test)]
type FoldHook = Box<dyn FnOnce(usize)>;

#[cfg(test)]
type PublishHook = Box<dyn FnOnce()>;

#[cfg(test)]
type SerialLockHook = Box<dyn FnOnce(&MaterializedViewCatalog)>;

#[cfg(test)]
thread_local! {
    static FOLD_HOOK: std::cell::RefCell<Option<FoldHook>> = const { std::cell::RefCell::new(None) };
    static PUBLISH_HOOK: std::cell::RefCell<Option<PublishHook>> = const { std::cell::RefCell::new(None) };
    static BEFORE_SERIAL_LOCK_HOOK: std::cell::RefCell<Option<SerialLockHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn fold_hook(ctx: &QueryExecutionContext) {
    if let Some(hook) = FOLD_HOOK.with(|slot| slot.borrow_mut().take()) {
        hook(ctx.used_bytes.load(AtomicOrdering::Relaxed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DbConfig, TrajectDb};
    use std::{sync::mpsc, thread, time::Duration};

    fn populate_concurrently(source: &str) {
        let dir = std::env::temp_dir().join(format!("tra281-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        let insert = |n: u8| {
            db.ingest_spans(vec![Span {
                trace_id: TraceId([n; 16]),
                span_id: SpanId([n; 8]),
                start_ns: 1,
                end_ns: 2,
                model: "m".into(),
                ..Default::default()
            }])
            .unwrap();
            db.query(&format!("INSERT INTO events VALUES ({n},'a')"))
                .unwrap();
            let score=json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        };
        insert(1);
        insert(2);
        let field = match source {
            "events" => "kind",
            "spans" => "model",
            _ => "name",
        };
        let sql = format!(
            "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT {field}, countState() AS c FROM {source} GROUP BY {field}"
        );
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |used| {
                        paused.send(used).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(10));
                    })))
                });
                db.query(&sql)
            });
            let used = wait.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(used > 0);
            assert!(db.mv_catalog().get_mv("m").unwrap().is_none());
            scope.spawn(move || {
                insert(3);
                done.send(()).unwrap();
            });
            let completed = finished.recv_timeout(Duration::from_secs(2));
            release.send(()).unwrap();
            completed.unwrap();
            worker.join().unwrap().unwrap();
        });
        for sql in [
            "SELECT countMerge(c) FROM m_t",
            &format!("SELECT count() FROM {source}"),
        ] {
            assert_eq!(
                db.query(sql).unwrap().rows[0][0].as_u64(),
                Some(3),
                "{source}: {sql}"
            );
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_cancelled_population_keeps_prior_definition() {
        use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
        let dir =
            std::env::temp_dir().join(format!("tra281-cancel-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        db.ingest_spans(vec![Span {
            trace_id: TraceId([1; 16]),
            span_id: SpanId([1; 8]),
            model: "m".into(),
            start_ns: 1,
            end_ns: 2,
            ..Default::default()
        }])
        .unwrap();
        db.flush().unwrap();
        let cancel = |sql: &str| {
            let ctx = QueryExecutionContext::default();
            let signal = ctx.cancel.clone();
            FOLD_HOOK.with(|slot| {
                slot.replace(Some(Box::new(move |_| {
                    signal.store(true, AtomicOrdering::Release)
                })))
            });
            let error =
                execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "test", &ctx)
                    .unwrap_err();
            assert!(error.to_string().contains("cancelled"), "{error}");
        };
        cancel(ddl);
        assert!(db.mv_catalog().get_mv("m").unwrap().is_none());
        db.query(ddl).unwrap();
        let replacement = ddl
            .replace(
                "CREATE MATERIALIZED VIEW IF NOT EXISTS",
                "CREATE OR REPLACE MATERIALIZED VIEW",
            )
            .replace("m_t", "new_target");
        cancel(&replacement);
        assert_eq!(
            db.mv_catalog().get_mv("m").unwrap().unwrap().target_table.as_deref(),
            Some("m_t")
        );
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_t").unwrap().rows[0][0].as_u64(),
            Some(1)
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_writes_during_backfill() {
        for source in ["events", "scores", "spans"] {
            populate_concurrently(source);
        }
    }

    /// A paused POPULATE must not hold the memtable flush gate: an ingest that
    /// crosses the flush threshold still flushes, and an erasure queued behind the
    /// POPULATE neither finishes early nor stops span ingest while it waits.
    fn populate_paused_under_flush_and_erasure(source: &str) {
        const HANG: Duration = Duration::from_secs(30);
        let dir =
            std::env::temp_dir().join(format!("tra281-gate-{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.span_memtable_flush_rows = 8;
        let db = TrajectDb::open(cfg).unwrap();
        let batch = |from: u8, to: u8| -> Vec<Span> {
            (from..to)
                .map(|n| Span {
                    trace_id: TraceId([n; 16]),
                    span_id: SpanId([n; 8]),
                    start_ns: 1,
                    end_ns: 2,
                    model: "m".into(),
                    ..Default::default()
                })
                .collect()
        };
        let segments = |db: &TrajectDb| db.inner.read().unwrap().columnar.segments.len();
        db.ingest_spans(batch(1, 5)).unwrap();
        db.flush().unwrap();
        db.ingest_spans(batch(5, 7)).unwrap();
        for n in 1..=3 {
            let score = json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let field = if source == "spans" { "model" } else { "name" };
        let sql = format!(
            "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT {field}, countState() AS c FROM {source} GROUP BY {field}"
        );
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        let (entered, flushed, ingested, erased_early) = thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(HANG + HANG);
                    })))
                });
                db.query(&sql)
            });
            let entered = wait.recv_timeout(HANG);
            let before = segments(db);
            // Ten more spans cross the 8-row threshold, so this ingest runs the
            // inline auto-flush, which takes the memtable flush gate exclusively.
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                db.ingest_spans(batch(7, 17)).unwrap();
                db.ingest_spans(batch(17, 19)).unwrap();
                done.send(segments(db)).unwrap();
            });
            let flushed = finished.recv_timeout(HANG).map(|after| after > before);
            // A span erasure waits for the POPULATE. Give it time to queue.
            let (purged, purge_done) = mpsc::channel();
            scope.spawn(move || {
                purged
                    .send(db.purge_trace_spans_only(&TraceId([1; 16])))
                    .unwrap();
            });
            thread::sleep(Duration::from_millis(200));
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                db.ingest_spans(batch(19, 21)).unwrap();
                done.send(()).unwrap();
            });
            let ingested = finished.recv_timeout(HANG);
            let erased_early = purge_done.try_recv().is_ok();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            purge_done.recv_timeout(HANG).unwrap().unwrap();
            (entered, flushed, ingested, erased_early)
        });
        entered.unwrap();
        assert_eq!(flushed, Ok(true), "{source}: auto-flush must run while POPULATE is paused");
        assert_eq!(ingested, Ok(()), "{source}: span ingest must not queue behind the erasure");
        assert!(!erased_early, "{source}: erasure must wait for the POPULATE to publish");
        let expected = if source == "spans" { 19 } else { 3 };
        for sql in [
            "SELECT countMerge(c) FROM m_t".to_string(),
            format!("SELECT count() FROM {source}"),
        ] {
            assert_eq!(
                db.query(&sql).unwrap().rows[0][0].as_u64(),
                Some(expected),
                "{source}: {sql}"
            );
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_paused_populate_leaves_flush_gate_free() {
        for source in ["spans", "scores"] {
            populate_paused_under_flush_and_erasure(source);
        }
    }

    /// Writers outside ordinary ingest (the LWW tombstone phase and the rebalance score
    /// purge) must also wait for the publish. A delete applied after the catch-up queue is
    /// taken but before the view is registered is neither queued nor seen by the new view,
    /// which would keep the backfilled row counted.
    fn delete_during_publish(source: &str) {
        let dir =
            std::env::temp_dir().join(format!("tra281-publish-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for n in 1..=3u8 {
            db.ingest_spans(vec![Span {
                trace_id: TraceId([n; 16]),
                span_id: SpanId([n; 8]),
                start_ns: 1,
                end_ns: 2,
                model: "m".into(),
                ..Default::default()
            }])
            .unwrap();
            let score = json::parse(&format!(
                r#"{{"trace_id":"{}","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#,
                TraceId([n; 16]).to_hex()
            ))
            .unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let tombstone = Span {
            trace_id: TraceId([1; 16]),
            span_id: SpanId([1; 8]),
            start_ns: 1,
            end_ns: 2,
            model: "m".into(),
            attributes: [
                ("_version".into(), JsonValue::Int(2)),
                ("is_deleted".into(), JsonValue::Bool(true)),
            ]
            .into(),
            ..Default::default()
        };
        let field = if source == "spans" { "model" } else { "name" };
        let sql = format!(
            "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT {field}, countState() AS c FROM {source} GROUP BY {field}"
        );
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                PUBLISH_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(&sql)
            });
            wait.recv_timeout(Duration::from_secs(30)).unwrap();
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                let deleted = if source == "spans" {
                    db.ingest_spans_lww(vec![tombstone]).map(|_| ())
                } else {
                    db.purge_trace_scores_batch(&[TraceId([1; 16])]).map(|_| ())
                };
                done.send(deleted).unwrap();
            });
            // A delete that ignores the gate finishes inside the publish window.
            let early = finished.recv_timeout(Duration::from_millis(300));
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            match early {
                Ok(deleted) => deleted.unwrap(),
                Err(_) => finished
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap()
                    .unwrap(),
            }
        });
        for sql in [
            "SELECT countMerge(c) FROM m_t".to_string(),
            format!("SELECT count() FROM {source}"),
        ] {
            assert_eq!(
                db.query(&sql).unwrap().rows[0][0].as_u64(),
                Some(2),
                "{source}: {sql}"
            );
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_deletes_during_publish_reach_the_new_view() {
        for source in ["spans", "scores"] {
            delete_during_publish(source);
        }
    }

    /// A score DELETE that lands while a scores POPULATE folds its snapshot is queued and
    /// replayed at publish, so the backfilled score is retracted from the new view.
    #[test]
    fn tra281_score_delete_during_populate_is_retracted() {
        let dir =
            std::env::temp_dir().join(format!("tra281-sdel-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for n in 1..=3 {
            let score = json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let key = db
            .inner
            .read()
            .unwrap()
            .eval_lsm
            .all_scores()
            .unwrap()
            .into_iter()
            .find(|s| s.score_id == "s1")
            .unwrap()
            .lsm_key();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let key = &key;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(30)).unwrap();
            let (done, finished) = mpsc::channel();
            scope.spawn(move || done.send(db.delete_score(key)).unwrap());
            let deleted = finished.recv_timeout(Duration::from_secs(5));
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            deleted.expect("the delete must not wait for the fold").unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM scores"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(2), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 1 for a custom source: a writer whose store write has landed but whose
    /// MV feed has not run yet still holds the source gate, so the cut waits for it and
    /// the scan counts that row once. A row stored after the scan is queued and replayed
    /// at publish.
    #[test]
    fn tra281_cut_waits_for_a_writer_between_store_and_feed() {
        let dir =
            std::env::temp_dir().join(format!("tra281-feed-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO events VALUES (1,'a')").unwrap();
        db.query("INSERT INTO events VALUES (2,'a')").unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT kind, countState() AS c FROM events GROUP BY kind";
        let (folded, fold_seen) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        let table = db.custom_tables().resolve_table_name("events").unwrap();
        thread::scope(|scope| {
            let db = &db;
            let gate = db
                .mv_catalog()
                .source_write(&MvSourceTable::Custom(table.clone()))
                .unwrap();
            let row: CustomRow = BTreeMap::from([
                ("id".to_string(), JsonValue::Int(3)),
                ("kind".to_string(), JsonValue::String("a".into())),
            ]);
            db.custom_tables().insert_rows(&table, vec![row.clone()]).unwrap();
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        folded.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            assert!(
                fold_seen.recv_timeout(Duration::from_millis(300)).is_err(),
                "the cut must wait for the writer that holds the gate"
            );
            db.mv_catalog().on_custom_rows_ingested(&table, &[row]).unwrap();
            drop(gate);
            fold_seen.recv_timeout(Duration::from_secs(30)).unwrap();
            db.query("INSERT INTO events VALUES (4,'a')").unwrap();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM events"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(4), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A custom-source POPULATE pins the table under the cut and scans the pin after releasing
    /// it, so an insert into the source made while the scan runs finishes at once and is
    /// replayed at publish. Flushed segments and memtable rows are both in the pin.
    #[test]
    fn custom_source_insert_completes_while_the_backfill_scan_runs() {
        let dir =
            std::env::temp_dir().join(format!("populate-pin-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO events VALUES (1,'a')").unwrap();
        db.custom_tables().flush_all().unwrap();
        db.query("INSERT INTO events VALUES (2,'a')").unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT kind, countState() AS c FROM events GROUP BY kind";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                crate::storage::custom_tables::PINNED_SCAN_STARTED.with(|slot| {
                    slot.replace(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(30))
                .expect("the backfill must scan a pinned snapshot");
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                done.send(db.query("INSERT INTO events VALUES (3,'a')").map(|_| ()))
                    .unwrap();
            });
            let inserted = finished.recv_timeout(Duration::from_secs(2));
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            inserted
                .expect("the insert must not wait for the backfill scan")
                .unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM events"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(3), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 1 for the scores source: a score writer whose store write has landed but
    /// whose MV feed has not run yet still holds the Scores gate, so the cut waits for it and
    /// the snapshot counts that score once. A score stored after the snapshot is queued and
    /// replayed at publish.
    #[test]
    fn tra281_scores_cut_waits_for_a_writer_between_store_and_feed() {
        let dir =
            std::env::temp_dir().join(format!("tra281-sfeed-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let score = |n: u8| {
            json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap()
        };
        for n in 1..=2 {
            db.ingest_score_json_as_role(&[score(n)], None).unwrap();
        }
        // A third score, stored below the way a writer stores it, before its view feed.
        let mut held = db
            .inner
            .read()
            .unwrap()
            .eval_lsm
            .all_scores()
            .unwrap()
            .into_iter()
            .find(|s| s.score_id == "s1")
            .unwrap();
        held.score_id = "s3".into();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name";
        let (folded, fold_seen) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let gate = db.mv_catalog().source_write(&MvSourceTable::Scores).unwrap();
            db.inner.write().unwrap().eval_lsm.put_score(&held).unwrap();
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        folded.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            assert!(
                fold_seen.recv_timeout(Duration::from_millis(300)).is_err(),
                "the cut must wait for the score writer that holds the gate"
            );
            db.mv_catalog()
                .on_scores_ingested(std::slice::from_ref(&held))
                .unwrap();
            drop(gate);
            fold_seen.recv_timeout(Duration::from_secs(30)).unwrap();
            db.ingest_score_json_as_role(&[score(4)], None).unwrap();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM scores"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(4), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A scores POPULATE paused in its fold holds the erasure gate (read). A user erasure
    /// queued behind it holds `s3_publish_lock`, and a rebalance score purge queues behind
    /// the erasure. The purge must not hold the Scores gate while it waits, or the POPULATE
    /// publish (which needs that gate exclusively) would wait for it until the deadline while
    /// the erasure waits for the POPULATE. All three must finish well inside the deadline.
    #[test]
    fn tra281_scores_populate_purge_and_erasure_do_not_wait_on_each_other() {
        let dir =
            std::env::temp_dir().join(format!("tra281-cycle-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for n in 1..=3u8 {
            let score = json::parse(&format!(
                r#"{{"trace_id":"{}","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#,
                TraceId([n; 16]).to_hex()
            ))
            .unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(30)).unwrap();
            // The erasure takes `s3_publish_lock`, then waits for the erasure gate.
            let erasure = scope.spawn(move || db.delete_user_data("nobody"));
            thread::sleep(Duration::from_millis(200));
            // The purge queues behind the erasure.
            let purge = scope.spawn(move || db.purge_trace_scores_batch(&[TraceId([1; 16])]));
            thread::sleep(Duration::from_millis(200));
            let released = std::time::Instant::now();
            release.send(()).unwrap();
            let populated = worker.join().unwrap();
            let populate_took = released.elapsed();
            populated.expect("POPULATE must publish, not time out behind the purge");
            assert!(
                populate_took < Duration::from_secs(10),
                "POPULATE took {populate_took:?} to publish after it resumed"
            );
            erasure.join().unwrap().expect("user erasure");
            purge.join().unwrap().expect("score purge");
            assert!(
                released.elapsed() < Duration::from_secs(10),
                "erasure and purge took {:?} after the POPULATE resumed",
                released.elapsed()
            );
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM scores"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(2), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 4: a span history that decodes well above a 16 MiB budget backfills
    /// with a non-zero reservation that stays inside the budget and is fully released.
    #[test]
    fn tra281_budgeted_span_backfill_stays_within_limit() {
        use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
        const BUDGET: usize = 16 * 1024 * 1024;
        let dir =
            std::env::temp_dir().join(format!("tra281-budget-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for start in (0..192u64).step_by(16) {
            let rows = (start + 1..=start + 16)
                .map(|id| Span {
                    trace_id: TraceId([7; 16]),
                    span_id: SpanId(id.to_be_bytes()),
                    start_ns: 1,
                    end_ns: 2,
                    model: "m".into(),
                    output_text: "x".repeat(128 * 1024),
                    ..Default::default()
                })
                .collect();
            db.ingest_spans(rows).unwrap();
            db.flush().unwrap();
        }
        let ctx = QueryExecutionContext::new(None, BUDGET, None);
        let (seen, observed) = mpsc::channel();
        FOLD_HOOK.with(|slot| {
            slot.replace(Some(Box::new(move |used| seen.send(used).unwrap())))
        });
        let ddl = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        execute_statement_with_ctx(&db, parse_query(ddl).unwrap(), None, "test", &ctx).unwrap();
        let used = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(used > 0 && used <= BUDGET, "reserved {used} bytes during the backfill");
        assert_eq!(ctx.used_bytes.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_t").unwrap().rows[0][0].as_u64(),
            Some(192)
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 4: a backfill of more than 65,536 identities spills the seen store at
    /// the threshold instead of buffering every record in memory.
    #[test]
    fn tra281_backfill_spills_seen_records_at_threshold() {
        let dir =
            std::env::temp_dir().join(format!("tra281-spill-{}", SpanId::new_random().to_hex()));
        let catalog = MaterializedViewCatalog::open(&dir).unwrap();
        let def = MaterializedViewDef::new(
            "big",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            None,
            vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "*")],
        );
        let ctx = QueryExecutionContext::default();
        let total = SEEN_MEM_SPILL_THRESHOLD + 4_464;
        let mut build = catalog
            .begin_population_at_step(def, false, false, &ctx, None, None, true, None)
            .unwrap()
            .expect("a new view starts a population");
        drop(build.cut().unwrap());
        let mut peak = 0;
        for start in (0..total).step_by(1_000) {
            let chunk: Vec<Span> = (start..total.min(start + 1_000))
                .map(|i| Span {
                    trace_id: TraceId([9; 16]),
                    span_id: SpanId(((i + 1) as u64).to_be_bytes()),
                    model: "m".into(),
                    ..Default::default()
                })
                .collect();
            assert_eq!(build.spans(&chunk, true).unwrap(), chunk.len());
            peak = peak.max(build.mv.as_ref().unwrap().seen_store.mem_len());
        }
        assert!(peak <= SEEN_MEM_SPILL_THRESHOLD, "seen buffer peaked at {peak}");
        assert!(
            !build.mv.as_ref().unwrap().seen_store.runs.is_empty(),
            "the backfill must spill seen records into runs"
        );
        assert!(build.publish().unwrap());
        assert_eq!(
            catalog.query_mv_rows("big").unwrap()[0].values["c"].as_u64(),
            Some(total as u64)
        );
        drop(catalog);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Wait until a cut on `source` is registered as waiting.
    fn wait_for_waiting_cut(populations: &Populations, source: &MvSourceTable) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while populations
            .gates
            .lock()
            .unwrap()
            .get(source)
            .is_none_or(|c| c.waiting_cuts == 0)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the cut never started waiting"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Sixteen writers that overlap continuously, so the source always has a reader, must not
    /// keep a cut waiting: once the cut waits, new writers wait behind it.
    #[test]
    fn cut_is_not_starved_by_overlapping_writers() {
        let populations = Populations::default();
        let source = MvSourceTable::Spans;
        let stop = AtomicBool::new(false);
        let ctx = QueryExecutionContext::new(Some(5_000), 0, None);
        let (p, s, halt) = (&populations, &source, &stop);
        thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(move || {
                    while !halt.load(AtomicOrdering::Acquire) {
                        let read = p.acquire_read(s).unwrap();
                        thread::sleep(Duration::from_millis(5));
                        drop(read);
                    }
                });
            }
            thread::sleep(Duration::from_millis(100));
            let started = std::time::Instant::now();
            let cut = populations.acquire_write(&source, &ctx);
            let waited = started.elapsed();
            stop.store(true, AtomicOrdering::Release);
            drop(cut.expect("the cut must not time out behind overlapping writers"));
            assert!(
                waited < Duration::from_secs(1),
                "the cut waited {waited:?} behind overlapping writers"
            );
        });
        assert!(populations.gates.lock().unwrap().is_empty());
    }

    /// A thread that already holds a read on a source takes a second one without waiting for
    /// a waiting cut, which itself waits for the first read.
    #[test]
    fn nested_read_does_not_wait_for_a_waiting_cut() {
        let populations = Populations::default();
        let source = MvSourceTable::Scores;
        let ctx = QueryExecutionContext::new(Some(20_000), 0, None);
        let (p, s, c) = (&populations, &source, &ctx);
        let outer = populations.acquire_read(&source).unwrap();
        thread::scope(|scope| {
            let (done, cut_done) = mpsc::channel();
            scope.spawn(move || done.send(p.acquire_write(s, c).map(drop)).unwrap());
            wait_for_waiting_cut(p, s);
            let (inner_done, inner_seen) = mpsc::channel();
            scope.spawn(move || {
                // Another thread holds no read, so it waits for the cut.
                inner_done.send(p.acquire_read(s).map(drop)).unwrap();
            });
            let nested = populations.acquire_read(&source).unwrap();
            assert!(
                inner_seen.recv_timeout(Duration::from_millis(200)).is_err(),
                "a thread without a read must wait for the waiting cut"
            );
            drop(nested);
            drop(outer);
            cut_done
                .recv_timeout(Duration::from_secs(10))
                .unwrap()
                .expect("the cut goes ahead once both reads are released");
            inner_seen.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        });
        assert!(populations.gates.lock().unwrap().is_empty());
    }

    /// A cut that gives up at its deadline wakes the writers it held back.
    #[test]
    fn cut_timeout_releases_waiting_writers() {
        let populations = Populations::default();
        let source = MvSourceTable::Spans;
        let ctx = QueryExecutionContext::new(Some(2_000), 0, None);
        let (p, s, c) = (&populations, &source, &ctx);
        let held = populations.acquire_read(&source).unwrap();
        thread::scope(|scope| {
            let (done, cut_done) = mpsc::channel();
            scope.spawn(move || done.send(p.acquire_write(s, c).map(drop)).unwrap());
            wait_for_waiting_cut(p, s);
            let (read_done, read_seen) = mpsc::channel();
            scope.spawn(move || read_done.send(p.acquire_read(s).map(drop)).unwrap());
            let timed_out = cut_done.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(timed_out.is_err(), "the cut must give up at its deadline");
            read_seen
                .recv_timeout(Duration::from_secs(10))
                .expect("the held-back writer must be woken")
                .unwrap();
        });
        drop(held);
        assert!(populations.gates.lock().unwrap().is_empty());
    }

    /// Every writer takes the source gate before the memtable flush gate. A span ingest held
    /// back by a waiting POPULATE cut therefore holds no flush gate, so a writer that holds
    /// the source gate and then needs the flush gate exclusively (as the LWW tombstone phase
    /// does) gets it, and the cut, the ingest and that writer all finish.
    #[test]
    fn ingest_held_back_by_a_cut_does_not_hold_the_flush_gate() {
        use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
        let dir =
            std::env::temp_dir().join(format!("populate-order-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let span = |n: u8| Span {
            trace_id: TraceId([n; 16]),
            span_id: SpanId([n; 8]),
            start_ns: 1,
            end_ns: 2,
            model: "m".into(),
            ..Default::default()
        };
        db.ingest_spans(vec![span(1), span(2)]).unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let ctx = QueryExecutionContext::new(Some(30_000), 0, None);
        thread::scope(|scope| {
            let db = &db;
            let ctx = &ctx;
            // Stands in for the LWW tombstone phase, which takes the source gate first.
            let held = db.mv_catalog().source_write(&MvSourceTable::Spans).unwrap();
            let populate = scope.spawn(move || {
                execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "test", ctx)
                    .map(drop)
            });
            wait_for_waiting_cut(&db.mv_catalog().populations, &MvSourceTable::Spans);
            let (ingested, ingest_done) = mpsc::channel();
            scope.spawn(move || ingested.send(db.ingest_spans(vec![span(3)]).map(drop)).unwrap());
            assert!(
                ingest_done.recv_timeout(Duration::from_millis(200)).is_err(),
                "a new writer must wait for the waiting cut"
            );
            let (locked, lock_done) = mpsc::channel();
            scope.spawn(move || {
                locked
                    .send(db.quiesce_bg_flush_and_lock_write().map(drop))
                    .unwrap()
            });
            let exclusive = lock_done.recv_timeout(Duration::from_secs(5));
            drop(held);
            exclusive
                .expect("the flush gate must be free while the ingest waits for the cut")
                .unwrap();
            populate.join().unwrap().unwrap();
            ingest_done.recv_timeout(Duration::from_secs(30)).unwrap().unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM spans"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(3), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Stateless span ingest does not read the erasure gate. A POPULATE paused in its backfill
    /// holds that gate and a user erasure queues behind it there; ingest still finishes at
    /// once, the erasure still waits for the POPULATE, and the view counts every span once.
    #[test]
    fn stateless_ingest_is_not_held_back_by_an_erasure_queued_behind_populate() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use crate::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
        const HANG: Duration = Duration::from_secs(30);
        let dir = std::env::temp_dir().join(format!(
            "populate-stateless-{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        let mut s3 = StatelessS3Config::new("populate", &dir);
        s3.durability = StatelessDurability::Sync;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        cfg.stateless_s3 = Some((store, s3));
        let db = TrajectDb::open(cfg).unwrap();
        let span = |n: u8| Span {
            trace_id: TraceId([n; 16]),
            span_id: SpanId([n; 8]),
            start_ns: 1,
            end_ns: 2,
            model: "m".into(),
            ..Default::default()
        };
        db.ingest_spans(vec![span(1), span(2)]).unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(HANG);
                    })))
                });
                db.query(sql).map(drop)
            });
            wait.recv_timeout(HANG).unwrap();
            let (erased, erase_done) = mpsc::channel();
            scope.spawn(move || erased.send(db.delete_user_data("nobody").map(drop)).unwrap());
            // Give the erasure time to queue on the erasure gate.
            thread::sleep(Duration::from_millis(200));
            let (ingested, ingest_done) = mpsc::channel();
            scope.spawn(move || ingested.send(db.ingest_spans(vec![span(3)]).map(drop)).unwrap());
            let ingest = ingest_done.recv_timeout(Duration::from_secs(2));
            let erased_early = erase_done.try_recv().is_ok();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            assert!(!erased_early, "the erasure must wait for the POPULATE to publish");
            erase_done.recv_timeout(HANG).unwrap().unwrap();
            ingest
                .expect("stateless ingest must not wait for the queued erasure")
                .unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM spans"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(3), "{sql}");
        }
        drop(db);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_populate_or_replace_waiting_on_serial_lock_enforces_owner_check() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_populate_replace_owner_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        db.query("CREATE ROLE role_a").unwrap();
        db.query("CREATE ROLE role_b").unwrap();
        for role in ["role_a", "role_b"] {
            db.query(&format!("GRANT SELECT, INSERT, DELETE ON * TO {role}"))
                .unwrap();
        }
        db.ingest_spans(vec![Span {
            trace_id: TraceId([0x31; 16]),
            span_id: SpanId([0x32; 8]),
            model: "gpt-4o".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_100_000_000,
            ..Default::default()
        }])
        .unwrap();
        db.flush().unwrap();

        let sql_a = "CREATE MATERIALIZED VIEW m TO a_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let sql_b = "CREATE OR REPLACE MATERIALIZED VIEW m TO b_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";

        let (paused_tx, paused_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (b_at_lock_tx, b_at_lock_rx) = mpsc::channel::<()>();
        let (b_done_tx, b_done_rx) = mpsc::channel::<()>();
        let a_released = AtomicBool::new(false);
        let b_reached_serial_lock = Arc::new(AtomicBool::new(false));

        let (b_res, b_saw_a_released) = thread::scope(|scope| {
            let db_ref = &db;
            let a_released_ref = &a_released;
            let b_reached_for_hook = Arc::clone(&b_reached_serial_lock);

            let worker_a = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused_tx.send(()).unwrap();
                        let _ = release_rx.recv_timeout(Duration::from_secs(10));
                    })))
                });
                db_ref.query_as_role(sql_a, Some("role_a"))
            });

            paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(db_ref.mv_catalog().get_mv("m").unwrap().is_none());

            let worker_b = scope.spawn(move || {
                BEFORE_SERIAL_LOCK_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |catalog: &MaterializedViewCatalog| {
                        assert!(
                            catalog.get_mv("m").unwrap().is_none(),
                            "view must not exist yet when role_b enters begin_population_at_step"
                        );
                        assert!(
                            catalog.populations.serial.try_lock().is_err(),
                            "role_a must still hold populations.serial when role_b arrives"
                        );
                        b_reached_for_hook.store(true, AtomicOrdering::Release);
                        b_at_lock_tx.send(()).unwrap();
                    })))
                });
                let res = db_ref.query_as_role(sql_b, Some("role_b"));
                let saw_release = a_released_ref.load(AtomicOrdering::Acquire);
                let _ = b_done_tx.send(());
                (res, saw_release)
            });

            b_at_lock_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                b_done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
                "role_b must remain blocked on populations.serial while role_a holds it"
            );

            a_released.store(true, AtomicOrdering::Release);
            release_tx.send(()).unwrap();
            worker_a.join().unwrap().unwrap();
            worker_b.join().unwrap()
        });

        assert!(
            b_reached_serial_lock.load(AtomicOrdering::Acquire),
            "role_b must have entered begin_population_at_step before role_a published"
        );
        assert!(
            b_saw_a_released,
            "role_b must have waited until role_a released populations.serial"
        );
        assert!(
            matches!(b_res, Err(DbError::PermissionDenied(_))),
            "role_b's CREATE OR REPLACE POPULATE waiting on serial lock must be denied, got {b_res:?}"
        );
        let def = db
            .mv_catalog()
            .get_mv("m")
            .unwrap()
            .expect("role_a's view must remain intact");
        assert_eq!(def.owner_role.as_deref(), Some("role_a"));
        assert_eq!(def.target_table.as_deref(), Some("a_t"));

        let b_after = db.query_as_role(sql_b, Some("role_b"));
        assert!(matches!(b_after, Err(DbError::PermissionDenied(_))));
        let a_replace = db.query_as_role(
            "CREATE OR REPLACE MATERIALIZED VIEW m TO a_t2 POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model",
            Some("role_a"),
        );
        assert!(
            a_replace.is_ok(),
            "owner role_a must be allowed to replace: {a_replace:?}"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
