//! Rebuild local indexes from immutable span sources. Resolve LWW before
//! indexing, without retaining a decoded span per identity.

use super::*;
use crate::query::spill::{ExternalMergeSort, SortSpec};
use crate::storage::merkle_dag::MerkleReadHandle;

pub(super) struct Sources {
    pub segments: Vec<Arc<ColumnarSegment>>,
    mem: Vec<Arc<Span>>,
    merkle: MerkleReadHandle,
    lww: bool,
    auto_sketch: bool,
    disabled: bool,
    data_dir: PathBuf,
    key_ring: Option<KeyRing>,
    budget: usize,
    dim: usize,
    profile: crate::codec::compress::CompressionProfile,
    collect_exclusions: bool,
    span_clear_epoch: u64,
    tombstones: lww_tombstones::LwwTombstoneSnapshot,
}

pub(super) struct Built {
    pub fulltext: FullTextIndex,
    pub complete: bool,
    pub vector: HnswIndex,
    pub vector_partitions: BTreeMap<usize, HnswIndex>,
    pub vector_partition_dims: HashMap<(TraceId, SpanId), usize>,
    pub skipped_explicit_dims: HashSet<usize>,
    pub excluded: HashSet<[u8; 24]>,
}

#[cfg(test)]
thread_local! {
    pub(super) static PEAK_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[inline]
fn decoded(_rows: usize) {
    #[cfg(test)]
    PEAK_ROWS.with(|peak| peak.set(peak.get().max(_rows)));
}

impl Sources {
    pub fn capture(db: &DbInner) -> Self {
        let mut segments = db.columnar.snapshot_segments();
        let lww = db.lww_read_dedup_needed.load(Ordering::Acquire) || db.has_active_lww_tombstones();
        if lww {
            segments.sort_by_key(|s| s.zonemap.segment_id);
        }
        Self {
            segments,
            mem: db.span_memtable.snapshot_all(),
            merkle: db.merkle.read_handle(),
            lww,
            auto_sketch: db.config.auto_sketch_embeddings,
            disabled: db.config.disable_inmem_secondary_indexes,
            data_dir: db.config.data_dir.clone(),
            key_ring: db.config.resolved_key_ring(),
            // Two bounded sorts can be live during the winner handoff.
            budget: (db.config.max_query_memory_bytes / 2).clamp(16 * 1024, 16 * 1024 * 1024),
            dim: db.config.vector_dim,
            profile: db.config.compression_profile,
            collect_exclusions: db.indexes.read().is_ok_and(|idx| idx.ivf_vector.is_some()),
            span_clear_epoch: db.span_clear_epoch.load(Ordering::Acquire),
            tombstones: db.active_lww_tombstone_snapshot(),
        }
    }

    pub fn build(&self) -> Result<Built> {
        let mut out = Built {
            fulltext: FullTextIndex::new(),
            complete: !self.disabled && !self.segments.iter().any(|s| s.is_cold_remote()),
            vector: HnswIndex::new(self.dim, DistanceMetric::Cosine),
            vector_partitions: BTreeMap::new(),
            vector_partition_dims: HashMap::new(),
            skipped_explicit_dims: HashSet::new(),
            excluded: HashSet::new(),
        };
        out.vector.set_compression_profile(self.profile);
        if self.lww || !self.tombstones.is_empty() {
            self.build_lww(&mut out)?;
        } else {
            let mut seen_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
            for sp in self.mem.iter().rev() {
                self.index_newest_first(&mut out, sp, &mut seen_ids);
            }
            for seg in self.segments.iter().rev().filter(|s| !s.is_cold_remote()) {
                if !out.fulltext.ensure_capacity_for_insert(MAX_INMEM_FULLTEXT_DOCS) {
                    out.complete = false;
                    if out.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES {
                        break;
                    }
                }
                seg.for_each_row_group(None, None, |rows| {
                    decoded(rows.len());
                    for sp in rows.iter().rev() {
                        self.index_newest_first(&mut out, sp, &mut seen_ids);
                    }
                    Ok(true)
                })?;
            }
        }
        Ok(out)
    }

    fn index_newest_first(
        &self,
        out: &mut Built,
        sp: &Span,
        seen_ids: &mut HashSet<(TraceId, SpanId)>,
    ) {
        if !sp.span_id.is_zero() && !seen_ids.insert((sp.trace_id, sp.span_id)) {
            return;
        }
        self.index(out, sp);
    }

    fn index(&self, out: &mut Built, sp: &Span) {
        if sp.is_lww_deleted() {
            if self.collect_exclusions {
                out.excluded.insert(pack_ivf_id(sp.trace_id, sp.span_id));
            }
            return;
        }
        if let Some(ref emb) = sp.embedding
            && (emb.len() > MAX_EXPLICIT_VECTOR_DIM
                || (emb.len() != out.vector.dim()
                    && !out.vector_partitions.contains_key(&emb.len())
                    && out.vector_partitions.len() >= MAX_EXPLICIT_PARTITION_DIMS))
        {
            out.skipped_explicit_dims.insert(emb.len());
        }
        out.complete &= index_span_with_handle_partitioned(
            sp,
            &self.merkle,
            &mut out.fulltext,
            &mut out.vector,
            &mut out.vector_partitions,
            &mut out.vector_partition_dims,
            None,
            self.profile,
            self.auto_sketch,
            self.span_clear_epoch,
            true,
        );
    }

    fn sorter(&self, order: Vec<SortSpec>) -> ExternalMergeSort {
        ExternalMergeSort::new(&self.data_dir, order, self.budget)
            .with_key_ring(self.key_ring.clone())
    }

    fn build_lww(&self, out: &mut Built) -> Result<()> {
        // Exact identity (including the raw ID), then winner first by unsigned
        // version, delete flag, source rank and physical position within source.
        // Numeric columns use the full i64 ordering of the spill comparator.
        let mut by_key = self.sorter(vec![
            SortSpec::asc(0),
            SortSpec::asc(1),
            SortSpec::asc(2),
            SortSpec::asc(3),
            SortSpec::asc(4),
            SortSpec::desc(5),
            SortSpec::desc(6),
            SortSpec::desc(7),
            SortSpec::desc(8),
        ]);
        let mut project = |sp: &Span, source: usize, row: usize| {
            let key = sp.lww_key();
            let trace = key.trace_id.0;
            by_key.push(vec![
                JsonValue::String(key.tenant_scope),
                JsonValue::Int(i64::from_le_bytes(trace[..8].try_into().unwrap())),
                JsonValue::Int(i64::from_le_bytes(trace[8..].try_into().unwrap())),
                JsonValue::Int(i64::from_le_bytes(key.span_id.0)),
                key.raw_span_id
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
                JsonValue::Int((sp.lww_version() ^ (1u64 << 63)) as i64),
                JsonValue::Bool(sp.is_lww_deleted()),
                JsonValue::Int(source as i64),
                JsonValue::Int(row as i64),
                JsonValue::Bool(sp.embedding.as_ref().is_some_and(|e| e.len() == self.dim)),
            ])
        };
        for (source, seg) in self.segments.iter().enumerate() {
            if seg.is_cold_remote() {
                continue;
            }
            let mut row = 0;
            seg.for_each_row_group(None, None, |rows| {
                decoded(rows.len());
                for sp in &rows {
                    // Row group readers filter .tdv entries, while sparse
                    // lookup below consumes physical offsets.
                    while row < seg.zonemap.row_count as usize && seg.is_row_deleted(row) {
                        row += 1;
                    }
                    project(sp, source, row)?;
                    row += 1;
                }
                Ok(true)
            })?;
        }
        for (row, sp) in self.mem.iter().enumerate() {
            project(sp, self.segments.len(), row)?;
        }

        // Restore source order so hot rows enter capped indexes first and the
        // second pass only opens groups with winning rows.
        let mut winners = self.sorter(vec![SortSpec::desc(0), SortSpec::asc(1)]);
        let mut last = Vec::new();
        by_key.finish_each(|mut row| {
            if row.len() != 10 {
                return Err(DbError::Corruption("invalid LWW projection".into()));
            }
            if row[..5] == last {
                return Ok(());
            }
            let shadowed_by_tombstone = if row[6] == JsonValue::Bool(true) {
                true
            } else if !self.tombstones.is_empty() {
                let mut tid = [0u8; 16];
                tid[..8].copy_from_slice(
                    &row[1]
                        .as_i64()
                        .ok_or_else(|| DbError::Corruption("invalid LWW identity".into()))?
                        .to_le_bytes(),
                );
                tid[8..].copy_from_slice(
                    &row[2]
                        .as_i64()
                        .ok_or_else(|| DbError::Corruption("invalid LWW identity".into()))?
                        .to_le_bytes(),
                );
                let sid = row[3]
                    .as_i64()
                    .ok_or_else(|| DbError::Corruption("invalid LWW identity".into()))?
                    .to_le_bytes();
                let key = SpanLwwKey {
                    tenant_scope: row[0].as_str().unwrap_or("").to_string(),
                    trace_id: TraceId(tid),
                    span_id: SpanId(sid),
                    raw_span_id: row[4].as_str().map(str::to_string),
                };
                let ver = (row[5]
                    .as_i64()
                    .ok_or_else(|| DbError::Corruption("invalid LWW version".into()))?
                    as u64)
                    ^ (1u64 << 63);
                self.tombstones
                    .get(&key, self.key_ring.as_ref())?
                    .is_some_and(|tv| ver <= tv)
            } else {
                false
            };
            if shadowed_by_tombstone {
                if self.collect_exclusions {
                    let mut id = [0; 24];
                    for (dst, part) in id.as_chunks_mut::<8>().0.iter_mut().zip(&row[1..4]) {
                        dst.copy_from_slice(
                            &part
                                .as_i64()
                                .ok_or_else(|| DbError::Corruption("invalid LWW identity".into()))?
                                .to_le_bytes(),
                        );
                    }
                    out.excluded.insert(id);
                }
            } else {
                winners.push(row.split_off(7))?;
            }
            row.truncate(5);
            last = row;
            Ok(())
        })?;

        let mut source = self.segments.len();
        let mut pending = Vec::new();
        let visit = |out: &mut Built, source: usize, pending: &mut Vec<usize>| -> Result<()> {
            if !pending.is_empty() {
                self.segments[source].visit_live_span_rows(pending, |_, sp| {
                    decoded(1);
                    self.index(out, &sp);
                })?;
                pending.clear();
            }
            Ok(())
        };
        winners.finish_each(|row| {
            let [
                JsonValue::Int(src),
                JsonValue::Int(pos),
                JsonValue::Bool(explicit),
            ] = row.as_slice()
            else {
                return Err(DbError::Corruption("invalid LWW winner locator".into()));
            };
            let (src, pos) = (*src as usize, *pos as usize);
            if source != src || pending.len() == 8192 {
                visit(out, source, &mut pending)?;
                source = src;
            }
            if !explicit
                && !out.fulltext.ensure_capacity_for_insert(MAX_INMEM_FULLTEXT_DOCS)
                && (!self.auto_sketch || out.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES)
            {
                out.complete = false;
            } else if src == self.segments.len() {
                self.index(out, &self.mem[pos]);
            } else {
                pending.push(pos);
            }
            Ok(())
        })?;
        visit(out, source, &mut pending)
    }
}

impl Sources {
    pub fn add_linked_text(
        &self,
        out: &mut Built,
        linked: &crate::storage::eval_lsm::LinkedTextSnapshot,
        ctx: &QueryExecutionContext,
    ) -> Result<()> {
        use crate::storage::eval_lsm::LsmNamespace;
        for ns in [
            LsmNamespace::MediaAsset,
            LsmNamespace::ComputerAction,
            LsmNamespace::VoiceTurn,
        ] {
            linked.visit(ns, ctx, |payload| {
                let (tid, sid, txt, attrs, embedding, own_id) = match ns {
                    LsmNamespace::MediaAsset => {
                        let a = MediaAsset::decode_bin(payload)?;
                        let sid = a
                            .span_id
                            .unwrap_or_else(|| synthetic_multimodal_span_id("media", &a.asset_id));
                        (a.trace_id, sid, a.searchable_text(), a.attributes, None, true)
                    }
                    LsmNamespace::ComputerAction => {
                        let a = ComputerAction::decode_bin(payload)?;
                        let sid = a.span_id.unwrap_or_else(|| {
                            synthetic_multimodal_span_id("action", &a.action_id)
                        });
                        (a.trace_id, sid, a.searchable_text(), a.attributes, None, true)
                    }
                    LsmNamespace::VoiceTurn => {
                        let a = VoiceTurn::decode_bin(payload)?;
                        let own_id = a.span_id.is_none();
                        let sid = a
                            .span_id
                            .unwrap_or_else(|| synthetic_multimodal_span_id("voice", &a.turn_id));
                        (
                            a.trace_id,
                            sid,
                            a.searchable_text(),
                            a.attributes,
                            a.embedding,
                            own_id,
                        )
                    }
                    _ => unreachable!(),
                };
                if !txt.trim().is_empty() {
                    let mut paths = Vec::new();
                    for (k, v) in attrs.iter().take(32) {
                        v.flatten_paths(k, &mut paths);
                    }
                    out.fulltext.append_to_document(tid, sid, &[&txt], &paths);
                }
                let indexed_emb = embedding.as_deref().is_some_and(|emb| {
                    crate::engine::insert_multimodal_vector_for_dim(
                        tid,
                        sid,
                        emb,
                        own_id,
                        &mut out.vector,
                        &mut out.vector_partitions,
                        &mut out.vector_partition_dims,
                        self.profile,
                    ) != crate::engine::MultimodalVectorInsert::Skipped
                });
                if !indexed_emb && self.auto_sketch && !txt.trim().is_empty() {
                    out.vector
                        .insert(tid, sid, &embed_text_sketch(&txt, self.dim));
                }
                Ok(())
            })?;
        }
        let mut track_traces: std::collections::HashMap<String, TraceId> =
            std::collections::HashMap::new();
        linked.visit(LsmNamespace::MediaTrack, ctx, |payload| {
            let track = crate::multimodal::stream::MediaTrack::decode_bin(payload)?;
            track_traces.insert(track.track_id, track.trace_id);
            Ok(())
        })?;
        if !track_traces.is_empty() {
            let chunk_prefix =
                crate::storage::eval_lsm::EvalLsmStore::composite_key(LsmNamespace::MediaChunk, "");
            linked.visit_with_key(LsmNamespace::MediaChunk, ctx, |composite_key, payload| {
                let raw = composite_key
                    .strip_prefix(&chunk_prefix)
                    .unwrap_or(composite_key);
                if let Some((track_id, _chunk_idx)) = raw.rsplit_once(':')
                    && let Some(&trace_id) = track_traces.get(track_id)
                {
                    let chunk = crate::multimodal::stream::MediaChunkRef::decode_bin(payload)?;
                    crate::engine::index_media_chunk_into_secondary(
                        trace_id,
                        track_id,
                        &chunk,
                        &mut out.fulltext,
                        &mut out.vector,
                        &mut out.vector_partitions,
                        &mut out.vector_partition_dims,
                        self.profile,
                        self.auto_sketch,
                    );
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(id: u64, version: i64, name: &str) -> Span {
        Span {
            trace_id: TraceId((id as u128).to_be_bytes()),
            span_id: SpanId(id.to_be_bytes()),
            start_ns: id + 1,
            end_ns: id + 2,
            attributes: [("_version".into(), JsonValue::Int(version))].into(),
            name: name.into(),
            ..Span::default()
        }
    }

    #[test]
    fn tra284_bounded_spill_winners_and_physical_offsets() {
        let dir = std::env::temp_dir().join(format!("tra284-{}", TraceId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let mut first = (1..=1024).map(|i| span(i, 1, "live")).collect::<Vec<_>>();
        first[9].name = "amberlark".into();
        first[19].name = "ospreygone".into();
        db.ingest_spans(first).unwrap();
        db.flush().unwrap();
        let mut deleted = span(20, 1, "ospreygone");
        deleted
            .attributes
            .insert("is_deleted".into(), JsonValue::Bool(true));
        db.ingest_spans(vec![span(10, 2, "cobaltlark"), deleted])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![span(10, 1, "stale"), span(11, 2, "memwinner")])
            .unwrap();
        db.purge_trace_spans_batch(&[TraceId(1u128.to_be_bytes())])
            .unwrap();
        db.delete_user_data("nobody").unwrap();
        assert!(dir.join("lww_unreconciled").exists());
        {
            let inner = db.inner.read().unwrap();
            let mut sources = Sources::capture(&inner);
            assert!(sources.lww);
            sources.budget = 16 * 1024;
            sources.collect_exclusions = true;
            PEAK_ROWS.set(0);
            let built = sources.build().unwrap();
            assert!((1..=1024).contains(&PEAK_ROWS.get()));
            assert_eq!(built.fulltext.doc_count(), 1022);
            for (term, expected) in [
                ("amberlark", 0),
                ("ospreygone", 0),
                ("cobaltlark", 1),
                ("stale", 0),
                ("memwinner", 1),
            ] {
                assert_eq!(built.fulltext.matching_docs(term).len(), expected, "{term}");
            }
            assert!(built.excluded.contains(&pack_ivf_id(
                TraceId(20u128.to_be_bytes()),
                SpanId(20u64.to_be_bytes())
            )));
        }
        for (term, expected) in [("amberlark", 0), ("ospreygone", 0), ("cobaltlark", 1)] {
            let q = format!("SELECT span_id FROM spans WHERE MATCHES '{term}'");
            assert_eq!(db.query(&q).unwrap().rows.len(), expected);
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra284_dedup_off_indexes_every_span_with_segment_bounded_peak() {
        let dir = std::env::temp_dir().join(format!("tra284-{}", TraceId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        // No `_version`, so read-time LWW dedup stays off.
        let plain = |i: u64, name: &str| {
            let mut s = span(i, 1, name);
            s.attributes.clear();
            s
        };
        for batch in 0..3u64 {
            let spans = (batch * 1000 + 1..=batch * 1000 + 1000)
                .map(|i| plain(i, if i == 1500 { "kestrelplain" } else { "live" }))
                .collect::<Vec<_>>();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
        }
        db.ingest_spans(vec![plain(3001, "live")]).unwrap();
        assert!(!dir.join("lww_unreconciled").exists());
        {
            let inner = db.inner.read().unwrap();
            let sources = Sources::capture(&inner);
            assert!(!sources.lww);
            let max_segment = inner
                .columnar
                .segments
                .iter()
                .map(|s| s.zonemap.row_count as usize)
                .max()
                .unwrap();
            PEAK_ROWS.set(0);
            let built = sources.build().unwrap();
            assert!((1..=max_segment).contains(&PEAK_ROWS.get()));
            assert_eq!(built.fulltext.doc_count(), 3001);
            assert_eq!(built.fulltext.matching_docs("kestrelplain").len(), 1);
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    // Run explicitly for sizing. Every API must enter the unreconciled path.
    #[test]
    #[ignore = "local disk scale check with 900,000 input rows"]
    fn tra284_scale_all_rebuild_callers() {
        for n in [300_000u64, 600_000] {
            let dir =
                std::env::temp_dir().join(format!("tra284-{}", TraceId::new_random().to_hex()));
            let mut cfg = DbConfig::new(&dir);
            cfg.span_memtable_flush_rows = 60_000;
            cfg.auto_sketch_embeddings = false;
            let db = TrajectDb::open(cfg).unwrap();
            for start in (1..=n).step_by(50_000) {
                db.ingest_spans(
                    (start..start + 50_000)
                        .map(|id| span(id, 1, "live"))
                        .collect(),
                )
                .unwrap();
                db.flush().unwrap();
            }
            for op in 0..6 {
                let max_segment = {
                    let inner = db.inner.read().unwrap();
                    assert!(dir.join("lww_unreconciled").exists());
                    assert!(inner.lww_read_dedup_needed.load(Ordering::Acquire));
                    inner
                        .columnar
                        .segments
                        .iter()
                        .map(|s| s.zonemap.row_count as usize)
                        .max()
                        .unwrap()
                };
                PEAK_ROWS.set(0);
                match op {
                    0 => {
                        db.vacuum().unwrap();
                    }
                    1 => {
                        db.delete_user_data("nobody").unwrap();
                    }
                    2 => {
                        db.purge_trace(&TraceId(1u128.to_be_bytes())).unwrap();
                    }
                    3 => {
                        db.query("DELETE FROM spans WHERE span_id='0000000000000002'")
                            .unwrap();
                    }
                    4 => {
                        assert_eq!(
                            db.purge_trace_spans_batch(&[TraceId(3u128.to_be_bytes())])
                                .unwrap(),
                            1
                        );
                    }
                    _ => {
                        db.rebuild_secondary_indexes().unwrap();
                    }
                }
                let peak = PEAK_ROWS.get();
                eprintln!("n={n}, op={op}, decoded_peak={peak}");
                assert!(peak > 0 && peak <= max_segment);
            }
            drop(db);
            fs::remove_dir_all(dir).unwrap();
        }
    }
}
