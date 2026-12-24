//! Full-Text BM25 & Flattened JSON-Path Inverted Index (`.tidx`).
//! Supports code/identifier-aware tokenization, delta-varint postings persistence,
//! Okapi BM25 ranking, prefix queries, boolean AND/OR/NOT, and exact JSON-path filtering.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, TraceId};

const TIDX_MAGIC: &[u8; 4] = b"TIDX";
const TIDX_ZSTD_MAGIC: &[u8; 4] = b"TIZ2";
const TIDX_ZSTD_SCOPED_MAGIC: &[u8; 4] = b"TIZ3";
const TIDX_ZSTD_UNICODE_MAGIC: &[u8; 4] = b"TIZ4";
const TIDX_ZSTD_UNICODE_SCOPED_MAGIC: &[u8; 4] = b"TIZ5";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DocRef {
    pub trace_id: TraceId,
    pub span_id: SpanId,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub doc_id: u32,
    pub doc_ref: DocRef,
    pub score: f64,
}

/// Inverted full-text + JSON-path index with Okapi BM25 scoring.
#[derive(Debug, Default, Clone)]
pub struct FullTextIndex {
    docs: Vec<DocRef>,
    /// Tenant scope parallel to `docs` (`""` for unscoped/legacy docs; prevents cross-tenant
    /// `(TraceId, SpanId)` shadowing!).
    doc_tenants: Vec<String>,
    /// Parallel to `docs`: `true` iff `index_document_scoped` has indexed the primary span body,
    /// `false` if this doc was created only by `append_to_document*` (e.g. media/action/voice
    /// arriving before the host span, or span-less orphan media/track transcripts).
    primary_indexed: Vec<bool>,
    /// Number of live (non-deleted) docs with `primary_indexed == true`.
    primary_doc_count: usize,
    doc_lengths: Vec<u32>,
    doc_lookup: HashMap<(String, TraceId, SpanId), u32>,
    id_to_docs: HashMap<(TraceId, SpanId), Vec<u32>>,
    deleted_docs: HashSet<u32>,
    total_tokens: u64,
    /// term -> sorted list of (doc_id, term_freq)
    postings: BTreeMap<String, Vec<(u32, u32)>>,
    /// `false` for indexes built with the Unicode + CJK bigram tokenizer (`TIZ4`/`TIZ5`); `true`
    /// when deserialized from legacy `TIDX`/`TIZ2`/`TIZ3` files so open triggers a rebuild.
    legacy_ascii_format: bool,
    /// Number of full in-memory tombstone compactions performed on this index instance.
    compaction_count: u64,
}

impl FullTextIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_unicode_tokenizer(&self) -> bool {
        !self.legacy_ascii_format
    }

    pub fn doc_count(&self) -> usize {
        self.docs.len().saturating_sub(self.deleted_docs.len())
    }

    /// Total allocated document slots (live + tombstoned).
    pub fn total_slot_count(&self) -> usize {
        self.docs.len()
    }

    /// Number of tombstoned document slots awaiting compaction.
    pub fn deleted_doc_count(&self) -> usize {
        self.deleted_docs.len()
    }

    /// Number of full in-memory tombstone compactions executed on this index instance.
    pub fn compaction_count(&self) -> u64 {
        self.compaction_count
    }

    /// Bounded tombstone slot headroom allowed above `max_docs` before triggering an amortized
    /// full-index compaction on insert. Prevents single-document updates/deletes at capacity
    /// (`max_docs = 250_000`) from rebuilding the entire index on every mutation while keeping
    /// total allocated slots tightly bounded (`<= max_docs + 15_625`).
    #[inline]
    pub fn slot_headroom(max_docs: usize) -> usize {
        (max_docs / 16).min(16_384)
    }

    /// Returns `true` when live documents have reached `max_docs`.
    pub fn is_at_capacity(&self, max_docs: usize) -> bool {
        self.doc_count() >= max_docs
    }

    /// Compact tombstoned documents and dead postings in memory, remapping all live documents to
    /// dense `0..live_count` IDs and returning the number of reclaimed tombstones.
    pub fn compact_in_memory(&mut self) -> usize {
        let reclaimed = self.deleted_docs.len();
        if reclaimed == 0 {
            return 0;
        }
        let live_cap = self.doc_count();
        let mut remap: Vec<Option<u32>> = vec![None; self.docs.len()];
        let mut new_docs = Vec::with_capacity(live_cap);
        let mut new_doc_tenants = Vec::with_capacity(live_cap);
        let mut new_primary_indexed = Vec::with_capacity(live_cap);
        let mut new_doc_lengths = Vec::with_capacity(live_cap);
        let mut new_doc_lookup = HashMap::with_capacity(live_cap);
        let mut new_id_to_docs: HashMap<(TraceId, SpanId), Vec<u32>> =
            HashMap::with_capacity(live_cap);
        let mut new_primary_doc_count = 0usize;
        let mut new_total_tokens = 0u64;

        let old_docs = std::mem::take(&mut self.docs);
        let old_tenants = std::mem::take(&mut self.doc_tenants);
        let old_primary = std::mem::take(&mut self.primary_indexed);
        let old_lengths = std::mem::take(&mut self.doc_lengths);

        for (old_id, (((doc, tenant), is_primary), dlen)) in old_docs
            .into_iter()
            .zip(old_tenants)
            .zip(old_primary)
            .zip(old_lengths)
            .enumerate()
        {
            if self.deleted_docs.contains(&(old_id as u32)) {
                continue;
            }
            let new_id = new_docs.len() as u32;
            remap[old_id] = Some(new_id);
            let tid = doc.trace_id;
            let sid = doc.span_id;
            new_doc_lookup.insert((tenant.clone(), tid, sid), new_id);
            new_id_to_docs.entry((tid, sid)).or_default().push(new_id);
            new_docs.push(doc);
            new_doc_tenants.push(tenant);
            new_primary_indexed.push(is_primary);
            new_doc_lengths.push(dlen);
            if is_primary {
                new_primary_doc_count += 1;
            }
            new_total_tokens = new_total_tokens.saturating_add(dlen as u64);
        }

        let mut new_postings: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
        for (term, list) in std::mem::take(&mut self.postings) {
            let mut live_list: Vec<(u32, u32)> = Vec::new();
            for (old_id, tf) in list {
                if let Some(new_id) = remap.get(old_id as usize).and_then(|x| *x) {
                    live_list.push((new_id, tf));
                }
            }
            if !live_list.is_empty() {
                live_list.shrink_to_fit();
                new_postings.insert(term, live_list);
            }
        }

        self.docs = new_docs;
        self.doc_tenants = new_doc_tenants;
        self.primary_indexed = new_primary_indexed;
        self.primary_doc_count = new_primary_doc_count;
        self.doc_lengths = new_doc_lengths;
        self.doc_lookup = new_doc_lookup;
        self.id_to_docs = new_id_to_docs;
        self.deleted_docs.clear();
        self.deleted_docs.shrink_to_fit();
        self.total_tokens = new_total_tokens;
        self.postings = new_postings;
        self.compaction_count = self.compaction_count.saturating_add(1);
        reclaimed
    }

    /// Reclaim tombstoned documents when dead slots reach a high fraction of allocated slots
    /// (at least 1,024 dead slots and >= 50% tombstoned) or exceed an absolute cap (32,768 dead
    /// slots), keeping in-memory footprint and posting scans flat under update-heavy workloads.
    pub fn maybe_compact_tombstones(&mut self) -> usize {
        const MIN_TOMBSTONES: usize = 1_024;
        const MAX_TOMBSTONES: usize = 32_768;
        let deleted = self.deleted_docs.len();
        if deleted == 0 {
            return 0;
        }
        if deleted >= MAX_TOMBSTONES
            || (deleted >= MIN_TOMBSTONES && deleted.saturating_mul(2) >= self.docs.len())
        {
            self.compact_in_memory()
        } else {
            0
        }
    }

    /// Ensure capacity remains for an additional document slot without thrashing on every single
    /// update or delete at `max_docs`: returns `false` immediately when live `doc_count() >=
    /// max_docs`, and only runs full in-memory compaction once total allocated slots reach
    /// `max_docs + slot_headroom(max_docs)` (reclaiming a full batch of tombstones in one pass).
    pub fn ensure_capacity_for_insert(&mut self, max_docs: usize) -> bool {
        if self.doc_count() >= max_docs {
            return false;
        }
        let slot_limit = max_docs.saturating_add(Self::slot_headroom(max_docs));
        if self.docs.len() >= slot_limit && !self.deleted_docs.is_empty() {
            self.compact_in_memory();
        }
        self.doc_count() < max_docs && self.docs.len() < slot_limit
    }

    /// Number of live primary span documents indexed via `index_document*`.
    pub fn primary_doc_count(&self) -> usize {
        self.primary_doc_count
    }

    /// Returns `true` if the index contains any live non-primary (span-less/orphan) documents.
    pub fn has_non_primary_docs(&self) -> bool {
        self.doc_count() > self.primary_doc_count
    }

    pub fn term_count(&self) -> usize {
        self.postings.len()
    }

    /// Returns `true` if `(tenant_scope, trace_id, span_id)` is currently live in this index.
    pub fn has_scoped_document(
        &self,
        tenant_scope: &str,
        trace_id: TraceId,
        span_id: SpanId,
    ) -> bool {
        self.doc_lookup
            .get(&(tenant_scope.to_string(), trace_id, span_id))
            .is_some_and(|id| !self.deleted_docs.contains(id))
    }

    #[inline]
    fn live_df(&self, list: &[(u32, u32)]) -> usize {
        if self.deleted_docs.is_empty() {
            list.len()
        } else {
            list.iter()
                .filter(|&&(doc_id, _)| !self.deleted_docs.contains(&doc_id))
                .count()
        }
    }

    /// Logical tombstone removal of all documents matching `(trace_id, span_id)` across all
    /// tenant scopes, followed by amortized in-memory compaction once dead slots accumulate.
    pub fn remove_document(&mut self, trace_id: TraceId, span_id: SpanId) -> bool {
        let removed_any = self.remove_document_no_compact(trace_id, span_id);
        if removed_any {
            self.maybe_compact_tombstones();
        }
        removed_any
    }

    fn remove_document_no_compact(&mut self, trace_id: TraceId, span_id: SpanId) -> bool {
        let Some(doc_ids) = self.id_to_docs.remove(&(trace_id, span_id)) else {
            return false;
        };
        let mut removed_any = false;
        for doc_id in doc_ids {
            if let Some(tenant) = self.doc_tenants.get(doc_id as usize).cloned() {
                self.doc_lookup.remove(&(tenant, trace_id, span_id));
            }
            if self.deleted_docs.insert(doc_id) {
                if self.primary_indexed.get(doc_id as usize).copied().unwrap_or(false) {
                    self.primary_doc_count = self.primary_doc_count.saturating_sub(1);
                }
                let dl = self.doc_lengths.get(doc_id as usize).copied().unwrap_or(0) as u64;
                self.total_tokens = self.total_tokens.saturating_sub(dl);
                removed_any = true;
            }
        }
        removed_any
    }

    /// Logical tombstone removal of all documents belonging to any trace in `traces`.
    pub fn remove_traces(&mut self, traces: &HashSet<TraceId>) -> usize {
        if traces.is_empty() || self.id_to_docs.is_empty() {
            return 0;
        }
        let matching: Vec<(TraceId, SpanId)> = self
            .id_to_docs
            .keys()
            .filter(|(tid, _)| traces.contains(tid))
            .copied()
            .collect();
        let mut removed = 0usize;
        for (tid, sid) in matching {
            if self.remove_document_no_compact(tid, sid) {
                removed += 1;
            }
        }
        if removed > 0 {
            self.maybe_compact_tombstones();
        }
        removed
    }

    /// Logical tombstone removal of a single tenant-scoped `(tenant_scope, trace_id, span_id)`,
    /// triggering amortized in-memory compaction once tombstones accumulate.
    pub fn remove_document_scoped(
        &mut self,
        tenant_scope: &str,
        trace_id: TraceId,
        span_id: SpanId,
    ) -> bool {
        let Some(doc_id) = self
            .doc_lookup
            .remove(&(tenant_scope.to_string(), trace_id, span_id))
        else {
            return false;
        };
        if let Some(vec) = self.id_to_docs.get_mut(&(trace_id, span_id)) {
            vec.retain(|&id| id != doc_id);
            if vec.is_empty() {
                self.id_to_docs.remove(&(trace_id, span_id));
            }
        }
        if self.deleted_docs.insert(doc_id) {
            if self.primary_indexed.get(doc_id as usize).copied().unwrap_or(false) {
                self.primary_doc_count = self.primary_doc_count.saturating_sub(1);
            }
            let dl = self.doc_lengths.get(doc_id as usize).copied().unwrap_or(0) as u64;
            self.total_tokens = self.total_tokens.saturating_sub(dl);
            self.maybe_compact_tombstones();
            true
        } else {
            false
        }
    }

    /// Index a span's text fields and flattened JSON paths (backward-compatible unscoped helper).
    pub fn index_document(
        &mut self,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> u32 {
        self.index_document_scoped("", trace_id, span_id, text_chunks, json_paths)
    }

    /// Merge additional text chunks and JSON paths into an already-allocated `doc_id`.
    fn merge_tokens_into_doc(
        &mut self,
        doc_id: u32,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) {
        let mut tf_map: HashMap<String, u32> = HashMap::new();
        let mut added_len = 0u32;
        for chunk in text_chunks {
            for tok in tokenize(chunk) {
                *tf_map.entry(tok).or_insert(0) += 1;
                added_len += 1;
            }
        }
        for (path, val) in json_paths {
            let p_lower = path.to_lowercase();
            let v_lower = val.to_lowercase();
            if v_lower.len() <= 128 {
                let exact_tok = format!("jp:{p_lower}={v_lower}");
                *tf_map.entry(exact_tok).or_insert(0) += 1;
            }
            for tok in tokenize(val) {
                let field_tok = format!("jp:{p_lower}:{tok}");
                *tf_map.entry(field_tok).or_insert(0) += 1;
                *tf_map.entry(tok).or_insert(0) += 1;
                added_len += 1;
            }
        }
        if let Some(dl) = self.doc_lengths.get_mut(doc_id as usize) {
            *dl = dl.saturating_add(added_len);
        }
        self.total_tokens += added_len as u64;
        for (term, tf) in tf_map {
            let list = self.postings.entry(term).or_default();
            match list.binary_search_by_key(&doc_id, |&(id, _)| id) {
                Ok(idx) => list[idx].1 = list[idx].1.saturating_add(tf),
                Err(ins) => list.insert(ins, (doc_id, tf)),
            }
        }
    }

    fn insert_new_document_scoped(
        &mut self,
        tenant_scope: &str,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
        is_primary: bool,
    ) -> u32 {
        let lookup_key = (tenant_scope.to_string(), trace_id, span_id);
        let doc_id = self.docs.len() as u32;
        self.docs.push(DocRef { trace_id, span_id });
        self.doc_tenants.push(tenant_scope.to_string());
        self.primary_indexed.push(is_primary);
        if is_primary {
            self.primary_doc_count += 1;
        }
        self.doc_lookup.insert(lookup_key, doc_id);
        self.id_to_docs
            .entry((trace_id, span_id))
            .or_default()
            .push(doc_id);

        let mut tf_map: HashMap<String, u32> = HashMap::new();
        let mut total_len = 0u32;

        for chunk in text_chunks {
            for tok in tokenize(chunk) {
                *tf_map.entry(tok).or_insert(0) += 1;
                total_len += 1;
            }
        }

        // Index flattened JSON paths as both exact `path=val` tokens and searchable text tokens
        for (path, val) in json_paths {
            let p_lower = path.to_lowercase();
            let v_lower = val.to_lowercase();
            if v_lower.len() <= 128 {
                let exact_tok = format!("jp:{p_lower}={v_lower}");
                *tf_map.entry(exact_tok).or_insert(0) += 1;
            }
            for tok in tokenize(val) {
                let field_tok = format!("jp:{p_lower}:{tok}");
                *tf_map.entry(field_tok).or_insert(0) += 1;
                *tf_map.entry(tok).or_insert(0) += 1;
                total_len += 1;
            }
        }

        self.doc_lengths.push(total_len.max(1));
        self.total_tokens += total_len.max(1) as u64;

        for (term, tf) in tf_map {
            self.postings.entry(term).or_default().push((doc_id, tf));
        }

        doc_id
    }

    /// Index a span's text fields and flattened JSON paths keyed by `(tenant_scope, TraceId, SpanId)`
    /// so cross-tenant spans with colliding `(TraceId, SpanId)` NEVER shadow or overwrite each other.
    pub fn index_document_scoped(
        &mut self,
        tenant_scope: &str,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> u32 {
        let lookup_key = (tenant_scope.to_string(), trace_id, span_id);
        if let Some(&existing) = self.doc_lookup.get(&lookup_key) {
            if self
                .primary_indexed
                .get(existing as usize)
                .copied()
                .unwrap_or(true)
            {
                return existing;
            }
            // Doc was pre-created by an earlier media/action/voice append before the host span
            // was indexed; merge the span body and promote it to a primary indexed span doc.
            self.merge_tokens_into_doc(existing, text_chunks, json_paths);
            if let Some(flag) = self.primary_indexed.get_mut(existing as usize) {
                *flag = true;
            }
            self.primary_doc_count += 1;
            return existing;
        }
        // If a media/action/voice append arrived with unscoped `""` before an RLS-scoped span,
        // re-key and promote that placeholder doc instead of leaving a duplicate orphan doc.
        if !tenant_scope.is_empty() {
            let unscoped_key = (String::new(), trace_id, span_id);
            if let Some(&existing) = self.doc_lookup.get(&unscoped_key)
                && !self
                    .primary_indexed
                    .get(existing as usize)
                    .copied()
                    .unwrap_or(true)
            {
                self.doc_lookup.remove(&unscoped_key);
                if let Some(t) = self.doc_tenants.get_mut(existing as usize) {
                    *t = tenant_scope.to_string();
                }
                self.doc_lookup.insert(lookup_key, existing);
                self.merge_tokens_into_doc(existing, text_chunks, json_paths);
                if let Some(flag) = self.primary_indexed.get_mut(existing as usize) {
                    *flag = true;
                }
                self.primary_doc_count += 1;
                return existing;
            }
        }
        self.insert_new_document_scoped(
            tenant_scope,
            trace_id,
            span_id,
            text_chunks,
            json_paths,
            true,
        )
    }

    /// Append additional searchable tokens (e.g., linked audio transcripts, OCR captions,
    /// or computer-use click selectors) onto an existing document or create a new one.
    pub fn append_to_document(
        &mut self,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> u32 {
        self.append_to_document_scoped("", trace_id, span_id, text_chunks, json_paths)
    }

    /// Tenant-scoped variant of [`Self::append_to_document`].
    pub fn append_to_document_scoped(
        &mut self,
        tenant_scope: &str,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> u32 {
        let lookup_key = (tenant_scope.to_string(), trace_id, span_id);
        let existing_doc = self.doc_lookup.get(&lookup_key).copied().or_else(|| {
            if tenant_scope.is_empty() {
                let live: Vec<u32> = self
                    .id_to_docs
                    .get(&(trace_id, span_id))
                    .map(|v| {
                        v.iter()
                            .copied()
                            .filter(|id| !self.deleted_docs.contains(id))
                            .collect()
                    })
                    .unwrap_or_default();
                if live.len() == 1 {
                    Some(live[0])
                } else {
                    None
                }
            } else {
                None
            }
        });
        let Some(doc_id) = existing_doc else {
            return self.insert_new_document_scoped(
                tenant_scope,
                trace_id,
                span_id,
                text_chunks,
                json_paths,
                false,
            );
        };
        self.merge_tokens_into_doc(doc_id, text_chunks, json_paths);
        doc_id
    }

    /// Collect all live `doc_id`s excluded by negated terms (`-word`, `-gpt-4o`, `-api.openai.com`)
    /// and negated JSON-path predicates (`-error.code=429`) using the shared `ParsedBm25Query`.
    fn collect_excluded_from_parsed(&self, parsed: &ParsedBm25Query) -> HashSet<u32> {
        self.collect_excluded_from_parsed_budgeted(parsed, None)
            .map(|(set, _)| set)
            .unwrap_or_default()
    }

    /// Budgeted variant of [`Self::collect_excluded_from_parsed`] with periodic deadline checks
    /// and incremental memory reservation/release for both `excluded` and temporary clause sets.
    fn collect_excluded_from_parsed_budgeted(
        &self,
        parsed: &ParsedBm25Query,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> crate::error::Result<(HashSet<u32>, usize)> {
        let mut excluded = HashSet::new();
        let mut excluded_budget = QctxMemGuard::new(qctx);

        for (p, v) in &parsed.neg_jps {
            if let Some(ctx) = qctx {
                ctx.check()?;
            }
            let exact = format!("jp:{p}={v}");
            if let Some(list) = self.postings.get(&exact) {
                for (i, &(doc_id, _)) in list.iter().enumerate() {
                    if (i & 1023) == 0
                        && let Some(ctx) = qctx
                    {
                        ctx.check()?;
                    }
                    if !self.deleted_docs.contains(&doc_id) && excluded.insert(doc_id)
                        && (excluded.len() & 255) == 0
                    {
                        excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                    }
                }
                excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
            }
        }

        for group in &parsed.neg_groups {
            if group.is_empty() {
                continue;
            }
            if group.len() == 1 {
                if let Some(ctx) = qctx {
                    ctx.check()?;
                }
                if let Some(list) = self.postings.get(&group[0]) {
                    for (i, &(doc_id, _)) in list.iter().enumerate() {
                        if (i & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        if !self.deleted_docs.contains(&doc_id) && excluded.insert(doc_id)
                            && (excluded.len() & 255) == 0
                        {
                            excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                        }
                    }
                    excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                }
                continue;
            }
            let mut cur: Option<HashSet<u32>> = None;
            let mut cur_budget = QctxMemGuard::new(qctx);
            for tok in group {
                if let Some(ctx) = qctx {
                    ctx.check()?;
                }
                let Some(list) = self.postings.get(tok) else {
                    cur = None;
                    cur_budget.release();
                    break;
                };
                let mut next = HashSet::new();
                let mut next_budget = QctxMemGuard::new(qctx);
                for (i, &(doc_id, _)) in list.iter().enumerate() {
                    if (i & 1023) == 0
                        && let Some(ctx) = qctx
                    {
                        ctx.check()?;
                    }
                    if !self.deleted_docs.contains(&doc_id)
                        && cur.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                        && next.insert(doc_id)
                        && (next.len() & 255) == 0
                    {
                        next_budget.sync(next.capacity().saturating_mul(8))?;
                    }
                }
                next_budget.sync(next.capacity().saturating_mul(8))?;
                cur = Some(next);
                cur_budget.replace_with(next_budget);
                if cur.as_ref().is_some_and(HashSet::is_empty) {
                    break;
                }
            }
            if let Some(docs) = cur {
                for (i, doc_id) in docs.into_iter().enumerate() {
                    if (i & 1023) == 0
                        && let Some(ctx) = qctx
                    {
                        ctx.check()?;
                    }
                    if excluded.insert(doc_id) && (excluded.len() & 255) == 0 {
                        excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                    }
                }
                excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
            }
            cur_budget.release();
        }

        // Negated prefixes (`-time*`, `-gpt-4*`): exclude live docs holding every exact lead
        // token and at least one text token starting with the prefix. JSON posting keys
        // (`jp:...`) are skipped, matching the exact-fallback path.
        for (leads, pfx) in &parsed.neg_prefixes {
            if leads.is_empty() {
                for (term, list) in self.postings.range(pfx.clone()..) {
                    if !term.starts_with(pfx.as_str()) {
                        break;
                    }
                    if term.starts_with("jp:") {
                        continue;
                    }
                    if let Some(ctx) = qctx {
                        ctx.check()?;
                    }
                    for (i, &(doc_id, _)) in list.iter().enumerate() {
                        if (i & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        if !self.deleted_docs.contains(&doc_id) && excluded.insert(doc_id)
                            && (excluded.len() & 255) == 0
                        {
                            excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                        }
                    }
                }
                excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                continue;
            }
            // Intersect exact lead tokens first so the prefix range scan only checks candidate docs.
            let mut lead_docs: Option<HashSet<u32>> = None;
            let mut lead_budget = QctxMemGuard::new(qctx);
            for lead in leads {
                if let Some(ctx) = qctx {
                    ctx.check()?;
                }
                let Some(list) = self.postings.get(lead) else {
                    lead_docs = None;
                    lead_budget.release();
                    break;
                };
                let mut next = HashSet::new();
                let mut next_budget = QctxMemGuard::new(qctx);
                for (i, &(doc_id, _)) in list.iter().enumerate() {
                    if (i & 1023) == 0
                        && let Some(ctx) = qctx
                    {
                        ctx.check()?;
                    }
                    if !self.deleted_docs.contains(&doc_id)
                        && lead_docs.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                        && next.insert(doc_id)
                        && (next.len() & 255) == 0
                    {
                        next_budget.sync(next.capacity().saturating_mul(8))?;
                    }
                }
                next_budget.sync(next.capacity().saturating_mul(8))?;
                lead_docs = Some(next);
                lead_budget.replace_with(next_budget);
                if lead_docs.as_ref().is_some_and(HashSet::is_empty) {
                    break;
                }
            }
            if let Some(candidates) = lead_docs
                && !candidates.is_empty()
            {
                for (term, list) in self.postings.range(pfx.clone()..) {
                    if !term.starts_with(pfx.as_str()) {
                        break;
                    }
                    if term.starts_with("jp:") {
                        continue;
                    }
                    if let Some(ctx) = qctx {
                        ctx.check()?;
                    }
                    for (i, &(doc_id, _)) in list.iter().enumerate() {
                        if (i & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        if candidates.contains(&doc_id) && excluded.insert(doc_id)
                            && (excluded.len() & 255) == 0
                        {
                            excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
                        }
                    }
                }
                excluded_budget.sync(excluded.capacity().saturating_mul(8))?;
            }
            lead_budget.release();
        }

        let reserved = excluded_budget.into_bytes();
        Ok((excluded, reserved))
    }

    /// Execute an Okapi BM25 query.
    /// Supports:
    /// - Space-separated terms (scored by BM25, boosting docs matching all terms)
    /// - Prefix terms ending with `*` (e.g. `time*`)
    /// - Negated terms starting with `-` (e.g. `error -timeout`)
    /// - Exact JSON path predicates `path=value` (e.g. `error.code=429`)
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        let live_docs = self.doc_count();
        if live_docs == 0 || query.trim().is_empty() {
            return Vec::new();
        }
        let n = live_docs as f64;
        let avgdl = (self.total_tokens as f64 / n).max(1.0);
        let k1 = 1.2;
        let b = 0.75;

        let parsed = ParsedBm25Query::parse(query);
        if parsed.is_empty() {
            return Vec::new();
        }
        let mut scores: HashMap<u32, f64> = HashMap::new();
        let excluded: HashSet<u32> = self.collect_excluded_from_parsed(&parsed);
        let mut required: Option<HashSet<u32>> = None;

        for (p, v, mult) in &parsed.exact_jps {
            let exact = format!("jp:{p}={v}");
            let mut matched = Vec::new();
            if let Some(list) = self.postings.get(&exact) {
                let live_df = self.live_df(list);
                if live_df > 0 {
                    let df = live_df as f64;
                    let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                        .max(1e-12)
                        .ln()
                        .max(0.0);
                    let w = 1.5 * (*mult as f64);
                    for &(doc_id, tf) in list {
                        if self.deleted_docs.contains(&doc_id) {
                            continue;
                        }
                        let dl = self.doc_lengths[doc_id as usize] as f64;
                        let tf_f = tf as f64;
                        let s = idf * (tf_f * (k1 + 1.0))
                            / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                        *scores.entry(doc_id).or_insert(0.0) += s * w;
                        matched.push(doc_id);
                    }
                }
            }
            intersect_required_ids(&mut required, matched);
            if required.as_ref().is_some_and(HashSet::is_empty) {
                return Vec::new();
            }
        }

        for (req_idxs, pfx) in &parsed.compound_prefixes {
            for &idx in req_idxs {
                let lead = &parsed.unique_pos_terms[idx].0;
                let docs = self
                    .postings
                    .get(lead)
                    .into_iter()
                    .flat_map(|list| list.iter().map(|&(id, _)| id))
                    .filter(|id| !self.deleted_docs.contains(id));
                intersect_required_ids(&mut required, docs);
                if required.as_ref().is_some_and(HashSet::is_empty) {
                    return Vec::new();
                }
            }
            let mut next = HashSet::new();
            for (term, list) in self.postings.range(pfx.clone()..) {
                if !term.starts_with(pfx.as_str()) {
                    break;
                }
                for &(doc_id, _) in list {
                    if !self.deleted_docs.contains(&doc_id)
                        && required.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                    {
                        next.insert(doc_id);
                    }
                }
            }
            if next.is_empty() {
                return Vec::new();
            }
            required = Some(next);
        }

        for (pfx, mult) in dedup_prefixes_with_weights(&parsed.prefixes) {
            let w = mult as f64;
            for (term, list) in self.postings.range(pfx.to_string()..) {
                if !term.starts_with(pfx) {
                    break;
                }
                let live_df = self.live_df(list);
                if live_df == 0 {
                    continue;
                }
                let df = live_df as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                    .max(1e-12)
                    .ln()
                    .max(0.0);
                for &(doc_id, tf) in list {
                    if self.deleted_docs.contains(&doc_id) {
                        continue;
                    }
                    let dl = self.doc_lengths[doc_id as usize] as f64;
                    let tf_f = tf as f64;
                    let s = idf * (tf_f * (k1 + 1.0))
                        / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                    *scores.entry(doc_id).or_insert(0.0) += s * w;
                }
            }
        }

        for (tok, mult) in &parsed.unique_pos_terms {
            if let Some(list) = self.postings.get(tok) {
                let live_df = self.live_df(list);
                if live_df == 0 {
                    continue;
                }
                let df = live_df as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                    .max(1e-12)
                    .ln()
                    .max(0.0);
                let w = *mult as f64;
                for &(doc_id, tf) in list {
                    if self.deleted_docs.contains(&doc_id) {
                        continue;
                    }
                    let dl = self.doc_lengths[doc_id as usize] as f64;
                    let tf_f = tf as f64;
                    let s = idf * (tf_f * (k1 + 1.0))
                        / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                    *scores.entry(doc_id).or_insert(0.0) += s * w;
                }
            }
        }

        let mut hits: Vec<SearchHit> = scores
            .into_iter()
            .filter(|(doc_id, _)| {
                !self.deleted_docs.contains(doc_id)
                    && !excluded.contains(doc_id)
                    && required.as_ref().is_none_or(|req| req.contains(doc_id))
            })
            .map(|(doc_id, score)| SearchHit {
                doc_id,
                doc_ref: self.docs[doc_id as usize].clone(),
                score,
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(limit);
        hits
    }

    /// Execute an Okapi BM25 query with an inline `allowed_ids` prefilter pushed directly into
    /// posting evaluation.
    ///
    /// Computes exact live-corpus statistics (`N`, `avgdl`, live `df`, `tf`, `dl`) over the live
    /// index so BM25 scores match post-filtered full-corpus search bit-for-bit, while skipping
    /// non-matching documents BEFORE scoring or top-K insertion. Returns `Vec<(TraceId, SpanId, score)>`.
    pub fn search_with_prefilter(
        &self,
        query: &str,
        top_k: usize,
        allowed_ids: Option<&HashSet<(TraceId, SpanId)>>,
    ) -> Vec<(TraceId, SpanId, f64)> {
        let live_docs = self.doc_count();
        if live_docs == 0 || top_k == 0 || query.trim().is_empty() {
            return Vec::new();
        }
        let prefilter_doc_ids: Option<HashSet<u32>> = if let Some(allowed) = allowed_ids {
            if allowed.is_empty() {
                return Vec::new();
            }
            if allowed.len() <= 4_096 || allowed.len() <= self.docs.len() / 8 {
                let mut ids = HashSet::with_capacity(allowed.len().min(self.docs.len()));
                for key in allowed {
                    if let Some(doc_ids) = self.id_to_docs.get(key) {
                        for &doc_id in doc_ids {
                            if !self.deleted_docs.contains(&doc_id) {
                                ids.insert(doc_id);
                            }
                        }
                    }
                }
                if ids.is_empty() {
                    return Vec::new();
                }
                Some(ids)
            } else {
                None
            }
        } else {
            None
        };

        let doc_is_allowed = |doc_id: u32| -> bool {
            if let Some(ref ids) = prefilter_doc_ids {
                ids.contains(&doc_id)
            } else if let Some(allowed) = allowed_ids {
                if self.deleted_docs.contains(&doc_id) {
                    return false;
                }
                let d = &self.docs[doc_id as usize];
                allowed.contains(&(d.trace_id, d.span_id))
            } else {
                !self.deleted_docs.contains(&doc_id)
            }
        };

        let n = live_docs as f64;
        let avgdl = (self.total_tokens as f64 / n).max(1.0);
        let k1 = 1.2;
        let b = 0.75;

        let parsed = ParsedBm25Query::parse(query);
        let mut scores: HashMap<u32, f64> = HashMap::new();
        let excluded: HashSet<u32> = self.collect_excluded_from_parsed(&parsed);
        let mut required: Option<HashSet<u32>> = None;
        if parsed.is_empty() {
            return Vec::new();
        }

        for (p, v, mult) in &parsed.exact_jps {
            let exact = format!("jp:{p}={v}");
            let mut matched = Vec::new();
            if let Some(list) = self.postings.get(&exact) {
                let live_df = self.live_df(list);
                if live_df > 0 {
                    let df = live_df as f64;
                    let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                        .max(1e-12)
                        .ln()
                        .max(0.0);
                    let w = 1.5 * (*mult as f64);
                    for &(doc_id, tf) in list {
                        if !doc_is_allowed(doc_id) {
                            continue;
                        }
                        let dl = self.doc_lengths[doc_id as usize] as f64;
                        let tf_f = tf as f64;
                        let s = idf * (tf_f * (k1 + 1.0))
                            / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                        *scores.entry(doc_id).or_insert(0.0) += s * w;
                        matched.push(doc_id);
                    }
                }
            }
            intersect_required_ids(&mut required, matched);
            if required.as_ref().is_some_and(HashSet::is_empty) {
                return Vec::new();
            }
        }

        for (req_idxs, pfx) in &parsed.compound_prefixes {
            for &idx in req_idxs {
                let lead = &parsed.unique_pos_terms[idx].0;
                let docs = self
                    .postings
                    .get(lead)
                    .into_iter()
                    .flat_map(|list| list.iter().map(|&(id, _)| id))
                    .filter(|&id| doc_is_allowed(id));
                intersect_required_ids(&mut required, docs);
                if required.as_ref().is_some_and(HashSet::is_empty) {
                    return Vec::new();
                }
            }
            let mut next = HashSet::new();
            for (term, list) in self.postings.range(pfx.clone()..) {
                if !term.starts_with(pfx.as_str()) {
                    break;
                }
                for &(doc_id, _) in list {
                    if doc_is_allowed(doc_id)
                        && required.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                    {
                        next.insert(doc_id);
                    }
                }
            }
            if next.is_empty() {
                return Vec::new();
            }
            required = Some(next);
        }

        for (pfx, mult) in dedup_prefixes_with_weights(&parsed.prefixes) {
            let w = mult as f64;
            for (term, list) in self.postings.range(pfx.to_string()..) {
                if !term.starts_with(pfx) {
                    break;
                }
                let live_df = self.live_df(list);
                if live_df == 0 {
                    continue;
                }
                let df = live_df as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                    .max(1e-12)
                    .ln()
                    .max(0.0);
                for &(doc_id, tf) in list {
                    if !doc_is_allowed(doc_id) {
                        continue;
                    }
                    let dl = self.doc_lengths[doc_id as usize] as f64;
                    let tf_f = tf as f64;
                    let s = idf * (tf_f * (k1 + 1.0))
                        / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                    *scores.entry(doc_id).or_insert(0.0) += s * w;
                }
            }
        }

        for (tok, mult) in &parsed.unique_pos_terms {
            if let Some(list) = self.postings.get(tok) {
                let live_df = self.live_df(list);
                if live_df == 0 {
                    continue;
                }
                let df = live_df as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                    .max(1e-12)
                    .ln()
                    .max(0.0);
                let w = *mult as f64;
                for &(doc_id, tf) in list {
                    if !doc_is_allowed(doc_id) {
                        continue;
                    }
                    let dl = self.doc_lengths[doc_id as usize] as f64;
                    let tf_f = tf as f64;
                    let s = idf * (tf_f * (k1 + 1.0))
                        / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                    *scores.entry(doc_id).or_insert(0.0) += s * w;
                }
            }
        }

        let mut ranked: Vec<(u32, f64)> = scores
            .into_iter()
            .filter(|(doc_id, score)| {
                score.is_finite()
                    && !excluded.contains(doc_id)
                    && required.as_ref().is_none_or(|req| req.contains(doc_id))
            })
            .collect();

        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| {
                    self.docs[a.0 as usize]
                        .trace_id
                        .0
                        .cmp(&self.docs[b.0 as usize].trace_id.0)
                })
                .then_with(|| {
                    self.docs[a.0 as usize]
                        .span_id
                        .0
                        .cmp(&self.docs[b.0 as usize].span_id.0)
                })
        });
        ranked.truncate(top_k);
        ranked
            .into_iter()
            .map(|(doc_id, score)| {
                let d = &self.docs[doc_id as usize];
                (d.trace_id, d.span_id, score)
            })
            .collect()
    }

    /// Return all live `(TraceId, SpanId)` documents that hold an exact JSON-path posting
    /// `jp:<attr_lower>=<v>` with integer `v` in `(min_exclusive, max_inclusive]`.
    /// Uses exact lookup for narrow ranges (`<= 64`) and `BTreeMap::range` over the
    /// `jp:<attr_lower>=` prefix for arbitrarily large ranges (zero cap).
    pub fn matching_docs_for_attr_u64_range(
        &self,
        attr_name: &str,
        min_exclusive: u64,
        max_inclusive: u64,
    ) -> Vec<(TraceId, SpanId)> {
        if self.doc_count() == 0 || max_inclusive <= min_exclusive {
            return Vec::new();
        }
        let prefix = format!("jp:{}=", attr_name.to_lowercase());
        let mut seen: HashSet<u32> = HashSet::new();
        let mut out: Vec<(TraceId, SpanId)> = Vec::new();
        if max_inclusive - min_exclusive <= 64 {
            for v in (min_exclusive + 1)..=max_inclusive {
                let exact = format!("{prefix}{v}");
                if let Some(list) = self.postings.get(&exact) {
                    for &(doc_id, _) in list {
                        if !self.deleted_docs.contains(&doc_id) && seen.insert(doc_id) {
                            let d = &self.docs[doc_id as usize];
                            out.push((d.trace_id, d.span_id));
                        }
                    }
                }
            }
            return out;
        }
        for (term, list) in self.postings.range(prefix.clone()..) {
            let Some(rest) = term.strip_prefix(&prefix) else {
                break;
            };
            if let Ok(v) = rest.parse::<u64>()
                && v > min_exclusive
                && v <= max_inclusive
            {
                for &(doc_id, _) in list {
                    if !self.deleted_docs.contains(&doc_id) && seen.insert(doc_id) {
                        let d = &self.docs[doc_id as usize];
                        out.push((d.trace_id, d.span_id));
                    }
                }
            }
        }
        out
    }

    /// Return ALL live matching `(TraceId, SpanId)` documents for `query` without any top-K cap
    /// (used by SQL `WHERE MATCHES '...'` when the in-memory index has complete corpus coverage — `TRA-11`).
    /// Returns `true` if any live (non-deleted) document in this index contains a JSON-path
    /// posting under `attr_key` (`jp:<attr_key>=...`, `jp:<attr_key>:...`, `jp:<attr_key>....`,
    /// or `jp:<attr_key>[...`).
    pub fn has_live_json_path_attr(&self, attr_key: &str) -> bool {
        let pfx = format!("jp:{}", attr_key.to_ascii_lowercase());
        for (term, list) in self.postings.range(pfx.clone()..) {
            let Some(rest) = term.strip_prefix(pfx.as_str()) else {
                break;
            };
            if matches!(rest.as_bytes().first(), Some(b'=' | b':' | b'.' | b'['))
                && self.live_df(list) > 0
            {
                return true;
            }
        }
        false
    }

    pub fn matching_docs(&self, query: &str) -> Vec<(TraceId, SpanId)> {
        self.matching_docs_budgeted(query, None).unwrap_or_default()
    }

    pub(crate) fn matching_docs_budgeted(
        &self,
        query: &str,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> crate::error::Result<Vec<(TraceId, SpanId)>> {
        if self.doc_count() == 0 || query.trim().is_empty() {
            return Ok(Vec::new());
        }
        if let Some(ctx) = qctx {
            ctx.check()?;
        }
        let parsed = ParsedBm25Query::parse(query);
        if parsed.is_empty() {
            return Ok(Vec::new());
        }
        let (excluded, excluded_bytes) = self.collect_excluded_from_parsed_budgeted(&parsed, qctx)?;
        let _excluded_guard = QctxMemGuard::from_reserved(qctx, excluded_bytes);

        let mut required: Option<HashSet<u32>> = None;
        let mut required_guard = QctxMemGuard::new(qctx);

        let result_ids: HashSet<u32> = 'eval: {
            for (p, v, _) in &parsed.exact_jps {
                if let Some(ctx) = qctx {
                    ctx.check()?;
                }
                let exact = format!("jp:{p}={v}");
                let mut next = HashSet::new();
                let mut next_guard = QctxMemGuard::new(qctx);
                if let Some(list) = self.postings.get(&exact) {
                    for (i, &(doc_id, _)) in list.iter().enumerate() {
                        if (i & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        if !self.deleted_docs.contains(&doc_id)
                            && !excluded.contains(&doc_id)
                            && required.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                            && next.insert(doc_id)
                            && (next.len() & 255) == 0
                        {
                            next_guard.sync(next.capacity().saturating_mul(8))?;
                        }
                    }
                    next_guard.sync(next.capacity().saturating_mul(8))?;
                }
                if next.is_empty() {
                    break 'eval HashSet::new();
                }
                required = Some(next);
                required_guard.replace_with(next_guard);
            }

            for (req_idxs, pfx) in &parsed.compound_prefixes {
                for &idx in req_idxs {
                    if let Some(ctx) = qctx {
                        ctx.check()?;
                    }
                    let lead = &parsed.unique_pos_terms[idx].0;
                    let mut next = HashSet::new();
                    let mut next_guard = QctxMemGuard::new(qctx);
                    if let Some(list) = self.postings.get(lead) {
                        for (i, &(doc_id, _)) in list.iter().enumerate() {
                            if (i & 1023) == 0
                                && let Some(ctx) = qctx
                            {
                                ctx.check()?;
                            }
                            if !self.deleted_docs.contains(&doc_id)
                                && !excluded.contains(&doc_id)
                                && required.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                                && next.insert(doc_id)
                                && (next.len() & 255) == 0
                            {
                                next_guard.sync(next.capacity().saturating_mul(8))?;
                            }
                        }
                        next_guard.sync(next.capacity().saturating_mul(8))?;
                    }
                    if next.is_empty() {
                        break 'eval HashSet::new();
                    }
                    required = Some(next);
                    required_guard.replace_with(next_guard);
                }

                let mut next = HashSet::new();
                let mut next_guard = QctxMemGuard::new(qctx);
                let mut scanned = 0usize;
                for (term, list) in self.postings.range(pfx.clone()..) {
                    if !term.starts_with(pfx.as_str()) {
                        break;
                    }
                    if let Some(ctx) = qctx {
                        ctx.check()?;
                    }
                    for &(doc_id, _) in list {
                        if (scanned & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        scanned = scanned.wrapping_add(1);
                        if !self.deleted_docs.contains(&doc_id)
                            && !excluded.contains(&doc_id)
                            && required.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                            && next.insert(doc_id)
                            && (next.len() & 255) == 0
                        {
                            next_guard.sync(next.capacity().saturating_mul(8))?;
                        }
                    }
                }
                next_guard.sync(next.capacity().saturating_mul(8))?;
                if next.is_empty() {
                    break 'eval HashSet::new();
                }
                required = Some(next);
                required_guard.replace_with(next_guard);
            }

            if let Some(req) = required.take() {
                break 'eval req;
            }

            let mut matched: HashSet<u32> = HashSet::new();
            let mut matched_guard = QctxMemGuard::new(qctx);

            for (pfx, _) in dedup_prefixes_with_weights(&parsed.prefixes) {
                for (term, list) in self.postings.range(pfx.to_string()..) {
                    if !term.starts_with(pfx) {
                        break;
                    }
                    if let Some(ctx) = qctx {
                        ctx.check()?;
                    }
                    for (i, &(doc_id, _)) in list.iter().enumerate() {
                        if (i & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        if !self.deleted_docs.contains(&doc_id)
                            && !excluded.contains(&doc_id)
                            && matched.insert(doc_id)
                            && (matched.len() & 255) == 0
                        {
                            matched_guard.sync(matched.capacity().saturating_mul(8))?;
                        }
                    }
                }
                matched_guard.sync(matched.capacity().saturating_mul(8))?;
            }

            for (tok, _) in &parsed.unique_pos_terms {
                if let Some(ctx) = qctx {
                    ctx.check()?;
                }
                if let Some(list) = self.postings.get(tok) {
                    for (i, &(doc_id, _)) in list.iter().enumerate() {
                        if (i & 1023) == 0
                            && let Some(ctx) = qctx
                        {
                            ctx.check()?;
                        }
                        if !self.deleted_docs.contains(&doc_id)
                            && !excluded.contains(&doc_id)
                            && matched.insert(doc_id)
                            && (matched.len() & 255) == 0
                        {
                            matched_guard.sync(matched.capacity().saturating_mul(8))?;
                        }
                    }
                }
                matched_guard.sync(matched.capacity().saturating_mul(8))?;
            }
            matched
        };

        Ok(result_ids
            .into_iter()
            .map(|doc_id| {
                let d = &self.docs[doc_id as usize];
                (d.trace_id, d.span_id)
            })
            .collect())
    }

    /// Execute Okapi BM25 strictly scoped to `allowed_scoped_ids` (`(tenant_scope, TraceId, SpanId)`),
    /// computing `N`, `avgdl`, and `df(term)` **strictly over the caller's visible documents** so
    /// there is ZERO cross-tenant corpus statistics / IDF side-channel and ZERO `(TraceId, SpanId)`
    /// cross-tenant collision leakage.
    pub fn search_with_scoped_corpus(
        &self,
        query: &str,
        top_k: usize,
        allowed_scoped_ids: &HashSet<(String, TraceId, SpanId)>,
    ) -> Vec<(TraceId, SpanId, f64)> {
        if top_k == 0 || allowed_scoped_ids.is_empty() || query.trim().is_empty() {
            return Vec::new();
        }
        let mut scoped_doc_ids: HashSet<u32> = HashSet::with_capacity(allowed_scoped_ids.len());
        let mut scoped_total_tokens: u64 = 0;
        for key in allowed_scoped_ids {
            if let Some(&doc_id) = self.doc_lookup.get(key)
                && !self.deleted_docs.contains(&doc_id)
                && scoped_doc_ids.insert(doc_id)
            {
                scoped_total_tokens = scoped_total_tokens
                    .saturating_add(self.doc_lengths.get(doc_id as usize).copied().unwrap_or(1) as u64);
            }
        }
        if scoped_doc_ids.is_empty() {
            return Vec::new();
        }

        let n = scoped_doc_ids.len() as f64;
        let avgdl = (scoped_total_tokens as f64 / n).max(1.0);
        let k1 = 1.2;
        let b = 0.75;

        let mut scores: HashMap<u32, f64> = HashMap::new();
        let parsed = ParsedBm25Query::parse(query);
        if parsed.is_empty() {
            return Vec::new();
        }
        let excluded: HashSet<u32> = self.collect_excluded_from_parsed(&parsed);
        let mut required: Option<HashSet<u32>> = None;

        for (p, v, mult) in &parsed.exact_jps {
            let exact = format!("jp:{p}={v}");
            let mut matched = Vec::new();
            if let Some(list) = self.postings.get(&exact) {
                let scoped_df = list
                    .iter()
                    .filter(|&&(doc_id, _)| scoped_doc_ids.contains(&doc_id))
                    .count();
                if scoped_df > 0 {
                    let df = scoped_df as f64;
                    let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                        .max(1e-12)
                        .ln()
                        .max(0.0);
                    let w = 1.5 * (*mult as f64);
                    for &(doc_id, tf) in list {
                        if !scoped_doc_ids.contains(&doc_id) {
                            continue;
                        }
                        let dl = self.doc_lengths[doc_id as usize] as f64;
                        let tf_f = tf as f64;
                        let s = idf * (tf_f * (k1 + 1.0))
                            / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                        *scores.entry(doc_id).or_insert(0.0) += s * w;
                        matched.push(doc_id);
                    }
                }
            }
            intersect_required_ids(&mut required, matched);
            if required.as_ref().is_some_and(HashSet::is_empty) {
                return Vec::new();
            }
        }

        for (req_idxs, pfx) in &parsed.compound_prefixes {
            for &idx in req_idxs {
                let lead = &parsed.unique_pos_terms[idx].0;
                let docs = self
                    .postings
                    .get(lead)
                    .into_iter()
                    .flat_map(|list| list.iter().map(|&(id, _)| id))
                    .filter(|id| scoped_doc_ids.contains(id));
                intersect_required_ids(&mut required, docs);
                if required.as_ref().is_some_and(HashSet::is_empty) {
                    return Vec::new();
                }
            }
            let mut next = HashSet::new();
            for (term, list) in self.postings.range(pfx.clone()..) {
                if !term.starts_with(pfx.as_str()) {
                    break;
                }
                for &(doc_id, _) in list {
                    if scoped_doc_ids.contains(&doc_id)
                        && required.as_ref().is_none_or(|prev| prev.contains(&doc_id))
                    {
                        next.insert(doc_id);
                    }
                }
            }
            if next.is_empty() {
                return Vec::new();
            }
            required = Some(next);
        }

        for (pfx, mult) in dedup_prefixes_with_weights(&parsed.prefixes) {
            let w = mult as f64;
            for (term, list) in self.postings.range(pfx.to_string()..) {
                if !term.starts_with(pfx) {
                    break;
                }
                let scoped_df = list
                    .iter()
                    .filter(|&&(doc_id, _)| scoped_doc_ids.contains(&doc_id))
                    .count();
                if scoped_df == 0 {
                    continue;
                }
                let df = scoped_df as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                    .max(1e-12)
                    .ln()
                    .max(0.0);
                for &(doc_id, tf) in list {
                    if !scoped_doc_ids.contains(&doc_id) {
                        continue;
                    }
                    let dl = self.doc_lengths[doc_id as usize] as f64;
                    let tf_f = tf as f64;
                    let s = idf * (tf_f * (k1 + 1.0))
                        / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                    *scores.entry(doc_id).or_insert(0.0) += s * w;
                }
            }
        }

        for (tok, mult) in &parsed.unique_pos_terms {
            if let Some(list) = self.postings.get(tok) {
                let scoped_df = list
                    .iter()
                    .filter(|&&(doc_id, _)| scoped_doc_ids.contains(&doc_id))
                    .count();
                if scoped_df == 0 {
                    continue;
                }
                let df = scoped_df as f64;
                let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                    .max(1e-12)
                    .ln()
                    .max(0.0);
                let w = *mult as f64;
                for &(doc_id, tf) in list {
                    if !scoped_doc_ids.contains(&doc_id) {
                        continue;
                    }
                    let dl = self.doc_lengths[doc_id as usize] as f64;
                    let tf_f = tf as f64;
                    let s = idf * (tf_f * (k1 + 1.0))
                        / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                    *scores.entry(doc_id).or_insert(0.0) += s * w;
                }
            }
        }

        let mut ranked: Vec<(u32, f64)> = scores
            .into_iter()
            .filter(|(doc_id, score)| {
                score.is_finite()
                    && !excluded.contains(doc_id)
                    && required.as_ref().is_none_or(|req| req.contains(doc_id))
            })
            .collect();

        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| self.docs[a.0 as usize].trace_id.0.cmp(&self.docs[b.0 as usize].trace_id.0))
                .then_with(|| self.docs[a.0 as usize].span_id.0.cmp(&self.docs[b.0 as usize].span_id.0))
        });
        ranked.truncate(top_k);
        ranked
            .into_iter()
            .map(|(doc_id, score)| {
                let d = &self.docs[doc_id as usize];
                (d.trace_id, d.span_id, score)
            })
            .collect()
    }

    /// Fast O(log V + K) prefix + bounded Levenshtein (<= 2) fuzzy term completion over the BM25
    /// `BTreeMap` lexicon, returning `(term, doc_freq)` sorted by relevance and document frequency.
    pub fn suggest_terms(&self, raw_prefix: &str, limit: usize) -> Vec<(String, usize)> {
        let limit = limit.clamp(1, 200);
        let q = raw_prefix.trim().to_lowercase();
        let mut results: Vec<(String, usize, u8)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        if q.is_empty() {
            for (term, list) in self.postings.iter().take(4096) {
                if !term.contains('=') && term.len() >= 2 {
                    let df = self.live_df(list);
                    if df > 0 {
                        results.push((term.clone(), df, 0));
                    }
                }
            }
            results.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            return results.into_iter().take(limit).map(|(t, c, _)| (t, c)).collect();
        }

        // 1. Exact prefix scan in O(log V + K) using BTreeMap range!
        for (term, list) in self.postings.range(q.clone()..) {
            if !term.starts_with(&q) {
                break;
            }
            if term.contains('=') {
                continue;
            }
            let df = self.live_df(list);
            if df > 0 && seen.insert(term.clone()) {
                results.push((term.clone(), df, 0));
            }
            if results.len() >= limit.saturating_mul(4) {
                break;
            }
        }

        // 2. Bounded Levenshtein edit-distance <= 2 fuzzy fallback across the whole lexicon
        // (skipping JSON-path keys and length-incompatible terms before computing edit distance).
        if results.len() < limit && q.chars().count() >= 3 {
            let q_chars: Vec<char> = q.chars().collect();
            let max_dist = if q_chars.len() <= 4 { 1 } else { 2 };
            let q_is_ascii = q.is_ascii();
            for (term, list) in &self.postings {
                if term.contains('=') || term.starts_with("jp:") || seen.contains(term) {
                    continue;
                }
                if q_is_ascii && term.is_ascii() {
                    if term.len().abs_diff(q_chars.len()) > max_dist {
                        continue;
                    }
                } else if term.chars().count().abs_diff(q_chars.len()) > max_dist {
                    continue;
                }
                let d = bounded_levenshtein(&q_chars, term, max_dist);
                if d <= max_dist {
                    let df = self.live_df(list);
                    if df > 0 && seen.insert(term.clone()) {
                        results.push((term.clone(), df, d as u8));
                    }
                }
            }
        }

        // Sort: exact prefix first (dist=0), then smaller edit distance, then higher doc_freq
        results.sort_by(|a, b| {
            a.2.cmp(&b.2)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        results.into_iter().take(limit).map(|(t, c, _)| (t, c)).collect()
    }

    /// Serialize inverted index to `.tidx` bytes in RAM (delta-varint postings + Zstd `TIZ2`/`TIZ3` + CRC32C).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let has_tenant_scopes = self
            .doc_tenants
            .iter()
            .enumerate()
            .any(|(i, t)| !self.deleted_docs.contains(&(i as u32)) && !t.is_empty());
        let mut raw = Vec::new();
        if self.deleted_docs.is_empty() {
            varint::encode_u64(self.docs.len() as u64, &mut raw);
            varint::encode_u64(self.total_tokens, &mut raw);
            for (i, (doc, &dlen)) in self.docs.iter().zip(&self.doc_lengths).enumerate() {
                raw.extend_from_slice(&doc.trace_id.0);
                raw.extend_from_slice(&doc.span_id.0);
                varint::encode_u64(dlen as u64, &mut raw);
                if has_tenant_scopes {
                    let t = self.doc_tenants.get(i).map(String::as_str).unwrap_or("");
                    varint::encode_u64(t.len() as u64, &mut raw);
                    raw.extend_from_slice(t.as_bytes());
                }
            }
            varint::encode_u64(self.postings.len() as u64, &mut raw);
            for (term, list) in &self.postings {
                varint::encode_u64(term.len() as u64, &mut raw);
                raw.extend_from_slice(term.as_bytes());
                varint::encode_u64(list.len() as u64, &mut raw);
                let mut prev_doc = 0u32;
                for &(doc_id, tf) in list {
                    let delta = doc_id - prev_doc;
                    varint::encode_u64(delta as u64, &mut raw);
                    varint::encode_u64(tf as u64, &mut raw);
                    prev_doc = doc_id;
                }
            }
        } else {
            // Compact out tombstoned docs into dense 0..live_count IDs (100% wire-compatible!).
            let mut remap: Vec<Option<u32>> = vec![None; self.docs.len()];
            let mut live_docs: Vec<(&DocRef, u32, &str)> = Vec::with_capacity(self.doc_count());
            let mut live_tokens: u64 = 0;
            for (old_id, (doc, &dlen)) in self.docs.iter().zip(&self.doc_lengths).enumerate() {
                if !self.deleted_docs.contains(&(old_id as u32)) {
                    let new_id = live_docs.len() as u32;
                    remap[old_id] = Some(new_id);
                    let t = self.doc_tenants.get(old_id).map(String::as_str).unwrap_or("");
                    live_docs.push((doc, dlen, t));
                    live_tokens = live_tokens.saturating_add(dlen as u64);
                }
            }
            varint::encode_u64(live_docs.len() as u64, &mut raw);
            varint::encode_u64(live_tokens, &mut raw);
            for (doc, dlen, tenant) in &live_docs {
                raw.extend_from_slice(&doc.trace_id.0);
                raw.extend_from_slice(&doc.span_id.0);
                varint::encode_u64(*dlen as u64, &mut raw);
                if has_tenant_scopes {
                    varint::encode_u64(tenant.len() as u64, &mut raw);
                    raw.extend_from_slice(tenant.as_bytes());
                }
            }
            let mut compacted_terms: Vec<(&str, Vec<(u32, u32)>)> = Vec::new();
            for (term, list) in &self.postings {
                let mut live_list: Vec<(u32, u32)> = Vec::new();
                for &(old_id, tf) in list {
                    if let Some(new_id) = remap.get(old_id as usize).and_then(|x| *x) {
                        live_list.push((new_id, tf));
                    }
                }
                if !live_list.is_empty() {
                    compacted_terms.push((term.as_str(), live_list));
                }
            }
            varint::encode_u64(compacted_terms.len() as u64, &mut raw);
            for (term, list) in compacted_terms {
                varint::encode_u64(term.len() as u64, &mut raw);
                raw.extend_from_slice(term.as_bytes());
                varint::encode_u64(list.len() as u64, &mut raw);
                let mut prev_doc = 0u32;
                for (doc_id, tf) in list {
                    let delta = doc_id - prev_doc;
                    varint::encode_u64(delta as u64, &mut raw);
                    varint::encode_u64(tf as u64, &mut raw);
                    prev_doc = doc_id;
                }
            }
        }
        let comp_res = zstd::bulk::compress(&raw, 3)
            .map_err(|e| DbError::Codec(format!("zstd compress .tidx failed: {e}")));
        crate::crypto::aead::zeroize_bytes(&mut raw);
        let comp = comp_res?;
        let magic = if has_tenant_scopes {
            TIDX_ZSTD_UNICODE_SCOPED_MAGIC
        } else {
            TIDX_ZSTD_UNICODE_MAGIC
        };
        let mut out = Vec::with_capacity(12 + comp.len());
        out.extend_from_slice(magic);
        out.extend_from_slice(&comp);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Deserialize inverted index from `.tidx` bytes in RAM (supports Zstd `TIZ3`/`TIZ2` and legacy LZ4 `TIDX`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8
            || (&bytes[0..4] != TIDX_MAGIC
                && &bytes[0..4] != TIDX_ZSTD_MAGIC
                && &bytes[0..4] != TIDX_ZSTD_SCOPED_MAGIC
                && &bytes[0..4] != TIDX_ZSTD_UNICODE_MAGIC
                && &bytes[0..4] != TIDX_ZSTD_UNICODE_SCOPED_MAGIC)
        {
            return Err(DbError::Corruption("invalid .tidx magic".into()));
        }
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return Err(DbError::Corruption("CRC32C mismatch in .tidx".into()));
        }
        let has_tenant_scopes = &bytes[0..4] == TIDX_ZSTD_SCOPED_MAGIC
            || &bytes[0..4] == TIDX_ZSTD_UNICODE_SCOPED_MAGIC;
        let legacy_ascii_format = &bytes[0..4] != TIDX_ZSTD_UNICODE_MAGIC
            && &bytes[0..4] != TIDX_ZSTD_UNICODE_SCOPED_MAGIC;
        let mut raw = if &bytes[0..4] == TIDX_ZSTD_MAGIC
            || &bytes[0..4] == TIDX_ZSTD_UNICODE_MAGIC
            || has_tenant_scopes
        {
            zstd::stream::decode_all(&bytes[4..bytes.len() - 4])
                .map_err(|e| DbError::Corruption(format!("zstd decompress .tidx failed: {e}")))?
        } else {
            lz4::decompress(&bytes[4..bytes.len() - 4])?
        };
        let res = (|| -> Result<Self> {
            let mut pos = 0;
            let doc_count = varint::decode_u64(&raw, &mut pos)? as usize;
            let total_tokens = varint::decode_u64(&raw, &mut pos)?;
            let mut docs = Vec::with_capacity(doc_count);
            let mut doc_tenants = Vec::with_capacity(doc_count);
            let mut doc_lengths = Vec::with_capacity(doc_count);
            let mut doc_lookup = HashMap::with_capacity(doc_count);
            let mut id_to_docs: HashMap<(TraceId, SpanId), Vec<u32>> =
                HashMap::with_capacity(doc_count);
            for i in 0..doc_count {
                if pos + 24 > raw.len() {
                    return Err(DbError::Corruption("truncated doc table in .tidx".into()));
                }
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&raw[pos..pos + 16]);
                pos += 16;
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&raw[pos..pos + 8]);
                pos += 8;
                let dlen = varint::decode_u64(&raw, &mut pos)? as u32;
                let tenant = if has_tenant_scopes {
                    let tlen = varint::decode_u64(&raw, &mut pos)? as usize;
                    let tend = pos
                        .checked_add(tlen)
                        .ok_or_else(|| DbError::Corruption("tidx tenant len overflow".into()))?;
                    if tend > raw.len() {
                        return Err(DbError::Corruption("truncated tenant in .tidx".into()));
                    }
                    let s = String::from_utf8(raw[pos..tend].to_vec())
                        .map_err(|e| DbError::Corruption(e.to_string()))?;
                    pos = tend;
                    s
                } else {
                    String::new()
                };
                let t = TraceId(tid);
                let s = SpanId(sid);
                docs.push(DocRef { trace_id: t, span_id: s });
                doc_tenants.push(tenant.clone());
                doc_lengths.push(dlen);
                doc_lookup.insert((tenant, t, s), i as u32);
                id_to_docs.entry((t, s)).or_default().push(i as u32);
            }
            let term_count = varint::decode_u64(&raw, &mut pos)? as usize;
            let mut postings = BTreeMap::new();
            for _ in 0..term_count {
                let tlen = varint::decode_u64(&raw, &mut pos)? as usize;
                let tend = pos
                    .checked_add(tlen)
                    .ok_or_else(|| DbError::Corruption("tidx term len overflow".into()))?;
                if tend > raw.len() {
                    return Err(DbError::Corruption("truncated term in .tidx".into()));
                }
                let term = String::from_utf8(raw[pos..tend].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                pos = tend;
                let plen = varint::decode_u64(&raw, &mut pos)? as usize;
                let mut list = Vec::with_capacity(plen.min(doc_count));
                let mut doc_id = 0u32;
                for _ in 0..plen {
                    let delta = varint::decode_u64(&raw, &mut pos)? as u32;
                    let tf = varint::decode_u64(&raw, &mut pos)? as u32;
                    doc_id = doc_id
                        .checked_add(delta)
                        .ok_or_else(|| DbError::Corruption("tidx doc_id overflow".into()))?;
                    if (doc_id as usize) >= doc_count {
                        return Err(DbError::Corruption("tidx doc_id out of bounds".into()));
                    }
                    list.push((doc_id, tf));
                }
                postings.insert(term, list);
            }
            Ok(Self {
                docs,
                doc_tenants,
                primary_indexed: vec![true; doc_count],
                primary_doc_count: doc_count,
                doc_lengths,
                doc_lookup,
                id_to_docs,
                deleted_docs: HashSet::new(),
                total_tokens,
                postings,
                legacy_ascii_format,
                compaction_count: 0,
            })
        })();
        crate::crypto::aead::zeroize_bytes(&mut raw);
        res
    }

    /// Persist inverted index to `.tidx` with delta-varint postings compression & CRC32C.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let out = self.to_bytes()?;
        let tmp = path.with_extension("tidx.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&out)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Load inverted index from `.tidx` (supports both Zstd `TIZ2` and legacy LZ4 `TIDX`).
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = fs::read(path.as_ref())?;
        Self::from_bytes(&data)
    }
}

/// Code & agent-aware tokenizer: splits on non-alphanumeric separators AND splits camelCase
/// while also keeping useful compound tokens (like `rate_limit` -> `rate_limit`, `rate`, `limit`).
pub fn bounded_levenshtein(a: &[char], b_str: &str, max_dist: usize) -> usize {
    let b: Vec<char> = b_str.chars().collect();
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > max_dist {
        return max_dist + 1;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        let mut row_min = curr[0];
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if curr[j] < row_min {
                row_min = curr[j];
            }
        }
        if row_min > max_dist {
            return max_dist + 1;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for_each_token(text, |tok| tokens.push(tok.to_string()));
    tokens
}

/// Split a prefix operand (the text before the trailing `*`) the way the indexer splits text,
/// returning `(exact_lead_tokens, prefix)` (`TRA-368`).
///
/// - Every separator-delimited run before the last one must be present as exact tokens
///   (`gpt-4*` -> lead `gpt`, prefix `4`, which matches `gpt-4o`).
/// - The last run is prefix-matched as the whole lowercased identifier the indexer emits, so
///   snake_case and camelCase prefixes work: `rate_lim*` matches `rate_limit` and
///   `StripeCard*` matches `StripeCardError`.
/// - When the indexer does not emit the whole run as one token (identifiers longer than 64
///   bytes, CJK bigrams), the run's own sub-tokens are used: all but the last exact, the last
///   as the prefix.
///
/// Returns `None` when the operand has no letters, digits or `_`.
pub fn split_prefix_operand(operand: &str) -> Option<(Vec<String>, String)> {
    let runs: Vec<&str> = operand
        .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
        .filter(|run| !run.is_empty())
        .collect();
    let (last, lead_runs) = runs.split_last()?;
    let mut leads: Vec<String> = Vec::new();
    for run in lead_runs {
        for tok in tokenize(run) {
            if !leads.contains(&tok) {
                leads.push(tok);
            }
        }
    }
    let mut last_toks = tokenize(last);
    let whole = last.to_lowercase();
    let prefix = if last_toks.contains(&whole) {
        whole
    } else {
        let p = last_toks.pop()?;
        for tok in last_toks {
            if !leads.contains(&tok) {
                leads.push(tok);
            }
        }
        p
    };
    Some((leads, prefix))
}

/// Keep the first operand error reported by [`ParsedBm25Query::try_parse`].
fn note_first_operand_error(slot: &mut Option<String>, message: impl FnOnce() -> String) {
    if slot.is_none() {
        *slot = Some(message());
    }
}

/// Zero-allocation streaming equivalent of [`tokenize`] that yields the exact same token stream
/// (lowercase compound identifier `<= 64` bytes + snake_case / camelCase sub-tokens).
#[inline]
pub fn for_each_token(text: &str, mut emit: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    if text.is_ascii() {
        let mut i = 0usize;
        let len = bytes.len();
        let mut lower_buf = [0u8; 128];
        while i < len {
            while i < len && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i >= len {
                break;
            }
            let start = i;
            let mut has_underscore = false;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                if bytes[i] == b'_' {
                    has_underscore = true;
                }
                i += 1;
            }
            let raw = &bytes[start..i];
            if raw.len() <= lower_buf.len() {
                for (dst, &b) in lower_buf[..raw.len()].iter_mut().zip(raw.iter()) {
                    *dst = b.to_ascii_lowercase();
                }
                // SAFETY: `text` is valid ASCII so every lowercased slice is valid UTF-8.
                let lower_str = unsafe { std::str::from_utf8_unchecked(&lower_buf[..raw.len()]) };
                let mut emitted_any = false;
                if raw.len() <= 64 {
                    emit(lower_str);
                    emitted_any = true;
                }
                if has_underscore {
                    let mut pstart = 0usize;
                    while pstart <= raw.len() {
                        let mut pend = pstart;
                        while pend < raw.len() && raw[pend] != b'_' {
                            pend += 1;
                        }
                        if pend > pstart && (pend - pstart) != raw.len() {
                            emit(&lower_str[pstart..pend]);
                            emitted_any = true;
                        }
                        if pend == raw.len() {
                            break;
                        }
                        pstart = pend + 1;
                    }
                } else {
                    let mut sub_start = 0usize;
                    let mut prev_lower = false;
                    let mut splits = 0usize;
                    for (idx, &b) in raw.iter().enumerate() {
                        if b.is_ascii_uppercase() && prev_lower && idx > sub_start {
                            emit(&lower_str[sub_start..idx]);
                            emitted_any = true;
                            sub_start = idx;
                            splits += 1;
                        }
                        prev_lower = b.is_ascii_lowercase();
                    }
                    if splits > 0 && raw.len() > sub_start {
                        emit(&lower_str[sub_start..raw.len()]);
                        emitted_any = true;
                    }
                }
                if !emitted_any {
                    emit(lower_str);
                }
            } else {
                let raw_str = unsafe { std::str::from_utf8_unchecked(raw) };
                let mut tmp = Vec::new();
                emit_identifier_tokens(raw_str, &mut tmp);
                for t in tmp {
                    emit(&t);
                }
            }
        }
        return;
    }

    let mut curr = String::new();
    let mut tmp = Vec::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            curr.push(ch);
        } else if !curr.is_empty() {
            tmp.clear();
            emit_identifier_tokens(&curr, &mut tmp);
            for t in &tmp {
                emit(t);
            }
            curr.clear();
        }
    }
    if !curr.is_empty() {
        tmp.clear();
        emit_identifier_tokens(&curr, &mut tmp);
        for t in &tmp {
            emit(t);
        }
    }
}

/// Maximum byte length and whitespace-separated operand count accepted for a `MATCHES` or
/// `BM25_SCORE` query string. Matches the existing 65,536-byte cap on `SEARCH MERKLE_BM25`.
pub const MAX_FULLTEXT_QUERY_BYTES: usize = 65_536;
pub const MAX_FULLTEXT_QUERY_OPERANDS: usize = 512;

/// RAII helper that tracks and releases `QueryExecutionContext` memory reservations cleanly on
/// scope exit or early error returns.
struct QctxMemGuard<'a> {
    qctx: Option<&'a crate::query::executor::QueryExecutionContext>,
    bytes: usize,
}

impl<'a> QctxMemGuard<'a> {
    fn new(qctx: Option<&'a crate::query::executor::QueryExecutionContext>) -> Self {
        Self { qctx, bytes: 0 }
    }

    fn from_reserved(
        qctx: Option<&'a crate::query::executor::QueryExecutionContext>,
        bytes: usize,
    ) -> Self {
        Self { qctx, bytes }
    }

    fn sync(&mut self, want: usize) -> crate::error::Result<()> {
        if let Some(ctx) = self.qctx {
            if want > self.bytes {
                ctx.reserve_memory(want - self.bytes)?;
            } else if self.bytes > want {
                ctx.release_memory(self.bytes - want);
            }
        }
        self.bytes = want;
        Ok(())
    }

    fn release(&mut self) {
        if self.bytes > 0 {
            if let Some(ctx) = self.qctx {
                ctx.release_memory(self.bytes);
            }
            self.bytes = 0;
        }
    }

    fn replace_with(&mut self, mut other: Self) {
        self.release();
        self.bytes = other.bytes;
        other.bytes = 0;
    }

    fn into_bytes(mut self) -> usize {
        let b = self.bytes;
        self.bytes = 0;
        b
    }
}

impl Drop for QctxMemGuard<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

fn intersect_required_ids(
    required: &mut Option<HashSet<u32>>,
    docs: impl IntoIterator<Item = u32>,
) {
    match required {
        None => {
            *required = Some(docs.into_iter().collect());
        }
        Some(prev) => {
            if prev.is_empty() {
                return;
            }
            let mut next = HashSet::new();
            for id in docs {
                if prev.contains(&id) {
                    next.insert(id);
                }
            }
            *prev = next;
        }
    }
}

fn dedup_prefixes_with_weights(prefixes: &[String]) -> Vec<(&str, u32)> {
    let mut out: Vec<(&str, u32)> = Vec::new();
    let mut idx_map: HashMap<&str, usize> = HashMap::new();
    for p in prefixes {
        if let Some(&idx) = idx_map.get(p.as_str()) {
            out[idx].1 = out[idx].1.saturating_add(1);
        } else {
            let idx = out.len();
            idx_map.insert(p.as_str(), idx);
            out.push((p.as_str(), 1));
        }
    }
    out
}

/// Pre-parsed Okapi BM25 / `MATCHES` query matching [`FullTextIndex::search`] semantics exactly.
#[derive(Debug, Clone)]
pub struct ParsedBm25Query {
    pub neg_groups: Vec<Vec<String>>,
    pub neg_jps: Vec<(String, String)>,
    /// Negated prefix clauses (`-time*`, `-gpt-4*`) as `(exact_lead_tokens, prefix)`, split by
    /// [`split_prefix_operand`] (`TRA-368`).
    pub neg_prefixes: Vec<(Vec<String>, String)>,
    pub exact_jps: Vec<(String, String, u32)>,
    pub prefixes: Vec<String>,
    /// Compound prefix clauses (`(required_pos_term_indices, prefix)` for e.g. `gpt-4*`).
    pub compound_prefixes: Vec<(Vec<usize>, String)>,
    pub unique_pos_terms: Vec<(String, u32)>,
    pub has_jp_prefixed_term: bool,
}

/// Per-document match record emitted by [`ExactBm25PartitionAccum`] for exact full-corpus BM25.
#[derive(Debug, Clone)]
pub struct ExactBm25DocMatch {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub dl: u32,
    pub pos_tfs: Vec<(usize, u32)>,
    pub jp_tfs: Vec<(usize, u32)>,
    pub prefix_tfs: Vec<(String, u32)>,
}

/// Thread-local / partition accumulator for zero-allocation parallel exact Okapi BM25 & `MATCHES`.
#[derive(Debug, Clone)]
pub struct ExactBm25PartitionAccum {
    pub doc_count: u64,
    pub total_tokens: u64,
    pub pos_dfs: Vec<u64>,
    pub jp_dfs: Vec<u64>,
    pub prefix_dfs: HashMap<String, u64>,
    pub matches: Vec<ExactBm25DocMatch>,
}

impl ParsedBm25Query {
    /// Lenient parse used by the search kernels. Operands that cannot be applied (a bare `-`,
    /// `*`, or `-*`, or ones with no letters, digits or `_`) are skipped here; user-facing entry
    /// points call [`Self::validate_operands`] first so such input is rejected with an error.
    /// Lenient parse: parses every operand without enforcing byte-length or operand-count caps
    /// so replicated log apply remains lossless and deterministic across rolling upgrades.
    pub fn parse(query: &str) -> Self {
        Self::parse_collecting_errors(query, false).0
    }

    /// Strict parse: enforces query length and operand caps and returns an error naming the first
    /// operand that cannot be applied.
    pub fn try_parse(query: &str) -> std::result::Result<Self, String> {
        match Self::parse_collecting_errors(query, true) {
            (parsed, None) => Ok(parsed),
            (_, Some(err)) => Err(err),
        }
    }

    /// Check query length, operand count, and that every operand of a `MATCHES` / BM25 query can
    /// be applied.
    pub fn validate_operands(query: &str) -> std::result::Result<(), String> {
        Self::try_parse(query).map(|_| ())
    }

    /// Validate only the byte-length and operand-count caps without rejecting legacy lenient
    /// operand syntax. Used by Multi-Raft shard leaders before committing replicated SQL at
    /// apply level 3+.
    pub fn validate_query_caps(query: &str) -> std::result::Result<(), String> {
        if query.len() > MAX_FULLTEXT_QUERY_BYTES {
            return Err(format!(
                "query length {} bytes exceeds maximum {} bytes",
                query.len(),
                MAX_FULLTEXT_QUERY_BYTES
            ));
        }
        let mut operand_count = 0usize;
        for _ in query.split_whitespace() {
            operand_count += 1;
            if operand_count > MAX_FULLTEXT_QUERY_OPERANDS {
                return Err(format!(
                    "query exceeds maximum of {MAX_FULLTEXT_QUERY_OPERANDS} operands"
                ));
            }
        }
        Ok(())
    }

    fn parse_collecting_errors(query: &str, enforce_caps: bool) -> (Self, Option<String>) {
        let mut neg_groups: Vec<Vec<String>> = Vec::new();
        let mut neg_group_set: HashSet<Vec<String>> = HashSet::new();
        let mut neg_jps: Vec<(String, String)> = Vec::new();
        let mut neg_jp_set: HashSet<(String, String)> = HashSet::new();
        let mut neg_prefixes: Vec<(Vec<String>, String)> = Vec::new();
        let mut neg_prefix_set: HashSet<(Vec<String>, String)> = HashSet::new();
        let mut exact_jps: Vec<(String, String, u32)> = Vec::new();
        let mut exact_jp_idx: HashMap<(String, String), usize> = HashMap::new();
        let mut prefixes = Vec::new();
        let mut compound_prefixes: Vec<(Vec<usize>, String)> = Vec::new();
        let mut compound_prefix_set: HashSet<(Vec<usize>, String)> = HashSet::new();
        let mut unique_pos_terms: Vec<(String, u32)> = Vec::new();
        let mut pos_term_idx: HashMap<String, usize> = HashMap::new();
        let mut has_jp_prefixed_term = false;
        let mut first_error: Option<String> = None;

        if enforce_caps && query.len() > MAX_FULLTEXT_QUERY_BYTES {
            note_first_operand_error(&mut first_error, || {
                format!(
                    "query length {} bytes exceeds maximum {} bytes",
                    query.len(),
                    MAX_FULLTEXT_QUERY_BYTES
                )
            });
            return (
                Self {
                    neg_groups,
                    neg_jps,
                    neg_prefixes,
                    exact_jps,
                    prefixes,
                    compound_prefixes,
                    unique_pos_terms,
                    has_jp_prefixed_term,
                },
                first_error,
            );
        }

        let mut operand_count = 0usize;
        for raw_part in query.split_whitespace() {
            operand_count += 1;
            if enforce_caps && operand_count > MAX_FULLTEXT_QUERY_OPERANDS {
                note_first_operand_error(&mut first_error, || {
                    format!(
                        "query exceeds maximum of {MAX_FULLTEXT_QUERY_OPERANDS} operands"
                    )
                });
                break;
            }
            if let Some(neg) = raw_part.strip_prefix('-') {
                if neg.contains('=') && !neg.starts_with('=') {
                    if let Some((p, v)) = neg.split_once('=') {
                        let pair = (p.to_lowercase(), v.to_lowercase());
                        if neg_jp_set.insert(pair.clone()) {
                            neg_jps.push(pair);
                        }
                    }
                } else if let Some(neg_prefix) = neg.strip_suffix('*') {
                    // `-time*` excludes spans with a token starting with `time`; it is never an
                    // exclusion of the exact token `time`.
                    match split_prefix_operand(neg_prefix) {
                        Some(clause) => {
                            if neg_prefix_set.insert(clause.clone()) {
                                neg_prefixes.push(clause);
                            }
                        }
                        None => note_first_operand_error(&mut first_error, || {
                            format!(
                                "negated prefix operand '{raw_part}' has no letters, digits or '_' to match"
                            )
                        }),
                    }
                } else {
                    let mut group = Vec::new();
                    let mut group_seen = HashSet::new();
                    for tok in tokenize(neg) {
                        if tok.starts_with("jp:") {
                            has_jp_prefixed_term = true;
                        }
                        if group_seen.insert(tok.clone()) {
                            group.push(tok);
                        }
                    }
                    if group.is_empty() {
                        note_first_operand_error(&mut first_error, || {
                            format!(
                                "negated operand '{raw_part}' has no letters, digits or '_' to exclude"
                            )
                        });
                    } else if neg_group_set.insert(group.clone()) {
                        neg_groups.push(group);
                    }
                }
                continue;
            }
            if raw_part.contains('=') && !raw_part.starts_with('=') {
                if let Some((p, v)) = raw_part.split_once('=') {
                    let pair = (p.to_lowercase(), v.to_lowercase());
                    if let Some(&idx) = exact_jp_idx.get(&pair) {
                        exact_jps[idx].2 = exact_jps[idx].2.saturating_add(1);
                    } else {
                        let idx = exact_jps.len();
                        exact_jp_idx.insert(pair.clone(), idx);
                        exact_jps.push((pair.0, pair.1, 1));
                    }
                }
                continue;
            }
            if let Some(prefix) = raw_part.strip_suffix('*') {
                let split = split_prefix_operand(prefix);
                if split.is_none() {
                    note_first_operand_error(&mut first_error, || {
                        format!("prefix operand '{raw_part}' has no letters, digits or '_' to match")
                    });
                }
                if let Some((toks, p)) = split {
                    if p.starts_with("jp:") {
                        has_jp_prefixed_term = true;
                    }
                    let mut req_idxs = Vec::new();
                    for lead in toks {
                        if lead.starts_with("jp:") {
                            has_jp_prefixed_term = true;
                        }
                        let idx = if let Some(&pos) = pos_term_idx.get(&lead) {
                            unique_pos_terms[pos].1 = unique_pos_terms[pos].1.saturating_add(1);
                            pos
                        } else {
                            let idx = unique_pos_terms.len();
                            pos_term_idx.insert(lead.clone(), idx);
                            unique_pos_terms.push((lead, 1));
                            idx
                        };
                        req_idxs.push(idx);
                    }
                    if !req_idxs.is_empty() {
                        let key = (req_idxs.clone(), p.clone());
                        if compound_prefix_set.insert(key) {
                            compound_prefixes.push((req_idxs, p.clone()));
                        }
                    }
                    prefixes.push(p);
                }
                continue;
            }
            let mut matched_any_token = false;
            for tok in tokenize(raw_part) {
                matched_any_token = true;
                if tok.starts_with("jp:") {
                    has_jp_prefixed_term = true;
                }
                if let Some(&pos) = pos_term_idx.get(&tok) {
                    unique_pos_terms[pos].1 = unique_pos_terms[pos].1.saturating_add(1);
                } else {
                    let idx = unique_pos_terms.len();
                    pos_term_idx.insert(tok.clone(), idx);
                    unique_pos_terms.push((tok, 1));
                }
            }
            if !matched_any_token {
                // A plain word with no letters, digits or `_` (`!!!`) would otherwise vanish, so
                // `timeout !!!` silently behaved like `timeout`.
                note_first_operand_error(&mut first_error, || {
                    format!("operand '{raw_part}' has no letters, digits or '_' to match")
                });
            }
        }

        (
            Self {
                neg_groups,
                neg_jps,
                neg_prefixes,
                exact_jps,
                prefixes,
                compound_prefixes,
                unique_pos_terms,
                has_jp_prefixed_term,
            },
            first_error,
        )
    }

    pub fn is_empty(&self) -> bool {
        self.unique_pos_terms.is_empty() && self.exact_jps.is_empty() && self.prefixes.is_empty()
    }

    pub fn new_accum(&self) -> ExactBm25PartitionAccum {
        ExactBm25PartitionAccum {
            doc_count: 0,
            total_tokens: 0,
            pos_dfs: vec![0; self.unique_pos_terms.len()],
            jp_dfs: vec![0; self.exact_jps.len()],
            prefix_dfs: HashMap::new(),
            matches: Vec::new(),
        }
    }

    /// Stream one hydrated document into `accum`, computing exact `dl`, exact corpus `df` counts,
    /// and exact per-document term frequencies. Returns the newly retained heap bytes added to
    /// `accum` (`prefix_dfs` keys and any appended [`ExactBm25DocMatch`]).
    pub fn accumulate_document(
        &self,
        accum: &mut ExactBm25PartitionAccum,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
        record_tfs_for_bm25: bool,
    ) -> usize {
        self.accumulate_document_inner(
            accum,
            trace_id,
            span_id,
            text_chunks,
            json_paths,
            record_tfs_for_bm25,
            true,
        )
    }

    /// Pass-1 corpus-statistics-only variant of [`Self::accumulate_document`]: updates
    /// `doc_count`, `total_tokens`, `pos_dfs`, `jp_dfs`, and `prefix_dfs` without retaining
    /// per-document match vectors. Returns newly retained heap bytes added to `accum.prefix_dfs`.
    pub(crate) fn accumulate_document_stats(
        &self,
        accum: &mut ExactBm25PartitionAccum,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> usize {
        self.accumulate_document_inner(
            accum,
            TraceId::ZERO,
            SpanId::ZERO,
            text_chunks,
            json_paths,
            true,
            false,
        )
    }

    /// Merge partition-level corpus statistics (`doc_count`, `total_tokens`, `pos_dfs`, `jp_dfs`,
    /// `prefix_dfs`) for two-pass BM25 scoring.
    pub(crate) fn merge_stats(
        &self,
        parts: Vec<ExactBm25PartitionAccum>,
    ) -> ExactBm25PartitionAccum {
        let mut merged = self.new_accum();
        for p in parts {
            merged.doc_count = merged.doc_count.saturating_add(p.doc_count);
            merged.total_tokens = merged.total_tokens.saturating_add(p.total_tokens);
            for (dst, src) in merged.pos_dfs.iter_mut().zip(p.pos_dfs) {
                *dst = dst.saturating_add(src);
            }
            for (dst, src) in merged.jp_dfs.iter_mut().zip(p.jp_dfs) {
                *dst = dst.saturating_add(src);
            }
            for (k, v) in p.prefix_dfs {
                *merged.prefix_dfs.entry(k).or_insert(0) += v;
            }
        }
        merged
    }

    /// Stream one hydrated document against precomputed corpus statistics `corpus` and return its
    /// exact Okapi BM25 score if it matches, without retaining any match state across documents.
    pub(crate) fn score_document_against_stats(
        &self,
        corpus: &ExactBm25PartitionAccum,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> Option<f64> {
        if corpus.doc_count == 0 || self.is_empty() {
            return None;
        }
        let (dl, any_hit, excluded, all_jps_matched, pos_counts, jp_counts, prefix_map) =
            self.scan_document_counts(text_chunks, json_paths);
        if !(any_hit && !excluded && all_jps_matched) {
            return None;
        }
        let n = corpus.doc_count as f64;
        let avgdl = (corpus.total_tokens as f64 / n).max(1.0);
        let norm = 1.2 * (0.25 + 0.75 * dl as f64 / avgdl);
        let term_score = |df_u: u64, tf: u32| -> f64 {
            if df_u == 0 || tf == 0 {
                return 0.0;
            }
            let df = df_u as f64;
            let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                .max(1e-12)
                .ln()
                .max(0.0);
            let tf_f = tf as f64;
            idf * (tf_f * 2.2) / (tf_f + norm)
        };
        let mut sum = 0.0f64;
        for (i, &tf) in pos_counts.iter().enumerate() {
            if tf > 0 {
                sum += term_score(corpus.pos_dfs[i], tf) * self.unique_pos_terms[i].1 as f64;
            }
        }
        for (j, &tf) in jp_counts.iter().enumerate() {
            if tf > 0 {
                sum += term_score(corpus.jp_dfs[j], tf) * 1.5 * self.exact_jps[j].2 as f64;
            }
        }
        for (term, tf) in prefix_map {
            if let Some(&df_u) = corpus.prefix_dfs.get(&term)
                && df_u > 0
            {
                let weight = self
                    .prefixes
                    .iter()
                    .filter(|s| term.starts_with(s.as_str()))
                    .count() as f64;
                if weight > 0.0 {
                    sum += term_score(df_u, tf) * weight;
                }
            }
        }
        sum.is_finite().then_some(sum)
    }

    #[allow(clippy::type_complexity)]
    fn scan_document_counts(
        &self,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> (u32, bool, bool, bool, Vec<u32>, Vec<u32>, HashMap<String, u32>) {
        let mut pos_counts: Vec<u32> = vec![0; self.unique_pos_terms.len()];
        let mut jp_counts: Vec<u32> = vec![0; self.exact_jps.len()];
        let mut prefix_map: HashMap<String, u32> = HashMap::new();
        let mut neg_group_seen: Vec<Vec<bool>> = self
            .neg_groups
            .iter()
            .map(|g| vec![false; g.len()])
            .collect();
        // Per negated prefix (`-time*`): (exact lead tokens seen, prefix-matching token seen).
        let mut neg_pfx_seen: Vec<(Vec<bool>, bool)> = self
            .neg_prefixes
            .iter()
            .map(|(leads, _)| (vec![false; leads.len()], false))
            .collect();
        let mut excluded = false;
        let mut total_len: u32 = 0;

        let check_token = |tok: &str,
                           pos_counts: &mut [u32],
                           prefix_map: &mut HashMap<String, u32>,
                           neg_group_seen: &mut [Vec<bool>],
                           neg_pfx_seen: &mut [(Vec<bool>, bool)],
                           excluded: &mut bool| {
            for (state, (leads, pfx)) in neg_pfx_seen.iter_mut().zip(self.neg_prefixes.iter()) {
                if !tok.starts_with("jp:") && tok.starts_with(pfx.as_str()) {
                    state.1 = true;
                }
                for (seen, lead) in state.0.iter_mut().zip(leads.iter()) {
                    if tok == lead.as_str() {
                        *seen = true;
                    }
                }
            }
            if !self.neg_groups.is_empty() && !*excluded {
                for (gi, group) in self.neg_groups.iter().enumerate() {
                    for (ti, nt) in group.iter().enumerate() {
                        if tok == nt.as_str() {
                            neg_group_seen[gi][ti] = true;
                        }
                    }
                    if neg_group_seen[gi].iter().all(|&b| b) {
                        *excluded = true;
                        break;
                    }
                }
            }
            for (idx, (pt, _)) in self.unique_pos_terms.iter().enumerate() {
                if tok == pt.as_str() {
                    pos_counts[idx] = pos_counts[idx].saturating_add(1);
                }
            }
            if !self.prefixes.is_empty() {
                for pfx in &self.prefixes {
                    if tok.starts_with(pfx.as_str()) {
                        if let Some(c) = prefix_map.get_mut(tok) {
                            *c = c.saturating_add(1);
                        } else {
                            prefix_map.insert(tok.to_string(), 1);
                        }
                        break;
                    }
                }
            }
        };

        for chunk in text_chunks {
            if chunk.is_empty() {
                continue;
            }
            for_each_token(chunk, |tok| {
                total_len = total_len.saturating_add(1);
                check_token(
                    tok,
                    &mut pos_counts,
                    &mut prefix_map,
                    &mut neg_group_seen,
                    &mut neg_pfx_seen,
                    &mut excluded,
                );
            });
        }

        for (path, val) in json_paths {
            if (!self.exact_jps.is_empty() || !self.neg_jps.is_empty()) && val.len() <= 128 {
                let p_low = path.to_lowercase();
                let v_low = val.to_lowercase();
                for (jidx, (jp_p, jp_v, _)) in self.exact_jps.iter().enumerate() {
                    if p_low == *jp_p && v_low == *jp_v {
                        jp_counts[jidx] = jp_counts[jidx].saturating_add(1);
                    }
                }
                if !excluded {
                    for (np, nv) in &self.neg_jps {
                        if p_low == *np && v_low == *nv {
                            excluded = true;
                            break;
                        }
                    }
                }
            }
            let p_lower_opt = self.has_jp_prefixed_term.then(|| path.to_lowercase());
            for_each_token(val, |tok| {
                total_len = total_len.saturating_add(1);
                check_token(
                    tok,
                    &mut pos_counts,
                    &mut prefix_map,
                    &mut neg_group_seen,
                    &mut neg_pfx_seen,
                    &mut excluded,
                );
                if let Some(ref p_lower) = p_lower_opt {
                    let field_tok = format!("jp:{p_lower}:{tok}");
                    check_token(
                        &field_tok,
                        &mut pos_counts,
                        &mut prefix_map,
                        &mut neg_group_seen,
                        &mut neg_pfx_seen,
                        &mut excluded,
                    );
                }
            });
        }
        if !excluded
            && neg_pfx_seen
                .iter()
                .any(|(leads_seen, pfx_seen)| *pfx_seen && leads_seen.iter().all(|&b| b))
        {
            excluded = true;
        }

        let dl = total_len.max(1);
        let any_pos = pos_counts.iter().any(|&tf| tf > 0);
        let any_jp = jp_counts.iter().any(|&tf| tf > 0);
        let mut all_jps_matched = jp_counts.iter().all(|&tf| tf > 0);
        if !self.compound_prefixes.is_empty() {
            for (req_idxs, pfx) in &self.compound_prefixes {
                let lead_ok = req_idxs.iter().all(|&i| pos_counts[i] > 0);
                let pfx_ok = prefix_map.keys().any(|k| k.starts_with(pfx.as_str()));
                if !(lead_ok && pfx_ok) {
                    all_jps_matched = false;
                }
            }
        }
        let any_hit = any_pos || any_jp || !prefix_map.is_empty();
        (
            dl,
            any_hit,
            excluded,
            all_jps_matched,
            pos_counts,
            jp_counts,
            prefix_map,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn accumulate_document_inner(
        &self,
        accum: &mut ExactBm25PartitionAccum,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
        record_tfs_for_bm25: bool,
        record_matches: bool,
    ) -> usize {
        let (dl, any_hit, excluded, all_jps_matched, pos_counts, jp_counts, prefix_map) =
            self.scan_document_counts(text_chunks, json_paths);

        accum.doc_count = accum.doc_count.saturating_add(1);
        accum.total_tokens = accum.total_tokens.saturating_add(dl as u64);

        for (idx, &tf) in pos_counts.iter().enumerate() {
            if tf > 0 {
                accum.pos_dfs[idx] = accum.pos_dfs[idx].saturating_add(1);
            }
        }
        for (jidx, &tf) in jp_counts.iter().enumerate() {
            if tf > 0 {
                accum.jp_dfs[jidx] = accum.jp_dfs[jidx].saturating_add(1);
            }
        }

        let mut retained_bytes = 0usize;
        if !prefix_map.is_empty() && record_tfs_for_bm25 {
            for term in prefix_map.keys() {
                if let Some(c) = accum.prefix_dfs.get_mut(term) {
                    *c = c.saturating_add(1);
                } else {
                    retained_bytes = retained_bytes.saturating_add(64usize.saturating_add(term.len()));
                    accum.prefix_dfs.insert(term.clone(), 1);
                }
            }
        }

        if record_matches && any_hit && !excluded && all_jps_matched {
            if record_tfs_for_bm25 {
                let pos_tfs: Vec<(usize, u32)> = pos_counts
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &c)| (c > 0).then_some((i, c)))
                    .collect();
                let jp_tfs: Vec<(usize, u32)> = jp_counts
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &c)| (c > 0).then_some((i, c)))
                    .collect();
                let prefix_tfs: Vec<(String, u32)> = prefix_map.into_iter().collect();
                let prefix_str_bytes: usize = prefix_tfs
                    .iter()
                    .map(|(s, _)| s.capacity())
                    .fold(0usize, usize::saturating_add);
                retained_bytes = retained_bytes
                    .saturating_add(std::mem::size_of::<ExactBm25DocMatch>())
                    .saturating_add(
                        pos_tfs
                            .capacity()
                            .saturating_mul(std::mem::size_of::<(usize, u32)>()),
                    )
                    .saturating_add(
                        jp_tfs
                            .capacity()
                            .saturating_mul(std::mem::size_of::<(usize, u32)>()),
                    )
                    .saturating_add(
                        prefix_tfs
                            .capacity()
                            .saturating_mul(std::mem::size_of::<(String, u32)>()),
                    )
                    .saturating_add(prefix_str_bytes);
                accum.matches.push(ExactBm25DocMatch {
                    trace_id,
                    span_id,
                    dl,
                    pos_tfs,
                    jp_tfs,
                    prefix_tfs,
                });
            } else {
                retained_bytes =
                    retained_bytes.saturating_add(std::mem::size_of::<ExactBm25DocMatch>());
                accum.matches.push(ExactBm25DocMatch {
                    trace_id,
                    span_id,
                    dl,
                    pos_tfs: Vec::new(),
                    jp_tfs: Vec::new(),
                    prefix_tfs: Vec::new(),
                });
            }
        }
        retained_bytes
    }

    /// Score one streamed match using the first pass's visible-corpus statistics.
    pub(crate) fn score_document(
        &self,
        corpus: &ExactBm25PartitionAccum,
        doc: ExactBm25DocMatch,
    ) -> f64 {
        let n = corpus.doc_count.max(1) as f64;
        let avgdl = (corpus.total_tokens as f64 / n).max(1.0);
        let norm = 1.2 * (0.25 + 0.75 * doc.dl as f64 / avgdl);
        let score = |df: u64, tf: u32| {
            if df == 0 || tf == 0 {
                return 0.0;
            }
            let df = df as f64;
            let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).max(1e-12).ln().max(0.0);
            idf * (tf as f64 * 2.2) / (tf as f64 + norm)
        };
        let mut sum = 0.0;
        for (i, tf) in doc.pos_tfs {
            sum += score(corpus.pos_dfs[i], tf) * self.unique_pos_terms[i].1 as f64;
        }
        for (i, tf) in doc.jp_tfs {
            sum += score(corpus.jp_dfs[i], tf) * 1.5 * self.exact_jps[i].2 as f64;
        }
        for (term, tf) in doc.prefix_tfs {
            if let Some(&df) = corpus.prefix_dfs.get(&term) {
                let weight = self.prefixes.iter().filter(|s| term.starts_with(s.as_str())).count();
                sum += score(df, tf) * weight as f64;
            }
        }
        sum
    }

    /// Merge multiple parallel partition accumulators and compute exact Okapi BM25 top-K hits
    /// over the full accumulated corpus statistics (`N`, `avgdl`, `df`).
    pub fn finalize_bm25_topk(
        &self,
        parts: Vec<ExactBm25PartitionAccum>,
        top_k: usize,
        descending: bool,
    ) -> Vec<(TraceId, SpanId, f64)> {
        self.finalize_bm25_topk_filtered(parts, None, top_k, descending)
    }

    /// Merge multiple parallel partition accumulators using whole-corpus `N`, `avgdl`, and `df`,
    /// optionally restricting emitted top-K hits to `allowed_ids` (matching
    /// [`FullTextIndex::search_with_prefilter`] semantics).
    pub fn finalize_bm25_topk_filtered(
        &self,
        parts: Vec<ExactBm25PartitionAccum>,
        allowed_ids: Option<&HashSet<(TraceId, SpanId)>>,
        top_k: usize,
        descending: bool,
    ) -> Vec<(TraceId, SpanId, f64)> {
        if top_k == 0 || self.is_empty() {
            return Vec::new();
        }
        let mut total_docs: u64 = 0;
        let mut total_tokens: u64 = 0;
        let mut pos_dfs = vec![0u64; self.unique_pos_terms.len()];
        let mut jp_dfs = vec![0u64; self.exact_jps.len()];
        let mut prefix_dfs: HashMap<String, u64> = HashMap::new();
        let mut total_matches = 0usize;

        for p in &parts {
            total_docs = total_docs.saturating_add(p.doc_count);
            total_tokens = total_tokens.saturating_add(p.total_tokens);
            for (dst, &src) in pos_dfs.iter_mut().zip(p.pos_dfs.iter()) {
                *dst = dst.saturating_add(src);
            }
            for (dst, &src) in jp_dfs.iter_mut().zip(p.jp_dfs.iter()) {
                *dst = dst.saturating_add(src);
            }
            for (k, &v) in &p.prefix_dfs {
                *prefix_dfs.entry(k.clone()).or_insert(0) += v;
            }
            total_matches = total_matches.saturating_add(p.matches.len());
        }
        if total_docs == 0 || total_matches == 0 {
            return Vec::new();
        }

        let n = total_docs as f64;
        let avgdl = (total_tokens as f64 / n).max(1.0);
        let k1 = 1.2f64;
        let b = 0.75f64;

        let pos_idfs: Vec<f64> = pos_dfs
            .iter()
            .map(|&df_u| {
                if df_u == 0 {
                    0.0
                } else {
                    let df = df_u as f64;
                    (((n - df + 0.5) / (df + 0.5)) + 1.0)
                        .max(1e-12)
                        .ln()
                        .max(0.0)
                }
            })
            .collect();
        let jp_idfs: Vec<f64> = jp_dfs
            .iter()
            .map(|&df_u| {
                if df_u == 0 {
                    0.0
                } else {
                    let df = df_u as f64;
                    (((n - df + 0.5) / (df + 0.5)) + 1.0)
                        .max(1e-12)
                        .ln()
                        .max(0.0)
                }
            })
            .collect();

        let mut scored: Vec<(TraceId, SpanId, f64)> = Vec::with_capacity(
            allowed_ids.map_or(total_matches, |s| total_matches.min(s.len())),
        );
        for p in parts {
            for m in p.matches {
                if allowed_ids.is_some_and(|set| !set.contains(&(m.trace_id, m.span_id))) {
                    continue;
                }
                let dl = m.dl as f64;
                let norm = k1 * (1.0 - b + b * dl / avgdl);
                let mut score = 0.0f64;
                for (idx, tf) in m.pos_tfs {
                    let mult = self.unique_pos_terms[idx].1 as f64;
                    let tf_f = tf as f64;
                    let s = pos_idfs[idx] * (tf_f * (k1 + 1.0)) / (tf_f + norm);
                    score += s * mult;
                }
                for (jidx, tf) in m.jp_tfs {
                    let mult = self.exact_jps[jidx].2 as f64;
                    let tf_f = tf as f64;
                    let s = jp_idfs[jidx] * (tf_f * (k1 + 1.0)) / (tf_f + norm);
                    score += s * 1.5 * mult;
                }
                for (term, tf) in m.prefix_tfs {
                    if let Some(&df_u) = prefix_dfs.get(&term)
                        && df_u > 0
                    {
                        let df = df_u as f64;
                        let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0)
                            .max(1e-12)
                            .ln()
                            .max(0.0);
                        let tf_f = tf as f64;
                        // Match `FullTextIndex`: if multiple query prefixes match the same term,
                        // each prefix adds one contribution.
                        let pfx_mult = self
                            .prefixes
                            .iter()
                            .filter(|pfx| term.starts_with(pfx.as_str()))
                            .count() as f64;
                        if pfx_mult > 0.0 {
                            score += pfx_mult * idf * (tf_f * (k1 + 1.0)) / (tf_f + norm);
                        }
                    }
                }
                if score.is_finite() {
                    scored.push((m.trace_id, m.span_id, score));
                }
            }
        }

        scored.sort_by(|a, b| {
            let ord = if descending {
                b.2.total_cmp(&a.2)
            } else {
                a.2.total_cmp(&b.2)
            };
            ord.then_with(|| a.0.0.cmp(&b.0.0))
                .then_with(|| a.1.0.cmp(&b.1.0))
        });
        scored.truncate(top_k);
        scored
    }
}

#[inline]
fn is_cjk_or_nospace_script(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{309F}'
            | '\u{30A0}'..='\u{30FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{0E00}'..='\u{0E7F}'
    )
}

fn emit_identifier_tokens(raw: &str, out: &mut Vec<String>) {
    if raw.chars().any(is_cjk_or_nospace_script) {
        let mut cjk_run: Vec<char> = Vec::new();
        let mut other_run = String::new();
        let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
            if run.len() == 1 {
                out.push(run[0].to_lowercase().to_string());
            } else if run.len() >= 2 {
                for w in run.windows(2) {
                    let mut bg = String::with_capacity(8);
                    bg.push(w[0]);
                    bg.push(w[1]);
                    out.push(bg);
                }
            }
            run.clear();
        };
        let flush_other = |run: &mut String, out: &mut Vec<String>| {
            if !run.is_empty() {
                emit_identifier_tokens(run, out);
                run.clear();
            }
        };
        for ch in raw.chars() {
            if is_cjk_or_nospace_script(ch) {
                flush_other(&mut other_run, out);
                cjk_run.push(ch);
            } else {
                flush_cjk(&mut cjk_run, out);
                other_run.push(ch);
            }
        }
        flush_cjk(&mut cjk_run, out);
        flush_other(&mut other_run, out);
        return;
    }

    let before_len = out.len();
    let lower = raw.to_lowercase();
    if lower.len() <= 64 {
        out.push(lower.clone());
    }
    // Split snake_case sub-tokens
    if raw.contains('_') {
        for part in raw.split('_') {
            if !part.is_empty() && part.len() != raw.len() {
                out.push(part.to_lowercase());
            }
        }
    } else {
        // Split camelCase sub-tokens
        let mut sub = String::new();
        let mut prev_lower = false;
        let mut splits = 0usize;
        for ch in raw.chars() {
            if ch.is_uppercase() && prev_lower && !sub.is_empty() {
                out.push(sub.to_lowercase());
                sub.clear();
                splits += 1;
            }
            prev_lower = ch.is_lowercase();
            sub.push(ch);
        }
        if splits > 0 && !sub.is_empty() {
            out.push(sub.to_lowercase());
        }
    }
    // Never silently drop runs > 64 bytes that produced no sub-tokens.
    if out.len() == before_len && !lower.is_empty() {
        out.push(lower);
    }
}

/// Default smoothing constant `k` for Reciprocal Rank Fusion (Cormack et al., SIGIR 2009).
pub const DEFAULT_RRF_K: f64 = 60.0;

/// Single fused candidate produced by [`fuse_hybrid_rrf`].
#[derive(Debug, Clone, PartialEq)]
pub struct HybridRrfHit {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub rrf_score: f64,
    /// 1-based rank in the BM25 result list (`None` if absent from BM25 results).
    pub bm25_rank: Option<usize>,
    /// Raw Okapi BM25 score (`None` if absent from BM25 results).
    pub bm25_score: Option<f64>,
    /// 1-based rank in the vector distance result list (`None` if absent from vector results).
    pub vector_rank: Option<usize>,
    /// Raw vector distance (`None` if absent from vector results).
    pub vector_distance: Option<f32>,
}

/// Standard weighted Reciprocal Rank Fusion (RRF):
/// `w_b / (k + rank_b) + w_v / (k + rank_v)` using 1-based ranks (`k = 60.0` default).
///
/// Strictly NaN/Inf-safe: non-finite or negative `k` falls back to [`DEFAULT_RRF_K`],
/// non-finite or non-positive weights clamp to `0.0`, ranks clamp to `>= 1`, and the
/// return value is always finite and `>= 0.0`.
#[inline]
pub fn compute_rrf_score(
    bm25_rank: Option<usize>,
    vec_rank: Option<usize>,
    k: f64,
    bm25_weight: f64,
    vec_weight: f64,
) -> f64 {
    let k_eff = if k.is_finite() && k >= 0.0 {
        k
    } else {
        DEFAULT_RRF_K
    };
    let wb = if bm25_weight.is_finite() && bm25_weight > 0.0 {
        bm25_weight
    } else {
        0.0
    };
    let wv = if vec_weight.is_finite() && vec_weight > 0.0 {
        vec_weight
    } else {
        0.0
    };
    let mut total = 0.0f64;
    if let Some(rb) = bm25_rank {
        let denom = k_eff + (rb.max(1) as f64);
        if denom.is_finite() && denom > 0.0 {
            total += wb / denom;
        }
    }
    if let Some(rv) = vec_rank {
        let denom = k_eff + (rv.max(1) as f64);
        if denom.is_finite() && denom > 0.0 {
            total += wv / denom;
        }
    }
    if total.is_finite() { total } else { 0.0 }
}

/// Deterministically fuse BM25 hits `(trace_id, span_id, bm25_score)` (higher is better) and
/// vector hits `(trace_id, span_id, distance)` (lower is better) via weighted Reciprocal Rank
/// Fusion.
///
/// - Deduplicates each side per `(trace_id, span_id)` keeping the best finite score/distance
///   and drops non-finite (NaN/Inf) entries.
/// - Assigns deterministic 1-based ranks (`bm25_score DESC`, `vector_distance ASC`, tie-breaking
///   on `(trace_id, span_id)`).
/// - Sorts fused hits by `rrf_score DESC`, tie-breaking deterministically on `(trace_id, span_id)`,
///   and truncates to `top_k`.
pub fn fuse_hybrid_rrf(
    bm25_hits: &[(TraceId, SpanId, f64)],
    vector_hits: &[(TraceId, SpanId, f32)],
    top_k: usize,
    rrf_k: f64,
    bm25_weight: f64,
    vec_weight: f64,
) -> Vec<HybridRrfHit> {
    if top_k == 0 || (bm25_hits.is_empty() && vector_hits.is_empty()) {
        return Vec::new();
    }

    // 1. Deduplicate and deterministically rank BM25 hits (descending score).
    let mut bm25_best: HashMap<(TraceId, SpanId), f64> = HashMap::with_capacity(bm25_hits.len());
    for &(tid, sid, score) in bm25_hits {
        if !score.is_finite() {
            continue;
        }
        bm25_best
            .entry((tid, sid))
            .and_modify(|cur| {
                if score > *cur {
                    *cur = score;
                }
            })
            .or_insert(score);
    }
    let mut bm25_sorted: Vec<((TraceId, SpanId), f64)> = bm25_best.into_iter().collect();
    bm25_sorted.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| a.0.0.0.cmp(&b.0.0.0))
            .then_with(|| a.0.1.0.cmp(&b.0.1.0))
    });
    let mut bm25_ranked: HashMap<(TraceId, SpanId), (usize, f64)> =
        HashMap::with_capacity(bm25_sorted.len());
    for (idx, (id, score)) in bm25_sorted.into_iter().enumerate() {
        bm25_ranked.insert(id, (idx + 1, score));
    }

    // 2. Deduplicate and deterministically rank vector hits (ascending distance).
    let mut vec_best: HashMap<(TraceId, SpanId), f32> = HashMap::with_capacity(vector_hits.len());
    for &(tid, sid, dist) in vector_hits {
        if !dist.is_finite() {
            continue;
        }
        vec_best
            .entry((tid, sid))
            .and_modify(|cur| {
                if dist < *cur {
                    *cur = dist;
                }
            })
            .or_insert(dist);
    }
    let mut vec_sorted: Vec<((TraceId, SpanId), f32)> = vec_best.into_iter().collect();
    vec_sorted.sort_by(|a, b| {
        a.1.total_cmp(&b.1)
            .then_with(|| a.0.0.0.cmp(&b.0.0.0))
            .then_with(|| a.0.1.0.cmp(&b.0.1.0))
    });
    let mut vec_ranked: HashMap<(TraceId, SpanId), (usize, f32)> =
        HashMap::with_capacity(vec_sorted.len());
    for (idx, (id, dist)) in vec_sorted.into_iter().enumerate() {
        vec_ranked.insert(id, (idx + 1, dist));
    }

    // 3. Fuse union of candidates deterministically.
    let mut all_ids: HashSet<(TraceId, SpanId)> =
        HashSet::with_capacity(bm25_ranked.len() + vec_ranked.len());
    all_ids.extend(bm25_ranked.keys().copied());
    all_ids.extend(vec_ranked.keys().copied());

    let mut fused: Vec<HybridRrfHit> = Vec::with_capacity(all_ids.len());
    for id @ (trace_id, span_id) in all_ids {
        let bm = bm25_ranked.get(&id).copied();
        let vc = vec_ranked.get(&id).copied();
        let bm25_rank = bm.map(|(r, _)| r);
        let bm25_score = bm.map(|(_, s)| s);
        let vector_rank = vc.map(|(r, _)| r);
        let vector_distance = vc.map(|(_, d)| d);
        let rrf_score = compute_rrf_score(bm25_rank, vector_rank, rrf_k, bm25_weight, vec_weight);
        fused.push(HybridRrfHit {
            trace_id,
            span_id,
            rrf_score,
            bm25_rank,
            bm25_score,
            vector_rank,
            vector_distance,
        });
    }

    fused.sort_by(|a, b| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| a.trace_id.0.cmp(&b.trace_id.0))
            .then_with(|| a.span_id.0.cmp(&b.span_id.0))
    });
    fused.truncate(top_k);
    fused
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bm25_and_json_path_search() {
        let mut idx = FullTextIndex::new();
        let t1 = TraceId::new_random();
        let s1 = SpanId::new_random();
        let t2 = TraceId::new_random();
        let s2 = SpanId::new_random();

        idx.index_document(
            t1,
            s1,
            &["RateLimitError: HTTP 429 too many requests from Anthropic API"],
            &[("error.code".into(), "429".into())],
        );
        idx.index_document(
            t2,
            s2,
            &["Successfully compiled Rust project with zero warnings"],
            &[("status".into(), "ok".into())],
        );

        let hits = idx.search("rate limit 429", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_ref.trace_id, t1);

        let jp_hits = idx.search("error.code=429", 5);
        assert_eq!(jp_hits.len(), 1);
        assert_eq!(jp_hits[0].doc_ref.span_id, s1);

        // Persistence roundtrip
        let p = std::env::temp_dir().join(format!("tidx_test_{}.tidx", SpanId::new_random().to_hex()));
        idx.save(&p).unwrap();
        let loaded = FullTextIndex::load(&p).unwrap();
        assert_eq!(loaded.search("anthropic", 5).len(), 1);
        let _ = fs::remove_file(&p);
    }
}
