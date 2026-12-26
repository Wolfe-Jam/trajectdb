//! Zero-Copy `< 1 ms` Copy-on-Write Data Branching & Time-Travel Diff (`BranchCatalog`).
//!
//! Track 6 of TrajectDB v1.9.0 — brings **Neon + LakeFS + Dolt** instant data branching
//! directly onto TrajectDB's immutable content-addressed `.tseg` / `.ctseg` storage:
//!
//! - **Zero-Copy `< 1 ms` Branch Creation:** branching pins immutable segment IDs
//!   (`base_segment_ids`) and the Merkle root (`merkle_root_pin`) by reference — **0 bytes
//!   of segment data copied!** Supports arbitrarily nested branching (`main -> exp-a -> exp-a-v2`)
//!   while chaining ancestor segment pins and lineage breadcrumbs cleanly.
//! - **Strict Multi-Tenant Isolation:** every branch is scoped to `(tenant_id, name)`.
//!   Tenant B can never read, write, diff, merge, fork from, or drop Tenant A's branches.
//! - **Branch-Local Copy-on-Write Overlays & Tombstones:** spans, RLVR/eval relabelings
//!   keyed by `(trace_id, eval_name)`, and custom-table rows isolate all mutations to the
//!   target branch while leaving `main` and sibling branches 100% untouched.
//! - **`O(|base| + |overlay|)` View Resolution:** `resolve_branch_view` overlays branch
//!   writes and applies tombstones in linear time.
//! - **Exact Branch Diff & Metric Delta Summary:** `diff_branches` computes added/modified/
//!   deleted spans & evals, per-metric mean deltas (e.g. `accuracy: 0.81 -> 0.89 (+0.08)`),
//!   custom-table row deltas, and zero-copy shared segment counts.
//! - **Atomic 3-Way Merge with Conflict Detection:** `merge_branch` computes the exact
//!   Lowest Common Ancestor (LCA) causal sequence, detects true 3-way write-write and
//!   modify-delete conflicts before mutating any state, and resolves them atomically under
//!   `FailOnConflict`, `SourceWins`, or `TargetWins`.
//! - **GC-Safe Segment Pin Refcounting:** `pinned_segment_refcounts` and `is_segment_pinned`
//!   prevent the compactor/retention GC from deleting any immutable `.tseg`/`.ctseg` segment
//!   until the very last referencing branch is dropped.
//! - **Crash-Safe Atomic KMS-Encrypted Persistence:** saves to `<data_dir>/branches/catalog.json`
//!   using atomic temp-file + `sync_all` + rename + directory `sync_all`, encrypted under
//!   KMS `TAE3`/AEAD with AAD `b"trajectdb:branch_catalog:v1"` whenever a `KeyRing` with a
//!   master key is attached (fail-closed on missing key, wrong key, tamper, or plaintext downgrade).

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use crate::codec::base64::{hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, zeroize_bytes, KeyRing};
use crate::error::{DbError, Result};
use crate::model::eval::{EvalScore, ScoreSource};
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use crate::model::span::Span;

// =============================================================================
// Public Type Aliases & Constants
// =============================================================================

/// Canonical span record stored in branch copy-on-write overlays.
pub type SpanRecord = Span;

/// Canonical evaluation score record stored in branch copy-on-write overlays.
pub type EvalRecord = EvalScore;

/// Protected root branch name (cannot be dropped or overwritten via `create_branch`).
pub const MAIN_BRANCH: &str = "main";

/// Default tenant scope used when callers do not supply an explicit tenant.
pub const DEFAULT_TENANT_ID: &str = "default";

/// Maximum total active non-main branches allowed in a catalog (`4,096`).
pub const MAX_BRANCHES: usize = 4096;

/// Maximum active non-main branches allowed per tenant (`128`).
pub const MAX_BRANCHES_PER_TENANT: usize = 128;

/// Maximum nested branch lineage depth (`64`).
pub const MAX_BRANCH_NESTING_DEPTH: usize = 64;

/// Maximum branch description byte length (`4,096`).
pub const MAX_BRANCH_DESCRIPTION_LEN: usize = 4096;

/// Maximum overlay spans (live + tombstones) allowed per branch (`100,000`).
pub const MAX_OVERLAY_SPANS_PER_BRANCH: usize = 100_000;

/// Maximum overlay evaluation scores allowed per branch (`100,000`).
pub const MAX_OVERLAY_EVALS_PER_BRANCH: usize = 100_000;

/// Maximum total custom-table overlay rows allowed per branch (`100,000`).
pub const MAX_OVERLAY_TABLE_ROWS_PER_BRANCH: usize = 100_000;

/// Deterministic sentinel `branch_id` hex key for the protected `"main"` root branch.
pub const MAIN_BRANCH_ID_SENTINEL: &str = "00000000000000000000000000000000";

/// Maximum valid branch name length in ASCII bytes (`128`).
pub const MAX_BRANCH_NAME_LEN: usize = 128;

/// Maximum valid tenant identifier length in bytes (`256`).
pub const MAX_TENANT_ID_LEN: usize = 256;

/// AEAD Associated Authenticated Data bound into every KMS-encrypted `branches/catalog.json`.
pub const BRANCH_CATALOG_AAD: &[u8] = b"trajectdb:branch_catalog:v1";

/// On-disk catalog JSON schema version.
pub const BRANCH_CATALOG_VERSION: u32 = 2;

/// Maximum catalog file size read from or persisted to disk (`512 MiB`) to prevent hostile OOM or startup bricking.
pub const MAX_CATALOG_FILE_BYTES: u64 = 512 * 1024 * 1024;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// =============================================================================
// Validation & Key Helpers
// =============================================================================

/// Strictly validate a branch name:
/// - 1..=128 ASCII characters from `[a-zA-Z0-9._/-]`
/// - Rejects empty strings, `..` (anywhere), `.`, leading/trailing `/`, `//`,
///   whitespace, NUL bytes, control characters, and non-ASCII bytes.
pub fn validate_branch_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_BRANCH_NAME_LEN {
        return Err(DbError::InvalidArgument(format!(
            "invalid branch name '{}': must be 1..={MAX_BRANCH_NAME_LEN} ASCII [a-zA-Z0-9._/-] chars",
            name.escape_debug()
        )));
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(format!(
            "invalid branch name '{}': control characters are forbidden",
            name.escape_debug()
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid branch name '{}': only ASCII [a-zA-Z0-9._/-] allowed",
            name.escape_debug()
        )));
    }
    if name == "."
        || name.contains("..")
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid branch name '{}': path traversal ('..', '.', leading/trailing/double '/') is forbidden",
            name.escape_debug()
        )));
    }
    Ok(())
}

/// Strictly validate a tenant identifier: non-empty, `<= 256` bytes, no NUL or control chars.
pub fn validate_tenant_id(tenant_id: &str) -> Result<()> {
    if tenant_id.is_empty() || tenant_id.len() > MAX_TENANT_ID_LEN {
        return Err(DbError::InvalidArgument(format!(
            "invalid tenant_id '{}': must be 1..={MAX_TENANT_ID_LEN} bytes",
            tenant_id.escape_debug()
        )));
    }
    if tenant_id.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(format!(
            "invalid tenant_id '{}': control characters are forbidden",
            tenant_id.escape_debug()
        )));
    }
    Ok(())
}

/// Strictly validate a custom table identifier for branch table overlays.
pub fn validate_table_name(table: &str) -> Result<()> {
    if table.is_empty() || table.len() > MAX_BRANCH_NAME_LEN {
        return Err(DbError::InvalidArgument(format!(
            "invalid table name '{}': must be 1..={MAX_BRANCH_NAME_LEN} ASCII [a-zA-Z0-9._-] chars",
            table.escape_debug()
        )));
    }
    if table.contains("..")
        || !table
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid table name '{}': only ASCII [a-zA-Z0-9._-] without '..' allowed",
            table.escape_debug()
        )));
    }
    Ok(())
}

// Percent-escape the separator and the escape itself. Raw identifiers may
// contain both characters, so concatenating two unescaped strings is lossy.
fn span_key_part(value: &str) -> std::borrow::Cow<'_, str> {
    if value.contains([':', '%']) {
        std::borrow::Cow::Owned(value.replace('%', "%25").replace(':', "%3A"))
    } else {
        std::borrow::Cow::Borrowed(value)
    }
}

/// Stable key for a branch span, its tombstone, or a diff entry.
pub fn span_overlay_key(trace_id: &str, span_id: &str) -> String {
    format!("{}::{}", span_key_part(trace_id), span_key_part(span_id))
}

fn unescape_span_key_part(part: &str) -> String {
    if !part.contains('%') {
        return part.to_string();
    }
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            match &bytes[i + 1..i + 3] {
                b"3A" | b"3a" => {
                    out.push(b':');
                    i += 3;
                    continue;
                }
                b"25" => {
                    out.push(b'%');
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode a `span_overlay_key` back into `(trace_id, span_id)`.
pub fn decode_span_overlay_key(key: &str) -> Option<(String, String)> {
    let (tp, sp) = key.split_once("::")?;
    Some((unescape_span_key_part(tp), unescape_span_key_part(sp)))
}

pub fn span_overlay_key_for(span: &SpanRecord) -> String {
    span_overlay_key(&span.display_trace_id(), &span.display_span_id())
}

/// Version 1 tombstones contain only the span ID. Never let one delete
/// multiple traces. Resolve it against the available base on read or merge.
fn legacy_bindings<'a>(
    meta: &BranchMeta,
    spans: impl Iterator<Item = &'a SpanRecord>,
) -> Result<HashMap<String, String>> {
    let mut bindings = HashMap::new();
    if !meta.tombstone_span_ids.iter().any(|k| !k.contains("::")) {
        return Ok(bindings);
    }
    for span in spans {
        let id = span.display_span_id();
        let bare = span_key_part(&id);
        if meta.tombstone_span_ids.contains(bare.as_ref()) {
            let key = span_overlay_key_for(span);
            if bindings.insert(bare.into_owned(), key.clone()).is_some_and(|prev| prev != key) {
                return Err(DbError::InvalidArgument(format!(
                    "ambiguous span_id '{id}' in branch tombstone, specify a trace with delete_span_in_branch_for_trace"
                )));
            }
        }
    }
    Ok(bindings)
}

fn resolved_tombstones<'a>(
    meta: &BranchMeta,
    spans: impl Iterator<Item = &'a SpanRecord>,
) -> Result<HashSet<String>> {
    let bindings = legacy_bindings(meta, spans)?;
    Ok(meta.tombstone_span_ids.iter()
        .map(|key| bindings.get(key).unwrap_or(key).clone())
        .collect())
}

fn bind_merge_tombstones(meta: &mut BranchMeta, other: &BranchMeta) -> Result<()> {
    for (bare, key) in legacy_bindings(meta, other.overlay_spans.values())? {
        meta.tombstone_span_ids.remove(&bare);
        meta.tombstone_span_ids.insert(key.clone());
        if let Some(seq) = meta.span_write_seqs.remove(&bare) {
            meta.span_write_seqs.insert(key, seq);
        }
    }
    Ok(())
}

/// Build the canonical `(trace_id, eval_name)` key used in `BranchMeta::overlay_evals`.
#[inline]
pub fn eval_overlay_key(trace_id: &str, eval_name: &str) -> String {
    let mut out = String::with_capacity(trace_id.len() + 2 + eval_name.len());
    out.push_str(trace_id);
    out.push_str("::");
    out.push_str(eval_name);
    out
}

/// Build the canonical `(trace_id, eval_name)` overlay key for an `EvalRecord`.
#[inline]
pub fn eval_overlay_key_for(eval: &EvalRecord) -> String {
    eval_overlay_key(&eval.display_trace_id(), &eval.name)
}

fn generate_branch_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    if getrandom::getrandom(&mut id).is_ok() && id != [0u8; 16] {
        return id;
    }
    let fallback = TraceId::new_random().0;
    if fallback != [0u8; 16] {
        fallback
    } else {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }
}

#[inline]
fn branch_id_key(meta: &BranchMeta) -> String {
    if meta.name == MAIN_BRANCH || meta.branch_id == [0u8; 16] {
        MAIN_BRANCH_ID_SENTINEL.to_string()
    } else {
        hex_encode(&meta.branch_id)
    }
}

fn normalize_segment_ids(mut segs: Vec<u64>) -> Vec<u64> {
    if segs.len() <= 1 || segs.windows(2).all(|w| w[0] < w[1]) {
        return segs;
    }
    segs.sort_unstable();
    segs.dedup();
    segs
}

fn union_segment_ids(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut merged = Vec::with_capacity(a.len() + b.len());
    merged.extend_from_slice(a);
    merged.extend_from_slice(b);
    normalize_segment_ids(merged)
}

fn intersect_sorted_segments(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            CmpOrdering::Less => i += 1,
            CmpOrdering::Greater => j += 1,
            CmpOrdering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

// =============================================================================
// Semantic Equality & Lossless Catalog Serialization Helpers
// =============================================================================

fn f64_eq_exact(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits()
}

fn opt_f32_slice_eq(a: &Option<Vec<f32>>, b: &Option<Vec<f32>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(l, r)| l.to_bits() == r.to_bits())
        }
        _ => false,
    }
}

/// Exact field-by-field semantic equality for `SpanRecord` (used for diff & 3-way merge convergence).
pub fn spans_semantically_equal(a: &SpanRecord, b: &SpanRecord) -> bool {
    a.trace_id == b.trace_id
        && a.span_id == b.span_id
        && a.parent_span_id == b.parent_span_id
        && a.session_id == b.session_id
        && a.conversation_id == b.conversation_id
        && a.user_id == b.user_id
        && a.agent_name == b.agent_name
        && a.agent_version == b.agent_version
        && a.generation_id == b.generation_id
        && a.rollout_group_id == b.rollout_group_id
        && a.embodiment_id == b.embodiment_id
        && a.name == b.name
        && a.operation_name == b.operation_name
        && a.kind == b.kind
        && a.provider == b.provider
        && a.model == b.model
        && a.start_ns == b.start_ns
        && a.end_ns == b.end_ns
        && a.status == b.status
        && a.status_message == b.status_message
        && a.finish_reason == b.finish_reason
        && a.input_tokens == b.input_tokens
        && a.output_tokens == b.output_tokens
        && a.cache_read_tokens == b.cache_read_tokens
        && a.cache_write_tokens == b.cache_write_tokens
        && a.reasoning_tokens == b.reasoning_tokens
        && f64_eq_exact(a.cost_usd, b.cost_usd)
        && a.step_index == b.step_index
        && a.tool_name == b.tool_name
        && a.mcp_method == b.mcp_method
        && a.mcp_resource_uri == b.mcp_resource_uri
        && a.context_dag_head == b.context_dag_head
        && a.context_depth == b.context_depth
        && a.output_blob_ref == b.output_blob_ref
        && a.tool_args_ref == b.tool_args_ref
        && a.tool_result_ref == b.tool_result_ref
        && a.input_messages == b.input_messages
        && a.output_text == b.output_text
        && a.tool_args == b.tool_args
        && a.tool_result == b.tool_result
        && a.experiment_id == b.experiment_id
        && a.dataset_item_id == b.dataset_item_id
        && a.forked_from_trace == b.forked_from_trace
        && a.forked_from_step == b.forked_from_step
        && opt_f32_slice_eq(&a.embedding, &b.embedding)
        && a.tags == b.tags
        && a.attributes == b.attributes
        && a.events == b.events
}

fn eval_numeric_value(e: &EvalRecord) -> Option<f64> {
    e.value_num
        .filter(|v| v.is_finite())
        .or_else(|| e.value_bool.map(|b| if b { 1.0 } else { 0.0 }))
}

fn span_to_catalog_json(span: &SpanRecord, include_alert_override: bool) -> JsonValue {
    let mut obj = match span.to_json() {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    if let Some(h) = span.output_blob_ref {
        obj.insert("output_blob_ref".into(), JsonValue::String(h.to_hex()));
    }
    if let Some(h) = span.tool_args_ref {
        obj.insert("tool_args_ref".into(), JsonValue::String(h.to_hex()));
    }
    if let Some(h) = span.tool_result_ref {
        obj.insert("tool_result_ref".into(), JsonValue::String(h.to_hex()));
    }
    if include_alert_override {
        span.insert_rls_alert_tenant_override_json(&mut obj);
        if let Some(epoch_val) = span.attributes.get(crate::model::ids::ATTR_WRITE_EPOCH) {
            match obj.get_mut("attributes") {
                Some(JsonValue::Object(attrs)) => {
                    attrs.insert(crate::model::ids::ATTR_WRITE_EPOCH.into(), epoch_val.clone());
                }
                _ => {
                    let mut attrs = BTreeMap::new();
                    attrs.insert(crate::model::ids::ATTR_WRITE_EPOCH.into(), epoch_val.clone());
                    obj.insert("attributes".into(), JsonValue::Object(attrs));
                }
            }
        }
    }
    JsonValue::Object(obj)
}

fn parse_opt_hash256(v: &JsonValue, key: &str) -> Result<Option<Hash256>> {
    match v.get(key).and_then(|x| x.as_str()) {
        Some(hex) if !hex.is_empty() => Ok(Some(Hash256::from_hex(hex)?)),
        _ => Ok(None),
    }
}

fn span_from_catalog_json(v: &JsonValue) -> Result<SpanRecord> {
    let mut span = Span::from_internal_json(v)?;
    // Preserve legacy stored branch-catalog event timestamps that were serialized as wrapped
    // negative `i64` (`timestamp_ns as i64`) before lossless decimal-string encoding.
    if let Some(raw_events) = v.get("events").and_then(|x| x.as_array()) {
        let mut parsed_idx = 0usize;
        for raw_ev in raw_events {
            if raw_ev.get("name").and_then(|x| x.as_str()).is_none() {
                continue;
            }
            if let Some(ev) = span.events.get_mut(parsed_idx) {
                match raw_ev.get("timestamp_ns") {
                    Some(JsonValue::Int(i)) if *i < 0 => {
                        ev.timestamp_ns = *i as u64;
                    }
                    Some(JsonValue::String(s)) => {
                        if let Ok(u) = s.trim().parse::<u64>() {
                            ev.timestamp_ns = u;
                        }
                    }
                    _ => {}
                }
            }
            parsed_idx += 1;
        }
    }
    span.rls_alert_tenant_override = Span::parse_rls_alert_tenant_override_json(v);
    if let Some(epoch_val) = v
        .get("attributes")
        .and_then(|a| a.get(crate::model::ids::ATTR_WRITE_EPOCH))
        .cloned()
    {
        span.attributes
            .insert(crate::model::ids::ATTR_WRITE_EPOCH.into(), epoch_val);
    }
    span.context_dag_head = parse_opt_hash256(v, "context_dag_head")?;
    if let Some(depth) = v.get("context_depth").and_then(|x| x.as_u64()) {
        span.context_depth = depth as u32;
    }
    span.output_blob_ref = parse_opt_hash256(v, "output_blob_ref")?;
    span.tool_args_ref = parse_opt_hash256(v, "tool_args_ref")?;
    span.tool_result_ref = parse_opt_hash256(v, "tool_result_ref")?;
    Ok(span)
}

fn eval_to_catalog_json(eval: &EvalRecord) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("score_id".into(), JsonValue::String(eval.score_id.clone()));
    m.insert("trace_id".into(), JsonValue::String(eval.trace_id.to_hex()));
    if let Some(sid) = eval.span_id {
        m.insert("span_id".into(), JsonValue::String(sid.to_hex()));
    }
    m.insert("name".into(), JsonValue::String(eval.name.clone()));
    if let Some(v) = eval.value_num {
        m.insert("value_num".into(), JsonValue::Float(v));
    }
    if let Some(b) = eval.value_bool {
        m.insert("value_bool".into(), JsonValue::Bool(b));
    }
    if let Some(ref c) = eval.value_cat {
        m.insert("value_cat".into(), JsonValue::String(c.clone()));
    }
    m.insert("source".into(), JsonValue::String(eval.source.as_str().into()));
    m.insert(
        "evaluator_version".into(),
        JsonValue::String(eval.evaluator_version.clone()),
    );
    if !eval.rationale.is_empty() {
        m.insert("rationale".into(), JsonValue::String(eval.rationale.clone()));
    }
    if !eval.experiment_id.is_empty() {
        m.insert(
            "experiment_id".into(),
            JsonValue::String(eval.experiment_id.clone()),
        );
    }
    if !eval.dataset_item_id.is_empty() {
        m.insert(
            "dataset_item_id".into(),
            JsonValue::String(eval.dataset_item_id.clone()),
        );
    }
    m.insert("created_ns".into(), JsonValue::Int(eval.created_ns as i64));
    m.insert("version_ns".into(), JsonValue::Int(eval.version_ns as i64));
    JsonValue::Object(m)
}

fn eval_from_catalog_json(v: &JsonValue) -> Result<EvalRecord> {
    let score_id = v
        .get("score_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let trace_hex = v
        .get("trace_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| DbError::Corruption("catalog eval missing trace_id".into()))?;
    let trace_id = TraceId::from_hex(trace_hex)?;
    let span_id = match v.get("span_id").and_then(|x| x.as_str()) {
        Some(s) if !s.is_empty() => Some(SpanId::from_hex(s)?),
        _ => None,
    };
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .ok_or_else(|| DbError::Corruption("catalog eval missing name".into()))?
        .to_string();
    let value_num = v.get("value_num").and_then(|x| x.as_f64());
    let value_bool = v.get("value_bool").and_then(|x| x.as_bool());
    let value_cat = v
        .get("value_cat")
        .and_then(|x| x.as_str())
        .map(ToString::to_string);
    let source = v
        .get("source")
        .and_then(|x| x.as_str())
        .map(ScoreSource::from_str_loose)
        .unwrap_or(ScoreSource::Heuristic);
    let evaluator_version = v
        .get("evaluator_version")
        .and_then(|x| x.as_str())
        .unwrap_or("v1")
        .to_string();
    let rationale = v
        .get("rationale")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let experiment_id = v
        .get("experiment_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let dataset_item_id = v
        .get("dataset_item_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0);
    let version_ns = v
        .get("version_ns")
        .and_then(|x| x.as_u64())
        .unwrap_or(created_ns);

    Ok(EvalScore {
        score_id,
        trace_id,
        span_id,
        name,
        value_num,
        value_bool,
        value_cat,
        source,
        evaluator_version,
        rationale,
        experiment_id,
        dataset_item_id,
        created_ns,
        version_ns,
    })
}

fn decode_fixed_hex<const N: usize>(s: &str, label: &str) -> Result<[u8; N]> {
    let raw = hex_decode(s.trim())?;
    if raw.len() != N {
        return Err(DbError::Corruption(format!(
            "catalog {label} expected {N} bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

// =============================================================================
// Crash-Safe Atomic Filesystem Helpers (No-Symlink Hardened)
// =============================================================================

fn ensure_non_symlink_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dir)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked branch catalog directory '{}'",
            dir.display()
        )));
    }
    fs::create_dir_all(dir).map_err(DbError::Io)?;
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked branch catalog directory '{}'",
            dir.display()
        )));
    }
    Ok(())
}

fn atomic_write_file(path: &Path, bytes: &[u8], do_fsync: bool) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_non_symlink_dir(parent)?;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing to overwrite symlinked catalog file '{}'",
            path.display()
        )));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("catalog.json");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(DbError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(DbError::Io(e));
        }
    }
    let write_res = if do_fsync {
        f.write_all(bytes).and_then(|()| f.sync_all())
    } else {
        f.write_all(bytes)
    };
    if let Err(e) = write_res {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    if do_fsync {
        let _ = crate::storage::kernel_io::sync_dir(parent);
    }
    Ok(())
}

#[cfg(unix)]
fn unix_o_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0x8000
    }
    #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
    {
        0x20000
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

fn read_file_bounded_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_o_nofollow();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens a symlink itself rather than its target, so the
        // regular-file check below rejects it, as O_NOFOLLOW does on Unix.
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path).map_err(DbError::Io)?;
    let meta = file.metadata().map_err(DbError::Io)?;
    if !meta.is_file() {
        return Err(DbError::InvalidArgument(format!(
            "branch catalog path '{}' is not a regular file",
            path.display()
        )));
    }
    let len = meta.len();
    if len > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "branch catalog '{}' size {len} bytes exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let cap = len.min(max_bytes).min(16 * 1024 * 1024) as usize;
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(DbError::Io)?;
    if (buf.len() as u64) > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "branch catalog '{}' exceeded {max_bytes} byte read limit",
            path.display()
        )));
    }
    Ok(buf)
}

// =============================================================================
// Core Data Model Types
// =============================================================================

/// Persistence durability policy for a disk-backed `BranchCatalog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BranchPersistMode {
    /// Atomic temp-file + `sync_all()` + rename + parent dir `sync_all()` on every mutation.
    /// Strictest crash durability (default for `BranchCatalog::open`).
    #[default]
    AtomicFsync,
    /// Atomic temp-file + rename on every mutation (OS page cache); call `flush()` to fsync.
    AtomicBuffered,
    /// Keep mutations purely in memory until explicit `flush()` (sub-10µs CoW metadata ops).
    DeferredFlush,
}

/// Complete Copy-on-Write metadata & branch-local overlay delta for a single branch.
#[derive(Debug, Clone)]
pub struct BranchMeta {
    pub name: String,
    pub branch_id: [u8; 16],
    pub tenant_id: String,
    pub parent_branch: Option<String>,
    pub fork_seq: u64,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
    /// Immutable `.tseg`/`.ctseg` segment IDs pinned by zero-copy reference (0 bytes copied!).
    pub base_segment_ids: Vec<u64>,
    /// Merkle-DAG root hash pinned at branch creation time.
    pub merkle_root_pin: [u8; 32],
    /// Set of trace-scoped span keys written in this branch.
    pub overlay_span_ids: BTreeSet<String>,
    /// Branch-local span writes/overrides keyed by `span_overlay_key`.
    pub overlay_spans: BTreeMap<String, SpanRecord>,
    /// Branch-local span deletes (tombstones) keyed by `span_overlay_key`.
    pub tombstone_span_ids: BTreeSet<String>,
    /// Branch-local eval score writes/relabelings keyed by `(trace_id, eval_name)`.
    pub overlay_evals: BTreeMap<String, EvalRecord>,
    /// Branch-local custom-table overlay mutations keyed by table name.
    pub overlay_table_rows: BTreeMap<String, Vec<BTreeMap<String, JsonValue>>>,
    /// Human-readable branch/experiment description.
    pub description: String,

    // ---- Internal causal tracking for exact 3-way merge & nested lineage ----
    /// Internal monotonic catalog sequence at which this branch forked.
    pub internal_fork_seq: u64,
    /// Ancestor chain `[(ancestor_name, divergence_internal_seq), ...]` from `"main"` downward.
    pub lineage: Vec<(String, u64)>,
    /// Per-trace-and-span internal write sequence (for both writes and tombstones).
    pub span_write_seqs: BTreeMap<String, u64>,
    /// Per-eval-key internal catalog write sequence.
    pub eval_write_seqs: BTreeMap<String, u64>,
    /// Per-table-row internal catalog write sequences (parallel to `overlay_table_rows[table]`).
    pub table_row_seqs: BTreeMap<String, Vec<u64>>,
    /// Most recent successful merge internal sequence into each target branch.
    pub merged_into_seqs: BTreeMap<String, u64>,
    /// A catalog sequence uniquely identifies a write or a merge. A span,
    /// tombstone, eval or appended row points here through its write sequence.
    /// Local writes have no entry, including edits replacing imported data.
    pub merge_sources: BTreeMap<u64, String>,
}

impl BranchMeta {
    fn new_main(tenant_id: &str) -> Self {
        let now = now_unix_nanos() as i64;
        Self {
            name: MAIN_BRANCH.to_string(),
            branch_id: [0u8; 16],
            tenant_id: tenant_id.to_string(),
            parent_branch: None,
            fork_seq: 0,
            created_at_ns: now,
            updated_at_ns: now,
            base_segment_ids: Vec::new(),
            merkle_root_pin: [0u8; 32],
            overlay_span_ids: BTreeSet::new(),
            overlay_spans: BTreeMap::new(),
            tombstone_span_ids: BTreeSet::new(),
            overlay_evals: BTreeMap::new(),
            overlay_table_rows: BTreeMap::new(),
            description: "protected root branch".to_string(),
            internal_fork_seq: 0,
            lineage: Vec::new(),
            span_write_seqs: BTreeMap::new(),
            eval_write_seqs: BTreeMap::new(),
            table_row_seqs: BTreeMap::new(),
            merged_into_seqs: BTreeMap::new(),
            merge_sources: BTreeMap::new(),
        }
    }

    /// Bytes of immutable `.tseg`/`.ctseg` segment data copied during branch creation (always `0`).
    #[inline]
    pub fn segment_bytes_copied(&self) -> u64 {
        0
    }

    /// Produce a lightweight summary suitable for `SHOW BRANCHES` / list APIs.
    pub fn summary(&self) -> BranchSummary {
        let overlay_table_row_count = self.overlay_table_rows.values().map(Vec::len).sum();
        BranchSummary {
            name: self.name.clone(),
            branch_id: self.branch_id,
            tenant_id: self.tenant_id.clone(),
            parent_branch: self.parent_branch.clone(),
            fork_seq: self.fork_seq,
            created_at_ns: self.created_at_ns,
            updated_at_ns: self.updated_at_ns,
            pinned_segment_count: self.base_segment_ids.len(),
            merkle_root_pin: self.merkle_root_pin,
            overlay_span_count: self.overlay_spans.len(),
            tombstone_span_count: self.tombstone_span_ids.len(),
            overlay_eval_count: self.overlay_evals.len(),
            overlay_table_count: self.overlay_table_rows.len(),
            overlay_table_row_count,
            description: self.description.clone(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    /// On-disk branch catalog serialization (never returned to public HTTP/SQL clients).
    /// Keeps public `Span::to_json` bytes for persisted attributes/LWW keys and attaches only the
    /// optional internal alert-tenant override for empty-column policies.
    fn to_catalog_json(&self) -> JsonValue {
        self.to_json_inner(true)
    }

    fn to_json_inner(&self, include_alert_override: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "branch_id".into(),
            JsonValue::String(hex_encode(&self.branch_id)),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        if let Some(ref p) = self.parent_branch {
            m.insert("parent_branch".into(), JsonValue::String(p.clone()));
        }
        m.insert("fork_seq".into(), JsonValue::Int(self.fork_seq as i64));
        m.insert("created_at_ns".into(), JsonValue::Int(self.created_at_ns));
        m.insert("updated_at_ns".into(), JsonValue::Int(self.updated_at_ns));
        m.insert(
            "base_segment_ids".into(),
            JsonValue::Array(
                self.base_segment_ids
                    .iter()
                    .map(|&id| JsonValue::Int(id as i64))
                    .collect(),
            ),
        );
        m.insert(
            "merkle_root_pin".into(),
            JsonValue::String(hex_encode(&self.merkle_root_pin)),
        );
        m.insert("span_key_version".into(), JsonValue::Int(2));
        if !self.overlay_span_ids.is_empty() {
            m.insert(
                "overlay_span_ids".into(),
                JsonValue::Array(
                    self.overlay_span_ids
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if !self.overlay_spans.is_empty() {
            let mut sm = BTreeMap::new();
            for (k, sp) in &self.overlay_spans {
                sm.insert(k.clone(), span_to_catalog_json(sp, include_alert_override));
            }
            m.insert("overlay_spans".into(), JsonValue::Object(sm));
        }
        if !self.tombstone_span_ids.is_empty() {
            m.insert(
                "tombstone_span_ids".into(),
                JsonValue::Array(
                    self.tombstone_span_ids
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
        }
        if !self.overlay_evals.is_empty() {
            let mut em = BTreeMap::new();
            for (k, ev) in &self.overlay_evals {
                em.insert(k.clone(), eval_to_catalog_json(ev));
            }
            m.insert("overlay_evals".into(), JsonValue::Object(em));
        }
        if !self.overlay_table_rows.is_empty() {
            let mut tm = BTreeMap::new();
            for (tname, rows) in &self.overlay_table_rows {
                tm.insert(
                    tname.clone(),
                    JsonValue::Array(rows.iter().cloned().map(JsonValue::Object).collect()),
                );
            }
            m.insert("overlay_table_rows".into(), JsonValue::Object(tm));
        }
        if !self.description.is_empty() {
            m.insert(
                "description".into(),
                JsonValue::String(self.description.clone()),
            );
        }
        m.insert(
            "internal_fork_seq".into(),
            JsonValue::Int(self.internal_fork_seq as i64),
        );
        if !self.lineage.is_empty() {
            m.insert(
                "lineage".into(),
                JsonValue::Array(
                    self.lineage
                        .iter()
                        .map(|(bn, seq)| {
                            JsonValue::Array(vec![
                                JsonValue::String(bn.clone()),
                                JsonValue::Int(*seq as i64),
                            ])
                        })
                        .collect(),
                ),
            );
        }
        if !self.span_write_seqs.is_empty() {
            let mut sw = BTreeMap::new();
            for (k, &seq) in &self.span_write_seqs {
                sw.insert(k.clone(), JsonValue::Int(seq as i64));
            }
            m.insert("span_write_seqs".into(), JsonValue::Object(sw));
        }
        if !self.eval_write_seqs.is_empty() {
            let mut ew = BTreeMap::new();
            for (k, &seq) in &self.eval_write_seqs {
                ew.insert(k.clone(), JsonValue::Int(seq as i64));
            }
            m.insert("eval_write_seqs".into(), JsonValue::Object(ew));
        }
        if !self.table_row_seqs.is_empty() {
            let mut tr = BTreeMap::new();
            for (tname, seqs) in &self.table_row_seqs {
                tr.insert(
                    tname.clone(),
                    JsonValue::Array(seqs.iter().map(|&s| JsonValue::Int(s as i64)).collect()),
                );
            }
            m.insert("table_row_seqs".into(), JsonValue::Object(tr));
        }
        if !self.merge_sources.is_empty() {
            let sources = self.merge_sources.iter()
                .map(|(seq, id)| (seq.to_string(), JsonValue::String(id.clone())))
                .collect();
            m.insert("merge_sources".into(), JsonValue::Object(sources));
        }
        if !self.merged_into_seqs.is_empty() {
            let mut mi = BTreeMap::new();
            for (k, &seq) in &self.merged_into_seqs {
                mi.insert(k.clone(), JsonValue::Int(seq as i64));
            }
            m.insert("merged_into_seqs".into(), JsonValue::Object(mi));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("branch catalog entry missing name".into()))?
            .to_string();
        validate_branch_name(&name)?;
        let tenant_id = v
            .get("tenant_id")
            .and_then(|x| x.as_str())
            .unwrap_or(DEFAULT_TENANT_ID)
            .to_string();
        validate_tenant_id(&tenant_id)?;
        let branch_id = match v.get("branch_id").and_then(|x| x.as_str()) {
            Some(hex) if !hex.is_empty() => decode_fixed_hex::<16>(hex, "branch_id")?,
            _ => [0u8; 16],
        };
        let parent_branch = v
            .get("parent_branch")
            .and_then(|x| x.as_str())
            .map(ToString::to_string);
        let fork_seq = v.get("fork_seq").and_then(|x| x.as_u64()).unwrap_or(0);
        let created_at_ns = v.get("created_at_ns").and_then(|x| x.as_i64()).unwrap_or(0);
        let updated_at_ns = v
            .get("updated_at_ns")
            .and_then(|x| x.as_i64())
            .unwrap_or(created_at_ns);
        let base_segment_ids = normalize_segment_ids(
            v.get("base_segment_ids")
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default(),
        );
        let merkle_root_pin = match v.get("merkle_root_pin").and_then(|x| x.as_str()) {
            Some(hex) if !hex.is_empty() => decode_fixed_hex::<32>(hex, "merkle_root_pin")?,
            _ => [0u8; 32],
        };
        // Upgrade old live keys from the stored record, including its raw IDs.
        // Bare tombstones have no record and remain unresolved until the base
        // is supplied. Keep their causal sequences under the same migrated key.
        let scoped = v.get("span_key_version").and_then(JsonValue::as_u64) == Some(2);
        let mut overlay_spans = BTreeMap::new();
        let mut migrated = HashMap::new();
        if let Some(obj) = v.get("overlay_spans").and_then(JsonValue::as_object) {
            for (old, sv) in obj {
                let span = span_from_catalog_json(sv)?;
                let key = span_overlay_key_for(&span);
                if scoped && *old != key {
                    return Err(DbError::Corruption("branch span key does not match record".into()));
                }
                if !scoped {
                    migrated.insert(old.clone(), key.clone());
                }
                overlay_spans.insert(key, span);
            }
        }
        let overlay_span_ids = overlay_spans.keys().cloned().collect();
        let migrate_key = |old: &str| {
            if scoped {
                old.to_string()
            } else {
                migrated.get(old).cloned().unwrap_or_else(|| span_key_part(old).into_owned())
            }
        };
        let tombstone_span_ids = v.get("tombstone_span_ids").and_then(JsonValue::as_array)
            .into_iter().flatten().filter_map(JsonValue::as_str).map(migrate_key).collect();

        let mut overlay_evals = BTreeMap::new();
        if let Some(obj) = v.get("overlay_evals").and_then(|x| x.as_object()) {
            for (k, ev) in obj {
                overlay_evals.insert(k.clone(), eval_from_catalog_json(ev)?);
            }
        }
        let mut overlay_table_rows: BTreeMap<String, Vec<BTreeMap<String, JsonValue>>> =
            BTreeMap::new();
        if let Some(obj) = v.get("overlay_table_rows").and_then(|x| x.as_object()) {
            for (tname, arr_v) in obj {
                validate_table_name(tname)?;
                let rows = arr_v
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|r| r.as_object().cloned())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                overlay_table_rows.insert(tname.clone(), rows);
            }
        }
        let description = v
            .get("description")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let internal_fork_seq = v
            .get("internal_fork_seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let mut lineage = Vec::new();
        if let Some(arr) = v.get("lineage").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(pair) = item.as_array()
                    && pair.len() == 2
                    && let (Some(bn), Some(seq)) = (pair[0].as_str(), pair[1].as_u64())
                {
                    lineage.push((bn.to_string(), seq));
                }
            }
        }
        let mut span_write_seqs = BTreeMap::new();
        if let Some(obj) = v.get("span_write_seqs").and_then(|x| x.as_object()) {
            for (k, sv) in obj {
                if let Some(seq) = sv.as_u64() {
                    span_write_seqs.insert(migrate_key(k), seq);
                }
            }
        }
        let mut eval_write_seqs = BTreeMap::new();
        if let Some(obj) = v.get("eval_write_seqs").and_then(|x| x.as_object()) {
            for (k, sv) in obj {
                if let Some(seq) = sv.as_u64() {
                    eval_write_seqs.insert(k.clone(), seq);
                }
            }
        }
        let mut table_row_seqs = BTreeMap::new();
        if let Some(obj) = v.get("table_row_seqs").and_then(|x| x.as_object()) {
            for (k, av) in obj {
                if let Some(arr) = av.as_array() {
                    table_row_seqs
                        .insert(k.clone(), arr.iter().filter_map(|x| x.as_u64()).collect());
                }
            }
        }
        let mut merge_sources = BTreeMap::new();
        if let Some(sources) = v.get("merge_sources") {
            let entries = sources.as_object().ok_or_else(|| {
                DbError::Corruption("branch merge_sources must be an object".into())
            })?;
            for (k, value) in entries {
                let seq = k.parse::<u64>().map_err(|_| {
                    DbError::Corruption("invalid branch merge sequence".into())
                })?;
                let id = value.as_str().ok_or_else(|| {
                    DbError::Corruption("invalid branch merge source".into())
                })?;
                merge_sources.insert(seq, id.to_string());
            }
        }
        let mut merged_into_seqs = BTreeMap::new();
        if let Some(obj) = v.get("merged_into_seqs").and_then(|x| x.as_object()) {
            for (k, sv) in obj {
                if let Some(seq) = sv.as_u64() {
                    merged_into_seqs.insert(k.clone(), seq);
                }
            }
        }

        Ok(Self {
            name,
            branch_id,
            tenant_id,
            parent_branch,
            fork_seq,
            created_at_ns,
            updated_at_ns,
            base_segment_ids,
            merkle_root_pin,
            overlay_span_ids,
            overlay_spans,
            tombstone_span_ids,
            overlay_evals,
            overlay_table_rows,
            description,
            internal_fork_seq,
            lineage,
            span_write_seqs,
            eval_write_seqs,
            table_row_seqs,
            merged_into_seqs,
            merge_sources,
        })
    }
}

/// Lightweight summary returned by `BranchCatalog::list_branches`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchSummary {
    pub name: String,
    pub branch_id: [u8; 16],
    pub tenant_id: String,
    pub parent_branch: Option<String>,
    pub fork_seq: u64,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
    pub pinned_segment_count: usize,
    pub merkle_root_pin: [u8; 32],
    pub overlay_span_count: usize,
    pub tombstone_span_count: usize,
    pub overlay_eval_count: usize,
    pub overlay_table_count: usize,
    pub overlay_table_row_count: usize,
    pub description: String,
}

impl BranchSummary {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "branch_id".into(),
            JsonValue::String(hex_encode(&self.branch_id)),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        if let Some(ref p) = self.parent_branch {
            m.insert("parent_branch".into(), JsonValue::String(p.clone()));
        }
        m.insert("fork_seq".into(), JsonValue::Int(self.fork_seq as i64));
        m.insert("created_at_ns".into(), JsonValue::Int(self.created_at_ns));
        m.insert("updated_at_ns".into(), JsonValue::Int(self.updated_at_ns));
        m.insert(
            "pinned_segment_count".into(),
            JsonValue::Int(self.pinned_segment_count as i64),
        );
        m.insert(
            "merkle_root_pin".into(),
            JsonValue::String(hex_encode(&self.merkle_root_pin)),
        );
        m.insert(
            "overlay_span_count".into(),
            JsonValue::Int(self.overlay_span_count as i64),
        );
        m.insert(
            "tombstone_span_count".into(),
            JsonValue::Int(self.tombstone_span_count as i64),
        );
        m.insert(
            "overlay_eval_count".into(),
            JsonValue::Int(self.overlay_eval_count as i64),
        );
        m.insert(
            "overlay_table_count".into(),
            JsonValue::Int(self.overlay_table_count as i64),
        );
        m.insert(
            "overlay_table_row_count".into(),
            JsonValue::Int(self.overlay_table_row_count as i64),
        );
        m.insert(
            "description".into(),
            JsonValue::String(self.description.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Statistics produced by `resolve_branch_view`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BranchResolveStats {
    pub base_spans_scanned: usize,
    pub overlay_spans_applied: usize,
    pub tombstones_applied: usize,
    pub base_evals_scanned: usize,
    pub overlay_evals_applied: usize,
}

/// Resolved point-in-time read view of a branch (`base` + branch overlay - tombstones).
#[derive(Debug, Clone)]
pub struct BranchResolvedView {
    pub branch_name: String,
    pub tenant_id: String,
    pub fork_seq: u64,
    pub pinned_segment_ids: Vec<u64>,
    pub spans: Vec<SpanRecord>,
    pub evals: Vec<EvalRecord>,
    pub overlay_table_rows: BTreeMap<String, Vec<BTreeMap<String, JsonValue>>>,
    pub stats: BranchResolveStats,
}

/// Span-level modification entry in `BranchDiff`.
#[derive(Debug, Clone)]
pub struct SpanDiffEntry {
    /// Trace-scoped identifier as returned by `span_overlay_key`.
    pub span_id: String,
    pub base_span: SpanRecord,
    pub target_span: SpanRecord,
}

/// Eval-level modification entry in `BranchDiff`.
#[derive(Debug, Clone)]
pub struct EvalDiffEntry {
    pub key: String,
    pub trace_id: String,
    pub eval_name: String,
    pub base_eval: EvalRecord,
    pub target_eval: EvalRecord,
    pub numeric_delta: Option<f64>,
}

/// Per-metric mean and delta summary across `base_branch` vs `target_branch`
/// (e.g., `accuracy: 0.81 -> 0.89 (+0.08)`).
#[derive(Debug, Clone, PartialEq)]
pub struct EvalMetricDelta {
    pub metric_name: String,
    pub base_count: usize,
    pub target_count: usize,
    pub base_mean: Option<f64>,
    pub target_mean: Option<f64>,
    pub mean_delta: f64,
    pub added_count: usize,
    pub modified_count: usize,
    pub deleted_count: usize,
}

impl EvalMetricDelta {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "metric_name".into(),
            JsonValue::String(self.metric_name.clone()),
        );
        m.insert("base_count".into(), JsonValue::Int(self.base_count as i64));
        m.insert(
            "target_count".into(),
            JsonValue::Int(self.target_count as i64),
        );
        if let Some(bm) = self.base_mean {
            m.insert("base_mean".into(), JsonValue::Float(bm));
        }
        if let Some(tm) = self.target_mean {
            m.insert("target_mean".into(), JsonValue::Float(tm));
        }
        m.insert("mean_delta".into(), JsonValue::Float(self.mean_delta));
        m.insert(
            "added_count".into(),
            JsonValue::Int(self.added_count as i64),
        );
        m.insert(
            "modified_count".into(),
            JsonValue::Int(self.modified_count as i64),
        );
        m.insert(
            "deleted_count".into(),
            JsonValue::Int(self.deleted_count as i64),
        );
        JsonValue::Object(m)
    }
}

/// Custom-table overlay delta between two branches.
#[derive(Debug, Clone, PartialEq)]
pub struct TableOverlayDelta {
    pub table_name: String,
    pub base_row_count: usize,
    pub target_row_count: usize,
    pub added_rows: Vec<BTreeMap<String, JsonValue>>,
    pub removed_rows: Vec<BTreeMap<String, JsonValue>>,
}

impl TableOverlayDelta {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "table_name".into(),
            JsonValue::String(self.table_name.clone()),
        );
        m.insert(
            "base_row_count".into(),
            JsonValue::Int(self.base_row_count as i64),
        );
        m.insert(
            "target_row_count".into(),
            JsonValue::Int(self.target_row_count as i64),
        );
        m.insert(
            "added_rows".into(),
            JsonValue::Int(self.added_rows.len() as i64),
        );
        m.insert(
            "removed_rows".into(),
            JsonValue::Int(self.removed_rows.len() as i64),
        );
        JsonValue::Object(m)
    }
}

/// Complete structural and statistical diff between `base_branch` and `target_branch`.
#[derive(Debug, Clone)]
pub struct BranchDiff {
    pub base_branch: String,
    pub target_branch: String,
    pub tenant_id: String,
    pub added_spans: Vec<SpanRecord>,
    pub modified_spans: Vec<SpanDiffEntry>,
    /// Trace-scoped keys, or unresolved legacy tombstones when no base is available.
    pub deleted_spans: Vec<String>,
    pub added_evals: Vec<EvalRecord>,
    pub modified_evals: Vec<EvalDiffEntry>,
    pub deleted_evals: Vec<String>,
    pub eval_metric_deltas: BTreeMap<String, EvalMetricDelta>,
    pub overlay_table_deltas: BTreeMap<String, TableOverlayDelta>,
    pub zero_copy_shared_segments: usize,
    pub shared_segment_ids: Vec<u64>,
}

impl BranchDiff {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "base_branch".into(),
            JsonValue::String(self.base_branch.clone()),
        );
        m.insert(
            "target_branch".into(),
            JsonValue::String(self.target_branch.clone()),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "added_spans".into(),
            JsonValue::Int(self.added_spans.len() as i64),
        );
        m.insert(
            "modified_spans".into(),
            JsonValue::Int(self.modified_spans.len() as i64),
        );
        m.insert(
            "deleted_spans".into(),
            JsonValue::Int(self.deleted_spans.len() as i64),
        );
        m.insert(
            "added_evals".into(),
            JsonValue::Int(self.added_evals.len() as i64),
        );
        m.insert(
            "modified_evals".into(),
            JsonValue::Int(self.modified_evals.len() as i64),
        );
        m.insert(
            "deleted_evals".into(),
            JsonValue::Int(self.deleted_evals.len() as i64),
        );
        let mut metrics = BTreeMap::new();
        for (k, v) in &self.eval_metric_deltas {
            metrics.insert(k.clone(), v.to_json());
        }
        m.insert("eval_metric_deltas".into(), JsonValue::Object(metrics));
        let mut tables = BTreeMap::new();
        for (k, v) in &self.overlay_table_deltas {
            tables.insert(k.clone(), v.to_json());
        }
        m.insert("overlay_table_deltas".into(), JsonValue::Object(tables));
        m.insert(
            "zero_copy_shared_segments".into(),
            JsonValue::Int(self.zero_copy_shared_segments as i64),
        );
        JsonValue::Object(m)
    }
}

/// 3-way conflict resolution policy for `BranchCatalog::merge_branch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MergeConflictPolicy {
    /// Reject the entire merge atomically if any 3-way conflict exists (zero partial mutations).
    FailOnConflict,
    /// Resolve every 3-way conflict by taking the source branch's value/tombstone.
    SourceWins,
    /// Resolve every 3-way conflict by preserving the target branch's value/tombstone.
    TargetWins,
}

impl MergeConflictPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FailOnConflict => "FAIL_ON_CONFLICT",
            Self::SourceWins => "SOURCE_WINS",
            Self::TargetWins => "TARGET_WINS",
        }
    }
}

/// Classification of a 3-way merge conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConflictKind {
    SpanWriteWrite,
    SpanModifyDelete,
    SpanDeleteModify,
    EvalWriteWrite,
}

impl ConflictKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SpanWriteWrite => "SPAN_WRITE_WRITE",
            Self::SpanModifyDelete => "SPAN_MODIFY_DELETE",
            Self::SpanDeleteModify => "SPAN_DELETE_MODIFY",
            Self::EvalWriteWrite => "EVAL_WRITE_WRITE",
        }
    }
}

/// Detailed record of a detected 3-way conflict during `merge_branch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    pub kind: ConflictKind,
    pub key: String,
    pub resolution: String,
}

/// Atomic merge result including the newly applied deltas for live main materialization.
#[derive(Debug, Clone)]
pub struct BranchMergeApplied {
    pub report: MergeReport,
    pub upserted_spans: Vec<SpanRecord>,
    pub tombstoned_span_keys: Vec<String>,
    pub upserted_evals: Vec<EvalRecord>,
    pub appended_table_rows: BTreeMap<String, Vec<BTreeMap<String, JsonValue>>>,
}

/// Summary report returned after an atomic `merge_branch` commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeReport {
    pub source_branch: String,
    pub target_branch: String,
    pub tenant_id: String,
    pub policy: MergeConflictPolicy,
    pub merge_seq: u64,
    pub spans_merged: usize,
    pub tombstones_merged: usize,
    pub evals_merged: usize,
    pub table_rows_merged: usize,
    pub conflicts_detected: usize,
    pub conflicts_resolved: usize,
    pub conflicts: Vec<MergeConflict>,
}

impl MergeReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "source_branch".into(),
            JsonValue::String(self.source_branch.clone()),
        );
        m.insert(
            "target_branch".into(),
            JsonValue::String(self.target_branch.clone()),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "policy".into(),
            JsonValue::String(self.policy.as_str().into()),
        );
        m.insert("merge_seq".into(), JsonValue::Int(self.merge_seq as i64));
        m.insert(
            "spans_merged".into(),
            JsonValue::Int(self.spans_merged as i64),
        );
        m.insert(
            "tombstones_merged".into(),
            JsonValue::Int(self.tombstones_merged as i64),
        );
        m.insert(
            "evals_merged".into(),
            JsonValue::Int(self.evals_merged as i64),
        );
        m.insert(
            "table_rows_merged".into(),
            JsonValue::Int(self.table_rows_merged as i64),
        );
        m.insert(
            "conflicts_detected".into(),
            JsonValue::Int(self.conflicts_detected as i64),
        );
        m.insert(
            "conflicts_resolved".into(),
            JsonValue::Int(self.conflicts_resolved as i64),
        );
        JsonValue::Object(m)
    }
}

/// Summary report returned after `drop_branch`, including GC-safe unpinned segment IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropBranchReport {
    pub dropped_branch: String,
    pub tenant_id: String,
    pub branch_id: [u8; 16],
    /// All immutable segment IDs that were referenced by the dropped branch.
    pub released_segment_ids: Vec<u64>,
    /// Immutable segment IDs whose global reference count dropped to `0` and are now safe for GC!
    pub unpinned_segment_ids: Vec<u64>,
    pub remaining_branch_count: usize,
}

impl DropBranchReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "dropped_branch".into(),
            JsonValue::String(self.dropped_branch.clone()),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "branch_id".into(),
            JsonValue::String(hex_encode(&self.branch_id)),
        );
        m.insert(
            "released_segment_ids".into(),
            JsonValue::Array(
                self.released_segment_ids
                    .iter()
                    .map(|&s| JsonValue::Int(s as i64))
                    .collect(),
            ),
        );
        m.insert(
            "unpinned_segment_ids".into(),
            JsonValue::Array(
                self.unpinned_segment_ids
                    .iter()
                    .map(|&s| JsonValue::Int(s as i64))
                    .collect(),
            ),
        );
        m.insert(
            "remaining_branch_count".into(),
            JsonValue::Int(self.remaining_branch_count as i64),
        );
        JsonValue::Object(m)
    }
}

// =============================================================================
// Internal State & Merge / Diff Engines
// =============================================================================

struct BranchCatalogInner {
    catalog_seq: u64,
    /// Active non-main branches keyed by `(tenant_id, branch_name)`.
    branches: BTreeMap<(String, String), BranchMeta>,
    /// Per-tenant overlay state for the implicit protected root branch `"main"`.
    main_overlays: BTreeMap<String, BranchMeta>,
    /// Global immutable `.tseg`/`.ctseg` pin refcounts across all active branches of all tenants.
    segment_refcounts: HashMap<u64, usize>,
    /// Optional KMS `KeyRing` for Whole-DB TDE (`TAE3`/AEAD) encryption of `branches/catalog.json`.
    key_ring: Option<KeyRing>,
    /// Sticky fail-closed flag set once KMS TDE encryption is enabled or an encrypted catalog is loaded.
    require_encryption: bool,
    persist_mode: BranchPersistMode,
    max_catalog_file_bytes: u64,
    dirty: bool,
}

impl BranchCatalogInner {
    fn next_seq(&mut self) -> u64 {
        self.catalog_seq = self.catalog_seq.saturating_add(1);
        self.catalog_seq
    }

    fn rebuild_refcounts(&mut self) {
        self.segment_refcounts.clear();
        for meta in self.branches.values() {
            for &seg_id in &meta.base_segment_ids {
                *self.segment_refcounts.entry(seg_id).or_insert(0) += 1;
            }
        }
    }

    fn pin_segments(&mut self, seg_ids: &[u64]) {
        self.segment_refcounts.reserve(seg_ids.len());
        for &seg_id in seg_ids {
            *self.segment_refcounts.entry(seg_id).or_insert(0) += 1;
        }
    }

    fn unpin_segments(&mut self, seg_ids: &[u64]) -> Vec<u64> {
        let mut unpinned = Vec::new();
        for &seg_id in seg_ids {
            if let Some(cnt) = self.segment_refcounts.get_mut(&seg_id) {
                if *cnt <= 1 {
                    self.segment_refcounts.remove(&seg_id);
                    unpinned.push(seg_id);
                } else {
                    *cnt -= 1;
                }
            }
        }
        unpinned.sort_unstable();
        unpinned
    }

    /// Borrow a branch strictly within `tenant_id` (returns `None` for missing non-main branches).
    fn get_branch_ref(&self, branch: &str, tenant_id: &str) -> Result<Option<&BranchMeta>> {
        if branch == MAIN_BRANCH {
            return Ok(self.main_overlays.get(tenant_id));
        }
        let meta = self
            .branches
            .get(&(tenant_id.to_string(), branch.to_string()))
            .ok_or_else(|| {
                DbError::NotFound(format!(
                    "branch '{branch}' not found for tenant '{tenant_id}'"
                ))
            })?;
        Ok(Some(meta))
    }

    /// Borrow a mutable branch strictly within `tenant_id` (lazily materializes `"main"` overlay).
    fn get_branch_mut(&mut self, branch: &str, tenant_id: &str) -> Result<&mut BranchMeta> {
        if branch == MAIN_BRANCH {
            return Ok(self
                .main_overlays
                .entry(tenant_id.to_string())
                .or_insert_with(|| BranchMeta::new_main(tenant_id)));
        }
        self.branches
            .get_mut(&(tenant_id.to_string(), branch.to_string()))
            .ok_or_else(|| {
                DbError::NotFound(format!(
                    "branch '{branch}' not found for tenant '{tenant_id}'"
                ))
            })
    }

    fn serialize_catalog_json(&self) -> Vec<u8> {
        let mut root = BTreeMap::new();
        root.insert(
            "version".into(),
            JsonValue::Int(BRANCH_CATALOG_VERSION as i64),
        );
        root.insert("catalog_seq".into(), JsonValue::Int(self.catalog_seq as i64));
        root.insert(
            "branches".into(),
            JsonValue::Array(
                self.branches
                    .values()
                    .map(BranchMeta::to_catalog_json)
                    .collect(),
            ),
        );
        if !self.main_overlays.is_empty() {
            root.insert(
                "main_overlays".into(),
                JsonValue::Array(
                    self.main_overlays
                        .values()
                        .map(BranchMeta::to_catalog_json)
                        .collect(),
                ),
            );
        }
        JsonValue::Object(root).to_canonical_string().into_bytes()
    }
}

/// Compute the fork point independently of any later directional merges.
///
/// Works across arbitrary nested branch hierarchies, sibling/cousin branches, bidirectional merges
/// (`main -> exp -> main`), dropped intermediate parents, and drop-and-recreate of branch names
/// (keyed by unique `branch_id_hex`, never by reusable branch names!).
fn fork_lca_seq(source: &BranchMeta, target: &BranchMeta) -> u64 {
    let mut src_path: Vec<(&str, u64)> = Vec::with_capacity(source.lineage.len() + 1);
    for (bn, seq) in &source.lineage {
        src_path.push((bn.as_str(), *seq));
    }
    src_path.push((source.name.as_str(), u64::MAX));

    let mut dst_path: Vec<(&str, u64)> = Vec::with_capacity(target.lineage.len() + 1);
    for (bn, seq) in &target.lineage {
        dst_path.push((bn.as_str(), *seq));
    }
    dst_path.push((target.name.as_str(), u64::MAX));

    let mut lca = 0u64;
    let limit = src_path.len().min(dst_path.len());
    for i in 0..limit {
        if src_path[i].0 != dst_path[i].0 {
            break;
        }
        if src_path[i].1 != dst_path[i].1 {
            lca = src_path[i].1.min(dst_path[i].1);
            break;
        }
    }

    lca
}

#[derive(Default)]
struct MetricAccum {
    base_sum: f64,
    base_num_count: usize,
    base_count: usize,
    target_sum: f64,
    target_num_count: usize,
    target_count: usize,
    added_count: usize,
    modified_count: usize,
    deleted_count: usize,
}

fn diff_span_maps(
    base_spans: &BTreeMap<String, SpanRecord>,
    base_tombstones: &HashSet<String>,
    target_spans: &BTreeMap<String, SpanRecord>,
    target_tombstones: &HashSet<String>,
) -> (Vec<SpanRecord>, Vec<SpanDiffEntry>, Vec<String>) {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    // Two-pointer sorted merge over `base_spans` and `target_spans` in O(|base| + |target|).
    let mut bi = base_spans.iter().peekable();
    let mut ti = target_spans.iter().peekable();
    while let (Some(&(bk, bv)), Some(&(tk, tv))) = (bi.peek(), ti.peek()) {
        match bk.cmp(tk) {
            CmpOrdering::Less => {
                deleted.push(bk.clone());
                bi.next();
            }
            CmpOrdering::Greater => {
                added.push(tv.clone());
                ti.next();
            }
            CmpOrdering::Equal => {
                if !spans_semantically_equal(bv, tv) {
                    modified.push(SpanDiffEntry {
                        span_id: bk.clone(),
                        base_span: bv.clone(),
                        target_span: tv.clone(),
                    });
                }
                bi.next();
                ti.next();
            }
        }
    }
    for (bk, _) in bi {
        deleted.push(bk.clone());
    }
    for (_, tv) in ti {
        added.push(tv.clone());
    }

    // Any span tombstoned ONLY on target (and not already counted via `base_spans`) is deleted.
    for tk in target_tombstones {
        if !base_tombstones.contains(tk) && !base_spans.contains_key(tk) {
            deleted.push(tk.clone());
        }
    }
    deleted.sort_unstable();
    deleted.dedup();

    (added, modified, deleted)
}

fn diff_eval_maps(
    base_evals: &BTreeMap<String, EvalRecord>,
    target_evals: &BTreeMap<String, EvalRecord>,
) -> (
    Vec<EvalRecord>,
    Vec<EvalDiffEntry>,
    Vec<String>,
    BTreeMap<String, EvalMetricDelta>,
) {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    let mut metrics: HashMap<&str, MetricAccum> = HashMap::new();

    // Two-pointer sorted merge over `base_evals` and `target_evals` in O(|base| + |target|).
    let mut bi = base_evals.iter().peekable();
    let mut ti = target_evals.iter().peekable();

    while let (Some(&(bk, bv)), Some(&(tk, tv))) = (bi.peek(), ti.peek()) {
        match bk.cmp(tk) {
            CmpOrdering::Less => {
                deleted.push(bk.clone());
                let acc = metrics.entry(bv.name.as_str()).or_default();
                acc.base_count += 1;
                acc.deleted_count += 1;
                if let Some(v) = eval_numeric_value(bv) {
                    acc.base_sum += v;
                    acc.base_num_count += 1;
                }
                bi.next();
            }
            CmpOrdering::Greater => {
                added.push(tv.clone());
                let acc = metrics.entry(tv.name.as_str()).or_default();
                acc.target_count += 1;
                acc.added_count += 1;
                if let Some(v) = eval_numeric_value(tv) {
                    acc.target_sum += v;
                    acc.target_num_count += 1;
                }
                ti.next();
            }
            CmpOrdering::Equal => {
                let b_val = eval_numeric_value(bv);
                let t_val = eval_numeric_value(tv);
                let acc = metrics.entry(tv.name.as_str()).or_default();
                acc.base_count += 1;
                acc.target_count += 1;
                if let Some(v) = b_val {
                    acc.base_sum += v;
                    acc.base_num_count += 1;
                }
                if let Some(v) = t_val {
                    acc.target_sum += v;
                    acc.target_num_count += 1;
                }
                if bv != tv {
                    acc.modified_count += 1;
                    let numeric_delta = match (b_val, t_val) {
                        (Some(b), Some(t)) => Some(t - b),
                        _ => None,
                    };
                    modified.push(EvalDiffEntry {
                        key: tk.clone(),
                        trace_id: tv.display_trace_id(),
                        eval_name: tv.name.clone(),
                        base_eval: bv.clone(),
                        target_eval: tv.clone(),
                        numeric_delta,
                    });
                }
                bi.next();
                ti.next();
            }
        }
    }

    for (bk, bv) in bi {
        deleted.push(bk.clone());
        let acc = metrics.entry(bv.name.as_str()).or_default();
        acc.base_count += 1;
        acc.deleted_count += 1;
        if let Some(v) = eval_numeric_value(bv) {
            acc.base_sum += v;
            acc.base_num_count += 1;
        }
    }
    for (_, tv) in ti {
        added.push(tv.clone());
        let acc = metrics.entry(tv.name.as_str()).or_default();
        acc.target_count += 1;
        acc.added_count += 1;
        if let Some(v) = eval_numeric_value(tv) {
            acc.target_sum += v;
            acc.target_num_count += 1;
        }
    }

    let mut eval_metric_deltas = BTreeMap::new();
    for (metric_name, acc) in metrics {
        let base_mean = (acc.base_num_count > 0).then_some(acc.base_sum / acc.base_num_count as f64);
        let target_mean =
            (acc.target_num_count > 0).then_some(acc.target_sum / acc.target_num_count as f64);
        let mean_delta = match (base_mean, target_mean) {
            (Some(bm), Some(tm)) => tm - bm,
            (None, Some(tm)) => tm,
            (Some(bm), None) => -bm,
            (None, None) => 0.0,
        };
        eval_metric_deltas.insert(
            metric_name.to_string(),
            EvalMetricDelta {
                metric_name: metric_name.to_string(),
                base_count: acc.base_count,
                target_count: acc.target_count,
                base_mean,
                target_mean,
                mean_delta,
                added_count: acc.added_count,
                modified_count: acc.modified_count,
                deleted_count: acc.deleted_count,
            },
        );
    }

    (added, modified, deleted, eval_metric_deltas)
}

fn diff_table_overlays(
    base_tables: &BTreeMap<String, Vec<BTreeMap<String, JsonValue>>>,
    target_tables: &BTreeMap<String, Vec<BTreeMap<String, JsonValue>>>,
) -> BTreeMap<String, TableOverlayDelta> {
    let mut table_names: BTreeSet<&str> = BTreeSet::new();
    for k in base_tables.keys() {
        table_names.insert(k.as_str());
    }
    for k in target_tables.keys() {
        table_names.insert(k.as_str());
    }

    let mut deltas = BTreeMap::new();
    for tname in table_names {
        let base_rows = base_tables.get(tname).map(Vec::as_slice).unwrap_or(&[]);
        let target_rows = target_tables.get(tname).map(Vec::as_slice).unwrap_or(&[]);

        // Multiset diff keyed by canonical JSON representation.
        let mut base_counts: HashMap<String, usize> = HashMap::with_capacity(base_rows.len());
        let mut base_keys = Vec::with_capacity(base_rows.len());
        for row in base_rows {
            let k = JsonValue::Object(row.clone()).to_canonical_string();
            *base_counts.entry(k.clone()).or_insert(0) += 1;
            base_keys.push(k);
        }

        let mut target_counts: HashMap<String, usize> = HashMap::with_capacity(target_rows.len());
        let mut added_rows = Vec::new();
        for row in target_rows {
            let k = JsonValue::Object(row.clone()).to_canonical_string();
            *target_counts.entry(k.clone()).or_insert(0) += 1;
            if let Some(rem) = base_counts.get_mut(&k)
                && *rem > 0
            {
                *rem -= 1;
            } else {
                added_rows.push(row.clone());
            }
        }

        let mut removed_rows = Vec::new();
        for (row, k) in base_rows.iter().zip(base_keys.iter()) {
            if let Some(rem) = target_counts.get_mut(k)
                && *rem > 0
            {
                *rem -= 1;
            } else {
                removed_rows.push(row.clone());
            }
        }

        if !added_rows.is_empty() || !removed_rows.is_empty() {
            deltas.insert(
                tname.to_string(),
                TableOverlayDelta {
                    table_name: tname.to_string(),
                    base_row_count: base_rows.len(),
                    target_row_count: target_rows.len(),
                    added_rows,
                    removed_rows,
                },
            );
        }
    }
    deltas
}

fn compute_shared_segments(base: &BranchMeta, target: &BranchMeta) -> Vec<u64> {
    if !base.base_segment_ids.is_empty() && !target.base_segment_ids.is_empty() {
        return intersect_sorted_segments(&base.base_segment_ids, &target.base_segment_ids);
    }
    // When comparing against the implicit `"main"` root (whose active segments live in
    // `ColumnarStore` rather than `base_segment_ids`), all segments pinned by the child
    // branch were forked zero-copy from `"main"`.
    if base.name == MAIN_BRANCH && base.base_segment_ids.is_empty() {
        return target.base_segment_ids.clone();
    }
    if target.name == MAIN_BRANCH && target.base_segment_ids.is_empty() {
        return base.base_segment_ids.clone();
    }
    Vec::new()
}

// =============================================================================
// BranchCatalog — Public Thread-Safe Copy-on-Write Branch Manager
// =============================================================================

/// Thread-safe, multi-tenant, persistent, KMS-encrypted Copy-on-Write Branch Catalog.
pub struct BranchCatalog {
    catalog_path: Option<PathBuf>,
    inner: RwLock<BranchCatalogInner>,
}

impl std::fmt::Debug for BranchCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.inner.read().map(|g| g.branches.len()).unwrap_or(0);
        f.debug_struct("BranchCatalog")
            .field("catalog_path", &self.catalog_path)
            .field("branch_count", &count)
            .finish()
    }
}

/// Lightweight read-only branch operation used by Multi-Raft propose-time preview
/// ([`BranchCatalog::preview_branch_ops_onto_main`]) to simulate chained branch DDL/merge
/// statements in a single request without mutating catalog state or persisting to disk.
#[derive(Debug, Clone)]
pub enum BranchPreviewOp {
    Create {
        name: String,
        parent: Option<String>,
        tenant_id: String,
    },
    Drop {
        name: String,
        if_exists: bool,
        tenant_id: String,
    },
    Merge {
        source: String,
        target: String,
        tenant_id: String,
        policy: MergeConflictPolicy,
    },
}

impl BranchCatalog {
    /// Create a pure in-memory `BranchCatalog` (no disk persistence).
    pub fn in_memory() -> Self {
        Self {
            catalog_path: None,
            inner: RwLock::new(BranchCatalogInner {
                catalog_seq: 0,
                branches: BTreeMap::new(),
                main_overlays: BTreeMap::new(),
                segment_refcounts: HashMap::new(),
                key_ring: None,
                require_encryption: false,
                persist_mode: BranchPersistMode::DeferredFlush,
                max_catalog_file_bytes: MAX_CATALOG_FILE_BYTES,
                dirty: false,
            }),
        }
    }

    /// Open or initialize `<data_dir>/branches/catalog.json` with strict `AtomicFsync` durability
    /// and optional KMS `KeyRing` (`TAE3`/AEAD) encryption-at-rest.
    ///
    /// - If `catalog.json` is KMS-encrypted, fails closed unless `key_ring` has the matching
    ///   master key.
    /// - If `key_ring` has an active master key and `catalog.json` exists in plaintext, fails
    ///   closed to prevent plaintext downgrade attacks.
    pub fn open(data_dir: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Result<Self> {
        Self::open_with_mode(data_dir, key_ring, BranchPersistMode::AtomicFsync)
    }

    /// Open or initialize `<data_dir>/branches/catalog.json` with an explicit `BranchPersistMode`.
    pub fn open_with_mode(
        data_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        persist_mode: BranchPersistMode,
    ) -> Result<Self> {
        let branches_dir = data_dir.as_ref().join("branches");
        ensure_non_symlink_dir(&branches_dir)?;
        let catalog_path = branches_dir.join("catalog.json");

        let has_master = key_ring.as_ref().is_some_and(KeyRing::has_master_key);
        let mut require_encryption = has_master;
        let mut catalog_seq = 0u64;
        let mut branches: BTreeMap<(String, String), BranchMeta> = BTreeMap::new();
        let mut main_overlays: BTreeMap<String, BranchMeta> = BTreeMap::new();

        if catalog_path.exists() {
            let raw_bytes = read_file_bounded_nofollow(&catalog_path, MAX_CATALOG_FILE_BYTES)?;
            let mut json_bytes = if is_aead_envelope(&raw_bytes) {
                require_encryption = true;
                let kr = key_ring
                    .as_ref()
                    .filter(|k| k.has_master_key())
                    .ok_or_else(|| {
                        DbError::PermissionDenied(
                            "branches/catalog.json is KMS-encrypted; database master KeyRing is required"
                                .into(),
                        )
                    })?;
                kr.decrypt(BRANCH_CATALOG_AAD, &raw_bytes)?
            } else if has_master {
                return Err(DbError::Corruption(
                    "plaintext downgrade rejected: unencrypted branches/catalog.json under active KMS KeyRing"
                        .into(),
                ));
            } else {
                raw_bytes
            };

            let parsed = std::str::from_utf8(&json_bytes)
                .map_err(|e| {
                    DbError::Corruption(format!("branches/catalog.json invalid UTF-8: {e}"))
                })
                .and_then(json::parse);
            if require_encryption {
                zeroize_bytes(&mut json_bytes);
            }
            let val = parsed?;

            let version = val
                .get("version")
                .and_then(|x| x.as_u64())
                .unwrap_or(BRANCH_CATALOG_VERSION as u64) as u32;
            if version > BRANCH_CATALOG_VERSION {
                return Err(DbError::Corruption(format!(
                    "unsupported branches/catalog.json version {version} (max supported: {BRANCH_CATALOG_VERSION})"
                )));
            }
            catalog_seq = val.get("catalog_seq").and_then(|x| x.as_u64()).unwrap_or(0);

            if let Some(arr) = val.get("branches").and_then(|x| x.as_array()) {
                for item in arr {
                    let meta = BranchMeta::from_json(item)?;
                    if meta.name == MAIN_BRANCH {
                        continue;
                    }
                    catalog_seq = catalog_seq.max(meta.internal_fork_seq);
                    for &seq in meta.span_write_seqs.values() {
                        catalog_seq = catalog_seq.max(seq);
                    }
                    for &seq in meta.eval_write_seqs.values() {
                        catalog_seq = catalog_seq.max(seq);
                    }
                    branches.insert((meta.tenant_id.clone(), meta.name.clone()), meta);
                }
            }
            if let Some(arr) = val.get("main_overlays").and_then(|x| x.as_array()) {
                for item in arr {
                    let meta = BranchMeta::from_json(item)?;
                    if meta.name != MAIN_BRANCH {
                        continue;
                    }
                    for &seq in meta.span_write_seqs.values() {
                        catalog_seq = catalog_seq.max(seq);
                    }
                    for &seq in meta.eval_write_seqs.values() {
                        catalog_seq = catalog_seq.max(seq);
                    }
                    main_overlays.insert(meta.tenant_id.clone(), meta);
                }
            }
        }

        let mut inner = BranchCatalogInner {
            catalog_seq,
            branches,
            main_overlays,
            segment_refcounts: HashMap::new(),
            key_ring,
            require_encryption,
            persist_mode,
            max_catalog_file_bytes: MAX_CATALOG_FILE_BYTES,
            dirty: false,
        };
        inner.rebuild_refcounts();

        Ok(Self {
            catalog_path: Some(catalog_path),
            inner: RwLock::new(inner),
        })
    }

    /// Return the `<data_dir>/branches/catalog.json` path if disk-backed.
    pub fn catalog_path(&self) -> Option<&Path> {
        self.catalog_path.as_deref()
    }

    /// Update the persistence mode at runtime.
    pub fn set_persist_mode(&self, mode: BranchPersistMode) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.persist_mode = mode;
        Ok(())
    }

    /// Override the maximum serialized `catalog.json` byte budget (bounded by `1..=MAX_CATALOG_FILE_BYTES`).
    pub fn set_max_catalog_file_bytes(&self, max_bytes: u64) -> Result<()> {
        if max_bytes == 0 || max_bytes > MAX_CATALOG_FILE_BYTES {
            return Err(DbError::InvalidArgument(format!(
                "max_catalog_file_bytes {max_bytes} must be in 1..={MAX_CATALOG_FILE_BYTES}"
            )));
        }
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.max_catalog_file_bytes = max_bytes;
        Ok(())
    }

    /// Attach or rotate the KMS `KeyRing`. Refuses to drop encryption once enabled (fail-closed)
    /// and rolls back in-memory key ring state atomically if disk persistence fails.
    pub fn set_key_ring(&self, key_ring: Option<KeyRing>) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let has_master = key_ring.as_ref().is_some_and(KeyRing::has_master_key);
        if g.require_encryption && !has_master {
            return Err(DbError::PermissionDenied(
                "refusing to strip KMS KeyRing from encrypted BranchCatalog (downgrade protection)"
                    .into(),
            ));
        }
        let prev_key_ring = g.key_ring.clone();
        let prev_require_encryption = g.require_encryption;
        let prev_dirty = g.dirty;
        if has_master {
            g.require_encryption = true;
        }
        g.key_ring = key_ring;
        g.dirty = true;
        if self.catalog_path.is_some() && g.persist_mode != BranchPersistMode::DeferredFlush {
            let do_fsync = g.persist_mode == BranchPersistMode::AtomicFsync;
            if let Err(e) = self.persist_locked(&mut g, do_fsync) {
                g.key_ring = prev_key_ring;
                g.require_encryption = prev_require_encryption;
                g.dirty = prev_dirty;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Return `true` when encryption is required for this catalog and no unlocked master key ring
    /// is available, or when the catalog lock cannot be read.
    pub(crate) fn is_missing_required_key_ring(&self) -> bool {
        match self.inner.read() {
            Ok(g) => {
                g.key_ring.as_ref().is_some_and(KeyRing::is_master_locked)
                    || (g.require_encryption
                        && !g.key_ring.as_ref().is_some_and(KeyRing::has_master_key))
            }
            Err(_) => true,
        }
    }

    /// Explicitly persist the catalog to `<data_dir>/branches/catalog.json` via atomic
    /// temp-file + `sync_all()` + rename + parent directory `sync_all()`.
    pub fn flush(&self) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.persist_locked(&mut g, true)
    }

    fn persist_locked(&self, g: &mut BranchCatalogInner, do_fsync: bool) -> Result<()> {
        let Some(ref path) = self.catalog_path else {
            g.dirty = false;
            return Ok(());
        };
        let max_bytes = g.max_catalog_file_bytes;
        let mut json_bytes = g.serialize_catalog_json();
        let active_master = g.key_ring.as_ref().filter(|k| k.has_master_key());
        if (json_bytes.len() as u64) > max_bytes {
            let sz = json_bytes.len();
            if active_master.is_some() || g.require_encryption {
                zeroize_bytes(&mut json_bytes);
            }
            return Err(DbError::PayloadTooLarge(format!(
                "serialized branch catalog size {sz} bytes exceeds limit ({max_bytes} bytes)"
            )));
        }
        let wire_bytes = if let Some(kr) = active_master {
            let sealed = kr.encrypt(BRANCH_CATALOG_AAD, &json_bytes);
            zeroize_bytes(&mut json_bytes);
            sealed?
        } else if g.require_encryption {
            zeroize_bytes(&mut json_bytes);
            return Err(DbError::PermissionDenied(
                "branch catalog is KMS-encrypted; cannot persist while master KeyRing is locked or missing"
                    .into(),
            ));
        } else {
            json_bytes
        };
        if (wire_bytes.len() as u64) > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "encrypted branch catalog size {} bytes exceeds limit ({max_bytes} bytes)",
                wire_bytes.len()
            )));
        }
        atomic_write_file(path, &wire_bytes, do_fsync)?;
        g.dirty = false;
        Ok(())
    }

    fn maybe_persist_locked(&self, g: &mut BranchCatalogInner) -> Result<()> {
        g.dirty = true;
        if self.catalog_path.is_none() {
            return Ok(());
        }
        match g.persist_mode {
            BranchPersistMode::AtomicFsync => self.persist_locked(g, true),
            BranchPersistMode::AtomicBuffered => self.persist_locked(g, false),
            BranchPersistMode::DeferredFlush => Ok(()),
        }
    }

    // =========================================================================
    // Branch Lifecycle Operations
    // =========================================================================

    /// Create a zero-copy Copy-on-Write branch in `< 1 ms` (**0 bytes of segment data copied!**).
    ///
    /// Supports branching from `"main"` (when `parent` is `None` or `Some("main")`) OR nested
    /// branching from another branch (`parent = Some("exp-a")` -> `"exp-a-v2"`), chaining
    /// ancestor segment pins, Merkle lineage, and lightweight overlay deltas cleanly.
    #[allow(clippy::too_many_arguments)]
    pub fn create_branch(
        &self,
        name: &str,
        parent: Option<&str>,
        tenant_id: &str,
        fork_seq: u64,
        pinned_segments: Vec<u64>,
        merkle_root_pin: [u8; 32],
        description: impl Into<String>,
    ) -> Result<BranchMeta> {
        self.create_branch_with_parent_tenant(
            name,
            parent,
            tenant_id,
            tenant_id,
            fork_seq,
            pinned_segments,
            merkle_root_pin,
            description,
        )
    }

    /// Create a new branch in `tenant_id`, resolving an optional non-main `parent` inside
    /// `parent_tenant_id` (used when forking an unambiguous pre-upgrade bare-key branch into a
    /// column-qualified tenant namespace).
    #[allow(clippy::too_many_arguments)]
    pub fn create_branch_with_parent_tenant(
        &self,
        name: &str,
        parent: Option<&str>,
        tenant_id: &str,
        parent_tenant_id: &str,
        fork_seq: u64,
        pinned_segments: Vec<u64>,
        merkle_root_pin: [u8; 32],
        description: impl Into<String>,
    ) -> Result<BranchMeta> {
        validate_branch_name(name)?;
        validate_tenant_id(tenant_id)?;
        validate_tenant_id(parent_tenant_id)?;
        if name == MAIN_BRANCH {
            return Err(DbError::InvalidArgument(
                "cannot create reserved root branch 'main' (it always exists)".into(),
            ));
        }
        if let Some(p) = parent {
            validate_branch_name(p)?;
        }
        let description = description.into();
        if description.len() > MAX_BRANCH_DESCRIPTION_LEN {
            return Err(DbError::InvalidArgument(format!(
                "branch description length {} exceeds MAX_BRANCH_DESCRIPTION_LEN ({MAX_BRANCH_DESCRIPTION_LEN})",
                description.len()
            )));
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        if g.branches.len() >= MAX_BRANCHES {
            return Err(DbError::ResourceExhausted(format!(
                "branch limit reached (MAX_BRANCHES = {MAX_BRANCHES}); drop unused branches first"
            )));
        }

        let tenant_branch_count = g
            .branches
            .range((tenant_id.to_string(), String::new())..)
            .take_while(|((t, _), _)| t == tenant_id)
            .count();
        if tenant_branch_count >= MAX_BRANCHES_PER_TENANT {
            return Err(DbError::ResourceExhausted(format!(
                "per-tenant branch quota reached for tenant '{tenant_id}' (MAX_BRANCHES_PER_TENANT = {MAX_BRANCHES_PER_TENANT}); drop unused branches first"
            )));
        }

        let key = (tenant_id.to_string(), name.to_string());
        if g.branches.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "branch '{name}' already exists for tenant '{tenant_id}'"
            )));
        }

        // Resolve parent strictly within `parent_tenant_id` for strict tenant isolation.
        let parent_name = parent.unwrap_or(MAIN_BRANCH);
        let parent_snapshot: Option<BranchMeta> = if parent_name == MAIN_BRANCH {
            g.main_overlays.get(parent_tenant_id).cloned()
        } else {
            let pmeta = g
                .branches
                .get(&(parent_tenant_id.to_string(), parent_name.to_string()))
                .ok_or_else(|| {
                    DbError::NotFound(format!(
                        "parent branch '{parent_name}' not found for tenant '{tenant_id}'"
                    ))
                })?;
            Some(pmeta.clone())
        };

        let next_depth = parent_snapshot
            .as_ref()
            .map_or(1, |pm| pm.lineage.len() + 1);
        if next_depth > MAX_BRANCH_NESTING_DEPTH {
            return Err(DbError::ResourceExhausted(format!(
                "branch nesting depth {next_depth} exceeds MAX_BRANCH_NESTING_DEPTH ({MAX_BRANCH_NESTING_DEPTH})"
            )));
        }

        let now = now_unix_nanos() as i64;
        let internal_fork_seq = g.next_seq();
        let norm_input_segs = normalize_segment_ids(pinned_segments);

        let (
            base_segment_ids,
            resolved_merkle_pin,
            overlay_span_ids,
            overlay_spans,
            tombstone_span_ids,
            overlay_evals,
            overlay_table_rows,
            span_write_seqs,
            eval_write_seqs,
            table_row_seqs,
            merge_sources,
            lineage,
        ) = if let Some(pm) = parent_snapshot {
            let chained_segs = union_segment_ids(&pm.base_segment_ids, &norm_input_segs);
            let mpin = if merkle_root_pin == [0u8; 32] {
                pm.merkle_root_pin
            } else {
                merkle_root_pin
            };
            let mut lin = pm.lineage;
            lin.push((parent_name.to_string(), internal_fork_seq));
            (
                chained_segs,
                mpin,
                pm.overlay_span_ids,
                pm.overlay_spans,
                pm.tombstone_span_ids,
                pm.overlay_evals,
                pm.overlay_table_rows,
                pm.span_write_seqs,
                pm.eval_write_seqs,
                pm.table_row_seqs,
                pm.merge_sources,
                lin,
            )
        } else {
            (
                norm_input_segs,
                merkle_root_pin,
                BTreeSet::new(),
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                vec![(MAIN_BRANCH.to_string(), internal_fork_seq)],
            )
        };

        let meta = BranchMeta {
            name: name.to_string(),
            branch_id: generate_branch_id(),
            tenant_id: tenant_id.to_string(),
            parent_branch: parent.map(ToString::to_string),
            fork_seq,
            created_at_ns: now,
            updated_at_ns: now,
            base_segment_ids,
            merkle_root_pin: resolved_merkle_pin,
            overlay_span_ids,
            overlay_spans,
            tombstone_span_ids,
            overlay_evals,
            overlay_table_rows,
            description,
            internal_fork_seq,
            lineage,
            span_write_seqs,
            eval_write_seqs,
            table_row_seqs,
            merged_into_seqs: BTreeMap::new(),
            merge_sources,
        };

        g.pin_segments(&meta.base_segment_ids);
        g.branches.insert(key.clone(), meta.clone());

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            if let Some(removed) = g.branches.remove(&key) {
                g.unpin_segments(&removed.base_segment_ids);
            }
            return Err(e);
        }

        Ok(meta)
    }

    /// Check whether a non-main branch `(tenant_id, name)` currently exists in the catalog.
    pub fn has_branch(&self, name: &str, tenant_id: &str) -> bool {
        if name == MAIN_BRANCH {
            return true;
        }
        self.inner
            .read()
            .map(|g| g.branches.contains_key(&(tenant_id.to_string(), name.to_string())))
            .unwrap_or(false)
    }

    /// Retrieve a cloned snapshot of `BranchMeta` strictly scoped to `tenant_id`.
    pub fn get_branch(&self, name: &str, tenant_id: &str) -> Result<BranchMeta> {
        validate_branch_name(name)?;
        validate_tenant_id(tenant_id)?;
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        match g.get_branch_ref(name, tenant_id)? {
            Some(m) => Ok(m.clone()),
            None => Ok(BranchMeta::new_main(tenant_id)),
        }
    }

    /// List active branches, optionally restricted to a specific `tenant_id`.
    pub fn list_branches(&self, tenant_filter: Option<&str>) -> Vec<BranchSummary> {
        let Ok(g) = self.inner.read() else {
            return Vec::new();
        };
        g.branches
            .values()
            .filter(|m| tenant_filter.is_none_or(|t| m.tenant_id == t))
            .map(BranchMeta::summary)
            .collect()
    }

    /// List active branches belonging to an ordered list of tenant keys (deduplicated by branch
    /// name, with earlier tenant keys taking precedence over later legacy fallback keys).
    pub fn list_branches_for_tenants(&self, tenants: &[&str]) -> Vec<BranchSummary> {
        let Ok(g) = self.inner.read() else {
            return Vec::new();
        };
        let mut seen_names: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for &t in tenants {
            for ((bt, bname), meta) in g
                .branches
                .range((t.to_string(), String::new())..)
                .take_while(|((bt, _), _)| bt == t)
            {
                let _ = bt;
                if seen_names.insert(bname.clone()) {
                    out.push(meta.summary());
                }
            }
        }
        out
    }

    /// Return the total number of active non-main branches across all tenants.
    pub fn branch_count(&self) -> usize {
        self.inner.read().map(|g| g.branches.len()).unwrap_or(0)
    }

    // =========================================================================
    // Branch-Local Copy-on-Write Mutations (Isolated From `main` & Siblings)
    // =========================================================================

    /// Write or override a span strictly inside `branch` for `tenant_id`.
    pub fn write_span_to_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        span: SpanRecord,
    ) -> Result<()> {
        self.write_spans_to_branch(branch, tenant_id, vec![span])?;
        Ok(())
    }

    /// Batch-write or override multiple spans strictly inside `branch` for `tenant_id` in one
    /// atomic persist step.
    pub fn write_spans_to_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        spans: Vec<SpanRecord>,
    ) -> Result<usize> {
        validate_branch_name(branch)?;
        validate_tenant_id(tenant_id)?;
        if spans.is_empty() {
            return Ok(0);
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Snapshot prior branch state for rollback if atomic persist fails.
        let prev_snapshot = if branch == MAIN_BRANCH {
            g.main_overlays.get(tenant_id).cloned()
        } else {
            Some(
                g.branches
                    .get(&(tenant_id.to_string(), branch.to_string()))
                    .ok_or_else(|| {
                        DbError::NotFound(format!(
                            "branch '{branch}' not found for tenant '{tenant_id}'"
                        ))
                    })?
                    .clone(),
            )
        };

        let seq = g.next_seq();
        let now = now_unix_nanos() as i64;
        let count = spans.len();
        {
            let meta = g.get_branch_mut(branch, tenant_id)?;
            for span in spans {
                let sid = span_overlay_key_for(&span);
                let raw = span.display_span_id();
                let bare = span_key_part(&raw);
                if meta.tombstone_span_ids.remove(bare.as_ref()) {
                    meta.span_write_seqs.remove(bare.as_ref());
                }
                meta.tombstone_span_ids.remove(&sid);
                meta.overlay_span_ids.insert(sid.clone());
                meta.overlay_spans.insert(sid.clone(), span);
                meta.span_write_seqs.insert(sid, seq);
            }
            let total_span_entries = meta.overlay_spans.len() + meta.tombstone_span_ids.len();
            if total_span_entries > MAX_OVERLAY_SPANS_PER_BRANCH {
                restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
                return Err(DbError::ResourceExhausted(format!(
                    "branch '{branch}' overlay spans ({total_span_entries}) exceed MAX_OVERLAY_SPANS_PER_BRANCH ({MAX_OVERLAY_SPANS_PER_BRANCH})"
                )));
            }
            meta.updated_at_ns = now;
        }

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
            return Err(e);
        }
        Ok(count)
    }

    /// Delete a span by its unique ID. For repeated IDs use the trace-scoped
    /// method instead. An ambiguous base-only ID fails when the base is supplied.
    pub fn delete_span_in_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        span_id: &str,
    ) -> Result<()> {
        self.delete_branch_span(branch, tenant_id, None, span_id)
    }

    /// Delete exactly one span using the displayed trace and span identifiers.
    pub fn delete_span_in_branch_for_trace(
        &self,
        branch: &str,
        tenant_id: &str,
        trace_id: &str,
        span_id: &str,
    ) -> Result<()> {
        if trace_id.is_empty() {
            return Err(DbError::InvalidArgument("trace_id cannot be empty".into()));
        }
        self.delete_branch_span(branch, tenant_id, Some(trace_id), span_id)
    }

    fn delete_branch_span(
        &self,
        branch: &str,
        tenant_id: &str,
        trace_id: Option<&str>,
        span_id: &str,
    ) -> Result<()> {
        validate_branch_name(branch)?;
        validate_tenant_id(tenant_id)?;
        if span_id.is_empty() {
            return Err(DbError::InvalidArgument("span_id cannot be empty".into()));
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let prev_snapshot = if branch == MAIN_BRANCH {
            g.main_overlays.get(tenant_id).cloned()
        } else {
            Some(
                g.branches
                    .get(&(tenant_id.to_string(), branch.to_string()))
                    .ok_or_else(|| {
                        DbError::NotFound(format!(
                            "branch '{branch}' not found for tenant '{tenant_id}'"
                        ))
                    })?
                    .clone(),
            )
        };

        let bare = span_key_part(span_id);
        let key = if let Some(tid) = trace_id {
            span_overlay_key(tid, span_id)
        } else {
            let mut matching = prev_snapshot.iter()
                .flat_map(|meta| meta.span_write_seqs.keys())
                .filter(|k| k.split_once("::").is_some_and(|(_, id)| id == bare));
            let first = matching.next();
            if matching.next().is_some() {
                return Err(DbError::InvalidArgument(format!(
                    "ambiguous span_id '{span_id}', use delete_span_in_branch_for_trace"
                )));
            }
            first.cloned().unwrap_or_else(|| bare.to_string())
        };
        let seq = g.next_seq();
        let now = now_unix_nanos() as i64;
        {
            let meta = g.get_branch_mut(branch, tenant_id)?;
            meta.overlay_spans.remove(&key);
            meta.overlay_span_ids.remove(&key);
            meta.tombstone_span_ids.remove(bare.as_ref());
            meta.span_write_seqs.remove(bare.as_ref());
            meta.tombstone_span_ids.insert(key.clone());
            meta.span_write_seqs.insert(key, seq);
            let total_span_entries = meta.overlay_spans.len() + meta.tombstone_span_ids.len();
            if total_span_entries > MAX_OVERLAY_SPANS_PER_BRANCH {
                restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
                return Err(DbError::ResourceExhausted(format!(
                    "branch '{branch}' overlay spans + tombstones ({total_span_entries}) exceed MAX_OVERLAY_SPANS_PER_BRANCH ({MAX_OVERLAY_SPANS_PER_BRANCH})"
                )));
            }
            meta.updated_at_ns = now;
        }

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
            return Err(e);
        }
        Ok(())
    }

    /// Write or relabel an evaluation score strictly inside `branch` for `tenant_id`,
    /// keyed by canonical `(trace_id, eval_name)`.
    pub fn write_eval_to_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        eval: EvalRecord,
    ) -> Result<()> {
        self.write_evals_to_branch(branch, tenant_id, vec![eval])?;
        Ok(())
    }

    /// Batch-write or relabel evaluation scores strictly inside `branch` for `tenant_id` in one
    /// atomic persist step (ideal for high-throughput RLVR / judge relabeling experiments).
    pub fn write_evals_to_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        evals: Vec<EvalRecord>,
    ) -> Result<usize> {
        validate_branch_name(branch)?;
        validate_tenant_id(tenant_id)?;
        if evals.is_empty() {
            return Ok(0);
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let prev_snapshot = if branch == MAIN_BRANCH {
            g.main_overlays.get(tenant_id).cloned()
        } else {
            Some(
                g.branches
                    .get(&(tenant_id.to_string(), branch.to_string()))
                    .ok_or_else(|| {
                        DbError::NotFound(format!(
                            "branch '{branch}' not found for tenant '{tenant_id}'"
                        ))
                    })?
                    .clone(),
            )
        };

        let seq = g.next_seq();
        let now = now_unix_nanos() as i64;
        let count = evals.len();
        {
            let meta = g.get_branch_mut(branch, tenant_id)?;
            for eval in evals {
                let key = eval_overlay_key_for(&eval);
                meta.overlay_evals.insert(key.clone(), eval);
                meta.eval_write_seqs.insert(key, seq);
            }
            if meta.overlay_evals.len() > MAX_OVERLAY_EVALS_PER_BRANCH {
                let n = meta.overlay_evals.len();
                restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
                return Err(DbError::ResourceExhausted(format!(
                    "branch '{branch}' overlay evals ({n}) exceed MAX_OVERLAY_EVALS_PER_BRANCH ({MAX_OVERLAY_EVALS_PER_BRANCH})"
                )));
            }
            meta.updated_at_ns = now;
        }

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
            return Err(e);
        }
        Ok(count)
    }

    /// Append a branch-local custom-table row mutation strictly inside `branch` for `tenant_id`.
    pub fn write_table_row_to_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        table: &str,
        row: BTreeMap<String, JsonValue>,
    ) -> Result<()> {
        self.write_table_rows_to_branch(branch, tenant_id, table, vec![row])?;
        Ok(())
    }

    /// Batch-append custom-table row mutations strictly inside `branch` for `tenant_id`.
    pub fn write_table_rows_to_branch(
        &self,
        branch: &str,
        tenant_id: &str,
        table: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<usize> {
        validate_branch_name(branch)?;
        validate_tenant_id(tenant_id)?;
        validate_table_name(table)?;
        if rows.is_empty() {
            return Ok(0);
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let prev_snapshot = if branch == MAIN_BRANCH {
            g.main_overlays.get(tenant_id).cloned()
        } else {
            Some(
                g.branches
                    .get(&(tenant_id.to_string(), branch.to_string()))
                    .ok_or_else(|| {
                        DbError::NotFound(format!(
                            "branch '{branch}' not found for tenant '{tenant_id}'"
                        ))
                    })?
                    .clone(),
            )
        };

        let seq = g.next_seq();
        let now = now_unix_nanos() as i64;
        let count = rows.len();
        {
            let meta = g.get_branch_mut(branch, tenant_id)?;
            let target_rows = meta
                .overlay_table_rows
                .entry(table.to_string())
                .or_default();
            let target_seqs = meta.table_row_seqs.entry(table.to_string()).or_default();
            // Ensure seq vector matches existing rows if loaded from a minimal catalog.
            if target_seqs.len() < target_rows.len() {
                target_seqs.resize(target_rows.len(), meta.internal_fork_seq);
            }
            target_rows.extend(rows);
            target_seqs.extend(std::iter::repeat_n(seq, count));
            let total_rows: usize = meta.overlay_table_rows.values().map(Vec::len).sum();
            if total_rows > MAX_OVERLAY_TABLE_ROWS_PER_BRANCH {
                restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
                return Err(DbError::ResourceExhausted(format!(
                    "branch '{branch}' overlay table rows ({total_rows}) exceed MAX_OVERLAY_TABLE_ROWS_PER_BRANCH ({MAX_OVERLAY_TABLE_ROWS_PER_BRANCH})"
                )));
            }
            meta.updated_at_ns = now;
        }

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            restore_branch_snapshot(&mut g, branch, tenant_id, prev_snapshot);
            return Err(e);
        }
        Ok(count)
    }

    // =========================================================================
    // O(|base| + |overlay|) Branch View Resolution
    // =========================================================================

    /// Resolve a branch's exact logical view over `base_spans` and `base_evals` in
    /// `O(|base| + |overlay|)` time by applying branch-local overlays and tombstones.
    ///
    /// Leaves `base_spans`, `base_evals`, `main`, and all sibling branches 100% untouched!
    pub fn resolve_branch_view(
        &self,
        branch: &str,
        tenant_id: &str,
        base_spans: &[SpanRecord],
        base_evals: &[EvalRecord],
    ) -> Result<BranchResolvedView> {
        validate_branch_name(branch)?;
        validate_tenant_id(tenant_id)?;

        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let meta_opt = g.get_branch_ref(branch, tenant_id)?;
        let Some(meta) = meta_opt else {
            // Untouched `main` branch — fast zero-overhead pass-through.
            return Ok(BranchResolvedView {
                branch_name: MAIN_BRANCH.to_string(),
                tenant_id: tenant_id.to_string(),
                fork_seq: 0,
                pinned_segment_ids: Vec::new(),
                spans: base_spans.to_vec(),
                evals: base_evals.to_vec(),
                overlay_table_rows: BTreeMap::new(),
                stats: BranchResolveStats {
                    base_spans_scanned: base_spans.len(),
                    overlay_spans_applied: 0,
                    tombstones_applied: 0,
                    base_evals_scanned: base_evals.len(),
                    overlay_evals_applied: 0,
                },
            });
        };

        let mut stats = BranchResolveStats {
            base_spans_scanned: base_spans.len(),
            overlay_spans_applied: 0,
            tombstones_applied: 0,
            base_evals_scanned: base_evals.len(),
            overlay_evals_applied: 0,
        };

        // 1. Resolve spans in O(|base_spans| + |overlay_spans| + |tombstones|).
        let spans = if meta.overlay_spans.is_empty() && meta.tombstone_span_ids.is_empty() {
            base_spans.to_vec()
        } else {
            let tomb_set = resolved_tombstones(meta, base_spans.iter())?;
            let overlay_map: HashMap<&str, &SpanRecord> = meta
                .overlay_spans
                .iter()
                .map(|(k, v)| (k.as_str(), v))
                .collect();
            let mut seen_overlay: HashSet<&str> = HashSet::with_capacity(overlay_map.len());
            let mut out = Vec::with_capacity(base_spans.len() + overlay_map.len());

            for base_span in base_spans {
                let sid = span_overlay_key_for(base_span);
                if tomb_set.contains(&sid) {
                    stats.tombstones_applied += 1;
                    continue;
                }
                if let Some((&ov_key, &ov_span)) = overlay_map.get_key_value(sid.as_str()) {
                    out.push(ov_span.clone());
                    seen_overlay.insert(ov_key);
                    stats.overlay_spans_applied += 1;
                } else {
                    out.push(base_span.clone());
                }
            }
            for (k, ov_span) in &meta.overlay_spans {
                if !seen_overlay.contains(k.as_str()) && !tomb_set.contains(k.as_str()) {
                    out.push(ov_span.clone());
                    stats.overlay_spans_applied += 1;
                }
            }
            out
        };

        // 2. Resolve evals in O(|base_evals| + |overlay_evals|).
        let evals = if meta.overlay_evals.is_empty() {
            base_evals.to_vec()
        } else {
            let overlay_map: HashMap<&str, &EvalRecord> = meta
                .overlay_evals
                .iter()
                .map(|(k, v)| (k.as_str(), v))
                .collect();
            let mut seen_overlay: HashSet<&str> = HashSet::with_capacity(overlay_map.len());
            let mut out = Vec::with_capacity(base_evals.len() + overlay_map.len());

            for base_eval in base_evals {
                let key = eval_overlay_key_for(base_eval);
                if let Some((&ov_key, &ov_eval)) = overlay_map.get_key_value(key.as_str()) {
                    out.push(ov_eval.clone());
                    seen_overlay.insert(ov_key);
                    stats.overlay_evals_applied += 1;
                } else {
                    out.push(base_eval.clone());
                }
            }
            for (k, ov_eval) in &meta.overlay_evals {
                if !seen_overlay.contains(k.as_str()) {
                    out.push(ov_eval.clone());
                    stats.overlay_evals_applied += 1;
                }
            }
            out
        };

        Ok(BranchResolvedView {
            branch_name: meta.name.clone(),
            tenant_id: meta.tenant_id.clone(),
            fork_seq: meta.fork_seq,
            pinned_segment_ids: meta.base_segment_ids.clone(),
            spans,
            evals,
            overlay_table_rows: meta.overlay_table_rows.clone(),
            stats,
        })
    }

    /// Resolve a custom table's rows for `branch` by appending branch-local overlay rows
    /// after `base_rows` without mutating `base_rows`.
    pub fn resolve_table_rows(
        &self,
        branch: &str,
        tenant_id: &str,
        table: &str,
        base_rows: &[BTreeMap<String, JsonValue>],
    ) -> Result<Vec<BTreeMap<String, JsonValue>>> {
        validate_branch_name(branch)?;
        validate_tenant_id(tenant_id)?;
        validate_table_name(table)?;

        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let meta_opt = g.get_branch_ref(branch, tenant_id)?;
        let Some(meta) = meta_opt else {
            return Ok(base_rows.to_vec());
        };
        let extra = meta
            .overlay_table_rows
            .get(table)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut out = Vec::with_capacity(base_rows.len() + extra.len());
        out.extend_from_slice(base_rows);
        out.extend_from_slice(extra);
        Ok(out)
    }

    // =========================================================================
    // Time-Travel & Branch Diff (`DIFF BRANCH base..target`)
    // =========================================================================

    /// Collect the exact set of `TraceId`s touched by overlays/tombstones of `base_branch`
    /// and `target_branch` (plus whether any legacy v1 bare span-ID tombstone requires a full
    /// tenant scan).
    pub fn diff_touched_trace_ids(
        &self,
        base_branch: &str,
        target_branch: &str,
        tenant_id: &str,
    ) -> Result<(HashSet<TraceId>, bool)> {
        self.diff_touched_trace_ids_tenants(base_branch, tenant_id, target_branch, tenant_id)
    }

    /// Variant of [`Self::diff_touched_trace_ids`] allowing `base_branch` and `target_branch`
    /// to resolve across a caller's canonical key and unambiguous legacy bare key.
    pub fn diff_touched_trace_ids_tenants(
        &self,
        base_branch: &str,
        base_tenant_id: &str,
        target_branch: &str,
        target_tenant_id: &str,
    ) -> Result<(HashSet<TraceId>, bool)> {
        validate_branch_name(base_branch)?;
        validate_branch_name(target_branch)?;
        validate_tenant_id(base_tenant_id)?;
        validate_tenant_id(target_tenant_id)?;

        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let default_base_main = BranchMeta::new_main(base_tenant_id);
        let default_target_main = BranchMeta::new_main(target_tenant_id);
        let base_meta = g
            .get_branch_ref(base_branch, base_tenant_id)?
            .unwrap_or(&default_base_main);
        let target_meta = g
            .get_branch_ref(target_branch, target_tenant_id)?
            .unwrap_or(&default_target_main);

        let mut trace_ids = HashSet::new();
        let mut needs_full_scan = false;
        for meta in [base_meta, target_meta] {
            for sp in meta.overlay_spans.values() {
                trace_ids.insert(sp.trace_id);
            }
            for ev in meta.overlay_evals.values() {
                trace_ids.insert(ev.trace_id);
            }
            for tomb in &meta.tombstone_span_ids {
                if let Some((tid_str, _)) = decode_span_overlay_key(tomb) {
                    let (tid, _) = TraceId::parse_lossless(&tid_str);
                    if !tid.is_zero() {
                        trace_ids.insert(tid);
                    }
                } else {
                    needs_full_scan = true;
                }
            }
        }
        Ok((trace_ids, needs_full_scan))
    }

    /// Compute the exact structural + statistical diff between `base_branch` and `target_branch`
    /// within `tenant_id` against live base state.
    pub fn diff_branches(
        &self,
        base_branch: &str,
        target_branch: &str,
        tenant_id: &str,
    ) -> Result<BranchDiff> {
        validate_branch_name(base_branch)?;
        validate_branch_name(target_branch)?;
        validate_tenant_id(tenant_id)?;

        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let default_main = BranchMeta::new_main(tenant_id);
        let base_meta = g.get_branch_ref(base_branch, tenant_id)?.unwrap_or(&default_main);
        let target_meta = g
            .get_branch_ref(target_branch, tenant_id)?
            .unwrap_or(&default_main);

        let base_tombs = resolved_tombstones(base_meta, target_meta.overlay_spans.values())?;
        let target_tombs = resolved_tombstones(target_meta, base_meta.overlay_spans.values())?;
        let (added_spans, modified_spans, deleted_spans) = diff_span_maps(
            &base_meta.overlay_spans,
            &base_tombs,
            &target_meta.overlay_spans,
            &target_tombs,
        );
        let (added_evals, modified_evals, deleted_evals, eval_metric_deltas) =
            diff_eval_maps(&base_meta.overlay_evals, &target_meta.overlay_evals);
        let overlay_table_deltas =
            diff_table_overlays(&base_meta.overlay_table_rows, &target_meta.overlay_table_rows);
        let shared_segment_ids = compute_shared_segments(base_meta, target_meta);

        Ok(BranchDiff {
            base_branch: base_branch.to_string(),
            target_branch: target_branch.to_string(),
            tenant_id: tenant_id.to_string(),
            added_spans,
            modified_spans,
            deleted_spans,
            added_evals,
            modified_evals,
            deleted_evals,
            eval_metric_deltas,
            overlay_table_deltas,
            zero_copy_shared_segments: shared_segment_ids.len(),
            shared_segment_ids,
        })
    }

    /// Compute the exact structural + statistical diff between `base_branch` and `target_branch`
    /// materialized over explicit immutable segment `base_spans` and `base_evals`.
    pub fn diff_branches_with_base(
        &self,
        base_branch: &str,
        target_branch: &str,
        tenant_id: &str,
        base_spans: &[SpanRecord],
        base_evals: &[EvalRecord],
    ) -> Result<BranchDiff> {
        self.diff_branches_with_base_tenants(
            base_branch,
            tenant_id,
            target_branch,
            tenant_id,
            tenant_id,
            base_spans,
            base_evals,
        )
    }

    /// Variant of [`Self::diff_branches_with_base`] allowing `base_branch` and `target_branch`
    /// to resolve across a caller's canonical key and unambiguous legacy bare key.
    #[allow(clippy::too_many_arguments)]
    pub fn diff_branches_with_base_tenants(
        &self,
        base_branch: &str,
        base_tenant_id: &str,
        target_branch: &str,
        target_tenant_id: &str,
        report_tenant_id: &str,
        base_spans: &[SpanRecord],
        base_evals: &[EvalRecord],
    ) -> Result<BranchDiff> {
        validate_branch_name(base_branch)?;
        validate_branch_name(target_branch)?;
        validate_tenant_id(base_tenant_id)?;
        validate_tenant_id(target_tenant_id)?;
        validate_tenant_id(report_tenant_id)?;

        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let default_base_main = BranchMeta::new_main(base_tenant_id);
        let default_target_main = BranchMeta::new_main(target_tenant_id);
        let base_meta = g
            .get_branch_ref(base_branch, base_tenant_id)?
            .unwrap_or(&default_base_main);
        let target_meta = g
            .get_branch_ref(target_branch, target_tenant_id)?
            .unwrap_or(&default_target_main);

        // Materialize resolved span maps for both sides.
        let base_tombs = resolved_tombstones(base_meta, base_spans.iter())?;
        let target_tombs = resolved_tombstones(target_meta, base_spans.iter())?;
        let mut resolved_base_spans: BTreeMap<String, SpanRecord> = BTreeMap::new();
        let mut resolved_target_spans: BTreeMap<String, SpanRecord> = BTreeMap::new();
        for sp in base_spans {
            let sid = span_overlay_key_for(sp);
            if !base_tombs.contains(&sid) {
                resolved_base_spans.insert(sid.clone(), sp.clone());
            }
            if !target_tombs.contains(&sid) {
                resolved_target_spans.insert(sid, sp.clone());
            }
        }
        for (k, sp) in &base_meta.overlay_spans {
            if !base_tombs.contains(k) {
                resolved_base_spans.insert(k.clone(), sp.clone());
            }
        }
        for (k, sp) in &target_meta.overlay_spans {
            if !target_tombs.contains(k) {
                resolved_target_spans.insert(k.clone(), sp.clone());
            }
        }

        // Materialize resolved eval maps for both sides.
        let mut resolved_base_evals: BTreeMap<String, EvalRecord> = BTreeMap::new();
        let mut resolved_target_evals: BTreeMap<String, EvalRecord> = BTreeMap::new();
        for ev in base_evals {
            let k = eval_overlay_key_for(ev);
            resolved_base_evals.insert(k.clone(), ev.clone());
            resolved_target_evals.insert(k, ev.clone());
        }
        for (k, ev) in &base_meta.overlay_evals {
            resolved_base_evals.insert(k.clone(), ev.clone());
        }
        for (k, ev) in &target_meta.overlay_evals {
            resolved_target_evals.insert(k.clone(), ev.clone());
        }

        let empty_tombs = HashSet::new();
        let (added_spans, modified_spans, deleted_spans) = diff_span_maps(
            &resolved_base_spans,
            &empty_tombs,
            &resolved_target_spans,
            &empty_tombs,
        );
        let (added_evals, modified_evals, deleted_evals, eval_metric_deltas) =
            diff_eval_maps(&resolved_base_evals, &resolved_target_evals);
        let overlay_table_deltas =
            diff_table_overlays(&base_meta.overlay_table_rows, &target_meta.overlay_table_rows);
        let shared_segment_ids = compute_shared_segments(base_meta, target_meta);

        Ok(BranchDiff {
            base_branch: base_branch.to_string(),
            target_branch: target_branch.to_string(),
            tenant_id: report_tenant_id.to_string(),
            added_spans,
            modified_spans,
            deleted_spans,
            added_evals,
            modified_evals,
            deleted_evals,
            eval_metric_deltas,
            overlay_table_deltas,
            zero_copy_shared_segments: shared_segment_ids.len(),
            shared_segment_ids,
        })
    }

    // =========================================================================
    // Atomic 3-Way Branch Merge (`MERGE BRANCH source INTO target`)
    // =========================================================================

    /// Atomically merge `source` into `target` within `tenant_id` using true 3-way conflict
    /// detection since the causal Lowest Common Ancestor (LCA) fork sequence.
    ///
    /// - Under `MergeConflictPolicy::FailOnConflict`, any detected 3-way write-write or
    ///   modify-delete conflict aborts cleanly BEFORE mutating any state in memory or on disk.
    /// - Under `SourceWins` / `TargetWins`, conflicts are resolved deterministically and
    ///   committed atomically.
    pub fn merge_branch(
        &self,
        source: &str,
        target: &str,
        tenant_id: &str,
        policy: MergeConflictPolicy,
    ) -> Result<MergeReport> {
        self.merge_branch_with_applied(source, target, tenant_id, policy)
            .map(|applied| applied.report)
    }

    /// Pure read-only preview of Phase 1 of [`Self::merge_branch_with_applied`]: returns ONLY the
    /// pending spans and eval scores that would actually be staged for write onto `target` under
    /// `policy` (skipping entries already merged in an earlier forward merge, convergent writes,
    /// and `TargetWins` conflicts, and returning empty vectors when `FailOnConflict` would abort).
    pub fn preview_merge_staged(
        &self,
        source: &str,
        target: &str,
        tenant_id: &str,
        policy: MergeConflictPolicy,
    ) -> Result<(Vec<SpanRecord>, Vec<EvalRecord>)> {
        validate_branch_name(source)?;
        validate_branch_name(target)?;
        validate_tenant_id(tenant_id)?;
        if source == target {
            return Ok((Vec::new(), Vec::new()));
        }
        let op = BranchPreviewOp::Merge {
            source: source.to_string(),
            target: target.to_string(),
            tenant_id: tenant_id.to_string(),
            policy,
        };
        self.preview_branch_ops_staged(std::slice::from_ref(&op), false)
    }

    /// Pure read-only simulation of a sequence of branch operations (`CREATE BRANCH`,
    /// `DROP BRANCH`, `MERGE BRANCH`) in request order, returning ONLY the pending spans and
    /// eval scores that would actually be materialized onto `main` across all merges in the
    /// sequence. Handles chained merges (e.g. `MERGE BRANCH a INTO b; MERGE BRANCH b INTO main`
    /// or `CREATE BRANCH tmp FROM a; MERGE BRANCH tmp INTO main`) without mutating catalog state.
    pub fn preview_branch_ops_onto_main(
        &self,
        ops: &[BranchPreviewOp],
    ) -> Result<(Vec<SpanRecord>, Vec<EvalRecord>)> {
        self.preview_branch_ops_staged(ops, true)
    }

    fn preview_branch_ops_staged(
        &self,
        ops: &[BranchPreviewOp],
        only_main_target: bool,
    ) -> Result<(Vec<SpanRecord>, Vec<EvalRecord>)> {
        if ops.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }

        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let mut sim_seq = g.catalog_seq;
        let mut sim_branches: BTreeMap<(String, String), BranchMeta> = BTreeMap::new();
        let mut sim_mains: BTreeMap<String, BranchMeta> = BTreeMap::new();
        let mut sim_dropped: BTreeSet<(String, String)> = BTreeSet::new();

        let mut total_spans: Vec<SpanRecord> = Vec::new();
        let mut total_evals: Vec<EvalRecord> = Vec::new();

        let load_branch = |name: &str,
                           tenant_id: &str,
                           sim_branches: &BTreeMap<(String, String), BranchMeta>,
                           sim_mains: &BTreeMap<String, BranchMeta>,
                           sim_dropped: &BTreeSet<(String, String)>|
         -> Option<BranchMeta> {
            if name == MAIN_BRANCH {
                Some(
                    sim_mains
                        .get(tenant_id)
                        .cloned()
                        .or_else(|| g.main_overlays.get(tenant_id).cloned())
                        .unwrap_or_else(|| BranchMeta::new_main(tenant_id)),
                )
            } else {
                let key = (tenant_id.to_string(), name.to_string());
                if sim_dropped.contains(&key) {
                    return None;
                }
                sim_branches
                    .get(&key)
                    .cloned()
                    .or_else(|| g.branches.get(&key).cloned())
            }
        };

        for op in ops {
            match op {
                BranchPreviewOp::Create {
                    name,
                    parent,
                    tenant_id,
                } => {
                    if validate_branch_name(name).is_err()
                        || validate_tenant_id(tenant_id).is_err()
                        || name == MAIN_BRANCH
                    {
                        break;
                    }
                    if let Some(p) = parent
                        && validate_branch_name(p).is_err()
                    {
                        break;
                    }
                    let key = (tenant_id.clone(), name.clone());
                    let exists = !sim_dropped.contains(&key)
                        && (sim_branches.contains_key(&key) || g.branches.contains_key(&key));
                    if exists {
                        break;
                    }
                    let parent_name = parent.as_deref().unwrap_or(MAIN_BRANCH);
                    let parent_snapshot = if parent_name == MAIN_BRANCH {
                        sim_mains
                            .get(tenant_id)
                            .cloned()
                            .or_else(|| g.main_overlays.get(tenant_id).cloned())
                    } else {
                        let Some(pm) = load_branch(
                            parent_name,
                            tenant_id,
                            &sim_branches,
                            &sim_mains,
                            &sim_dropped,
                        ) else {
                            break;
                        };
                        Some(pm)
                    };
                    let next_depth = parent_snapshot
                        .as_ref()
                        .map_or(1, |pm| pm.lineage.len() + 1);
                    if next_depth > MAX_BRANCH_NESTING_DEPTH {
                        break;
                    }
                    sim_seq = sim_seq.saturating_add(1);
                    let internal_fork_seq = sim_seq;
                    let (
                        overlay_span_ids,
                        overlay_spans,
                        tombstone_span_ids,
                        overlay_evals,
                        overlay_table_rows,
                        span_write_seqs,
                        eval_write_seqs,
                        table_row_seqs,
                        merge_sources,
                        lineage,
                    ) = if let Some(pm) = parent_snapshot {
                        let mut lin = pm.lineage;
                        lin.push((parent_name.to_string(), internal_fork_seq));
                        (
                            pm.overlay_span_ids,
                            pm.overlay_spans,
                            pm.tombstone_span_ids,
                            pm.overlay_evals,
                            pm.overlay_table_rows,
                            pm.span_write_seqs,
                            pm.eval_write_seqs,
                            pm.table_row_seqs,
                            pm.merge_sources,
                            lin,
                        )
                    } else {
                        (
                            BTreeSet::new(),
                            BTreeMap::new(),
                            BTreeSet::new(),
                            BTreeMap::new(),
                            BTreeMap::new(),
                            BTreeMap::new(),
                            BTreeMap::new(),
                            BTreeMap::new(),
                            BTreeMap::new(),
                            vec![(MAIN_BRANCH.to_string(), internal_fork_seq)],
                        )
                    };
                    let meta = BranchMeta {
                        name: name.clone(),
                        branch_id: generate_branch_id(),
                        tenant_id: tenant_id.clone(),
                        parent_branch: parent.clone(),
                        fork_seq: 0,
                        created_at_ns: 0,
                        updated_at_ns: 0,
                        base_segment_ids: Vec::new(),
                        merkle_root_pin: [0u8; 32],
                        overlay_span_ids,
                        overlay_spans,
                        tombstone_span_ids,
                        overlay_evals,
                        overlay_table_rows,
                        description: String::new(),
                        internal_fork_seq,
                        lineage,
                        span_write_seqs,
                        eval_write_seqs,
                        table_row_seqs,
                        merged_into_seqs: BTreeMap::new(),
                        merge_sources,
                    };
                    sim_dropped.remove(&key);
                    sim_branches.insert(key, meta);
                }
                BranchPreviewOp::Drop {
                    name,
                    if_exists,
                    tenant_id,
                } => {
                    if validate_branch_name(name).is_err()
                        || validate_tenant_id(tenant_id).is_err()
                        || name == MAIN_BRANCH
                    {
                        break;
                    }
                    let key = (tenant_id.clone(), name.clone());
                    let exists = !sim_dropped.contains(&key)
                        && (sim_branches.contains_key(&key) || g.branches.contains_key(&key));
                    if !exists {
                        if *if_exists {
                            continue;
                        }
                        break;
                    }
                    sim_branches.remove(&key);
                    sim_dropped.insert(key);
                }
                BranchPreviewOp::Merge {
                    source,
                    target,
                    tenant_id,
                    policy,
                } => {
                    if validate_branch_name(source).is_err()
                        || validate_branch_name(target).is_err()
                        || validate_tenant_id(tenant_id).is_err()
                        || source == target
                    {
                        break;
                    }
                    let Some(mut src_meta) = load_branch(
                        source,
                        tenant_id,
                        &sim_branches,
                        &sim_mains,
                        &sim_dropped,
                    ) else {
                        break;
                    };
                    let Some(mut dst_meta) = load_branch(
                        target,
                        tenant_id,
                        &sim_branches,
                        &sim_mains,
                        &sim_dropped,
                    ) else {
                        break;
                    };
                    if bind_merge_tombstones(&mut src_meta, &dst_meta).is_err()
                        || bind_merge_tombstones(&mut dst_meta, &src_meta).is_err()
                    {
                        break;
                    }
                    let dst_id_key = branch_id_key(&dst_meta);
                    let src_id_key = branch_id_key(&src_meta);

                    let source_after = fork_lca_seq(&src_meta, &dst_meta)
                        .max(src_meta.merged_into_seqs.get(&dst_id_key).copied().unwrap_or(0));
                    let last_reverse = dst_meta.merged_into_seqs.get(&src_id_key).copied();
                    let target_after = source_after.max(last_reverse.unwrap_or(0));
                    let is_pending = |seq: u64| {
                        seq > source_after
                            && Some(seq) != last_reverse
                            && src_meta.merge_sources.get(&seq) != Some(&dst_id_key)
                    };

                    let mut staged_span_upserts: Vec<(String, SpanRecord)> = Vec::new();
                    let mut staged_span_tombstones: Vec<String> = Vec::new();
                    let mut staged_eval_upserts: Vec<(String, EvalRecord)> = Vec::new();
                    let mut has_conflict = false;

                    let mut src_touched_spans: BTreeSet<&str> = BTreeSet::new();
                    for (sid, &wseq) in &src_meta.span_write_seqs {
                        if is_pending(wseq) {
                            src_touched_spans.insert(sid.as_str());
                        }
                    }
                    for sid in src_meta.overlay_spans.keys() {
                        if !src_meta.span_write_seqs.contains_key(sid) {
                            src_touched_spans.insert(sid.as_str());
                        }
                    }
                    for sid in &src_meta.tombstone_span_ids {
                        if !src_meta.span_write_seqs.contains_key(sid) {
                            src_touched_spans.insert(sid.as_str());
                        }
                    }

                    for sid in src_touched_spans {
                        let src_live = src_meta.overlay_spans.get(sid);
                        let src_tomb = src_meta.tombstone_span_ids.contains(sid);
                        if src_live.is_none() && !src_tomb {
                            continue;
                        }
                        let dst_wseq = dst_meta.span_write_seqs.get(sid).copied().unwrap_or(0);
                        let dst_changed = dst_wseq > target_after;
                        if !dst_changed {
                            if let Some(sp) = src_live {
                                staged_span_upserts.push((sid.to_string(), sp.clone()));
                            } else {
                                staged_span_tombstones.push(sid.to_string());
                            }
                            continue;
                        }
                        let dst_live = dst_meta.overlay_spans.get(sid);
                        let dst_tomb = dst_meta.tombstone_span_ids.contains(sid);
                        match (src_live, src_tomb, dst_live, dst_tomb) {
                            (Some(sl), _, Some(dl), _) if spans_semantically_equal(sl, dl) => {
                                continue;
                            }
                            (None, true, None, true) => continue,
                            (Some(_), _, Some(_), _)
                            | (Some(_), _, _, true)
                            | (None, true, Some(_), _) => {
                                has_conflict = true;
                                if *policy == MergeConflictPolicy::SourceWins {
                                    if let Some(sp) = src_live {
                                        staged_span_upserts.push((sid.to_string(), sp.clone()));
                                    } else {
                                        staged_span_tombstones.push(sid.to_string());
                                    }
                                }
                            }
                            _ => {
                                if let Some(sp) = src_live {
                                    staged_span_upserts.push((sid.to_string(), sp.clone()));
                                } else {
                                    staged_span_tombstones.push(sid.to_string());
                                }
                            }
                        }
                    }

                    for (ekey, src_eval) in &src_meta.overlay_evals {
                        let src_wseq = src_meta
                            .eval_write_seqs
                            .get(ekey)
                            .copied()
                            .unwrap_or(src_meta.internal_fork_seq.saturating_add(1));
                        if !is_pending(src_wseq) {
                            continue;
                        }
                        let dst_wseq = dst_meta.eval_write_seqs.get(ekey).copied().unwrap_or(0);
                        let dst_changed = dst_wseq > target_after;
                        if !dst_changed {
                            staged_eval_upserts.push((ekey.clone(), src_eval.clone()));
                            continue;
                        }
                        if dst_meta.overlay_evals.get(ekey) == Some(src_eval) {
                            continue;
                        }
                        has_conflict = true;
                        if *policy == MergeConflictPolicy::SourceWins {
                            staged_eval_upserts.push((ekey.clone(), src_eval.clone()));
                        }
                    }

                    if *policy == MergeConflictPolicy::FailOnConflict && has_conflict {
                        break;
                    }

                    sim_seq = sim_seq.saturating_add(1);
                    let merge_seq = sim_seq;
                    let spans_merged = staged_span_upserts.len();
                    let tombstones_merged = staged_span_tombstones.len();
                    let evals_merged = staged_eval_upserts.len();

                    if !only_main_target || target.trim() == MAIN_BRANCH {
                        total_spans.extend(staged_span_upserts.iter().map(|(_, sp)| sp.clone()));
                        total_evals.extend(staged_eval_upserts.iter().map(|(_, ev)| ev.clone()));
                    }

                    let mut new_target = dst_meta;
                    if let Some(&previous) = src_meta.merged_into_seqs.get(&dst_id_key) {
                        new_target
                            .merge_sources
                            .entry(previous)
                            .or_insert_with(|| src_id_key.clone());
                    }
                    for (sid, sp) in staged_span_upserts {
                        new_target.tombstone_span_ids.remove(&sid);
                        new_target.overlay_span_ids.insert(sid.clone());
                        new_target.overlay_spans.insert(sid.clone(), sp);
                        new_target.span_write_seqs.insert(sid, merge_seq);
                    }
                    for sid in staged_span_tombstones {
                        new_target.overlay_spans.remove(&sid);
                        new_target.overlay_span_ids.remove(&sid);
                        new_target.tombstone_span_ids.insert(sid.clone());
                        new_target.span_write_seqs.insert(sid, merge_seq);
                    }
                    for (ekey, ev) in staged_eval_upserts {
                        new_target.overlay_evals.insert(ekey.clone(), ev);
                        new_target.eval_write_seqs.insert(ekey, merge_seq);
                    }
                    if spans_merged + tombstones_merged + evals_merged > 0 {
                        new_target.merge_sources.insert(merge_seq, src_id_key);
                    }
                    let merged_span_entries =
                        new_target.overlay_spans.len() + new_target.tombstone_span_ids.len();
                    if merged_span_entries > MAX_OVERLAY_SPANS_PER_BRANCH
                        || new_target.overlay_evals.len() > MAX_OVERLAY_EVALS_PER_BRANCH
                    {
                        break;
                    }

                    if target == MAIN_BRANCH {
                        sim_mains.insert(tenant_id.clone(), new_target);
                    } else {
                        sim_branches.insert((tenant_id.clone(), target.clone()), new_target);
                    }
                    src_meta.merged_into_seqs.insert(dst_id_key, merge_seq);
                    if source == MAIN_BRANCH {
                        sim_mains.insert(tenant_id.clone(), src_meta);
                    } else {
                        sim_branches.insert((tenant_id.clone(), source.clone()), src_meta);
                    }
                }
            }
        }

        Ok((total_spans, total_evals))
    }

    /// Atomically 3-way merge `source` into `target` and return both [`MergeReport`] and the
    /// delta payload applied by this commit (for materializing merges onto live `main`).
    pub fn merge_branch_with_applied(
        &self,
        source: &str,
        target: &str,
        tenant_id: &str,
        policy: MergeConflictPolicy,
    ) -> Result<BranchMergeApplied> {
        self.merge_branch_with_applied_tenants(source, tenant_id, target, tenant_id, policy)
    }

    /// Variant of [`Self::merge_branch_with_applied`] allowing `source` and `target` to resolve
    /// across a caller's canonical key and unambiguous legacy bare key.
    pub fn merge_branch_with_applied_tenants(
        &self,
        source: &str,
        source_tenant_id: &str,
        target: &str,
        target_tenant_id: &str,
        policy: MergeConflictPolicy,
    ) -> Result<BranchMergeApplied> {
        validate_branch_name(source)?;
        validate_branch_name(target)?;
        validate_tenant_id(source_tenant_id)?;
        validate_tenant_id(target_tenant_id)?;
        if source == target {
            return Err(DbError::InvalidArgument(format!(
                "cannot merge branch '{source}' into itself"
            )));
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Snapshot both source and target within their resolved tenant namespaces.
        let prev_source_opt = g.get_branch_ref(source, source_tenant_id)?.cloned();
        let mut src_meta = prev_source_opt
            .clone()
            .unwrap_or_else(|| BranchMeta::new_main(source_tenant_id));
        let prev_target_opt = g.get_branch_ref(target, target_tenant_id)?.cloned();
        let mut dst_meta = prev_target_opt
            .clone()
            .unwrap_or_else(|| BranchMeta::new_main(target_tenant_id));
        bind_merge_tombstones(&mut src_meta, &dst_meta)?;
        bind_merge_tombstones(&mut dst_meta, &src_meta)?;
        let dst_id_key = branch_id_key(&dst_meta);

        // A reverse sync tells us which target writes the source saw. It
        // cannot acknowledge pending local writes in the opposite direction.
        let src_id_key = branch_id_key(&src_meta);
        let source_after = fork_lca_seq(&src_meta, &dst_meta)
            .max(src_meta.merged_into_seqs.get(&dst_id_key).copied().unwrap_or(0));
        let last_reverse = dst_meta.merged_into_seqs.get(&src_id_key).copied();
        let target_after = source_after.max(last_reverse.unwrap_or(0));
        let is_pending = |seq: u64| {
            seq > source_after
                // Catalogs predating provenance can identify the most recent sync.
                && Some(seq) != last_reverse
                && src_meta.merge_sources.get(&seq) != Some(&dst_id_key)
        };

        // ---- PHASE 1: Pure read-only 3-way conflict analysis & merge staging ----
        let mut staged_span_upserts: Vec<(String, SpanRecord)> = Vec::new();
        let mut staged_span_tombstones: Vec<String> = Vec::new();
        let mut staged_eval_upserts: Vec<(String, EvalRecord)> = Vec::new();
        let mut staged_table_rows: BTreeMap<String, Vec<BTreeMap<String, JsonValue>>> =
            BTreeMap::new();
        let mut conflicts: Vec<MergeConflict> = Vec::new();

        // 1a. Spans (live writes + tombstones modified on `source` since the last forward merge).
        let mut src_touched_spans: BTreeSet<&str> = BTreeSet::new();
        for (sid, &wseq) in &src_meta.span_write_seqs {
            if is_pending(wseq) {
                src_touched_spans.insert(sid.as_str());
            }
        }
        // Fallback for manually constructed entries without explicit `span_write_seqs`:
        for sid in src_meta.overlay_spans.keys() {
            if !src_meta.span_write_seqs.contains_key(sid) {
                src_touched_spans.insert(sid.as_str());
            }
        }
        for sid in &src_meta.tombstone_span_ids {
            if !src_meta.span_write_seqs.contains_key(sid) {
                src_touched_spans.insert(sid.as_str());
            }
        }

        for sid in src_touched_spans {
            let src_live = src_meta.overlay_spans.get(sid);
            let src_tomb = src_meta.tombstone_span_ids.contains(sid);
            if src_live.is_none() && !src_tomb {
                continue;
            }
            let dst_wseq = dst_meta.span_write_seqs.get(sid).copied().unwrap_or(0);
            let dst_changed = dst_wseq > target_after;

            if !dst_changed {
                if let Some(sp) = src_live {
                    staged_span_upserts.push((sid.to_string(), sp.clone()));
                } else {
                    staged_span_tombstones.push(sid.to_string());
                }
                continue;
            }

            // Both source and target modified `sid` since the last forward merge — check convergence!
            let dst_live = dst_meta.overlay_spans.get(sid);
            let dst_tomb = dst_meta.tombstone_span_ids.contains(sid);
            let conflict_kind = match (src_live, src_tomb, dst_live, dst_tomb) {
                (Some(sl), _, Some(dl), _) if spans_semantically_equal(sl, dl) => continue,
                (None, true, None, true) => continue,
                (Some(_), _, Some(_), _) => ConflictKind::SpanWriteWrite,
                (Some(_), _, _, true) => ConflictKind::SpanModifyDelete,
                (None, true, Some(_), _) => ConflictKind::SpanDeleteModify,
                _ => {
                    // Target recorded a write_seq without a conflicting live/tombstone state.
                    if let Some(sp) = src_live {
                        staged_span_upserts.push((sid.to_string(), sp.clone()));
                    } else {
                        staged_span_tombstones.push(sid.to_string());
                    }
                    continue;
                }
            };

            let resolution = match policy {
                MergeConflictPolicy::FailOnConflict => "aborted".to_string(),
                MergeConflictPolicy::SourceWins => {
                    if let Some(sp) = src_live {
                        staged_span_upserts.push((sid.to_string(), sp.clone()));
                    } else {
                        staged_span_tombstones.push(sid.to_string());
                    }
                    "source_wins".to_string()
                }
                MergeConflictPolicy::TargetWins => "target_wins".to_string(),
            };
            conflicts.push(MergeConflict {
                kind: conflict_kind,
                key: sid.to_string(),
                resolution,
            });
        }

        // 1b. Evals modified on `source` since the last forward merge.
        for (ekey, src_eval) in &src_meta.overlay_evals {
            let src_wseq = src_meta
                .eval_write_seqs
                .get(ekey)
                .copied()
                .unwrap_or(src_meta.internal_fork_seq.saturating_add(1));
            if !is_pending(src_wseq) {
                continue;
            }
            let dst_wseq = dst_meta.eval_write_seqs.get(ekey).copied().unwrap_or(0);
            let dst_changed = dst_wseq > target_after;

            if !dst_changed {
                staged_eval_upserts.push((ekey.clone(), src_eval.clone()));
                continue;
            }

            if dst_meta.overlay_evals.get(ekey) == Some(src_eval) {
                continue; // Convergent write — not a conflict.
            }

            let resolution = match policy {
                MergeConflictPolicy::FailOnConflict => "aborted".to_string(),
                MergeConflictPolicy::SourceWins => {
                    staged_eval_upserts.push((ekey.clone(), src_eval.clone()));
                    "source_wins".to_string()
                }
                MergeConflictPolicy::TargetWins => "target_wins".to_string(),
            };
            conflicts.push(MergeConflict {
                kind: ConflictKind::EvalWriteWrite,
                key: ekey.clone(),
                resolution,
            });
        }

        // 1c. Custom-table rows appended on `source` since the last forward merge.
        let mut table_rows_merged = 0usize;
        for (tname, rows) in &src_meta.overlay_table_rows {
            let seqs = src_meta.table_row_seqs.get(tname);
            let mut to_append = Vec::new();
            for (idx, row) in rows.iter().enumerate() {
                let rseq = seqs
                    .and_then(|v| v.get(idx).copied())
                    .unwrap_or(src_meta.internal_fork_seq.saturating_add(1));
                if is_pending(rseq) {
                    to_append.push(row.clone());
                }
            }
            if !to_append.is_empty() {
                table_rows_merged += to_append.len();
                staged_table_rows.insert(tname.clone(), to_append);
            }
        }

        // ATOMIC CONFLICT ABORT GATE — zero state modified!
        if policy == MergeConflictPolicy::FailOnConflict && !conflicts.is_empty() {
            let first = &conflicts[0];
            return Err(DbError::InvalidArgument(format!(
                "merge conflict: {} 3-way conflict(s) merging '{}' into '{}' (first: {} on '{}')",
                conflicts.len(),
                source,
                target,
                first.kind.as_str(),
                first.key
            )));
        }

        // ---- PHASE 2: Atomic Commit & Persist (with full in-memory rollback on I/O/KMS error) ----
        let merge_seq = g.next_seq();
        let now = now_unix_nanos() as i64;
        let spans_merged = staged_span_upserts.len();
        let tombstones_merged = staged_span_tombstones.len();
        let evals_merged = staged_eval_upserts.len();

        let applied_spans: Vec<SpanRecord> = staged_span_upserts.iter().map(|(_, sp)| sp.clone()).collect();
        let applied_tombstones: Vec<String> = staged_span_tombstones.clone();
        let applied_evals: Vec<EvalRecord> = staged_eval_upserts.iter().map(|(_, ev)| ev.clone()).collect();
        let applied_table_rows: BTreeMap<String, Vec<BTreeMap<String, JsonValue>>> = staged_table_rows.clone();

        let mut new_target = dst_meta;
        // Preserve the last known origin from a catalog written before
        // merge_sources existed, before the next merge replaces its receipt.
        if let Some(&previous) = src_meta.merged_into_seqs.get(&dst_id_key) {
            new_target.merge_sources.entry(previous).or_insert_with(|| src_id_key.clone());
        }
        for (sid, sp) in staged_span_upserts {
            new_target.tombstone_span_ids.remove(&sid);
            new_target.overlay_span_ids.insert(sid.clone());
            new_target.overlay_spans.insert(sid.clone(), sp);
            new_target.span_write_seqs.insert(sid, merge_seq);
        }
        for sid in staged_span_tombstones {
            new_target.overlay_spans.remove(&sid);
            new_target.overlay_span_ids.remove(&sid);
            new_target.tombstone_span_ids.insert(sid.clone());
            new_target.span_write_seqs.insert(sid, merge_seq);
        }
        for (ekey, ev) in staged_eval_upserts {
            new_target.overlay_evals.insert(ekey.clone(), ev);
            new_target.eval_write_seqs.insert(ekey, merge_seq);
        }
        for (tname, rows) in staged_table_rows {
            let added_n = rows.len();
            let dst_rows = new_target
                .overlay_table_rows
                .entry(tname.clone())
                .or_default();
            let dst_seqs = new_target.table_row_seqs.entry(tname).or_default();
            if dst_seqs.len() < dst_rows.len() {
                dst_seqs.resize(dst_rows.len(), new_target.internal_fork_seq);
            }
            dst_rows.extend(rows);
            dst_seqs.extend(std::iter::repeat_n(merge_seq, added_n));
        }
        if spans_merged + tombstones_merged + evals_merged + table_rows_merged > 0 {
            new_target.merge_sources.insert(merge_seq, src_id_key);
        }
        // Bound provenance growth for frequently relabelled keys. Rows
        // retain their source for as long as the row remains in the overlay.
        if new_target.merge_sources.len() >= 64 {
            let live: HashSet<u64> = new_target.span_write_seqs.values()
                .chain(new_target.eval_write_seqs.values())
                .chain(new_target.table_row_seqs.values().flatten())
                .copied()
                .collect();
            new_target.merge_sources.retain(|seq, _| live.contains(seq));
        }
        new_target.updated_at_ns = now;

        // Enforce branch overlay caps before committing into catalog state!
        let merged_span_entries = new_target.overlay_spans.len() + new_target.tombstone_span_ids.len();
        if merged_span_entries > MAX_OVERLAY_SPANS_PER_BRANCH {
            return Err(DbError::ResourceExhausted(format!(
                "merged branch '{target}' overlay spans ({merged_span_entries}) exceed MAX_OVERLAY_SPANS_PER_BRANCH ({MAX_OVERLAY_SPANS_PER_BRANCH})"
            )));
        }
        if new_target.overlay_evals.len() > MAX_OVERLAY_EVALS_PER_BRANCH {
            return Err(DbError::ResourceExhausted(format!(
                "merged branch '{target}' overlay evals ({}) exceed MAX_OVERLAY_EVALS_PER_BRANCH ({MAX_OVERLAY_EVALS_PER_BRANCH})",
                new_target.overlay_evals.len()
            )));
        }
        let merged_table_rows: usize = new_target.overlay_table_rows.values().map(Vec::len).sum();
        if merged_table_rows > MAX_OVERLAY_TABLE_ROWS_PER_BRANCH {
            return Err(DbError::ResourceExhausted(format!(
                "merged branch '{target}' overlay table rows ({merged_table_rows}) exceed MAX_OVERLAY_TABLE_ROWS_PER_BRANCH ({MAX_OVERLAY_TABLE_ROWS_PER_BRANCH})"
            )));
        }

        // If merging into a non-main branch, union any additional pinned segments & update refcounts.
        let mut newly_pinned_segs: Vec<u64> = Vec::new();
        if target != MAIN_BRANCH {
            let old_set: HashSet<u64> = new_target.base_segment_ids.iter().copied().collect();
            for &seg_id in &src_meta.base_segment_ids {
                if !old_set.contains(&seg_id) {
                    newly_pinned_segs.push(seg_id);
                }
            }
            if !newly_pinned_segs.is_empty() {
                new_target.base_segment_ids =
                    union_segment_ids(&new_target.base_segment_ids, &newly_pinned_segs);
                g.pin_segments(&newly_pinned_segs);
            }
        }

        if target == MAIN_BRANCH {
            g.main_overlays
                .insert(target_tenant_id.to_string(), new_target);
        } else {
            g.branches
                .insert((target_tenant_id.to_string(), target.to_string()), new_target);
        }

        // Record `merged_into_seqs` keyed by target's unique `branch_id_hex` (or sentinel for "main").
        // Materializes "main" overlay if `source == MAIN_BRANCH` so reverse `exp -> main` merges see exact LCA!
        g.get_branch_mut(source, source_tenant_id)?
            .merged_into_seqs
            .insert(dst_id_key, merge_seq);

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            // Full rollback on persist failure!
            restore_branch_snapshot(&mut g, target, target_tenant_id, prev_target_opt);
            restore_branch_snapshot(&mut g, source, source_tenant_id, prev_source_opt);
            if !newly_pinned_segs.is_empty() {
                g.unpin_segments(&newly_pinned_segs);
            }
            return Err(e);
        }

        let conflicts_detected = conflicts.len();
        Ok(BranchMergeApplied {
            report: MergeReport {
                source_branch: source.to_string(),
                target_branch: target.to_string(),
                tenant_id: target_tenant_id.to_string(),
                policy,
                merge_seq,
                spans_merged,
                tombstones_merged,
                evals_merged,
                table_rows_merged,
                conflicts_detected,
                conflicts_resolved: conflicts_detected,
                conflicts,
            },
            upserted_spans: applied_spans,
            tombstoned_span_keys: applied_tombstones,
            upserted_evals: applied_evals,
            appended_table_rows: applied_table_rows,
        })
    }

    // =========================================================================
    // Branch Drop & Immutable Segment GC Safety Guards
    // =========================================================================

    /// Drop an active branch within `tenant_id`, update immutable segment pin refcounts,
    /// and return `unpinned_segment_ids` whose global pin count reached `0` (safe for GC!).
    ///
    /// Always rejects dropping `"main"`.
    pub fn drop_branch(&self, name: &str, tenant_id: &str) -> Result<DropBranchReport> {
        validate_branch_name(name)?;
        validate_tenant_id(tenant_id)?;
        if name == MAIN_BRANCH {
            return Err(DbError::InvalidArgument(
                "cannot drop protected root branch 'main'".into(),
            ));
        }

        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let key = (tenant_id.to_string(), name.to_string());
        let removed = g.branches.remove(&key).ok_or_else(|| {
            DbError::NotFound(format!(
                "branch '{name}' not found for tenant '{tenant_id}'"
            ))
        })?;

        let dropped_id_key = branch_id_key(&removed);
        let released_segment_ids = removed.base_segment_ids.clone();
        let unpinned_segment_ids = g.unpin_segments(&released_segment_ids);

        // Purge stale `merged_into_seqs` references pointing to the dropped branch's `branch_id`
        // (or legacy name) across all surviving branches of this tenant, recording them for rollback.
        let mut purged_main: Vec<(String, u64)> = Vec::new();
        if let Some(main_meta) = g.main_overlays.get_mut(tenant_id) {
            if let Some(v) = main_meta.merged_into_seqs.remove(&dropped_id_key) {
                purged_main.push((dropped_id_key.clone(), v));
            }
            if dropped_id_key != name
                && let Some(v) = main_meta.merged_into_seqs.remove(name)
            {
                purged_main.push((name.to_string(), v));
            }
        }
        let mut purged_branches: Vec<(String, String, u64)> = Vec::new();
        for ((t, bname), meta) in g
            .branches
            .range_mut((tenant_id.to_string(), String::new())..)
            .take_while(|((t, _), _)| t == tenant_id)
        {
            let _ = t;
            if let Some(v) = meta.merged_into_seqs.remove(&dropped_id_key) {
                purged_branches.push((bname.clone(), dropped_id_key.clone(), v));
            }
            if dropped_id_key != name
                && let Some(v) = meta.merged_into_seqs.remove(name)
            {
                purged_branches.push((bname.clone(), name.to_string(), v));
            }
        }

        if let Err(e) = self.maybe_persist_locked(&mut g) {
            // Rollback removal, refcounts, and purged `merged_into_seqs` on persist failure!
            if let Some(main_meta) = g.main_overlays.get_mut(tenant_id) {
                for (mk, mv) in purged_main {
                    main_meta.merged_into_seqs.insert(mk, mv);
                }
            }
            for (bname, mk, mv) in purged_branches {
                if let Some(meta) = g.branches.get_mut(&(tenant_id.to_string(), bname)) {
                    meta.merged_into_seqs.insert(mk, mv);
                }
            }
            g.pin_segments(&released_segment_ids);
            g.branches.insert(key, removed);
            return Err(e);
        }

        Ok(DropBranchReport {
            dropped_branch: name.to_string(),
            tenant_id: tenant_id.to_string(),
            branch_id: removed.branch_id,
            released_segment_ids,
            unpinned_segment_ids,
            remaining_branch_count: g.branches.len(),
        })
    }

    /// Return a snapshot of global immutable segment pin reference counts (`seg_id -> active_branch_count`).
    pub fn pinned_segment_refcounts(&self) -> HashMap<u64, usize> {
        self.inner
            .read()
            .map(|g| g.segment_refcounts.clone())
            .unwrap_or_default()
    }

    /// Critical GC / Compactor safety guard: returns `true` if ANY active branch (across any
    /// tenant) currently pins immutable `.tseg`/`.ctseg` segment `seg_id`.
    ///
    /// Compaction and retention MUST NOT delete `seg_id` while `is_segment_pinned(seg_id)` is `true`!
    #[inline]
    pub fn is_segment_pinned(&self, seg_id: u64) -> bool {
        self.inner
            .read()
            .map(|g| g.segment_refcounts.get(&seg_id).copied().unwrap_or(0) > 0)
            .unwrap_or(true) // Fail-safe: never allow GC if lock is poisoned!
    }

    /// Return the catalog's current `catalog_seq` if the branch catalog has ever been used
    /// (`catalog_seq > 0` or any branch / main-overlay entry exists). Returns `None` for stores
    /// that have never used branches so they emit no branch-overlay purge markers and remain
    /// openable by `v1.13.2`.
    pub fn catalog_seq_if_used(&self) -> Result<Option<u64>> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let used = g.catalog_seq > 0 || !g.branches.is_empty() || !g.main_overlays.is_empty();
        Ok(used.then_some(g.catalog_seq))
    }

    /// Ensure `catalog_seq >= min_seq` and persist when `persist` is `true` so subsequent branch
    /// writes receive `write_seq > min_seq` after replaying a branch-overlay purge marker.
    pub fn raise_catalog_seq_at_least(&self, min_seq: u64, persist: bool) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if min_seq > g.catalog_seq {
            g.catalog_seq = min_seq;
            if persist {
                let do_fsync = matches!(g.persist_mode, BranchPersistMode::AtomicFsync);
                self.persist_locked(&mut g, do_fsync)?;
            } else {
                g.dirty = true;
            }
        }
        Ok(())
    }

    /// Returns `true` if any branch (or main overlay) holds overlay spans, overlay evals, or
    /// span tombstones.
    pub fn has_any_overlays(&self) -> bool {
        self.inner
            .read()
            .map(|g| {
                g.branches
                    .values()
                    .chain(g.main_overlays.values())
                    .any(|m| {
                        !m.overlay_spans.is_empty()
                            || !m.overlay_evals.is_empty()
                            || !m.tombstone_span_ids.is_empty()
                    })
            })
            .unwrap_or(true) // Fail-closed: let erasure enter the write lock and surface LockPoisoned.
    }

    /// Returns `true` if any branch or main overlay within `allowed_tenants` (`None` = all
    /// tenants) holds overlay spans, overlay evals, or trace-matching tombstones for `trace_id`.
    pub fn has_trace_overlay_in_tenants(
        &self,
        trace_id: &TraceId,
        allowed_tenants: Option<&[&str]>,
    ) -> Result<bool> {
        if trace_id.is_zero() {
            return Ok(false);
        }
        if let Some(allowed) = allowed_tenants
            && allowed.is_empty()
        {
            return Ok(false);
        }
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let tenant_matches = |tenant_id: &str| {
            allowed_tenants.is_none_or(|allowed| allowed.contains(&tenant_id))
        };
        for meta in g.branches.values().chain(g.main_overlays.values()) {
            if !tenant_matches(&meta.tenant_id) {
                continue;
            }
            if meta.overlay_spans.values().any(|sp| sp.trace_id == *trace_id)
                || meta.overlay_evals.values().any(|ev| ev.trace_id == *trace_id)
                || meta.tombstone_span_ids.iter().any(|k| {
                    decode_span_overlay_key(k).is_some_and(|(tid_str, _)| {
                        let (tid, _) = TraceId::parse_lossless(&tid_str);
                        tid == *trace_id
                    })
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns `true` if any branch (or main overlay) holds overlay evals.
    pub fn has_any_overlay_evals(&self) -> bool {
        self.inner
            .read()
            .map(|g| {
                g.branches
                    .values()
                    .chain(g.main_overlays.values())
                    .any(|m| !m.overlay_evals.is_empty())
            })
            .unwrap_or(true) // Fail-closed: let erasure enter the write lock and surface LockPoisoned.
    }

    /// Collect all non-zero trace IDs of overlay spans matching `matches_span` across every
    /// branch in every tenant.
    pub fn matching_overlay_span_traces<F>(&self, matches_span: F) -> Result<HashSet<TraceId>>
    where
        F: Fn(&SpanRecord) -> bool,
    {
        self.matching_overlay_span_traces_with_options(matches_span, None, None)
    }

    /// Collect all non-zero trace IDs of overlay spans matching `matches_span`, optionally
    /// restricted to `allowed_tenants` and rows with `write_seq <= max_write_seq`.
    pub fn matching_overlay_span_traces_with_options<F>(
        &self,
        matches_span: F,
        allowed_tenants: Option<&[&str]>,
        max_write_seq: Option<u64>,
    ) -> Result<HashSet<TraceId>>
    where
        F: Fn(&SpanRecord) -> bool,
    {
        if let Some(allowed) = allowed_tenants
            && allowed.is_empty()
        {
            return Ok(HashSet::new());
        }
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let tenant_matches = |tenant_id: &str| {
            allowed_tenants.is_none_or(|allowed| allowed.contains(&tenant_id))
        };
        let mut traces = HashSet::new();
        for meta in g.branches.values().chain(g.main_overlays.values()) {
            if !tenant_matches(&meta.tenant_id) {
                continue;
            }
            for (k, sp) in &meta.overlay_spans {
                let wseq = meta.span_write_seqs.get(k).copied().unwrap_or(0);
                if max_write_seq.is_some_and(|cap| wseq > cap) {
                    continue;
                }
                if !sp.trace_id.is_zero() && matches_span(sp) {
                    traces.insert(sp.trace_id);
                }
            }
        }
        Ok(traces)
    }

    /// Erase matching overlay spans and linked overlay evals from every branch in every tenant
    /// and durably persist the catalog before returning.
    ///
    /// When `max_updated_at_ns` is `Some(ts)`, only branches whose `updated_at_ns <= ts` are
    /// inspected.
    pub fn purge_user_overlays<F>(
        &self,
        matches_span: F,
        exclusive_traces: &HashSet<TraceId>,
        erased_spans: &HashSet<(TraceId, SpanId)>,
        max_updated_at_ns: Option<i64>,
    ) -> Result<(usize, usize)>
    where
        F: Fn(&SpanRecord) -> bool,
    {
        self.purge_user_overlays_with_options(
            matches_span,
            exclusive_traces,
            erased_spans,
            None,
            max_updated_at_ns,
            None,
            true,
        )
    }

    /// Erase matching overlay spans and linked overlay evals, optionally restricted to
    /// `allowed_tenants` and rows whose `write_seq <= max_write_seq`, persisting atomically when
    /// `persist` is true and rolling back in-memory state on I/O error.
    #[allow(clippy::too_many_arguments)]
    pub fn purge_user_overlays_with_options<F>(
        &self,
        matches_span: F,
        exclusive_traces: &HashSet<TraceId>,
        erased_spans: &HashSet<(TraceId, SpanId)>,
        allowed_tenants: Option<&[&str]>,
        max_updated_at_ns: Option<i64>,
        max_write_seq: Option<u64>,
        persist: bool,
    ) -> Result<(usize, usize)>
    where
        F: Fn(&SpanRecord) -> bool,
    {
        if let Some(allowed) = allowed_tenants
            && allowed.is_empty()
        {
            return Ok((0, 0));
        }
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let now = now_unix_nanos() as i64;
        let mut spans_removed = 0usize;
        let mut evals_removed = 0usize;
        let mut prev_branches: Vec<((String, String), BranchMeta)> = Vec::new();
        let mut prev_main: Vec<(String, BranchMeta)> = Vec::new();

        let scrub_meta = |meta: &mut BranchMeta| -> (usize, usize) {
            if let Some(cap_ns) = max_updated_at_ns
                && meta.updated_at_ns > cap_ns
            {
                return (0, 0);
            }
            let mut local_erased_span_keys: Vec<String> = Vec::new();
            let mut local_erased_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
            let mut local_other_user_traces: HashSet<TraceId> = HashSet::new();
            for (k, sp) in &meta.overlay_spans {
                if matches_span(sp) {
                    let wseq = meta.span_write_seqs.get(k).copied().unwrap_or(0);
                    if max_write_seq.is_none_or(|cap| wseq <= cap) {
                        local_erased_span_keys.push(k.clone());
                        if !sp.trace_id.is_zero() && !sp.span_id.is_zero() {
                            local_erased_spans.insert((sp.trace_id, sp.span_id));
                        }
                    }
                } else if !sp.trace_id.is_zero() && !sp.is_lww_deleted() {
                    local_other_user_traces.insert(sp.trace_id);
                }
            }
            let mut local_erased_eval_keys: Vec<String> = Vec::new();
            for (ek, ev) in &meta.overlay_evals {
                let wseq = meta.eval_write_seqs.get(ek).copied().unwrap_or(0);
                if max_write_seq.is_some_and(|cap| wseq > cap) {
                    continue;
                }
                let matched = if let Some(sid) = ev.span_id {
                    erased_spans.contains(&(ev.trace_id, sid))
                        || local_erased_spans.contains(&(ev.trace_id, sid))
                } else {
                    !ev.trace_id.is_zero()
                        && exclusive_traces.contains(&ev.trace_id)
                        && !local_other_user_traces.contains(&ev.trace_id)
                };
                if matched {
                    local_erased_eval_keys.push(ek.clone());
                }
            }
            let s_cnt = local_erased_span_keys.len();
            let e_cnt = local_erased_eval_keys.len();
            if s_cnt > 0 || e_cnt > 0 {
                for k in local_erased_span_keys {
                    meta.overlay_spans.remove(&k);
                    meta.overlay_span_ids.remove(&k);
                    meta.span_write_seqs.remove(&k);
                }
                for ek in local_erased_eval_keys {
                    meta.overlay_evals.remove(&ek);
                    meta.eval_write_seqs.remove(&ek);
                }
                meta.updated_at_ns = now;
            }
            (s_cnt, e_cnt)
        };

        let tenant_matches = |tenant_id: &str| {
            allowed_tenants.is_none_or(|allowed| allowed.contains(&tenant_id))
        };
        for (k, meta) in &mut g.branches {
            if !tenant_matches(&k.0) {
                continue;
            }
            let snap = meta.clone();
            let (s_cnt, e_cnt) = scrub_meta(meta);
            if s_cnt > 0 || e_cnt > 0 {
                prev_branches.push((k.clone(), snap));
                spans_removed += s_cnt;
                evals_removed += e_cnt;
            }
        }
        for (k, meta) in &mut g.main_overlays {
            if !tenant_matches(k) {
                continue;
            }
            let snap = meta.clone();
            let (s_cnt, e_cnt) = scrub_meta(meta);
            if s_cnt > 0 || e_cnt > 0 {
                prev_main.push((k.clone(), snap));
                spans_removed += s_cnt;
                evals_removed += e_cnt;
            }
        }

        if (spans_removed > 0 || evals_removed > 0) && persist {
            g.dirty = true;
            if let Err(err) = self.persist_locked(&mut g, true) {
                for (k, snap) in prev_branches {
                    g.branches.insert(k, snap);
                }
                for (k, snap) in prev_main {
                    g.main_overlays.insert(k, snap);
                }
                return Err(err);
            }
        }
        Ok((spans_removed, evals_removed))
    }

    /// Erase all overlay spans, overlay evals, and trace-matching tombstones for `trace_id`
    /// across every branch in every tenant and durably persist the catalog before returning.
    pub fn purge_trace_overlays(
        &self,
        trace_id: &TraceId,
        max_updated_at_ns: Option<i64>,
    ) -> Result<(usize, usize)> {
        self.purge_trace_overlays_with_options(trace_id, None, max_updated_at_ns, None, true)
    }

    /// Erase overlay spans, overlay evals, and trace-matching tombstones for `trace_id`,
    /// optionally restricted to `allowed_tenants` and rows whose `write_seq <= max_write_seq`,
    /// persisting atomically when `persist` is true and rolling back in-memory state on I/O error.
    pub fn purge_trace_overlays_with_options(
        &self,
        trace_id: &TraceId,
        allowed_tenants: Option<&[&str]>,
        max_updated_at_ns: Option<i64>,
        max_write_seq: Option<u64>,
        persist: bool,
    ) -> Result<(usize, usize)> {
        if trace_id.is_zero() {
            return Ok((0, 0));
        }
        if let Some(allowed) = allowed_tenants
            && allowed.is_empty()
        {
            return Ok((0, 0));
        }
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let now = now_unix_nanos() as i64;
        let mut spans_removed = 0usize;
        let mut evals_removed = 0usize;
        let mut tombstones_removed = 0usize;
        let mut prev_branches: Vec<((String, String), BranchMeta)> = Vec::new();
        let mut prev_main: Vec<(String, BranchMeta)> = Vec::new();

        let scrub_meta = |meta: &mut BranchMeta| -> (usize, usize, usize) {
            if let Some(cap_ns) = max_updated_at_ns
                && meta.updated_at_ns > cap_ns
            {
                return (0, 0, 0);
            }
            let span_keys: Vec<String> = meta
                .overlay_spans
                .iter()
                .filter(|(k, sp)| {
                    sp.trace_id == *trace_id
                        && max_write_seq
                            .is_none_or(|cap| meta.span_write_seqs.get(*k).copied().unwrap_or(0) <= cap)
                })
                .map(|(k, _)| k.clone())
                .collect();
            let tomb_keys: Vec<String> = meta
                .tombstone_span_ids
                .iter()
                .filter_map(|k| {
                    let wseq = meta.span_write_seqs.get(k).copied().unwrap_or(0);
                    if max_write_seq.is_some_and(|cap| wseq > cap) {
                        return None;
                    }
                    decode_span_overlay_key(k).and_then(|(tid_str, _)| {
                        let (tid, _) = TraceId::parse_lossless(&tid_str);
                        (tid == *trace_id).then(|| k.clone())
                    })
                })
                .collect();
            let eval_keys: Vec<String> = meta
                .overlay_evals
                .iter()
                .filter(|(k, ev)| {
                    ev.trace_id == *trace_id
                        && max_write_seq
                            .is_none_or(|cap| meta.eval_write_seqs.get(*k).copied().unwrap_or(0) <= cap)
                })
                .map(|(k, _)| k.clone())
                .collect();
            let s_cnt = span_keys.len();
            let t_cnt = tomb_keys.len();
            let e_cnt = eval_keys.len();
            if s_cnt > 0 || t_cnt > 0 || e_cnt > 0 {
                for k in span_keys {
                    meta.overlay_spans.remove(&k);
                    meta.overlay_span_ids.remove(&k);
                    meta.span_write_seqs.remove(&k);
                }
                for k in tomb_keys {
                    meta.tombstone_span_ids.remove(&k);
                    meta.span_write_seqs.remove(&k);
                }
                for k in eval_keys {
                    meta.overlay_evals.remove(&k);
                    meta.eval_write_seqs.remove(&k);
                }
                meta.updated_at_ns = now;
            }
            (s_cnt, e_cnt, t_cnt)
        };

        let tenant_matches = |tenant_id: &str| {
            allowed_tenants.is_none_or(|allowed| allowed.contains(&tenant_id))
        };
        for (k, meta) in &mut g.branches {
            if !tenant_matches(&k.0) {
                continue;
            }
            let snap = meta.clone();
            let (s_cnt, e_cnt, t_cnt) = scrub_meta(meta);
            if s_cnt > 0 || e_cnt > 0 || t_cnt > 0 {
                prev_branches.push((k.clone(), snap));
                spans_removed += s_cnt;
                evals_removed += e_cnt;
                tombstones_removed += t_cnt;
            }
        }
        for (k, meta) in &mut g.main_overlays {
            if !tenant_matches(k) {
                continue;
            }
            let snap = meta.clone();
            let (s_cnt, e_cnt, t_cnt) = scrub_meta(meta);
            if s_cnt > 0 || e_cnt > 0 || t_cnt > 0 {
                prev_main.push((k.clone(), snap));
                spans_removed += s_cnt;
                evals_removed += e_cnt;
                tombstones_removed += t_cnt;
            }
        }

        if (spans_removed > 0 || evals_removed > 0 || tombstones_removed > 0) && persist {
            g.dirty = true;
            if let Err(err) = self.persist_locked(&mut g, true) {
                for (k, snap) in prev_branches {
                    g.branches.insert(k, snap);
                }
                for (k, snap) in prev_main {
                    g.main_overlays.insert(k, snap);
                }
                return Err(err);
            }
        }
        Ok((spans_removed, evals_removed))
    }
}

fn restore_branch_snapshot(
    g: &mut BranchCatalogInner,
    branch: &str,
    tenant_id: &str,
    prev: Option<BranchMeta>,
) {
    if branch == MAIN_BRANCH {
        match prev {
            Some(m) => {
                g.main_overlays.insert(tenant_id.to_string(), m);
            }
            None => {
                g.main_overlays.remove(tenant_id);
            }
        }
    } else if let Some(m) = prev {
        g.branches
            .insert((tenant_id.to_string(), branch.to_string()), m);
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::CipherSuite;

    fn sample_span(span_hex: &str, trace_hex: &str, output: &str) -> SpanRecord {
        Span {
            trace_id: TraceId::from_hex(trace_hex).unwrap(),
            span_id: SpanId::from_hex(span_hex).unwrap(),
            name: "llm_call".into(),
            output_text: output.into(),
            cost_usd: 0.01,
            ..Span::default()
        }
    }

    fn sample_eval(trace_hex: &str, metric: &str, score: f64) -> EvalRecord {
        EvalScore {
            score_id: format!("sc_{trace_hex}_{metric}"),
            trace_id: TraceId::from_hex(trace_hex).unwrap(),
            span_id: None,
            name: metric.into(),
            value_num: Some(score),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: "unit".into(),
            experiment_id: "exp1".into(),
            dataset_item_id: "item1".into(),
            created_ns: 1_000,
            version_ns: 1_000,
        }
    }

    #[test]
    fn unit_branch_name_validation_and_injection_guard() {
        for valid in [
            "main",
            "exp/grpo-v4",
            "release/v1.9.0",
            "user_1/run.42-alpha",
            "a",
        ] {
            assert!(validate_branch_name(valid).is_ok(), "should accept {valid}");
        }
        let too_long = "a".repeat(MAX_BRANCH_NAME_LEN + 1);
        for invalid in [
            "",
            ".",
            "..",
            "../etc/passwd",
            "exp/../main",
            "a..b",
            "/leading",
            "trailing/",
            "a//b",
            "bad space",
            "bad\nline",
            "bad\0nul",
            "bad\\slash",
            "exp;DROP TABLE spans",
            too_long.as_str(),
        ] {
            assert!(
                validate_branch_name(invalid).is_err(),
                "should reject {invalid:?}"
            );
        }
    }

    #[test]
    fn unit_lca_and_3way_conflict_detection() {
        let cat = BranchCatalog::in_memory();
        let tid = "0102030405060708090a0b0c0d0e0f10";
        let s1 = "0000000000000001";
        let s2 = "0000000000000002";

        // Pre-fork write on main
        cat.write_span_to_branch(MAIN_BRANCH, "t1", sample_span(s1, tid, "v0"))
            .unwrap();

        cat.create_branch("exp-a", Some(MAIN_BRANCH), "t1", 10, vec![1, 2], [7u8; 32], "a")
            .unwrap();

        // Only exp-a modifies s1 -> clean fast-forward merge into main!
        cat.write_span_to_branch("exp-a", "t1", sample_span(s1, tid, "v1-a"))
            .unwrap();
        let rep = cat
            .merge_branch("exp-a", MAIN_BRANCH, "t1", MergeConflictPolicy::FailOnConflict)
            .unwrap();
        assert_eq!(rep.spans_merged, 1);
        assert_eq!(rep.conflicts_detected, 0);

        // Now BOTH exp-a and main modify s2 after the previous merge -> true conflict!
        cat.write_span_to_branch("exp-a", "t1", sample_span(s2, tid, "from-a"))
            .unwrap();
        cat.write_span_to_branch(MAIN_BRANCH, "t1", sample_span(s2, tid, "from-main"))
            .unwrap();

        let err = cat
            .merge_branch("exp-a", MAIN_BRANCH, "t1", MergeConflictPolicy::FailOnConflict)
            .unwrap_err();
        assert!(err.to_string().contains("merge conflict"));

        // Verify main stayed untouched ("from-main")!
        let main_view = cat.resolve_branch_view(MAIN_BRANCH, "t1", &[], &[]).unwrap();
        let m_s2 = main_view
            .spans
            .iter()
            .find(|s| s.display_span_id() == s2)
            .unwrap();
        assert_eq!(m_s2.output_text, "from-main");

        // Resolve via SourceWins
        let rep2 = cat
            .merge_branch("exp-a", MAIN_BRANCH, "t1", MergeConflictPolicy::SourceWins)
            .unwrap();
        assert_eq!(rep2.conflicts_detected, 1);
        assert_eq!(rep2.conflicts_resolved, 1);
        let main_view2 = cat.resolve_branch_view(MAIN_BRANCH, "t1", &[], &[]).unwrap();
        let m_s2_after = main_view2
            .spans
            .iter()
            .find(|s| s.display_span_id() == s2)
            .unwrap();
        assert_eq!(m_s2_after.output_text, "from-a");
    }

    #[test]
    fn unit_tae3_kms_roundtrip_and_lock_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_branch_unit_tae3_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let kr = KeyRing::new(1, [0x42u8; 32])
            .with_cipher_suite(CipherSuite::CascadeAes256GcmXChaCha20);
        let cat = BranchCatalog::open(&dir, Some(kr.clone())).unwrap();
        let tid = "11111111111111111111111111111111";
        cat.create_branch(
            "secret/grpo",
            Some(MAIN_BRANCH),
            "tenant-k",
            55,
            vec![10, 20],
            [0xAB; 32],
            "TOP_SECRET_BRANCH_DESC",
        )
        .unwrap();
        cat.write_eval_to_branch("secret/grpo", "tenant-k", sample_eval(tid, "accuracy", 0.93))
            .unwrap();

        let disk_bytes = fs::read(cat.catalog_path().unwrap()).unwrap();
        assert_eq!(&disk_bytes[..4], b"TAE3", "must seal with TAE3 envelope");
        assert!(
            !disk_bytes
                .windows(b"TOP_SECRET_BRANCH_DESC".len())
                .any(|w| w == b"TOP_SECRET_BRANCH_DESC"),
            "plaintext secret must never appear on disk"
        );

        // Lock KeyRing -> writes must fail closed and NOT downgrade to plaintext!
        kr.lock_and_zeroize().unwrap();
        let lock_err = cat
            .create_branch("after-lock", Some(MAIN_BRANCH), "tenant-k", 56, vec![], [0; 32], "")
            .unwrap_err();
        assert!(matches!(lock_err, DbError::PermissionDenied(_)));
        assert_eq!(cat.branch_count(), 1, "failed persist must roll back in memory");

        let _ = fs::remove_dir_all(&dir);
    }
}
