//! Core AI Agent Span, ChatMessage, ToolCall, and SpanEvent data models.
//! Aligns with OpenTelemetry GenAI, MCP, and OpenInference semantic conventions.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::codec::json::{self, JsonValue};
use crate::codec::varint;
use crate::error::{DbError, Result};
pub use crate::model::ids::{
    is_hidden_span_attr, is_internal_raw_id_attr, ATTR_PARTIAL_MASK, ATTR_RAW_PARENT_SPAN_ID,
    ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID, ATTR_RLS_TENANT_SCOPE, ATTR_WAN_TENANT_PROVENANCE,
    ATTR_WRITE_EPOCH,
};
use crate::model::ids::{Hash256, SpanId, TraceId};

/// Keys that stay inline through Merkle offload, so identity, scope and LWW
/// rank are readable before payload hydration during WAL replay, LWW
/// resolution and compaction. Both the inline and the parallel offload paths
/// skip these keys, even for long raw IDs or padded version strings.
#[inline]
pub(crate) fn inline_identity_attr(key: &str) -> bool {
    key.starts_with("__tdb_")
        || is_internal_raw_id_attr(key)
        || matches!(
            key,
            "project_id"
                | "tenant_id"
                | "org_id"
                | "workspace_id"
                | "_version"
                | "_peerdb_version"
                | "is_deleted"
                | "_peerdb_is_deleted"
        )
}

/// Shared by OTLP ingest and erasure of spans written before integer IDs were promoted.
pub(crate) const OTLP_USER_ID_KEYS: &[&str] = &[
    "enduser.id",
    "user.id",
    "fi.user.id",
    "langfuse.user.id",
    "trajectdb.user_id",
    "voice.caller_id",
    "livekit.participant.identity",
    "rtc.participant_id",
    "botx.operator_id",
];

/// Keep integers unformatted until a string column is actually materialized. In particular,
/// erasure can compare retained integer attributes without allocating a string for each row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SpanIdentity<'a> {
    Text(&'a str),
    Integer(i64),
}

impl<'a> SpanIdentity<'a> {
    fn from_value(value: &'a JsonValue) -> Option<Self> {
        match value {
            JsonValue::String(s) => Some(Self::Text(s)),
            JsonValue::Int(i) => Some(Self::Integer(*i)),
            // Even integral doubles can have lost precision. Never coerce them or booleans.
            _ => None,
        }
    }

    /// Preserve each caller's existing string precedence, falling back to the first integer.
    pub(crate) fn first(
        values: impl Iterator<Item = &'a JsonValue>,
        accept_text: impl Fn(&'a str) -> Option<&'a str>,
    ) -> Option<Self> {
        let mut integer = None;
        for value in values.filter_map(Self::from_value) {
            match value {
                Self::Text(s) => {
                    if let Some(s) = accept_text(s) {
                        return Some(Self::Text(s));
                    }
                }
                Self::Integer(_) if integer.is_none() => integer = Some(value),
                Self::Integer(_) => {}
            }
        }
        integer
    }

    pub(crate) fn from_attrs(attrs: &'a BTreeMap<String, JsonValue>, keys: &[&str]) -> Option<Self> {
        // An explicit empty OTLP user/session/conversation string is still the first string.
        Self::first(keys.iter().filter_map(|&k| attrs.get(k)), Some)
    }

    pub(crate) fn into_string(self) -> String {
        match self {
            Self::Text(s) => s.to_owned(),
            Self::Integer(i) => i.to_string(),
        }
    }
}

/// Shared scalar representation for routing, coordination and storage.
pub(crate) fn tenant_value(value: &JsonValue) -> Option<Cow<'_, str>> {
    match value {
        JsonValue::String(s) if !s.trim().is_empty() => Some(Cow::Borrowed(s.trim())),
        JsonValue::Int(i) => Some(Cow::Owned(i.to_string())),
        _ => None,
    }
}

/// Last-write-wins identity for spans. A server-stamped write policy takes
/// precedence over the bare metadata of a scoped row. Legacy and unscoped
/// rows use the first available project, tenant, organization or workspace.
/// The original span ID distinguishes noncanonical external identifiers
/// with the same compact eight-byte representation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpanLwwKey {
    pub tenant_scope: String,
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub raw_span_id: Option<String>,
}

/// Shared canonical LWW tie-breaker used identically across ingest, read-time dedup, local
/// `ColumnarSegment::compact_all`, and stateless S3 compaction:
///
/// 1. Strictly higher `_version` wins (`incoming_ver > existing_ver`).
/// 2. At equal `_version`, a delete tombstone beats a live row (`incoming_del && !existing_del`).
/// 3. At equal `_version` and equal delete flag, strictly higher `rank` (later segment/write) wins.
#[inline]
pub fn lww_winner_replaces(
    existing_ver: u64,
    existing_del: bool,
    existing_rank: usize,
    incoming_ver: u64,
    incoming_del: bool,
    incoming_rank: usize,
) -> bool {
    (incoming_ver, incoming_del, incoming_rank) > (existing_ver, existing_del, existing_rank)
}

#[inline]
pub fn lww_winner_replaces_u128(
    existing_ver: u64,
    existing_del: bool,
    existing_rank: u128,
    incoming_ver: u64,
    incoming_del: bool,
    incoming_rank: u128,
) -> bool {
    (incoming_ver, incoming_del, incoming_rank) > (existing_ver, existing_del, existing_rank)
}

/// Versioned, deterministic per-field presence bitmask and attribute-clear set for partial span
/// updates.
///
/// Each bit in `present` records whether the corresponding mutable [`Span`] field was explicitly
/// supplied in the write payload (whether set to a value or explicitly cleared to `0`/`0.0`/`""`/
/// `null`/`[]`), distinguishing explicit clears from omitted fields. Merging is strictly
/// associative across arbitrary compaction/replication groupings:
/// `(v3 ⊕ v2) ⊕ v1 == v3 ⊕ (v2 ⊕ v1)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSpanMask {
    pub present: u64,
    pub clear_all_attrs: bool,
    pub cleared_attrs: BTreeSet<String>,
}

impl PartialSpanMask {
    pub const SCHEMA_VERSION: i64 = 1;

    pub const BIT_PARENT_SPAN_ID: u64 = 1 << 0;
    pub const BIT_SESSION_ID: u64 = 1 << 1;
    pub const BIT_CONVERSATION_ID: u64 = 1 << 2;
    pub const BIT_USER_ID: u64 = 1 << 3;
    pub const BIT_AGENT_NAME: u64 = 1 << 4;
    pub const BIT_AGENT_VERSION: u64 = 1 << 5;
    pub const BIT_GENERATION_ID: u64 = 1 << 6;
    pub const BIT_ROLLOUT_GROUP_ID: u64 = 1 << 7;
    pub const BIT_EMBODIMENT_ID: u64 = 1 << 8;
    pub const BIT_NAME: u64 = 1 << 9;
    pub const BIT_OPERATION_NAME: u64 = 1 << 10;
    pub const BIT_KIND: u64 = 1 << 11;
    pub const BIT_PROVIDER: u64 = 1 << 12;
    pub const BIT_MODEL: u64 = 1 << 13;
    pub const BIT_START_NS: u64 = 1 << 14;
    pub const BIT_END_NS: u64 = 1 << 15;
    pub const BIT_STATUS: u64 = 1 << 16;
    pub const BIT_STATUS_MESSAGE: u64 = 1 << 17;
    pub const BIT_FINISH_REASON: u64 = 1 << 18;
    pub const BIT_INPUT_TOKENS: u64 = 1 << 19;
    pub const BIT_OUTPUT_TOKENS: u64 = 1 << 20;
    pub const BIT_CACHE_READ_TOKENS: u64 = 1 << 21;
    pub const BIT_CACHE_WRITE_TOKENS: u64 = 1 << 22;
    pub const BIT_REASONING_TOKENS: u64 = 1 << 23;
    pub const BIT_COST_USD: u64 = 1 << 24;
    pub const BIT_STEP_INDEX: u64 = 1 << 25;
    pub const BIT_TOOL_NAME: u64 = 1 << 26;
    pub const BIT_TOOL_ARGS: u64 = 1 << 27;
    pub const BIT_TOOL_RESULT: u64 = 1 << 28;
    pub const BIT_MCP_METHOD: u64 = 1 << 29;
    pub const BIT_MCP_RESOURCE_URI: u64 = 1 << 30;
    pub const BIT_INPUT: u64 = 1 << 31;
    pub const BIT_OUTPUT_TEXT: u64 = 1 << 32;
    pub const BIT_EXPERIMENT_ID: u64 = 1 << 33;
    pub const BIT_DATASET_ITEM_ID: u64 = 1 << 34;
    pub const BIT_FORKED_FROM_TRACE: u64 = 1 << 35;
    pub const BIT_FORKED_FROM_STEP: u64 = 1 << 36;
    pub const BIT_EMBEDDING: u64 = 1 << 37;
    pub const BIT_TAGS: u64 = 1 << 38;
    pub const BIT_EVENTS: u64 = 1 << 39;
    pub const ALL_FIELD_BITS: u64 = (1u64 << 40) - 1;

    /// Full wholesale mask: every field present and all older attributes replaced.
    #[inline]
    pub fn full() -> Self {
        Self {
            present: Self::ALL_FIELD_BITS,
            clear_all_attrs: true,
            cleared_attrs: BTreeSet::new(),
        }
    }

    /// Returns `true` when every field bit is set and `clear_all_attrs` is enabled, so no older
    /// version can contribute any field or attribute.
    #[inline]
    pub fn is_complete(&self) -> bool {
        (self.present & Self::ALL_FIELD_BITS) == Self::ALL_FIELD_BITS && self.clear_all_attrs
    }

    #[inline]
    pub fn has(&self, bit: u64) -> bool {
        (self.present & bit) != 0
    }

    /// Canonical, deterministic JSON string encoding (`BTreeMap` + sorted `BTreeSet` array,
    /// immune to comma-splitting and hash-seed ordering).
    pub fn encode(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert("v".into(), JsonValue::Int(Self::SCHEMA_VERSION));
        obj.insert(
            "m".into(),
            JsonValue::Int((self.present & Self::ALL_FIELD_BITS) as i64),
        );
        if self.clear_all_attrs {
            obj.insert("a".into(), JsonValue::Int(1));
        } else if !self.cleared_attrs.is_empty() {
            obj.insert(
                "c".into(),
                JsonValue::Array(
                    self.cleared_attrs
                        .iter()
                        .map(|k| JsonValue::String(k.clone()))
                        .collect(),
                ),
            );
        }
        JsonValue::Object(obj).to_canonical_string()
    }

    /// Decode a canonical `ATTR_PARTIAL_MASK` string.
    pub fn decode(raw: &str) -> Option<Self> {
        let parsed = json::parse(raw).ok()?;
        let obj = parsed.as_object()?;
        let ver = obj.get("v").and_then(|x| x.as_i64())?;
        if ver != Self::SCHEMA_VERSION {
            return None;
        }
        let present = obj.get("m").and_then(|x| x.as_u64())? & Self::ALL_FIELD_BITS;
        let clear_all_attrs = obj
            .get("a")
            .is_some_and(|x| x.as_i64() == Some(1) || x.as_bool() == Some(true));
        let mut cleared_attrs = BTreeSet::new();
        if !clear_all_attrs
            && let Some(arr) = obj.get("c").and_then(|x| x.as_array())
        {
            for item in arr {
                if let Some(k) = item.as_str()
                    && !k.is_empty()
                {
                    cleared_attrs.insert(k.to_string());
                }
            }
        }
        Some(Self {
            present,
            clear_all_attrs,
            cleared_attrs,
        })
    }

    /// Derive a [`PartialSpanMask`] from the raw client JSON object before any field defaults or
    /// fast-path key removals occur.
    pub fn from_json_object(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self::from_json_map(obj))
    }

    /// Zero-clone counterpart of [`Self::from_json_object`] operating directly on a JSON map.
    pub fn from_json_map(obj: &BTreeMap<String, JsonValue>) -> Self {
        let has_any = |keys: &[&str]| keys.iter().any(|k| obj.contains_key(*k));
        let mut present = 0u64;

        if has_any(&["parent_span_id", "parent_id"]) {
            present |= Self::BIT_PARENT_SPAN_ID;
        }
        if has_any(&["session_id", "trace_session_id"]) {
            present |= Self::BIT_SESSION_ID;
        }
        if has_any(&["conversation_id"]) {
            present |= Self::BIT_CONVERSATION_ID;
        }
        if has_any(&["user_id", "end_user_id"]) {
            present |= Self::BIT_USER_ID;
        }
        if has_any(&["agent_name", "service_name"]) {
            present |= Self::BIT_AGENT_NAME;
        }
        if has_any(&["agent_version"]) {
            present |= Self::BIT_AGENT_VERSION;
        }
        if has_any(&["generation_id"]) {
            present |= Self::BIT_GENERATION_ID;
        }
        if has_any(&["rollout_group_id"]) {
            present |= Self::BIT_ROLLOUT_GROUP_ID;
        }
        if has_any(&["embodiment_id"]) {
            present |= Self::BIT_EMBODIMENT_ID;
        }
        if has_any(&["name"]) {
            present |= Self::BIT_NAME;
        }
        if has_any(&["operation_name"]) {
            present |= Self::BIT_OPERATION_NAME;
        }
        if has_any(&["kind", "observation_type", "type"]) {
            present |= Self::BIT_KIND;
        }
        if has_any(&["provider", "llm_provider"]) {
            present |= Self::BIT_PROVIDER;
        }
        if has_any(&["model", "model_name"]) {
            present |= Self::BIT_MODEL;
        }
        // Treat `start_ns: 0` (unset sentinel) or `start_ns: null` as omitted unless another
        // start timestamp alias carries a concrete value.
        let has_explicit_start = ["start_ns", "start_time", "start_time_unix_nano", "timestamp"]
            .iter()
            .any(|&k| match obj.get(k) {
                None | Some(JsonValue::Null) => false,
                Some(val) if k == "start_ns" && val.as_u64() == Some(0) => false,
                Some(_) => true,
            });
        if has_explicit_start {
            present |= Self::BIT_START_NS;
        }
        let has_explicit_end = [
            "end_ns",
            "end_time",
            "end_time_unix_nano",
            "latency_ms",
            "duration_ms",
        ]
        .iter()
        .any(|&k| obj.get(k).is_some_and(|val| !matches!(val, JsonValue::Null)));
        if has_explicit_end {
            present |= Self::BIT_END_NS;
        }
        if has_any(&["status", "status_code"]) {
            present |= Self::BIT_STATUS;
        }
        if has_any(&["status_message"]) {
            present |= Self::BIT_STATUS_MESSAGE;
        }
        if has_any(&["finish_reason"]) {
            present |= Self::BIT_FINISH_REASON;
        }
        if has_any(&["input_tokens", "prompt_tokens"]) {
            present |= Self::BIT_INPUT_TOKENS;
        }
        if has_any(&["output_tokens", "completion_tokens"]) {
            present |= Self::BIT_OUTPUT_TOKENS;
        }
        if has_any(&["cache_read_tokens"]) {
            present |= Self::BIT_CACHE_READ_TOKENS;
        }
        if has_any(&["cache_write_tokens"]) {
            present |= Self::BIT_CACHE_WRITE_TOKENS;
        }
        if has_any(&["reasoning_tokens"]) {
            present |= Self::BIT_REASONING_TOKENS;
        }
        if has_any(&["cost_usd", "cost", "total_cost"]) {
            present |= Self::BIT_COST_USD;
        }
        if has_any(&["step_index"]) {
            present |= Self::BIT_STEP_INDEX;
        }
        if has_any(&["tool_name"]) {
            present |= Self::BIT_TOOL_NAME;
        }
        if has_any(&["tool_args"]) {
            present |= Self::BIT_TOOL_ARGS;
        }
        if has_any(&["tool_result"]) {
            present |= Self::BIT_TOOL_RESULT;
        }
        if has_any(&["mcp_method"]) {
            present |= Self::BIT_MCP_METHOD;
        }
        if has_any(&["mcp_resource_uri"]) {
            present |= Self::BIT_MCP_RESOURCE_URI;
        }
        if has_any(&["input", "input_text", "input_messages"]) {
            present |= Self::BIT_INPUT;
        }
        if has_any(&["output_text", "output"]) {
            present |= Self::BIT_OUTPUT_TEXT;
        }
        if has_any(&["experiment_id"]) {
            present |= Self::BIT_EXPERIMENT_ID;
        }
        if has_any(&["dataset_item_id"]) {
            present |= Self::BIT_DATASET_ITEM_ID;
        }
        if has_any(&["forked_from_trace"]) {
            present |= Self::BIT_FORKED_FROM_TRACE;
        }
        if has_any(&["forked_from_step"]) {
            present |= Self::BIT_FORKED_FROM_STEP;
        }
        if has_any(&["embedding"]) {
            present |= Self::BIT_EMBEDDING;
        }
        if has_any(&["tags"]) {
            present |= Self::BIT_TAGS;
        }
        if has_any(&["events"]) {
            present |= Self::BIT_EVENTS;
        }

        let mut clear_all_attrs = false;
        let mut cleared_attrs = BTreeSet::new();
        let is_attr_control_key = |k: &str| {
            is_internal_raw_id_attr(k)
                || matches!(
                    k,
                    "_version" | "_peerdb_version" | "is_deleted" | "_peerdb_is_deleted"
                )
        };

        // Explicit `attributes: {}` or `attributes: null` (and likewise `metadata: {}` / `null`)
        // signals an explicit clear of all older user attributes.
        for container_key in ["attributes", "metadata"] {
            if let Some(val) = obj.get(container_key) {
                match val {
                    JsonValue::Null => clear_all_attrs = true,
                    JsonValue::Object(map) => {
                        if map.is_empty() {
                            clear_all_attrs = true;
                        } else {
                            for (k, av) in map {
                                if matches!(av, JsonValue::Null) && !is_attr_control_key(k) {
                                    cleared_attrs.insert(k.clone());
                                }
                            }
                        }
                    }
                    JsonValue::String(s) if container_key == "metadata" => {
                        if let Ok(JsonValue::Object(map)) = json::parse(s) {
                            if map.is_empty() {
                                clear_all_attrs = true;
                            } else {
                                for (k, av) in map {
                                    if matches!(av, JsonValue::Null) && !is_attr_control_key(&k) {
                                        cleared_attrs.insert(k);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for container_key in [
            "attrs_string",
            "attrs_number",
            "attrs_bool",
            "resource_attrs",
            "attributes_extra",
        ] {
            if let Some(JsonValue::Object(map)) = obj.get(container_key) {
                for (k, av) in map {
                    if matches!(av, JsonValue::Null) && !is_attr_control_key(k) {
                        cleared_attrs.insert(k.clone());
                    }
                }
            }
        }
        for (src_key, dst_key) in [
            ("project_id", "project_id"),
            ("tracer_project_id", "project_id"),
            ("tenant_id", "tenant_id"),
            ("org_id", "org_id"),
            ("organization_id", "org_id"),
            ("workspace_id", "workspace_id"),
            ("customer_id", "customer_id"),
            ("service_name", "service_name"),
            ("environment", "environment"),
            ("prompt_name", "prompt_name"),
            ("prompt_version", "prompt_version"),
            ("prompt_version_id", "prompt_version"),
            ("trace_name", "trace_name"),
            ("ttft_ms", "ttft_ms"),
            ("guardrail_triggered", "guardrail_triggered"),
            ("guardrail_policy", "guardrail_policy"),
            ("cache_hit", "cache_hit"),
            ("fallback_used", "fallback_used"),
        ] {
            if matches!(obj.get(src_key), Some(JsonValue::Null)) {
                cleared_attrs.insert(dst_key.to_string());
            }
        }
        if clear_all_attrs {
            cleared_attrs.clear();
        }
        Self {
            present,
            clear_all_attrs,
            cleared_attrs,
        }
    }
}

/// Deterministic, version-ordered, associative LWW + partial-span merger for one [`SpanLwwKey`].
///
/// Fast path: when a key has only one version, or when the winning version is a delete tombstone
/// or a full/wholesale span (no incomplete [`PartialSpanMask`]), zero older spans are retained.
/// When the winning span is a live partial update, older candidate rows are retained and folded
/// in strictly descending `(version, is_deleted, rank)` order upon [`Self::finalize`], stopping
/// at the first delete tombstone barrier or once the merged mask becomes complete.
#[derive(Debug, Clone)]
pub struct SpanLwwMerger {
    best: (u64, bool, u128, u64, Span),
    older: Vec<(u64, bool, u128, u64, Span)>,
    next_seq: u64,
}

impl SpanLwwMerger {
    #[inline]
    pub fn new(ver: u64, deleted: bool, rank: u128, span: Span) -> Self {
        Self {
            best: (ver, deleted, rank, 0, span),
            older: Vec::new(),
            next_seq: 1,
        }
    }

    #[inline]
    pub fn best_ver(&self) -> u64 {
        self.best.0
    }

    #[inline]
    pub fn best_deleted(&self) -> bool {
        self.best.1
    }

    #[inline]
    pub fn best_rank(&self) -> u128 {
        self.best.2
    }

    #[inline]
    pub fn best_span(&self) -> &Span {
        &self.best.4
    }

    /// Returns `true` when the current winning span is live and still has an incomplete partial
    /// mask (so older versions may still backfill omitted fields).
    #[inline]
    pub fn needs_older_backfill(&self) -> bool {
        !self.best.1 && self.best.4.has_incomplete_partial_mask()
    }

    /// Push another candidate row for the same [`SpanLwwKey`] in arbitrary scan order.
    /// Returns `true` if this row became the new highest-precedence winner.
    pub fn push(&mut self, ver: u64, deleted: bool, rank: u128, span: Span) -> bool {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let replaces = (ver, deleted, rank, seq)
            > (self.best.0, self.best.1, self.best.2, self.best.3);
        if replaces {
            let new_needs_backfill = !deleted && span.has_incomplete_partial_mask();
            let prev = std::mem::replace(&mut self.best, (ver, deleted, rank, seq, span));
            if new_needs_backfill {
                self.older.push(prev);
            } else {
                self.older.clear();
            }
            true
        } else {
            if !self.best.1 && self.best.4.has_incomplete_partial_mask() {
                self.older.push((ver, deleted, rank, seq, span));
            }
            false
        }
    }

    /// Like [`Self::push`], appending Merkle-DAG hashes of any immediately discarded rows to
    /// `superseded_refs`. Pair with [`Self::finalize_with_superseded_refs`] for exact Merkle GC.
    pub fn push_tracking_refs(
        &mut self,
        ver: u64,
        deleted: bool,
        rank: u128,
        span: Span,
        superseded_refs: &mut Vec<Hash256>,
    ) -> bool {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let replaces = (ver, deleted, rank, seq)
            > (self.best.0, self.best.1, self.best.2, self.best.3);
        if replaces {
            let new_needs_backfill = !deleted && span.has_incomplete_partial_mask();
            let prev = std::mem::replace(&mut self.best, (ver, deleted, rank, seq, span));
            if new_needs_backfill {
                self.older.push(prev);
            } else {
                superseded_refs.extend(crate::storage::merkle_dag::span_merkle_refs(&prev.4));
                for (_, _, _, _, old_sp) in self.older.drain(..) {
                    superseded_refs.extend(crate::storage::merkle_dag::span_merkle_refs(&old_sp));
                }
            }
            true
        } else {
            if !self.best.1 && self.best.4.has_incomplete_partial_mask() {
                self.older.push((ver, deleted, rank, seq, span));
            } else {
                superseded_refs.extend(crate::storage::merkle_dag::span_merkle_refs(&span));
            }
            false
        }
    }

    /// Finalize into `(winning_version, winning_deleted, winning_rank, merged_span)` with
    /// strictly version-DESC partial-field resolution independent of input scan order.
    pub fn finalize(mut self) -> (u64, bool, u128, Span) {
        if self.best.1 || self.older.is_empty() || !self.best.4.has_incomplete_partial_mask() {
            return (self.best.0, self.best.1, self.best.2, self.best.4);
        }
        self.older.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
        });
        for (_, del, _, _, older_sp) in &self.older {
            if *del {
                // Tombstone barrier: never resurrect fields from versions at or before a delete.
                break;
            }
            self.best.4.merge_partial_from(older_sp);
            if !self.best.4.has_incomplete_partial_mask() {
                break;
            }
        }
        (self.best.0, self.best.1, self.best.2, self.best.4)
    }

    /// Like [`Self::finalize`], also returning all Merkle-DAG hashes referenced by any input row
    /// that are NO LONGER referenced by the finalized live span (or all input hashes if deleted).
    pub fn finalize_with_superseded_refs(
        self,
        extra_refs: &mut Vec<Hash256>,
    ) -> (u64, bool, u128, Span) {
        let mut all_input_refs = crate::storage::merkle_dag::span_merkle_refs(&self.best.4);
        for (_, _, _, _, sp) in &self.older {
            all_input_refs.extend(crate::storage::merkle_dag::span_merkle_refs(sp));
        }
        let had_older = !self.older.is_empty();
        let res = self.finalize();
        if res.1 {
            extra_refs.extend(all_input_refs);
        } else if had_older && !all_input_refs.is_empty() {
            let kept = crate::storage::merkle_dag::span_merkle_refs(&res.3);
            for h in all_input_refs {
                if !kept.contains(&h) {
                    extra_refs.push(h);
                }
            }
        }
        res
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum SpanKind {
    Agent = 0,
    Llm = 1,
    Tool = 2,
    Mcp = 3,
    Retriever = 4,
    Embedding = 5,
    Guardrail = 6,
    Evaluator = 7,
    Chain = 8,
    Handoff = 9,
    Checkpoint = 10,
    Custom = 11,
}

impl SpanKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SpanKind::Agent => "AGENT",
            SpanKind::Llm => "LLM",
            SpanKind::Tool => "TOOL",
            SpanKind::Mcp => "MCP",
            SpanKind::Retriever => "RETRIEVER",
            SpanKind::Embedding => "EMBEDDING",
            SpanKind::Guardrail => "GUARDRAIL",
            SpanKind::Evaluator => "EVALUATOR",
            SpanKind::Chain => "CHAIN",
            SpanKind::Handoff => "HANDOFF",
            SpanKind::Checkpoint => "CHECKPOINT",
            SpanKind::Custom => "CUSTOM",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "AGENT" | "INVOKE_AGENT" => SpanKind::Agent,
            "LLM" | "GENERATION" | "CHAT" => SpanKind::Llm,
            "TOOL" | "EXECUTE_TOOL" | "FUNCTION" => SpanKind::Tool,
            "MCP" => SpanKind::Mcp,
            "RETRIEVER" | "RETRIEVAL" => SpanKind::Retriever,
            "EMBEDDING" => SpanKind::Embedding,
            "GUARDRAIL" => SpanKind::Guardrail,
            "EVALUATOR" | "EVAL" => SpanKind::Evaluator,
            "CHAIN" | "WORKFLOW" => SpanKind::Chain,
            "HANDOFF" => SpanKind::Handoff,
            "CHECKPOINT" => SpanKind::Checkpoint,
            _ => SpanKind::Custom,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => SpanKind::Agent,
            1 => SpanKind::Llm,
            2 => SpanKind::Tool,
            3 => SpanKind::Mcp,
            4 => SpanKind::Retriever,
            5 => SpanKind::Embedding,
            6 => SpanKind::Guardrail,
            7 => SpanKind::Evaluator,
            8 => SpanKind::Chain,
            9 => SpanKind::Handoff,
            10 => SpanKind::Checkpoint,
            _ => SpanKind::Custom,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum SpanStatus {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

impl SpanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SpanStatus::Unset => "UNSET",
            SpanStatus::Ok => "OK",
            SpanStatus::Error => "ERROR",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "OK" | "STATUS_CODE_OK" | "1" => SpanStatus::Ok,
            "ERROR" | "ERR" | "STATUS_CODE_ERROR" | "FAILED" | "2" => SpanStatus::Error,
            _ => SpanStatus::Unset,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => SpanStatus::Ok,
            2 => SpanStatus::Error,
            _ => SpanStatus::Unset,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

impl ToolCall {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("arguments".into(), JsonValue::String(self.arguments.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let name = v.get("name").and_then(|x| x.as_str())?.to_string();
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let arguments = match v.get("arguments") {
            Some(JsonValue::String(s)) => s.clone(),
            Some(other) => other.to_canonical_string(),
            None => String::new(),
        };
        Some(Self { id, name, arguments })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    /// Ordered GenAI source parts. The flat fields alone lose boundaries, metadata and media.
    pub parts: Option<Arc<[JsonValue]>>,
    pub name: Option<String>,
    pub tool_call_id: Option<String>,
    pub tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    pub fn new(role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            parts: None,
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("role".into(), JsonValue::String(self.role.clone()));
        m.insert("content".into(), JsonValue::String(self.content.clone()));
        if let Some(parts) = &self.parts {
            m.insert("parts".into(), JsonValue::Array(parts.to_vec()));
        }
        if let Some(n) = &self.name {
            m.insert("name".into(), JsonValue::String(n.clone()));
        }
        if let Some(tcid) = &self.tool_call_id {
            m.insert("tool_call_id".into(), JsonValue::String(tcid.clone()));
        }
        if !self.tool_calls.is_empty() {
            m.insert(
                "tool_calls".into(),
                JsonValue::Array(self.tool_calls.iter().map(|t| t.to_json()).collect()),
            );
        }
        JsonValue::Object(m)
    }

    /// Encoding of this message for a replica whose build has no `parts` support: the
    /// [`Self::to_json`] object without the `parts` key. Ingest has already projected the parts
    /// into `content`, `tool_calls` and `tool_call_id`, and those fields are kept as they are, so
    /// such a build reads the same flat message from it. For a message without `parts` this is
    /// exactly [`Self::to_json`].
    pub fn to_legacy_json(&self) -> JsonValue {
        if self.parts.is_none() {
            return self.to_json();
        }
        Self {
            parts: None,
            ..self.clone()
        }
        .to_json()
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let parts = v.get("parts").and_then(JsonValue::as_array).map(Arc::from);
        Self::from_fields(v, parts)
    }

    /// Move the nested part values out of temporary JSON (OTLP strings and DAG reads).
    pub(crate) fn from_json_owned(mut v: JsonValue) -> Option<Self> {
        let parts = match &mut v {
            JsonValue::Object(map) => match map.remove("parts") {
                Some(JsonValue::Array(parts)) => Some(Arc::from(parts)),
                _ => None,
            },
            _ => None,
        };
        Self::from_fields(&v, parts)
    }

    fn from_fields(v: &JsonValue, parts: Option<Arc<[JsonValue]>>) -> Option<Self> {
        let role = v.get("role").and_then(|x| x.as_str()).unwrap_or("user").to_string();
        let name = v.get("name").and_then(|x| x.as_str()).map(|s| s.to_string());
        let mut tool_call_id = v.get("tool_call_id").and_then(|x| x.as_str()).map(|s| s.to_string());
        let mut tool_calls: Vec<ToolCall> = v
            .get("tool_calls")
            .and_then(|x| x.as_array())
            .map(|arr| arr.iter().filter_map(ToolCall::from_json).collect())
            .unwrap_or_default();
        // Canonical messages already have content (even for tool-only turns). Never project
        // twice on hydration, or a second pass would append duplicate calls.
        let content = match v.get("content") {
            Some(JsonValue::String(s)) => s.clone(),
            Some(JsonValue::Null) | None => {
                let mut text = String::new();
                for part in parts.as_deref().unwrap_or_default() {
                    match part.get("type").and_then(JsonValue::as_str) {
                        Some("text") => {
                            if let Some(s) = part.get("content").and_then(JsonValue::as_str) {
                                text.push_str(s);
                            }
                        }
                        Some("tool_call") => {
                            if let Some(call) = ToolCall::from_json(part) {
                                tool_calls.push(call);
                            }
                        }
                        Some("tool_call_response") => {
                            if tool_call_id.is_none() {
                                tool_call_id = part.get("id").and_then(JsonValue::as_str).map(str::to_owned);
                            }
                            match part.get("response").or_else(|| part.get("content")) {
                                Some(JsonValue::Null) | None => {}
                                Some(JsonValue::String(s)) => text.push_str(s),
                                Some(value) => value.write_compact(&mut text),
                            }
                        }
                        _ => {}
                    }
                }
                text
            }
            Some(other) => other.to_canonical_string(),
        };
        Some(Self {
            role,
            content,
            parts,
            name,
            tool_call_id,
            tool_calls,
        })
    }

    #[inline]
    pub(crate) fn estimated_parts_bytes(&self) -> usize {
        self.parts.as_deref().map_or(0, |parts| {
            parts.iter().fold(8usize, |size, part| {
                size.saturating_add(json::estimate_json_value_bytes(part))
            })
        })
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out.into_bytes()
    }

    pub(crate) fn write_canonical(&self, out: &mut String) {
        let Some(parts) = &self.parts else {
            self.to_json().write_compact(out);
            return;
        };
        // Write in the same sorted key order as to_json(), borrowing potentially large
        // media and nested arguments instead of cloning the part tree on every intern.
        out.reserve(self.content.len() + 96);
        out.push_str("{\"content\":");
        json::write_escaped_str(&self.content, out);
        if let Some(name) = &self.name {
            out.push_str(",\"name\":");
            json::write_escaped_str(name, out);
        }
        out.push_str(",\"parts\":[");
        for (i, part) in parts.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            part.write_compact(out);
        }
        out.push_str("],\"role\":");
        json::write_escaped_str(&self.role, out);
        if let Some(id) = &self.tool_call_id {
            out.push_str(",\"tool_call_id\":");
            json::write_escaped_str(id, out);
        }
        if !self.tool_calls.is_empty() {
            out.push_str(",\"tool_calls\":[");
            for (i, call) in self.tool_calls.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                call.to_json().write_compact(out);
            }
            out.push(']');
        }
        out.push('}');
    }

    /// Text of this message for reads (`input_text` and trace responses).
    ///
    /// This is `content` when it is not empty. A message that carries an explicit empty
    /// `content` next to `parts` reads as the text projected from its parts, by the same rules
    /// ingest applies when `content` is absent: the `content` of `text` parts and the response
    /// of `tool_call_response` parts, in part order. The OTel GenAI message schema has no
    /// `content` field, so this shape is outside it. The stored canonical bytes, and so the
    /// prompt DAG head, keep the empty `content`.
    pub fn effective_text(&self) -> Cow<'_, str> {
        let Some(parts) = self.parts.as_deref().filter(|_| self.content.is_empty()) else {
            return Cow::Borrowed(self.content.as_str());
        };
        let mut text = String::new();
        for part in parts {
            match part.get("type").and_then(JsonValue::as_str) {
                Some("text") => {
                    if let Some(s) = part.get("content").and_then(JsonValue::as_str) {
                        text.push_str(s);
                    }
                }
                Some("tool_call_response") => {
                    match part.get("response").or_else(|| part.get("content")) {
                        Some(JsonValue::Null) | None => {}
                        Some(JsonValue::String(s)) => text.push_str(s),
                        Some(value) => value.write_compact(&mut text),
                    }
                }
                _ => {}
            }
        }
        if text.is_empty() {
            Cow::Borrowed(self.content.as_str())
        } else {
            Cow::Owned(text)
        }
    }
}

// Optional suffix of a length-delimited span row. Older rows end after the embedding;
// older readers stop there too. Keep messages out of the public/shredded attribute map.
const INLINE_MESSAGES: &[u8; 4] = b"MSG1";
// Older readers ignore suffixes after the last MSG1 message. Append a sparse
// parts table only when necessary, leaving every flat row byte-identical.
const INLINE_PARTS: &[u8; 4] = b"PRT1";
// Optional trailing 4-byte provenance markers appended after `embedding` (and any `MSG1`/`PRT1`
// suffix) for every live span written at apply level >= 2 (or standalone):
// - `CAE1`: auto-priceable span with omitted incoming `0.0` filled by `auto_cost_estimation`
//   (`CostProvenance::AutoEstimated`).
// - `CEV2`: explicit non-zero `cost_usd` supplied by caller, or a non-auto-priceable live span
//   (`CostProvenance::ExplicitLevel2`).
// - `COM2`: auto-priceable span with omitted incoming `0.0` kept as `0.0`
//   (`CostProvenance::OmittedLevel2`).
// Pre-level-2 / level-1 rows and tombstones (`CostProvenance::Legacy`) write NO trailer, staying
// byte-identical to earlier builds; earlier decoders ignore trailing suffixes.
const COST_AUTO_MARKER: &[u8; 4] = b"CAE1";
const COST_EXPLICIT_L2_MARKER: &[u8; 4] = b"CEV2";
const COST_OMITTED_L2_MARKER: &[u8; 4] = b"COM2";

/// Internal provenance of [`Span::cost_usd`] used for deterministic replicated equal-`_version`
/// comparisons at apply level 2 and above. Never exposed in public JSON/SQL responses or accepted
/// from untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CostProvenance {
    /// Pre-level-2 / legacy row (written by earlier builds, at apply level 1, or on a tombstone):
    /// no binary trailer is written.
    #[default]
    Legacy,
    /// Auto-priceable live span written at apply level >= 2 (or standalone) whose omitted (`0.0`)
    /// incoming cost was filled by `auto_cost_estimation` (`CAE1` trailer).
    AutoEstimated,
    /// Live span written at apply level >= 2 (or standalone) whose cost is replica-independent
    /// (either an explicit non-zero `cost_usd` supplied by the caller or a non-auto-priceable
    /// live span, `CEV2` trailer).
    ExplicitLevel2,
    /// Auto-priceable live span written at apply level >= 2 (or standalone) whose omitted (`0.0`)
    /// incoming cost remained `0.0` (`COM2` trailer).
    OmittedLevel2,
}

impl CostProvenance {
    /// Encode as 2-bit MV `SeenSpanRecord` flags value (bits 2..=3; `0` = Legacy).
    #[inline]
    pub const fn to_mv_flags_bits(self) -> u8 {
        match self {
            Self::Legacy => 0,
            Self::AutoEstimated => 4,
            Self::ExplicitLevel2 => 8,
            Self::OmittedLevel2 => 12,
        }
    }

    /// Decode from MV `SeenSpanRecord` flags byte (bits 2..=3).
    #[inline]
    pub const fn from_mv_flags(flags: u8) -> Self {
        match (flags >> 2) & 0x3 {
            1 => Self::AutoEstimated,
            2 => Self::ExplicitLevel2,
            3 => Self::OmittedLevel2,
            _ => Self::Legacy,
        }
    }

    /// Encode as `RollupSeenRecord` non-`None` contribution tag (`1..=4`, all decoded as `Some`
    /// by older builds).
    #[inline]
    pub const fn to_rollup_tag(self) -> u8 {
        match self {
            Self::Legacy => 1,
            Self::AutoEstimated => 2,
            Self::ExplicitLevel2 => 3,
            Self::OmittedLevel2 => 4,
        }
    }

    /// Decode from `RollupSeenRecord` contribution tag (`1..=4`).
    #[inline]
    pub const fn from_rollup_tag(tag: u8) -> Self {
        match tag {
            2 => Self::AutoEstimated,
            3 => Self::ExplicitLevel2,
            4 => Self::OmittedLevel2,
            _ => Self::Legacy,
        }
    }
}

/// Returns `true` when `span` is a live span eligible for `auto_cost_estimation` (non-empty
/// `model` and at least one non-zero token counter).
#[inline]
pub fn span_is_auto_priceable(span: &Span) -> bool {
    !span.model.is_empty()
        && !span.is_lww_deleted()
        && (span.input_tokens > 0
            || span.output_tokens > 0
            || span.cache_read_tokens > 0
            || span.cache_write_tokens > 0
            || span.reasoning_tokens > 0)
}

#[inline]
fn f64_cost_bit_equal(a: f64, b: f64) -> bool {
    (a == 0.0 && b == 0.0) || a.to_bits() == b.to_bits()
}

/// Returns `true` when `span` is auto-priceable and `span.cost_usd` matches either of the pure
/// deterministic pre-level-2 auto-estimated prices (`estimate_cost_usd_v1` for level-1 entries or
/// `estimate_cost_usd_v1120` for rows written by `v1.12.0`).
pub fn span_cost_matches_pre_level2_estimate(span: &Span) -> bool {
    if !span_is_auto_priceable(span) || span.cost_usd == 0.0 {
        return false;
    }
    let v1 = crate::model::pricing::estimate_cost_usd_v1(
        &span.model,
        span.input_tokens,
        span.output_tokens,
        span.cache_read_tokens,
        span.cache_write_tokens,
        span.reasoning_tokens,
    );
    if v1 > 0.0 && f64_cost_bit_equal(span.cost_usd, v1) {
        return true;
    }
    let v1120 = crate::model::pricing::estimate_cost_usd_v1120(
        &span.model,
        span.input_tokens,
        span.output_tokens,
        span.cache_read_tokens,
        span.cache_write_tokens,
        span.reasoning_tokens,
    );
    v1120 > 0.0 && f64_cost_bit_equal(span.cost_usd, v1120)
}

/// Deterministic 64-bit fingerprint of a span's pricing-relevant inputs (`model` and all token
/// counters). Persisted on level-2 omitted-cost MV/rollup seen records (`AutoEstimated` and
/// `OmittedLevel2`) so identical WAL replays and stateless-S3 Append retries remain strict no-ops
/// while equal-`_version` token-count or model rewrites with omitted cost retract identically
/// across `auto_on` and `auto_off` replicas.
pub fn span_pricing_inputs_hash(span: &Span) -> u64 {
    let mut buf = Vec::with_capacity(4 + span.model.len() + 40);
    buf.extend_from_slice(&(span.model.len() as u32).to_le_bytes());
    buf.extend_from_slice(span.model.as_bytes());
    buf.extend_from_slice(&span.input_tokens.to_le_bytes());
    buf.extend_from_slice(&span.output_tokens.to_le_bytes());
    buf.extend_from_slice(&span.cache_read_tokens.to_le_bytes());
    buf.extend_from_slice(&span.cache_write_tokens.to_le_bytes());
    buf.extend_from_slice(&span.reasoning_tokens.to_le_bytes());
    let out = crate::crypto::blake3::hash(&buf);
    u64::from_le_bytes(out[..8].try_into().unwrap())
}

/// Returns `Some(span_pricing_inputs_hash(span))` for post-level-2 omitted auto-priceable spans
/// (`AutoEstimated` / `OmittedLevel2`), and `None` otherwise (keeping level-1 and explicit seen
/// records at zero extra bytes).
#[inline]
pub fn span_omitted_pricing_hash(span: &Span) -> Option<u64> {
    matches!(
        span.cost_provenance,
        CostProvenance::AutoEstimated | CostProvenance::OmittedLevel2
    )
    .then(|| span_pricing_inputs_hash(span))
}

/// Returns `true` when `existing` is a live span whose stored `cost_usd` depends on node-local
/// `auto_cost_estimation` (post-level-2 `AutoEstimated`/`OmittedLevel2`, or a pre-level-2
/// `Legacy` auto-priceable row whose cost is `0.0` or matches `estimate_cost_usd_v1` /
/// `estimate_cost_usd_v1120`). Evaluates identically on `auto_on` and `auto_off` replicas.
pub fn span_existing_cost_is_replica_dependent(existing: &Span) -> bool {
    if existing.is_lww_deleted() {
        return false;
    }
    match existing.cost_provenance {
        CostProvenance::AutoEstimated | CostProvenance::OmittedLevel2 => true,
        CostProvenance::ExplicitLevel2 => false,
        CostProvenance::Legacy => {
            span_is_auto_priceable(existing)
                && (existing.cost_usd == 0.0 || span_cost_matches_pre_level2_estimate(existing))
        }
    }
}

/// Returns `true` when an equal-`_version` MV/rollup update with matching preview still requires
/// checking whether the view reads `cost_usd` so replicas with different `auto_cost_estimation`
/// settings reach identical `has_retraction` and HLL rollup outcomes on both unfiltered views
/// (including threshold/conditional aggregates such as `countIfState(cost_usd > 5.0)`, token-count
/// rewrites, and non-auto-priceable rewrites) and `cost_usd`-filtered views, while keeping
/// identical WAL replays and stateless-S3 Append retries of omitted-cost spans strict no-ops.
///
/// At apply level 2, every live span receives a non-`Legacy` provenance (`AutoEstimated`,
/// `OmittedLevel2`, or `ExplicitLevel2` — including non-auto-priceable spans):
/// - `(ExplicitLevel2, ExplicitLevel2)` and direct unit-level `(Legacy, Legacy)` return `false`.
/// - `(AutoEstimated, AutoEstimated)` and `(OmittedLevel2, OmittedLevel2)` return `false` when
///   `prev_input_hash == Some(incoming_input_hash)` (identical replay/retry or rewrite of fields
///   unreferenced by the view and pricing table) and `true` when pricing inputs or cost-filtered
///   view-referenced inputs changed.
/// - Every other provenance transition returns `true`.
pub fn view_cost_provenance_needs_independence_check(
    prev: CostProvenance,
    prev_input_hash: Option<u64>,
    incoming_provenance: CostProvenance,
    incoming_input_hash: u64,
) -> bool {
    match (prev, incoming_provenance) {
        (CostProvenance::ExplicitLevel2, CostProvenance::ExplicitLevel2)
        | (CostProvenance::Legacy, CostProvenance::Legacy) => false,
        (CostProvenance::AutoEstimated, CostProvenance::AutoEstimated)
        | (CostProvenance::OmittedLevel2, CostProvenance::OmittedLevel2) => {
            prev_input_hash != Some(incoming_input_hash)
        }
        _ => true,
    }
}

fn write_inline_messages(messages: &[ChatMessage], out: &mut Vec<u8>) {
    out.extend_from_slice(INLINE_MESSAGES);
    varint::encode_u64(messages.len() as u64, out);
    for msg in messages {
        write_str(&msg.role, out);
        write_str(&msg.content, out);
        out.push(u8::from(msg.name.is_some()) | (u8::from(msg.tool_call_id.is_some()) << 1));
        if let Some(name) = &msg.name {
            write_str(name, out);
        }
        if let Some(id) = &msg.tool_call_id {
            write_str(id, out);
        }
        varint::encode_u64(msg.tool_calls.len() as u64, out);
        for call in &msg.tool_calls {
            write_str(&call.id, out);
            write_str(&call.name, out);
            write_str(&call.arguments, out);
        }
    }
    let count = messages.iter().filter(|msg| msg.parts.is_some()).count();
    if count != 0 {
        out.extend_from_slice(INLINE_PARTS);
        varint::encode_u64(count as u64, out);
        for (index, msg) in messages.iter().enumerate() {
            if let Some(parts) = &msg.parts {
                varint::encode_u64(index as u64, out);
                write_str(&JsonValue::Array(parts.to_vec()).to_tagged_internal_string(), out);
            }
        }
    }
}

fn read_inline_messages(data: &[u8], out_pos: &mut usize) -> Result<Vec<ChatMessage>> {
    let mut pos = *out_pos + INLINE_MESSAGES.len();
    let count = varint::decode_u64(data, &mut pos)?;
    // At least two string lengths, a flags byte and a tool count per message.
    if count > ((data.len() - pos) / 4) as u64 {
        return Err(DbError::Codec("truncated inline messages".into()));
    }
    let mut messages = Vec::with_capacity(count.min(1024) as usize);
    for _ in 0..count {
        let role = read_str(data, &mut pos)?;
        let content = read_str(data, &mut pos)?;
        let flags = read_u8(data, &mut pos)?;
        let name = (flags & 1 != 0).then(|| read_str(data, &mut pos)).transpose()?;
        let tool_call_id = (flags & 2 != 0).then(|| read_str(data, &mut pos)).transpose()?;
        let calls = varint::decode_u64(data, &mut pos)?;
        if flags > 3 || calls > ((data.len() - pos) / 3) as u64 {
            return Err(DbError::Codec("invalid inline message".into()));
        }
        let mut tool_calls = Vec::with_capacity(calls.min(1024) as usize);
        for _ in 0..calls {
            tool_calls.push(ToolCall {
                id: read_str(data, &mut pos)?,
                name: read_str(data, &mut pos)?,
                arguments: read_str(data, &mut pos)?,
            });
        }
        messages.push(ChatMessage { role, content, parts: None, name, tool_call_id, tool_calls });
    }
    if data[pos..].starts_with(INLINE_PARTS) {
        pos += INLINE_PARTS.len();
        let entries = varint::decode_u64(data, &mut pos)?;
        if entries > count {
            return Err(DbError::Codec("invalid inline parts count".into()));
        }
        for _ in 0..entries {
            let index = varint::decode_u64(data, &mut pos)?;
            if index >= count || messages[index as usize].parts.is_some() {
                return Err(DbError::Codec("invalid inline parts index".into()));
            }
            let JsonValue::Array(parts) = json::parse_tagged_internal(&read_str(data, &mut pos)?)? else {
                return Err(DbError::Codec("invalid inline parts array".into()));
            };
            messages[index as usize].parts = Some(Arc::from(parts));
        }
    }
    *out_pos = pos;
    Ok(messages)
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpanEvent {
    pub name: String,
    pub timestamp_ns: u64,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl SpanEvent {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        let ts_val = if self.timestamp_ns <= i64::MAX as u64 {
            JsonValue::Int(self.timestamp_ns as i64)
        } else {
            JsonValue::String(self.timestamp_ns.to_string())
        };
        m.insert("timestamp_ns".into(), ts_val);
        m.insert("attributes".into(), JsonValue::Object(self.attributes.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let name = v.get("name").and_then(|x| x.as_str())?.to_string();
        let timestamp_ns = v
            .get("timestamp_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let attributes = v
            .get("attributes")
            .and_then(|x| x.as_object())
            .cloned()
            .unwrap_or_default();
        Some(Self {
            name,
            timestamp_ns,
            attributes,
        })
    }

    pub(crate) fn from_json_checked(v: &JsonValue, enforce_i64_max: bool) -> Result<Option<Self>> {
        if !enforce_i64_max {
            return Ok(Self::from_json(v));
        }
        let Some(name) = v.get("name").and_then(|x| x.as_str()).map(str::to_string) else {
            return Ok(None);
        };
        let mut timestamp_ns: u64 = 0;
        let mut chosen = false;
        for field in ["timestamp_ns", "time_unix_nano", "timeUnixNano"] {
            let Some(raw) = v.get(field) else { continue };
            if matches!(raw, JsonValue::Null) {
                continue;
            }
            let ts = parse_raw_ns_or_timestamp_bounded(raw, true).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid event {field}: expected timestamp in signed 64-bit nanosecond range (0..=i64::MAX)"
                ))
            })?;
            if !chosen {
                timestamp_ns = ts;
                chosen = true;
            }
        }
        let attributes = v
            .get("attributes")
            .and_then(|x| x.as_object())
            .cloned()
            .unwrap_or_default();
        Ok(Some(Self {
            name,
            timestamp_ns,
            attributes,
        }))
    }
}

/// Primary AI Agent Telemetry Span record.
#[derive(Debug, Clone)]
pub struct Span {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub parent_span_id: Option<SpanId>,
    pub session_id: String,
    pub conversation_id: String,
    pub user_id: String,
    pub agent_name: String,
    pub agent_version: String,
    pub generation_id: String,
    pub rollout_group_id: String,
    pub embodiment_id: String,
    pub name: String,
    pub operation_name: String,
    pub kind: SpanKind,
    pub provider: String,
    pub model: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub status: SpanStatus,
    pub status_message: String,
    pub finish_reason: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_usd: f64,
    /// Internal provenance of `cost_usd` for deterministic replicated equal-`_version` semantics
    /// at apply level >= 2. Never exposed in public JSON/SQL responses or accepted from untrusted
    /// input; persisted via optional 4-byte trailers (`CAE1`/`CEV2`/`COM2`) in [`Self::encode_bin`].
    pub cost_provenance: CostProvenance,
    /// Transient in-memory hint (never serialized or accepted from external input) set by
    /// `TrajectDb` during level-2 equal-version replacement/tombstoning of a stored live row whose
    /// cost depended on node-local `auto_cost_estimation` (e.g. a pre-level-2 `Legacy` omitted row
    /// that was filtered out of a `WHERE cost_usd ...` view on an `auto_off` replica while present
    /// on an `auto_on` replica).
    #[doc(hidden)]
    pub replaced_eqver_ambiguous_cost: bool,
    pub step_index: u32,
    pub tool_name: String,
    pub mcp_method: String,
    pub mcp_resource_uri: String,
    /// Merkle-DAG head node hash representing the full prefix-deduplicated input conversation.
    pub context_dag_head: Option<Hash256>,
    pub context_depth: u32,
    /// Content-addressed blob references for heavy payloads.
    pub output_blob_ref: Option<Hash256>,
    pub tool_args_ref: Option<Hash256>,
    pub tool_result_ref: Option<Hash256>,
    /// Local ingest interns these payloads; stateless segments retain the messages inline.
    pub input_messages: Vec<ChatMessage>,
    pub output_text: String,
    pub tool_args: String,
    pub tool_result: String,
    /// Experiment / dataset / replay linkage.
    pub experiment_id: String,
    pub dataset_item_id: String,
    pub forked_from_trace: Option<TraceId>,
    pub forked_from_step: Option<u32>,
    /// Optional dense semantic embedding (if omitted, engine generates a deterministic semantic sketch).
    pub embedding: Option<Vec<f32>>,
    pub tags: Vec<String>,
    pub attributes: BTreeMap<String, JsonValue>,
    pub events: Vec<SpanEvent>,
    /// Transient in-memory alert tenant override populated by `validate_span_write_scope` (for
    /// writers carrying an empty-column policy, which is omitted from `__trajectdb_rls_scope` to
    /// preserve LWW key compatibility) and by `write_spans_to_branch_as_role` (for policy-stamped
    /// branch overlay spans). Never serialized to WAL, segments, public JSON, or `attributes`, and
    /// never affects `SpanLwwKey`; carried only across trusted internal replication JSON
    /// (`to_internal_json` / `from_internal_json`) and on-disk branch catalog JSON
    /// (`BranchMeta::to_catalog_json` / `span_from_catalog_json`).
    #[doc(hidden)]
    pub rls_alert_tenant_override: Option<Option<String>>,
}

impl Default for Span {
    fn default() -> Self {
        Self {
            trace_id: TraceId::ZERO,
            span_id: SpanId::ZERO,
            parent_span_id: None,
            session_id: String::new(),
            conversation_id: String::new(),
            user_id: String::new(),
            agent_name: String::new(),
            agent_version: String::new(),
            generation_id: String::new(),
            rollout_group_id: String::new(),
            embodiment_id: String::new(),
            name: String::new(),
            operation_name: String::new(),
            kind: SpanKind::Custom,
            provider: String::new(),
            model: String::new(),
            start_ns: 0,
            end_ns: 0,
            status: SpanStatus::Ok,
            status_message: String::new(),
            finish_reason: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cost_usd: 0.0,
            cost_provenance: CostProvenance::Legacy,
            replaced_eqver_ambiguous_cost: false,
            step_index: 0,
            tool_name: String::new(),
            mcp_method: String::new(),
            mcp_resource_uri: String::new(),
            context_dag_head: None,
            context_depth: 0,
            output_blob_ref: None,
            tool_args_ref: None,
            tool_result_ref: None,
            input_messages: Vec::new(),
            output_text: String::new(),
            tool_args: String::new(),
            tool_result: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            forked_from_trace: None,
            forked_from_step: None,
            embedding: None,
            tags: Vec::new(),
            attributes: BTreeMap::new(),
            events: Vec::new(),
            rls_alert_tenant_override: None,
        }
    }
}

/// Column precedence shared by query/history RLS readers and continuous alert routing:
/// `tenant_id` (0) > `project_id` (1) > `org_id` (2) > `workspace_id` (3) > `customer_id` (4) >
/// `user_id` (5) > configured OIDC `tenant_rls_column` (6).
#[inline]
pub(crate) fn rls_tenant_column_priority(col: &str, oidc_col: Option<&str>) -> Option<usize> {
    let trimmed = col.trim();
    if trimmed.eq_ignore_ascii_case("tenant_id") {
        Some(0)
    } else if trimmed.eq_ignore_ascii_case("project_id") {
        Some(1)
    } else if trimmed.eq_ignore_ascii_case("org_id") {
        Some(2)
    } else if trimmed.eq_ignore_ascii_case("workspace_id") {
        Some(3)
    } else if trimmed.eq_ignore_ascii_case("customer_id") {
        Some(4)
    } else if trimmed.eq_ignore_ascii_case("user_id") {
        Some(5)
    } else if oidc_col.is_some_and(|oc| trimmed.eq_ignore_ascii_case(oc)) {
        Some(6)
    } else {
        None
    }
}

/// Shared RLS tenant-candidate resolver used by continuous alert readers
/// (`executor.rs::resolve_alert_tenant_scope_candidates`) and continuous alert routing
/// (`engine.rs::span_alert_tenant_id`).
///
/// Returns `(priority, value)` candidates sorted by ascending priority number (0 highest),
/// matching [`rls_tenant_column_priority`] and falling back to priority 7 only when no
/// recognized column is bound and exactly one distinct custom column is present. Returns an empty
/// vector when no recognized column is bound and either zero or multiple distinct custom columns
/// are present.
pub(crate) fn resolve_rls_scope_tenant_candidates<'a, I>(
    pairs: I,
    oidc_col: Option<&str>,
) -> Vec<(usize, &'a str)>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut scoped_tenants: Vec<(usize, &'a str)> = Vec::new();
    let mut other_col_preds: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
    for (raw_col, raw_val) in pairs {
        let col_low = raw_col.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        if let Some(prio) = rls_tenant_column_priority(&col_low, oidc_col) {
            if let Some((existing_prio, _)) = scoped_tenants
                .iter_mut()
                .find(|(_, existing)| *existing == val)
            {
                if prio < *existing_prio {
                    *existing_prio = prio;
                }
            } else {
                scoped_tenants.push((prio, val));
            }
        } else {
            let entry = other_col_preds.entry(col_low).or_default();
            if !entry.contains(&val) {
                entry.push(val);
            }
        }
    }
    if scoped_tenants.is_empty()
        && other_col_preds.len() == 1
        && let Some((_, vals)) = other_col_preds.into_iter().next()
    {
        for val in vals {
            scoped_tenants.push((7, val));
        }
    }
    scoped_tenants.sort_by_key(|(prio, _)| *prio);
    scoped_tenants
}

impl Span {
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }

    pub fn duration_ms(&self) -> f64 {
        (self.duration_ns() as f64) / 1_000_000.0
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Set `trace_id`, `span_id`, and/or `parent_span_id` from arbitrary raw strings, storing
    /// internal `__trajectdb_raw_*` attributes ONLY when a string is non-canonical (zero overhead
    /// for standard canonical lowercase OTel hex IDs).
    pub fn set_raw_ids(
        &mut self,
        raw_trace_id: Option<&str>,
        raw_span_id: Option<&str>,
        raw_parent_span_id: Option<&str>,
    ) {
        if let Some(raw_tid) = raw_trace_id {
            let trimmed = raw_tid.trim();
            if !trimmed.is_empty() {
                let (tid, raw_opt) = TraceId::parse_lossless(trimmed);
                self.trace_id = tid;
                match raw_opt {
                    Some(raw) => {
                        self.attributes
                            .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw));
                    }
                    None => {
                        self.attributes.remove(ATTR_RAW_TRACE_ID);
                    }
                }
            }
        }
        if let Some(raw_sid) = raw_span_id {
            let trimmed = raw_sid.trim();
            if !trimmed.is_empty() {
                let (sid, raw_opt) = SpanId::parse_lossless(trimmed);
                self.span_id = sid;
                match raw_opt {
                    Some(raw) => {
                        self.attributes
                            .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(raw));
                    }
                    None => {
                        self.attributes.remove(ATTR_RAW_SPAN_ID);
                    }
                }
            }
        }
        if let Some(raw_pid) = raw_parent_span_id {
            let trimmed = raw_pid.trim();
            if is_nil_uuid_or_zero_hex(trimmed) {
                self.parent_span_id = None;
                self.attributes.remove(ATTR_RAW_PARENT_SPAN_ID);
            } else {
                let (pid, raw_opt) = SpanId::parse_lossless(trimmed);
                self.parent_span_id = Some(pid);
                match raw_opt {
                    Some(raw) => {
                        self.attributes
                            .insert(ATTR_RAW_PARENT_SPAN_ID.into(), JsonValue::String(raw));
                    }
                    None => {
                        self.attributes.remove(ATTR_RAW_PARENT_SPAN_ID);
                    }
                }
            }
        }
    }

    #[inline]
    pub fn raw_span_id(&self) -> Option<&str> {
        self.attributes
            .get(ATTR_RAW_SPAN_ID)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    #[inline]
    pub fn raw_trace_id(&self) -> Option<&str> {
        self.attributes
            .get(ATTR_RAW_TRACE_ID)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    #[inline]
    pub fn raw_parent_span_id(&self) -> Option<&str> {
        self.attributes
            .get(ATTR_RAW_PARENT_SPAN_ID)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    /// Return the exact lossless original `span_id` if non-canonical, else canonical 16-hex.
    #[inline]
    pub fn display_span_id(&self) -> Cow<'_, str> {
        if let Some(raw) = self.raw_span_id() {
            Cow::Borrowed(raw)
        } else {
            Cow::Owned(self.span_id.to_hex())
        }
    }

    /// Return the exact lossless original `trace_id` if non-canonical, else canonical 32-hex.
    #[inline]
    pub fn display_trace_id(&self) -> Cow<'_, str> {
        if let Some(raw) = self.raw_trace_id() {
            Cow::Borrowed(raw)
        } else {
            Cow::Owned(self.trace_id.to_hex())
        }
    }

    /// Return the exact lossless original `parent_span_id` if non-canonical, else canonical 16-hex.
    #[inline]
    pub fn display_parent_span_id(&self) -> Option<Cow<'_, str>> {
        if let Some(raw) = self.raw_parent_span_id() {
            Some(Cow::Borrowed(raw))
        } else {
            self.parent_span_id.map(|p| Cow::Owned(p.to_hex()))
        }
    }

    /// Stamp the server-enforced RLS tenant scope (`col=val[;col2=val2]`) into the reserved
    /// non-client-settable [`ATTR_RLS_TENANT_SCOPE`] attribute (`TRA-13`).
    #[inline]
    pub fn stamp_rls_tenant_scope(&mut self, scope: &str) {
        let trimmed = scope.trim();
        if trimmed.is_empty() {
            self.attributes.remove(ATTR_RLS_TENANT_SCOPE);
        } else {
            self.attributes.insert(
                ATTR_RLS_TENANT_SCOPE.to_string(),
                JsonValue::String(trimmed.to_string()),
            );
        }
    }

    /// Return the server-stamped RLS tenant scope if present on this span (`TRA-13`).
    #[inline]
    pub fn rls_tenant_scope(&self) -> Option<&str> {
        self.attributes
            .get(ATTR_RLS_TENANT_SCOPE)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Stamp the monotonic table clear epoch active when this span was committed.
    #[inline]
    pub fn stamp_write_epoch(&mut self, epoch: u64) {
        if epoch == 0 {
            self.attributes.remove(ATTR_WRITE_EPOCH);
        } else {
            self.attributes
                .insert(ATTR_WRITE_EPOCH.to_string(), JsonValue::Int(epoch as i64));
        }
    }

    /// Return the server-stamped write epoch recorded at commit time (0 if absent).
    #[inline]
    pub fn write_epoch(&self) -> u64 {
        self.attributes
            .get(ATTR_WRITE_EPOCH)
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
    }

    /// Bare metadata used by legacy rows and project-facing APIs. An integer
    /// identifier is formatted in decimal without passing through a float.
    pub fn tenant_scope(&self) -> String {
        self.first_tenant_attr(&["project_id", "tenant_id", "org_id", "workspace_id"])
            .unwrap_or_default()
            .into_owned()
    }

    pub(crate) fn first_tenant_attr(&self, keys: &[&str]) -> Option<Cow<'_, str>> {
        keys.iter().find_map(|key| self.attributes.get(*key).and_then(tenant_value))
    }

    /// A rollup or sink is registered with a bare tenant value. For records
    /// with a policy binding, use the bound tenant dimension even when a
    /// separate project is attached. An identity-only user policy supplies
    /// the fallback when no project or tenant metadata is available.
    pub(crate) fn routing_tenant(&self) -> Cow<'_, str> {
        let fields = ["project_id", "tenant_id", "org_id", "workspace_id"];
        let Some(scope) = self.rls_tenant_scope() else {
            return self.first_tenant_attr(&fields).unwrap_or_default();
        };
        let bound = |column: &str| {
            scope.split(';').find_map(|part| {
                let (name, value) = part.split_once('=')?;
                (name == column && !value.is_empty()).then_some(value)
            })
        };
        fields.iter().find_map(|field| bound(field).map(Cow::Borrowed))
            .or_else(|| self.first_tenant_attr(&fields))
            .or_else(|| bound("user_id").map(Cow::Borrowed))
            .unwrap_or_default()
    }

    /// Extract canonical tenant/project isolation scope for [`SpanLwwKey`]:
    /// 1. Server-stamped reserved [`ATTR_RLS_TENANT_SCOPE`] (`col=val` from enforced write RLS,
    ///    strictly overriding all client-supplied attributes — `TRA-13`).
    /// 2. Fallback for unscoped superuser / legacy rows: [`Self::tenant_scope`].
    pub fn lww_tenant_scope(&self) -> String {
        if let Some(rls_scope) = self.rls_tenant_scope() {
            return rls_scope.to_string();
        }
        self.tenant_scope()
    }

    /// Build the canonical tenant-isolated, lossless-ID-safe LWW deduplication key for this span.
    pub fn lww_key(&self) -> SpanLwwKey {
        SpanLwwKey {
            tenant_scope: self.lww_tenant_scope(),
            trace_id: self.trace_id,
            span_id: self.span_id,
            raw_span_id: self.raw_span_id().map(|s| s.to_string()),
        }
    }

    /// Extract the LWW `_version` / `_peerdb_version` counter (0 when unversioned).
    #[inline]
    pub fn lww_version(&self) -> u64 {
        lww_version_from_fields(
            self.attributes.get("_version"),
            self.attributes.get("_peerdb_version"),
        )
    }

    /// Return `true` when this span carries a truthy LWW soft-delete flag
    /// (`is_deleted` or `_peerdb_is_deleted`).
    #[inline]
    pub fn is_lww_deleted(&self) -> bool {
        lww_deleted_from_fields(
            self.attributes.get("is_deleted"),
            self.attributes.get("_peerdb_is_deleted"),
        )
    }

    /// Return `true` when this span carries any LWW versioning or soft-delete attributes.
    #[inline]
    pub fn has_lww_attrs(&self) -> bool {
        self.attributes.contains_key("_version")
            || self.attributes.contains_key("_peerdb_version")
            || self.attributes.contains_key("is_deleted")
            || self.attributes.contains_key("_peerdb_is_deleted")
    }

    /// Build a minimal compact tombstone row preserving ONLY identity, tenant scope, raw IDs,
    /// timestamps, `_version`, and `is_deleted: true` (stripping all heavy payloads) so
    /// cross-bucket compaction can retain winning tombstones at minimal storage cost until all
    /// segments are compacted together in a full compaction pass (`has_uncompacted_segments == false`).
    pub fn compact_tombstone_copy(&self) -> Self {
        let mut attrs = BTreeMap::new();
        for k in ["project_id", "tenant_id", "org_id", "workspace_id"] {
            if let Some(v) = self.attributes.get(k) {
                match v {
                    JsonValue::String(s) if !s.trim().is_empty() => {
                        attrs.insert(k.to_string(), JsonValue::String(s.trim().to_string()));
                        break;
                    }
                    JsonValue::Int(i) => {
                        attrs.insert(k.to_string(), JsonValue::Int(*i));
                        break;
                    }
                    _ => {}
                }
            }
        }
        for k in [
            ATTR_RAW_TRACE_ID,
            ATTR_RAW_SPAN_ID,
            ATTR_RAW_PARENT_SPAN_ID,
            ATTR_RLS_TENANT_SCOPE,
        ] {
            if let Some(v) = self.attributes.get(k) {
                attrs.insert(k.to_string(), v.clone());
            }
        }
        let ver = self.lww_version();
        attrs.insert("_version".into(), JsonValue::Int(ver.min(i64::MAX as u64) as i64));
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        Self {
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent_span_id: self.parent_span_id,
            start_ns: self.start_ns,
            end_ns: self.end_ns,
            attributes: attrs,
            ..Default::default()
        }
    }

    /// Account for inline conversations in stateless batch and query memory budgets.
    pub(crate) fn input_messages_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of_val(self.input_messages.as_slice());
        for msg in &self.input_messages {
            bytes += msg.role.len() + msg.content.len() + msg.estimated_parts_bytes();
            bytes += msg.name.as_ref().map_or(0, String::len);
            bytes += msg.tool_call_id.as_ref().map_or(0, String::len);
            bytes += std::mem::size_of_val(msg.tool_calls.as_slice());
            for call in &msg.tool_calls {
                bytes += call.id.len() + call.name.len() + call.arguments.len();
            }
        }
        bytes
    }

    /// Return canonical input text extracted either from `attributes["input"]` (FutureAGI / ClickHouse
    /// `input` column) or joined `input_messages` contents.
    pub fn input_text(&self) -> String {
        if let Some(s) = self.attributes.get("input").and_then(|v| v.as_str()) {
            return s.to_string();
        }
        if self.input_messages.is_empty() {
            return String::new();
        }
        // An explicit empty `content` next to `parts` reads as the parts' text
        // (`ChatMessage::effective_text`). SQL evaluated during replicated apply keeps the
        // stored `content`, so every replica computes the same result whatever its build.
        if self.input_messages.iter().any(|m| m.content.is_empty() && m.parts.is_some())
            && !(crate::engine::in_replicated_apply()
                || crate::cluster::multi_raft::current_raft_apply_entry().is_some())
        {
            let texts: Vec<Cow<'_, str>> = self
                .input_messages
                .iter()
                .map(ChatMessage::effective_text)
                .filter(|c| !c.is_empty())
                .collect();
            return texts.join("\n");
        }
        // Stateless row projections already have the messages. Join directly into the
        // result string rather than allocating a temporary vector per projected row.
        let contents = self.input_messages.iter().map(|m| m.content.as_str()).filter(|c| !c.is_empty());
        let bytes = contents.clone().map(|s| s.len() + 1).sum::<usize>();
        let mut text = String::with_capacity(bytes.saturating_sub(1));
        for content in contents {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(content);
        }
        text
    }

    /// Encode compact binary representation for WAL & segment payloads (excludes raw interned bodies
    /// when already stored in Merkle-DAG / ChunkStore, keeping WAL & segments compact).
    pub fn encode_bin(&self) -> Vec<u8> {
        let capacity = if self.input_messages.is_empty() {
            256
        } else {
            256 + self.input_messages_bytes()
        };
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(&self.trace_id.0);
        out.extend_from_slice(&self.span_id.0);
        match self.parent_span_id {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&p.0);
            }
            None => out.push(0),
        }
        write_str(&self.session_id, &mut out);
        write_str(&self.conversation_id, &mut out);
        write_str(&self.user_id, &mut out);
        write_str(&self.agent_name, &mut out);
        write_str(&self.agent_version, &mut out);
        write_str(&self.generation_id, &mut out);
        write_str(&self.rollout_group_id, &mut out);
        write_str(&self.embodiment_id, &mut out);
        write_str(&self.name, &mut out);
        write_str(&self.operation_name, &mut out);
        out.push(self.kind as u8);
        write_str(&self.provider, &mut out);
        write_str(&self.model, &mut out);
        varint::encode_u64(self.start_ns, &mut out);
        varint::encode_u64(self.end_ns, &mut out);
        out.push(self.status as u8);
        write_str(&self.status_message, &mut out);
        write_str(&self.finish_reason, &mut out);
        varint::encode_u64(self.input_tokens, &mut out);
        varint::encode_u64(self.output_tokens, &mut out);
        varint::encode_u64(self.cache_read_tokens, &mut out);
        varint::encode_u64(self.cache_write_tokens, &mut out);
        varint::encode_u64(self.reasoning_tokens, &mut out);
        out.extend_from_slice(&self.cost_usd.to_le_bytes());
        varint::encode_u64(self.step_index as u64, &mut out);
        write_str(&self.tool_name, &mut out);
        write_str(&self.mcp_method, &mut out);
        write_str(&self.mcp_resource_uri, &mut out);
        write_opt_hash(self.context_dag_head, &mut out);
        varint::encode_u64(self.context_depth as u64, &mut out);
        write_opt_hash(self.output_blob_ref, &mut out);
        write_opt_hash(self.tool_args_ref, &mut out);
        write_opt_hash(self.tool_result_ref, &mut out);
        write_str(&self.experiment_id, &mut out);
        write_str(&self.dataset_item_id, &mut out);
        match self.forked_from_trace {
            Some(ft) => {
                out.push(1);
                out.extend_from_slice(&ft.0);
                varint::encode_u64(self.forked_from_step.unwrap_or(0) as u64, &mut out);
            }
            None => out.push(0),
        }
        varint::encode_u64(self.tags.len() as u64, &mut out);
        for t in &self.tags {
            write_str(t, &mut out);
        }
        let attrs_json = JsonValue::Object(self.attributes.clone()).to_tagged_internal_string();
        write_str(&attrs_json, &mut out);
        let events_json =
            JsonValue::Array(self.events.iter().map(|e| e.to_json()).collect())
                .to_tagged_internal_string();
        write_str(&events_json, &mut out);
        match &self.embedding {
            Some(emb) => {
                varint::encode_u64(emb.len() as u64, &mut out);
                for &f in emb {
                    out.extend_from_slice(&f.to_le_bytes());
                }
            }
            None => varint::encode_u64(0, &mut out),
        }
        // Local writers clear interned messages before encoding. Stateless ingest and
        // compaction both carry the actual (already redacted) messages to this point.
        if !self.input_messages.is_empty() {
            write_inline_messages(&self.input_messages, &mut out);
        }
        match self.cost_provenance {
            CostProvenance::Legacy => {}
            CostProvenance::AutoEstimated => out.extend_from_slice(COST_AUTO_MARKER),
            CostProvenance::ExplicitLevel2 => out.extend_from_slice(COST_EXPLICIT_L2_MARKER),
            CostProvenance::OmittedLevel2 => out.extend_from_slice(COST_OMITTED_L2_MARKER),
        }
        out
    }

    /// Replace every non-finite IEEE-754 float (`NaN`, `+inf`, `-inf`) in JSON-serialized span
    /// fields (attributes, events, and message parts) with `JsonValue::Null`. Leaves binary
    /// `f64` columns such as `cost_usd` untouched so level-1 apply preserves exact `dev`/v1.12.0
    /// behavior (including skipping auto-cost estimation when `cost_usd` is `NaN`, and keeping
    /// `dev`'s existing snapshot behavior where a canonical level-1 snapshot turns `NaN`
    /// `cost_usd` into `0.0`). Used during level-1 Multi-Raft apply before `non_finite_float_v1`
    /// activates so JSON-serialized span fields agree identically across replicas, WAL replay,
    /// segment flushes, and canonical level-1 snapshots.
    pub fn canonicalize_non_finite_floats(&mut self) {
        for v in self.attributes.values_mut() {
            v.canonicalize_non_finite_in_place();
        }
        for ev in &mut self.events {
            for v in ev.attributes.values_mut() {
                v.canonicalize_non_finite_in_place();
            }
        }
        for msg in &mut self.input_messages {
            if let Some(ref mut parts) = msg.parts
                && parts.iter().any(JsonValue::needs_internal_encoding)
            {
                let mut cloned: Vec<JsonValue> = parts.iter().cloned().collect();
                for p in &mut cloned {
                    p.canonicalize_non_finite_in_place();
                }
                *parts = std::sync::Arc::from(cloned);
            }
        }
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        if data.len() < 25 {
            return Err(DbError::Codec("truncated span binary header".into()));
        }
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&data[pos..pos + 16]);
        pos += 16;
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
        let has_parent = read_u8(data, &mut pos)?;
        let parent_span_id = if has_parent != 0 {
            if pos + 8 > data.len() {
                return Err(DbError::Codec("truncated parent_span_id".into()));
            }
            let mut p = [0u8; 8];
            p.copy_from_slice(&data[pos..pos + 8]);
            pos += 8;
            Some(SpanId(p))
        } else {
            None
        };
        let session_id = read_str(data, &mut pos)?;
        let conversation_id = read_str(data, &mut pos)?;
        let user_id = read_str(data, &mut pos)?;
        let agent_name = read_str(data, &mut pos)?;
        let agent_version = read_str(data, &mut pos)?;
        let generation_id = read_str(data, &mut pos)?;
        let rollout_group_id = read_str(data, &mut pos)?;
        let embodiment_id = read_str(data, &mut pos)?;
        let name = read_str(data, &mut pos)?;
        let operation_name = read_str(data, &mut pos)?;
        let kind = SpanKind::from_u8(read_u8(data, &mut pos)?);
        let provider = read_str(data, &mut pos)?;
        let model = read_str(data, &mut pos)?;
        let start_ns = varint::decode_u64(data, &mut pos)?;
        let end_ns = varint::decode_u64(data, &mut pos)?;
        let status = SpanStatus::from_u8(read_u8(data, &mut pos)?);
        let status_message = read_str(data, &mut pos)?;
        let finish_reason = read_str(data, &mut pos)?;
        let input_tokens = varint::decode_u64(data, &mut pos)?;
        let output_tokens = varint::decode_u64(data, &mut pos)?;
        let cache_read_tokens = varint::decode_u64(data, &mut pos)?;
        let cache_write_tokens = varint::decode_u64(data, &mut pos)?;
        let reasoning_tokens = varint::decode_u64(data, &mut pos)?;
        if pos + 8 > data.len() {
            return Err(DbError::Codec("truncated cost_usd".into()));
        }
        let cost_usd = f64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let step_index = varint::decode_u64(data, &mut pos)? as u32;
        let tool_name = read_str(data, &mut pos)?;
        let mcp_method = read_str(data, &mut pos)?;
        let mcp_resource_uri = read_str(data, &mut pos)?;
        let context_dag_head = read_opt_hash(data, &mut pos)?;
        let context_depth = varint::decode_u64(data, &mut pos)? as u32;
        let output_blob_ref = read_opt_hash(data, &mut pos)?;
        let tool_args_ref = read_opt_hash(data, &mut pos)?;
        let tool_result_ref = read_opt_hash(data, &mut pos)?;
        let experiment_id = read_str(data, &mut pos)?;
        let dataset_item_id = read_str(data, &mut pos)?;
        let has_fork = read_u8(data, &mut pos)?;
        let (forked_from_trace, forked_from_step) = if has_fork != 0 {
            if pos + 16 > data.len() {
                return Err(DbError::Codec("truncated forked_from_trace".into()));
            }
            let mut ft = [0u8; 16];
            ft.copy_from_slice(&data[pos..pos + 16]);
            pos += 16;
            let step = varint::decode_u64(data, &mut pos)? as u32;
            (Some(TraceId(ft)), Some(step))
        } else {
            (None, None)
        };
        let tag_len = varint::decode_u64(data, &mut pos)? as usize;
        let mut tags = Vec::with_capacity(tag_len);
        for _ in 0..tag_len {
            tags.push(read_str(data, &mut pos)?);
        }
        let attrs_str = read_str(data, &mut pos)?;
        let attributes = if attrs_str.is_empty() || attrs_str == "{}" {
            BTreeMap::new()
        } else {
            json::parse_tagged_internal(&attrs_str)?
                .as_object()
                .cloned()
                .unwrap_or_default()
        };
        let events_str = read_str(data, &mut pos)?;
        let events = if events_str.is_empty() || events_str == "[]" {
            Vec::new()
        } else {
            json::parse_tagged_internal(&events_str)?
                .as_array()
                .map(|a| a.iter().filter_map(SpanEvent::from_json).collect())
                .unwrap_or_default()
        };
        let emb_len = varint::decode_u64(data, &mut pos)? as usize;
        let embedding = if emb_len > 0 {
            if pos + emb_len * 4 > data.len() {
                return Err(DbError::Codec("truncated embedding".into()));
            }
            let mut v = Vec::with_capacity(emb_len);
            for _ in 0..emb_len {
                v.push(f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
                pos += 4;
            }
            Some(v)
        } else {
            None
        };

        let input_messages = if data[pos..].starts_with(INLINE_MESSAGES) {
            read_inline_messages(data, &mut pos)?
        } else {
            Vec::new()
        };
        let cost_provenance = if data[pos..].starts_with(COST_AUTO_MARKER) {
            CostProvenance::AutoEstimated
        } else if data[pos..].starts_with(COST_EXPLICIT_L2_MARKER) {
            CostProvenance::ExplicitLevel2
        } else if data[pos..].starts_with(COST_OMITTED_L2_MARKER) {
            CostProvenance::OmittedLevel2
        } else {
            CostProvenance::Legacy
        };

        Ok(Self {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            parent_span_id,
            session_id,
            conversation_id,
            user_id,
            agent_name,
            agent_version,
            generation_id,
            rollout_group_id,
            embodiment_id,
            name,
            operation_name,
            kind,
            provider,
            model,
            start_ns,
            end_ns,
            status,
            status_message,
            finish_reason,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            reasoning_tokens,
            cost_usd,
            cost_provenance,
            replaced_eqver_ambiguous_cost: false,
            step_index,
            tool_name,
            mcp_method,
            mcp_resource_uri,
            context_dag_head,
            context_depth,
            output_blob_ref,
            tool_args_ref,
            tool_result_ref,
            input_messages,
            output_text: String::new(),
            tool_args: String::new(),
            tool_result: String::new(),
            experiment_id,
            dataset_item_id,
            forked_from_trace,
            forked_from_step,
            embedding,
            tags,
            attributes,
            events,
            rls_alert_tenant_override: None,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "trace_id".into(),
            JsonValue::String(self.display_trace_id().into_owned()),
        );
        m.insert(
            "span_id".into(),
            JsonValue::String(self.display_span_id().into_owned()),
        );
        if let Some(p) = self.display_parent_span_id() {
            m.insert("parent_span_id".into(), JsonValue::String(p.into_owned()));
        }
        m.insert("session_id".into(), JsonValue::String(self.session_id.clone()));
        m.insert("conversation_id".into(), JsonValue::String(self.conversation_id.clone()));
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("agent_name".into(), JsonValue::String(self.agent_name.clone()));
        m.insert("agent_version".into(), JsonValue::String(self.agent_version.clone()));
        if !self.generation_id.is_empty() {
            m.insert("generation_id".into(), JsonValue::String(self.generation_id.clone()));
        }
        if !self.rollout_group_id.is_empty() {
            m.insert("rollout_group_id".into(), JsonValue::String(self.rollout_group_id.clone()));
        }
        if !self.embodiment_id.is_empty() {
            m.insert("embodiment_id".into(), JsonValue::String(self.embodiment_id.clone()));
        }
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("operation_name".into(), JsonValue::String(self.operation_name.clone()));
        m.insert("kind".into(), JsonValue::String(self.kind.as_str().into()));
        m.insert("provider".into(), JsonValue::String(self.provider.clone()));
        m.insert("model".into(), JsonValue::String(self.model.clone()));
        m.insert("start_ns".into(), JsonValue::Int(self.start_ns as i64));
        m.insert("end_ns".into(), JsonValue::Int(self.end_ns as i64));
        m.insert("duration_ms".into(), JsonValue::Float(self.duration_ms()));
        m.insert("status".into(), JsonValue::String(self.status.as_str().into()));
        if !self.status_message.is_empty() {
            m.insert("status_message".into(), JsonValue::String(self.status_message.clone()));
        }
        if !self.finish_reason.is_empty() {
            m.insert("finish_reason".into(), JsonValue::String(self.finish_reason.clone()));
        }
        m.insert("input_tokens".into(), JsonValue::Int(self.input_tokens as i64));
        m.insert("output_tokens".into(), JsonValue::Int(self.output_tokens as i64));
        m.insert("cache_read_tokens".into(), JsonValue::Int(self.cache_read_tokens as i64));
        m.insert("cache_write_tokens".into(), JsonValue::Int(self.cache_write_tokens as i64));
        m.insert("reasoning_tokens".into(), JsonValue::Int(self.reasoning_tokens as i64));
        m.insert("cost_usd".into(), JsonValue::Float(self.cost_usd));
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        if !self.tool_name.is_empty() {
            m.insert("tool_name".into(), JsonValue::String(self.tool_name.clone()));
        }
        if !self.mcp_method.is_empty() {
            m.insert("mcp_method".into(), JsonValue::String(self.mcp_method.clone()));
        }
        if !self.mcp_resource_uri.is_empty() {
            m.insert("mcp_resource_uri".into(), JsonValue::String(self.mcp_resource_uri.clone()));
        }
        if let Some(h) = self.context_dag_head {
            m.insert("context_dag_head".into(), JsonValue::String(h.to_hex()));
            m.insert("context_depth".into(), JsonValue::Int(self.context_depth as i64));
        }
        if !self.input_messages.is_empty() {
            m.insert(
                "input_messages".into(),
                JsonValue::Array(self.input_messages.iter().map(|c| c.to_json()).collect()),
            );
        }
        if !self.output_text.is_empty() {
            m.insert("output_text".into(), JsonValue::String(self.output_text.clone()));
        }
        if !self.tool_args.is_empty() {
            m.insert("tool_args".into(), JsonValue::String(self.tool_args.clone()));
        }
        if !self.tool_result.is_empty() {
            m.insert("tool_result".into(), JsonValue::String(self.tool_result.clone()));
        }
        if !self.experiment_id.is_empty() {
            m.insert("experiment_id".into(), JsonValue::String(self.experiment_id.clone()));
        }
        if !self.dataset_item_id.is_empty() {
            m.insert("dataset_item_id".into(), JsonValue::String(self.dataset_item_id.clone()));
        }
        if let Some(ft) = self.forked_from_trace {
            m.insert("forked_from_trace".into(), JsonValue::String(ft.to_hex()));
            if let Some(fs) = self.forked_from_step {
                m.insert("forked_from_step".into(), JsonValue::Int(fs as i64));
            }
        }
        if !self.tags.is_empty() {
            m.insert(
                "tags".into(),
                JsonValue::Array(self.tags.iter().map(|t| JsonValue::String(t.clone())).collect()),
            );
        }
        if !self.attributes.is_empty() {
            let has_internal = self.attributes.keys().any(|k| is_hidden_span_attr(k));
            if has_internal {
                let public_attrs: BTreeMap<String, JsonValue> = self
                    .attributes
                    .iter()
                    .filter(|(k, _)| !is_hidden_span_attr(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if !public_attrs.is_empty() {
                    m.insert("attributes".into(), JsonValue::Object(public_attrs));
                }
            } else {
                m.insert("attributes".into(), JsonValue::Object(self.attributes.clone()));
            }
        }
        if !self.events.is_empty() {
            m.insert(
                "events".into(),
                JsonValue::Array(self.events.iter().map(|e| e.to_json()).collect()),
            );
        }
        if let Some(ref emb) = self.embedding {
            m.insert(
                "embedding".into(),
                JsonValue::Array(emb.iter().map(|&f| JsonValue::Float(f as f64)).collect()),
            );
        }
        JsonValue::Object(m)
    }

    /// [`Self::to_json`] for trace read responses: each input message's `content` is its
    /// [`ChatMessage::effective_text`]. Replication, storage and hashing keep [`Self::to_json`].
    pub fn to_read_json(&self) -> JsonValue {
        let mut val = self.to_json();
        if let JsonValue::Object(m) = &mut val
            && let Some(JsonValue::Array(msgs)) = m.get_mut("input_messages")
        {
            for (out, msg) in msgs.iter_mut().zip(&self.input_messages) {
                if let Cow::Owned(text) = msg.effective_text()
                    && let JsonValue::Object(fields) = out
                {
                    fields.insert("content".into(), JsonValue::String(text));
                }
            }
        }
        val
    }

    /// Internal-only top-level JSON key carrying [`Self::rls_alert_tenant_override`] across
    /// trusted internal replication and branch-catalog hops without altering persisted
    /// `.tseg`/WAL bytes, `attributes`, or `SpanLwwKey`. Never emitted by [`Self::to_json`] and
    /// ignored by [`Self::from_json`].
    const INTERNAL_JSON_RLS_ALERT_TENANT_OVERRIDE: &'static str =
        "__tdb_rls_alert_tenant_override";

    /// Attach [`Self::rls_alert_tenant_override`] to a trusted internal JSON object (never
    /// exposed in public API responses).
    pub(crate) fn insert_rls_alert_tenant_override_json(
        &self,
        obj: &mut BTreeMap<String, JsonValue>,
    ) {
        if let Some(ref alert_override) = self.rls_alert_tenant_override {
            let wire_val = match alert_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(tenant) => JsonValue::String(tenant.to_string()),
                None => JsonValue::Null,
            };
            obj.insert(Self::INTERNAL_JSON_RLS_ALERT_TENANT_OVERRIDE.into(), wire_val);
        }
    }

    /// Decode [`Self::rls_alert_tenant_override`] from a trusted internal JSON value.
    pub(crate) fn parse_rls_alert_tenant_override_json(v: &JsonValue) -> Option<Option<String>> {
        v.get(Self::INTERNAL_JSON_RLS_ALERT_TENANT_OVERRIDE)
            .map(|ov| match ov {
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_string())
                }
                _ => None,
            })
    }

    /// Serialize for trusted internal replication hops (Multi-Raft, WAL follower, shard rebalance
    /// export/import, geo-replication), preserving server-stamped [`ATTR_RLS_TENANT_SCOPE`],
    /// [`ATTR_PARTIAL_MASK`], any stored [`ATTR_WRITE_EPOCH`] attribute verbatim (independent of
    /// the current thread's apply-level state, so level-1 user-supplied values survive snapshot
    /// transfer and rebalance intact), verbatim [`ATTR_WAN_TENANT_PROVENANCE`], and any in-memory
    /// [`Self::rls_alert_tenant_override`] while [`Self::to_json`] continues hiding internal span
    /// attributes from public API responses.
    pub fn to_internal_json(&self) -> JsonValue {
        let mut val = self.to_json();
        let rls_scope = self.rls_tenant_scope().map(str::to_string);
        let write_epoch_val = self.attributes.get(ATTR_WRITE_EPOCH).cloned();
        let partial_mask = self
            .attributes
            .get(ATTR_PARTIAL_MASK)
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let wan_prov = self.attributes.get(ATTR_WAN_TENANT_PROVENANCE).cloned();
        if let JsonValue::Object(ref mut m) = val {
            if self.start_ns > i64::MAX as u64 {
                m.insert("start_ns".into(), JsonValue::String(self.start_ns.to_string()));
            }
            if self.end_ns > i64::MAX as u64 {
                m.insert("end_ns".into(), JsonValue::String(self.end_ns.to_string()));
            }
            if !self.events.is_empty()
                && self.events.iter().any(|e| e.timestamp_ns > i64::MAX as u64)
            {
                let evs = self
                    .events
                    .iter()
                    .map(|e| {
                        let mut em = BTreeMap::new();
                        em.insert("name".into(), JsonValue::String(e.name.clone()));
                        if e.timestamp_ns > i64::MAX as u64 {
                            em.insert(
                                "timestamp_ns".into(),
                                JsonValue::String(e.timestamp_ns.to_string()),
                            );
                        } else {
                            em.insert("timestamp_ns".into(), JsonValue::Int(e.timestamp_ns as i64));
                        }
                        em.insert("attributes".into(), JsonValue::Object(e.attributes.clone()));
                        JsonValue::Object(em)
                    })
                    .collect();
                m.insert("events".into(), JsonValue::Array(evs));
            }
            if rls_scope.is_some()
                || write_epoch_val.is_some()
                || partial_mask.is_some()
                || wan_prov.is_some()
            {
                let attrs = match m.get_mut("attributes") {
                    Some(JsonValue::Object(attrs)) => attrs,
                    _ => {
                        m.insert("attributes".into(), JsonValue::Object(BTreeMap::new()));
                        match m.get_mut("attributes") {
                            Some(JsonValue::Object(attrs)) => attrs,
                            _ => unreachable!(),
                        }
                    }
                };
                if let Some(scope) = rls_scope {
                    attrs.insert(ATTR_RLS_TENANT_SCOPE.into(), JsonValue::String(scope));
                }
                if let Some(epoch_val) = write_epoch_val {
                    attrs.insert(ATTR_WRITE_EPOCH.into(), epoch_val);
                }
                if let Some(mask) = partial_mask {
                    attrs.insert(ATTR_PARTIAL_MASK.into(), JsonValue::String(mask));
                }
                if let Some(prov) = wan_prov {
                    attrs.insert(ATTR_WAN_TENANT_PROVENANCE.into(), prov);
                }
            }
            match self.cost_provenance {
                CostProvenance::Legacy => {}
                CostProvenance::AutoEstimated => {
                    m.insert("_tdb_cost_auto".into(), JsonValue::Bool(true));
                }
                CostProvenance::ExplicitLevel2 => {
                    m.insert("_tdb_cost_prov".into(), JsonValue::String("explicit_l2".into()));
                }
                CostProvenance::OmittedLevel2 => {
                    m.insert("_tdb_cost_prov".into(), JsonValue::String("omitted_l2".into()));
                }
            }
            self.insert_rls_alert_tenant_override_json(m);
        }
        val
    }

    /// Deserialize a span from a trusted internal replication hop, preserving server-stamped
    /// [`ATTR_RLS_TENANT_SCOPE`], [`ATTR_PARTIAL_MASK`] (present OR absent!), any stored
    /// [`ATTR_WRITE_EPOCH`] value verbatim (independent of the current thread's apply-level
    /// state), verbatim [`ATTR_WAN_TENANT_PROVENANCE`] (including any non-string, empty, or
    /// padded value emitted by a pre-upgrade peer during mixed-version level-1 apply), internal
    /// cost provenance metadata, and any [`Self::rls_alert_tenant_override`] while skipping
    /// untrusted-ingress timestamp upper-bound checks so legacy committed spans always replay
    /// identically across versions (and public [`Self::from_json`] continues to strip or ignore
    /// them).
    pub fn from_internal_json(v: &JsonValue) -> Result<Self> {
        let rls_stamp = v
            .get("attributes")
            .and_then(|a| a.get(ATTR_RLS_TENANT_SCOPE))
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let write_epoch_val = v
            .get("attributes")
            .and_then(|a| a.get(ATTR_WRITE_EPOCH))
            .cloned();
        let partial_mask = v
            .get("attributes")
            .and_then(|a| a.get(ATTR_PARTIAL_MASK))
            .and_then(|x| x.as_str())
            .map(str::to_string);
        let wan_prov = v
            .get("attributes")
            .and_then(|a| a.get(ATTR_WAN_TENANT_PROVENANCE))
            .cloned();
        let cost_provenance = match v.get("_tdb_cost_prov").and_then(|x| x.as_str()) {
            Some("explicit_l2") => CostProvenance::ExplicitLevel2,
            Some("omitted_l2") => CostProvenance::OmittedLevel2,
            Some("auto") => CostProvenance::AutoEstimated,
            _ if v
                .get("_tdb_cost_auto")
                .and_then(|x| x.as_bool())
                .unwrap_or(false) =>
            {
                CostProvenance::AutoEstimated
            }
            _ => CostProvenance::Legacy,
        };
        let alert_override = Self::parse_rls_alert_tenant_override_json(v);
        // Preserve explicit `JsonValue::Null` entries stored in `v["attributes"]` (such as
        // level-1 canonicalized non-finite float attributes in Multi-Raft snapshots), which
        // `from_json_inner` strips for public untrusted partial-update ingress.
        let preserved_null_attrs: Vec<String> = v
            .get("attributes")
            .and_then(|a| a.as_object())
            .map(|obj| {
                obj.iter()
                    .filter(|(k, val)| {
                        !is_hidden_span_attr(k)
                            && !matches!(
                                k.as_str(),
                                "_version" | "_peerdb_version" | "is_deleted" | "_peerdb_is_deleted"
                            )
                            && matches!(val, JsonValue::Null)
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        let mut sp = Self::from_json_inner(v, None, None, None, false)?;
        for k in preserved_null_attrs {
            sp.attributes.entry(k).or_insert(JsonValue::Null);
        }
        if let Some(stamp) = rls_stamp {
            sp.stamp_rls_tenant_scope(&stamp);
        }
        if let Some(epoch_val) = write_epoch_val {
            sp.attributes.insert(ATTR_WRITE_EPOCH.into(), epoch_val);
        }
        if let Some(mask) = partial_mask {
            sp.attributes
                .insert(ATTR_PARTIAL_MASK.into(), JsonValue::String(mask));
        } else {
            sp.attributes.remove(ATTR_PARTIAL_MASK);
        }
        if let Some(prov) = wan_prov {
            sp.attributes
                .insert(ATTR_WAN_TENANT_PROVENANCE.into(), prov);
        }
        sp.cost_provenance = cost_provenance;
        sp.rls_alert_tenant_override = alert_override;
        Ok(sp)
    }

    /// Decode this span's explicit [`PartialSpanMask`], if present.
    #[inline]
    pub fn partial_mask(&self) -> Option<PartialSpanMask> {
        self.attributes
            .get(ATTR_PARTIAL_MASK)
            .and_then(|v| v.as_str())
            .and_then(PartialSpanMask::decode)
    }

    /// Returns `true` when this span carries an explicit [`PartialSpanMask`] with at least one
    /// omitted field or without `clear_all_attrs` set.
    #[inline]
    pub fn has_incomplete_partial_mask(&self) -> bool {
        self.partial_mask().is_some_and(|m| !m.is_complete())
    }

    /// Stamp or remove [`ATTR_PARTIAL_MASK`] on `self` based on `mask`.
    pub fn set_partial_mask(&mut self, mask: Option<&PartialSpanMask>) {
        match mask {
            Some(m) if !m.is_complete() => {
                self.attributes
                    .insert(ATTR_PARTIAL_MASK.into(), JsonValue::String(m.encode()));
            }
            _ => {
                self.attributes.remove(ATTR_PARTIAL_MASK);
            }
        }
    }

    /// Merge omitted fields and attributes from `older` into `self` using explicit presence masks.
    ///
    /// - If `self` has NO [`ATTR_PARTIAL_MASK`] (e.g. a legacy wholesale span or struct literal),
    ///   this is a strict NO-OP (wholesale replacement preserved for backward compatibility).
    /// - If `self` HAS a [`PartialSpanMask`], ONLY fields whose presence bit is `0` inherit from
    ///   `older` (if `older`'s mask has that bit set, or `older` is a full span without a mask).
    ///   Explicit zeros (`0`, `0.0`), empty strings (`""`), `null`s, `SpanKind::Custom`, and
    ///   `SpanStatus::Unset` have their presence bit set to `1` and are NEVER overwritten!
    /// - Merged masks record `self.present | older.present`, `self.clear_all || older.clear_all`,
    ///   and `self.cleared ∪ (older.cleared \ keys(self.attrs))`, making repeated merges strictly
    ///   associative across partial compaction and arbitrary scan groupings.
    #[inline]
    fn is_partial_attr_control_key(k: &str) -> bool {
        is_internal_raw_id_attr(k)
            || matches!(
                k,
                "_version"
                    | "_peerdb_version"
                    | "is_deleted"
                    | "_peerdb_is_deleted"
                    | "input"
                    | "output_text"
                    | "tool_args"
                    | "tool_result"
            )
    }

    /// Returns `true` when `older` has no field bit, user attribute, or cleared attribute that
    /// `self` lacks (a cleared attribute counts as present), so dropping `older` behind `self`
    /// cannot change the merged result of [`Self::merge_partial_from`].
    pub fn covers_older_part(&self, older: &Span) -> bool {
        let Some(cur_mask) = self.partial_mask() else {
            return true;
        };
        if cur_mask.is_complete() {
            return true;
        }
        let old_mask = older.partial_mask().unwrap_or_else(PartialSpanMask::full);
        if ((old_mask.present & PartialSpanMask::ALL_FIELD_BITS) & !cur_mask.present) != 0 {
            return false;
        }
        if cur_mask.clear_all_attrs {
            return true;
        }
        if old_mask.clear_all_attrs {
            return false;
        }
        for k in older.attributes.keys() {
            if Self::is_partial_attr_control_key(k) {
                continue;
            }
            if !self.attributes.contains_key(k) && !cur_mask.cleared_attrs.contains(k) {
                return false;
            }
        }
        for k in &old_mask.cleared_attrs {
            if !self.attributes.contains_key(k) && !cur_mask.cleared_attrs.contains(k) {
                return false;
            }
        }
        true
    }

    pub fn merge_partial_from(&mut self, older: &Span) {
        let Some(mut cur_mask) = self.partial_mask() else {
            return;
        };
        if cur_mask.is_complete() {
            self.attributes.remove(ATTR_PARTIAL_MASK);
            return;
        }
        let old_mask = older.partial_mask().unwrap_or_else(PartialSpanMask::full);

        macro_rules! inherit_field {
            ($bit:expr, $field:ident) => {
                if !cur_mask.has($bit) && old_mask.has($bit) {
                    self.$field = older.$field.clone();
                    cur_mask.present |= $bit;
                }
            };
        }

        if !cur_mask.has(PartialSpanMask::BIT_PARENT_SPAN_ID)
            && old_mask.has(PartialSpanMask::BIT_PARENT_SPAN_ID)
        {
            self.parent_span_id = older.parent_span_id;
            if let Some(raw_pid) = older.attributes.get(ATTR_RAW_PARENT_SPAN_ID) {
                self.attributes
                    .insert(ATTR_RAW_PARENT_SPAN_ID.into(), raw_pid.clone());
            } else {
                self.attributes.remove(ATTR_RAW_PARENT_SPAN_ID);
            }
            cur_mask.present |= PartialSpanMask::BIT_PARENT_SPAN_ID;
        }
        inherit_field!(PartialSpanMask::BIT_SESSION_ID, session_id);
        inherit_field!(PartialSpanMask::BIT_CONVERSATION_ID, conversation_id);
        inherit_field!(PartialSpanMask::BIT_USER_ID, user_id);
        inherit_field!(PartialSpanMask::BIT_AGENT_NAME, agent_name);
        inherit_field!(PartialSpanMask::BIT_AGENT_VERSION, agent_version);
        inherit_field!(PartialSpanMask::BIT_GENERATION_ID, generation_id);
        inherit_field!(PartialSpanMask::BIT_ROLLOUT_GROUP_ID, rollout_group_id);
        inherit_field!(PartialSpanMask::BIT_EMBODIMENT_ID, embodiment_id);
        inherit_field!(PartialSpanMask::BIT_NAME, name);
        inherit_field!(PartialSpanMask::BIT_OPERATION_NAME, operation_name);
        if !cur_mask.has(PartialSpanMask::BIT_KIND) && old_mask.has(PartialSpanMask::BIT_KIND) {
            self.kind = older.kind;
            cur_mask.present |= PartialSpanMask::BIT_KIND;
        }
        inherit_field!(PartialSpanMask::BIT_PROVIDER, provider);
        inherit_field!(PartialSpanMask::BIT_MODEL, model);

        if !cur_mask.has(PartialSpanMask::BIT_START_NS)
            && old_mask.has(PartialSpanMask::BIT_START_NS)
        {
            self.start_ns = older.start_ns;
            cur_mask.present |= PartialSpanMask::BIT_START_NS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_END_NS) && old_mask.has(PartialSpanMask::BIT_END_NS) {
            self.end_ns = older.end_ns;
            cur_mask.present |= PartialSpanMask::BIT_END_NS;
        }
        if cur_mask.has(PartialSpanMask::BIT_START_NS) && cur_mask.has(PartialSpanMask::BIT_END_NS)
        {
            if self.end_ns < self.start_ns {
                self.end_ns = self.start_ns;
            }
        } else if cur_mask.has(PartialSpanMask::BIT_END_NS) {
            // `start_ns` is still omitted (synthetic fallback); keep `start_ns == end_ns` without
            // setting `BIT_START_NS` so an older span can backfill the real `start_ns`.
            self.start_ns = self.end_ns;
        } else if cur_mask.has(PartialSpanMask::BIT_START_NS) {
            // `end_ns` is still omitted; keep `end_ns == start_ns` without setting `BIT_END_NS`.
            self.end_ns = self.start_ns;
        }

        if !cur_mask.has(PartialSpanMask::BIT_STATUS) && old_mask.has(PartialSpanMask::BIT_STATUS) {
            self.status = older.status;
            cur_mask.present |= PartialSpanMask::BIT_STATUS;
        }
        inherit_field!(PartialSpanMask::BIT_STATUS_MESSAGE, status_message);
        inherit_field!(PartialSpanMask::BIT_FINISH_REASON, finish_reason);

        if !cur_mask.has(PartialSpanMask::BIT_INPUT_TOKENS)
            && old_mask.has(PartialSpanMask::BIT_INPUT_TOKENS)
        {
            self.input_tokens = older.input_tokens;
            cur_mask.present |= PartialSpanMask::BIT_INPUT_TOKENS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_OUTPUT_TOKENS)
            && old_mask.has(PartialSpanMask::BIT_OUTPUT_TOKENS)
        {
            self.output_tokens = older.output_tokens;
            cur_mask.present |= PartialSpanMask::BIT_OUTPUT_TOKENS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_CACHE_READ_TOKENS)
            && old_mask.has(PartialSpanMask::BIT_CACHE_READ_TOKENS)
        {
            self.cache_read_tokens = older.cache_read_tokens;
            cur_mask.present |= PartialSpanMask::BIT_CACHE_READ_TOKENS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_CACHE_WRITE_TOKENS)
            && old_mask.has(PartialSpanMask::BIT_CACHE_WRITE_TOKENS)
        {
            self.cache_write_tokens = older.cache_write_tokens;
            cur_mask.present |= PartialSpanMask::BIT_CACHE_WRITE_TOKENS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_REASONING_TOKENS)
            && old_mask.has(PartialSpanMask::BIT_REASONING_TOKENS)
        {
            self.reasoning_tokens = older.reasoning_tokens;
            cur_mask.present |= PartialSpanMask::BIT_REASONING_TOKENS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_COST_USD)
            && old_mask.has(PartialSpanMask::BIT_COST_USD)
        {
            self.cost_usd = older.cost_usd;
            cur_mask.present |= PartialSpanMask::BIT_COST_USD;
        }
        if !cur_mask.has(PartialSpanMask::BIT_STEP_INDEX)
            && old_mask.has(PartialSpanMask::BIT_STEP_INDEX)
        {
            self.step_index = older.step_index;
            cur_mask.present |= PartialSpanMask::BIT_STEP_INDEX;
        }

        inherit_field!(PartialSpanMask::BIT_TOOL_NAME, tool_name);
        if !cur_mask.has(PartialSpanMask::BIT_TOOL_ARGS)
            && old_mask.has(PartialSpanMask::BIT_TOOL_ARGS)
        {
            self.tool_args = older.tool_args.clone();
            self.tool_args_ref = older.tool_args_ref;
            if let Some(v) = older.attributes.get("tool_args") {
                self.attributes
                    .entry("tool_args".into())
                    .or_insert_with(|| v.clone());
            }
            cur_mask.present |= PartialSpanMask::BIT_TOOL_ARGS;
        }
        if !cur_mask.has(PartialSpanMask::BIT_TOOL_RESULT)
            && old_mask.has(PartialSpanMask::BIT_TOOL_RESULT)
        {
            self.tool_result = older.tool_result.clone();
            self.tool_result_ref = older.tool_result_ref;
            if let Some(v) = older.attributes.get("tool_result") {
                self.attributes
                    .entry("tool_result".into())
                    .or_insert_with(|| v.clone());
            }
            cur_mask.present |= PartialSpanMask::BIT_TOOL_RESULT;
        }
        inherit_field!(PartialSpanMask::BIT_MCP_METHOD, mcp_method);
        inherit_field!(PartialSpanMask::BIT_MCP_RESOURCE_URI, mcp_resource_uri);

        if !cur_mask.has(PartialSpanMask::BIT_INPUT) && old_mask.has(PartialSpanMask::BIT_INPUT) {
            self.context_dag_head = older.context_dag_head;
            self.context_depth = older.context_depth;
            self.input_messages = older.input_messages.clone();
            if let Some(v) = older.attributes.get("input") {
                self.attributes
                    .entry("input".into())
                    .or_insert_with(|| v.clone());
            }
            cur_mask.present |= PartialSpanMask::BIT_INPUT;
        }
        if !cur_mask.has(PartialSpanMask::BIT_OUTPUT_TEXT)
            && old_mask.has(PartialSpanMask::BIT_OUTPUT_TEXT)
        {
            self.output_text = older.output_text.clone();
            self.output_blob_ref = older.output_blob_ref;
            if let Some(v) = older.attributes.get("output_text") {
                self.attributes
                    .entry("output_text".into())
                    .or_insert_with(|| v.clone());
            }
            cur_mask.present |= PartialSpanMask::BIT_OUTPUT_TEXT;
        }
        inherit_field!(PartialSpanMask::BIT_EXPERIMENT_ID, experiment_id);
        inherit_field!(PartialSpanMask::BIT_DATASET_ITEM_ID, dataset_item_id);
        if !cur_mask.has(PartialSpanMask::BIT_FORKED_FROM_TRACE)
            && old_mask.has(PartialSpanMask::BIT_FORKED_FROM_TRACE)
        {
            self.forked_from_trace = older.forked_from_trace;
            cur_mask.present |= PartialSpanMask::BIT_FORKED_FROM_TRACE;
        }
        if !cur_mask.has(PartialSpanMask::BIT_FORKED_FROM_STEP)
            && old_mask.has(PartialSpanMask::BIT_FORKED_FROM_STEP)
        {
            self.forked_from_step = older.forked_from_step;
            cur_mask.present |= PartialSpanMask::BIT_FORKED_FROM_STEP;
        }
        inherit_field!(PartialSpanMask::BIT_EMBEDDING, embedding);
        inherit_field!(PartialSpanMask::BIT_TAGS, tags);
        inherit_field!(PartialSpanMask::BIT_EVENTS, events);

        // Merge user attributes associatively while respecting explicit clears and clear-all.
        if !cur_mask.clear_all_attrs {
            for (k, v) in &older.attributes {
                if Self::is_partial_attr_control_key(k) {
                    continue;
                }
                if !self.attributes.contains_key(k) && !cur_mask.cleared_attrs.contains(k) {
                    self.attributes.insert(k.clone(), v.clone());
                }
            }
            if old_mask.clear_all_attrs {
                cur_mask.clear_all_attrs = true;
                cur_mask.cleared_attrs.clear();
            } else {
                for k in &old_mask.cleared_attrs {
                    if !self.attributes.contains_key(k) {
                        cur_mask.cleared_attrs.insert(k.clone());
                    }
                }
            }
        }

        // Persist updated mask (or drop it once completely materialized).
        self.set_partial_mask(Some(&cur_mask));
    }

    #[allow(clippy::field_reassign_with_default)]
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let enforce_i64_max_ts = !crate::cluster::apply_level::replicated_apply_below(
            crate::cluster::apply_level::LEVEL_STRICT_SPAN_UINT64_TIMESTAMP,
        );
        Self::from_json_inner(v, None, None, None, enforce_i64_max_ts)
    }

    pub fn from_json_with_defaults(
        v: &JsonValue,
        default_trace_id: TraceId,
        default_span_id: SpanId,
        default_now_ns: u64,
    ) -> Result<Self> {
        let enforce_i64_max_ts = !crate::cluster::apply_level::replicated_apply_below(
            crate::cluster::apply_level::LEVEL_STRICT_SPAN_UINT64_TIMESTAMP,
        );
        Self::from_json_inner(
            v,
            Some(default_trace_id),
            Some(default_span_id),
            Some(default_now_ns),
            enforce_i64_max_ts,
        )
    }

    #[allow(clippy::field_reassign_with_default)]
    fn from_json_inner(
        v: &JsonValue,
        default_trace_id: Option<TraceId>,
        default_span_id: Option<SpanId>,
        default_now_ns: Option<u64>,
        enforce_i64_max_ts: bool,
    ) -> Result<Self> {
        let mut s = Span::default();
        let first_non_empty_str = |keys: &[&str]| -> Option<&str> {
            keys.iter()
                .filter_map(|k| v.get(k).and_then(|x| x.as_str()).map(str::trim))
                .find(|st| !st.is_empty())
        };
        let first_non_null = |keys: &[&str]| -> Option<&JsonValue> {
            keys.iter()
                .filter_map(|k| v.get(k))
                .find(|val| !matches!(val, JsonValue::Null))
        };
        let (trace_id, raw_trace_id) = match first_non_empty_str(&["trace_id"]) {
            Some(ts) => TraceId::parse_lossless(ts),
            None => (default_trace_id.unwrap_or_else(TraceId::new_random), None),
        };
        s.trace_id = trace_id;
        let (span_id, raw_span_id) = match first_non_empty_str(&["span_id", "id"]) {
            Some(ss) => SpanId::parse_lossless(ss),
            None => (default_span_id.unwrap_or_else(SpanId::new_random), None),
        };
        s.span_id = span_id;
        let mut raw_parent_span_id: Option<String> = None;
        if let Some(ps) = first_non_empty_str(&["parent_span_id", "parent_id"])
            && !is_nil_uuid_or_zero_hex(ps)
        {
            let (pid, raw_pid) = SpanId::parse_lossless(ps);
            s.parent_span_id = Some(pid);
            raw_parent_span_id = raw_pid;
        }
        let identity = |keys: &[&str]| {
            SpanIdentity::first(keys.iter().filter_map(|k| v.get(k)), |s| {
                let s = s.trim();
                (!s.is_empty()).then_some(s)
            })
            .map(SpanIdentity::into_string)
            .unwrap_or_default()
        };
        s.session_id = identity(&["session_id", "trace_session_id"]);
        if let Some(id) = v.get("conversation_id").and_then(SpanIdentity::from_value) {
            s.conversation_id = id.into_string();
        } else if !s.session_id.is_empty() {
            s.conversation_id = s.session_id.clone();
        }
        s.user_id = identity(&["user_id", "end_user_id"]);
        if let Some(x) = first_non_empty_str(&["agent_name", "service_name"]) {
            s.agent_name = x.to_string();
        }
        if let Some(x) = v.get("agent_version").and_then(|x| x.as_str()) {
            s.agent_version = x.to_string();
        }
        if let Some(x) = v.get("generation_id").and_then(|x| x.as_str()) {
            s.generation_id = x.to_string();
        }
        if let Some(x) = v.get("rollout_group_id").and_then(|x| x.as_str()) {
            s.rollout_group_id = x.to_string();
        }
        if let Some(x) = v.get("embodiment_id").and_then(|x| x.as_str()) {
            s.embodiment_id = x.to_string();
        }
        if let Some(x) = v.get("name").and_then(|x| x.as_str()) {
            s.name = x.to_string();
        }
        if let Some(x) = v.get("operation_name").and_then(|x| x.as_str()) {
            s.operation_name = x.to_string();
        }
        if let Some(x) = first_non_empty_str(&["kind", "observation_type", "type"]) {
            s.kind = SpanKind::from_str_loose(x);
        }
        if let Some(x) = first_non_empty_str(&["provider", "llm_provider"]) {
            s.provider = x.to_string();
        }
        if let Some(x) = first_non_empty_str(&["model", "model_name"]) {
            s.model = x.to_string();
        }
        // Validate even lower-priority aliases before applying any defaults.
        let parsed_start_ns = parse_span_time(
            v,
            &["start_ns", "start_time", "start_time_unix_nano", "timestamp"],
            enforce_i64_max_ts,
        )?;
        let parsed_end_ns = parse_span_time(
            v,
            &["end_ns", "end_time", "end_time_unix_nano"],
            enforce_i64_max_ts,
        )?;
        s.start_ns = parsed_start_ns
            .or(parsed_end_ns)
            .unwrap_or_else(|| default_now_ns.unwrap_or_else(crate::model::ids::now_unix_nanos));
        s.end_ns = parsed_end_ns
            .or_else(|| {
                first_non_null(&["latency_ms", "duration_ms"])
                    .and_then(|x| x.as_f64())
                    .map(|ms| s.start_ns.saturating_add((ms.max(0.0) * 1e6) as u64))
            })
            .unwrap_or(s.start_ns);
        if enforce_i64_max_ts && s.end_ns > i64::MAX as u64 {
            return Err(DbError::InvalidArgument(format!(
                "invalid end_ns: span end timestamp {} exceeds maximum supported signed 64-bit nanosecond range (i64::MAX)",
                s.end_ns
            )));
        }
        if let Some(st_val) = first_non_null(&["status", "status_code"]) {
            if let Some(x) = st_val.as_str() {
                s.status = SpanStatus::from_str_loose(x);
            } else if let Some(code) = st_val.as_u64() {
                s.status = SpanStatus::from_u8(code as u8);
            }
        }
        if let Some(x) = v.get("status_message").and_then(|x| x.as_str()) {
            s.status_message = x.to_string();
        }
        if let Some(x) = v.get("finish_reason").and_then(|x| x.as_str()) {
            s.finish_reason = x.to_string();
        }
        s.input_tokens = first_non_null(&["input_tokens", "prompt_tokens"])
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        s.output_tokens = first_non_null(&["output_tokens", "completion_tokens"])
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        s.cache_read_tokens = v.get("cache_read_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
        s.cache_write_tokens = v.get("cache_write_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
        s.reasoning_tokens = v.get("reasoning_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
        s.cost_usd = first_non_null(&["cost_usd", "cost", "total_cost"])
            .and_then(|x| x.as_f64())
            .unwrap_or(0.0);
        s.step_index = v.get("step_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        if let Some(x) = v.get("tool_name").and_then(|x| x.as_str()) {
            s.tool_name = x.to_string();
        }
        if let Some(x) = v.get("mcp_method").and_then(|x| x.as_str()) {
            s.mcp_method = x.to_string();
        }
        if let Some(x) = v.get("mcp_resource_uri").and_then(|x| x.as_str()) {
            s.mcp_resource_uri = x.to_string();
        }
        if let Some(arr) = v.get("input_messages").and_then(|x| x.as_array()) {
            s.input_messages = arr.iter().filter_map(ChatMessage::from_json).collect();
        }
        let mut parsed_input_attr: Option<String> = None;
        if let Some(inp) = first_non_null(&["input", "input_text"]) {
            let raw_input_str = match inp {
                JsonValue::String(st) => st.clone(),
                other => other.to_canonical_string(),
            };
            if !raw_input_str.is_empty() {
                if s.input_messages.is_empty() {
                    let parsed = parse_input_to_messages(inp, &raw_input_str);
                    // Avoid 2× Merkle storage for huge (>= 2 KiB) opaque non-chat `input` strings
                    // that `parse_input_to_messages` merely wraps as a single fallback user message:
                    // `attributes["input"]` already deduplicates them via 64 KiB FastCDC + Zstd!
                    let is_large_opaque_dup = raw_input_str.len() >= 2048
                        && parsed.len() == 1
                        && parsed[0].role == "user"
                        && parsed[0].content == raw_input_str;
                    if !is_large_opaque_dup {
                        s.input_messages = parsed;
                    }
                }
                // Avoid 2× storage only for large (>= 2 KiB) chat payloads already stored in
                // `input_messages`; always preserve small (< 2 KiB) `input` strings in
                // `attributes["input"]` for ClickHouse / FutureAGI query parity.
                if s.input_messages.is_empty() || raw_input_str.len() < 2048 {
                    parsed_input_attr = Some(raw_input_str);
                }
            }
        }
        if let Some(x) = first_non_null(&["output_text", "output"]) {
            s.output_text = match x {
                JsonValue::String(st) => st.clone(),
                JsonValue::Null => String::new(),
                other => other.to_canonical_string(),
            };
        }
        if let Some(x) = v.get("tool_args") {
            s.tool_args = match x {
                JsonValue::String(st) => st.clone(),
                JsonValue::Null => String::new(),
                other => other.to_canonical_string(),
            };
        }
        if let Some(x) = v.get("tool_result") {
            s.tool_result = match x {
                JsonValue::String(st) => st.clone(),
                JsonValue::Null => String::new(),
                other => other.to_canonical_string(),
            };
        }
        if let Some(x) = v.get("experiment_id").and_then(|x| x.as_str()) {
            s.experiment_id = x.to_string();
        }
        if let Some(x) = v.get("dataset_item_id").and_then(|x| x.as_str()) {
            s.dataset_item_id = x.to_string();
        }
        if let Some(ft) = v.get("forked_from_trace").and_then(|x| x.as_str())
            && !ft.is_empty() {
                s.forked_from_trace = Some(TraceId::parse_flexible(ft)?);
            }
        s.forked_from_step = v.get("forked_from_step").and_then(|x| x.as_u64()).map(|u| u as u32);
        s.embedding = parse_optional_embedding(v)?;
        if let Some(arr) = v.get("tags").and_then(|x| x.as_array()) {
            s.tags = arr.iter().filter_map(|x| x.as_str().map(|st| st.to_string())).collect();
        }
        if let Some(obj) = v.get("attributes").and_then(|x| x.as_object()) {
            s.attributes = obj.clone();
        }
        if let Some(inp_text) = parsed_input_attr {
            s.attributes
                .entry("input".into())
                .or_insert(JsonValue::String(inp_text));
        }

        // Merge ClickHouse / FutureAGI `fi-collector` typed attribute maps cleanly into `s.attributes`:
        if let Some(obj) = v.get("attrs_string").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if !matches!(val, JsonValue::Null) && !s.attributes.contains_key(k) {
                    let sv = match val {
                        JsonValue::String(st) => JsonValue::String(st.clone()),
                        other => JsonValue::String(other.to_canonical_string()),
                    };
                    s.attributes.insert(k.clone(), sv);
                }
            }
        }
        if let Some(obj) = v.get("attrs_number").and_then(|x| x.as_object()) {
            let allow_nf = crate::cluster::apply_level::non_finite_float_semantics_enabled();
            for (k, val) in obj {
                if !matches!(val, JsonValue::Null) && !s.attributes.contains_key(k) {
                    let nv = match val {
                        JsonValue::Int(i) => JsonValue::Int(*i),
                        JsonValue::Float(f) if allow_nf || f.is_finite() => JsonValue::Float(*f),
                        JsonValue::String(st) => {
                            if let Ok(i) = st.trim().parse::<i64>() {
                                JsonValue::Int(i)
                            } else if let Ok(f) = st.trim().parse::<f64>()
                                && (allow_nf || f.is_finite())
                            {
                                JsonValue::Float(f)
                            } else {
                                JsonValue::String(st.clone())
                            }
                        }
                        other => other.clone(),
                    };
                    s.attributes.insert(k.clone(), nv);
                }
            }
        }
        if let Some(obj) = v.get("attrs_bool").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if !matches!(val, JsonValue::Null)
                    && !s.attributes.contains_key(k)
                    && let Some(b) = parse_flexible_bool(val)
                {
                    s.attributes.insert(k.clone(), JsonValue::Bool(b));
                }
            }
        }
        // Promote explicit top-level scope columns BEFORE merging nested `attributes_extra` /
        // `resource_attrs` / `metadata` payloads so explicit top-level scope columns are not
        // silently overridden by nested JSON strings or objects.
        for (src_key, dst_key) in [
            ("project_id", "project_id"),
            ("tracer_project_id", "project_id"),
            ("tenant_id", "tenant_id"),
            ("org_id", "org_id"),
            ("organization_id", "org_id"),
            ("workspace_id", "workspace_id"),
            ("customer_id", "customer_id"),
        ] {
            if let Some(val) = v.get(src_key)
                && !matches!(val, JsonValue::Null)
                && !s.attributes.contains_key(dst_key)
            {
                s.attributes.insert(dst_key.into(), val.clone());
            }
        }
        merge_object_or_json_str(&mut s.attributes, v.get("attributes_extra"), Some("attributes_extra"));
        merge_object_or_json_str(&mut s.attributes, v.get("resource_attrs"), None);
        merge_object_or_json_str(&mut s.attributes, v.get("metadata"), None);

        // Promote remaining top-level prompt, service & gateway JSON fields into canonical
        // shredded attributes (zero breaking .tseg format change, full zonemap/RLS support).
        for (src_key, dst_key) in [
            ("service_name", "service_name"),
            ("environment", "environment"),
            ("prompt_name", "prompt_name"),
            ("prompt_version", "prompt_version"),
            ("prompt_version_id", "prompt_version"),
            ("trace_name", "trace_name"),
            ("ttft_ms", "ttft_ms"),
            ("guardrail_triggered", "guardrail_triggered"),
            ("guardrail_policy", "guardrail_policy"),
            ("cache_hit", "cache_hit"),
            ("fallback_used", "fallback_used"),
        ] {
            if let Some(val) = v.get(src_key)
                && !matches!(val, JsonValue::Null)
                && !s.attributes.contains_key(dst_key)
            {
                s.attributes.insert(dst_key.into(), val.clone());
            }
        }
        // Preserve ClickHouse ReplacingMergeTree / PeerDB LWW versioning & soft-delete flags.
        // Normalize top-level fields and nested PeerDB aliases with the same precedence and
        // parsing used on reads, view updates, rebuilds and projected compaction.
        let field = |key: &str| v.get(key).filter(|x| !matches!(x, JsonValue::Null));
        let native = field("_version").or_else(|| s.attributes.get("_version"));
        let peer = field("_peerdb_version").or_else(|| s.attributes.get("_peerdb_version"));
        if field("_version").is_some() || peer.is_some() {
            let version = lww_version_from_fields(native, peer);
            let value = i64::try_from(version)
                .map(JsonValue::Int)
                .unwrap_or_else(|_| JsonValue::String(version.to_string()));
            s.attributes.insert("_version".into(), value);
        }
        let native = field("is_deleted").or_else(|| s.attributes.get("is_deleted"));
        let peer = field("_peerdb_is_deleted").or_else(|| s.attributes.get("_peerdb_is_deleted"));
        if field("is_deleted").is_some() || peer.is_some() {
            let deleted = lww_deleted_from_fields(native, peer);
            s.attributes.insert("is_deleted".into(), JsonValue::Bool(deleted));
        }
        // Defense-in-depth reserved-key enforcement: strip any client-supplied internal span attributes
        // regardless of whether they came from `attributes`, `attrs_string`, `metadata`,
        // `resource_attrs`, or `attributes_extra` before stamping authentic non-canonical raw IDs
        // and the explicit partial-update presence mask.
        s.attributes
            .retain(|k, val| !is_hidden_span_attr(k) && !matches!(val, JsonValue::Null));
        if let Some(mask) = PartialSpanMask::from_json_object(v) {
            s.set_partial_mask(Some(&mask));
        }
        // Store lossless original raw IDs ONLY when non-canonical (ZERO overhead for OTel hex!).
        if let Some(raw_tid) = raw_trace_id {
            s.attributes
                .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw_tid));
        } else if first_non_empty_str(&["trace_id"]).is_some() {
            s.attributes.remove(ATTR_RAW_TRACE_ID);
        }
        if let Some(raw_sid) = raw_span_id {
            s.attributes
                .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(raw_sid));
        } else if first_non_empty_str(&["span_id", "id"]).is_some() {
            s.attributes.remove(ATTR_RAW_SPAN_ID);
        }
        if let Some(raw_pid) = raw_parent_span_id {
            s.attributes
                .insert(ATTR_RAW_PARENT_SPAN_ID.into(), JsonValue::String(raw_pid));
        } else if first_non_empty_str(&["parent_span_id", "parent_id"]).is_some() {
            s.attributes.remove(ATTR_RAW_PARENT_SPAN_ID);
        }
        if let Some(arr) = v.get("events").and_then(|x| x.as_array()) {
            let mut parsed_events = Vec::with_capacity(arr.len());
            for ev in arr {
                if let Some(parsed) = SpanEvent::from_json_checked(ev, enforce_i64_max_ts)? {
                    parsed_events.push(parsed);
                }
            }
            s.events = parsed_events;
        }
        Ok(s)
    }

    /// Zero-copy ingest fast-path for owned `JsonValue`: moves multi-KB/MB payload strings
    /// (`input`, `output`, `tool_args`, `tool_result`) out of `v` without cloning, and when
    /// `skip_large_attrs_extra_unpack` is true (i.e. `attributes_extra` is registered as an
    /// extension column on `spans`), avoids unpacking `>= 2 KiB` duplicate leaves out of
    /// `attributes_extra` (while leaving `attributes_extra` in `v` so the extension handler
    /// can move it directly with zero re-parsing!).
    pub fn from_json_owned_fast(
        v: &mut JsonValue,
        skip_large_attrs_extra_unpack: bool,
    ) -> Result<Self> {
        let Some(map) = (match v {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }) else {
            return Self::from_json(v);
        };

        // Compute the explicit partial-update presence mask BEFORE moving non-null payload keys
        // out of `map` so explicit clears like `"output": ""` or `"tool_args": ""` stay recorded
        // with zero cloning of multi-MB payloads!
        let precomputed_mask = PartialSpanMask::from_json_map(map);

        let moved_output = take_first_non_null(map, &["output_text", "output"]);
        let moved_tool_args = take_first_non_null(map, &["tool_args"]);
        let moved_tool_result = take_first_non_null(map, &["tool_result"]);
        let moved_input = take_first_non_null(map, &["input", "input_text"]);
        let moved_attrs_extra = if skip_large_attrs_extra_unpack {
            map.remove("attributes_extra")
        } else {
            None
        };

        let mut s = Self::from_json(v)?;
        s.set_partial_mask(Some(&precomputed_mask));

        if let Some(inp) = moved_input {
            let (raw_input_str, parsed_msgs) = match inp {
                JsonValue::String(st) => {
                    let parsed = if !st.is_empty() && s.input_messages.is_empty() {
                        parse_input_str_messages_opt(&st)
                    } else {
                        None
                    };
                    (st, parsed)
                }
                other => {
                    let raw = other.to_canonical_string();
                    let parsed = if !raw.is_empty() && s.input_messages.is_empty() {
                        parse_input_to_messages_opt(&other)
                    } else {
                        None
                    };
                    (raw, parsed)
                }
            };
            if !raw_input_str.is_empty() {
                if s.input_messages.is_empty() {
                    if let Some(msgs) = parsed_msgs {
                        s.input_messages = msgs;
                    } else if raw_input_str.len() < 2048 {
                        s.input_messages = vec![ChatMessage::new("user", raw_input_str.clone())];
                    }
                }
                s.attributes
                    .entry("input".into())
                    .or_insert(JsonValue::String(raw_input_str));
            }
        }
        if let Some(x) = moved_output {
            s.output_text = match x {
                JsonValue::String(st) => st,
                JsonValue::Null => String::new(),
                other => other.to_canonical_string(),
            };
        }
        if let Some(x) = moved_tool_args {
            s.tool_args = match x {
                JsonValue::String(st) => st,
                JsonValue::Null => String::new(),
                other => other.to_canonical_string(),
            };
        }
        if let Some(x) = moved_tool_result {
            s.tool_result = match x {
                JsonValue::String(st) => st,
                JsonValue::Null => String::new(),
                other => other.to_canonical_string(),
            };
        }
        if let Some(ae) = moved_attrs_extra {
            merge_object_or_json_str_small_only(&mut s.attributes, &ae);
            if let JsonValue::Object(m) = v {
                m.insert("attributes_extra".into(), ae);
            }
        }
        Ok(s)
    }
}

/// Validate the entire dense vector before ingestion. Skipping one item shifts
/// every subsequent dimension and makes the vector unusable for search.
pub(crate) fn parse_optional_embedding(row: &JsonValue) -> Result<Option<Vec<f32>>> {
    let items = match row.get("embedding") {
        None | Some(JsonValue::Null) => return Ok(None),
        Some(JsonValue::Array(items)) if !items.is_empty() => items,
        _ => {
            return Err(DbError::InvalidArgument(
                "embedding must be a non-empty array of finite numbers".into(),
            ));
        }
    };
    let mut vector = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let component = match item {
            JsonValue::Int(i) => *i as f32,
            JsonValue::Float(f) if f.is_finite() => *f as f32,
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "embedding[{index}] must be a finite JSON number"
                )));
            }
        };
        if !component.is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "embedding[{index}] overflows finite f32 range"
            )));
        }
        vector.push(component);
    }
    Ok(Some(vector))
}

/// The first non-null alias wins, but a malformed value is always an ingest error.
/// Return `true` when `v` does not carry an explicit start timestamp (`start_ns`, `start_time`,
/// `start_time_unix_nano`, or `timestamp`), matching [`Span::from_json`]'s fallback to
/// `now_unix_nanos()`.
pub fn json_omits_span_start_time(v: &JsonValue) -> bool {
    v.get("start_ns")
        .is_none_or(|x| matches!(x, JsonValue::Null) || x.as_u64() == Some(0))
        && v.get("start_time")
            .is_none_or(|x| matches!(x, JsonValue::Null))
        && v.get("start_time_unix_nano")
            .is_none_or(|x| matches!(x, JsonValue::Null))
        && v.get("timestamp")
            .is_none_or(|x| matches!(x, JsonValue::Null))
}

/// Return `true` when `v` carries an explicit non-zero end timestamp (`end_ns`, `end_time`, or
/// `end_time_unix_nano`).
pub fn json_has_explicit_span_end_time(v: &JsonValue) -> bool {
    v.get("end_ns")
        .is_some_and(|x| !matches!(x, JsonValue::Null) && x.as_u64() != Some(0))
        || v.get("end_time")
            .is_some_and(|x| !matches!(x, JsonValue::Null))
        || v.get("end_time_unix_nano")
            .is_some_and(|x| !matches!(x, JsonValue::Null))
}

/// Normalize a `Span` parsed from `v` for pre-propose equal-version comparison when `v` omitted
/// its start timestamp: sets `start_ns` to `0` and preserves either the relative duration
/// (`latency_ms`/`duration_ms`) or an explicit future `end_ns` (clamped to `0` when
/// `end_ns <= start_ns`, matching ingest clamping).
pub fn normalize_omitted_start_for_lww_gate(v: &JsonValue, sp: &mut Span) {
    if !json_omits_span_start_time(v) {
        return;
    }
    let has_explicit_end = json_has_explicit_span_end_time(v);
    let duration = sp.end_ns.saturating_sub(sp.start_ns);
    let clamped_explicit_end = if sp.end_ns > sp.start_ns {
        sp.end_ns
    } else {
        0
    };
    sp.start_ns = 0;
    sp.end_ns = if has_explicit_end {
        clamped_explicit_end
    } else {
        duration
    };
}

fn parse_span_time(
    row: &JsonValue,
    fields: &[&str],
    enforce_i64_max: bool,
) -> Result<Option<u64>> {
    let mut chosen = None;
    for &field in fields {
        let Some(value) = row.get(field) else { continue };
        if matches!(value, JsonValue::Null) {
            continue;
        }
        // Native spans use zero as the unset start_ns sentinel, including
        // coordinator-forwarded OTLP spans. It must not mask a supplied time.
        if field == "start_ns" && value.as_u64() == Some(0) {
            continue;
        }
        let ns = match field {
            "start_ns" | "end_ns" | "start_time_unix_nano" | "end_time_unix_nano" => {
                parse_raw_ns_or_timestamp_bounded(value, enforce_i64_max)
            }
            _ => {
                if enforce_i64_max {
                    match value {
                        JsonValue::Float(f) if !f.is_finite() || *f >= 9223372036854775808.0 => {
                            None
                        }
                        _ => parse_timestamp_to_ns(value).filter(|&u| u <= i64::MAX as u64),
                    }
                } else {
                    parse_timestamp_to_ns(value)
                }
            }
        }
        .ok_or_else(|| {
            if enforce_i64_max {
                DbError::InvalidArgument(format!(
                    "invalid {field}: expected a timestamp at or after the Unix epoch within signed 64-bit nanosecond range (<= i64::MAX)"
                ))
            } else {
                DbError::InvalidArgument(format!(
                    "invalid {field}: expected a timestamp at or after the Unix epoch in u64 nanosecond range"
                ))
            }
        })?;
        // The engine replaces a zero start with the ingest clock. Reject an
        // explicit Unix epoch instead of letting it reach that fallback.
        if ns == 0
            && matches!(
                field,
                "start_ns" | "start_time" | "start_time_unix_nano" | "timestamp"
            )
        {
            return Err(DbError::InvalidArgument(format!(
                "invalid {field}: span start must be after the Unix epoch"
            )));
        }
        chosen.get_or_insert(ns);
    }
    Ok(chosen)
}

/// Pure-Rust ISO-8601 / ClickHouse `DateTime64` / numeric epoch timestamp parser returning Unix nanoseconds.
///
/// Accepts:
/// - ClickHouse `DateTime64` / `DateTime`: `"2026-06-06 12:34:56.789123"`, `"2026-06-06 12:34:56"`
/// - ISO-8601 / RFC 3339: `"2026-06-06T12:34:56.789Z"`, `"2026-06-06T12:34:56.789123+05:30"`, `"2026-06-06"`
/// - Numeric epoch seconds / milliseconds / microseconds / nanoseconds (JSON number or numeric string)
pub fn parse_timestamp_to_ns(v: &JsonValue) -> Option<u64> {
    match v {
        JsonValue::Int(i) => epoch_i64_to_ns(*i),
        JsonValue::Float(f) => epoch_f64_to_ns(*f),
        JsonValue::String(s) => parse_timestamp_str_to_ns(s),
        _ => None,
    }
}

/// Parse an ISO-8601, ClickHouse `DateTime64`, or numeric epoch string into Unix nanoseconds.
pub fn parse_timestamp_str_to_ns(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    // Fast path: purely numeric epoch string (integer or decimal seconds/ms/us/ns)
    if s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        if let Some((int_part, frac_part)) = s.split_once('.') {
            if frac_part.contains('.') || int_part.is_empty() {
                return None;
            }
            let whole = int_part.parse::<u64>().ok()?;
            let frac_ns = parse_fractional_nanos(frac_part)?;
            if whole < 10_000_000_000 {
                return whole
                    .checked_mul(1_000_000_000)?
                    .checked_add(frac_ns);
            }
            // Sub-millisecond/microsecond decimal epoch fallback
            let f = s.parse::<f64>().ok()?;
            return epoch_f64_to_ns(f);
        } else {
            let u = s.parse::<u64>().ok()?;
            return epoch_u64_to_ns(u);
        }
    }

    // Normalize basic ISO date-times before applying the same calendar and offset
    // checks as extended ISO. Byte-indexed date components must be ASCII.
    if !s.is_ascii() {
        return None;
    }
    let extended;
    let s = if s.len() >= 15
        && matches!(s.as_bytes()[8], b'T' | b't')
        && s[..8].bytes().all(|b| b.is_ascii_digit())
        && s[9..15].bytes().all(|b| b.is_ascii_digit())
    {
        extended = format!(
            "{}-{}-{}T{}:{}:{}",
            &s[..4], &s[4..6], &s[6..8], &s[9..11], &s[11..13], &s[13..]
        );
        extended.as_str()
    } else {
        s
    };

    // ISO-8601 / ClickHouse DateTime64: `YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z|+HH:MM|-HH:MM|+HHMM|-HHMM|+HH|-HH]`
    let bytes = s.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }

    let (hour, minute, second, nanos, tz_offset_secs) = if bytes.len() == 10 {
        (0u32, 0u32, 0u32, 0u64, 0i64)
    } else {
        if bytes.len() < 19 || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ') {
            return None;
        }
        if bytes[13] != b':' || bytes[16] != b':' {
            return None;
        }
        let hour: u32 = s[11..13].parse().ok()?;
        let minute: u32 = s[14..16].parse().ok()?;
        let second: u32 = s[17..19].parse().ok()?;
        if hour > 23 || minute > 59 || second > 60 {
            return None;
        }

        let mut rest = &s[19..];
        let mut nanos = 0u64;
        if let Some(after_dot) = rest.strip_prefix('.') {
            let frac_len = after_dot
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if frac_len == 0 {
                return None;
            }
            nanos = parse_fractional_nanos(&after_dot[..frac_len])?;
            rest = &after_dot[frac_len..];
        }

        let rest = rest.trim();
        let tz_offset_secs = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
            0i64
        } else if let Some(sign_char) = rest.as_bytes().first().copied()
            && (sign_char == b'+' || sign_char == b'-')
        {
            let sign: i64 = if sign_char == b'+' { 1 } else { -1 };
            let tz = &rest[1..];
            let (tzh, tzm): (i64, i64) = if !tz.is_ascii() {
                return None;
            } else if let Some((h_s, m_s)) = tz.split_once(':') {
                if h_s.len() != 2 || m_s.len() != 2 {
                    return None;
                }
                (h_s.parse().ok()?, m_s.parse().ok()?)
            } else if tz.len() == 4 {
                (tz[0..2].parse().ok()?, tz[2..4].parse().ok()?)
            } else if tz.len() == 2 {
                (tz.parse().ok()?, 0)
            } else {
                return None;
            };
            if !(0..=23).contains(&tzh) || !(0..=59).contains(&tzm) {
                return None;
            }
            sign * (tzh * 3600 + tzm * 60)
        } else {
            return None;
        };
        (hour, minute, second, nanos, tz_offset_secs)
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add((hour as i64) * 3600 + (minute as i64) * 60 + (second.min(59) as i64))?;
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    if utc_secs < 0 {
        return None;
    }
    let extra_leap = if second == 60 { 1_000_000_000u64 } else { 0 };
    (utc_secs as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(nanos)?
        .checked_add(extra_leap)
}

fn parse_raw_ns_or_timestamp_bounded(val: &JsonValue, enforce_i64_max: bool) -> Option<u64> {
    let parsed = match val {
        JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
        JsonValue::Float(f) if f.is_finite() && *f >= 0.0 => {
            if enforce_i64_max && *f >= 9223372036854775808.0 {
                return None;
            }
            if *f < u64::MAX as f64 {
                Some(*f as u64)
            } else {
                None
            }
        }
        JsonValue::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if t.bytes().all(|b| b.is_ascii_digit()) {
                t.parse::<u64>().ok()
            } else {
                parse_timestamp_str_to_ns(t)
            }
        }
        _ => None,
    }?;
    if enforce_i64_max && parsed > i64::MAX as u64 {
        return None;
    }
    Some(parsed)
}

/// Single canonical magnitude-based epoch scaler using exact integer arithmetic (`checked_mul`).
///
/// Maps epoch seconds (`< 10^10`), milliseconds (`< 10^13`), microseconds (`< 10^16`), and
/// nanoseconds (`>= 10^16`) to Unix nanoseconds. Shared across direct evaluation, pushdown,
/// vectorized attribute predicates, `IN` lists / `IN (subquery)`, and custom-table scans.
#[inline]
pub(crate) fn epoch_u64_to_ns(u: u64) -> Option<u64> {
    if u == 0 {
        Some(0)
    } else if u < 10_000_000_000 {
        // Epoch seconds (up to year 2286)
        u.checked_mul(1_000_000_000)
    } else if u < 10_000_000_000_000 {
        // Epoch milliseconds
        u.checked_mul(1_000_000)
    } else if u < 10_000_000_000_000_000 {
        // Epoch microseconds
        u.checked_mul(1_000)
    } else {
        // Epoch nanoseconds
        Some(u)
    }
}

/// Exact signed-integer epoch scaler delegating non-negative values to [`epoch_u64_to_ns`].
#[inline]
pub(crate) fn epoch_i64_to_ns(v: i64) -> Option<u64> {
    if v < 0 {
        None
    } else {
        epoch_u64_to_ns(v as u64)
    }
}

/// Float epoch scaler matching the baseline `(f * scale).round()` formula across apply levels
/// so `parse_span_time`, `bulk_convert`, decimal ms/us string parsing, and temporal zone-map/top-k
/// paths produce identical nanoseconds on every build.
#[inline]
pub(crate) fn epoch_f64_to_ns(f: f64) -> Option<u64> {
    if !(0.0..u64::MAX as f64).contains(&f) {
        return None;
    }
    if f == 0.0 {
        Some(0)
    } else if f < 1e10 {
        Some((f * 1e9).round() as u64)
    } else if f < 1e13 {
        Some((f * 1e6).round() as u64)
    } else if f < 1e16 {
        Some((f * 1e3).round() as u64)
    } else {
        Some(f.round() as u64)
    }
}

/// Scale a numeric `JsonValue` epoch value to Unix nanoseconds using [`epoch_i64_to_ns`] or
/// [`epoch_f64_to_ns`].
#[inline]
pub(crate) fn epoch_json_to_ns(v: &JsonValue) -> Option<u64> {
    match v {
        JsonValue::Int(i) => epoch_i64_to_ns(*i),
        JsonValue::Float(f) => epoch_f64_to_ns(*f),
        _ => None,
    }
}

/// Compare a finite float epoch value against an exact Unix-nanosecond timestamp.
/// Values in `[0.0, u64::MAX)` scale via [`epoch_f64_to_ns`]; negative finite floats order
/// strictly less than any non-negative Unix nanosecond, and finite floats `>= u64::MAX` order
/// strictly greater. Returns `None` for non-finite floats (`NaN`, `±Inf`).
#[inline]
pub(crate) fn cmp_epoch_f64_with_ns(f: f64, ts_ns: u64) -> Option<std::cmp::Ordering> {
    if let Some(lhs) = epoch_f64_to_ns(f) {
        Some(i128::from(lhs).cmp(&i128::from(ts_ns)))
    } else if f.is_finite() {
        Some(if f < 0.0 {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        })
    } else {
        None
    }
}

/// Compare a numeric `JsonValue` epoch value against an exact Unix-nanosecond timestamp.
/// Integers scale via exact integer arithmetic (never `f64`); negative integers compare unscaled
/// in `i128` space; finite floats use [`cmp_epoch_f64_with_ns`]. Returns `None` for non-numeric
/// values or non-finite floats.
#[inline]
pub(crate) fn cmp_epoch_json_with_ns(
    number: &JsonValue,
    ts_ns: u64,
) -> Option<std::cmp::Ordering> {
    match number {
        JsonValue::Int(i) => {
            let lhs = epoch_i64_to_ns(*i).map(i128::from).unwrap_or(i128::from(*i));
            Some(lhs.cmp(&i128::from(ts_ns)))
        }
        JsonValue::Float(f) => cmp_epoch_f64_with_ns(*f, ts_ns),
        _ => None,
    }
}

fn parse_fractional_nanos(digits: &str) -> Option<u64> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ns = 0u64;
    let mut scale = 100_000_000u64;
    for b in digits.bytes().take(9) {
        ns += ((b - b'0') as u64) * scale;
        scale /= 10;
    }
    Some(ns)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact Gregorian civil date -> days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// LWW version from the native `_version` field and its PeerDB alias. A missing or null native
/// field falls back to the alias; a non-null native field always wins, even when malformed.
/// Kept independent of `Span` so projected compaction applies exactly the same rule.
#[inline]
pub(crate) fn lww_version_from_fields(native: Option<&JsonValue>, peer: Option<&JsonValue>) -> u64 {
    match native.filter(|v| !matches!(v, JsonValue::Null)).or(peer) {
        Some(JsonValue::Int(i)) if *i >= 0 => *i as u64,
        Some(JsonValue::Float(f)) if f.is_finite() && *f >= 0.0 => *f as u64,
        Some(JsonValue::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

/// LWW delete flag from the native `is_deleted` field and its PeerDB alias, with the same
/// precedence as [`lww_version_from_fields`].
#[inline]
pub(crate) fn lww_deleted_from_fields(native: Option<&JsonValue>, peer: Option<&JsonValue>) -> bool {
    native
        .filter(|v| !matches!(v, JsonValue::Null))
        .or(peer)
        .and_then(parse_flexible_bool)
        .unwrap_or(false)
}

pub(crate) fn parse_flexible_bool(v: &JsonValue) -> Option<bool> {
    match v {
        JsonValue::Bool(b) => Some(*b),
        JsonValue::Int(i) => Some(*i != 0),
        JsonValue::Float(f) if f.is_finite() => Some(*f != 0.0),
        JsonValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "t" => Some(true),
            "false" | "0" | "no" | "f" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn is_nil_uuid_or_zero_hex(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return true;
    }
    let mut saw_hex = false;
    for b in trimmed.bytes() {
        if b == b'-' {
            continue;
        }
        if b != b'0' {
            return false;
        }
        saw_hex = true;
    }
    saw_hex
}

fn take_first_non_null(
    map: &mut BTreeMap<String, JsonValue>,
    keys: &[&str],
) -> Option<JsonValue> {
    for &k in keys {
        if map
            .get(k)
            .is_some_and(|val| !matches!(val, JsonValue::Null))
        {
            return map.remove(k);
        }
    }
    None
}

fn is_input_message(it: &JsonValue) -> bool {
    it.get("role").is_some()
        || it.get("content").is_some()
        || matches!(it.get("parts"), Some(JsonValue::Array(_)))
}

fn parse_input_str_messages_opt(st: &str) -> Option<Vec<ChatMessage>> {
    let trimmed = st.trim();
    if trimmed.starts_with('[')
        && let Ok(JsonValue::Array(arr)) = json::parse(trimmed)
    {
        let msgs: Vec<ChatMessage> = arr
            .into_iter()
            .filter(is_input_message)
            .filter_map(ChatMessage::from_json_owned)
            .collect();
        if !msgs.is_empty() {
            return Some(msgs);
        }
    }
    None
}

fn parse_input_to_messages_opt(val: &JsonValue) -> Option<Vec<ChatMessage>> {
    if let Some(arr) = val.as_array() {
        let msgs: Vec<ChatMessage> = arr
            .iter()
            .filter(|it| is_input_message(it))
            .filter_map(ChatMessage::from_json)
            .collect();
        if !msgs.is_empty() {
            return Some(msgs);
        }
    } else if let JsonValue::String(st) = val {
        return parse_input_str_messages_opt(st);
    }
    None
}

fn parse_input_to_messages(val: &JsonValue, raw_str: &str) -> Vec<ChatMessage> {
    if let Some(msgs) = parse_input_to_messages_opt(val) {
        return msgs;
    }
    vec![ChatMessage::new("user", raw_str.to_string())]
}

/// Unpack ONLY small (`< 2 KiB` scalar) keys from `attributes_extra` into `dst` so large
/// duplicate leaves never get inserted and immediately deleted when `attributes_extra` itself
/// is stored as a builtin extension column.
fn merge_object_or_json_str_small_only(dst: &mut BTreeMap<String, JsonValue>, val: &JsonValue) {
    let is_small_scalar = |v: &JsonValue| match v {
        JsonValue::Null | JsonValue::Object(_) | JsonValue::Array(_) => false,
        JsonValue::String(s) => s.len() < 2048,
        JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => true,
    };
    match val {
        JsonValue::Object(obj) => {
            for (k, v) in obj {
                if !is_internal_raw_id_attr(k) && is_small_scalar(v) && !dst.contains_key(k) {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "{}" {
                return;
            }
            if trimmed.starts_with('{')
                && let Ok(JsonValue::Object(obj)) = json::parse(trimmed)
            {
                for (k, v) in obj {
                    if !is_internal_raw_id_attr(&k) && is_small_scalar(&v) && !dst.contains_key(&k)
                    {
                        dst.insert(k, v);
                    }
                }
            }
        }
        _ => {}
    }
}

fn merge_object_or_json_str(
    dst: &mut BTreeMap<String, JsonValue>,
    src: Option<&JsonValue>,
    fallback_key: Option<&str>,
) {
    let Some(val) = src else {
        return;
    };
    match val {
        JsonValue::Object(obj) => {
            for (k, v) in obj {
                if !is_internal_raw_id_attr(k)
                    && !matches!(v, JsonValue::Null)
                    && !dst.contains_key(k)
                {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "{}" {
                return;
            }
            if trimmed.starts_with('{')
                && let Ok(JsonValue::Object(obj)) = json::parse(trimmed)
            {
                for (k, v) in obj {
                    if !is_internal_raw_id_attr(&k)
                        && !matches!(v, JsonValue::Null)
                        && !dst.contains_key(&k)
                    {
                        dst.insert(k, v);
                    }
                }
                return;
            }
            if let Some(fk) = fallback_key
                && !is_internal_raw_id_attr(fk)
                && !dst.contains_key(fk)
            {
                dst.insert(fk.to_string(), JsonValue::String(trimmed.to_string()));
            }
        }
        _ => {}
    }
}

pub(crate) fn write_str(s: &str, out: &mut Vec<u8>) {
    varint::encode_u64(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

pub(crate) fn read_str(data: &[u8], pos: &mut usize) -> Result<String> {
    let len = varint::decode_u64(data, pos)? as usize;
    if len > data.len() - *pos {
        return Err(DbError::Codec("truncated string field".into()));
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec())
        .map_err(|e| DbError::Codec(format!("invalid utf8: {e}")))?;
    *pos += len;
    Ok(s)
}

pub(crate) fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= data.len() {
        return Err(DbError::Codec("unexpected EOF reading u8".into()));
    }
    let v = data[*pos];
    *pos += 1;
    Ok(v)
}

pub(crate) fn write_opt_hash(h: Option<Hash256>, out: &mut Vec<u8>) {
    match h {
        Some(hash) => {
            out.push(1);
            out.extend_from_slice(&hash.0);
        }
        None => out.push(0),
    }
}

pub(crate) fn read_opt_hash(data: &[u8], pos: &mut usize) -> Result<Option<Hash256>> {
    let flag = read_u8(data, pos)?;
    if flag == 0 {
        return Ok(None);
    }
    if *pos + 32 > data.len() {
        return Err(DbError::Codec("truncated Hash256".into()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&data[*pos..*pos + 32]);
    *pos += 32;
    Ok(Some(Hash256(arr)))
}

#[cfg(test)]
mod cost_auto_tests {
    use super::*;

    #[test]
    fn cost_auto_estimated_binary_trailer_and_json_isolation() -> Result<()> {
        // 1. Plain row with `CostProvenance::Legacy` writes no trailer.
        let mut plain = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            model: "gpt-4o".into(),
            cost_usd: 10.0,
            ..Span::default()
        };
        let plain_bin = plain.encode_bin();
        assert!(!plain_bin.ends_with(COST_AUTO_MARKER));
        assert!(!plain_bin.ends_with(COST_EXPLICIT_L2_MARKER));
        assert!(!plain_bin.ends_with(COST_OMITTED_L2_MARKER));
        let plain_dec = Span::decode_bin(&plain_bin)?;
        assert_eq!(plain_dec.cost_provenance, CostProvenance::Legacy);

        // 2. Empty `input_messages` + `AutoEstimated`, `ExplicitLevel2`, and `OmittedLevel2`.
        for (prov, marker) in [
            (CostProvenance::AutoEstimated, COST_AUTO_MARKER),
            (CostProvenance::ExplicitLevel2, COST_EXPLICIT_L2_MARKER),
            (CostProvenance::OmittedLevel2, COST_OMITTED_L2_MARKER),
        ] {
            plain.cost_provenance = prov;
            let bin = plain.encode_bin();
            assert!(bin.ends_with(marker));
            let dec = Span::decode_bin(&bin)?;
            assert_eq!(dec.cost_provenance, prov);
            assert!(dec.input_messages.is_empty());
        }

        // 3. Inline `MSG1` messages + `AutoEstimated`.
        plain.cost_provenance = CostProvenance::AutoEstimated;
        let mut with_msgs = plain.clone();
        with_msgs.input_messages.push(ChatMessage {
            role: "user".into(),
            content: "hello".into(),
            parts: None,
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
        });
        let msg_dec = Span::decode_bin(&with_msgs.encode_bin())?;
        assert_eq!(msg_dec.cost_provenance, CostProvenance::AutoEstimated);
        assert_eq!(msg_dec.input_messages.len(), 1);
        assert_eq!(msg_dec.input_messages[0].content, "hello");

        // 4. Inline `MSG1` + `PRT1` parts + `ExplicitLevel2`.
        let mut with_parts = with_msgs.clone();
        with_parts.cost_provenance = CostProvenance::ExplicitLevel2;
        with_parts.input_messages[0].parts = Some(Arc::from(vec![JsonValue::String("p1".into())]));
        let parts_dec = Span::decode_bin(&with_parts.encode_bin())?;
        assert_eq!(parts_dec.cost_provenance, CostProvenance::ExplicitLevel2);
        assert_eq!(parts_dec.input_messages[0].parts.as_ref().map(|p| p.len()), Some(1));

        // 5. Public JSON hides and strips `_tdb_cost_auto` and `_tdb_cost_prov`; internal JSON preserves all variants.
        for prov in [
            CostProvenance::AutoEstimated,
            CostProvenance::ExplicitLevel2,
            CostProvenance::OmittedLevel2,
        ] {
            plain.cost_provenance = prov;
            let pub_json = plain.to_json();
            assert!(pub_json.get("_tdb_cost_auto").is_none());
            assert!(pub_json.get("_tdb_cost_prov").is_none());
            let mut spoofed = pub_json.clone();
            if let JsonValue::Object(ref mut m) = spoofed {
                m.insert("_tdb_cost_auto".into(), JsonValue::Bool(true));
                m.insert("_tdb_cost_prov".into(), JsonValue::String("explicit_l2".into()));
            }
            assert_eq!(Span::from_json(&spoofed)?.cost_provenance, CostProvenance::Legacy);
            let int_json = plain.to_internal_json();
            assert_eq!(Span::from_internal_json(&int_json)?.cost_provenance, prov);
        }
        Ok(())
    }
}
