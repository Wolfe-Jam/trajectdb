//! Bounded-memory, columnar aggregate executor for read-time LWW dedup.
//!
//! When read-time LWW deduplication is active (`lww_read_dedup_needed == true`), routing
//! aggregate queries over `spans` through the full-span fallback decodes every row payload and
//! charges `512 B + output_text.len()` per span, exhausting the default 256 MiB
//! `max_query_memory_bytes` budget just past 524,288 rows.
//!
//! This module computes exact LWW-deduplicated scalar and `GROUP BY` aggregates (`COUNT(*)`,
//! `COUNT(<non-null core col>)`, `COUNT(DISTINCT trace_id)` / `UNIQEXACT(trace_id)`, and
//! `SUM`/`AVG`/`MIN`/`MAX` over core numeric columns) directly from projected columns and
//! shredded attributes (`SA02`), with:
//! - Zero `Span::decode_bin` and zero payload hydration.
//! - Compact copy keys (`(trace_id, span_id, scope_id, raw_sid_id)` — 32 B) and 16 B values
//!   using `FastHashMap` and per-segment local-to-partition string ID caching.
//! - Canonical `Span::lww_tenant_scope()`, `_version`/`_peerdb_version`,
//!   `is_deleted`/`_peerdb_is_deleted`, and `Span::raw_span_id()` semantics.
//! - Adaptive radix-partitioned hashing (on `trace_id` when `COUNT(DISTINCT trace_id)` is
//!   present so per-partition trace sets are strictly disjoint, otherwise on `(trace_id, span_id)`):
//!   runs in a single pass whenever the distinct key set fits inside half the remaining query
//!   memory budget, and splits the hash space on demand under tight budgets without ever dropping
//!   a competing version or double-counting a key.
//! - Replicated apply (`in_replicated_apply()` / `current_raft_apply_entry()`) always returns
//!   `Ok(None)` so replicated statement apply preserves identical memory accounting across all
//!   replicas during rolling upgrades.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::time::Instant;

use crate::codec::json::JsonValue;
use crate::engine::{BuiltinColumnExtension, TrajectDb};
use crate::error::{DbError, Result};
use crate::model::ids::{ATTR_RAW_SPAN_ID, ATTR_RLS_TENANT_SCOPE, SpanId, TraceId};
use crate::model::span::{
    Span, SpanKind, SpanLwwKey, SpanStatus, lww_deleted_from_fields, lww_version_from_fields,
    parse_flexible_bool,
};
use crate::query::ast::{Expr, Literal, SelectItem, SelectStmt};
use crate::query::planner::QueryPlan;
use crate::storage::attr_store::{AttrColType, DecodedAttrColRepr, DecodedAttrColumn};
use crate::storage::columnar_seg::{ColMask, ColumnarSegment, ProjectedColumns};

use super::{
    EvalContext, FastBuildHasher, FastHashMap, LWW_ATTR_KEYS, QueryExecutionContext, QueryResult,
    RowMap, canonical_vec_span_col, collect_vec_pred_col_mask, compare_json_ordered,
    compare_json_total, compile_vec_pred, default_expr_name, eval_bool, eval_vec_pred_bitmask,
    expr_references_any_col_in, expr_references_raw_id_cols, extract_dotted_attr_col,
    is_hidden_span_attr, is_vec_non_null_core_col, merge_attr_type_str,
    resolve_group_by_exprs, seg_may_have_lww_attrs_fast, seg_may_have_raw_id_attrs_fast,
    span_is_lww_deleted, span_lww_version, span_to_row_with_exts,
};

const MEMTABLE_RANK: u32 = 0x3FFF_FFFF;
const RANK_MASK: u32 = 0x3FFF_FFFF;
const FLAG_DELETED: u32 = 1 << 31;
const FLAG_KEEP: u32 = 1 << 30;
const NO_PAYLOAD: u32 = u32::MAX;
const MAX_SPLIT_BITS: u32 = 20;

const SCOPE_KEYS: [&str; 5] = [
    ATTR_RLS_TENANT_SCOPE,
    "project_id",
    "tenant_id",
    "org_id",
    "workspace_id",
];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CompactLwwKey {
    trace_id: TraceId,
    span_id: SpanId,
    scope_id: u32,
    raw_sid_id: u32,
}

#[derive(Clone, Copy)]
struct CompactLwwVal {
    version: u64,
    rank_and_flags: u32,
    payload_idx: u32,
}

impl CompactLwwVal {
    #[inline]
    fn new(version: u64, deleted: bool, rank: u32, keep: bool, payload_idx: u32) -> Self {
        let mut rf = rank & RANK_MASK;
        if deleted {
            rf |= FLAG_DELETED;
        }
        if keep {
            rf |= FLAG_KEEP;
        }
        Self {
            version,
            rank_and_flags: rf,
            payload_idx,
        }
    }

    #[inline]
    fn deleted(self) -> bool {
        (self.rank_and_flags & FLAG_DELETED) != 0
    }

    #[inline]
    fn rank(self) -> u32 {
        self.rank_and_flags & RANK_MASK
    }

    #[inline]
    fn is_live_match(self) -> bool {
        (self.rank_and_flags & (FLAG_DELETED | FLAG_KEEP)) == FLAG_KEEP
    }

    #[inline]
    fn replaced_by(self, incoming_ver: u64, incoming_del: bool, incoming_rank: u32) -> bool {
        (incoming_ver, incoming_del, incoming_rank) >= (self.version, self.deleted(), self.rank())
    }
}

/// Conservative accounting per unique key in `dedup` (covers 2x hash table growth overhead).
const ENTRY_ACCOUNT_BYTES: usize = 2 * std::mem::size_of::<(CompactLwwKey, CompactLwwVal)>();

#[inline]
fn avalanche64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

/// Deterministic avalanche hash over `trace_id` alone so every span belonging to the same
/// trace lands in the same partition (used when `COUNT(DISTINCT trace_id)` is present).
#[inline]
fn hash_trace(tid: &TraceId) -> u64 {
    let a = u64::from_le_bytes(tid.0[0..8].try_into().unwrap());
    let b = u64::from_le_bytes(tid.0[8..16].try_into().unwrap());
    avalanche64(a ^ b.rotate_left(17))
}

/// Deterministic avalanche hash over `(trace_id, span_id)` alone so every version of a
/// `SpanLwwKey` maps to the same partition regardless of per-partition string interner IDs.
#[inline]
fn hash_trace_span(tid: &TraceId, sid: &SpanId) -> u64 {
    let a = u64::from_le_bytes(tid.0[0..8].try_into().unwrap());
    let b = u64::from_le_bytes(tid.0[8..16].try_into().unwrap());
    let c = u64::from_le_bytes(sid.0);
    avalanche64(a ^ b.rotate_left(17) ^ c.rotate_left(31))
}

/// String interner where ID `0` is always reserved for empty / `None`.
struct CompactStringInterner {
    list: Vec<String>,
    map: FastHashMap<String, u32>,
    bytes: usize,
}

impl CompactStringInterner {
    fn new() -> Self {
        Self {
            list: Vec::new(),
            map: FastHashMap::with_hasher(FastBuildHasher::new()),
            bytes: 0,
        }
    }

    #[inline]
    fn entry_bytes(s: &str) -> usize {
        2 * s.len() + 2 * std::mem::size_of::<(String, u32)>()
    }

    #[inline]
    fn lookup(&self, s: &str) -> Option<u32> {
        if s.is_empty() {
            return Some(0);
        }
        self.map.get(s).copied()
    }

    #[inline]
    fn extra_bytes_if_new(&self, s: &str) -> usize {
        if s.is_empty() || self.map.contains_key(s) {
            0
        } else {
            Self::entry_bytes(s)
        }
    }

    fn intern_existing_or_new(&mut self, s: &str) -> Result<(u32, usize)> {
        if s.is_empty() {
            return Ok((0, 0));
        }
        if let Some(&id) = self.map.get(s) {
            return Ok((id, 0));
        }
        if self.list.len() >= u32::MAX as usize {
            return Err(DbError::ResourceExhausted(
                "lww aggregate string interner exhausted u32 id space".into(),
            ));
        }
        let id = (self.list.len() as u32) + 1;
        let added = Self::entry_bytes(s);
        let owned = s.to_string();
        self.list.push(owned.clone());
        self.map.insert(owned, id);
        self.bytes = self.bytes.saturating_add(added);
        Ok((id, added))
    }

    #[inline]
    fn get_str(&self, id: u32) -> &str {
        if id == 0 {
            ""
        } else {
            self.list[(id - 1) as usize].as_str()
        }
    }

    fn clear(&mut self) -> usize {
        let freed = self.bytes;
        self.list.clear();
        self.map.clear();
        self.bytes = 0;
        freed
    }
}

/// Segment-local string table where ID `0` is always reserved for empty / `None`.
struct LocalStringTable {
    list: Vec<String>,
    map: FastHashMap<String, u32>,
}

impl LocalStringTable {
    fn new() -> Self {
        Self {
            list: Vec::new(),
            map: FastHashMap::with_hasher(FastBuildHasher::new()),
        }
    }

    #[inline]
    fn intern(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = (self.list.len() as u32) + 1;
        let owned = s.to_string();
        self.list.push(owned.clone());
        self.map.insert(owned, id);
        id
    }

    #[inline]
    fn get(&self, id: u32) -> &str {
        if id == 0 {
            ""
        } else {
            self.list[(id - 1) as usize].as_str()
        }
    }
}

/// RAII guard tracking bytes reserved against `qctx` for this operator.
struct MemReservation<'a> {
    qctx: &'a QueryExecutionContext,
    reserved: usize,
}

impl<'a> MemReservation<'a> {
    fn new(qctx: &'a QueryExecutionContext) -> Self {
        Self { qctx, reserved: 0 }
    }

    #[inline]
    fn reserve(&mut self, bytes: usize) -> Result<()> {
        if bytes > 0 {
            self.qctx.reserve_memory(bytes)?;
            self.reserved = self.reserved.saturating_add(bytes);
        }
        Ok(())
    }

    #[inline]
    fn release(&mut self, bytes: usize) {
        let rel = bytes.min(self.reserved);
        if rel > 0 {
            self.qctx.release_memory(rel);
            self.reserved -= rel;
        }
    }
}

impl Drop for MemReservation<'_> {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.qctx.release_memory(self.reserved);
            self.reserved = 0;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupCol {
    Model,
    Provider,
    Name,
    SessionId,
    AgentName,
    ToolName,
    UserId,
    ConversationId,
    ExperimentId,
    GenerationId,
    Kind,
    Status,
}

impl GroupCol {
    fn from_canonical(col: &str) -> Option<Self> {
        match col {
            "model" => Some(Self::Model),
            "provider" => Some(Self::Provider),
            "name" => Some(Self::Name),
            "session_id" => Some(Self::SessionId),
            "agent_name" => Some(Self::AgentName),
            "tool_name" => Some(Self::ToolName),
            "user_id" => Some(Self::UserId),
            "conversation_id" => Some(Self::ConversationId),
            "experiment_id" => Some(Self::ExperimentId),
            "generation_id" => Some(Self::GenerationId),
            "kind" => Some(Self::Kind),
            "status" => Some(Self::Status),
            _ => None,
        }
    }

    fn canonical_name(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Provider => "provider",
            Self::Name => "name",
            Self::SessionId => "session_id",
            Self::AgentName => "agent_name",
            Self::ToolName => "tool_name",
            Self::UserId => "user_id",
            Self::ConversationId => "conversation_id",
            Self::ExperimentId => "experiment_id",
            Self::GenerationId => "generation_id",
            Self::Kind => "kind",
            Self::Status => "status",
        }
    }

    fn col_mask_bit(self) -> u32 {
        match self {
            Self::Model => ColMask::MODEL,
            Self::Provider => ColMask::PROVIDER,
            Self::Name => ColMask::NAME,
            Self::SessionId => ColMask::SESSION_ID,
            Self::AgentName => ColMask::AGENT,
            Self::ToolName => ColMask::TOOL,
            Self::UserId => ColMask::USER,
            Self::ConversationId => ColMask::CONV,
            Self::ExperimentId => ColMask::EXPERIMENT,
            Self::GenerationId => ColMask::GENERATION,
            Self::Kind => ColMask::KIND,
            Self::Status => ColMask::STATUS,
        }
    }

    fn present_in_proj(self, proj: &ProjectedColumns) -> bool {
        match self {
            Self::Model => proj.models.is_some(),
            Self::Provider => proj.providers.is_some(),
            Self::Name => proj.names.is_some(),
            Self::SessionId => proj.session_ids.is_some(),
            Self::AgentName => proj.agents.is_some(),
            Self::ToolName => proj.tools.is_some(),
            Self::UserId => proj.user_ids.is_some(),
            Self::ConversationId => proj.conversation_ids.is_some(),
            Self::ExperimentId => proj.experiments.is_some(),
            Self::GenerationId => proj.generation_ids.is_some(),
            Self::Kind => proj.kinds.is_some(),
            Self::Status => proj.statuses.is_some(),
        }
    }

    #[inline]
    fn read_from_proj<'a>(self, proj: &'a ProjectedColumns, ri: usize) -> Cow<'a, str> {
        match self {
            Self::Model => proj.models.as_deref().map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::Provider => proj
                .providers
                .as_deref()
                .map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::Name => proj.names.as_deref().map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::SessionId => proj
                .session_ids
                .as_deref()
                .map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::AgentName => proj.agents.as_deref().map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::ToolName => proj.tools.as_deref().map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::UserId => proj
                .user_ids
                .as_deref()
                .map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::ConversationId => proj
                .conversation_ids
                .as_deref()
                .map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::ExperimentId => proj
                .experiments
                .as_deref()
                .map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::GenerationId => proj
                .generation_ids
                .as_deref()
                .map_or(Cow::Borrowed(""), |c| c.get(ri)),
            Self::Kind => Cow::Borrowed(
                SpanKind::from_u8(
                    proj.kinds
                        .as_deref()
                        .and_then(|v| v.get(ri).copied())
                        .unwrap_or(0),
                )
                .as_str(),
            ),
            Self::Status => Cow::Borrowed(
                SpanStatus::from_u8(
                    proj.statuses
                        .as_deref()
                        .and_then(|v| v.get(ri).copied())
                        .unwrap_or(0),
                )
                .as_str(),
            ),
        }
    }

    #[inline]
    fn read_from_span(self, sp: &Span) -> &str {
        match self {
            Self::Model => sp.model.as_str(),
            Self::Provider => sp.provider.as_str(),
            Self::Name => sp.name.as_str(),
            Self::SessionId => sp.session_id.as_str(),
            Self::AgentName => sp.agent_name.as_str(),
            Self::ToolName => sp.tool_name.as_str(),
            Self::UserId => sp.user_id.as_str(),
            Self::ConversationId => sp.conversation_id.as_str(),
            Self::ExperimentId => sp.experiment_id.as_str(),
            Self::GenerationId => sp.generation_id.as_str(),
            Self::Kind => sp.kind.as_str(),
            Self::Status => sp.status.as_str(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumCol {
    CostUsd,
    InputTokens,
    OutputTokens,
    CacheReadTokens,
    DurationNs,
    DurationMs,
    StartNs,
    StepIndex,
}

impl NumCol {
    fn from_canonical(col: &str) -> Option<Self> {
        match col {
            "cost_usd" => Some(Self::CostUsd),
            "input_tokens" => Some(Self::InputTokens),
            "output_tokens" => Some(Self::OutputTokens),
            "cache_read_tokens" => Some(Self::CacheReadTokens),
            "duration_ns" => Some(Self::DurationNs),
            "duration_ms" => Some(Self::DurationMs),
            "start_ns" => Some(Self::StartNs),
            "step_index" => Some(Self::StepIndex),
            _ => None,
        }
    }

    #[inline]
    fn is_float(self) -> bool {
        matches!(self, Self::CostUsd | Self::DurationMs)
    }

    fn col_mask_bit(self) -> u32 {
        match self {
            Self::CostUsd => ColMask::COST_USD,
            Self::InputTokens => ColMask::INPUT_TOKENS,
            Self::OutputTokens => ColMask::OUTPUT_TOKENS,
            Self::CacheReadTokens => ColMask::CACHE_READ_TOKENS,
            Self::DurationNs | Self::DurationMs => ColMask::DURATION_NS,
            Self::StartNs => ColMask::START_NS,
            Self::StepIndex => ColMask::STEP_INDEX,
        }
    }

    fn present_in_proj(self, proj: &ProjectedColumns) -> bool {
        match self {
            Self::CostUsd => proj.cost_usd.is_some(),
            Self::InputTokens => proj.input_tokens.is_some(),
            Self::OutputTokens => proj.output_tokens.is_some(),
            Self::CacheReadTokens => proj.cache_read_tokens.is_some(),
            Self::DurationNs | Self::DurationMs => proj.duration_ns.is_some(),
            Self::StartNs => proj.start_ns.is_some(),
            Self::StepIndex => proj.step_indices.is_some(),
        }
    }

    #[inline]
    fn read_from_proj(self, proj: &ProjectedColumns, ri: usize) -> u64 {
        match self {
            Self::CostUsd => proj
                .cost_usd
                .as_deref()
                .and_then(|v| v.get(ri).copied())
                .unwrap_or(0.0)
                .to_bits(),
            Self::InputTokens => proj.input_tokens.as_deref().map_or(0, |c| c.get(ri)),
            Self::OutputTokens => proj.output_tokens.as_deref().map_or(0, |c| c.get(ri)),
            Self::CacheReadTokens => proj.cache_read_tokens.as_deref().map_or(0, |c| c.get(ri)),
            Self::DurationNs => proj.duration_ns.as_deref().map_or(0, |c| c.get(ri)),
            Self::DurationMs => {
                let ns = proj.duration_ns.as_deref().map_or(0, |c| c.get(ri));
                ((ns as f64) / 1_000_000.0).to_bits()
            }
            Self::StartNs => proj.start_ns.as_deref().map_or(0, |c| c.get(ri)),
            Self::StepIndex => proj.step_indices.as_deref().map_or(0, |c| c.get(ri)),
        }
    }

    #[inline]
    fn read_from_span(self, sp: &Span) -> u64 {
        match self {
            Self::CostUsd => sp.cost_usd.to_bits(),
            Self::InputTokens => sp.input_tokens,
            Self::OutputTokens => sp.output_tokens,
            Self::CacheReadTokens => sp.cache_read_tokens,
            Self::DurationNs => sp.duration_ns(),
            Self::DurationMs => sp.duration_ms().to_bits(),
            Self::StartNs => sp.start_ns,
            Self::StepIndex => sp.step_index as u64,
        }
    }
}

#[derive(Clone, Copy)]
enum AggSpec {
    CountStar,
    CountDistinctTraceId,
    Sum { num_idx: usize, is_float: bool },
    Avg { num_idx: usize, is_float: bool },
    Min { num_idx: usize, is_float: bool },
    Max { num_idx: usize, is_float: bool },
}

enum AggAcc {
    Count(u64),
    CountDistinctTraceId(u64),
    SumInt { sum: i128, any: bool },
    SumFloat { sum: f64, any: bool },
    Avg { sum: f64, count: u64 },
    MinInt(Option<i64>),
    MaxInt(Option<i64>),
    MinFloat(Option<f64>),
    MaxFloat(Option<f64>),
}

impl AggAcc {
    fn new(spec: AggSpec) -> Self {
        match spec {
            AggSpec::CountStar => Self::Count(0),
            AggSpec::CountDistinctTraceId => Self::CountDistinctTraceId(0),
            AggSpec::Sum { is_float: false, .. } => Self::SumInt {
                sum: 0,
                any: false,
            },
            AggSpec::Sum { is_float: true, .. } => Self::SumFloat {
                sum: 0.0,
                any: false,
            },
            AggSpec::Avg { .. } => Self::Avg { sum: 0.0, count: 0 },
            AggSpec::Min { is_float: false, .. } => Self::MinInt(None),
            AggSpec::Min { is_float: true, .. } => Self::MinFloat(None),
            AggSpec::Max { is_float: false, .. } => Self::MaxInt(None),
            AggSpec::Max { is_float: true, .. } => Self::MaxFloat(None),
        }
    }

    #[inline]
    fn update(&mut self, spec: AggSpec, num_vals: &[u64]) {
        match (self, spec) {
            (Self::Count(c), AggSpec::CountStar) => *c += 1,
            (Self::CountDistinctTraceId(_), AggSpec::CountDistinctTraceId) => {}
            (Self::SumInt { sum, any }, AggSpec::Sum { num_idx, .. }) => {
                *sum += (num_vals[num_idx] as i64) as i128;
                *any = true;
            }
            (Self::SumFloat { sum, any }, AggSpec::Sum { num_idx, .. }) => {
                *sum += f64::from_bits(num_vals[num_idx]);
                *any = true;
            }
            (
                Self::Avg { sum, count },
                AggSpec::Avg { num_idx, is_float },
            ) => {
                let v = if is_float {
                    f64::from_bits(num_vals[num_idx])
                } else {
                    (num_vals[num_idx] as i64) as f64
                };
                *sum += v;
                *count += 1;
            }
            (Self::MinInt(opt), AggSpec::Min { num_idx, .. }) => {
                let v = num_vals[num_idx] as i64;
                *opt = Some(match *opt {
                    Some(cur) => cur.min(v),
                    None => v,
                });
            }
            (Self::MaxInt(opt), AggSpec::Max { num_idx, .. }) => {
                let v = num_vals[num_idx] as i64;
                *opt = Some(match *opt {
                    Some(cur) => cur.max(v),
                    None => v,
                });
            }
            (Self::MinFloat(opt), AggSpec::Min { num_idx, .. }) => {
                let v = f64::from_bits(num_vals[num_idx]);
                if v.is_nan() {
                    return;
                }
                *opt = Some(match *opt {
                    Some(cur)
                        if compare_json_total(&JsonValue::Float(cur), &JsonValue::Float(v))
                            != Ordering::Greater =>
                    {
                        cur
                    }
                    _ => v,
                });
            }
            (Self::MaxFloat(opt), AggSpec::Max { num_idx, .. }) => {
                let v = f64::from_bits(num_vals[num_idx]);
                if v.is_nan() {
                    return;
                }
                *opt = Some(match *opt {
                    Some(cur)
                        if compare_json_total(&JsonValue::Float(cur), &JsonValue::Float(v))
                            != Ordering::Less =>
                    {
                        cur
                    }
                    _ => v,
                });
            }
            _ => {}
        }
    }

    fn finish(&self) -> JsonValue {
        match self {
            Self::Count(c) | Self::CountDistinctTraceId(c) => JsonValue::Int(*c as i64),
            Self::SumInt { sum, any } => {
                if !*any {
                    JsonValue::Null
                } else if *sum >= i64::MIN as i128 && *sum <= i64::MAX as i128 {
                    JsonValue::Int(*sum as i64)
                } else {
                    JsonValue::Float(*sum as f64)
                }
            }
            Self::SumFloat { sum, any } => {
                if !*any {
                    JsonValue::Null
                } else {
                    JsonValue::Float(*sum)
                }
            }
            Self::Avg { sum, count } => {
                if *count == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Float(*sum / (*count as f64))
                }
            }
            Self::MinInt(opt) | Self::MaxInt(opt) => opt.map_or(JsonValue::Null, JsonValue::Int),
            Self::MinFloat(opt) | Self::MaxFloat(opt) => {
                opt.map_or(JsonValue::Null, JsonValue::Float)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ProjItem {
    GroupKey(usize),
    Agg(usize),
}

struct LwwAggPlan {
    columns: Vec<String>,
    projections: Vec<ProjItem>,
    group_cols: Vec<GroupCol>,
    num_cols: Vec<NumCol>,
    aggs: Vec<AggSpec>,
    order_by: Vec<(usize, bool, Option<bool>)>,
    needs_distinct_trace_id: bool,
}

fn is_trace_id_col(expr: &Expr) -> bool {
    matches!(expr, Expr::Column(c) if extract_dotted_attr_col(c).is_none() && canonical_vec_span_col(c) == "trace_id")
}

fn parse_num_col_expr(expr: &Expr, num_cols: &mut Vec<NumCol>) -> Option<(usize, bool)> {
    let Expr::Column(c) = expr else {
        return None;
    };
    if extract_dotted_attr_col(c).is_some() {
        return None;
    }
    let canon = canonical_vec_span_col(c);
    let nc = NumCol::from_canonical(&canon)?;
    let idx = if let Some(pos) = num_cols.iter().position(|&x| x == nc) {
        pos
    } else {
        let pos = num_cols.len();
        num_cols.push(nc);
        pos
    };
    Some((idx, nc.is_float()))
}

fn parse_lww_agg_plan(
    stmt: &SelectStmt,
    unsafe_ext_cols: &HashSet<String>,
) -> Option<LwwAggPlan> {
    if stmt.having.is_some()
        || stmt.distinct
        || stmt.with_rollup
        || stmt.limit_by.is_some()
        || stmt.projections.is_empty()
    {
        return None;
    }
    if !unsafe_ext_cols.is_empty() {
        if stmt
            .where_clause
            .as_ref()
            .is_some_and(|w| expr_references_any_col_in(w, unsafe_ext_cols))
        {
            return None;
        }
        if stmt
            .group_by
            .iter()
            .any(|g| unsafe_ext_cols.contains(&g.to_ascii_lowercase()))
            || stmt
                .group_by_exprs
                .iter()
                .any(|e| expr_references_any_col_in(e, unsafe_ext_cols))
        {
            return None;
        }
        for p in &stmt.projections {
            match p {
                SelectItem::Wildcard => return None,
                SelectItem::Expr { expr, .. } => {
                    if expr_references_any_col_in(expr, unsafe_ext_cols) {
                        return None;
                    }
                }
            }
        }
        for ob in &stmt.order_by {
            if unsafe_ext_cols.contains(&ob.column.to_ascii_lowercase())
                || ob
                    .expr
                    .as_ref()
                    .is_some_and(|e| expr_references_any_col_in(e, unsafe_ext_cols))
            {
                return None;
            }
        }
    }

    let resolved_gb = resolve_group_by_exprs(stmt);
    let mut group_cols = Vec::with_capacity(resolved_gb.len());
    for ge in &resolved_gb {
        let Expr::Column(c) = ge else {
            return None;
        };
        if extract_dotted_attr_col(c).is_some() {
            return None;
        }
        let canon = canonical_vec_span_col(c);
        group_cols.push(GroupCol::from_canonical(&canon)?);
    }

    let mut columns = Vec::with_capacity(stmt.projections.len());
    let mut proj_exprs = Vec::with_capacity(stmt.projections.len());
    let mut projections = Vec::with_capacity(stmt.projections.len());
    let mut num_cols = Vec::new();
    let mut aggs = Vec::new();

    for item in &stmt.projections {
        let SelectItem::Expr { expr, alias } = item else {
            return None;
        };
        let col_name = alias.clone().unwrap_or_else(|| default_expr_name(expr));
        let proj_item = match expr {
            Expr::Column(c) => {
                if extract_dotted_attr_col(c).is_some() {
                    return None;
                }
                let canon = canonical_vec_span_col(c);
                let gi = group_cols
                    .iter()
                    .position(|gc| gc.canonical_name() == canon)?;
                ProjItem::GroupKey(gi)
            }
            Expr::CountDistinct(inner) => {
                if !is_trace_id_col(inner) {
                    return None;
                }
                let idx = aggs.len();
                aggs.push(AggSpec::CountDistinctTraceId);
                ProjItem::Agg(idx)
            }
            Expr::Function { name, args } => {
                let up = name.to_ascii_uppercase();
                let spec = match up.as_str() {
                    "COUNT" => {
                        let counts_all_rows = args.is_empty()
                            || (args.len() == 1
                                && (matches!(&args[0], Expr::Column(c) if c == "*")
                                    || matches!(&args[0], Expr::Literal(l) if !matches!(l, Literal::Null))
                                    || matches!(
                                        &args[0],
                                        Expr::Column(c)
                                            if extract_dotted_attr_col(c).is_none()
                                                && is_vec_non_null_core_col(&canonical_vec_span_col(c))
                                    )));
                        if !counts_all_rows {
                            return None;
                        }
                        AggSpec::CountStar
                    }
                    "COUNT_DISTINCT" | "UNIQEXACT" | "UNIQ_EXACT" => {
                        if args.len() != 1 || !is_trace_id_col(&args[0]) {
                            return None;
                        }
                        AggSpec::CountDistinctTraceId
                    }
                    "SUM" | "SUMORNULL" => {
                        if args.len() != 1 {
                            return None;
                        }
                        let (num_idx, is_float) = parse_num_col_expr(&args[0], &mut num_cols)?;
                        AggSpec::Sum { num_idx, is_float }
                    }
                    "AVG" | "AVGORNULL" => {
                        if args.len() != 1 {
                            return None;
                        }
                        let (num_idx, is_float) = parse_num_col_expr(&args[0], &mut num_cols)?;
                        AggSpec::Avg { num_idx, is_float }
                    }
                    "MIN" | "MINORNULL" => {
                        if args.len() != 1 {
                            return None;
                        }
                        let (num_idx, is_float) = parse_num_col_expr(&args[0], &mut num_cols)?;
                        AggSpec::Min { num_idx, is_float }
                    }
                    "MAX" | "MAXORNULL" => {
                        if args.len() != 1 {
                            return None;
                        }
                        let (num_idx, is_float) = parse_num_col_expr(&args[0], &mut num_cols)?;
                        AggSpec::Max { num_idx, is_float }
                    }
                    _ => return None,
                };
                let idx = aggs.len();
                aggs.push(spec);
                ProjItem::Agg(idx)
            }
            _ => return None,
        };
        columns.push(col_name);
        proj_exprs.push(expr);
        projections.push(proj_item);
    }

    if aggs.is_empty() && group_cols.is_empty() {
        return None;
    }

    let mut order_by = Vec::with_capacity(stmt.order_by.len());
    for ob in &stmt.order_by {
        let col_idx = if let Some(Expr::Ordinal(ord)) = &ob.expr
            && *ord >= 1
            && *ord <= columns.len()
        {
            *ord - 1
        } else if let Some(idx) = columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case(&ob.column))
        {
            idx
        } else if let Some(ref oe) = ob.expr {
            if let Some(idx) = proj_exprs.iter().position(|pe| *pe == oe) {
                idx
            } else if let Expr::Column(c) = oe {
                if let Some(idx) = columns.iter().position(|cn| cn.eq_ignore_ascii_case(c)) {
                    idx
                } else if extract_dotted_attr_col(c).is_none() {
                    let canon = canonical_vec_span_col(c);
                    projections.iter().position(|p| {
                        matches!(p, ProjItem::GroupKey(gi) if group_cols[*gi].canonical_name() == canon)
                    })?
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else if extract_dotted_attr_col(&ob.column).is_none() {
            let canon = canonical_vec_span_col(&ob.column);
            projections.iter().position(|p| {
                matches!(p, ProjItem::GroupKey(gi) if group_cols[*gi].canonical_name() == canon)
            })?
        } else {
            return None;
        };
        order_by.push((col_idx, ob.desc, ob.nulls_first));
    }

    let needs_distinct_trace_id = aggs
        .iter()
        .any(|a| matches!(a, AggSpec::CountDistinctTraceId));

    Some(LwwAggPlan {
        columns,
        projections,
        group_cols,
        num_cols,
        aggs,
        order_by,
        needs_distinct_trace_id,
    })
}

fn compact_interners(
    dedup: &mut FastHashMap<CompactLwwKey, CompactLwwVal>,
    payload_groups: &mut [u32],
    scope_interner: &mut CompactStringInterner,
    raw_interner: &mut CompactStringInterner,
    group_interner: &mut CompactStringInterner,
) -> Result<usize> {
    let mut scope_remap = vec![0u32; scope_interner.list.len() + 1];
    let mut raw_remap = vec![0u32; raw_interner.list.len() + 1];
    let mut grp_remap = vec![0u32; group_interner.list.len() + 1];
    let mut new_scope = CompactStringInterner::new();
    let mut new_raw = CompactStringInterner::new();
    let mut new_grp = CompactStringInterner::new();
    let mut new_dedup =
        FastHashMap::with_capacity_and_hasher(dedup.len(), FastBuildHasher::new());

    for (mut k, v) in dedup.drain() {
        if k.scope_id != 0 {
            let slot = &mut scope_remap[k.scope_id as usize];
            if *slot == 0 {
                let s = scope_interner.get_str(k.scope_id);
                *slot = new_scope.intern_existing_or_new(s)?.0;
            }
            k.scope_id = *slot;
        }
        if k.raw_sid_id != 0 {
            let slot = &mut raw_remap[k.raw_sid_id as usize];
            if *slot == 0 {
                let s = raw_interner.get_str(k.raw_sid_id);
                *slot = new_raw.intern_existing_or_new(s)?.0;
            }
            k.raw_sid_id = *slot;
        }
        new_dedup.insert(k, v);
    }

    for gid in payload_groups.iter_mut() {
        if *gid != 0 {
            let slot = &mut grp_remap[*gid as usize];
            if *slot == 0 {
                let s = group_interner.get_str(*gid);
                *slot = new_grp.intern_existing_or_new(s)?.0;
            }
            *gid = *slot;
        }
    }

    let freed = scope_interner.bytes.saturating_sub(new_scope.bytes)
        + raw_interner.bytes.saturating_sub(new_raw.bytes)
        + group_interner.bytes.saturating_sub(new_grp.bytes);
    *dedup = new_dedup;
    *scope_interner = new_scope;
    *raw_interner = new_raw;
    *group_interner = new_grp;
    Ok(freed)
}

struct PartitionState<'a> {
    dedup: FastHashMap<CompactLwwKey, CompactLwwVal>,
    scope_interner: CompactStringInterner,
    raw_interner: CompactStringInterner,
    group_interner: CompactStringInterner,
    payload_groups: Vec<u32>,
    payload_nums: Vec<u64>,
    payload_slots: usize,
    payload_bytes: usize,
    num_group_cols: usize,
    num_num_cols: usize,
    payload_stride_bytes: usize,
    partition_by_trace_id: bool,
    intern_gen: u64,
    mem: MemReservation<'a>,
    dedup_bytes: usize,
    part_budget: usize,
    cur_prefix: u64,
    cur_mask: u64,
    queue: VecDeque<(u64, u64)>,
}

impl<'a> PartitionState<'a> {
    fn new(
        qctx: &'a QueryExecutionContext,
        part_budget: usize,
        num_group_cols: usize,
        num_num_cols: usize,
        partition_by_trace_id: bool,
        initial_cap: usize,
    ) -> Self {
        let payload_stride_bytes = num_group_cols
            .saturating_mul(std::mem::size_of::<u32>())
            .saturating_add(num_num_cols.saturating_mul(std::mem::size_of::<u64>()));
        Self {
            dedup: FastHashMap::with_capacity_and_hasher(initial_cap, FastBuildHasher::new()),
            scope_interner: CompactStringInterner::new(),
            raw_interner: CompactStringInterner::new(),
            group_interner: CompactStringInterner::new(),
            payload_groups: Vec::new(),
            payload_nums: Vec::new(),
            payload_slots: 0,
            payload_bytes: 0,
            num_group_cols,
            num_num_cols,
            payload_stride_bytes,
            partition_by_trace_id,
            intern_gen: 0,
            mem: MemReservation::new(qctx),
            dedup_bytes: 0,
            part_budget,
            cur_prefix: 0,
            cur_mask: 0,
            queue: VecDeque::new(),
        }
    }

    #[inline]
    fn key_hash(&self, tid: &TraceId, sid: &SpanId) -> u64 {
        if self.partition_by_trace_id {
            hash_trace(tid)
        } else {
            hash_trace_span(tid, sid)
        }
    }

    #[inline]
    fn used_bytes(&self) -> usize {
        self.dedup_bytes
            .saturating_add(self.payload_bytes)
            .saturating_add(self.scope_interner.bytes)
            .saturating_add(self.raw_interner.bytes)
            .saturating_add(self.group_interner.bytes)
    }

    #[inline]
    fn extra_group_str_bytes(&self, group_strs: &[Cow<'_, str>]) -> usize {
        let mut total = 0usize;
        for (i, s) in group_strs.iter().enumerate() {
            let sr = s.as_ref();
            if sr.is_empty() {
                continue;
            }
            if group_strs[..i].iter().any(|prev| prev.as_ref() == sr) {
                continue;
            }
            total = total.saturating_add(self.group_interner.extra_bytes_if_new(sr));
        }
        total
    }

    #[inline]
    fn all_group_strs_interned(&self, group_strs: &[Cow<'_, str>]) -> bool {
        group_strs
            .iter()
            .all(|s| self.group_interner.lookup(s.as_ref()).is_some())
    }

    fn clear_partition(&mut self) {
        self.dedup.clear();
        self.payload_groups.clear();
        self.payload_nums.clear();
        self.payload_slots = 0;
        let freed_scope = self.scope_interner.clear();
        let freed_raw = self.raw_interner.clear();
        let freed_grp = self.group_interner.clear();
        let total_freed = self
            .dedup_bytes
            .saturating_add(self.payload_bytes)
            .saturating_add(freed_scope)
            .saturating_add(freed_raw)
            .saturating_add(freed_grp);
        self.dedup_bytes = 0;
        self.payload_bytes = 0;
        self.intern_gen = self.intern_gen.wrapping_add(1);
        self.mem.release(total_freed);
    }

    fn compact_payloads(&mut self) -> usize {
        if self.payload_stride_bytes == 0 {
            return 0;
        }
        let old_bytes = self.payload_bytes;
        let g_stride = self.num_group_cols;
        let n_stride = self.num_num_cols;
        let live_count = self
            .dedup
            .values()
            .filter(|v| v.is_live_match() && v.payload_idx != NO_PAYLOAD)
            .count();
        let mut new_groups = Vec::with_capacity(live_count.saturating_mul(g_stride));
        let mut new_nums = Vec::with_capacity(live_count.saturating_mul(n_stride));
        let mut new_slots = 0usize;
        for v in self.dedup.values_mut() {
            if v.is_live_match() && v.payload_idx != NO_PAYLOAD {
                let old_idx = v.payload_idx as usize;
                if g_stride > 0 {
                    let start = old_idx * g_stride;
                    new_groups.extend_from_slice(&self.payload_groups[start..start + g_stride]);
                }
                if n_stride > 0 {
                    let start = old_idx * n_stride;
                    new_nums.extend_from_slice(&self.payload_nums[start..start + n_stride]);
                }
                v.payload_idx = new_slots as u32;
                new_slots += 1;
            } else {
                v.payload_idx = NO_PAYLOAD;
            }
        }
        self.payload_groups = new_groups;
        self.payload_nums = new_nums;
        self.payload_slots = new_slots;
        self.payload_bytes = new_slots.saturating_mul(self.payload_stride_bytes);
        old_bytes.saturating_sub(self.payload_bytes)
    }

    /// Shrink the active partition by one hash bit, moving the upper half onto `self.queue`.
    /// Returns `false` if the incoming hash `h` moved to the deferred half (caller skips it).
    fn split_one_bit(&mut self, h: u64) -> Result<bool> {
        let Some(new_bit) = self.cur_mask.checked_add(1) else {
            return Err(DbError::ResourceExhausted(format!(
                "query exceeded max_query_memory_bytes budget ({} bytes)",
                self.mem.qctx.max_memory_bytes
            )));
        };
        if new_bit == 0 {
            return Err(DbError::ResourceExhausted(format!(
                "query exceeded max_query_memory_bytes budget ({} bytes)",
                self.mem.qctx.max_memory_bytes
            )));
        }
        let new_mask = self.cur_mask | new_bit;
        self.queue.push_back((self.cur_prefix | new_bit, new_mask));
        self.cur_mask = new_mask;

        let before = self.dedup.len();
        let keep_prefix = self.cur_prefix;
        let keep_mask = self.cur_mask;
        let by_tid = self.partition_by_trace_id;
        self.dedup.retain(|k, _| {
            let kh = if by_tid {
                hash_trace(&k.trace_id)
            } else {
                hash_trace_span(&k.trace_id, &k.span_id)
            };
            (kh & keep_mask) == keep_prefix
        });
        let dropped = before.saturating_sub(self.dedup.len());
        if dropped > 0 {
            let freed = dropped.saturating_mul(ENTRY_ACCOUNT_BYTES);
            self.dedup_bytes = self.dedup_bytes.saturating_sub(freed);
            self.mem.release(freed);
            self.dedup.shrink_to_fit();
            let freed_payload = self.compact_payloads();
            if freed_payload > 0 {
                self.mem.release(freed_payload);
            }
        }
        let intern_total = self
            .scope_interner
            .bytes
            .saturating_add(self.raw_interner.bytes)
            .saturating_add(self.group_interner.bytes);
        if self.part_budget > 0 && intern_total > self.part_budget / 4 {
            let freed_intern = compact_interners(
                &mut self.dedup,
                &mut self.payload_groups,
                &mut self.scope_interner,
                &mut self.raw_interner,
                &mut self.group_interner,
            )?;
            self.intern_gen = self.intern_gen.wrapping_add(1);
            self.mem.release(freed_intern);
        }
        Ok((h & self.cur_mask) == self.cur_prefix)
    }

    fn alloc_payload_slot(&mut self, group_ids: &[u32], num_vals: &[u64]) -> Result<u32> {
        if self.payload_slots >= NO_PAYLOAD as usize {
            return Err(DbError::ResourceExhausted(
                "lww aggregate payload table exhausted u32 slot space".into(),
            ));
        }
        let idx = self.payload_slots as u32;
        if self.num_group_cols > 0 {
            self.payload_groups.extend_from_slice(group_ids);
        }
        if self.num_num_cols > 0 {
            self.payload_nums.extend_from_slice(num_vals);
        }
        self.payload_slots += 1;
        self.payload_bytes = self.payload_bytes.saturating_add(self.payload_stride_bytes);
        Ok(idx)
    }

    #[inline]
    fn write_payload_slot(&mut self, payload_idx: u32, group_ids: &[u32], num_vals: &[u64]) {
        let p = payload_idx as usize;
        if self.num_group_cols > 0 {
            let start = p * self.num_group_cols;
            self.payload_groups[start..start + self.num_group_cols].copy_from_slice(group_ids);
        }
        if self.num_num_cols > 0 {
            let start = p * self.num_num_cols;
            self.payload_nums[start..start + self.num_num_cols].copy_from_slice(num_vals);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        tid: TraceId,
        sid: SpanId,
        h: u64,
        scope_str: &str,
        cached_scope_id: Option<u32>,
        raw_str: &str,
        cached_raw_id: Option<u32>,
        version: u64,
        deleted: bool,
        rank: u32,
        keep: bool,
        group_strs: &[Cow<'_, str>],
        num_vals: &[u64],
        scratch_gids: &mut Vec<u32>,
    ) -> Result<Option<(u32, u32)>> {
        if (h & self.cur_mask) != self.cur_prefix {
            return Ok(None);
        }
        let want_payload = self.payload_stride_bytes > 0 && keep && !deleted;

        // Fast update path when both strings and the full key already exist.
        let opt_scope = cached_scope_id.or_else(|| self.scope_interner.lookup(scope_str));
        let opt_raw = cached_raw_id.or_else(|| self.raw_interner.lookup(raw_str));
        if let (Some(scope_id), Some(raw_sid_id)) = (opt_scope, opt_raw) {
            let key = CompactLwwKey {
                trace_id: tid,
                span_id: sid,
                scope_id,
                raw_sid_id,
            };
            if let Some(&cur) = self.dedup.get(&key) {
                if !cur.replaced_by(version, deleted, rank) {
                    return Ok(Some((scope_id, raw_sid_id)));
                }
                if !want_payload {
                    if let Some(slot) = self.dedup.get_mut(&key) {
                        *slot = CompactLwwVal::new(version, deleted, rank, keep, cur.payload_idx);
                    }
                    return Ok(Some((scope_id, raw_sid_id)));
                }
                if cur.payload_idx != NO_PAYLOAD && self.all_group_strs_interned(group_strs) {
                    scratch_gids.clear();
                    for s in group_strs {
                        scratch_gids.push(self.group_interner.lookup(s.as_ref()).unwrap_or(0));
                    }
                    self.write_payload_slot(cur.payload_idx, scratch_gids, num_vals);
                    if let Some(slot) = self.dedup.get_mut(&key) {
                        *slot = CompactLwwVal::new(version, deleted, rank, keep, cur.payload_idx);
                    }
                    return Ok(Some((scope_id, raw_sid_id)));
                }
            }
        }

        // Slow path: new key, new interned strings, or first payload slot for an existing key.
        let enforce_part_cap = self.mem.qctx.max_memory_bytes > 0;
        if enforce_part_cap {
            loop {
                let (entry_b, slot_b) = self.estimate_entry_and_slot_bytes(
                    tid,
                    sid,
                    scope_str,
                    raw_str,
                    version,
                    deleted,
                    rank,
                    want_payload,
                );
                let extra_scope = self.scope_interner.extra_bytes_if_new(scope_str);
                let extra_raw = self.raw_interner.extra_bytes_if_new(raw_str);
                let extra_grp = if want_payload {
                    self.extra_group_str_bytes(group_strs)
                } else {
                    0
                };
                let needed = entry_b
                    .saturating_add(slot_b)
                    .saturating_add(extra_scope)
                    .saturating_add(extra_raw)
                    .saturating_add(extra_grp);
                if needed == 0
                    || self.dedup.is_empty()
                    || self.used_bytes().saturating_add(needed) <= self.part_budget
                    || self.cur_mask.count_ones() >= MAX_SPLIT_BITS
                {
                    break;
                }
                if !self.split_one_bit(h)? {
                    return Ok(None);
                }
            }
        }

        let (entry_b, slot_b) = self.estimate_entry_and_slot_bytes(
            tid,
            sid,
            scope_str,
            raw_str,
            version,
            deleted,
            rank,
            want_payload,
        );
        let extra_scope = self.scope_interner.extra_bytes_if_new(scope_str);
        let extra_raw = self.raw_interner.extra_bytes_if_new(raw_str);
        let extra_grp = if want_payload {
            self.extra_group_str_bytes(group_strs)
        } else {
            0
        };
        let needed = entry_b
            .saturating_add(slot_b)
            .saturating_add(extra_scope)
            .saturating_add(extra_raw)
            .saturating_add(extra_grp);
        self.mem.reserve(needed)?;

        let (scope_id, actual_scope) = self.scope_interner.intern_existing_or_new(scope_str)?;
        let (raw_sid_id, actual_raw) = self.raw_interner.intern_existing_or_new(raw_str)?;
        let mut actual_grp = 0usize;
        scratch_gids.clear();
        if want_payload {
            for s in group_strs {
                let (gid, added) = self.group_interner.intern_existing_or_new(s.as_ref())?;
                actual_grp = actual_grp.saturating_add(added);
                scratch_gids.push(gid);
            }
        }

        let key = CompactLwwKey {
            trace_id: tid,
            span_id: sid,
            scope_id,
            raw_sid_id,
        };
        let mut actual_entry = 0usize;
        let mut actual_slot = 0usize;
        if let Some(&cur) = self.dedup.get(&key) {
            if cur.replaced_by(version, deleted, rank) {
                let p_idx = if want_payload {
                    if cur.payload_idx != NO_PAYLOAD {
                        self.write_payload_slot(cur.payload_idx, scratch_gids, num_vals);
                        cur.payload_idx
                    } else {
                        let idx = self.alloc_payload_slot(scratch_gids, num_vals)?;
                        actual_slot = self.payload_stride_bytes;
                        idx
                    }
                } else {
                    cur.payload_idx
                };
                if let Some(slot) = self.dedup.get_mut(&key) {
                    *slot = CompactLwwVal::new(version, deleted, rank, keep, p_idx);
                }
            }
        } else {
            let p_idx = if want_payload {
                let idx = self.alloc_payload_slot(scratch_gids, num_vals)?;
                actual_slot = self.payload_stride_bytes;
                idx
            } else {
                NO_PAYLOAD
            };
            self.dedup.insert(
                key,
                CompactLwwVal::new(version, deleted, rank, keep, p_idx),
            );
            self.dedup_bytes = self.dedup_bytes.saturating_add(ENTRY_ACCOUNT_BYTES);
            actual_entry = ENTRY_ACCOUNT_BYTES;
        }

        let actual_total = actual_entry
            .saturating_add(actual_slot)
            .saturating_add(actual_scope)
            .saturating_add(actual_raw)
            .saturating_add(actual_grp);
        if needed > actual_total {
            self.mem.release(needed - actual_total);
        }
        Ok(Some((scope_id, raw_sid_id)))
    }

    #[allow(clippy::too_many_arguments)]
    fn estimate_entry_and_slot_bytes(
        &self,
        tid: TraceId,
        sid: SpanId,
        scope_str: &str,
        raw_str: &str,
        version: u64,
        deleted: bool,
        rank: u32,
        want_payload: bool,
    ) -> (usize, usize) {
        if let (Some(scope_id), Some(raw_sid_id)) = (
            self.scope_interner.lookup(scope_str),
            self.raw_interner.lookup(raw_str),
        ) {
            let key = CompactLwwKey {
                trace_id: tid,
                span_id: sid,
                scope_id,
                raw_sid_id,
            };
            if let Some(&cur) = self.dedup.get(&key) {
                if !cur.replaced_by(version, deleted, rank) {
                    return (0, 0);
                }
                let slot_b = if want_payload && cur.payload_idx == NO_PAYLOAD {
                    self.payload_stride_bytes
                } else {
                    0
                };
                return (0, slot_b);
            }
        }
        let slot_b = if want_payload {
            self.payload_stride_bytes
        } else {
            0
        };
        (ENTRY_ACCOUNT_BYTES, slot_b)
    }
}

fn fill_scope_col(
    col: &DecodedAttrColumn,
    allow_int: bool,
    n: usize,
    seg: &ColumnarSegment,
    has_del: bool,
    table: &mut LocalStringTable,
    out: &mut [u32],
) {
    match &col.repr {
        DecodedAttrColRepr::Empty => {}
        DecodedAttrColRepr::DictStr {
            row_ids,
            dict,
            val_ids,
        } => {
            let mapped: Vec<u32> = dict.iter().map(|s| table.intern(s.trim())).collect();
            for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                let ri = r as usize;
                if ri < n && out[ri] == 0 && !(has_del && seg.is_row_deleted(ri)) {
                    let id = mapped.get(vid as usize).copied().unwrap_or(0);
                    if id != 0 {
                        out[ri] = id;
                    }
                }
            }
        }
        DecodedAttrColRepr::DictStrRle {
            row_ids,
            dict,
            run_ids,
            run_ends,
        } => {
            let mapped: Vec<u32> = dict.iter().map(|s| table.intern(s.trim())).collect();
            let mut ps = 0usize;
            for (&vid, &pe_u32) in run_ids.iter().zip(run_ends.iter()) {
                let pe = (pe_u32 as usize).min(row_ids.len());
                let id = mapped.get(vid as usize).copied().unwrap_or(0);
                if id != 0 {
                    for &r in &row_ids[ps..pe] {
                        let ri = r as usize;
                        if ri < n && out[ri] == 0 && !(has_del && seg.is_row_deleted(ri)) {
                            out[ri] = id;
                        }
                    }
                }
                ps = pe;
            }
        }
        DecodedAttrColRepr::DirectStr { row_ids, vals } => {
            for (&r, val) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n && out[ri] == 0 && !(has_del && seg.is_row_deleted(ri)) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        out[ri] = table.intern(trimmed);
                    }
                }
            }
        }
        DecodedAttrColRepr::FsstStr { row_ids, col: fcol } => {
            for (pos, &r) in row_ids.iter().enumerate() {
                let ri = r as usize;
                if ri < n && out[ri] == 0 && !(has_del && seg.is_row_deleted(ri)) {
                    let s = fcol.decompress_slice_to_string(fcol.compressed_slice(pos));
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out[ri] = table.intern(trimmed);
                    }
                }
            }
        }
        DecodedAttrColRepr::Ints { row_ids, vals } if allow_int => {
            for (&r, &val) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n && out[ri] == 0 && !(has_del && seg.is_row_deleted(ri)) {
                    out[ri] = table.intern(&val.to_string());
                }
            }
        }
        DecodedAttrColRepr::Ints { .. }
        | DecodedAttrColRepr::Floats { .. }
        | DecodedAttrColRepr::Bools { .. } => {}
        DecodedAttrColRepr::Map(map) => {
            for (&r, v) in map {
                let ri = r as usize;
                if ri < n && out[ri] == 0 && !(has_del && seg.is_row_deleted(ri)) {
                    match v {
                        JsonValue::String(s) => {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                out[ri] = table.intern(trimmed);
                            }
                        }
                        JsonValue::Int(i) if allow_int => {
                            out[ri] = table.intern(&i.to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn fill_raw_sid_col(
    col: &DecodedAttrColumn,
    n: usize,
    seg: &ColumnarSegment,
    has_del: bool,
    table: &mut LocalStringTable,
    out: &mut [u32],
) {
    match &col.repr {
        DecodedAttrColRepr::DictStr {
            row_ids,
            dict,
            val_ids,
        } => {
            let mapped: Vec<u32> = dict.iter().map(|s| table.intern(s)).collect();
            for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                let ri = r as usize;
                if ri < n && !(has_del && seg.is_row_deleted(ri)) {
                    out[ri] = mapped.get(vid as usize).copied().unwrap_or(0);
                }
            }
        }
        DecodedAttrColRepr::DictStrRle {
            row_ids,
            dict,
            run_ids,
            run_ends,
        } => {
            let mapped: Vec<u32> = dict.iter().map(|s| table.intern(s)).collect();
            let mut ps = 0usize;
            for (&vid, &pe_u32) in run_ids.iter().zip(run_ends.iter()) {
                let pe = (pe_u32 as usize).min(row_ids.len());
                let id = mapped.get(vid as usize).copied().unwrap_or(0);
                if id != 0 {
                    for &r in &row_ids[ps..pe] {
                        let ri = r as usize;
                        if ri < n && !(has_del && seg.is_row_deleted(ri)) {
                            out[ri] = id;
                        }
                    }
                }
                ps = pe;
            }
        }
        DecodedAttrColRepr::DirectStr { row_ids, vals } => {
            for (&r, val) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n && !val.is_empty() && !(has_del && seg.is_row_deleted(ri)) {
                    out[ri] = table.intern(val);
                }
            }
        }
        DecodedAttrColRepr::FsstStr { row_ids, col: fcol } => {
            for (pos, &r) in row_ids.iter().enumerate() {
                let ri = r as usize;
                if ri < n && !(has_del && seg.is_row_deleted(ri)) {
                    let s = fcol.decompress_slice_to_string(fcol.compressed_slice(pos));
                    if !s.is_empty() {
                        out[ri] = table.intern(&s);
                    }
                }
            }
        }
        DecodedAttrColRepr::Map(map) => {
            for (&r, v) in map {
                let ri = r as usize;
                if ri < n
                    && !(has_del && seg.is_row_deleted(ri))
                    && let JsonValue::String(s) = v
                    && !s.is_empty()
                {
                    out[ri] = table.intern(s);
                }
            }
        }
        DecodedAttrColRepr::Empty
        | DecodedAttrColRepr::Ints { .. }
        | DecodedAttrColRepr::Floats { .. }
        | DecodedAttrColRepr::Bools { .. } => {}
    }
}

fn fill_version_col(col: &DecodedAttrColumn, n: usize, out: &mut [u64]) {
    match &col.repr {
        DecodedAttrColRepr::Empty => {}
        DecodedAttrColRepr::Ints { row_ids, vals } => {
            for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = if v >= 0 { v as u64 } else { 0 };
                }
            }
        }
        DecodedAttrColRepr::Floats { row_ids, vals } => {
            for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = if v.is_finite() && v >= 0.0 {
                        v as u64
                    } else {
                        0
                    };
                }
            }
        }
        DecodedAttrColRepr::DictStr {
            row_ids,
            dict,
            val_ids,
        } => {
            let parsed: Vec<u64> = dict
                .iter()
                .map(|s| s.trim().parse::<u64>().unwrap_or(0))
                .collect();
            for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = parsed.get(vid as usize).copied().unwrap_or(0);
                }
            }
        }
        DecodedAttrColRepr::DictStrRle {
            row_ids,
            dict,
            run_ids,
            run_ends,
        } => {
            let parsed: Vec<u64> = dict
                .iter()
                .map(|s| s.trim().parse::<u64>().unwrap_or(0))
                .collect();
            let mut ps = 0usize;
            for (&vid, &pe_u32) in run_ids.iter().zip(run_ends.iter()) {
                let pe = (pe_u32 as usize).min(row_ids.len());
                let v = parsed.get(vid as usize).copied().unwrap_or(0);
                for &r in &row_ids[ps..pe] {
                    let ri = r as usize;
                    if ri < n {
                        out[ri] = v;
                    }
                }
                ps = pe;
            }
        }
        DecodedAttrColRepr::DirectStr { row_ids, vals } => {
            for (&r, s) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = s.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
        DecodedAttrColRepr::FsstStr { row_ids, col: fcol } => {
            for (pos, &r) in row_ids.iter().enumerate() {
                let ri = r as usize;
                if ri < n {
                    let s = fcol.decompress_slice_to_string(fcol.compressed_slice(pos));
                    out[ri] = s.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
        DecodedAttrColRepr::Bools { row_ids, .. } => {
            for &r in row_ids {
                let ri = r as usize;
                if ri < n {
                    out[ri] = 0;
                }
            }
        }
        DecodedAttrColRepr::Map(map) => {
            for (&r, v) in map {
                let ri = r as usize;
                if ri < n && !matches!(v, JsonValue::Null) {
                    out[ri] = lww_version_from_fields(Some(v), None);
                }
            }
        }
    }
}

fn fill_deleted_col(col: &DecodedAttrColumn, n: usize, out: &mut [bool]) {
    match &col.repr {
        DecodedAttrColRepr::Empty => {}
        DecodedAttrColRepr::Bools { row_ids, vals } => {
            for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = v;
                }
            }
        }
        DecodedAttrColRepr::Ints { row_ids, vals } => {
            for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = v != 0;
                }
            }
        }
        DecodedAttrColRepr::Floats { row_ids, vals } => {
            for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = v.is_finite() && v != 0.0;
                }
            }
        }
        DecodedAttrColRepr::DictStr {
            row_ids,
            dict,
            val_ids,
        } => {
            let parsed: Vec<bool> = dict
                .iter()
                .map(|s| parse_flexible_bool(&JsonValue::String(s.clone())).unwrap_or(false))
                .collect();
            for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = parsed.get(vid as usize).copied().unwrap_or(false);
                }
            }
        }
        DecodedAttrColRepr::DictStrRle {
            row_ids,
            dict,
            run_ids,
            run_ends,
        } => {
            let parsed: Vec<bool> = dict
                .iter()
                .map(|s| parse_flexible_bool(&JsonValue::String(s.clone())).unwrap_or(false))
                .collect();
            let mut ps = 0usize;
            for (&vid, &pe_u32) in run_ids.iter().zip(run_ends.iter()) {
                let pe = (pe_u32 as usize).min(row_ids.len());
                let v = parsed.get(vid as usize).copied().unwrap_or(false);
                for &r in &row_ids[ps..pe] {
                    let ri = r as usize;
                    if ri < n {
                        out[ri] = v;
                    }
                }
                ps = pe;
            }
        }
        DecodedAttrColRepr::DirectStr { row_ids, vals } => {
            for (&r, s) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n {
                    out[ri] = lww_deleted_from_fields(Some(&JsonValue::String(s.clone())), None);
                }
            }
        }
        DecodedAttrColRepr::FsstStr { row_ids, col: fcol } => {
            for (pos, &r) in row_ids.iter().enumerate() {
                let ri = r as usize;
                if ri < n {
                    let s = fcol.decompress_slice_to_string(fcol.compressed_slice(pos));
                    out[ri] = lww_deleted_from_fields(Some(&JsonValue::String(s)), None);
                }
            }
        }
        DecodedAttrColRepr::Map(map) => {
            for (&r, v) in map {
                let ri = r as usize;
                if ri < n && !matches!(v, JsonValue::Null) {
                    out[ri] = lww_deleted_from_fields(Some(v), None);
                }
            }
        }
    }
}

fn compute_part_budget(qctx: &QueryExecutionContext) -> usize {
    if qctx.max_memory_bytes > 0 {
        let used = qctx.used_bytes.load(AtomicOrdering::Relaxed);
        qctx.max_memory_bytes.saturating_sub(used) / 2
    } else {
        0
    }
}

/// Exact bounded-memory columnar executor for scalar and grouped aggregates (`COUNT`,
/// `COUNT(DISTINCT trace_id)`, `SUM`, `AVG`, `MIN`, `MAX`) on `spans` when read-time LWW
/// deduplication is active. Returns `Ok(None)` when the query must fall back to the full-span path.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lww_fast_agg(
    stmt: &SelectStmt,
    segs: &[Arc<ColumnarSegment>],
    memtable: &[Arc<Span>],
    span_extensions: &[BuiltinColumnExtension],
    unsafe_ext_cols: &HashSet<String>,
    raw_id_bloom_hit: bool,
    lww_tombstones: Option<&(
        crate::engine::LwwTombstoneSnapshot,
        Option<crate::crypto::aead::KeyRing>,
    )>,
    ctx: &EvalContext,
    plan: &QueryPlan,
    start: Instant,
    qctx: &QueryExecutionContext,
) -> Result<Option<QueryResult>> {
    // Replicated apply stays on the base full-span LWW path so memory charges and budget
    // outcomes match dev voters on every replica during rolling upgrades.
    if crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
    {
        return Ok(None);
    }

    let Some(agg_plan) = parse_lww_agg_plan(stmt, unsafe_ext_cols) else {
        return Ok(None);
    };
    if segs.len() >= MEMTABLE_RANK as usize || segs.iter().any(|s| s.is_cold_remote()) {
        return Ok(None);
    }
    if raw_id_bloom_hit
        && stmt
            .where_clause
            .as_ref()
            .is_some_and(expr_references_raw_id_cols)
    {
        return Ok(None);
    }

    let mut filter_attrs = Vec::new();
    let pred = if let Some(ref w) = stmt.where_clause {
        let Some(p) = compile_vec_pred(w, &mut filter_attrs, Some(ctx)) else {
            if let Some(err) = ctx.take_eval_error() {
                return Err(err);
            }
            return Ok(None);
        };
        if let Some(err) = ctx.take_eval_error() {
            return Err(err);
        }
        Some(p)
    } else {
        None
    };

    // Bail out if any WHERE attribute may require full-span hydration on any segment.
    if !filter_attrs.is_empty()
        && segs.iter().any(|seg| {
            filter_attrs
                .iter()
                .any(|k| seg.attr_requires_fast_path_fallback(k))
        })
    {
        return Ok(None);
    }

    let mut col_mask = ColMask::default();
    col_mask.add(ColMask::TRACE_ID);
    col_mask.add(ColMask::SPAN_ID);
    if let Some(ref p) = pred {
        collect_vec_pred_col_mask(p, &mut col_mask);
    }
    for &gc in &agg_plan.group_cols {
        col_mask.add(gc.col_mask_bit());
    }
    for &nc in &agg_plan.num_cols {
        col_mask.add(nc.col_mask_bit());
    }

    // Sort segments by `segment_id ASC` so `seg_rank` matches `insert_span_lww` tie-breaking.
    let mut ordered_segs: Vec<&ColumnarSegment> = segs.iter().map(Arc::as_ref).collect();
    ordered_segs.sort_by_key(|s| s.zonemap.segment_id);

    let lww_key_vec: Vec<String> = LWW_ATTR_KEYS.iter().map(|s| (*s).to_string()).collect();
    let scope_key_vec: Vec<String> = SCOPE_KEYS.iter().map(|s| (*s).to_string()).collect();
    let raw_key_vec: Vec<String> = vec![ATTR_RAW_SPAN_ID.to_string()];

    let total_live_rows_hint: usize = ordered_segs
        .iter()
        .map(|s| s.live_row_count() as usize)
        .sum::<usize>()
        .saturating_add(memtable.len());

    let initial_part_budget = compute_part_budget(qctx);
    let payload_stride = agg_plan
        .group_cols
        .len()
        .saturating_mul(std::mem::size_of::<u32>())
        .saturating_add(
            agg_plan
                .num_cols
                .len()
                .saturating_mul(std::mem::size_of::<u64>()),
        );
    let per_key_est = ENTRY_ACCOUNT_BYTES.saturating_add(payload_stride).max(1);
    let initial_cap = if qctx.max_memory_bytes == 0 {
        total_live_rows_hint.min(1_048_576)
    } else {
        (initial_part_budget / per_key_est / 2)
            .min(total_live_rows_hint)
            .min(1_048_576)
    };

    let mut state = PartitionState::new(
        qctx,
        initial_part_budget,
        agg_plan.group_cols.len(),
        agg_plan.num_cols.len(),
        agg_plan.needs_distinct_trace_id,
        initial_cap,
    );
    state.queue.push_back((0, 0));

    let is_grouped = !agg_plan.group_cols.is_empty();
    let mut global_mem = MemReservation::new(qctx);
    let mut global_group_strings = CompactStringInterner::new();
    let mut group_key_to_idx: FastHashMap<Vec<u32>, usize> =
        FastHashMap::with_hasher(FastBuildHasher::new());
    let mut group_accs: Vec<(Vec<u32>, Vec<AggAcc>)> = Vec::new();
    let mut ungrouped_accs: Vec<AggAcc> = if is_grouped {
        Vec::new()
    } else {
        agg_plan.aggs.iter().map(|&sp| AggAcc::new(sp)).collect()
    };

    let per_group_acc_bytes = std::mem::size_of::<(Vec<u32>, Vec<AggAcc>)>()
        .saturating_add(agg_plan.group_cols.len().saturating_mul(8))
        .saturating_add(
            agg_plan
                .aggs
                .len()
                .saturating_mul(std::mem::size_of::<AggAcc>()),
        )
        .saturating_add(64);

    let mut scratch_nums: Vec<u64> = Vec::with_capacity(agg_plan.num_cols.len());
    let mut scratch_gids: Vec<u32> = Vec::with_capacity(agg_plan.group_cols.len());

    while let Some((prefix, mask)) = state.queue.pop_front() {
        state.clear_partition();
        state.part_budget = compute_part_budget(qctx);
        state.cur_prefix = prefix;
        state.cur_mask = mask;

        for (seg_idx, &seg) in ordered_segs.iter().enumerate() {
            qctx.check()?;
            let n = seg.zonemap.row_count as usize;
            if n == 0 || seg.live_row_count() == 0 {
                continue;
            }
            let has_del = seg.deleted_row_count() > 0;
            let seg_rank = seg_idx as u32;

            let proj = seg.read_projected_columns(col_mask)?;
            let mut seg_gstrs: Vec<Cow<'_, str>> = Vec::with_capacity(agg_plan.group_cols.len());
            let (Some(tids), Some(sids)) = (proj.trace_ids.as_deref(), proj.span_ids.as_deref())
            else {
                return Ok(None);
            };
            if agg_plan.group_cols.iter().any(|gc| !gc.present_in_proj(&proj))
                || agg_plan.num_cols.iter().any(|nc| !nc.present_in_proj(&proj))
            {
                return Ok(None);
            }
            let n = n.min(tids.len()).min(sids.len());

            // Pre-skip segments with zero live rows in the active hash partition.
            if state.cur_mask != 0 {
                let mut any_in_part = false;
                for ri in 0..n {
                    if has_del && seg.is_row_deleted(ri) {
                        continue;
                    }
                    if (state.key_hash(&tids[ri], &sids[ri]) & state.cur_mask) == state.cur_prefix {
                        any_in_part = true;
                        break;
                    }
                }
                if !any_in_part {
                    continue;
                }
            }

            let keep_mask: Option<Vec<u64>> = if let Some(ref vp) = pred {
                let shredded = if filter_attrs.is_empty() {
                    HashMap::new()
                } else {
                    seg.read_shredded_attributes_cached(&filter_attrs)?
                };
                Some(eval_vec_pred_bitmask(vp, seg, &proj, &shredded, n))
            } else {
                None
            };

            let seg_has_lww = seg_may_have_lww_attrs_fast(seg)
                && !matches!(seg.has_any_shredded_attr_key(&LWW_ATTR_KEYS), Ok(Some(false)));
            let mut versions: Option<Vec<u64>> = None;
            let mut deleted: Option<Vec<bool>> = None;
            if seg_has_lww {
                let lww_cols = seg.read_shredded_attributes_cached(&lww_key_vec)?;
                if lww_cols.contains_key("_version") || lww_cols.contains_key("_peerdb_version") {
                    let mut vs = vec![0u64; n];
                    if let Some(col_pver) = lww_cols.get("_peerdb_version") {
                        fill_version_col(col_pver, n, &mut vs);
                    }
                    if let Some(col_ver) = lww_cols.get("_version") {
                        fill_version_col(col_ver, n, &mut vs);
                    }
                    versions = Some(vs);
                }
                if lww_cols.contains_key("is_deleted")
                    || lww_cols.contains_key("_peerdb_is_deleted")
                {
                    let mut ds = vec![false; n];
                    if let Some(col_pdel) = lww_cols.get("_peerdb_is_deleted") {
                        fill_deleted_col(col_pdel, n, &mut ds);
                    }
                    if let Some(col_del) = lww_cols.get("is_deleted") {
                        fill_deleted_col(col_del, n, &mut ds);
                    }
                    deleted = Some(ds);
                }
            }

            let mut seg_scopes = LocalStringTable::new();
            let mut row_scope_ids: Option<Vec<u32>> = None;
            if !matches!(seg.has_any_shredded_attr_key(&SCOPE_KEYS), Ok(Some(false))) {
                let scope_cols = seg.read_shredded_attributes_cached(&scope_key_vec)?;
                if !scope_cols.is_empty() {
                    let mut ids = vec![0u32; n];
                    for &k in &SCOPE_KEYS {
                        if let Some(col) = scope_cols.get(k) {
                            fill_scope_col(
                                col,
                                k != ATTR_RLS_TENANT_SCOPE,
                                n,
                                seg,
                                has_del,
                                &mut seg_scopes,
                                &mut ids,
                            );
                        }
                    }
                    row_scope_ids = Some(ids);
                }
            }

            let mut seg_raws = LocalStringTable::new();
            let mut row_raw_ids: Option<Vec<u32>> = None;
            if seg_may_have_raw_id_attrs_fast(seg)
                && !matches!(
                    seg.has_any_shredded_attr_key(&[ATTR_RAW_SPAN_ID]),
                    Ok(Some(false))
                )
            {
                let raw_cols = seg.read_shredded_attributes_cached(&raw_key_vec)?;
                if let Some(col) = raw_cols.get(ATTR_RAW_SPAN_ID) {
                    let mut ids = vec![0u32; n];
                    fill_raw_sid_col(col, n, seg, has_del, &mut seg_raws, &mut ids);
                    row_raw_ids = Some(ids);
                }
            }

            let mut scope_id_cache: Vec<u32> = vec![u32::MAX; seg_scopes.list.len() + 1];
            scope_id_cache[0] = 0;
            let mut raw_id_cache: Vec<u32> = vec![u32::MAX; seg_raws.list.len() + 1];
            raw_id_cache[0] = 0;
            let mut cache_gen = state.intern_gen;

            for ri in 0..n {
                if (ri & 4095) == 0 {
                    qctx.check()?;
                }
                if has_del && seg.is_row_deleted(ri) {
                    continue;
                }
                let tid = tids[ri];
                let sid = sids[ri];
                let h = state.key_hash(&tid, &sid);
                if (h & state.cur_mask) != state.cur_prefix {
                    continue;
                }
                if cache_gen != state.intern_gen {
                    scope_id_cache.fill(u32::MAX);
                    scope_id_cache[0] = 0;
                    raw_id_cache.fill(u32::MAX);
                    raw_id_cache[0] = 0;
                    cache_gen = state.intern_gen;
                }
                let keep = keep_mask
                    .as_deref()
                    .is_none_or(|m| ((m[ri >> 6] >> (ri & 63)) & 1) != 0);
                let ver = versions.as_deref().map_or(0, |v| v[ri]);
                let del = deleted.as_deref().is_some_and(|d| d[ri]);
                let local_sc = row_scope_ids.as_deref().map_or(0, |ids| ids[ri]);
                let local_rw = row_raw_ids.as_deref().map_or(0, |ids| ids[ri]);
                let scope_str = seg_scopes.get(local_sc);
                let raw_str = seg_raws.get(local_rw);
                let cached_sc = match scope_id_cache[local_sc as usize] {
                    u32::MAX => None,
                    v => Some(v),
                };
                let cached_rw = match raw_id_cache[local_rw as usize] {
                    u32::MAX => None,
                    v => Some(v),
                };

                seg_gstrs.clear();
                scratch_nums.clear();
                if state.payload_stride_bytes > 0 && keep && !del {
                    for &gc in &agg_plan.group_cols {
                        seg_gstrs.push(gc.read_from_proj(&proj, ri));
                    }
                    for &nc in &agg_plan.num_cols {
                        scratch_nums.push(nc.read_from_proj(&proj, ri));
                    }
                }

                if let Some((resolved_sc, resolved_rw)) = state.insert(
                    tid,
                    sid,
                    h,
                    scope_str,
                    cached_sc,
                    raw_str,
                    cached_rw,
                    ver,
                    del,
                    seg_rank,
                    keep,
                    &seg_gstrs,
                    &scratch_nums,
                    &mut scratch_gids,
                )? && state.intern_gen == cache_gen
                {
                    scope_id_cache[local_sc as usize] = resolved_sc;
                    raw_id_cache[local_rw as usize] = resolved_rw;
                }
            }
        }

        let mut mem_gstrs: Vec<Cow<'_, str>> = Vec::with_capacity(agg_plan.group_cols.len());
        for sp in memtable {
            qctx.check()?;
            if let Some(ref tid) = plan.hints.trace_id
                && sp.trace_id != *tid
            {
                continue;
            }
            let h = state.key_hash(&sp.trace_id, &sp.span_id);
            if (h & state.cur_mask) != state.cur_prefix {
                continue;
            }
            let keep = stmt.where_clause.as_ref().is_none_or(|w| {
                eval_bool(w, &span_to_row_with_exts(sp, span_extensions), ctx)
            });
            if let Some(err) = ctx.take_eval_error() {
                return Err(err);
            }
            let scope = sp.lww_tenant_scope();
            let raw_sid = sp.raw_span_id().unwrap_or("");
            let del = sp.is_lww_deleted();

            mem_gstrs.clear();
            scratch_nums.clear();
            if state.payload_stride_bytes > 0 && keep && !del {
                for &gc in &agg_plan.group_cols {
                    mem_gstrs.push(Cow::Borrowed(gc.read_from_span(sp)));
                }
                for &nc in &agg_plan.num_cols {
                    scratch_nums.push(nc.read_from_span(sp));
                }
            }

            let _ = state.insert(
                sp.trace_id,
                sp.span_id,
                h,
                &scope,
                None,
                raw_sid,
                None,
                sp.lww_version(),
                del,
                MEMTABLE_RANK,
                keep,
                &mem_gstrs,
                &scratch_nums,
                &mut scratch_gids,
            )?;
        }

        // Apply durable LWW tombstones to this partition's live winners in bounded chunks so
        // fast aggregation honors compacted tombstones without losing its bounded memory profile.
        if let Some((tombs, kr)) = lww_tombstones {
            const CHUNK: usize = 256;
            let mut batch: Vec<(CompactLwwKey, crate::model::span::SpanLwwKey, u64)> =
                Vec::with_capacity(CHUNK);
            let mut to_mark_deleted: Vec<CompactLwwKey> = Vec::new();
            for (k, v) in &state.dedup {
                if !v.is_live_match() || k.span_id.is_zero() {
                    continue;
                }
                let lww_key = crate::model::span::SpanLwwKey {
                    tenant_scope: state.scope_interner.get_str(k.scope_id).to_string(),
                    trace_id: k.trace_id,
                    span_id: k.span_id,
                    raw_span_id: if k.raw_sid_id == 0 {
                        None
                    } else {
                        Some(state.raw_interner.get_str(k.raw_sid_id).to_string())
                    },
                };
                batch.push((*k, lww_key, v.version));
                if batch.len() >= CHUNK {
                    let resolved =
                        tombs.lookup_many(batch.iter().map(|(_, lk, _)| lk), kr.as_ref())?;
                    for (ck, lk, ver) in batch.drain(..) {
                        if resolved.get(&lk).is_some_and(|&tv| tv >= ver) {
                            to_mark_deleted.push(ck);
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let resolved =
                    tombs.lookup_many(batch.iter().map(|(_, lk, _)| lk), kr.as_ref())?;
                for (ck, lk, ver) in batch.drain(..) {
                    if resolved.get(&lk).is_some_and(|&tv| tv >= ver) {
                        to_mark_deleted.push(ck);
                    }
                }
            }
            for ck in to_mark_deleted {
                if let Some(v) = state.dedup.get_mut(&ck) {
                    v.rank_and_flags |= FLAG_DELETED;
                }
            }
        }

        // Fold this partition's exact LWW winners into the global accumulators.
        if !is_grouped {
            let mut part_tids: Vec<TraceId> = Vec::new();
            let mut tid_mem = MemReservation::new(qctx);
            let n_stride = state.num_num_cols;
            let empty_nums: [u64; 0] = [];
            for (k, v) in &state.dedup {
                if !v.is_live_match() {
                    continue;
                }
                if agg_plan.needs_distinct_trace_id {
                    tid_mem.reserve(std::mem::size_of::<TraceId>())?;
                    part_tids.push(k.trace_id);
                }
                let nums: &[u64] = if n_stride > 0 && v.payload_idx != NO_PAYLOAD {
                    let s = (v.payload_idx as usize) * n_stride;
                    &state.payload_nums[s..s + n_stride]
                } else {
                    &empty_nums
                };
                for (acc, &spec) in ungrouped_accs.iter_mut().zip(agg_plan.aggs.iter()) {
                    acc.update(spec, nums);
                }
            }
            if agg_plan.needs_distinct_trace_id && !part_tids.is_empty() {
                part_tids.sort_unstable();
                part_tids.dedup();
                let distinct_cnt = part_tids.len() as u64;
                for acc in &mut ungrouped_accs {
                    if let AggAcc::CountDistinctTraceId(c) = acc {
                        *c += distinct_cnt;
                    }
                }
            }
            drop(part_tids);
            drop(tid_mem);
        } else {
            let g_stride = state.num_group_cols;
            let n_stride = state.num_num_cols;
            let mut local_to_global = vec![u32::MAX; state.group_interner.list.len() + 1];
            local_to_global[0] = 0;
            let mut key_buf: Vec<u32> = Vec::with_capacity(g_stride);
            let mut part_group_tids: Vec<(u32, TraceId)> = Vec::new();
            let mut tid_mem = MemReservation::new(qctx);
            let empty_nums: [u64; 0] = [];

            for (k, v) in &state.dedup {
                if !v.is_live_match() || v.payload_idx == NO_PAYLOAD {
                    continue;
                }
                let p = v.payload_idx as usize;
                key_buf.clear();
                for &local_gid in &state.payload_groups[p * g_stride..(p + 1) * g_stride] {
                    let mut gg = local_to_global[local_gid as usize];
                    if gg == u32::MAX {
                        let s = state.group_interner.get_str(local_gid);
                        let extra = global_group_strings.extra_bytes_if_new(s);
                        global_mem.reserve(extra)?;
                        let (interned, actual) = global_group_strings.intern_existing_or_new(s)?;
                        if extra > actual {
                            global_mem.release(extra - actual);
                        }
                        local_to_global[local_gid as usize] = interned;
                        gg = interned;
                    }
                    key_buf.push(gg);
                }

                let gidx = if let Some(&idx) = group_key_to_idx.get(&key_buf) {
                    idx
                } else {
                    global_mem.reserve(per_group_acc_bytes)?;
                    let idx = group_accs.len();
                    let owned_key = key_buf.clone();
                    let accs: Vec<AggAcc> =
                        agg_plan.aggs.iter().map(|&sp| AggAcc::new(sp)).collect();
                    group_key_to_idx.insert(owned_key.clone(), idx);
                    group_accs.push((owned_key, accs));
                    idx
                };

                if agg_plan.needs_distinct_trace_id {
                    tid_mem.reserve(std::mem::size_of::<(u32, TraceId)>())?;
                    part_group_tids.push((gidx as u32, k.trace_id));
                }

                let nums: &[u64] = if n_stride > 0 {
                    let s = p * n_stride;
                    &state.payload_nums[s..s + n_stride]
                } else {
                    &empty_nums
                };
                let accs = &mut group_accs[gidx].1;
                for (acc, &spec) in accs.iter_mut().zip(agg_plan.aggs.iter()) {
                    acc.update(spec, nums);
                }
            }

            if agg_plan.needs_distinct_trace_id && !part_group_tids.is_empty() {
                part_group_tids.sort_unstable();
                part_group_tids.dedup();
                for (gidx, _) in &part_group_tids {
                    for acc in &mut group_accs[*gidx as usize].1 {
                        if let AggAcc::CountDistinctTraceId(c) = acc {
                            *c += 1;
                        }
                    }
                }
            }
            drop(part_group_tids);
            drop(tid_mem);
        }

        state.clear_partition();
    }

    let mut rows: Vec<Vec<JsonValue>> = if !is_grouped {
        let mut row = Vec::with_capacity(agg_plan.projections.len());
        for &p in &agg_plan.projections {
            match p {
                ProjItem::Agg(ai) => row.push(ungrouped_accs[ai].finish()),
                ProjItem::GroupKey(_) => row.push(JsonValue::Null),
            }
        }
        vec![row]
    } else {
        let mut out = Vec::with_capacity(group_accs.len());
        for (gkey, accs) in &group_accs {
            let mut row = Vec::with_capacity(agg_plan.projections.len());
            for &p in &agg_plan.projections {
                match p {
                    ProjItem::GroupKey(gi) => {
                        row.push(JsonValue::String(
                            global_group_strings.get_str(gkey[gi]).to_string(),
                        ));
                    }
                    ProjItem::Agg(ai) => row.push(accs[ai].finish()),
                }
            }
            out.push(row);
        }
        out
    };

    if !agg_plan.order_by.is_empty() && rows.len() > 1 {
        rows.sort_by(|a, b| {
            for &(col_idx, desc, nulls_first) in &agg_plan.order_by {
                let ord = compare_json_ordered(&a[col_idx], &b[col_idx], desc, nulls_first);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            Ordering::Equal
        });
    }

    if stmt.offset > 0 {
        if stmt.offset >= rows.len() {
            rows.clear();
        } else {
            rows.drain(..stmt.offset);
        }
    }
    if let Some(lim) = stmt.limit {
        rows.truncate(lim);
    }

    Ok(Some(QueryResult {
        columns: agg_plan.columns,
        rows,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        segments_scanned: ordered_segs.len(),
        segments_pruned: plan.segments_total.saturating_sub(ordered_segs.len()),
        text_output: None,
        extra_json: None,
    }))
}

#[derive(Clone, Copy)]
struct CompactCatWinner {
    version: u64,
    rank_and_flags: u32,
    row_idx: u32,
}

impl CompactCatWinner {
    #[inline]
    fn new(version: u64, deleted: bool, rank: u32, row_idx: u32) -> Self {
        let mut rf = rank & RANK_MASK;
        if deleted {
            rf |= FLAG_DELETED;
        }
        Self {
            version,
            rank_and_flags: rf,
            row_idx,
        }
    }

    #[inline]
    fn deleted(self) -> bool {
        (self.rank_and_flags & FLAG_DELETED) != 0
    }

    #[inline]
    fn rank(self) -> u32 {
        self.rank_and_flags & RANK_MASK
    }

    #[inline]
    fn replaced_by(self, incoming_ver: u64, incoming_del: bool, incoming_rank: u32) -> bool {
        (incoming_ver, incoming_del, incoming_rank) >= (self.version, self.deleted(), self.rank())
    }
}

const CAT_ENTRY_ACCOUNT_BYTES: usize = 2 * std::mem::size_of::<(CompactLwwKey, CompactCatWinner)>();

struct CatPartState<'a> {
    mem: MemReservation<'a>,
    part_budget: usize,
    cur_prefix: u64,
    cur_mask: u64,
    queue: VecDeque<(u64, u64)>,
    scope_interner: CompactStringInterner,
    raw_interner: CompactStringInterner,
    dedup: FastHashMap<CompactLwwKey, CompactCatWinner>,
    dedup_bytes: usize,
    intern_gen: u64,
}

impl<'a> CatPartState<'a> {
    fn new(qctx: &'a QueryExecutionContext, part_budget: usize, initial_cap: usize) -> Self {
        Self {
            mem: MemReservation::new(qctx),
            part_budget,
            cur_prefix: 0,
            cur_mask: 0,
            queue: VecDeque::new(),
            scope_interner: CompactStringInterner::new(),
            raw_interner: CompactStringInterner::new(),
            dedup: FastHashMap::with_capacity_and_hasher(initial_cap, FastBuildHasher::new()),
            dedup_bytes: 0,
            intern_gen: 0,
        }
    }

    #[inline]
    fn total_bytes(&self) -> usize {
        self.dedup_bytes
            .saturating_add(self.scope_interner.bytes)
            .saturating_add(self.raw_interner.bytes)
    }

    fn clear_partition(&mut self) {
        self.dedup.clear();
        self.dedup.shrink_to_fit();
        let freed = self
            .dedup_bytes
            .saturating_add(self.scope_interner.clear())
            .saturating_add(self.raw_interner.clear());
        self.dedup_bytes = 0;
        self.intern_gen = self.intern_gen.wrapping_add(1);
        self.mem.release(freed);
    }

    fn split_in_place(&mut self, incoming_hash: u64) -> Result<bool> {
        let bits = self.cur_mask.count_ones();
        if bits >= MAX_SPLIT_BITS {
            return Err(DbError::ResourceExhausted(
                "attribute_catalog LWW radix partitioning reached max split depth".into(),
            ));
        }
        let next_bit = 1u64 << bits;
        let new_mask = self.cur_mask | next_bit;
        let keep_prefix = self.cur_prefix;
        let defer_prefix = self.cur_prefix | next_bit;
        self.queue.push_front((defer_prefix, new_mask));
        self.cur_mask = new_mask;

        let before = self.dedup.len();
        self.dedup.retain(|k, _| {
            (hash_trace_span(&k.trace_id, &k.span_id) & new_mask) == keep_prefix
        });
        let dropped = before.saturating_sub(self.dedup.len());
        if dropped > 0 {
            let freed = dropped.saturating_mul(CAT_ENTRY_ACCOUNT_BYTES);
            self.dedup_bytes = self.dedup_bytes.saturating_sub(freed);
            self.mem.release(freed);
            self.dedup.shrink_to_fit();
        }
        Ok((incoming_hash & self.cur_mask) == self.cur_prefix)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        tid: TraceId,
        sid: SpanId,
        h: u64,
        scope_str: &str,
        cached_scope_id: Option<u32>,
        raw_str: &str,
        cached_raw_id: Option<u32>,
        version: u64,
        deleted: bool,
        rank: u32,
        row_idx: u32,
    ) -> Result<Option<(u32, u32)>> {
        if (h & self.cur_mask) != self.cur_prefix {
            return Ok(None);
        }
        let opt_scope = cached_scope_id.or_else(|| self.scope_interner.lookup(scope_str));
        let opt_raw = cached_raw_id.or_else(|| self.raw_interner.lookup(raw_str));
        if let (Some(scope_id), Some(raw_sid_id)) = (opt_scope, opt_raw) {
            let key = CompactLwwKey {
                trace_id: tid,
                span_id: sid,
                scope_id,
                raw_sid_id,
            };
            if let Some(slot) = self.dedup.get_mut(&key) {
                if slot.replaced_by(version, deleted, rank) {
                    *slot = CompactCatWinner::new(version, deleted, rank, row_idx);
                }
                return Ok(Some((scope_id, raw_sid_id)));
            }
        }

        let enforce_part_cap = self.mem.qctx.max_memory_bytes > 0;
        if enforce_part_cap {
            loop {
                let extra_scope = self.scope_interner.extra_bytes_if_new(scope_str);
                let extra_raw = self.raw_interner.extra_bytes_if_new(raw_str);
                let needed = CAT_ENTRY_ACCOUNT_BYTES
                    .saturating_add(extra_scope)
                    .saturating_add(extra_raw);
                if self.part_budget > 0
                    && self.total_bytes().saturating_add(needed) > self.part_budget
                    && !self.dedup.is_empty()
                    && self.cur_mask.count_ones() < MAX_SPLIT_BITS
                {
                    if !self.split_in_place(h)? {
                        return Ok(None);
                    }
                    continue;
                }
                self.mem.reserve(needed)?;
                break;
            }
        }

        let (scope_id, _) = self.scope_interner.intern_existing_or_new(scope_str)?;
        let (raw_sid_id, _) = self.raw_interner.intern_existing_or_new(raw_str)?;
        let key = CompactLwwKey {
            trace_id: tid,
            span_id: sid,
            scope_id,
            raw_sid_id,
        };
        let entry = CompactCatWinner::new(version, deleted, rank, row_idx);
        match self.dedup.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut o) => {
                if o.get().replaced_by(version, deleted, rank) {
                    o.insert(entry);
                }
                if enforce_part_cap {
                    self.mem.release(CAT_ENTRY_ACCOUNT_BYTES);
                }
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(entry);
                self.dedup_bytes = self.dedup_bytes.saturating_add(CAT_ENTRY_ACCOUNT_BYTES);
            }
        }
        Ok(Some((scope_id, raw_sid_id)))
    }
}

struct BoundedCatEntry {
    ty: &'static str,
    seg_ids: HashSet<u64>,
    non_null: u64,
    min_num: Option<f64>,
    max_num: Option<f64>,
}

fn observe_span_attrs_bounded(
    agg: &mut BTreeMap<String, BoundedCatEntry>,
    seg_id: Option<u64>,
    sp: &Span,
    global_mem: &mut MemReservation<'_>,
) -> Result<()> {
    for (k, v) in &sp.attributes {
        if is_hidden_span_attr(k) || matches!(v, JsonValue::Null) {
            continue;
        }
        let (ty, num) = match v {
            JsonValue::Int(i) => ("INT64", Some(*i as f64)),
            JsonValue::Float(f) => ("FLOAT64", Some(*f)),
            JsonValue::Bool(_) => ("BOOL", None),
            _ => ("STRING", None),
        };
        let valid_num = num.filter(|n| !n.is_nan());
        if let Some(e) = agg.get_mut(k) {
            e.ty = merge_attr_type_str(e.ty, ty);
            if let Some(sid) = seg_id
                && e.seg_ids.insert(sid)
            {
                global_mem.reserve(16)?;
            }
            e.non_null += 1;
            if let Some(n) = valid_num {
                e.min_num = Some(e.min_num.map_or(n, |c| c.min(n)));
                e.max_num = Some(e.max_num.map_or(n, |c| c.max(n)));
            }
        } else {
            global_mem.reserve(k.len().saturating_add(128))?;
            let mut seg_ids = HashSet::new();
            if let Some(sid) = seg_id {
                seg_ids.insert(sid);
            }
            agg.insert(
                k.clone(),
                BoundedCatEntry {
                    ty,
                    seg_ids,
                    non_null: 1,
                    min_num: valid_num,
                    max_num: valid_num,
                },
            );
        }
    }
    Ok(())
}

/// Bounded-memory, radix-partitioned LWW `attribute_catalog` executor for unscoped local stores
/// while unreconciled LWW updates or versioned memtable rows exist. Splits hash partitions on
/// demand so per-partition deduplication stays within half of `max_query_memory_bytes` even on
/// multi-million-span stores, uses zero-payload columnar Pass 1 whenever LWW/scope columns are
/// shredded, and uses `SA02` metadata directly for segments where every live row is a winner.
pub(super) fn attribute_catalog_lww_bounded(
    db: &TrajectDb,
    qctx: &QueryExecutionContext,
) -> Result<(Vec<RowMap>, usize, usize)> {
    // Replicated Multi-Raft apply must never diverge on node-local query deadlines or memory caps.
    let replicated_apply = crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some();
    let unbounded_qctx;
    let qctx = if replicated_apply {
        unbounded_qctx = QueryExecutionContext::new(None, 0, None);
        &unbounded_qctx
    } else {
        qctx
    };
    let (segs, memtable, tombstones, tomb_kr) = {
        let g = db
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let segs = g.columnar.segments.clone();
        let mem = g.snapshot_all_memtable();
        let tombs = g
            .has_active_lww_tombstones()
            .then(|| g.active_lww_tombstone_snapshot());
        let kr = g.columnar.key_ring_clone();
        (segs, mem, tombs, kr)
    };

    if segs.len() >= MEMTABLE_RANK as usize {
        return super::linked_rls::attribute_catalog(db, &[], qctx);
    }

    let mut ordered_segs: Vec<&ColumnarSegment> = segs.iter().map(Arc::as_ref).collect();
    ordered_segs.sort_by_key(|s| s.zonemap.segment_id);
    let total_segs = ordered_segs.len();

    let lww_key_vec: Vec<String> = LWW_ATTR_KEYS.iter().map(|s| (*s).to_string()).collect();
    let scope_key_vec: Vec<String> = SCOPE_KEYS.iter().map(|s| (*s).to_string()).collect();
    let raw_key_vec: Vec<String> = vec![ATTR_RAW_SPAN_ID.to_string()];

    let total_live_rows_hint: usize = ordered_segs
        .iter()
        .map(|s| s.live_row_count() as usize)
        .sum::<usize>()
        .saturating_add(memtable.len());

    let initial_part_budget = compute_part_budget(qctx);
    let initial_cap = if qctx.max_memory_bytes == 0 {
        total_live_rows_hint.min(1_048_576)
    } else {
        (initial_part_budget / CAT_ENTRY_ACCOUNT_BYTES.max(1) / 2)
            .min(total_live_rows_hint)
            .min(1_048_576)
    };

    let mut state = CatPartState::new(qctx, initial_part_budget, initial_cap);
    state.queue.push_back((0, 0));

    let mut global_mem = MemReservation::new(qctx);
    let mut agg: BTreeMap<String, BoundedCatEntry> = BTreeMap::new();
    let mut col_mask = ColMask::default();
    col_mask.add(ColMask::TRACE_ID);
    col_mask.add(ColMask::SPAN_ID);

    while let Some((prefix, mask)) = state.queue.pop_front() {
        state.clear_partition();
        state.part_budget = compute_part_budget(qctx);
        state.cur_prefix = prefix;
        state.cur_mask = mask;

        for (seg_idx, &seg) in ordered_segs.iter().enumerate() {
            qctx.check()?;
            let n = seg.zonemap.row_count as usize;
            if n == 0 || seg.live_row_count() == 0 {
                continue;
            }
            seg.verify_legacy_crc_before_prune()?;
            let has_del = seg.deleted_row_count() > 0;
            let seg_rank = seg_idx as u32;

            let seg_col_safe = !seg.is_cold_remote()
                && !LWW_ATTR_KEYS
                    .iter()
                    .chain(SCOPE_KEYS.iter())
                    .chain(&[ATTR_RAW_SPAN_ID])
                    .any(|k| seg.attr_requires_fast_path_fallback(k));

            let proj_opt = if seg_col_safe {
                let proj = seg.read_projected_columns(col_mask)?;
                if proj.trace_ids.is_some() && proj.span_ids.is_some() {
                    Some(proj)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(proj) = proj_opt {
                let tids = proj.trace_ids.as_deref().unwrap();
                let sids = proj.span_ids.as_deref().unwrap();
                let n = n.min(tids.len()).min(sids.len());

                if state.cur_mask != 0 {
                    let mut any_in_part = false;
                    for ri in 0..n {
                        if has_del && seg.is_row_deleted(ri) {
                            continue;
                        }
                        if (hash_trace_span(&tids[ri], &sids[ri]) & state.cur_mask)
                            == state.cur_prefix
                        {
                            any_in_part = true;
                            break;
                        }
                    }
                    if !any_in_part {
                        continue;
                    }
                }

                let seg_has_lww = seg_may_have_lww_attrs_fast(seg)
                    && !matches!(seg.has_any_shredded_attr_key(&LWW_ATTR_KEYS), Ok(Some(false)));
                let mut versions: Option<Vec<u64>> = None;
                let mut deleted: Option<Vec<bool>> = None;
                if seg_has_lww {
                    let lww_cols = seg.read_shredded_attributes_cached(&lww_key_vec)?;
                    if lww_cols.contains_key("_version") || lww_cols.contains_key("_peerdb_version")
                    {
                        let mut vs = vec![0u64; n];
                        if let Some(col_pver) = lww_cols.get("_peerdb_version") {
                            fill_version_col(col_pver, n, &mut vs);
                        }
                        if let Some(col_ver) = lww_cols.get("_version") {
                            fill_version_col(col_ver, n, &mut vs);
                        }
                        versions = Some(vs);
                    }
                    if lww_cols.contains_key("is_deleted")
                        || lww_cols.contains_key("_peerdb_is_deleted")
                    {
                        let mut ds = vec![false; n];
                        if let Some(col_pdel) = lww_cols.get("_peerdb_is_deleted") {
                            fill_deleted_col(col_pdel, n, &mut ds);
                        }
                        if let Some(col_del) = lww_cols.get("is_deleted") {
                            fill_deleted_col(col_del, n, &mut ds);
                        }
                        deleted = Some(ds);
                    }
                }

                let mut seg_scopes = LocalStringTable::new();
                let mut row_scope_ids: Option<Vec<u32>> = None;
                if !matches!(seg.has_any_shredded_attr_key(&SCOPE_KEYS), Ok(Some(false))) {
                    let scope_cols = seg.read_shredded_attributes_cached(&scope_key_vec)?;
                    if !scope_cols.is_empty() {
                        let mut ids = vec![0u32; n];
                        for &k in &SCOPE_KEYS {
                            if let Some(col) = scope_cols.get(k) {
                                fill_scope_col(
                                    col,
                                    k != ATTR_RLS_TENANT_SCOPE,
                                    n,
                                    seg,
                                    has_del,
                                    &mut seg_scopes,
                                    &mut ids,
                                );
                            }
                        }
                        row_scope_ids = Some(ids);
                    }
                }

                let mut seg_raws = LocalStringTable::new();
                let mut row_raw_ids: Option<Vec<u32>> = None;
                if seg_may_have_raw_id_attrs_fast(seg)
                    && !matches!(
                        seg.has_any_shredded_attr_key(&[ATTR_RAW_SPAN_ID]),
                        Ok(Some(false))
                    )
                {
                    let raw_cols = seg.read_shredded_attributes_cached(&raw_key_vec)?;
                    if let Some(col) = raw_cols.get(ATTR_RAW_SPAN_ID) {
                        let mut ids = vec![0u32; n];
                        fill_raw_sid_col(col, n, seg, has_del, &mut seg_raws, &mut ids);
                        row_raw_ids = Some(ids);
                    }
                }

                let mut scope_id_cache: Vec<u32> = vec![u32::MAX; seg_scopes.list.len() + 1];
                scope_id_cache[0] = 0;
                let mut raw_id_cache: Vec<u32> = vec![u32::MAX; seg_raws.list.len() + 1];
                raw_id_cache[0] = 0;
                let mut cache_gen = state.intern_gen;

                for ri in 0..n {
                    if (ri & 4095) == 0 {
                        qctx.check()?;
                    }
                    if has_del && seg.is_row_deleted(ri) {
                        continue;
                    }
                    let tid = tids[ri];
                    let sid = sids[ri];
                    let h = hash_trace_span(&tid, &sid);
                    if (h & state.cur_mask) != state.cur_prefix {
                        continue;
                    }
                    if cache_gen != state.intern_gen {
                        scope_id_cache.fill(u32::MAX);
                        scope_id_cache[0] = 0;
                        raw_id_cache.fill(u32::MAX);
                        raw_id_cache[0] = 0;
                        cache_gen = state.intern_gen;
                    }
                    let l_scope = row_scope_ids.as_ref().map_or(0, |v| v[ri]);
                    let l_raw = row_raw_ids.as_ref().map_or(0, |v| v[ri]);
                    let cached_s = {
                        let id = scope_id_cache[l_scope as usize];
                        (id != u32::MAX).then_some(id)
                    };
                    let cached_r = {
                        let id = raw_id_cache[l_raw as usize];
                        (id != u32::MAX).then_some(id)
                    };
                    let scope_str = seg_scopes.get(l_scope);
                    let raw_str = seg_raws.get(l_raw);
                    let ver = versions.as_ref().map_or(0, |v| v[ri]);
                    let del = deleted.as_ref().is_some_and(|v| v[ri]);
                    if let Some((ps, pr)) = state.insert(
                        tid,
                        sid,
                        h,
                        scope_str,
                        cached_s,
                        raw_str,
                        cached_r,
                        ver,
                        del,
                        seg_rank,
                        ri as u32,
                    )? {
                        if cache_gen != state.intern_gen {
                            scope_id_cache.fill(u32::MAX);
                            scope_id_cache[0] = 0;
                            raw_id_cache.fill(u32::MAX);
                            raw_id_cache[0] = 0;
                            cache_gen = state.intern_gen;
                        }
                        scope_id_cache[l_scope as usize] = ps;
                        raw_id_cache[l_raw as usize] = pr;
                    }
                }
            } else {
                seg.visit_query_rows(qctx, (None, None), None, |ri, sp| {
                    let h = hash_trace_span(&sp.trace_id, &sp.span_id);
                    if (h & state.cur_mask) != state.cur_prefix {
                        return Ok(true);
                    }
                    let key = sp.lww_key();
                    let raw_str = key.raw_span_id.as_deref().unwrap_or("");
                    let ver = span_lww_version(&sp);
                    let del = span_is_lww_deleted(&sp);
                    let _ = state.insert(
                        sp.trace_id,
                        sp.span_id,
                        h,
                        &key.tenant_scope,
                        None,
                        raw_str,
                        None,
                        ver,
                        del,
                        seg_rank,
                        ri as u32,
                    )?;
                    Ok(true)
                })?;
            }
        }

        for (mi, sp) in memtable.iter().enumerate() {
            if (mi & 4095) == 0 {
                qctx.check()?;
            }
            let h = hash_trace_span(&sp.trace_id, &sp.span_id);
            if (h & state.cur_mask) != state.cur_prefix {
                continue;
            }
            let key = sp.lww_key();
            let raw_str = key.raw_span_id.as_deref().unwrap_or("");
            let ver = span_lww_version(sp);
            let del = span_is_lww_deleted(sp);
            let _ = state.insert(
                sp.trace_id,
                sp.span_id,
                h,
                &key.tenant_scope,
                None,
                raw_str,
                None,
                ver,
                del,
                MEMTABLE_RANK,
                mi as u32,
            )?;
        }

        let was_single_pass = state.cur_mask == 0;
        let mut mem_winners: Vec<u32> = Vec::new();
        let mut seg_winners: HashMap<u32, Vec<u32>> = HashMap::new();
        for (i, (k, w)) in state.dedup.iter().enumerate() {
            if (i & 4095) == 0 {
                qctx.check()?;
            }
            if w.deleted() {
                continue;
            }
            if let Some(ref tombs) = tombstones {
                let raw_s = state.raw_interner.get_str(k.raw_sid_id);
                let lww_key = SpanLwwKey {
                    tenant_scope: state.scope_interner.get_str(k.scope_id).to_string(),
                    trace_id: k.trace_id,
                    span_id: k.span_id,
                    raw_span_id: (!raw_s.is_empty()).then(|| raw_s.to_string()),
                };
                if tombs
                    .get(&lww_key, tomb_kr.as_ref())?
                    .is_some_and(|tv| w.version <= tv)
                {
                    continue;
                }
            }
            if w.rank() == MEMTABLE_RANK {
                mem_winners.push(w.row_idx);
            } else {
                seg_winners.entry(w.rank()).or_default().push(w.row_idx);
            }
        }
        state.clear_partition();

        for &mi in &mem_winners {
            qctx.check()?;
            if let Some(sp) = memtable.get(mi as usize) {
                observe_span_attrs_bounded(&mut agg, None, sp, &mut global_mem)?;
            }
        }

        let mut seg_keys: Vec<u32> = seg_winners.keys().copied().collect();
        seg_keys.sort_unstable();
        for seg_rank in seg_keys {
            qctx.check()?;
            let mut row_ids = seg_winners.remove(&seg_rank).unwrap_or_default();
            if row_ids.is_empty() {
                continue;
            }
            let seg = ordered_segs[seg_rank as usize];
            let seg_id = seg.zonemap.segment_id;

            // Fast path: when single-pass confirms every row in a deletion-free segment won,
            // read its SA02 + tail metadata directly without decoding any rows.
            if was_single_pass
                && seg.deleted_row_count() == 0
                && row_ids.len() == seg.zonemap.row_count as usize
                && let Ok((zms, false)) = seg.read_attribute_catalog_full()
            {
                for (k, zm) in zms {
                    if is_hidden_span_attr(&k) {
                        continue;
                    }
                    let ty = match zm.col_type {
                        AttrColType::Int64 => "INT64",
                        AttrColType::Float64 => "FLOAT64",
                        AttrColType::Bool => "BOOL",
                        AttrColType::String => "STRING",
                    };
                    if let Some(e) = agg.get_mut(&k) {
                        e.ty = merge_attr_type_str(e.ty, ty);
                        if e.seg_ids.insert(seg_id) {
                            global_mem.reserve(16)?;
                        }
                        e.non_null += zm.non_null_count as u64;
                        if let Some(mn) = zm.min_num {
                            e.min_num = Some(e.min_num.map_or(mn, |c| c.min(mn)));
                        }
                        if let Some(mx) = zm.max_num {
                            e.max_num = Some(e.max_num.map_or(mx, |c| c.max(mx)));
                        }
                    } else {
                        global_mem.reserve(k.len().saturating_add(128))?;
                        let mut seg_ids = HashSet::new();
                        seg_ids.insert(seg_id);
                        agg.insert(
                            k,
                            BoundedCatEntry {
                                ty,
                                seg_ids,
                                non_null: zm.non_null_count as u64,
                                min_num: zm.min_num,
                                max_num: zm.max_num,
                            },
                        );
                    }
                }
                continue;
            }

            row_ids.sort_unstable();
            let mut cursor = 0usize;
            seg.visit_query_rows(qctx, (None, None), None, |ri, sp| {
                while cursor < row_ids.len() && (row_ids[cursor] as usize) < ri {
                    cursor += 1;
                }
                if cursor < row_ids.len() && row_ids[cursor] as usize == ri {
                    observe_span_attrs_bounded(&mut agg, Some(seg_id), &sp, &mut global_mem)?;
                    cursor += 1;
                }
                Ok(cursor < row_ids.len())
            })?;
        }
    }

    let rows: Vec<RowMap> = agg
        .into_iter()
        .map(|(k, e)| {
            BTreeMap::from([
                ("attr_key".into(), JsonValue::String(k)),
                ("value_type".into(), JsonValue::String(e.ty.into())),
                ("segment_count".into(), JsonValue::Int(e.seg_ids.len() as i64)),
                ("non_null_rows".into(), JsonValue::Int(e.non_null as i64)),
                (
                    "min_num".into(),
                    e.min_num.map(JsonValue::Float).unwrap_or(JsonValue::Null),
                ),
                (
                    "max_num".into(),
                    e.max_num.map(JsonValue::Float).unwrap_or(JsonValue::Null),
                ),
            ])
        })
        .collect();
    Ok((rows, total_segs, total_segs))
}
