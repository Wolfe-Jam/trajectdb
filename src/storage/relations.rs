//! Relational User Tables (`CREATE TABLE`, `INSERT`, `UPDATE`, `DELETE`, `ALTER TABLE`),
//! ACID Transaction Buffer (`BEGIN`, `SAVEPOINT`, `ROLLBACK`, `COMMIT`),
//! User-Defined Secondary Skipping Indexes (`BLOOM` / `MINMAX` / `HASH`),
//! and Postgres-style Table Statistics (`ANALYZE` -> `table_stats`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

static NEXT_LIVE_ROW_UID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn alloc_live_row_uid() -> u64 {
    NEXT_LIVE_ROW_UID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, PartialEq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: String, // INT, FLOAT, TEXT, BOOL, JSON
    pub primary_key: bool,
    pub not_null: bool,
}

impl ColumnDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("type".into(), JsonValue::String(self.col_type.clone()));
        m.insert("primary_key".into(), JsonValue::Bool(self.primary_key));
        m.insert("not_null".into(), JsonValue::Bool(self.not_null));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("column missing name".into()))?
                .to_string(),
            col_type: v
                .get("type")
                .and_then(|x| x.as_str())
                .unwrap_or("TEXT")
                .to_string(),
            primary_key: v
                .get("primary_key")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            not_null: v
                .get("not_null")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        })
    }
}

/// Encode a `u64` into JSON without precision loss across the full `u64` range.
#[inline]
pub(crate) fn u64_to_json(v: u64) -> JsonValue {
    if v <= i64::MAX as u64 {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(v.to_string())
    }
}

/// Hashable primary-key representation matching `JsonValue::PartialEq` exactly:
/// - `-0.0` normalizes to `+0.0` (since `0.0 == -0.0`),
/// - `Int(n)` and `Float(n as f64)` remain distinct,
/// - `+Inf` and `-Inf` remain distinct and self-equal,
/// - any value containing `NaN` returns `None` from `from_json` (never equals any value).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum PkKey {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(u64),
    FloatNaN,
    String(String),
    Array(Vec<PkKey>),
    Object(BTreeMap<String, PkKey>),
}

impl PkKey {
    pub(crate) fn from_json(val: &JsonValue) -> Option<Self> {
        match val {
            JsonValue::Null => Some(Self::Null),
            JsonValue::Bool(b) => Some(Self::Bool(*b)),
            JsonValue::Int(i) => Some(Self::Int(*i)),
            JsonValue::UInt(u) => Some(if let Ok(i) = i64::try_from(*u) {
                Self::Int(i)
            } else {
                Self::UInt(*u)
            }),
            JsonValue::Float(f) => {
                if f.is_nan() {
                    None
                } else if *f == 0.0 {
                    Some(Self::Float(0.0f64.to_bits()))
                } else {
                    Some(Self::Float(f.to_bits()))
                }
            }
            JsonValue::String(s) => Some(Self::String(s.clone())),
            JsonValue::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(Self::from_json(item)?);
                }
                Some(Self::Array(out))
            }
            JsonValue::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), Self::from_json(v)?);
                }
                Some(Self::Object(out))
            }
        }
    }

    /// Hashable primary-key representation for level-2 normalized relational PKs where
    /// `NaN` equals `NaN` (`FloatNaN`) and `-0.0` normalizes to `+0.0`.
    pub(crate) fn from_json_with_nan(val: &JsonValue) -> Self {
        match val {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Int(i) => Self::Int(*i),
            JsonValue::UInt(u) => {
                if let Ok(i) = i64::try_from(*u) {
                    Self::Int(i)
                } else {
                    Self::UInt(*u)
                }
            }
            JsonValue::Float(f) => {
                if f.is_nan() {
                    Self::FloatNaN
                } else if *f == 0.0 {
                    Self::Float(0.0f64.to_bits())
                } else {
                    Self::Float(f.to_bits())
                }
            }
            JsonValue::String(s) => Self::String(s.clone()),
            JsonValue::Array(arr) => {
                Self::Array(arr.iter().map(Self::from_json_with_nan).collect())
            }
            JsonValue::Object(map) => Self::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::from_json_with_nan(v)))
                    .collect(),
            ),
        }
    }

    pub(crate) fn from_normalized_col(col: &ColumnDef, val: &JsonValue, table_name: &str) -> Self {
        let norm = coerce_relational_value(col, val, table_name).unwrap_or_else(|_| val.clone());
        Self::from_json_with_nan(&norm)
    }
}

/// Maps a `_rowid` to one or more row indices in `UserTable::rows` without heap allocation
/// in the common unique-rowid case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowIdEntry {
    One(usize),
    Many(Vec<usize>),
}

impl RowIdEntry {
    pub fn push(&mut self, idx: usize) {
        match self {
            Self::One(existing) => {
                let a = *existing;
                *self = Self::Many(vec![a, idx]);
            }
            Self::Many(list) => list.push(idx),
        }
    }

    pub fn unique(&self) -> Option<usize> {
        match self {
            Self::One(idx) => Some(*idx),
            Self::Many(_) => None,
        }
    }

    pub fn is_ambiguous(&self) -> bool {
        matches!(self, Self::Many(_))
    }

    /// Remove `idx` from this entry. Returns `true` when no indices remain.
    pub fn remove_idx(&mut self, idx: usize) -> bool {
        match self {
            Self::One(existing) => *existing == idx,
            Self::Many(list) => {
                list.retain(|&i| i != idx);
                match list.len() {
                    0 => true,
                    1 => {
                        *self = Self::One(list[0]);
                        false
                    }
                    _ => false,
                }
            }
        }
    }
}

/// Persisted relational user table schema + rows (backed by EvalLsmStore + WAL).
#[derive(Debug, Clone)]
pub struct UserTable {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    pub rows: Vec<BTreeMap<String, JsonValue>>,
    pub next_rowid: u64,
    pub created_ns: u64,
    pub updated_ns: u64,
    /// Highest local WAL LSN already applied to this table image (persisted in local SST
    /// checkpoints so crash-recovery replay skips already-checkpointed deltas deterministically).
    pub last_wal_lsn: u64,
    /// Highest applied `(raft_index, step_ordinal)` per Raft shard group, persisted in local
    /// checkpoints and keyed snapshots so crash recovery and snapshot catch-up never apply a
    /// relational mutation twice.
    pub raft_watermarks: BTreeMap<u32, (u64, u32)>,
}

impl UserTable {
    pub fn new(name: String, columns: Vec<ColumnDef>) -> Self {
        let now = now_unix_nanos();
        Self {
            name,
            columns,
            rows: Vec::new(),
            next_rowid: 1,
            created_ns: now,
            updated_ns: now,
            last_wal_lsn: 0,
            raft_watermarks: BTreeMap::new(),
        }
    }

    /// Return `true` when `(shard_id, raft_index, step_ordinal)` was already applied to this table.
    #[inline]
    pub fn raft_step_already_applied(&self, step: (u32, u64, u32)) -> bool {
        self.raft_watermarks
            .get(&step.0)
            .is_some_and(|&(idx, ord)| (step.1, step.2) <= (idx, ord))
    }

    /// Advance this table's monotonic Raft apply watermark for `step.0`.
    #[inline]
    pub fn record_raft_step(&mut self, step: (u32, u64, u32)) {
        let entry = self.raft_watermarks.entry(step.0).or_insert((0, 0));
        if (step.1, step.2) > *entry {
            *entry = (step.1, step.2);
        }
    }

    pub fn primary_key_col(&self) -> Option<&str> {
        self.columns
            .iter()
            .find(|c| c.primary_key)
            .map(|c| c.name.as_str())
    }

    pub fn validate_and_insert(&mut self, row: BTreeMap<String, JsonValue>) -> Result<()> {
        let mut stmt_now_ns: Option<i128> = None;
        self.validate_and_insert_at(row, &mut stmt_now_ns)
    }

    pub fn validate_and_insert_at(
        &mut self,
        mut row: BTreeMap<String, JsonValue>,
        stmt_now_ns: &mut Option<i128>,
    ) -> Result<()> {
        let strict_temporal = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES,
        );
        let allow_wall_clock = crate::cluster::apply_level::forwarded_apply_level().is_none();
        let coerce_enabled = relational_type_coercion_enabled();
        for col in &self.columns {
            if coerce_enabled {
                let mut raw = take_column_value(&mut row, &col.name).unwrap_or(JsonValue::Null);
                if strict_temporal
                    && !matches!(raw, JsonValue::Null)
                    && let Some(norm) =
                        crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                            &col.name,
                            &col.col_type,
                            &raw,
                            allow_wall_clock,
                            stmt_now_ns,
                        )?
                {
                    raw = norm;
                }
                let coerced = coerce_relational_value(col, &raw, &self.name)?;
                row.insert(col.name.clone(), coerced);
            } else {
                if strict_temporal
                    && let Some(cur) = row.get(&col.name)
                    && let Some(norm) =
                        crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                            &col.name,
                            &col.col_type,
                            cur,
                            allow_wall_clock,
                            stmt_now_ns,
                        )?
                {
                    row.insert(col.name.clone(), norm);
                }
                let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                    return Err(DbError::InvalidArgument(format!(
                        "NOT NULL / PRIMARY KEY constraint violated on '{}.{}'",
                        self.name, col.name
                    )));
                }
            }
        }
        if coerce_enabled {
            for col in &self.columns {
                if col.primary_key {
                    let new_pk = row.get(&col.name).unwrap_or(&JsonValue::Null);
                    let dup = self.rows.iter().any(|existing| {
                        existing.get(&col.name).is_some_and(|ex_val| {
                            if pk_values_equal(ex_val, new_pk) {
                                return true;
                            }
                            let norm_ex = coerce_relational_value(col, ex_val, &self.name)
                                .unwrap_or_else(|_| ex_val.clone());
                            pk_values_equal(&norm_ex, new_pk)
                        })
                    });
                    if dup {
                        return Err(DbError::InvalidArgument(format!(
                            "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                            self.name,
                            col.name,
                            format_relational_val_for_err(new_pk)
                        )));
                    }
                }
            }
        } else {
            for col in &self.columns {
                let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                    return Err(DbError::InvalidArgument(format!(
                        "NOT NULL / PRIMARY KEY constraint violated on '{}.{}'",
                        self.name, col.name
                    )));
                }
                if col.primary_key {
                    let dup = self
                        .rows
                        .iter()
                        .any(|existing| existing.get(&col.name) == Some(val));
                    if dup {
                        return Err(DbError::InvalidArgument(format!(
                            "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                            self.name,
                            col.name,
                            val.to_canonical_string()
                        )));
                    }
                }
            }
            for col in &self.columns {
                row.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
        }
        if !non_finite_float_encode_enabled() {
            for v in row.values_mut() {
                v.canonicalize_non_finite_in_place();
            }
        }
        row.entry("_rowid".into())
            .or_insert_with(|| JsonValue::Int(self.next_rowid as i64));
        self.next_rowid += 1;
        self.rows.push(row);
        self.updated_ns = now_unix_nanos();
        Ok(())
    }

    pub fn validate_and_replace_rows(
        &mut self,
        mut next_rows: Vec<BTreeMap<String, JsonValue>>,
        modified_indices: &[usize],
        assigned_cols: &[&str],
    ) -> Result<()> {
        if relational_type_coercion_enabled() {
            // Only coerce columns explicitly assigned by the UPDATE so pre-existing legacy
            // values in untouched columns neither block the statement nor are silently rewritten.
            for &idx in modified_indices {
                if let Some(row) = next_rows.get_mut(idx) {
                    coerce_assigned_columns(&self.columns, assigned_cols, &self.name, row)?;
                }
            }
            let modified_set: HashSet<usize> = modified_indices.iter().copied().collect();
            if !modified_set.is_empty() {
                for col in &self.columns {
                    if col.primary_key {
                        // Seed occupied keys from ALL unmodified rows AND ALL modified rows whose
                        // own normalized primary key is unchanged. That preserves updatability for
                        // pre-existing legacy duplicates while preventing any PK-changing row in a
                        // single- or multi-row UPDATE from colliding with a kept key.
                        let mut occupied_keys: HashSet<String> =
                            HashSet::with_capacity(next_rows.len());
                        let mut pk_changed: Vec<(String, String)> = Vec::new();
                        for (idx, row) in next_rows.iter().enumerate() {
                            let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                            let norm = coerce_relational_value(col, val, &self.name)
                                .unwrap_or_else(|_| val.clone());
                            let key = canonical_pk_key(&norm);
                            if !modified_set.contains(&idx) {
                                occupied_keys.insert(key);
                                continue;
                            }
                            let pk_unchanged = self.rows.get(idx).is_some_and(|old_row| {
                                let old_val = old_row.get(&col.name).unwrap_or(&JsonValue::Null);
                                let old_norm = coerce_relational_value(col, old_val, &self.name)
                                    .unwrap_or_else(|_| old_val.clone());
                                canonical_pk_key(&old_norm) == key
                            });
                            if pk_unchanged {
                                occupied_keys.insert(key);
                            } else {
                                pk_changed.push((key, format_relational_val_for_err(&norm)));
                            }
                        }
                        let mut claimed_new_keys: HashSet<String> =
                            HashSet::with_capacity(pk_changed.len());
                        for (key, display) in pk_changed {
                            if occupied_keys.contains(&key) || !claimed_new_keys.insert(key) {
                                return Err(DbError::InvalidArgument(format!(
                                    "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {display}",
                                    self.name, col.name
                                )));
                            }
                        }
                    }
                }
            }
        }
        self.rows = next_rows;
        Ok(())
    }

    fn to_json_inner(&self, include_wal_lsn: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "columns".into(),
            JsonValue::Array(self.columns.iter().map(|c| c.to_json()).collect()),
        );
        let rows_val = JsonValue::Array(
            self.rows
                .iter()
                .map(|r| JsonValue::Object(r.clone()))
                .collect(),
        );
        if non_finite_float_encode_enabled() {
            let non_finite = json::collect_non_finite_floats(&rows_val);
            if !non_finite.is_empty() {
                m.insert("non_finite_floats".into(), JsonValue::Array(non_finite));
            }
        }
        m.insert("rows".into(), rows_val);
        m.insert("next_rowid".into(), u64_to_json(self.next_rowid));
        m.insert("created_ns".into(), u64_to_json(self.created_ns));
        m.insert("updated_ns".into(), u64_to_json(self.updated_ns));
        if include_wal_lsn && self.last_wal_lsn > 0 {
            m.insert("last_wal_lsn".into(), u64_to_json(self.last_wal_lsn));
        }
        if !self.raft_watermarks.is_empty() {
            let mut wm = BTreeMap::new();
            for (&shard_id, &(raft_idx, step_ord)) in &self.raft_watermarks {
                wm.insert(
                    shard_id.to_string(),
                    JsonValue::Array(vec![u64_to_json(raft_idx), u64_to_json(step_ord as u64)]),
                );
            }
            m.insert("raft_watermarks".into(), JsonValue::Object(wm));
        }
        JsonValue::Object(m)
    }

    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(true)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("user table missing name".into()))?
            .to_string();
        let mut columns = Vec::new();
        if let Some(arr) = v.get("columns").and_then(|x| x.as_array()) {
            for c in arr {
                columns.push(ColumnDef::from_json(c)?);
            }
        }
        let mut rows_val = v
            .get("rows")
            .cloned()
            .unwrap_or_else(|| JsonValue::Array(Vec::new()));
        if let Some(nf) = v.get("non_finite_floats").and_then(|x| x.as_array()) {
            json::restore_non_finite_floats(&mut rows_val, nf);
        }
        let mut rows = Vec::new();
        if let JsonValue::Array(arr) = rows_val {
            for r in arr {
                if let JsonValue::Object(map) = r {
                    rows.push(map);
                }
            }
        }
        let mut raft_watermarks = BTreeMap::new();
        if let Some(wm_obj) = v.get("raft_watermarks").and_then(|x| x.as_object()) {
            for (k, val) in wm_obj {
                if let Ok(shard_id) = k.parse::<u32>()
                    && let Some(pair) = val.as_array()
                    && pair.len() == 2
                    && let (Some(ridx), Some(step)) = (pair[0].as_u64(), pair[1].as_u64())
                {
                    raft_watermarks.insert(shard_id, (ridx, step as u32));
                }
            }
        }
        Ok(Self {
            name,
            columns,
            rows,
            next_rowid: v.get("next_rowid").and_then(|x| x.as_u64()).unwrap_or(1),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
            updated_ns: v
                .get("updated_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
            last_wal_lsn: v
                .get("last_wal_lsn")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            raft_watermarks,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json_inner(true).to_canonical_string().into_bytes()
    }

    /// Encode whole-table snapshot without node-local `last_wal_lsn` (for Multi-Raft snapshot
    /// streaming so a leader's local LSN never leaks into a follower's LSN space).
    pub fn encode_bin_for_snapshot(&self) -> Vec<u8> {
        let bytes = self.to_json_inner(false).to_canonical_string().into_bytes();
        #[cfg(test)]
        add_user_table_snapshot_encode_bytes(bytes.len());
        bytes
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// O(1) relational-table WAL delta operation stored under `WalRecordType::UserTableDelta`.
#[derive(Debug, Clone, PartialEq)]
pub enum UserTableDeltaOp {
    CreateTable {
        table: String,
        columns: Vec<ColumnDef>,
        created_ns: u64,
    },
    AlterAddColumn {
        table: String,
        column: ColumnDef,
    },
    DropTable {
        table: String,
    },
    TruncateTable {
        table: String,
    },
    InsertRows {
        table: String,
        rows: Vec<BTreeMap<String, JsonValue>>,
        next_rowid: u64,
    },
    UpdateRows {
        table: String,
        rows: Vec<(i64, BTreeMap<String, JsonValue>)>,
        /// Optional exact row indices (parallel to `rows`) used when a target `_rowid` is
        /// duplicated or non-integer so updates always address the exact row.
        positions: Option<Vec<usize>>,
    },
    DeleteRows {
        table: String,
        rowids: Vec<i64>,
        /// Optional exact row indices used when a target `_rowid` is duplicated or non-integer.
        positions: Option<Vec<usize>>,
    },
    CommitTx,
    RollbackTx,
}

impl UserTableDeltaOp {
    pub fn table_name(&self) -> Option<&str> {
        match self {
            Self::CreateTable { table, .. }
            | Self::AlterAddColumn { table, .. }
            | Self::DropTable { table }
            | Self::TruncateTable { table }
            | Self::InsertRows { table, .. }
            | Self::UpdateRows { table, .. }
            | Self::DeleteRows { table, .. } => Some(table.as_str()),
            Self::CommitTx | Self::RollbackTx => None,
        }
    }
}

/// Transactional WAL payload for `WalRecordType::UserTableDelta`.
///
/// - `tx_id == 0`: autocommit atomic operation (applied immediately on replay).
/// - `tx_id > 0`: transactional operation buffered until a matching `CommitTx` for `tx_id`
///   is replayed; uncommitted or rolled-back transactions (including torn tails) are discarded.
#[derive(Debug, Clone, PartialEq)]
pub struct UserTableWalRecord {
    pub tx_id: u64,
    pub updated_ns: u64,
    pub op: UserTableDeltaOp,
    /// Optional upstream leader WAL LSN persisted on a WAL-shipping follower so crash recovery
    /// before the replicated cursor advances skips already-applied deltas idempotently.
    pub origin_lsn: Option<u64>,
    /// Optional Multi-Raft apply cursor `(shard_id, raft_index, step_ordinal)` persisted with the
    /// delta so crash recovery restores the table's Raft replay watermark before Raft log replay.
    pub raft_step: Option<(u32, u64, u32)>,
}

impl UserTableWalRecord {
    pub fn new(tx_id: u64, updated_ns: u64, op: UserTableDeltaOp) -> Self {
        Self {
            tx_id,
            updated_ns,
            op,
            origin_lsn: None,
            raft_step: None,
        }
    }

    pub fn with_origin_lsn(mut self, origin_lsn: u64) -> Self {
        self.origin_lsn = Some(origin_lsn);
        self
    }

    pub fn with_raft_step(mut self, raft_step: Option<(u32, u64, u32)>) -> Self {
        self.raft_step = raft_step;
        self
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("tx_id".into(), u64_to_json(self.tx_id));
        m.insert("updated_ns".into(), u64_to_json(self.updated_ns));
        if let Some(origin_lsn) = self.origin_lsn {
            m.insert("origin_lsn".into(), u64_to_json(origin_lsn));
        }
        if let Some((shard_id, raft_idx, step_ord)) = self.raft_step {
            m.insert(
                "raft_step".into(),
                JsonValue::Array(vec![
                    u64_to_json(shard_id as u64),
                    u64_to_json(raft_idx),
                    u64_to_json(step_ord as u64),
                ]),
            );
        }
        match &self.op {
            UserTableDeltaOp::CreateTable {
                table,
                columns,
                created_ns,
            } => {
                m.insert("op".into(), JsonValue::String("create".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert(
                    "columns".into(),
                    JsonValue::Array(columns.iter().map(|c| c.to_json()).collect()),
                );
                m.insert("created_ns".into(), u64_to_json(*created_ns));
            }
            UserTableDeltaOp::AlterAddColumn { table, column } => {
                m.insert("op".into(), JsonValue::String("alter_add_col".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert("column".into(), column.to_json());
            }
            UserTableDeltaOp::DropTable { table } => {
                m.insert("op".into(), JsonValue::String("drop".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
            }
            UserTableDeltaOp::TruncateTable { table } => {
                m.insert("op".into(), JsonValue::String("truncate".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
            }
            UserTableDeltaOp::InsertRows {
                table,
                rows,
                next_rowid,
            } => {
                m.insert("op".into(), JsonValue::String("insert".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                let rows_val = JsonValue::Array(
                    rows.iter()
                        .map(|r| JsonValue::Object(r.clone()))
                        .collect(),
                );
                if non_finite_float_encode_enabled() {
                    let non_finite = json::collect_non_finite_floats(&rows_val);
                    if !non_finite.is_empty() {
                        m.insert("non_finite_floats".into(), JsonValue::Array(non_finite));
                    }
                }
                m.insert("rows".into(), rows_val);
                m.insert("next_rowid".into(), u64_to_json(*next_rowid));
            }
            UserTableDeltaOp::UpdateRows {
                table,
                rows,
                positions,
            } => {
                m.insert("op".into(), JsonValue::String("update".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                let rows_val = JsonValue::Array(
                    rows.iter()
                        .map(|(rid, r)| {
                            JsonValue::Array(vec![
                                JsonValue::Int(*rid),
                                JsonValue::Object(r.clone()),
                            ])
                        })
                        .collect(),
                );
                if non_finite_float_encode_enabled() {
                    let non_finite = json::collect_non_finite_floats(&rows_val);
                    if !non_finite.is_empty() {
                        m.insert("non_finite_floats".into(), JsonValue::Array(non_finite));
                    }
                }
                m.insert("rows".into(), rows_val);
                if let Some(pos_list) = positions {
                    m.insert(
                        "positions".into(),
                        JsonValue::Array(pos_list.iter().map(|&p| u64_to_json(p as u64)).collect()),
                    );
                }
            }
            UserTableDeltaOp::DeleteRows {
                table,
                rowids,
                positions,
            } => {
                m.insert("op".into(), JsonValue::String("delete".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert(
                    "rowids".into(),
                    JsonValue::Array(rowids.iter().map(|r| JsonValue::Int(*r)).collect()),
                );
                if let Some(pos_list) = positions {
                    m.insert(
                        "positions".into(),
                        JsonValue::Array(pos_list.iter().map(|&p| u64_to_json(p as u64)).collect()),
                    );
                }
            }
            UserTableDeltaOp::CommitTx => {
                m.insert("op".into(), JsonValue::String("commit".into()));
            }
            UserTableDeltaOp::RollbackTx => {
                m.insert("op".into(), JsonValue::String("rollback".into()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let tx_id = v
            .get("tx_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("user table delta missing tx_id".into()))?;
        let updated_ns = v
            .get("updated_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);
        let op_str = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("user table delta missing op".into()))?;
        let req_table = || -> Result<String> {
            v.get("table")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase())
                .ok_or_else(|| DbError::Corruption("user table delta missing table".into()))
        };
        let op = match op_str {
            "create" => {
                let table = req_table()?;
                let mut columns = Vec::new();
                if let Some(arr) = v.get("columns").and_then(|x| x.as_array()) {
                    for c in arr {
                        columns.push(ColumnDef::from_json(c)?);
                    }
                }
                let created_ns = v
                    .get("created_ns")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(updated_ns);
                UserTableDeltaOp::CreateTable {
                    table,
                    columns,
                    created_ns,
                }
            }
            "alter_add_col" => {
                let table = req_table()?;
                let col_val = v.get("column").ok_or_else(|| {
                    DbError::Corruption("user table alter_add_col delta missing column".into())
                })?;
                UserTableDeltaOp::AlterAddColumn {
                    table,
                    column: ColumnDef::from_json(col_val)?,
                }
            }
            "drop" => UserTableDeltaOp::DropTable {
                table: req_table()?,
            },
            "truncate" => UserTableDeltaOp::TruncateTable {
                table: req_table()?,
            },
            "insert" => {
                let table = req_table()?;
                let mut rows_val = v
                    .get("rows")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Array(Vec::new()));
                if let Some(nf) = v.get("non_finite_floats").and_then(|x| x.as_array()) {
                    json::restore_non_finite_floats(&mut rows_val, nf);
                }
                let mut rows = Vec::new();
                if let JsonValue::Array(arr) = rows_val {
                    for r in arr {
                        if let JsonValue::Object(map) = r {
                            rows.push(map);
                        } else {
                            return Err(DbError::Corruption(
                                "user table insert delta row is not an object".into(),
                            ));
                        }
                    }
                }
                let next_rowid = v.get("next_rowid").and_then(|x| x.as_u64()).unwrap_or(1);
                UserTableDeltaOp::InsertRows {
                    table,
                    rows,
                    next_rowid,
                }
            }
            "update" => {
                let table = req_table()?;
                let mut rows_val = v
                    .get("rows")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Array(Vec::new()));
                if let Some(nf) = v.get("non_finite_floats").and_then(|x| x.as_array()) {
                    json::restore_non_finite_floats(&mut rows_val, nf);
                }
                let mut rows = Vec::new();
                if let JsonValue::Array(arr) = rows_val {
                    for item in arr {
                        let pair = item.as_array().ok_or_else(|| {
                            DbError::Corruption(
                                "user table update delta entry must be [rowid, row]".into(),
                            )
                        })?;
                        if pair.len() != 2 {
                            return Err(DbError::Corruption(
                                "user table update delta entry must have 2 elements".into(),
                            ));
                        }
                        let rid = pair[0].as_i64().ok_or_else(|| {
                            DbError::Corruption("user table update delta missing rowid".into())
                        })?;
                        let map = pair[1].as_object().ok_or_else(|| {
                            DbError::Corruption("user table update delta row is not an object".into())
                        })?;
                        rows.push((rid, map.clone()));
                    }
                }
                let positions = match v.get("positions") {
                    Some(arr_val) => {
                        let arr = arr_val.as_array().ok_or_else(|| {
                            DbError::Corruption(
                                "user table update delta positions must be an array".into(),
                            )
                        })?;
                        let mut out = Vec::with_capacity(arr.len());
                        for p in arr {
                            let idx = p.as_u64().ok_or_else(|| {
                                DbError::Corruption(
                                    "user table update delta position must be unsigned integer"
                                        .into(),
                                )
                            })?;
                            out.push(idx as usize);
                        }
                        Some(out)
                    }
                    None => None,
                };
                UserTableDeltaOp::UpdateRows {
                    table,
                    rows,
                    positions,
                }
            }
            "delete" => {
                let table = req_table()?;
                let mut rowids = Vec::new();
                if let Some(arr) = v.get("rowids").and_then(|x| x.as_array()) {
                    for r in arr {
                        let rid = r.as_i64().ok_or_else(|| {
                            DbError::Corruption("user table delete delta rowid must be integer".into())
                        })?;
                        rowids.push(rid);
                    }
                }
                let positions = match v.get("positions") {
                    Some(arr_val) => {
                        let arr = arr_val.as_array().ok_or_else(|| {
                            DbError::Corruption(
                                "user table delete delta positions must be an array".into(),
                            )
                        })?;
                        let mut out = Vec::with_capacity(arr.len());
                        for p in arr {
                            let idx = p.as_u64().ok_or_else(|| {
                                DbError::Corruption(
                                    "user table delete delta position must be unsigned integer"
                                        .into(),
                                )
                            })?;
                            out.push(idx as usize);
                        }
                        Some(out)
                    }
                    None => None,
                };
                UserTableDeltaOp::DeleteRows {
                    table,
                    rowids,
                    positions,
                }
            }
            "commit" => UserTableDeltaOp::CommitTx,
            "rollback" => UserTableDeltaOp::RollbackTx,
            other => {
                return Err(DbError::Corruption(format!(
                    "unknown user table delta op '{other}'"
                )));
            }
        };
        let origin_lsn = v.get("origin_lsn").and_then(|x| x.as_u64());
        let raft_step = v.get("raft_step").and_then(|x| x.as_array()).and_then(|a| {
            if a.len() == 3 {
                Some((
                    a[0].as_u64()? as u32,
                    a[1].as_u64()?,
                    a[2].as_u64()? as u32,
                ))
            } else {
                None
            }
        });
        Ok(Self {
            tx_id,
            updated_ns,
            op,
            origin_lsn,
            raft_step,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

pub(crate) fn relational_type_coercion_enabled() -> bool {
    !crate::cluster::apply_level::legacy_relational_type_coercion_active()
}

fn non_finite_float_encode_enabled() -> bool {
    crate::cluster::apply_level::apply_semantics_at_least(
        crate::cluster::apply_level::LEVEL_RELATIONAL_TYPE_COERCION,
    )
}

/// Coerce only columns explicitly assigned by a relational `UPDATE` so pre-existing legacy values
/// in untouched columns neither block the statement nor are silently rewritten.
pub(crate) fn coerce_assigned_columns(
    columns: &[ColumnDef],
    assigned_cols: &[&str],
    table_name: &str,
    row: &mut BTreeMap<String, JsonValue>,
) -> Result<()> {
    for col in columns {
        let is_assigned = assigned_cols
            .iter()
            .any(|assigned| assigned.eq_ignore_ascii_case(&col.name));
        if !is_assigned {
            continue;
        }
        let raw = take_column_value(row, &col.name).unwrap_or(JsonValue::Null);
        let coerced = coerce_relational_value(col, &raw, table_name)?;
        row.insert(col.name.clone(), coerced);
    }
    Ok(())
}

pub(crate) type RelRow = BTreeMap<String, JsonValue>;

/// Validate normalized primary-key constraints for a relational `UPDATE` in O(affected_rows) time.
/// Preserves updatability for pre-existing legacy duplicates whose normalized PK is unchanged,
/// permits PK swaps across rows in the same statement, and rejects any collision with a kept key
/// or between two updated rows.
pub(crate) fn validate_update_pk_constraints<F>(
    columns: &[ColumnDef],
    table_name: &str,
    pairs: &[(&RelRow, &RelRow)],
    existing_norm_pk_count: F,
) -> Result<()>
where
    F: Fn(&str, &PkKey) -> usize,
{
    if pairs.is_empty() {
        return Ok(());
    }
    for col in columns {
        if !col.primary_key {
            continue;
        }
        let mut vacated_counts: HashMap<PkKey, usize> = HashMap::new();
        let mut pk_changed: Vec<(PkKey, String)> = Vec::new();
        for &(old_row, new_row) in pairs {
            let old_val = old_row.get(&col.name).unwrap_or(&JsonValue::Null);
            let old_key = PkKey::from_normalized_col(col, old_val, table_name);
            let new_val = new_row.get(&col.name).unwrap_or(&JsonValue::Null);
            let new_norm =
                coerce_relational_value(col, new_val, table_name).unwrap_or_else(|_| new_val.clone());
            let new_key = PkKey::from_json_with_nan(&new_norm);
            if old_key != new_key {
                *vacated_counts.entry(old_key).or_insert(0) += 1;
                pk_changed.push((new_key, format_relational_val_for_err(&new_norm)));
            }
        }
        let mut claimed_new_keys: HashSet<PkKey> = HashSet::with_capacity(pk_changed.len());
        for (new_key, display) in pk_changed {
            let existing = existing_norm_pk_count(&col.name, &new_key);
            let vacated = vacated_counts.get(&new_key).copied().unwrap_or(0);
            let remaining = existing.saturating_sub(vacated);
            if remaining > 0 || !claimed_new_keys.insert(new_key) {
                return Err(DbError::InvalidArgument(format!(
                    "UNIQUE / PRIMARY KEY constraint violated on '{table_name}.{}' = {display}",
                    col.name
                )));
            }
        }
    }
    Ok(())
}

fn canonical_pk_key(v: &JsonValue) -> String {
    match v {
        JsonValue::Float(f) => {
            if f.is_nan() {
                "float:NaN".into()
            } else if *f == f64::INFINITY {
                "float:+Infinity".into()
            } else if *f == f64::NEG_INFINITY {
                "float:-Infinity".into()
            } else if *f == 0.0 {
                "float:0.0".into()
            } else {
                format!("float:{f}")
            }
        }
        other => other.to_canonical_string(),
    }
}

fn pk_values_equal(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Float(fa), JsonValue::Float(fb)) => {
            (fa.is_nan() && fb.is_nan()) || fa == fb
        }
        _ => a == b,
    }
}

pub(crate) fn format_relational_val_for_err(v: &JsonValue) -> String {
    match v {
        JsonValue::Float(f) if f.is_nan() => "NaN".into(),
        JsonValue::Float(f) if *f == f64::INFINITY => "Infinity".into(),
        JsonValue::Float(f) if *f == f64::NEG_INFINITY => "-Infinity".into(),
        other => other.to_canonical_string(),
    }
}

fn take_column_value(row: &mut BTreeMap<String, JsonValue>, col_name: &str) -> Option<JsonValue> {
    if let Some(v) = row.remove(col_name) {
        return Some(v);
    }
    let matched_key = row
        .keys()
        .find(|k| k.eq_ignore_ascii_case(col_name))
        .cloned()?;
    row.remove(&matched_key)
}

fn strip_relational_type_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let plen = prefix.len();
    if s.len() > plen + 1
        && s.is_char_boundary(plen)
        && s[..plen].eq_ignore_ascii_case(prefix)
        && s.as_bytes()[plen] == b'('
        && s.ends_with(')')
    {
        Some(&s[plen + 1..s.len() - 1])
    } else {
        None
    }
}

/// Coerce and validate a relational table cell value against its declared column type.
pub fn coerce_relational_value(
    col: &ColumnDef,
    val: &JsonValue,
    table_name: &str,
) -> Result<JsonValue> {
    if matches!(val, JsonValue::Null) {
        if col.not_null || col.primary_key {
            return Err(DbError::InvalidArgument(format!(
                "NOT NULL / PRIMARY KEY constraint violated on '{table_name}.{}'",
                col.name
            )));
        }
        return Ok(JsonValue::Null);
    }

    let mut ty = col.col_type.trim();
    loop {
        if let Some(inner) = strip_relational_type_wrapper(ty, "NULLABLE") {
            ty = inner.trim();
        } else if let Some(inner) = strip_relational_type_wrapper(ty, "LOWCARDINALITY") {
            ty = inner.trim();
        } else {
            break;
        }
    }
    let up = ty.to_ascii_uppercase();
    if up.ends_with("[]") {
        return Ok(val.clone());
    }
    let base = up.split('(').next().unwrap_or(&up).trim();
    match base {
        "TINYINT" => coerce_int_range(val, i8::MIN as i64, i8::MAX as i64, table_name, col),
        "SMALLINT" | "INT2" | "INT16" => {
            coerce_int_range(val, i16::MIN as i64, i16::MAX as i64, table_name, col)
        }
        "INT" | "INTEGER" | "INT4" | "INT32" => {
            coerce_int_range(val, i32::MIN as i64, i32::MAX as i64, table_name, col)
        }
        "BIGINT" | "INT8" | "INT64" => coerce_int_range(val, i64::MIN, i64::MAX, table_name, col),
        "UINT8" => coerce_int_range(val, 0, u8::MAX as i64, table_name, col),
        "UINT16" => coerce_int_range(val, 0, u16::MAX as i64, table_name, col),
        "UINT32" => coerce_int_range(val, 0, u32::MAX as i64, table_name, col),
        "UINT64" => coerce_int_range(val, 0, i64::MAX, table_name, col),
        "FLOAT" | "DOUBLE" | "DOUBLE PRECISION" | "REAL" | "FLOAT4" | "FLOAT8" | "FLOAT32"
        | "FLOAT64" => coerce_float_value(val, table_name, col),
        "NUMERIC" | "DECIMAL" => coerce_numeric_value(val, table_name, col),
        "BOOL" | "BOOLEAN" => coerce_bool_value(val, table_name, col),
        "TEXT" | "STRING" | "VARCHAR" | "CHAR" | "CHARACTER" | "CHARACTER VARYING" | "BPCHAR"
        | "FIXEDSTRING" => Ok(match val {
            JsonValue::String(s) => JsonValue::String(s.clone()),
            JsonValue::Int(i) => JsonValue::String(i.to_string()),
            JsonValue::Float(f) => JsonValue::String(format!("{f}")),
            JsonValue::Bool(b) => JsonValue::String(b.to_string()),
            other => JsonValue::String(other.to_canonical_string()),
        }),
        _ => Ok(val.clone()),
    }
}

fn coerce_int_range(
    val: &JsonValue,
    min: i64,
    max: i64,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    match val {
        JsonValue::Int(i) => {
            if *i < min || *i > max {
                return Err(DbError::InvalidArgument(format!(
                    "value {i} out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            Ok(JsonValue::Int(*i))
        }
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}'",
                    col.col_type, col.name
                )));
            }
            // Match PostgreSQL numeric-to-integer rounding (half away from zero).
            let rounded = f.round();
            if !rounded.is_finite()
                || rounded < (min as f64)
                || rounded >= 9_223_372_036_854_775_808.0
            {
                return Err(DbError::InvalidArgument(format!(
                    "value {f} out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            let i = rounded as i64;
            if i < min || i > max {
                return Err(DbError::InvalidArgument(format!(
                    "value {f} out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            Ok(JsonValue::Int(i))
        }
        JsonValue::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                    col.col_type, col.name
                )));
            }
            let parsed = t.parse::<i128>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                    col.col_type, col.name
                ))
            })?;
            if parsed < i128::from(min) || parsed > i128::from(max) {
                return Err(DbError::InvalidArgument(format!(
                    "value '{s}' out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            Ok(JsonValue::Int(parsed as i64))
        }
        other => Err(DbError::InvalidArgument(format!(
            "invalid input syntax for type {} on column '{table_name}.{}': {}",
            col.col_type,
            col.name,
            other.to_canonical_string()
        ))),
    }
}

fn coerce_numeric_value(
    val: &JsonValue,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    match val {
        JsonValue::Int(i) => Ok(JsonValue::Int(*i)),
        JsonValue::Float(f) => {
            if f.is_nan() {
                Ok(JsonValue::String("NaN".into()))
            } else if *f == f64::INFINITY {
                Ok(JsonValue::String("Infinity".into()))
            } else if *f == f64::NEG_INFINITY {
                Ok(JsonValue::String("-Infinity".into()))
            } else {
                Ok(JsonValue::Float(if *f == 0.0 { 0.0 } else { *f }))
            }
        }
        JsonValue::String(s) => {
            let t = s.trim();
            let lower = t.to_ascii_lowercase();
            if lower == "nan" {
                return Ok(JsonValue::String("NaN".into()));
            }
            if matches!(lower.as_str(), "inf" | "+inf" | "infinity" | "+infinity") {
                return Ok(JsonValue::String("Infinity".into()));
            }
            if matches!(lower.as_str(), "-inf" | "-infinity") {
                return Ok(JsonValue::String("-Infinity".into()));
            }
            let body = t.strip_prefix(['+', '-']).unwrap_or(t);
            let (mantissa, exp_ok) = match body.split_once(['e', 'E']) {
                Some((m, e)) => {
                    let e_body = e.strip_prefix(['+', '-']).unwrap_or(e);
                    (m, !e_body.is_empty() && e_body.bytes().all(|b| b.is_ascii_digit()))
                }
                None => (body, true),
            };
            let mant_ok = match mantissa.split_once('.') {
                Some((int_p, frac_p)) => {
                    (!int_p.is_empty() || !frac_p.is_empty())
                        && int_p.bytes().all(|b| b.is_ascii_digit())
                        && frac_p.bytes().all(|b| b.is_ascii_digit())
                }
                None => !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit()),
            };
            if exp_ok && mant_ok {
                Ok(JsonValue::String(t.to_string()))
            } else {
                Err(DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                    col.col_type, col.name
                )))
            }
        }
        other => Err(DbError::InvalidArgument(format!(
            "invalid input syntax for type {} on column '{table_name}.{}': {}",
            col.col_type,
            col.name,
            format_relational_val_for_err(other)
        ))),
    }
}

fn coerce_float_value(
    val: &JsonValue,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    let f = match val {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        JsonValue::String(s) => {
            let t = s.trim();
            match t.to_ascii_lowercase().as_str() {
                "nan" => f64::NAN,
                "inf" | "+inf" | "infinity" | "+infinity" => f64::INFINITY,
                "-inf" | "-infinity" => f64::NEG_INFINITY,
                _ => match t.parse::<f64>() {
                    Ok(f) => f,
                    Err(_) => {
                        return Err(DbError::InvalidArgument(format!(
                            "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                            col.col_type, col.name
                        )));
                    }
                },
            }
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "invalid input syntax for type {} on column '{table_name}.{}': {}",
                col.col_type,
                col.name,
                format_relational_val_for_err(other)
            )));
        }
    };
    if f.is_nan() {
        return Ok(JsonValue::Float(f64::NAN));
    }
    if f == f64::INFINITY {
        return Ok(JsonValue::Float(f64::INFINITY));
    }
    if f == f64::NEG_INFINITY {
        return Ok(JsonValue::Float(f64::NEG_INFINITY));
    }
    Ok(JsonValue::Float(if f == 0.0 { 0.0 } else { f }))
}

fn coerce_bool_value(
    val: &JsonValue,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    match val {
        JsonValue::Bool(b) => Ok(JsonValue::Bool(*b)),
        JsonValue::Int(0) => Ok(JsonValue::Bool(false)),
        JsonValue::Int(1) => Ok(JsonValue::Bool(true)),
        JsonValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" | "y" | "on" => Ok(JsonValue::Bool(true)),
            "false" | "f" | "0" | "no" | "n" | "off" => Ok(JsonValue::Bool(false)),
            _ => Err(DbError::InvalidArgument(format!(
                "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                col.col_type, col.name
            ))),
        },
        other => Err(DbError::InvalidArgument(format!(
            "invalid input syntax for type {} on column '{table_name}.{}': {}",
            col.col_type,
            col.name,
            other.to_canonical_string()
        ))),
    }
}

/// Returns `true` when `payload` encodes an open (non-terminal) transactional `UserTableDelta`
/// record (`tx_id > 0` and not `CommitTx` / `RollbackTx`), used by WAL shipping to avoid splitting
/// a committed transaction across page boundaries.
pub fn is_open_user_tx_delta(payload: &[u8]) -> bool {
    match UserTableWalRecord::decode_bin(payload) {
        Ok(rec) => {
            rec.tx_id > 0
                && !matches!(
                    rec.op,
                    UserTableDeltaOp::CommitTx | UserTableDeltaOp::RollbackTx
                )
        }
        Err(_) => false,
    }
}

/// Indexed live in-memory relational table supporting O(1) inserts, O(1) per-column PK checks,
/// and O(1) rowid-addressed updates while preserving exact insertion row order and duplicate
/// `_rowid` values.
#[derive(Debug, Clone)]
pub struct LiveUserTable {
    pub table: UserTable,
    /// `_rowid -> index(es) in table.rows` (preserves duplicates verbatim)
    pub rowid_index: HashMap<i64, RowIdEntry>,
    /// Stable per-row in-memory identity parallel 1:1 to `table.rows`.
    pub row_uids: Vec<u64>,
    /// `row_uid -> current index in table.rows`
    uid_index: HashMap<u64, usize>,
    /// `pk_col_name -> (raw PkKey -> count of live rows with that value)` (level-1 semantics)
    pub(crate) pk_counts: HashMap<String, HashMap<PkKey, usize>>,
    /// `pk_col_name -> (normalized PkKey -> count of live rows with that value)` (level-2 semantics)
    pub(crate) norm_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
}

impl LiveUserTable {
    pub fn from_user_table(mut table: UserTable) -> Self {
        let mut rowid_index: HashMap<i64, RowIdEntry> = HashMap::with_capacity(table.rows.len());
        let mut row_uids: Vec<u64> = Vec::with_capacity(table.rows.len());
        let mut uid_index: HashMap<u64, usize> = HashMap::with_capacity(table.rows.len());
        let pk_col_defs: Vec<ColumnDef> = table
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .cloned()
            .collect();
        let mut pk_counts: HashMap<String, HashMap<PkKey, usize>> = HashMap::new();
        let mut norm_pk_counts: HashMap<String, HashMap<PkKey, usize>> = HashMap::new();
        let mut next_rowid = table.next_rowid.max(1);
        for (idx, row) in table.rows.iter_mut().enumerate() {
            let rid_opt = match row.get("_rowid").and_then(|v| v.as_i64()) {
                Some(r) => Some(r),
                None => {
                    if row.contains_key("_rowid") {
                        // Preserve explicit non-integer `_rowid` verbatim.
                        None
                    } else {
                        let r = next_rowid as i64;
                        next_rowid = next_rowid.saturating_add(1);
                        row.insert("_rowid".into(), JsonValue::Int(r));
                        Some(r)
                    }
                }
            };
            if let Some(rid) = rid_opt {
                rowid_index
                    .entry(rid)
                    .and_modify(|e| e.push(idx))
                    .or_insert(RowIdEntry::One(idx));
            }
            let uid = alloc_live_row_uid();
            row_uids.push(uid);
            uid_index.insert(uid, idx);
            for pk in &pk_col_defs {
                let val = row.get(&pk.name).unwrap_or(&JsonValue::Null);
                if let Some(key) = PkKey::from_json(val) {
                    *pk_counts
                        .entry(pk.name.clone())
                        .or_default()
                        .entry(key)
                        .or_insert(0) += 1;
                }
                let norm_key = PkKey::from_normalized_col(pk, val, &table.name);
                *norm_pk_counts
                    .entry(pk.name.clone())
                    .or_default()
                    .entry(norm_key)
                    .or_insert(0) += 1;
            }
        }
        table.next_rowid = next_rowid;
        Self {
            table,
            rowid_index,
            row_uids,
            uid_index,
            pk_counts,
            norm_pk_counts,
        }
    }

    #[inline]
    pub fn uid_pos(&self, uid: u64) -> Option<usize> {
        self.uid_index.get(&uid).copied()
    }

    #[inline]
    pub fn row_uid_at(&self, idx: usize) -> Option<u64> {
        self.row_uids.get(idx).copied()
    }

    #[inline]
    pub fn pk_col_defs(&self) -> Vec<ColumnDef> {
        self.table
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .cloned()
            .collect()
    }

    #[inline]
    pub(crate) fn pk_count(&self, pk_col: &str, pk_key: &PkKey) -> usize {
        self.pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub(crate) fn norm_pk_count(&self, pk_col: &str, pk_key: &PkKey) -> usize {
        self.norm_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn rowid_unique(&self, rid: i64) -> Option<usize> {
        self.rowid_index.get(&rid).and_then(RowIdEntry::unique)
    }

    #[inline]
    pub fn rowid_is_ambiguous(&self, rid: i64) -> bool {
        self.rowid_index
            .get(&rid)
            .is_some_and(RowIdEntry::is_ambiguous)
    }

    fn rowid_insert(&mut self, rid: i64, idx: usize) {
        self.rowid_index
            .entry(rid)
            .and_modify(|e| e.push(idx))
            .or_insert(RowIdEntry::One(idx));
    }

    fn rowid_remove(&mut self, rid: i64, idx: usize) {
        let remove_entry = match self.rowid_index.get_mut(&rid) {
            Some(e) => e.remove_idx(idx),
            None => false,
        };
        if remove_entry {
            self.rowid_index.remove(&rid);
        }
    }

    fn rebuild_rowid_index(&mut self) {
        let mut new_idx: HashMap<i64, RowIdEntry> = HashMap::with_capacity(self.table.rows.len());
        let mut new_uid_idx: HashMap<u64, usize> = HashMap::with_capacity(self.row_uids.len());
        for (pos, row) in self.table.rows.iter().enumerate() {
            if let Some(rid) = row.get("_rowid").and_then(|v| v.as_i64()) {
                new_idx
                    .entry(rid)
                    .and_modify(|e| e.push(pos))
                    .or_insert(RowIdEntry::One(pos));
            }
            if let Some(&uid) = self.row_uids.get(pos) {
                new_uid_idx.insert(uid, pos);
            }
        }
        self.rowid_index = new_idx;
        self.uid_index = new_uid_idx;
    }

    fn dec_pk_all(&mut self, pk_cols: &[ColumnDef], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(&pk_col.name).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val)
                && let Some(col_map) = self.pk_counts.get_mut(&pk_col.name)
                && let Some(cnt) = col_map.get_mut(&key)
            {
                if *cnt <= 1 {
                    col_map.remove(&key);
                } else {
                    *cnt -= 1;
                }
            }
            let norm_key = PkKey::from_normalized_col(pk_col, val, &self.table.name);
            if let Some(col_map) = self.norm_pk_counts.get_mut(&pk_col.name)
                && let Some(cnt) = col_map.get_mut(&norm_key)
            {
                if *cnt <= 1 {
                    col_map.remove(&norm_key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn inc_pk_all(&mut self, pk_cols: &[ColumnDef], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(&pk_col.name).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val) {
                *self
                    .pk_counts
                    .entry(pk_col.name.clone())
                    .or_default()
                    .entry(key)
                    .or_insert(0) += 1;
            }
            let norm_key = PkKey::from_normalized_col(pk_col, val, &self.table.name);
            *self
                .norm_pk_counts
                .entry(pk_col.name.clone())
                .or_default()
                .entry(norm_key)
                .or_insert(0) += 1;
        }
    }

    /// Validate a batch of rows against NOT NULL / PRIMARY KEY constraints in O(batch_len) time
    /// without mutating `self`. Returns the prepared rows (with defaults + `_rowid`) and new `next_rowid`.
    /// Preserves any explicit `_rowid` verbatim and always appends on apply.
    pub fn prepare_insert_batch(
        &self,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<(Vec<BTreeMap<String, JsonValue>>, u64)> {
        self.prepare_insert_batch_cancellable(rows, || Ok(()))
    }

    pub fn prepare_insert_batch_cancellable(
        &self,
        rows: Vec<BTreeMap<String, JsonValue>>,
        mut check_cancel: impl FnMut() -> Result<()>,
    ) -> Result<(Vec<BTreeMap<String, JsonValue>>, u64)> {
        let mut prepared = Vec::with_capacity(rows.len());
        let mut next_rowid = self.table.next_rowid.max(1);
        let mut batch_pks: HashMap<String, HashSet<PkKey>> = HashMap::new();
        let strict_temporal = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES,
        );
        let allow_wall_clock = crate::cluster::apply_level::forwarded_apply_level().is_none();
        let mut stmt_now_ns: Option<i128> = None;
        let coerce_enabled = relational_type_coercion_enabled();
        for (idx, mut row) in rows.into_iter().enumerate() {
            if idx & 63 == 0 {
                check_cancel()?;
            }
            if coerce_enabled {
                for col in &self.table.columns {
                    let mut raw = take_column_value(&mut row, &col.name).unwrap_or(JsonValue::Null);
                    if strict_temporal
                        && !matches!(raw, JsonValue::Null)
                        && let Some(norm) =
                            crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                                &col.name,
                                &col.col_type,
                                &raw,
                                allow_wall_clock,
                                &mut stmt_now_ns,
                            )?
                    {
                        raw = norm;
                    }
                    let coerced = coerce_relational_value(col, &raw, &self.table.name)?;
                    row.insert(col.name.clone(), coerced);
                }
                for col in &self.table.columns {
                    if col.primary_key {
                        let new_pk = row.get(&col.name).unwrap_or(&JsonValue::Null);
                        let key = PkKey::from_json_with_nan(new_pk);
                        let exists_in_table = self.norm_pk_count(&col.name, &key) > 0;
                        let exists_in_batch = batch_pks
                            .get(&col.name)
                            .is_some_and(|s| s.contains(&key));
                        if exists_in_table || exists_in_batch {
                            return Err(DbError::InvalidArgument(format!(
                                "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                                self.table.name,
                                col.name,
                                format_relational_val_for_err(new_pk)
                            )));
                        }
                        batch_pks.entry(col.name.clone()).or_default().insert(key);
                    }
                }
            } else {
                for col in &self.table.columns {
                    if strict_temporal
                        && let Some(cur) = row.get(&col.name)
                        && let Some(norm) =
                            crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                                &col.name,
                                &col.col_type,
                                cur,
                                allow_wall_clock,
                                &mut stmt_now_ns,
                            )?
                    {
                        row.insert(col.name.clone(), norm);
                    }
                    let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                    if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                        return Err(DbError::InvalidArgument(format!(
                            "NOT NULL / PRIMARY KEY constraint violated on '{}.{}'",
                            self.table.name, col.name
                        )));
                    }
                    if col.primary_key
                        && let Some(key) = PkKey::from_json(val)
                    {
                        let exists_in_table = self.pk_count(&col.name, &key) > 0;
                        let exists_in_batch = batch_pks
                            .get(&col.name)
                            .is_some_and(|s| s.contains(&key));
                        if exists_in_table || exists_in_batch {
                            return Err(DbError::InvalidArgument(format!(
                                "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                                self.table.name,
                                col.name,
                                val.to_canonical_string()
                            )));
                        }
                        batch_pks.entry(col.name.clone()).or_default().insert(key);
                    }
                }
                for col in &self.table.columns {
                    row.entry(col.name.clone()).or_insert(JsonValue::Null);
                }
            }
            if !non_finite_float_encode_enabled() {
                for v in row.values_mut() {
                    v.canonicalize_non_finite_in_place();
                }
            }
            if !row.contains_key("_rowid") {
                row.insert("_rowid".into(), JsonValue::Int(next_rowid as i64));
                next_rowid = next_rowid.saturating_add(1);
            } else {
                next_rowid = next_rowid.saturating_add(1);
            }
            prepared.push(row);
        }
        check_cancel()?;
        Ok((prepared, next_rowid))
    }

    pub fn apply_insert_rows(
        &mut self,
        rows: Vec<BTreeMap<String, JsonValue>>,
        next_rowid: u64,
        updated_ns: u64,
        wal_lsn: u64,
    ) {
        let pk_cols = self.pk_col_defs();
        for mut row in rows {
            let rid_opt = match row.get("_rowid").and_then(|v| v.as_i64()) {
                Some(r) => Some(r),
                None => {
                    if row.contains_key("_rowid") {
                        // Preserve explicit non-integer `_rowid` verbatim.
                        None
                    } else {
                        let r = self.table.next_rowid.max(1) as i64;
                        self.table.next_rowid = self.table.next_rowid.max(1).saturating_add(1);
                        row.insert("_rowid".into(), JsonValue::Int(r));
                        Some(r)
                    }
                }
            };
            // Always append (never overwrite an existing row that shares `_rowid`).
            let idx = self.table.rows.len();
            if !pk_cols.is_empty() {
                self.inc_pk_all(&pk_cols, &row);
            }
            self.table.rows.push(row);
            let uid = alloc_live_row_uid();
            self.row_uids.push(uid);
            self.uid_index.insert(uid, idx);
            if let Some(rid) = rid_opt {
                self.rowid_insert(rid, idx);
            }
        }
        self.table.next_rowid = self.table.next_rowid.max(next_rowid);
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_update_rows(
        &mut self,
        updates: Vec<(i64, BTreeMap<String, JsonValue>)>,
        positions: Option<&[usize]>,
        updated_ns: u64,
        wal_lsn: u64,
    ) {
        let pk_cols = self.pk_col_defs();
        for (i, (rid, mut new_row)) in updates.into_iter().enumerate() {
            let target_idx = match positions.and_then(|p| p.get(i).copied()) {
                Some(pos) if pos < self.table.rows.len() => Some(pos),
                Some(_) => None,
                None => self.rowid_unique(rid),
            };
            if let Some(idx) = target_idx {
                let old_rid = self.table.rows[idx].get("_rowid").and_then(|v| v.as_i64());
                if !new_row.contains_key("_rowid") {
                    if let Some(orig) = old_rid {
                        new_row.insert("_rowid".into(), JsonValue::Int(orig));
                    } else {
                        new_row.insert("_rowid".into(), JsonValue::Int(rid));
                    }
                }
                let new_rid = new_row.get("_rowid").and_then(|v| v.as_i64());
                if !pk_cols.is_empty() {
                    let old_row = std::mem::replace(&mut self.table.rows[idx], new_row);
                    self.dec_pk_all(&pk_cols, &old_row);
                    let inserted_row = &self.table.rows[idx];
                    // Clone only PK updates via temporary borrow split.
                    let inc_row = inserted_row.clone();
                    self.inc_pk_all(&pk_cols, &inc_row);
                } else {
                    self.table.rows[idx] = new_row;
                }
                if old_rid != new_rid {
                    if let Some(or) = old_rid {
                        self.rowid_remove(or, idx);
                    }
                    if let Some(nr) = new_rid {
                        self.rowid_insert(nr, idx);
                    }
                }
            } else if positions.is_none() && !self.rowid_index.contains_key(&rid) {
                new_row
                    .entry("_rowid".into())
                    .or_insert_with(|| JsonValue::Int(rid));
                let new_rid = new_row.get("_rowid").and_then(|v| v.as_i64());
                let idx = self.table.rows.len();
                if !pk_cols.is_empty() {
                    self.inc_pk_all(&pk_cols, &new_row);
                }
                self.table.rows.push(new_row);
                let uid = alloc_live_row_uid();
                self.row_uids.push(uid);
                self.uid_index.insert(uid, idx);
                if let Some(nr) = new_rid {
                    self.rowid_insert(nr, idx);
                }
            }
        }
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_delete_rows(
        &mut self,
        rowids: &[i64],
        positions: Option<&[usize]>,
        updated_ns: u64,
        wal_lsn: u64,
    ) {
        let pk_cols = self.pk_col_defs();
        if let Some(pos_list) = positions {
            if !pos_list.is_empty() {
                if pos_list.len() == 1 && pos_list[0] + 1 == self.table.rows.len() {
                    if let Some(old_row) = self.table.rows.pop() {
                        if let Some(old_uid) = self.row_uids.pop() {
                            self.uid_index.remove(&old_uid);
                        }
                        if let Some(old_rid) = old_row.get("_rowid").and_then(|v| v.as_i64()) {
                            self.rowid_remove(old_rid, pos_list[0]);
                        }
                        if !pk_cols.is_empty() {
                            self.dec_pk_all(&pk_cols, &old_row);
                        }
                    }
                } else {
                    let to_del: HashSet<usize> = pos_list.iter().copied().collect();
                    let cap = self.table.rows.len().saturating_sub(to_del.len());
                    let mut kept = Vec::with_capacity(cap);
                    let mut kept_uids = Vec::with_capacity(cap);
                    let old_rows = std::mem::take(&mut self.table.rows);
                    let old_uids = std::mem::take(&mut self.row_uids);
                    for (pos, (row, uid)) in old_rows.into_iter().zip(old_uids).enumerate() {
                        if to_del.contains(&pos) {
                            if !pk_cols.is_empty() {
                                self.dec_pk_all(&pk_cols, &row);
                            }
                        } else {
                            kept.push(row);
                            kept_uids.push(uid);
                        }
                    }
                    self.table.rows = kept;
                    self.row_uids = kept_uids;
                    self.rebuild_rowid_index();
                }
            }
        } else if !rowids.is_empty() {
            if rowids.len() == 1
                && let Some(idx) = self.rowid_unique(rowids[0])
                && idx + 1 == self.table.rows.len()
            {
                if let Some(old_row) = self.table.rows.pop() {
                    if let Some(old_uid) = self.row_uids.pop() {
                        self.uid_index.remove(&old_uid);
                    }
                    self.rowid_remove(rowids[0], idx);
                    if !pk_cols.is_empty() {
                        self.dec_pk_all(&pk_cols, &old_row);
                    }
                }
            } else {
                let to_del: HashSet<i64> = rowids.iter().copied().collect();
                let cap = self.table.rows.len().saturating_sub(to_del.len());
                let mut kept = Vec::with_capacity(cap);
                let mut kept_uids = Vec::with_capacity(cap);
                let old_rows = std::mem::take(&mut self.table.rows);
                let old_uids = std::mem::take(&mut self.row_uids);
                for (row, uid) in old_rows.into_iter().zip(old_uids) {
                    let rid_opt = row.get("_rowid").and_then(|v| v.as_i64());
                    if rid_opt.is_some_and(|rid| to_del.contains(&rid)) {
                        if !pk_cols.is_empty() {
                            self.dec_pk_all(&pk_cols, &row);
                        }
                    } else {
                        kept.push(row);
                        kept_uids.push(uid);
                    }
                }
                self.table.rows = kept;
                self.row_uids = kept_uids;
                self.rebuild_rowid_index();
            }
        }
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_truncate(&mut self, updated_ns: u64, wal_lsn: u64) {
        self.table.rows.clear();
        self.row_uids.clear();
        self.rowid_index.clear();
        self.uid_index.clear();
        self.pk_counts.clear();
        self.norm_pk_counts.clear();
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_alter_add_column(&mut self, col: ColumnDef, updated_ns: u64, wal_lsn: u64) {
        if !self.table.columns.iter().any(|c| c.name == col.name) {
            for r in &mut self.table.rows {
                r.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
            self.table.columns.push(col);
        }
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }
}

/// User-defined secondary skipping / lookup index (`CREATE INDEX ... USING HASH|BLOOM|MINMAX`).
#[derive(Debug, Clone)]
pub struct SecondaryIndexDef {
    pub index_name: String,
    pub table_name: String,
    pub column_name: String,
    pub index_kind: String, // "HASH" | "BLOOM" | "MINMAX" | "NGRAM"
    pub created_ns: u64,
}

impl SecondaryIndexDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("index_name".into(), JsonValue::String(self.index_name.clone()));
        m.insert("table_name".into(), JsonValue::String(self.table_name.clone()));
        m.insert("column_name".into(), JsonValue::String(self.column_name.clone()));
        m.insert("index_kind".into(), JsonValue::String(self.index_kind.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            index_name: v
                .get("index_name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("index missing index_name".into()))?
                .to_string(),
            table_name: v
                .get("table_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            column_name: v
                .get("column_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            index_kind: v
                .get("index_kind")
                .and_then(|x| x.as_str())
                .unwrap_or("HASH")
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Postgres `pg_stats`-style column statistics computed by `ANALYZE TABLE <table>`.
#[derive(Debug, Clone)]
pub struct ColumnStat {
    pub table_name: String,
    pub column_name: String,
    pub row_count: usize,
    pub null_count: usize,
    pub distinct_count: usize,
    pub min_val: String,
    pub max_val: String,
    pub analyzed_ns: u64,
}

impl ColumnStat {
    pub fn compute(table_name: &str, column_name: &str, values: &[&JsonValue]) -> Self {
        let mut null_count = 0usize;
        let mut distinct = HashSet::new();
        let mut min_s: Option<String> = None;
        let mut max_s: Option<String> = None;
        let mut min_n: Option<f64> = None;
        let mut max_n: Option<f64> = None;

        for &v in values {
            if matches!(v, JsonValue::Null) {
                null_count += 1;
                continue;
            }
            let s = match v {
                JsonValue::String(x) => x.clone(),
                JsonValue::Int(i) => i.to_string(),
                JsonValue::Float(f) => format!("{f:.6}"),
                JsonValue::Bool(b) => b.to_string(),
                other => other.to_canonical_string(),
            };
            distinct.insert(s.clone());
            if let Some(n) = v.as_f64() {
                min_n = Some(min_n.map_or(n, |cur| cur.min(n)));
                max_n = Some(max_n.map_or(n, |cur| cur.max(n)));
            } else {
                min_s = Some(match min_s {
                    Some(cur) if cur <= s => cur,
                    _ => s.clone(),
                });
                max_s = Some(match max_s {
                    Some(cur) if cur >= s => cur,
                    _ => s,
                });
            }
        }
        let min_val = min_n
            .map(|n| format!("{n:.4}"))
            .or(min_s)
            .unwrap_or_default();
        let max_val = max_n
            .map(|n| format!("{n:.4}"))
            .or(max_s)
            .unwrap_or_default();

        Self {
            table_name: table_name.to_string(),
            column_name: column_name.to_string(),
            row_count: values.len(),
            null_count,
            distinct_count: distinct.len(),
            min_val,
            max_val,
            analyzed_ns: now_unix_nanos(),
        }
    }
}

/// Built-in span/score writes buffered inside an explicit session transaction until `COMMIT`.
#[derive(Debug, Clone)]
pub enum StagedBuiltinWrite {
    Spans {
        spans: Vec<crate::model::span::Span>,
        lww: bool,
        role: Option<String>,
    },
    BranchSpans {
        branch: String,
        tenant: String,
        spans: Vec<crate::model::span::Span>,
        role: Option<String>,
    },
    Scores {
        scores: Vec<crate::model::eval::EvalScore>,
        role: Option<String>,
    },
}

/// Stable row identity inside an active transaction, decoupling staged inserts from committed
/// rows and remaining invariant under concurrent autocommit deletes, row shifts, `_rowid`
/// mutations, and duplicate or non-integer `_rowid` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxRowKey {
    /// Committed row identified by its stable in-memory `row_uid` in `LiveUserTable`.
    Committed(u64),
    /// Row inserted earlier in the same transaction (tx-local monotonic ID).
    Staged(u64),
}

#[derive(Debug, Clone)]
pub struct TxInsertEntry {
    pub local_id: u64,
    /// `true` when `_rowid` was auto-assigned rather than explicitly supplied by the caller.
    pub auto_rowid: bool,
    pub row: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone)]
pub struct TxUpdateEntry {
    pub target: TxRowKey,
    pub orig_rid: i64,
    pub rowid_modified: bool,
    pub row: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone)]
pub struct TxDeleteEntry {
    pub target: TxRowKey,
    pub orig_rid: i64,
}

/// In-memory transactional delta recorded in `TransactionState::deltas` and lowered to
/// `UserTableDeltaOp` at `COMMIT`.
#[derive(Debug, Clone)]
pub enum TxDelta {
    CreateTable {
        table: String,
        columns: Vec<ColumnDef>,
        created_ns: u64,
    },
    AlterAddColumn {
        table: String,
        column: ColumnDef,
    },
    DropTable {
        table: String,
    },
    TruncateTable {
        table: String,
    },
    InsertRows {
        table: String,
        rows: Vec<TxInsertEntry>,
    },
    UpdateRows {
        table: String,
        rows: Vec<TxUpdateEntry>,
    },
    DeleteRows {
        table: String,
        rows: Vec<TxDeleteEntry>,
    },
}

/// Maximum number of active (unreleased) savepoints permitted in a single transaction
/// (overridable via `TRAJECTDB_MAX_TX_SAVEPOINTS`).
pub const MAX_TX_SAVEPOINTS: usize = 64;

/// Maximum estimated staged row bytes permitted in a single active transaction (64 MiB;
/// overridable via `TRAJECTDB_MAX_TX_STAGED_BYTES`).
pub const MAX_TX_STAGED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum estimated staged row bytes permitted across all active transactions in the process
/// (256 MiB; overridable via `TRAJECTDB_MAX_PROCESS_TX_STAGED_BYTES`).
pub const MAX_PROCESS_TX_STAGED_BYTES: usize = 256 * 1024 * 1024;

/// Process-wide live sum of estimated staged transaction bytes across all open transactions.
static PROCESS_TX_STAGED_BYTES: AtomicUsize = AtomicUsize::new(0);

fn parse_env_usize_floor(var: &str, default: usize, min_val: usize) -> usize {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.max(min_val))
        .unwrap_or(default)
}

pub fn effective_max_tx_savepoints() -> usize {
    parse_env_usize_floor("TRAJECTDB_MAX_TX_SAVEPOINTS", MAX_TX_SAVEPOINTS, 1)
}

pub fn effective_max_tx_staged_bytes() -> usize {
    parse_env_usize_floor("TRAJECTDB_MAX_TX_STAGED_BYTES", MAX_TX_STAGED_BYTES, 4096)
}

pub fn effective_max_process_tx_staged_bytes() -> usize {
    parse_env_usize_floor(
        "TRAJECTDB_MAX_PROCESS_TX_STAGED_BYTES",
        MAX_PROCESS_TX_STAGED_BYTES,
        4096,
    )
}

/// Fast non-allocating estimate of in-memory bytes retained by a JSON value.
pub fn estimate_json_value_bytes(val: &JsonValue) -> usize {
    let mut stack = vec![val];
    let mut bytes = 0usize;
    while let Some(cur) = stack.pop() {
        match cur {
            JsonValue::Null | JsonValue::Bool(_) => bytes = bytes.saturating_add(16),
            JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => {
                bytes = bytes.saturating_add(24);
            }
            JsonValue::String(s) => {
                bytes = bytes.saturating_add(32 + s.len());
            }
            JsonValue::Array(arr) => {
                bytes = bytes.saturating_add(32 + arr.len().saturating_mul(16));
                for item in arr {
                    stack.push(item);
                }
            }
            JsonValue::Object(map) => {
                bytes = bytes.saturating_add(48);
                for (k, v) in map {
                    bytes = bytes.saturating_add(32 + k.len());
                    stack.push(v);
                }
            }
        }
    }
    bytes
}

/// Fast non-allocating estimate of in-memory bytes retained by one staged relational row.
pub fn estimate_row_bytes(row: &BTreeMap<String, JsonValue>) -> usize {
    let mut bytes = 64usize;
    for (k, v) in row {
        bytes = bytes
            .saturating_add(32 + k.len())
            .saturating_add(estimate_json_value_bytes(v));
    }
    bytes
}

/// Estimate staged bytes for one relational row including schema columns that `stage_insert` will
/// materialize as `NULL` (and the auto-assigned `_rowid` entry when omitted).
pub fn estimate_row_bytes_with_schema(
    row: &BTreeMap<String, JsonValue>,
    cols: &[ColumnDef],
) -> usize {
    let mut bytes = estimate_row_bytes(row);
    for col in cols {
        let present = row.contains_key(&col.name)
            || row.keys().any(|k| k.eq_ignore_ascii_case(&col.name));
        if !present {
            bytes = bytes.saturating_add(32 + col.name.len() + 16);
        }
    }
    if !row.contains_key("_rowid") {
        bytes = bytes.saturating_add(32 + "_rowid".len() + 24);
    }
    bytes
}

/// Fast non-allocating estimate of in-memory bytes retained by one staged `Span`.
pub fn estimate_span_bytes(s: &crate::model::span::Span) -> usize {
    let mut bytes = std::mem::size_of::<crate::model::span::Span>();
    for st in [
        &s.session_id,
        &s.conversation_id,
        &s.user_id,
        &s.agent_name,
        &s.agent_version,
        &s.generation_id,
        &s.rollout_group_id,
        &s.embodiment_id,
        &s.name,
        &s.operation_name,
        &s.provider,
        &s.model,
        &s.status_message,
        &s.finish_reason,
        &s.tool_name,
        &s.mcp_method,
        &s.mcp_resource_uri,
        &s.output_text,
        &s.tool_args,
        &s.tool_result,
        &s.experiment_id,
        &s.dataset_item_id,
    ] {
        bytes = bytes.saturating_add(st.len());
    }
    if let Some(ref emb) = s.embedding {
        bytes = bytes.saturating_add(emb.len().saturating_mul(std::mem::size_of::<f32>()));
    }
    bytes = bytes.saturating_add(s.input_messages_bytes());
    for tag in &s.tags {
        bytes = bytes.saturating_add(24 + tag.len());
    }
    for ev in &s.events {
        bytes = bytes
            .saturating_add(64 + ev.name.len())
            .saturating_add(estimate_row_bytes(&ev.attributes));
    }
    bytes = bytes.saturating_add(estimate_row_bytes(&s.attributes));
    bytes
}

/// Fast non-allocating estimate of in-memory bytes retained by one staged `EvalScore`.
pub fn estimate_score_bytes(s: &crate::model::eval::EvalScore) -> usize {
    let mut bytes = std::mem::size_of::<crate::model::eval::EvalScore>();
    bytes = bytes
        .saturating_add(s.score_id.len())
        .saturating_add(s.name.len())
        .saturating_add(s.evaluator_version.len())
        .saturating_add(s.rationale.len())
        .saturating_add(s.experiment_id.len())
        .saturating_add(s.dataset_item_id.len());
    if let Some(ref cat) = s.value_cat {
        bytes = bytes.saturating_add(cat.len());
    }
    bytes
}

/// Fast non-allocating estimate of in-memory bytes retained by a `StagedBuiltinWrite`.
pub fn estimate_staged_builtin_write_bytes(w: &StagedBuiltinWrite) -> usize {
    match w {
        StagedBuiltinWrite::Spans { spans, role, .. } => spans
            .iter()
            .map(estimate_span_bytes)
            .fold(64 + role.as_ref().map_or(0, String::len), usize::saturating_add),
        StagedBuiltinWrite::BranchSpans {
            branch,
            tenant,
            spans,
            role,
        } => spans.iter().map(estimate_span_bytes).fold(
            64 + branch.len() + tenant.len() + role.as_ref().map_or(0, String::len),
            usize::saturating_add,
        ),
        StagedBuiltinWrite::Scores { scores, role } => scores
            .iter()
            .map(estimate_score_bytes)
            .fold(64 + role.as_ref().map_or(0, String::len), usize::saturating_add),
    }
}

/// O(delta) per-table transaction staging overlay (never clones unmodified committed rows).
#[derive(Debug, Clone)]
pub struct StagedTableOverlay {
    /// `Some(None)` = dropped in this tx; `Some(Some(tbl))` = created fresh in this tx
    /// (with rows tracked in `inserted_rows`); `None` = pre-existing committed table.
    pub created_or_dropped: Option<Option<UserTable>>,
    pub truncated: bool,
    pub added_columns: Vec<ColumnDef>,
    pub next_rowid: Option<u64>,
    pub next_local_id: u64,
    /// Staged inserts keyed by tx-local `local_id` (never by `_rowid`), shared via `Arc` for CoW savepoints.
    pub inserted_rows: BTreeMap<u64, Arc<BTreeMap<String, JsonValue>>>,
    /// Updates to committed rows keyed by `TxRowKey`, shared via `Arc` for CoW savepoints.
    pub updated_rows: HashMap<TxRowKey, Arc<BTreeMap<String, JsonValue>>>,
    /// Deletes of committed rows keyed by `TxRowKey`.
    pub deleted_rows: HashSet<TxRowKey>,
    /// Per-PK-column added counts (level-1 raw): `col_name -> (PkKey -> count)`.
    pub(crate) added_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
    /// Per-PK-column removed counts (level-1 raw): `col_name -> (PkKey -> count)`.
    pub(crate) removed_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
    /// Per-PK-column added counts (level-2 normalized): `col_name -> (PkKey -> count)`.
    pub(crate) added_norm_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
    /// Per-PK-column removed counts (level-2 normalized): `col_name -> (PkKey -> count)`.
    pub(crate) removed_norm_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
}

impl StagedTableOverlay {
    pub fn new_for_existing() -> Self {
        Self {
            created_or_dropped: None,
            truncated: false,
            added_columns: Vec::new(),
            next_rowid: None,
            next_local_id: 0,
            inserted_rows: BTreeMap::new(),
            updated_rows: HashMap::new(),
            deleted_rows: HashSet::new(),
            added_pk_counts: HashMap::new(),
            removed_pk_counts: HashMap::new(),
            added_norm_pk_counts: HashMap::new(),
            removed_norm_pk_counts: HashMap::new(),
        }
    }

    pub fn new_created(mut tbl: UserTable) -> Self {
        let mut ov = Self::new_for_existing();
        let initial_rows = std::mem::take(&mut tbl.rows);
        ov.next_rowid = Some(tbl.next_rowid.max(1));
        let pk_cols: Vec<ColumnDef> = tbl
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .cloned()
            .collect();
        for mut row in initial_rows {
            if !row.contains_key("_rowid") {
                let r = ov.next_rowid.unwrap_or(1) as i64;
                ov.next_rowid = Some((r as u64).saturating_add(1));
                row.insert("_rowid".into(), JsonValue::Int(r));
            }
            ov.inc_added_pk_all(&pk_cols, &row);
            let local_id = ov.next_local_id;
            ov.next_local_id = ov.next_local_id.saturating_add(1);
            ov.inserted_rows.insert(local_id, Arc::new(row));
        }
        ov.created_or_dropped = Some(Some(tbl));
        ov
    }

    pub fn new_dropped() -> Self {
        let mut ov = Self::new_for_existing();
        ov.created_or_dropped = Some(None);
        ov
    }

    #[inline]
    pub fn is_dropped(&self) -> bool {
        matches!(self.created_or_dropped, Some(None))
    }

    #[inline]
    pub fn ignores_committed_rows(&self) -> bool {
        self.truncated || self.created_or_dropped.is_some()
    }

    pub fn effective_columns(&self, committed: Option<&[ColumnDef]>) -> Option<Vec<ColumnDef>> {
        let mut cols = match &self.created_or_dropped {
            Some(None) => return None,
            Some(Some(tbl)) => tbl.columns.clone(),
            None => committed?.to_vec(),
        };
        for c in &self.added_columns {
            if !cols.iter().any(|existing| existing.name == c.name) {
                cols.push(c.clone());
            }
        }
        Some(cols)
    }

    fn effective_pk_col_defs(&self, committed: Option<&LiveUserTable>) -> Vec<ColumnDef> {
        let committed_cols = committed.map(|c| c.table.columns.as_slice());
        self.effective_columns(committed_cols)
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.primary_key)
            .collect()
    }

    fn effective_pk_count(
        &self,
        pk_col: &str,
        pk_key: &PkKey,
        committed: Option<&LiveUserTable>,
    ) -> usize {
        let base = if self.ignores_committed_rows() {
            0
        } else {
            committed.map_or(0, |c| c.pk_count(pk_col, pk_key))
        };
        let rem = self
            .removed_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0);
        let add = self
            .added_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0);
        base.saturating_sub(rem).saturating_add(add)
    }

    pub(crate) fn effective_norm_pk_count(
        &self,
        pk_col: &str,
        pk_key: &PkKey,
        committed: Option<&LiveUserTable>,
    ) -> usize {
        let base = if self.ignores_committed_rows() {
            0
        } else {
            committed.map_or(0, |c| c.norm_pk_count(pk_col, pk_key))
        };
        let rem = self
            .removed_norm_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0);
        let add = self
            .added_norm_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0);
        base.saturating_sub(rem).saturating_add(add)
    }

    fn dec_added_pk_all(&mut self, pk_cols: &[ColumnDef], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(&pk_col.name).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val)
                && let Some(col_map) = self.added_pk_counts.get_mut(&pk_col.name)
                && let Some(cnt) = col_map.get_mut(&key)
            {
                if *cnt <= 1 {
                    col_map.remove(&key);
                } else {
                    *cnt -= 1;
                }
            }
            let norm_key = PkKey::from_normalized_col(pk_col, val, "");
            if let Some(col_map) = self.added_norm_pk_counts.get_mut(&pk_col.name)
                && let Some(cnt) = col_map.get_mut(&norm_key)
            {
                if *cnt <= 1 {
                    col_map.remove(&norm_key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn inc_added_pk_all(&mut self, pk_cols: &[ColumnDef], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(&pk_col.name).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val) {
                *self
                    .added_pk_counts
                    .entry(pk_col.name.clone())
                    .or_default()
                    .entry(key)
                    .or_insert(0) += 1;
            }
            let norm_key = PkKey::from_normalized_col(pk_col, val, "");
            *self
                .added_norm_pk_counts
                .entry(pk_col.name.clone())
                .or_default()
                .entry(norm_key)
                .or_insert(0) += 1;
        }
    }

    fn inc_removed_pk_all(&mut self, pk_cols: &[ColumnDef], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(&pk_col.name).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val) {
                *self
                    .removed_pk_counts
                    .entry(pk_col.name.clone())
                    .or_default()
                    .entry(key)
                    .or_insert(0) += 1;
            }
            let norm_key = PkKey::from_normalized_col(pk_col, val, "");
            *self
                .removed_norm_pk_counts
                .entry(pk_col.name.clone())
                .or_default()
                .entry(norm_key)
                .or_insert(0) += 1;
        }
    }

    fn extract_pk_keys(
        pk_cols: &[ColumnDef],
        row: &BTreeMap<String, JsonValue>,
    ) -> Vec<(String, Option<PkKey>, PkKey)> {
        let mut out = Vec::with_capacity(pk_cols.len());
        for pk_col in pk_cols {
            let val = row.get(&pk_col.name).unwrap_or(&JsonValue::Null);
            out.push((
                pk_col.name.clone(),
                PkKey::from_json(val),
                PkKey::from_normalized_col(pk_col, val, ""),
            ));
        }
        out
    }

    fn dec_removed_pk_keys(&mut self, keys: &[(String, Option<PkKey>, PkKey)]) {
        for (col_name, raw_key, norm_key) in keys {
            if let Some(key) = raw_key
                && let Some(col_map) = self.removed_pk_counts.get_mut(col_name)
                && let Some(cnt) = col_map.get_mut(key)
            {
                if *cnt <= 1 {
                    col_map.remove(key);
                } else {
                    *cnt -= 1;
                }
            }
            if let Some(col_map) = self.removed_norm_pk_counts.get_mut(col_name)
                && let Some(cnt) = col_map.get_mut(norm_key)
            {
                if *cnt <= 1 {
                    col_map.remove(norm_key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn lookup_committed_row(
        committed: Option<&LiveUserTable>,
        key: TxRowKey,
    ) -> Option<&BTreeMap<String, JsonValue>> {
        let c = committed?;
        match key {
            TxRowKey::Committed(uid) => c.uid_pos(uid).and_then(|idx| c.table.rows.get(idx)),
            TxRowKey::Staged(_) => None,
        }
    }

    /// Validate and stage an `INSERT` batch in O(batch_len) time without cloning committed rows
    /// or mutating committed `next_rowid` (so rollbacks and savepoint rollbacks never leak
    /// rowid numbers). Auto-assigned `_rowid` values receive provisional values for intra-tx
    /// visibility and finalize from committed `next_rowid` at `COMMIT`; explicit `_rowid` values
    /// are preserved verbatim and always advance `next_rowid` by 1.
    pub fn stage_insert(
        &mut self,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<Vec<TxInsertEntry>> {
        self.stage_insert_cancellable(committed, table_name, rows, || Ok(()))
    }

    pub fn stage_insert_cancellable(
        &mut self,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
        check_cancel: impl FnMut() -> Result<()>,
    ) -> Result<Vec<TxInsertEntry>> {
        self.stage_insert_cancellable_with_undo(
            table_name,
            committed,
            table_name,
            rows,
            check_cancel,
            false,
        )
        .map(|(entries, _)| entries)
    }

    pub(crate) fn stage_insert_cancellable_with_undo(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
        mut check_cancel: impl FnMut() -> Result<()>,
        record_undo: bool,
    ) -> Result<(Vec<TxInsertEntry>, Option<TxOverlayUndo>)> {
        let cols = self
            .effective_columns(committed.map(|c| c.table.columns.as_slice()))
            .ok_or_else(|| DbError::NotFound(format!("table '{table_name}' not found")))?;
        let prev_next_rowid = self.next_rowid;
        let mut next_rowid = if self.created_or_dropped.is_some() {
            self.next_rowid.unwrap_or(1)
        } else {
            let comm_next = committed.map_or(1, |c| c.table.next_rowid).max(1);
            self.next_rowid.unwrap_or(comm_next).max(comm_next)
        }
        .max(1);
        let mut prepared = Vec::with_capacity(rows.len());
        let mut batch_pks: HashMap<String, HashSet<PkKey>> = HashMap::new();
        let strict_temporal = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES,
        );
        let allow_wall_clock = crate::cluster::apply_level::forwarded_apply_level().is_none();
        let mut stmt_now_ns: Option<i128> = None;
        let coerce_enabled = relational_type_coercion_enabled();
        for (idx, mut row) in rows.into_iter().enumerate() {
            if idx & 63 == 0 {
                check_cancel()?;
            }
            if coerce_enabled {
                for col in &cols {
                    let mut raw = take_column_value(&mut row, &col.name).unwrap_or(JsonValue::Null);
                    if strict_temporal
                        && !matches!(raw, JsonValue::Null)
                        && let Some(norm) =
                            crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                                &col.name,
                                &col.col_type,
                                &raw,
                                allow_wall_clock,
                                &mut stmt_now_ns,
                            )?
                    {
                        raw = norm;
                    }
                    let coerced = coerce_relational_value(col, &raw, table_name)?;
                    row.insert(col.name.clone(), coerced);
                }
                for col in &cols {
                    if col.primary_key {
                        let new_pk = row.get(&col.name).unwrap_or(&JsonValue::Null);
                        let key = PkKey::from_json_with_nan(new_pk);
                        let in_overlay =
                            self.effective_norm_pk_count(&col.name, &key, committed) > 0;
                        let in_batch = batch_pks
                            .get(&col.name)
                            .is_some_and(|s| s.contains(&key));
                        if in_overlay || in_batch {
                            return Err(DbError::InvalidArgument(format!(
                                "UNIQUE / PRIMARY KEY constraint violated on '{table_name}.{}' = {}",
                                col.name,
                                format_relational_val_for_err(new_pk)
                            )));
                        }
                        batch_pks.entry(col.name.clone()).or_default().insert(key);
                    }
                }
            } else {
                for col in &cols {
                    if strict_temporal
                        && let Some(cur) = row.get(&col.name)
                        && let Some(norm) =
                            crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                                &col.name,
                                &col.col_type,
                                cur,
                                allow_wall_clock,
                                &mut stmt_now_ns,
                            )?
                    {
                        row.insert(col.name.clone(), norm);
                    }
                    let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                    if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                        return Err(DbError::InvalidArgument(format!(
                            "NOT NULL / PRIMARY KEY constraint violated on '{table_name}.{}'",
                            col.name
                        )));
                    }
                    if col.primary_key
                        && let Some(key) = PkKey::from_json(val)
                    {
                        let in_overlay = self.effective_pk_count(&col.name, &key, committed) > 0;
                        let in_batch = batch_pks
                            .get(&col.name)
                            .is_some_and(|s| s.contains(&key));
                        if in_overlay || in_batch {
                            return Err(DbError::InvalidArgument(format!(
                                "UNIQUE / PRIMARY KEY constraint violated on '{table_name}.{}' = {}",
                                col.name,
                                val.to_canonical_string()
                            )));
                        }
                        batch_pks.entry(col.name.clone()).or_default().insert(key);
                    }
                }
                for col in &cols {
                    row.entry(col.name.clone()).or_insert(JsonValue::Null);
                }
            }
            if !non_finite_float_encode_enabled() {
                for v in row.values_mut() {
                    v.canonicalize_non_finite_in_place();
                }
            }
            let auto_rowid = !row.contains_key("_rowid");
            if auto_rowid {
                row.insert("_rowid".into(), JsonValue::Int(next_rowid as i64));
            }
            next_rowid = next_rowid.saturating_add(1);
            prepared.push((auto_rowid, row));
        }
        check_cancel()?;
        let pk_cols: Vec<ColumnDef> = cols.into_iter().filter(|c| c.primary_key).collect();
        let start_local_id = self.next_local_id;
        let mut out = Vec::with_capacity(prepared.len());
        for (auto_rowid, row) in prepared {
            let local_id = self.next_local_id;
            self.next_local_id = self.next_local_id.saturating_add(1);
            if !pk_cols.is_empty() {
                self.inc_added_pk_all(&pk_cols, &row);
            }
            self.inserted_rows.insert(local_id, Arc::new(row.clone()));
            out.push(TxInsertEntry {
                local_id,
                auto_rowid,
                row,
            });
        }
        let end_local_id = self.next_local_id;
        self.next_rowid = Some(next_rowid);
        let undo = record_undo.then(|| TxOverlayUndo::Insert {
            table: table.to_string(),
            start_local_id,
            end_local_id,
            prev_next_rowid,
            pk_cols,
        });
        Ok((out, undo))
    }

    pub fn stage_update(&mut self, committed: Option<&LiveUserTable>, updates: &[TxUpdateEntry]) {
        let _ = self.stage_update_with_undo("", committed, updates, false);
    }

    pub(crate) fn stage_update_with_undo(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        updates: &[TxUpdateEntry],
        record_undo: bool,
    ) -> Option<TxOverlayUndo> {
        let pk_cols = self.effective_pk_col_defs(committed);
        let mut undo_entries = if record_undo {
            Vec::with_capacity(updates.len())
        } else {
            Vec::new()
        };
        for upd in updates {
            let mut row = upd.row.clone();
            if !row.contains_key("_rowid") {
                row.insert("_rowid".into(), JsonValue::Int(upd.orig_rid));
            }
            match upd.target {
                TxRowKey::Staged(local_id) => {
                    let prev = self.inserted_rows.get(&local_id).cloned();
                    if let Some(ref old) = prev
                        && !pk_cols.is_empty()
                    {
                        self.dec_added_pk_all(&pk_cols, old);
                        self.inc_added_pk_all(&pk_cols, &row);
                    }
                    if record_undo {
                        undo_entries.push(TxUpdateUndoEntry::Staged {
                            local_id,
                            prev_row: prev,
                        });
                    }
                    self.inserted_rows.insert(local_id, Arc::new(row));
                }
                key => {
                    if let Some(prev) = self.updated_rows.get(&key).cloned() {
                        if !pk_cols.is_empty() {
                            self.dec_added_pk_all(&pk_cols, &prev);
                            self.inc_added_pk_all(&pk_cols, &row);
                        }
                        if record_undo {
                            undo_entries.push(TxUpdateUndoEntry::CommittedOverUpdated {
                                key,
                                prev_row: prev,
                            });
                        }
                    } else {
                        let mut removed_pks = Vec::new();
                        if !pk_cols.is_empty() {
                            if !self.ignores_committed_rows()
                                && let Some(orig) = Self::lookup_committed_row(committed, key)
                            {
                                self.inc_removed_pk_all(&pk_cols, orig);
                                if record_undo {
                                    removed_pks = Self::extract_pk_keys(&pk_cols, orig);
                                }
                            }
                            self.inc_added_pk_all(&pk_cols, &row);
                        }
                        if record_undo {
                            undo_entries.push(TxUpdateUndoEntry::CommittedFirstUpdate {
                                key,
                                removed_pks,
                            });
                        }
                    }
                    self.updated_rows.insert(key, Arc::new(row));
                }
            }
        }
        record_undo.then(|| TxOverlayUndo::Update {
            table: table.to_string(),
            pk_cols,
            entries: undo_entries,
        })
    }

    pub fn stage_delete(&mut self, committed: Option<&LiveUserTable>, deletes: &[TxDeleteEntry]) {
        let _ = self.stage_delete_with_undo("", committed, deletes, false);
    }

    pub(crate) fn stage_delete_with_undo(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        deletes: &[TxDeleteEntry],
        record_undo: bool,
    ) -> Option<TxOverlayUndo> {
        let pk_cols = self.effective_pk_col_defs(committed);
        let mut undo_entries = if record_undo {
            Vec::with_capacity(deletes.len())
        } else {
            Vec::new()
        };
        for del in deletes {
            match del.target {
                TxRowKey::Staged(local_id) => {
                    if let Some(old) = self.inserted_rows.remove(&local_id) {
                        if !pk_cols.is_empty() {
                            self.dec_added_pk_all(&pk_cols, &old);
                        }
                        if record_undo {
                            undo_entries.push(TxDeleteUndoEntry::Staged {
                                local_id,
                                prev_row: old,
                            });
                        }
                    }
                }
                key => {
                    if let Some(prev) = self.updated_rows.remove(&key) {
                        if !pk_cols.is_empty() {
                            self.dec_added_pk_all(&pk_cols, &prev);
                        }
                        let newly_deleted = self.deleted_rows.insert(key);
                        if record_undo {
                            undo_entries.push(TxDeleteUndoEntry::CommittedWasUpdated {
                                key,
                                prev_row: prev,
                                newly_deleted,
                            });
                        }
                    } else if self.deleted_rows.insert(key) {
                        let mut removed_pks = Vec::new();
                        if !self.ignores_committed_rows()
                            && !pk_cols.is_empty()
                            && let Some(orig) = Self::lookup_committed_row(committed, key)
                        {
                            self.inc_removed_pk_all(&pk_cols, orig);
                            if record_undo {
                                removed_pks = Self::extract_pk_keys(&pk_cols, orig);
                            }
                        }
                        if record_undo {
                            undo_entries.push(TxDeleteUndoEntry::CommittedFreshDelete {
                                key,
                                removed_pks,
                            });
                        }
                    }
                }
            }
        }
        record_undo.then(|| TxOverlayUndo::Delete {
            table: table.to_string(),
            pk_cols,
            entries: undo_entries,
        })
    }

    pub fn stage_truncate(&mut self) {
        let _ = self.stage_truncate_with_undo("", false);
    }

    pub(crate) fn stage_truncate_with_undo(
        &mut self,
        table: &str,
        record_undo: bool,
    ) -> Option<TxOverlayUndo> {
        let prev_truncated = self.truncated;
        self.truncated = true;
        if record_undo {
            Some(TxOverlayUndo::Truncate {
                table: table.to_string(),
                prev_truncated,
                inserted_rows: std::mem::take(&mut self.inserted_rows),
                updated_rows: std::mem::take(&mut self.updated_rows),
                deleted_rows: std::mem::take(&mut self.deleted_rows),
                added_pk_counts: std::mem::take(&mut self.added_pk_counts),
                removed_pk_counts: std::mem::take(&mut self.removed_pk_counts),
                added_norm_pk_counts: std::mem::take(&mut self.added_norm_pk_counts),
                removed_norm_pk_counts: std::mem::take(&mut self.removed_norm_pk_counts),
            })
        } else {
            self.inserted_rows.clear();
            self.updated_rows.clear();
            self.deleted_rows.clear();
            self.added_pk_counts.clear();
            self.removed_pk_counts.clear();
            self.added_norm_pk_counts.clear();
            self.removed_norm_pk_counts.clear();
            None
        }
    }

    pub fn stage_alter_add_column(
        &mut self,
        committed_cols: Option<&[ColumnDef]>,
        col: ColumnDef,
    ) -> Result<bool> {
        self.stage_alter_add_column_with_undo("", committed_cols, col, false)
            .map(|(added, _)| added)
    }

    pub(crate) fn stage_alter_add_column_with_undo(
        &mut self,
        table: &str,
        committed_cols: Option<&[ColumnDef]>,
        col: ColumnDef,
        record_undo: bool,
    ) -> Result<(bool, Option<TxOverlayUndo>)> {
        let existing = self
            .effective_columns(committed_cols)
            .ok_or_else(|| DbError::NotFound("table not found".into()))?;
        if existing.iter().any(|c| c.name == col.name) {
            return Ok((false, None));
        }
        let mut inserted_added_null = Vec::new();
        let mut updated_added_null = Vec::new();
        for (&lid, r) in self.inserted_rows.iter_mut() {
            if !r.contains_key(&col.name) {
                Arc::make_mut(r).insert(col.name.clone(), JsonValue::Null);
                if record_undo {
                    inserted_added_null.push(lid);
                }
            }
        }
        for (&key, r) in self.updated_rows.iter_mut() {
            if !r.contains_key(&col.name) {
                Arc::make_mut(r).insert(col.name.clone(), JsonValue::Null);
                if record_undo {
                    updated_added_null.push(key);
                }
            }
        }
        let col_name = col.name.clone();
        self.added_columns.push(col);
        let undo = record_undo.then(|| TxOverlayUndo::AlterAddColumn {
            table: table.to_string(),
            col_name,
            inserted_added_null,
            updated_added_null,
        });
        Ok((true, undo))
    }

    /// Materialize the effective table visible to the owning transaction along with the
    /// `TxRowKey` corresponding to each returned row (for collision-free UPDATE / DELETE).
    pub fn materialize_over_with_keys(
        &self,
        committed: Option<&LiveUserTable>,
    ) -> Option<(UserTable, Vec<TxRowKey>)> {
        let mut base = match &self.created_or_dropped {
            Some(None) => return None,
            Some(Some(tbl)) => tbl.clone(),
            None => committed?.table.clone(),
        };
        let mut keys = Vec::new();
        if self.truncated || self.created_or_dropped.is_some() {
            base.rows.clear();
        } else if let Some(comm) = committed {
            let mut merged = Vec::with_capacity(base.rows.len());
            keys.reserve(base.rows.len() + self.inserted_rows.len());
            for (idx, row) in base.rows.drain(..).enumerate() {
                let uid = comm
                    .row_uid_at(idx)
                    .expect("LiveUserTable::row_uids invariant matches rows.len()");
                let key = TxRowKey::Committed(uid);
                if self.deleted_rows.contains(&key) {
                    continue;
                }
                if let Some(upd) = self.updated_rows.get(&key) {
                    merged.push((**upd).clone());
                } else {
                    merged.push(row);
                }
                keys.push(key);
            }
            base.rows = merged;
        }
        for (&local_id, row) in &self.inserted_rows {
            base.rows.push((**row).clone());
            keys.push(TxRowKey::Staged(local_id));
        }
        for col in &self.added_columns {
            if !base.columns.iter().any(|c| c.name == col.name) {
                for r in &mut base.rows {
                    r.entry(col.name.clone()).or_insert(JsonValue::Null);
                }
                base.columns.push(col.clone());
            }
        }
        if let Some(next_rid) = self.next_rowid {
            base.next_rowid = base.next_rowid.max(next_rid);
        }
        Some((base, keys))
    }

    /// Materialize the effective table visible to the owning transaction against a live cached
    /// table (preserving exact `row_uid` matching for staged updates and deletes).
    pub fn materialize_over_live(&self, committed: Option<&LiveUserTable>) -> Option<UserTable> {
        self.materialize_over_with_keys(committed)
            .map(|(tbl, _)| tbl)
    }

    /// Materialize the effective table visible to the owning transaction (for `SELECT`, etc.).
    pub fn materialize_over(&self, committed: Option<&UserTable>) -> Option<UserTable> {
        let live = committed.map(|t| LiveUserTable::from_user_table(t.clone()));
        self.materialize_over_live(live.as_ref())
    }
}

#[derive(Debug, Clone)]
pub(crate) enum TxUpdateUndoEntry {
    Staged {
        local_id: u64,
        prev_row: Option<Arc<BTreeMap<String, JsonValue>>>,
    },
    CommittedOverUpdated {
        key: TxRowKey,
        prev_row: Arc<BTreeMap<String, JsonValue>>,
    },
    CommittedFirstUpdate {
        key: TxRowKey,
        removed_pks: Vec<(String, Option<PkKey>, PkKey)>,
    },
}

#[derive(Debug, Clone)]
pub(crate) enum TxDeleteUndoEntry {
    Staged {
        local_id: u64,
        prev_row: Arc<BTreeMap<String, JsonValue>>,
    },
    CommittedWasUpdated {
        key: TxRowKey,
        prev_row: Arc<BTreeMap<String, JsonValue>>,
        newly_deleted: bool,
    },
    CommittedFreshDelete {
        key: TxRowKey,
        removed_pks: Vec<(String, Option<PkKey>, PkKey)>,
    },
}

/// O(delta) undo log entry recorded only while at least one savepoint is active, so both
/// `SAVEPOINT` and subsequent writes mutate `overlays` in place without cloning existing staged
/// rows.
#[derive(Debug, Clone)]
pub(crate) enum TxOverlayUndo {
    ReplaceTableOverlay {
        table: String,
        prev: Option<StagedTableOverlay>,
    },
    Insert {
        table: String,
        start_local_id: u64,
        end_local_id: u64,
        prev_next_rowid: Option<u64>,
        pk_cols: Vec<ColumnDef>,
    },
    Update {
        table: String,
        pk_cols: Vec<ColumnDef>,
        entries: Vec<TxUpdateUndoEntry>,
    },
    Delete {
        table: String,
        pk_cols: Vec<ColumnDef>,
        entries: Vec<TxDeleteUndoEntry>,
    },
    Truncate {
        table: String,
        prev_truncated: bool,
        inserted_rows: BTreeMap<u64, Arc<BTreeMap<String, JsonValue>>>,
        updated_rows: HashMap<TxRowKey, Arc<BTreeMap<String, JsonValue>>>,
        deleted_rows: HashSet<TxRowKey>,
        added_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
        removed_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
        added_norm_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
        removed_norm_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
    },
    AlterAddColumn {
        table: String,
        col_name: String,
        inserted_added_null: Vec<u64>,
        updated_added_null: Vec<TxRowKey>,
    },
}

/// Saved transaction state entry for `SAVEPOINT` / `ROLLBACK TO SAVEPOINT`:
/// `(savepoint_name, delta_len, undo_log_len, staged_builtin_writes_len, staged_bytes)`.
pub type TxSavepointEntry = (String, usize, usize, usize, usize);

/// Active ACID Transaction state with O(1) undo-log `SAVEPOINT` stack and per-transaction +
/// process-wide staged-byte accounting.
#[derive(Debug)]
pub struct TransactionState {
    pub tx_id: u64,
    pub started_ns: u64,
    /// `true` when started with `BEGIN READ ONLY` / `START TRANSACTION READ ONLY` (rejects writes).
    pub read_only: bool,
    /// Per-table O(delta) overlays isolated to this transaction until `COMMIT`, mutated in place
    /// with O(delta) undo entries recorded whenever a savepoint is active.
    pub overlays: HashMap<String, StagedTableOverlay>,
    /// Ordered list of in-memory transaction deltas lowered to O(1) WAL records at `COMMIT`.
    pub deltas: Vec<TxDelta>,
    /// Built-in `spans` / `scores` SQL writes buffered until `COMMIT` (discarded on `ROLLBACK`).
    pub staged_builtin_writes: Vec<StagedBuiltinWrite>,
    /// Cumulative estimated staged bytes in this transaction (bounded per-tx and process-wide).
    pub staged_bytes: usize,
    /// Optional inactivity/TTL deadline (used for remote Arrow Flight SQL transactions so
    /// abandoned sessions release their share of the process-wide staged byte limit automatically).
    pub expires_at: Option<std::time::Instant>,
    /// Original TTL duration configured on this transaction (preserved across `AND CHAIN`).
    pub ttl: Option<std::time::Duration>,
    /// Undo log populated only while `savepoints` is non-empty or an internal batch checkpoint is active.
    undo_log: Vec<TxOverlayUndo>,
    /// Nesting depth of internal statement-atomicity checkpoints (does not count against user savepoints).
    internal_undo_depth: usize,
    /// Stack of `(savepoint_name, delta_len, undo_log_len, staged_builtin_writes_len, staged_bytes)`.
    pub savepoints: Vec<TxSavepointEntry>,
}

impl Drop for TransactionState {
    fn drop(&mut self) {
        self.release_staged_bytes(self.staged_bytes);
    }
}

impl TransactionState {
    pub fn new(tx_id: u64) -> Self {
        Self::new_with_mode(tx_id, false)
    }

    pub fn new_with_mode(tx_id: u64, read_only: bool) -> Self {
        Self {
            tx_id,
            started_ns: now_unix_nanos(),
            read_only,
            overlays: HashMap::new(),
            deltas: Vec::new(),
            staged_builtin_writes: Vec::new(),
            staged_bytes: 0,
            expires_at: None,
            ttl: None,
            undo_log: Vec::new(),
            internal_undo_depth: 0,
            savepoints: Vec::new(),
        }
    }

    #[inline]
    pub fn has_writes(&self) -> bool {
        !self.deltas.is_empty() || !self.staged_builtin_writes.is_empty()
    }

    #[inline]
    pub fn undo_log_len(&self) -> usize {
        self.undo_log.len()
    }

    #[inline]
    fn recording_undo(&self) -> bool {
        !self.savepoints.is_empty() || self.internal_undo_depth > 0
    }

    /// Begin an internal undo checkpoint for multi-op statement atomicity without counting against
    /// the user `SAVEPOINT` nesting limit.
    pub(crate) fn begin_internal_checkpoint(&mut self) -> (usize, usize, usize, usize) {
        self.internal_undo_depth += 1;
        (
            self.deltas.len(),
            self.undo_log.len(),
            self.staged_builtin_writes.len(),
            self.staged_bytes,
        )
    }

    /// Commit an internal undo checkpoint, discarding the undo log when no savepoints remain.
    pub(crate) fn commit_internal_checkpoint(&mut self) {
        self.internal_undo_depth = self.internal_undo_depth.saturating_sub(1);
        if !self.recording_undo() {
            self.undo_log.clear();
        }
    }

    /// Roll back all overlay mutations, deltas, built-in writes, and reserved staged bytes made
    /// since `mark` and end the internal undo checkpoint.
    pub(crate) fn rollback_internal_checkpoint(&mut self, mark: (usize, usize, usize, usize)) {
        let (delta_len, undo_len, builtin_len, saved_staged_bytes) = mark;
        while self.undo_log.len() > undo_len {
            if let Some(undo) = self.undo_log.pop() {
                self.apply_undo(undo);
            }
        }
        self.deltas.truncate(delta_len);
        self.staged_builtin_writes.truncate(builtin_len);
        let delta_bytes = self.staged_bytes.saturating_sub(saved_staged_bytes);
        self.release_staged_bytes(delta_bytes);
        self.internal_undo_depth = self.internal_undo_depth.saturating_sub(1);
        if !self.recording_undo() {
            self.undo_log.clear();
        }
    }

    fn ensure_overlay_mut(&mut self, table: &str) -> &mut StagedTableOverlay {
        if !self.overlays.contains_key(table) {
            if self.recording_undo() {
                self.undo_log.push(TxOverlayUndo::ReplaceTableOverlay {
                    table: table.to_string(),
                    prev: None,
                });
            }
            self.overlays
                .insert(table.to_string(), StagedTableOverlay::new_for_existing());
        }
        self.overlays.get_mut(table).unwrap()
    }

    /// Replace or insert a table overlay in this transaction (O(1) move into undo log if needed).
    pub fn insert_overlay(&mut self, table: String, ov: StagedTableOverlay) {
        let prev = self.overlays.insert(table.clone(), ov);
        if self.recording_undo() {
            self.undo_log
                .push(TxOverlayUndo::ReplaceTableOverlay { table, prev });
        }
    }

    pub fn stage_insert(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<Vec<TxInsertEntry>> {
        self.stage_insert_cancellable(table, committed, table_name, rows, || Ok(()))
    }

    pub fn stage_insert_cancellable(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
        check_cancel: impl FnMut() -> Result<()>,
    ) -> Result<Vec<TxInsertEntry>> {
        let record_undo = self.recording_undo();
        let undo_mark = self.undo_log.len();
        let had_overlay = self.overlays.contains_key(table);
        let res = self
            .ensure_overlay_mut(table)
            .stage_insert_cancellable_with_undo(
                table,
                committed,
                table_name,
                rows,
                check_cancel,
                record_undo,
            );
        match res {
            Ok((entries, undo)) => {
                if let Some(u) = undo {
                    self.undo_log.push(u);
                }
                Ok(entries)
            }
            Err(err) => {
                if !had_overlay {
                    self.overlays.remove(table);
                    self.undo_log.truncate(undo_mark);
                }
                Err(err)
            }
        }
    }

    pub fn stage_update(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        updates: &[TxUpdateEntry],
    ) {
        let record_undo = self.recording_undo();
        let undo = self
            .ensure_overlay_mut(table)
            .stage_update_with_undo(table, committed, updates, record_undo);
        if let Some(u) = undo {
            self.undo_log.push(u);
        }
    }

    pub fn stage_delete(
        &mut self,
        table: &str,
        committed: Option<&LiveUserTable>,
        deletes: &[TxDeleteEntry],
    ) {
        let record_undo = self.recording_undo();
        let undo = self
            .ensure_overlay_mut(table)
            .stage_delete_with_undo(table, committed, deletes, record_undo);
        if let Some(u) = undo {
            self.undo_log.push(u);
        }
    }

    pub fn stage_truncate(&mut self, table: &str) {
        let record_undo = self.recording_undo();
        let undo = self
            .ensure_overlay_mut(table)
            .stage_truncate_with_undo(table, record_undo);
        if let Some(u) = undo {
            self.undo_log.push(u);
        }
    }

    pub fn stage_alter_add_column(
        &mut self,
        table: &str,
        committed_cols: Option<&[ColumnDef]>,
        col: ColumnDef,
    ) -> Result<bool> {
        let already_present = match self.overlays.get(table) {
            Some(ov) => ov
                .effective_columns(committed_cols)
                .ok_or_else(|| DbError::NotFound("table not found".into()))?
                .iter()
                .any(|c| c.name == col.name),
            None => committed_cols
                .ok_or_else(|| DbError::NotFound("table not found".into()))?
                .iter()
                .any(|c| c.name == col.name),
        };
        if already_present {
            return Ok(false);
        }
        // Account for metadata delta + filled-in NULL entries added to all staged rows in `table`.
        let per_row_null_bytes = 32usize.saturating_add(col.name.len()).saturating_add(16);
        let affected_staged_rows = self.overlays.get(table).map_or(0usize, |ov| {
            ov.inserted_rows
                .values()
                .filter(|r| !r.contains_key(&col.name))
                .count()
                .saturating_add(
                    ov.updated_rows
                        .values()
                        .filter(|r| !r.contains_key(&col.name))
                        .count(),
                )
        });
        let added_bytes = 128usize
            .saturating_add(col.name.len())
            .saturating_add(col.col_type.len())
            .saturating_add(affected_staged_rows.saturating_mul(per_row_null_bytes));
        self.reserve_staged_bytes(added_bytes)?;

        let record_undo = self.recording_undo();
        let undo_mark = self.undo_log.len();
        let had_overlay = self.overlays.contains_key(table);
        let res = self
            .ensure_overlay_mut(table)
            .stage_alter_add_column_with_undo(table, committed_cols, col, record_undo);
        match res {
            Ok((added, undo)) => {
                if !added {
                    self.release_staged_bytes(added_bytes);
                }
                if let Some(u) = undo {
                    self.undo_log.push(u);
                }
                Ok(added)
            }
            Err(err) => {
                self.release_staged_bytes(added_bytes);
                if !had_overlay {
                    self.overlays.remove(table);
                    self.undo_log.truncate(undo_mark);
                }
                Err(err)
            }
        }
    }

    /// Enforce per-transaction and process-wide staged-byte ceilings before accepting additional
    /// staged data into this transaction. Never fails inside replicated Multi-Raft apply so a
    /// committed leader/migration entry can never halt followers; still tracks bytes accurately
    /// so commit/rollback/drop releases the exact reserved share.
    pub fn reserve_staged_bytes(&mut self, additional: usize) -> Result<()> {
        if additional == 0 {
            return Ok(());
        }
        let in_replicated_apply = crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some();
        let next_tx = self.staged_bytes.saturating_add(additional);
        if in_replicated_apply {
            PROCESS_TX_STAGED_BYTES.fetch_add(additional, Ordering::AcqRel);
            self.staged_bytes = next_tx;
            return Ok(());
        }
        let max_tx = effective_max_tx_staged_bytes();
        if next_tx > max_tx {
            return Err(DbError::ResourceExhausted(format!(
                "transaction staged data exceeds per-transaction limit ({max_tx} bytes)"
            )));
        }
        let max_proc = effective_max_process_tx_staged_bytes();
        loop {
            let cur = PROCESS_TX_STAGED_BYTES.load(Ordering::Acquire);
            let next_proc = cur.saturating_add(additional);
            if next_proc > max_proc {
                return Err(DbError::ResourceExhausted(format!(
                    "transaction staged data exceeds process-wide limit ({max_proc} bytes)"
                )));
            }
            if PROCESS_TX_STAGED_BYTES
                .compare_exchange_weak(cur, next_proc, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        self.staged_bytes = next_tx;
        Ok(())
    }

    /// Release previously reserved staged bytes back to both this transaction and the process-wide
    /// budget (e.g. on failed statement rollback, `ROLLBACK TO SAVEPOINT`, `COMMIT`, or `Drop`).
    pub fn release_staged_bytes(&mut self, amount: usize) {
        let release = amount.min(self.staged_bytes);
        if release > 0 {
            self.staged_bytes -= release;
            PROCESS_TX_STAGED_BYTES.fetch_sub(release, Ordering::AcqRel);
        }
    }

    pub fn savepoint(&mut self, name: &str) -> Result<()> {
        let in_replicated_apply = crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some();
        if !in_replicated_apply {
            let max_sp = effective_max_tx_savepoints();
            if self.savepoints.len() >= max_sp {
                return Err(DbError::ResourceExhausted(format!(
                    "savepoint nesting depth exceeds limit ({max_sp})"
                )));
            }
        }
        self.savepoints.push((
            name.to_ascii_lowercase(),
            self.deltas.len(),
            self.undo_log.len(),
            self.staged_builtin_writes.len(),
            self.staged_bytes,
        ));
        Ok(())
    }

    pub fn release_savepoint(&mut self, name: &str) -> Result<()> {
        let target = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|(n, _, _, _, _)| n == &target) {
            self.savepoints.truncate(pos);
            if !self.recording_undo() {
                self.undo_log.clear();
            }
            Ok(())
        } else {
            Err(DbError::NotFound(format!("savepoint '{name}' not found")))
        }
    }

    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<()> {
        let target = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|(n, _, _, _, _)| n == &target) {
            let (_, delta_len, undo_len, builtin_len, saved_staged_bytes) = self.savepoints[pos];
            while self.undo_log.len() > undo_len {
                if let Some(undo) = self.undo_log.pop() {
                    self.apply_undo(undo);
                }
            }
            self.deltas.truncate(delta_len);
            self.staged_builtin_writes.truncate(builtin_len);
            let delta_bytes = self.staged_bytes.saturating_sub(saved_staged_bytes);
            self.release_staged_bytes(delta_bytes);
            self.savepoints.truncate(pos + 1);
            Ok(())
        } else {
            Err(DbError::NotFound(format!("savepoint '{name}' not found")))
        }
    }

    fn apply_undo(&mut self, undo: TxOverlayUndo) {
        match undo {
            TxOverlayUndo::ReplaceTableOverlay { table, prev } => match prev {
                Some(ov) => {
                    self.overlays.insert(table, ov);
                }
                None => {
                    self.overlays.remove(&table);
                }
            },
            TxOverlayUndo::Insert {
                table,
                start_local_id,
                end_local_id,
                prev_next_rowid,
                pk_cols,
            } => {
                if let Some(ov) = self.overlays.get_mut(&table) {
                    for lid in (start_local_id..end_local_id).rev() {
                        if let Some(row) = ov.inserted_rows.remove(&lid)
                            && !pk_cols.is_empty()
                        {
                            ov.dec_added_pk_all(&pk_cols, &row);
                        }
                    }
                    ov.next_local_id = start_local_id;
                    ov.next_rowid = prev_next_rowid;
                }
            }
            TxOverlayUndo::Update {
                table,
                pk_cols,
                entries,
            } => {
                if let Some(ov) = self.overlays.get_mut(&table) {
                    for entry in entries.into_iter().rev() {
                        match entry {
                            TxUpdateUndoEntry::Staged { local_id, prev_row } => {
                                if let Some(cur) = ov.inserted_rows.remove(&local_id)
                                    && !pk_cols.is_empty()
                                {
                                    ov.dec_added_pk_all(&pk_cols, &cur);
                                }
                                if let Some(prev) = prev_row {
                                    if !pk_cols.is_empty() {
                                        ov.inc_added_pk_all(&pk_cols, &prev);
                                    }
                                    ov.inserted_rows.insert(local_id, prev);
                                }
                            }
                            TxUpdateUndoEntry::CommittedOverUpdated { key, prev_row } => {
                                if let Some(cur) = ov.updated_rows.remove(&key)
                                    && !pk_cols.is_empty()
                                {
                                    ov.dec_added_pk_all(&pk_cols, &cur);
                                }
                                if !pk_cols.is_empty() {
                                    ov.inc_added_pk_all(&pk_cols, &prev_row);
                                }
                                ov.updated_rows.insert(key, prev_row);
                            }
                            TxUpdateUndoEntry::CommittedFirstUpdate { key, removed_pks } => {
                                if let Some(cur) = ov.updated_rows.remove(&key)
                                    && !pk_cols.is_empty()
                                {
                                    ov.dec_added_pk_all(&pk_cols, &cur);
                                }
                                if !removed_pks.is_empty() {
                                    ov.dec_removed_pk_keys(&removed_pks);
                                }
                            }
                        }
                    }
                }
            }
            TxOverlayUndo::Delete {
                table,
                pk_cols,
                entries,
            } => {
                if let Some(ov) = self.overlays.get_mut(&table) {
                    for entry in entries.into_iter().rev() {
                        match entry {
                            TxDeleteUndoEntry::Staged { local_id, prev_row } => {
                                if !pk_cols.is_empty() {
                                    ov.inc_added_pk_all(&pk_cols, &prev_row);
                                }
                                ov.inserted_rows.insert(local_id, prev_row);
                            }
                            TxDeleteUndoEntry::CommittedWasUpdated {
                                key,
                                prev_row,
                                newly_deleted,
                            } => {
                                if newly_deleted {
                                    ov.deleted_rows.remove(&key);
                                }
                                if !pk_cols.is_empty() {
                                    ov.inc_added_pk_all(&pk_cols, &prev_row);
                                }
                                ov.updated_rows.insert(key, prev_row);
                            }
                            TxDeleteUndoEntry::CommittedFreshDelete { key, removed_pks } => {
                                ov.deleted_rows.remove(&key);
                                if !removed_pks.is_empty() {
                                    ov.dec_removed_pk_keys(&removed_pks);
                                }
                            }
                        }
                    }
                }
            }
            TxOverlayUndo::Truncate {
                table,
                prev_truncated,
                inserted_rows,
                updated_rows,
                deleted_rows,
                added_pk_counts,
                removed_pk_counts,
                added_norm_pk_counts,
                removed_norm_pk_counts,
            } => {
                if let Some(ov) = self.overlays.get_mut(&table) {
                    ov.truncated = prev_truncated;
                    ov.inserted_rows = inserted_rows;
                    ov.updated_rows = updated_rows;
                    ov.deleted_rows = deleted_rows;
                    ov.added_pk_counts = added_pk_counts;
                    ov.removed_pk_counts = removed_pk_counts;
                    ov.added_norm_pk_counts = added_norm_pk_counts;
                    ov.removed_norm_pk_counts = removed_norm_pk_counts;
                }
            }
            TxOverlayUndo::AlterAddColumn {
                table,
                col_name,
                inserted_added_null,
                updated_added_null,
            } => {
                if let Some(ov) = self.overlays.get_mut(&table) {
                    if let Some(pos) = ov.added_columns.iter().rposition(|c| c.name == col_name) {
                        ov.added_columns.remove(pos);
                    }
                    for lid in inserted_added_null {
                        if let Some(r) = ov.inserted_rows.get_mut(&lid) {
                            Arc::make_mut(r).remove(&col_name);
                        }
                    }
                    for key in updated_added_null {
                        if let Some(r) = ov.updated_rows.get_mut(&key) {
                            Arc::make_mut(r).remove(&col_name);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_user_table_constraints_and_tx_savepoint() {
        let mut tbl = UserTable::new(
            "agents".into(),
            vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "INT".into(),
                    primary_key: true,
                    not_null: true,
                },
                ColumnDef {
                    name: "name".into(),
                    col_type: "TEXT".into(),
                    primary_key: false,
                    not_null: true,
                },
            ],
        );
        let mut r1 = BTreeMap::new();
        r1.insert("id".into(), JsonValue::Int(1));
        r1.insert("name".into(), JsonValue::String("Alpha".into()));
        tbl.validate_and_insert(r1.clone()).unwrap();
        // Duplicate PK rejected!
        assert!(tbl.validate_and_insert(r1).is_err());

        let committed = LiveUserTable::from_user_table(tbl);
        let mut tx = TransactionState::new(1);
        let mut r_pre = BTreeMap::new();
        r_pre.insert("id".into(), JsonValue::Int(2));
        r_pre.insert("name".into(), JsonValue::String("Beta".into()));
        let pre_rows = tx
            .stage_insert("agents", Some(&committed), "agents", vec![r_pre])
            .unwrap();
        tx.deltas.push(TxDelta::InsertRows {
            table: "agents".into(),
            rows: pre_rows,
        });
        assert_eq!(
            tx.overlays["agents"]
                .materialize_over_live(Some(&committed))
                .unwrap()
                .rows
                .len(),
            2
        );
        tx.savepoint("sp1").unwrap();

        let mut r_post = BTreeMap::new();
        r_post.insert("id".into(), JsonValue::Int(3));
        r_post.insert("name".into(), JsonValue::String("Gamma".into()));
        let post_rows = tx
            .stage_insert("agents", Some(&committed), "agents", vec![r_post])
            .unwrap();
        tx.deltas.push(TxDelta::InsertRows {
            table: "agents".into(),
            rows: post_rows,
        });
        assert_eq!(
            tx.overlays["agents"]
                .materialize_over_live(Some(&committed))
                .unwrap()
                .rows
                .len(),
            3
        );
        tx.rollback_to_savepoint("sp1").unwrap();
        assert_eq!(tx.deltas.len(), 1);
        let after_rb = tx.overlays["agents"]
            .materialize_over_live(Some(&committed))
            .unwrap();
        assert_eq!(after_rb.rows.len(), 2);
        let ids: Vec<i64> = after_rb
            .rows
            .iter()
            .filter_map(|r| r.get("id").and_then(|v| v.as_i64()))
            .collect();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn test_pk_key_matches_json_value_equality() {
        // 0.0 == -0.0
        assert_eq!(
            PkKey::from_json(&JsonValue::Float(0.0)),
            PkKey::from_json(&JsonValue::Float(-0.0))
        );
        // NaN never equals anything
        assert_eq!(PkKey::from_json(&JsonValue::Float(f64::NAN)), None);
        // +Inf and -Inf remain distinct and self-equal
        let pinf = PkKey::from_json(&JsonValue::Float(f64::INFINITY));
        let ninf = PkKey::from_json(&JsonValue::Float(f64::NEG_INFINITY));
        assert!(pinf.is_some());
        assert!(ninf.is_some());
        assert_ne!(pinf, ninf);
        assert_ne!(pinf, PkKey::from_json(&JsonValue::Null));
        // Int and Float remain distinct
        assert_ne!(
            PkKey::from_json(&JsonValue::Int(1)),
            PkKey::from_json(&JsonValue::Float(1.0))
        );

        let tbl = UserTable::new(
            "floats".into(),
            vec![ColumnDef {
                name: "k".into(),
                col_type: "FLOAT".into(),
                primary_key: true,
                not_null: true,
            }],
        );
        let mut live = LiveUserTable::from_user_table(tbl);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([("k".into(), JsonValue::Float(0.0))])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 1, 1);
        // -0.0 must be rejected as duplicate of 0.0.
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([(
                "k".into(),
                JsonValue::Float(-0.0)
            )])])
            .is_err()
        );
        // Direct / level-2 mode: single NaN, +Inf, -Inf accepted; duplicate NaN and +Inf rejected.
        for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let (rows, nxt) = live
                .prepare_insert_batch(vec![BTreeMap::from([("k".into(), JsonValue::Float(v))])])
                .unwrap();
            live.apply_insert_rows(rows, nxt, 2, 2);
        }
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([(
                "k".into(),
                JsonValue::Float(f64::NAN)
            )])])
            .is_err()
        );
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([(
                "k".into(),
                JsonValue::Float(f64::INFINITY)
            )])])
            .is_err()
        );

        // Level-1 legacy mode: raw JsonValue::PartialEq keeps NaN != NaN so duplicate NaN succeeds.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 33, || {
            let _below = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_RELATIONAL_TYPE_COERCION - 1,
            );
            let (rows, nxt) = live
                .prepare_insert_batch(vec![BTreeMap::from([(
                    "k".into(),
                    JsonValue::Float(f64::NAN),
                )])])
                .unwrap();
            live.apply_insert_rows(rows, nxt, 3, 3);
        });
    }

    #[test]
    fn relational_type_coercion_follows_the_entry_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_RELATIONAL_TYPE_COERCION};

        let make_tbl = || {
            UserTable::new(
                "typed_rel".into(),
                vec![
                    ColumnDef {
                        name: "id".into(),
                        col_type: "INT".into(),
                        primary_key: true,
                        not_null: true,
                    },
                    ColumnDef {
                        name: "v".into(),
                        col_type: "INT".into(),
                        primary_key: false,
                        not_null: false,
                    },
                ],
            )
        };
        let row = |id: JsonValue, v: JsonValue| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), id);
            m.insert("v".into(), v);
            m
        };

        // Direct statement: strict coercion, 1.5 -> 2 rounding, overflow rejected, normalized PK.
        let mut direct = make_tbl();
        direct.validate_and_insert(row(JsonValue::Int(1), JsonValue::Float(1.5))).unwrap();
        assert_eq!(direct.rows[0].get("v"), Some(&JsonValue::Int(2)));
        assert!(direct.validate_and_insert(row(JsonValue::Float(1.0), JsonValue::Int(0))).is_err());
        assert!(direct.validate_and_insert(row(JsonValue::String("1".into()), JsonValue::Int(0))).is_err());
        assert!(direct.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::Int(0))).is_err());
        assert!(direct.validate_and_insert(row(JsonValue::Int(2), JsonValue::String("bad".into()))).is_err());

        // Inside Multi-Raft apply: unstamped or below level keeps legacy raw-JSON behavior;
        // at LEVEL_RELATIONAL_TYPE_COERCION enforces strict coercion.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 31, || {
            let mut unstamped = make_tbl();
            unstamped.validate_and_insert(row(JsonValue::Int(1), JsonValue::String("bad".into()))).unwrap();
            unstamped.validate_and_insert(row(JsonValue::Float(1.0), JsonValue::Int(0))).unwrap();
            assert_eq!(unstamped.rows.len(), 2);

            {
                let _below = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION - 1);
                let mut below = make_tbl();
                below.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::String("bad".into()))).unwrap();
                assert_eq!(below.rows.len(), 1);
            }
            {
                let _adopted = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION);
                let mut adopted = make_tbl();
                adopted.validate_and_insert(row(JsonValue::Int(1), JsonValue::Float(1.5))).unwrap();
                assert_eq!(adopted.rows[0].get("v"), Some(&JsonValue::Int(2)));
                assert!(adopted.validate_and_insert(row(JsonValue::String("1".into()), JsonValue::Int(0))).is_err());
                assert!(adopted.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::Int(0))).is_err());
            }
        });

        // Migration statement outside Raft keeps legacy behavior.
        let _migration = crate::engine::ReplicatedApplyGuard::enter(0);
        let mut mig = make_tbl();
        mig.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::String("legacy".into()))).unwrap();
        assert_eq!(mig.rows.len(), 1);
    }

    #[test]
    fn relational_non_finite_float_persistence_follows_entry_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_RELATIONAL_TYPE_COERCION};

        let make_tbl = || {
            let mut tbl = UserTable::new(
                "nf_rel".into(),
                vec![
                    ColumnDef {
                        name: "id".into(),
                        col_type: "INT".into(),
                        primary_key: true,
                        not_null: true,
                    },
                    ColumnDef {
                        name: "x".into(),
                        col_type: "FLOAT".into(),
                        primary_key: false,
                        not_null: false,
                    },
                ],
            );
            for (id, val) in [
                (1, JsonValue::Float(f64::NAN)),
                (2, JsonValue::Float(f64::INFINITY)),
                (3, JsonValue::Float(f64::NEG_INFINITY)),
                (4, JsonValue::Float(1.5)),
            ] {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::Int(id));
                m.insert("x".into(), val);
                tbl.rows.push(m);
            }
            tbl
        };

        // Direct encoding writes the non_finite_floats side list and restores IEEE specials.
        let direct_bytes = make_tbl().encode_bin();
        assert!(
            std::str::from_utf8(&direct_bytes)
                .unwrap()
                .contains("non_finite_floats")
        );
        let direct_reloaded = UserTable::decode_bin(&direct_bytes).unwrap();
        assert!(matches!(direct_reloaded.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(direct_reloaded.rows[1]["x"], JsonValue::Float(f64::INFINITY));
        assert_eq!(direct_reloaded.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(direct_reloaded.rows[3]["x"], JsonValue::Float(1.5));

        // Inside Multi-Raft apply: unstamped and level-1 entries omit the side list on encode
        // (matching earlier releases that serialize non-finite floats as JSON null), while
        // level-2 entries write it. Decode always restores any side list present in stored bytes.
        let mut unstamped_bytes = Vec::new();
        let mut lvl1_bytes = Vec::new();
        let mut lvl2_bytes = Vec::new();
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 32, || {
            unstamped_bytes = make_tbl().encode_bin();
            assert!(
                !std::str::from_utf8(&unstamped_bytes)
                    .unwrap()
                    .contains("non_finite_floats"),
                "unstamped Multi-Raft encode_bin must omit non_finite_floats"
            );
            {
                let _below = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION - 1);
                lvl1_bytes = make_tbl().encode_bin();
                assert!(
                    !std::str::from_utf8(&lvl1_bytes)
                        .unwrap()
                        .contains("non_finite_floats"),
                    "level-1 encode_bin must omit non_finite_floats"
                );
                // Decode follows the stored bytes, never dropping an existing side list.
                let from_direct_at_lvl1 = UserTable::decode_bin(&direct_bytes).unwrap();
                assert!(matches!(from_direct_at_lvl1.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
                assert_eq!(from_direct_at_lvl1.rows[1]["x"], JsonValue::Float(f64::INFINITY));
                assert_eq!(from_direct_at_lvl1.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
                assert_eq!(from_direct_at_lvl1.rows[3]["x"], JsonValue::Float(1.5));
            }
            {
                let _adopted = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION);
                lvl2_bytes = make_tbl().encode_bin();
                assert!(
                    std::str::from_utf8(&lvl2_bytes)
                        .unwrap()
                        .contains("non_finite_floats"),
                    "level-2 encode_bin must write non_finite_floats"
                );
            }
        });

        // Subsequent direct reads see NULL for unstamped/level-1 bytes and IEEE specials for level-2.
        for bytes in [&unstamped_bytes, &lvl1_bytes] {
            let reloaded = UserTable::decode_bin(bytes).unwrap();
            assert_eq!(reloaded.rows[0]["x"], JsonValue::Null);
            assert_eq!(reloaded.rows[1]["x"], JsonValue::Null);
            assert_eq!(reloaded.rows[2]["x"], JsonValue::Null);
            assert_eq!(reloaded.rows[3]["x"], JsonValue::Float(1.5));
        }

        let reloaded_lvl2 = UserTable::decode_bin(&lvl2_bytes).unwrap();
        assert!(matches!(reloaded_lvl2.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(reloaded_lvl2.rows[1]["x"], JsonValue::Float(f64::INFINITY));
        assert_eq!(reloaded_lvl2.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(reloaded_lvl2.rows[3]["x"], JsonValue::Float(1.5));

        // Single-node migration (ReplicatedApplyGuard outside Multi-Raft) preserves existing
        // non-finite floats across both decode and encode.
        let mig_bytes = {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            let decoded = UserTable::decode_bin(&direct_bytes).unwrap();
            assert!(matches!(decoded.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
            assert_eq!(decoded.rows[1]["x"], JsonValue::Float(f64::INFINITY));
            assert_eq!(decoded.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
            decoded.encode_bin()
        };
        let reloaded_mig = UserTable::decode_bin(&mig_bytes).unwrap();
        assert!(matches!(reloaded_mig.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(reloaded_mig.rows[1]["x"], JsonValue::Float(f64::INFINITY));
        assert_eq!(reloaded_mig.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(reloaded_mig.rows[3]["x"], JsonValue::Float(1.5));
    }

    #[test]
    fn relational_float_specials_exact_numeric_and_legacy_dup_pk_update() {
        // 1. FLOAT / REAL / DOUBLE store and persist actual IEEE NaN and ±Infinity values.
        let mut f_tbl = UserTable::new(
            "floats_rel".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "x".into(), col_type: "FLOAT".into(), primary_key: false, not_null: true },
                ColumnDef { name: "y".into(), col_type: "DOUBLE PRECISION".into(), primary_key: false, not_null: false },
            ],
        );
        let mut r1 = BTreeMap::new();
        r1.insert("id".into(), JsonValue::Int(1));
        r1.insert("x".into(), JsonValue::String("NaN".into()));
        r1.insert("y".into(), JsonValue::String("Infinity".into()));
        f_tbl.validate_and_insert(r1).unwrap();

        let mut r2 = BTreeMap::new();
        r2.insert("id".into(), JsonValue::Int(2));
        r2.insert("x".into(), JsonValue::String("-inf".into()));
        r2.insert("y".into(), JsonValue::Float(f64::NEG_INFINITY));
        f_tbl.validate_and_insert(r2).unwrap();

        let reloaded = UserTable::decode_bin(&f_tbl.encode_bin()).unwrap();
        assert!(matches!(reloaded.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(reloaded.rows[0]["y"], JsonValue::Float(f64::INFINITY));
        assert_eq!(reloaded.rows[1]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(reloaded.rows[1]["y"], JsonValue::Float(f64::NEG_INFINITY));

        // 2. NUMERIC / DECIMAL preserve exact precision and non-finite specials across encode/decode.
        let mut n_tbl = UserTable::new(
            "num_rel".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "amount".into(), col_type: "NUMERIC".into(), primary_key: false, not_null: false },
            ],
        );
        let mut nr1 = BTreeMap::new();
        nr1.insert("id".into(), JsonValue::Int(1));
        nr1.insert("amount".into(), JsonValue::Int(9_007_199_254_740_993));
        n_tbl.validate_and_insert(nr1).unwrap();
        assert_eq!(n_tbl.rows[0]["amount"], JsonValue::Int(9_007_199_254_740_993));

        let mut nr2 = BTreeMap::new();
        nr2.insert("id".into(), JsonValue::Int(2));
        nr2.insert("amount".into(), JsonValue::String("12345678901234567.25".into()));
        n_tbl.validate_and_insert(nr2).unwrap();
        assert_eq!(
            n_tbl.rows[1]["amount"],
            JsonValue::String("12345678901234567.25".into())
        );

        let mut nr3 = BTreeMap::new();
        nr3.insert("id".into(), JsonValue::Int(3));
        nr3.insert("amount".into(), JsonValue::Float(f64::NAN));
        n_tbl.validate_and_insert(nr3).unwrap();
        let n_reloaded = UserTable::decode_bin(&n_tbl.encode_bin()).unwrap();
        assert_eq!(n_reloaded.rows[2]["amount"], JsonValue::String("NaN".into()));

        let mut bad_num = BTreeMap::new();
        bad_num.insert("id".into(), JsonValue::Int(4));
        bad_num.insert("amount".into(), JsonValue::String("not-a-number".into()));
        assert!(n_tbl.validate_and_insert(bad_num).is_err());

        // 3. Upgraded table with legacy duplicate PKs (1, 1.0, "1") permits non-PK UPDATEs across
        //    all three duplicate rows, while rejecting any PK-changing collision (single- or multi-row).
        let mut legacy = UserTable::new(
            "legacy_pk".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "note".into(), col_type: "TEXT".into(), primary_key: false, not_null: false },
            ],
        );
        let mk = |id: JsonValue, note: &str| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), id);
            m.insert("note".into(), JsonValue::String(note.into()));
            m
        };
        legacy.rows = vec![
            mk(JsonValue::Int(1), "a"),
            mk(JsonValue::Float(1.0), "b"),
            mk(JsonValue::String("1".into()), "c"),
            mk(JsonValue::Int(2), "keep"),
        ];
        let rows = legacy.rows.clone();
        legacy.validate_and_replace_rows(rows, &[], &["note"]).unwrap();
        // Unrelated UPDATE on row 3 (id=2) succeeds despite legacy duplicates at 0..3.
        let mut rows = legacy.rows.clone();
        rows[3].insert("note".into(), JsonValue::String("updated".into()));
        legacy.validate_and_replace_rows(rows, &[3], &["note"]).unwrap();
        assert_eq!(legacy.rows[3]["note"], JsonValue::String("updated".into()));
        // Updating all three legacy duplicate rows (1, 1.0, '1') without changing their PK succeeds.
        let mut rows = legacy.rows.clone();
        rows[0].insert("note".into(), JsonValue::String("a2".into()));
        rows[1].insert("note".into(), JsonValue::String("b2".into()));
        rows[2].insert("note".into(), JsonValue::String("c2".into()));
        legacy.validate_and_replace_rows(rows, &[0, 1, 2], &["note"]).unwrap();
        assert_eq!(legacy.rows[0]["note"], JsonValue::String("a2".into()));
        assert_eq!(legacy.rows[1]["note"], JsonValue::String("b2".into()));
        assert_eq!(legacy.rows[2]["note"], JsonValue::String("c2".into()));
        // Single-row PK collision rejected.
        let mut colliding = legacy.rows.clone();
        colliding[3].insert("id".into(), JsonValue::Int(1));
        assert!(legacy.validate_and_replace_rows(colliding, &[3], &["id"]).is_err());
        // Multi-row UPDATE setting id=1 across all four rows (including kept id=1 rows) MUST fail!
        let mut multi_colliding = legacy.rows.clone();
        for row in &mut multi_colliding {
            row.insert("id".into(), JsonValue::Int(1));
        }
        assert!(legacy.validate_and_replace_rows(multi_colliding, &[0, 1, 2, 3], &["id"]).is_err());

        // Clean table multi-row UPDATE setting id=5 over {5, 6} MUST fail!
        let mut clean = UserTable::new(
            "clean_pk".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "note".into(), col_type: "TEXT".into(), primary_key: false, not_null: false },
            ],
        );
        clean.validate_and_insert(mk(JsonValue::Int(5), "five")).unwrap();
        clean.validate_and_insert(mk(JsonValue::Int(6), "six")).unwrap();
        let mut set_five = clean.rows.clone();
        set_five[0].insert("id".into(), JsonValue::Int(5));
        set_five[1].insert("id".into(), JsonValue::Int(5));
        assert!(clean.validate_and_replace_rows(set_five, &[0, 1], &["id"]).is_err());
    }

    #[test]
    fn test_composite_pk_columns_validated_independently() {
        let tbl = UserTable::new(
            "pair".into(),
            vec![
                ColumnDef {
                    name: "a".into(),
                    col_type: "INT".into(),
                    primary_key: true,
                    not_null: true,
                },
                ColumnDef {
                    name: "b".into(),
                    col_type: "INT".into(),
                    primary_key: true,
                    not_null: true,
                },
            ],
        );
        let mut live = LiveUserTable::from_user_table(tbl);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(5)),
                ("b".into(), JsonValue::Int(5)),
            ])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 1, 1);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(1)),
                ("b".into(), JsonValue::Int(10)),
            ])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 2, 2);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(2)),
                ("b".into(), JsonValue::Int(1)),
            ])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 3, 3);
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(3)),
                ("b".into(), JsonValue::Int(10)),
            ])])
            .is_err()
        );
    }

    #[test]
    fn test_user_table_wal_record_roundtrip() {
        let ops = vec![
            UserTableWalRecord::new(
                0,
                100,
                UserTableDeltaOp::CreateTable {
                    table: "big".into(),
                    columns: vec![ColumnDef {
                        name: "id".into(),
                        col_type: "INT".into(),
                        primary_key: true,
                        not_null: true,
                    }],
                    created_ns: 100,
                },
            ),
            UserTableWalRecord::new(
                7,
                101,
                UserTableDeltaOp::InsertRows {
                    table: "big".into(),
                    rows: vec![BTreeMap::from([
                        ("_rowid".into(), JsonValue::Int(1)),
                        ("id".into(), JsonValue::Int(42)),
                    ])],
                    next_rowid: 2,
                },
            ),
            UserTableWalRecord::new(
                7,
                102,
                UserTableDeltaOp::UpdateRows {
                    table: "big".into(),
                    rows: vec![(
                        1,
                        BTreeMap::from([
                            ("_rowid".into(), JsonValue::Int(1)),
                            ("id".into(), JsonValue::Int(43)),
                        ]),
                    )],
                    positions: None,
                },
            ),
            UserTableWalRecord::new(
                7,
                103,
                UserTableDeltaOp::UpdateRows {
                    table: "big".into(),
                    rows: vec![(
                        1,
                        BTreeMap::from([
                            ("_rowid".into(), JsonValue::Int(1)),
                            ("id".into(), JsonValue::Int(44)),
                        ]),
                    )],
                    positions: Some(vec![0]),
                },
            ),
            UserTableWalRecord::new(
                7,
                104,
                UserTableDeltaOp::DeleteRows {
                    table: "big".into(),
                    rowids: vec![1],
                    positions: None,
                },
            ),
            UserTableWalRecord::new(
                7,
                105,
                UserTableDeltaOp::DeleteRows {
                    table: "big".into(),
                    rowids: vec![1],
                    positions: Some(vec![2]),
                },
            ),
            UserTableWalRecord::new(7, 106, UserTableDeltaOp::CommitTx),
            UserTableWalRecord::new(8, 107, UserTableDeltaOp::RollbackTx),
            UserTableWalRecord::new(
                0,
                108,
                UserTableDeltaOp::InsertRows {
                    table: "big".into(),
                    rows: vec![BTreeMap::from([
                        ("_rowid".into(), JsonValue::Int(2)),
                        ("id".into(), JsonValue::Int(45)),
                    ])],
                    next_rowid: 3,
                },
            )
            .with_origin_lsn(9876),
        ];
        for rec in ops {
            let bytes = rec.encode_bin();
            let decoded = UserTableWalRecord::decode_bin(&bytes).unwrap();
            assert_eq!(decoded, rec);
        }
    }

    #[test]
    fn test_explicit_rowid_preserves_next_rowid_parity() {
        let cols = vec![ColumnDef {
            name: "id".into(),
            col_type: "INT".into(),
            primary_key: true,
            not_null: true,
        }];
        let mut live = LiveUserTable::from_user_table(UserTable::new("t".into(), cols));
        let (prep1, next1) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("_rowid".into(), JsonValue::Int(1000)),
                ("id".into(), JsonValue::Int(5)),
            ])])
            .unwrap();
        assert_eq!(next1, 2);
        live.apply_insert_rows(prep1, next1, 10, 1);
        assert_eq!(live.table.next_rowid, 2);

        let (prep2, next2) = live
            .prepare_insert_batch(vec![BTreeMap::from([("id".into(), JsonValue::Int(6))])])
            .unwrap();
        assert_eq!(prep2[0].get("_rowid"), Some(&JsonValue::Int(2)));
        assert_eq!(next2, 3);
        live.apply_insert_rows(prep2, next2, 11, 2);
        assert_eq!(live.table.next_rowid, 3);

        // Reloading via from_user_table must not raise next_rowid to 1001.
        let reloaded = LiveUserTable::from_user_table(live.table.clone());
        assert_eq!(reloaded.table.next_rowid, 3);
    }
}

#[cfg(test)]
thread_local! {
    static USER_TABLE_SNAPSHOT_ENCODE_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_user_table_snapshot_encode_bytes() {
    USER_TABLE_SNAPSHOT_ENCODE_BYTES.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn get_user_table_snapshot_encode_bytes() -> u64 {
    USER_TABLE_SNAPSHOT_ENCODE_BYTES.with(|c| c.get())
}

#[cfg(test)]
fn add_user_table_snapshot_encode_bytes(n: usize) {
    USER_TABLE_SNAPSHOT_ENCODE_BYTES.with(|c| c.set(c.get().saturating_add(n as u64)));
}
