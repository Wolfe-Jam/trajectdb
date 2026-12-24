//! ClickHouse-compatible In-Memory Dictionaries (`CREATE DICTIONARY`,
//! `dictGet`, `dictGetOrDefault`, `dictHas`, `RELOAD DICTIONARY`,
//! `DROP DICTIONARY`) persisted atomically to `<data_dir>/dictionaries/<name>.json`.
//!
//! Hardened for production multi-tenant deployments:
//! - Multi-tenant ownership (`owner_role`, `tenant_scope`) + `check_owner_access` (P0 #6)
//! - Admin-gated `FILE` (`JsonFile`) dictionaries with canonicalized allowlist,
//!   `is_file()` device/FIFO rejection, `MAX_DICT_FILE_BYTES = 32 MiB` bounded reads
//!   via `Read::take(limit + 1)` executed OUTSIDE the store write lock (P0 #8)
//! - `LIFETIME` TTL auto-refresh (`last_loaded_epoch_secs`)
//! - Per-dictionary and per-row tenant RLS filtering (`dict_get_scoped`,
//!   `dict_get_or_default_scoped`, `dict_has_scoped`, `reload_dictionary_from_table_scoped`)
//! - Single-file corrupt quarantine on startup so one bad file never bricks DB open.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::security::{GrantedRole, RlsPolicy};
use crate::storage::custom_tables::{
    atomic_write_bytes, check_create_owner, check_owner_access, quarantine_corrupt_file,
    remove_file_if_exists, validate_identifier, CustomTableStore,
};

/// Ownership, schema, and unique identity metadata for a custom table backing a dictionary source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTableMeta {
    pub owner_role: Option<String>,
    pub tenant_scope: Option<String>,
    pub declared_columns_lower: HashSet<String>,
    pub allow_extra_columns: bool,
    pub table_uuid: String,
    pub created_ns: u64,
}

impl SourceTableMeta {
    /// Stable identity string disambiguating `DROP TABLE` + `CREATE TABLE` recreations under the
    /// same table name (even on legacy pre-UUID metadata via `created_ns`).
    pub fn identity(&self) -> String {
        source_table_identity(&self.table_uuid, self.created_ns)
    }
}

#[inline]
fn source_table_identity(table_uuid: &str, created_ns: u64) -> String {
    if !table_uuid.is_empty() {
        table_uuid.to_string()
    } else {
        format!("legacy:{created_ns}")
    }
}

/// Sentinel identity recorded when a backing source table is dropped or renamed so stale cached
/// dictionary rows can never be re-exposed if a different table is created under the same name.
const INVALIDATED_SOURCE_IDENTITY: &str = "__invalidated__";

/// Caller RBAC + RLS authorization snapshot for dictionary reads (`dictGet*`, `dictHas`).
///
/// Captured once per query from the auth cache so per-row lookups take no database locks
/// and enforce source-table `SELECT` grants, dictionary/source ownership, and row policies.
/// Source-table metadata is populated lazily on first dictionary access (or warmed ahead of
/// DML write locks via [`Self::warm_source_table_meta`]).
pub struct DictReadScope {
    pub role_name: String,
    pub is_superuser: bool,
    pub is_admin: bool,
    pub tenant_scope: Option<String>,
    pub grants: Arc<GrantedRole>,
    /// Active RLS policies bound to this role (table-specific, `spans`, and wildcard `*`).
    pub rls_policies: Vec<RlsPolicy>,
    source_table_meta: OnceLock<HashMap<String, SourceTableMeta>>,
    custom_tables: Option<Arc<CustomTableStore>>,
}

impl DictReadScope {
    pub fn new(
        role_name: String,
        is_superuser: bool,
        is_admin: bool,
        tenant_scope: Option<String>,
        grants: Arc<GrantedRole>,
        rls_policies: Vec<RlsPolicy>,
        custom_tables: Option<Arc<CustomTableStore>>,
    ) -> Self {
        Self {
            role_name,
            is_superuser,
            is_admin,
            tenant_scope,
            grants,
            rls_policies,
            source_table_meta: OnceLock::new(),
            custom_tables,
        }
    }

    #[cfg(test)]
    fn with_static_meta(
        role_name: String,
        is_superuser: bool,
        is_admin: bool,
        tenant_scope: Option<String>,
        grants: Arc<GrantedRole>,
        rls_policies: Vec<RlsPolicy>,
        meta: HashMap<String, SourceTableMeta>,
    ) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(meta);
        Self {
            role_name,
            is_superuser,
            is_admin,
            tenant_scope,
            grants,
            rls_policies,
            source_table_meta: cell,
            custom_tables: None,
        }
    }

    /// Populate the source-table metadata cache eagerly (call before entering DML table write locks).
    pub fn warm_source_table_meta(&self) {
        let _ = self.source_table_meta_map();
    }

    fn source_table_meta_map(&self) -> &HashMap<String, SourceTableMeta> {
        self.source_table_meta.get_or_init(|| {
            self.custom_tables
                .as_ref()
                .and_then(|ct| ct.source_table_meta_snapshot().ok())
                .unwrap_or_default()
        })
    }

    fn source_table_meta(&self, table_low: &str) -> Option<&SourceTableMeta> {
        self.source_table_meta_map().get(table_low)
    }
}

#[inline]
fn dict_read_denied(role_name: &str, dict_name: &str) -> DbError {
    DbError::PermissionDenied(format!(
        "permission denied for role '{role_name}' on dictionary '{dict_name}'"
    ))
}

/// Maximum file size permitted for `FILE` (`JsonFile`) dictionary sources (32 MiB, P0 #8).
pub const MAX_DICT_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum distinct undeclared source column names tracked per table-backed dictionary for
/// `ON spans` policy matching. Exceeding this cap marks the dictionary overflowed (fail-closed).
const MAX_OBSERVED_EXTRA_COLS: usize = 1024;

/// ClickHouse dictionary memory layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DictionaryLayout {
    /// Single unsigned integer primary key (`LAYOUT(FLAT())`).
    Flat,
    /// Single primary key in an O(1) hash table (`LAYOUT(HASHED())`).
    Hashed,
    /// Single or composite primary key in a hash table (`LAYOUT(COMPLEX_KEY_HASHED())`).
    ComplexKeyHashed,
}

impl DictionaryLayout {
    pub fn as_str(&self) -> &'static str {
        match self {
            DictionaryLayout::Flat => "FLAT",
            DictionaryLayout::Hashed => "HASHED",
            DictionaryLayout::ComplexKeyHashed => "COMPLEX_KEY_HASHED",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "FLAT" => Ok(DictionaryLayout::Flat),
            "HASHED" => Ok(DictionaryLayout::Hashed),
            "COMPLEX_KEY_HASHED" | "COMPLEXKEYHASHED" => Ok(DictionaryLayout::ComplexKeyHashed),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported dictionary layout '{other}'"
            ))),
        }
    }
}

/// Attribute data type inside a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictionaryAttrType {
    String,
    Int64,
    UInt64,
    Float64,
    Bool,
    DateTime64,
    Uuid,
    Nullable(Box<DictionaryAttrType>),
}

impl DictionaryAttrType {
    pub fn as_ch_str(&self) -> String {
        match self {
            DictionaryAttrType::String => "String".into(),
            DictionaryAttrType::Int64 => "Int64".into(),
            DictionaryAttrType::UInt64 => "UInt64".into(),
            DictionaryAttrType::Float64 => "Float64".into(),
            DictionaryAttrType::Bool => "Bool".into(),
            DictionaryAttrType::DateTime64 => "DateTime64(6)".into(),
            DictionaryAttrType::Uuid => "UUID".into(),
            DictionaryAttrType::Nullable(inner) => format!("Nullable({})", inner.as_ch_str()),
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.len() > 10 && s[..8].eq_ignore_ascii_case("nullable") {
            let rest = s[8..].trim();
            if rest.starts_with('(') && rest.ends_with(')') {
                return Ok(DictionaryAttrType::Nullable(Box::new(Self::parse(
                    &rest[1..rest.len() - 1],
                )?)));
            }
        }
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("datetime") {
            return Ok(DictionaryAttrType::DateTime64);
        }
        match lower.as_str() {
            "string" | "text" => Ok(DictionaryAttrType::String),
            "uuid" => Ok(DictionaryAttrType::Uuid),
            "int8" | "int16" | "int32" | "int64" | "int" => Ok(DictionaryAttrType::Int64),
            "uint8" | "uint16" | "uint32" | "uint64" => Ok(DictionaryAttrType::UInt64),
            "float32" | "float64" | "float" | "double" => Ok(DictionaryAttrType::Float64),
            "bool" | "boolean" => Ok(DictionaryAttrType::Bool),
            _ => Err(DbError::InvalidArgument(format!(
                "unsupported dictionary attribute type '{s}'"
            ))),
        }
    }

    pub fn is_nullable(&self) -> bool {
        matches!(self, DictionaryAttrType::Nullable(_))
    }

    pub fn is_datetime(&self) -> bool {
        match self {
            DictionaryAttrType::DateTime64 => true,
            DictionaryAttrType::Nullable(inner) => inner.is_datetime(),
            _ => false,
        }
    }

    pub(crate) fn coerce(&self, v: &JsonValue) -> DictValue {
        if matches!(v, JsonValue::Null) {
            return DictValue::Null;
        }
        match self {
            DictionaryAttrType::Nullable(inner) => inner.coerce(v),
            DictionaryAttrType::String | DictionaryAttrType::Uuid => match v {
                JsonValue::String(s) => DictValue::String(s.clone()),
                other => DictValue::String(other.to_canonical_string()),
            },
            DictionaryAttrType::Int64 => {
                if crate::cluster::apply_level::dict_replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
                ) {
                    v.as_i64()
                        .map(DictValue::Int64)
                        .unwrap_or_else(|| DictValue::String(v.to_canonical_string()))
                } else {
                    match v {
                        JsonValue::Int(i) => DictValue::Int64(*i),
                        JsonValue::Float(f) if f.is_finite() => DictValue::Int64(*f as i64),
                        JsonValue::String(s) => s
                            .trim()
                            .parse::<i64>()
                            .map(DictValue::Int64)
                            .unwrap_or_else(|_| DictValue::String(s.clone())),
                        other => other
                            .as_i64()
                            .map(DictValue::Int64)
                            .unwrap_or_else(|| DictValue::String(other.to_canonical_string())),
                    }
                }
            }
            DictionaryAttrType::DateTime64 => {
                if crate::cluster::apply_level::dict_replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
                ) {
                    v.as_i64()
                        .map(DictValue::Int64)
                        .unwrap_or_else(|| DictValue::String(v.to_canonical_string()))
                } else {
                    match v {
                        JsonValue::Int(i) => DictValue::Int64(*i),
                        JsonValue::Float(f) if f.is_finite() => DictValue::Int64(*f as i64),
                        JsonValue::String(s) => {
                            let clean = unwrap_legacy_quoted_str(s);
                            if let Ok(i) = clean.trim().parse::<i64>() {
                                DictValue::Int64(i)
                            } else {
                                DictValue::String(clean)
                            }
                        }
                        other => other
                            .as_i64()
                            .map(DictValue::Int64)
                            .unwrap_or_else(|| DictValue::String(other.to_canonical_string())),
                    }
                }
            }
            DictionaryAttrType::UInt64 => v
                .as_u64()
                .map(DictValue::UInt64)
                .unwrap_or(DictValue::UInt64(0)),
            DictionaryAttrType::Float64 => v
                .as_f64()
                .filter(|f| f.is_finite())
                .map(DictValue::Float64)
                .unwrap_or(DictValue::Float64(0.0)),
            DictionaryAttrType::Bool => match v {
                JsonValue::Bool(b) => DictValue::Bool(*b),
                JsonValue::Int(i) => DictValue::Bool(*i != 0),
                JsonValue::String(s) => {
                    DictValue::Bool(s == "1" || s.eq_ignore_ascii_case("true"))
                }
                _ => DictValue::Bool(false),
            },
        }
    }

    /// Coerce a persisted or snapshot-imported JSON value using `dev`'s open/import coercion
    /// rules without applying level-2 coercions (`Float(1.5) -> Int64(1)`, trimming `" 42 "`, or
    /// unwrapping legacy quoted `DateTime64` strings) and without re-quoting already-stored
    /// `String` values on `Int64`/`DateTime64` attributes across restarts.
    pub(crate) fn coerce_persisted(&self, v: &JsonValue) -> DictValue {
        if matches!(v, JsonValue::Null) {
            return DictValue::Null;
        }
        match self {
            DictionaryAttrType::Nullable(inner) => inner.coerce_persisted(v),
            DictionaryAttrType::String | DictionaryAttrType::Uuid => match v {
                JsonValue::String(s) => DictValue::String(s.clone()),
                other => DictValue::String(other.to_canonical_string()),
            },
            DictionaryAttrType::Int64 | DictionaryAttrType::DateTime64 => match v {
                JsonValue::String(s) => s
                    .parse::<i64>()
                    .map(DictValue::Int64)
                    .unwrap_or_else(|_| DictValue::String(s.clone())),
                other => other
                    .as_i64()
                    .map(DictValue::Int64)
                    .unwrap_or_else(|| DictValue::String(other.to_canonical_string())),
            },
            DictionaryAttrType::UInt64 => v
                .as_u64()
                .map(DictValue::UInt64)
                .unwrap_or(DictValue::UInt64(0)),
            DictionaryAttrType::Float64 => v
                .as_f64()
                .filter(|f| f.is_finite())
                .map(DictValue::Float64)
                .unwrap_or(DictValue::Float64(0.0)),
            DictionaryAttrType::Bool => match v {
                JsonValue::Bool(b) => DictValue::Bool(*b),
                JsonValue::Int(i) => DictValue::Bool(*i != 0),
                JsonValue::String(s) => {
                    DictValue::Bool(s == "1" || s.eq_ignore_ascii_case("true"))
                }
                _ => DictValue::Bool(false),
            },
        }
    }
}

/// Normalize a stored attribute value on read when level-2 semantics apply: unwraps legacy
/// nested JSON-encoded string quotes on `DateTime64` attributes without mutating persisted or
/// snapshot-imported rows at open or import time.
pub(crate) fn normalize_attr_value_for_read(
    attr_type: &DictionaryAttrType,
    val: DictValue,
) -> DictValue {
    if attr_type.is_datetime()
        && !crate::cluster::apply_level::dict_replicated_apply_below(
            crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
        )
        && let DictValue::String(ref s) = val
    {
        let clean = unwrap_legacy_quoted_str(s);
        if let Ok(i) = clean.trim().parse::<i64>() {
            return DictValue::Int64(i);
        }
        return DictValue::String(clean);
    }
    val
}

/// Unwrap legacy nested JSON-encoded string layers (e.g. `"\"2026-04-19 12:34:56.789\""`
/// or `"\"\\\"2026-04-19...\\\"\""`) produced by older builds that serialized string
/// `DateTime64` values with `JsonValue::to_canonical_string()`.
fn unwrap_legacy_quoted_str(s: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..16 {
        let trimmed = cur.trim();
        if trimmed.len() >= 2
            && trimmed.starts_with('"')
            && trimmed.ends_with('"')
            && let Ok(JsonValue::String(inner)) = json::parse(trimmed)
        {
            cur = inner;
            continue;
        }
        break;
    }
    cur
}

/// Extract fractional second precision (0..=9) from a ClickHouse `DateTime` / `DateTime64`
/// (optionally wrapped in `Nullable(...)`) type string.
pub(crate) fn parse_datetime_precision(raw: &str) -> Option<u8> {
    let mut s = raw.trim();
    if s.len() > 10 && s[..8].eq_ignore_ascii_case("nullable") {
        let rest = s[8..].trim();
        if rest.starts_with('(') && rest.ends_with(')') {
            s = rest[1..rest.len() - 1].trim();
        }
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("datetime64") {
        if let Some(open) = s.find('(')
            && let Some(close) = s.rfind(')')
            && close > open
        {
            let inner = &s[open + 1..close];
            let first = inner.split(',').next().unwrap_or("").trim();
            if let Ok(p) = first.parse::<u8>() {
                return Some(p.min(9));
            }
        }
        return Some(6);
    }
    if lower.starts_with("datetime") {
        return Some(0);
    }
    None
}

/// Precision specification for a dictionary `DateTime` / `DateTime64(p)` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttrDatetimePrecision {
    /// Explicitly declared precision (`0..=9`) from the attribute definition.
    Explicit(u8),
    /// Legacy `v1.12.0` definition persisted as `"DateTime64(6)"` without `"datetime_precision"`.
    /// Precision is derived deterministically from each read value itself (never from other rows
    /// or load history).
    LegacyFromValue,
}

/// Infer fractional second precision (`0..=9`) from an unwrapped timestamp string such as
/// `"2026-04-19 12:34:56.789"`, `"2026-04-19T12:34:56Z"`, or `"2026-04-19 12:34:56"`.
fn parse_datetime_frac_digits(raw: &str) -> Option<u8> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 19
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || bytes[4] != b'-'
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || bytes[7] != b'-'
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
        || !matches!(bytes[10], b' ' | b'T' | b't')
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || bytes[13] != b':'
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || bytes[16] != b':'
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        Some((frac_len.min(9)) as u8)
    } else {
        Some(0)
    }
}

/// Infer epoch precision (`0`, `3`, `6`, `9`) from a stored integer timestamp magnitude.
fn infer_epoch_int_precision(val: i64) -> Option<u8> {
    let abs = val.unsigned_abs();
    if abs == 0 {
        None
    } else if abs < 100_000_000_000 {
        Some(0)
    } else if abs < 100_000_000_000_000 {
        Some(3)
    } else if abs < 100_000_000_000_000_000 {
        Some(6)
    } else {
        Some(9)
    }
}

/// Deterministically resolve the `DateTime64` precision for a single read value.
/// For explicitly typed attributes (`Explicit(p)`), always returns `p`.
/// For legacy `v1.12.0` definitions (`LegacyFromValue`), derives precision solely from `raw`
/// itself so every replica computes the exact same result regardless of other rows or load order.
pub(crate) fn resolve_datetime_precision_for_value(
    spec: AttrDatetimePrecision,
    raw: &JsonValue,
) -> u8 {
    match spec {
        AttrDatetimePrecision::Explicit(p) => p.min(9),
        AttrDatetimePrecision::LegacyFromValue => match raw {
            JsonValue::String(s) => {
                let clean = unwrap_legacy_quoted_str(s);
                if let Some(p) = parse_datetime_frac_digits(&clean) {
                    p
                } else if let Ok(i) = clean.trim().parse::<i64>() {
                    infer_epoch_int_precision(i).unwrap_or(6)
                } else {
                    6
                }
            }
            JsonValue::Int(i) => infer_epoch_int_precision(*i).unwrap_or(6),
            JsonValue::Float(f) if f.is_finite() => {
                infer_epoch_int_precision(*f as i64).unwrap_or(6)
            }
            _ => 6,
        },
    }
}

/// Typed value stored in or returned from a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq)]
pub enum DictValue {
    Null,
    String(String),
    Int64(i64),
    UInt64(u64),
    Float64(f64),
    Bool(bool),
}

impl DictValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            DictValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            DictValue::Int64(i) => Some(*i),
            DictValue::UInt64(u) => i64::try_from(*u).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            DictValue::UInt64(u) => Some(*u),
            DictValue::Int64(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            DictValue::Float64(f) => Some(*f),
            DictValue::Int64(i) => Some(*i as f64),
            DictValue::UInt64(u) => Some(*u as f64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            DictValue::Bool(b) => Some(*b),
            DictValue::Int64(i) => Some(*i != 0),
            DictValue::UInt64(u) => Some(*u != 0),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, DictValue::Null)
    }

    pub fn to_key_string(&self) -> String {
        match self {
            DictValue::Null => String::new(),
            DictValue::String(s) => s.clone(),
            DictValue::Int64(i) => i.to_string(),
            DictValue::UInt64(u) => u.to_string(),
            DictValue::Float64(f) => format!("{f}"),
            DictValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            DictValue::Null => JsonValue::Null,
            DictValue::String(s) => JsonValue::String(s.clone()),
            DictValue::Int64(i) => JsonValue::Int(*i),
            DictValue::UInt64(u) => {
                if *u <= i64::MAX as u64 {
                    JsonValue::Int(*u as i64)
                } else {
                    JsonValue::String(u.to_string())
                }
            }
            DictValue::Float64(f) => JsonValue::Float(*f),
            DictValue::Bool(b) => JsonValue::Bool(*b),
        }
    }

    pub fn from_json(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => DictValue::Null,
            JsonValue::Bool(b) => DictValue::Bool(*b),
            JsonValue::Int(i) => DictValue::Int64(*i),
            JsonValue::Float(f) => DictValue::Float64(*f),
            JsonValue::String(s) => DictValue::String(s.clone()),
            other => DictValue::String(other.to_canonical_string()),
        }
    }
}

/// Lookup key passed to `dict_get`, `dict_get_or_default`, and `dict_has`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DictKey {
    Single(String),
    Complex(Vec<String>),
}

impl DictKey {
    pub fn single(k: impl Into<String>) -> Self {
        DictKey::Single(k.into())
    }

    pub fn from_u64(k: u64) -> Self {
        DictKey::Single(k.to_string())
    }

    pub fn complex<I, S>(parts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        DictKey::Complex(parts.into_iter().map(Into::into).collect())
    }
}

/// Attribute declaration inside a [`DictionaryDef`].
#[derive(Debug, Clone, PartialEq)]
pub struct DictionaryAttrDef {
    pub name: String,
    pub attr_type: DictionaryAttrType,
    pub default_value: DictValue,
    /// Explicitly declared fractional precision (`0..=9`) for `DateTime` (`0`) / `DateTime64(p)`
    /// attributes. `None` for non-datetime attributes and for legacy `v1.12.0` definitions
    /// persisted as `"DateTime64(6)"` without `"datetime_precision"`.
    pub(crate) datetime_precision: Option<u8>,
}

impl DictionaryAttrDef {
    pub fn new(
        name: impl Into<String>,
        attr_type: DictionaryAttrType,
        default_value: DictValue,
    ) -> Self {
        let datetime_precision = attr_type.is_datetime().then_some(6);
        Self {
            name: name.into(),
            attr_type,
            default_value,
            datetime_precision,
        }
    }

    pub(crate) fn with_ch_type_str(mut self, raw_type: &str) -> Self {
        if self.attr_type.is_datetime() {
            self.datetime_precision = parse_datetime_precision(raw_type).or(Some(6));
        }
        self
    }

    /// Clear `datetime_precision` so persisted JSON matches `v1.12.0` (`"type": "DateTime64(6)"`
    /// without a `"datetime_precision"` key) during level-1 / level-less replicated apply.
    pub(crate) fn with_legacy_datetime_precision(mut self) -> Self {
        self.datetime_precision = None;
        self
    }

    pub(crate) fn ch_type_str(&self) -> String {
        if self.attr_type.is_datetime() {
            let inner = match self.datetime_precision.unwrap_or(6) {
                0 => "DateTime".to_string(),
                p => format!("DateTime64({p})"),
            };
            if self.attr_type.is_nullable() {
                format!("Nullable({inner})")
            } else {
                inner
            }
        } else {
            self.attr_type.as_ch_str()
        }
    }

    pub(crate) fn datetime_precision_spec(&self) -> Option<AttrDatetimePrecision> {
        if !self.attr_type.is_datetime() {
            return None;
        }
        Some(match self.datetime_precision {
            Some(p) => AttrDatetimePrecision::Explicit(p.min(9)),
            None => AttrDatetimePrecision::LegacyFromValue,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("type".into(), JsonValue::String(self.ch_type_str()));
        if self.attr_type.is_datetime()
            && let Some(prec) = self.datetime_precision
        {
            m.insert(
                "datetime_precision".into(),
                JsonValue::Int(i64::from(prec.min(9))),
            );
        }
        m.insert("default".into(), self.default_value.to_json());
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("dictionary attribute missing name".into()))?
            .to_string();
        let type_str = v
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("String");
        let attr_type = DictionaryAttrType::parse(type_str)?;
        let datetime_precision = if attr_type.is_datetime() {
            if let Some(p) = v.get("datetime_precision").and_then(|x| x.as_u64()) {
                Some((p.min(9)) as u8)
            } else {
                match parse_datetime_precision(type_str) {
                    // `v1.12.0` persisted `"DateTime64(6)"` for every `DateTime`/`DateTime64(p)`
                    // column without a `"datetime_precision"` key; keep `None` so read-time
                    // precision is derived deterministically from each stored value itself.
                    Some(6) | None => None,
                    Some(p) => Some(p),
                }
            }
        } else {
            None
        };
        let default_value = v
            .get("default")
            .map(|dv| attr_type.coerce_persisted(dv))
            .unwrap_or(DictValue::Null);
        Ok(Self {
            name,
            attr_type,
            default_value,
            datetime_precision,
        })
    }
}

/// Backing data source for a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictionarySource {
    Inline,
    Table(String),
    JsonFile(PathBuf),
}

impl DictionarySource {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            DictionarySource::Inline => {
                m.insert("kind".into(), JsonValue::String("Inline".into()));
            }
            DictionarySource::Table(t) => {
                m.insert("kind".into(), JsonValue::String("Table".into()));
                m.insert("table".into(), JsonValue::String(t.clone()));
            }
            DictionarySource::JsonFile(p) => {
                m.insert("kind".into(), JsonValue::String("JsonFile".into()));
                m.insert(
                    "path".into(),
                    JsonValue::String(p.to_string_lossy().into_owned()),
                );
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("Inline");
        match kind {
            "Inline" => Ok(DictionarySource::Inline),
            "Table" => {
                let table = v
                    .get("table")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("Table dictionary source missing table".into())
                    })?
                    .to_string();
                Ok(DictionarySource::Table(table))
            }
            "JsonFile" => {
                let path = v
                    .get("path")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("JsonFile dictionary source missing path".into())
                    })?;
                Ok(DictionarySource::JsonFile(PathBuf::from(path)))
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown dictionary source kind '{other}'"
            ))),
        }
    }
}

/// Complete definition of a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq)]
pub struct DictionaryDef {
    pub name: String,
    pub layout: DictionaryLayout,
    pub primary_keys: Vec<String>,
    pub attributes: Vec<DictionaryAttrDef>,
    pub source: DictionarySource,
    pub lifetime_secs: u64,
    pub created_ns: u64,
    pub last_reloaded_ns: u64,
    /// Unix epoch seconds of the most recent successful load/reload (used for `LIFETIME` TTL).
    pub last_loaded_epoch_secs: u64,
    /// Owning RBAC role (`None` for admin/unscoped dictionaries).
    pub owner_role: Option<String>,
    /// Optional tenant/project scope bound at creation time.
    pub tenant_scope: Option<String>,
    /// Declared ClickHouse types for primary key columns (used by `DESCRIBE TABLE <dict>`).
    pub(crate) primary_key_types: BTreeMap<String, String>,
    /// Creator's role name recorded at CREATE time for scoped `LIFETIME` table refresh (including
    /// non-superuser `can_admin` roles subject to RLS).
    pub(crate) refresh_role: Option<String>,
    /// Creator's tenant scope recorded at CREATE time for scoped `LIFETIME` table refresh.
    pub(crate) refresh_tenant: Option<String>,
    /// Creator's RLS filter pairs `(column_lower, value)` captured at CREATE time.
    pub(crate) refresh_rls_filters: Vec<(String, String)>,
    /// `Some(true)` if the creator had unfiltered admin scope at CREATE time; `Some(false)` if
    /// creator role/tenant/RLS scoping must be applied on refresh; `None` for legacy definitions.
    pub(crate) refresh_is_admin: Option<bool>,
    /// `true` when this `JsonFile` dictionary was created through a path that requires a non-empty
    /// `allowed_file_dirs` allowlist (e.g. SQL `CREATE DICTIONARY ... FILE(...)` or embedded
    /// creation while an allowlist was active). Preserved across restarts so removing the allowlist
    /// fails closed on reload/refresh without breaking un-allowlisted embedded `DictionaryStore`
    /// usage.
    pub(crate) require_file_allowlist: bool,
}

impl DictionaryDef {
    pub fn new(
        name: impl Into<String>,
        layout: DictionaryLayout,
        primary_keys: Vec<String>,
        attributes: Vec<DictionaryAttrDef>,
        source: DictionarySource,
        lifetime_secs: u64,
    ) -> Self {
        let now = now_unix_nanos();
        Self {
            name: name.into(),
            layout,
            primary_keys,
            attributes,
            source,
            lifetime_secs,
            created_ns: now,
            last_reloaded_ns: now,
            last_loaded_epoch_secs: now / 1_000_000_000,
            owner_role: None,
            tenant_scope: None,
            primary_key_types: BTreeMap::new(),
            refresh_role: None,
            refresh_tenant: None,
            refresh_rls_filters: Vec::new(),
            refresh_is_admin: None,
            require_file_allowlist: false,
        }
    }

    /// Whether a `Table`-backed dictionary carries a recorded creator/owner refresh scope safe
    /// for automatic `LIFETIME` refresh. Legacy definitions persisted before refresh-scope
    /// tracking have no `refresh_*`, `owner_role`, or `tenant_scope` metadata, so their creator's
    /// RLS filters are unknown and automatic refresh must not widen their rows.
    pub(crate) fn can_auto_refresh_table(&self) -> bool {
        self.refresh_is_admin.is_some()
            || self.owner_role.is_some()
            || self.tenant_scope.is_some()
            || self.refresh_role.is_some()
            || !self.refresh_rls_filters.is_empty()
    }

    pub(crate) fn with_refresh_scope(
        mut self,
        role: Option<String>,
        tenant: Option<String>,
        rls_filters: Vec<(String, String)>,
        is_admin_unfiltered: bool,
    ) -> Self {
        self.refresh_role = role;
        self.refresh_tenant = tenant;
        self.refresh_rls_filters = rls_filters;
        self.refresh_is_admin = Some(is_admin_unfiltered);
        self
    }

    pub(crate) fn with_primary_key_types(
        mut self,
        primary_key_types: BTreeMap<String, String>,
    ) -> Self {
        self.primary_key_types = primary_key_types;
        self
    }

    pub(crate) fn primary_key_ch_type(&self, pk: &str) -> String {
        if let Some(ty) = self.primary_key_types.get(pk) {
            return ty.clone();
        }
        for (k, v) in &self.primary_key_types {
            if k.eq_ignore_ascii_case(pk) {
                return v.clone();
            }
        }
        match self.layout {
            DictionaryLayout::Flat => "UInt64".into(),
            DictionaryLayout::Hashed | DictionaryLayout::ComplexKeyHashed => "String".into(),
        }
    }

    pub fn with_owner_role(mut self, owner_role: Option<String>) -> Self {
        self.owner_role = owner_role.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tenant_scope(mut self, tenant_scope: Option<String>) -> Self {
        self.tenant_scope = tenant_scope.filter(|s| !s.trim().is_empty());
        self
    }

    /// Enforce multi-tenant owner/admin access check (P0 #6).
    pub fn check_owner_access(
        &self,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        check_owner_access(
            self.owner_role.as_deref(),
            self.tenant_scope.as_deref(),
            caller_role,
            is_admin,
            caller_tenant,
        )
    }

    /// Compare with the ownership stamp CREATE would assign, including unowned
    /// admin-created dictionaries. REPLACE uses the ordinary admin access check.
    pub(crate) fn check_create_scope(
        &self,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        check_create_owner(
            &self.name,
            self.owner_role.as_deref(),
            self.tenant_scope.as_deref(),
            if is_admin { None } else { caller_role },
            if is_admin { None } else { caller_tenant },
        )
    }

    /// FutureAGI `trace_dict` preset (`015_traces_and_trace_dict.sql`).
    pub fn futureagi_trace_dict() -> Self {
        Self::new(
            "trace_dict",
            DictionaryLayout::ComplexKeyHashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "project_id",
                    DictionaryAttrType::Uuid,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "name",
                    DictionaryAttrType::Nullable(Box::new(DictionaryAttrType::String)),
                    DictValue::Null,
                ),
                DictionaryAttrDef::new(
                    "session_id",
                    DictionaryAttrType::Nullable(Box::new(DictionaryAttrType::Uuid)),
                    DictValue::Null,
                ),
                DictionaryAttrDef::new(
                    "external_id",
                    DictionaryAttrType::Nullable(Box::new(DictionaryAttrType::String)),
                    DictValue::Null,
                ),
                DictionaryAttrDef::new(
                    "tags",
                    DictionaryAttrType::String,
                    DictValue::String("[]".into()),
                ),
                DictionaryAttrDef::new(
                    "error_analysis_status",
                    DictionaryAttrType::String,
                    DictValue::String("PENDING".into()),
                ),
                DictionaryAttrDef::new(
                    "is_deleted",
                    DictionaryAttrType::UInt64,
                    DictValue::UInt64(0),
                ),
            ],
            DictionarySource::Table("traces_v2".into()),
            60,
        )
    }

    /// FutureAGI `trace_sessions_dict` preset (`018_trace_sessions.sql`).
    pub fn futureagi_trace_sessions_dict() -> Self {
        Self::new(
            "trace_sessions_dict",
            DictionaryLayout::ComplexKeyHashed,
            vec!["trace_session_id".into()],
            vec![
                DictionaryAttrDef::new(
                    "project_id",
                    DictionaryAttrType::Uuid,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "external_session_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "is_deleted",
                    DictionaryAttrType::UInt64,
                    DictValue::UInt64(0),
                ),
            ],
            DictionarySource::Table("trace_sessions".into()),
            120,
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "layout".into(),
            JsonValue::String(self.layout.as_str().to_string()),
        );
        m.insert(
            "primary_keys".into(),
            JsonValue::Array(
                self.primary_keys
                    .iter()
                    .map(|k| JsonValue::String(k.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "attributes".into(),
            JsonValue::Array(self.attributes.iter().map(|a| a.to_json()).collect()),
        );
        m.insert("source".into(), self.source.to_json());
        m.insert(
            "lifetime_secs".into(),
            JsonValue::Int(self.lifetime_secs as i64),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert(
            "last_reloaded_ns".into(),
            JsonValue::Int(self.last_reloaded_ns as i64),
        );
        m.insert(
            "last_loaded_epoch_secs".into(),
            JsonValue::Int(self.last_loaded_epoch_secs as i64),
        );
        if let Some(ref owner) = self.owner_role {
            m.insert("owner_role".into(), JsonValue::String(owner.clone()));
        }
        if let Some(ref tenant) = self.tenant_scope {
            m.insert("tenant_scope".into(), JsonValue::String(tenant.clone()));
        }
        if !self.primary_key_types.is_empty() {
            let pk_map = self
                .primary_key_types
                .iter()
                .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                .collect();
            m.insert("primary_key_types".into(), JsonValue::Object(pk_map));
        }
        if let Some(ref role) = self.refresh_role {
            m.insert("refresh_role".into(), JsonValue::String(role.clone()));
        }
        if let Some(ref tenant) = self.refresh_tenant {
            m.insert("refresh_tenant".into(), JsonValue::String(tenant.clone()));
        }
        if !self.refresh_rls_filters.is_empty() {
            let arr = self
                .refresh_rls_filters
                .iter()
                .map(|(c, val)| {
                    JsonValue::Array(vec![
                        JsonValue::String(c.clone()),
                        JsonValue::String(val.clone()),
                    ])
                })
                .collect();
            m.insert("refresh_rls_filters".into(), JsonValue::Array(arr));
        }
        if let Some(is_adm) = self.refresh_is_admin {
            m.insert("refresh_is_admin".into(), JsonValue::Bool(is_adm));
        }
        if self.require_file_allowlist {
            m.insert("require_file_allowlist".into(), JsonValue::Bool(true));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("dictionary missing name".into()))?
            .to_string();
        let layout = DictionaryLayout::parse(
            v.get("layout").and_then(|x| x.as_str()).unwrap_or("HASHED"),
        )?;
        let primary_keys: Vec<String> = v
            .get("primary_keys")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut attributes = Vec::new();
        if let Some(arr) = v.get("attributes").and_then(|x| x.as_array()) {
            for item in arr {
                attributes.push(DictionaryAttrDef::from_json(item)?);
            }
        }
        let source = match v.get("source") {
            Some(s) => DictionarySource::from_json(s)?,
            None => DictionarySource::Inline,
        };
        let lifetime_secs = v
            .get("lifetime_secs")
            .and_then(|x| x.as_u64())
            .unwrap_or(60);
        let now = now_unix_nanos();
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(now);
        let last_reloaded_ns = v
            .get("last_reloaded_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(now);
        let last_loaded_epoch_secs = v
            .get("last_loaded_epoch_secs")
            .and_then(|x| x.as_u64())
            .unwrap_or(last_reloaded_ns / 1_000_000_000);
        let owner_role = v
            .get("owner_role")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let tenant_scope = v
            .get("tenant_scope")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let mut primary_key_types = BTreeMap::new();
        if let Some(JsonValue::Object(map)) = v.get("primary_key_types") {
            for (k, val) in map {
                if let Some(s) = val.as_str() {
                    primary_key_types.insert(k.clone(), s.to_string());
                }
            }
        }
        let refresh_role = v
            .get("refresh_role")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let refresh_tenant = v
            .get("refresh_tenant")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let mut refresh_rls_filters = Vec::new();
        if let Some(JsonValue::Array(arr)) = v.get("refresh_rls_filters") {
            for item in arr {
                if let Some(pair) = item.as_array()
                    && pair.len() == 2
                    && let (Some(c), Some(val)) = (pair[0].as_str(), pair[1].as_str())
                {
                    refresh_rls_filters.push((c.to_ascii_lowercase(), val.to_string()));
                }
            }
        }
        let refresh_is_admin = v.get("refresh_is_admin").and_then(|x| match x {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        });
        let require_file_allowlist = matches!(
            v.get("require_file_allowlist"),
            Some(JsonValue::Bool(true))
        );
        Ok(Self {
            name,
            layout,
            primary_keys,
            attributes,
            source,
            lifetime_secs,
            created_ns,
            last_reloaded_ns,
            last_loaded_epoch_secs,
            owner_role,
            tenant_scope,
            primary_key_types,
            refresh_role,
            refresh_tenant,
            refresh_rls_filters,
            refresh_is_admin,
            require_file_allowlist,
        })
    }
}

struct LoadedDictionary {
    def: DictionaryDef,
    /// Map of attribute name -> index in `def.attributes` for O(1) validation.
    attr_index: HashMap<String, usize>,
    /// Map of lowercased attribute name -> index in `def.attributes` for O(1) RLS evaluation.
    attr_index_lower: HashMap<String, usize>,
    /// Canonical encoded key -> (attribute name -> typed value).
    entries: HashMap<String, HashMap<String, DictValue>>,
    /// Preserved primary key column values per canonical key for lossless persistence + RLS.
    key_columns: HashMap<String, Vec<String>>,
    /// In-memory epoch second of the last failed automatic LIFETIME refresh (prevents per-row retry storms).
    last_failed_refresh_epoch_secs: u64,
    /// Monotonic version bumped ONLY when the dictionary definition is created, replaced, or
    /// imported so an in-flight reload/refresh never overwrites a newer `CREATE OR REPLACE`.
    def_version: u64,
    /// Monotonic version bumped on every committed mutation (CREATE OR REPLACE, RELOAD, upsert,
    /// import) so an auto-refresh yields to concurrent updates and an explicit RELOAD rescans on
    /// conflict instead of returning stale rows.
    data_version: u64,
    /// Sparse per-row overrides for declared columns (primary keys or attributes) whose raw
    /// source value was absent (`None`), SQL `NULL` (`Some(DictValue::Null)`), or altered by
    /// attribute coercion / `DEFAULT` substitution. Empty in the common case where every declared
    /// column is present, non-null, and unaltered; never duplicates undeclared source columns.
    raw_attr_overrides: HashMap<String, HashMap<String, Option<DictValue>>>,
    /// Lowercased undeclared extra column names observed on rows loaded from a custom table
    /// with `allow_extra_columns = true`. Bounded to [`MAX_OBSERVED_EXTRA_COLS`] distinct names
    /// and persisted so `ON spans` policy applicability matches table `SELECT` across restarts
    /// and snapshots.
    observed_source_extra_cols: BTreeSet<String>,
    /// `true` when the loaded source rows carried more than [`MAX_OBSERVED_EXTRA_COLS`] distinct
    /// extra column names (causes `ON spans` applicability to fail closed for safety).
    observed_extra_cols_overflowed: bool,
    /// Unique identity of the backing custom table (`table_uuid` or `legacy:<created_ns>`) at the
    /// time rows were loaded, or [`INVALIDATED_SOURCE_IDENTITY`] after `DROP TABLE`/`RENAME TABLE`.
    /// Prevents stale cached rows from being re-exposed if a different table is created under the
    /// same name before an explicit `RELOAD DICTIONARY`.
    source_table_identity: Option<String>,
    /// `true` when `raw_attr_overrides` faithfully reflects source values (false only for legacy
    /// v1 persisted files loaded from disk before `raw_rls_v = 2`).
    has_raw_rls_values: bool,
    /// `true` when `observed_source_extra_cols` was populated from source rows (`raw_rls_v >= 3`
    /// for table-backed dictionaries, or non-table dictionaries). `false` for pre-v3 persisted
    /// table dictionaries so `allow_extra_columns = true` sources fail closed on `ON spans` until
    /// reloaded.
    has_observed_extra_cols: bool,
    /// Monotonic generation stamped on every store mutation (`CREATE`, `RELOAD`, `UPSERT`,
    /// invalidation, snapshot install) so a passive `LIFETIME` refresh reading a file outside the
    /// write lock discards its stale result if any concurrent mutation ran in between.
    reload_gen: u64,
}

impl LoadedDictionary {
    fn new(def: DictionaryDef) -> Self {
        let level2_rls = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
        );
        let is_table_source = matches!(def.source, DictionarySource::Table(_));
        let attr_index = def
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| (a.name.clone(), i))
            .collect();
        let attr_index_lower = def
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| (a.name.to_ascii_lowercase(), i))
            .collect();
        Self {
            def,
            attr_index,
            attr_index_lower,
            entries: HashMap::new(),
            key_columns: HashMap::new(),
            last_failed_refresh_epoch_secs: 0,
            def_version: 0,
            data_version: 0,
            raw_attr_overrides: HashMap::new(),
            observed_source_extra_cols: BTreeSet::new(),
            observed_extra_cols_overflowed: false,
            source_table_identity: None,
            has_raw_rls_values: level2_rls,
            has_observed_extra_cols: !is_table_source || level2_rls,
            reload_gen: 0,
        }
    }

    fn is_expired(&self) -> bool {
        if self.def.lifetime_secs == 0 {
            return false;
        }
        let now_secs = now_unix_nanos() / 1_000_000_000;
        now_secs.saturating_sub(self.def.last_loaded_epoch_secs) >= self.def.lifetime_secs
    }

    fn row_visible_to_tenant(&self, canon_key: &str, caller_tenant: &str) -> bool {
        if let Some(attrs) = self.entries.get(canon_key) {
            for col in ["project_id", "tenant_id", "org_id"] {
                if let Some(val) = attrs.get(col) {
                    let s = val.to_key_string();
                    if !s.is_empty() && !s.eq_ignore_ascii_case(caller_tenant) {
                        return false;
                    }
                }
            }
        }
        if let Some(pk_vals) = self.key_columns.get(canon_key) {
            for (pk_name, pk_val) in self.def.primary_keys.iter().zip(pk_vals.iter()) {
                if matches!(pk_name.as_str(), "project_id" | "tenant_id" | "org_id")
                    && !pk_val.is_empty()
                    && !pk_val.eq_ignore_ascii_case(caller_tenant)
                {
                    return false;
                }
            }
        }
        true
    }

    fn row_column_matches_policy(&self, canon_key: &str, col_low: &str, expected: &str) -> bool {
        if let Some(ov) = self
            .raw_attr_overrides
            .get(canon_key)
            .and_then(|m| m.get(col_low))
        {
            return match ov {
                None => false,
                Some(raw_val) => !raw_val.is_null() && raw_val.to_key_string() == expected,
            };
        }
        if let Some(&idx) = self.attr_index_lower.get(col_low) {
            let attr_name = &self.def.attributes[idx].name;
            return self
                .entries
                .get(canon_key)
                .and_then(|m| m.get(attr_name))
                .is_some_and(|v| !v.is_null() && v.to_key_string() == expected);
        }
        if let Some(pk_idx) = self
            .def
            .primary_keys
            .iter()
            .position(|pk| pk.eq_ignore_ascii_case(col_low))
        {
            return self
                .key_columns
                .get(canon_key)
                .and_then(|vals| vals.get(pk_idx))
                .is_some_and(|s| s == expected);
        }
        false
    }

    fn row_satisfies_rls_policies(&self, canon_key: &str, policies: &[&RlsPolicy]) -> bool {
        if !self.has_raw_rls_values || !self.entries.contains_key(canon_key) {
            return false;
        }
        for pol in policies {
            if pol.filter_value.eq_ignore_ascii_case("NULL") {
                return false;
            }
            let col_low = pol.filter_column.to_ascii_lowercase();
            if !self.row_column_matches_policy(canon_key, &col_low, &pol.filter_value) {
                return false;
            }
        }
        true
    }

    fn authorize_read<'a>(
        &self,
        dict_name: &str,
        scope: &'a DictReadScope,
    ) -> Result<Vec<&'a RlsPolicy>> {
        if scope.is_superuser {
            return Ok(Vec::new());
        }
        let def = &self.def;
        if (def.owner_role.is_some() || def.tenant_scope.is_some())
            && def
                .check_owner_access(
                    Some(&scope.role_name),
                    scope.is_admin,
                    scope.tenant_scope.as_deref(),
                )
                .is_err()
        {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        }

        let dict_low = def.name.to_ascii_lowercase();
        let applicable_policies: Vec<&RlsPolicy> = match &def.source {
            DictionarySource::Table(src_table) => {
                let src_bare = src_table
                    .rsplit_once('.')
                    .map(|(_, bare)| bare)
                    .unwrap_or(src_table.as_str());
                let src_low = src_bare.to_ascii_lowercase();
                if !scope.grants.allows_table(&src_low) {
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                let Some(src_meta) = scope.source_table_meta(&src_low) else {
                    // Fail closed when the backing source table has been dropped, renamed, or
                    // cannot be inspected so ownership and `ON spans` RLS are never bypassed.
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                };
                if let Some(ref bound_id) = self.source_table_identity
                    && bound_id != &src_meta.identity()
                {
                    // Backing source table was dropped/renamed (and possibly recreated under a
                    // different table identity). Fail closed until explicitly reloaded.
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                if !scope.is_admin
                    && (src_meta.owner_role.is_some() || src_meta.tenant_scope.is_some())
                    && check_owner_access(
                        src_meta.owner_role.as_deref(),
                        src_meta.tenant_scope.as_deref(),
                        Some(&scope.role_name),
                        false,
                        scope.tenant_scope.as_deref(),
                    )
                    .is_err()
                {
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                scope
                    .rls_policies
                    .iter()
                    .filter(|p| {
                        if p.table_name.eq_ignore_ascii_case(&src_low)
                            || p.table_name.eq_ignore_ascii_case(&dict_low)
                            || p.table_name == "*"
                        {
                            return true;
                        }
                        // Match table SELECT: non-admin `ON spans` policies apply to
                        // custom-table-backed dictionaries whenever the source table declares the
                        // policy column, any loaded source row carried it as an extra column, or
                        // extra-column tracking overflowed / predates `raw_rls_v = 3` on an
                        // `allow_extra_columns = true` source (fail-closed on legacy files).
                        if !scope.is_admin && p.table_name.eq_ignore_ascii_case("spans") {
                            let col_low = p.filter_column.to_ascii_lowercase();
                            return src_meta.declared_columns_lower.contains(&col_low)
                                || self.observed_source_extra_cols.contains(&col_low)
                                || self.observed_extra_cols_overflowed
                                || (!self.has_observed_extra_cols && src_meta.allow_extra_columns);
                        }
                        false
                    })
                    .collect()
            }
            DictionarySource::Inline | DictionarySource::JsonFile(_) => {
                let is_owner = def
                    .owner_role
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case(&scope.role_name));
                if !is_owner && !scope.grants.allows_table(&dict_low) {
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                scope
                    .rls_policies
                    .iter()
                    .filter(|p| {
                        if p.table_name.eq_ignore_ascii_case(&dict_low) || p.table_name == "*" {
                            return true;
                        }
                        if !scope.is_admin && p.table_name.eq_ignore_ascii_case("spans") {
                            return def
                                .primary_keys
                                .iter()
                                .any(|pk| pk.eq_ignore_ascii_case(&p.filter_column))
                                || def
                                    .attributes
                                    .iter()
                                    .any(|a| a.name.eq_ignore_ascii_case(&p.filter_column));
                        }
                        false
                    })
                    .collect()
            }
        };

        if !applicable_policies.is_empty() && !self.has_raw_rls_values {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        }

        // Fail closed if any applicable row policy references a column absent from the dictionary.
        for pol in &applicable_policies {
            let has_col = def
                .primary_keys
                .iter()
                .any(|pk| pk.eq_ignore_ascii_case(&pol.filter_column))
                || def
                    .attributes
                    .iter()
                    .any(|a| a.name.eq_ignore_ascii_case(&pol.filter_column));
            if !has_col {
                return Err(dict_read_denied(&scope.role_name, dict_name));
            }
        }

        Ok(applicable_policies)
    }

    fn canonicalize_lookup_key(&self, key: &DictKey) -> Result<String> {
        let pk_len = self.def.primary_keys.len();
        match (self.def.layout, key) {
            (DictionaryLayout::Flat, DictKey::Single(s)) => {
                let parsed = s.trim().parse::<u64>().map_err(|_| {
                    DbError::InvalidArgument(format!(
                        "FLAT dictionary '{}' requires UInt64 key, got '{s}'",
                        self.def.name
                    ))
                })?;
                Ok(parsed.to_string())
            }
            (DictionaryLayout::Flat, DictKey::Complex(parts)) if parts.len() == 1 => {
                let parsed = parts[0].trim().parse::<u64>().map_err(|_| {
                    DbError::InvalidArgument(format!(
                        "FLAT dictionary '{}' requires UInt64 key, got '{}'",
                        self.def.name, parts[0]
                    ))
                })?;
                Ok(parsed.to_string())
            }
            (DictionaryLayout::Hashed, DictKey::Single(s)) if pk_len == 1 => Ok(s.clone()),
            (DictionaryLayout::Hashed, DictKey::Complex(parts))
                if pk_len == 1 && parts.len() == 1 =>
            {
                Ok(parts[0].clone())
            }
            (DictionaryLayout::ComplexKeyHashed, DictKey::Single(s)) if pk_len == 1 => {
                Ok(encode_complex_key(&[s.as_str()]))
            }
            (DictionaryLayout::ComplexKeyHashed, DictKey::Complex(parts))
                if parts.len() == pk_len =>
            {
                let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
                Ok(encode_complex_key(&refs))
            }
            _ => Err(DbError::InvalidArgument(format!(
                "key arity/layout mismatch for dictionary '{}' (layout={}, primary_keys={pk_len})",
                self.def.name,
                self.def.layout.as_str()
            ))),
        }
    }

    fn upsert_row(&mut self, row: &BTreeMap<String, DictValue>) -> Result<()> {
        let case_insensitive_match = self.has_raw_rls_values
            && crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
        let mut pk_vals = Vec::with_capacity(self.def.primary_keys.len());
        let mut overrides: HashMap<String, Option<DictValue>> = HashMap::new();
        for pk in &self.def.primary_keys {
            let v = row
                .get(pk)
                .or_else(|| {
                    case_insensitive_match.then(|| {
                        row.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(pk))
                            .map(|(_, val)| val)
                    })?
                })
                .ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "row for dictionary '{}' missing primary key column '{pk}'",
                        self.def.name
                    ))
                })?;
            if v.is_null() {
                overrides.insert(pk.to_ascii_lowercase(), Some(DictValue::Null));
            }
            pk_vals.push(v.to_key_string());
        }
        let dict_key = if pk_vals.len() == 1 {
            DictKey::Single(pk_vals[0].clone())
        } else {
            DictKey::Complex(pk_vals.clone())
        };
        let canonical = self.canonicalize_lookup_key(&dict_key)?;

        let mut attrs = HashMap::with_capacity(self.def.attributes.len());
        for attr in &self.def.attributes {
            let raw_val = row.get(&attr.name).or_else(|| {
                case_insensitive_match.then(|| {
                    row.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&attr.name))
                        .map(|(_, val)| val)
                })?
            });
            let val = match raw_val {
                Some(DictValue::Null) => {
                    if attr.attr_type.is_nullable() {
                        DictValue::Null
                    } else {
                        overrides.insert(attr.name.to_ascii_lowercase(), Some(DictValue::Null));
                        attr.default_value.clone()
                    }
                }
                Some(v) => {
                    let coerced = attr.attr_type.coerce(&v.to_json());
                    if coerced.is_null() || coerced.to_key_string() != v.to_key_string() {
                        overrides.insert(attr.name.to_ascii_lowercase(), Some(v.clone()));
                    }
                    coerced
                }
                None => {
                    overrides.insert(attr.name.to_ascii_lowercase(), None);
                    attr.default_value.clone()
                }
            };
            attrs.insert(attr.name.clone(), val);
        }

        self.entries.insert(canonical.clone(), attrs);
        self.key_columns.insert(canonical.clone(), pk_vals);
        if overrides.is_empty() {
            self.raw_attr_overrides.remove(&canonical);
        } else {
            self.raw_attr_overrides.insert(canonical, overrides);
        }
        Ok(())
    }

    fn to_persisted_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        if self.has_raw_rls_values {
            let v = if self.has_observed_extra_cols { 3 } else { 2 };
            root.insert("raw_rls_v".into(), JsonValue::Int(v));
        }
        if !self.observed_source_extra_cols.is_empty() {
            root.insert(
                "observed_extra_cols".into(),
                JsonValue::Array(
                    self.observed_source_extra_cols
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                ),
            );
        }
        if self.observed_extra_cols_overflowed {
            root.insert("observed_extra_cols_overflowed".into(), JsonValue::Bool(true));
        }
        if let Some(ref src_id) = self.source_table_identity {
            root.insert("source_table_id".into(), JsonValue::String(src_id.clone()));
        }
        root.insert("def".into(), self.def.to_json());

        let mut sorted_keys: Vec<&String> = self.entries.keys().collect();
        sorted_keys.sort();
        let mut rows = Vec::with_capacity(sorted_keys.len());
        for canon_key in sorted_keys {
            let mut row_obj = BTreeMap::new();
            let overrides = if self.has_raw_rls_values {
                self.raw_attr_overrides.get(canon_key)
            } else {
                None
            };
            if let Some(pk_vals) = self.key_columns.get(canon_key) {
                for (pk_name, pk_val) in self.def.primary_keys.iter().zip(pk_vals.iter()) {
                    let pk_low = pk_name.to_ascii_lowercase();
                    let val = if let Some(Some(raw)) = overrides.and_then(|m| m.get(&pk_low)) {
                        raw.to_json()
                    } else {
                        JsonValue::String(pk_val.clone())
                    };
                    row_obj.insert(pk_name.clone(), val);
                }
            }
            if let Some(attrs) = self.entries.get(canon_key) {
                for attr in &self.def.attributes {
                    let attr_low = attr.name.to_ascii_lowercase();
                    if let Some(ov) = overrides.and_then(|m| m.get(&attr_low)) {
                        if let Some(raw) = ov {
                            row_obj.insert(attr.name.clone(), raw.to_json());
                        }
                        continue;
                    }
                    if let Some(val) = attrs.get(&attr.name) {
                        row_obj.insert(attr.name.clone(), val.to_json());
                    }
                }
            }
            rows.push(JsonValue::Object(row_obj));
        }
        root.insert("rows".into(), JsonValue::Array(rows));
        JsonValue::Object(root)
    }

    /// Insert an already-persisted or snapshot-imported row using `dev`'s open/import coercion
    /// rules without applying level-2 re-coercions while preserving raw RLS overrides.
    fn insert_persisted_row(&mut self, map: &BTreeMap<String, JsonValue>) -> Result<()> {
        let case_insensitive_match = self.has_raw_rls_values
            && crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
        let mut pk_vals = Vec::with_capacity(self.def.primary_keys.len());
        let mut overrides: HashMap<String, Option<DictValue>> = HashMap::new();
        for pk in &self.def.primary_keys {
            let v = map
                .get(pk)
                .or_else(|| {
                    case_insensitive_match.then(|| {
                        map.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(pk))
                            .map(|(_, val)| val)
                    })?
                })
                .ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "row for dictionary '{}' missing primary key column '{pk}'",
                        self.def.name
                    ))
                })?;
            let dv = DictValue::from_json(v);
            if dv.is_null() {
                overrides.insert(pk.to_ascii_lowercase(), Some(DictValue::Null));
            }
            pk_vals.push(dv.to_key_string());
        }
        let dict_key = if pk_vals.len() == 1 {
            DictKey::Single(pk_vals[0].clone())
        } else {
            DictKey::Complex(pk_vals.clone())
        };
        let canonical = self.canonicalize_lookup_key(&dict_key)?;

        let mut attrs = HashMap::with_capacity(self.def.attributes.len());
        for attr in &self.def.attributes {
            let raw_val = map.get(&attr.name).or_else(|| {
                case_insensitive_match.then(|| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&attr.name))
                        .map(|(_, val)| val)
                })?
            });
            let val = match raw_val {
                Some(JsonValue::Null) => {
                    if attr.attr_type.is_nullable() {
                        DictValue::Null
                    } else {
                        overrides.insert(attr.name.to_ascii_lowercase(), Some(DictValue::Null));
                        attr.default_value.clone()
                    }
                }
                Some(v) => {
                    let raw_dv = DictValue::from_json(v);
                    let coerced = attr.attr_type.coerce_persisted(v);
                    if coerced.is_null() || coerced.to_key_string() != raw_dv.to_key_string() {
                        overrides.insert(attr.name.to_ascii_lowercase(), Some(raw_dv));
                    }
                    coerced
                }
                None => {
                    overrides.insert(attr.name.to_ascii_lowercase(), None);
                    attr.default_value.clone()
                }
            };
            attrs.insert(attr.name.clone(), val);
        }

        self.entries.insert(canonical.clone(), attrs);
        self.key_columns.insert(canonical.clone(), pk_vals);
        if overrides.is_empty() {
            self.raw_attr_overrides.remove(&canonical);
        } else {
            self.raw_attr_overrides.insert(canonical, overrides);
        }
        Ok(())
    }

    fn from_persisted_json(v: &JsonValue) -> Result<Self> {
        let def_val = v
            .get("def")
            .ok_or_else(|| DbError::Corruption("dictionary file missing 'def'".into()))?;
        let def = DictionaryDef::from_json(def_val)?;
        let raw_rls_v = v
            .get("raw_rls_v")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let has_raw_rls_values = raw_rls_v >= 2;
        let is_table_source = matches!(def.source, DictionarySource::Table(_));
        let has_observed_extra_cols = !is_table_source || raw_rls_v >= 3;
        let mut loaded = Self::new(def);
        if let Some(arr) = v.get("observed_extra_cols").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(col) = item.as_str()
                    && !col.is_empty()
                {
                    let low = col.to_ascii_lowercase();
                    if loaded.observed_source_extra_cols.len() < MAX_OBSERVED_EXTRA_COLS {
                        loaded.observed_source_extra_cols.insert(low);
                    } else if !loaded.observed_source_extra_cols.contains(&low) {
                        loaded.observed_extra_cols_overflowed = true;
                    }
                }
            }
        }
        if v.get("observed_extra_cols_overflowed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
        {
            loaded.observed_extra_cols_overflowed = true;
        }
        if let Some(src_id) = v
            .get("source_table_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            loaded.source_table_identity = Some(src_id.to_string());
        }
        loaded.has_raw_rls_values = has_raw_rls_values;
        loaded.has_observed_extra_cols = has_observed_extra_cols;
        if let Some(arr) = v.get("rows").and_then(|x| x.as_array()) {
            for item in arr {
                if let JsonValue::Object(map) = item {
                    loaded.insert_persisted_row(map)?;
                }
            }
        }
        Ok(loaded)
    }
}

fn encode_complex_key(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        out.push_str(&part.len().to_string());
        out.push(':');
        out.push_str(part);
        out.push('|');
    }
    out
}

fn json_object_to_dict_row(map: &BTreeMap<String, JsonValue>) -> BTreeMap<String, DictValue> {
    map.iter()
        .map(|(k, v)| (k.clone(), DictValue::from_json(v)))
        .collect()
}

/// One piece of [`DictionaryStore::export_state_parts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictStateExportPart {
    /// The export document with every dictionary's `rows` left empty.
    Defs(String),
    /// `{"dict":<name>,"rows":[...]}` for one dictionary.
    Part(String),
}

/// Rebuilds the dictionaries of [`DictionaryStore::export_state_parts`] one part at a time.
/// Nothing reaches the store or its files until [`DictionaryStore::finish_state_import`].
pub struct DictStateImport {
    dicts: HashMap<String, LoadedDictionary>,
}

impl DictStateImport {
    /// Start from the definitions document ([`DictStateExportPart::Defs`]).
    pub fn begin(defs: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(defs).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut dicts = HashMap::new();
        if let Some(arr) = parsed.get("dictionaries").and_then(|x| x.as_array()) {
            for item in arr {
                let loaded = LoadedDictionary::from_persisted_json(item)?;
                validate_identifier(&loaded.def.name)?;
                dicts.insert(loaded.def.name.clone(), loaded);
            }
        }
        Ok(Self { dicts })
    }

    /// Add one [`DictStateExportPart::Part`]: rows of a dictionary that the definitions
    /// document lists, applied in order as a whole document applies them.
    pub fn add_part(&mut self, part: &[u8]) -> Result<()> {
        let text = std::str::from_utf8(part).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let name = parsed
            .get("dict")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("dictionary row part names no dictionary".into()))?;
        let loaded = self.dicts.get_mut(name).ok_or_else(|| {
            DbError::Corruption(format!(
                "dictionary row part for '{name}', which the definitions do not list"
            ))
        })?;
        if let Some(rows) = parsed.get("rows") {
            let rows = rows.as_array().ok_or_else(|| {
                DbError::Corruption(format!("dictionary '{name}' has an invalid row part"))
            })?;
            for item in rows {
                if let JsonValue::Object(map) = item {
                    loaded.insert_persisted_row(map)?;
                }
            }
        }
        Ok(())
    }

    /// Join a definitions document and its parts into the single document that
    /// [`DictionaryStore::import_state_bytes`] reads, for a receiver that does not accept
    /// parts. The result has no size bound; the caller checks it.
    pub fn assemble_document(defs: &str, parts: &[String]) -> Result<String> {
        let mut root = json::parse(defs)?;
        let JsonValue::Object(root_map) = &mut root else {
            return Err(DbError::Corruption(
                "dictionary definitions document is not an object".into(),
            ));
        };
        let Some(JsonValue::Array(dicts)) = root_map.get_mut("dictionaries") else {
            return Err(DbError::Corruption(
                "dictionary definitions document lists no dictionaries".into(),
            ));
        };
        let mut index: HashMap<String, usize> = HashMap::with_capacity(dicts.len());
        for (i, dict) in dicts.iter().enumerate() {
            let name = dict
                .get("def")
                .and_then(|d| d.get("name"))
                .and_then(|n| n.as_str())
                .ok_or_else(|| DbError::Corruption("dictionary file missing 'def'".into()))?;
            index.insert(name.to_string(), i);
        }
        for part in parts {
            let JsonValue::Object(mut fields) = json::parse(part)? else {
                return Err(DbError::Corruption("dictionary row part is not an object".into()));
            };
            let Some(JsonValue::String(name)) = fields.remove("dict") else {
                return Err(DbError::Corruption(
                    "dictionary row part names no dictionary".into(),
                ));
            };
            let i = *index.get(&name).ok_or_else(|| {
                DbError::Corruption(format!(
                    "dictionary row part for '{name}', which the definitions do not list"
                ))
            })?;
            let Some(value) = fields.remove("rows") else {
                continue;
            };
            let JsonValue::Array(rows) = value else {
                return Err(DbError::Corruption(format!(
                    "dictionary '{name}' has an invalid row part"
                )));
            };
            let JsonValue::Object(dict) = &mut dicts[i] else {
                return Err(DbError::Corruption(format!(
                    "exported dictionary '{name}' is not an object"
                )));
            };
            match dict
                .entry("rows".to_string())
                .or_insert_with(|| JsonValue::Array(Vec::new()))
            {
                JsonValue::Array(existing) => existing.extend(rows),
                _ => {
                    return Err(DbError::Corruption(format!(
                        "exported dictionary '{name}' has an invalid rows field"
                    )));
                }
            }
        }
        Ok(root.to_canonical_string())
    }
}

fn custom_row_matches_tenant(row: &BTreeMap<String, JsonValue>, tenant: &str) -> bool {
    for col in ["project_id", "tenant_id", "org_id", "workspace_id"] {
        if let Some(val) = row.get(col) {
            let s = match val {
                JsonValue::String(s) => s.as_str(),
                JsonValue::Null => continue,
                _ => continue,
            };
            if !s.is_empty() {
                return s.eq_ignore_ascii_case(tenant);
            }
        }
    }
    false
}

fn custom_row_matches_rls_filters(
    row: &BTreeMap<String, JsonValue>,
    rls_filters: &[(String, String)],
) -> bool {
    for (col, expected) in rls_filters {
        let matched = row.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case(col)
                && match v {
                    JsonValue::String(s) => s.eq_ignore_ascii_case(expected),
                    JsonValue::Int(i) => i.to_string() == *expected,
                    JsonValue::Bool(b) => b.to_string().eq_ignore_ascii_case(expected),
                    _ => false,
                }
        });
        if !matched {
            return false;
        }
    }
    true
}

#[cfg(test)]
type ReloadWriteLockHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
type ReloadInstallHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Concurrent, durably-persisted ClickHouse Dictionary catalog and lookup store.
pub struct DictionaryStore {
    root_dir: PathBuf,
    allowed_file_dirs: RwLock<Vec<PathBuf>>,
    dicts: RwLock<HashMap<String, LoadedDictionary>>,
    key_ring: RwLock<Option<KeyRing>>,
    /// When `true`, rejects all mutating dictionary operations (stateless read-only replica guard).
    read_only: AtomicBool,
    /// When `true`, this store belongs to a Multi-Raft replica; automatic `LIFETIME` refreshes
    /// outside replicated apply are skipped so replicas never diverge.
    multi_raft_member: AtomicBool,
    /// Optional shared engine `data_generation` counter bumped on every dictionary mutation/reload
    /// so SQL query caches never serve stale `dictGet*`/`dictHas` results.
    data_generation: RwLock<Option<Arc<AtomicU64>>>,
    /// Earliest Unix epoch second at which any refreshable (`Table` or `JsonFile`) dictionary with
    /// `lifetime_secs > 0` expires (`u64::MAX` when none are scheduled).
    next_expiry_epoch_secs: AtomicU64,
    /// Strictly monotonic counter assigned to every committed dictionary mutation for CAS guards.
    next_dict_version: AtomicU64,
    /// Set of dictionary names with an in-flight automatic `LIFETIME` refresh (prevents stampedes).
    refresh_in_flight: Mutex<HashSet<String>>,
    /// Fallback serialization lock acquired only on retry when an explicit `RELOAD DICTIONARY`
    /// collides with another concurrent reload/refresh (never blocks readers).
    reload_serialize: Mutex<()>,
    /// Store-wide monotonic generation counter assigned to every installed or mutated dictionary
    /// entry under the write lock (detects concurrent `RELOAD`, `CREATE OR REPLACE`, or
    /// `DROP`+`CREATE` during off-lock passive `LIFETIME` refreshes).
    next_reload_gen: AtomicU64,
    #[cfg(test)]
    reload_before_install_hook: Mutex<Option<ReloadInstallHook>>,
    #[cfg(test)]
    reload_before_write_lock_hook: Mutex<Option<ReloadWriteLockHook>>,
}

pub(crate) struct AutoRefreshGuard<'a> {
    store: &'a DictionaryStore,
    dict_name: String,
}

impl Drop for AutoRefreshGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.store.refresh_in_flight.lock() {
            set.remove(&self.dict_name);
        }
    }
}

impl DictionaryStore {
    /// Open or initialize `<data_dir>/dictionaries/`, loading all persisted `*.json`
    /// dictionaries (quarantining any single corrupt unencrypted file instead of bricking open).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(data_dir, None)
    }

    /// Open or initialize `<data_dir>/dictionaries/` with optional KMS `KeyRing` AES-256-GCM
    /// (`TAE2`) encryption-at-rest. Encrypted files fail closed on missing/wrong key or tamper.
    pub fn open_with_keyring(
        data_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let root_dir = data_dir.as_ref().join("dictionaries");
        fs::create_dir_all(&root_dir)?;

        let active_kr = key_ring.as_ref().filter(|kr| kr.has_master_key());
        let mut dicts = HashMap::new();
        let next_reload_gen = AtomicU64::new(1);
        for entry in fs::read_dir(&root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            match load_persisted_dict_file(&path, active_kr) {
                DictLoadOutcome::Loaded(loaded) => {
                    let mut loaded = *loaded;
                    loaded.reload_gen = next_reload_gen.fetch_add(1, Ordering::Relaxed);
                    dicts.insert(loaded.def.name.clone(), loaded);
                }
                DictLoadOutcome::FailClosed(err) => {
                    return Err(err);
                }
                DictLoadOutcome::LegacyCorrupt(err) => {
                    quarantine_corrupt_file(&path, &format!("dictionary file: {err}"));
                }
            }
        }

        let store = Self {
            root_dir,
            allowed_file_dirs: RwLock::new(Vec::new()),
            dicts: RwLock::new(dicts),
            key_ring: RwLock::new(key_ring),
            read_only: AtomicBool::new(false),
            multi_raft_member: AtomicBool::new(false),
            data_generation: RwLock::new(None),
            next_expiry_epoch_secs: AtomicU64::new(u64::MAX),
            next_dict_version: AtomicU64::new(1),
            refresh_in_flight: Mutex::new(HashSet::new()),
            reload_serialize: Mutex::new(()),
            next_reload_gen,
            #[cfg(test)]
            reload_before_install_hook: Mutex::new(None),
            #[cfg(test)]
            reload_before_write_lock_hook: Mutex::new(None),
        };
        if let Ok(guard) = store.dicts.read() {
            store.recompute_next_expiry_locked(&guard);
        }
        Ok(store)
    }

    #[inline]
    fn bump_reload_gen(&self) -> u64 {
        self.next_reload_gen.fetch_add(1, Ordering::Relaxed)
    }

    /// Attach the shared engine `data_generation` counter so every dictionary DDL, row write,
    /// reload, import, or `LIFETIME` auto-refresh invalidates the engine query result cache.
    pub(crate) fn attach_data_generation(&self, data_gen: Arc<AtomicU64>) {
        if let Ok(mut g) = self.data_generation.write() {
            *g = Some(data_gen);
        }
    }

    #[inline]
    fn bump_generation(&self) {
        if let Ok(g) = self.data_generation.read()
            && let Some(ref counter) = *g
        {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn recompute_next_expiry_locked(&self, guard: &HashMap<String, LoadedDictionary>) {
        let mut earliest = u64::MAX;
        for d in guard.values() {
            let refreshable = match d.def.source {
                DictionarySource::Table(_) => d.def.can_auto_refresh_table(),
                DictionarySource::JsonFile(_) => true,
                DictionarySource::Inline => false,
            };
            if d.def.lifetime_secs > 0 && refreshable {
                let due = d.def.last_loaded_epoch_secs.saturating_add(d.def.lifetime_secs);
                let effective = if d.last_failed_refresh_epoch_secs > 0 {
                    due.max(d.last_failed_refresh_epoch_secs.saturating_add(1))
                } else {
                    due
                };
                if effective < earliest {
                    earliest = effective;
                }
            }
        }
        self.next_expiry_epoch_secs.store(earliest, Ordering::Release);
    }

    #[inline]
    fn alloc_version(&self) -> u64 {
        self.next_dict_version.fetch_add(1, Ordering::AcqRel)
    }

    /// Mark whether this store belongs to a Multi-Raft replica. When `true`, automatic
    /// `LIFETIME` refreshes never run outside replicated apply.
    pub fn set_multi_raft_member(&self, enabled: bool) {
        self.multi_raft_member.store(enabled, Ordering::Release);
    }

    #[inline]
    pub fn is_multi_raft_member(&self) -> bool {
        self.multi_raft_member.load(Ordering::Acquire)
    }

    /// Acquire a single-flight token for an automatic `LIFETIME` refresh of `dict_name`.
    pub(crate) fn try_begin_auto_refresh(&self, dict_name: &str) -> Option<AutoRefreshGuard<'_>> {
        let mut set = self.refresh_in_flight.lock().ok()?;
        if !set.insert(dict_name.to_string()) {
            return None;
        }
        Some(AutoRefreshGuard {
            store: self,
            dict_name: dict_name.to_string(),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_reload_before_install_hook(
        &self,
        hook: Option<ReloadInstallHook>,
    ) {
        if let Ok(mut g) = self.reload_before_install_hook.lock() {
            *g = hook;
        }
    }

    #[inline]
    fn run_reload_before_install_hook(&self, _dict_name: &str) {
        #[cfg(test)]
        {
            let hook = self.reload_before_install_hook.lock().ok().and_then(|g| g.clone());
            if let Some(h) = hook {
                h(_dict_name);
            }
        }
    }

    /// Lock-free fast check: returns `true` when at least one `Table` or `JsonFile` dictionary
    /// with `lifetime_secs > 0` is due for an automatic `LIFETIME` refresh.
    #[inline]
    pub(crate) fn has_any_expired_refreshable_dict(&self) -> bool {
        if self.is_read_only() || self.is_multi_raft_member() {
            return false;
        }
        let next = self.next_expiry_epoch_secs.load(Ordering::Acquire);
        if next == u64::MAX {
            return false;
        }
        (now_unix_nanos() / 1_000_000_000) >= next
    }

    /// Return a snapshot of `dict_name`'s definition if it is a `Table`-backed dictionary whose
    /// `LIFETIME` has expired and has not already failed auto-refresh in the current second.
    pub(crate) fn expired_table_dict_def(&self, dict_name: &str) -> Option<DictionaryDef> {
        if self.is_read_only() || self.is_multi_raft_member() {
            return None;
        }
        let now_secs = now_unix_nanos() / 1_000_000_000;
        let guard = self.dicts.read().ok()?;
        let loaded = guard.get(dict_name)?;
        if matches!(loaded.def.source, DictionarySource::Table(_))
            && loaded.def.can_auto_refresh_table()
            && loaded.is_expired()
            && loaded.last_failed_refresh_epoch_secs < now_secs
        {
            Some(loaded.def.clone())
        } else {
            None
        }
    }

    /// Record that an automatic `LIFETIME` refresh attempt failed in the current second so
    /// subsequent lookups within the same second do not spin trying to reload a missing source.
    pub(crate) fn mark_auto_refresh_failed(&self, dict_name: &str) {
        let now_secs = now_unix_nanos() / 1_000_000_000;
        if let Ok(mut guard) = self.dicts.write() {
            if let Some(loaded) = guard.get_mut(dict_name) {
                loaded.last_failed_refresh_epoch_secs = now_secs;
            }
            self.recompute_next_expiry_locked(&guard);
        }
    }

    /// Look up the declared `DateTime` / `DateTime64` fractional precision (0..=9) for `attr_name`.
    pub(crate) fn attr_datetime_precision_spec(
        &self,
        dict_name: &str,
        attr_name: &str,
    ) -> Option<AttrDatetimePrecision> {
        let guard = self.dicts.read().ok()?;
        let loaded = guard.get(dict_name)?;
        let idx = *loaded.attr_index.get(attr_name)?;
        loaded.def.attributes[idx].datetime_precision_spec()
    }

    /// Enable or disable read-only replica mode on this dictionary store.
    /// When enabled, every mutating method fails closed with `DbError::PermissionDenied`.
    pub fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::Release);
    }

    /// Returns `true` when this dictionary store is in read-only mode.
    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    #[inline]
    fn ensure_writable(&self) -> Result<()> {
        if self.is_read_only() {
            return Err(DbError::PermissionDenied(
                "read-only replica: dictionary mutations are disabled".into(),
            ));
        }
        Ok(())
    }

    /// Live-rotate or attach the KMS `KeyRing` used to encrypt future persisted dictionary files.
    pub fn set_key_ring(&self, key_ring: Option<KeyRing>) {
        if let Ok(mut g) = self.key_ring.write() {
            *g = key_ring;
        }
    }

    /// Return a clone of the currently attached KMS `KeyRing`, if any.
    pub fn key_ring_clone(&self) -> Option<KeyRing> {
        self.key_ring.read().ok().and_then(|g| g.clone())
    }

    #[inline]
    fn active_master_key_ring(&self) -> Option<KeyRing> {
        self.key_ring
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|kr| kr.has_master_key())
    }

    /// Configure canonicalized directory allowlist for `FILE` (`JsonFile`)
    /// dictionary sources (P0 #8). Symlinks and paths resolving outside these
    /// directories are rejected.
    pub fn set_allowed_file_dirs(&self, dirs: Vec<PathBuf>) -> Result<()> {
        let mut canonical = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let resolved = fs::canonicalize(&dir).unwrap_or(dir);
            canonical.push(resolved);
        }
        let mut guard = self
            .allowed_file_dirs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *guard = canonical;
        Ok(())
    }

    /// Builder variant of [`Self::set_allowed_file_dirs`].
    pub fn with_allowed_file_dirs(self, dirs: Vec<PathBuf>) -> Self {
        let _ = self.set_allowed_file_dirs(dirs);
        self
    }

    /// Return currently configured allowed directories for `FILE` dictionaries.
    pub fn allowed_file_dirs(&self) -> Result<Vec<PathBuf>> {
        let guard = self
            .allowed_file_dirs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.clone())
    }

    /// Create a dictionary (`CREATE DICTIONARY`) with full P0 #6 + P0 #8 security
    /// enforcement:
    /// - `FILE` (`JsonFile`) sources require `is_admin == true`, canonicalized
    ///   containment in `allowed_file_dirs` (when configured; fails closed if
    ///   empty when `require_allowlist` is enabled via `create_dictionary_checked`),
    ///   `metadata.is_file()` (rejecting `/dev/zero`, FIFOs, symlinks outside
    ///   allowlist), and bounded `MAX_DICT_FILE_BYTES` read BEFORE acquiring write lock.
    /// - `CREATE OR REPLACE` verifies `check_owner_access` on any existing dictionary.
    pub fn create_dictionary_checked(
        &self,
        def: DictionaryDef,
        replace: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        self.create_dictionary_with_status(def, replace, false, caller_role, is_admin, caller_tenant)
            .map(|_| ())
    }

    /// Return false for a same-scope IF NOT EXISTS no-op, so only the writer
    /// that installed the definition reloads a table-backed dictionary.
    pub(crate) fn create_dictionary_with_status(
        &self,
        def: DictionaryDef,
        replace: bool,
        if_not_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<bool> {
        self.create_dictionary_from_table_with_status(
            def,
            replace,
            if_not_exists,
            caller_role,
            is_admin,
            caller_tenant,
            None,
            &[],
            is_admin,
        )
    }

    /// Atomically create or replace a dictionary, populating any `JsonFile` or `Table` source
    /// completely in memory OUTSIDE the store write lock before persisting via temp-file + fsync +
    /// atomic rename and swapping into the in-memory map.
    ///
    /// Guarantees:
    /// - Zero empty window for concurrent readers during `CREATE OR REPLACE DICTIONARY`.
    /// - Complete rollback (existing dictionary untouched in memory and on disk) on any schema,
    ///   key-coercion, permission, or I/O failure.
    /// - Crash-safe on `kill -9` (either the full previous file or the full new file is on disk).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_dictionary_from_table_with_status(
        &self,
        def: DictionaryDef,
        replace: bool,
        if_not_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
        custom_tables: Option<&CustomTableStore>,
        table_rls_pairs: &[(String, String)],
        reload_is_admin: bool,
    ) -> Result<bool> {
        self.ensure_writable()?;
        validate_dict_def(&def)?;

        let skip_existing = |existing: &DictionaryDef| -> Result<bool> {
            if replace {
                existing.check_owner_access(caller_role, is_admin, caller_tenant)?;
                return Ok(false);
            }
            existing.check_create_scope(caller_role, is_admin, caller_tenant)?;
            if if_not_exists {
                return Ok(true);
            }
            Err(DbError::InvalidArgument(format!(
                "dictionary '{}' already exists",
                existing.name
            )))
        };
        {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(existing) = guard.get(&def.name)
                && skip_existing(&existing.def)?
            {
                return Ok(false);
            }
        }

        // Build and fully populate the candidate LoadedDictionary OUTSIDE the store write lock!
        let mut loaded = LoadedDictionary::new(def);
        match loaded.def.source.clone() {
            DictionarySource::JsonFile(ref path) => {
                if !is_admin {
                    return Err(DbError::PermissionDenied(
                        "FILE dictionary source requires admin privileges".into(),
                    ));
                }
                let allowed = self.allowed_file_dirs()?;
                if allowed.is_empty() {
                    return Err(DbError::PermissionDenied(
                        "FILE dictionary source rejected: no allowed_file_dirs configured".into(),
                    ));
                }
                let canon = validate_dict_file_path(path, &allowed, true)?;
                load_json_file_bounded(&canon, &mut loaded)?;
                if !crate::cluster::apply_level::dict_replicated_apply_below(
                    crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
                ) {
                    loaded.def.require_file_allowlist = true;
                }
                let now = now_unix_nanos();
                loaded.def.last_reloaded_ns = now;
                loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
            }
            DictionarySource::Table(ref table_name) => {
                if let Some(ct) = custom_tables {
                    if let Some(resolved_table) = ct.sql_table_name(table_name) {
                        populate_loaded_dict_from_table(
                            &mut loaded,
                            &resolved_table,
                            ct,
                            caller_role,
                            caller_tenant,
                            table_rls_pairs,
                            reload_is_admin,
                        )?;
                    } else {
                        ct.ensure_not_unavailable(table_name, "CREATE DICTIONARY")?;
                    }
                }
            }
            DictionarySource::Inline => {}
        }

        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(existing) = guard.get(&loaded.def.name)
            && skip_existing(&existing.def)?
        {
            return Ok(false);
        }
        let ver = self.alloc_version();
        loaded.def_version = ver;
        loaded.data_version = ver;
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(&loaded)?;
        guard.insert(loaded.def.name.clone(), loaded);
        self.recompute_next_expiry_locked(&guard);
        self.bump_generation();
        Ok(true)
    }

    /// Create a dictionary (`CREATE DICTIONARY`). If `replace` is true, acts as
    /// `CREATE OR REPLACE DICTIONARY`. For `JsonFile`, validates `is_file()`,
    /// allowlist (if configured), and bounded `MAX_DICT_FILE_BYTES` read OUTSIDE
    /// the store write lock.
    pub fn create_dictionary(&self, def: DictionaryDef, replace: bool) -> Result<()> {
        self.ensure_writable()?;
        validate_dict_def(&def)?;

        // Read and parse any JsonFile source OUTSIDE the write lock (P0 #8)!
        let mut loaded = LoadedDictionary::new(def);
        if let DictionarySource::JsonFile(ref path) = loaded.def.source.clone() {
            let allowed = self.allowed_file_dirs()?;
            loaded.def.require_file_allowlist = !allowed.is_empty();
            if path.exists() || !allowed.is_empty() {
                let canon = validate_dict_file_path(path, &allowed, !allowed.is_empty())?;
                load_json_file_bounded(&canon, &mut loaded)?;
                let now = now_unix_nanos();
                loaded.def.last_reloaded_ns = now;
                loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
            }
        }

        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !replace && guard.contains_key(&loaded.def.name) {
            return Err(DbError::InvalidArgument(format!(
                "dictionary '{}' already exists",
                loaded.def.name
            )));
        }
        let ver = self.alloc_version();
        loaded.def_version = ver;
        loaded.data_version = ver;
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(&loaded)?;
        guard.insert(loaded.def.name.clone(), loaded);
        self.recompute_next_expiry_locked(&guard);
        self.bump_generation();
        Ok(())
    }

    /// Drop a dictionary (`DROP DICTIONARY`) and remove its persisted `.json` file.
    pub fn drop_dictionary(&self, name: &str) -> Result<bool> {
        self.ensure_writable()?;
        validate_identifier(name)?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let existed = guard.remove(name).is_some();
        if existed {
            remove_file_if_exists(&self.dict_path(name))?;
            self.recompute_next_expiry_locked(&guard);
            self.bump_generation();
        }
        Ok(existed)
    }

    /// Drop a dictionary after enforcing `check_owner_access` (P0 #6).
    pub fn drop_dictionary_checked(
        &self,
        name: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<bool> {
        self.ensure_writable()?;
        validate_identifier(name)?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(existing) = guard.get(name) {
            existing
                .def
                .check_owner_access(caller_role, is_admin, caller_tenant)?;
        } else {
            return Ok(false);
        }
        guard.remove(name);
        remove_file_if_exists(&self.dict_path(name))?;
        self.recompute_next_expiry_locked(&guard);
        self.bump_generation();
        Ok(true)
    }

    /// Upsert rows into a dictionary and atomically persist to disk.
    pub fn upsert_rows(
        &self,
        dict_name: &str,
        rows: Vec<BTreeMap<String, DictValue>>,
    ) -> Result<usize> {
        self.ensure_writable()?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get_mut(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        for row in &rows {
            loaded.upsert_row(row)?;
        }
        let now = now_unix_nanos();
        loaded.def.last_reloaded_ns = now;
        loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
        loaded.last_failed_refresh_epoch_secs = 0;
        loaded.data_version = self.alloc_version();
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(loaded)?;
        self.recompute_next_expiry_locked(&guard);
        self.bump_generation();
        Ok(rows.len())
    }

    /// Returns `true` when `dict_name`'s `LIFETIME` TTL has elapsed since its
    /// last successful load/reload.
    pub fn is_expired(&self, dict_name: &str) -> Result<bool> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        Ok(loaded.is_expired())
    }

    /// Auto-refresh a `JsonFile` dictionary outside locks if its `LIFETIME` TTL expired.
    /// Level-1, unstamped, and level-less `ReplicatedApplyGuard` (migration) statements retain
    /// the earlier synchronous reload on every expired lookup; level 2+ replicated apply skips
    /// refresh for determinism. Outside apply on a Multi-Raft replica, refresh is always skipped
    /// so replicas never diverge. Passive wall-clock refreshes also preserve
    /// `has_raw_rls_values = false` on pre-upgrade dictionaries so local reads never silently
    /// change level-2 Multi-Raft row-policy eligibility on one replica ahead of unrefreshed
    /// followers.
    pub(crate) fn maybe_auto_refresh_file(&self, dict_name: &str) {
        if self.is_read_only() {
            return;
        }
        let in_apply = crate::cluster::apply_level::dict_in_replicated_apply();
        if in_apply {
            if crate::cluster::apply_level::dict_replicated_apply_below(
                crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
            ) {
                let needs_refresh = {
                    let Ok(guard) = self.dicts.read() else {
                        return;
                    };
                    guard.get(dict_name).is_some_and(|d| {
                        matches!(d.def.source, DictionarySource::JsonFile(_)) && d.is_expired()
                    })
                };
                if needs_refresh {
                    let _ = self.reload_dictionary_inner(dict_name, true, true);
                }
            }
            return;
        }
        if self.is_multi_raft_member() {
            return;
        }
        let now_secs = now_unix_nanos() / 1_000_000_000;
        let needs_refresh = {
            let Ok(guard) = self.dicts.read() else {
                return;
            };
            guard.get(dict_name).is_some_and(|d| {
                matches!(d.def.source, DictionarySource::JsonFile(_))
                    && d.is_expired()
                    && d.last_failed_refresh_epoch_secs < now_secs
            })
        };
        if !needs_refresh {
            return;
        }
        let Some(_in_flight) = self.try_begin_auto_refresh(dict_name) else {
            return;
        };
        if self.reload_dictionary_auto(dict_name).is_err() {
            self.mark_auto_refresh_failed(dict_name);
        }
    }

    /// Verify upfront whether `scope` is permitted to read `dict_name` (enforcing source-table
    /// `SELECT` grants, dictionary/source ownership, source-table identity, row-policy
    /// applicability, and no-enumeration for missing dictionaries for all non-superusers).
    pub fn authorize_dictionary_read(&self, dict_name: &str, scope: &DictReadScope) -> Result<()> {
        self.authorize_dictionary_read_for_replicated_write(dict_name, scope, false)
    }

    /// Authorize a dictionary read, optionally requiring that no row policies apply (used on a
    /// Multi-Raft leader while the shard apply level is below
    /// `LEVEL_DICTIONARY_READ_ACCESS_CONTROL`, so level-1 legacy apply cannot bypass row policies).
    pub fn authorize_dictionary_read_for_replicated_write(
        &self,
        dict_name: &str,
        scope: &DictReadScope,
        require_no_row_policies: bool,
    ) -> Result<()> {
        if scope.is_superuser {
            return Ok(());
        }
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(loaded) = guard.get(dict_name) else {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        };
        let policies = loaded.authorize_read(dict_name, scope)?;
        if require_no_row_policies && !policies.is_empty() {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        }
        Ok(())
    }

    /// Invalidate every table-backed dictionary bound to `table_name` (called on `DROP TABLE` /
    /// `RENAME TABLE`) so stale cached rows can never be re-exposed if a different table is later
    /// created under the same name before an explicit `RELOAD DICTIONARY`.
    pub fn invalidate_table_source(&self, table_name: &str) {
        if self.is_read_only()
            || !crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            )
        {
            return;
        }
        let target_low = table_name
            .rsplit_once('.')
            .map(|(_, bare)| bare)
            .unwrap_or(table_name)
            .to_ascii_lowercase();
        let Ok(mut guard) = self.dicts.write() else {
            return;
        };
        let mut invalidated = false;
        for loaded in guard.values_mut() {
            if let DictionarySource::Table(ref src) = loaded.def.source {
                let src_low = src
                    .rsplit_once('.')
                    .map(|(_, bare)| bare)
                    .unwrap_or(src.as_str())
                    .to_ascii_lowercase();
                if src_low == target_low {
                    loaded.source_table_identity = Some(INVALIDATED_SOURCE_IDENTITY.to_string());
                    loaded.data_version = self.alloc_version();
                    loaded.reload_gen = self.bump_reload_gen();
                    let _ = self.persist_dict_file(loaded);
                    invalidated = true;
                }
            }
        }
        if invalidated {
            self.bump_generation();
        }
    }

    /// Full RBAC + RLS authorized `dictGet` lookup.
    ///
    /// Single read-lock hot path: authorizes dictionary ownership, source-table `SELECT`
    /// privilege, source-table ownership, and row-policy applicability BEFORE any file refresh,
    /// schema validation, or key lookup. Only drops and re-acquires the lock on the rare expired
    /// `JsonFile` refresh path. Rows excluded by applicable row policies return `Ok(None)`,
    /// indistinguishable from missing keys.
    pub fn dict_get_authorized(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
    ) -> Result<Option<DictValue>> {
        if scope.is_superuser {
            return self.dict_get_scoped(dict_name, attr_name, key, None, true);
        }
        self.dict_get_authorized_inner(dict_name, attr_name, key, scope, true)
    }

    fn dict_get_authorized_inner(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
        allow_file_refresh: bool,
    ) -> Result<Option<DictValue>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(loaded) = guard.get(dict_name) else {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        };
        let policies = loaded.authorize_read(dict_name, scope)?;
        let now_secs = now_unix_nanos() / 1_000_000_000;
        if allow_file_refresh
            && !self.is_read_only()
            && !self.is_multi_raft_member()
            && !crate::cluster::apply_level::dict_in_replicated_apply()
            && matches!(loaded.def.source, DictionarySource::JsonFile(_))
            && loaded.is_expired()
            && loaded.last_failed_refresh_epoch_secs < now_secs
        {
            drop(guard);
            if let Some(_in_flight) = self.try_begin_auto_refresh(dict_name)
                && self.reload_dictionary_auto(dict_name).is_err()
            {
                self.mark_auto_refresh_failed(dict_name);
            }
            return self.dict_get_authorized_inner(dict_name, attr_name, key, scope, false);
        }
        let attr_idx = *loaded.attr_index.get(attr_name).ok_or_else(|| {
            DbError::NotFound(format!(
                "attribute '{attr_name}' not found in dictionary '{dict_name}'"
            ))
        })?;
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !loaded.entries.contains_key(&canon) {
            return Ok(None);
        }
        if !policies.is_empty() && !loaded.row_satisfies_rls_policies(&canon, &policies) {
            return Ok(None);
        }
        let attr_type = &loaded.def.attributes[attr_idx].attr_type;
        Ok(loaded
            .entries
            .get(&canon)
            .and_then(|row| row.get(attr_name).cloned())
            .map(|v| normalize_attr_value_for_read(attr_type, v)))
    }

    /// Full RBAC + RLS authorized `dictHas` lookup.
    ///
    /// Single read-lock hot path: checks authorization BEFORE any file refresh or key
    /// canonicalization; rows excluded by applicable row policies return `Ok(false)`.
    pub fn dict_has_authorized(
        &self,
        dict_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
    ) -> Result<bool> {
        if scope.is_superuser {
            return self.dict_has_scoped(dict_name, key, None, true);
        }
        self.dict_has_authorized_inner(dict_name, key, scope, true)
    }

    fn dict_has_authorized_inner(
        &self,
        dict_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
        allow_file_refresh: bool,
    ) -> Result<bool> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(loaded) = guard.get(dict_name) else {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        };
        let policies = loaded.authorize_read(dict_name, scope)?;
        let now_secs = now_unix_nanos() / 1_000_000_000;
        if allow_file_refresh
            && !self.is_read_only()
            && !self.is_multi_raft_member()
            && !crate::cluster::apply_level::dict_in_replicated_apply()
            && matches!(loaded.def.source, DictionarySource::JsonFile(_))
            && loaded.is_expired()
            && loaded.last_failed_refresh_epoch_secs < now_secs
        {
            drop(guard);
            if let Some(_in_flight) = self.try_begin_auto_refresh(dict_name)
                && self.reload_dictionary_auto(dict_name).is_err()
            {
                self.mark_auto_refresh_failed(dict_name);
            }
            return self.dict_has_authorized_inner(dict_name, key, scope, false);
        }
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !loaded.entries.contains_key(&canon) {
            return Ok(false);
        }
        Ok(policies.is_empty() || loaded.row_satisfies_rls_policies(&canon, &policies))
    }

    /// ClickHouse `dictGet(dict_name, attr_name, key)`.
    ///
    /// Returns `Ok(None)` when `key` is absent from the dictionary, or
    /// `Ok(Some(value))` when `key` is found (preserving `DictValue::Null` for
    /// nullable attributes whose stored value is NULL).
    pub fn dict_get(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
    ) -> Result<Option<DictValue>> {
        self.dict_get_scoped(dict_name, attr_name, key, None, true)
    }

    /// Tenant-RLS-enforcing `dictGet` (P0 #6 / P0 #7):
    /// - Denies access (`PermissionDenied`) if the dictionary is scoped to a
    ///   different tenant (`def.tenant_scope`) and `!is_admin`.
    /// - Hides individual rows whose `project_id`/`tenant_id`/`org_id` does not
    ///   match `caller_tenant` when `!is_admin`.
    /// - Triggers `LIFETIME` auto-refresh for expired `JsonFile` dictionaries.
    pub fn dict_get_scoped(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<Option<DictValue>> {
        self.maybe_auto_refresh_file(dict_name);
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        if !is_admin
            && let Some(ref dt) = loaded.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(dt))
        {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant read denied for dictionary '{dict_name}'"
            )));
        }
        let attr_idx = *loaded.attr_index.get(attr_name).ok_or_else(|| {
            DbError::NotFound(format!(
                "attribute '{attr_name}' not found in dictionary '{dict_name}'"
            ))
        })?;
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !is_admin
            && let Some(ct) = caller_tenant
            && !loaded.row_visible_to_tenant(&canon, ct)
        {
            return Ok(None);
        }
        let attr_type = &loaded.def.attributes[attr_idx].attr_type;
        Ok(loaded
            .entries
            .get(&canon)
            .and_then(|row| row.get(attr_name).cloned())
            .map(|v| normalize_attr_value_for_read(attr_type, v)))
    }

    /// ClickHouse `dictGetOrDefault(dict_name, attr_name, key, default)`.
    pub fn dict_get_or_default(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        default: DictValue,
    ) -> Result<DictValue> {
        Ok(self
            .dict_get(dict_name, attr_name, key)?
            .unwrap_or(default))
    }

    /// Tenant-RLS-enforcing `dictGetOrDefault` (P0 #6 / P0 #7).
    pub fn dict_get_or_default_scoped(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        default: DictValue,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<DictValue> {
        Ok(self
            .dict_get_scoped(dict_name, attr_name, key, caller_tenant, is_admin)?
            .unwrap_or(default))
    }

    /// Lookup `dict_get`, falling back to the attribute's configured schema
    /// default value when `key` is absent.
    pub fn dict_get_or_attr_default(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
    ) -> Result<DictValue> {
        self.maybe_auto_refresh_file(dict_name);
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        let attr_idx = *loaded.attr_index.get(attr_name).ok_or_else(|| {
            DbError::NotFound(format!(
                "attribute '{attr_name}' not found in dictionary '{dict_name}'"
            ))
        })?;
        let canon = loaded.canonicalize_lookup_key(key)?;
        let attr = &loaded.def.attributes[attr_idx];
        let val = loaded
            .entries
            .get(&canon)
            .and_then(|row| row.get(attr_name).cloned())
            .unwrap_or_else(|| attr.default_value.clone());
        Ok(normalize_attr_value_for_read(&attr.attr_type, val))
    }

    /// ClickHouse `dictHas(dict_name, key)` — returns `true` iff `key` exists in dictionary.
    pub fn dict_has(&self, dict_name: &str, key: &DictKey) -> Result<bool> {
        self.dict_has_scoped(dict_name, key, None, true)
    }

    /// Tenant-RLS-enforcing `dictHas` (P0 #6 / P0 #7).
    pub fn dict_has_scoped(
        &self,
        dict_name: &str,
        key: &DictKey,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<bool> {
        self.maybe_auto_refresh_file(dict_name);
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        if !is_admin
            && let Some(ref dt) = loaded.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(dt))
        {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant read denied for dictionary '{dict_name}'"
            )));
        }
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !loaded.entries.contains_key(&canon) {
            return Ok(false);
        }
        if !is_admin
            && let Some(ct) = caller_tenant
            && !loaded.row_visible_to_tenant(&canon, ct)
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Reload a dictionary (`RELOAD DICTIONARY`).
    ///
    /// - `JsonFile(path)`: validates allowlist (when required by the dictionary or configured) +
    ///   `is_file()` + `MAX_DICT_FILE_BYTES` and reads/parses the file **OUTSIDE** the store write
    ///   lock before swapping atomically (P0 #8)!
    /// - `Inline` / `Table`: updates reload timestamp.
    pub fn reload_dictionary(&self, dict_name: &str) -> Result<usize> {
        self.reload_dictionary_inner(dict_name, true, false)
    }

    /// Background `LIFETIME` auto-refresh variant of [`Self::reload_dictionary`]. Yields without
    /// installing when a concurrent mutation commits first so stale refreshes never overwrite
    /// explicit reloads or `CREATE OR REPLACE`, and preserves `!has_raw_rls_values` on legacy
    /// dictionaries.
    pub(crate) fn reload_dictionary_auto(&self, dict_name: &str) -> Result<usize> {
        self.reload_dictionary_inner(dict_name, false, true)
    }

    fn reload_dictionary_inner(
        &self,
        dict_name: &str,
        retry_on_data_conflict: bool,
        preserve_legacy_rls_flag: bool,
    ) -> Result<usize> {
        const MAX_RELOAD_CAS_RETRIES: usize = 8;
        self.ensure_writable()?;
        let mut serialize_guard = None;
        for attempt in 0..=MAX_RELOAD_CAS_RETRIES {
            if attempt > 0 && serialize_guard.is_none() {
                serialize_guard = Some(
                    self.reload_serialize
                        .lock()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?,
                );
            }
            let (
                def_snapshot,
                prev_has_raw_rls_values,
                prev_reload_gen,
                start_def_version,
                start_data_version,
            ) = {
                let guard = self
                    .dicts
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let d = guard.get(dict_name).ok_or_else(|| {
                    DbError::NotFound(format!("dictionary '{dict_name}' not found"))
                })?;
                (
                    d.def.clone(),
                    d.has_raw_rls_values,
                    d.reload_gen,
                    d.def_version,
                    d.data_version,
                )
            };

            if let DictionarySource::JsonFile(ref path) = def_snapshot.source {
                let allowed = self.allowed_file_dirs()?;
                let require_allowlist =
                    def_snapshot.require_file_allowlist || !allowed.is_empty();
                if require_allowlist && allowed.is_empty() {
                    return Err(DbError::PermissionDenied(
                        "FILE dictionary reload rejected: no allowed_file_dirs configured".into(),
                    ));
                }
                let canon = validate_dict_file_path(path, &allowed, require_allowlist)?;
                let mut fresh = LoadedDictionary::new(def_snapshot);
                // Passive LIFETIME auto-refresh is driven by local wall-clock reads outside any
                // Raft apply scope and must preserve both `!has_raw_rls_values` AND case-sensitive
                // key matching (`upsert_row` checks `self.has_raw_rls_values`) for any legacy or
                // level-1-loaded dictionary. Only explicit `RELOAD DICTIONARY` /
                // `SYSTEM RELOAD DICTIONARIES` at level 2+ (or direct standalone) upgrades it.
                if preserve_legacy_rls_flag && !prev_has_raw_rls_values {
                    fresh.has_raw_rls_values = false;
                }
                load_json_file_bounded(&canon, &mut fresh)?;
                let now = now_unix_nanos();
                fresh.def.last_reloaded_ns = now;
                fresh.def.last_loaded_epoch_secs = now / 1_000_000_000;

                self.run_reload_before_install_hook(dict_name);

                #[cfg(test)]
                if preserve_legacy_rls_flag {
                    let hook = self
                        .reload_before_write_lock_hook
                        .lock()
                        .ok()
                        .and_then(|mut g| g.take());
                    if let Some(f) = hook {
                        f();
                    }
                }

                let mut guard = self
                    .dicts
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let loaded = guard.get_mut(dict_name).ok_or_else(|| {
                    DbError::NotFound(format!("dictionary '{dict_name}' not found"))
                })?;
                if loaded.def_version != start_def_version {
                    return Ok(loaded.entries.len());
                }
                if preserve_legacy_rls_flag
                    && (loaded.reload_gen != prev_reload_gen
                        || (!loaded.has_raw_rls_values && fresh.has_raw_rls_values))
                {
                    // A concurrent explicit RELOAD, CREATE OR REPLACE, DROP+CREATE, or other
                    // refresh advanced this dictionary while reading outside the lock; discard
                    // this stale passive refresh so explicit (e.g. level-2) reloads always win.
                    return Ok(loaded.entries.len());
                }
                if loaded.data_version != start_data_version {
                    if !retry_on_data_conflict {
                        return Ok(loaded.entries.len());
                    }
                    drop(guard);
                    continue;
                }
                fresh.def_version = start_def_version;
                fresh.data_version = self.alloc_version();
                fresh.reload_gen = self.bump_reload_gen();
                self.persist_dict_file(&fresh)?;
                let count = fresh.entries.len();
                *loaded = fresh;
                self.recompute_next_expiry_locked(&guard);
                self.bump_generation();
                return Ok(count);
            }

            let mut guard = self
                .dicts
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let loaded = guard
                .get_mut(dict_name)
                .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
            if loaded.def_version != start_def_version {
                return Ok(loaded.entries.len());
            }
            if loaded.data_version != start_data_version && !retry_on_data_conflict {
                return Ok(loaded.entries.len());
            }
            let now = now_unix_nanos();
            loaded.def.last_reloaded_ns = now;
            loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
            loaded.last_failed_refresh_epoch_secs = 0;
            loaded.data_version = self.alloc_version();
            loaded.reload_gen = self.bump_reload_gen();
            self.persist_dict_file(loaded)?;
            let count = loaded.entries.len();
            self.recompute_next_expiry_locked(&guard);
            self.bump_generation();
            return Ok(count);
        }
        Err(DbError::Conflict(format!(
            "concurrent mutation while reloading dictionary '{dict_name}'; retry"
        )))
    }

    /// Reload a `DictionarySource::Table(table_name)` dictionary from a
    /// [`CustomTableStore`] using `FINAL` LWW resolution.
    pub fn reload_dictionary_from_table(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_scoped(dict_name, custom_tables, None, true)
    }

    /// Tenant-RLS-aware reload of a `DictionarySource::Table(table_name)`
    /// dictionary from [`CustomTableStore`] (P0 #6 / P0 #7).
    ///
    /// When `!is_admin` and `tenant_filter` (or the dictionary's own `tenant_scope`)
    /// is set, ONLY rows matching that tenant are loaded into the dictionary, and
    /// the source table's own `tenant_scope` is verified!
    pub fn reload_dictionary_from_table_scoped(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        tenant_filter: Option<&str>,
        is_admin: bool,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_with_rls(
            dict_name,
            custom_tables,
            None,
            tenant_filter,
            &[],
            is_admin,
        )
    }

    pub fn reload_dictionary_from_table_with_rls(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        caller_role: Option<&str>,
        tenant_filter: Option<&str>,
        rls_filters: &[(String, String)],
        is_admin: bool,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_with_rls_inner(
            dict_name,
            custom_tables,
            caller_role,
            tenant_filter,
            rls_filters,
            is_admin,
            true,
            false,
        )
    }

    /// Explicit SQL `RELOAD DICTIONARY` for a `Table`-backed dictionary.
    ///
    /// When `stamp_legacy_refresh_scope` is `true` and the definition predates refresh-scope
    /// tracking (`!def.can_auto_refresh_table()`), persists the caller's verified refresh scope so
    /// subsequent `SYSTEM RELOAD DICTIONARIES` and `LIFETIME` auto-refreshes honor that scope.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reload_dictionary_from_table_with_rls_stamping(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        caller_role: Option<&str>,
        tenant_filter: Option<&str>,
        rls_filters: &[(String, String)],
        is_admin: bool,
        stamp_legacy_refresh_scope: bool,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_with_rls_inner(
            dict_name,
            custom_tables,
            caller_role,
            tenant_filter,
            rls_filters,
            is_admin,
            true,
            stamp_legacy_refresh_scope,
        )
    }

    /// Background `LIFETIME` auto-refresh variant of
    /// [`Self::reload_dictionary_from_table_with_rls`]. Yields without installing when a
    /// concurrent mutation commits first.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reload_dictionary_from_table_with_rls_auto(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        caller_role: Option<&str>,
        tenant_filter: Option<&str>,
        rls_filters: &[(String, String)],
        is_admin: bool,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_with_rls_inner(
            dict_name,
            custom_tables,
            caller_role,
            tenant_filter,
            rls_filters,
            is_admin,
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reload_dictionary_from_table_with_rls_inner(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        caller_role: Option<&str>,
        tenant_filter: Option<&str>,
        rls_filters: &[(String, String)],
        is_admin: bool,
        retry_on_data_conflict: bool,
        stamp_legacy_refresh_scope: bool,
    ) -> Result<usize> {
        const MAX_RELOAD_CAS_RETRIES: usize = 8;
        self.ensure_writable()?;
        let mut serialize_guard = None;
        for attempt in 0..=MAX_RELOAD_CAS_RETRIES {
            if attempt > 0 && serialize_guard.is_none() {
                serialize_guard = Some(
                    self.reload_serialize
                        .lock()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?,
                );
            }
            let (def_snapshot, table_name, start_def_version, start_data_version) = {
                let guard = self
                    .dicts
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let loaded = guard.get(dict_name).ok_or_else(|| {
                    DbError::NotFound(format!("dictionary '{dict_name}' not found"))
                })?;
                let tname = match &loaded.def.source {
                    DictionarySource::Table(t) => t.clone(),
                    _ => {
                        return Err(DbError::InvalidArgument(format!(
                            "dictionary '{dict_name}' is not backed by a Table source"
                        )));
                    }
                };
                (
                    loaded.def.clone(),
                    tname,
                    loaded.def_version,
                    loaded.data_version,
                )
            };

            let resolved_table = if crate::cluster::apply_level::dict_replicated_apply_below(
                crate::cluster::apply_level::LEVEL_DICTIONARY_LOOKUP_ERRORS,
            ) {
                table_name.clone()
            } else {
                custom_tables.sql_table_name(&table_name).ok_or_else(|| {
                    DbError::NotFound(format!(
                        "source table '{table_name}' for dictionary '{dict_name}' not found"
                    ))
                })?
            };

            // Scan and build fresh dictionary OUTSIDE store write lock!
            let mut fresh = LoadedDictionary::new(def_snapshot);
            populate_loaded_dict_from_table(
                &mut fresh,
                &resolved_table,
                custom_tables,
                caller_role,
                tenant_filter,
                rls_filters,
                is_admin,
            )?;
            if stamp_legacy_refresh_scope && !fresh.def.can_auto_refresh_table() {
                fresh.def = fresh.def.with_refresh_scope(
                    caller_role.map(str::to_string),
                    tenant_filter.map(str::to_string),
                    rls_filters.to_vec(),
                    is_admin && rls_filters.is_empty() && tenant_filter.is_none(),
                );
            }

            self.run_reload_before_install_hook(dict_name);

            let mut guard = self
                .dicts
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let loaded = guard
                .get_mut(dict_name)
                .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
            if loaded.def_version != start_def_version {
                return Ok(loaded.entries.len());
            }
            if loaded.data_version != start_data_version {
                if !retry_on_data_conflict {
                    return Ok(loaded.entries.len());
                }
                drop(guard);
                continue;
            }
            fresh.def_version = start_def_version;
            fresh.data_version = self.alloc_version();
            fresh.reload_gen = self.bump_reload_gen();
            self.persist_dict_file(&fresh)?;
            let count = fresh.entries.len();
            *loaded = fresh;
            self.recompute_next_expiry_locked(&guard);
            self.bump_generation();
            return Ok(count);
        }
        Err(DbError::Conflict(format!(
            "concurrent mutation while reloading dictionary '{dict_name}'; retry"
        )))
    }

    /// List all registered dictionary definitions sorted by name.
    pub fn list_dictionaries(&self) -> Result<Vec<DictionaryDef>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<DictionaryDef> = guard.values().map(|d| d.def.clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Returns `true` when no dictionaries are registered in the store.
    pub fn is_empty(&self) -> bool {
        self.dicts.read().map(|g| g.is_empty()).unwrap_or(false)
    }

    /// Fetch metadata definition of a single dictionary.
    pub fn get_dictionary(&self, name: &str) -> Result<Option<DictionaryDef>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(name).map(|d| d.def.clone()))
    }

    /// Number of keys currently loaded in `dict_name`.
    pub fn entry_count(&self, dict_name: &str) -> Result<usize> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        Ok(loaded.entries.len())
    }

    /// Export all dictionaries (definitions + rows) as JSON bytes for stateless S3 persistence.
    pub fn export_state_bytes(&self) -> Result<Vec<u8>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut names: Vec<&String> = guard.keys().collect();
        names.sort();
        let arr: Vec<JsonValue> = names
            .into_iter()
            .map(|n| guard[n].to_persisted_json())
            .collect();
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("dictionaries".into(), JsonValue::Array(arr));
        Ok(JsonValue::Object(root).to_canonical_string().into_bytes())
    }

    /// Export the state of [`Self::export_state_bytes`] as a definitions document followed by
    /// bounded row parts, so a Multi-Raft snapshot never needs one chunk for every dictionary.
    ///
    /// `emit` receives [`DictStateExportPart::Defs`] first, also when there are no
    /// dictionaries, then the row parts of each dictionary in name order. A part holds at most
    /// `target_part_bytes` of JSON unless one row is larger, which then travels alone.
    /// [`DictStateImport`] followed by [`Self::finish_state_import`] installs exactly what
    /// [`Self::import_state_bytes`] would.
    pub fn export_state_parts<F>(&self, target_part_bytes: usize, mut emit: F) -> Result<()>
    where
        F: FnMut(DictStateExportPart) -> Result<()>,
    {
        let mut exported: Vec<(String, JsonValue, Vec<JsonValue>)> = Vec::new();
        {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut names: Vec<&String> = guard.keys().collect();
            names.sort();
            for name in names {
                let mut header = guard[name].to_persisted_json();
                let rows = match &mut header {
                    JsonValue::Object(map) => match map.insert("rows".into(), JsonValue::Array(Vec::new())) {
                        Some(JsonValue::Array(rows)) => rows,
                        _ => Vec::new(),
                    },
                    _ => Vec::new(),
                };
                exported.push((name.clone(), header, rows));
            }
        }
        let headers: Vec<JsonValue> = exported.iter().map(|(_, h, _)| h.clone()).collect();
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("dictionaries".into(), JsonValue::Array(headers));
        emit(DictStateExportPart::Defs(
            JsonValue::Object(root).to_canonical_string(),
        ))?;
        for (name, _, rows) in exported {
            let owner = JsonValue::String(name).to_canonical_string();
            crate::storage::materialized_views::emit_json_array_parts(
                "dict",
                &owner,
                "rows",
                rows,
                target_part_bytes,
                |s| emit(DictStateExportPart::Part(s)),
            )?;
        }
        Ok(())
    }

    /// Hydrate dictionaries from bytes produced by [`Self::export_state_bytes`].
    pub fn import_state_bytes(&self, bytes: &[u8]) -> Result<()> {
        self.import_state_bytes_with_id_remap(bytes, &HashMap::new())
    }

    /// Hydrate dictionaries from bytes produced by [`Self::export_state_bytes`], remapping any
    /// live `source_table_id` entries through `id_remap` so snapshot-installed replicas stay bound
    /// to freshly assigned local table UUIDs while stale/invalidated bindings remain fail-closed.
    pub fn import_state_bytes_with_id_remap(
        &self,
        bytes: &[u8],
        id_remap: &HashMap<String, String>,
    ) -> Result<()> {
        self.ensure_writable()?;
        let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut fresh = HashMap::new();
        if let Some(arr) = parsed.get("dictionaries").and_then(|x| x.as_array()) {
            for item in arr {
                let loaded = LoadedDictionary::from_persisted_json(item)?;
                validate_identifier(&loaded.def.name)?;
                fresh.insert(loaded.def.name.clone(), loaded);
            }
        }
        self.install_imported_with_remap(fresh, id_remap)
    }

    /// Install the dictionaries that `import` rebuilt from [`Self::export_state_parts`],
    /// replacing every loaded dictionary exactly as [`Self::import_state_bytes`] does. An
    /// import with no dictionaries removes every local one.
    pub fn finish_state_import(&self, import: DictStateImport) -> Result<()> {
        self.finish_state_import_with_id_remap(import, &HashMap::new())
    }

    /// Variant of [`Self::finish_state_import`] that remaps live `source_table_id` bindings
    /// through `id_remap` before persisting dictionary files.
    pub fn finish_state_import_with_id_remap(
        &self,
        import: DictStateImport,
        id_remap: &HashMap<String, String>,
    ) -> Result<()> {
        self.ensure_writable()?;
        self.install_imported_with_remap(import.dicts, id_remap)
    }

    /// Remap currently loaded dictionaries' `source_table_identity` bindings through `id_remap`
    /// and persist any updated dictionary files. Used when a snapshot stream delivers custom
    /// table schemas after dictionary state.
    pub fn remap_source_table_identities(&self, id_remap: &HashMap<String, String>) -> Result<()> {
        if id_remap.is_empty() {
            return Ok(());
        }
        self.ensure_writable()?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut remapped = false;
        for loaded in guard.values_mut() {
            if let Some(ref cur) = loaded.source_table_identity
                && let Some(new_id) = id_remap.get(cur)
                && new_id != cur
            {
                loaded.source_table_identity = Some(new_id.clone());
                loaded.data_version = self.alloc_version();
                loaded.reload_gen = self.bump_reload_gen();
                self.persist_dict_file(loaded)?;
                remapped = true;
            }
        }
        if remapped {
            self.bump_generation();
        }
        Ok(())
    }

    /// Replace every loaded dictionary with `fresh` and rewrite the dictionary files.
    fn install_imported_with_remap(
        &self,
        mut fresh: HashMap<String, LoadedDictionary>,
        id_remap: &HashMap<String, String>,
    ) -> Result<()> {
        if !id_remap.is_empty() {
            for loaded in fresh.values_mut() {
                if let Some(ref cur) = loaded.source_table_identity
                    && let Some(new_id) = id_remap.get(cur)
                {
                    loaded.source_table_identity = Some(new_id.clone());
                }
            }
        }
        for loaded in fresh.values_mut() {
            let ver = self.alloc_version();
            loaded.def_version = ver;
            loaded.data_version = ver;
            loaded.reload_gen = self.bump_reload_gen();
        }
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let old_names: Vec<String> = guard.keys().cloned().collect();
        *guard = fresh;
        for old_name in old_names {
            if !guard.contains_key(&old_name) {
                let _ = fs::remove_file(self.dict_path(&old_name));
            }
        }
        for loaded in guard.values() {
            self.persist_dict_file(loaded)?;
        }
        self.recompute_next_expiry_locked(&guard);
        self.bump_generation();
        Ok(())
    }

    fn dict_path(&self, name: &str) -> PathBuf {
        self.root_dir.join(format!("{name}.json"))
    }

    fn persist_dict_file(&self, loaded: &LoadedDictionary) -> Result<()> {
        self.ensure_writable()?;
        let plain = loaded.to_persisted_json().to_canonical_string().into_bytes();
        let disk_bytes = if let Some(ref kr) = self.active_master_key_ring() {
            kr.encrypt(&dict_file_aad(&loaded.def.name), &plain)?
        } else {
            plain
        };
        atomic_write_bytes(&self.dict_path(&loaded.def.name), &disk_bytes)
    }
}

fn populate_loaded_dict_from_table(
    target: &mut LoadedDictionary,
    resolved_table: &str,
    custom_tables: &CustomTableStore,
    caller_role: Option<&str>,
    tenant_filter: Option<&str>,
    rls_filters: &[(String, String)],
    is_admin: bool,
) -> Result<()> {
    let effective_tenant: Option<String> = if is_admin {
        tenant_filter.map(|s| s.to_string())
    } else {
        tenant_filter
            .map(|s| s.to_string())
            .or_else(|| target.def.tenant_scope.clone())
    };

    let src_schema = custom_tables.describe_table(resolved_table)?;
    if !is_admin {
        if src_schema.owner_role.is_some() || src_schema.tenant_scope.is_some() {
            src_schema.check_owner_access(
                caller_role.or(target.def.owner_role.as_deref()),
                false,
                effective_tenant.as_deref(),
            )?;
        }
        if let Some(ref st) = src_schema.tenant_scope
            && !effective_tenant
                .as_deref()
                .is_some_and(|ct| ct.eq_ignore_ascii_case(st))
        {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant dictionary load denied for source table '{resolved_table}'"
            )));
        }
    }

    let declared_lower: HashSet<String> = if src_schema.allow_extra_columns {
        src_schema
            .columns
            .iter()
            .map(|c| c.name.to_ascii_lowercase())
            .collect()
    } else {
        HashSet::new()
    };

    let src_identity = source_table_identity(&src_schema.table_uuid, src_schema.created_ns);
    let rows = custom_tables.scan_rows_arc(resolved_table, true)?;
    if target.has_raw_rls_values {
        target.source_table_identity = Some(src_identity);
    }
    for row in rows {
        if let Some(ref tenant) = effective_tenant
            && !custom_row_matches_tenant(&row, tenant)
        {
            continue;
        }
        if !is_admin
            && !rls_filters.is_empty()
            && !custom_row_matches_rls_filters(&row, rls_filters)
        {
            continue;
        }
        if target.has_raw_rls_values
            && src_schema.allow_extra_columns
            && !target.observed_extra_cols_overflowed
        {
            for col_name in row.keys() {
                if col_name.starts_with("__trajectdb_") {
                    continue;
                }
                let low = col_name.to_ascii_lowercase();
                if !declared_lower.contains(&low)
                    && !target.observed_source_extra_cols.contains(&low)
                {
                    if target.observed_source_extra_cols.len() < MAX_OBSERVED_EXTRA_COLS {
                        target.observed_source_extra_cols.insert(low);
                    } else {
                        target.observed_extra_cols_overflowed = true;
                        break;
                    }
                }
            }
        }
        let dict_row = json_object_to_dict_row(&row);
        target.upsert_row(&dict_row)?;
    }
    let now = now_unix_nanos();
    target.def.last_reloaded_ns = now;
    target.def.last_loaded_epoch_secs = now / 1_000_000_000;
    target.last_failed_refresh_epoch_secs = 0;
    Ok(())
}

fn validate_dict_def(def: &DictionaryDef) -> Result<()> {
    validate_identifier(&def.name)?;
    if def.primary_keys.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "dictionary '{}' must declare at least one primary key",
            def.name
        )));
    }
    if matches!(
        def.layout,
        DictionaryLayout::Flat | DictionaryLayout::Hashed
    ) && def.primary_keys.len() != 1
    {
        return Err(DbError::InvalidArgument(format!(
            "dictionary '{}' with layout {} must have exactly 1 primary key",
            def.name,
            def.layout.as_str()
        )));
    }
    Ok(())
}

/// Validate a `FILE` dictionary source path (P0 #8):
/// - Canonicalizes path (resolving all symlinks and `..`)
/// - Requires `metadata.is_file()` (rejecting `/dev/zero`, FIFOs, sockets, dirs)
/// - When `enforce_allowlist` is true, requires canonical path to reside inside
///   one of `allowed_dirs`.
fn validate_dict_file_path(
    path: &Path,
    allowed_dirs: &[PathBuf],
    enforce_allowlist: bool,
) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path).map_err(|e| {
        DbError::PermissionDenied(format!(
            "FILE dictionary path '{}' cannot be resolved: {e}",
            path.display()
        ))
    })?;
    let meta = fs::metadata(&canonical).map_err(|e| {
        DbError::PermissionDenied(format!(
            "FILE dictionary path '{}' metadata error: {e}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(DbError::PermissionDenied(format!(
            "FILE dictionary path '{}' is not a regular file",
            canonical.display()
        )));
    }
    if enforce_allowlist {
        let permitted = allowed_dirs.iter().any(|dir| {
            let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            canonical.starts_with(&canon_dir)
        });
        if !permitted {
            return Err(DbError::PermissionDenied(format!(
                "FILE dictionary path '{}' is outside allowed_file_dirs",
                canonical.display()
            )));
        }
    }
    Ok(canonical)
}

enum DictLoadOutcome {
    Loaded(Box<LoadedDictionary>),
    FailClosed(DbError),
    LegacyCorrupt(DbError),
}

#[inline]
fn dict_file_aad(dict_name: &str) -> Vec<u8> {
    format!("trajectdb:dict:{dict_name}").into_bytes()
}

fn load_persisted_dict_file(path: &Path, active_kr: Option<&KeyRing>) -> DictLoadOutcome {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return DictLoadOutcome::FailClosed(DbError::Io(e)),
    };
    let is_env = is_aead_envelope(&raw);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let plain = if is_env {
        let Some(kr) = active_kr else {
            return DictLoadOutcome::FailClosed(DbError::Corruption(format!(
                "dictionary file '{}' is AEAD-encrypted but no KMS KeyRing was provided",
                path.display()
            )));
        };
        match kr.decrypt(&dict_file_aad(stem), &raw) {
            Ok(p) => p,
            Err(e) => return DictLoadOutcome::FailClosed(e),
        }
    } else if active_kr.is_some() {
        return DictLoadOutcome::FailClosed(DbError::Corruption(format!(
            "plaintext or tampered dictionary file '{}' rejected while KMS KeyRing is configured",
            path.display()
        )));
    } else {
        raw
    };
    let text = match String::from_utf8(plain) {
        Ok(s) => s,
        Err(e) => {
            let err = DbError::Corruption(format!("dictionary file invalid UTF-8: {e}"));
            return if is_env {
                DictLoadOutcome::FailClosed(err)
            } else {
                DictLoadOutcome::LegacyCorrupt(err)
            };
        }
    };
    let parsed = match json::parse(&text) {
        Ok(v) => v,
        Err(e) => {
            return if is_env {
                DictLoadOutcome::FailClosed(e)
            } else {
                DictLoadOutcome::LegacyCorrupt(e)
            };
        }
    };
    match LoadedDictionary::from_persisted_json(&parsed) {
        Ok(loaded) => DictLoadOutcome::Loaded(Box::new(loaded)),
        Err(e) => {
            if is_env {
                DictLoadOutcome::FailClosed(e)
            } else {
                DictLoadOutcome::LegacyCorrupt(e)
            }
        }
    }
}

/// Bounded streaming read of a JSON / NDJSON dictionary file capped at
/// `MAX_DICT_FILE_BYTES` (32 MiB) via `Read::take(limit + 1)` (P0 #8).
fn load_json_file_bounded(path: &Path, target: &mut LoadedDictionary) -> Result<()> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_DICT_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_DICT_FILE_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "FILE dictionary '{}' exceeds MAX_DICT_FILE_BYTES ({} bytes)",
            path.display(),
            MAX_DICT_FILE_BYTES
        )));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| DbError::Json(format!("dictionary file invalid UTF-8: {e}")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with('[') {
        let parsed = json::parse(trimmed)?;
        if let Some(arr) = parsed.as_array() {
            for item in arr {
                if let JsonValue::Object(map) = item {
                    let row = json_object_to_dict_row(map);
                    target.upsert_row(&row)?;
                }
            }
        }
    } else {
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let parsed = json::parse(l)?;
            if let JsonValue::Object(map) = &parsed {
                let row = json_object_to_dict_row(map);
                target.upsert_row(&row)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod state_parts_tests {
    use super::*;

    fn temp_store(tag: &str) -> (PathBuf, DictionaryStore) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_parts_{tag}_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let store = DictionaryStore::open(&dir).unwrap();
        (dir, store)
    }

    fn hashed_def(name: &str) -> DictionaryDef {
        DictionaryDef::new(
            name,
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "label",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Inline,
            0,
        )
    }

    fn fill(store: &DictionaryStore, name: &str, rows: usize) {
        store.create_dictionary(hashed_def(name), false).unwrap();
        let rows = (0..rows)
            .map(|i| {
                BTreeMap::from([
                    ("id".to_string(), DictValue::String(format!("k{i:04}"))),
                    ("label".to_string(), DictValue::String(format!("{name}-{i}-{}", "x".repeat(40)))),
                ])
            })
            .collect();
        store.upsert_rows(name, rows).unwrap();
    }

    fn export_parts(store: &DictionaryStore, target: usize) -> (String, Vec<String>) {
        let mut defs = None;
        let mut parts = Vec::new();
        store
            .export_state_parts(target, |part| {
                match part {
                    DictStateExportPart::Defs(d) => {
                        assert!(defs.is_none(), "one definitions document per export");
                        assert!(parts.is_empty(), "the definitions come first");
                        defs = Some(d);
                    }
                    DictStateExportPart::Part(p) => parts.push(p),
                }
                Ok(())
            })
            .unwrap();
        (defs.expect("the definitions document is always emitted"), parts)
    }

    #[test]
    fn row_parts_are_bounded_and_install_the_same_state_as_one_document() {
        let (dir_a, src) = temp_store("src");
        fill(&src, "alpha", 120);
        fill(&src, "beta", 3);
        let whole = src.export_state_bytes().unwrap();

        let (defs, parts) = export_parts(&src, 1024);
        assert!(parts.len() > 2, "120 rows of about 80 bytes need several 1 KiB parts");
        for part in &parts {
            assert!(part.len() <= 1024, "part of {} bytes exceeds the target", part.len());
        }

        // The rebuilt document is the one-document export, byte for byte.
        let assembled = DictStateImport::assemble_document(&defs, &parts).unwrap();
        assert_eq!(assembled.as_bytes(), whole.as_slice());

        // Parts replace every local dictionary, as a whole document does.
        let (dir_b, dst) = temp_store("dst");
        fill(&dst, "stale", 2);
        let mut import = DictStateImport::begin(defs.as_bytes()).unwrap();
        for part in &parts {
            import.add_part(part.as_bytes()).unwrap();
        }
        dst.finish_state_import(import).unwrap();
        assert_eq!(dst.export_state_bytes().unwrap(), whole);
        assert!(dst.get_dictionary("stale").unwrap().is_none());
        assert_eq!(dst.entry_count("alpha").unwrap(), 120);
        drop(dst);
        // The rewritten files reload to the same state.
        let reopened = DictionaryStore::open(&dir_b).unwrap();
        assert_eq!(reopened.export_state_bytes().unwrap(), whole);

        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn empty_export_still_clears_the_receiver() {
        let (dir_a, src) = temp_store("empty_src");
        let (defs, parts) = export_parts(&src, 1024);
        assert!(parts.is_empty());
        let (dir_b, dst) = temp_store("empty_dst");
        fill(&dst, "stale", 2);
        dst.finish_state_import(DictStateImport::begin(defs.as_bytes()).unwrap())
            .unwrap();
        assert!(dst.list_dictionaries().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn a_part_for_an_unlisted_dictionary_is_refused() {
        let (dir, src) = temp_store("unlisted");
        fill(&src, "alpha", 2);
        let (defs, _) = export_parts(&src, 1024);
        let mut import = DictStateImport::begin(defs.as_bytes()).unwrap();
        let err = import
            .add_part(br#"{"dict":"ghost","rows":[{"id":"1","label":"x"}]}"#)
            .unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err}");
        assert!(DictStateImport::assemble_document(
            &defs,
            &[r#"{"dict":"ghost","rows":[]}"#.to_string()]
        )
        .is_err());
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod dictionary_semantics_tests {
    use super::*;
    use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_DICTIONARY_LOOKUP_ERRORS};
    use crate::cluster::multi_raft::with_raft_apply_entry_for_test;
    use crate::security::{GrantedRole, RlsPolicy, RoleDef};
    use crate::{DbConfig, TrajectDb};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Barrier, mpsc};
    use std::thread;
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_sem_{tag}_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn role(name: &str, is_superuser: bool, can_admin: bool, can_write: bool) -> GrantedRole {
        let mut allowed_tables = HashSet::new();
        allowed_tables.insert("*".to_string());
        GrantedRole::from(RoleDef {
            role_name: name.to_string(),
            is_superuser,
            can_write,
            can_admin,
            allowed_tables,
            api_key: None,
            created_ns: 0,
        })
    }

    fn role_with_tables(
        name: &str,
        is_superuser: bool,
        can_admin: bool,
        can_write: bool,
        tables: &[&str],
    ) -> GrantedRole {
        let allowed_tables: HashSet<String> = tables.iter().map(|t| (*t).to_string()).collect();
        GrantedRole::from(RoleDef {
            role_name: name.to_string(),
            is_superuser,
            can_write,
            can_admin,
            allowed_tables,
            api_key: None,
            created_ns: 0,
        })
    }

    fn policy(name: &str, table: &str, role_name: &str, col: &str, val: &str) -> RlsPolicy {
        RlsPolicy {
            policy_name: name.to_string(),
            table_name: table.to_string(),
            role_name: role_name.to_string(),
            filter_column: col.to_string(),
            filter_value: val.to_string(),
            created_ns: 0,
        }
    }

    fn backdate_dict(store: &DictionaryStore, dict_name: &str, secs_ago: u64) {
        let mut guard = store.dicts.write().unwrap();
        let d = guard.get_mut(dict_name).unwrap();
        d.def.last_loaded_epoch_secs = d.def.last_loaded_epoch_secs.saturating_sub(secs_ago);
        d.last_failed_refresh_epoch_secs = 0;
        store.recompute_next_expiry_locked(&guard);
    }

    #[test]
    fn admin_with_rls_refresh_preserves_rls_and_legacy_admin_dict_skips_auto_refresh() {
        let dir = temp_dir("admin_rls");
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.create_role(role("adm", false, true, true)).unwrap();
            db.create_role(role("super_reader", true, true, true)).unwrap();
            db.create_policy(policy("p_adm_us", "src", "adm", "region", "us")).unwrap();

            db.query_as_role(
                "CREATE TABLE src (id String, v String, region String) ENGINE = MergeTree() ORDER BY id",
                Some("adm"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src VALUES ('k_us', 'u1', 'us'), ('k_eu', 'e1', 'eu')",
                Some("super_reader"),
            )
            .unwrap();
            db.query_as_role(
                "CREATE DICTIONARY d (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(CLICKHOUSE(TABLE 'src')) LAYOUT(HASHED()) LIFETIME(1)",
                Some("adm"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src VALUES ('k_us2', 'u2', 'us'), ('k_eu2', 'e2', 'eu')",
                Some("super_reader"),
            )
            .unwrap();
            backdate_dict(db.dictionaries(), "d", 10);

            let res = db
                .query_as_role(
                    "SELECT dictHas('d', 'k_us2'), dictHas('d', 'k_eu'), dictHas('d', 'k_eu2')",
                    Some("super_reader"),
                )
                .unwrap();
            assert_eq!(
                res.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0), JsonValue::Int(0)]]
            );
        }
        // Write a legacy v1.12.0-format admin dictionary file (no refresh_* keys, no owner_role,
        // no tenant_scope) representing a dictionary created by `adm` with policy region='us'.
        let legacy_json = r#"{"version":1,"def":{"name":"d_legacy","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"v","type":"String","default":""}],"source":{"kind":"Table","table":"src"},"lifetime_secs":1,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"k_us","v":"u1"}]}"#;
        fs::write(dir.join("dictionaries").join("d_legacy.json"), legacy_json).unwrap();

        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            let res = db
                .query_as_role(
                    "SELECT dictHas('d', 'k_us2'), dictHas('d', 'k_eu'), dictHas('d', 'k_eu2')",
                    Some("super_reader"),
                )
                .unwrap();
            assert_eq!(
                res.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0), JsonValue::Int(0)]]
            );

            // Expired legacy admin dictionary must NOT auto-refresh at full admin scope.
            let leg_res = db
                .query_as_role(
                    "SELECT dictHas('d_legacy', 'k_us'), dictHas('d_legacy', 'k_eu'), dictHas('d_legacy', 'k_eu2')",
                    Some("super_reader"),
                )
                .unwrap();
            assert_eq!(
                leg_res.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0), JsonValue::Int(0)]]
            );

            // Bulk SYSTEM RELOAD DICTIONARIES must also not widen the legacy admin dictionary.
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_reader"))
                .unwrap();
            let leg_after_sys = db
                .query_as_role(
                    "SELECT dictHas('d_legacy', 'k_us'), dictHas('d_legacy', 'k_eu')",
                    Some("super_reader"),
                )
                .unwrap();
            assert_eq!(
                leg_after_sys.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
        }
        // Verify after restart that no disallowed rows were persisted.
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            let leg_restart = db
                .query_as_role(
                    "SELECT dictHas('d_legacy', 'k_us'), dictHas('d_legacy', 'k_eu')",
                    Some("super_reader"),
                )
                .unwrap();
            assert_eq!(
                leg_restart.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn role_owned_refresh_never_uses_triggering_reader_tenant() {
        let dir = temp_dir("owner_tenant");
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.create_role(role("owner", false, false, true)).unwrap();
            // Tenant-scoped admin: authorized to read `owner`'s dictionary under dictionary
            // read access control while still carrying `tenant_scope = Some("t1")`.
            db.create_role(role("reader_t1", false, true, false)).unwrap();
            db.create_policy(policy("p_t1", "*", "reader_t1", "project_id", "t1")).unwrap();

            db.query_as_role(
                "CREATE TABLE src (id String, v String, project_id Nullable(String)) ENGINE = MergeTree() ORDER BY id",
                Some("owner"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src VALUES ('k0', 'no_tenant', NULL), ('k1', 'v1', 't1'), ('k2', 'v2', 't2')",
                Some("owner"),
            )
            .unwrap();
            db.query_as_role(
                "CREATE DICTIONARY d (id String, v String DEFAULT '', project_id Nullable(String)) PRIMARY KEY id \
                 SOURCE(CLICKHOUSE(TABLE 'src')) LAYOUT(HASHED()) LIFETIME(1)",
                Some("owner"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src VALUES ('k3', 'v3', 't2')",
                Some("owner"),
            )
            .unwrap();
            backdate_dict(db.dictionaries(), "d", 10);

            // Trigger refresh as the t1-scoped reader.
            let _ = db
                .query_as_role("SELECT dictGet('d', 'v', 'k1')", Some("reader_t1"))
                .unwrap();

            // Owner must still see k0 (no tenant), k2 (t2), and refreshed k3 (t2).
            let res = db
                .query_as_role(
                    "SELECT dictHas('d', 'k0'), dictHas('d', 'k2'), dictHas('d', 'k3')",
                    Some("owner"),
                )
                .unwrap();
            assert_eq!(
                res.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(1), JsonValue::Int(1)]]
            );
        }
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            let res = db
                .query_as_role(
                    "SELECT dictHas('d', 'k0'), dictHas('d', 'k2'), dictHas('d', 'k3')",
                    Some("owner"),
                )
                .unwrap();
            assert_eq!(
                res.rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(1), JsonValue::Int(1)]]
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn multi_raft_member_skips_table_and_file_auto_refresh_and_level1_file_parity() {
        // 1. JsonFile dictionary on a Multi-Raft member: skipped outside apply and at level 2,
        //    refreshed at level 1 for upgrade parity.
        let dir = temp_dir("mr_file_table_apply");
        let src_file = dir.join("fd.json");
        fs::write(&src_file, r#"[{"id":"k1","v":"old"}]"#).unwrap();

        let store = DictionaryStore::open(&dir).unwrap();
        store.set_allowed_file_dirs(vec![dir.clone()]).unwrap();
        store
            .create_dictionary(
                DictionaryDef::new(
                    "fd",
                    DictionaryLayout::Hashed,
                    vec!["id".into()],
                    vec![DictionaryAttrDef::new(
                        "v",
                        DictionaryAttrType::String,
                        DictValue::String(String::new()),
                    )],
                    DictionarySource::JsonFile(src_file.clone()),
                    1,
                ),
                false,
            )
            .unwrap();

        store.set_multi_raft_member(true);
        fs::write(&src_file, r#"[{"id":"k1","v":"new"}]"#).unwrap();
        backdate_dict(&store, "fd", 10);

        // Outside apply on a Multi-Raft replica: never refreshes.
        assert_eq!(
            store.dict_get("fd", "v", &DictKey::single("k1")).unwrap(),
            Some(DictValue::String("old".into()))
        );

        // Inside level-2 apply: skipped for determinism.
        with_raft_apply_entry_for_test(0, 1, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            assert_eq!(
                store.dict_get("fd", "v", &DictKey::single("k1")).unwrap(),
                Some(DictValue::String("old".into()))
            );
        });

        // Inside level-1 apply: matches earlier behavior and refreshes JsonFile.
        with_raft_apply_entry_for_test(0, 2, || {
            let _l1 = ApplyLevelScope::enter(1);
            assert_eq!(
                store.dict_get("fd", "v", &DictKey::single("k1")).unwrap(),
                Some(DictValue::String("new".into()))
            );
        });

        // 2. Table-backed dictionary across two Multi-Raft replica stores: direct reads after
        //    expiry on one replica must NOT refresh outside Raft, so subsequent replicated writes
        //    referencing dictGet stay identical on both replicas.
        let rep1_dir = temp_dir("mr_tbl_rep1");
        let rep2_dir = temp_dir("mr_tbl_rep2");
        let db1 = TrajectDb::open(DbConfig::new(&rep1_dir)).unwrap();
        let db2 = TrajectDb::open(DbConfig::new(&rep2_dir)).unwrap();
        db1.dictionaries().set_multi_raft_member(true);
        db2.dictionaries().set_multi_raft_member(true);

        let setup_stmts = [
            "CREATE TABLE src (id String, v String) ENGINE = MergeTree() ORDER BY id",
            "CREATE TABLE dst (id String, v String) ENGINE = MergeTree() ORDER BY id",
            "INSERT INTO src VALUES ('k1', 'v1')",
            "CREATE DICTIONARY td (id String, v String DEFAULT 'unset') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'src')) LAYOUT(HASHED()) LIFETIME(1)",
            "INSERT INTO src VALUES ('k2', 'v2')",
        ];
        for (idx, sql) in setup_stmts.iter().enumerate() {
            for db in [&db1, &db2] {
                with_raft_apply_entry_for_test(0, (idx + 1) as u64, || {
                    let _l1 = ApplyLevelScope::enter(1);
                    db.query_as_role(sql, None).unwrap();
                });
            }
        }

        // Expire td on replica 1 only and hit every read surface outside Raft apply.
        backdate_dict(db1.dictionaries(), "td", 10);
        assert!(!db1.dictionaries().has_any_expired_refreshable_dict());
        assert!(db1.dictionaries().expired_table_dict_def("td").is_none());
        let read_r1 = db1
            .query_as_role("SELECT dictGet('td', 'v', 'k2'), dictHas('td', 'k2')", None)
            .unwrap();
        assert_eq!(
            read_r1.rows,
            vec![vec![JsonValue::String("unset".into()), JsonValue::Int(0)]]
        );
        let _ = db1.query_as_role("SHOW DICTIONARIES", None).unwrap();
        let _ = db1
            .query_as_role("SELECT name FROM system.dictionaries", None)
            .unwrap();
        assert_eq!(
            db1.query_as_role("SELECT dictHas('td', 'k2')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(0)]]
        );

        // Apply replicated INSERT referencing dictGet at both level 1 and level 2 on both replicas.
        for db in [&db1, &db2] {
            with_raft_apply_entry_for_test(0, 10, || {
                let _l1 = ApplyLevelScope::enter(1);
                db.query_as_role("INSERT INTO dst VALUES ('l1', dictGet('td', 'v', 'k2'))", None)
                    .unwrap();
            });
            with_raft_apply_entry_for_test(0, 11, || {
                let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                db.query_as_role("INSERT INTO dst VALUES ('l2', dictGet('td', 'v', 'k2'))", None)
                    .unwrap();
            });
        }
        let rows1 = db1
            .query_as_role("SELECT id, v FROM dst ORDER BY id", None)
            .unwrap()
            .rows;
        let rows2 = db2
            .query_as_role("SELECT id, v FROM dst ORDER BY id", None)
            .unwrap()
            .rows;
        assert_eq!(
            rows1,
            vec![
                vec![JsonValue::String("l1".into()), JsonValue::String("unset".into())],
                vec![JsonValue::String("l2".into()), JsonValue::String("unset".into())],
            ]
        );
        assert_eq!(rows1, rows2);

        // Explicit replicated RELOAD updates both replicas identically.
        for db in [&db1, &db2] {
            with_raft_apply_entry_for_test(0, 12, || {
                let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                db.query_as_role("RELOAD DICTIONARY td", None).unwrap();
            });
            assert_eq!(
                db.query_as_role("SELECT dictGet('td', 'v', 'k2')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::String("v2".into())]]
            );
        }

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(rep1_dir);
        let _ = fs::remove_dir_all(rep2_dir);
    }

    #[test]
    fn reload_cas_preserves_or_replace_and_explicit_reload_beats_stale_refresh_both_orders() {
        // 1. Slow reload racing CREATE OR REPLACE must never reinstall the replaced definition.
        let dir = temp_dir("reload_cas");
        let db = Arc::new(TrajectDb::open(DbConfig::new(&dir)).unwrap());
        db.query_as_role(
            "CREATE TABLE s1 (id String, v Int64) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE TABLE s2 (id String, v Int64) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO s1 VALUES ('1', 100)", None).unwrap();
        db.query_as_role("INSERT INTO s2 VALUES ('2', 200)", None).unwrap();
        db.query_as_role(
            "CREATE DICTIONARY rd (id String, v Int64 DEFAULT 1) PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 's1')) LAYOUT(HASHED()) LIFETIME(60)",
            None,
        )
        .unwrap();

        let (paused_tx, paused_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let hook_fired = Arc::new(AtomicBool::new(false));
        let hook_fired_c = Arc::clone(&hook_fired);
        db.dictionaries().set_reload_before_install_hook(Some(Arc::new(move |name| {
            if name == "rd" && !hook_fired_c.swap(true, Ordering::SeqCst) {
                let _ = paused_tx.send(());
                let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            }
        })));

        let db_bg = Arc::clone(&db);
        let t = thread::spawn(move || {
            db_bg.dictionaries().reload_dictionary_from_table("rd", db_bg.custom_tables())
        });
        paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        db.dictionaries().set_reload_before_install_hook(None);

        db.query_as_role(
            "CREATE OR REPLACE DICTIONARY rd (id String, v Int64 DEFAULT -5) PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 's2')) LAYOUT(HASHED()) LIFETIME(60)",
            None,
        )
        .unwrap();
        let _ = release_tx.send(());
        let _ = t.join().unwrap();

        // Must retain s2 and default -5.
        let def = db.dictionaries().get_dictionary("rd").unwrap().unwrap();
        assert_eq!(def.source, DictionarySource::Table("s2".into()));
        let r = db
            .query_as_role("SELECT dictGetInt64('rd', 'v', 'missing')", None)
            .unwrap();
        assert_eq!(r.rows, vec![vec![JsonValue::Int(-5)]]);

        // 2. Order 1: explicit RELOAD installs v2 (999) before slow auto-refresh (200) commits.
        let (p2_tx, p2_rx) = mpsc::channel();
        let (rel2_tx, rel2_rx) = mpsc::channel();
        let rel2_rx = Arc::new(Mutex::new(rel2_rx));
        let fired2 = Arc::new(AtomicBool::new(false));
        let fired2_c = Arc::clone(&fired2);
        db.dictionaries().set_reload_before_install_hook(Some(Arc::new(move |name| {
            if name == "rd" && !fired2_c.swap(true, Ordering::SeqCst) {
                let _ = p2_tx.send(());
                let _ = rel2_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            }
        })));

        let db_bg2 = Arc::clone(&db);
        let t2 = thread::spawn(move || {
            db_bg2.dictionaries().reload_dictionary_from_table_with_rls_auto(
                "rd",
                db_bg2.custom_tables(),
                None,
                None,
                &[],
                true,
            )
        });
        p2_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        db.dictionaries().set_reload_before_install_hook(None);

        db.query_as_role("INSERT INTO s2 VALUES ('2', 999)", None).unwrap();
        db.query_as_role("RELOAD DICTIONARY rd", None).unwrap();
        let _ = rel2_tx.send(());
        let _ = t2.join().unwrap();

        let r2 = db
            .query_as_role("SELECT dictGetInt64('rd', 'v', '2')", None)
            .unwrap();
        assert_eq!(r2.rows, vec![vec![JsonValue::Int(999)]]);

        // 3. Order 2 (Table): slow auto-refresh A scans stale 999 and pauses; client inserts 1234
        //    and starts explicit RELOAD B which scans 1234 and pauses; A installs FIRST, then B
        //    sees the version bump, rescans, and installs 1234 before returning 200.
        let (a_paused_tx, a_paused_rx) = mpsc::channel();
        let (b_paused_tx, b_paused_rx) = mpsc::channel();
        let (a_rel_tx, a_rel_rx) = mpsc::channel();
        let (b_rel_tx, b_rel_rx) = mpsc::channel();
        let a_rel_rx = Arc::new(Mutex::new(a_rel_rx));
        let b_rel_rx = Arc::new(Mutex::new(b_rel_rx));
        let hook_seq = Arc::new(AtomicUsize::new(0));
        let hook_seq_c = Arc::clone(&hook_seq);
        db.dictionaries().set_reload_before_install_hook(Some(Arc::new(move |name| {
            if name == "rd" {
                let n = hook_seq_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let _ = a_paused_tx.send(());
                    let _ = a_rel_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                } else if n == 1 {
                    let _ = b_paused_tx.send(());
                    let _ = b_rel_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                }
            }
        })));

        let db_a = Arc::clone(&db);
        let t_a = thread::spawn(move || {
            db_a.dictionaries().reload_dictionary_from_table_with_rls_auto(
                "rd",
                db_a.custom_tables(),
                None,
                None,
                &[],
                true,
            )
        });
        a_paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        db.query_as_role("INSERT INTO s2 VALUES ('2', 1234)", None).unwrap();
        let db_b = Arc::clone(&db);
        let t_b = thread::spawn(move || db_b.query_as_role("RELOAD DICTIONARY rd", None));
        b_paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        db.dictionaries().set_reload_before_install_hook(None);

        // Release stale auto-refresh A first so it bumps data_version with 999.
        let _ = a_rel_tx.send(());
        t_a.join().unwrap().unwrap();
        // Now release explicit RELOAD B; it must rescan and install 1234.
        let _ = b_rel_tx.send(());
        t_b.join().unwrap().unwrap();

        let r_order2 = db
            .query_as_role("SELECT dictGetInt64('rd', 'v', '2')", None)
            .unwrap();
        assert_eq!(r_order2.rows, vec![vec![JsonValue::Int(1234)]]);

        // 4. Order 2 (JsonFile): stale auto-refresh installs v1 before explicit RELOAD retries v2.
        let fpath = dir.join("race_file.json");
        fs::write(&fpath, r#"[{"id":"k1","v":"v1"}]"#).unwrap();
        db.dictionaries()
            .create_dictionary(
                DictionaryDef::new(
                    "rf",
                    DictionaryLayout::Hashed,
                    vec!["id".into()],
                    vec![DictionaryAttrDef::new(
                        "v",
                        DictionaryAttrType::String,
                        DictValue::String(String::new()),
                    )],
                    DictionarySource::JsonFile(fpath.clone()),
                    60,
                ),
                false,
            )
            .unwrap();

        let (fa_p_tx, fa_p_rx) = mpsc::channel();
        let (fb_p_tx, fb_p_rx) = mpsc::channel();
        let (fa_r_tx, fa_r_rx) = mpsc::channel();
        let (fb_r_tx, fb_r_rx) = mpsc::channel();
        let fa_r_rx = Arc::new(Mutex::new(fa_r_rx));
        let fb_r_rx = Arc::new(Mutex::new(fb_r_rx));
        let fseq = Arc::new(AtomicUsize::new(0));
        let fseq_c = Arc::clone(&fseq);
        db.dictionaries().set_reload_before_install_hook(Some(Arc::new(move |name| {
            if name == "rf" {
                let n = fseq_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let _ = fa_p_tx.send(());
                    let _ = fa_r_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                } else if n == 1 {
                    let _ = fb_p_tx.send(());
                    let _ = fb_r_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                }
            }
        })));

        let db_fa = Arc::clone(&db);
        let t_fa = thread::spawn(move || db_fa.dictionaries().reload_dictionary_auto("rf"));
        fa_p_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        fs::write(&fpath, r#"[{"id":"k1","v":"v2"}]"#).unwrap();
        let db_fb = Arc::clone(&db);
        let t_fb = thread::spawn(move || db_fb.dictionaries().reload_dictionary("rf"));
        fb_p_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        db.dictionaries().set_reload_before_install_hook(None);

        let _ = fa_r_tx.send(());
        t_fa.join().unwrap().unwrap();
        let _ = fb_r_tx.send(());
        t_fb.join().unwrap().unwrap();
        assert_eq!(
            db.dictionaries()
                .dict_get("rf", "v", &DictKey::single("k1"))
                .unwrap(),
            Some(DictValue::String("v2".into()))
        );

        drop(db);
        let reopened = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let def_after = reopened.dictionaries().get_dictionary("rd").unwrap().unwrap();
        assert_eq!(def_after.source, DictionarySource::Table("s2".into()));
        let r3 = reopened
            .query_as_role(
                "SELECT dictGetInt64('rd', 'v', 'missing'), dictGetInt64('rd', 'v', '2'), \
                 dictGet('rf', 'v', 'k1')",
                None,
            )
            .unwrap();
        assert_eq!(
            r3.rows,
            vec![vec![
                JsonValue::Int(-5),
                JsonValue::Int(1234),
                JsonValue::String("v2".into()),
            ]]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn replicated_apply_level1_parity_level2_errors_and_worker_context_forwarding() {
        let dir = temp_dir("apply_level_parity");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query_as_role(
            "CREATE TABLE bad_src (id String, v Int64) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO bad_src VALUES ('not_a_uint', 7)", None).unwrap();

        with_raft_apply_entry_for_test(0, 10, || {
            let _l1 = ApplyLevelScope::enter(1);

            // LIFETIME(MIN 1 MAX 2) keeps the earlier last-literal parsing (2) at level 1.
            db.query_as_role(
                "CREATE DICTIONARY d_life (id String, v Int64 DEFAULT 0) PRIMARY KEY id \
                 LAYOUT(HASHED()) LIFETIME(MIN 1 MAX 2)",
                None,
            )
            .unwrap();
            assert_eq!(
                db.dictionaries().get_dictionary("d_life").unwrap().unwrap().lifetime_secs,
                2
            );

            // Failed plain CREATE installs the empty definition at level 1 so retry hits already exists.
            assert!(
                db.query_as_role(
                    "CREATE DICTIONARY d_fail (id String, v Int64 DEFAULT 0) PRIMARY KEY id \
                     SOURCE(CLICKHOUSE(TABLE 'bad_src')) LAYOUT(FLAT()) LIFETIME(0)",
                    None,
                )
                .is_err()
            );
            assert!(db.dictionaries().get_dictionary("d_fail").unwrap().is_some());
            let retry_err = db
                .query_as_role(
                    "CREATE DICTIONARY d_fail (id String, v Int64 DEFAULT 0) PRIMARY KEY id \
                     LAYOUT(FLAT()) LIFETIME(0)",
                    None,
                )
                .unwrap_err();
            assert!(retry_err.to_string().to_ascii_lowercase().contains("already exists"));

            // RELOAD over a missing source table succeeds at level 1.
            db.query_as_role(
                "CREATE DICTIONARY d_miss (id String, v Int64 DEFAULT 0) PRIMARY KEY id \
                 SOURCE(CLICKHOUSE(TABLE 'no_such_tbl')) LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
            .unwrap();
            assert!(db.query_as_role("RELOAD DICTIONARY d_miss", None).is_ok());

            // Int64 coercion of Float(1.5) keeps String("1.5") at level 1.
            assert_eq!(
                DictionaryAttrType::Int64.coerce(&JsonValue::Float(1.5)),
                DictValue::String("1.5".into())
            );

            // DEFAULT expressions that record an eval error (1 = 'not_a_number') are ignored at
            // level 1, and DEFAULT values use raw DictValue::from_json rather than attr_type.coerce.
            db.query_as_role(
                "CREATE DICTIONARY d_def (id String, bad_cmp Bool DEFAULT (1 = 'not_a_number'), \
                 num_from_str Int64 DEFAULT '42', str_from_int String DEFAULT 7, \
                 ts DateTime64(3) DEFAULT 0) PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
            .unwrap();
            let d_def_meta = db.dictionaries().get_dictionary("d_def").unwrap().unwrap();
            let num_attr = d_def_meta
                .attributes
                .iter()
                .find(|a| a.name == "num_from_str")
                .unwrap();
            let str_attr = d_def_meta
                .attributes
                .iter()
                .find(|a| a.name == "str_from_int")
                .unwrap();
            assert_eq!(num_attr.default_value, DictValue::String("42".into()));
            assert_eq!(str_attr.default_value, DictValue::Int64(7));

            db.dictionaries()
                .upsert_rows(
                    "d_def",
                    vec![BTreeMap::from([
                        ("id".into(), DictValue::String("k1".into())),
                        ("bad_cmp".into(), DictValue::Bool(false)),
                        ("num_from_str".into(), DictValue::Int64(1)),
                        ("str_from_int".into(), DictValue::String("ok".into())),
                        ("ts".into(), DictValue::String("2026-04-19 12:34:56.789".into())),
                    ])],
                )
                .unwrap();

            // dictGetDateTime keeps raw as_i64().unwrap_or(0) at level 1.
            let dt_r = db
                .query_as_role("SELECT dictGetDateTime('d_def', 'ts', 'k1')", None)
                .unwrap();
            assert_eq!(dt_r.rows, vec![vec![JsonValue::Int(0)]]);

            // Failed CREATE OR REPLACE installs the empty definition at level 1.
            assert!(
                db.query_as_role(
                    "CREATE OR REPLACE DICTIONARY d_def (id String, v Int64 DEFAULT 0) PRIMARY KEY id \
                     SOURCE(CLICKHOUSE(TABLE 'bad_src')) LAYOUT(FLAT()) LIFETIME(0)",
                    None,
                )
                .is_err()
            );
            assert_eq!(db.dictionaries().entry_count("d_def").unwrap(), 0);

            // Unknown dictionary returns silent fallbacks at level 1.
            let r = db
                .query_as_role(
                    "SELECT dictGet('no_dict', 'a', 'k'), dictHas('no_dict', 'k'), \
                     dictGetOrDefault('no_dict', 'a', 'k', 'fb'), dictGetOrNull('no_dict', 'a', 'k')",
                    None,
                )
                .unwrap();
            assert_eq!(
                r.rows,
                vec![vec![
                    JsonValue::Null,
                    JsonValue::Int(0),
                    JsonValue::String("fb".into()),
                    JsonValue::Null,
                ]]
            );

            // Scoped pool workers must run on a real helper thread (forced by a 2-thread barrier)
            // and inherit apply level and in-apply flag.
            let caller_tid = thread::current().id();
            let barrier = Arc::new(Barrier::new(2));
            let worker_flags = crate::query::morsel::run_scoped_map(2, 2, |_| {
                barrier.wait();
                (
                    !crate::cluster::apply_level::dict_replicated_apply_below(
                        LEVEL_DICTIONARY_LOOKUP_ERRORS,
                    ),
                    crate::cluster::apply_level::dict_in_replicated_apply(),
                    thread::current().id() != caller_tid,
                )
            });
            assert!(
                worker_flags.iter().any(|(_, _, is_worker)| *is_worker),
                "expected at least one task to run on a scoped pool helper thread"
            );
            for (at_least_l2, in_apply, _) in worker_flags {
                assert!(!at_least_l2);
                assert!(in_apply);
            }
        });

        // Level 2 surfaces errors on all four lookup functions and on invalid DEFAULT expressions.
        with_raft_apply_entry_for_test(0, 11, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            for q in [
                "SELECT dictGet('no_dict', 'a', 'k')",
                "SELECT dictHas('no_dict', 'k')",
                "SELECT dictGetOrDefault('no_dict', 'a', 'k', 'fb')",
                "SELECT dictGetOrNull('no_dict', 'a', 'k')",
            ] {
                assert!(db.query_as_role(q, None).is_err(), "{q} must error at level 2");
            }
            assert!(
                db.query_as_role(
                    "CREATE DICTIONARY d_def_err_l2 (id String, bad_cmp Bool DEFAULT (1 = 'not_a_number')) \
                     PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(0)",
                    None,
                )
                .is_err(),
                "DEFAULT eval error must fail at level 2"
            );
            db.query_as_role(
                "CREATE DICTIONARY d_def_coerce_l2 (id String, num_from_str Int64 DEFAULT '42', \
                 str_from_int String DEFAULT 7) PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
            .unwrap();
            let l2_meta = db
                .dictionaries()
                .get_dictionary("d_def_coerce_l2")
                .unwrap()
                .unwrap();
            assert_eq!(l2_meta.attributes[0].default_value, DictValue::Int64(42));
            assert_eq!(
                l2_meta.attributes[1].default_value,
                DictValue::String("7".into())
            );
        });

        // Outside apply: LIFETIME(MIN 1 MAX 2) stores 1, Float(1.5) coerces to Int64(1),
        // and invalid DEFAULT expressions fail.
        assert!(
            db.query_as_role(
                "CREATE DICTIONARY d_def_err_dir (id String, bad_cmp Bool DEFAULT (1 = 'not_a_number')) \
                 PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
            .is_err()
        );
        db.query_as_role(
            "CREATE DICTIONARY d_life_dir (id String, v Int64 DEFAULT 0) PRIMARY KEY id \
             LAYOUT(HASHED()) LIFETIME(MIN 1 MAX 2)",
            None,
        )
        .unwrap();
        assert_eq!(
            db.dictionaries().get_dictionary("d_life_dir").unwrap().unwrap().lifetime_secs,
            1
        );
        assert_eq!(
            DictionaryAttrType::Int64.coerce(&JsonValue::Float(1.5)),
            DictValue::Int64(1)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_datetime_fixture_precision_inference_and_non_datetime_attributes() {
        let dir = temp_dir("legacy_dt");
        let dict_dir = dir.join("dictionaries");
        fs::create_dir_all(&dict_dir).unwrap();
        // Exact legacy v1.12.0 persisted format: "type":"DateTime64(6)" with NO
        // "datetime_precision" field and nested JSON-quoted string timestamps.
        // Read-time precision for legacy definitions is derived deterministically from each
        // stored value itself (never from other rows or load history), while explicitly typed
        // attributes always use their declared precision.
        let legacy_json = r#"{"version":1,"def":{"name":"ts_dict","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"ts_legacy","type":"DateTime64(6)","default":"\"2026-04-19 00:00:00.000\""},{"name":"ts3","type":"DateTime64(3)","default":0},{"name":"ts0","type":"DateTime","default":0},{"name":"epoch_i","type":"Int64","default":0},{"name":"epoch_s","type":"String","default":""}],"source":{"kind":"Inline"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"e_ms","ts_legacy":"\"2026-04-19 12:34:56.789\"","ts3":"\"2026-04-19 12:34:56.789\"","ts0":"\"2026-04-19 12:34:56\"","epoch_i":1776602096,"epoch_s":"1776602096"},{"id":"e_sec","ts_legacy":"\"2026-04-19 12:34:56\"","ts3":"\"2026-04-19 12:34:56.789\"","ts0":"\"2026-04-19 12:34:56\"","epoch_i":1776602096,"epoch_s":"1776602096"},{"id":"e_us","ts_legacy":"\"2026-04-19 12:34:56.789000\"","ts3":"\"2026-04-19 12:34:56.789\"","ts0":"\"2026-04-19 12:34:56\"","epoch_i":1776602096,"epoch_s":"1776602096"},{"id":"e_ns","ts_legacy":"\"2026-04-19 12:34:56.789123456\"","ts3":"\"2026-04-19 12:34:56.789\"","ts0":"\"2026-04-19 12:34:56\"","epoch_i":1776602096,"epoch_s":"1776602096"}]}"#;
        fs::write(dict_dir.join("ts_dict.json"), legacy_json).unwrap();

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_eq!(
            db.dictionaries()
                .attr_datetime_precision_spec("ts_dict", "ts_legacy"),
            Some(AttrDatetimePrecision::LegacyFromValue)
        );
        assert_eq!(
            db.dictionaries()
                .attr_datetime_precision_spec("ts_dict", "ts3"),
            Some(AttrDatetimePrecision::Explicit(3))
        );
        assert_eq!(
            db.dictionaries()
                .attr_datetime_precision_spec("ts_dict", "ts0"),
            Some(AttrDatetimePrecision::Explicit(0))
        );
        assert_eq!(
            db.dictionaries()
                .attr_datetime_precision_spec("ts_dict", "epoch_i"),
            None
        );
        assert_eq!(
            db.dictionaries()
                .attr_datetime_precision_spec("ts_dict", "epoch_s"),
            None
        );

        let r = db
            .query_as_role(
                "SELECT dictGetDateTime('ts_dict', 'ts_legacy', 'e_ms'), \
                 toYear(dictGetDateTime('ts_dict', 'ts_legacy', 'e_ms')), \
                 dictGetDateTime('ts_dict', 'ts_legacy', 'e_sec'), \
                 toYear(dictGetDateTime('ts_dict', 'ts_legacy', 'e_sec')), \
                 dictGetDateTime('ts_dict', 'ts_legacy', 'e_us'), \
                 toYear(dictGetDateTime('ts_dict', 'ts_legacy', 'e_us')), \
                 dictGetDateTime('ts_dict', 'ts_legacy', 'e_ns'), \
                 toYear(dictGetDateTime('ts_dict', 'ts_legacy', 'e_ns')), \
                 dictGetDateTime('ts_dict', 'ts_legacy', 'missing_key'), \
                 dictGetDateTime('ts_dict', 'ts3', 'e_ms'), \
                 toYear(dictGetDateTime('ts_dict', 'ts3', 'e_ms')), \
                 dictGetDateTime('ts_dict', 'ts0', 'e_ms'), \
                 dictGetDateTime('ts_dict', 'epoch_i', 'e_ms'), \
                 toYear(dictGetDateTime('ts_dict', 'epoch_i', 'e_ms')), \
                 dictGetDateTime('ts_dict', 'epoch_s', 'e_ms')",
                None,
            )
            .unwrap();
        assert_eq!(
            r.rows,
            vec![vec![
                JsonValue::Int(1_776_602_096_789),
                JsonValue::Int(2026),
                JsonValue::Int(1_776_602_096),
                JsonValue::Int(2026),
                JsonValue::Int(1_776_602_096_789_000),
                JsonValue::Int(2026),
                JsonValue::Int(1_776_602_096_789_123_456),
                JsonValue::Int(2026),
                JsonValue::Int(1_776_556_800_000),
                JsonValue::Int(1_776_602_096_789),
                JsonValue::Int(2026),
                JsonValue::Int(1_776_602_096),
                JsonValue::Int(1_776_602_096),
                JsonValue::Int(2026),
                JsonValue::Int(1_776_602_096),
            ]]
        );
        drop(db);

        // Two replicas opening the same legacy v1.12.0 definition with completely different row
        // histories (Replica A opens with 0 rows and later inserts e1 + an extra us-precision row
        // e2; Replica B opens with e1 already persisted and no e2; Replica C installs a snapshot
        // exported from Replica B) must return identical dictGetDateTime values on every key and
        // on missing keys.
        let rep_a_dir = temp_dir("legacy_dt_rep_a");
        let rep_b_dir = temp_dir("legacy_dt_rep_b");
        let rep_c_dir = temp_dir("legacy_dt_rep_c");
        fs::create_dir_all(rep_a_dir.join("dictionaries")).unwrap();
        fs::create_dir_all(rep_b_dir.join("dictionaries")).unwrap();
        let def_only_json = r#"{"version":1,"def":{"name":"dt_det","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"ts","type":"DateTime64(6)","default":0}],"source":{"kind":"Inline"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[]}"#;
        let with_ms_row_json = r#"{"version":1,"def":{"name":"dt_det","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"ts","type":"DateTime64(6)","default":0}],"source":{"kind":"Inline"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"e1","ts":"\"2026-04-19 12:34:56.789\""}]}"#;
        fs::write(rep_a_dir.join("dictionaries").join("dt_det.json"), def_only_json).unwrap();
        fs::write(rep_b_dir.join("dictionaries").join("dt_det.json"), with_ms_row_json).unwrap();
        {
            let db_a = TrajectDb::open(DbConfig::new(&rep_a_dir)).unwrap();
            db_a.dictionaries()
                .upsert_rows(
                    "dt_det",
                    vec![
                        BTreeMap::from([
                            ("id".into(), DictValue::String("e1".into())),
                            ("ts".into(), DictValue::String("2026-04-19 12:34:56.789".into())),
                        ]),
                        BTreeMap::from([
                            ("id".into(), DictValue::String("e2".into())),
                            ("ts".into(), DictValue::String("2026-04-19 12:34:56.123456".into())),
                        ]),
                    ],
                )
                .unwrap();
            let db_b = TrajectDb::open(DbConfig::new(&rep_b_dir)).unwrap();
            let snap_bytes = db_b.dictionaries().export_state_bytes().unwrap();
            let db_c = TrajectDb::open(DbConfig::new(&rep_c_dir)).unwrap();
            db_c.dictionaries().import_state_bytes(&snap_bytes).unwrap();

            for (label, d) in [("rep_a", &db_a), ("rep_b", &db_b), ("rep_c_snap", &db_c)] {
                assert_eq!(
                    d.dictionaries().attr_datetime_precision_spec("dt_det", "ts"),
                    Some(AttrDatetimePrecision::LegacyFromValue),
                    "{label}: legacy definition must keep LegacyFromValue across open/snapshot"
                );
                let r = d
                    .query_as_role(
                        "SELECT dictGetDateTime('dt_det', 'ts', 'e1'), \
                         toYear(dictGetDateTime('dt_det', 'ts', 'e1')), \
                         dictGetDateTime('dt_det', 'ts', 'missing')",
                        None,
                    )
                    .unwrap();
                assert_eq!(
                    r.rows,
                    vec![vec![
                        JsonValue::Int(1_776_602_096_789),
                        JsonValue::Int(2026),
                        JsonValue::Int(0),
                    ]],
                    "{label}: deterministic legacy DateTime64(3) read"
                );
            }
        }

        // Explicit DateTime64(6) keeps Explicit(6) across reopen even if rows have .789.
        let dir2 = temp_dir("explicit_dt6");
        {
            let db2 = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
            db2.query_as_role(
                "CREATE DICTIONARY dt6 (id String, ts DateTime64(6) DEFAULT 0) PRIMARY KEY id \
                 LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
            .unwrap();
            db2.dictionaries()
                .upsert_rows(
                    "dt6",
                    vec![BTreeMap::from([
                        ("id".into(), DictValue::String("e1".into())),
                        ("ts".into(), DictValue::String("2026-04-19 12:34:56.789".into())),
                    ])],
                )
                .unwrap();
        }
        {
            let db2 = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
            assert_eq!(
                db2.dictionaries().attr_datetime_precision_spec("dt6", "ts"),
                Some(AttrDatetimePrecision::Explicit(6))
            );
            let r = db2
                .query_as_role("SELECT dictGetDateTime('dt6', 'ts', 'e1')", None)
                .unwrap();
            assert_eq!(r.rows, vec![vec![JsonValue::Int(1_776_602_096_789_000)]]);
        }
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(rep_a_dir);
        let _ = fs::remove_dir_all(rep_b_dir);
        let _ = fs::remove_dir_all(rep_c_dir);
        let _ = fs::remove_dir_all(dir2);
    }

    #[test]
    fn file_allowlist_enforced_for_sql_dicts_and_preserved_for_embedded_store() {
        let dir = temp_dir("allowlist_sql");
        let allow_dir = dir.join("allowed");
        fs::create_dir_all(&allow_dir).unwrap();
        let src_file = allow_dir.join("d.json");
        fs::write(&src_file, r#"[{"id":"k1","v":"initial"}]"#).unwrap();

        // 1. SQL-created FILE dictionary fails closed across restart when allowlist is removed.
        {
            let mut cfg = DbConfig::new(&dir);
            cfg.dictionary_allowed_file_dirs = vec![allow_dir.clone()];
            let db = TrajectDb::open(cfg).unwrap();
            db.query_as_role(
                &format!(
                    "CREATE DICTIONARY fd (id String, v String DEFAULT '') PRIMARY KEY id \
                     SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(1)",
                    src_file.display()
                ),
                None,
            )
            .unwrap();
        }
        fs::write(&src_file, r#"[{"id":"k1","v":"replaced"}]"#).unwrap();
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            backdate_dict(db.dictionaries(), "fd", 10);
            assert!(matches!(
                db.query_as_role("RELOAD DICTIONARY fd", None),
                Err(DbError::PermissionDenied(_))
            ));
            assert!(db.query_as_role("SYSTEM RELOAD DICTIONARIES", None).is_ok());
            let r = db
                .query_as_role("SELECT dictGet('fd', 'v', 'k1')", None)
                .unwrap();
            assert_eq!(r.rows, vec![vec![JsonValue::String("initial".into())]]);
        }

        // 2. Embedded DictionaryStore::create_dictionary(JsonFile) with empty allowlist keeps
        //    working for store.reload_dictionary, SQL RELOAD DICTIONARY, LIFETIME auto-refresh,
        //    and reopen with an empty allowlist.
        let emb_dir = temp_dir("allowlist_embedded");
        let emb_file = emb_dir.join("emb.json");
        fs::write(&emb_file, r#"[{"id":"k1","v":"e1"}]"#).unwrap();
        {
            let db = TrajectDb::open(DbConfig::new(&emb_dir)).unwrap();
            db.dictionaries()
                .create_dictionary(
                    DictionaryDef::new(
                        "emb_fd",
                        DictionaryLayout::Hashed,
                        vec!["id".into()],
                        vec![DictionaryAttrDef::new(
                            "v",
                            DictionaryAttrType::String,
                            DictValue::String(String::new()),
                        )],
                        DictionarySource::JsonFile(emb_file.clone()),
                        1,
                    ),
                    false,
                )
                .unwrap();

            fs::write(&emb_file, r#"[{"id":"k1","v":"e2"}]"#).unwrap();
            assert_eq!(db.dictionaries().reload_dictionary("emb_fd").unwrap(), 1);
            assert_eq!(
                db.dictionaries()
                    .dict_get("emb_fd", "v", &DictKey::single("k1"))
                    .unwrap(),
                Some(DictValue::String("e2".into()))
            );

            fs::write(&emb_file, r#"[{"id":"k1","v":"e3"}]"#).unwrap();
            db.query_as_role("RELOAD DICTIONARY emb_fd", None).unwrap();
            assert_eq!(
                db.query_as_role("SELECT dictGet('emb_fd', 'v', 'k1')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::String("e3".into())]]
            );

            fs::write(&emb_file, r#"[{"id":"k1","v":"e4"}]"#).unwrap();
            backdate_dict(db.dictionaries(), "emb_fd", 10);
            assert_eq!(
                db.query_as_role("SELECT dictGet('emb_fd', 'v', 'k1')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::String("e4".into())]]
            );
        }
        {
            fs::write(&emb_file, r#"[{"id":"k1","v":"e5"}]"#).unwrap();
            let db = TrajectDb::open(DbConfig::new(&emb_dir)).unwrap();
            db.query_as_role("RELOAD DICTIONARY emb_fd", None).unwrap();
            assert_eq!(
                db.query_as_role("SELECT dictGet('emb_fd', 'v', 'k1')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::String("e5".into())]]
            );
        }

        // 3. Level-2 replicated CREATE FILE gives identical deterministic InvalidArgument on
        //    replicas with different allowlists; level-1 and unstamped entries keep dev's local
        //    file creation behavior.
        let r_a_dir = temp_dir("allowlist_rep_a");
        let r_b_dir = temp_dir("allowlist_rep_b");
        let mut cfg_a = DbConfig::new(&r_a_dir);
        cfg_a.dictionary_allowed_file_dirs = vec![allow_dir.clone()];
        let db_a = TrajectDb::open(cfg_a).unwrap();
        let db_b = TrajectDb::open(DbConfig::new(&r_b_dir)).unwrap();
        let sql = format!(
            "CREATE DICTIONARY rep_fd (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(0)",
            src_file.display()
        );
        let err_a = with_raft_apply_entry_for_test(0, 1, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db_a.query_as_role(&sql, None)
        })
        .unwrap_err();
        let err_b = with_raft_apply_entry_for_test(0, 1, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db_b.query_as_role(&sql, None)
        })
        .unwrap_err();
        assert!(
            matches!(err_a, DbError::InvalidArgument(_)),
            "expected deterministic InvalidArgument at level 2, got {err_a:?}"
        );
        assert!(
            matches!(err_b, DbError::InvalidArgument(_)),
            "expected deterministic InvalidArgument at level 2, got {err_b:?}"
        );
        assert_eq!(err_a.to_string(), err_b.to_string());

        // Level-1 and unstamped replicated entries preserve dev's local FILE dictionary creation.
        with_raft_apply_entry_for_test(0, 2, || {
            let _l1 = ApplyLevelScope::enter(1);
            db_a.query_as_role(&sql, None)
        })
        .unwrap();
        assert_eq!(
            db_a.query_as_role("SELECT dictGet('rep_fd', 'v', 'k1')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("replaced".into())]]
        );
        let sql_unstamped = format!(
            "CREATE DICTIONARY rep_fd_unstamped (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(FILE(PATH '{}')) LAYOUT(HASHED()) LIFETIME(0)",
            src_file.display()
        );
        with_raft_apply_entry_for_test(0, 3, || db_a.query_as_role(&sql_unstamped, None)).unwrap();
        assert_eq!(
            db_a.query_as_role("SELECT dictGet('rep_fd_unstamped', 'v', 'k1')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("replaced".into())]]
        );

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(emb_dir);
        let _ = fs::remove_dir_all(r_a_dir);
        let _ = fs::remove_dir_all(r_b_dir);
    }

    #[test]
    fn system_reload_dictionaries_skips_dangling_dropped_role_and_revoked_select() {
        let dir = temp_dir("sys_reload");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.create_role(role("adm_rls", false, true, true)).unwrap();
        db.create_role(role("r_drop", false, false, true)).unwrap();
        db.create_role(role_with_tables("r_revoke", false, false, true, &["src_r"]))
            .unwrap();
        db.create_policy(policy("p_us", "src_e", "adm_rls", "region", "us")).unwrap();

        db.query_as_role(
            "CREATE TABLE src_a (id String, v String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE TABLE src_r (id String, v String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE TABLE src_e (id String, v String, region String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO src_a VALUES ('a1', 'v1')", None).unwrap();
        db.query_as_role("INSERT INTO src_r VALUES ('r1', 'rv1')", None).unwrap();
        db.query_as_role(
            "INSERT INTO src_e VALUES ('eu1', 'e1', 'eu'), ('us1', 'u1', 'us')",
            None,
        )
        .unwrap();

        db.query_as_role(
            "CREATE DICTIONARY a_ok (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'src_a')) LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY b_dangling (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'missing_src')) LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY c_dropped_role (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'src_r')) LAYOUT(HASHED()) LIFETIME(0)",
            Some("r_drop"),
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY d_revoked_select (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'src_r')) LAYOUT(HASHED()) LIFETIME(0)",
            Some("r_revoke"),
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY e_ok (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'src_e')) LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();

        // Drop r_drop and revoke SELECT on src_r from r_revoke so both role-owned dictionaries
        // fail owner-scope lookup inside SYSTEM RELOAD DICTIONARIES.
        db.drop_role("r_drop").unwrap();
        db.query_as_role("REVOKE SELECT ON src_r FROM r_revoke", None)
            .unwrap();
        assert!(db.query_as_role("SELECT * FROM src_r", Some("r_revoke")).is_err());

        db.query_as_role("INSERT INTO src_a VALUES ('a2', 'v2')", None).unwrap();
        db.query_as_role("INSERT INTO src_r VALUES ('r2', 'rv2')", None).unwrap();
        db.query_as_role("INSERT INTO src_e VALUES ('eu2', 'e2', 'eu')", None).unwrap();

        // Direct SYSTEM RELOAD DICTIONARIES must skip dangling, dropped-role, and revoked-SELECT
        // dictionaries without aborting the loop, and reload both a_ok and e_ok (preserving eu).
        db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("adm_rls"))
            .unwrap();
        let r = db
            .query_as_role(
                "SELECT dictHas('a_ok', 'a2'), dictHas('e_ok', 'eu1'), dictHas('e_ok', 'eu2'), \
                 dictHas('c_dropped_role', 'r1'), dictHas('c_dropped_role', 'r2'), \
                 dictHas('d_revoked_select', 'r1'), dictHas('d_revoked_select', 'r2')",
                None,
            )
            .unwrap();
        assert_eq!(
            r.rows,
            vec![vec![
                JsonValue::Int(1),
                JsonValue::Int(1),
                JsonValue::Int(1),
                JsonValue::Int(1),
                JsonValue::Int(0),
                JsonValue::Int(1),
                JsonValue::Int(0),
            ]]
        );

        // Level-2 apply path also skips dropped/revoked owners without aborting the loop.
        db.query_as_role("INSERT INTO src_e VALUES ('eu3', 'e3', 'eu')", None).unwrap();
        with_raft_apply_entry_for_test(0, 4, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("adm_rls"))
                .unwrap();
        });
        assert_eq!(
            db.query_as_role("SELECT dictHas('e_ok', 'eu3')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]]
        );

        // Level-1 apply parity.
        db.query_as_role("INSERT INTO src_e VALUES ('eu4', 'e4', 'eu')", None).unwrap();
        with_raft_apply_entry_for_test(0, 5, || {
            let _l1 = ApplyLevelScope::enter(1);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("adm_rls"))
                .unwrap();
        });
        assert_eq!(
            db.query_as_role("SELECT dictHas('e_ok', 'eu4')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn describe_table_builtin_not_shadowed_by_dictionary() {
        let dir = temp_dir("describe_shadow");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let baseline_spans = db.query_as_role("DESCRIBE TABLE spans", None).unwrap().rows;
        let baseline_traces = db.query_as_role("DESCRIBE TABLE traces", None).unwrap().rows;

        db.create_role(role("r1", false, false, true)).unwrap();
        db.create_role(role("r2", false, false, false)).unwrap();
        db.query_as_role(
            "CREATE DICTIONARY spans (fake_k String, fake_v Int64 DEFAULT 0) PRIMARY KEY fake_k \
             LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY traces (fake_k String, fake_v Int64 DEFAULT 0) PRIMARY KEY fake_k \
             LAYOUT(HASHED()) LIFETIME(0)",
            Some("r1"),
        )
        .unwrap();

        assert_eq!(
            db.query_as_role("DESCRIBE TABLE spans", None).unwrap().rows,
            baseline_spans
        );
        assert_eq!(
            db.query_as_role("DESCRIBE TABLE traces", Some("r2")).unwrap().rows,
            baseline_traces
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_admin_dict_without_rls_reloads_and_explicit_reload_stamps_rls_scope() {
        // Part A: legacy v1.12.0 admin/embedded table dictionary with no admin RLS policies on the
        // source table (even when a non-admin role has RLS on that table) is reloaded by bulk
        // SYSTEM RELOAD DICTIONARIES on both the direct path and level-2 apply.
        let dir_plain = temp_dir("legacy_plain_sys_reload");
        {
            let db = TrajectDb::open(DbConfig::new(&dir_plain)).unwrap();
            db.create_role(role("non_admin_reader", false, false, false))
                .unwrap();
            db.create_policy(policy(
                "p_non_admin",
                "src_plain",
                "non_admin_reader",
                "region",
                "us",
            ))
            .unwrap();
            db.query_as_role(
                "CREATE TABLE src_plain (id String, v String, region String) ENGINE = MergeTree() ORDER BY id",
                None,
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src_plain VALUES ('k1', 'v1', 'us'), ('k2', 'v2', 'eu')",
                None,
            )
            .unwrap();
        }
        let legacy_plain_json = r#"{"version":1,"def":{"name":"d_legacy_plain","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"v","type":"String","default":""}],"source":{"kind":"Table","table":"src_plain"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"k1","v":"v1"}]}"#;
        fs::create_dir_all(dir_plain.join("dictionaries")).unwrap();
        fs::write(
            dir_plain.join("dictionaries").join("d_legacy_plain.json"),
            legacy_plain_json,
        )
        .unwrap();
        {
            let db = TrajectDb::open(DbConfig::new(&dir_plain)).unwrap();
            assert_eq!(
                db.query_as_role("SELECT dictHas('d_legacy_plain', 'k2')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::Int(0)]]
            );
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
                .unwrap();
            assert_eq!(
                db.query_as_role("SELECT dictGet('d_legacy_plain', 'v', 'k2')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::String("v2".into())]]
            );

            db.query_as_role(
                "INSERT INTO src_plain VALUES ('k3', 'v3', 'apac')",
                None,
            )
            .unwrap();
            with_raft_apply_entry_for_test(0, 21, || {
                let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
                    .unwrap();
            });
            assert_eq!(
                db.query_as_role("SELECT dictGet('d_legacy_plain', 'v', 'k3')", None)
                    .unwrap()
                    .rows,
                vec![vec![JsonValue::String("v3".into())]]
            );
        }
        let _ = fs::remove_dir_all(dir_plain);

        // Part B: legacy v1.12.0 admin dictionary on a table with an admin RLS policy is NOT
        // widened by SYSTEM RELOAD DICTIONARIES, keeps level-1 RELOAD non-stamping parity, and
        // becomes safely reloadable by SYSTEM RELOAD and LIFETIME auto-refresh once explicit
        // RELOAD DICTIONARY stamps the creator's verified RLS scope.
        let dir_rls = temp_dir("legacy_rls_stamp");
        {
            let db = TrajectDb::open(DbConfig::new(&dir_rls)).unwrap();
            db.create_role(role("adm_us", false, true, true)).unwrap();
            db.create_role(role("super_adm", true, true, true)).unwrap();
            db.create_policy(policy("p_adm_us", "src_rls", "adm_us", "region", "us"))
                .unwrap();
            db.query_as_role(
                "CREATE TABLE src_rls (id String, v String, region String) ENGINE = MergeTree() ORDER BY id",
                Some("super_adm"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src_rls VALUES ('k_us', 'u1', 'us'), ('k_us2', 'u2', 'us'), ('k_eu2', 'e2', 'eu')",
                Some("super_adm"),
            )
            .unwrap();
        }
        let legacy_rls_json = r#"{"version":1,"def":{"name":"d_legacy_rls","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"v","type":"String","default":""}],"source":{"kind":"Table","table":"src_rls"},"lifetime_secs":1,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"k_us","v":"u1"}]}"#;
        fs::create_dir_all(dir_rls.join("dictionaries")).unwrap();
        fs::write(
            dir_rls.join("dictionaries").join("d_legacy_rls.json"),
            legacy_rls_json,
        )
        .unwrap();
        {
            let db = TrajectDb::open(DbConfig::new(&dir_rls)).unwrap();
            // Superuser bulk reload must not widen the ambiguous legacy dictionary.
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
                .unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_rls', 'k_us'), dictHas('d_legacy_rls', 'k_us2'), dictHas('d_legacy_rls', 'k_eu2')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0), JsonValue::Int(0)]]
            );

            // Level-1 apply preserves dev behavior and does not stamp refresh scope.
            with_raft_apply_entry_for_test(0, 22, || {
                let _l1 = ApplyLevelScope::enter(1);
                db.query_as_role("RELOAD DICTIONARY d_legacy_rls", Some("adm_us"))
                    .unwrap();
            });
            assert!(
                !db.dictionaries()
                    .get_dictionary("d_legacy_rls")
                    .unwrap()
                    .unwrap()
                    .can_auto_refresh_table()
            );

            // Direct explicit RELOAD DICTIONARY as adm_us reloads under RLS AND stamps scope.
            db.query_as_role("RELOAD DICTIONARY d_legacy_rls", Some("adm_us"))
                .unwrap();
            let stamped = db
                .dictionaries()
                .get_dictionary("d_legacy_rls")
                .unwrap()
                .unwrap();
            assert!(stamped.can_auto_refresh_table());
            assert_eq!(stamped.refresh_is_admin, Some(false));
            assert_eq!(stamped.refresh_role.as_deref(), Some("adm_us"));
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_rls', 'k_us2'), dictHas('d_legacy_rls', 'k_eu2')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );

            // Bulk SYSTEM RELOAD DICTIONARIES as super_adm now reloads under adm_us's stamped RLS.
            db.query_as_role(
                "INSERT INTO src_rls VALUES ('k_us3', 'u3', 'us'), ('k_eu3', 'e3', 'eu')",
                Some("super_adm"),
            )
            .unwrap();
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
                .unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_rls', 'k_us3'), dictHas('d_legacy_rls', 'k_eu3')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );

            // LIFETIME auto-refresh also runs under the stamped RLS scope.
            db.query_as_role(
                "INSERT INTO src_rls VALUES ('k_us4', 'u4', 'us'), ('k_eu4', 'e4', 'eu')",
                Some("super_adm"),
            )
            .unwrap();
            backdate_dict(db.dictionaries(), "d_legacy_rls", 10);
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_rls', 'k_us4'), dictHas('d_legacy_rls', 'k_eu4')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
        }
        // Stamped scope and RLS-filtered rows persist across restart.
        {
            let db = TrajectDb::open(DbConfig::new(&dir_rls)).unwrap();
            assert!(
                db.dictionaries()
                    .get_dictionary("d_legacy_rls")
                    .unwrap()
                    .unwrap()
                    .can_auto_refresh_table()
            );
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_rls', 'k_us4'), dictHas('d_legacy_rls', 'k_eu4')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
        }
        let _ = fs::remove_dir_all(dir_rls);
    }

    #[test]
    fn system_reload_dictionaries_skips_io_and_conflict_errors() {
        let dir = temp_dir("sys_reload_io_conflict");
        let conflict_file = dir.join("a_conflict.json");
        let unreadable_file = dir.join("a_unreadable.json");
        let healthy_file = dir.join("z_healthy.json");
        fs::write(&conflict_file, r#"[{"id":"c1","v":"orig"}]"#).unwrap();
        fs::write(&unreadable_file, r#"[{"id":"u1","v":"orig"}]"#).unwrap();
        fs::write(&healthy_file, r#"[{"id":"h1","v":"v1"}]"#).unwrap();

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.dictionaries()
            .set_allowed_file_dirs(vec![dir.clone()])
            .unwrap();

        db.query_as_role(
            "CREATE TABLE z_src (id String, v String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO z_src VALUES ('t1', 'tv1')", None)
            .unwrap();

        let conflict_esc = conflict_file.to_string_lossy().replace('\'', "''");
        let unreadable_esc = unreadable_file.to_string_lossy().replace('\'', "''");
        let healthy_esc = healthy_file.to_string_lossy().replace('\'', "''");

        db.query_as_role(
            &format!(
                "CREATE DICTIONARY a_conflict (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(FILE(PATH '{conflict_esc}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)"
            ),
            None,
        )
        .unwrap();
        db.query_as_role(
            &format!(
                "CREATE DICTIONARY a_unreadable (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(FILE(PATH '{unreadable_esc}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)"
            ),
            None,
        )
        .unwrap();
        db.query_as_role(
            &format!(
                "CREATE DICTIONARY z_healthy_file (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(FILE(PATH '{healthy_esc}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)"
            ),
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY z_healthy_tbl (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'z_src')) LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();

        // Force deterministic DbError::Conflict on every reload attempt of `a_conflict`.
        let dicts_arc = Arc::clone(db.dictionaries());
        db.dictionaries()
            .set_reload_before_install_hook(Some(Arc::new(move |name: &str| {
                if name == "a_conflict" {
                    let mut row = BTreeMap::new();
                    row.insert("id".to_string(), DictValue::String("c1".into()));
                    row.insert("v".to_string(), DictValue::String("bumped".into()));
                    let _ = dicts_arc.upsert_rows("a_conflict", vec![row]);
                }
            })));
        assert!(matches!(
            db.dictionaries().reload_dictionary("a_conflict"),
            Err(DbError::Conflict(_))
        ));

        // On non-root Unix, chmod 000 makes File::open fail with DbError::Io (EACCES) after
        // canonicalize/metadata succeed.
        #[cfg(unix)]
        let mut made_unreadable = false;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();
            if File::open(&unreadable_file).is_err() {
                made_unreadable = true;
                assert!(matches!(
                    db.dictionaries().reload_dictionary("a_unreadable"),
                    Err(DbError::Io(_))
                ));
            }
        }

        // Update both healthy dictionaries and verify SYSTEM RELOAD DICTIONARIES does not abort.
        fs::write(&healthy_file, r#"[{"id":"h1","v":"v2"}]"#).unwrap();
        db.query_as_role("INSERT INTO z_src VALUES ('t2', 'tv2')", None)
            .unwrap();
        db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
            .unwrap();
        assert_eq!(
            db.query_as_role(
                "SELECT dictGet('z_healthy_file', 'v', 'h1'), dictGet('z_healthy_tbl', 'v', 't2')",
                None,
            )
            .unwrap()
            .rows,
            vec![vec![
                JsonValue::String("v2".into()),
                JsonValue::String("tv2".into()),
            ]]
        );

        // Same non-aborting behavior at level 2 for non-table (FILE) errors.
        fs::write(&healthy_file, r#"[{"id":"h1","v":"v3"}]"#).unwrap();
        db.query_as_role("INSERT INTO z_src VALUES ('t3', 'tv3')", None)
            .unwrap();
        with_raft_apply_entry_for_test(0, 23, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
                .unwrap();
        });
        assert_eq!(
            db.query_as_role(
                "SELECT dictGet('z_healthy_file', 'v', 'h1'), dictGet('z_healthy_tbl', 'v', 't3')",
                None,
            )
            .unwrap()
            .rows,
            vec![vec![
                JsonValue::String("v3".into()),
                JsonValue::String("tv3".into()),
            ]]
        );

        // Node-local Table reload failures (Conflict, Io) must be skipped on the direct path,
        // but MUST propagate inside level-2 replicated apply so a faulting replica halts instead
        // of silently keeping stale rows and diverging from peers.
        let dicts_tbl_arc = Arc::clone(db.dictionaries());
        db.dictionaries()
            .set_reload_before_install_hook(Some(Arc::new(move |name: &str| {
                if name == "z_healthy_tbl" {
                    let mut row = BTreeMap::new();
                    row.insert("id".to_string(), DictValue::String("t1".into()));
                    row.insert("v".to_string(), DictValue::String("bumped".into()));
                    let _ = dicts_tbl_arc.upsert_rows("z_healthy_tbl", vec![row]);
                }
            })));
        // Direct path skips the per-dictionary Conflict and succeeds.
        db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
            .unwrap();
        // Level-2 replicated apply propagates Conflict so Raft apply halts.
        let l2_conflict_err = with_raft_apply_entry_for_test(0, 24, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
        })
        .unwrap_err();
        assert!(
            matches!(l2_conflict_err, DbError::Conflict(_)),
            "expected Conflict to propagate in level-2 replicated apply, got {l2_conflict_err:?}"
        );

        db.dictionaries().set_reload_before_install_hook(None);

        // On non-root Unix, making the dictionaries directory read-only causes persist_dict_file
        // to fail with DbError::Io on z_healthy_tbl: direct path skips it, while level-2
        // replicated apply propagates DbError::Io.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dicts_dir = dir.join("dictionaries");
            let probe_path = dicts_dir.join(".ro_probe");
            fs::set_permissions(&dicts_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let dir_is_read_only = fs::write(&probe_path, b"x").is_err();
            let _ = fs::remove_file(&probe_path);
            if dir_is_read_only {
                db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
                    .unwrap();
                let l2_io_err = with_raft_apply_entry_for_test(0, 25, || {
                    let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                    db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
                })
                .unwrap_err();
                assert!(
                    matches!(l2_io_err, DbError::Io(_)),
                    "expected Io to propagate in level-2 replicated apply, got {l2_io_err:?}"
                );
            }
            let _ = fs::set_permissions(&dicts_dir, fs::Permissions::from_mode(0o755));
        }

        #[cfg(unix)]
        if made_unreadable {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o644));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tenant_scoped_admin_dictionary_preserves_tenant_on_refresh_and_legacy_stamp() {
        let dir = temp_dir("tenant_scoped_admin_dict");
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.create_role(role("adm_t1", false, true, true)).unwrap();
            db.create_role(role("super_adm", true, true, true)).unwrap();
            // Policy on `spans` only: sets adm_t1's tenant_scope = Some("t1") while
            // check_table_and_rls on custom table `src_t` returns empty table_rls_pairs.
            db.create_policy(policy(
                "p_adm_t1_spans",
                "spans",
                "adm_t1",
                "project_id",
                "t1",
            ))
            .unwrap();

            db.query_as_role(
                "CREATE TABLE src_t (id String, v String, project_id String) ENGINE = MergeTree() ORDER BY id",
                Some("super_adm"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO src_t VALUES ('k_t1_1', 'a1', 't1'), ('k_t2_1', 'b1', 't2')",
                Some("super_adm"),
            )
            .unwrap();

            // Part A: CREATE DICTIONARY by tenant-scoped can_admin role.
            db.query_as_role(
                "CREATE DICTIONARY d_t1 (id String, v String DEFAULT '', project_id String DEFAULT '') \
                 PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'src_t')) LAYOUT(HASHED()) LIFETIME(1)",
                Some("adm_t1"),
            )
            .unwrap();
            let def = db
                .dictionaries()
                .get_dictionary("d_t1")
                .unwrap()
                .unwrap();
            assert_eq!(def.refresh_is_admin, Some(false));
            assert_eq!(def.refresh_tenant.as_deref(), Some("t1"));
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_t1', 'k_t1_1'), dictHas('d_t1', 'k_t2_1')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );

            // LIFETIME auto-refresh triggered by super_adm must keep only t1 rows.
            db.query_as_role(
                "INSERT INTO src_t VALUES ('k_t1_2', 'a2', 't1'), ('k_t2_2', 'b2', 't2')",
                Some("super_adm"),
            )
            .unwrap();
            backdate_dict(db.dictionaries(), "d_t1", 10);
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_t1', 'k_t1_2'), dictHas('d_t1', 'k_t2_1'), dictHas('d_t1', 'k_t2_2')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0), JsonValue::Int(0)]]
            );

            // SYSTEM RELOAD DICTIONARIES (direct as super_adm, direct as adm_t1, and level 2)
            // must keep only t1 rows and never widen to t2.
            db.query_as_role(
                "INSERT INTO src_t VALUES ('k_t1_3', 'a3', 't1'), ('k_t2_3', 'b3', 't2')",
                Some("super_adm"),
            )
            .unwrap();
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
                .unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_t1', 'k_t1_3'), dictHas('d_t1', 'k_t2_3')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("adm_t1"))
                .unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_t1', 'k_t1_3'), dictHas('d_t1', 'k_t2_3')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
            with_raft_apply_entry_for_test(0, 26, || {
                let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
                    .unwrap();
            });
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_t1', 'k_t1_3'), dictHas('d_t1', 'k_t2_3')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
        }

        // Part B: legacy v1.12.0 dictionary (no refresh_* metadata) + defense-in-depth fixture
        // with refresh_is_admin=true alongside refresh_tenant="t1".
        let legacy_t1_json = r#"{"version":1,"def":{"name":"d_legacy_t1","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"v","type":"String","default":""},{"name":"project_id","type":"String","default":""}],"source":{"kind":"Table","table":"src_t"},"lifetime_secs":1,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"k_t1_1","v":"a1","project_id":"t1"}]}"#;
        let pre_fix_t1_json = r#"{"version":1,"def":{"name":"d_pre_fix_t1","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"v","type":"String","default":""},{"name":"project_id","type":"String","default":""}],"source":{"kind":"Table","table":"src_t"},"lifetime_secs":1,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1,"refresh_role":"adm_t1","refresh_tenant":"t1","refresh_rls_filters":[],"refresh_is_admin":true},"rows":[{"id":"k_t1_1","v":"a1","project_id":"t1"}]}"#;
        fs::write(
            dir.join("dictionaries").join("d_legacy_t1.json"),
            legacy_t1_json,
        )
        .unwrap();
        fs::write(
            dir.join("dictionaries").join("d_pre_fix_t1.json"),
            pre_fix_t1_json,
        )
        .unwrap();

        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            // Bulk reload must not widen d_legacy_t1 and must enforce refresh_tenant on d_pre_fix_t1.
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
                .unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_t1', 'k_t2_1'), dictHas('d_pre_fix_t1', 'k_t1_3'), dictHas('d_pre_fix_t1', 'k_t2_3')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(0), JsonValue::Int(1), JsonValue::Int(0)]]
            );

            // Explicit RELOAD DICTIONARY by adm_t1 stamps refresh_tenant="t1" with refresh_is_admin=false.
            db.query_as_role("RELOAD DICTIONARY d_legacy_t1", Some("adm_t1"))
                .unwrap();
            let stamped = db
                .dictionaries()
                .get_dictionary("d_legacy_t1")
                .unwrap()
                .unwrap();
            assert_eq!(stamped.refresh_is_admin, Some(false));
            assert_eq!(stamped.refresh_tenant.as_deref(), Some("t1"));
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_t1', 'k_t1_3'), dictHas('d_legacy_t1', 'k_t2_3')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );

            // Subsequent SYSTEM RELOAD DICTIONARIES and LIFETIME auto-refresh stay strictly within t1.
            db.query_as_role(
                "INSERT INTO src_t VALUES ('k_t1_4', 'a4', 't1'), ('k_t2_4', 'b4', 't2')",
                Some("super_adm"),
            )
            .unwrap();
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
                .unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_t1', 'k_t1_4'), dictHas('d_legacy_t1', 'k_t2_4'), \
                     dictHas('d_pre_fix_t1', 'k_t1_4'), dictHas('d_pre_fix_t1', 'k_t2_4')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![
                    JsonValue::Int(1),
                    JsonValue::Int(0),
                    JsonValue::Int(1),
                    JsonValue::Int(0),
                ]]
            );

            db.query_as_role(
                "INSERT INTO src_t VALUES ('k_t1_5', 'a5', 't1'), ('k_t2_5', 'b5', 't2')",
                Some("super_adm"),
            )
            .unwrap();
            backdate_dict(db.dictionaries(), "d_legacy_t1", 10);
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_legacy_t1', 'k_t1_5'), dictHas('d_legacy_t1', 'k_t2_5')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![JsonValue::Int(1), JsonValue::Int(0)]]
            );
        }

        // Verify persisted tenant-scoped state survives restart.
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            assert_eq!(
                db.query_as_role(
                    "SELECT dictHas('d_t1', 'k_t1_4'), dictHas('d_t1', 'k_t2_4'), \
                     dictHas('d_legacy_t1', 'k_t1_5'), dictHas('d_legacy_t1', 'k_t2_5')",
                    Some("super_adm"),
                )
                .unwrap()
                .rows,
                vec![vec![
                    JsonValue::Int(1),
                    JsonValue::Int(0),
                    JsonValue::Int(1),
                    JsonValue::Int(0),
                ]]
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn system_reload_dictionaries_propagates_tde_permission_denied_in_level2_apply() {
        let dir = temp_dir("sys_reload_tde_perm_l2");
        let file_path = dir.join("z_plain.json");
        fs::write(&file_path, r#"[{"id":"f1","v":"fv1"}]"#).unwrap();

        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(crate::crypto::aead::KeyRing::new(1, [0x42u8; 32]));
        let db = TrajectDb::open(cfg).unwrap();
        db.dictionaries()
            .set_allowed_file_dirs(vec![dir.clone()])
            .unwrap();

        db.query_as_role(
            "CREATE TABLE tde_src (id String, v String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO tde_src VALUES ('k1', 'v1')", None)
            .unwrap();
        // Flush so tde_src has an on-disk TDE-encrypted segment requiring the master KeyRing.
        db.custom_tables().flush_all().unwrap();

        db.query_as_role(
            "CREATE DICTIONARY a_tde_dict (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'tde_src')) LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();
        let file_esc = file_path.to_string_lossy().replace('\'', "''");
        db.query_as_role(
            &format!(
                "CREATE DICTIONARY z_plain (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(FILE(PATH '{file_esc}' FORMAT 'JSONEachRow')) LAYOUT(HASHED()) LIFETIME(0)"
            ),
            None,
        )
        .unwrap();

        // Simulate a replica whose custom_tables KeyRing has no master key (e.g., locked or
        // vault-only KMS state on this node).
        db.custom_tables()
            .set_key_ring(Some(crate::crypto::aead::KeyRing::new_named_vault_only()));
        assert!(matches!(
            db.custom_tables().scan_rows_arc("tde_src", true),
            Err(DbError::PermissionDenied(_))
        ));

        // Direct path skips the per-dictionary PermissionDenied and reloads z_plain.
        fs::write(&file_path, r#"[{"id":"f1","v":"fv2"}]"#).unwrap();
        let direct_res = db
            .query_as_role("SYSTEM RELOAD DICTIONARIES", None)
            .unwrap();
        assert_eq!(
            direct_res.rows,
            vec![vec![
                JsonValue::String("SYSTEM RELOAD DICTIONARIES".into()),
                JsonValue::Int(1),
            ]]
        );
        assert_eq!(
            db.query_as_role("SELECT dictGet('z_plain', 'v', 'f1')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("fv2".into())]]
        );

        // Level-2 replicated apply MUST propagate PermissionDenied instead of silently advancing.
        let l2_err = with_raft_apply_entry_for_test(0, 27, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
        })
        .unwrap_err();
        assert!(
            matches!(l2_err, DbError::PermissionDenied(_)),
            "expected PermissionDenied to propagate in level-2 replicated apply, got {l2_err:?}"
        );
        assert!(
            l2_err.to_string().contains("KeyRing"),
            "expected TDE KeyRing error, got {l2_err}"
        );

        // Level-1 replicated apply also propagates PermissionDenied.
        let l1_err = with_raft_apply_entry_for_test(0, 28, || {
            let _l1 = ApplyLevelScope::enter(1);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
        })
        .unwrap_err();
        assert!(
            matches!(l1_err, DbError::PermissionDenied(_)),
            "expected PermissionDenied at level 1, got {l1_err:?}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn system_reload_dictionaries_skips_deterministic_owner_and_cross_tenant_denials_in_level2_apply() {
        let dir = temp_dir("sys_reload_det_owner_l2");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.create_role(role("super_adm", true, true, true)).unwrap();
        db.create_role(role("adm_t1", false, true, true)).unwrap();
        db.create_role(role("role_o", false, false, true)).unwrap();
        db.create_role(role("role_a", false, false, true)).unwrap();
        db.create_role(role("role_b", false, false, true)).unwrap();

        db.create_policy(policy("p_adm_t1", "spans", "adm_t1", "project_id", "t1"))
            .unwrap();
        db.create_policy(policy("p_role_o", "spans", "role_o", "project_id", "t1"))
            .unwrap();
        db.create_policy(policy("p_role_a", "spans", "role_a", "project_id", "t1"))
            .unwrap();
        db.create_policy(policy("p_role_b", "spans", "role_b", "project_id", "t2"))
            .unwrap();

        // Scenario A: tenant-scoped can_admin creates a dictionary over a table owned by role_o.
        // CREATE succeeds (loads as admin) while recording refresh_is_admin=false; reload checks
        // src_schema.check_owner_access(Some("adm_t1"), false, Some("t1")) -> "object access denied".
        db.query_as_role(
            "CREATE TABLE tbl_o (id String, v String, project_id String) ENGINE = MergeTree() ORDER BY id",
            Some("role_o"),
        )
        .unwrap();
        db.query_as_role(
            "INSERT INTO tbl_o VALUES ('k1', 'v1', 't1')",
            Some("role_o"),
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY d_over_o (id String, v String DEFAULT '', project_id String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'tbl_o')) LAYOUT(HASHED()) LIFETIME(0)",
            Some("adm_t1"),
        )
        .unwrap();

        // Scenario B: role-owned dictionary whose source table is dropped and recreated under
        // another owner/tenant -> "object access denied" / "cross-tenant dictionary load denied".
        db.query_as_role(
            "CREATE TABLE tbl_reowned (id String, v String, project_id String) ENGINE = MergeTree() ORDER BY id",
            Some("role_a"),
        )
        .unwrap();
        db.query_as_role(
            "INSERT INTO tbl_reowned VALUES ('a1', 'av1', 't1')",
            Some("role_a"),
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY d_reowned (id String, v String DEFAULT '', project_id String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'tbl_reowned')) LAYOUT(HASHED()) LIFETIME(0)",
            Some("role_a"),
        )
        .unwrap();
        db.query_as_role("DROP TABLE tbl_reowned", Some("super_adm"))
            .unwrap();
        db.query_as_role(
            "CREATE TABLE tbl_reowned (id String, v String, project_id String) ENGINE = MergeTree() ORDER BY id",
            Some("role_b"),
        )
        .unwrap();
        db.query_as_role(
            "INSERT INTO tbl_reowned VALUES ('b1', 'bv1', 't2')",
            Some("role_b"),
        )
        .unwrap();

        // Sibling accessible table dictionary that must still reload cleanly.
        db.query_as_role(
            "CREATE TABLE tbl_ok (id String, v String) ENGINE = MergeTree() ORDER BY id",
            Some("super_adm"),
        )
        .unwrap();
        db.query_as_role("INSERT INTO tbl_ok VALUES ('ok1', 'ov1')", Some("super_adm"))
            .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY z_ok (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'tbl_ok')) LAYOUT(HASHED()) LIFETIME(0)",
            Some("super_adm"),
        )
        .unwrap();

        // Level-2 replicated SYSTEM RELOAD DICTIONARIES must skip deterministic ownership/tenant
        // denials cleanly (no follower halt) and reload accessible sibling dictionaries.
        db.query_as_role("INSERT INTO tbl_ok VALUES ('ok2', 'ov2')", Some("super_adm"))
            .unwrap();
        let l2_res = with_raft_apply_entry_for_test(0, 29, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
        })
        .unwrap();
        assert_eq!(
            l2_res.rows,
            vec![vec![
                JsonValue::String("SYSTEM RELOAD DICTIONARIES".into()),
                JsonValue::Int(1),
            ]]
        );
        assert_eq!(
            db.query_as_role(
                "SELECT dictGet('z_ok', 'v', 'ok2'), dictHas('d_reowned', 'b1')",
                Some("super_adm"),
            )
            .unwrap()
            .rows,
            vec![vec![JsonValue::String("ov2".into()), JsonValue::Int(0)]]
        );

        // Direct non-replicated SYSTEM RELOAD DICTIONARIES also skips them and reloads z_ok.
        db.query_as_role("INSERT INTO tbl_ok VALUES ('ok3', 'ov3')", Some("super_adm"))
            .unwrap();
        let direct_res = db
            .query_as_role("SYSTEM RELOAD DICTIONARIES", Some("super_adm"))
            .unwrap();
        assert_eq!(
            direct_res.rows,
            vec![vec![
                JsonValue::String("SYSTEM RELOAD DICTIONARIES".into()),
                JsonValue::Int(1),
            ]]
        );
        assert_eq!(
            db.query_as_role("SELECT dictGet('z_ok', 'v', 'ok3')", Some("super_adm"))
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("ov3".into())]]
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn level1_restart_and_snapshot_import_preserve_stored_values_without_level2_recoercion() {
        let dir_open = temp_dir("l1_restart_preserve");
        let dir_snap = temp_dir("l1_snap_preserve");
        let dir_parts = temp_dir("l1_parts_preserve");
        fs::create_dir_all(dir_open.join("dictionaries")).unwrap();

        // Exact persisted bytes written by baseline `dev`:
        // - `CREATE DICTIONARY` stores raw `DEFAULT` values (Bool DEFAULT 1, Float64 DEFAULT 0,
        //   String DEFAULT 1, Int64 DEFAULT '42', Int64 DEFAULT 1.5).
        // - A row inserted without attributes stores those raw defaults (`k_omitted`), while a
        //   DateTime64 row stores baseline `dev`'s JSON-quoted timestamp string.
        let dev_persisted_dict = r#"{"version":1,"def":{"name":"l1_dict","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"flag","type":"Bool","default":1},{"name":"x","type":"Float64","default":0},{"name":"s","type":"String","default":1},{"name":"n","type":"Int64","default":"42"},{"name":"f_int","type":"Int64","default":1.5},{"name":"ts","type":"DateTime64(6)","default":0}],"source":{"kind":"Inline"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"k_omitted","flag":1,"x":0,"s":1,"n":"42","f_int":1.5,"ts":"\"2026-04-19 12:34:56.789\""}]}"#;
        fs::write(
            dir_open.join("dictionaries").join("l1_dict.json"),
            dev_persisted_dict,
        )
        .unwrap();

        // Also include an already-coerced level-2 dictionary covering every DictionaryAttrType
        // variant to verify open/snapshot coercion is an exact no-op on valid level-2 values.
        let l2_persisted_dict = r#"{"version":1,"def":{"name":"l2_dict","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"b","type":"Bool","default":true},{"name":"i","type":"Int64","default":42},{"name":"u","type":"UInt64","default":"18446744073709551615"},{"name":"f","type":"Float64","default":1.5},{"name":"s","type":"String","default":"x"},{"name":"ts","type":"DateTime64(3)","datetime_precision":3,"default":"2026-04-19 00:00:00.000"},{"name":"opt","type":"Nullable(Int64)","default":null}],"source":{"kind":"Inline"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"r1","b":true,"i":42,"u":"18446744073709551615","f":1.5,"s":"x","ts":"2026-04-19 12:34:56.789","opt":null}]}"#;
        fs::write(
            dir_open.join("dictionaries").join("l2_dict.json"),
            l2_persisted_dict,
        )
        .unwrap();

        // 1. Store open (no ApplyLevelScope).
        let store_open = DictionaryStore::open(&dir_open).unwrap();
        // 2. Single-document snapshot import (no ApplyLevelScope).
        let export_bytes = store_open.export_state_bytes().unwrap();
        let store_snap = DictionaryStore::open(&dir_snap).unwrap();
        store_snap.import_state_bytes(&export_bytes).unwrap();
        // 3. Streaming snapshot parts import (no ApplyLevelScope).
        let mut defs_doc = None;
        let mut row_parts = Vec::new();
        store_open
            .export_state_parts(64 * 1024, |part| {
                match part {
                    DictStateExportPart::Defs(d) => defs_doc = Some(d),
                    DictStateExportPart::Part(p) => row_parts.push(p),
                }
                Ok(())
            })
            .unwrap();
        let mut importer = DictStateImport::begin(defs_doc.unwrap().as_bytes()).unwrap();
        for p in &row_parts {
            importer.add_part(p.as_bytes()).unwrap();
        }
        let store_parts = DictionaryStore::open(&dir_parts).unwrap();
        store_parts.finish_state_import(importer).unwrap();

        for (label, store) in [
            ("open", &store_open),
            ("import_state_bytes", &store_snap),
            ("DictStateImport", &store_parts),
        ] {
            let def = store.get_dictionary("l1_dict").unwrap().unwrap();
            assert_eq!(
                def.attributes[0].default_value,
                DictValue::Bool(true),
                "{label}: Bool DEFAULT 1 coerces to Bool(true)"
            );
            assert_eq!(
                def.attributes[1].default_value,
                DictValue::Float64(0.0),
                "{label}: Float64 DEFAULT 0 coerces to Float64(0.0)"
            );
            assert_eq!(
                def.attributes[2].default_value,
                DictValue::String("1".into()),
                "{label}: String DEFAULT 1 coerces to String(\"1\")"
            );
            assert_eq!(
                def.attributes[3].default_value,
                DictValue::Int64(42),
                "{label}: Int64 DEFAULT '42' coerces to Int64(42)"
            );
            assert_eq!(
                def.attributes[4].default_value,
                DictValue::String("1.5".into()),
                "{label}: Int64 DEFAULT 1.5 keeps baseline String(\"1.5\") instead of level-2 Int64(1)"
            );

            // Row stored with raw defaults on baseline dev coerces identically on open/import.
            with_raft_apply_entry_for_test(0, 41, || {
                let _l1 = ApplyLevelScope::enter(1);
                assert_eq!(
                    store
                        .dict_get("l1_dict", "flag", &DictKey::single("k_omitted"))
                        .unwrap(),
                    Some(DictValue::Bool(true)),
                    "{label}: level-1 row flag"
                );
                assert_eq!(
                    store
                        .dict_get("l1_dict", "x", &DictKey::single("k_omitted"))
                        .unwrap(),
                    Some(DictValue::Float64(0.0)),
                    "{label}: level-1 row x"
                );
                assert_eq!(
                    store
                        .dict_get("l1_dict", "s", &DictKey::single("k_omitted"))
                        .unwrap(),
                    Some(DictValue::String("1".into())),
                    "{label}: level-1 row s"
                );
                assert_eq!(
                    store
                        .dict_get("l1_dict", "n", &DictKey::single("k_omitted"))
                        .unwrap(),
                    Some(DictValue::Int64(42)),
                    "{label}: level-1 row n"
                );
                assert_eq!(
                    store
                        .dict_get("l1_dict", "f_int", &DictKey::single("k_omitted"))
                        .unwrap(),
                    Some(DictValue::String("1.5".into())),
                    "{label}: level-1 row f_int keeps String(\"1.5\")"
                );
                assert_eq!(
                    store
                        .dict_get("l1_dict", "ts", &DictKey::single("k_omitted"))
                        .unwrap(),
                    Some(DictValue::String("\"2026-04-19 12:34:56.789\"".into())),
                    "{label}: level-1 read sees stored quoted DateTime64 string without extra quoting"
                );
            });

            // Direct/level-2 read unwraps legacy nested DateTime64 quotes on the fly.
            assert_eq!(
                store
                    .dict_get("l1_dict", "ts", &DictKey::single("k_omitted"))
                    .unwrap(),
                Some(DictValue::String("2026-04-19 12:34:56.789".into())),
                "{label}: direct read unwraps legacy DateTime64 quotes"
            );

            // Already-valid level-2 values round-trip as an exact no-op.
            let l2_def = store.get_dictionary("l2_dict").unwrap().unwrap();
            assert_eq!(l2_def.attributes[0].default_value, DictValue::Bool(true));
            assert_eq!(l2_def.attributes[1].default_value, DictValue::Int64(42));
            assert_eq!(
                l2_def.attributes[2].default_value,
                DictValue::UInt64(u64::MAX)
            );
            assert_eq!(l2_def.attributes[3].default_value, DictValue::Float64(1.5));
            assert_eq!(
                l2_def.attributes[4].default_value,
                DictValue::String("x".into())
            );
            assert_eq!(
                l2_def.attributes[5].default_value,
                DictValue::String("2026-04-19 00:00:00.000".into())
            );
            assert_eq!(l2_def.attributes[6].default_value, DictValue::Null);
            assert_eq!(
                store.dict_get("l2_dict", "u", &DictKey::single("r1")).unwrap(),
                Some(DictValue::UInt64(u64::MAX))
            );
            assert_eq!(
                store.dict_get("l2_dict", "ts", &DictKey::single("r1")).unwrap(),
                Some(DictValue::String("2026-04-19 12:34:56.789".into()))
            );
            assert_eq!(
                store.dict_get("l2_dict", "opt", &DictKey::single("r1")).unwrap(),
                Some(DictValue::Null)
            );
        }

        let _ = fs::remove_dir_all(dir_open);
        let _ = fs::remove_dir_all(dir_snap);
        let _ = fs::remove_dir_all(dir_parts);
    }

    #[test]
    fn replicated_apply_show_and_system_dictionaries_never_refresh_expired_file_dict() {
        let dir = temp_dir("rep_show_sys_dict_no_refresh");
        let file_path = dir.join("items.json");
        fs::write(&file_path, r#"[{"id":"k1","v":"v1"}]"#).unwrap();

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.dictionaries()
            .create_dictionary(
                DictionaryDef::new(
                    "f_sys",
                    DictionaryLayout::Hashed,
                    vec!["id".into()],
                    vec![DictionaryAttrDef::new(
                        "v",
                        DictionaryAttrType::String,
                        DictValue::String(String::new()),
                    )],
                    DictionarySource::JsonFile(file_path.clone()),
                    1,
                ),
                false,
            )
            .unwrap();

        // Update file to 2 rows and expire LIFETIME.
        fs::write(&file_path, r#"[{"id":"k1","v":"v2"},{"id":"k2","v":"v2"}]"#).unwrap();
        backdate_dict(db.dictionaries(), "f_sys", 10);

        // 1. Level-1 replicated apply: system.dictionaries and SHOW DICTIONARIES must NOT
        //    refresh the expired FILE dictionary.
        with_raft_apply_entry_for_test(0, 71, || {
            let _l1 = ApplyLevelScope::enter(1);
            let sys = db
                .query_as_role(
                    "SELECT name, element_count FROM system.dictionaries WHERE name = 'f_sys'",
                    None,
                )
                .unwrap();
            assert_eq!(
                sys.rows,
                vec![vec![JsonValue::String("f_sys".into()), JsonValue::Int(1)]]
            );
            let show = db.query_as_role("SHOW DICTIONARIES", None).unwrap();
            assert_eq!(show.rows[0][3], JsonValue::Int(1));
        });
        assert_eq!(db.dictionaries().entry_count("f_sys").unwrap(), 1);

        // 2. Level-less ReplicatedApplyGuard: also must NOT refresh.
        {
            let _guard = crate::engine::ReplicatedApplyGuard::enter(0);
            let sys = db
                .query_as_role(
                    "SELECT name, element_count FROM system.dictionaries WHERE name = 'f_sys'",
                    None,
                )
                .unwrap();
            assert_eq!(
                sys.rows,
                vec![vec![JsonValue::String("f_sys".into()), JsonValue::Int(1)]]
            );
            let show = db.query_as_role("SHOW DICTIONARIES", None).unwrap();
            assert_eq!(show.rows[0][3], JsonValue::Int(1));
        }
        assert_eq!(db.dictionaries().entry_count("f_sys").unwrap(), 1);

        // 3. Level-2 replicated apply: also must NOT refresh.
        with_raft_apply_entry_for_test(0, 72, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            let sys = db
                .query_as_role(
                    "SELECT name, element_count FROM system.dictionaries WHERE name = 'f_sys'",
                    None,
                )
                .unwrap();
            assert_eq!(
                sys.rows,
                vec![vec![JsonValue::String("f_sys".into()), JsonValue::Int(1)]]
            );
            let show = db.query_as_role("SHOW DICTIONARIES", None).unwrap();
            assert_eq!(show.rows[0][3], JsonValue::Int(1));
        });
        assert_eq!(db.dictionaries().entry_count("f_sys").unwrap(), 1);

        // 4. Direct standalone query outside replicated apply still refreshes.
        let show_direct = db.query_as_role("SHOW DICTIONARIES", None).unwrap();
        assert_eq!(show_direct.rows[0][3], JsonValue::Int(2));
        assert_eq!(db.dictionaries().entry_count("f_sys").unwrap(), 2);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn level2_replicated_dict_lookup_missing_dict_or_attr_returns_deterministic_invalid_argument() {
        let dir = temp_dir("l2_lookup_missing_det");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query_as_role(
            "CREATE TABLE out_vals (v String) ENGINE = MergeTree() ORDER BY v",
            None,
        )
        .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY existing_d (id String, known String DEFAULT '') PRIMARY KEY id \
             LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();

        let queries = [
            "SELECT dictGet('missing_d', 'a', 'k')",
            "SELECT dictGetOrDefault('missing_d', 'a', 'k', 'fb')",
            "SELECT dictGetOrNull('missing_d', 'a', 'k')",
            "SELECT dictHas('missing_d', 'k')",
            "INSERT INTO out_vals VALUES (dictGet('missing_d', 'a', 'k'))",
            "CREATE DICTIONARY d_bad_default (id String, v String DEFAULT dictGet('missing_d', 'a', 'k')) PRIMARY KEY id LAYOUT(HASHED()) LIFETIME(0)",
            "SELECT dictGet('existing_d', 'missing_attr', 'k')",
            "SELECT dictGetOrDefault('existing_d', 'missing_attr', 'k', 'fb')",
            "SELECT dictGetOrNull('existing_d', 'missing_attr', 'k')",
            "INSERT INTO out_vals VALUES (dictGet('existing_d', 'missing_attr', 'k'))",
        ];

        // Direct calls preserve NotFound.
        for q in &queries {
            let err = db.query_as_role(q, None).unwrap_err();
            assert!(
                matches!(err, DbError::NotFound(_)),
                "direct query `{q}` must return NotFound, got {err:?}"
            );
        }

        // Level-2 replicated apply maps missing dictionary/attribute errors to deterministic
        // InvalidArgument so non-proposing replicas record the outcome instead of halting.
        with_raft_apply_entry_for_test(0, 81, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            for q in &queries {
                let err = db.query_as_role(q, None).unwrap_err();
                assert!(
                    matches!(err, DbError::InvalidArgument(_)),
                    "level-2 replicated `{q}` must return InvalidArgument, got {err:?}"
                );
                assert!(
                    crate::cluster::multi_raft::is_recordable_apply_error_for_test(&err, false),
                    "level-2 replicated `{q}` error must be recordable on followers: {err:?}"
                );
            }
        });

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn level2_replicated_reload_halts_on_locally_unavailable_source_table() {
        let dir = temp_dir("l2_reload_unavail_tbl");
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.query_as_role(
                "CREATE TABLE src_held (id String, v String) ENGINE = MergeTree() ORDER BY id",
                None,
            )
            .unwrap();
            db.query_as_role("INSERT INTO src_held VALUES ('k1', 'v1')", None)
                .unwrap();
            db.query_as_role(
                "CREATE DICTIONARY d_held (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(CLICKHOUSE(TABLE 'src_held')) LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
            .unwrap();
        }

        // Replace src_held's catalog entry with a corrupt schema entry so reopen holds src_held
        // unavailable locally (removing any pending .ddl delta files so replay uses catalog.json).
        let ct_dir = dir.join("custom_tables");
        for entry in fs::read_dir(&ct_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("ddl") {
                fs::remove_file(path).unwrap();
            }
        }
        fs::write(
            ct_dir.join("catalog.json"),
            r#"{"version":1,"tables":[{"name":"src_held","columns":[{"name":"id","type":"NoSuchType999"}],"engine":{"kind":"InvalidEngine999"}}]}"#,
        )
        .unwrap();

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert!(
            db.custom_tables().sql_table_name("src_held").is_none(),
            "held unavailable table must not be in active tables"
        );
        assert!(
            matches!(
                db.custom_tables().ensure_not_unavailable("src_held", "test"),
                Err(DbError::Corruption(_))
            ),
            "src_held must be held unavailable"
        );

        // Both level-2 replicated RELOAD DICTIONARY and SYSTEM RELOAD DICTIONARIES must return
        // Corruption (not recordable -> replica halts instead of diverging from healthy replicas).
        with_raft_apply_entry_for_test(0, 91, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            let reload_err = db
                .query_as_role("RELOAD DICTIONARY d_held", None)
                .unwrap_err();
            assert!(
                matches!(reload_err, DbError::Corruption(_)),
                "level-2 RELOAD DICTIONARY on unavailable table must return Corruption, got {reload_err:?}"
            );
            assert!(
                !crate::cluster::multi_raft::is_recordable_apply_error_for_test(&reload_err, false),
                "Corruption error must halt follower apply: {reload_err:?}"
            );

            let sys_err = db
                .query_as_role("SYSTEM RELOAD DICTIONARIES", None)
                .unwrap_err();
            assert!(
                matches!(sys_err, DbError::Corruption(_)),
                "level-2 SYSTEM RELOAD DICTIONARIES on unavailable table must return Corruption, got {sys_err:?}"
            );
            assert!(
                !crate::cluster::multi_raft::is_recordable_apply_error_for_test(&sys_err, false),
                "Corruption error must halt follower apply: {sys_err:?}"
            );
        });

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn level1_and_levelless_replicated_apply_file_lifetime_refresh_matches_dev() {
        let dir = temp_dir("l1_file_lifetime");
        let file_path = dir.join("items.json");
        fs::write(&file_path, r#"[{"id":"k1","v":"v1"}]"#).unwrap();

        let store = DictionaryStore::open(&dir).unwrap();
        store.set_multi_raft_member(true);
        store
            .create_dictionary(
                DictionaryDef::new(
                    "f_ttl",
                    DictionaryLayout::Hashed,
                    vec!["id".into()],
                    vec![DictionaryAttrDef::new(
                        "v",
                        DictionaryAttrType::String,
                        DictValue::String(String::new()),
                    )],
                    DictionarySource::JsonFile(file_path.clone()),
                    1,
                ),
                false,
            )
            .unwrap();

        // 1. Level-1 replicated apply: simulate a failed refresh in the current second, then
        //    immediately restore the file with v2. Level-1 must still reload synchronously on the
        //    next expired lookup (no failed-refresh backoff, matching dev).
        fs::write(&file_path, "not valid json").unwrap();
        backdate_dict(&store, "f_ttl", 10);
        with_raft_apply_entry_for_test(0, 51, || {
            let _l1 = ApplyLevelScope::enter(1);
            assert_eq!(
                store.dict_get("f_ttl", "v", &DictKey::single("k1")).unwrap(),
                Some(DictValue::String("v1".into()))
            );
        });
        fs::write(&file_path, r#"[{"id":"k1","v":"v2"}]"#).unwrap();
        with_raft_apply_entry_for_test(0, 52, || {
            let _l1 = ApplyLevelScope::enter(1);
            assert_eq!(
                store.dict_get("f_ttl", "v", &DictKey::single("k1")).unwrap(),
                Some(DictValue::String("v2".into()))
            );
        });

        // 2. Level-less ReplicatedApplyGuard (migration statement): must also keep dev's
        //    synchronous refresh on expired lookup instead of skipping.
        fs::write(&file_path, r#"[{"id":"k1","v":"v3"}]"#).unwrap();
        backdate_dict(&store, "f_ttl", 10);
        {
            let _guard = crate::engine::ReplicatedApplyGuard::enter(0);
            assert_eq!(
                store.dict_get("f_ttl", "v", &DictKey::single("k1")).unwrap(),
                Some(DictValue::String("v3".into()))
            );
        }

        // 3. Level-2 replicated apply: refresh must be suppressed for determinism.
        fs::write(&file_path, r#"[{"id":"k1","v":"v4"}]"#).unwrap();
        backdate_dict(&store, "f_ttl", 10);
        with_raft_apply_entry_for_test(0, 53, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            assert_eq!(
                store.dict_get("f_ttl", "v", &DictKey::single("k1")).unwrap(),
                Some(DictValue::String("v3".into()))
            );
        });

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn level2_replicated_reload_dictionary_missing_source_table_returns_deterministic_invalid_argument() {
        let dir = temp_dir("l2_reload_missing_tbl");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query_as_role(
            "CREATE TABLE src_drop (id String, v String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO src_drop VALUES ('k1', 'v1')", None)
            .unwrap();
        db.query_as_role(
            "CREATE DICTIONARY d_drop (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'src_drop')) LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();
        db.query_as_role("DROP TABLE src_drop", None).unwrap();

        // Direct call keeps NotFound (404).
        let direct_err = db.query_as_role("RELOAD DICTIONARY d_drop", None).unwrap_err();
        assert!(
            matches!(direct_err, DbError::NotFound(_)),
            "expected direct RELOAD DICTIONARY missing table to return NotFound, got {direct_err:?}"
        );

        // Level-1 replicated apply keeps dev behavior (returns Ok without failing).
        with_raft_apply_entry_for_test(0, 61, || {
            let _l1 = ApplyLevelScope::enter(1);
            db.query_as_role("RELOAD DICTIONARY d_drop", None)
        })
        .unwrap();

        // Level-2 replicated apply returns deterministic InvalidArgument so followers record the
        // error identically instead of halting apply on NotFound.
        let l2_err = with_raft_apply_entry_for_test(0, 62, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role("RELOAD DICTIONARY d_drop", None)
        })
        .unwrap_err();
        assert!(
            matches!(l2_err, DbError::InvalidArgument(ref m) if m.contains("src_drop") && m.contains("not found")),
            "expected deterministic InvalidArgument in level-2 replicated apply, got {l2_err:?}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    /// A level-1 (or level-less `ReplicatedApplyGuard`) `CREATE DICTIONARY` on this build must
    /// persist the exact `v1.12.0` definition shape (no `datetime_precision`, `primary_key_types`,
    /// `refresh_*`, or `require_file_allowlist` keys) so that after a rolling upgrade adopts level
    /// 2, `dictGetDateTime` and `SYSTEM RELOAD DICTIONARIES` produce identical outcomes on
    /// replicas that applied the level-1 `CREATE DICTIONARY` on this build and replicas that
    /// applied it on `v1.12.0`.
    #[test]
    fn level1_create_dictionary_matches_v112_metadata_and_level2_outcomes() {
        let dir_a = temp_dir("l1_to_l2_rolling_replica_a");
        let dir_b = temp_dir("l1_to_l2_rolling_replica_b");
        let dir_ll = temp_dir("l1_to_l2_rolling_levelless");

        // 1. Replica A (this build) applies CREATE DICTIONARY at level 1, plus a level-less
        //    ReplicatedApplyGuard check.
        {
            let db_a = TrajectDb::open(DbConfig::new(&dir_a)).unwrap();
            db_a.query_as_role(
                "CREATE TABLE src_roll (id String, v String, tenant String) ENGINE = MergeTree() ORDER BY id",
                None,
            )
            .unwrap();
            db_a.query_as_role("INSERT INTO src_roll VALUES ('k1', 'v1', 'acme')", None)
                .unwrap();

            with_raft_apply_entry_for_test(0, 70, || {
                let _l1 = ApplyLevelScope::enter(1);
                db_a.query_as_role(
                    "CREATE DICTIONARY di (k String, dt6 DateTime64(6), dt3 DateTime64(3), dt0 DateTime) \
                     PRIMARY KEY k LAYOUT(HASHED()) LIFETIME(0)",
                    None,
                )?;
                db_a.query_as_role(
                    "CREATE DICTIONARY dtbl (id String, v String DEFAULT '') PRIMARY KEY id \
                     SOURCE(CLICKHOUSE(TABLE 'src_roll')) LAYOUT(HASHED()) LIFETIME(0)",
                    None,
                )
            })
            .unwrap();

            // Verify persisted JSON for both level-1 dictionaries omits all post-v1.12.0 def keys.
            for dname in ["di", "dtbl"] {
                let raw = fs::read_to_string(
                    dir_a.join("dictionaries").join(format!("{dname}.json")),
                )
                .unwrap();
                let parsed = crate::codec::json::parse(&raw).unwrap();
                let def = parsed.get("def").unwrap();
                for forbidden in [
                    "primary_key_types",
                    "refresh_role",
                    "refresh_tenant",
                    "refresh_rls_filters",
                    "refresh_is_admin",
                    "require_file_allowlist",
                ] {
                    assert!(
                        def.get(forbidden).is_none(),
                        "level-1 CREATE DICTIONARY '{dname}' must not persist '{forbidden}': {raw}"
                    );
                }
                for attr in def.get("attributes").unwrap().as_array().unwrap() {
                    assert!(
                        attr.get("datetime_precision").is_none(),
                        "level-1 CREATE DICTIONARY '{dname}' must not persist datetime_precision: {raw}"
                    );
                    if dname == "di" {
                        assert_eq!(
                            attr.get("type").and_then(|v| v.as_str()),
                            Some("DateTime64(6)"),
                            "level-1 DateTime/DateTime64 attr type must match v1.12.0 DateTime64(6)"
                        );
                    }
                }
            }
        }

        // Verify level-less ReplicatedApplyGuard also produces v1.12.0 metadata shape.
        {
            let db_ll = TrajectDb::open(DbConfig::new(&dir_ll)).unwrap();
            {
                let _guard = crate::engine::ReplicatedApplyGuard::enter(0);
                db_ll
                    .query_as_role(
                        "CREATE DICTIONARY di_ll (k String, dt6 DateTime64(6)) \
                         PRIMARY KEY k LAYOUT(HASHED()) LIFETIME(0)",
                        None,
                    )
                    .unwrap();
            }
            let raw = fs::read_to_string(dir_ll.join("dictionaries").join("di_ll.json"))
                .unwrap();
            let parsed = crate::codec::json::parse(&raw).unwrap();
            let def = parsed.get("def").unwrap();
            assert!(def.get("primary_key_types").is_none());
            assert!(def.get("refresh_is_admin").is_none());
            assert!(
                def.get("attributes").unwrap().as_array().unwrap()[0]
                    .get("datetime_precision")
                    .is_none()
            );
        }

        // 2. Replica B has the exact v1.12.0 persisted JSON bytes for the same two dictionaries.
        {
            let db_b = TrajectDb::open(DbConfig::new(&dir_b)).unwrap();
            db_b.query_as_role(
                "CREATE TABLE src_roll (id String, v String, tenant String) ENGINE = MergeTree() ORDER BY id",
                None,
            )
            .unwrap();
            db_b.query_as_role("INSERT INTO src_roll VALUES ('k1', 'v1', 'acme')", None)
                .unwrap();
        }
        fs::create_dir_all(dir_b.join("dictionaries")).unwrap();
        fs::write(
            dir_b.join("dictionaries").join("di.json"),
            r#"{"version":1,"def":{"name":"di","layout":"HASHED","primary_keys":["k"],"attributes":[{"name":"dt6","type":"DateTime64(6)","default":0},{"name":"dt3","type":"DateTime64(6)","default":0},{"name":"dt0","type":"DateTime64(6)","default":0}],"source":{"kind":"Inline"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[]}"#,
        )
        .unwrap();
        fs::write(
            dir_b.join("dictionaries").join("dtbl.json"),
            r#"{"version":1,"def":{"name":"dtbl","layout":"HASHED","primary_keys":["id"],"attributes":[{"name":"v","type":"String","default":""}],"source":{"kind":"Table","table":"src_roll"},"lifetime_secs":0,"created_ns":1,"last_reloaded_ns":1,"last_loaded_epoch_secs":1},"rows":[{"id":"k1","v":"v1"}]}"#,
        )
        .unwrap();

        // 3. Both Replica A and Replica B reopen and adopt level 2.
        let db_a = TrajectDb::open(DbConfig::new(&dir_a)).unwrap();
        let db_b = TrajectDb::open(DbConfig::new(&dir_b)).unwrap();

        // Configure an RLS policy on `src_roll` so a dictionary with explicit `refresh_is_admin`
        // would reload under level-2 `SYSTEM RELOAD DICTIONARIES` while a legacy v1.12.0
        // dictionary without refresh scope is skipped as ambiguous.
        for db in [&db_a, &db_b] {
            db.create_role(role("adm_roll", false, true, true))
                .unwrap();
            db.create_policy(policy("p_roll", "src_roll", "adm_roll", "tenant", "acme"))
                .unwrap();
            db.query_as_role("INSERT INTO src_roll VALUES ('k2', 'v2', 'other')", None)
                .unwrap();
            db.query_as_role(
                "CREATE TABLE out_dt (id Int64, r6 Int64, r3 Int64, r0 Int64) ENGINE = MergeTree() ORDER BY id",
                None,
            )
            .unwrap();
        }

        let run_l2 = |db: &TrajectDb| {
            with_raft_apply_entry_for_test(0, 71, || {
                let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                db.query_as_role(
                    "INSERT INTO di VALUES ('a', '2024-01-02 03:04:05.678', '2024-01-02 03:04:05.678', '2024-01-02 03:04:05.678')",
                    None,
                )?;
                db.query_as_role(
                    "INSERT INTO out_dt VALUES (1, \
                     dictGetDateTime('di', 'dt6', 'a'), \
                     dictGetDateTime('di', 'dt3', 'a'), \
                     dictGetDateTime('di', 'dt0', 'a'))",
                    None,
                )?;
                db.query_as_role("SYSTEM RELOAD DICTIONARIES", None)
            })
            .unwrap();
            let dt_rows = db
                .query_as_role("SELECT r6, r3, r0 FROM out_dt ORDER BY id", None)
                .unwrap()
                .rows;
            let tbl_k2 = db
                .query_as_role("SELECT dictGetString('dtbl', 'v', 'k2')", None)
                .unwrap()
                .rows;
            (dt_rows, tbl_k2)
        };

        let (dt_a, tbl_a) = run_l2(&db_a);
        let (dt_b, tbl_b) = run_l2(&db_b);
        assert_eq!(
            dt_a, dt_b,
            "level-2 dictGetDateTime must match identically between level-1 created and v1.12.0 replicas"
        );
        assert_eq!(
            dt_a,
            vec![vec![
                JsonValue::Int(1_704_164_645_678),
                JsonValue::Int(1_704_164_645_678),
                JsonValue::Int(1_704_164_645_678),
            ]],
            "both replicas must use LegacyFromValue (ms for .678)"
        );
        assert_eq!(
            tbl_a, tbl_b,
            "level-2 SYSTEM RELOAD DICTIONARIES must match identically between level-1 created and v1.12.0 replicas"
        );
        assert_eq!(
            tbl_a,
            vec![vec![JsonValue::String(String::new())]],
            "both replicas must skip ambiguous legacy table dictionary when RLS is present"
        );

        // Non-vacuous check: a level-2 CREATE DICTIONARY DOES persist datetime_precision,
        // primary_key_types, and refresh_is_admin and returns Explicit(6) microseconds.
        with_raft_apply_entry_for_test(0, 72, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db_a.query_as_role(
                "CREATE DICTIONARY di_l2 (k String, dt6 DateTime64(6)) \
                 PRIMARY KEY k LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )?;
            db_a.query_as_role(
                "INSERT INTO di_l2 VALUES ('a', '2024-01-02 03:04:05.678')",
                None,
            )
        })
        .unwrap();
        let raw_l2 =
            fs::read_to_string(dir_a.join("dictionaries").join("di_l2.json")).unwrap();
        let parsed_l2 = crate::codec::json::parse(&raw_l2).unwrap();
        let def_l2 = parsed_l2.get("def").unwrap();
        assert!(def_l2.get("primary_key_types").is_some());
        assert_eq!(
            def_l2.get("refresh_is_admin").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            def_l2.get("attributes").unwrap().as_array().unwrap()[0]
                .get("datetime_precision")
                .and_then(|v| v.as_u64()),
            Some(6)
        );
        let l2_val = db_a
            .query_as_role("SELECT dictGetDateTime('di_l2', 'dt6', 'a')", None)
            .unwrap()
            .rows;
        assert_eq!(l2_val, vec![vec![JsonValue::Int(1_704_164_645_678_000)]]);

        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
        let _ = fs::remove_dir_all(dir_ll);
    }

    /// Below `LEVEL_DICTIONARY_LOOKUP_ERRORS` (level 1 and level-less `ReplicatedApplyGuard`),
    /// table-source dictionary reloads must preserve `v1.12.0`'s exact-case table lookup so a
    /// case-mismatched `TABLE 'SRC_CASE'` fails with `NotFound`, while level 2+ resolves
    /// case-insensitively.
    #[test]
    fn level1_and_levelless_table_source_reload_preserves_exact_case_lookup() {
        let dir = temp_dir("l1_ll_case_reload");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query_as_role(
            "CREATE TABLE src_case (id String, v String) ENGINE = MergeTree() ORDER BY id",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO src_case VALUES ('k1', 'v1')", None)
            .unwrap();

        // 1. Level-1 replicated apply: CREATE and RELOAD with mismatched case must return NotFound.
        let l1_create_err = with_raft_apply_entry_for_test(0, 81, || {
            let _l1 = ApplyLevelScope::enter(1);
            db.query_as_role(
                "CREATE DICTIONARY d_l1_case (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(CLICKHOUSE(TABLE 'SRC_CASE')) LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )
        })
        .unwrap_err();
        assert!(
            matches!(l1_create_err, DbError::NotFound(_)),
            "expected level-1 case-mismatched CREATE DICTIONARY reload to return NotFound, got {l1_create_err:?}"
        );
        let l1_reload_err = with_raft_apply_entry_for_test(0, 82, || {
            let _l1 = ApplyLevelScope::enter(1);
            db.query_as_role("RELOAD DICTIONARY d_l1_case", None)
        })
        .unwrap_err();
        assert!(
            matches!(l1_reload_err, DbError::NotFound(_)),
            "expected level-1 case-mismatched RELOAD DICTIONARY to return NotFound, got {l1_reload_err:?}"
        );

        // 2. Level-less ReplicatedApplyGuard: CREATE and RELOAD with mismatched case also return NotFound.
        {
            let _guard = crate::engine::ReplicatedApplyGuard::enter(0);
            let ll_create_err = db
                .query_as_role(
                    "CREATE DICTIONARY d_ll_case (id String, v String DEFAULT '') PRIMARY KEY id \
                     SOURCE(CLICKHOUSE(TABLE 'SRC_CASE')) LAYOUT(HASHED()) LIFETIME(0)",
                    None,
                )
                .unwrap_err();
            assert!(
                matches!(ll_create_err, DbError::NotFound(_)),
                "expected level-less case-mismatched CREATE DICTIONARY reload to return NotFound, got {ll_create_err:?}"
            );
            let ll_reload_err = db
                .query_as_role("RELOAD DICTIONARY d_ll_case", None)
                .unwrap_err();
            assert!(
                matches!(ll_reload_err, DbError::NotFound(_)),
                "expected level-less case-mismatched RELOAD DICTIONARY to return NotFound, got {ll_reload_err:?}"
            );
        }

        // 3. Level-2 replicated apply resolves case-insensitively for both CREATE and RELOAD.
        with_raft_apply_entry_for_test(0, 83, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
            db.query_as_role(
                "CREATE DICTIONARY d_l2_case (id String, v String DEFAULT '') PRIMARY KEY id \
                 SOURCE(CLICKHOUSE(TABLE 'SRC_CASE')) LAYOUT(HASHED()) LIFETIME(0)",
                None,
            )?;
            db.query_as_role("RELOAD DICTIONARY d_l1_case", None)
        })
        .unwrap();
        assert_eq!(
            db.query_as_role("SELECT dictGetString('d_l2_case', 'v', 'k1')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("v1".into())]]
        );
        assert_eq!(
            db.query_as_role("SELECT dictGetString('d_l1_case', 'v', 'k1')", None)
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("v1".into())]]
        );

        let _ = fs::remove_dir_all(dir);
    }

    /// Under a level-less `ReplicatedApplyGuard` (no `ApplyLevelScope`), `dictGet*`, `dictHas`,
    /// `dictGetOrDefault`, and `dictGetOrNull` on a missing dictionary or attribute must keep
    /// baseline `dev` default/NULL return semantics instead of raising lookup errors.
    #[test]
    fn levelless_replicated_apply_dict_lookups_keep_dev_defaults_and_null() {
        let dir = temp_dir("ll_dict_lookup_defaults");
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query_as_role(
            "CREATE DICTIONARY d_ll_ok (id String, v String DEFAULT '') PRIMARY KEY id \
             LAYOUT(HASHED()) LIFETIME(0)",
            None,
        )
        .unwrap();
        db.query_as_role("INSERT INTO d_ll_ok VALUES ('k1', 'v1')", None)
            .unwrap();

        {
            let _guard = crate::engine::ReplicatedApplyGuard::enter(0);
            let missing_dict = db
                .query_as_role(
                    "SELECT dictGet('missing_dict', 'v', 'k1'), \
                            dictGetString('missing_dict', 'v', 'k1'), \
                            dictHas('missing_dict', 'k1'), \
                            dictGetOrDefault('missing_dict', 'v', 'k1', 'fb'), \
                            dictGetOrNull('missing_dict', 'v', 'k1')",
                    None,
                )
                .unwrap();
            assert_eq!(
                missing_dict.rows,
                vec![vec![
                    JsonValue::Null,
                    JsonValue::String(String::new()),
                    JsonValue::Int(0),
                    JsonValue::String("fb".into()),
                    JsonValue::Null,
                ]]
            );

            let missing_attr = db
                .query_as_role(
                    "SELECT dictGet('d_ll_ok', 'no_attr', 'k1'), \
                            dictGetString('d_ll_ok', 'no_attr', 'k1'), \
                            dictGetOrDefault('d_ll_ok', 'no_attr', 'k1', 'fb2'), \
                            dictGetOrNull('d_ll_ok', 'no_attr', 'k1')",
                    None,
                )
                .unwrap();
            assert_eq!(
                missing_attr.rows,
                vec![vec![
                    JsonValue::Null,
                    JsonValue::String(String::new()),
                    JsonValue::String("fb2".into()),
                    JsonValue::Null,
                ]]
            );
        }

        // Non-vacuous counter-check: direct calls return NotFound and level-2 apply returns InvalidArgument.
        for sql in [
            "SELECT dictGetString('missing_dict', 'v', 'k1')",
            "SELECT dictHas('missing_dict', 'k1')",
            "SELECT dictGetOrDefault('missing_dict', 'v', 'k1', 'fb')",
            "SELECT dictGetOrNull('missing_dict', 'v', 'k1')",
            "SELECT dictGetString('d_ll_ok', 'no_attr', 'k1')",
            "SELECT dictGetOrDefault('d_ll_ok', 'no_attr', 'k1', 'fb2')",
            "SELECT dictGetOrNull('d_ll_ok', 'no_attr', 'k1')",
        ] {
            assert!(
                matches!(db.query_as_role(sql, None), Err(DbError::NotFound(_))),
                "direct query must return NotFound for: {sql}"
            );
            let l2_res = with_raft_apply_entry_for_test(0, 84, || {
                let _l2 = ApplyLevelScope::enter(LEVEL_DICTIONARY_LOOKUP_ERRORS);
                db.query_as_role(sql, None)
            });
            assert!(
                matches!(l2_res, Err(DbError::InvalidArgument(_))),
                "level-2 replicated apply must return InvalidArgument for: {sql}, got {l2_res:?}"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod access_control_tests {
    use super::*;
    use crate::security::RoleDef;

    fn temp_store(tag: &str) -> (PathBuf, DictionaryStore) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_acl_{tag}_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let store = DictionaryStore::open(&dir).unwrap();
        (dir, store)
    }

    fn src_meta(table: &str, cols: &[&str]) -> HashMap<String, SourceTableMeta> {
        HashMap::from([(
            table.to_ascii_lowercase(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: cols.iter().map(|c| c.to_ascii_lowercase()).collect(),
                allow_extra_columns: true,
                table_uuid: format!("uuid_{}", table.to_ascii_lowercase()),
                created_ns: 1,
            },
        )])
    }

    fn make_scope(
        role_name: &str,
        is_superuser: bool,
        allowed_tables: &[&str],
        rls_policies: Vec<RlsPolicy>,
        source_meta: HashMap<String, SourceTableMeta>,
    ) -> DictReadScope {
        make_scope_full(role_name, is_superuser, is_superuser, None, allowed_tables, rls_policies, source_meta)
    }

    fn make_scope_full(
        role_name: &str,
        is_superuser: bool,
        is_admin: bool,
        tenant_scope: Option<&str>,
        allowed_tables: &[&str],
        rls_policies: Vec<RlsPolicy>,
        source_meta: HashMap<String, SourceTableMeta>,
    ) -> DictReadScope {
        let grants = Arc::new(GrantedRole::from(RoleDef {
            role_name: role_name.to_string(),
            is_superuser,
            can_write: false,
            can_admin: is_admin && !is_superuser,
            allowed_tables: allowed_tables.iter().map(|s| s.to_string()).collect::<HashSet<_>>(),
            api_key: None,
            created_ns: 0,
        }));
        DictReadScope::with_static_meta(
            role_name.to_string(),
            is_superuser,
            is_admin,
            tenant_scope.map(str::to_string),
            grants,
            rls_policies,
            source_meta,
        )
    }

    #[test]
    fn table_dictionary_enforces_source_select_grant_and_hides_missing_names() {
        let (dir, store) = temp_store("select_grant");
        let def = DictionaryDef::new(
            "payroll_dict",
            DictionaryLayout::Hashed,
            vec!["emp_id".into()],
            vec![DictionaryAttrDef::new(
                "salary",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("payroll".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        store
            .upsert_rows(
                "payroll_dict",
                vec![BTreeMap::from([
                    ("emp_id".to_string(), DictValue::UInt64(2)),
                    ("salary".to_string(), DictValue::String("250000".into())),
                ])],
            )
            .unwrap();

        let analyst = make_scope("analyst", false, &["public_info"], Vec::new(), HashMap::new());
        let err_existing = store
            .dict_get_authorized("payroll_dict", "salary", &DictKey::from_u64(2), &analyst)
            .unwrap_err();
        let err_missing = store
            .dict_get_authorized("ghost_dict", "salary", &DictKey::from_u64(2), &analyst)
            .unwrap_err();
        assert!(matches!(err_existing, DbError::PermissionDenied(_)));
        assert!(matches!(err_missing, DbError::PermissionDenied(_)));
        assert!(matches!(
            store.dict_has_authorized("payroll_dict", &DictKey::from_u64(2), &analyst),
            Err(DbError::PermissionDenied(_))
        ));

        let payroll_reader = make_scope(
            "hr",
            false,
            &["payroll"],
            Vec::new(),
            src_meta("payroll", &["emp_id", "salary"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("payroll_dict", "salary", &DictKey::from_u64(2), &payroll_reader)
                .unwrap(),
            Some(DictValue::String("250000".into()))
        );
        assert!(store
            .dict_has_authorized("payroll_dict", &DictKey::from_u64(2), &payroll_reader)
            .unwrap());

        // Missing source-table metadata (dropped/renamed source) fails closed for non-superusers.
        let orphaned_reader = make_scope("hr", false, &["payroll"], Vec::new(), HashMap::new());
        assert!(matches!(
            store.dict_get_authorized("payroll_dict", "salary", &DictKey::from_u64(2), &orphaned_reader),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_has_authorized("payroll_dict", &DictKey::from_u64(2), &orphaned_reader),
            Err(DbError::PermissionDenied(_))
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn table_dictionary_enforces_rls_filtering_and_fails_closed_when_column_absent() {
        let (dir, store) = temp_store("rls");
        let with_col = DictionaryDef::new(
            "orders_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "customer",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "note",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Table("orders".into()),
            0,
        );
        let without_col = DictionaryDef::new(
            "orders_notes_only",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "note",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("orders".into()),
            0,
        );
        store.create_dictionary(with_col, false).unwrap();
        store.create_dictionary(without_col, false).unwrap();
        store
            .upsert_rows(
                "orders_dict",
                vec![
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("customer".to_string(), DictValue::String("A".into())),
                        ("note".to_string(), DictValue::String("alpha".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(2)),
                        ("customer".to_string(), DictValue::String("B".into())),
                        ("note".to_string(), DictValue::String("beta_secret".into())),
                    ]),
                ],
            )
            .unwrap();
        store
            .upsert_rows(
                "orders_notes_only",
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(2)),
                    ("note".to_string(), DictValue::String("beta_secret".into())),
                ])],
            )
            .unwrap();

        let policy = RlsPolicy {
            policy_name: "orders_a".into(),
            table_name: "orders".into(),
            role_name: "tenant_a".into(),
            filter_column: "customer".into(),
            filter_value: "A".into(),
            created_ns: 0,
        };
        let tenant_a = make_scope(
            "tenant_a",
            false,
            &["orders"],
            vec![policy],
            src_meta("orders", &["id", "customer", "note"]),
        );
        let admin = make_scope("admin", true, &[], Vec::new(), HashMap::new());

        assert_eq!(
            store
                .dict_get_authorized("orders_dict", "note", &DictKey::from_u64(1), &tenant_a)
                .unwrap(),
            Some(DictValue::String("alpha".into()))
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_dict", "note", &DictKey::from_u64(2), &tenant_a)
                .unwrap(),
            None
        );
        assert!(!store
            .dict_has_authorized("orders_dict", &DictKey::from_u64(2), &tenant_a)
            .unwrap());

        assert!(matches!(
            store.dict_get_authorized("orders_notes_only", "note", &DictKey::from_u64(2), &tenant_a),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_has_authorized("orders_notes_only", &DictKey::from_u64(2), &tenant_a),
            Err(DbError::PermissionDenied(_))
        ));

        assert_eq!(
            store
                .dict_get_authorized("orders_notes_only", "note", &DictKey::from_u64(2), &admin)
                .unwrap(),
            Some(DictValue::String("beta_secret".into()))
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn owner_and_inline_dictionary_access_checks_block_other_roles() {
        let (dir, store) = temp_store("owner_inline");
        let owned = DictionaryDef::new(
            "role_a_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "val",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("shared_src".into()),
            0,
        )
        .with_owner_role(Some("role_a".into()));
        let inline_admin = DictionaryDef::new(
            "secret_inline",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "val",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Inline,
            0,
        );
        store.create_dictionary(owned, false).unwrap();
        store.create_dictionary(inline_admin, false).unwrap();
        for name in ["role_a_dict", "secret_inline"] {
            store
                .upsert_rows(
                    name,
                    vec![BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("val".to_string(), DictValue::String("top_secret".into())),
                    ])],
                )
                .unwrap();
        }

        let role_a = make_scope(
            "role_a",
            false,
            &["shared_src"],
            Vec::new(),
            src_meta("shared_src", &["id", "val"]),
        );
        let role_b = make_scope(
            "role_b",
            false,
            &["shared_src"],
            Vec::new(),
            src_meta("shared_src", &["id", "val"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("role_a_dict", "val", &DictKey::from_u64(1), &role_a)
                .unwrap(),
            Some(DictValue::String("top_secret".into()))
        );
        assert!(matches!(
            store.dict_get_authorized("role_a_dict", "val", &DictKey::from_u64(1), &role_b),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_get_authorized("secret_inline", "val", &DictKey::from_u64(1), &role_b),
            Err(DbError::PermissionDenied(_))
        ));

        let inline_reader =
            make_scope("reader", false, &["secret_inline"], Vec::new(), HashMap::new());
        assert_eq!(
            store
                .dict_get_authorized("secret_inline", "val", &DictKey::from_u64(1), &inline_reader)
                .unwrap(),
            Some(DictValue::String("top_secret".into()))
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rls_uses_raw_source_values_over_defaults_and_blocks_wildcard_enumeration() {
        let (dir, store) = temp_store("raw_rls_and_enum");
        let def = DictionaryDef::new(
            "orders_default_a",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "customer",
                    DictionaryAttrType::String,
                    DictValue::String("A".into()),
                ),
                DictionaryAttrDef::new(
                    "note",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Table("orders".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        // Uppercase `Customer` key in source + NULL customer row must NOT inherit DEFAULT 'A'.
        store
            .upsert_rows(
                "orders_default_a",
                vec![
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("Customer".to_string(), DictValue::String("A".into())),
                        ("note".to_string(), DictValue::String("ok_a".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(2)),
                        ("Customer".to_string(), DictValue::String("B".into())),
                        ("note".to_string(), DictValue::String("secret_b".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(3)),
                        ("Customer".to_string(), DictValue::Null),
                        ("note".to_string(), DictValue::String("secret_null".into())),
                    ]),
                ],
            )
            .unwrap();

        let pol = RlsPolicy {
            policy_name: "orders_a".into(),
            table_name: "orders".into(),
            role_name: "tenant_a".into(),
            filter_column: "customer".into(),
            filter_value: "A".into(),
            created_ns: 0,
        };
        let tenant_a = make_scope(
            "tenant_a",
            false,
            &["orders"],
            vec![pol],
            src_meta("orders", &["id", "customer", "note"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(1), &tenant_a)
                .unwrap(),
            Some(DictValue::String("ok_a".into()))
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(2), &tenant_a)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(3), &tenant_a)
                .unwrap(),
            None
        );

        // Non-superuser with wildcard SELECT ON * gets identical PermissionDenied for missing dict.
        let wildcard = make_scope("wild", false, &["*"], Vec::new(), HashMap::new());
        assert!(matches!(
            store.authorize_dictionary_read("missing_dict", &wildcard),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_get_authorized("missing_dict", "note", &DictKey::from_u64(1), &wildcard),
            Err(DbError::PermissionDenied(_))
        ));

        // `can_admin` non-superuser with an `ON spans` policy is NOT tenant-filtered.
        let spans_pol = RlsPolicy {
            policy_name: "spans_a".into(),
            table_name: "spans".into(),
            role_name: "ops_admin".into(),
            filter_column: "customer".into(),
            filter_value: "A".into(),
            created_ns: 0,
        };
        let ops_admin = make_scope_full(
            "ops_admin",
            false,
            true,
            Some("proj_a"),
            &["*"],
            vec![spans_pol],
            src_meta("orders", &["id", "customer", "note"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(2), &ops_admin)
                .unwrap(),
            Some(DictValue::String("secret_b".into()))
        );

        // Restart / reopen preserves raw RLS override semantics identically (NULL still denied).
        let reopened = DictionaryStore::open(&dir).unwrap();
        assert_eq!(
            reopened
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(1), &tenant_a)
                .unwrap(),
            Some(DictValue::String("ok_a".into()))
        );
        assert_eq!(
            reopened
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(3), &tenant_a)
                .unwrap(),
            None
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn dual_tenant_columns_enforce_only_policy_column_and_match_after_reopen() {
        let (dir, store) = temp_store("dual_tenant_cols");
        let def = DictionaryDef::new(
            "dual_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "project_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "val",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Table("dual_tbl".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        // Source rows carry both `project_id` and an undeclared `org_id` with a different value.
        store
            .upsert_rows(
                "dual_dict",
                vec![
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("project_id".to_string(), DictValue::String("proj_a".into())),
                        ("org_id".to_string(), DictValue::String("org_shared".into())),
                        ("val".to_string(), DictValue::String("visible_a".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(2)),
                        ("project_id".to_string(), DictValue::String("proj_b".into())),
                        ("org_id".to_string(), DictValue::String("org_shared".into())),
                        ("val".to_string(), DictValue::String("hidden_b".into())),
                    ]),
                ],
            )
            .unwrap();

        let pol = RlsPolicy {
            policy_name: "spans_proj_a".into(),
            table_name: "spans".into(),
            role_name: "tenant_a".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: 0,
        };
        let meta = HashMap::from([(
            "dual_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from([
                    "id".into(),
                    "project_id".into(),
                    "org_id".into(),
                    "val".into(),
                ]),
                allow_extra_columns: true,
                table_uuid: "uuid_dual_tbl".into(),
                created_ns: 1,
            },
        )]);
        let tenant_a = make_scope_full(
            "tenant_a",
            false,
            false,
            Some("proj_a"),
            &["dual_tbl"],
            vec![pol],
            meta,
        );

        // Before reopen, after reopen, and after snapshot parts import: row 1 matches
        // `project_id = 'proj_a'` even though undeclared `org_id` differs.
        let reopened = DictionaryStore::open(&dir).unwrap();
        let (snap_dir, snap_store) = temp_store("dual_tenant_snap");
        let mut defs_doc = String::new();
        let mut parts = Vec::new();
        store
            .export_state_parts(64, |p| {
                match p {
                    DictStateExportPart::Defs(d) => defs_doc = d,
                    DictStateExportPart::Part(s) => parts.push(s),
                }
                Ok(())
            })
            .unwrap();
        let mut imp = DictStateImport::begin(defs_doc.as_bytes()).unwrap();
        for p in &parts {
            imp.add_part(p.as_bytes()).unwrap();
        }
        snap_store.finish_state_import(imp).unwrap();

        for s in [&store, &reopened, &snap_store] {
            assert_eq!(
                s.dict_get_authorized("dual_dict", "val", &DictKey::from_u64(1), &tenant_a)
                    .unwrap(),
                Some(DictValue::String("visible_a".into()))
            );
            assert_eq!(
                s.dict_get_authorized("dual_dict", "val", &DictKey::from_u64(2), &tenant_a)
                    .unwrap(),
                None
            );
            assert!(s
                .dict_has_authorized("dual_dict", &DictKey::from_u64(1), &tenant_a)
                .unwrap());
            assert!(!s
                .dict_has_authorized("dual_dict", &DictKey::from_u64(2), &tenant_a)
                .unwrap());
        }

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(snap_dir);
    }

    #[test]
    fn recreated_source_table_with_new_identity_fails_closed_until_reloaded() {
        let (dir, store) = temp_store("recreated_source_id");
        let def = DictionaryDef::new(
            "bound_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "secret",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("src_tbl".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        store
            .upsert_rows(
                "bound_dict",
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(1)),
                    ("secret".to_string(), DictValue::String("old_tenant_secret".into())),
                ])],
            )
            .unwrap();
        // Bind dictionary to original table UUID `uuid_old`.
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("bound_dict").unwrap();
            loaded.source_table_identity = Some("uuid_old".into());
            store.persist_dict_file(loaded).unwrap();
        }

        let old_meta = HashMap::from([(
            "src_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from(["id".into(), "secret".into()]),
                allow_extra_columns: true,
                table_uuid: "uuid_old".into(),
                created_ns: 1,
            },
        )]);
        let new_meta = HashMap::from([(
            "src_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from(["id".into(), "secret".into()]),
                allow_extra_columns: true,
                table_uuid: "uuid_new_recreated".into(),
                created_ns: 2,
            },
        )]);

        let reader_old = make_scope("reader", false, &["src_tbl"], Vec::new(), old_meta);
        let reader_new = make_scope("reader", false, &["src_tbl"], Vec::new(), new_meta);
        assert_eq!(
            store
                .dict_get_authorized("bound_dict", "secret", &DictKey::from_u64(1), &reader_old)
                .unwrap(),
            Some(DictValue::String("old_tenant_secret".into()))
        );
        // Recreated table with different identity MUST fail closed before AND after reopen.
        let reopened = DictionaryStore::open(&dir).unwrap();
        for s in [&store, &reopened] {
            assert!(matches!(
                s.dict_get_authorized("bound_dict", "secret", &DictKey::from_u64(1), &reader_new),
                Err(DbError::PermissionDenied(_))
            ));
            assert!(matches!(
                s.dict_has_authorized("bound_dict", &DictKey::from_u64(1), &reader_new),
                Err(DbError::PermissionDenied(_))
            ));
        }
        // `invalidate_table_source` also invalidates even against `old_meta`.
        store.invalidate_table_source("src_tbl");
        assert!(matches!(
            store.dict_get_authorized("bound_dict", "secret", &DictKey::from_u64(1), &reader_old),
            Err(DbError::PermissionDenied(_))
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_row_visible_to_tenant_ignores_workspace_id() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_ws_legacy_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = DictionaryStore::open(&dir).unwrap();
        let def = DictionaryDef::new(
            "ws_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "workspace_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "v",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Inline,
            0,
        );
        store.create_dictionary(def, true).unwrap();
        store
            .upsert_rows(
                "ws_dict",
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(1)),
                    ("workspace_id".to_string(), DictValue::String("wsB".into())),
                    ("v".to_string(), DictValue::String("x".into())),
                ])],
            )
            .unwrap();
        assert_eq!(
            store
                .dict_get_scoped("ws_dict", "v", &DictKey::Single("1".into()), Some("wsA"), false)
                .unwrap(),
            Some(DictValue::String("x".into()))
        );
        assert!(
            store
                .dict_has_scoped("ws_dict", &DictKey::Single("1".into()), Some("wsA"), false)
                .unwrap()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn import_id_remap_preserves_live_binding_and_keeps_invalidated_binding_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_id_remap_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let src = DictionaryStore::open(dir.join("src")).unwrap();
        let dst = DictionaryStore::open(dir.join("dst")).unwrap();
        for name in ["live_dict", "stale_dict"] {
            let def = DictionaryDef::new(
                name,
                DictionaryLayout::Hashed,
                vec!["id".into()],
                vec![DictionaryAttrDef::new(
                    "secret",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                )],
                DictionarySource::Table("src_tbl".into()),
                0,
            );
            src.create_dictionary(def, true).unwrap();
            src.upsert_rows(
                name,
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(1)),
                    ("secret".to_string(), DictValue::String("val".into())),
                ])],
            )
            .unwrap();
        }
        {
            let mut guard = src.dicts.write().unwrap();
            guard.get_mut("live_dict").unwrap().source_table_identity = Some("old_live_uuid".into());
            guard.get_mut("stale_dict").unwrap().source_table_identity = Some("old_dropped_uuid".into());
        }
        let exported = src.export_state_bytes().unwrap();
        let remap = HashMap::from([("old_live_uuid".to_string(), "new_snap_uuid".to_string())]);
        dst.import_state_bytes_with_id_remap(&exported, &remap).unwrap();

        let dst_meta = HashMap::from([(
            "src_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from(["id".into(), "secret".into()]),
                allow_extra_columns: true,
                table_uuid: "new_snap_uuid".into(),
                created_ns: 1,
            },
        )]);
        let scope = make_scope("reader", false, &["src_tbl"], Vec::new(), dst_meta);
        assert_eq!(
            dst.dict_get_authorized("live_dict", "secret", &DictKey::from_u64(1), &scope)
                .unwrap(),
            Some(DictValue::String("val".into()))
        );
        assert!(matches!(
            dst.dict_get_authorized("stale_dict", "secret", &DictKey::from_u64(1), &scope),
            Err(DbError::PermissionDenied(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn passive_lifetime_refresh_does_not_overwrite_concurrent_level_2_reload() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_passive_vs_l2_race_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file_dir = dir.join("files");
        fs::create_dir_all(&file_dir).unwrap();
        let data_file = file_dir.join("race.ndjson");
        fs::write(
            &data_file,
            r#"{"id":1,"tenant_id":"A","Secret":"mixed_v2","tag":"t2"}"#,
        )
        .unwrap();

        let store = Arc::new(DictionaryStore::open(&dir).unwrap());
        store.set_allowed_file_dirs(vec![file_dir.clone()]).unwrap();

        let def = DictionaryDef::new(
            "race_file_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "tenant_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "secret",
                    DictionaryAttrType::String,
                    DictValue::String("fallback".into()),
                ),
                DictionaryAttrDef::new(
                    "tag",
                    DictionaryAttrType::String,
                    DictValue::String("init".into()),
                ),
            ],
            DictionarySource::JsonFile(data_file.clone()),
            3600,
        );
        // Install at apply level 1 so the dictionary starts legacy (`has_raw_rls_values = false`)
        // and force its LIFETIME to be expired.
        {
            let _l1 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::APPLY_LEVEL_UNSTAMPED,
            );
            store.create_dictionary(def.clone(), true).unwrap();
        }
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("race_file_dict").unwrap();
            assert!(!loaded.has_raw_rls_values);
            loaded.def.last_loaded_epoch_secs = 1;
            loaded.def.last_reloaded_ns = 1_000_000_000;
            store.persist_dict_file(loaded).unwrap();
        }
        assert!(store.is_expired("race_file_dict").unwrap());

        // Inject an explicit level-2 RELOAD right after the passive LIFETIME refresh finishes
        // reading the file outside the lock and right before it acquires the write lock.
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_ran_c = Arc::clone(&hook_ran);
        let store_c = Arc::clone(&store);
        *store.reload_before_write_lock_hook.lock().unwrap() = Some(Box::new(move || {
            hook_ran_c.store(true, Ordering::SeqCst);
            let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
            store_c.reload_dictionary("race_file_dict").unwrap();
        }));

        // Trigger passive LIFETIME refresh via a local read outside apply scope.
        let super_scope = make_scope("admin", true, &["*"], Vec::new(), HashMap::new());
        let val = store
            .dict_get_authorized(
                "race_file_dict",
                "secret",
                &DictKey::from_u64(1),
                &super_scope,
            )
            .unwrap();
        assert!(
            hook_ran.load(Ordering::SeqCst),
            "concurrent level-2 reload hook must have executed during passive refresh"
        );
        assert_eq!(
            val,
            Some(DictValue::String("mixed_v2".into())),
            "passive refresh must not overwrite concurrent level-2 case-insensitive rows"
        );

        // Verify in-memory flag and on-disk persisted JSON kept level-2 `raw_rls_v = 3`.
        {
            let guard = store.dicts.read().unwrap();
            let loaded = guard.get("race_file_dict").unwrap();
            assert!(
                loaded.has_raw_rls_values,
                "concurrent level-2 RELOAD must preserve has_raw_rls_values=true"
            );
        }
        let persisted = fs::read_to_string(dir.join("dictionaries/race_file_dict.json")).unwrap();
        assert!(
            persisted.contains("\"raw_rls_v\":3"),
            "persisted file must retain raw_rls_v=3, got: {persisted}"
        );

        // Non-superuser row-policy reader at level 2 must succeed (not PermissionDenied).
        let tenant_a_scope = make_scope(
            "reader_a",
            false,
            &["race_file_dict"],
            vec![RlsPolicy {
                policy_name: "p_a".into(),
                table_name: "race_file_dict".into(),
                role_name: "reader_a".into(),
                filter_column: "tenant_id".into(),
                filter_value: "A".into(),
                created_ns: 0,
            }],
            HashMap::new(),
        );
        let rls_val = {
            let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
            store
                .dict_get_authorized(
                    "race_file_dict",
                    "secret",
                    &DictKey::from_u64(1),
                    &tenant_a_scope,
                )
                .unwrap()
        };
        assert_eq!(rls_val, Some(DictValue::String("mixed_v2".into())));

        // Verify a concurrent CREATE OR REPLACE during passive refresh is also never overwritten.
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("race_file_dict").unwrap();
            loaded.def.last_loaded_epoch_secs = 1;
            loaded.def.last_reloaded_ns = 1_000_000_000;
        }
        let data_file_v3 = file_dir.join("race_v3.ndjson");
        fs::write(
            &data_file_v3,
            r#"{"id":1,"tenant_id":"A","Secret":"replaced_v3","tag":"t3"}"#,
        )
        .unwrap();
        let mut def_v3 = def;
        def_v3.source = DictionarySource::JsonFile(data_file_v3);
        let hook2_ran = Arc::new(AtomicBool::new(false));
        let hook2_ran_c = Arc::clone(&hook2_ran);
        let store_c2 = Arc::clone(&store);
        *store.reload_before_write_lock_hook.lock().unwrap() = Some(Box::new(move || {
            hook2_ran_c.store(true, Ordering::SeqCst);
            store_c2.create_dictionary(def_v3, true).unwrap();
        }));
        let val_v3 = store
            .dict_get_authorized(
                "race_file_dict",
                "secret",
                &DictKey::from_u64(1),
                &super_scope,
            )
            .unwrap();
        assert!(hook2_ran.load(Ordering::SeqCst));
        assert_eq!(
            val_v3,
            Some(DictValue::String("replaced_v3".into())),
            "stale passive refresh must not overwrite concurrent CREATE OR REPLACE"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn standalone_legacy_file_dict_passive_refresh_preserves_legacy_rls_until_explicit_reload() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_standalone_passive_rls_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file_dir = dir.join("files");
        fs::create_dir_all(&file_dir).unwrap();
        let legacy_file = file_dir.join("legacy_passive.ndjson");
        fs::write(
            &legacy_file,
            "{\"id\":1,\"tenant_id\":\"A\",\"secret\":\"a_v1\"}\n\
             {\"id\":2,\"tenant_id\":\"B\",\"secret\":\"b_v1\"}\n",
        )
        .unwrap();

        let store = DictionaryStore::open(&dir).unwrap();
        store.set_allowed_file_dirs(vec![file_dir.clone()]).unwrap();

        let def = DictionaryDef::new(
            "legacy_passive_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "tenant_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "secret",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::JsonFile(legacy_file.clone()),
            3600,
        );
        // Install at apply level 1 so the dictionary starts legacy (`has_raw_rls_values = false`)
        // and force its LIFETIME to be expired.
        {
            let _l1 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::APPLY_LEVEL_UNSTAMPED,
            );
            store.create_dictionary(def, true).unwrap();
        }
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("legacy_passive_dict").unwrap();
            assert!(!loaded.has_raw_rls_values);
            loaded.def.last_loaded_epoch_secs = 1;
            loaded.def.last_reloaded_ns = 1_000_000_000;
            store.persist_dict_file(loaded).unwrap();
        }
        assert!(store.is_expired("legacy_passive_dict").unwrap());

        fs::write(
            &legacy_file,
            "{\"id\":1,\"tenant_id\":\"A\",\"secret\":\"a_v2\"}\n\
             {\"id\":2,\"tenant_id\":\"B\",\"secret\":\"b_v2\"}\n",
        )
        .unwrap();

        // On a standalone (non-Multi-Raft) store, passive LIFETIME auto-refresh still serves fresh
        // file data to superuser while preserving `has_raw_rls_values = false` on legacy dicts.
        let super_scope = make_scope("admin", true, &["*"], Vec::new(), HashMap::new());
        let su_val = store
            .dict_get_authorized(
                "legacy_passive_dict",
                "secret",
                &DictKey::from_u64(1),
                &super_scope,
            )
            .unwrap();
        assert_eq!(
            su_val,
            Some(DictValue::String("a_v2".into())),
            "standalone passive LIFETIME auto-refresh must serve fresh file data to superuser"
        );
        assert!(
            !store.is_expired("legacy_passive_dict").unwrap(),
            "standalone store must refresh expired file dict locally"
        );

        let rls_scope = make_scope(
            "reader_a",
            false,
            &["legacy_passive_dict"],
            vec![RlsPolicy {
                policy_name: "p_a".into(),
                table_name: "legacy_passive_dict".into(),
                role_name: "reader_a".into(),
                filter_column: "tenant_id".into(),
                filter_value: "A".into(),
                created_ns: 0,
            }],
            HashMap::new(),
        );
        assert!(
            matches!(
                store.dict_get_authorized(
                    "legacy_passive_dict",
                    "secret",
                    &DictKey::from_u64(1),
                    &rls_scope,
                ),
                Err(DbError::PermissionDenied(_))
            ),
            "standalone passive refresh must preserve has_raw_rls_values=false until explicit RELOAD"
        );

        // Positive control: explicit level-2 RELOAD upgrades `has_raw_rls_values = true`, after
        // which `reader_a` sees only its own tenant's refreshed row (`a_v2`) and not tenant B.
        {
            let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
            store.reload_dictionary("legacy_passive_dict").unwrap();
        }
        {
            let guard = store.dicts.read().unwrap();
            assert!(
                guard.get("legacy_passive_dict").unwrap().has_raw_rls_values,
                "explicit level-2 RELOAD must upgrade has_raw_rls_values to true"
            );
        }
        assert_eq!(
            store
                .dict_get_authorized(
                    "legacy_passive_dict",
                    "secret",
                    &DictKey::from_u64(1),
                    &rls_scope,
                )
                .unwrap(),
            Some(DictValue::String("a_v2".into())),
            "explicit level-2 RELOAD must enable RLS-scoped reads of tenant A's refreshed row"
        );
        assert_eq!(
            store
                .dict_get_authorized(
                    "legacy_passive_dict",
                    "secret",
                    &DictKey::from_u64(2),
                    &rls_scope,
                )
                .unwrap(),
            None,
            "RLS-scoped reader must still not see tenant B's row after explicit RELOAD"
        );

        let _ = fs::remove_dir_all(dir);
    }
}
