//! True O(1) Incremental Rollup Materialized Views (`AggregatingMergeTree` / `SummingMergeTree`).
//!
//! Maintains pre-aggregated time-bucketed sketches (`COUNT`, `SUM`, `MIN`, `MAX`, `AVG`,
//! `DdSketch` for mergeable relative-error `P50`/`P95`/`P99`, and `HllSketch` for mergeable
//! `COUNT(DISTINCT ...)`) incrementally on every ingested [`Span`] in O(1) with zero table
//! re-scans, strict multi-tenant isolation, bounded cardinality protection, query planner
//! acceleration matching, and atomic KMS-encrypted binary snapshots (`TIMV01` + CRC32C).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::cluster::ddsketch::DdSketch;
use crate::cluster::hll::{hash64_bytes, hash64_trace_id_hex, HllSketch};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::{lww_winner_replaces, Span};
use crate::storage::seen_store::{
    parse_run_file_name, remove_unlisted_runs, run_file_name, KeyedRecordStore, RunHandle,
    StoreRecord,
};
use crate::streaming::{
    load_sealed_envelope, save_sealed_envelope, MAX_STREAMING_STATE_FILE_BYTES,
};

/// Binary magic header for incremental rollup MV snapshots (`TIMV01`).
pub const INCREMENTAL_MV_MAGIC: &[u8; 6] = b"TIMV01";
const INCREMENTAL_MV_AAD: &[u8] = b"trajectdb.streaming.incremental_mv.v1";

/// Default maximum distinct `(time_bucket, group_key)` entries allowed per rollup view.
pub const DEFAULT_MAX_GROUPS_PER_VIEW: usize = 100_000;
/// Hard upper bound on `max_groups_per_view` to prevent unbounded memory growth.
pub const MAX_GROUPS_PER_VIEW_CAP: usize = 1_000_000;
/// Hard upper bound on `group_by_fields` per rollup view.
pub const MAX_GROUP_BY_FIELDS: usize = 32;
/// Hard upper bound on `where_filters` per rollup view.
pub const MAX_WHERE_FILTERS: usize = 64;
/// Hard upper bound on any single materialized dimension string in bytes (4 KiB).
pub const MAX_DIM_VALUE_BYTES: usize = 4 * 1024;
/// Hard decode guardrails against malformed snapshot files.
pub const MAX_SNAPSHOT_VIEWS: usize = 4_096;
/// Maximum rollup views allowed per tenant.
pub const MAX_VIEWS_PER_TENANT: usize = MAX_SNAPSHOT_VIEWS;
/// Hard decode guardrail on total views across all tenants in one snapshot file.
const MAX_SNAPSHOT_TOTAL_VIEWS: usize = 262_144;
/// Default memory byte budget per rollup view for active group state (256 MiB).
pub const DEFAULT_MAX_GROUP_BYTES_PER_VIEW: usize = 256 * 1024 * 1024;
/// Aggregate memory byte budget per tenant across all active rollup views (512 MiB).
pub const MAX_GROUP_BYTES_PER_TENANT: usize = 512 * 1024 * 1024;
const MAX_SNAPSHOT_BUCKETS_PER_VIEW: usize = 1_000_000;
const MAX_SNAPSHOT_GROUPS_PER_BUCKET: usize = 2_000_000;
const MAX_SNAPSHOT_METRICS_PER_VIEW: usize = 128;
/// Leave headroom for sealed envelope header (16B) + KMS AEAD overhead so saved snapshots always
/// reload cleanly under `MAX_STREAMING_STATE_FILE_BYTES`.
const MAX_SNAPSHOT_PAYLOAD_BYTES: usize = MAX_STREAMING_STATE_FILE_BYTES - 1024;
/// Hard decode guardrail on the record runs one view lists in a snapshot.
const MAX_SNAPSHOT_RECORD_RUNS: usize = 4_096;
/// Binary magic of a rollup aggregate page (`TIAP01`): part of the buckets of one view whose
/// buckets do not fit the snapshot.
const AGG_PAGE_MAGIC: &[u8; 6] = b"TIAP01";
/// File suffix of aggregate pages, which live beside the record runs.
const AGG_PAGE_SUFFIX: &str = ".tagp";
/// Payload budget of one aggregate page, well under the sealed-file cap.
const AGG_PAGE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Hard decode guardrail on the aggregate pages one view lists in a snapshot.
const MAX_SNAPSHOT_AGG_PAGES: usize = 16_384;

/// Directory of the per-span record runs that belong to the rollup snapshot at
/// `snapshot_path`: `<file stem>.runs` beside it, so `streaming/incremental_mvs.timv` keeps
/// its runs in `streaming/incremental_mvs.runs/`. The snapshot's aggregate pages
/// (`ra<id>.<seq>.tagp`) live there too.
pub fn rollup_record_runs_dir(snapshot_path: &Path) -> PathBuf {
    let stem = snapshot_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("rollups");
    snapshot_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{stem}.runs"))
}

/// The BLAKE3 hash of a rollup snapshot file, with the size and modification time the file
/// had when it was hashed. A tracked save records it right after it writes the file
/// ([`IncrementalRollupEngine::set_track_saved_hash`]), so a stateless catalog publish can list
/// the file by hash without reading it, as long as the file still has this size and time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSnapshotHash {
    /// The snapshot file.
    pub path: PathBuf,
    /// Its size in bytes when it was hashed.
    pub size: u64,
    /// Its modification time when it was hashed, if the platform reports one.
    pub modified: Option<std::time::SystemTime>,
    /// BLAKE3 hash of its bytes, in hex.
    pub blake3: String,
}

/// Hash the snapshot file at `path` in 1 MiB chunks, with its size and modification time.
fn hash_snapshot_file(path: &Path) -> std::io::Result<SavedSnapshotHash> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let mut hasher = crate::crypto::blake3::Blake3Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut read = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                read += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if read != meta.len() {
        return Err(std::io::Error::other(format!(
            "rollup snapshot {} changed while it was hashed",
            path.display()
        )));
    }
    Ok(SavedSnapshotHash {
        path: path.to_path_buf(),
        size: meta.len(),
        modified: meta.modified().ok(),
        blake3: crate::model::ids::Hash256(hasher.finalize()).to_hex(),
    })
}

/// Store name of a view's record runs: `rv<id>`.
fn records_store_name(id: u64) -> String {
    format!("rv{id}")
}

fn parse_records_id(name: &str) -> Option<u64> {
    name.strip_prefix("rv")?.parse().ok()
}

/// Library-test fault injection for [`IncrementalRollupEngine::save_snapshot`]: every save to a
/// registered snapshot path fails until the path is cleared, while loads keep working. Paths are
/// unique per test directory, so tests running in parallel do not affect each other.
#[cfg(test)]
pub(crate) mod save_faults {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use crate::error::{DbError, Result};

    /// `(snapshot path, fail with PayloadTooLarge instead of a storage error)`.
    static FAULTS: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

    pub(crate) fn set(path: &Path, payload_too_large: bool) {
        let mut faults = FAULTS.lock().unwrap_or_else(|p| p.into_inner());
        faults.retain(|(p, _)| p != path);
        faults.push((path.to_path_buf(), payload_too_large));
    }

    pub(crate) fn clear(path: &Path) {
        FAULTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(p, _)| p != path);
    }

    pub(super) fn check(path: &Path) -> Result<()> {
        let faults = FAULTS.lock().unwrap_or_else(|p| p.into_inner());
        match faults.iter().find(|(p, _)| p == path) {
            Some((_, true)) => Err(DbError::PayloadTooLarge(
                "injected rollup snapshot save failure".into(),
            )),
            Some((_, false)) => Err(DbError::Storage(
                "injected rollup snapshot save failure".into(),
            )),
            None => Ok(()),
        }
    }

    /// Snapshot paths whose saves fail just before the snapshot file is written, after any
    /// record runs and aggregate pages of the save were written.
    static HEAD_FAULTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(crate) fn set_head(path: &Path) {
        let mut faults = HEAD_FAULTS.lock().unwrap_or_else(|p| p.into_inner());
        faults.retain(|p| p != path);
        faults.push(path.to_path_buf());
    }

    pub(crate) fn clear_head(path: &Path) {
        HEAD_FAULTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|p| p != path);
    }

    pub(super) fn check_head(path: &Path) -> Result<()> {
        if HEAD_FAULTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|p| p == path)
        {
            return Err(DbError::Storage(
                "injected rollup snapshot file write failure".into(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// Declarative View Definition & Filter / Metric Specs
// ============================================================================

/// Predicate filter evaluated against incoming spans or pre-aggregated rollup dimensions.
#[derive(Debug, Clone, PartialEq)]
pub enum RollupFilter {
    Eq { field: String, value: String },
    NotEq { field: String, value: String },
    In { field: String, values: Vec<String> },
    Gt { field: String, value: f64 },
    Gte { field: String, value: f64 },
    Lt { field: String, value: f64 },
    Lte { field: String, value: f64 },
}

impl RollupFilter {
    pub fn field_name(&self) -> &str {
        match self {
            Self::Eq { field, .. }
            | Self::NotEq { field, .. }
            | Self::In { field, .. }
            | Self::Gt { field, .. }
            | Self::Gte { field, .. }
            | Self::Lt { field, .. }
            | Self::Lte { field, .. } => field,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Eq { field, value } => {
                m.insert("op".into(), JsonValue::String("eq".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            Self::NotEq { field, value } => {
                m.insert("op".into(), JsonValue::String("ne".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            Self::In { field, values } => {
                m.insert("op".into(), JsonValue::String("in".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert(
                    "values".into(),
                    JsonValue::Array(
                        values
                            .iter()
                            .map(|s| JsonValue::String(s.clone()))
                            .collect(),
                    ),
                );
            }
            Self::Gt { field, value } => {
                m.insert("op".into(), JsonValue::String("gt".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            Self::Gte { field, value } => {
                m.insert("op".into(), JsonValue::String("gte".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            Self::Lt { field, value } => {
                m.insert("op".into(), JsonValue::String("lt".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            Self::Lte { field, value } => {
                m.insert("op".into(), JsonValue::String("lte".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let op = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("RollupFilter missing op".into()))?;
        let field = v
            .get("field")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("RollupFilter missing field".into()))?
            .to_string();
        match op {
            "eq" => Ok(Self::Eq {
                field,
                value: v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "ne" => Ok(Self::NotEq {
                field,
                value: v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "in" => {
                let values = v
                    .get("values")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Self::In { field, values })
            }
            "gt" => Ok(Self::Gt {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "gte" => Ok(Self::Gte {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "lt" => Ok(Self::Lt {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "lte" => Ok(Self::Lte {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            other => Err(DbError::Codec(format!("unknown RollupFilter op '{other}'"))),
        }
    }

    fn matches_dim_str(&self, val: &str) -> bool {
        match self {
            Self::Eq { value, .. } => val == value,
            Self::NotEq { value, .. } => val != value,
            Self::In { values, .. } => values.iter().any(|x| x == val),
            Self::Gt { value, .. } => val.parse::<f64>().is_ok_and(|n| n > *value),
            Self::Gte { value, .. } => val.parse::<f64>().is_ok_and(|n| n >= *value),
            Self::Lt { value, .. } => val.parse::<f64>().is_ok_and(|n| n < *value),
            Self::Lte { value, .. } => val.parse::<f64>().is_ok_and(|n| n <= *value),
        }
    }
}

/// Aggregate metric maintained incrementally in O(1) per span.
#[derive(Debug, Clone, PartialEq)]
pub enum RollupMetricSpec {
    Count { alias: String },
    Sum { field: String, alias: String },
    Min { field: String, alias: String },
    Max { field: String, alias: String },
    Avg { field: String, alias: String },
    QuantileDDSketch { field: String, alias: String, alpha: f64 },
    UniqHll { field: String, alias: String },
}

impl RollupMetricSpec {
    pub fn count() -> Self {
        Self::Count {
            alias: "count".into(),
        }
    }

    pub fn sum(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Sum {
            alias: format!("sum_{f}"),
            field: f,
        }
    }

    pub fn min(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Min {
            alias: format!("min_{f}"),
            field: f,
        }
    }

    pub fn max(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Max {
            alias: format!("max_{f}"),
            field: f,
        }
    }

    pub fn avg(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Avg {
            alias: format!("avg_{f}"),
            field: f,
        }
    }

    /// Relative-error `DdSketch` quantile tracker (default `alpha = 0.005` => `<= 0.5%` rel error).
    pub fn quantile_ddsketch(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::QuantileDDSketch {
            alias: format!("quantiles_{f}"),
            field: f,
            alpha: 0.005,
        }
    }

    pub fn uniq_hll(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::UniqHll {
            alias: format!("uniq_{f}"),
            field: f,
        }
    }

    pub fn alias(&self) -> &str {
        match self {
            Self::Count { alias }
            | Self::Sum { alias, .. }
            | Self::Min { alias, .. }
            | Self::Max { alias, .. }
            | Self::Avg { alias, .. }
            | Self::QuantileDDSketch { alias, .. }
            | Self::UniqHll { alias, .. } => alias,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Count { alias } => {
                m.insert("kind".into(), JsonValue::String("count".into()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Sum { field, alias } => {
                m.insert("kind".into(), JsonValue::String("sum".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Min { field, alias } => {
                m.insert("kind".into(), JsonValue::String("min".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Max { field, alias } => {
                m.insert("kind".into(), JsonValue::String("max".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Avg { field, alias } => {
                m.insert("kind".into(), JsonValue::String("avg".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::QuantileDDSketch {
                field,
                alias,
                alpha,
            } => {
                m.insert("kind".into(), JsonValue::String("ddsketch".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
                m.insert("alpha".into(), JsonValue::Float(*alpha));
            }
            Self::UniqHll { field, alias } => {
                m.insert("kind".into(), JsonValue::String("hll".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("RollupMetricSpec missing kind".into()))?;
        let alias = v
            .get("alias")
            .and_then(|x| x.as_str())
            .unwrap_or(kind)
            .to_string();
        let field = || -> Result<String> {
            v.get("field")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| DbError::Codec(format!("RollupMetricSpec '{kind}' missing field")))
        };
        match kind {
            "count" => Ok(Self::Count { alias }),
            "sum" => Ok(Self::Sum {
                field: field()?,
                alias,
            }),
            "min" => Ok(Self::Min {
                field: field()?,
                alias,
            }),
            "max" => Ok(Self::Max {
                field: field()?,
                alias,
            }),
            "avg" => Ok(Self::Avg {
                field: field()?,
                alias,
            }),
            "ddsketch" => Ok(Self::QuantileDDSketch {
                field: field()?,
                alias,
                alpha: v.get("alpha").and_then(|x| x.as_f64()).unwrap_or(0.005),
            }),
            "hll" => Ok(Self::UniqHll {
                field: field()?,
                alias,
            }),
            other => Err(DbError::Codec(format!(
                "unknown RollupMetricSpec kind '{other}'"
            ))),
        }
    }
}

/// Declarative definition of an incremental O(1) rollup materialized view.
#[derive(Debug, Clone)]
pub struct RollupViewDef {
    pub name: String,
    pub tenant_id: String,
    /// Fixed tumbling time-bucket width in nanoseconds (e.g., `60_000_000_000` for 60s).
    pub time_bucket_ns: u64,
    /// Dimension fields to group by (e.g., `org_id`, `project_id`, `model`, `agent_name`, `status`).
    pub group_by_fields: Vec<String>,
    /// Optional predicate filters restricting which spans enter this rollup.
    pub where_filters: Vec<RollupFilter>,
    /// Incremental aggregates maintained per `(time_bucket, group_key)`.
    pub metrics: Vec<RollupMetricSpec>,
    /// Hard cardinality cap protecting against high-cardinality OOM attacks.
    pub max_groups_per_view: usize,
    pub created_ns: u64,
}

impl RollupViewDef {
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(DbError::InvalidArgument(
                "rollup view name must be 1..=128 characters".into(),
            ));
        }
        if self.time_bucket_ns == 0 {
            return Err(DbError::InvalidArgument(
                "rollup view time_bucket_ns must be > 0".into(),
            ));
        }
        if self.group_by_fields.len() > MAX_GROUP_BY_FIELDS {
            return Err(DbError::InvalidArgument(format!(
                "rollup view group_by_fields count ({}) exceeds cap {MAX_GROUP_BY_FIELDS}",
                self.group_by_fields.len()
            )));
        }
        if crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ROLLUP_BUDGET_AND_VALIDATION,
        ) {
            validate_rollup_group_by_fields(&self.group_by_fields)?;
        }
        if self.where_filters.len() > MAX_WHERE_FILTERS {
            return Err(DbError::InvalidArgument(format!(
                "rollup view where_filters count ({}) exceeds cap {MAX_WHERE_FILTERS}",
                self.where_filters.len()
            )));
        }
        if self.metrics.is_empty() || self.metrics.len() > MAX_SNAPSHOT_METRICS_PER_VIEW {
            return Err(DbError::InvalidArgument(format!(
                "rollup view metrics count must be in 1..={MAX_SNAPSHOT_METRICS_PER_VIEW}"
            )));
        }
        if self.max_groups_per_view == 0 || self.max_groups_per_view > MAX_GROUPS_PER_VIEW_CAP {
            return Err(DbError::InvalidArgument(format!(
                "rollup view max_groups_per_view must be in 1..={MAX_GROUPS_PER_VIEW_CAP}"
            )));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "time_bucket_ns".into(),
            JsonValue::Int(self.time_bucket_ns as i64),
        );
        m.insert(
            "group_by_fields".into(),
            JsonValue::Array(
                self.group_by_fields
                    .iter()
                    .map(|g| JsonValue::String(g.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "where_filters".into(),
            JsonValue::Array(self.where_filters.iter().map(|f| f.to_json()).collect()),
        );
        m.insert(
            "metrics".into(),
            JsonValue::Array(self.metrics.iter().map(|s| s.to_json()).collect()),
        );
        m.insert(
            "max_groups_per_view".into(),
            JsonValue::Int(self.max_groups_per_view as i64),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let def = Self::parse_json_unvalidated(v)?;
        def.validate()?;
        Ok(def)
    }

    /// Decode a persisted rollup view definition from a snapshot without rejecting views created
    /// under pre-level-3 rules (such as repeated `GROUP BY` dimensions from `v1.13.2`).
    fn from_json_stored(v: &JsonValue) -> Result<Self> {
        let def = Self::parse_json_unvalidated(v)?;
        def.validate_base()?;
        Ok(def)
    }

    fn parse_json_unvalidated(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Codec("RollupViewDef missing name".into()))?
                .to_string(),
            tenant_id: v
                .get("tenant_id")
                .and_then(crate::model::span::tenant_value)
                .unwrap_or_default()
                .into_owned(),
            time_bucket_ns: v
                .get("time_bucket_ns")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Codec("RollupViewDef missing time_bucket_ns".into()))?,
            group_by_fields: v
                .get("group_by_fields")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            where_filters: v
                .get("where_filters")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().map(RollupFilter::from_json).collect::<Result<Vec<_>>>())
                .transpose()?
                .unwrap_or_default(),
            metrics: v
                .get("metrics")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .map(RollupMetricSpec::from_json)
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default(),
            max_groups_per_view: v
                .get("max_groups_per_view")
                .and_then(|x| x.as_u64())
                .unwrap_or(DEFAULT_MAX_GROUPS_PER_VIEW as u64) as usize,
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    fn validate_base(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(DbError::InvalidArgument(
                "rollup view name must be 1..=128 characters".into(),
            ));
        }
        if self.time_bucket_ns == 0 {
            return Err(DbError::InvalidArgument(
                "rollup view time_bucket_ns must be > 0".into(),
            ));
        }
        if self.group_by_fields.len() > MAX_GROUP_BY_FIELDS {
            return Err(DbError::InvalidArgument(format!(
                "rollup view group_by_fields count ({}) exceeds cap {MAX_GROUP_BY_FIELDS}",
                self.group_by_fields.len()
            )));
        }
        if self.where_filters.len() > MAX_WHERE_FILTERS {
            return Err(DbError::InvalidArgument(format!(
                "rollup view where_filters count ({}) exceeds cap {MAX_WHERE_FILTERS}",
                self.where_filters.len()
            )));
        }
        if self.metrics.is_empty() || self.metrics.len() > 128 {
            return Err(DbError::InvalidArgument(
                "rollup view must define 1..=128 metrics".into(),
            ));
        }
        if self.max_groups_per_view == 0 {
            return Err(DbError::InvalidArgument(
                "rollup view max_groups_per_view must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Validate that every rollup `GROUP BY` field name is non-empty and compiles to a distinct
/// dimension extractor (used by `RollupViewDef::validate` at level 3+ and by Multi-Raft leader
/// pre-checks before proposing a `CREATE ROLLUP VIEW`).
pub(crate) fn validate_rollup_group_by_fields(group_by_fields: &[String]) -> Result<()> {
    let mut seen_dims = HashSet::with_capacity(group_by_fields.len());
    for field in group_by_fields {
        let trimmed = field.trim();
        if trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "rollup view group_by_fields cannot contain an empty field name".into(),
            ));
        }
        let compiled = DimField::compile(trimmed);
        if !seen_dims.insert(compiled) {
            return Err(DbError::InvalidArgument(format!(
                "rollup view group_by_fields contains duplicate field '{trimmed}'"
            )));
        }
    }
    Ok(())
}

// ============================================================================
// Pre-Compiled Zero-Allocation Field Extractors
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DimField {
    Model,
    Provider,
    AgentName,
    AgentVersion,
    Status,
    Kind,
    ToolName,
    UserId,
    SessionId,
    ConversationId,
    FinishReason,
    ExperimentId,
    Name,
    OperationName,
    EmbodimentId,
    OrgId,
    ProjectId,
    TenantId,
    Attr(String),
}

/// Strip a case-insensitive `"attributes."` or `"attr."` prefix while preserving the exact
/// original casing of the attribute key (UTF-8 char-boundary safe via ASCII byte prefix check).
#[inline]
fn strip_attr_prefix_case_insensitive(trimmed: &str) -> Option<&str> {
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 11 && bytes[..11].eq_ignore_ascii_case(b"attributes.") {
        Some(&trimmed[11..])
    } else if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"attr.") {
        Some(&trimmed[5..])
    } else {
        None
    }
}

/// Truncate a dimension string to at most `max_bytes` on a valid UTF-8 char boundary.
#[inline]
fn truncate_dim_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl DimField {
    fn compile(name: &str) -> Self {
        let trimmed = name.trim();
        if let Some(attr) = strip_attr_prefix_case_insensitive(trimmed) {
            return Self::Attr(attr.to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "model" => Self::Model,
            "provider" => Self::Provider,
            "agent_name" => Self::AgentName,
            "agent_version" => Self::AgentVersion,
            "status" => Self::Status,
            "kind" => Self::Kind,
            "tool_name" => Self::ToolName,
            "user_id" => Self::UserId,
            "session_id" => Self::SessionId,
            "conversation_id" => Self::ConversationId,
            "finish_reason" => Self::FinishReason,
            "experiment_id" => Self::ExperimentId,
            "name" => Self::Name,
            "operation_name" => Self::OperationName,
            "embodiment_id" => Self::EmbodimentId,
            "org_id" => Self::OrgId,
            "project_id" => Self::ProjectId,
            "tenant_id" => Self::TenantId,
            _ => Self::Attr(name.trim().to_string()),
        }
    }

    #[inline(always)]
    fn extract<'a>(&self, span: &'a Span) -> Cow<'a, str> {
        match self {
            Self::Model => Cow::Borrowed(&span.model),
            Self::Provider => Cow::Borrowed(&span.provider),
            Self::AgentName => Cow::Borrowed(&span.agent_name),
            Self::AgentVersion => Cow::Borrowed(&span.agent_version),
            Self::Status => Cow::Borrowed(span.status.as_str()),
            Self::Kind => Cow::Borrowed(span.kind.as_str()),
            Self::ToolName => Cow::Borrowed(&span.tool_name),
            Self::UserId => Cow::Borrowed(&span.user_id),
            Self::SessionId => Cow::Borrowed(&span.session_id),
            Self::ConversationId => Cow::Borrowed(&span.conversation_id),
            Self::FinishReason => Cow::Borrowed(&span.finish_reason),
            Self::ExperimentId => Cow::Borrowed(&span.experiment_id),
            Self::Name => Cow::Borrowed(&span.name),
            Self::OperationName => Cow::Borrowed(&span.operation_name),
            Self::EmbodimentId => Cow::Borrowed(&span.embodiment_id),
            Self::OrgId => attr_to_cow(span, "org_id"),
            Self::ProjectId => attr_to_cow(span, "project_id"),
            Self::TenantId => {
                if let Some(v) = span.attributes.get("tenant_id") {
                    json_val_to_cow(v)
                } else {
                    attr_to_cow(span, "project_id")
                }
            }
            Self::Attr(k) => attr_to_cow(span, k),
        }
    }
}

#[inline(always)]
fn attr_to_cow<'a>(span: &'a Span, key: &str) -> Cow<'a, str> {
    match span.attributes.get(key) {
        Some(v) => json_val_to_cow(v),
        None => Cow::Borrowed(""),
    }
}

#[inline(always)]
fn json_val_to_cow<'a>(v: &'a JsonValue) -> Cow<'a, str> {
    match v {
        JsonValue::String(s) => Cow::Borrowed(s.as_str()),
        JsonValue::Int(i) => Cow::Owned(i.to_string()),
        JsonValue::Float(f) => Cow::Owned(f.to_string()),
        JsonValue::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        JsonValue::Null => Cow::Borrowed(""),
        other => Cow::Owned(other.to_canonical_string()),
    }
}

#[derive(Debug, Clone)]
enum NumField {
    DurationMs,
    DurationNs,
    CostUsd,
    InputTokens,
    OutputTokens,
    TotalTokens,
    CacheReadTokens,
    CacheWriteTokens,
    ReasoningTokens,
    StepIndex,
    Attr(String),
}

impl NumField {
    fn compile(name: &str) -> Self {
        let trimmed = name.trim();
        if let Some(attr) = strip_attr_prefix_case_insensitive(trimmed) {
            return Self::Attr(attr.to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "duration_ms" | "latency_ms" => Self::DurationMs,
            "duration_ns" => Self::DurationNs,
            "cost_usd" | "cost" => Self::CostUsd,
            "input_tokens" | "prompt_tokens" => Self::InputTokens,
            "output_tokens" | "completion_tokens" => Self::OutputTokens,
            "total_tokens" => Self::TotalTokens,
            "cache_read_tokens" => Self::CacheReadTokens,
            "cache_write_tokens" => Self::CacheWriteTokens,
            "reasoning_tokens" => Self::ReasoningTokens,
            "step_index" => Self::StepIndex,
            _ => Self::Attr(name.trim().to_string()),
        }
    }

    #[inline(always)]
    fn extract(&self, span: &Span) -> Option<f64> {
        let v = match self {
            Self::DurationMs => span.duration_ms(),
            Self::DurationNs => span.duration_ns() as f64,
            Self::CostUsd => span.cost_usd,
            Self::InputTokens => span.input_tokens as f64,
            Self::OutputTokens => span.output_tokens as f64,
            Self::TotalTokens => span.total_tokens() as f64,
            Self::CacheReadTokens => span.cache_read_tokens as f64,
            Self::CacheWriteTokens => span.cache_write_tokens as f64,
            Self::ReasoningTokens => span.reasoning_tokens as f64,
            Self::StepIndex => span.step_index as f64,
            Self::Attr(k) => span.attributes.get(k)?.as_f64()?,
        };
        if v.is_finite() { Some(v) } else { None }
    }
}

#[derive(Debug, Clone)]
enum HllField {
    TraceId,
    SpanId,
    UserId,
    SessionId,
    ConversationId,
    Dim(DimField),
}

impl HllField {
    fn compile(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "trace_id" => Self::TraceId,
            "span_id" => Self::SpanId,
            "user_id" => Self::UserId,
            "session_id" => Self::SessionId,
            "conversation_id" => Self::ConversationId,
            _ => Self::Dim(DimField::compile(name)),
        }
    }

    #[inline(always)]
    fn hash_span(&self, span: &Span) -> Option<u64> {
        match self {
            Self::TraceId => {
                if let Some(raw) = span.raw_trace_id() {
                    Some(hash64_bytes(raw.as_bytes()))
                } else {
                    Some(hash64_trace_id_hex(&span.trace_id.0))
                }
            }
            Self::SpanId => {
                if let Some(raw) = span.raw_span_id() {
                    Some(hash64_bytes(raw.as_bytes()))
                } else {
                    Some(hash64_bytes(&span.span_id.0))
                }
            }
            Self::UserId => {
                if span.user_id.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(span.user_id.as_bytes()))
                }
            }
            Self::SessionId => {
                if span.session_id.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(span.session_id.as_bytes()))
                }
            }
            Self::ConversationId => {
                if span.conversation_id.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(span.conversation_id.as_bytes()))
                }
            }
            Self::Dim(d) => {
                let s = d.extract(span);
                if s.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(s.as_bytes()))
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledFilter {
    Eq(DimField, String),
    NotEq(DimField, String),
    In(DimField, Vec<String>),
    Gt(NumField, f64),
    Gte(NumField, f64),
    Lt(NumField, f64),
    Lte(NumField, f64),
}

impl CompiledFilter {
    fn compile(f: &RollupFilter) -> Self {
        match f {
            RollupFilter::Eq { field, value } => Self::Eq(DimField::compile(field), value.clone()),
            RollupFilter::NotEq { field, value } => {
                Self::NotEq(DimField::compile(field), value.clone())
            }
            RollupFilter::In { field, values } => {
                Self::In(DimField::compile(field), values.clone())
            }
            RollupFilter::Gt { field, value } => Self::Gt(NumField::compile(field), *value),
            RollupFilter::Gte { field, value } => Self::Gte(NumField::compile(field), *value),
            RollupFilter::Lt { field, value } => Self::Lt(NumField::compile(field), *value),
            RollupFilter::Lte { field, value } => Self::Lte(NumField::compile(field), *value),
        }
    }

    #[inline(always)]
    fn matches(&self, span: &Span) -> bool {
        match self {
            Self::Eq(d, v) => d.extract(span).as_ref() == v.as_str(),
            Self::NotEq(d, v) => d.extract(span).as_ref() != v.as_str(),
            Self::In(d, vals) => {
                let extracted = d.extract(span);
                vals.iter().any(|x| x.as_str() == extracted.as_ref())
            }
            Self::Gt(n, v) => n.extract(span).is_some_and(|x| x > *v),
            Self::Gte(n, v) => n.extract(span).is_some_and(|x| x >= *v),
            Self::Lt(n, v) => n.extract(span).is_some_and(|x| x < *v),
            Self::Lte(n, v) => n.extract(span).is_some_and(|x| x <= *v),
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledMetric {
    Count,
    Sum(NumField),
    Min(NumField),
    Max(NumField),
    Avg(NumField),
    QuantileDDSketch { field: NumField, alpha: f64 },
    UniqHll(HllField),
}

impl CompiledMetric {
    fn compile(spec: &RollupMetricSpec) -> Self {
        match spec {
            RollupMetricSpec::Count { .. } => Self::Count,
            RollupMetricSpec::Sum { field, .. } => Self::Sum(NumField::compile(field)),
            RollupMetricSpec::Min { field, .. } => Self::Min(NumField::compile(field)),
            RollupMetricSpec::Max { field, .. } => Self::Max(NumField::compile(field)),
            RollupMetricSpec::Avg { field, .. } => Self::Avg(NumField::compile(field)),
            RollupMetricSpec::QuantileDDSketch { field, alpha, .. } => Self::QuantileDDSketch {
                field: NumField::compile(field),
                alpha: *alpha,
            },
            RollupMetricSpec::UniqHll { field, .. } => Self::UniqHll(HllField::compile(field)),
        }
    }

    fn init_state(&self) -> MetricState {
        match self {
            Self::Count => MetricState::Count(0),
            Self::Sum(_) => MetricState::Sum(0.0),
            Self::Min(_) => MetricState::Min(None),
            Self::Max(_) => MetricState::Max(None),
            Self::Avg(_) => MetricState::Avg { sum: 0.0, count: 0 },
            Self::QuantileDDSketch { alpha, .. } => {
                MetricState::QuantileDDSketch(DdSketch::new(*alpha))
            }
            Self::UniqHll(_) => MetricState::UniqHll(HllSketch::new()),
        }
    }
}

// ============================================================================
// Associative Mergeable Metric State
// ============================================================================

#[derive(Debug, Clone)]
enum MetricState {
    Count(u64),
    Sum(f64),
    Min(Option<f64>),
    Max(Option<f64>),
    Avg { sum: f64, count: u64 },
    QuantileDDSketch(DdSketch),
    UniqHll(HllSketch),
}

impl MetricState {
    fn matches_spec(&self, spec: &RollupMetricSpec) -> bool {
        matches!(
            (self, spec),
            (MetricState::Count(_), RollupMetricSpec::Count { .. })
                | (MetricState::Sum(_), RollupMetricSpec::Sum { .. })
                | (MetricState::Min(_), RollupMetricSpec::Min { .. })
                | (MetricState::Max(_), RollupMetricSpec::Max { .. })
                | (MetricState::Avg { .. }, RollupMetricSpec::Avg { .. })
                | (
                    MetricState::QuantileDDSketch(_),
                    RollupMetricSpec::QuantileDDSketch { .. }
                )
                | (MetricState::UniqHll(_), RollupMetricSpec::UniqHll { .. })
        )
    }

    #[inline(always)]
    fn update_returning_contrib(&mut self, metric: &CompiledMetric, span: &Span) -> Option<f64> {
        match (self, metric) {
            (MetricState::Count(c), CompiledMetric::Count) => {
                *c = c.saturating_add(1);
                Some(1.0)
            }
            (MetricState::Sum(s), CompiledMetric::Sum(f)) => {
                if let Some(v) = f.extract(span) {
                    *s += v;
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::Min(m), CompiledMetric::Min(f)) => {
                if let Some(v) = f.extract(span) {
                    *m = Some(match *m {
                        Some(cur) if cur <= v => cur,
                        _ => v,
                    });
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::Max(m), CompiledMetric::Max(f)) => {
                if let Some(v) = f.extract(span) {
                    *m = Some(match *m {
                        Some(cur) if cur >= v => cur,
                        _ => v,
                    });
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::Avg { sum, count }, CompiledMetric::Avg(f)) => {
                if let Some(v) = f.extract(span) {
                    *sum += v;
                    *count = count.saturating_add(1);
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::QuantileDDSketch(sk), CompiledMetric::QuantileDDSketch { field, .. }) => {
                if let Some(v) = field.extract(span) {
                    sk.add(v);
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::UniqHll(hll), CompiledMetric::UniqHll(field)) => {
                if let Some(h) = field.hash_span(span) {
                    hll.insert_hash(h);
                    // Store a deterministic 52-bit exact finite fingerprint (>= 2.0) in the
                    // existing `Option<f64>` slot so identical equal-version retries stay
                    // no-ops without altering the `RLWW02` binary format.
                    Some(((h >> 12) + 2) as f64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Retract a prior contribution. Returns `true` if cleanly retracted, or `false` if this
    /// metric is non-retractable (`Min`/`Max`/`QuantileDDSketch`/`UniqHll`).
    fn retract_contrib(&mut self, contrib: Option<f64>) -> bool {
        let Some(v) = contrib else {
            return true;
        };
        match self {
            MetricState::Count(c) => {
                *c = c.saturating_sub(1);
                true
            }
            MetricState::Sum(s) => {
                *s -= v;
                if s.abs() < 1e-12 {
                    *s = 0.0;
                }
                true
            }
            MetricState::Avg { sum, count } => {
                *sum -= v;
                *count = count.saturating_sub(1);
                if *count == 0 {
                    *sum = 0.0;
                }
                true
            }
            MetricState::Min(_)
            | MetricState::Max(_)
            | MetricState::QuantileDDSketch(_)
            | MetricState::UniqHll(_) => false,
        }
    }

    fn merge(&mut self, other: &MetricState) -> Result<()> {
        match (self, other) {
            (MetricState::Count(a), MetricState::Count(b)) => {
                *a = a.saturating_add(*b);
            }
            (MetricState::Sum(a), MetricState::Sum(b)) => {
                *a += *b;
            }
            (MetricState::Min(a), MetricState::Min(b)) => {
                if let Some(bv) = *b {
                    *a = Some(match *a {
                        Some(av) if av <= bv => av,
                        _ => bv,
                    });
                }
            }
            (MetricState::Max(a), MetricState::Max(b)) => {
                if let Some(bv) = *b {
                    *a = Some(match *a {
                        Some(av) if av >= bv => av,
                        _ => bv,
                    });
                }
            }
            (
                MetricState::Avg {
                    sum: sa,
                    count: ca,
                },
                MetricState::Avg {
                    sum: sb,
                    count: cb,
                },
            ) => {
                *sa += *sb;
                *ca = ca.saturating_add(*cb);
            }
            (MetricState::QuantileDDSketch(a), MetricState::QuantileDDSketch(b)) => {
                a.try_merge(b)?;
            }
            (MetricState::UniqHll(a), MetricState::UniqHll(b)) => {
                a.merge(b);
            }
            _ => {
                return Err(DbError::Corruption(
                    "mismatched MetricState variants during rollup merge".into(),
                ));
            }
        }
        Ok(())
    }

    fn encode_bin(&self, out: &mut Vec<u8>) {
        match self {
            MetricState::Count(c) => {
                out.push(0);
                out.extend_from_slice(&c.to_le_bytes());
            }
            MetricState::Sum(s) => {
                out.push(1);
                out.extend_from_slice(&s.to_le_bytes());
            }
            MetricState::Min(opt) => {
                out.push(2);
                match opt {
                    Some(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            MetricState::Max(opt) => {
                out.push(3);
                match opt {
                    Some(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            MetricState::Avg { sum, count } => {
                out.push(4);
                out.extend_from_slice(&sum.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
            }
            MetricState::QuantileDDSketch(sk) => {
                out.push(5);
                let bytes = sk.to_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&bytes);
            }
            MetricState::UniqHll(hll) => {
                out.push(6);
                let bytes = hll.to_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&bytes);
            }
        }
    }

    fn decode_bin(data: &[u8], pos: &mut usize) -> Result<Self> {
        let tag = read_u8(data, pos)?;
        match tag {
            0 => Ok(MetricState::Count(read_u64_le(data, pos)?)),
            1 => Ok(MetricState::Sum(read_f64_le(data, pos)?)),
            2 => {
                let has = read_u8(data, pos)?;
                if has != 0 {
                    Ok(MetricState::Min(Some(read_f64_le(data, pos)?)))
                } else {
                    Ok(MetricState::Min(None))
                }
            }
            3 => {
                let has = read_u8(data, pos)?;
                if has != 0 {
                    Ok(MetricState::Max(Some(read_f64_le(data, pos)?)))
                } else {
                    Ok(MetricState::Max(None))
                }
            }
            4 => {
                let sum = read_f64_le(data, pos)?;
                let count = read_u64_le(data, pos)?;
                Ok(MetricState::Avg { sum, count })
            }
            5 => {
                let len = read_u32_le(data, pos)? as usize;
                let slice = read_slice(data, pos, len)?;
                Ok(MetricState::QuantileDDSketch(DdSketch::from_bytes(slice)?))
            }
            6 => {
                let len = read_u32_le(data, pos)? as usize;
                let slice = read_slice(data, pos, len)?;
                Ok(MetricState::UniqHll(HllSketch::from_bytes(slice)?))
            }
            other => Err(DbError::Corruption(format!(
                "unknown MetricState binary tag {other}"
            ))),
        }
    }

    fn materialize(&self, quantiles: &[f64]) -> RollupMetricValue {
        match self {
            MetricState::Count(c) => RollupMetricValue::Count(*c),
            MetricState::Sum(s) => RollupMetricValue::Sum(*s),
            MetricState::Min(m) => RollupMetricValue::Min(*m),
            MetricState::Max(m) => RollupMetricValue::Max(*m),
            MetricState::Avg { sum, count } => RollupMetricValue::Avg {
                avg: if *count > 0 {
                    *sum / (*count as f64)
                } else {
                    0.0
                },
                sum: *sum,
                count: *count,
            },
            MetricState::QuantileDDSketch(sk) => {
                let mut values = BTreeMap::new();
                for &q in quantiles {
                    let label = format_quantile_label(q);
                    values.insert(label, sk.quantile(q));
                }
                RollupMetricValue::Quantiles {
                    count: sk.len(),
                    values,
                    sketch: sk.clone(),
                }
            }
            MetricState::UniqHll(hll) => RollupMetricValue::UniqHll {
                estimate: hll.estimate(),
            },
        }
    }
}

fn format_quantile_label(q: f64) -> String {
    let pct = q * 100.0;
    if (pct - pct.round()).abs() < 1e-6 {
        format!("p{}", pct.round() as u32)
    } else {
        format!("p{pct:.2}")
    }
}

// ============================================================================
// Query Result & Planner Acceleration Types
// ============================================================================

/// Materialized metric value in a [`RollupRow`].
#[derive(Debug, Clone)]
pub enum RollupMetricValue {
    Count(u64),
    Sum(f64),
    Min(Option<f64>),
    Max(Option<f64>),
    Avg {
        avg: f64,
        sum: f64,
        count: u64,
    },
    Quantiles {
        count: u64,
        values: BTreeMap<String, f64>,
        sketch: DdSketch,
    },
    UniqHll {
        estimate: u64,
    },
}

impl RollupMetricValue {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Count(c) => JsonValue::Int(*c as i64),
            Self::Sum(s) => JsonValue::Float(*s),
            Self::Min(Some(v)) | Self::Max(Some(v)) => JsonValue::Float(*v),
            Self::Min(None) | Self::Max(None) => JsonValue::Null,
            Self::Avg { avg, sum, count } => {
                let mut m = BTreeMap::new();
                m.insert("avg".into(), JsonValue::Float(*avg));
                m.insert("sum".into(), JsonValue::Float(*sum));
                m.insert("count".into(), JsonValue::Int(*count as i64));
                JsonValue::Object(m)
            }
            Self::Quantiles { count, values, .. } => {
                let mut m = BTreeMap::new();
                m.insert("count".into(), JsonValue::Int(*count as i64));
                for (k, &v) in values {
                    m.insert(k.clone(), JsonValue::Float(v));
                }
                JsonValue::Object(m)
            }
            Self::UniqHll { estimate } => JsonValue::Int(*estimate as i64),
        }
    }
}

/// One aggregated output row returned by [`IncrementalRollupEngine::query_rollup`].
#[derive(Debug, Clone)]
pub struct RollupRow {
    pub time_bucket_ns: Option<u64>,
    pub dimensions: BTreeMap<String, String>,
    pub metrics: BTreeMap<String, RollupMetricValue>,
}

impl RollupRow {
    pub fn count(&self, alias: &str) -> Option<u64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Count(c) => Some(*c),
            _ => None,
        }
    }

    pub fn sum(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Sum(v) => Some(*v),
            _ => None,
        }
    }

    pub fn min(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Min(v) => *v,
            _ => None,
        }
    }

    pub fn max(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Max(v) => *v,
            _ => None,
        }
    }

    pub fn avg(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Avg { avg, .. } => Some(*avg),
            _ => None,
        }
    }

    pub fn quantile(&self, alias: &str, q: f64) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Quantiles { sketch, .. } => Some(sketch.quantile(q)),
            _ => None,
        }
    }

    pub fn uniq(&self, alias: &str) -> Option<u64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::UniqHll { estimate } => Some(*estimate),
            _ => None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        if let Some(b) = self.time_bucket_ns {
            m.insert("time_bucket_ns".into(), JsonValue::Int(b as i64));
        }
        let dims = self
            .dimensions
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
            .collect();
        m.insert("dimensions".into(), JsonValue::Object(dims));
        let mets = self
            .metrics
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        m.insert("metrics".into(), JsonValue::Object(mets));
        JsonValue::Object(m)
    }
}

/// Full query response from an incremental rollup view.
#[derive(Debug, Clone)]
pub struct RollupQueryResult {
    pub view_name: String,
    pub tenant_id: String,
    pub buckets_scanned: usize,
    pub entries_merged: usize,
    pub rows: Vec<RollupRow>,
}

/// Extended query request allowing custom quantiles, re-grouping, and bucket preservation.
#[derive(Debug, Clone)]
pub struct RollupQueryRequest {
    pub view_name: String,
    pub tenant_id: String,
    pub time_range: Option<(u64, u64)>,
    pub filters: Vec<RollupFilter>,
    pub group_by: Option<Vec<String>>,
    pub preserve_time_buckets: bool,
    pub quantiles: Vec<f64>,
}

/// Runtime telemetry & cardinality stats for one incremental rollup view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollupViewStats {
    pub name: String,
    pub tenant_id: String,
    pub bucket_count: usize,
    pub active_groups: usize,
    pub max_groups_per_view: usize,
    pub ingested_spans: u64,
    pub cardinality_overflow_drops: u64,
    /// Lowest bucket timestamp (inclusive) still retained after oldest-bucket eviction, or
    /// `None` while the view has evicted nothing. A read that starts before it is rejected.
    pub retained_from: Option<u64>,
}

/// Metric requirement passed to [`IncrementalRollupEngine::can_accelerate_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollupMetricRequest {
    Count,
    Sum(String),
    Min(String),
    Max(String),
    Avg(String),
    Quantile(String),
    CountDistinct(String),
}

/// Candidate analytical query checked for MV acceleration eligibility.
#[derive(Debug, Clone)]
pub struct QueryAccelerationCandidate {
    pub tenant_id: String,
    pub group_by_fields: Vec<String>,
    pub filter_fields: Vec<String>,
    pub requested_metrics: Vec<RollupMetricRequest>,
    pub requested_bucket_ns: Option<u64>,
}

/// Match returned by [`IncrementalRollupEngine::can_accelerate_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccelerationMatch {
    pub view_name: String,
    pub time_bucket_ns: u64,
    pub exact_bucket_match: bool,
}

// ============================================================================
// Internal Runtime State
// ============================================================================

#[derive(Debug, Clone)]
struct RollupGroupEntry {
    dims: Vec<String>,
    metrics: Vec<MetricState>,
    approx_bytes: usize,
}

#[inline]
fn estimate_group_entry_bytes_from_parts(
    key_len: usize,
    dim_count: usize,
    metric_count: usize,
    hll_metric_count: usize,
) -> usize {
    let dims_str_bytes = key_len.saturating_sub(dim_count.saturating_mul(4));
    let dims_meta_bytes = dim_count.saturating_mul(std::mem::size_of::<String>());
    let metrics_bytes = metric_count
        .saturating_mul(std::mem::size_of::<MetricState>())
        .saturating_add(hll_metric_count.saturating_mul(2048));
    // HashMap bucket + RollupGroupEntry struct + shared Arc<[u8]> key + dims + metrics.
    96usize
        .saturating_add(key_len)
        .saturating_add(dims_str_bytes)
        .saturating_add(dims_meta_bytes)
        .saturating_add(metrics_bytes)
}

#[inline]
fn estimate_group_entry_bytes(key_len: usize, dims: &[String], metrics: &[MetricState]) -> usize {
    let hll_count = metrics
        .iter()
        .filter(|m| matches!(m, MetricState::UniqHll(_)))
        .count();
    estimate_group_entry_bytes_from_parts(key_len, dims.len(), metrics.len(), hll_count)
}

#[inline]
fn try_reserve_tenant_bytes(counter: &AtomicUsize, add: usize, limit: usize) -> bool {
    if add == 0 {
        return true;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(add) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn release_tenant_bytes(counter: &AtomicUsize, sub: usize) {
    if sub == 0 {
        return;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(sub);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Debug, Clone)]
struct RollupSeenRecord {
    version: u64,
    is_deleted: bool,
    /// Cost provenance of the recorded span (persisted via contrib tags `1..=4`, which older
    /// builds all decode identically as `Some(v)`).
    cost_provenance: crate::model::span::CostProvenance,
    /// Optional 64-bit pricing-inputs hash for level-2 omitted auto-priceable spans (`AutoEstimated`
    /// / `OmittedLevel2`, persisted in the 18-byte run-record extension; `None` at level 1).
    pricing_hash: Option<u64>,
    bucket_start_ns: u64,
    group_key: Arc<[u8]>,
    contribs: Vec<Option<f64>>,
    /// The latest bucket of this version and of every version it replaced. A merge reclaims
    /// the record only once this bucket is before `retained_from`, so a late replay of a
    /// replaced version in a later, still retained bucket still meets the record. Run files
    /// store it after the body when it is later than `bucket_start_ns`; the snapshot tail
    /// cannot, so a view holding such a record moves its records to a run.
    reclaim_bucket_ns: u64,
}

impl RollupSeenRecord {
    /// A record that holds a span's version and carries no contribution.
    fn without_contribution(version: u64, is_deleted: bool, bucket_start_ns: u64) -> Self {
        Self {
            version,
            is_deleted,
            cost_provenance: crate::model::span::CostProvenance::Legacy,
            pricing_hash: None,
            bucket_start_ns,
            group_key: Arc::from([] as [u8; 0]),
            contribs: Vec::new(),
            reclaim_bucket_ns: bucket_start_ns,
        }
    }

    fn without_contribution_with_cost_meta(
        version: u64,
        is_deleted: bool,
        bucket_start_ns: u64,
        cost_provenance: crate::model::span::CostProvenance,
        pricing_hash: Option<u64>,
    ) -> Self {
        Self {
            version,
            is_deleted,
            cost_provenance,
            pricing_hash,
            bucket_start_ns,
            group_key: Arc::from([] as [u8; 0]),
            contribs: Vec::new(),
            reclaim_bucket_ns: bucket_start_ns,
        }
    }

    /// Approximate resident heap size of this record's variable-length fields plus fixed body.
    #[inline]
    fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.group_key.len())
            .saturating_add(self.contribs.len().saturating_mul(std::mem::size_of::<Option<f64>>()))
    }

    /// Whether this record carries metadata (`pricing_hash` or non-`Legacy` provenance on an
    /// empty-contribution filtered-out record) that requires the 18-byte run-file extension.
    #[inline]
    fn needs_extended_run_record(&self) -> bool {
        self.pricing_hash.is_some()
            || (self.contribs.is_empty()
                && self.cost_provenance != crate::model::span::CostProvenance::Legacy)
    }

    /// Same layout as one record of the `RLWW01`/`RLWW02` snapshot tail, after its key.
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(u8::from(self.is_deleted));
        out.extend_from_slice(&self.bucket_start_ns.to_le_bytes());
        out.extend_from_slice(&(self.group_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.group_key);
        out.extend_from_slice(&(self.contribs.len() as u32).to_le_bytes());
        let some_tag = self.cost_provenance.to_rollup_tag();
        for c in &self.contribs {
            match c {
                Some(v) => {
                    out.push(some_tag);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                None => out.push(0),
            }
        }
    }

    fn decode_body(data: &[u8], pos: &mut usize) -> Result<Self> {
        let version = read_u64_le(data, pos)?;
        let is_deleted = read_u8(data, pos)? != 0;
        let bucket_start_ns = read_u64_le(data, pos)?;
        let group_key: Arc<[u8]> = read_len_bytes(data, pos)?.into();
        let n = read_u32_le(data, pos)? as usize;
        if n > MAX_SNAPSHOT_METRICS_PER_VIEW {
            return Err(DbError::Corruption(format!(
                "rollup record holds {n} contributions, above the cap {MAX_SNAPSHOT_METRICS_PER_VIEW}"
            )));
        }
        let mut contribs = Vec::with_capacity(n);
        let mut cost_provenance = crate::model::span::CostProvenance::Legacy;
        for _ in 0..n {
            let tag = read_u8(data, pos)?;
            if tag != 0 {
                if tag != 1 {
                    cost_provenance = crate::model::span::CostProvenance::from_rollup_tag(tag);
                }
                contribs.push(Some(read_f64_le(data, pos)?));
            } else {
                contribs.push(None);
            }
        }
        Ok(Self {
            version,
            is_deleted,
            cost_provenance,
            pricing_hash: None,
            bucket_start_ns,
            group_key,
            contribs,
            reclaim_bucket_ns: bucket_start_ns,
        })
    }
}

impl StoreRecord for RollupSeenRecord {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_body(out);
        if self.needs_extended_run_record() {
            out.extend_from_slice(&self.reclaim_bucket_ns.to_le_bytes());
            out.push(self.cost_provenance.to_rollup_tag());
            out.extend_from_slice(&self.pricing_hash.unwrap_or(0).to_le_bytes());
            out.push(u8::from(self.pricing_hash.is_some()));
        } else if self.reclaim_bucket_ns > self.bucket_start_ns {
            out.extend_from_slice(&self.reclaim_bucket_ns.to_le_bytes());
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let mut rec = Self::decode_body(bytes, &mut pos)?;
        match bytes.len().saturating_sub(pos) {
            0 => {}
            8 => {
                rec.reclaim_bucket_ns = read_u64_le(bytes, &mut pos)?.max(rec.bucket_start_ns);
            }
            18 => {
                rec.reclaim_bucket_ns = read_u64_le(bytes, &mut pos)?.max(rec.bucket_start_ns);
                let prov_tag = read_u8(bytes, &mut pos)?;
                rec.cost_provenance =
                    crate::model::span::CostProvenance::from_rollup_tag(prov_tag);
                let hash_val = read_u64_le(bytes, &mut pos)?;
                let has_hash = read_u8(bytes, &mut pos)? != 0;
                rec.pricing_hash = has_hash.then_some(hash_val);
            }
            _ => return Err(DbError::Corruption("trailing bytes in rollup record".into())),
        }
        Ok(rec)
    }
}

/// Hot records per view above which the next save moves them to an on-disk run, and above
/// which ingest asks the engine for an early save.
pub const ROLLUP_RECORD_SPILL_THRESHOLD: usize = 65_536;
/// Upper bound on the records a snapshot keeps inline across all views. A view whose hot
/// records do not fit moves them to a run instead.
const MAX_INLINE_RECORD_BYTES: usize = 16 * 1024 * 1024;

fn is_trackable(span: &Span) -> bool {
    span.trace_id != TraceId::ZERO || span.span_id != SpanId::ZERO
}

fn encode_rollup_lww_key(span: &Span) -> Vec<u8> {
    let k = span.lww_key();
    let raw_sid = k.raw_span_id.as_deref().unwrap_or("");
    let mut out = Vec::with_capacity(k.tenant_scope.len() + 28 + raw_sid.len());
    out.extend_from_slice(&(k.tenant_scope.len() as u16).to_le_bytes());
    out.extend_from_slice(k.tenant_scope.as_bytes());
    out.extend_from_slice(&k.trace_id.0);
    out.extend_from_slice(&k.span_id.0);
    out.extend_from_slice(&(raw_sid.len() as u16).to_le_bytes());
    out.extend_from_slice(raw_sid.as_bytes());
    out
}

#[derive(Debug, Default)]
struct ViewMutableState {
    /// Ordered by `bucket_start_ns` for O(log B + matching_buckets) time-range pruning.
    buckets: BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>>,
    active_groups: usize,
    active_group_bytes: usize,
    ingested_spans: u64,
    cardinality_overflow_drops: u64,
    /// Per-span LWW records for exact update and tombstone retraction. No record is dropped
    /// to bound memory: a save moves large sets of hot records to on-disk runs, and only
    /// records of buckets before `retained_from_bucket_ns` are reclaimed, during a full merge.
    seen: KeyedRecordStore<RollupSeenRecord>,
    /// Approximate resident bytes held in `seen`'s hot in-memory map (LWW keys + record payloads).
    hot_seen_bytes: usize,
    /// Names this view's record runs (`rv<id>.<seq>.rrun`). Assigned at the first spill.
    records_id: Option<u64>,
    /// Set when a record run cannot be read. Reads fail until the view is recreated, because
    /// an update could otherwise be counted twice.
    records_unreadable: bool,
    /// Set when an LWW update or tombstone retracts a span from a view containing non-retractable
    /// metrics (`MIN`/`MAX`/`DDSKETCH`/`HLL`); queries reject stale results until rebuilt.
    stale_non_retractable: bool,
    /// Lowest bucket timestamp (inclusive) still retained after oldest-bucket eviction.
    retained_from_bucket_ns: Option<u64>,
    /// Set while `CREATE ROLLUP VIEW` or a rebuild fills this view from stored spans. Live
    /// batches already feed it; reads fail until the fill finishes. A snapshot saved meanwhile
    /// carries the flag, so an open after a crash drops a view whose `CREATE` never finished.
    backfilling: bool,
    /// Set when these totals were loaded from a snapshot that misses updates whose write-ahead
    /// log was pruned. Reads fail until the view is rebuilt from stored spans.
    needs_rebuild: bool,
    /// Set on a `CREATE ROLLUP VIEW` fill whose pinned snapshot leaves out stored spans (see
    /// [`IncrementalRollupEngine::mark_fill_needing_rebuild`]). Never saved: while the view
    /// still fills, a snapshot saves only its fill flag, so a crash before the `CREATE`
    /// returns still drops it at load.
    fill_misses_spans: bool,
    /// Set on a `CREATE ROLLUP VIEW` fill whose DDL has already committed and runs in the
    /// background (under replicated apply). A snapshot saved while the fill is in progress
    /// records `needs_rebuild` so a crash before completion rebuilds the view at open instead
    /// of dropping the committed view.
    fill_durable: bool,
    /// Goes up whenever `buckets` changes, so a save can tell whether the aggregate pages
    /// listed before still hold the current buckets.
    agg_generation: u64,
    /// The aggregate pages that hold `buckets` once they did not fit the snapshot. A view
    /// keeps its buckets in pages until it is dropped or rebuilt.
    agg_pages: Option<AggregatePages>,
}

impl ViewMutableState {
    fn insert_seen(&mut self, lk: Vec<u8>, rec: RollupSeenRecord) {
        let new_bytes = rec.approx_bytes();
        if let Some(prev) = self.seen.get(&lk) {
            let old_bytes = prev.approx_bytes();
            self.hot_seen_bytes = self
                .hot_seen_bytes
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
        } else {
            self.hot_seen_bytes = self
                .hot_seen_bytes
                .saturating_add(lk.len().saturating_add(32))
                .saturating_add(new_bytes);
        }
        self.seen.insert(lk, rec);
    }

    fn recompute_hot_seen_bytes(&mut self) {
        self.hot_seen_bytes = self
            .seen
            .hot_iter()
            .map(|(k, v)| k.len().saturating_add(32).saturating_add(v.approx_bytes()))
            .sum();
    }

    /// Release large `group_key` and excess `contribs` buffers from hot records belonging to
    /// buckets before `retained_from_bucket_ns`. Evicted buckets can never be retracted from
    /// `buckets`, while keeping a compact 1-element contribution marker (carrying the record's
    /// `cost_provenance` tag) ensures cleared in-memory records stay logically identical to
    /// uncleared run-file records across `preview_matches_seen`, `stale_non_retractable`, and
    /// snapshot/run serialization.
    fn clear_evicted_seen_payloads(&mut self, retained_from_bucket_ns: u64) {
        let empty_key: Arc<[u8]> = Arc::from([] as [u8; 0]);
        let mut freed = 0usize;
        for rec in self.seen.hot_values_mut() {
            if rec.bucket_start_ns < retained_from_bucket_ns
                && (!rec.group_key.is_empty()
                    || rec.contribs.len() > 1
                    || (rec.contribs.len() == 1 && rec.contribs[0].is_none()))
            {
                let before = rec.approx_bytes();
                let had_contrib = !rec.group_key.is_empty() || !rec.contribs.is_empty();
                rec.group_key = Arc::clone(&empty_key);
                if had_contrib {
                    let marker = rec
                        .contribs
                        .iter()
                        .copied()
                        .find(Option::is_some)
                        .unwrap_or(Some(0.0));
                    rec.contribs = vec![marker];
                } else {
                    rec.contribs.clear();
                    rec.contribs.shrink_to_fit();
                }
                freed = freed.saturating_add(before.saturating_sub(rec.approx_bytes()));
            }
        }
        self.hot_seen_bytes = self.hot_seen_bytes.saturating_sub(freed);
    }
}

/// Controls which group memory budgets a rollup ingest or backfill pass enforces.
///
/// Memory-budget enforcement mode for incremental rollup views:
/// - `Direct`: standalone single-server mode enforces `max_groups_per_view`, per-view
///   `max_group_bytes`, and shared per-tenant `limit_bytes` (with fair-share protection).
/// - `Replicated`: Multi-Raft shard mode (at all apply levels, including WAL replay, backfill,
///   rebuilds, and snapshot install) enforces `max_groups_per_view` only, matching `v1.13.2` so
///   replicas never diverge across restarts or upgrades and existing large-view history stays
///   intact across level-3 adoption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RollupBudgetMode {
    Direct,
    Replicated,
}

impl RollupBudgetMode {
    #[inline]
    pub(crate) fn for_current_thread() -> Self {
        Self::resolve(None)
    }

    /// Resolve rollup memory-budget mode from snapshot install, the active Raft entry scope, or
    /// the shard's persisted apply level (`shard_apply_level`). Returns `Direct` only on a
    /// standalone single-server database where none of those is present.
    #[inline]
    pub(crate) fn resolve(shard_apply_level: Option<u32>) -> Self {
        if crate::engine::in_snapshot_install()
            || crate::cluster::apply_level::scoped_apply_level().is_some()
            || shard_apply_level.is_some()
        {
            Self::Replicated
        } else {
            Self::Direct
        }
    }

    #[inline]
    fn enforce_view_bytes(self) -> bool {
        matches!(self, Self::Direct)
    }

    #[inline]
    fn enforce_tenant_bytes(self) -> bool {
        matches!(self, Self::Direct)
    }
}

/// Shared per-tenant rollup group byte accounting, effective upgrade-safe limit, and active view
/// count (for per-view fair-share protection under single-server tenant caps).
struct TenantBudget {
    used_bytes: AtomicUsize,
    limit_bytes: AtomicUsize,
    view_count: AtomicUsize,
}

impl TenantBudget {
    fn new() -> Self {
        Self {
            used_bytes: AtomicUsize::new(0),
            limit_bytes: AtomicUsize::new(MAX_GROUP_BYTES_PER_TENANT),
            view_count: AtomicUsize::new(0),
        }
    }
}

struct CompiledRollupView {
    def: RollupViewDef,
    dim_extractors: Vec<DimField>,
    filters: Vec<CompiledFilter>,
    metrics: Vec<CompiledMetric>,
    hll_metric_count: usize,
    /// Per-view active group byte limit: starts at `DEFAULT_MAX_GROUP_BYTES_PER_VIEW` and is
    /// raised to at least the loaded byte total on snapshot/page load so upgrading a server never
    /// evicts existing history on its own.
    max_group_bytes: AtomicUsize,
    tenant_budget: Arc<TenantBudget>,
    state: RwLock<ViewMutableState>,
}

impl Drop for CompiledRollupView {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.write() {
            let bytes = std::mem::take(&mut st.active_group_bytes);
            release_tenant_bytes(&self.tenant_budget.used_bytes, bytes);
        }
    }
}

impl CompiledRollupView {
    #[cfg(test)]
    fn new(def: RollupViewDef) -> Self {
        Self::new_with_budget(def, Arc::new(TenantBudget::new()))
    }

    fn new_with_budget(def: RollupViewDef, tenant_budget: Arc<TenantBudget>) -> Self {
        let dim_extractors = def
            .group_by_fields
            .iter()
            .map(|f| DimField::compile(f))
            .collect();
        let filters = def
            .where_filters
            .iter()
            .map(CompiledFilter::compile)
            .collect();
        let metrics: Vec<CompiledMetric> = def.metrics.iter().map(CompiledMetric::compile).collect();
        let hll_metric_count = metrics
            .iter()
            .filter(|m| matches!(m, CompiledMetric::UniqHll(_)))
            .count();
        Self {
            def,
            dim_extractors,
            filters,
            metrics,
            hll_metric_count,
            max_group_bytes: AtomicUsize::new(DEFAULT_MAX_GROUP_BYTES_PER_VIEW),
            tenant_budget,
            state: RwLock::new(ViewMutableState::default()),
        }
    }

    fn clear_buckets_and_release_budget(&self) {
        if let Ok(mut st) = self.state.write() {
            st.buckets.clear();
            st.active_groups = 0;
            let bytes = std::mem::take(&mut st.active_group_bytes);
            release_tenant_bytes(&self.tenant_budget.used_bytes, bytes);
        }
    }

    #[inline(always)]
    fn encode_group_key(&self, span: &Span, scratch: &mut Vec<u8>) {
        scratch.clear();
        for ext in &self.dim_extractors {
            let val = ext.extract(span);
            let bounded = truncate_dim_utf8(val.as_ref(), MAX_DIM_VALUE_BYTES);
            let bytes = bounded.as_bytes();
            scratch.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            scratch.extend_from_slice(bytes);
        }
    }

    /// Whether a group key, filter or metric of this view reads attribute `key` by name.
    /// Scope attributes such as `tenant_id` are checked separately by the caller.
    fn reads_attribute(&self, key: &str) -> bool {
        let dim = |field: &DimField| matches!(field, DimField::Attr(k) if k == key);
        let num = |field: &NumField| matches!(field, NumField::Attr(k) if k == key);
        self.dim_extractors.iter().any(dim)
            || self.filters.iter().any(|filter| match filter {
                CompiledFilter::Eq(d, _) | CompiledFilter::NotEq(d, _) | CompiledFilter::In(d, _) => {
                    dim(d)
                }
                CompiledFilter::Gt(n, _)
                | CompiledFilter::Gte(n, _)
                | CompiledFilter::Lt(n, _)
                | CompiledFilter::Lte(n, _) => num(n),
            })
            || self.metrics.iter().any(|metric| match metric {
                CompiledMetric::Sum(n)
                | CompiledMetric::Min(n)
                | CompiledMetric::Max(n)
                | CompiledMetric::Avg(n)
                | CompiledMetric::QuantileDDSketch { field: n, .. } => num(n),
                CompiledMetric::UniqHll(HllField::Dim(d)) => dim(d),
                _ => false,
            })
    }

    #[inline(always)]
    fn encode_group_key_from_dims(dims: &[String], scratch: &mut Vec<u8>) {
        scratch.clear();
        for d in dims {
            let bytes = d.as_bytes();
            scratch.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            scratch.extend_from_slice(bytes);
        }
    }

    fn where_reads_cost_usd(&self) -> bool {
        self.filters.iter().any(|f| {
            matches!(
                f,
                CompiledFilter::Gt(NumField::CostUsd, _)
                    | CompiledFilter::Gte(NumField::CostUsd, _)
                    | CompiledFilter::Lt(NumField::CostUsd, _)
                    | CompiledFilter::Lte(NumField::CostUsd, _)
            )
        })
    }

    fn has_non_retractable_metric(&self) -> bool {
        self.metrics.iter().any(|m| {
            matches!(
                m,
                CompiledMetric::Min(_)
                    | CompiledMetric::Max(_)
                    | CompiledMetric::QuantileDDSketch { .. }
                    | CompiledMetric::UniqHll(_)
            )
        })
    }

    fn reads_cost_usd(&self) -> bool {
        self.where_reads_cost_usd()
            || self.metrics.iter().any(|m| {
                matches!(
                    m,
                    CompiledMetric::Sum(NumField::CostUsd)
                        | CompiledMetric::Min(NumField::CostUsd)
                        | CompiledMetric::Max(NumField::CostUsd)
                        | CompiledMetric::Avg(NumField::CostUsd)
                        | CompiledMetric::QuantileDDSketch {
                            field: NumField::CostUsd,
                            ..
                        }
                )
            })
    }

    fn omitted_view_input_hash(
        &self,
        span: &Span,
        bucket_start_ns: u64,
        where_reads_cost: bool,
        key_scratch: &mut Vec<u8>,
    ) -> u64 {
        let base_hash = crate::model::span::span_pricing_inputs_hash(span);
        if !where_reads_cost {
            return base_hash;
        }
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"rv_cf_v1");
        buf.extend_from_slice(&base_hash.to_le_bytes());
        buf.extend_from_slice(&bucket_start_ns.to_le_bytes());
        self.encode_group_key(span, key_scratch);
        buf.extend_from_slice(&(key_scratch.len() as u32).to_le_bytes());
        buf.extend_from_slice(key_scratch.as_slice());
        for f in &self.filters {
            if !matches!(
                f,
                CompiledFilter::Gt(NumField::CostUsd, _)
                    | CompiledFilter::Gte(NumField::CostUsd, _)
                    | CompiledFilter::Lt(NumField::CostUsd, _)
                    | CompiledFilter::Lte(NumField::CostUsd, _)
            ) {
                buf.push(u8::from(f.matches(span)));
            }
        }
        for cm in &self.metrics {
            match cm {
                CompiledMetric::Count => buf.push(0),
                CompiledMetric::Sum(f)
                | CompiledMetric::Min(f)
                | CompiledMetric::Max(f)
                | CompiledMetric::Avg(f)
                | CompiledMetric::QuantileDDSketch { field: f, .. } => {
                    if matches!(f, NumField::CostUsd) {
                        buf.push(2);
                    } else if let Some(v) = f.extract(span) {
                        let bits = if v == 0.0 {
                            0.0_f64.to_bits()
                        } else {
                            v.to_bits()
                        };
                        buf.push(1);
                        buf.extend_from_slice(&bits.to_le_bytes());
                    } else {
                        buf.push(3);
                    }
                }
                CompiledMetric::UniqHll(field) => match field.hash_span(span) {
                    Some(h) => {
                        buf.push(4);
                        buf.extend_from_slice(&h.to_le_bytes());
                    }
                    None => buf.push(5),
                },
            }
        }
        let out = crate::crypto::blake3::hash(&buf);
        u64::from_le_bytes(out[..8].try_into().unwrap())
    }

    fn preview_matches_seen(
        &self,
        st: &ViewMutableState,
        span: &Span,
        bucket_start_ns: u64,
        prev: &RollupSeenRecord,
        key_scratch: &mut Vec<u8>,
    ) -> bool {
        let filtered_out = self.filters.iter().any(|f| !f.matches(span))
            || st
                .retained_from_bucket_ns
                .is_some_and(|rf| bucket_start_ns < rf);
        if filtered_out {
            return prev.group_key.is_empty() && prev.contribs.is_empty();
        }
        if prev.bucket_start_ns != bucket_start_ns || self.metrics.len() != prev.contribs.len() {
            return false;
        }
        self.encode_group_key(span, key_scratch);
        if key_scratch.as_slice() != prev.group_key.as_ref() {
            return false;
        }
        for (cm, prev_c) in self.metrics.iter().zip(prev.contribs.iter()) {
            let cur_c = match cm {
                CompiledMetric::Count => Some(1.0),
                CompiledMetric::Sum(f)
                | CompiledMetric::Min(f)
                | CompiledMetric::Max(f)
                | CompiledMetric::Avg(f)
                | CompiledMetric::QuantileDDSketch { field: f, .. } => f.extract(span),
                CompiledMetric::UniqHll(field) => {
                    field.hash_span(span).map(|h| ((h >> 12) + 2) as f64)
                }
            };
            // Pre-upgrade `UniqHll` records stored `Some(1.0)` while this build stores exact
            // 52-bit fingerprints (`>= 2.0`), so `a.to_bits() == b.to_bits()` naturally fails
            // closed on legacy `Some(1.0)` records whenever a changed write reaches the rollup
            // (identical retries of stored pre-upgrade spans are filtered by `spans_logically_equal`
            // in `TrajectDb` before feeding rollups).
            let same = match (cur_c, *prev_c) {
                (Some(a), Some(b)) => (a == 0.0 && b == 0.0) || a.to_bits() == b.to_bits(),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return false;
            }
        }
        true
    }

    #[inline(always)]
    fn ingest_one_locked(
        &self,
        st: &mut ViewMutableState,
        span: &Span,
        key_scratch: &mut Vec<u8>,
        budget_mode: RollupBudgetMode,
    ) {
        let lww_key = is_trackable(span).then(|| encode_rollup_lww_key(span));
        let in_ver = span.lww_version();
        let in_del = span.is_lww_deleted();
        let bucket_start_ns = (span.start_ns / self.def.time_bucket_ns) * self.def.time_bucket_ns;
        let allow_equal_ver_replace =
            crate::cluster::apply_level::equal_version_span_replace_active();

        // Latest bucket of the record this span replaces and of the versions that record
        // replaced, if any. Once a record is replaced, every exit below records the new
        // version, so a replay of this version or an older one can never retract the replaced
        // contribution a second time.
        let mut replaced_bucket: Option<u64> = None;
        let where_reads_cost = self.where_reads_cost_usd();
        let incoming_input_hash = if matches!(
            span.cost_provenance,
            crate::model::span::CostProvenance::AutoEstimated
                | crate::model::span::CostProvenance::OmittedLevel2
        ) {
            Some(self.omitted_view_input_hash(span, bucket_start_ns, where_reads_cost, key_scratch))
        } else {
            None
        };
        if let Some(ref lk) = lww_key
            && let Some(prev) = st.seen.get(lk).cloned()
        {
            let incoming_rank = usize::from(allow_equal_ver_replace || in_del);
            if !lww_winner_replaces(
                prev.version,
                prev.is_deleted,
                0,
                in_ver,
                in_del,
                incoming_rank,
            ) {
                return;
            }
            if in_ver == prev.version && in_del && prev.is_deleted {
                return;
            }
            if in_ver == prev.version
                && !in_del
                && !prev.is_deleted
                && self.preview_matches_seen(st, span, bucket_start_ns, &prev, key_scratch)
                && (!self.reads_cost_usd()
                    || !crate::model::span::view_cost_provenance_needs_independence_check(
                        prev.cost_provenance,
                        prev.pricing_hash,
                        span.cost_provenance,
                        incoming_input_hash.unwrap_or(0),
                    ))
            {
                return;
            }
            replaced_bucket = Some(prev.bucket_start_ns.max(prev.reclaim_bucket_ns));
            if !prev.is_deleted && (!prev.contribs.is_empty() || !prev.group_key.is_empty()) {
                st.agg_generation = st.agg_generation.wrapping_add(1);
                let mut remove_group = false;
                if let Some(bmap) = st.buckets.get_mut(&prev.bucket_start_ns)
                    && let Some(entry) = bmap.get_mut(prev.group_key.as_ref())
                {
                    for (acc, &c) in entry.metrics.iter_mut().zip(prev.contribs.iter()) {
                        if !acc.retract_contrib(c) {
                            st.stale_non_retractable = true;
                        }
                    }
                    let all_zero = entry.metrics.iter().all(|m| match m {
                        MetricState::Count(c) => *c == 0,
                        MetricState::Sum(s) => s.abs() < 1e-12,
                        MetricState::Avg { count, .. } => *count == 0,
                        _ => false,
                    });
                    if all_zero {
                        remove_group = true;
                    }
                }
                if remove_group {
                    let mut remove_bucket = false;
                    if let Some(bmap) = st.buckets.get_mut(&prev.bucket_start_ns) {
                        if let Some(removed) = bmap.remove(prev.group_key.as_ref()) {
                            st.active_groups = st.active_groups.saturating_sub(1);
                            st.active_group_bytes =
                                st.active_group_bytes.saturating_sub(removed.approx_bytes);
                            release_tenant_bytes(&self.tenant_budget.used_bytes, removed.approx_bytes);
                        }
                        if bmap.is_empty() {
                            remove_bucket = true;
                        }
                    }
                    if remove_bucket {
                        st.buckets.remove(&prev.bucket_start_ns);
                    }
                }
            }
            if allow_equal_ver_replace
                && in_ver == prev.version
                && !prev.is_deleted
                && where_reads_cost
                && self.has_non_retractable_metric()
                && (matches!(
                    prev.cost_provenance,
                    crate::model::span::CostProvenance::AutoEstimated
                        | crate::model::span::CostProvenance::OmittedLevel2
                        | crate::model::span::CostProvenance::Legacy
                ) || span.replaced_eqver_ambiguous_cost)
            {
                // On a peer with the opposite `auto_cost_estimation` setting, `prev` may have
                // matched or missed the `cost_usd` WHERE filter; keep `stale_non_retractable`
                // identical across replicas (even when an HLL field was empty on the prior row).
                // Gated on `allow_equal_ver_replace` so level-1 apply and level-1 open-time
                // replay preserve exact v1.12.0/dev behavior.
                st.stale_non_retractable = true;
            }
        }
        if replaced_bucket.is_none()
            && allow_equal_ver_replace
            && span.replaced_eqver_ambiguous_cost
            && where_reads_cost
        {
            // Pre-level-2 omitted row that failed this replica's `cost_usd` WHERE filter (leaving
            // no prior seen record here) while passing on a peer with the opposite
            // `auto_cost_estimation` setting: keep `stale_non_retractable` and seen-record
            // promotion identical across replicas.
            if self.has_non_retractable_metric() {
                st.stale_non_retractable = true;
            }
            replaced_bucket = Some(bucket_start_ns);
        }
        // A record without a contribution carries the later of the span's bucket and the
        // replaced record's bucket, so bucket eviction never reclaims it before the
        // contribution it replaced. A record with a contribution keeps the span's bucket for
        // retraction and carries this one as its reclaim bucket.
        let marker_bucket = replaced_bucket.map_or(bucket_start_ns, |b| b.max(bucket_start_ns));

        if in_del {
            if let Some(lk) = lww_key {
                st.insert_seen(
                    lk,
                    RollupSeenRecord::without_contribution(in_ver, true, marker_bucket),
                );
            }
            return;
        }

        let pricing_hash = incoming_input_hash;
        for f in &self.filters {
            if !f.matches(span) {
                let record_filtered = replaced_bucket.is_some()
                    || in_ver > 0
                    || (where_reads_cost
                        && matches!(
                            span.cost_provenance,
                            crate::model::span::CostProvenance::AutoEstimated
                                | crate::model::span::CostProvenance::OmittedLevel2
                        ));
                if record_filtered && let Some(lk) = lww_key {
                    st.insert_seen(
                        lk,
                        RollupSeenRecord::without_contribution_with_cost_meta(
                            in_ver,
                            false,
                            marker_bucket,
                            span.cost_provenance,
                            pricing_hash,
                        ),
                    );
                }
                return;
            }
        }
        // If retention has already expired buckets before `retained_from_bucket_ns`, drop late
        // keys silently without poisoning `cardinality_overflow_drops`.
        if let Some(rf) = st.retained_from_bucket_ns
            && bucket_start_ns < rf
        {
            keep_replacement(st, &lww_key, replaced_bucket, in_ver, marker_bucket);
            return;
        }
        self.encode_group_key(span, key_scratch);

        if let Some(bucket_map) = st.buckets.get_mut(&bucket_start_ns)
            && let Some(shared_key) = bucket_map
                .get_key_value(key_scratch.as_slice())
                .map(|(k, _)| Arc::clone(k))
            && let Some(entry) = bucket_map.get_mut(key_scratch.as_slice())
        {
            let mut contribs = Vec::with_capacity(self.metrics.len());
            for (acc, cm) in entry.metrics.iter_mut().zip(self.metrics.iter()) {
                contribs.push(acc.update_returning_contrib(cm, span));
            }
            if let Some(lk) = lww_key {
                st.insert_seen(
                    lk,
                    RollupSeenRecord {
                        version: in_ver,
                        is_deleted: false,
                        cost_provenance: span.cost_provenance,
                        pricing_hash,
                        bucket_start_ns,
                        group_key: shared_key,
                        contribs,
                        reclaim_bucket_ns: marker_bucket,
                    },
                );
            }
            st.agg_generation = st.agg_generation.wrapping_add(1);
            st.ingested_spans = st.ingested_spans.saturating_add(1);
            return;
        }

        let new_entry_bytes = estimate_group_entry_bytes_from_parts(
            key_scratch.len(),
            self.dim_extractors.len(),
            self.metrics.len(),
            self.hll_metric_count,
        );

        let enforce_view_bytes = budget_mode.enforce_view_bytes();
        let enforce_tenant_bytes = budget_mode.enforce_tenant_bytes();
        let view_limit = self.max_group_bytes.load(Ordering::Acquire);
        let tenant_limit = self.tenant_budget.limit_bytes.load(Ordering::Acquire);
        let tenant_views = self.tenant_budget.view_count.load(Ordering::Acquire).max(1);
        let fair_share = tenant_limit / tenant_views;

        // New `(time_bucket, group_key)` — enforce bounded rolling retention by evicting
        // oldest time buckets before counting an overflow drop. The tenant-level limit never
        // evicts from or marks overflow on a view that stays at or below its fair share.
        let mut evicted_rf: Option<u64> = None;
        while (st.active_groups >= self.def.max_groups_per_view
            || (enforce_view_bytes
                && st.active_group_bytes.saturating_add(new_entry_bytes) > view_limit)
            || (enforce_tenant_bytes
                && st.active_group_bytes.saturating_add(new_entry_bytes) > fair_share
                && self
                    .tenant_budget
                    .used_bytes
                    .load(Ordering::Relaxed)
                    .saturating_add(new_entry_bytes)
                    > tenant_limit))
            && st.buckets.len() > 1
        {
            let Some((&oldest_ts, _)) = st.buckets.first_key_value() else {
                break;
            };
            if oldest_ts > bucket_start_ns {
                if let Some(rf) = evicted_rf
                    && st.hot_seen_bytes >= 1024 * 1024
                {
                    st.clear_evicted_seen_payloads(rf);
                }
                // Late key older than all retained buckets -> drop without overflow drop.
                keep_replacement(st, &lww_key, replaced_bucket, in_ver, marker_bucket);
                return;
            }
            if let Some((_, evicted_map)) = st.buckets.pop_first() {
                st.agg_generation = st.agg_generation.wrapping_add(1);
                st.active_groups = st.active_groups.saturating_sub(evicted_map.len());
                let evicted_bytes: usize = evicted_map.values().map(|e| e.approx_bytes).sum();
                st.active_group_bytes = st.active_group_bytes.saturating_sub(evicted_bytes);
                release_tenant_bytes(&self.tenant_budget.used_bytes, evicted_bytes);
                let new_rf = oldest_ts.saturating_add(self.def.time_bucket_ns);
                let updated_rf = st
                    .retained_from_bucket_ns
                    .map_or(new_rf, |cur| cur.max(new_rf));
                st.retained_from_bucket_ns = Some(updated_rf);
                evicted_rf = Some(updated_rf);
            }
            if oldest_ts == bucket_start_ns {
                if let Some(rf) = evicted_rf
                    && st.hot_seen_bytes >= 1024 * 1024
                {
                    st.clear_evicted_seen_payloads(rf);
                }
                // Late key targeted the oldest bucket while full with multiple buckets:
                // oldest bucket was expired cleanly; drop the late key without overflow poison.
                keep_replacement(st, &lww_key, replaced_bucket, in_ver, marker_bucket);
                return;
            }
        }
        // Records of evicted buckets keep their LWW version metadata until a full run merge
        // reclaims them, while clearing their large payloads once after the eviction burst bounds
        // hot memory in a single pass.
        if let Some(rf) = evicted_rf
            && st.hot_seen_bytes >= 1024 * 1024
        {
            st.clear_evicted_seen_payloads(rf);
        }
        let exceeds_view = st.active_groups >= self.def.max_groups_per_view
            || (enforce_view_bytes
                && st.active_group_bytes.saturating_add(new_entry_bytes) > view_limit);
        let over_fair_share = st.active_group_bytes.saturating_add(new_entry_bytes) > fair_share;
        let tenant_reserved = if exceeds_view {
            false
        } else if enforce_tenant_bytes && over_fair_share {
            try_reserve_tenant_bytes(
                &self.tenant_budget.used_bytes,
                new_entry_bytes,
                tenant_limit,
            )
        } else {
            self.tenant_budget
                .used_bytes
                .fetch_add(new_entry_bytes, Ordering::AcqRel);
            true
        };
        if exceeds_view || !tenant_reserved {
            // Group count, view byte budget, or per-tenant byte budget reached -> overflow drop.
            st.cardinality_overflow_drops = st.cardinality_overflow_drops.saturating_add(1);
            keep_replacement(st, &lww_key, replaced_bucket, in_ver, marker_bucket);
            return;
        }

        let dims: Vec<String> = self
            .dim_extractors
            .iter()
            .map(|e| {
                let raw_val = e.extract(span);
                truncate_dim_utf8(raw_val.as_ref(), MAX_DIM_VALUE_BYTES).to_string()
            })
            .collect();
        let mut metrics: Vec<MetricState> =
            self.metrics.iter().map(CompiledMetric::init_state).collect();
        let mut contribs = Vec::with_capacity(self.metrics.len());
        for (acc, cm) in metrics.iter_mut().zip(self.metrics.iter()) {
            contribs.push(acc.update_returning_contrib(cm, span));
        }
        let key_arc: Arc<[u8]> = Arc::from(key_scratch.as_slice());
        st.buckets.entry(bucket_start_ns).or_default().insert(
            Arc::clone(&key_arc),
            RollupGroupEntry {
                dims,
                metrics,
                approx_bytes: new_entry_bytes,
            },
        );
        if let Some(lk) = lww_key {
            st.insert_seen(
                lk,
                RollupSeenRecord {
                    version: in_ver,
                    is_deleted: false,
                    cost_provenance: span.cost_provenance,
                    pricing_hash,
                    bucket_start_ns,
                    group_key: key_arc,
                    contribs,
                    reclaim_bucket_ns: marker_bucket,
                },
            );
        }
        st.agg_generation = st.agg_generation.wrapping_add(1);
        st.active_groups = st.active_groups.saturating_add(1);
        st.active_group_bytes = st.active_group_bytes.saturating_add(new_entry_bytes);
        st.ingested_spans = st.ingested_spans.saturating_add(1);
    }

    fn mark_records_unreadable(&self, st: &mut ViewMutableState, err: &DbError) {
        if !st.records_unreadable {
            eprintln!(
                "[trajectdb] rollup view '{}' cannot read its per-span records; its reads fail until it is dropped and recreated: {err}",
                self.def.name
            );
        }
        st.records_unreadable = true;
    }

    /// Load the run records of the trackable `spans` into memory while the caller holds the
    /// state write lock. A run that cannot be read marks the view unreadable; it never fails
    /// the caller, so ingest and replicated apply are not affected.
    fn resolve_records_locked<'a>(
        &self,
        st: &mut ViewMutableState,
        spans: impl Iterator<Item = &'a Span>,
        kr: Option<&KeyRing>,
    ) {
        if !st.seen.has_runs() || st.records_unreadable {
            return;
        }
        let keys = spans.filter(|s| is_trackable(s)).map(encode_rollup_lww_key);
        match st.seen.lookup(keys).read::<RollupSeenRecord>(kr) {
            Ok(found) => {
                st.seen.promote(found);
                st.recompute_hot_seen_bytes();
            }
            Err(e) => self.mark_records_unreadable(st, &e),
        }
    }

    /// Ingest `spans`, reading the run records they need before taking the state write lock.
    /// Returns whether the view's hot records crossed a multiple of
    /// [`ROLLUP_RECORD_SPILL_THRESHOLD`], so the caller should save early.
    fn ingest_slice(&self, spans: &[&Span], kr: Option<&KeyRing>) -> Result<bool> {
        self.ingest_slice_with_budget(spans, kr, RollupBudgetMode::for_current_thread())
    }

    fn ingest_slice_with_budget(
        &self,
        spans: &[&Span],
        kr: Option<&KeyRing>,
        budget_mode: RollupBudgetMode,
    ) -> Result<bool> {
        let mut prefetched = None;
        {
            let st = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if st.seen.has_runs() && !st.records_unreadable {
                let keys = spans
                    .iter()
                    .filter(|s| is_trackable(s))
                    .map(|s| encode_rollup_lww_key(s));
                let lookup = st.seen.lookup(keys);
                let epoch = st.seen.epoch();
                drop(st);
                prefetched = Some((epoch, lookup.read::<RollupSeenRecord>(kr)));
            }
        }
        let mut st = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let hot_before = st.seen.hot_len();
        let hot_bytes_before = st.hot_seen_bytes;
        match prefetched {
            Some((epoch, read)) if epoch == st.seen.epoch() => match read {
                Ok(found) => {
                    st.seen.promote(found);
                    st.recompute_hot_seen_bytes();
                }
                Err(e) => self.mark_records_unreadable(&mut st, &e),
            },
            // No runs were read, or a save moved records between runs and memory while they
            // were read: resolve against the current runs.
            _ => self.resolve_records_locked(&mut st, spans.iter().copied(), kr),
        }
        let mut scratch = Vec::with_capacity(64);
        for &sp in spans {
            self.ingest_one_locked(&mut st, sp, &mut scratch, budget_mode);
        }
        // Ask once per threshold crossed, so a failing save is not retried on every batch.
        // Trigger spill on both hot record count and hot record bytes (independent of active
        // group bytes, so rolling small-group views with large keys still spill promptly).
        let hot_after = st.seen.hot_len();
        let hot_bytes_after = st.hot_seen_bytes;
        let count_crossed = hot_after / ROLLUP_RECORD_SPILL_THRESHOLD
            > hot_before / ROLLUP_RECORD_SPILL_THRESHOLD;
        let bytes_crossed =
            hot_bytes_after / MAX_INLINE_RECORD_BYTES > hot_bytes_before / MAX_INLINE_RECORD_BYTES;
        Ok(count_crossed || bytes_crossed)
    }
}

/// Keep the version of a span on an exit that adds no contribution — both when it replaced
/// a previous record (so a replay never retracts the replaced contribution a second time)
/// and when an explicit LWW version (`version > 0`) arrives before an older version that
/// would otherwise match the view.
fn keep_replacement(
    st: &mut ViewMutableState,
    lww_key: &Option<Vec<u8>>,
    replaced_bucket: Option<u64>,
    version: u64,
    bucket_start_ns: u64,
) {
    if (replaced_bucket.is_some() || version > 0)
        && let Some(lk) = lww_key
    {
        st.insert_seen(
            lk.clone(),
            RollupSeenRecord::without_contribution(version, false, bucket_start_ns),
        );
    }
}

/// One encoding pass of a rollup snapshot.
struct SnapshotPass {
    raw: Vec<u8>,
    /// Record runs the snapshot lists.
    listed_runs: HashSet<PathBuf>,
    /// Bytes of records kept inline.
    inline_bytes: usize,
    /// Aggregate pages the snapshot lists.
    listed_pages: HashSet<PathBuf>,
}

/// The aggregate pages (`ra<id>.<seq>.tagp` in [`rollup_record_runs_dir`]) that hold the
/// buckets of a view whose buckets did not fit the snapshot.
#[derive(Debug, Clone)]
struct AggregatePages {
    id: u64,
    /// Sequences of the pages, in bucket order.
    seqs: Vec<u64>,
    /// Sequence of the next page written for this view; never reused.
    next_seq: u64,
    /// Whether the pages were written under a key ring.
    encrypted: bool,
    /// Directory the pages were written to.
    dir: PathBuf,
    /// The view's bucket generation the pages hold (see `ViewMutableState::agg_generation`).
    generation: u64,
}

/// Where one view's buckets go in a snapshot.
enum AggPlacement {
    /// Inline in the snapshot.
    Inline,
    /// In the pages listed before, which still hold the current buckets.
    Reuse(AggregatePages),
    /// In new pages: the pages to install once written, the first new sequence, and the
    /// page payloads.
    Write(AggregatePages, u64, Vec<Vec<u8>>),
}

fn agg_page_file_name(id: u64, seq: u64) -> String {
    format!("ra{id}.{seq}{AGG_PAGE_SUFFIX}")
}

/// The view id of an aggregate page file name (`ra<id>.<seq>.tagp`).
fn parse_agg_page_id(fname: &str) -> Option<u64> {
    let (name, seq) = fname.strip_suffix(AGG_PAGE_SUFFIX)?.split_once('.')?;
    seq.parse::<u64>().ok()?;
    name.strip_prefix("ra")?.parse().ok()
}

/// Binds a page to its view id and sequence, so a page cannot be read in place of another.
fn agg_page_aad(id: u64, seq: u64) -> Vec<u8> {
    format!("trajectdb.streaming.incremental_mv_page.v1:{id}:{seq}").into_bytes()
}

/// One group entry in the snapshot layout: the dimensions, then the metric states.
fn encode_group_entry(out: &mut Vec<u8>, entry: &RollupGroupEntry) -> Result<()> {
    out.extend_from_slice(&(entry.dims.len() as u32).to_le_bytes());
    for d in &entry.dims {
        write_len_bytes(out, d.as_bytes())?;
    }
    out.extend_from_slice(&(entry.metrics.len() as u32).to_le_bytes());
    for m in &entry.metrics {
        m.encode_bin(out);
    }
    Ok(())
}

/// A view's buckets in the snapshot's inline layout: the bucket count, then each bucket's
/// start, entry count and entries. Returns `None` once the encoding passes `room` bytes.
fn encode_inline_buckets(
    buckets: &BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>>,
    room: usize,
) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(&(buckets.len() as u32).to_le_bytes());
    for (&bucket_ts, bucket_map) in buckets {
        out.extend_from_slice(&bucket_ts.to_le_bytes());
        out.extend_from_slice(&(bucket_map.len() as u32).to_le_bytes());
        for entry in bucket_map.values() {
            encode_group_entry(&mut out, entry)?;
            if out.len() > room {
                return Ok(None);
            }
        }
    }
    Ok((out.len() <= room).then_some(out))
}

/// A view's buckets as aggregate page payloads. Each payload is a chunk count followed by
/// chunks of a bucket start, an entry count and entries in the inline layout. A payload stays
/// within `page_max` bytes unless a single entry is larger, and a bucket may continue in the
/// next payload.
fn encode_aggregate_pages(
    buckets: &BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>>,
    page_max: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut pages = Vec::new();
    let mut page: Vec<u8> = 0u32.to_le_bytes().to_vec();
    let mut chunks = 0u32;
    let mut entry_bytes = Vec::new();
    for (&bucket_ts, bucket_map) in buckets {
        // Position of the open chunk's entry count, and the entries in it so far.
        let mut open: Option<(usize, u32)> = None;
        for entry in bucket_map.values() {
            entry_bytes.clear();
            encode_group_entry(&mut entry_bytes, entry)?;
            let header = if open.is_none() { 12 } else { 0 };
            if chunks > 0 && page.len() + header + entry_bytes.len() > page_max {
                close_agg_chunk(&mut page, &mut open);
                page[..4].copy_from_slice(&chunks.to_le_bytes());
                pages.push(std::mem::replace(&mut page, 0u32.to_le_bytes().to_vec()));
                chunks = 0;
            }
            if open.is_none() {
                page.extend_from_slice(&bucket_ts.to_le_bytes());
                open = Some((page.len(), 0));
                page.extend_from_slice(&0u32.to_le_bytes());
                chunks += 1;
            }
            page.extend_from_slice(&entry_bytes);
            if let Some((_, entries)) = open.as_mut() {
                *entries += 1;
            }
        }
        close_agg_chunk(&mut page, &mut open);
    }
    if chunks > 0 {
        page[..4].copy_from_slice(&chunks.to_le_bytes());
        pages.push(page);
    }
    Ok(pages)
}

/// Write the entry count of the open chunk, if any, and close it.
fn close_agg_chunk(page: &mut [u8], open: &mut Option<(usize, u32)>) {
    if let Some((at, entries)) = open.take() {
        page[at..at + 4].copy_from_slice(&entries.to_le_bytes());
    }
}

/// Decode one group entry of `view` written by [`encode_group_entry`].
fn decode_group_entry(
    raw: &[u8],
    pos: &mut usize,
    view: &CompiledRollupView,
) -> Result<RollupGroupEntry> {
    let dim_count = read_u32_le(raw, pos)? as usize;
    if dim_count != view.def.group_by_fields.len() {
        return Err(DbError::Corruption(
            "rollup aggregate page dimension count mismatch".into(),
        ));
    }
    let mut dims = Vec::with_capacity(dim_count);
    for _ in 0..dim_count {
        let d = read_len_bytes(raw, pos)?;
        if d.len() > MAX_DIM_VALUE_BYTES {
            return Err(DbError::Corruption(format!(
                "rollup aggregate page dimension length {} exceeds cap {MAX_DIM_VALUE_BYTES}",
                d.len()
            )));
        }
        let s = std::str::from_utf8(d).map_err(|e| {
            DbError::Corruption(format!("invalid UTF-8 in rollup aggregate page dimension: {e}"))
        })?;
        dims.push(s.to_string());
    }
    let met_count = read_u32_le(raw, pos)? as usize;
    if met_count != view.def.metrics.len() {
        return Err(DbError::Corruption(
            "rollup aggregate page metric count mismatch".into(),
        ));
    }
    let mut metrics = Vec::with_capacity(met_count);
    for spec in &view.def.metrics {
        let ms = MetricState::decode_bin(raw, pos)?;
        if !ms.matches_spec(spec) {
            return Err(DbError::Corruption(format!(
                "rollup aggregate page metric variant mismatch for view '{}'",
                view.def.name
            )));
        }
        metrics.push(ms);
    }
    Ok(RollupGroupEntry {
        dims,
        metrics,
        approx_bytes: 0,
    })
}

/// Merge the buckets of one aggregate page payload of `view` into `buckets`. `groups` counts
/// the groups decoded so far across the view's pages; decoding fails as soon as it would pass
/// the view's `max_groups_per_view`, as the inline loader does.
fn decode_aggregate_page(
    raw: &[u8],
    view: &CompiledRollupView,
    buckets: &mut BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>>,
    groups: &mut usize,
    decoded_bytes: &mut usize,
) -> Result<()> {
    let mut pos = 0usize;
    let chunks = read_u32_le(raw, &mut pos)? as usize;
    let mut key_scratch = Vec::with_capacity(64);
    for _ in 0..chunks {
        let bucket_ts = read_u64_le(raw, &mut pos)?;
        let entry_count = read_u32_le(raw, &mut pos)? as usize;
        if entry_count > MAX_SNAPSHOT_GROUPS_PER_BUCKET {
            return Err(DbError::Corruption(format!(
                "rollup aggregate page entry_count {entry_count} exceeds cap"
            )));
        }
        if !buckets.contains_key(&bucket_ts) && buckets.len() >= MAX_SNAPSHOT_BUCKETS_PER_VIEW {
            return Err(DbError::Corruption(
                "rollup aggregate pages exceed the bucket cap".into(),
            ));
        }
        let map = buckets.entry(bucket_ts).or_default();
        for _ in 0..entry_count {
            let mut entry = decode_group_entry(raw, &mut pos, view)?;
            if *groups >= view.def.max_groups_per_view {
                return Err(DbError::Corruption(format!(
                    "rollup aggregate pages of view '{}' hold more than max_groups_per_view ({}) groups",
                    view.def.name, view.def.max_groups_per_view
                )));
            }
            CompiledRollupView::encode_group_key_from_dims(&entry.dims, &mut key_scratch);
            let entry_bytes =
                estimate_group_entry_bytes(key_scratch.len(), &entry.dims, &entry.metrics);
            entry.approx_bytes = entry_bytes;
            if map.insert(Arc::from(key_scratch.as_slice()), entry).is_some() {
                return Err(DbError::Corruption(format!(
                    "duplicate group in bucket {bucket_ts} of rollup view '{}' aggregate pages",
                    view.def.name
                )));
            }
            *groups += 1;
            *decoded_bytes = decoded_bytes.saturating_add(entry_bytes);
        }
    }
    if pos != raw.len() {
        return Err(DbError::Corruption(
            "trailing bytes in rollup aggregate page".into(),
        ));
    }
    Ok(())
}

/// Write `payloads` as the pages `ra<id>.<first_seq + i>.tagp` in `dir`, each synced before
/// this returns. Returns their sequences. On a failure the pages this call already wrote,
/// which nothing lists, are removed before the error is returned.
fn write_aggregate_pages(
    dir: &Path,
    id: u64,
    first_seq: u64,
    payloads: &[Vec<u8>],
    keyring: Option<&KeyRing>,
) -> Result<Vec<u64>> {
    let mut seqs = Vec::with_capacity(payloads.len());
    for (i, payload) in payloads.iter().enumerate() {
        let seq = first_seq + i as u64;
        let written = save_sealed_envelope(
            &dir.join(agg_page_file_name(id, seq)),
            AGG_PAGE_MAGIC,
            &agg_page_aad(id, seq),
            payload,
            keyring,
            false,
        );
        if let Err(e) = written {
            remove_agg_page_files(dir, id, &seqs);
            return Err(e);
        }
        seqs.push(seq);
    }
    Ok(seqs)
}

/// Remove the aggregate pages `ra<id>.<seq>.tagp` in `dir` for `seqs`, which no snapshot on
/// disk lists. A page that cannot be removed is logged; the next successful save removes it.
fn remove_agg_page_files(dir: &Path, id: u64, seqs: &[u64]) {
    for &seq in seqs {
        let name = agg_page_file_name(id, seq);
        match std::fs::remove_file(dir.join(&name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("[trajectdb] rollup aggregate page {name} cleanup deferred: {e}"),
        }
    }
}

/// New aggregate pages a save wrote and installed for one view before its snapshot was in
/// place.
struct AggPageWrite {
    view: Arc<CompiledRollupView>,
    /// The pages the view listed before this save wrote any: the ones the snapshot on disk
    /// lists, if any.
    previous: Option<AggregatePages>,
    installed: AggregatePages,
}

/// Undo the page writes of a save that failed before its snapshot was in place, newest
/// first: each view lists its earlier pages again and the new page files are removed, so
/// saves that keep failing leave no page files behind. The view's next page sequence stays
/// past the removed pages, so a sequence is still never reused.
fn roll_back_agg_page_writes(writes: Vec<AggPageWrite>) {
    for w in writes.into_iter().rev() {
        if let Ok(mut st) = w.view.state.write()
            && let Some(next_seq) = st
                .agg_pages
                .as_ref()
                .filter(|p| {
                    p.id == w.installed.id
                        && p.seqs == w.installed.seqs
                        && p.dir == w.installed.dir
                })
                .map(|p| p.next_seq)
        {
            st.agg_pages = w.previous.map(|mut p| {
                p.next_seq = p.next_seq.max(next_seq);
                p
            });
        }
        remove_agg_page_files(&w.installed.dir, w.installed.id, &w.installed.seqs);
    }
}

/// Load the aggregate pages a snapshot lists for `view` into its state. A page that is
/// missing, damaged or cannot be decrypted never fails the load: the view keeps no buckets and
/// refuses reads until it is rebuilt from stored spans.
fn load_view_aggregate_pages(
    view: &CompiledRollupView,
    dir: &Path,
    id: u64,
    next_seq: u64,
    seqs: Vec<u64>,
    keyring: Option<&KeyRing>,
) -> Result<()> {
    let mut buckets: BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>> = BTreeMap::new();
    let mut failed: Option<DbError> = None;
    // Groups decoded so far, so a damaged page set fails at the group cap, not after every
    // page is held in memory.
    let mut decoded_groups = 0usize;
    let mut decoded_bytes = 0usize;
    for &seq in &seqs {
        let loaded = load_sealed_envelope(
            &dir.join(agg_page_file_name(id, seq)),
            AGG_PAGE_MAGIC,
            &agg_page_aad(id, seq),
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )
        .and_then(|raw| {
            decode_aggregate_page(
                &raw,
                view,
                &mut buckets,
                &mut decoded_groups,
                &mut decoded_bytes,
            )
        });
        if let Err(e) = loaded {
            failed = Some(e);
            break;
        }
    }
    let groups: usize = buckets.values().map(HashMap::len).sum();
    if failed.is_none() && groups > view.def.max_groups_per_view {
        failed = Some(DbError::Corruption(format!(
            "rollup aggregate pages hold {groups} groups, above max_groups_per_view ({})",
            view.def.max_groups_per_view
        )));
    }
    let mut st = view
        .state
        .write()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
    let prev_bytes = std::mem::take(&mut st.active_group_bytes);
    release_tenant_bytes(&view.tenant_budget.used_bytes, prev_bytes);
    if failed.is_none() {
        view.max_group_bytes
            .fetch_max(decoded_bytes, Ordering::AcqRel);
        let tenant_total = view
            .tenant_budget
            .used_bytes
            .fetch_add(decoded_bytes, Ordering::AcqRel)
            .saturating_add(decoded_bytes);
        view.tenant_budget
            .limit_bytes
            .fetch_max(tenant_total, Ordering::AcqRel);
    }
    match failed {
        None => {
            let generation = st.agg_generation;
            st.buckets = buckets;
            st.active_groups = groups;
            st.active_group_bytes = decoded_bytes;
            st.agg_pages = Some(AggregatePages {
                id,
                seqs,
                next_seq,
                encrypted: keyring.is_some(),
                dir: dir.to_path_buf(),
                generation,
            });
        }
        Some(e) => {
            eprintln!(
                "[trajectdb] rollup view '{}' cannot read its aggregate pages; its reads fail until it is rebuilt from stored spans: {e}",
                view.def.name
            );
            st.buckets = BTreeMap::new();
            st.active_groups = 0;
            st.active_group_bytes = 0;
            st.needs_rebuild = true;
        }
    }
    Ok(())
}

/// Remove the aggregate pages in `dir` that `keep` does not list, and temporary page files
/// that an interrupted write left behind.
fn remove_unlisted_agg_pages(dir: &Path, keep: &HashSet<PathBuf>) -> Result<()> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(DbError::Io(e)),
    };
    for entry in rd {
        let path = entry?.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_page = parse_agg_page_id(fname).is_some();
        let is_tmp =
            fname.starts_with('.') && fname.contains(AGG_PAGE_SUFFIX) && fname.ends_with(".tmp");
        if (is_page || is_tmp) && !keep.contains(&path) {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(DbError::Io(e)),
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct ViewRegistry {
    /// Keyed by `(tenant_id, view_name)` for airtight tenant isolation.
    views: BTreeMap<(String, String), Arc<CompiledRollupView>>,
    /// Tenant -> list of views owned by that tenant for O(1) ingest dispatch.
    by_tenant: HashMap<String, Vec<Arc<CompiledRollupView>>>,
    /// Shared per-tenant byte accounting, upgrade-safe limit, and active view count.
    tenant_budgets: HashMap<String, Arc<TenantBudget>>,
}

impl ViewRegistry {
    fn tenant_budget(&mut self, tenant_id: &str) -> Arc<TenantBudget> {
        Arc::clone(
            self.tenant_budgets
                .entry(tenant_id.to_string())
                .or_insert_with(|| Arc::new(TenantBudget::new())),
        )
    }
}

/// True O(1) Incremental Rollup Materialized View Engine (`AggregatingMergeTree` / `SummingMergeTree`).
pub struct IncrementalRollupEngine {
    registry: RwLock<ViewRegistry>,
    /// Serializes saves, so a save never removes a run another save is about to list.
    save_lock: Mutex<()>,
    /// Key ring of the last load or save, used to read encrypted record runs during ingest.
    record_key_ring: RwLock<Option<KeyRing>>,
    /// Next id for a view's record runs. Never reuses an id of a run file found on disk.
    next_records_id: std::sync::atomic::AtomicU64,
    /// Set by ingest when a view holds [`ROLLUP_RECORD_SPILL_THRESHOLD`] hot records.
    record_spill_wanted: std::sync::atomic::AtomicBool,
    /// Views whose entry in the view index must carry `needs_rebuild`: their saved snapshot
    /// may miss updates whose write-ahead log was pruned.
    rebuild_marks: Mutex<BTreeSet<(String, String)>>,
    /// Set while the view index durably marks every view for rebuild, so a flush may prune the
    /// write-ahead log although the rollup snapshot is not saved.
    wal_prune_released: std::sync::atomic::AtomicBool,
    /// Times the write-ahead log bound released unsaved batches for pruning.
    wal_bound_releases: std::sync::atomic::AtomicU64,
    /// Views dropped at load because their `CREATE ROLLUP VIEW` never finished.
    abandoned_backfills: Mutex<Vec<(String, String)>>,
    /// Calls of [`Self::save_snapshot`] that returned an error.
    save_failures: std::sync::atomic::AtomicU64,
    /// Aggregate pages written by the save in progress, which no snapshot on disk lists yet.
    /// Only a save, under `save_lock`, touches it.
    agg_page_writes: Mutex<Vec<AggPageWrite>>,
    /// Whether a save hashes the snapshot file it wrote ([`Self::set_track_saved_hash`]).
    track_saved_hash: std::sync::atomic::AtomicBool,
    /// The hash of the snapshot file the last save wrote, or the one a restore seeded
    /// ([`Self::seed_saved_snapshot_hash`]). Cleared when a save starts, so it never names a
    /// file that a later save replaced. Written only under `save_lock`.
    last_saved_hash: Mutex<Option<SavedSnapshotHash>>,
    /// Persisted Multi-Raft apply level of the owning shard (`u32::MAX` = standalone / none).
    /// Set at open before WAL replay and updated whenever the shard adopts a higher level so
    /// open-time replay, rebuilds, erasure rebuilds, and snapshot install match live apply limits.
    shard_apply_level: std::sync::atomic::AtomicU32,
}

/// A rollup view in the filling state, from [`IncrementalRollupEngine::begin_backfill`] or
/// [`IncrementalRollupEngine::begin_rebuilds`].
pub(crate) struct RollupBackfill {
    view: Arc<CompiledRollupView>,
}

impl RollupBackfill {
    pub(crate) fn tenant_id(&self) -> &str {
        &self.view.def.tenant_id
    }

    pub(crate) fn name(&self) -> &str {
        &self.view.def.name
    }

    /// Whether the view reads attribute `key` by name. Scope attributes are checked by the
    /// caller.
    pub(crate) fn reads_attribute(&self, key: &str) -> bool {
        self.view.reads_attribute(key)
    }

    /// Per-span records the view holds in memory.
    #[cfg(test)]
    pub(crate) fn hot_records(&self) -> usize {
        self.view.state.read().map_or(0, |st| st.seen.hot_len())
    }
}

impl Default for IncrementalRollupEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalRollupEngine {
    pub fn new() -> Self {
        Self::with_registry(ViewRegistry::default(), None, 1)
    }

    fn with_registry(registry: ViewRegistry, kr: Option<KeyRing>, next_records_id: u64) -> Self {
        Self {
            registry: RwLock::new(registry),
            save_lock: Mutex::new(()),
            record_key_ring: RwLock::new(kr),
            next_records_id: std::sync::atomic::AtomicU64::new(next_records_id.max(1)),
            record_spill_wanted: std::sync::atomic::AtomicBool::new(false),
            rebuild_marks: Mutex::new(BTreeSet::new()),
            wal_prune_released: std::sync::atomic::AtomicBool::new(false),
            wal_bound_releases: std::sync::atomic::AtomicU64::new(0),
            abandoned_backfills: Mutex::new(Vec::new()),
            save_failures: std::sync::atomic::AtomicU64::new(0),
            agg_page_writes: Mutex::new(Vec::new()),
            track_saved_hash: std::sync::atomic::AtomicBool::new(false),
            last_saved_hash: Mutex::new(None),
            shard_apply_level: std::sync::atomic::AtomicU32::new(u32::MAX),
        }
    }

    /// Record the owning Multi-Raft shard's persisted apply level (`None` for standalone).
    pub(crate) fn set_shard_apply_level(&self, level: Option<u32>) {
        self.shard_apply_level
            .store(level.unwrap_or(u32::MAX), Ordering::Release);
    }

    /// Return the owning Multi-Raft shard's persisted apply level, or `None` for standalone.
    #[inline]
    pub(crate) fn shard_apply_level(&self) -> Option<u32> {
        let v = self.shard_apply_level.load(Ordering::Acquire);
        (v != u32::MAX).then_some(v)
    }

    /// Resolve the active rollup memory-budget mode for this engine.
    #[inline]
    pub(crate) fn budget_mode(&self) -> RollupBudgetMode {
        RollupBudgetMode::resolve(self.shard_apply_level())
    }

    /// Make every later save hash the snapshot file it writes, for
    /// [`Self::saved_snapshot_hash`]. Stateless S3 mode turns this on, because its catalog
    /// bundle lists the snapshot file by hash. Off by default, so local saves do not read the
    /// file back.
    pub fn set_track_saved_hash(&self, on: bool) {
        self.track_saved_hash
            .store(on, std::sync::atomic::Ordering::Release);
    }

    /// The hash of the snapshot file the last save wrote, with the size and modification
    /// time it had then, or `None` when the last save failed, did not hash the file, or
    /// tracking is off. Call it only inside [`Self::with_saves_paused`], so no save replaces
    /// the file between this call and the caller's use of the file. The caller must still
    /// check that the file has the recorded size and modification time.
    pub fn saved_snapshot_hash(&self) -> Option<SavedSnapshotHash> {
        self.last_saved_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Record `saved` as the hash of the snapshot file when no save has recorded one, as
    /// after a restore that checked the file's bytes against that hash. A hash a save
    /// recorded is never replaced. Takes the save lock, so never call it inside
    /// [`Self::with_saves_paused`].
    pub(crate) fn seed_saved_snapshot_hash(&self, saved: SavedSnapshotHash) -> Result<()> {
        let _save = self
            .save_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut last = self
            .last_saved_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_none() {
            *last = Some(saved);
        }
        Ok(())
    }

    fn record_key_ring(&self) -> Option<KeyRing> {
        self.record_key_ring.read().ok().and_then(|kr| kr.clone())
    }

    /// Whether a view holds enough in-memory per-span records that the caller should save
    /// the snapshot early, which moves them to an on-disk run.
    pub fn record_spill_wanted(&self) -> bool {
        self.record_spill_wanted
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Run `f` while no snapshot save runs, so `f` reads a snapshot file and the record runs
    /// it lists as one consistent set: a save replaces the file and removes the runs it no
    /// longer lists.
    pub fn with_saves_paused<T>(&self, f: impl FnOnce() -> T) -> Result<T> {
        let _save = self
            .save_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(f())
    }

    /// Register `def` in the filling state for `CREATE ROLLUP VIEW`. Live batches feed it at
    /// once and its reads fail until [`Self::finish_backfill`]. The caller registers it while
    /// it excludes span writers and pins the stored spans it then fills from, so every
    /// committed batch is either in that snapshot or fed live. Both reach the view through
    /// the per-span records, so a span seen by both is counted once.
    pub(crate) fn begin_backfill(&self, def: RollupViewDef) -> Result<RollupBackfill> {
        let view = self.register_view(def, true)?;
        Ok(RollupBackfill { view })
    }

    /// Replace every view whose totals need a rebuild with an empty view in the filling
    /// state, keeping its definition. The caller holds the same exclusion and snapshot as for
    /// [`Self::begin_backfill`].
    pub(crate) fn begin_rebuilds(&self) -> Result<Vec<RollupBackfill>> {
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let stale: Vec<((String, String), Arc<CompiledRollupView>)> = reg
            .views
            .iter()
            .filter(|(_, v)| v.state.read().is_ok_and(|st| st.needs_rebuild))
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        let mut out = Vec::with_capacity(stale.len());
        for (key, old) in stale {
            let budget = reg.tenant_budget(&key.0);
            let old_view_limit = old.max_group_bytes.load(Ordering::Acquire);
            old.clear_buckets_and_release_budget();
            let fresh = Arc::new(CompiledRollupView::new_with_budget(old.def.clone(), budget));
            fresh
                .max_group_bytes
                .fetch_max(old_view_limit, Ordering::AcqRel);
            {
                let mut st = fresh
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.backfilling = true;
                st.needs_rebuild = true;
            }
            if let Some(list) = reg.by_tenant.get_mut(&key.0) {
                for v in list.iter_mut() {
                    if Arc::ptr_eq(v, &old) {
                        *v = Arc::clone(&fresh);
                    }
                }
            }
            reg.views.insert(key, Arc::clone(&fresh));
            out.push(RollupBackfill { view: fresh });
        }
        Ok(out)
    }

    /// Feed one batch of stored winning spans to a view being filled. The view's state lock
    /// is held for this batch only, so live ingest and saves keep running during the fill.
    #[cfg(test)]
    pub(crate) fn backfill_batch(&self, fill: &RollupBackfill, batch: &[Span]) -> Result<()> {
        self.backfill_batch_with_budget(fill, batch, self.budget_mode())
    }

    pub(crate) fn backfill_batch_with_budget(
        &self,
        fill: &RollupBackfill,
        batch: &[Span],
        budget_mode: RollupBudgetMode,
    ) -> Result<()> {
        let tenant_id = fill.view.def.tenant_id.as_str();
        let spans: Vec<&Span> = batch
            .iter()
            .filter(|s| {
                !s.is_lww_deleted()
                    && (tenant_id.is_empty() || tenant_id == s.routing_tenant().as_ref())
            })
            .collect();
        if spans.is_empty() {
            return Ok(());
        }
        let kr = self.record_key_ring();
        self.note_spill_request(fill.view.ingest_slice_with_budget(
            &spans,
            kr.as_ref(),
            budget_mode,
        )?);
        Ok(())
    }

    /// End a fill: the view's reads work again. A view replaced meanwhile by a full rebuild
    /// from stored spans is complete too. Fails when the view was dropped during the fill.
    pub(crate) fn finish_backfill(&self, fill: &RollupBackfill) -> Result<()> {
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = (fill.view.def.tenant_id.clone(), fill.view.def.name.clone());
        let Some(current) = reg.views.get(&key) else {
            return Err(DbError::Conflict(format!(
                "rollup view '{}' was dropped while it was being filled from stored spans",
                fill.view.def.name
            )));
        };
        if Arc::ptr_eq(current, &fill.view) {
            let mut st = fill
                .view
                .state
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            st.backfilling = false;
            st.needs_rebuild = false;
            st.fill_durable = false;
        }
        Ok(())
    }

    /// Return `true` while `fill` is still the active registered instance of its view (neither
    /// dropped nor replaced by a full rebuild).
    pub(crate) fn is_fill_current(&self, fill: &RollupBackfill) -> bool {
        let key = (fill.view.def.tenant_id.clone(), fill.view.def.name.clone());
        self.registry
            .read()
            .is_ok_and(|reg| reg.views.get(&key).is_some_and(|v| Arc::ptr_eq(v, &fill.view)))
    }

    /// Mark a `CREATE ROLLUP VIEW` fill whose DDL has already committed and runs in the
    /// background so snapshots saved while it fills persist `needs_rebuild`. On a crash before
    /// the background fill completes, open rebuilds the view from stored spans instead of
    /// dropping the committed view.
    pub(crate) fn mark_fill_durable(&self, fill: &RollupBackfill) -> Result<()> {
        let key = (fill.view.def.tenant_id.clone(), fill.view.def.name.clone());
        {
            let mut st = fill
                .view
                .state
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            st.fill_durable = true;
        }
        if let Ok(mut marks) = self.rebuild_marks.lock() {
            marks.insert(key);
        }
        Ok(())
    }

    /// Mark a `CREATE ROLLUP VIEW` fill whose pinned snapshot leaves out stored spans, such as
    /// spans held only in detached cold segments, as needing a rebuild from now on, while it
    /// still fills. The caller marks it while it still holds the engine lock it pinned the
    /// snapshot under, so whatever later makes those spans readable, such as attaching the
    /// cold object store, finds the view needing a rebuild: that rebuild replaces the view and
    /// fills it from a new snapshot. A snapshot saved while the view still fills keeps only its
    /// fill flag, so a crash before the `CREATE` returns still drops the view at load.
    pub(crate) fn mark_fill_needing_rebuild(&self, fill: &RollupBackfill) -> Result<()> {
        let mut st = fill
            .view
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        st.needs_rebuild = true;
        st.fill_misses_spans = true;
        Ok(())
    }

    /// End a `CREATE ROLLUP VIEW` fill whose pinned snapshot left out stored spans, such as
    /// spans held only in detached cold segments. Reads of the view stay refused, now until it
    /// is rebuilt, and the view index marks it for rebuild. A view replaced meanwhile by a full
    /// rebuild from stored spans is complete and keeps its state. Fails when the view was
    /// dropped during the fill.
    pub(crate) fn finish_backfill_needing_rebuild(&self, fill: &RollupBackfill) -> Result<()> {
        let key = (fill.view.def.tenant_id.clone(), fill.view.def.name.clone());
        let current_view = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let Some(current) = reg.views.get(&key) else {
                return Err(DbError::Conflict(format!(
                    "rollup view '{}' was dropped while it was being filled from stored spans",
                    fill.view.def.name
                )));
            };
            let same = Arc::ptr_eq(current, &fill.view);
            if same {
                let mut st = fill
                    .view
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.backfilling = false;
                st.needs_rebuild = true;
                st.fill_durable = false;
            }
            same
        };
        if current_view && let Ok(mut marks) = self.rebuild_marks.lock() {
            marks.insert(key);
        }
        Ok(())
    }

    /// Remove a view whose `CREATE ROLLUP VIEW` fill failed, unless it was already dropped
    /// or replaced.
    pub(crate) fn abandon_backfill(&self, fill: &RollupBackfill) {
        let key = (fill.view.def.tenant_id.clone(), fill.view.def.name.clone());
        let removed = {
            let Ok(mut reg) = self.registry.write() else {
                return;
            };
            if reg.views.get(&key).is_some_and(|v| Arc::ptr_eq(v, &fill.view)) {
                reg.views.remove(&key);
                let remaining = if let Some(list) = reg.by_tenant.get_mut(&key.0) {
                    list.retain(|v| !Arc::ptr_eq(v, &fill.view));
                    list.len()
                } else {
                    0
                };
                fill.view.clear_buckets_and_release_budget();
                fill.view
                    .tenant_budget
                    .view_count
                    .store(remaining, Ordering::Release);
                true
            } else {
                false
            }
        };
        if removed && let Ok(mut marks) = self.rebuild_marks.lock() {
            marks.remove(&key);
        }
    }

    /// Leave a view whose rebuild failed in place with its reads still refused, so a later
    /// rebuild retries it.
    pub(crate) fn fail_rebuild(&self, fill: &RollupBackfill) {
        let key = (fill.view.def.tenant_id.clone(), fill.view.def.name.clone());
        if let Ok(mut st) = fill.view.state.write() {
            st.backfilling = false;
            st.needs_rebuild = true;
            st.fill_durable = false;
        }
        if let Ok(mut marks) = self.rebuild_marks.lock() {
            marks.insert(key);
        }
    }

    /// Refuse reads of view `(tenant_id, name)` until it is rebuilt, and keep it marked in
    /// the view index. Returns whether the view exists.
    pub(crate) fn mark_needs_rebuild(&self, tenant_id: &str, name: &str) -> bool {
        let view = self.registry.read().ok().and_then(|reg| {
            reg.views
                .get(&(tenant_id.to_string(), name.to_string()))
                .cloned()
        });
        let Some(view) = view else {
            return false;
        };
        if let Ok(mut st) = view.state.write() {
            st.needs_rebuild = true;
        }
        if let Ok(mut marks) = self.rebuild_marks.lock() {
            marks.insert((tenant_id.to_string(), name.to_string()));
        }
        true
    }

    /// Whether any view refuses reads until it is rebuilt.
    #[cfg(test)]
    pub(crate) fn mark_all_views_needing_rebuild(&self) -> Result<()> {
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for view in reg.views.values() {
            let mut st = view
                .state
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            st.needs_rebuild = true;
        }
        Ok(())
    }

    pub(crate) fn has_views_needing_rebuild(&self) -> bool {
        self.registry.read().is_ok_and(|reg| {
            reg.views
                .values()
                .any(|v| v.state.read().is_ok_and(|st| st.needs_rebuild))
        })
    }

    /// Views that the view index must mark for rebuild.
    pub(crate) fn rebuild_marks(&self) -> BTreeSet<(String, String)> {
        self.rebuild_marks
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    /// Mark every view for rebuild in the view index, without touching the in-memory totals,
    /// which stay exact. Called before the write-ahead log those totals still need is
    /// pruned. Returns the marks the index must now carry.
    pub(crate) fn mark_all_for_rebuild(&self) -> BTreeSet<(String, String)> {
        let keys: Vec<(String, String)> = self
            .registry
            .read()
            .map(|reg| reg.views.keys().cloned().collect())
            .unwrap_or_default();
        let Ok(mut marks) = self.rebuild_marks.lock() else {
            return BTreeSet::new();
        };
        marks.extend(keys);
        marks.clone()
    }

    /// After a successful snapshot save, keep only the marks of views whose in-memory totals
    /// still need a rebuild. Returns whether the marks changed.
    pub(crate) fn settle_rebuild_marks(&self) -> bool {
        let still: BTreeSet<(String, String)> = self
            .registry
            .read()
            .map(|reg| {
                reg.views
                    .iter()
                    .filter(|(_, v)| {
                        v.state
                            .read()
                            .is_ok_and(|st| st.needs_rebuild || (st.backfilling && st.fill_durable))
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        let Ok(mut marks) = self.rebuild_marks.lock() else {
            return false;
        };
        if *marks == still {
            return false;
        }
        *marks = still;
        true
    }

    /// Whether a flush may prune the write-ahead log although rollups hold unsaved batches,
    /// because the view index durably marks every view for rebuild.
    pub fn wal_prune_released(&self) -> bool {
        self.wal_prune_released
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Set whether a flush may prune the write-ahead log past unsaved rollup batches.
    /// Returns the previous value.
    pub(crate) fn set_wal_prune_released(&self, released: bool) -> bool {
        self.wal_prune_released
            .swap(released, std::sync::atomic::Ordering::AcqRel)
    }

    /// Let flushes prune the write-ahead log past unsaved rollup batches. Call only after
    /// the view index durably marks every view for rebuild.
    pub(crate) fn release_wal_prune(&self) {
        self.set_wal_prune_released(true);
        self.wal_bound_releases
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Times the write-ahead log bound released unsaved rollup batches for pruning.
    pub fn wal_bound_releases(&self) -> u64 {
        self.wal_bound_releases
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Calls of [`Self::save_snapshot`] that returned an error since this engine was created.
    pub fn save_failures(&self) -> u64 {
        self.save_failures
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Views whose reads fail until they are rebuilt from stored spans.
    pub fn views_needing_rebuild(&self) -> usize {
        self.registry.read().map_or(0, |reg| {
            reg.views
                .values()
                .filter(|v| v.state.read().is_ok_and(|st| st.needs_rebuild))
                .count()
        })
    }

    /// Views dropped at load because their `CREATE ROLLUP VIEW` never finished.
    pub(crate) fn take_abandoned_backfills(&self) -> Vec<(String, String)> {
        self.abandoned_backfills
            .lock()
            .map(|mut a| std::mem::take(&mut *a))
            .unwrap_or_default()
    }

    /// Recompute even non-invertible sketches from surviving rows. Replace the
    /// registry as a unit, preserving the original filters, tenant scope and caps.
    /// `scan` also receives a predicate reporting whether any view reads an attribute.
    pub(crate) fn rebuild_from_spans(
        &self,
        scan: impl FnOnce(&mut dyn FnMut(&[Span]) -> Result<()>, &dyn Fn(&str) -> bool) -> Result<()>,
    ) -> Result<()> {
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut fresh = ViewRegistry::default();
        let mut scratch = Vec::with_capacity(64);
        let kr = self.record_key_ring();
        let budget_mode = self.budget_mode();
        for (key, old) in &reg.views {
            let budget = fresh.tenant_budget(&key.0);
            budget
                .limit_bytes
                .fetch_max(old.tenant_budget.limit_bytes.load(Ordering::Acquire), Ordering::AcqRel);
            let view = Arc::new(CompiledRollupView::new_with_budget(old.def.clone(), budget));
            view.max_group_bytes
                .fetch_max(old.max_group_bytes.load(Ordering::Acquire), Ordering::AcqRel);
            fresh.views.insert(key.clone(), Arc::clone(&view));
            let list = fresh.by_tenant.entry(key.0.clone()).or_default();
            list.push(view);
            let count = list.len();
            fresh
                .tenant_budget(&key.0)
                .view_count
                .store(count, Ordering::Release);
        }
        scan(&mut |batch| {
            for (key, view) in &fresh.views {
                let mut state = view
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                // A fresh view has no runs, so this reads nothing. It keeps every ingest path
                // resolving records the same way.
                view.resolve_records_locked(&mut state, batch.iter(), kr.as_ref());
                for span in batch {
                    if !span.is_lww_deleted()
                        && (key.0.is_empty() || key.0.as_str() == span.routing_tenant().as_ref())
                    {
                        view.ingest_one_locked(&mut state, span, &mut scratch, budget_mode);
                    }
                }
            }
            Ok(())
        }, &|key: &str| fresh.views.values().any(|view| view.reads_attribute(key)))?;
        *reg = fresh;
        Ok(())
    }

    /// Register a new incremental rollup materialized view.
    pub fn create_view(&self, def: RollupViewDef) -> Result<()> {
        self.register_view(def, false).map(|_| ())
    }

    fn register_view(
        &self,
        def: RollupViewDef,
        backfilling: bool,
    ) -> Result<Arc<CompiledRollupView>> {
        def.validate()?;
        let key = (def.tenant_id.clone(), def.name.clone());
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if reg.views.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' already exists for tenant '{}'",
                def.name, def.tenant_id
            )));
        }
        if !crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ROLLUP_BUDGET_AND_VALIDATION,
        ) {
            if reg.views.len() >= MAX_SNAPSHOT_VIEWS {
                return Err(DbError::PayloadTooLarge(format!(
                    "cannot register rollup view '{}': total views cap ({MAX_SNAPSHOT_VIEWS}) reached",
                    def.name
                )));
            }
        } else {
            let tenant_view_count = reg.by_tenant.get(&def.tenant_id).map_or(0, Vec::len);
            if tenant_view_count >= MAX_VIEWS_PER_TENANT {
                return Err(DbError::PayloadTooLarge(format!(
                    "cannot register rollup view '{}': per-tenant views cap ({MAX_VIEWS_PER_TENANT}) reached for tenant '{}'",
                    def.name, def.tenant_id
                )));
            }
            if reg.views.len() >= MAX_SNAPSHOT_TOTAL_VIEWS {
                return Err(DbError::PayloadTooLarge(format!(
                    "cannot register rollup view '{}': total views cap ({MAX_SNAPSHOT_TOTAL_VIEWS}) reached",
                    def.name
                )));
            }
        }
        let tenant = def.tenant_id.clone();
        let budget = reg.tenant_budget(&tenant);
        let compiled = Arc::new(CompiledRollupView::new_with_budget(def, budget));
        if backfilling {
            compiled
                .state
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .backfilling = true;
        }
        reg.views.insert(key, Arc::clone(&compiled));
        let count = {
            let list = reg.by_tenant.entry(tenant.clone()).or_default();
            list.push(Arc::clone(&compiled));
            list.len()
        };
        compiled
            .tenant_budget
            .view_count
            .store(count, Ordering::Release);
        Ok(compiled)
    }

    /// Drop a rollup materialized view belonging to `tenant_id`.
    pub fn drop_view(&self, view_name: &str, tenant_id: &str) -> Result<bool> {
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let removed_view = reg
            .views
            .remove(&(tenant_id.to_string(), view_name.to_string()));
        let removed = removed_view.is_some();
        if let Some(view) = removed_view {
            view.clear_buckets_and_release_budget();
            let remaining = if let Some(list) = reg.by_tenant.get_mut(tenant_id) {
                list.retain(|v| v.def.name != view_name);
                list.len()
            } else {
                0
            };
            view.tenant_budget
                .view_count
                .store(remaining, Ordering::Release);
        }
        Ok(removed)
    }

    /// List view definitions visible to `tenant_id`.
    pub fn list_views(&self, tenant_id: &str) -> Result<Vec<RollupViewDef>> {
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(reg
            .by_tenant
            .get(tenant_id)
            .map(|v| v.iter().map(|c| c.def.clone()).collect())
            .unwrap_or_default())
    }

    /// Inspect runtime stats (bucket count, active groups, overflow drops) for one view.
    pub fn view_stats(&self, view_name: &str, tenant_id: &str) -> Result<RollupViewStats> {
        let view = self.resolve_view_for_tenant(view_name, tenant_id)?;
        let st = view
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(RollupViewStats {
            name: view.def.name.clone(),
            tenant_id: view.def.tenant_id.clone(),
            bucket_count: st.buckets.len(),
            active_groups: st.active_groups,
            max_groups_per_view: view.def.max_groups_per_view,
            ingested_spans: st.ingested_spans,
            cardinality_overflow_drops: st.cardinality_overflow_drops,
            retained_from: st.retained_from_bucket_ns,
        })
    }

    /// Incrementally update all matching rollup views for one [`Span`] in O(1).
    pub fn ingest_span(&self, span: &Span) -> Result<()> {
        let tenant = span.routing_tenant();
        let views: Vec<Arc<CompiledRollupView>> = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match reg.by_tenant.get(tenant.as_ref()) {
                Some(list) if !list.is_empty() => list.clone(),
                _ => return Ok(()),
            }
        };
        let kr = self.record_key_ring();
        for view in &views {
            self.note_spill_request(view.ingest_slice(&[span], kr.as_ref())?);
        }
        Ok(())
    }

    fn note_spill_request(&self, wanted: bool) {
        if wanted {
            self.record_spill_wanted
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    /// High-throughput batch ingestion acquiring one write lock per matching view.
    pub fn ingest_batch(&self, spans: &[Span]) -> Result<()> {
        let _ = self.ingest_batch_counted(spans)?;
        Ok(())
    }

    /// Same as [`Self::ingest_batch`], returning the total number of span-view applications
    /// (`0` when no registered rollup view matches any span's tenant).
    pub fn ingest_batch_counted(&self, spans: &[Span]) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let mut by_tenant_spans: HashMap<String, Vec<&Span>> = HashMap::new();
        for sp in spans {
            by_tenant_spans
                .entry(sp.routing_tenant().into_owned())
                .or_default()
                .push(sp);
        }
        let matched: Vec<(Arc<CompiledRollupView>, Vec<&Span>)> = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut out = Vec::new();
            for (tenant, sp_list) in by_tenant_spans {
                if let Some(views) = reg.by_tenant.get(&tenant) {
                    for v in views {
                        out.push((Arc::clone(v), sp_list.clone()));
                    }
                }
            }
            out
        };
        let mut applied = 0usize;
        let kr = self.record_key_ring();
        for (view, sp_list) in matched {
            applied += sp_list.len();
            self.note_spill_request(view.ingest_slice_with_budget(&sp_list, kr.as_ref(), self.budget_mode())?);
        }
        Ok(applied)
    }

    /// Feed `spans` ONLY into global rollup views registered under `tenant_id == ""` WITHOUT
    /// mutating or stripping `org_id`/`project_id`/`tenant_id`/`workspace_id` attributes on the
    /// spans. Returns the number of spans fed (`0` if `spans` is empty or no global views exist).
    ///
    /// Note: if the caller also invokes [`Self::ingest_batch`] on the same spans, pass only spans
    /// with `!span.routing_tenant().is_empty()` here so unscoped spans are not counted twice.
    pub fn ingest_batch_global(&self, spans: &[Span]) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let global_views: Vec<Arc<CompiledRollupView>> = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match reg.by_tenant.get("") {
                Some(list) if !list.is_empty() => list.clone(),
                _ => return Ok(0),
            }
        };
        let span_refs: Vec<&Span> = spans.iter().collect();
        let kr = self.record_key_ring();
        for view in &global_views {
            self.note_spill_request(view.ingest_slice_with_budget(&span_refs, kr.as_ref(), self.budget_mode())?);
        }
        Ok(spans.len())
    }

    fn resolve_view_for_tenant(
        &self,
        view_name: &str,
        tenant_id: &str,
    ) -> Result<Arc<CompiledRollupView>> {
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(v) = reg
            .views
            .get(&(tenant_id.to_string(), view_name.to_string()))
        {
            return Ok(Arc::clone(v));
        }
        // Fail closed with explicit PermissionDenied if view exists only under another tenant.
        if reg.views.keys().any(|(_, n)| n == view_name) {
            return Err(DbError::PermissionDenied(format!(
                "tenant '{tenant_id}' is not authorized to query rollup view '{view_name}'"
            )));
        }
        Err(DbError::NotFound(format!(
            "rollup view '{view_name}' not found"
        )))
    }

    /// Query a rollup view over an optional inclusive `(start_ns, end_ns)` time window and
    /// dimension filters, merging matching pre-aggregated buckets in microseconds.
    /// Return the lowest retained bucket timestamp (inclusive) if oldest-bucket retention has
    /// evicted earlier buckets from `view_name`.
    pub fn retained_from_bucket_ns(&self, view_name: &str, tenant_id: &str) -> Result<Option<u64>> {
        let view = self.resolve_view_for_tenant(view_name, tenant_id)?;
        let st = view
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.retained_from_bucket_ns)
    }

    pub fn query_rollup(
        &self,
        view_name: &str,
        tenant_id: &str,
        time_range: Option<(u64, u64)>,
        filters: &[RollupFilter],
    ) -> Result<RollupQueryResult> {
        self.query_rollup_ex(&RollupQueryRequest {
            view_name: view_name.to_string(),
            tenant_id: tenant_id.to_string(),
            time_range,
            filters: filters.to_vec(),
            group_by: None,
            preserve_time_buckets: false,
            quantiles: vec![0.50, 0.95, 0.99],
        })
    }

    /// Extended rollup query supporting bucket preservation, dimension subset re-grouping, and
    /// arbitrary quantile lists.
    pub fn query_rollup_ex(&self, req: &RollupQueryRequest) -> Result<RollupQueryResult> {
        if let Some((s, e)) = req.time_range
            && s > e
        {
            return Err(DbError::InvalidArgument(
                "time_range start_ns must be <= end_ns".into(),
            ));
        }
        let view = self.resolve_view_for_tenant(&req.view_name, &req.tenant_id)?;
        let mut dim_idx_map: HashMap<&str, usize> = HashMap::new();
        for (idx, field) in view.def.group_by_fields.iter().enumerate() {
            dim_idx_map.insert(field.as_str(), idx);
        }

        // Validate every query filter references a dimension stored in this rollup view.
        let mut filter_plan: Vec<(usize, &RollupFilter)> = Vec::with_capacity(req.filters.len());
        for f in &req.filters {
            let idx = *dim_idx_map.get(f.field_name()).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "filter field '{}' is not a group_by dimension of rollup view '{}'",
                    f.field_name(),
                    view.def.name
                ))
            })?;
            filter_plan.push((idx, f));
        }

        // Output grouping dimension indices.
        let out_dim_indices: Vec<usize> = match &req.group_by {
            Some(fields) => {
                let mut indices = Vec::with_capacity(fields.len());
                for f in fields {
                    let idx = *dim_idx_map.get(f.as_str()).ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "group_by field '{f}' is not in rollup view '{}'",
                            view.def.name
                        ))
                    })?;
                    indices.push(idx);
                }
                indices
            }
            None => (0..view.def.group_by_fields.len()).collect(),
        };

        let st = view
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        if st.needs_rebuild {
            return Err(DbError::Conflict(format!(
                "rollup view '{}' is rebuilding from base data: its totals may miss stored spans, for example updates whose write-ahead log was pruned before they could be saved, or spans in cold segments that were detached when it was filled; retry after the rebuild or query base spans",
                view.def.name
            )));
        }
        if st.backfilling {
            return Err(DbError::Conflict(format!(
                "rollup view '{}' is still being filled from stored spans; query it after CREATE ROLLUP VIEW returns",
                view.def.name
            )));
        }
        if st.cardinality_overflow_drops > 0 {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' is incomplete ({} groups dropped after reaching MAX_GROUPS={}); drop and recreate with a higher MAX_GROUPS or query base spans",
                view.def.name, st.cardinality_overflow_drops, view.def.max_groups_per_view
            )));
        }
        if st.stale_non_retractable {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' has non-retractable metric(s) (MIN/MAX/DDSKETCH/HLL) invalidated by an LWW update or tombstone; drop and recreate the rollup view",
                view.def.name
            )));
        }
        if st.records_unreadable {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' cannot read its per-span LWW records, so updates may be counted twice; drop and recreate the rollup view",
                view.def.name
            )));
        }
        if let Some(rf) = st.retained_from_bucket_ns
            && let Some((req_start, _)) = req.time_range
            && req_start < rf
        {
            return Err(DbError::InvalidArgument(format!(
                "requested start_ns ({req_start}) precedes rollup view '{}' retained_from ({rf})",
                view.def.name
            )));
        }

        let (bucket_lo, bucket_hi) = match req.time_range {
            Some((s, e)) => {
                let w = view.def.time_bucket_ns;
                ((s / w) * w, (e / w) * w)
            }
            None => (0u64, u64::MAX),
        };

        let mut merged: BTreeMap<(Option<u64>, Vec<String>), Vec<MetricState>> = BTreeMap::new();
        let mut buckets_scanned = 0usize;
        let mut entries_merged = 0usize;

        if bucket_lo <= bucket_hi {
            for (&bucket_ts, bucket_map) in st.buckets.range(bucket_lo..=bucket_hi) {
                buckets_scanned += 1;
                for entry in bucket_map.values() {
                    let mut ok = true;
                    for &(idx, flt) in &filter_plan {
                        if !flt.matches_dim_str(&entry.dims[idx]) {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    entries_merged += 1;
                    let out_dims: Vec<String> = out_dim_indices
                        .iter()
                        .map(|&i| entry.dims[i].clone())
                        .collect();
                    let key = (
                        if req.preserve_time_buckets {
                            Some(bucket_ts)
                        } else {
                            None
                        },
                        out_dims,
                    );
                    match merged.get_mut(&key) {
                        Some(existing) => {
                            for (a, b) in existing.iter_mut().zip(entry.metrics.iter()) {
                                a.merge(b)?;
                            }
                        }
                        None => {
                            merged.insert(key, entry.metrics.clone());
                        }
                    }
                }
            }
        }

        let quantiles = if req.quantiles.is_empty() {
            vec![0.50, 0.95, 0.99]
        } else {
            req.quantiles.clone()
        };

        let mut rows = Vec::with_capacity(merged.len());
        for ((bucket_opt, dim_vals), states) in merged {
            let mut dimensions = BTreeMap::new();
            for (&dim_idx, val) in out_dim_indices.iter().zip(dim_vals) {
                dimensions.insert(view.def.group_by_fields[dim_idx].clone(), val);
            }
            let mut metrics = BTreeMap::new();
            for (spec, state) in view.def.metrics.iter().zip(states.iter()) {
                metrics.insert(spec.alias().to_string(), state.materialize(&quantiles));
            }
            rows.push(RollupRow {
                time_bucket_ns: bucket_opt,
                dimensions,
                metrics,
            });
        }

        Ok(RollupQueryResult {
            view_name: view.def.name.clone(),
            tenant_id: view.def.tenant_id.clone(),
            buckets_scanned,
            entries_merged,
            rows,
        })
    }

    /// Planner / MV-rewrite helper: returns the best matching incremental rollup view that can
    /// accelerate `candidate` with exact semantics (or `None` if raw segment scan is required).
    pub fn can_accelerate_query(
        &self,
        candidate: &QueryAccelerationCandidate,
    ) -> Option<AccelerationMatch> {
        let reg = self.registry.read().ok()?;
        let views = reg.by_tenant.get(&candidate.tenant_id)?;
        let mut best: Option<AccelerationMatch> = None;

        for view in views {
            // Conservatively require unconditional views so MV rewrite never misses filtered rows.
            if !view.def.where_filters.is_empty() {
                continue;
            }
            // Skip views that experienced cardinality overflow drops: incomplete rollups must
            // never be used to accelerate exact analytical queries.
            let has_overflow = match view.state.read() {
                Ok(st) => {
                    st.cardinality_overflow_drops > 0
                        || st.stale_non_retractable
                        || st.records_unreadable
                        || st.backfilling
                        || st.needs_rebuild
                }
                Err(_) => true,
            };
            if has_overflow {
                continue;
            }
            let exact_bucket_match = match candidate.requested_bucket_ns {
                Some(req_b) if req_b > 0 => {
                    if !req_b.is_multiple_of(view.def.time_bucket_ns) {
                        continue;
                    }
                    req_b == view.def.time_bucket_ns
                }
                _ => false,
            };
            let has_dim = |f: &str| {
                view.def
                    .group_by_fields
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(f))
            };
            if !candidate.group_by_fields.iter().all(|g| has_dim(g)) {
                continue;
            }
            if !candidate.filter_fields.iter().all(|f| has_dim(f)) {
                continue;
            }
            let metrics_ok = candidate
                .requested_metrics
                .iter()
                .all(|req_m| view_satisfies_metric(&view.def.metrics, req_m));
            if !metrics_ok {
                continue;
            }
            let m = AccelerationMatch {
                view_name: view.def.name.clone(),
                time_bucket_ns: view.def.time_bucket_ns,
                exact_bucket_match,
            };
            // Prefer exact bucket match, then coarsest valid bucket (fewest buckets to merge).
            let replace = match &best {
                None => true,
                Some(cur) => {
                    (m.exact_bucket_match, m.time_bucket_ns)
                        > (cur.exact_bucket_match, cur.time_bucket_ns)
                }
            };
            if replace {
                best = Some(m);
            }
        }
        best
    }

    /// Crash-safe atomic binary snapshot (`TIMV01` + CRC32C + optional KMS `KeyRing` AEAD, `0600`).
    ///
    /// Layout after the views: an `RLWW02` tail that the previous release also reads (per
    /// view: a stale flag, `retained_from` and the records kept inline), then an `RLWW03`
    /// trailer that the previous release ignores (per view: the real flags, the record run
    /// id, the next run sequence and the listed runs). A view whose hot records reach
    /// [`ROLLUP_RECORD_SPILL_THRESHOLD`], do not fit the inline budget, or include a record
    /// whose reclaim bucket is later than its own bucket (which the tail cannot hold), moves
    /// them to a run in [`rollup_record_runs_dir`]. No record is dropped to fit the file. The `RLWW02` stale
    /// flag is also set for every view with runs, so the previous release refuses to read a
    /// view whose records it cannot see instead of counting updates twice.
    ///
    /// When records kept inline push the payload over the cap, the save encodes again with
    /// every view's in-memory records moved to runs. A view whose records cannot be read
    /// keeps none: its reads fail until it is recreated, and the other views still save.
    ///
    /// Buckets stay inline while the views' buckets fit seven eighths of the payload cap. A
    /// view whose buckets do not fit lists none inline and keeps them in aggregate pages
    /// (sealed files of at most 16 MiB each, beside the record runs), listed by an `RAGP01`
    /// section after the trailer; that section is written only when some view has pages, so
    /// a snapshot whose buckets all fit keeps its earlier layout. A save rewrites a view's
    /// pages only when its buckets changed since they were written, it moved to a new path,
    /// or the save's encryption differs from theirs. The `RLWW02` stale flag is set for a view with pages, so the
    /// previous release refuses its reads instead of serving empty totals. A page that
    /// cannot be read at load makes the view refuse reads until it is rebuilt. A save that
    /// fails before its snapshot is in place removes the pages it wrote, and each view lists
    /// the pages of the snapshot on disk again.
    pub fn save_snapshot(&self, path: &Path, keyring: Option<&KeyRing>) -> Result<()> {
        self.save_snapshot_with_caps(
            path,
            keyring,
            MAX_SNAPSHOT_PAYLOAD_BYTES,
            MAX_INLINE_RECORD_BYTES,
        )
        .inspect_err(|_| {
            self.save_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
    }

    /// Return indices in `spans` for which every matching rollup view already holds a live
    /// `RollupSeenRecord` at the exact same `span.lww_version()`.
    pub(crate) fn spans_with_live_seen_in_all_rollups(&self, spans: &[Span]) -> HashSet<usize> {
        let mut eligible: HashSet<usize> = spans
            .iter()
            .enumerate()
            .filter_map(|(i, sp)| (is_trackable(sp) && !sp.is_lww_deleted()).then_some(i))
            .collect();
        if eligible.is_empty() {
            return eligible;
        }
        let views: Vec<Arc<CompiledRollupView>> = {
            let Ok(reg) = self.registry.read() else {
                return HashSet::new();
            };
            reg.views.values().cloned().collect()
        };
        if views.is_empty() {
            return HashSet::new();
        }
        let raw_keys: Vec<Option<Vec<u8>>> = spans
            .iter()
            .map(|sp| is_trackable(sp).then(|| encode_rollup_lww_key(sp)))
            .collect();
        for view in &views {
            let Ok(st) = view.state.read() else {
                return HashSet::new();
            };
            let bucket_ns = view.def.time_bucket_ns;
            eligible.retain(|&idx| {
                let sp = &spans[idx];
                if !view.def.tenant_id.is_empty() && sp.routing_tenant() != view.def.tenant_id {
                    return true;
                }
                let bstart = (sp.start_ns / bucket_ns) * bucket_ns;
                let filtered_out = view.filters.iter().any(|f| !f.matches(sp))
                    || st
                        .retained_from_bucket_ns
                        .is_some_and(|rf| bstart < rf);
                if filtered_out {
                    return true;
                }
                let Some(ref k) = raw_keys[idx] else {
                    return false;
                };
                st.seen
                    .get(k)
                    .is_some_and(|rec| !rec.is_deleted && rec.version == sp.lww_version())
            });
            if eligible.is_empty() {
                return eligible;
            }
        }
        eligible
    }

    /// Test helper: rewrite every `UniqHll` contribution slot in `seen` for `spans` to the
    /// pre-upgrade `Some(1.0)` sentinel so upgrade/restart behavior can be tested end-to-end.
    #[cfg(test)]
    pub(crate) fn downgrade_hll_seen_records_to_pre_upgrade(
        &self,
        tenant_id: &str,
        view_name: &str,
        spans: &[Span],
    ) -> usize {
        let view = {
            let Ok(reg) = self.registry.read() else {
                return 0;
            };
            let Some(v) = reg.views.get(&(tenant_id.to_string(), view_name.to_string())) else {
                return 0;
            };
            Arc::clone(v)
        };
        let hll_slots: Vec<usize> = view
            .metrics
            .iter()
            .enumerate()
            .filter_map(|(i, cm)| matches!(cm, CompiledMetric::UniqHll(_)).then_some(i))
            .collect();
        let Ok(mut st) = view.state.write() else {
            return 0;
        };
        let mut downgraded = 0usize;
        for sp in spans {
            let lk = encode_rollup_lww_key(sp);
            if let Some(mut rec) = st.seen.get(&lk).cloned() {
                rec.cost_provenance = crate::model::span::CostProvenance::Legacy;
                rec.pricing_hash = None;
                for &slot in &hll_slots {
                    if rec.contribs.get(slot).is_some_and(Option::is_some) {
                        rec.contribs[slot] = Some(1.0);
                    }
                }
                st.insert_seen(lk, rec);
                downgraded += 1;
            }
        }
        downgraded
    }

    /// [`Self::save_snapshot`] with the payload cap and the inline record budget as
    /// parameters.
    fn save_snapshot_with_caps(
        &self,
        path: &Path,
        keyring: Option<&KeyRing>,
        max_payload: usize,
        max_inline: usize,
    ) -> Result<()> {
        // Any save attempt answers an early-save request, so a failing save is not retried on
        // every batch.
        self.record_spill_wanted
            .store(false, std::sync::atomic::Ordering::Release);
        #[cfg(test)]
        save_faults::check(path)?;
        let _save = self
            .save_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        // Keep the registry pinned through rename: a snapshot started before a
        // rebuild must not overwrite the replacement after the rebuild returns.
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Ok(mut kr) = self.record_key_ring.write() {
            *kr = keyring.cloned();
        }
        let saved = self.write_snapshot_locked(&reg, path, keyring, max_payload, max_inline);
        // Pages this save wrote are listed by the snapshot on disk only once it is in place.
        // On any failure before that, remove them and let each view list its earlier pages
        // again, so saves that keep failing never pile up page files.
        let written = std::mem::take(
            &mut *self
                .agg_page_writes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if saved.is_err() {
            roll_back_agg_page_writes(written);
        }
        saved
    }

    /// The body of [`Self::save_snapshot_with_caps`], run under the save lock with the
    /// registry pinned: encode the snapshot, writing record runs and aggregate pages as
    /// needed, write the snapshot file, then remove the runs and pages it no longer lists.
    fn write_snapshot_locked(
        &self,
        reg: &ViewRegistry,
        path: &Path,
        keyring: Option<&KeyRing>,
        max_payload: usize,
        max_inline: usize,
    ) -> Result<()> {
        // Whatever this save does to the file, the recorded hash may no longer name it.
        *self
            .last_saved_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let runs_dir = rollup_record_runs_dir(path);
        let mut pass =
            self.encode_snapshot_pass(reg, &runs_dir, keyring, max_payload, max_inline, false)?;
        if pass.raw.len() > max_payload && pass.inline_bytes > 0 {
            // Records kept inline push the payload over the cap: move them to runs instead.
            pass =
                self.encode_snapshot_pass(reg, &runs_dir, keyring, max_payload, max_inline, true)?;
        }
        if pass.raw.len() > max_payload {
            return Err(DbError::PayloadTooLarge(format!(
                "MV snapshot payload ({} bytes) exceeds MAX_STREAMING_STATE_FILE_BYTES ({MAX_STREAMING_STATE_FILE_BYTES})",
                pass.raw.len()
            )));
        }

        #[cfg(test)]
        save_faults::check_head(path)?;
        save_sealed_envelope(
            path,
            INCREMENTAL_MV_MAGIC,
            INCREMENTAL_MV_AAD,
            &pass.raw,
            keyring,
            false,
        )?;
        // Hash the file just written while the save lock still keeps other saves out. A hash
        // that fails leaves none recorded, and the save still succeeds: a stateless publish
        // then hashes the file itself.
        if self
            .track_saved_hash
            .load(std::sync::atomic::Ordering::Acquire)
        {
            match hash_snapshot_file(path) {
                Ok(saved) => {
                    *self
                        .last_saved_hash
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(saved);
                }
                Err(e) => {
                    eprintln!("[trajectdb] rollup snapshot hash not recorded after save: {e}");
                }
            }
        }
        // The new snapshot is in place: remove runs it no longer lists, including runs of
        // dropped views. A failure leaves extra files that the next save removes.
        if let Err(e) = remove_unlisted_runs(&runs_dir, &pass.listed_runs) {
            eprintln!("[trajectdb] rollup record run cleanup deferred: {e}");
        }
        // Likewise for aggregate pages: replaced pages and pages of dropped views go now.
        if let Err(e) = remove_unlisted_agg_pages(&runs_dir, &pass.listed_pages) {
            eprintln!("[trajectdb] rollup aggregate page cleanup deferred: {e}");
        }
        Ok(())
    }

    /// Encode the views, the `RLWW02` tail and the `RLWW03` trailer, writing record runs as
    /// needed. With `force_spill`, every readable view with in-memory records moves them to
    /// a run instead of keeping them inline.
    fn encode_snapshot_pass(
        &self,
        reg: &ViewRegistry,
        runs_dir: &Path,
        keyring: Option<&KeyRing>,
        max_payload: usize,
        max_inline: usize,
        force_spill: bool,
    ) -> Result<SnapshotPass> {
        let mut raw = Vec::with_capacity(4096);
        raw.extend_from_slice(&(reg.views.len() as u32).to_le_bytes());
        let mut tail = Vec::new();
        let mut trailer = Vec::new();
        let mut listed_runs: HashSet<PathBuf> = HashSet::new();
        let mut inline_bytes = 0usize;
        // Buckets kept inline stop at this many bytes of the view section, which leaves room
        // for the tail and trailer; the buckets of a view that does not fit go to pages.
        let agg_inline_budget = max_payload - max_payload / 8;
        let mut pages_section = Vec::new();
        let mut listed_pages: HashSet<PathBuf> = HashSet::new();
        let mut any_paged = false;

        for view in reg.views.values() {
            let def_bytes = view.def.to_json().to_canonical_string().into_bytes();
            write_len_bytes(&mut raw, &def_bytes)?;
            if raw.len() > max_payload {
                return Err(DbError::PayloadTooLarge(format!(
                    "MV snapshot payload ({} bytes) exceeds MAX_STREAMING_STATE_FILE_BYTES ({MAX_STREAMING_STATE_FILE_BYTES})",
                    raw.len()
                )));
            }
            // Aggregates and records are taken under one write lock, so the snapshot never
            // holds a contribution without its record, or a record without its contribution.
            // The stale and unreadable flags only ever become set, so they are read after the
            // spill below. The fill and rebuild flags are cleared when a fill ends, so they
            // are taken with the aggregates they describe.
            let mut st = view
                .state
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // A synchronous `CREATE ROLLUP VIEW` fill already marked for rebuild saves only its
            // fill flag so a crash before the statement returns still drops it at load. A
            // durable background fill (whose DDL already committed under replicated apply) saves
            // `needs_rebuild` as well so open rebuilds it instead of dropping the committed view.
            let (backfilling, needs_rebuild) = (
                st.backfilling,
                (st.needs_rebuild && !(st.backfilling && st.fill_misses_spans))
                    || (st.backfilling && st.fill_durable),
            );
            raw.extend_from_slice(&st.ingested_spans.to_le_bytes());
            raw.extend_from_slice(&st.cardinality_overflow_drops.to_le_bytes());
            // The buckets go inline, in the same layout as before pages existed, while they fit
            // the inline budget. A view whose buckets do not fit, or already live in pages,
            // lists zero inline buckets and keeps them in aggregate pages: a view whose buckets
            // have not changed since its pages were written keeps them, any other writes new
            // pages from the buckets taken here under the same lock as its records.
            let inline_buckets = if st.agg_pages.is_some() {
                None
            } else {
                encode_inline_buckets(&st.buckets, agg_inline_budget.saturating_sub(raw.len()))?
            };
            let placement = match inline_buckets {
                Some(bytes) => {
                    raw.extend_from_slice(&bytes);
                    AggPlacement::Inline
                }
                None => {
                    raw.extend_from_slice(&0u32.to_le_bytes());
                    let generation = st.agg_generation;
                    match st.agg_pages.clone() {
                        Some(pages)
                            if pages.generation == generation
                                && pages.dir.as_path() == runs_dir
                                && pages.encrypted == keyring.is_some() =>
                        {
                            AggPlacement::Reuse(pages)
                        }
                        previous => {
                            let payloads = encode_aggregate_pages(&st.buckets, AGG_PAGE_MAX_BYTES)?;
                            let (id, first_seq) = match previous {
                                Some(p) => (p.id, p.next_seq),
                                None => (
                                    self.next_records_id
                                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel),
                                    1,
                                ),
                            };
                            AggPlacement::Write(
                                AggregatePages {
                                    id,
                                    seqs: Vec::new(),
                                    next_seq: first_seq + payloads.len() as u64,
                                    encrypted: keyring.is_some(),
                                    dir: runs_dir.to_path_buf(),
                                    generation,
                                },
                                first_seq,
                                payloads,
                            )
                        }
                    }
                }
            };

            let mut plan = None;
            let mut inline = Vec::new();
            let mut inline_count = 0u32;
            if st.records_unreadable {
                // Reads of this view fail until it is recreated, and the trailer keeps that
                // flag, so its records are no longer used. Dropping them keeps memory bounded
                // and keeps a damaged run out of every later merge.
                if st.seen.has_runs() || st.seen.hot_len() > 0 {
                    st.seen.discard_runs();
                    st.seen.discard_hot();
                    st.hot_seen_bytes = 0;
                }
            } else {
                // Runs in another directory (a save to a new path) are rewritten into this one.
                let moved = st
                    .seen
                    .runs()
                    .iter()
                    .any(|r| r.path().parent() != Some(runs_dir));
                if moved
                    || st.seen.hot_len() >= ROLLUP_RECORD_SPILL_THRESHOLD
                    || st.hot_seen_bytes >= MAX_INLINE_RECORD_BYTES
                    || (force_spill && st.seen.hot_len() > 0)
                    || st.seen.needs_reencrypt(keyring)
                {
                    plan = st.seen.begin_spill(keyring, moved);
                }
                if plan.is_none() {
                    // The tail layout has no reclaim bucket, so a record that needs one goes
                    // to a run with the others.
                    let mut needs_run = false;
                    for (lk, rec) in st.seen.hot_iter() {
                        write_len_bytes(&mut inline, lk)?;
                        rec.encode_body(&mut inline);
                        inline_count = inline_count.saturating_add(1);
                        needs_run |= rec.reclaim_bucket_ns > rec.bucket_start_ns
                            || rec.needs_extended_run_record();
                    }
                    if (needs_run || inline_bytes.saturating_add(inline.len()) > max_inline)
                        && let Some(p) = st.seen.begin_spill(keyring, false)
                    {
                        plan = Some(p);
                        inline.clear();
                        inline_count = 0;
                    }
                }
            }
            inline_bytes = inline_bytes.saturating_add(inline.len());
            if plan.is_some() && st.records_id.is_none() {
                st.records_id = Some(
                    self.next_records_id
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel),
                );
            }
            let retained_from = st.retained_from_bucket_ns;
            let records_id = st.records_id;
            drop(st);

            // Write the run without the view lock; ingest keeps going and reads the frozen
            // records from memory until the run is installed. Never reclaim records of evicted
            // buckets: keeping complete per-span LWW versions ensures an out-of-order older
            // version arriving later for a retained bucket is never counted.
            if let Some(plan) = plan {
                let name = records_store_name(records_id.unwrap_or_default());
                let written = plan.write(runs_dir, &name, keyring, None);
                let mut st = view
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                match written {
                    Ok(done) => {
                        // Replaced runs stay on disk until a snapshot that no longer lists
                        // them is in place.
                        let _ = st.seen.finish_spill(done);
                        st.recompute_hot_seen_bytes();
                    }
                    // A merge input run cannot be read. Only this view loses its records: it
                    // refuses reads until it is recreated, the damaged run is never merged
                    // again, and the other views still save.
                    Err(e @ DbError::Corruption(_)) => {
                        st.seen.abort_spill();
                        view.mark_records_unreadable(&mut st, &e);
                        st.seen.discard_runs();
                        st.seen.discard_hot();
                        st.hot_seen_bytes = 0;
                    }
                    // The output run cannot be written, for example on a full disk. Every
                    // record stays in memory and a later save retries.
                    Err(e) => {
                        st.seen.abort_spill();
                        st.recompute_hot_seen_bytes();
                        return Err(e);
                    }
                }
            }
            // New aggregate pages are also written without the view lock, from the buckets taken
            // with the records above, and installed once every page is synced. A failure keeps
            // the pages listed before, and a later save writes the pages again. Installed pages
            // are recorded in `agg_page_writes`: if the save then fails before its snapshot is
            // in place, they are removed and the view lists its earlier pages again.
            let listed_view_pages = match placement {
                AggPlacement::Inline => None,
                AggPlacement::Reuse(pages) => Some(pages),
                AggPlacement::Write(mut pages, first_seq, payloads) => {
                    let written =
                        write_aggregate_pages(runs_dir, pages.id, first_seq, &payloads, keyring);
                    let mut st = match view.state.write() {
                        Ok(st) => st,
                        Err(e) => {
                            if let Ok(seqs) = &written {
                                remove_agg_page_files(runs_dir, pages.id, seqs);
                            }
                            return Err(DbError::LockPoisoned(e.to_string()));
                        }
                    };
                    match written {
                        Ok(seqs) => {
                            pages.seqs = seqs;
                            let previous = st.agg_pages.replace(pages.clone());
                            drop(st);
                            self.agg_page_writes
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(AggPageWrite {
                                    view: Arc::clone(view),
                                    previous,
                                    installed: pages.clone(),
                                });
                            Some(pages)
                        }
                        Err(e) => {
                            // The partial set is removed; its sequences stay unused.
                            if let Some(p) = st.agg_pages.as_mut().filter(|p| p.id == pages.id) {
                                p.next_seq = p.next_seq.max(pages.next_seq);
                            }
                            return Err(e);
                        }
                    }
                }
            };
            let (stale, unreadable, run_seqs, next_seq): (bool, bool, Vec<u64>, u64) = {
                let st = view
                    .state
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                (
                    st.stale_non_retractable,
                    st.records_unreadable,
                    st.seen.runs().iter().map(|r| r.seq()).collect(),
                    st.seen.next_seq(),
                )
            };
            if let Some(id) = records_id {
                let name = records_store_name(id);
                for &seq in &run_seqs {
                    listed_runs.insert(runs_dir.join(run_file_name(&name, seq)));
                }
            }

            // `RAGP01` section entry: the aggregate pages of a view whose buckets are not inline.
            match &listed_view_pages {
                Some(pages) => {
                    any_paged = true;
                    pages_section.push(1);
                    pages_section.extend_from_slice(&pages.id.to_le_bytes());
                    pages_section.extend_from_slice(&pages.next_seq.to_le_bytes());
                    pages_section.extend_from_slice(&(pages.seqs.len() as u32).to_le_bytes());
                    for &seq in &pages.seqs {
                        pages_section.extend_from_slice(&seq.to_le_bytes());
                        listed_pages.insert(runs_dir.join(agg_page_file_name(pages.id, seq)));
                    }
                }
                None => pages_section.push(0),
            }

            // `RLWW02` tail entry. The previous release refuses reads of a view with this flag,
            // so it never serves totals that a fill or a rebuild has not completed, or totals
            // whose buckets are in aggregate pages it cannot read.
            tail.push(u8::from(
                stale
                    || unreadable
                    || backfilling
                    || needs_rebuild
                    || !run_seqs.is_empty()
                    || listed_view_pages.is_some(),
            ));
            match retained_from {
                Some(rf) => {
                    tail.push(1);
                    tail.extend_from_slice(&rf.to_le_bytes());
                }
                None => tail.push(0),
            }
            tail.extend_from_slice(&inline_count.to_le_bytes());
            tail.extend_from_slice(&inline);

            // `RLWW03` trailer entry.
            trailer.push(
                u8::from(stale)
                    | (u8::from(unreadable) << 1)
                    | (u8::from(backfilling) << 2)
                    | (u8::from(needs_rebuild) << 3),
            );
            match records_id {
                Some(id) => {
                    trailer.push(1);
                    trailer.extend_from_slice(&id.to_le_bytes());
                }
                None => trailer.push(0),
            }
            trailer.extend_from_slice(&next_seq.to_le_bytes());
            trailer.extend_from_slice(&(run_seqs.len() as u32).to_le_bytes());
            for seq in run_seqs {
                trailer.extend_from_slice(&seq.to_le_bytes());
            }
        }

        raw.extend_from_slice(b"RLWW02");
        raw.extend_from_slice(&tail);
        raw.extend_from_slice(b"RLWW03");
        raw.extend_from_slice(&trailer);
        // Written only when a view has pages, so a snapshot whose buckets all fit inline keeps
        // the layout it had before pages existed.
        if any_paged {
            raw.extend_from_slice(b"RAGP01");
            raw.extend_from_slice(&pages_section);
        }
        Ok(SnapshotPass {
            raw,
            listed_runs,
            inline_bytes,
            listed_pages,
        })
    }

    /// Recover a complete [`IncrementalRollupEngine`] from a `TIMV01` snapshot without re-scanning
    /// any raw segments.
    pub fn load_snapshot(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        Self::load_snapshot_inner(path, keyring, true)
    }

    /// Load a snapshot the way the previous release does: the views and the `RLWW02` tail,
    /// ignoring the `RLWW03` trailer and every record run.
    #[cfg(test)]
    fn load_snapshot_as_previous_release(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        Self::load_snapshot_inner(path, keyring, false)
    }

    fn load_snapshot_inner(
        path: &Path,
        keyring: Option<&KeyRing>,
        honour_trailer: bool,
    ) -> Result<Self> {
        let runs_dir = rollup_record_runs_dir(path);
        let mut max_records_id = 0u64;
        let mut abandoned: Vec<(String, String)> = Vec::new();
        let raw = load_sealed_envelope(
            path,
            INCREMENTAL_MV_MAGIC,
            INCREMENTAL_MV_AAD,
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let mut pos = 0usize;
        let view_count = read_u32_le(&raw, &mut pos)? as usize;
        if view_count > MAX_SNAPSHOT_TOTAL_VIEWS {
            return Err(DbError::Corruption(format!(
                "MV snapshot view_count {view_count} exceeds cap {MAX_SNAPSHOT_TOTAL_VIEWS}"
            )));
        }

        let mut registry = ViewRegistry::default();
        let mut loaded_views: Vec<Arc<CompiledRollupView>> = Vec::with_capacity(view_count);
        let mut key_scratch = Vec::with_capacity(64);

        for _ in 0..view_count {
            let def_bytes = read_len_bytes(&raw, &mut pos)?;
            let def_str = std::str::from_utf8(def_bytes)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in MV def: {e}")))?;
            let def = RollupViewDef::from_json_stored(&json::parse(def_str)?)?;
            let ingested_spans = read_u64_le(&raw, &mut pos)?;
            let cardinality_overflow_drops = read_u64_le(&raw, &mut pos)?;
            let bucket_count = read_u32_le(&raw, &mut pos)? as usize;
            if bucket_count > MAX_SNAPSHOT_BUCKETS_PER_VIEW {
                return Err(DbError::Corruption(format!(
                    "MV snapshot bucket_count {bucket_count} exceeds cap"
                )));
            }

            let tenant_views_so_far = registry.by_tenant.get(&def.tenant_id).map_or(0, Vec::len);
            if tenant_views_so_far >= MAX_VIEWS_PER_TENANT {
                return Err(DbError::Corruption(format!(
                    "MV snapshot per-tenant view count exceeds cap {MAX_VIEWS_PER_TENANT} for tenant '{}'",
                    def.tenant_id
                )));
            }
            let budget = registry.tenant_budget(&def.tenant_id);
            let compiled = Arc::new(CompiledRollupView::new_with_budget(def, budget));
            let key = (compiled.def.tenant_id.clone(), compiled.def.name.clone());
            if registry.views.contains_key(&key) {
                return Err(DbError::Corruption(format!(
                    "duplicate rollup view '{}' for tenant '{}' in MV snapshot",
                    compiled.def.name, compiled.def.tenant_id
                )));
            }
            let mut buckets: BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>> = BTreeMap::new();
            let mut active_groups = 0usize;
            let mut active_group_bytes = 0usize;

            for _ in 0..bucket_count {
                let bucket_ts = read_u64_le(&raw, &mut pos)?;
                if buckets.contains_key(&bucket_ts) {
                    return Err(DbError::Corruption(format!(
                        "duplicate time bucket {bucket_ts} for rollup view '{}' in MV snapshot",
                        compiled.def.name
                    )));
                }
                let entry_count = read_u32_le(&raw, &mut pos)? as usize;
                if entry_count > MAX_SNAPSHOT_GROUPS_PER_BUCKET {
                    return Err(DbError::Corruption(format!(
                        "MV snapshot entry_count {entry_count} exceeds cap"
                    )));
                }
                let mut map = HashMap::with_capacity(entry_count.min(4096));
                for _ in 0..entry_count {
                    let dim_count = read_u32_le(&raw, &mut pos)? as usize;
                    if dim_count != compiled.def.group_by_fields.len() {
                        return Err(DbError::Corruption(
                            "MV snapshot dimension count mismatch".into(),
                        ));
                    }
                    let mut dims = Vec::with_capacity(dim_count);
                    for _ in 0..dim_count {
                        let db = read_len_bytes(&raw, &mut pos)?;
                        if db.len() > MAX_DIM_VALUE_BYTES {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot dimension length {} exceeds cap {MAX_DIM_VALUE_BYTES}",
                                db.len()
                            )));
                        }
                        let ds = std::str::from_utf8(db).map_err(|e| {
                            DbError::Corruption(format!("invalid UTF-8 in MV dim: {e}"))
                        })?;
                        dims.push(ds.to_string());
                    }
                    let met_count = read_u32_le(&raw, &mut pos)? as usize;
                    if met_count != compiled.def.metrics.len() {
                        return Err(DbError::Corruption(
                            "MV snapshot metric count mismatch".into(),
                        ));
                    }
                    let mut metrics = Vec::with_capacity(met_count);
                    for (m_idx, spec) in compiled.def.metrics.iter().enumerate() {
                        let ms = MetricState::decode_bin(&raw, &mut pos)?;
                        if !ms.matches_spec(spec) {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot metric[{m_idx}] variant mismatch for view '{}'",
                                compiled.def.name
                            )));
                        }
                        metrics.push(ms);
                    }
                    CompiledRollupView::encode_group_key_from_dims(&dims, &mut key_scratch);
                    let entry_bytes =
                        estimate_group_entry_bytes(key_scratch.len(), &dims, &metrics);
                    let prev = map.insert(
                        Arc::from(key_scratch.as_slice()),
                        RollupGroupEntry {
                            dims,
                            metrics,
                            approx_bytes: entry_bytes,
                        },
                    );
                    if prev.is_none() {
                        active_groups = active_groups.saturating_add(1);
                        active_group_bytes = active_group_bytes.saturating_add(entry_bytes);
                        if active_groups > compiled.def.max_groups_per_view {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot active_groups ({active_groups}) exceeds max_groups_per_view ({}) for view '{}'",
                                compiled.def.max_groups_per_view, compiled.def.name
                            )));
                        }
                    }
                }
                buckets.insert(bucket_ts, map);
            }

            let computed_active_groups: usize = buckets.values().map(HashMap::len).sum();
            let computed_active_bytes: usize = buckets
                .values()
                .flat_map(|m| m.values())
                .map(|e| e.approx_bytes)
                .sum();
            compiled
                .max_group_bytes
                .fetch_max(computed_active_bytes, Ordering::AcqRel);
            let tenant_total = compiled
                .tenant_budget
                .used_bytes
                .fetch_add(computed_active_bytes, Ordering::AcqRel)
                .saturating_add(computed_active_bytes);
            compiled
                .tenant_budget
                .limit_bytes
                .fetch_max(tenant_total, Ordering::AcqRel);
            {
                let mut st = compiled
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.buckets = buckets;
                st.active_groups = computed_active_groups;
                st.active_group_bytes = computed_active_bytes;
                st.ingested_spans = ingested_spans;
                st.cardinality_overflow_drops = cardinality_overflow_drops;
            }

            let tenant = compiled.def.tenant_id.clone();
            loaded_views.push(Arc::clone(&compiled));
            registry.views.insert(key, Arc::clone(&compiled));
            let count = {
                let list = registry.by_tenant.entry(tenant).or_default();
                list.push(Arc::clone(&compiled));
                list.len()
            };
            compiled
                .tenant_budget
                .view_count
                .store(count, Ordering::Release);
        }

        // Decode optional trailing `RLWW01` / `RLWW02` LWW seen-span & retention state (`TRA-282`).
        if pos + 6 <= raw.len()
            && (&raw[pos..pos + 6] == b"RLWW01" || &raw[pos..pos + 6] == b"RLWW02")
        {
            let has_retained_from = &raw[pos..pos + 6] == b"RLWW02";
            pos += 6;
            for compiled in &loaded_views {
                if pos >= raw.len() {
                    break;
                }
                let stale_non_retractable = raw[pos] != 0;
                pos += 1;
                let retained_from_bucket_ns = if has_retained_from {
                    if pos >= raw.len() {
                        return Err(DbError::Corruption("truncated RLWW02 retained_from tag".into()));
                    }
                    let has_rf = raw[pos] != 0;
                    pos += 1;
                    if has_rf {
                        Some(read_u64_le(&raw, &mut pos)?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let seen_cnt = read_u32_le(&raw, &mut pos)? as usize;
                let mut seen_spans = HashMap::with_capacity(seen_cnt.min(65_536));
                for _ in 0..seen_cnt {
                    let lk = read_len_bytes(&raw, &mut pos)?.to_vec();
                    let version = read_u64_le(&raw, &mut pos)?;
                    if pos >= raw.len() {
                        return Err(DbError::Corruption("truncated RLWW01 is_deleted".into()));
                    }
                    let is_deleted = raw[pos] != 0;
                    pos += 1;
                    let bucket_start_ns = read_u64_le(&raw, &mut pos)?;
                    let group_key: Arc<[u8]> = read_len_bytes(&raw, &mut pos)?.into();
                    let c_cnt = read_u32_le(&raw, &mut pos)? as usize;
                    let mut contribs = Vec::with_capacity(c_cnt);
                    let mut cost_provenance = crate::model::span::CostProvenance::Legacy;
                    for _ in 0..c_cnt {
                        if pos >= raw.len() {
                            return Err(DbError::Corruption("truncated RLWW01 contrib tag".into()));
                        }
                        let tag = raw[pos];
                        pos += 1;
                        if tag != 0 {
                            if tag != 1 {
                                cost_provenance =
                                    crate::model::span::CostProvenance::from_rollup_tag(tag);
                            }
                            if pos + 8 > raw.len() {
                                return Err(DbError::Corruption("truncated RLWW01 contrib f64".into()));
                            }
                            let v = f64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                            pos += 8;
                            contribs.push(Some(v));
                        } else {
                            contribs.push(None);
                        }
                    }
                    // The previous release wrote a tombstone, and an update that left the
                    // view's filter, with bucket 0 and no contribution, so the bucket of the
                    // version it replaced is unknown. Bucket eviction never reclaims such a
                    // record: a replay of that older version would then be counted again. A
                    // span whose start time falls in bucket 0 is kept the same way.
                    let unknown_bucket =
                        bucket_start_ns == 0 && contribs.is_empty() && group_key.is_empty();
                    seen_spans.insert(
                        lk,
                        RollupSeenRecord {
                            version,
                            is_deleted,
                            cost_provenance,
                            pricing_hash: None,
                            bucket_start_ns,
                            group_key,
                            contribs,
                            reclaim_bucket_ns: if unknown_bucket {
                                u64::MAX
                            } else {
                                bucket_start_ns
                            },
                        },
                    );
                }
                let mut st = compiled
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.stale_non_retractable = stale_non_retractable;
                st.retained_from_bucket_ns = retained_from_bucket_ns;
                st.seen = KeyedRecordStore::from_parts(seen_spans, Vec::new(), 1);
                st.recompute_hot_seen_bytes();
            }

            // Optional `RLWW03` trailer: real flags and the record runs of each view.
            if honour_trailer && pos + 6 <= raw.len() && &raw[pos..pos + 6] == b"RLWW03" {
                pos += 6;
                for compiled in &loaded_views {
                    let flags = read_u8(&raw, &mut pos)?;
                    let records_id = match read_u8(&raw, &mut pos)? {
                        0 => None,
                        _ => Some(read_u64_le(&raw, &mut pos)?),
                    };
                    let next_seq = read_u64_le(&raw, &mut pos)?;
                    let run_count = read_u32_le(&raw, &mut pos)? as usize;
                    if run_count > MAX_SNAPSHOT_RECORD_RUNS {
                        return Err(DbError::Corruption(format!(
                            "rollup snapshot lists {run_count} record runs for one view, above the cap {MAX_SNAPSHOT_RECORD_RUNS}"
                        )));
                    }
                    let mut seqs = Vec::with_capacity(run_count);
                    for _ in 0..run_count {
                        seqs.push(read_u64_le(&raw, &mut pos)?);
                    }
                    if !seqs.is_empty() && records_id.is_none() {
                        return Err(DbError::Corruption(
                            "rollup snapshot lists record runs without a run id".into(),
                        ));
                    }
                    if let Some(id) = records_id {
                        max_records_id = max_records_id.max(id);
                    }
                    // A missing or damaged run never fails the open: the view refuses reads
                    // until it is recreated, and every other view loads.
                    let mut runs = Vec::with_capacity(seqs.len());
                    let mut open_failed = false;
                    if let Some(id) = records_id {
                        let name = records_store_name(id);
                        for seq in seqs {
                            match RunHandle::open(&runs_dir, &name, seq, keyring, keyring.is_some()) {
                                Ok(run) => runs.push(Arc::new(run)),
                                Err(e) => {
                                    eprintln!(
                                        "[trajectdb] rollup view '{}' record run {seq} cannot be opened; its reads fail until it is dropped and recreated: {e}",
                                        compiled.def.name
                                    );
                                    open_failed = true;
                                    runs.clear();
                                    break;
                                }
                            }
                        }
                    }
                    let mut st = compiled
                        .state
                        .write()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    st.stale_non_retractable = flags & 1 != 0;
                    st.records_unreadable = flags & 2 != 0 || open_failed;
                    st.needs_rebuild = flags & 8 != 0;
                    // A fill that is not a rebuild belongs to a `CREATE ROLLUP VIEW` that never
                    // returned: drop the view rather than serve partial totals.
                    if flags & 4 != 0 && !st.needs_rebuild {
                        abandoned.push((
                            compiled.def.tenant_id.clone(),
                            compiled.def.name.clone(),
                        ));
                    }
                    st.records_id = records_id;
                    let hot: HashMap<Vec<u8>, RollupSeenRecord> = st
                        .seen
                        .hot_iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    st.seen = KeyedRecordStore::from_parts(hot, runs, next_seq);
                    st.recompute_hot_seen_bytes();
                }

                // Optional `RAGP01` section: the aggregate pages of views whose buckets did
                // not fit the snapshot.
                if pos + 6 <= raw.len() && &raw[pos..pos + 6] == b"RAGP01" {
                    pos += 6;
                    for compiled in &loaded_views {
                        if read_u8(&raw, &mut pos)? == 0 {
                            continue;
                        }
                        let id = read_u64_le(&raw, &mut pos)?;
                        let next_seq = read_u64_le(&raw, &mut pos)?;
                        let page_count = read_u32_le(&raw, &mut pos)? as usize;
                        if page_count > MAX_SNAPSHOT_AGG_PAGES {
                            return Err(DbError::Corruption(format!(
                                "rollup snapshot lists {page_count} aggregate pages for one view, above the cap {MAX_SNAPSHOT_AGG_PAGES}"
                            )));
                        }
                        let mut seqs = Vec::with_capacity(page_count);
                        for _ in 0..page_count {
                            seqs.push(read_u64_le(&raw, &mut pos)?);
                        }
                        max_records_id = max_records_id.max(id);
                        load_view_aggregate_pages(compiled, &runs_dir, id, next_seq, seqs, keyring)?;
                    }
                }
            }
        }

        // Never reuse the id of a run file or aggregate page left on disk, listed or not.
        if let Ok(rd) = std::fs::read_dir(&runs_dir) {
            for entry in rd.flatten() {
                if let Some(fname) = entry.file_name().to_str()
                    && let Some((name, _)) = parse_run_file_name(fname)
                    && let Some(id) = parse_records_id(name)
                {
                    max_records_id = max_records_id.max(id);
                }
                if let Some(fname) = entry.file_name().to_str()
                    && let Some(id) = parse_agg_page_id(fname)
                {
                    max_records_id = max_records_id.max(id);
                }
            }
        }

        for key in &abandoned {
            eprintln!(
                "[trajectdb] rollup view '{}' was dropped at open: its CREATE ROLLUP VIEW did not finish",
                key.1
            );
            if let Some(view) = registry.views.remove(key) {
                view.clear_buckets_and_release_budget();
                let remaining = if let Some(list) = registry.by_tenant.get_mut(&key.0) {
                    list.retain(|v| !Arc::ptr_eq(v, &view));
                    list.len()
                } else {
                    0
                };
                view.tenant_budget
                    .view_count
                    .store(remaining, Ordering::Release);
            }
        }
        let marks: BTreeSet<(String, String)> = registry
            .views
            .iter()
            .filter(|(_, v)| v.state.read().is_ok_and(|st| st.needs_rebuild))
            .map(|(k, _)| k.clone())
            .collect();
        let engine = Self::with_registry(
            registry,
            keyring.cloned(),
            max_records_id.saturating_add(1),
        );
        if let Ok(mut a) = engine.abandoned_backfills.lock() {
            *a = abandoned;
        }
        if let Ok(mut m) = engine.rebuild_marks.lock() {
            *m = marks;
        }
        Ok(engine)
    }
}

fn view_satisfies_metric(specs: &[RollupMetricSpec], req: &RollupMetricRequest) -> bool {
    match req {
        RollupMetricRequest::Count => specs
            .iter()
            .any(|s| matches!(s, RollupMetricSpec::Count { .. })),
        RollupMetricRequest::Sum(f) => specs.iter().any(|s| match s {
            RollupMetricSpec::Sum { field, .. } | RollupMetricSpec::Avg { field, .. } => {
                field.eq_ignore_ascii_case(f)
            }
            _ => false,
        }),
        RollupMetricRequest::Min(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::Min { field, .. } if field.eq_ignore_ascii_case(f))
        }),
        RollupMetricRequest::Max(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::Max { field, .. } if field.eq_ignore_ascii_case(f))
        }),
        RollupMetricRequest::Avg(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::Avg { field, .. } if field.eq_ignore_ascii_case(f))
        }),
        RollupMetricRequest::Quantile(f) => specs.iter().any(|s| {
            matches!(
                s,
                RollupMetricSpec::QuantileDDSketch { field, .. } if field.eq_ignore_ascii_case(f)
            )
        }),
        RollupMetricRequest::CountDistinct(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::UniqHll { field, .. } if field.eq_ignore_ascii_case(f))
        }),
    }
}

// ============================================================================
// Binary Snapshot Cursor Helpers
// ============================================================================

fn write_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| DbError::PayloadTooLarge("snapshot field exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("MV snapshot offset overflow".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("truncated MV snapshot".into()));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(read_slice(data, pos, 1)?[0])
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32> {
    let b = read_slice(data, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Result<u64> {
    let b = read_slice(data, pos, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_f64_le(data: &[u8], pos: &mut usize) -> Result<f64> {
    let b = read_slice(data, pos, 8)?;
    Ok(f64::from_le_bytes(b.try_into().unwrap()))
}

fn read_len_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32_le(data, pos)? as usize;
    read_slice(data, pos, len)
}

#[cfg(test)]
mod record_store_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SEC: u64 = 1_000_000_000;
    const BASE_NS: u64 = 1_760_000_000 * SEC;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "tdb_rollup_records_{label}_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn snapshot(&self) -> PathBuf {
            self.0.join("incremental_mvs.timv")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Span `id` in bucket `bucket` (1-second buckets).
    fn span(id: u64, bucket: u64, model: &str, cost: f64, ver: i64, deleted: bool) -> Span {
        let mut attributes = BTreeMap::new();
        attributes.insert("_version".into(), JsonValue::Int(ver));
        if deleted {
            attributes.insert("is_deleted".into(), JsonValue::Int(1));
        }
        let mut trace = [0u8; 16];
        trace[0] = 7;
        Span {
            trace_id: TraceId(trace),
            span_id: SpanId((id + 1).to_le_bytes()),
            model: model.into(),
            start_ns: BASE_NS + bucket * SEC,
            end_ns: BASE_NS + bucket * SEC + 1,
            cost_usd: cost,
            attributes,
            ..Default::default()
        }
    }

    fn view_def(name: &str, group_by: &[&str], filters: Vec<RollupFilter>, max_groups: usize) -> RollupViewDef {
        RollupViewDef {
            name: name.into(),
            tenant_id: String::new(),
            time_bucket_ns: SEC,
            group_by_fields: group_by.iter().map(|s| s.to_string()).collect(),
            where_filters: filters,
            metrics: vec![
                RollupMetricSpec::Count {
                    alias: "count".into(),
                },
                RollupMetricSpec::Sum {
                    field: "cost_usd".into(),
                    alias: "sum".into(),
                },
            ],
            max_groups_per_view: max_groups,
            created_ns: 0,
        }
    }

    fn engine_with(def: RollupViewDef) -> IncrementalRollupEngine {
        let eng = IncrementalRollupEngine::new();
        eng.create_view(def).unwrap();
        eng
    }

    fn feed(eng: &IncrementalRollupEngine, spans: &[Span]) {
        eng.ingest_batch(spans).unwrap();
    }

    fn view(eng: &IncrementalRollupEngine, name: &str) -> Arc<CompiledRollupView> {
        let reg = eng.registry.read().unwrap();
        Arc::clone(&reg.views[&(String::new(), name.to_string())])
    }

    /// COUNT and SUM over every retained group, read from the view state directly, so it
    /// works for views whose reads are refused.
    fn totals(eng: &IncrementalRollupEngine, name: &str) -> (u64, f64) {
        let v = view(eng, name);
        let st = v.state.read().unwrap();
        let (mut count, mut sum) = (0u64, 0.0f64);
        for bucket in st.buckets.values() {
            for entry in bucket.values() {
                for m in &entry.metrics {
                    match m {
                        MetricState::Count(c) => count += *c,
                        MetricState::Sum(s) => sum += *s,
                        _ => {}
                    }
                }
            }
        }
        (count, sum)
    }

    fn record(eng: &IncrementalRollupEngine, name: &str, id: u64) -> Option<RollupSeenRecord> {
        let key = encode_rollup_lww_key(&span(id, 0, "m1", 0.0, 0, false));
        let v = view(eng, name);
        let st = v.state.read().unwrap();
        st.seen.get(&key).cloned()
    }

    fn run_files(dir: &Path) -> Vec<PathBuf> {
        match std::fs::read_dir(dir) {
            Ok(rd) => rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.to_str().is_some_and(|s| s.ends_with(".rrun")))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// With tracking on, each save records the BLAKE3 hash of the file it wrote, with the
    /// file's size and modification time, and a save that fails before the file is written
    /// leaves no hash. A seeded hash is taken only while none is recorded, and the next save
    /// replaces it. Without tracking, a save records nothing.
    #[test]
    fn saved_snapshot_hash_matches_the_file_after_each_save() {
        let dir = TempDir::new("saved_hash");
        let path = dir.snapshot();
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 1_000));
        eng.save_snapshot(&path, None).unwrap();
        assert_eq!(eng.saved_snapshot_hash(), None, "an untracked save records a hash");
        eng.set_track_saved_hash(true);
        let mut hashes = Vec::new();
        for i in 0..2u64 {
            feed(&eng, &[span(i, i, "m1", 1.0, 1, false)]);
            eng.save_snapshot(&path, None).unwrap();
            let saved = eng
                .saved_snapshot_hash()
                .expect("a tracked save records the hash of its file");
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(saved.path, path);
            assert_eq!(saved.size, bytes.len() as u64);
            assert_eq!(saved.blake3, crate::model::ids::Hash256::of(&bytes).to_hex());
            assert_eq!(saved.modified, std::fs::metadata(&path).unwrap().modified().ok());
            hashes.push(saved.blake3);
        }
        assert_ne!(hashes[0], hashes[1], "the two saves wrote the same bytes");

        // A save that fails just before it writes the file leaves no hash recorded.
        feed(&eng, &[span(2, 2, "m1", 1.0, 1, false)]);
        save_faults::set_head(&path);
        let failed = eng.save_snapshot(&path, None);
        save_faults::clear_head(&path);
        assert!(failed.is_err());
        assert_eq!(eng.saved_snapshot_hash(), None, "a failed save left a hash recorded");

        // A seed fills only an empty record; the next save records its own hash.
        let seeded = SavedSnapshotHash {
            path: path.clone(),
            size: 1,
            modified: None,
            blake3: "a".repeat(64),
        };
        eng.seed_saved_snapshot_hash(seeded.clone()).unwrap();
        assert_eq!(eng.saved_snapshot_hash(), Some(seeded.clone()));
        eng.seed_saved_snapshot_hash(SavedSnapshotHash {
            blake3: "b".repeat(64),
            ..seeded.clone()
        })
        .unwrap();
        assert_eq!(eng.saved_snapshot_hash(), Some(seeded), "a seed replaced a recorded hash");
        eng.save_snapshot(&path, None).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            eng.saved_snapshot_hash().map(|s| s.blake3),
            Some(crate::model::ids::Hash256::of(&bytes).to_hex())
        );
    }

    /// The previous release's snapshot loader, frozen as that release shipped it: its view
    /// section and `RLWW01`/`RLWW02` tail parser, copied unchanged except that the records
    /// it decodes go into today's in-memory record store, each with its own bucket as the
    /// reclaim bucket because that release had no other. It stops after the tail, so an
    /// `RLWW03` trailer and every record run are invisible to it. Unlike
    /// `load_snapshot_as_previous_release`, it does not change when the tail written today
    /// changes, so a layout change that release cannot read fails these tests.
    fn frozen_previous_release_load(path: &Path) -> Result<IncrementalRollupEngine> {
        let raw = load_sealed_envelope(
            path,
            b"TIMV01",
            b"trajectdb.streaming.incremental_mv.v1",
            None,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let mut pos = 0usize;
        let view_count = read_u32_le(&raw, &mut pos)? as usize;
        if view_count > MAX_SNAPSHOT_VIEWS {
            return Err(DbError::Corruption(format!(
                "MV snapshot view_count {view_count} exceeds cap {MAX_SNAPSHOT_VIEWS}"
            )));
        }

        let mut registry = ViewRegistry::default();
        let mut loaded_views: Vec<Arc<CompiledRollupView>> = Vec::with_capacity(view_count);
        let mut key_scratch = Vec::with_capacity(64);

        for _ in 0..view_count {
            let def_bytes = read_len_bytes(&raw, &mut pos)?;
            let def_str = std::str::from_utf8(def_bytes)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in MV def: {e}")))?;
            let def = RollupViewDef::from_json_stored(&json::parse(def_str)?)?;
            let ingested_spans = read_u64_le(&raw, &mut pos)?;
            let cardinality_overflow_drops = read_u64_le(&raw, &mut pos)?;
            let bucket_count = read_u32_le(&raw, &mut pos)? as usize;
            if bucket_count > MAX_SNAPSHOT_BUCKETS_PER_VIEW {
                return Err(DbError::Corruption(format!(
                    "MV snapshot bucket_count {bucket_count} exceeds cap"
                )));
            }

            let compiled = Arc::new(CompiledRollupView::new(def));
            let key = (compiled.def.tenant_id.clone(), compiled.def.name.clone());
            if registry.views.contains_key(&key) {
                return Err(DbError::Corruption(format!(
                    "duplicate rollup view '{}' for tenant '{}' in MV snapshot",
                    compiled.def.name, compiled.def.tenant_id
                )));
            }
            let mut buckets: BTreeMap<u64, HashMap<Arc<[u8]>, RollupGroupEntry>> = BTreeMap::new();
            let mut active_groups = 0usize;

            for _ in 0..bucket_count {
                let bucket_ts = read_u64_le(&raw, &mut pos)?;
                if buckets.contains_key(&bucket_ts) {
                    return Err(DbError::Corruption(format!(
                        "duplicate time bucket {bucket_ts} for rollup view '{}' in MV snapshot",
                        compiled.def.name
                    )));
                }
                let entry_count = read_u32_le(&raw, &mut pos)? as usize;
                if entry_count > MAX_SNAPSHOT_GROUPS_PER_BUCKET {
                    return Err(DbError::Corruption(format!(
                        "MV snapshot entry_count {entry_count} exceeds cap"
                    )));
                }
                let mut map = HashMap::with_capacity(entry_count.min(4096));
                for _ in 0..entry_count {
                    let dim_count = read_u32_le(&raw, &mut pos)? as usize;
                    if dim_count != compiled.def.group_by_fields.len() {
                        return Err(DbError::Corruption(
                            "MV snapshot dimension count mismatch".into(),
                        ));
                    }
                    let mut dims = Vec::with_capacity(dim_count);
                    for _ in 0..dim_count {
                        let db = read_len_bytes(&raw, &mut pos)?;
                        if db.len() > MAX_DIM_VALUE_BYTES {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot dimension length {} exceeds cap {MAX_DIM_VALUE_BYTES}",
                                db.len()
                            )));
                        }
                        let ds = std::str::from_utf8(db).map_err(|e| {
                            DbError::Corruption(format!("invalid UTF-8 in MV dim: {e}"))
                        })?;
                        dims.push(ds.to_string());
                    }
                    let met_count = read_u32_le(&raw, &mut pos)? as usize;
                    if met_count != compiled.def.metrics.len() {
                        return Err(DbError::Corruption(
                            "MV snapshot metric count mismatch".into(),
                        ));
                    }
                    let mut metrics = Vec::with_capacity(met_count);
                    for (m_idx, spec) in compiled.def.metrics.iter().enumerate() {
                        let ms = MetricState::decode_bin(&raw, &mut pos)?;
                        if !ms.matches_spec(spec) {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot metric[{m_idx}] variant mismatch for view '{}'",
                                compiled.def.name
                            )));
                        }
                        metrics.push(ms);
                    }
                    CompiledRollupView::encode_group_key_from_dims(&dims, &mut key_scratch);
                    let entry_bytes =
                        estimate_group_entry_bytes(key_scratch.len(), &dims, &metrics);
                    if map
                        .insert(
                            Arc::from(key_scratch.as_slice()),
                            RollupGroupEntry {
                                dims,
                                metrics,
                                approx_bytes: entry_bytes,
                            },
                        )
                        .is_none()
                    {
                        active_groups = active_groups.saturating_add(1);
                        if active_groups > compiled.def.max_groups_per_view {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot active_groups ({active_groups}) exceeds max_groups_per_view ({}) for view '{}'",
                                compiled.def.max_groups_per_view, compiled.def.name
                            )));
                        }
                    }
                }
                buckets.insert(bucket_ts, map);
            }

            let computed_active_groups: usize = buckets.values().map(HashMap::len).sum();
            {
                let mut st = compiled
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.buckets = buckets;
                st.active_groups = computed_active_groups;
                st.ingested_spans = ingested_spans;
                st.cardinality_overflow_drops = cardinality_overflow_drops;
            }

            let tenant = compiled.def.tenant_id.clone();
            loaded_views.push(Arc::clone(&compiled));
            registry.views.insert(key, Arc::clone(&compiled));
            registry.by_tenant.entry(tenant).or_default().push(compiled);
        }

        if pos + 6 <= raw.len()
            && (&raw[pos..pos + 6] == b"RLWW01" || &raw[pos..pos + 6] == b"RLWW02")
        {
            let has_retained_from = &raw[pos..pos + 6] == b"RLWW02";
            pos += 6;
            for compiled in &loaded_views {
                if pos >= raw.len() {
                    break;
                }
                let stale_non_retractable = raw[pos] != 0;
                pos += 1;
                let retained_from_bucket_ns = if has_retained_from {
                    if pos >= raw.len() {
                        return Err(DbError::Corruption("truncated RLWW02 retained_from tag".into()));
                    }
                    let has_rf = raw[pos] != 0;
                    pos += 1;
                    if has_rf {
                        Some(read_u64_le(&raw, &mut pos)?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let seen_cnt = read_u32_le(&raw, &mut pos)? as usize;
                let mut seen_spans = HashMap::with_capacity(seen_cnt.min(65_536));
                for _ in 0..seen_cnt {
                    let lk = read_len_bytes(&raw, &mut pos)?.to_vec();
                    let version = read_u64_le(&raw, &mut pos)?;
                    if pos >= raw.len() {
                        return Err(DbError::Corruption("truncated RLWW01 is_deleted".into()));
                    }
                    let is_deleted = raw[pos] != 0;
                    pos += 1;
                    let bucket_start_ns = read_u64_le(&raw, &mut pos)?;
                    let group_key: Arc<[u8]> = read_len_bytes(&raw, &mut pos)?.into();
                    let c_cnt = read_u32_le(&raw, &mut pos)? as usize;
                    let mut contribs = Vec::with_capacity(c_cnt);
                    let mut cost_provenance = crate::model::span::CostProvenance::Legacy;
                    for _ in 0..c_cnt {
                        if pos >= raw.len() {
                            return Err(DbError::Corruption("truncated RLWW01 contrib tag".into()));
                        }
                        let tag = raw[pos];
                        pos += 1;
                        if tag != 0 {
                            if tag != 1 {
                                cost_provenance =
                                    crate::model::span::CostProvenance::from_rollup_tag(tag);
                            }
                            if pos + 8 > raw.len() {
                                return Err(DbError::Corruption("truncated RLWW01 contrib f64".into()));
                            }
                            let v = f64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                            pos += 8;
                            contribs.push(Some(v));
                        } else {
                            contribs.push(None);
                        }
                    }
                    seen_spans.insert(
                        lk,
                        RollupSeenRecord {
                            version,
                            is_deleted,
                            cost_provenance,
                            pricing_hash: None,
                            bucket_start_ns,
                            group_key,
                            contribs,
                            reclaim_bucket_ns: bucket_start_ns,
                        },
                    );
                }
                let mut st = compiled
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.stale_non_retractable = stale_non_retractable;
                st.retained_from_bucket_ns = retained_from_bucket_ns;
                st.seen = KeyedRecordStore::from_parts(seen_spans, Vec::new(), 1);
                st.recompute_hot_seen_bytes();
            }
        }

        Ok(IncrementalRollupEngine::with_registry(registry, None, 1))
    }

    const S: u64 = 100;
    const T: u64 = 101;

    #[test]
    fn tombstone_record_outlives_eviction_of_an_older_bucket() {
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        feed(&eng, &[span(1, 1, "m1", 1.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 0.0, 2, true)]);
        let rec = record(&eng, "v", S).expect("tombstone record");
        assert!(rec.is_deleted);
        assert_eq!(rec.bucket_start_ns, BASE_NS + 5 * SEC, "tombstone keeps its own bucket");
        // A new group in a full view evicts bucket 1.
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        assert_eq!(eng.retained_from_bucket_ns("v", "").unwrap(), Some(BASE_NS + 2 * SEC));
        // A replay of the deleted span's first version must not count it again.
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
    }

    #[test]
    fn filtered_out_update_record_outlives_eviction_of_an_older_bucket() {
        let only_m1 = vec![RollupFilter::Eq {
            field: "model".into(),
            value: "m1".into(),
        }];
        let eng = engine_with(view_def("v", &[], only_m1, 2));
        feed(&eng, &[span(1, 1, "m1", 1.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        // The update leaves the view's filter: its contribution is retracted.
        feed(&eng, &[span(S, 5, "m2", 10.0, 2, false)]);
        assert_eq!(record(&eng, "v", S).unwrap().bucket_start_ns, BASE_NS + 5 * SEC);
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
    }

    #[test]
    fn update_before_retained_from_records_the_new_version() {
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        feed(&eng, &[span(1, 1, "m1", 1.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        assert_eq!(eng.retained_from_bucket_ns("v", "").unwrap(), Some(BASE_NS + 2 * SEC));
        // Version 2 moves the span before `retained_from`: retracted, not counted again.
        feed(&eng, &[span(S, 0, "m1", 10.0, 2, false)]);
        let rec = record(&eng, "v", S).unwrap();
        assert_eq!(rec.version, 2);
        assert_eq!(rec.bucket_start_ns, BASE_NS + 5 * SEC, "later of the two buckets");
        assert_eq!(totals(&eng, "v"), (2, 6.0));
        // A replay of version 2 must not retract the first version a second time.
        feed(&eng, &[span(S, 0, "m1", 10.0, 2, false)]);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
    }

    #[test]
    fn update_to_a_bucket_older_than_every_retained_bucket_records_the_new_version() {
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        feed(&eng, &[span(S, 3, "m1", 10.0, 2, false)]);
        assert_eq!(record(&eng, "v", S).unwrap().version, 2);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
        feed(&eng, &[span(S, 3, "m1", 10.0, 2, false)]);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
    }

    #[test]
    fn update_into_the_evicted_oldest_bucket_records_the_new_version() {
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        // A new group in the oldest bucket evicts that bucket and is dropped.
        feed(&eng, &[span(S, 5, "m2", 10.0, 2, false)]);
        let rec = record(&eng, "v", S).unwrap();
        assert_eq!((rec.version, rec.bucket_start_ns), (2, BASE_NS + 5 * SEC));
        assert_eq!(totals(&eng, "v"), (1, 2.0));
        feed(&eng, &[span(S, 5, "m2", 10.0, 2, false)]);
        assert_eq!(totals(&eng, "v"), (1, 2.0));
    }

    #[test]
    fn update_dropped_by_a_full_view_records_the_new_version() {
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(3, 5, "m2", 2.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m3", 10.0, 2, false)]);
        assert_eq!(record(&eng, "v", S).unwrap().version, 2);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
        feed(&eng, &[span(S, 5, "m3", 10.0, 2, false)]);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
    }

    #[test]
    fn records_past_the_former_cap_spill_to_runs_and_stay_exact_across_reopen() {
        const N: u64 = 260_000;
        const BATCH: u64 = 10_000;
        let dir = TempDir::new("spill");
        let eng = engine_with(view_def("big", &[], Vec::new(), 100_000));
        for start in (0..N).step_by(BATCH as usize) {
            let batch: Vec<Span> = (start..start + BATCH)
                .map(|i| span(i, 0, "m1", 1.0, 1, false))
                .collect();
            feed(&eng, &batch);
        }
        assert!(eng.record_spill_wanted(), "ingest asks for an early save");
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        assert!(!eng.record_spill_wanted());
        let runs_dir = rollup_record_runs_dir(&dir.snapshot());
        assert!(!run_files(&runs_dir).is_empty(), "records moved to a run");
        assert_eq!(view(&eng, "big").state.read().unwrap().seen.hot_len(), 0);

        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(totals(&eng, "big"), (N, N as f64));
        // Open-time replay of already counted spans changes nothing.
        let replay: Vec<Span> = (0..20_000).map(|i| span(i, 0, "m1", 1.0, 1, false)).collect();
        feed(&eng, &replay);
        assert_eq!(totals(&eng, "big"), (N, N as f64));
        // Updates and tombstones of spans whose records live only in runs retract exactly.
        let updates: Vec<Span> = (0..1_000).map(|i| span(i, 0, "m1", 3.0, 2, false)).collect();
        let deletes: Vec<Span> = (1_000..2_000).map(|i| span(i, 0, "m1", 0.0, 2, true)).collect();
        feed(&eng, &updates);
        feed(&eng, &deletes);
        assert_eq!(totals(&eng, "big"), (N - 1_000, N as f64 + 1_000.0));
        let rows = eng.query_rollup("big", "", None, &[]).unwrap().rows;
        assert_eq!(rows[0].count("count"), Some(N - 1_000));

        // Save and reopen again: the newest records win over the older runs.
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        feed(&eng, &updates);
        feed(&eng, &deletes);
        assert_eq!(totals(&eng, "big"), (N - 1_000, N as f64 + 1_000.0));
        assert!(eng.query_rollup("big", "", None, &[]).is_ok());

        // The previous release cannot see the runs, so it must refuse reads.
        let old = IncrementalRollupEngine::load_snapshot_as_previous_release(&dir.snapshot(), None)
            .unwrap();
        let err = old.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("non-retractable"), "got: {err}");
        // The same through a frozen copy of that release's parser.
        let frozen = frozen_previous_release_load(&dir.snapshot())
            .expect("the previous release's parser reads the snapshot");
        let err = frozen.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("non-retractable"), "got: {err}");
    }

    #[test]
    fn small_views_keep_records_inline_and_the_previous_release_reads_them() {
        let dir = TempDir::new("inline");
        let eng = engine_with(view_def("small", &["model"], Vec::new(), 100));
        let spans: Vec<Span> = (0..10).map(|i| span(i, 0, "m1", 1.0, 1, false)).collect();
        feed(&eng, &spans);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        assert!(run_files(&rollup_record_runs_dir(&dir.snapshot())).is_empty());
        for old in [false, true] {
            let eng = if old {
                IncrementalRollupEngine::load_snapshot_as_previous_release(&dir.snapshot(), None)
                    .unwrap()
            } else {
                IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap()
            };
            feed(&eng, &spans);
            assert_eq!(totals(&eng, "small"), (10, 10.0));
            assert!(eng.query_rollup("small", "", None, &[]).is_ok());
        }
        // A frozen copy of the previous release's parser finds every record in the tail, so a
        // resend changes nothing there either.
        let frozen = frozen_previous_release_load(&dir.snapshot())
            .expect("the previous release's parser reads the snapshot");
        assert_eq!(view(&frozen, "small").state.read().unwrap().seen.hot_len(), 10);
        feed(&frozen, &spans);
        assert_eq!(totals(&frozen, "small"), (10, 10.0));
        assert!(frozen.query_rollup("small", "", None, &[]).is_ok());
    }

    /// A tombstone the previous release saved in the snapshot tail with bucket 0 survives
    /// the eviction of every bucket before the deleted span's own and a full merge of the
    /// view's records, so a replay of the span's first version is not counted again.
    #[test]
    fn a_previous_release_tombstone_at_bucket_zero_survives_eviction_and_a_full_merge() {
        const U: u64 = 102;
        let dir = TempDir::new("legacy_tombstone");
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        feed(&eng, &[span(1, 1, "m1", 1.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 0.0, 2, true)]);
        // Store the tombstone the way the previous release did: bucket 0, no contribution.
        let key = encode_rollup_lww_key(&span(S, 0, "m1", 0.0, 0, false));
        view(&eng, "v")
            .state
            .write()
            .unwrap()
            .seen
            .insert(key, RollupSeenRecord::without_contribution(2, true, 0));
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let runs_dir = rollup_record_runs_dir(&dir.snapshot());
        assert!(run_files(&runs_dir).is_empty(), "the tombstone is in the snapshot tail");

        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        let rec = record(&eng, "v", S).expect("tombstone record");
        assert_eq!((rec.version, rec.is_deleted, rec.bucket_start_ns), (2, true, 0));
        assert_eq!(rec.reclaim_bucket_ns, u64::MAX, "its replaced bucket is unknown");
        // A new group in the full view evicts bucket 1.
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        assert_eq!(eng.retained_from_bucket_ns("v", "").unwrap(), Some(BASE_NS + 2 * SEC));
        // A version that moves span U to an earlier bucket needs a run, so the next save
        // moves the view's records to its first run: a full merge that reclaims records of
        // buckets before `retained_from`.
        feed(&eng, &[span(U, 6, "m1", 1.0, 1, false)]);
        feed(&eng, &[span(U, 5, "m1", 1.0, 2, false)]);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        assert!(!run_files(&runs_dir).is_empty(), "the records moved to a run");
        assert_eq!(view(&eng, "v").state.read().unwrap().seen.hot_len(), 0);
        // A replay of the deleted span's first version must not count it again.
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
        assert_eq!(totals(&eng, "v"), (3, 7.0));
    }

    #[test]
    fn a_missing_run_refuses_reads_of_that_view_only() {
        let dir = TempDir::new("missing");
        let eng = IncrementalRollupEngine::new();
        eng.create_view(view_def("big", &[], Vec::new(), 100)).unwrap();
        // This view matches no span, so it holds no records and no runs.
        let only_m9 = vec![RollupFilter::Eq {
            field: "model".into(),
            value: "m9".into(),
        }];
        eng.create_view(view_def("other", &["model"], only_m9, 100)).unwrap();
        let batch: Vec<Span> = (0..ROLLUP_RECORD_SPILL_THRESHOLD as u64)
            .map(|i| span(i, 0, "m1", 1.0, 1, false))
            .collect();
        feed(&eng, &batch);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let big_id = view(&eng, "big")
            .state
            .read()
            .unwrap()
            .records_id
            .expect("big spilled to a run");
        let big_prefix = format!("{}.", records_store_name(big_id));
        let big_runs: Vec<PathBuf> = run_files(&rollup_record_runs_dir(&dir.snapshot()))
            .into_iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&big_prefix))
            })
            .collect();
        assert!(!big_runs.is_empty());
        for run in big_runs {
            std::fs::remove_file(run).unwrap();
        }
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        let err = eng.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("per-span LWW records"), "got: {err}");
        assert!(eng.query_rollup("other", "", None, &[]).is_ok());
        // Ingest keeps working for an unreadable view.
        feed(&eng, &batch[..10]);
    }

    #[test]
    fn a_damaged_run_found_during_ingest_refuses_reads_instead_of_failing_ingest() {
        let dir = TempDir::new("damaged");
        let eng = engine_with(view_def("big", &[], Vec::new(), 100));
        let batch: Vec<Span> = (0..ROLLUP_RECORD_SPILL_THRESHOLD as u64)
            .map(|i| span(i, 0, "m1", 1.0, 1, false))
            .collect();
        feed(&eng, &batch);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        for run in run_files(&rollup_record_runs_dir(&dir.snapshot())) {
            // Damage every data block; the index and footer stay valid.
            let mut bytes = std::fs::read(&run).unwrap();
            let len = bytes.len();
            let mut index_len = [0u8; 8];
            index_len.copy_from_slice(&bytes[len - 16..len - 8]);
            let data_end = len - 24 - u64::from_le_bytes(index_len) as usize;
            for b in &mut bytes[16..data_end] {
                *b ^= 0xFF;
            }
            std::fs::write(&run, &bytes).unwrap();
        }
        // An update needs the run record of span 0: the read fails, ingest does not.
        eng.ingest_batch(&[span(0, 0, "m1", 5.0, 2, false)]).unwrap();
        let err = eng.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("per-span LWW records"), "got: {err}");
    }

    /// Flip every data block byte of each run in `dir`; the index and footer stay valid.
    fn damage_data_blocks(dir: &Path) {
        for run in run_files(dir) {
            let mut bytes = std::fs::read(&run).unwrap();
            let len = bytes.len();
            let mut index_len = [0u8; 8];
            index_len.copy_from_slice(&bytes[len - 16..len - 8]);
            let data_end = len - 24 - u64::from_le_bytes(index_len) as usize;
            for b in &mut bytes[16..data_end] {
                *b ^= 0xFF;
            }
            std::fs::write(&run, &bytes).unwrap();
        }
    }

    /// Span `id` of a second trace, whose record key sorts after every key of [`span`].
    fn later_span(id: u64, model: &str) -> Span {
        let mut sp = span(id, 0, model, 1.0, 1, false);
        sp.trace_id.0[0] = 8;
        sp
    }

    fn only_model(model: &str) -> Vec<RollupFilter> {
        vec![RollupFilter::Eq {
            field: "model".into(),
            value: model.into(),
        }]
    }

    #[test]
    fn a_damaged_merge_input_marks_only_its_view_unreadable_and_the_save_succeeds() {
        let dir = TempDir::new("damaged_merge");
        let eng = IncrementalRollupEngine::new();
        eng.create_view(view_def("big", &[], only_model("m1"), 100)).unwrap();
        eng.create_view(view_def("other", &["model"], only_model("m2"), 100)).unwrap();
        let first: Vec<Span> = (0..ROLLUP_RECORD_SPILL_THRESHOLD as u64)
            .map(|i| span(i, 0, "m1", 1.0, 1, false))
            .collect();
        feed(&eng, &first);
        feed(&eng, &[span(1_000_000, 0, "m2", 2.0, 1, false)]);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let runs_dir = rollup_record_runs_dir(&dir.snapshot());
        let big_id = view(&eng, "big")
            .state
            .read()
            .unwrap()
            .records_id
            .expect("big spilled to a run");
        let big_prefix = format!("{}.", records_store_name(big_id));
        let big_runs: Vec<PathBuf> = run_files(&runs_dir)
            .into_iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&big_prefix))
            })
            .collect();
        assert_eq!(big_runs.len(), 1);
        for run in &big_runs {
            let mut bytes = std::fs::read(run).unwrap();
            let len = bytes.len();
            let mut index_len = [0u8; 8];
            index_len.copy_from_slice(&bytes[len - 16..len - 8]);
            let data_end = len - 24 - u64::from_le_bytes(index_len) as usize;
            for b in &mut bytes[16..data_end] {
                *b ^= 0xFF;
            }
            std::fs::write(run, &bytes).unwrap();
        }

        // The new keys sort after the damaged run, so ingest never reads it. The next save
        // merges the new records with that run and cannot read it.
        let second: Vec<Span> = (0..ROLLUP_RECORD_SPILL_THRESHOLD as u64)
            .map(|i| later_span(i, "m1"))
            .collect();
        feed(&eng, &second);
        assert!(eng.query_rollup("big", "", None, &[]).is_ok(), "ingest did not read the run");
        feed(&eng, &[span(1_000_001, 0, "m2", 3.0, 1, false)]);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let remaining_big_runs: Vec<PathBuf> = run_files(&runs_dir)
            .into_iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&big_prefix))
            })
            .collect();
        assert!(remaining_big_runs.is_empty(), "the damaged run is no longer listed");
        assert_eq!(view(&eng, "big").state.read().unwrap().seen.hot_len(), 0);
        let err = eng.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("per-span LWW records"), "got: {err}");

        // The other view saved, and the flag survives a reopen.
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(totals(&eng, "other"), (2, 5.0));
        assert!(eng.query_rollup("other", "", None, &[]).is_ok());
        let err = eng.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("per-span LWW records"), "got: {err}");
    }

    #[test]
    fn an_unreadable_view_drops_its_records_at_each_save_and_saves_keep_succeeding() {
        let dir = TempDir::new("unreadable_save");
        let eng = engine_with(view_def("big", &[], Vec::new(), 100));
        let batch: Vec<Span> = (0..ROLLUP_RECORD_SPILL_THRESHOLD as u64)
            .map(|i| span(i, 0, "m1", 1.0, 1, false))
            .collect();
        feed(&eng, &batch);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let runs_dir = rollup_record_runs_dir(&dir.snapshot());
        damage_data_blocks(&runs_dir);
        // An update reads the damaged run, so the view becomes unreadable.
        eng.ingest_batch(&[span(0, 0, "m1", 5.0, 2, false)]).unwrap();
        assert!(eng.query_rollup("big", "", None, &[]).is_err());
        // Ingest keeps adding records. Each save drops them instead of merging the damaged run.
        for round in 0..2u64 {
            let more: Vec<Span> = (0..ROLLUP_RECORD_SPILL_THRESHOLD as u64)
                .map(|i| later_span(round * 1_000_000 + i, "m1"))
                .collect();
            feed(&eng, &more);
            eng.save_snapshot(&dir.snapshot(), None).unwrap();
            assert_eq!(view(&eng, "big").state.read().unwrap().seen.hot_len(), 0);
            assert!(run_files(&runs_dir).is_empty());
        }
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        let err = eng.query_rollup("big", "", None, &[]).unwrap_err();
        assert!(err.to_string().contains("per-span LWW records"), "got: {err}");
    }

    #[test]
    fn inline_records_that_push_the_payload_over_the_cap_move_to_a_run() {
        let dir = TempDir::new("inline_cap");
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 100));
        let spans: Vec<Span> = (0..200).map(|i| span(i, 0, "m1", 1.0, 1, false)).collect();
        feed(&eng, &spans);
        // The aggregates fit in 4 KiB; the 200 records kept inline do not.
        eng.save_snapshot_with_caps(&dir.snapshot(), None, 4096, MAX_INLINE_RECORD_BYTES)
            .unwrap();
        let runs_dir = rollup_record_runs_dir(&dir.snapshot());
        assert_eq!(run_files(&runs_dir).len(), 1, "records moved to a run");
        assert_eq!(view(&eng, "v").state.read().unwrap().seen.hot_len(), 0);
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        feed(&eng, &spans);
        assert_eq!(totals(&eng, "v"), (200, 200.0));
        feed(&eng, &[span(0, 0, "m1", 3.0, 2, false)]);
        assert_eq!(totals(&eng, "v"), (200, 202.0));
    }

    /// Full run merges retain every per-span LWW record even after its bucket is evicted,
    /// so an out-of-order older version arriving later for a still-retained bucket is never
    /// counted (both for live winners and tombstones), before and after a reopen.
    #[test]
    fn a_full_merge_retains_evicted_bucket_records_and_blocks_older_versions_in_retained_buckets() {
        let dir = TempDir::new("preserve_evicted_lww");
        // No inline budget: every in-memory record moves to a run.
        let save = |eng: &IncrementalRollupEngine| {
            eng.save_snapshot_with_caps(&dir.snapshot(), None, MAX_SNAPSHOT_PAYLOAD_BYTES, 0)
                .unwrap();
        };
        let run_entries = |eng: &IncrementalRollupEngine| -> u64 {
            let v = view(eng, "v");
            let st = v.state.read().unwrap();
            st.seen.runs().iter().map(|r| r.total_entries()).sum()
        };
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        // Bucket 0 holds live v2 spans plus a v2 tombstone (span 1_199).
        let old: Vec<Span> = (1_000..1_199)
            .map(|i| span(i, 0, "m1", 1.0, 2, false))
            .chain(std::iter::once(span(1_199, 0, "m1", 0.0, 2, true)))
            .collect();
        feed(&eng, &old);
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false), span(T, 5, "m1", 4.0, 1, false)]);
        feed(&eng, &[span(S, 5, "m1", 0.0, 2, true)]);
        save(&eng);
        assert_eq!(run_entries(&eng), 202);

        // A new group in the full view evicts bucket 0.
        let newer: Vec<Span> = (2_000..2_300).map(|i| span(i, 6, "m1", 1.0, 1, false)).collect();
        feed(&eng, &newer);
        assert_eq!(eng.retained_from_bucket_ns("v", "").unwrap(), Some(BASE_NS + SEC));
        // Full merge rewrites every run and keeps all 502 per-span LWW records intact.
        save(&eng);
        assert_eq!(view(&eng, "v").state.read().unwrap().seen.runs().len(), 1);
        assert_eq!(run_entries(&eng), 202 + 300);
        assert_eq!(totals(&eng, "v"), (301, 304.0));

        // Out-of-order older versions arriving in retained bucket 5 for keys whose v2 lived
        // (or was tombstoned) in evicted bucket 0 must NOT be counted!
        let late_older = [
            span(S, 5, "m1", 10.0, 1, false),
            span(1_000, 5, "m1", 9.0, 1, false),
            span(1_199, 5, "m1", 7.0, 1, false),
        ];
        feed(&eng, &late_older);
        assert_eq!(totals(&eng, "v"), (301, 304.0));
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        feed(&eng, &late_older);
        assert_eq!(totals(&eng, "v"), (301, 304.0));
        assert!(eng.query_rollup("v", "", None, &[]).is_ok());
    }

    /// An explicit newer LWW version that is not counted on first arrival (outside the view's
    /// WHERE filter, before `retained_from`, or dropped in a full view) still records its
    /// version so an out-of-order older version arriving later in a retained bucket matching
    /// the filter is never counted, before and after save/reopen.
    #[test]
    fn uncounted_first_arrival_lww_version_blocks_later_older_version() {
        let dir = TempDir::new("uncounted_first_lww");
        // Case 1: WHERE filter rejects v2 on first arrival; later v1 matches WHERE.
        {
            let eng = engine_with(view_def("v_where", &["model"], only_model("m1"), 10));
            feed(&eng, &[span(S, 5, "m2", 50.0, 2, false)]);
            assert_eq!(totals(&eng, "v_where"), (0, 0.0));
            feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
            assert_eq!(totals(&eng, "v_where"), (0, 0.0));
            eng.save_snapshot(&dir.snapshot(), None).unwrap();
            let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
            feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
            assert_eq!(totals(&eng, "v_where"), (0, 0.0));
        }

        // Case 2: v2 arrives before `retained_from` on first arrival; later v1 falls in a
        // retained bucket.
        {
            let eng = engine_with(view_def("v_ret", &["model"], Vec::new(), 2));
            feed(&eng, &[span(1, 1, "m1", 1.0, 1, false)]);
            feed(&eng, &[span(T, 5, "m1", 4.0, 1, false)]);
            feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
            assert_eq!(
                eng.retained_from_bucket_ns("v_ret", "").unwrap(),
                Some(BASE_NS + 2 * SEC)
            );
            // First version seen for S is v2 in evicted bucket 0 (< retained_from).
            feed(&eng, &[span(S, 0, "m1", 99.0, 2, false)]);
            assert_eq!(totals(&eng, "v_ret"), (2, 6.0));
            // Out-of-order v1 arrives in retained bucket 5: must be ignored.
            feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
            assert_eq!(totals(&eng, "v_ret"), (2, 6.0));
        }

        // Case 3: v2 arrives in an evicted oldest bucket of a full view; later v1 falls in a
        // retained bucket.
        {
            let eng = engine_with(view_def("v_full", &["model"], Vec::new(), 2));
            feed(&eng, &[span(T, 5, "m1", 4.0, 1, false)]);
            feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
            // New group m2 in oldest bucket 5 evicts bucket 5 and drops S v2.
            feed(&eng, &[span(S, 5, "m2", 99.0, 2, false)]);
            assert_eq!(totals(&eng, "v_full"), (1, 2.0));
            // Out-of-order v1 arrives in retained bucket 6: must be ignored.
            feed(&eng, &[span(S, 6, "m1", 10.0, 1, false)]);
            assert_eq!(totals(&eng, "v_full"), (1, 2.0));
        }
    }

    /// An update that moves a span to an earlier bucket keeps its record while the bucket of
    /// the version it replaced is retained, so a late replay of that version is not counted,
    /// even after a merge that reclaims the earlier bucket and after a reopen.
    #[test]
    fn an_update_to_an_earlier_bucket_keeps_its_record_while_the_replaced_bucket_is_retained() {
        let dir = TempDir::new("earlier_bucket");
        let moved_dir = TempDir::new("earlier_bucket_moved");
        let eng = engine_with(view_def("v", &["model"], Vec::new(), 2));
        // Version 1 of S is counted in bucket 5; version 2 moves it to bucket 1.
        feed(&eng, &[span(S, 5, "m1", 10.0, 1, false)]);
        feed(&eng, &[span(S, 1, "m1", 3.0, 2, false)]);
        let rec = record(&eng, "v", S).unwrap();
        assert_eq!(
            (rec.bucket_start_ns, rec.reclaim_bucket_ns),
            (BASE_NS + SEC, BASE_NS + 5 * SEC)
        );
        feed(&eng, &[span(T, 5, "m1", 4.0, 1, false)]);
        // A new group in the full view evicts bucket 1, which holds version 2.
        feed(&eng, &[span(2, 6, "m1", 2.0, 1, false)]);
        assert_eq!(eng.retained_from_bucket_ns("v", "").unwrap(), Some(BASE_NS + 2 * SEC));
        assert_eq!(totals(&eng, "v"), (2, 6.0));
        // The snapshot tail cannot carry the later bucket, so the save moves the records to a
        // run. That first spill merges everything and reclaims records before
        // `retained_from`, but not the record of S.
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        assert!(!run_files(&rollup_record_runs_dir(&dir.snapshot())).is_empty());
        let late_v1 = [span(S, 5, "m1", 10.0, 1, false)];
        feed(&eng, &late_v1);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
        // The later bucket is kept in the run: after a reopen, a save to another path merges
        // the run again under the same reclaim rule.
        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        eng.save_snapshot(&moved_dir.snapshot(), None).unwrap();
        assert!(!run_files(&rollup_record_runs_dir(&moved_dir.snapshot())).is_empty());
        feed(&eng, &late_v1);
        assert_eq!(totals(&eng, "v"), (2, 6.0));
    }

    /// Once its records are in runs, a snapshot holds the aggregates and a short run list:
    /// its size does not grow with the number of tracked spans, and it reloads exactly.
    #[test]
    fn a_snapshot_of_two_million_tracked_spans_stays_the_size_of_its_aggregates() {
        const BATCH: u64 = ROLLUP_RECORD_SPILL_THRESHOLD as u64;
        const BATCHES: u64 = 32;
        const N: u64 = BATCH * BATCHES;
        const MODELS: u64 = 4;
        const BUCKETS: u64 = 8;
        let model = |i: u64| format!("m{}", i % MODELS);
        let bucket = |i: u64| (i / MODELS) % BUCKETS;
        let dir = TempDir::new("size_bound");
        let eng = engine_with(view_def("big", &["model"], Vec::new(), 100_000));
        for b in 0..BATCHES {
            let batch: Vec<Span> = (b * BATCH..(b + 1) * BATCH)
                .map(|i| span(i, bucket(i), &model(i), 1.0, 1, false))
                .collect();
            feed(&eng, &batch);
            // As the engine does: a view that gains another threshold of records saves early.
            if eng.record_spill_wanted() {
                eng.save_snapshot(&dir.snapshot(), None).unwrap();
            }
        }
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(view(&eng, "big").state.read().unwrap().seen.hot_len(), 0);
        assert!(!run_files(&rollup_record_runs_dir(&dir.snapshot())).is_empty());
        let size = std::fs::metadata(dir.snapshot()).unwrap().len();

        // The same (bucket, group) pairs with one tracked span each.
        let reference_dir = TempDir::new("size_bound_reference");
        let reference = engine_with(view_def("big", &["model"], Vec::new(), 100_000));
        let one_per_group: Vec<Span> = (0..MODELS * BUCKETS)
            .map(|i| span(i, bucket(i), &model(i), 1.0, 1, false))
            .collect();
        feed(&reference, &one_per_group);
        assert_eq!(totals(&reference, "big"), (MODELS * BUCKETS, (MODELS * BUCKETS) as f64));
        reference.save_snapshot(&reference_dir.snapshot(), None).unwrap();
        let aggregates_size = std::fs::metadata(reference_dir.snapshot()).unwrap().len();
        assert!(
            size <= aggregates_size + 64 * 1024,
            "snapshot of {N} tracked spans is {size} bytes; the same groups take {aggregates_size} bytes"
        );

        let eng = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(totals(&eng, "big"), (N, N as f64));
        // The earliest spans' records live only in runs. Updates and tombstones retract
        // exactly, and replays of versions already counted change nothing.
        let first: Vec<Span> = (0..2_000)
            .map(|i| span(i, bucket(i), &model(i), 1.0, 1, false))
            .collect();
        let updates: Vec<Span> = (0..1_000)
            .map(|i| span(i, bucket(i), &model(i), 3.0, 2, false))
            .collect();
        let deletes: Vec<Span> = (1_000..2_000)
            .map(|i| span(i, bucket(i), &model(i), 0.0, 2, true))
            .collect();
        feed(&eng, &first);
        assert_eq!(totals(&eng, "big"), (N, N as f64));
        feed(&eng, &updates);
        feed(&eng, &deletes);
        feed(&eng, &updates);
        feed(&eng, &first);
        assert_eq!(totals(&eng, "big"), (N - 1_000, N as f64 + 1_000.0));
        let rows = eng.query_rollup("big", "", None, &[]).unwrap().rows;
        let count: u64 = rows.iter().filter_map(|r| r.count("count")).sum();
        assert_eq!(count, N - 1_000);
    }

    #[test]
    fn a_save_waits_while_saves_are_paused() {
        let dir = TempDir::new("paused");
        let eng = Arc::new(engine_with(view_def("v", &["model"], Vec::new(), 100)));
        feed(&eng, &[span(1, 0, "m1", 1.0, 1, false)]);
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let before = std::fs::read(dir.snapshot()).unwrap();
        feed(&eng, &[span(2, 0, "m1", 1.0, 1, false)]);
        let saver = eng
            .with_saves_paused(|| {
                let saver = {
                    let eng = Arc::clone(&eng);
                    let path = dir.snapshot();
                    std::thread::spawn(move || eng.save_snapshot(&path, None))
                };
                std::thread::sleep(std::time::Duration::from_millis(200));
                assert_eq!(
                    std::fs::read(dir.snapshot()).unwrap(),
                    before,
                    "no save replaces the snapshot while saves are paused"
                );
                saver
            })
            .unwrap();
        saver.join().unwrap().unwrap();
        assert_ne!(std::fs::read(dir.snapshot()).unwrap(), before);
    }
}

/// The filling and rebuild states of a view: reads refused while set, kept across a save,
/// and refused by the previous release's loader.
#[cfg(test)]
mod fill_state_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SEC: u64 = 1_000_000_000;
    const BASE_NS: u64 = 1_760_000_000 * SEC;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "tdb_rollup_fill_{label}_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn snapshot(&self) -> PathBuf {
            self.0.join("incremental_mvs.timv")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn span(id: u64, cost: f64, ver: i64) -> Span {
        let mut attributes = BTreeMap::new();
        attributes.insert("_version".into(), JsonValue::Int(ver));
        let mut trace = [0u8; 16];
        trace[0] = 9;
        Span {
            trace_id: TraceId(trace),
            span_id: SpanId((id + 1).to_le_bytes()),
            model: "m".into(),
            start_ns: BASE_NS,
            end_ns: BASE_NS + 1,
            cost_usd: cost,
            attributes,
            ..Default::default()
        }
    }

    fn def(name: &str) -> RollupViewDef {
        RollupViewDef {
            name: name.into(),
            tenant_id: String::new(),
            time_bucket_ns: SEC,
            group_by_fields: vec!["model".into()],
            where_filters: Vec::new(),
            metrics: vec![RollupMetricSpec::count(), RollupMetricSpec::sum("cost_usd")],
            max_groups_per_view: 100,
            created_ns: 0,
        }
    }

    fn read_error(eng: &IncrementalRollupEngine, name: &str) -> String {
        eng.query_rollup(name, "", None, &[])
            .expect_err("reads of this view must fail")
            .to_string()
    }

    fn count_and_sum(eng: &IncrementalRollupEngine, name: &str) -> (u64, f64) {
        let res = eng.query_rollup(name, "", None, &[]).unwrap();
        let count = res.rows.iter().filter_map(|r| r.count("count")).sum();
        let sum = res.rows.iter().filter_map(|r| r.sum("sum_cost_usd")).sum();
        (count, sum)
    }

    #[test]
    fn a_view_saved_while_it_fills_is_dropped_at_load_and_refused_by_the_previous_release() {
        let dir = TempDir::new("abandoned");
        let eng = IncrementalRollupEngine::new();
        let fill = eng.begin_backfill(def("v")).unwrap();
        eng.backfill_batch(&fill, &[span(1, 2.0, 1)]).unwrap();
        assert!(read_error(&eng, "v").contains("being filled"));
        eng.save_snapshot(&dir.snapshot(), None).unwrap();

        // A crash before CREATE returned: the view never existed.
        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert!(loaded.list_views("").unwrap().is_empty());
        assert_eq!(
            loaded.take_abandoned_backfills(),
            vec![(String::new(), "v".to_string())]
        );
        // The previous release keeps the view but refuses its partial totals.
        let previous =
            IncrementalRollupEngine::load_snapshot_as_previous_release(&dir.snapshot(), None)
                .unwrap();
        assert!(!read_error(&previous, "v").is_empty());

        // Once the fill finishes, the view reads and survives a save.
        eng.finish_backfill(&fill).unwrap();
        assert_eq!(count_and_sum(&eng, "v"), (1, 2.0));
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert!(loaded.take_abandoned_backfills().is_empty());
        assert_eq!(count_and_sum(&loaded, "v"), (1, 2.0));
    }

    #[test]
    fn a_fill_counts_a_span_also_fed_live_once_and_keeps_the_newer_version() {
        let eng = IncrementalRollupEngine::new();
        let fill = eng.begin_backfill(def("v")).unwrap();
        // Live batches after the cut: version 2 of span 1, and span 3.
        eng.ingest_batch(&[span(1, 5.0, 2), span(3, 1.0, 1)]).unwrap();
        // The pinned snapshot holds version 1 of span 1 and span 2.
        eng.backfill_batch(&fill, &[span(1, 2.0, 1), span(2, 4.0, 1)])
            .unwrap();
        eng.finish_backfill(&fill).unwrap();
        assert_eq!(count_and_sum(&eng, "v"), (3, 10.0));
    }

    #[test]
    fn a_view_marked_for_rebuild_refuses_reads_until_rebuilt_across_a_save() {
        let dir = TempDir::new("rebuild");
        let eng = IncrementalRollupEngine::new();
        eng.create_view(def("v")).unwrap();
        eng.ingest_batch(&[span(1, 2.0, 1)]).unwrap();
        assert!(eng.mark_needs_rebuild("", "v"));
        assert!(!eng.mark_needs_rebuild("", "missing"));
        assert!(read_error(&eng, "v").contains("rebuilding"));
        eng.save_snapshot(&dir.snapshot(), None).unwrap();

        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert!(read_error(&loaded, "v").contains("rebuilding"));
        assert!(loaded.rebuild_marks().contains(&(String::new(), "v".to_string())));
        assert!(loaded.take_abandoned_backfills().is_empty());
        let previous =
            IncrementalRollupEngine::load_snapshot_as_previous_release(&dir.snapshot(), None)
                .unwrap();
        assert!(!read_error(&previous, "v").is_empty());

        // The rebuild starts from an empty view and stored spans only.
        let fills = loaded.begin_rebuilds().unwrap();
        assert_eq!(fills.len(), 1);
        assert!(read_error(&loaded, "v").contains("rebuilding"));
        loaded
            .backfill_batch(&fills[0], &[span(1, 2.0, 1), span(2, 3.0, 1)])
            .unwrap();
        loaded.finish_backfill(&fills[0]).unwrap();
        assert_eq!(count_and_sum(&loaded, "v"), (2, 5.0));
        assert!(loaded.settle_rebuild_marks());
        assert!(loaded.rebuild_marks().is_empty());
        assert_eq!(loaded.views_needing_rebuild(), 0);
    }

    #[test]
    fn a_failed_rebuild_keeps_reads_refused_and_a_dropped_view_fails_its_fill() {
        let eng = IncrementalRollupEngine::new();
        eng.create_view(def("v")).unwrap();
        eng.mark_needs_rebuild("", "v");
        let fills = eng.begin_rebuilds().unwrap();
        eng.fail_rebuild(&fills[0]);
        assert!(read_error(&eng, "v").contains("rebuilding"));
        assert!(eng.has_views_needing_rebuild());

        let fill = eng.begin_backfill(def("w")).unwrap();
        eng.drop_view("w", "").unwrap();
        assert!(eng.finish_backfill(&fill).is_err());
        eng.abandon_backfill(&fill);
        assert!(eng.list_views("").unwrap().iter().all(|d| d.name != "w"));
    }
}

/// Aggregate pages: buckets that do not fit the snapshot move to pages instead of failing the
/// save, a view whose buckets did not change keeps its pages, and the previous release refuses
/// a paged view. Also the save failure counter and a fill that ends needing a rebuild.
#[cfg(test)]
mod aggregate_page_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SEC: u64 = 1_000_000_000;
    const BASE_NS: u64 = 1_760_000_000 * SEC;
    /// Payload cap for these saves. The 3,000 groups `fill_big` adds take about 120 KB
    /// (about 40 bytes each), far over the 14 KiB the buckets may use inline.
    const CAP: usize = 16 * 1024;
    const INLINE: usize = 4 * 1024;
    /// Spans of `big_spans`.
    const BIG: u64 = 3_000;
    /// Span ids above every id of `big_spans`.
    const OTHER: u64 = 100_000;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "tdb_rollup_pages_{label}_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn snapshot(&self) -> PathBuf {
            self.0.join("incremental_mvs.timv")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Span `id` of `model` in bucket `bucket` (1-second buckets) at LWW version `ver`.
    fn span(id: u64, bucket: u64, model: &str, cost: f64, ver: i64) -> Span {
        let mut attributes = BTreeMap::new();
        attributes.insert("_version".into(), JsonValue::Int(ver));
        let mut trace = [0u8; 16];
        trace[0] = 11;
        Span {
            trace_id: TraceId(trace),
            span_id: SpanId((id + 1).to_le_bytes()),
            model: model.into(),
            start_ns: BASE_NS + bucket * SEC,
            end_ns: BASE_NS + bucket * SEC + 1,
            cost_usd: cost,
            attributes,
            ..Default::default()
        }
    }

    fn def(name: &str, where_filters: Vec<RollupFilter>) -> RollupViewDef {
        RollupViewDef {
            name: name.into(),
            tenant_id: String::new(),
            time_bucket_ns: SEC,
            group_by_fields: vec!["model".into()],
            where_filters,
            metrics: vec![RollupMetricSpec::count(), RollupMetricSpec::sum("cost_usd")],
            max_groups_per_view: 100_000,
            created_ns: 0,
        }
    }

    /// `big` counts every model except `s`; `small` counts only `s`.
    fn engine() -> IncrementalRollupEngine {
        let eng = IncrementalRollupEngine::new();
        let not_s = RollupFilter::NotEq {
            field: "model".into(),
            value: "s".into(),
        };
        let only_s = RollupFilter::Eq {
            field: "model".into(),
            value: "s".into(),
        };
        eng.create_view(def("big", vec![not_s])).unwrap();
        eng.create_view(def("small", vec![only_s])).unwrap();
        eng
    }

    /// The spans `fill_big` feeds: [`BIG`] spans, each its own model and so its own group,
    /// alternating between two buckets.
    fn big_spans() -> Vec<Span> {
        (0..BIG)
            .map(|i| span(i, i % 2, &format!("model-{i}"), 1.0, 1))
            .collect()
    }

    fn fill_big(eng: &IncrementalRollupEngine) {
        eng.ingest_batch(&big_spans()).unwrap();
    }

    fn save(eng: &IncrementalRollupEngine, dir: &TempDir) {
        eng.save_snapshot_with_caps(&dir.snapshot(), None, CAP, INLINE)
            .unwrap();
    }

    fn page_files(dir: &TempDir) -> BTreeSet<String> {
        std::fs::read_dir(rollup_record_runs_dir(&dir.snapshot()))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_string))
                    .filter(|n| n.ends_with(AGG_PAGE_SUFFIX))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn has_pages_section(dir: &TempDir) -> bool {
        std::fs::read(dir.snapshot())
            .unwrap()
            .windows(6)
            .any(|w| w == b"RAGP01")
    }

    fn count_and_sum(eng: &IncrementalRollupEngine, name: &str) -> (u64, f64) {
        let res = eng.query_rollup(name, "", None, &[]).unwrap();
        let count = res.rows.iter().filter_map(|r| r.count("count")).sum();
        let sum = res.rows.iter().filter_map(|r| r.sum("sum_cost_usd")).sum();
        (count, sum)
    }

    fn view(eng: &IncrementalRollupEngine, name: &str) -> Arc<CompiledRollupView> {
        let reg = eng.registry.read().unwrap();
        Arc::clone(&reg.views[&(String::new(), name.to_string())])
    }

    #[test]
    fn buckets_that_do_not_fit_the_snapshot_move_to_pages_and_reload_exactly() {
        let dir = TempDir::new("reload");
        let eng = engine();
        fill_big(&eng);
        eng.ingest_batch(&[span(OTHER, 0, "s", 5.0, 1)]).unwrap();
        save(&eng, &dir);
        assert!(!page_files(&dir).is_empty(), "big keeps its buckets in pages");
        assert!(has_pages_section(&dir));
        assert!(std::fs::metadata(dir.snapshot()).unwrap().len() < CAP as u64);

        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(count_and_sum(&loaded, "big"), (BIG, BIG as f64));
        assert_eq!(count_and_sum(&loaded, "small"), (1, 5.0));
        // Records still retract exactly against buckets loaded from pages, and a replay of a
        // version already counted changes nothing.
        loaded
            .ingest_batch(&[span(0, 0, "model-0", 3.0, 2)])
            .unwrap();
        loaded.ingest_batch(&big_spans()).unwrap();
        assert_eq!(count_and_sum(&loaded, "big"), (BIG, BIG as f64 + 2.0));
    }

    #[test]
    fn a_view_whose_buckets_did_not_change_keeps_its_pages() {
        let dir = TempDir::new("clean");
        let eng = engine();
        fill_big(&eng);
        save(&eng, &dir);
        let first = page_files(&dir);
        assert!(!first.is_empty());

        // Only `small` changes: the pages of `big` are not written again.
        eng.ingest_batch(&[span(OTHER, 0, "s", 5.0, 1)]).unwrap();
        save(&eng, &dir);
        assert_eq!(page_files(&dir), first);

        // Another span that only `small` counts leaves the pages of `big` alone too.
        eng.ingest_batch(&[span(OTHER + 1, 0, "s", 1.0, 1)]).unwrap();
        save(&eng, &dir);
        assert_eq!(page_files(&dir), first);

        // `big` changes: new pages replace the old ones, which are removed.
        eng.ingest_batch(&[span(OTHER + 2, 1, "model-1", 1.0, 1)])
            .unwrap();
        save(&eng, &dir);
        let second = page_files(&dir);
        assert!(!second.is_empty());
        assert!(second.is_disjoint(&first), "{first:?} -> {second:?}");

        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(count_and_sum(&loaded, "big"), (BIG + 1, BIG as f64 + 1.0));
        assert_eq!(count_and_sum(&loaded, "small"), (2, 6.0));
    }

    #[test]
    fn a_snapshot_that_fits_keeps_its_layout_and_the_previous_release_refuses_a_paged_view() {
        let dir = TempDir::new("previous");
        let eng = IncrementalRollupEngine::new();
        let not_s = RollupFilter::NotEq {
            field: "model".into(),
            value: "s".into(),
        };
        let mut small_def = def("small", Vec::new());
        small_def.tenant_id = "small_tenant".into();
        eng.create_view(def("big", vec![not_s])).unwrap();
        eng.create_view(small_def).unwrap();
        let mut small_span = span(OTHER + 1, 0, "s", 5.0, 1);
        small_span
            .attributes
            .insert("tenant_id".into(), JsonValue::String("small_tenant".into()));
        eng.ingest_batch(&[span(OTHER, 0, "m", 1.0, 1), small_span])
            .unwrap();
        save(&eng, &dir);
        assert!(!has_pages_section(&dir), "buckets that fit stay inline");
        assert!(page_files(&dir).is_empty());

        fill_big(&eng);
        save(&eng, &dir);
        assert!(has_pages_section(&dir));
        let previous =
            IncrementalRollupEngine::load_snapshot_as_previous_release(&dir.snapshot(), None)
                .unwrap();
        assert!(
            previous.query_rollup("big", "", None, &[]).is_err(),
            "the previous release cannot see the pages, so it refuses the view"
        );
        let res = previous
            .query_rollup("small", "small_tenant", None, &[])
            .unwrap();
        let count: u64 = res.rows.iter().filter_map(|r| r.count("count")).sum();
        let sum: f64 = res.rows.iter().filter_map(|r| r.sum("sum_cost_usd")).sum();
        assert_eq!((count, sum), (1, 5.0));
    }

    #[test]
    fn a_missing_page_makes_the_view_refuse_reads_until_it_is_rebuilt() {
        let dir = TempDir::new("missing");
        let eng = engine();
        fill_big(&eng);
        save(&eng, &dir);
        let runs_dir = rollup_record_runs_dir(&dir.snapshot());
        for name in page_files(&dir) {
            std::fs::remove_file(runs_dir.join(name)).unwrap();
        }

        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        let err = loaded
            .query_rollup("big", "", None, &[])
            .expect_err("a view without its pages refuses reads")
            .to_string();
        assert!(err.contains("rebuilding"), "{err}");
        assert!(loaded.rebuild_marks().contains(&(String::new(), "big".to_string())));
        assert!(loaded.take_abandoned_backfills().is_empty());

        let fills = loaded.begin_rebuilds().unwrap();
        assert_eq!(fills.len(), 1);
        loaded.backfill_batch(&fills[0], &big_spans()).unwrap();
        loaded.finish_backfill(&fills[0]).unwrap();
        assert_eq!(count_and_sum(&loaded, "big"), (BIG, BIG as f64));
    }

    #[test]
    fn aggregate_pages_split_a_bucket_and_decode_to_the_same_buckets() {
        const PAGE: usize = 512;
        let eng = engine();
        fill_big(&eng);
        let v = view(&eng, "big");
        let st = v.state.read().unwrap();
        let pages = encode_aggregate_pages(&st.buckets, PAGE).unwrap();
        assert!(pages.len() > st.buckets.len(), "a bucket continues on later pages");
        assert!(pages.iter().all(|p| p.len() <= PAGE));
        let mut decoded = BTreeMap::new();
        let mut decoded_groups = 0usize;
        let mut decoded_bytes = 0usize;
        for page in &pages {
            decode_aggregate_page(
                page,
                &v,
                &mut decoded,
                &mut decoded_groups,
                &mut decoded_bytes,
            )
            .unwrap();
        }
        assert_eq!(decoded.len(), st.buckets.len());
        assert_eq!(decoded_groups, BIG as usize);
        for (ts, groups) in &st.buckets {
            let got = &decoded[ts];
            assert_eq!(got.len(), groups.len());
            for (key, entry) in groups {
                assert_eq!(got[key].dims, entry.dims);
                assert_eq!(format!("{:?}", got[key].metrics), format!("{:?}", entry.metrics));
            }
        }
    }

    /// Page decode fails as soon as the groups decoded pass the view's `MAX_GROUPS`, so a
    /// damaged page set is never held in memory whole before it is refused.
    #[test]
    fn page_decode_stops_at_the_group_cap() {
        const CAP_GROUPS: usize = 100;
        let eng = engine();
        fill_big(&eng);
        let v = view(&eng, "big");
        let pages = {
            let st = v.state.read().unwrap();
            encode_aggregate_pages(&st.buckets, 512).unwrap()
        };
        let mut capped_def = v.def.clone();
        capped_def.max_groups_per_view = CAP_GROUPS;
        let capped = CompiledRollupView::new(capped_def);
        let mut decoded = BTreeMap::new();
        let mut decoded_groups = 0usize;
        let mut decoded_bytes = 0usize;
        let err = pages
            .iter()
            .try_for_each(|page| {
                decode_aggregate_page(
                    page,
                    &capped,
                    &mut decoded,
                    &mut decoded_groups,
                    &mut decoded_bytes,
                )
            })
            .expect_err("pages holding more groups than MAX_GROUPS are refused")
            .to_string();
        assert!(err.contains("max_groups_per_view"), "{err}");
        assert_eq!(decoded_groups, CAP_GROUPS);
        let held: usize = decoded.values().map(HashMap::len).sum();
        assert_eq!(held, CAP_GROUPS, "decoding stopped at the cap");
    }

    /// A save that fails after it wrote new aggregate pages, here when the snapshot file
    /// itself cannot be written, removes those pages and keeps the ones the snapshot on disk
    /// lists. Repeated failures while the view keeps changing never add page files.
    #[test]
    fn a_save_that_fails_after_writing_pages_removes_them() {
        let dir = TempDir::new("failed_head");
        let eng = engine();
        fill_big(&eng);
        save(&eng, &dir);
        let listed = page_files(&dir);
        assert!(!listed.is_empty());

        save_faults::set_head(&dir.snapshot());
        for i in 0..5 {
            // `big` changes, so every attempt writes a full new set of pages first.
            eng.ingest_batch(&[span(OTHER + i, 1, "model-1", 1.0, 1)])
                .unwrap();
            assert!(
                eng.save_snapshot_with_caps(&dir.snapshot(), None, CAP, INLINE)
                    .is_err()
            );
            assert_eq!(page_files(&dir), listed, "attempt {i}");
        }
        save_faults::clear_head(&dir.snapshot());

        // The snapshot on disk still reads with the pages it lists.
        let before = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(count_and_sum(&before, "big"), (BIG, BIG as f64));
        // The next save that succeeds writes new pages and removes the old ones.
        save(&eng, &dir);
        let after = page_files(&dir);
        assert!(!after.is_empty());
        assert!(after.is_disjoint(&listed), "{listed:?} -> {after:?}");
        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(count_and_sum(&loaded, "big"), (BIG + 5, BIG as f64 + 5.0));
    }

    /// A page set whose write fails partway removes the pages it already wrote.
    #[test]
    fn a_page_set_that_fails_partway_removes_the_pages_it_wrote() {
        let dir = TempDir::new("partial");
        let runs = dir.0.join("runs");
        // A directory where the second page goes makes its write fail.
        std::fs::create_dir_all(runs.join(agg_page_file_name(7, 2)).join("blocker")).unwrap();
        let payloads = [vec![1u8; 16], vec![2u8; 16], vec![3u8; 16]];
        assert!(write_aggregate_pages(&runs, 7, 1, &payloads, None).is_err());
        assert!(!runs.join(agg_page_file_name(7, 1)).exists());
        assert!(!runs.join(agg_page_file_name(7, 3)).exists());
    }

    #[test]
    fn a_failed_save_is_counted() {
        let dir = TempDir::new("failures");
        let eng = engine();
        assert_eq!(eng.save_failures(), 0);
        save_faults::set(&dir.snapshot(), false);
        assert!(eng.save_snapshot(&dir.snapshot(), None).is_err());
        save_faults::clear(&dir.snapshot());
        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        assert_eq!(eng.save_failures(), 1);
    }

    #[test]
    fn a_fill_that_missed_stored_spans_refuses_reads_until_rebuilt_across_a_save() {
        let dir = TempDir::new("missed");
        let eng = IncrementalRollupEngine::new();
        let fill = eng.begin_backfill(def("v", Vec::new())).unwrap();
        eng.backfill_batch(&fill, &[span(1, 0, "m", 2.0, 1)]).unwrap();
        eng.finish_backfill_needing_rebuild(&fill).unwrap();
        let err = eng
            .query_rollup("v", "", None, &[])
            .expect_err("totals that miss stored spans are refused")
            .to_string();
        assert!(err.contains("rebuilding"), "{err}");
        assert!(eng.rebuild_marks().contains(&(String::new(), "v".to_string())));
        eng.save_snapshot(&dir.snapshot(), None).unwrap();

        // Kept across a reopen, and not taken for a `CREATE` that never finished.
        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert!(loaded.take_abandoned_backfills().is_empty());
        assert!(loaded.has_views_needing_rebuild());
        assert!(loaded.query_rollup("v", "", None, &[]).is_err());
    }

    /// A `CREATE ROLLUP VIEW` fill marked for rebuild while it still fills: a rebuild started
    /// meanwhile replaces it and fills it in full, and the original fill then ends without
    /// touching the replacement. A snapshot saved while it fills keeps only the fill flag, so
    /// after a crash the view is dropped at load as before.
    #[test]
    fn a_fill_marked_for_rebuild_is_replaced_by_a_rebuild_and_dropped_at_load_after_a_crash() {
        let dir = TempDir::new("marked_fill");
        let eng = IncrementalRollupEngine::new();
        let fill = eng.begin_backfill(def("v", Vec::new())).unwrap();
        eng.mark_fill_needing_rebuild(&fill).unwrap();
        assert!(eng.has_views_needing_rebuild(), "a rebuild started now picks the view up");

        eng.save_snapshot(&dir.snapshot(), None).unwrap();
        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        assert!(loaded.list_views("").unwrap().is_empty());
        assert_eq!(
            loaded.take_abandoned_backfills(),
            vec![(String::new(), "v".to_string())]
        );
        assert!(!loaded.has_views_needing_rebuild());

        let fills = eng.begin_rebuilds().unwrap();
        assert_eq!(fills.len(), 1);
        eng.backfill_batch(&fills[0], &[span(1, 0, "m", 2.0, 1), span(2, 0, "m", 3.0, 1)])
            .unwrap();
        eng.finish_backfill(&fills[0]).unwrap();
        // The original fill, whose snapshot missed span 2, ends after the rebuild.
        eng.backfill_batch(&fill, &[span(1, 0, "m", 2.0, 1)]).unwrap();
        eng.finish_backfill_needing_rebuild(&fill).unwrap();
        assert_eq!(count_and_sum(&eng, "v"), (2, 5.0));
        assert!(!eng.has_views_needing_rebuild());
    }

    #[test]
    fn identical_equal_version_retry_keeps_hll_rollup_readable_and_changed_write_marks_stale() {
        let eng = IncrementalRollupEngine::new();
        let mut hll_def = def("rv_hll", Vec::new());
        hll_def.metrics = vec![
            RollupMetricSpec::count(),
            RollupMetricSpec::sum("cost_usd"),
            RollupMetricSpec::uniq_hll("user_id"),
            RollupMetricSpec::min("cost_usd"),
            RollupMetricSpec::max("cost_usd"),
        ];
        eng.create_view(hll_def).unwrap();

        let mut sp1 = span(1, 0, "m", 10.0, 7);
        sp1.user_id = "alice".into();
        let mut sp2 = span(2, 0, "m", 25.0, 7);
        sp2.user_id = "bob".into();
        eng.ingest_batch(&[sp1.clone(), sp2]).unwrap();

        // Identical equal-version retry MUST be a strict no-op: HLL rollup stays readable and exact.
        for _ in 0..3 {
            eng.ingest_batch(std::slice::from_ref(&sp1)).unwrap();
        }
        let qr = eng
            .query_rollup("rv_hll", "", None, &[])
            .expect("identical retry must not mark HLL rollup stale");
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0].count("count"), Some(2));
        assert!((qr.rows[0].sum("sum_cost_usd").unwrap() - 35.0).abs() < 1e-9);
        assert_eq!(qr.rows[0].uniq("uniq_user_id"), Some(2));
        assert!((qr.rows[0].min("min_cost_usd").unwrap() - 10.0).abs() < 1e-9);
        assert!((qr.rows[0].max("max_cost_usd").unwrap() - 25.0).abs() < 1e-9);

        // A genuinely changed equal-version write (different user_id) retracts and marks stale.
        let mut sp1_changed = sp1;
        sp1_changed.user_id = "charlie".into();
        eng.ingest_batch(&[sp1_changed]).unwrap();
        assert!(
            eng.query_rollup("rv_hll", "", None, &[]).is_err(),
            "changed equal-version write on HLL metric must invalidate stale non-retractable rollup"
        );
    }

    #[test]
    fn pre_upgrade_dev_hll_rollup_detects_changed_user_id_after_restart() {
        let dir = TempDir::new("preupgrade_hll_change");
        let mut sp1 = span(1, 0, "m", 10.0, 7);
        sp1.user_id = "alice".into();
        let mut sp2 = span(2, 0, "m", 25.0, 7);
        sp2.user_id = "bob".into();

        {
            let eng = IncrementalRollupEngine::new();
            let mut hll_def = def("rv_hll", Vec::new());
            hll_def.metrics = vec![
                RollupMetricSpec::count(),
                RollupMetricSpec::sum("cost_usd"),
                RollupMetricSpec::uniq_hll("user_id"),
            ];
            eng.create_view(hll_def).unwrap();
            eng.ingest_batch(&[sp1.clone(), sp2]).unwrap();

            // Simulate pre-upgrade on-disk `RLWW02` record where `UniqHll` stored `Some(1.0)`.
            let v = view(&eng, "rv_hll");
            let lk = encode_rollup_lww_key(&sp1);
            {
                let mut st = v.state.write().unwrap();
                let mut rec = st.seen.get(&lk).expect("sp1 seen record").clone();
                rec.contribs[2] = Some(1.0);
                st.seen.insert(lk, rec);
            }
            eng.save_snapshot(&dir.snapshot(), None).unwrap();
        }

        // Reload snapshot after upgrade and apply an equal-version write that changes ONLY
        // `user_id` ("alice" -> "charlie") while keeping group, bucket, count, and sum identical:
        // legacy `Some(1.0)` must fail closed and mark the HLL rollup stale (never serve stale HLL!).
        let loaded = IncrementalRollupEngine::load_snapshot(&dir.snapshot(), None).unwrap();
        let mut sp1_changed = sp1;
        sp1_changed.user_id = "charlie".into();
        loaded.ingest_batch(&[sp1_changed]).unwrap();
        assert!(
            loaded.query_rollup("rv_hll", "", None, &[]).is_err(),
            "changed user_id on pre-upgrade HLL span must invalidate stale rollup"
        );
    }
}

#[cfg(test)]
mod rollup_quota_and_budget_tests {
    use super::*;

    fn mk_view_def(tenant: &str, name: &str, group_by: Vec<String>) -> RollupViewDef {
        RollupViewDef {
            name: name.into(),
            tenant_id: tenant.into(),
            time_bucket_ns: 86_400_000_000_000,
            group_by_fields: group_by,
            where_filters: vec![],
            metrics: vec![RollupMetricSpec::count()],
            max_groups_per_view: DEFAULT_MAX_GROUPS_PER_VIEW,
            created_ns: 1,
        }
    }

    fn mk_span_with_attrs(tenant: &str, id: u64, attrs: Vec<(String, String)>) -> Span {
        let mut s = Span::default();
        let mut tb = [0u8; 16];
        tb[8..].copy_from_slice(&id.to_le_bytes());
        let mut sb = [0u8; 8];
        sb.copy_from_slice(&id.to_le_bytes());
        s.trace_id = TraceId(tb);
        s.span_id = SpanId(sb);
        s.start_ns = 1_700_000_000_000_000_000;
        s.end_ns = s.start_ns + 1_000_000;
        s.attributes
            .insert("tenant_id".into(), JsonValue::String(tenant.into()));
        for (k, v) in attrs {
            s.attributes.insert(k, JsonValue::String(v));
        }
        s
    }

    #[test]
    fn rollup_rejects_duplicate_group_by_fields() {
        // Positive control: distinct group_by fields validate and register cleanly.
        let eng = IncrementalRollupEngine::new();
        let ok_def = mk_view_def(
            "tenant_ok",
            "v_distinct",
            vec!["attributes.k0".into(), "attributes.k1".into()],
        );
        eng.create_view(ok_def)
            .expect("distinct group_by fields must succeed");

        // Repeated identical attribute 32 times must be rejected.
        let dup_32 = mk_view_def(
            "tenant_dup",
            "v_dup32",
            vec!["attributes.k".into(); MAX_GROUP_BY_FIELDS],
        );
        assert!(
            matches!(dup_32.validate(), Err(DbError::InvalidArgument(_))),
            "duplicate attributes.k repeated 32 times must fail validation"
        );
        assert!(
            matches!(eng.create_view(dup_32), Err(DbError::InvalidArgument(_))),
            "create_view must reject duplicate group_by fields"
        );

        // Case and prefix aliases resolving to the same dimension must also be rejected.
        let dup_alias = mk_view_def(
            "tenant_dup",
            "v_alias",
            vec!["attributes.k".into(), "k".into()],
        );
        assert!(matches!(
            dup_alias.validate(),
            Err(DbError::InvalidArgument(_))
        ));
        let dup_case = mk_view_def(
            "tenant_dup",
            "v_case",
            vec!["model".into(), "MODEL".into()],
        );
        assert!(matches!(
            dup_case.validate(),
            Err(DbError::InvalidArgument(_))
        ));
    }

    #[test]
    fn rollup_enforces_per_view_and_per_tenant_byte_budgets() {
        let eng = IncrementalRollupEngine::new();
        // Positive control: small view with compact keys ingests all groups with 0 overflow drops.
        eng.create_view(mk_view_def(
            "tenant_small",
            "v_small",
            vec!["attributes.k0".into()],
        ))
        .unwrap();
        for i in 1..=20u64 {
            let sp = mk_span_with_attrs("tenant_small", i, vec![("k0".into(), format!("g{i}"))]);
            eng.ingest_span(&sp).unwrap();
        }
        let st_small = eng.view_stats("v_small", "tenant_small").unwrap();
        assert_eq!(st_small.active_groups, 20);
        assert_eq!(st_small.cardinality_overflow_drops, 0);

        // High-width view: 32 distinct 4 KiB attributes (~256 KiB per group).
        // 1,200 distinct groups would consume ~300 MiB without a byte budget; the 256 MiB
        // per-view budget must bound active groups well below 1,200 and record overflow drops.
        let fields_32: Vec<String> = (0..MAX_GROUP_BY_FIELDS)
            .map(|i| format!("attributes.k{i}"))
            .collect();
        eng.create_view(mk_view_def("tenant_heavy", "v_heavy_0", fields_32.clone()))
            .unwrap();
        let pad = "a".repeat(MAX_DIM_VALUE_BYTES - 16);
        for i in 1..=1_200u64 {
            let attrs: Vec<(String, String)> = (0..MAX_GROUP_BY_FIELDS)
                .map(|j| (format!("k{j}"), format!("{i:08}_{j:02}_{pad}")))
                .collect();
            let sp = mk_span_with_attrs("tenant_heavy", i, attrs);
            eng.ingest_span(&sp).unwrap();
        }
        let st0 = eng.view_stats("v_heavy_0", "tenant_heavy").unwrap();
        assert!(
            st0.cardinality_overflow_drops > 0 && st0.active_groups < 1_100,
            "per-view byte budget must cap large-key groups (got active_groups={}, drops={})",
            st0.active_groups,
            st0.cardinality_overflow_drops
        );

        // Multiple heavy views for the same tenant must share the 512 MiB per-tenant byte budget,
        // without blocking a separate tenant from creating and populating its own view.
        for v_idx in 1..=2 {
            eng.create_view(mk_view_def(
                "tenant_heavy",
                &format!("v_heavy_{v_idx}"),
                fields_32.clone(),
            ))
            .unwrap();
        }
        for i in 1_201..=2_400u64 {
            let attrs: Vec<(String, String)> = (0..MAX_GROUP_BY_FIELDS)
                .map(|j| (format!("k{j}"), format!("{i:08}_{j:02}_{pad}")))
                .collect();
            let sp = mk_span_with_attrs("tenant_heavy", i, attrs);
            eng.ingest_span(&sp).unwrap();
        }
        let total_heavy_groups: usize = (0..=2)
            .map(|v_idx| {
                eng.view_stats(&format!("v_heavy_{v_idx}"), "tenant_heavy")
                    .unwrap()
                    .active_groups
            })
            .sum();
        // With 3 views of 256 MiB each, each additional view is bounded by its fair share
        // (512 MiB / 3 ~= 171 MiB -> < 750 groups), holding total groups well below 3 * ~1,000.
        let st1 = eng.view_stats("v_heavy_1", "tenant_heavy").unwrap();
        let st2 = eng.view_stats("v_heavy_2", "tenant_heavy").unwrap();
        assert!(
            st1.active_groups < 750 && st2.active_groups < 750 && total_heavy_groups < 2_500,
            "per-tenant byte budget must cap heavy views at fair share (st1={}, st2={}, total={total_heavy_groups})",
            st1.active_groups,
            st2.active_groups
        );

        // Separate tenant must not be affected by tenant_heavy hitting its byte budget.
        eng.create_view(mk_view_def(
            "tenant_isolated",
            "v_iso",
            vec!["attributes.k0".into()],
        ))
        .unwrap();
        for i in 1..=20u64 {
            let sp = mk_span_with_attrs(
                "tenant_isolated",
                i,
                vec![("k0".into(), format!("iso_{i}"))],
            );
            eng.ingest_span(&sp).unwrap();
        }
        let st_iso = eng.view_stats("v_iso", "tenant_isolated").unwrap();
        assert_eq!(st_iso.active_groups, 20);
        assert_eq!(st_iso.cardinality_overflow_drops, 0);
    }

    #[test]
    fn rollup_view_slot_limit_is_per_tenant() {
        let eng = IncrementalRollupEngine::new();
        for i in 0..MAX_SNAPSHOT_VIEWS {
            eng.create_view(mk_view_def(
                "tenant_a",
                &format!("v_a_{i}"),
                vec!["model".into()],
            ))
            .unwrap();
        }
        // Tenant A cannot exceed its per-tenant view quota.
        assert!(matches!(
            eng.create_view(mk_view_def(
                "tenant_a",
                "v_a_overflow",
                vec!["model".into()]
            )),
            Err(DbError::PayloadTooLarge(_))
        ));
        // Tenant B must still be able to create views and survive snapshot save/reload.
        eng.create_view(mk_view_def(
            "tenant_b",
            "v_b_0",
            vec!["model".into()],
        ))
        .expect("filling tenant_a view quota must not block tenant_b");

        let tmp_dir = std::env::temp_dir().join(format!(
            "tdb_rollup_quota_slot_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let snap_path = tmp_dir.join("rollups.timv");
        eng.save_snapshot(&snap_path, None).unwrap();
        let reloaded = IncrementalRollupEngine::load_snapshot(&snap_path, None).unwrap();
        let b_views = reloaded.list_views("tenant_b").unwrap();
        assert_eq!(b_views.len(), 1);
        assert_eq!(b_views[0].name, "v_b_0");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rollup_rolling_buckets_bound_hot_seen_bytes_and_trigger_spill() {
        let eng = IncrementalRollupEngine::new();
        let mut def = mk_view_def(
            "tenant_roll",
            "v_roll",
            (0..8).map(|i| format!("attributes.k{i}")).collect(),
        );
        def.time_bucket_ns = 1_000_000_000; // 1s rolling buckets
        def.max_groups_per_view = 2; // tiny active group cap, so active_group_bytes stays small
        eng.create_view(def).unwrap();

        // Ingest 600 spans across 600 distinct 1s buckets, each with 8 * 4 KiB = 32 KiB group keys.
        // Without clearing evicted group keys, st.seen would accumulate ~19+ MiB in hot memory
        // despite active_group_bytes staying tiny (~128 KiB).
        for i in 1..=600u64 {
            let mut sp = mk_span_with_attrs(
                "tenant_roll",
                i,
                (0..8)
                    .map(|k| (format!("k{k}"), format!("r{i:06}_{k}_{}", "x".repeat(3800))))
                    .collect(),
            );
            sp.start_ns = 1_700_000_000_000_000_000 + i * 1_000_000_000;
            sp.end_ns = sp.start_ns + 1_000;
            eng.ingest_span(&sp).unwrap();
        }
        let view = eng
            .registry
            .read()
            .unwrap()
            .views
            .get(&("tenant_roll".to_string(), "v_roll".to_string()))
            .cloned()
            .unwrap();
        let st = view.state.read().unwrap();
        assert!(
            st.active_groups <= 2,
            "active_groups must respect max_groups_per_view=2, got {}",
            st.active_groups
        );
        assert!(
            st.hot_seen_bytes < 2 * 1024 * 1024,
            "evicted rolling buckets must release large group_key payloads from st.seen (got hot_seen_bytes={})",
            st.hot_seen_bytes
        );
        drop(st);

        // Separately verify that a single non-evicted bucket with large keys triggers an early
        // spill signal once hot_seen_bytes crosses MAX_INLINE_RECORD_BYTES, even when hot_len is
        // far below ROLLUP_RECORD_SPILL_THRESHOLD (65,536) and active_group_bytes is small.
        let mut def_single = mk_view_def(
            "tenant_spill",
            "v_spill",
            (0..8).map(|i| format!("attributes.k{i}")).collect(),
        );
        def_single.time_bucket_ns = 86_400_000_000_000;
        def_single.max_groups_per_view = 16;
        eng.create_view(def_single).unwrap();

        let shared_attrs: Vec<(String, String)> = (0..8)
            .map(|k| (format!("k{k}"), format!("same_{k}_{}", "y".repeat(3800))))
            .collect();
        let mut spill_requested = false;
        for i in 1..=600u64 {
            let sp = mk_span_with_attrs("tenant_spill", i, shared_attrs.clone());
            eng.ingest_span(&sp).unwrap();
            if eng.record_spill_wanted() {
                spill_requested = true;
                break;
            }
        }
        assert!(
            spill_requested,
            "hot st.seen bytes crossing MAX_INLINE_RECORD_BYTES must request early spill independent of active_group_bytes"
        );
    }

    #[test]
    fn evicted_seen_payload_clearing_keeps_hot_and_run_replicas_identical() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, LEVEL_EQUAL_VERSION_SPAN_REPLACE, LEVEL_ROLLUP_BUDGET_AND_VALIDATION,
        };
        use crate::model::span::CostProvenance;

        const SEC: u64 = 1_000_000_000;
        const T0: u64 = 1_700_000_000 * SEC;

        let make_def = || RollupViewDef {
            name: "v_evict_parity".into(),
            tenant_id: "t_parity".into(),
            time_bucket_ns: SEC,
            group_by_fields: (0..8).map(|i| format!("attributes.k{i}")).collect(),
            where_filters: vec![RollupFilter::Gt {
                field: "cost_usd".into(),
                value: 0.0,
            }],
            metrics: vec![
                RollupMetricSpec::count(),
                RollupMetricSpec::Min {
                    field: "cost_usd".into(),
                    alias: "min_cost".into(),
                },
            ],
            max_groups_per_view: 2,
            created_ns: 1,
        };

        let mk_target = |id: u64, cost: f64, prov: CostProvenance, status_msg: &str| {
            let mut sp = mk_span_with_attrs(
                "t_parity",
                id,
                (0..8)
                    .map(|k| (format!("k{k}"), format!("target_{id}_{k}_{}", "z".repeat(3800))))
                    .collect(),
            );
            sp.start_ns = T0;
            sp.end_ns = T0 + 1_000;
            sp.cost_usd = cost;
            sp.cost_provenance = prov;
            sp.model = "gpt-4o".into();
            sp.input_tokens = 100;
            sp.output_tokens = 50;
            sp.status_message = status_msg.into();
            sp.attributes
                .insert("_version".into(), JsonValue::Int(1));
            sp
        };

        let filler_spans: Vec<Span> = (1..=60u64)
            .map(|i| {
                let mut sp = mk_span_with_attrs(
                    "t_parity",
                    100 + i,
                    (0..8)
                        .map(|k| (format!("k{k}"), format!("fill_{i:04}_{k}_{}", "x".repeat(3800))))
                        .collect(),
                );
                sp.start_ns = T0 + i * SEC;
                sp.end_ns = sp.start_ns + 1_000;
                sp.cost_usd = 1.0;
                sp.cost_provenance = CostProvenance::ExplicitLevel2;
                sp
            })
            .collect();

        for apply_lvl in [
            LEVEL_EQUAL_VERSION_SPAN_REPLACE,
            LEVEL_ROLLUP_BUDGET_AND_VALIDATION,
        ] {
            let tmp_dir = std::env::temp_dir().join(format!(
                "tdb_evict_parity_l{apply_lvl}_{}_{}",
                std::process::id(),
                now_unix_nanos()
            ));
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let snap_b = tmp_dir.join("rep_b.timv");
            let snap_c = tmp_dir.join("rep_c.timv");

            let target_v1 = mk_target(1, 0.01, CostProvenance::AutoEstimated, "initial");
            let target_v1_rewrite = mk_target(1, 0.01, CostProvenance::AutoEstimated, "updated");
            // Filtered-out omitted-cost span control (never contributed to the view).
            let miss_v1 = mk_target(2, 0.0, CostProvenance::OmittedLevel2, "initial_miss");
            let miss_v1_rewrite = mk_target(2, 0.0, CostProvenance::OmittedLevel2, "updated_miss");

            let rep_a = IncrementalRollupEngine::new();
            let rep_b = IncrementalRollupEngine::new();
            let rep_c_raw = IncrementalRollupEngine::new();
            rep_a.create_view(make_def()).unwrap();
            rep_b.create_view(make_def()).unwrap();
            rep_c_raw.create_view(make_def()).unwrap();

            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 901, || {
                let _lvl = ApplyLevelScope::enter(apply_lvl);

                // Ingest target + filtered-out control span into bucket 0 on all three replicas.
                rep_a.ingest_batch(&[target_v1.clone(), miss_v1.clone()]).unwrap();
                rep_b.ingest_batch(&[target_v1.clone(), miss_v1.clone()]).unwrap();
                rep_c_raw.ingest_batch(&[target_v1.clone(), miss_v1.clone()]).unwrap();

                // Replica B saves now so its target record moves to an on-disk run file with its
                // full group_key + contribs payload before eviction.
                rep_b.save_snapshot(&snap_b, None).unwrap();

                // Feed 60 large-key rolling buckets so bucket 0 is evicted and hot_seen_bytes
                // crosses 1 MiB, triggering clear_evicted_seen_payloads on Replica A and C.
                for sp in &filler_spans {
                    rep_a.ingest_span(sp).unwrap();
                    rep_b.ingest_span(sp).unwrap();
                    rep_c_raw.ingest_span(sp).unwrap();
                }
            });

            // Verify Replica A actually cleared the large group_key payload while keeping hot
            // memory bounded and preserving the compact contribution marker.
            {
                let view_a = rep_a
                    .registry
                    .read()
                    .unwrap()
                    .views
                    .get(&("t_parity".to_string(), "v_evict_parity".to_string()))
                    .cloned()
                    .unwrap();
                let st_a = view_a.state.read().unwrap();
                assert!(
                    st_a.hot_seen_bytes < 2 * 1024 * 1024,
                    "hot_seen_bytes must remain bounded after clearing evicted keys (got {})",
                    st_a.hot_seen_bytes
                );
                let lk_target = encode_rollup_lww_key(&target_v1);
                let rec_a = st_a.seen.get(&lk_target).expect("target seen record on A");
                assert!(
                    rec_a.group_key.is_empty(),
                    "evicted target record must clear large group_key on A"
                );
                assert_eq!(
                    rec_a.contribs.len(),
                    1,
                    "evicted contributing record must keep a 1-element contribution marker on A"
                );
                assert_eq!(rec_a.cost_provenance, CostProvenance::AutoEstimated);
            }

            // Replica C persists its cleared hot record to disk and reloads from snapshot.
            rep_c_raw.save_snapshot(&snap_c, None).unwrap();
            let rep_c = IncrementalRollupEngine::load_snapshot(&snap_c, None).unwrap();

            // First, equal-version rewrite of the filtered-out span (no prior contribution) must
            // remain a no-op and keep all three replicas readable.
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 902, || {
                let _lvl = ApplyLevelScope::enter(apply_lvl);
                rep_a.ingest_span(&miss_v1_rewrite).unwrap();
                rep_b.ingest_span(&miss_v1_rewrite).unwrap();
                rep_c.ingest_span(&miss_v1_rewrite).unwrap();
            });
            for (label, rep) in [("A", &rep_a), ("B", &rep_b), ("C", &rep_c)] {
                assert!(
                    rep.query_rollup("v_evict_parity", "t_parity", None, &[])
                        .is_ok(),
                    "level {apply_lvl} replica {label}: filtered-out equal-version rewrite must stay readable"
                );
            }

            // Now apply the equal-version non-view-field rewrite of the evicted contributing span.
            // All three replicas (in-memory cleared A, run-file B, saved+reloaded cleared C) MUST
            // agree identically and refuse reads alike.
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 903, || {
                let _lvl = ApplyLevelScope::enter(apply_lvl);
                rep_a.ingest_span(&target_v1_rewrite).unwrap();
                rep_b.ingest_span(&target_v1_rewrite).unwrap();
                rep_c.ingest_span(&target_v1_rewrite).unwrap();
            });
            for (label, rep) in [("A", &rep_a), ("B", &rep_b), ("C", &rep_c)] {
                let view = rep
                    .registry
                    .read()
                    .unwrap()
                    .views
                    .get(&("t_parity".to_string(), "v_evict_parity".to_string()))
                    .cloned()
                    .unwrap();
                assert!(
                    view.state.read().unwrap().stale_non_retractable,
                    "level {apply_lvl} replica {label}: stale_non_retractable must match across hot, run, and reloaded replicas"
                );
                assert!(
                    rep.query_rollup("v_evict_parity", "t_parity", None, &[])
                        .is_err(),
                    "level {apply_lvl} replica {label}: query_view must consistently refuse stale non-retractable view"
                );
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    #[test]
    fn replicated_apply_and_backfill_isolate_views_from_shared_tenant_byte_counter() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_ROLLUP_BUDGET_AND_VALIDATION};

        let hll_128: Vec<RollupMetricSpec> = (0..128)
            .map(|m| RollupMetricSpec::UniqHll {
                field: "user_id".into(),
                alias: format!("u{m}"),
            })
            .collect();
        let mk_hll_view = |tenant: &str, name: &str| RollupViewDef {
            name: name.into(),
            tenant_id: tenant.into(),
            time_bucket_ns: 1_000_000_000,
            group_by_fields: vec!["model".into()],
            where_filters: Vec::new(),
            metrics: hll_128.clone(),
            max_groups_per_view: 4_000,
            created_ns: 1,
        };
        let mk_span = |i: u64| {
            let mut sp = mk_span_with_attrs("tenant_iso_ctr", i, Vec::new());
            sp.start_ns = (i + 1) * 1_000_000_000;
            sp.end_ns = sp.start_ns + 10;
            sp.model = format!("m_{i:05}");
            sp
        };

        // 3 views in one tenant => fair share is 512 MiB / 3 ~= 170.6 MiB.
        // 700 groups * ~265 KiB ~= 185 MiB exceeds fair share, so Direct mode MUST evict when
        // the shared tenant byte counter is pre-bumped, while Replicated mode keeps all 700
        // groups identically across replicas regardless of the shared tenant byte counter.
        let rep_a = IncrementalRollupEngine::new();
        let rep_b = IncrementalRollupEngine::new();
        let direct_ctrl = IncrementalRollupEngine::new();
        for eng in [&rep_a, &rep_b, &direct_ctrl] {
            eng.create_view(mk_hll_view("tenant_iso_ctr", "v_live")).unwrap();
            eng.create_view(mk_hll_view("tenant_iso_ctr", "v_bg1")).unwrap();
            eng.create_view(mk_hll_view("tenant_iso_ctr", "v_bg2")).unwrap();
        }
        for eng in [&rep_a, &direct_ctrl] {
            let reg = eng.registry.read().unwrap();
            let v_bg = reg
                .views
                .get(&("tenant_iso_ctr".to_string(), "v_bg1".to_string()))
                .unwrap();
            v_bg.tenant_budget
                .used_bytes
                .store(MAX_GROUP_BYTES_PER_TENANT - 1024, Ordering::Release);
        }

        // Control: standalone Direct mode MUST evict once v_live exceeds its 170.6 MiB fair share.
        let live_batch: Vec<Span> = (0..700u64).map(mk_span).collect();
        direct_ctrl.ingest_batch(&live_batch).unwrap();
        let st_direct = direct_ctrl.view_stats("v_live", "tenant_iso_ctr").unwrap();
        assert!(
            st_direct.active_groups < 690 && st_direct.retained_from.is_some(),
            "Direct control must evict above 170.6 MiB fair share, got active={} retained_from={:?}",
            st_direct.active_groups,
            st_direct.retained_from
        );

        // Replicated mode must keep all 700 groups identically on both replicas.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 910, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_ROLLUP_BUDGET_AND_VALIDATION);
            rep_a.ingest_batch(&live_batch).unwrap();
            rep_b.ingest_batch(&live_batch).unwrap();
        });
        let st_a = rep_a.view_stats("v_live", "tenant_iso_ctr").unwrap();
        let st_b = rep_b.view_stats("v_live", "tenant_iso_ctr").unwrap();
        assert_eq!(st_a.active_groups, 700);
        assert_eq!(st_b.active_groups, 700);
        assert_eq!(st_a.cardinality_overflow_drops, 0);
        assert_eq!(st_b.cardinality_overflow_drops, 0);

        // Background backfill in Replicated mode also ignores the shared tenant byte counter.
        let fill = rep_a
            .begin_backfill(mk_hll_view("tenant_iso_ctr", "v_bg_fill"))
            .unwrap();
        let fill_batch: Vec<Span> = (1_000..1_700u64).map(mk_span).collect();
        rep_a
            .backfill_batch_with_budget(&fill, &fill_batch, RollupBudgetMode::Replicated)
            .unwrap();
        rep_a.finish_backfill(&fill).unwrap();
        let st_fill = rep_a.view_stats("v_bg_fill", "tenant_iso_ctr").unwrap();
        assert_eq!(st_fill.active_groups, 700);
        assert_eq!(st_fill.cardinality_overflow_drops, 0);

        // Abandoning an unfinished backfill must decrement tenant_budget.view_count behind fair share.
        let before_count = rep_a
            .registry
            .read()
            .unwrap()
            .views
            .get(&("tenant_iso_ctr".to_string(), "v_live".to_string()))
            .unwrap()
            .tenant_budget
            .view_count
            .load(Ordering::Acquire);
        let abandoned = rep_a
            .begin_backfill(mk_hll_view("tenant_iso_ctr", "v_abandoned"))
            .unwrap();
        assert_eq!(
            abandoned.view.tenant_budget.view_count.load(Ordering::Acquire),
            before_count + 1
        );
        rep_a.abandon_backfill(&abandoned);
        assert_eq!(
            abandoned.view.tenant_budget.view_count.load(Ordering::Acquire),
            before_count,
            "abandon_backfill must lower tenant_budget.view_count"
        );
    }

    #[test]
    fn rollup_validation_quota_and_byte_budget_gated_on_level_3() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_ROLLUP_BUDGET_AND_VALIDATION};

        // 1. Duplicate and empty GROUP BY fields succeed below level 3 (matching v1.13.2) and
        // survive snapshot save/reload, while failing at level 3.
        for legacy_lvl in [1u32, LEVEL_ROLLUP_BUDGET_AND_VALIDATION - 1] {
            let eng = IncrementalRollupEngine::new();
            let dup_def = mk_view_def(
                "t_l2",
                "v_dup",
                vec!["model".into(), "model".into(), "".into()],
            );
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 920 + legacy_lvl as u64, || {
                let _lvl = ApplyLevelScope::enter(legacy_lvl);
                dup_def
                    .validate()
                    .expect("duplicate/empty GROUP BY must remain valid below level 3");
                eng.create_view(dup_def.clone())
                    .expect("create_view must accept v1.13.2 duplicate GROUP BY below level 3");
            });
            let tmp_dir = std::env::temp_dir().join(format!(
                "tdb_rollup_l{legacy_lvl}_dup_{}_{}",
                std::process::id(),
                now_unix_nanos()
            ));
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let snap = tmp_dir.join("rollups.timv");
            eng.save_snapshot(&snap, None).unwrap();
            let reloaded = IncrementalRollupEngine::load_snapshot(&snap, None)
                .expect("stored pre-level-3 duplicate GROUP BY view must reload cleanly");
            assert_eq!(reloaded.list_views("t_l2").unwrap().len(), 1);
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 925, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_ROLLUP_BUDGET_AND_VALIDATION);
            let dup_def = mk_view_def("t_l3", "v_dup", vec!["model".into(), "model".into()]);
            assert!(matches!(dup_def.validate(), Err(DbError::InvalidArgument(_))));
            let eng = IncrementalRollupEngine::new();
            assert!(matches!(
                eng.create_view(dup_def),
                Err(DbError::InvalidArgument(_))
            ));
        });

        // 2. Global view cap (MAX_SNAPSHOT_VIEWS) applies below level 3; per-tenant cap applies at
        // level 3.
        let eng_cap = IncrementalRollupEngine::new();
        for i in 0..MAX_SNAPSHOT_VIEWS {
            eng_cap
                .create_view(mk_view_def(
                    "tenant_cap_a",
                    &format!("va_{i}"),
                    vec!["model".into()],
                ))
                .unwrap();
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 926, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_ROLLUP_BUDGET_AND_VALIDATION - 1);
            let err = eng_cap
                .create_view(mk_view_def(
                    "tenant_cap_b",
                    "vb_l2",
                    vec!["model".into()],
                ))
                .expect_err("below level 3 must keep v1.13.2 global MAX_SNAPSHOT_VIEWS cap");
            assert!(
                matches!(err, DbError::PayloadTooLarge(ref msg) if msg.contains("total views cap")),
                "expected legacy global cap error, got {err:?}"
            );
        });
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 927, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_ROLLUP_BUDGET_AND_VALIDATION);
            eng_cap
                .create_view(mk_view_def(
                    "tenant_cap_b",
                    "vb_l3",
                    vec!["model".into()],
                ))
                .expect("at level 3 tenant_cap_b must have its own per-tenant view quota");
        });

        // 3. Replicated shards enforce only max_groups_per_view (no byte eviction at any apply
        // level, matching v1.13.2), while standalone Direct mode enforces the per-view byte cap.
        let fields_32: Vec<String> = (0..MAX_GROUP_BY_FIELDS)
            .map(|i| format!("attributes.k{i}"))
            .collect();
        let pad = "b".repeat(MAX_DIM_VALUE_BYTES - 16);
        let spans_1150: Vec<Span> = (1..=1_150u64)
            .map(|i| {
                let attrs: Vec<(String, String)> = (0..MAX_GROUP_BY_FIELDS)
                    .map(|j| (format!("k{j}"), format!("{i:08}_{j:02}_{pad}")))
                    .collect();
                mk_span_with_attrs("t_bytes", i, attrs)
            })
            .collect();

        let eng_l2 = IncrementalRollupEngine::new();
        let eng_l3 = IncrementalRollupEngine::new();
        let eng_direct = IncrementalRollupEngine::new();
        for eng in [&eng_l2, &eng_l3, &eng_direct] {
            eng.create_view(mk_view_def("t_bytes", "v_bytes", fields_32.clone()))
                .unwrap();
        }

        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 928, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_ROLLUP_BUDGET_AND_VALIDATION - 1);
            eng_l2.ingest_batch(&spans_1150).unwrap();
        });
        let st_l2 = eng_l2.view_stats("v_bytes", "t_bytes").unwrap();
        assert_eq!(st_l2.active_groups, 1_150);
        assert_eq!(st_l2.cardinality_overflow_drops, 0);

        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 929, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_ROLLUP_BUDGET_AND_VALIDATION);
            eng_l3.ingest_batch(&spans_1150).unwrap();
        });
        let st_l3 = eng_l3.view_stats("v_bytes", "t_bytes").unwrap();
        assert_eq!(
            st_l3.active_groups, 1_150,
            "replicated shard at level 3 must not evict/drop on byte budget"
        );
        assert_eq!(st_l3.cardinality_overflow_drops, 0);

        // Snapshot save + reload of the >256 MiB replicated view must succeed cleanly.
        let tmp_dir = std::env::temp_dir().join(format!(
            "tdb_rollup_l2_bytes_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let snap = tmp_dir.join("rollups.timv");
        eng_l2.save_snapshot(&snap, None).unwrap();
        let reloaded_l2 = IncrementalRollupEngine::load_snapshot(&snap, None)
            .expect("snapshot saved from large replicated view must reload cleanly");
        assert_eq!(
            reloaded_l2.view_stats("v_bytes", "t_bytes").unwrap().active_groups,
            1_150
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Standalone Direct mode enforces the 256 MiB per-view byte cap.
        eng_direct.ingest_batch(&spans_1150).unwrap();
        let st_direct = eng_direct.view_stats("v_bytes", "t_bytes").unwrap();
        assert!(
            st_direct.cardinality_overflow_drops > 0 && st_direct.active_groups < 1_100,
            "standalone Direct mode must bound active groups by byte cap (got active={}, drops={})",
            st_direct.active_groups,
            st_direct.cardinality_overflow_drops
        );
    }
    #[test]
    fn clear_evicted_seen_payloads_preserves_cost_provenance_for_all_none_contribs_across_reload() {
        use crate::model::span::CostProvenance;

        const SEC: u64 = 1_000_000_000;
        let dir = std::env::temp_dir().join(format!(
            "tdb_rollup_evict_none_prov_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snap = dir.join("rollups.bin");

        let def = RollupViewDef {
            name: "v_hll_none_prov".into(),
            tenant_id: "t_none_prov".into(),
            time_bucket_ns: SEC,
            group_by_fields: (0..8).map(|i| format!("attributes.k{i}")).collect(),
            where_filters: vec![RollupFilter::Gt {
                field: "cost_usd".into(),
                value: 0.0,
            }],
            metrics: vec![RollupMetricSpec::UniqHll {
                field: "user_id".into(),
                alias: "uniq_users".into(),
            }],
            max_groups_per_view: 2,
            created_ns: 1,
        };

        let eng = IncrementalRollupEngine::new();
        eng.create_view(def).unwrap();

        let target_tid = TraceId::new_random();
        let target_sid = SpanId::new_random();
        let mut target = mk_span_with_attrs(
            "t_none_prov",
            1,
            (0..8)
                .map(|k| (format!("k{k}"), format!("none_prov_{k}_{}", "q".repeat(3800))))
                .collect(),
        );
        target.trace_id = target_tid;
        target.span_id = target_sid;
        target.start_ns = SEC;
        target.end_ns = SEC + 10;
        target.attributes.insert("_version".into(), JsonValue::Int(3));
        target.cost_usd = 0.05;
        target.cost_provenance = CostProvenance::AutoEstimated;
        target.user_id = String::new();
        let lk_target = encode_rollup_lww_key(&target);

        eng.ingest_batch(&[target]).unwrap();

        for b in 2u64..=45 {
            let mut sp = mk_span_with_attrs(
                "t_none_prov",
                100 + b,
                (0..8)
                    .map(|k| (format!("k{k}"), format!("evict_{b}_{k}_{}", "r".repeat(3800))))
                    .collect(),
            );
            sp.start_ns = b * SEC;
            sp.end_ns = b * SEC + 10;
            sp.cost_usd = 0.05;
            sp.user_id = String::new();
            eng.ingest_batch(&[sp]).unwrap();
        }

        {
            let v = eng
                .registry
                .read()
                .unwrap()
                .views
                .get(&("t_none_prov".into(), "v_hll_none_prov".into()))
                .cloned()
                .unwrap();
            let st = v.state.read().unwrap();
            let rec = st.seen.get(&lk_target).expect("evicted target seen record");
            assert!(rec.group_key.is_empty(), "evicted group_key must be cleared");
            assert_eq!(rec.contribs.len(), 1);
            assert!(
                rec.contribs[0].is_some(),
                "cleared contributing record must carry a Some marker so encode_body writes cost_provenance"
            );
            assert_eq!(rec.cost_provenance, CostProvenance::AutoEstimated);
        }

        eng.save_snapshot(&snap, None).unwrap();
        let reloaded = IncrementalRollupEngine::load_snapshot(&snap, None).unwrap();
        {
            let v = reloaded
                .registry
                .read()
                .unwrap()
                .views
                .get(&("t_none_prov".into(), "v_hll_none_prov".into()))
                .cloned()
                .unwrap();
            let st = v.state.read().unwrap();
            let rec = st
                .seen
                .get(&lk_target)
                .cloned()
                .or_else(|| {
                    st.seen
                        .lookup([lk_target.clone()])
                        .read::<RollupSeenRecord>(None)
                        .unwrap()
                        .remove(&lk_target)
                })
                .expect("reloaded evicted target seen record");
            assert_eq!(
                rec.cost_provenance,
                CostProvenance::AutoEstimated,
                "cost_provenance must survive snapshot save+reload even for all-None metric contribs"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
