//! Live Bidirectional Apache Iceberg v2 REST Catalog & Zero-Copy External Parquet/Iceberg Federation.
//!
//! Pillar 9 of TrajectDB v1.4.0:
//! - **Part 1 (`IcebergRestCatalog`)**: Persistent, thread-safe, spec-compliant Apache Iceberg v2
//!   REST Catalog (`GET /v1/config`, namespaces CRUD, tables CRUD, atomic optimistic-concurrency
//!   `commit_table_snapshot` enforcing `assert-ref-snapshot-id`, live `register_exported_table`,
//!   and fail-closed tenant namespace ACL `namespace_allowed`).
//! - **Part 2 (`ExternalTableRegistry` + Zero-Copy Readers)**: Fail-closed location validator
//!   (`validate_external_location`), persistent external table registry (`external_tables.json`),
//!   official Apache Parquet Arrow reader with `ProjectionMask::roots` zero-copy columnar pushdown
//!   and zip-bomb memory/row guardrails, and a zero-crate pure-Rust binary Apache Avro OCF 1.11.1
//!   reader powering zero-copy Apache Iceberg v2 table federation across local storage and attached
//!   `ObjectStore` backends.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use arrow_array::{
    Array, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array, Decimal128Array,
    FixedSizeBinaryArray, FixedSizeListArray, Float16Array, Float32Array, Float64Array, Int16Array,
    Int32Array, Int64Array, Int8Array, LargeBinaryArray, LargeListArray, LargeStringArray,
    ListArray, MapArray, RecordBatch, StringArray, StringViewArray, StructArray,
    Time32MillisecondArray,
    Time32SecondArray, Time64MicrosecondArray, Time64NanosecondArray, TimestampMicrosecondArray,
    TimestampMillisecondArray, TimestampNanosecondArray, TimestampSecondArray, UInt16Array,
    UInt32Array, UInt64Array, UInt8Array,
};
use arrow_schema::{DataType, TimeUnit};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::{ProjectionMask, PARQUET_FIELD_ID_META_KEY};
use parquet::file::reader::ChunkReader;

use crate::codec::base64::base64_encode;
use crate::codec::json::{self, JsonValue};
use crate::codec::varint::decode_i64;
use crate::crypto::blake3;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::storage::custom_tables::is_reserved_table_name;
use crate::storage::iceberg::{
    IcebergSnapshotReport, ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID, ICEBERG_POS_DELETE_POS_FIELD_ID,
};
use crate::storage::object_store::ObjectStore;

// =============================================================================
// Security & Resource Guardrail Constants
// =============================================================================

/// Canonical external table scan result: `(column_names, row_maps)`.
pub type ExternalRowSet = (Vec<String>, Vec<BTreeMap<String, JsonValue>>);

/// Maximum single external file size (256 MiB) before failing closed with `PayloadTooLarge`.
pub const MAX_EXTERNAL_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum total rows materialized from a single external Parquet/Iceberg scan (1,000,000 rows).
pub const MAX_EXTERNAL_ROWS: usize = 1_000_000;
/// Maximum cumulative decompressed cell bytes (256 MiB) preventing Parquet/Avro zip-bomb OOM.
pub const MAX_EXTERNAL_CELL_BYTES: usize = 256 * 1024 * 1024;
/// Maximum active Parquet data files traversed in a single Iceberg snapshot scan.
pub const MAX_ICEBERG_DATA_FILES: usize = 256;

const MAX_IDENT_LEN: usize = 128;
const MAX_AVRO_DEPTH: usize = 32;
const MAX_AVRO_HEADER_ENTRIES: usize = 4096;
const MAX_AVRO_RECORDS: usize = 1_000_000;
const MAX_AVRO_COLLECTION_ELEMS: usize = 1_000_000;
const PARQUET_READ_BATCH_ROWS: usize = 8192;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// =============================================================================
// Shared Validation & Atomic Filesystem Helpers
// =============================================================================

/// Strictly validate an Apache Iceberg namespace, table, or external table identifier:
/// non-empty, at most 128 characters, ASCII `[A-Za-z0-9_-]` only.
/// Rejects `..`, `/`, `\`, `%`, null bytes, whitespace, dots, and control characters.
pub fn validate_iceberg_ident(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_IDENT_LEN {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg identifier '{}': must be 1..={MAX_IDENT_LEN} ASCII [A-Za-z0-9_-] chars",
            s.escape_debug()
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg identifier '{}': only ASCII [A-Za-z0-9_-] allowed",
            s.escape_debug()
        )));
    }
    Ok(())
}

/// Strictly validate an Apache Iceberg v2 snapshot ref name (branch or tag):
/// 1..=128 ASCII chars from `[A-Za-z0-9._/-]` (e.g. `"main"`, `"exp/v2"`, `"release-1.10"`).
/// Rejects empty strings, `..`, `.`, leading/trailing `/`, `//`, control chars, NUL, and whitespace.
pub fn validate_iceberg_ref_name(ref_name: &str) -> Result<()> {
    if ref_name.is_empty() || ref_name.len() > MAX_IDENT_LEN {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg ref name '{}': must be 1..={MAX_IDENT_LEN} ASCII [A-Za-z0-9._/-] chars",
            ref_name.escape_debug()
        )));
    }
    if ref_name == "."
        || ref_name.contains("..")
        || ref_name.starts_with('/')
        || ref_name.ends_with('/')
        || ref_name.contains("//")
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg ref name '{}': unsafe path segment",
            ref_name.escape_debug()
        )));
    }
    if !ref_name.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.')
    }) {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg ref name '{}': only ASCII [A-Za-z0-9._/-] allowed",
            ref_name.escape_debug()
        )));
    }
    Ok(())
}

/// Read target selector for Apache Iceberg v2 Time-Travel & Branch/Tag resolution:
/// - `Current`: default `main` branch (`current-snapshot-id`)
/// - `SnapshotId(id)`: `AS OF SNAPSHOT <id>`
/// - `RefName(ref)`: `AS OF VERSION '<branch_or_tag>'`
/// - `TimestampMs(ts)`: `AS OF TIMESTAMP <ms>` (latest snapshot with `timestamp-ms <= ts`)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IcebergReadTarget {
    #[default]
    Current,
    SnapshotId(i64),
    RefName(String),
    TimestampMs(i64),
}

/// Resolved Iceberg v2 snapshot metadata returned by [`resolve_snapshot_from_metadata`] and
/// [`IcebergRestCatalog::resolve_snapshot_for_read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcebergResolvedSnapshot {
    pub snapshot_id: i64,
    pub sequence_number: i64,
    pub timestamp_ms: i64,
    pub manifest_list: String,
    pub schema_id: i32,
    pub ref_name: Option<String>,
    pub ref_type: Option<String>,
}

/// Resolve an [`IcebergReadTarget`] (`Current`, `SnapshotId`, `RefName`, or `TimestampMs`)
/// against parsed Apache Iceberg v2 `metadata.json`.
///
/// Returns `Ok(None)` ONLY when `target == IcebergReadTarget::Current` and the table has no
/// snapshots yet; returns `Err(DbError::NotFound)` if an explicit snapshot, ref, or timestamp
/// cannot be resolved.
pub fn resolve_snapshot_from_metadata(
    metadata: &JsonValue,
    target: &IcebergReadTarget,
) -> Result<Option<IcebergResolvedSnapshot>> {
    resolve_snapshot_from_metadata_with_mode(
        metadata,
        target,
        crate::cluster::apply_level::legacy_lake_reader_active(),
    )
}

pub(crate) fn resolve_snapshot_from_metadata_with_mode(
    metadata: &JsonValue,
    target: &IcebergReadTarget,
    legacy: bool,
) -> Result<Option<IcebergResolvedSnapshot>> {
    let snapshots = metadata
        .get("snapshots")
        .and_then(|v| v.as_array())
        .unwrap_or(&[]);

    let current_schema_id = metadata
        .get("current-schema-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;

    let build_resolved = |snap: &JsonValue,
                          ref_name: Option<String>,
                          ref_type: Option<String>|
     -> Result<IcebergResolvedSnapshot> {
        let snapshot_id = snap
            .get("snapshot-id")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| DbError::Corruption("Iceberg snapshot missing 'snapshot-id'".into()))?;
        let sequence_number = snap
            .get("sequence-number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let timestamp_ms = snap
            .get("timestamp-ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let manifest_list = snap
            .get("manifest-list")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DbError::Corruption("Iceberg snapshot missing 'manifest-list' path".into())
            })?
            .to_string();
        let schema_id = if legacy {
            snap.get("schema-id").and_then(|v| v.as_i64()).unwrap_or(0) as i32
        } else {
            snap.get("schema-id")
                .and_then(|v| v.as_i64())
                .map(|id| id as i32)
                .unwrap_or(current_schema_id)
        };
        Ok(IcebergResolvedSnapshot {
            snapshot_id,
            sequence_number,
            timestamp_ms,
            manifest_list,
            schema_id,
            ref_name,
            ref_type,
        })
    };

    match target {
        IcebergReadTarget::Current => {
            let Some(cur_id) = extract_current_snapshot_id(metadata, "main") else {
                return Ok(None);
            };
            let snap = snapshots
                .iter()
                .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(cur_id))
                .ok_or_else(|| {
                    DbError::Corruption(format!(
                        "Iceberg current-snapshot-id {cur_id} not found in snapshots"
                    ))
                })?;
            Ok(Some(build_resolved(
                snap,
                Some("main".into()),
                Some("branch".into()),
            )?))
        }
        IcebergReadTarget::SnapshotId(wanted_id) => {
            let snap = snapshots
                .iter()
                .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(*wanted_id))
                .ok_or_else(|| {
                    DbError::NotFound(format!("Iceberg snapshot ID {wanted_id} not found"))
                })?;
            Ok(Some(build_resolved(snap, None, None)?))
        }
        IcebergReadTarget::RefName(name) => {
            validate_iceberg_ref_name(name)?;
            let ref_entry = metadata.get("refs").and_then(|r| r.get(name));
            let (snap_id, ref_type) = if let Some(entry) = ref_entry {
                let sid = entry
                    .get("snapshot-id")
                    .and_then(|v| v.as_i64())
                    .filter(|&id| id >= 0)
                    .ok_or_else(|| {
                        DbError::Corruption(format!(
                            "Iceberg ref '{name}' missing valid snapshot-id"
                        ))
                    })?;
                let rty = entry
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("branch")
                    .to_string();
                (sid, rty)
            } else if name == "main" {
                let sid = extract_current_snapshot_id(metadata, "main").ok_or_else(|| {
                    DbError::NotFound("Iceberg table has no snapshot on 'main'".into())
                })?;
                (sid, "branch".to_string())
            } else {
                return Err(DbError::NotFound(format!(
                    "Iceberg snapshot ref '{name}' not found"
                )));
            };
            let snap = snapshots
                .iter()
                .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(snap_id))
                .ok_or_else(|| {
                    DbError::NotFound(format!(
                        "Iceberg snapshot {snap_id} referenced by '{name}' not found"
                    ))
                })?;
            Ok(Some(build_resolved(snap, Some(name.clone()), Some(ref_type))?))
        }
        IcebergReadTarget::TimestampMs(target_ts_ms) => {
            if legacy {
                // Pre-level-3 (v1.13.2) timestamp resolution: walk snapshot-log skipping expired
                // snapshots, then fall back to the full snapshots array.
                let mut best: Option<(i64, usize, &JsonValue)> = None;
                if let Some(log) = metadata.get("snapshot-log").and_then(|v| v.as_array()) {
                    for (ord, entry) in log.iter().enumerate() {
                        let ts = entry.get("timestamp-ms").and_then(|v| v.as_i64());
                        let sid = entry.get("snapshot-id").and_then(|v| v.as_i64());
                        if let (Some(ts), Some(sid)) = (ts, sid)
                            && ts <= *target_ts_ms
                            && let Some(snap) = snapshots
                                .iter()
                                .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(sid))
                            && best
                                .as_ref()
                                .is_none_or(|(bts, bord, _)| (ts, ord) >= (*bts, *bord))
                        {
                            best = Some((ts, ord, snap));
                        }
                    }
                }
                if best.is_none() {
                    for (ord, snap) in snapshots.iter().enumerate() {
                        if let Some(ts) = snap.get("timestamp-ms").and_then(|v| v.as_i64())
                            && ts <= *target_ts_ms
                            && best
                                .as_ref()
                                .is_none_or(|(bts, bord, _)| (ts, ord) >= (*bts, *bord))
                        {
                            best = Some((ts, ord, snap));
                        }
                    }
                }
                let Some((_, _, snap)) = best else {
                    return Err(DbError::NotFound(format!(
                        "no Iceberg snapshot exists at or before timestamp {target_ts_ms} ms"
                    )));
                };
                return Ok(Some(build_resolved(snap, None, None)?));
            }
            // Walk snapshot-log first (canonical main history timeline). Pick the last log entry
            // at or before `target_ts_ms` BEFORE checking `snapshots` so an expired snapshot in
            // that window returns NotFound for direct queries (or deterministic InvalidArgument
            // inside replicated Multi-Raft entries so followers record the error without halting)
            // rather than silently falling back to an older snapshot.
            let timestamp_refusal = |msg: String| {
                if crate::cluster::apply_level::forwarded_apply_level().is_some()
                    || crate::engine::in_replicated_apply()
                {
                    DbError::InvalidArgument(msg)
                } else {
                    DbError::NotFound(msg)
                }
            };
            if let Some(log) = metadata.get("snapshot-log").and_then(|v| v.as_array())
                && !log.is_empty()
            {
                let mut best_entry: Option<(i64, usize, i64)> = None;
                for (ord, entry) in log.iter().enumerate() {
                    let ts = entry.get("timestamp-ms").and_then(|v| v.as_i64());
                    let sid = entry.get("snapshot-id").and_then(|v| v.as_i64());
                    if let (Some(ts), Some(sid)) = (ts, sid)
                        && ts <= *target_ts_ms
                        && best_entry
                            .as_ref()
                            .is_none_or(|(bts, bord, _)| (ts, ord) >= (*bts, *bord))
                    {
                        best_entry = Some((ts, ord, sid));
                    }
                }
                let Some((_, _, sid)) = best_entry else {
                    return Err(timestamp_refusal(format!(
                        "no Iceberg snapshot exists at or before timestamp {target_ts_ms} ms"
                    )));
                };
                let snap = snapshots
                    .iter()
                    .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(sid))
                    .ok_or_else(|| {
                        timestamp_refusal(format!(
                            "Iceberg snapshot {sid} at or before timestamp {target_ts_ms} ms is no longer available"
                        ))
                    })?;
                return Ok(Some(build_resolved(snap, None, None)?));
            }
            // Only when `snapshot-log` is absent or empty, fall back to `snapshots` restricted
            // strictly to `main`'s ancestor chain (never snapshots from another branch).
            let main_head = metadata
                .get("refs")
                .and_then(|r| r.get("main"))
                .and_then(|m| m.get("snapshot-id"))
                .and_then(|v| v.as_i64())
                .or_else(|| {
                    metadata
                        .get("current-snapshot-id")
                        .and_then(|v| v.as_i64())
                        .filter(|&id| id > 0)
                });
            let mut main_ancestors: HashSet<i64> = HashSet::new();
            let mut cur_opt = main_head;
            while let Some(cur_id) = cur_opt {
                if !main_ancestors.insert(cur_id) {
                    break;
                }
                cur_opt = snapshots
                    .iter()
                    .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(cur_id))
                    .and_then(|s| s.get("parent-snapshot-id"))
                    .and_then(|v| v.as_i64())
                    .filter(|&pid| pid > 0);
            }
            let mut best: Option<(i64, usize, &JsonValue)> = None;
            for (ord, snap) in snapshots.iter().enumerate() {
                if let Some(sid) = snap.get("snapshot-id").and_then(|v| v.as_i64())
                    && main_ancestors.contains(&sid)
                    && let Some(ts) = snap.get("timestamp-ms").and_then(|v| v.as_i64())
                    && ts <= *target_ts_ms
                    && best
                        .as_ref()
                        .is_none_or(|(bts, bord, _)| (ts, ord) >= (*bts, *bord))
                {
                    best = Some((ts, ord, snap));
                }
            }
            let Some((_, _, snap)) = best else {
                return Err(timestamp_refusal(format!(
                    "no Iceberg snapshot exists at or before timestamp {target_ts_ms} ms"
                )));
            };
            Ok(Some(build_resolved(snap, None, None)?))
        }
    }
}

fn reject_control_and_nul(s: &str, label: &str) -> Result<()> {
    if s.is_empty() {
        return Err(DbError::InvalidArgument(format!("{label} cannot be empty")));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(format!(
            "{label} contains forbidden null or control characters"
        )));
    }
    Ok(())
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dir)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked directory '{}'",
            dir.display()
        )));
    }
    fs::create_dir_all(dir).map_err(DbError::Io)?;
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked directory '{}'",
            dir.display()
        )));
    }
    Ok(())
}

/// Crash-safe atomic persistence: write temp file with `create_new`, `sync_all`, atomic `rename`,
/// and parent directory `sync_all`.
fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_non_symlink_dir(parent)?;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing to overwrite symlink '{}'",
            path.display()
        )));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("catalog");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(DbError::Io)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    let _ = crate::storage::kernel_io::sync_dir(parent);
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

fn open_read_nofollow(path: &Path) -> Result<File> {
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
            "external path '{}' is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

pub(crate) fn read_file_bounded_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let f = open_read_nofollow(path)?;
    let file_len = f.metadata().map_err(DbError::Io)?.len();
    if file_len > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external file '{}' size {file_len} bytes exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let cap = usize::try_from(file_len).unwrap_or(0).min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let mut limited = f.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf).map_err(DbError::Io)?;
    if (buf.len() as u64) > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external file '{}' exceeded {max_bytes} byte read cap",
            path.display()
        )));
    }
    Ok(buf)
}

pub(crate) fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    if getrandom::getrandom(&mut b).is_err() {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let seed = format!("{}:{}:{}", std::process::id(), now_unix_nanos(), seq);
        let h = blake3::hash(seed.as_bytes());
        b.copy_from_slice(&h[..16]);
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6] & 0x0f,
        b[7],
        (b[8] & 0x3f) | 0x80,
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn local_path_from_uri(uri: &str) -> Option<PathBuf> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("file") {
            return None;
        }
        let local = crate::storage::iceberg::file_uri_local_path(rest);
        if local.is_empty() {
            return None;
        }
        return Some(PathBuf::from(local));
    }
    Some(PathBuf::from(trimmed))
}

fn highest_replicated_metadata_version(
    existing_metadata_location: Option<&str>,
    existing_metadata: Option<&JsonValue>,
) -> Option<i64> {
    let mut highest: Option<i64> = None;
    let observe_path = |raw: &str, highest: &mut Option<i64>| {
        if let Some(p) = local_path_from_uri(raw)
            && let Some(fname) = p.file_name().and_then(|n| n.to_str())
            && let Some(ver) = crate::storage::iceberg::metadata_file_version(fname)
        {
            *highest = Some(highest.map_or(ver, |cur| cur.max(ver)));
        }
    };
    if let Some(loc) = existing_metadata_location {
        observe_path(loc, &mut highest);
    }
    if let Some(meta) = existing_metadata {
        if let Some(seq) = meta.get("last-sequence-number").and_then(|v| v.as_i64()) {
            highest = Some(highest.map_or(seq, |cur| cur.max(seq)));
        }
        if let Some(log) = meta.get("metadata-log").and_then(|v| v.as_array()) {
            for entry in log {
                if let Some(mf) = entry.get("metadata-file").and_then(|v| v.as_str()) {
                    observe_path(mf, &mut highest);
                }
            }
        }
    }
    highest
}

/// Computes the next Iceberg metadata file version strictly from replicated catalog state
/// (never scanning the local filesystem), so replaying a log entry after a local crash or I/O
/// error produces the exact same version and sequence numbers on every replica.
fn next_replicated_metadata_version(
    existing_metadata_location: Option<&str>,
    existing_metadata: Option<&JsonValue>,
    prior_dropped_version: Option<i64>,
    min_version: i64,
) -> Result<i64> {
    let mut highest =
        highest_replicated_metadata_version(existing_metadata_location, existing_metadata);
    if let Some(dv) = prior_dropped_version {
        highest = Some(highest.map_or(dv, |cur| cur.max(dv)));
    }
    match highest {
        Some(h) => Ok(h
            .checked_add(1)
            .ok_or_else(|| DbError::Corruption("Iceberg metadata version overflow".into()))?
            .max(min_version)),
        None => Ok(min_version),
    }
}

const MAX_ICEBERG_SCHEMA_DEPTH: usize = 32;
const MAX_ICEBERG_METADATA_DEPTH: usize = 96;
/// Maximum JSON container nesting depth accepted when reading or validating `catalog_state.json`
/// (`json::parse` request depth of 128 plus up to 6 catalog wrapper containers, rounded up).
const MAX_CATALOG_STATE_JSON_DEPTH: usize = 160;

/// Iteratively verify that a user-supplied JSON value stays within bounded nesting depth,
/// total node count, and estimated serialized byte size so catalog state always stays parseable.
fn validate_bounded_json_value(
    val: &JsonValue,
    label: &str,
    max_depth: usize,
    max_nodes: usize,
    max_bytes: usize,
) -> Result<()> {
    let mut stack: Vec<(&JsonValue, usize)> = vec![(val, 0)];
    let mut nodes: usize = 0;
    let mut est_bytes: usize = 0;
    while let Some((cur, depth)) = stack.pop() {
        nodes = nodes.saturating_add(1);
        if nodes > max_nodes {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg {label} exceeds maximum node count ({max_nodes})"
            )));
        }
        match cur {
            JsonValue::Null => {
                est_bytes = est_bytes.saturating_add(4);
            }
            JsonValue::Bool(b) => {
                est_bytes = est_bytes.saturating_add(if *b { 4 } else { 5 });
            }
            JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => {
                est_bytes = est_bytes.saturating_add(24);
            }
            JsonValue::String(s) => {
                est_bytes = est_bytes.saturating_add(s.len().saturating_add(2));
            }
            JsonValue::Array(arr) => {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    return Err(DbError::InvalidArgument(format!(
                        "Iceberg {label} nesting depth exceeds limit ({max_depth})"
                    )));
                }
                est_bytes = est_bytes.saturating_add(2 + arr.len());
                for item in arr {
                    stack.push((item, next_depth));
                }
            }
            JsonValue::Object(map) => {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    return Err(DbError::InvalidArgument(format!(
                        "Iceberg {label} nesting depth exceeds limit ({max_depth})"
                    )));
                }
                est_bytes = est_bytes.saturating_add(2);
                for (k, v) in map {
                    est_bytes = est_bytes.saturating_add(k.len().saturating_add(4));
                    stack.push((v, next_depth));
                }
            }
        }
        if est_bytes > max_bytes {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg {label} exceeds maximum byte size ({max_bytes})"
            )));
        }
    }
    Ok(())
}

fn collect_explicit_schema_ids(
    val: &JsonValue,
    reserved: &mut HashSet<i32>,
    depth: usize,
) {
    if depth > MAX_ICEBERG_SCHEMA_DEPTH {
        return;
    }
    let Some(obj) = val.as_object() else {
        return;
    };
    for key in ["id", "element-id", "key-id", "value-id"] {
        if let Some(raw) = obj.get(key).and_then(|v| v.as_i64())
            && raw > 0
            && let Ok(id) = i32::try_from(raw)
        {
            reserved.insert(id);
        }
    }
    if let Some(ty) = obj.get("type") {
        collect_explicit_schema_ids(ty, reserved, depth + 1);
    }
    if let Some(fields) = obj.get("fields").and_then(|v| v.as_array()) {
        for f in fields {
            collect_explicit_schema_ids(f, reserved, depth + 1);
        }
    }
    for key in ["element", "key", "value"] {
        if let Some(sub) = obj.get(key) {
            collect_explicit_schema_ids(sub, reserved, depth + 1);
        }
    }
}

fn assign_unique_schema_id(
    raw_id: Option<i64>,
    seen_ids: &mut HashSet<i32>,
    reserved_ids: &HashSet<i32>,
    next_auto_id: &mut i32,
    max_id: &mut i32,
    label: &str,
) -> Result<i32> {
    let id = if let Some(raw) = raw_id
        && raw > 0
    {
        i32::try_from(raw).map_err(|_| {
            DbError::InvalidArgument(format!("Iceberg schema {label} {raw} out of i32 range"))
        })?
    } else {
        while seen_ids.contains(next_auto_id) || reserved_ids.contains(next_auto_id) {
            *next_auto_id = next_auto_id
                .checked_add(1)
                .ok_or_else(|| DbError::InvalidArgument("Iceberg schema field ID overflow".into()))?;
        }
        let assigned = *next_auto_id;
        *next_auto_id = next_auto_id.saturating_add(1);
        assigned
    };
    if !seen_ids.insert(id) {
        return Err(DbError::InvalidArgument(format!(
            "duplicate schema {label} {id}"
        )));
    }
    if id > *max_id {
        *max_id = id;
    }
    Ok(id)
}

fn normalize_iceberg_type_json(
    ty: &JsonValue,
    seen_ids: &mut HashSet<i32>,
    reserved_ids: &HashSet<i32>,
    next_auto_id: &mut i32,
    max_id: &mut i32,
    depth: usize,
) -> Result<JsonValue> {
    if depth > MAX_ICEBERG_SCHEMA_DEPTH {
        return Err(DbError::InvalidArgument(
            "Iceberg schema nesting depth exceeds safety limit".into(),
        ));
    }
    match ty {
        JsonValue::String(s) => {
            reject_control_and_nul(s, "field type")?;
            Ok(JsonValue::String(s.clone()))
        }
        JsonValue::Object(obj) => {
            let kind = obj
                .get("type")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    DbError::InvalidArgument(
                        "Iceberg complex type object missing string 'type' field".into(),
                    )
                })?;
            match kind {
                "list" => {
                    let elem_id = assign_unique_schema_id(
                        obj.get("element-id").and_then(|v| v.as_i64()),
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        "element-id",
                    )?;
                    let elem_req = obj
                        .get("element-required")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let elem_raw = obj.get("element").ok_or_else(|| {
                        DbError::InvalidArgument(
                            "Iceberg list type missing required 'element'".into(),
                        )
                    })?;
                    let elem = normalize_iceberg_type_json(
                        elem_raw,
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        depth + 1,
                    )?;
                    let mut out = BTreeMap::new();
                    out.insert("type".into(), JsonValue::String("list".into()));
                    out.insert("element-id".into(), JsonValue::Int(elem_id as i64));
                    out.insert("element".into(), elem);
                    out.insert("element-required".into(), JsonValue::Bool(elem_req));
                    Ok(JsonValue::Object(out))
                }
                "map" => {
                    let key_id = assign_unique_schema_id(
                        obj.get("key-id").and_then(|v| v.as_i64()),
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        "key-id",
                    )?;
                    let value_id = assign_unique_schema_id(
                        obj.get("value-id").and_then(|v| v.as_i64()),
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        "value-id",
                    )?;
                    let value_req = obj
                        .get("value-required")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let key_raw = obj.get("key").ok_or_else(|| {
                        DbError::InvalidArgument("Iceberg map type missing required 'key'".into())
                    })?;
                    let value_raw = obj.get("value").ok_or_else(|| {
                        DbError::InvalidArgument(
                            "Iceberg map type missing required 'value'".into(),
                        )
                    })?;
                    let key = normalize_iceberg_type_json(
                        key_raw,
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        depth + 1,
                    )?;
                    let value = normalize_iceberg_type_json(
                        value_raw,
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        depth + 1,
                    )?;
                    let mut out = BTreeMap::new();
                    out.insert("type".into(), JsonValue::String("map".into()));
                    out.insert("key-id".into(), JsonValue::Int(key_id as i64));
                    out.insert("key".into(), key);
                    out.insert("value-id".into(), JsonValue::Int(value_id as i64));
                    out.insert("value".into(), value);
                    out.insert("value-required".into(), JsonValue::Bool(value_req));
                    Ok(JsonValue::Object(out))
                }
                "struct" => {
                    let fields_arr = obj
                        .get("fields")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            DbError::InvalidArgument(
                                "Iceberg struct type missing required 'fields' array".into(),
                            )
                        })?;
                    let norm_fields = normalize_iceberg_struct_fields(
                        fields_arr,
                        seen_ids,
                        reserved_ids,
                        next_auto_id,
                        max_id,
                        depth + 1,
                    )?;
                    let mut out = BTreeMap::new();
                    out.insert("type".into(), JsonValue::String("struct".into()));
                    out.insert("fields".into(), JsonValue::Array(norm_fields));
                    Ok(JsonValue::Object(out))
                }
                other => Err(DbError::InvalidArgument(format!(
                    "unsupported Iceberg complex type '{other}'"
                ))),
            }
        }
        _ => Err(DbError::InvalidArgument(
            "Iceberg field 'type' must be a primitive type string or complex type object".into(),
        )),
    }
}

fn normalize_iceberg_struct_fields(
    fields: &[JsonValue],
    seen_ids: &mut HashSet<i32>,
    reserved_ids: &HashSet<i32>,
    next_auto_id: &mut i32,
    max_id: &mut i32,
    depth: usize,
) -> Result<Vec<JsonValue>> {
    if depth > MAX_ICEBERG_SCHEMA_DEPTH {
        return Err(DbError::InvalidArgument(
            "Iceberg schema nesting depth exceeds safety limit".into(),
        ));
    }
    let mut normalized = Vec::with_capacity(fields.len());
    let mut seen_names = HashSet::with_capacity(fields.len());
    for f in fields {
        let Some(fobj) = f.as_object() else {
            return Err(DbError::InvalidArgument(
                "Iceberg schema field must be a JSON object".into(),
            ));
        };
        let fname = fobj
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::InvalidArgument("Iceberg schema field missing 'name'".into()))?;
        reject_control_and_nul(fname, "field name")?;
        if !seen_names.insert(fname.to_string()) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate schema field name '{fname}'"
            )));
        }
        let id = assign_unique_schema_id(
            fobj.get("id").and_then(|v| v.as_i64()),
            seen_ids,
            reserved_ids,
            next_auto_id,
            max_id,
            "field id",
        )?;
        let required = fobj
            .get("required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let raw_type = fobj
            .get("type")
            .ok_or_else(|| {
                DbError::InvalidArgument(format!("Iceberg schema field '{fname}' missing 'type'"))
            })?;
        let norm_type = normalize_iceberg_type_json(
            raw_type,
            seen_ids,
            reserved_ids,
            next_auto_id,
            max_id,
            depth + 1,
        )?;
        let mut out = BTreeMap::new();
        out.insert("id".into(), JsonValue::Int(id as i64));
        out.insert("name".into(), JsonValue::String(fname.to_string()));
        out.insert("required".into(), JsonValue::Bool(required));
        out.insert("type".into(), norm_type);
        if let Some(doc) = fobj.get("doc").and_then(|v| v.as_str()) {
            reject_control_and_nul(doc, "field doc")?;
            out.insert("doc".into(), JsonValue::String(doc.to_string()));
        }
        if let Some(init_def) = fobj.get("initial-default") {
            out.insert("initial-default".into(), init_def.clone());
        }
        if let Some(write_def) = fobj.get("write-default") {
            out.insert("write-default".into(), write_def.clone());
        }
        normalized.push(JsonValue::Object(out));
    }
    Ok(normalized)
}

fn normalize_iceberg_schema_json(
    schema: &JsonValue,
    schema_id_override: Option<i64>,
) -> Result<(JsonValue, i32, HashSet<i32>)> {
    normalize_iceberg_schema_json_with_reservation(schema, schema_id_override, true)
}

fn normalize_iceberg_schema_json_with_reservation(
    schema: &JsonValue,
    schema_id_override: Option<i64>,
    reserve_explicit_ids: bool,
) -> Result<(JsonValue, i32, HashSet<i32>)> {
    let Some(sobj) = schema.as_object() else {
        return Err(DbError::InvalidArgument(
            "Iceberg schema must be a JSON object".into(),
        ));
    };
    if let Some(kind) = sobj.get("type").and_then(|v| v.as_str())
        && kind != "struct"
    {
        return Err(DbError::InvalidArgument(format!(
            "top-level Iceberg schema type must be 'struct', got '{kind}'"
        )));
    }
    let fields_arr = sobj
        .get("fields")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::InvalidArgument("Iceberg schema missing 'fields' array".into()))?;
    let mut reserved_ids = HashSet::new();
    if reserve_explicit_ids {
        collect_explicit_schema_ids(schema, &mut reserved_ids, 0);
    }
    let mut seen_ids = HashSet::with_capacity(reserved_ids.len().max(fields_arr.len()));
    let mut next_auto_id = 1i32;
    let mut max_id = 0i32;
    let norm_fields = normalize_iceberg_struct_fields(
        fields_arr,
        &mut seen_ids,
        &reserved_ids,
        &mut next_auto_id,
        &mut max_id,
        0,
    )?;
    let schema_id = schema_id_override
        .or_else(|| sobj.get("schema-id").and_then(|v| v.as_i64()))
        .unwrap_or(0);
    if schema_id < 0 {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg schema-id must be non-negative, got {schema_id}"
        )));
    }
    let mut out = BTreeMap::new();
    out.insert("type".into(), JsonValue::String("struct".into()));
    out.insert("schema-id".into(), JsonValue::Int(schema_id));
    out.insert("fields".into(), JsonValue::Array(norm_fields));
    if let Some(id_fields) = sobj.get("identifier-field-ids").and_then(|v| v.as_array()) {
        let mut norm_id_fields = Vec::with_capacity(id_fields.len());
        for v in id_fields {
            let fid = v.as_i64().ok_or_else(|| {
                DbError::InvalidArgument(
                    "Iceberg schema 'identifier-field-ids' entries must be integers".into(),
                )
            })?;
            norm_id_fields.push(JsonValue::Int(fid));
        }
        if !norm_id_fields.is_empty() {
            out.insert(
                "identifier-field-ids".into(),
                JsonValue::Array(norm_id_fields),
            );
        }
    }
    Ok((JsonValue::Object(out), max_id, seen_ids))
}

fn normalize_iceberg_partition_spec_json(
    spec: &JsonValue,
    valid_source_ids: &HashSet<i32>,
    spec_id_override: Option<i64>,
    start_partition_id: i32,
) -> Result<(JsonValue, i32)> {
    let Some(sobj) = spec.as_object() else {
        return Err(DbError::InvalidArgument(
            "Iceberg partition-spec must be a JSON object".into(),
        ));
    };
    let spec_id = spec_id_override
        .or_else(|| sobj.get("spec-id").and_then(|v| v.as_i64()))
        .unwrap_or(0);
    if spec_id < 0 {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg partition-spec spec-id must be non-negative, got {spec_id}"
        )));
    }
    let raw_fields = sobj
        .get("fields")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let mut reserved = HashSet::new();
    for f in &raw_fields {
        if let Some(fid) = f.get("field-id").and_then(|v| v.as_i64())
            && fid > 0
            && let Ok(fid_i32) = i32::try_from(fid)
        {
            reserved.insert(fid_i32);
        }
    }
    let mut seen_part_ids = HashSet::new();
    let mut seen_names = HashSet::new();
    let mut next_part_id = start_partition_id.saturating_add(1).max(1000);
    let mut max_part_id = start_partition_id.max(999);
    let mut norm_fields = Vec::with_capacity(raw_fields.len());

    for f in &raw_fields {
        let Some(fobj) = f.as_object() else {
            return Err(DbError::InvalidArgument(
                "Iceberg partition-spec field must be a JSON object".into(),
            ));
        };
        let source_id_raw = fobj
            .get("source-id")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "Iceberg partition field missing integer 'source-id'".into(),
                )
            })?;
        let source_id = i32::try_from(source_id_raw).map_err(|_| {
            DbError::InvalidArgument(format!(
                "Iceberg partition field source-id {source_id_raw} out of i32 range"
            ))
        })?;
        if source_id <= 0
            || (!valid_source_ids.is_empty() && !valid_source_ids.contains(&source_id))
        {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg partition field references unknown source-id {source_id}"
            )));
        }
        let name = fobj
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DbError::InvalidArgument("Iceberg partition field missing 'name'".into())
            })?;
        reject_control_and_nul(name, "partition field name")?;
        if !seen_names.insert(name.to_string()) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate Iceberg partition field name '{name}'"
            )));
        }
        let transform = fobj
            .get("transform")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DbError::InvalidArgument("Iceberg partition field missing 'transform'".into())
            })?;
        reject_control_and_nul(transform, "partition transform")?;
        let field_id = if let Some(fid_raw) = fobj.get("field-id").and_then(|v| v.as_i64())
            && fid_raw > 0
        {
            i32::try_from(fid_raw).map_err(|_| {
                DbError::InvalidArgument(format!(
                    "Iceberg partition field-id {fid_raw} out of i32 range"
                ))
            })?
        } else {
            while seen_part_ids.contains(&next_part_id) || reserved.contains(&next_part_id) {
                next_part_id = next_part_id.checked_add(1).ok_or_else(|| {
                    DbError::InvalidArgument("Iceberg partition field-id overflow".into())
                })?;
            }
            let assigned = next_part_id;
            next_part_id = next_part_id.saturating_add(1);
            assigned
        };
        if !seen_part_ids.insert(field_id) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate Iceberg partition field-id {field_id}"
            )));
        }
        if field_id > max_part_id {
            max_part_id = field_id;
        }
        let mut out_field = BTreeMap::new();
        out_field.insert("source-id".into(), JsonValue::Int(source_id as i64));
        out_field.insert("field-id".into(), JsonValue::Int(field_id as i64));
        out_field.insert("name".into(), JsonValue::String(name.to_string()));
        out_field.insert("transform".into(), JsonValue::String(transform.to_string()));
        norm_fields.push(JsonValue::Object(out_field));
    }

    let mut out = BTreeMap::new();
    out.insert("spec-id".into(), JsonValue::Int(spec_id));
    out.insert("fields".into(), JsonValue::Array(norm_fields));
    Ok((JsonValue::Object(out), max_part_id))
}

fn normalize_iceberg_sort_order_json(
    order: &JsonValue,
    default_non_empty_id: i64,
) -> Result<(JsonValue, i64)> {
    let Some(oobj) = order.as_object() else {
        return Err(DbError::InvalidArgument(
            "Iceberg sort-order must be a JSON object".into(),
        ));
    };
    let raw_fields = oobj
        .get("fields")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let order_id = if raw_fields.is_empty() {
        0
    } else {
        oobj.get("order-id")
            .and_then(|v| v.as_i64())
            .filter(|&id| id > 0)
            .unwrap_or(default_non_empty_id)
    };
    let mut norm_fields = Vec::with_capacity(raw_fields.len());
    for f in &raw_fields {
        let Some(fobj) = f.as_object() else {
            return Err(DbError::InvalidArgument(
                "Iceberg sort-order field must be a JSON object".into(),
            ));
        };
        let source_id = fobj
            .get("source-id")
            .and_then(|v| v.as_i64())
            .filter(|&id| id > 0)
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "Iceberg sort-order field missing positive integer 'source-id'".into(),
                )
            })?;
        let transform = fobj
            .get("transform")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DbError::InvalidArgument("Iceberg sort-order field missing 'transform'".into())
            })?;
        reject_control_and_nul(transform, "sort-order transform")?;
        let direction = fobj
            .get("direction")
            .and_then(|v| v.as_str())
            .unwrap_or("asc");
        if direction != "asc" && direction != "desc" {
            return Err(DbError::InvalidArgument(format!(
                "invalid Iceberg sort direction '{direction}'"
            )));
        }
        let null_order = fobj
            .get("null-order")
            .and_then(|v| v.as_str())
            .unwrap_or("nulls-first");
        if null_order != "nulls-first" && null_order != "nulls-last" {
            return Err(DbError::InvalidArgument(format!(
                "invalid Iceberg null-order '{null_order}'"
            )));
        }
        let mut out_f = BTreeMap::new();
        out_f.insert("transform".into(), JsonValue::String(transform.to_string()));
        out_f.insert("source-id".into(), JsonValue::Int(source_id));
        out_f.insert("direction".into(), JsonValue::String(direction.to_string()));
        out_f.insert(
            "null-order".into(),
            JsonValue::String(null_order.to_string()),
        );
        norm_fields.push(JsonValue::Object(out_f));
    }
    let mut out = BTreeMap::new();
    out.insert("order-id".into(), JsonValue::Int(order_id));
    out.insert("fields".into(), JsonValue::Array(norm_fields));
    Ok((JsonValue::Object(out), order_id))
}

fn collect_all_schema_field_ids(meta: &BTreeMap<String, JsonValue>) -> HashSet<i32> {
    let mut ids = HashSet::new();
    if let Some(schemas) = meta.get("schemas").and_then(|v| v.as_array()) {
        for s in schemas {
            collect_explicit_schema_ids(s, &mut ids, 0);
        }
    }
    ids
}

// =============================================================================
// Part 1: Live Bidirectional Apache Iceberg v2 REST Catalog
// =============================================================================

/// Apache Iceberg v2 schema field definition for `IcebergRestCatalog::create_table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcebergFieldDef {
    pub id: i32,
    pub name: String,
    pub field_type: String,
    pub required: bool,
    pub doc: Option<String>,
}

impl IcebergFieldDef {
    pub fn new(
        id: i32,
        name: impl Into<String>,
        field_type: impl Into<String>,
        required: bool,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            field_type: field_type.into(),
            required,
            doc: None,
        }
    }

    pub fn with_doc(mut self, doc: impl Into<String>) -> Self {
        self.doc = Some(doc.into());
        self
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::Int(self.id as i64));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("required".into(), JsonValue::Bool(self.required));
        m.insert("type".into(), JsonValue::String(self.field_type.clone()));
        if let Some(ref d) = self.doc {
            m.insert("doc".into(), JsonValue::String(d.clone()));
        }
        JsonValue::Object(m)
    }
}

/// Snapshot commit payload for `IcebergRestCatalog::commit_table_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcebergSnapshotCommit {
    pub snapshot_id: i64,
    pub manifest_list: String,
    pub schema_id: i32,
    pub timestamp_ms: Option<i64>,
    pub operation: String,
    pub summary: BTreeMap<String, String>,
    pub ref_name: Option<String>,
}

impl IcebergSnapshotCommit {
    pub fn append(snapshot_id: i64, manifest_list: impl Into<String>) -> Self {
        Self {
            snapshot_id,
            manifest_list: manifest_list.into(),
            schema_id: 0,
            timestamp_ms: None,
            operation: "append".into(),
            summary: BTreeMap::new(),
            ref_name: None,
        }
    }
}

#[derive(Debug, Clone)]
struct CatalogTableEntry {
    table_location: String,
    metadata_location: String,
    metadata: JsonValue,
}

impl CatalogTableEntry {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "table_location".into(),
            JsonValue::String(self.table_location.clone()),
        );
        m.insert(
            "metadata_location".into(),
            JsonValue::String(self.metadata_location.clone()),
        );
        m.insert("metadata".into(), self.metadata.clone());
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let table_location = v
            .get("table_location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("catalog table entry missing table_location".into()))?
            .to_string();
        let metadata_location = v
            .get("metadata_location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption("catalog table entry missing metadata_location".into())
            })?
            .to_string();
        let metadata = v
            .get("metadata")
            .cloned()
            .ok_or_else(|| DbError::Corruption("catalog table entry missing metadata".into()))?;
        Ok(Self {
            table_location,
            metadata_location,
            metadata,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct CatalogNamespaceEntry {
    properties: BTreeMap<String, String>,
    tables: BTreeMap<String, CatalogTableEntry>,
}

impl CatalogNamespaceEntry {
    fn to_json(&self) -> JsonValue {
        let mut props = BTreeMap::new();
        for (k, v) in &self.properties {
            props.insert(k.clone(), JsonValue::String(v.clone()));
        }
        let mut tables = BTreeMap::new();
        for (name, entry) in &self.tables {
            tables.insert(name.clone(), entry.to_json());
        }
        let mut m = BTreeMap::new();
        m.insert("properties".into(), JsonValue::Object(props));
        m.insert("tables".into(), JsonValue::Object(tables));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let mut properties = BTreeMap::new();
        if let Some(pm) = v.get("properties").and_then(|x| x.as_object()) {
            for (k, val) in pm {
                if let Some(s) = val.as_str() {
                    properties.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut tables = BTreeMap::new();
        if let Some(tm) = v.get("tables").and_then(|x| x.as_object()) {
            for (name, entry_val) in tm {
                validate_iceberg_ident(name)?;
                tables.insert(name.clone(), CatalogTableEntry::from_json(entry_val)?);
            }
        }
        Ok(Self { properties, tables })
    }
}

#[derive(Debug, Clone, Default)]
struct CatalogState {
    namespaces: BTreeMap<String, CatalogNamespaceEntry>,
    /// Tables removed from `namespaces` whose requested purge has not yet completed.
    pending_purges: BTreeMap<String, CatalogTableEntry>,
    /// Highest metadata version recorded for metadata directories dropped without purge,
    /// keyed deterministically so re-creating a table at the same location advances past
    /// unpurged metadata files purely from replicated catalog state.
    dropped_metadata_versions: BTreeMap<String, i64>,
}

impl CatalogState {
    fn to_json(&self) -> JsonValue {
        let mut ns_map = BTreeMap::new();
        for (ns, entry) in &self.namespaces {
            ns_map.insert(ns.clone(), entry.to_json());
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("namespaces".into(), JsonValue::Object(ns_map));
        if !self.pending_purges.is_empty() {
            let mut pp_map = BTreeMap::new();
            for (k, entry) in &self.pending_purges {
                pp_map.insert(k.clone(), entry.to_json());
            }
            root.insert("pending_purges".into(), JsonValue::Object(pp_map));
        }
        if !self.dropped_metadata_versions.is_empty() {
            let mut dm_map = BTreeMap::new();
            for (k, ver) in &self.dropped_metadata_versions {
                dm_map.insert(k.clone(), JsonValue::Int(*ver));
            }
            root.insert("dropped_metadata_versions".into(), JsonValue::Object(dm_map));
        }
        JsonValue::Object(root)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let mut namespaces = BTreeMap::new();
        if let Some(ns_obj) = v.get("namespaces").and_then(|x| x.as_object()) {
            for (ns, entry_val) in ns_obj {
                validate_iceberg_ident(ns)?;
                namespaces.insert(ns.clone(), CatalogNamespaceEntry::from_json(entry_val)?);
            }
        }
        let mut pending_purges = BTreeMap::new();
        if let Some(pp_obj) = v.get("pending_purges").and_then(|x| x.as_object()) {
            for (k, entry_val) in pp_obj {
                pending_purges.insert(k.clone(), CatalogTableEntry::from_json(entry_val)?);
            }
        }
        let mut dropped_metadata_versions = BTreeMap::new();
        if let Some(dm_obj) = v
            .get("dropped_metadata_versions")
            .and_then(|x| x.as_object())
        {
            for (k, ver_val) in dm_obj {
                if let Some(ver) = ver_val.as_i64() {
                    dropped_metadata_versions.insert(k.clone(), ver);
                }
            }
        }
        Ok(Self {
            namespaces,
            pending_purges,
            dropped_metadata_versions,
        })
    }
}

fn uri_is_remote(uri: &str) -> bool {
    let trimmed = uri.trim();
    if let Some((scheme, _)) = trimmed.split_once("://") {
        return !scheme.eq_ignore_ascii_case("file");
    }
    false
}

fn table_has_remote_uri(entry: &CatalogTableEntry) -> bool {
    if uri_is_remote(&entry.table_location) || uri_is_remote(&entry.metadata_location) {
        return true;
    }
    if let Some(log) = entry.metadata.get("metadata-log").and_then(|v| v.as_array()) {
        for item in log {
            if let Some(mf) = item.get("metadata-file").and_then(|v| v.as_str())
                && uri_is_remote(mf)
            {
                return true;
            }
        }
    }
    if let Some(snaps) = entry.metadata.get("snapshots").and_then(|v| v.as_array()) {
        for snap in snaps {
            if let Some(ml) = snap.get("manifest-list").and_then(|v| v.as_str())
                && uri_is_remote(ml)
            {
                return true;
            }
        }
    }
    false
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(c) = fs::canonicalize(cur) {
            let mut out = c;
            for comp in suffix.into_iter().rev() {
                out.push(comp);
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        suffix.push(name.to_os_string());
        cur = parent;
    }
    path.to_path_buf()
}

fn locations_overlap(a: &str, b: &str) -> bool {
    let a_trim = a.trim().trim_end_matches('/');
    let b_trim = b.trim().trim_end_matches('/');
    if a_trim.is_empty() || b_trim.is_empty() {
        return false;
    }
    match (local_path_from_uri(a_trim), local_path_from_uri(b_trim)) {
        (Some(pa), Some(pb)) => {
            let ca = canonicalize_best_effort(&pa);
            let cb = canonicalize_best_effort(&pb);
            ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca)
        }
        (None, None) => {
            if a_trim == b_trim {
                return true;
            }
            let a_slash = format!("{a_trim}/");
            let b_slash = format!("{b_trim}/");
            a_trim.starts_with(&b_slash) || b_trim.starts_with(&a_slash)
        }
        _ => false,
    }
}

fn table_overlaps_any(
    state: &CatalogState,
    exclude: Option<(&str, &str)>,
    candidate_location: &str,
) -> Option<String> {
    for (ns, ns_entry) in &state.namespaces {
        for (tbl, entry) in &ns_entry.tables {
            if exclude == Some((ns.as_str(), tbl.as_str())) {
                continue;
            }
            if locations_overlap(candidate_location, &entry.table_location) {
                return Some(format!("{ns}.{tbl}"));
            }
            if let Some(meta_dir) = local_path_from_uri(&entry.metadata_location)
                .and_then(|p| p.parent().map(Path::to_path_buf))
                && locations_overlap(candidate_location, &meta_dir.to_string_lossy())
            {
                return Some(format!("{ns}.{tbl}"));
            }
        }
    }
    for (key, entry) in &state.pending_purges {
        if locations_overlap(candidate_location, &entry.table_location) {
            return Some(format!("{key} (pending purge)"));
        }
        if let Some(meta_dir) = local_path_from_uri(&entry.metadata_location)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            && locations_overlap(candidate_location, &meta_dir.to_string_lossy())
        {
            return Some(format!("{key} (pending purge)"));
        }
    }
    None
}

fn pending_purge_key(namespace: &str, name: &str) -> String {
    format!("{namespace}.{name}")
}

fn allocate_pending_purge_key(
    pending_purges: &BTreeMap<String, CatalogTableEntry>,
    in_flight: &HashMap<String, Arc<InFlightPurge>>,
    namespace: &str,
    name: &str,
) -> String {
    let base = pending_purge_key(namespace, name);
    if !pending_purges.contains_key(&base) && !in_flight.contains_key(&base) {
        return base;
    }
    let mut seq = 1u64;
    loop {
        let candidate = format!("{base}#{seq}");
        if !pending_purges.contains_key(&candidate) && !in_flight.contains_key(&candidate) {
            return candidate;
        }
        seq = seq.saturating_add(1);
    }
}

fn pending_purge_key_matches(key: &str, namespace: &str, name: &str) -> bool {
    let base = pending_purge_key(namespace, name);
    key == base || key.strip_prefix(&base).is_some_and(|rest| rest.starts_with('#'))
}

fn split_pending_purge_key(key: &str) -> Option<(&str, &str)> {
    let base = key.split('#').next().unwrap_or(key);
    base.split_once('.')
}

fn catalog_entry_matches_purge(a: &CatalogTableEntry, b: &CatalogTableEntry) -> bool {
    a.table_location == b.table_location && a.metadata_location == b.metadata_location
}

struct InFlightPurge {
    done: Mutex<Option<std::result::Result<(), String>>>,
    cv: Condvar,
}

impl InFlightPurge {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: std::result::Result<(), String>) {
        if let Ok(mut g) = self.done.lock() {
            if g.is_none() {
                *g = Some(outcome);
            }
            self.cv.notify_all();
        }
    }

    fn wait(&self) -> std::result::Result<(), String> {
        let mut g = match self.done.lock() {
            Ok(g) => g,
            Err(_) => return Err("in-flight purge lock poisoned".into()),
        };
        while g.is_none() {
            g = match self.cv.wait(g) {
                Ok(g) => g,
                Err(_) => return Err("in-flight purge lock poisoned".into()),
            };
        }
        g.clone().unwrap_or(Ok(()))
    }
}

struct InFlightPurgeGuard<'a> {
    catalog: &'a IcebergRestCatalog,
    key: String,
    inflight: Arc<InFlightPurge>,
    finished: bool,
}

impl<'a> InFlightPurgeGuard<'a> {
    fn new(catalog: &'a IcebergRestCatalog, key: String, inflight: Arc<InFlightPurge>) -> Self {
        Self {
            catalog,
            key,
            inflight,
            finished: false,
        }
    }

    /// Release the in-flight slot and wake all concurrent waiters.
    /// Lock order is strictly `state` (optional) -> `in_flight_purges` -> `inflight.done`.
    fn finish(mut self, outcome: std::result::Result<(), String>) {
        self.finished = true;
        if let Ok(mut map) = self.catalog.in_flight_purges.lock()
            && map
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.inflight))
        {
            map.remove(&self.key);
        }
        self.inflight.complete(outcome);
    }
}

impl Drop for InFlightPurgeGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut map) = self.catalog.in_flight_purges.lock()
                && map
                    .get(&self.key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.inflight))
            {
                map.remove(&self.key);
            }
            self.inflight
                .complete(Err("in-flight table purge aborted unexpectedly".into()));
        }
    }
}

struct ProtectedPathTracker<'a> {
    catalog: &'a IcebergRestCatalog,
    cached_gen: u64,
    protected_files: HashSet<PathBuf>,
    protected_dirs: Vec<PathBuf>,
}

impl<'a> ProtectedPathTracker<'a> {
    fn new(catalog: &'a IcebergRestCatalog, state: &CatalogState, snapshot_gen: u64) -> Self {
        let (protected_files, protected_dirs) = catalog.collect_protected_paths(state);
        Self {
            catalog,
            cached_gen: snapshot_gen,
            protected_files,
            protected_dirs,
        }
    }

    fn refresh_if_stale(&mut self, errors: &mut Vec<String>) -> bool {
        let cur_gen = self.catalog.state_generation.load(Ordering::Acquire);
        if cur_gen == self.cached_gen {
            return true;
        }
        let guard = match self.catalog.state.read() {
            Ok(g) => g,
            Err(_) => {
                errors.push("catalog lock poisoned during purge protection refresh".into());
                return false;
            }
        };
        let live_gen = self.catalog.state_generation.load(Ordering::Acquire);
        let (files, dirs) = self.catalog.collect_protected_paths(&guard);
        self.protected_files = files;
        self.protected_dirs = dirs;
        self.cached_gen = live_gen;
        true
    }

    fn dir_overlaps_protected(&mut self, dir_canon: &Path, errors: &mut Vec<String>) -> bool {
        if !self.refresh_if_stale(errors) {
            return true;
        }
        self.protected_dirs
            .iter()
            .any(|pd| pd.starts_with(dir_canon) || dir_canon.starts_with(pd))
    }

    fn file_is_protected(&mut self, file_canon: &Path, errors: &mut Vec<String>) -> bool {
        if !self.refresh_if_stale(errors) {
            return true;
        }
        self.protected_files.contains(file_canon)
            || self
                .protected_dirs
                .iter()
                .any(|pd| file_canon.starts_with(pd))
    }
}

fn iceberg_error(code: u16, err_type: &str, message: impl Into<String>) -> (u16, JsonValue) {
    let mut inner = BTreeMap::new();
    inner.insert("message".into(), JsonValue::String(message.into()));
    inner.insert("type".into(), JsonValue::String(err_type.into()));
    inner.insert("code".into(), JsonValue::Int(code as i64));
    let mut outer = BTreeMap::new();
    outer.insert("error".into(), JsonValue::Object(inner));
    (code, JsonValue::Object(outer))
}

fn string_map_to_json(props: &BTreeMap<String, String>) -> JsonValue {
    let mut m = BTreeMap::new();
    for (k, v) in props {
        m.insert(k.clone(), JsonValue::String(v.clone()));
    }
    JsonValue::Object(m)
}

fn load_table_result_json(metadata_location: &str, metadata: &JsonValue) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "metadata-location".into(),
        JsonValue::String(metadata_location.to_string()),
    );
    m.insert("metadata".into(), metadata.clone());
    m.insert("config".into(), JsonValue::Object(BTreeMap::new()));
    JsonValue::Object(m)
}

fn commit_table_result_json(metadata_location: &str, metadata: &JsonValue) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "metadata-location".into(),
        JsonValue::String(metadata_location.to_string()),
    );
    m.insert("metadata".into(), metadata.clone());
    JsonValue::Object(m)
}

fn extract_current_snapshot_id(metadata: &JsonValue, ref_name: &str) -> Option<i64> {
    if ref_name == "main"
        && let Some(id) = metadata
            .get("current-snapshot-id")
            .and_then(|v| v.as_i64())
            .filter(|&id| id >= 0)
    {
        return Some(id);
    }
    metadata
        .get("refs")
        .and_then(|r| r.get(ref_name))
        .and_then(|entry| entry.get("snapshot-id"))
        .and_then(|v| v.as_i64())
        .filter(|&id| id >= 0)
}

fn validate_catalog_location_uri(loc: &str) -> Result<()> {
    reject_control_and_nul(loc, "table location")?;
    if loc.contains("..") {
        return Err(DbError::InvalidArgument(
            "table location cannot contain '..' traversal".into(),
        ));
    }
    if let Some((scheme, rest)) = loc.split_once("://") {
        let lower = scheme.to_ascii_lowercase();
        if !matches!(lower.as_str(), "file" | "s3" | "gs") {
            return Err(DbError::InvalidArgument(format!(
                "unsupported table location scheme '{scheme}://'"
            )));
        }
        if rest.is_empty() {
            return Err(DbError::InvalidArgument(
                "table location URI path cannot be empty".into(),
            ));
        }
        if lower == "file" && !rest.starts_with('/') {
            return Err(DbError::InvalidArgument(
                "file:// table location must be an absolute path (file:///...)".into(),
            ));
        }
    }
    Ok(())
}

/// Persistent, thread-safe, spec-compliant **Apache Iceberg v2 REST Catalog**.
///
/// Stores catalog state atomically in `<catalog_dir>/catalog_state.json` and writes
/// spec-compliant `v{seq}.metadata.json` + `version-hint.text` files for every table
/// creation and snapshot commit.
pub struct IcebergRestCatalog {
    catalog_dir: PathBuf,
    state_path: PathBuf,
    warehouse_uri: String,
    state: RwLock<CatalogState>,
    state_generation: AtomicU64,
    in_flight_purges: Mutex<HashMap<String, Arc<InFlightPurge>>>,
    #[cfg(test)]
    after_persist_before_purge_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    on_wait_inflight_purge_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl IcebergRestCatalog {
    /// Open or initialize an `IcebergRestCatalog` rooted at `catalog_dir`.
    pub fn open(catalog_dir: impl AsRef<Path>, warehouse_uri: impl Into<String>) -> Result<Self> {
        let dir = catalog_dir.as_ref().to_path_buf();
        ensure_non_symlink_dir(&dir)?;
        let warehouse_uri = warehouse_uri.into();
        if !warehouse_uri.is_empty() {
            reject_control_and_nul(&warehouse_uri, "warehouse_uri")?;
        }
        let state_path = dir.join("catalog_state.json");
        let loaded = if state_path.exists() {
            let raw = read_file_bounded_nofollow(&state_path, u64::MAX)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| DbError::Corruption(format!("catalog_state.json UTF-8 error: {e}")))?;
            let parsed = json::parse_with_depth_limit(text, MAX_CATALOG_STATE_JSON_DEPTH)?;
            CatalogState::from_json(&parsed)?
        } else {
            CatalogState::default()
        };
        Ok(Self {
            catalog_dir: dir,
            state_path,
            warehouse_uri,
            state: RwLock::new(loaded),
            state_generation: AtomicU64::new(0),
            in_flight_purges: Mutex::new(HashMap::new()),
            #[cfg(test)]
            after_persist_before_purge_hook: Mutex::new(None),
            #[cfg(test)]
            on_wait_inflight_purge_hook: Mutex::new(None),
        })
    }

    #[cfg(test)]
    fn set_after_persist_before_purge_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        if let Ok(mut g) = self.after_persist_before_purge_hook.lock() {
            *g = hook;
        }
    }

    #[cfg(test)]
    fn set_on_wait_inflight_purge_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        if let Ok(mut g) = self.on_wait_inflight_purge_hook.lock() {
            *g = hook;
        }
    }

    /// Return the catalog root directory on disk.
    pub fn catalog_dir(&self) -> &Path {
        &self.catalog_dir
    }

    /// Fail-closed tenant namespace ACL:
    /// - Admins (`is_admin == true`) may access any namespace.
    /// - Non-admin principals may ONLY access namespaces matching their `tenant_scopes`
    ///   (wildcard `"*"` or exact match on `namespace` with no whitespace trimming at apply
    ///   level 2 / direct calls; case-insensitive at apply level 1 for v1.12.0 parity).
    pub fn namespace_allowed(namespace: &str, is_admin: bool, tenant_scopes: &[String]) -> bool {
        let case_sensitive = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
        );
        Self::namespace_allowed_with_case(namespace, is_admin, tenant_scopes, case_sensitive)
    }

    pub fn namespace_allowed_with_case(
        namespace: &str,
        is_admin: bool,
        tenant_scopes: &[String],
        case_sensitive: bool,
    ) -> bool {
        if is_admin {
            return true;
        }
        if namespace.is_empty() {
            return false;
        }
        tenant_scopes.iter().any(|t| {
            let scope_match = if case_sensitive {
                t == namespace
            } else {
                t.eq_ignore_ascii_case(namespace)
            };
            if t == "*" || scope_match {
                return true;
            }
            if let Some(rls_body) = t.strip_prefix("rls:") {
                for pred in rls_body.split('&') {
                    if let Some((col, val)) = pred.split_once('=') {
                        let col_ok = if case_sensitive {
                            matches!(
                                col.trim().to_ascii_lowercase().as_str(),
                                "project_id" | "tenant_id" | "org_id" | "workspace_id"
                            )
                        } else {
                            matches!(
                                col.trim(),
                                "project_id" | "tenant_id" | "org_id" | "workspace_id"
                            )
                        };
                        let val_ok = if case_sensitive {
                            !val.is_empty() && val == namespace
                        } else {
                            !val.is_empty() && val.eq_ignore_ascii_case(namespace)
                        };
                        if col_ok && val_ok {
                            return true;
                        }
                    }
                }
            }
            false
        })
    }

    fn persist_state(&self, state: &CatalogState) -> Result<()> {
        let serialized = state.to_json().to_canonical_string();
        json::parse_with_depth_limit(&serialized, MAX_CATALOG_STATE_JSON_DEPTH).map_err(|e| {
            DbError::InvalidArgument(format!(
                "catalog_state.json failed serialization round-trip validation: {e}"
            ))
        })?;
        atomic_write_file(&self.state_path, serialized.as_bytes())?;
        self.state_generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn table_metadata_dir(&self, namespace: &str, name: &str) -> PathBuf {
        self.catalog_dir
            .join("warehouse")
            .join(namespace)
            .join(name)
            .join("metadata")
    }

    /// `GET /v1/config` — Iceberg REST Catalog configuration endpoint.
    pub fn get_config(&self) -> (u16, JsonValue) {
        let mut defaults = BTreeMap::new();
        defaults.insert(
            "warehouse".into(),
            JsonValue::String(self.warehouse_uri.clone()),
        );
        let mut overrides = BTreeMap::new();
        overrides.insert("prefix".into(), JsonValue::String("trajectdb".into()));
        let mut body = BTreeMap::new();
        body.insert("defaults".into(), JsonValue::Object(defaults));
        body.insert("overrides".into(), JsonValue::Object(overrides));
        (200, JsonValue::Object(body))
    }

    /// `GET /v1/namespaces` — list catalog namespaces, optionally filtered by tenant scopes.
    pub fn list_namespaces(&self, allowed_tenants: Option<&[String]>) -> (u16, JsonValue) {
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let namespaces: Vec<JsonValue> = guard
            .namespaces
            .keys()
            .filter(|ns| match allowed_tenants {
                None => true,
                Some(scopes) => Self::namespace_allowed(ns, false, scopes),
            })
            .map(|ns| JsonValue::Array(vec![JsonValue::String(ns.clone())]))
            .collect();
        let mut body = BTreeMap::new();
        body.insert("namespaces".into(), JsonValue::Array(namespaces));
        (200, JsonValue::Object(body))
    }

    /// `POST /v1/namespaces` — create a new namespace (200 OK or 409 Conflict if exists).
    pub fn create_namespace(
        &self,
        namespace: &str,
        properties: BTreeMap<String, String>,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        if guard.namespaces.contains_key(namespace) {
            return iceberg_error(
                409,
                "NamespaceAlreadyExistsException",
                format!("Namespace already exists: {namespace}"),
            );
        }
        let mut next = guard.clone();
        next.namespaces.insert(
            namespace.to_string(),
            CatalogNamespaceEntry {
                properties: properties.clone(),
                tables: BTreeMap::new(),
            },
        );
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        let mut body = BTreeMap::new();
        body.insert(
            "namespace".into(),
            JsonValue::Array(vec![JsonValue::String(namespace.to_string())]),
        );
        body.insert("properties".into(), string_map_to_json(&properties));
        (200, JsonValue::Object(body))
    }

    /// `GET /v1/namespaces/{ns}` — retrieve namespace metadata (200 OK or 404 Not Found).
    pub fn get_namespace(&self, namespace: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let mut body = BTreeMap::new();
        body.insert(
            "namespace".into(),
            JsonValue::Array(vec![JsonValue::String(namespace.to_string())]),
        );
        body.insert("properties".into(), string_map_to_json(&entry.properties));
        (200, JsonValue::Object(body))
    }

    /// `DELETE /v1/namespaces/{ns}` — drop an empty namespace (204 No Content, 409 if non-empty, 404 if missing).
    pub fn drop_namespace(&self, namespace: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        if !entry.tables.is_empty() {
            return iceberg_error(
                409,
                "NamespaceNotEmptyException",
                format!("Namespace is not empty: {namespace}"),
            );
        }
        let mut next = guard.clone();
        next.namespaces.remove(namespace);
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;
        (204, JsonValue::Null)
    }

    /// `GET /v1/namespaces/{ns}/tables` — list table identifiers in a namespace.
    pub fn list_tables(&self, namespace: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let identifiers: Vec<JsonValue> = ns_entry
            .tables
            .keys()
            .map(|tbl| {
                let mut id = BTreeMap::new();
                id.insert(
                    "namespace".into(),
                    JsonValue::Array(vec![JsonValue::String(namespace.to_string())]),
                );
                id.insert("name".into(), JsonValue::String(tbl.clone()));
                JsonValue::Object(id)
            })
            .collect();
        let mut body = BTreeMap::new();
        body.insert("identifiers".into(), JsonValue::Array(identifiers));
        (200, JsonValue::Object(body))
    }

    /// `POST /v1/namespaces/{ns}/tables` — create an Iceberg v2 table, persist its initial
    /// `v0.metadata.json` + `version-hint.text` atomically on disk, and register it in the catalog.
    pub fn create_table(
        &self,
        namespace: &str,
        name: &str,
        fields: Vec<IcebergFieldDef>,
        properties: BTreeMap<String, String>,
        location: Option<String>,
    ) -> (u16, JsonValue) {
        let mut schema_obj = BTreeMap::new();
        schema_obj.insert("type".into(), JsonValue::String("struct".into()));
        schema_obj.insert("schema-id".into(), JsonValue::Int(0));
        schema_obj.insert(
            "fields".into(),
            JsonValue::Array(fields.iter().map(IcebergFieldDef::to_json).collect()),
        );
        self.create_table_from_spec(
            namespace,
            name,
            Some(&JsonValue::Object(schema_obj)),
            None,
            None,
            properties,
            location,
        )
    }

    /// `POST /v1/{prefix}/namespaces/{ns}/tables` — create an Iceberg v2 table directly from a
    /// full Iceberg REST `CreateTableRequest` schema (preserving `list`, `map`, and `struct`
    /// complex types), optional `partition-spec`, and optional `write-order`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_table_from_spec(
        &self,
        namespace: &str,
        name: &str,
        schema_json: Option<&JsonValue>,
        partition_spec_json: Option<&JsonValue>,
        write_order_json: Option<&JsonValue>,
        properties: BTreeMap<String, String>,
        location: Option<String>,
    ) -> (u16, JsonValue) {
        self.create_table_from_spec_with_uuid(
            namespace,
            name,
            schema_json,
            partition_spec_json,
            write_order_json,
            properties,
            location,
            None,
        )
    }

    /// Variant of [`Self::create_table_from_spec`] accepting an optional coordinator-chosen table
    /// UUID for non-Raft multi-shard HTTP broadcasts. Ignored at apply level 1 and inside
    /// Multi-Raft apply (where the Raft log envelope is authoritative).
    #[allow(clippy::too_many_arguments)]
    pub fn create_table_from_spec_with_uuid(
        &self,
        namespace: &str,
        name: &str,
        schema_json: Option<&JsonValue>,
        partition_spec_json: Option<&JsonValue>,
        write_order_json: Option<&JsonValue>,
        properties: BTreeMap<String, String>,
        location: Option<String>,
        table_uuid_override: Option<&str>,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Some(ref loc) = location
            && let Err(e) = validate_catalog_location_uri(loc)
        {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }

        let v2_semantics = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
        );

        let default_schema = {
            let mut m = BTreeMap::new();
            m.insert("type".into(), JsonValue::String("struct".into()));
            m.insert("schema-id".into(), JsonValue::Int(0));
            m.insert(
                "fields".into(),
                JsonValue::Array(vec![IcebergFieldDef::new(1, "id", "string", false).to_json()]),
            );
            JsonValue::Object(m)
        };
        let effective_schema_in = schema_json.unwrap_or(&default_schema);
        let (normalized_schema, last_column_id, schema_field_ids) =
            match normalize_iceberg_schema_json_with_reservation(
                effective_schema_in,
                Some(0),
                v2_semantics,
            ) {
                Ok(v) => v,
                Err(e) => return iceberg_error(400, "BadRequestException", e.to_string()),
            };

        let (normalized_spec, last_partition_id, default_spec_id) = match partition_spec_json {
            Some(ps) => match normalize_iceberg_partition_spec_json(ps, &schema_field_ids, None, 999)
            {
                Ok((spec_val, max_pid)) => {
                    let sid = spec_val
                        .get("spec-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    (spec_val, max_pid, sid)
                }
                Err(e) => return iceberg_error(400, "BadRequestException", e.to_string()),
            },
            None => {
                let mut pspec = BTreeMap::new();
                pspec.insert("spec-id".into(), JsonValue::Int(0));
                pspec.insert("fields".into(), JsonValue::Array(Vec::new()));
                (JsonValue::Object(pspec), 999, 0)
            }
        };

        let mut sort_orders = Vec::new();
        let default_sort_order_id = match write_order_json {
            Some(wo) => match normalize_iceberg_sort_order_json(wo, 1) {
                Ok((order_val, oid)) => {
                    if oid != 0 {
                        let mut unsorted = BTreeMap::new();
                        unsorted.insert("order-id".into(), JsonValue::Int(0));
                        unsorted.insert("fields".into(), JsonValue::Array(Vec::new()));
                        sort_orders.push(JsonValue::Object(unsorted));
                    }
                    sort_orders.push(order_val);
                    oid
                }
                Err(e) => return iceberg_error(400, "BadRequestException", e.to_string()),
            },
            None => {
                let mut sort_order = BTreeMap::new();
                sort_order.insert("order-id".into(), JsonValue::Int(0));
                sort_order.insert("fields".into(), JsonValue::Array(Vec::new()));
                sort_orders.push(JsonValue::Object(sort_order));
                0
            }
        };

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        if ns_entry.tables.contains_key(name) {
            return iceberg_error(
                409,
                "AlreadyExistsException",
                format!("Table already exists: {namespace}.{name}"),
            );
        }

        let explicit_location = location.is_some();
        let default_loc = if self.warehouse_uri.is_empty() {
            crate::storage::iceberg::local_file_uri(
                &self.catalog_dir.join("warehouse").join(namespace).join(name),
            )
        } else {
            format!(
                "{}/{}/{}",
                self.warehouse_uri.trim_end_matches('/'),
                namespace,
                name
            )
        };
        let table_location = location.unwrap_or(default_loc);
        if v2_semantics
            && let Some(conflict) = table_overlaps_any(&guard, None, &table_location)
        {
            return iceberg_error(
                409,
                "AlreadyExistsException",
                format!("Table location '{table_location}' overlaps existing table {conflict}"),
            );
        }
        let meta_dir = if v2_semantics {
            self.create_table_local_metadata_dir(
                namespace,
                name,
                &table_location,
                explicit_location,
            )
        } else {
            self.table_metadata_dir(namespace, name)
        };
        if v2_semantics
            && let Some(conflict) = table_overlaps_any(&guard, None, &meta_dir.to_string_lossy())
        {
            return iceberg_error(
                409,
                "AlreadyExistsException",
                format!(
                    "Table metadata directory '{}' overlaps existing table {conflict}",
                    meta_dir.display()
                ),
            );
        }
        let table_uuid = if !v2_semantics {
            crate::storage::iceberg::build_uuid_v4_deterministic(
                format!("{namespace}.{name}:{table_location}").as_bytes(),
            )
        } else if let Some(u) = crate::cluster::multi_raft::current_raft_apply_iceberg_table_uuid() {
            u
        } else if let Some((_shard_id, entry_index)) =
            crate::cluster::multi_raft::current_raft_apply_entry()
        {
            crate::storage::iceberg::build_uuid_v4_deterministic(
                format!("{namespace}.{name}:{table_location}:{entry_index}").as_bytes(),
            )
        } else if let Some(u) = table_uuid_override {
            u.to_string()
        } else {
            generate_uuid_v4()
        };
        let now_ms = (now_unix_nanos() / 1_000_000) as i64;

        let mut merged_props = BTreeMap::new();
        merged_props.insert("write.format.default".into(), "parquet".into());
        merged_props.insert("write.parquet.compression-codec".into(), "zstd".into());
        for (k, v) in properties {
            merged_props.insert(k, v);
        }

        let meta_dir_key = self.deterministic_meta_dir_key(&meta_dir);
        let meta_ver = if v2_semantics {
            let prior_dropped = guard.dropped_metadata_versions.get(&meta_dir_key).copied();
            match next_replicated_metadata_version(None, None, prior_dropped, 0) {
                Ok(v) => v,
                Err(e) => return iceberg_error(500, "InternalServerError", e.to_string()),
            }
        } else {
            0
        };

        let mut meta = BTreeMap::new();
        meta.insert("format-version".into(), JsonValue::Int(2));
        meta.insert("table-uuid".into(), JsonValue::String(table_uuid));
        meta.insert("location".into(), JsonValue::String(table_location.clone()));
        meta.insert("last-sequence-number".into(), JsonValue::Int(meta_ver));
        meta.insert("last-updated-ms".into(), JsonValue::Int(now_ms));
        meta.insert("last-column-id".into(), JsonValue::Int(last_column_id as i64));
        meta.insert("current-schema-id".into(), JsonValue::Int(0));
        meta.insert("schemas".into(), JsonValue::Array(vec![normalized_schema]));
        meta.insert("default-spec-id".into(), JsonValue::Int(default_spec_id));
        meta.insert(
            "partition-specs".into(),
            JsonValue::Array(vec![normalized_spec]),
        );
        meta.insert(
            "last-partition-id".into(),
            JsonValue::Int(last_partition_id as i64),
        );
        meta.insert(
            "default-sort-order-id".into(),
            JsonValue::Int(default_sort_order_id),
        );
        meta.insert("sort-orders".into(), JsonValue::Array(sort_orders));
        meta.insert("properties".into(), string_map_to_json(&merged_props));
        meta.insert("snapshots".into(), JsonValue::Array(Vec::new()));
        meta.insert("snapshot-log".into(), JsonValue::Array(Vec::new()));
        meta.insert("metadata-log".into(), JsonValue::Array(Vec::new()));
        meta.insert("refs".into(), JsonValue::Object(BTreeMap::new()));

        let metadata_val = JsonValue::Object(meta);
        let meta_file_path = meta_dir.join(format!("v{meta_ver}.metadata.json"));
        let hint_file_path = meta_dir.join("version-hint.text");
        if let Err(e) =
            atomic_write_file(&meta_file_path, metadata_val.to_canonical_string().as_bytes())
        {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        let hint_bytes = if v2_semantics {
            meta_ver.to_string()
        } else {
            format!("{meta_ver}\n")
        };
        if let Err(e) = atomic_write_file(&hint_file_path, hint_bytes.as_bytes()) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let metadata_location = meta_file_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if v2_semantics {
            next.dropped_metadata_versions.remove(&meta_dir_key);
        }
        if let Some(ns_mut) = next.namespaces.get_mut(namespace) {
            ns_mut.tables.insert(
                name.to_string(),
                CatalogTableEntry {
                    table_location,
                    metadata_location: metadata_location.clone(),
                    metadata: metadata_val.clone(),
                },
            );
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (200, load_table_result_json(&metadata_location, &metadata_val))
    }

    fn create_table_local_metadata_dir(
        &self,
        namespace: &str,
        name: &str,
        table_location: &str,
        explicit_location: bool,
    ) -> PathBuf {
        if let Some(local_tbl) = local_path_from_uri(table_location) {
            if explicit_location {
                return local_tbl.join("metadata");
            }
            if local_tbl.starts_with(&self.catalog_dir) {
                return local_tbl.join("metadata");
            }
        }
        self.table_metadata_dir(namespace, name)
    }

    /// Replica-independent key for a metadata directory, using a relative key under
    /// `self.catalog_dir` so replicas with different local data directories derive identical keys.
    fn deterministic_meta_dir_key(&self, meta_dir: &Path) -> String {
        if let Ok(rel) = meta_dir.strip_prefix(&self.catalog_dir) {
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            format!("catalog:{rel_str}")
        } else {
            let norm = meta_dir.to_string_lossy().trim_end_matches('/').to_string();
            format!("path:{norm}")
        }
    }

    /// Register a live TrajectDB-exported Iceberg v2 table directly into the REST catalog.
    /// Automatically creates `namespace` if it does not yet exist and ensures Iceberg v2 `refs.main`
    /// is populated for full REST specification compliance.
    pub fn register_exported_table(
        &self,
        namespace: &str,
        name: &str,
        report: &IcebergSnapshotReport,
        mut metadata_json: JsonValue,
    ) -> Result<()> {
        validate_iceberg_ident(namespace)?;
        validate_iceberg_ident(name)?;
        validate_catalog_location_uri(&report.table_location)?;
        reject_control_and_nul(&report.metadata_path, "metadata_path")?;

        validate_bounded_json_value(
            &metadata_json,
            "exported table metadata",
            MAX_ICEBERG_METADATA_DEPTH,
            1_000_000,
            MAX_EXTERNAL_FILE_BYTES as usize,
        )?;
        let JsonValue::Object(ref mut meta_obj) = metadata_json else {
            return Err(DbError::InvalidArgument(
                "exported Iceberg metadata_json must be a JSON object".into(),
            ));
        };
        let fmt_ver = meta_obj
            .get("format-version")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if fmt_ver != 2 {
            return Err(DbError::InvalidArgument(format!(
                "expected Iceberg format-version 2, got {fmt_ver}"
            )));
        }
        if !meta_obj.contains_key("refs") {
            let mut main_ref = BTreeMap::new();
            main_ref.insert("snapshot-id".into(), JsonValue::Int(report.snapshot_id));
            main_ref.insert("type".into(), JsonValue::String("branch".into()));
            let mut refs = BTreeMap::new();
            refs.insert("main".into(), JsonValue::Object(main_ref));
            meta_obj.insert("refs".into(), JsonValue::Object(refs));
        }
        if !meta_obj.contains_key("metadata-log") {
            meta_obj.insert("metadata-log".into(), JsonValue::Array(Vec::new()));
        }

        let mut guard = self
            .state
            .write()
            .map_err(|_| DbError::LockPoisoned("IcebergRestCatalog state lock poisoned".into()))?;
        let mut next = guard.clone();
        let ns_entry = next.namespaces.entry(namespace.to_string()).or_default();
        ns_entry.tables.insert(
            name.to_string(),
            CatalogTableEntry {
                table_location: report.table_location.clone(),
                metadata_location: report.metadata_path.clone(),
                metadata: metadata_json,
            },
        );
        self.persist_state(&next)?;
        *guard = next;
        Ok(())
    }

    /// `GET /v1/namespaces/{ns}/tables/{table}` — load Iceberg v2 table metadata (`LoadTableResult`).
    pub fn load_table(&self, namespace: &str, name: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(table) = ns_entry.tables.get(name) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{name}"),
            );
        };
        (
            200,
            load_table_result_json(&table.metadata_location, &table.metadata),
        )
    }

    /// `POST /v1/namespaces/{ns}/tables/{table}` — atomic optimistic-concurrency snapshot commit.
    ///
    /// Enforces `assert-ref-snapshot-id`: returns **409 Conflict (`CommitFailedException`)** if
    /// `expected_snapshot_id` does not match the current snapshot ID of the target ref (`main` by
    /// default), preventing lost updates under concurrent writers.
    pub fn commit_table_snapshot(
        &self,
        namespace: &str,
        name: &str,
        expected_snapshot_id: Option<i64>,
        new_snapshot: IcebergSnapshotCommit,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if new_snapshot.snapshot_id <= 0 {
            return iceberg_error(
                400,
                "BadRequestException",
                "snapshot_id must be a positive 64-bit integer",
            );
        }
        if let Err(e) = reject_control_and_nul(&new_snapshot.manifest_list, "manifest_list") {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if !new_snapshot.manifest_list.is_empty()
            && let Err(e) = validate_catalog_location_uri(&new_snapshot.manifest_list)
        {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let ref_name = new_snapshot
            .ref_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("main");
        if let Err(e) = validate_iceberg_ref_name(ref_name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(existing_table) = ns_entry.tables.get(name) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{name}"),
            );
        };

        // Refuse committing directly onto an immutable Iceberg v2 tag ref!
        if let Some(ref_type) = existing_table
            .metadata
            .get("refs")
            .and_then(|r| r.get(ref_name))
            .and_then(|e| e.get("type"))
            .and_then(|v| v.as_str())
            && ref_type == "tag"
        {
            return iceberg_error(
                409,
                "CommitFailedException",
                format!("Cannot commit snapshot to immutable tag ref '{ref_name}'"),
            );
        }

        let current_snap = extract_current_snapshot_id(&existing_table.metadata, ref_name);
        if expected_snapshot_id != current_snap {
            return iceberg_error(
                409,
                "CommitFailedException",
                format!(
                    "Requirement failed: assert-ref-snapshot-id on '{ref_name}' expected {expected_snapshot_id:?}, actual {current_snap:?}"
                ),
            );
        }

        // Prevent duplicate snapshot IDs in table history.
        if let Some(snaps) = existing_table
            .metadata
            .get("snapshots")
            .and_then(|v| v.as_array())
            && snaps
                .iter()
                .any(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(new_snapshot.snapshot_id))
        {
            return iceberg_error(
                409,
                "CommitFailedException",
                format!(
                    "Snapshot ID {} already exists in table {namespace}.{name}",
                    new_snapshot.snapshot_id
                ),
            );
        }

        let JsonValue::Object(mut updated_meta) = existing_table.metadata.clone() else {
            return iceberg_error(
                500,
                "InternalServerError",
                "corrupt table metadata: root is not a JSON object",
            );
        };

        let prev_seq = updated_meta
            .get("last-sequence-number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let Some(new_seq) = prev_seq.checked_add(1) else {
            return iceberg_error(
                500,
                "InternalServerError",
                "table sequence number overflow",
            );
        };
        let prev_updated_ms = updated_meta
            .get("last-updated-ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ts_ms = new_snapshot
            .timestamp_ms
            .unwrap_or_else(|| (now_unix_nanos() / 1_000_000) as i64);

        // Append previous metadata location to `metadata-log`.
        let mut meta_log = updated_meta
            .get("metadata-log")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let mut prev_log_entry = BTreeMap::new();
        prev_log_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
        prev_log_entry.insert(
            "metadata-file".into(),
            JsonValue::String(existing_table.metadata_location.clone()),
        );
        meta_log.push(JsonValue::Object(prev_log_entry));
        updated_meta.insert("metadata-log".into(), JsonValue::Array(meta_log));

        // Build snapshot summary object with guaranteed `"operation"`.
        let mut summary = BTreeMap::new();
        let op = if new_snapshot.operation.trim().is_empty() {
            "append".to_string()
        } else {
            new_snapshot.operation.clone()
        };
        summary.insert("operation".into(), JsonValue::String(op));
        for (k, v) in &new_snapshot.summary {
            summary.insert(k.clone(), JsonValue::String(v.clone()));
        }

        let mut snap_obj = BTreeMap::new();
        snap_obj.insert("sequence-number".into(), JsonValue::Int(new_seq));
        snap_obj.insert(
            "snapshot-id".into(),
            JsonValue::Int(new_snapshot.snapshot_id),
        );
        if let Some(parent_id) = current_snap {
            snap_obj.insert("parent-snapshot-id".into(), JsonValue::Int(parent_id));
        }
        snap_obj.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
        snap_obj.insert("summary".into(), JsonValue::Object(summary));
        snap_obj.insert(
            "manifest-list".into(),
            JsonValue::String(new_snapshot.manifest_list),
        );
        snap_obj.insert(
            "schema-id".into(),
            JsonValue::Int(new_snapshot.schema_id as i64),
        );

        let mut snapshots = updated_meta
            .get("snapshots")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        snapshots.push(JsonValue::Object(snap_obj));
        updated_meta.insert("snapshots".into(), JsonValue::Array(snapshots));

        if ref_name == "main" {
            let mut snapshot_log = updated_meta
                .get("snapshot-log")
                .and_then(|v| v.as_array())
                .map(<[JsonValue]>::to_vec)
                .unwrap_or_default();
            let mut snap_log_entry = BTreeMap::new();
            snap_log_entry.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
            snap_log_entry.insert(
                "snapshot-id".into(),
                JsonValue::Int(new_snapshot.snapshot_id),
            );
            snapshot_log.push(JsonValue::Object(snap_log_entry));
            updated_meta.insert("snapshot-log".into(), JsonValue::Array(snapshot_log));
        }

        let mut refs = updated_meta
            .get("refs")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let mut branch_ref = refs
            .get(ref_name)
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        branch_ref.insert(
            "snapshot-id".into(),
            JsonValue::Int(new_snapshot.snapshot_id),
        );
        branch_ref.insert("type".into(), JsonValue::String("branch".into()));
        refs.insert(ref_name.to_string(), JsonValue::Object(branch_ref));
        updated_meta.insert("refs".into(), JsonValue::Object(refs));

        if ref_name == "main" {
            updated_meta.insert(
                "current-snapshot-id".into(),
                JsonValue::Int(new_snapshot.snapshot_id),
            );
        }
        let v2_semantics = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
        );
        let meta_dir = self.effective_local_metadata_dir(
            namespace,
            name,
            &existing_table.metadata_location,
        );
        let next_ver = if v2_semantics {
            match next_replicated_metadata_version(
                Some(&existing_table.metadata_location),
                Some(&existing_table.metadata),
                None,
                new_seq,
            ) {
                Ok(v) => v,
                Err(e) => return iceberg_error(500, "InternalServerError", e.to_string()),
            }
        } else {
            new_seq
        };
        if next_ver > new_seq
            && let Some(JsonValue::Array(snaps)) = updated_meta.get_mut("snapshots")
            && let Some(JsonValue::Object(last_snap)) = snaps.last_mut()
        {
            last_snap.insert("sequence-number".into(), JsonValue::Int(next_ver));
        }
        updated_meta.insert("last-sequence-number".into(), JsonValue::Int(next_ver));
        updated_meta.insert("last-updated-ms".into(), JsonValue::Int(ts_ms));

        let new_metadata_val = JsonValue::Object(updated_meta);
        let new_meta_path = meta_dir.join(format!("v{next_ver}.metadata.json"));
        let hint_path = meta_dir.join("version-hint.text");

        if let Err(e) = atomic_write_file(
            &new_meta_path,
            new_metadata_val.to_canonical_string().as_bytes(),
        ) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        let hint_bytes = if v2_semantics {
            next_ver.to_string()
        } else {
            format!("{next_ver}\n")
        };
        if let Err(e) = atomic_write_file(&hint_path, hint_bytes.as_bytes()) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let new_metadata_location = new_meta_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace)
            && let Some(tbl_mut) = ns_mut.tables.get_mut(name)
        {
            tbl_mut.metadata_location = new_metadata_location.clone();
            tbl_mut.metadata = new_metadata_val.clone();
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (
            200,
            commit_table_result_json(&new_metadata_location, &new_metadata_val),
        )
    }

    /// `POST /v1/{prefix}/namespaces/{ns}/tables/{table}` — full Apache Iceberg v2 REST
    /// `CommitTableRequest` processor enforcing all `requirements` and applying all `updates`
    /// atomically (schema evolution, partition spec & sort order evolution, table properties,
    /// snapshots with exact `summary.operation`, and per-ref branch/tag updates).
    pub fn commit_table_updates(
        &self,
        namespace: &str,
        name: &str,
        requirements: &[JsonValue],
        updates: &[JsonValue],
    ) -> (u16, JsonValue) {
        let staged_commit_v3 = crate::cluster::multi_raft::current_raft_apply_entry().is_none()
            || crate::cluster::apply_level::apply_semantics_at_least_forwarded(
                crate::cluster::apply_level::LEVEL_ICEBERG_STAGED_COMMIT,
            );
        self.commit_table_updates_with_mode(
            namespace,
            name,
            requirements,
            updates,
            staged_commit_v3,
        )
    }

    pub(crate) fn commit_table_updates_with_mode(
        &self,
        namespace: &str,
        name: &str,
        requirements: &[JsonValue],
        updates: &[JsonValue],
        staged_commit_v3: bool,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(existing_table) = ns_entry.tables.get(name) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{name}"),
            );
        };

        // 1. Validate ALL requirements atomically against existing table metadata.
        let mut req_ref_names: Vec<String> = Vec::new();
        let mut has_assert_table_uuid = false;
        for req in requirements {
            let Some(req_type) = req.get("type").and_then(|v| v.as_str()) else {
                return iceberg_error(
                    400,
                    "BadRequestException",
                    "CommitTableRequest requirement missing string 'type'",
                );
            };
            match req_type {
                "assert-create" => {
                    return iceberg_error(
                        409,
                        "CommitFailedException",
                        format!("Requirement failed: table {namespace}.{name} already exists"),
                    );
                }
                "assert-table-uuid" => {
                    let Some(expected_uuid) = req.get("uuid").and_then(|v| v.as_str()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assert-table-uuid missing string 'uuid'",
                        );
                    };
                    let actual_uuid = existing_table
                        .metadata
                        .get("table-uuid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if actual_uuid != expected_uuid {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-table-uuid expected '{expected_uuid}', actual '{actual_uuid}'"
                            ),
                        );
                    }
                    has_assert_table_uuid = true;
                }
                "assert-ref-snapshot-id" => {
                    let ref_name = req
                        .get("ref")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("main");
                    if let Err(e) = validate_iceberg_ref_name(ref_name) {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    let expected_snap = match req.get("snapshot-id") {
                        None | Some(JsonValue::Null) => None,
                        Some(v) => match v.as_i64() {
                            Some(id) => Some(id),
                            None => {
                                return iceberg_error(
                                    400,
                                    "BadRequestException",
                                    "assert-ref-snapshot-id 'snapshot-id' must be integer or null",
                                );
                            }
                        },
                    };
                    let actual_snap = extract_current_snapshot_id(&existing_table.metadata, ref_name);
                    if expected_snap != actual_snap {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-ref-snapshot-id on '{ref_name}' expected {expected_snap:?}, actual {actual_snap:?}"
                            ),
                        );
                    }
                    req_ref_names.push(ref_name.to_string());
                }
                "assert-last-assigned-field-id" => {
                    let Some(expected) = req
                        .get("last-assigned-field-id")
                        .and_then(|v| v.as_i64())
                    else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assert-last-assigned-field-id missing integer 'last-assigned-field-id'",
                        );
                    };
                    let actual = existing_table
                        .metadata
                        .get("last-column-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if actual != expected {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-last-assigned-field-id expected {expected}, actual {actual}"
                            ),
                        );
                    }
                }
                "assert-current-schema-id" => {
                    let Some(expected) = req.get("current-schema-id").and_then(|v| v.as_i64())
                    else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assert-current-schema-id missing integer 'current-schema-id'",
                        );
                    };
                    let actual = existing_table
                        .metadata
                        .get("current-schema-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if actual != expected {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-current-schema-id expected {expected}, actual {actual}"
                            ),
                        );
                    }
                }
                "assert-last-assigned-partition-id" => {
                    let Some(expected) = req
                        .get("last-assigned-partition-id")
                        .and_then(|v| v.as_i64())
                    else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assert-last-assigned-partition-id missing integer 'last-assigned-partition-id'",
                        );
                    };
                    let actual = existing_table
                        .metadata
                        .get("last-partition-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(999);
                    if actual != expected {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-last-assigned-partition-id expected {expected}, actual {actual}"
                            ),
                        );
                    }
                }
                "assert-default-spec-id" => {
                    let Some(expected) = req.get("default-spec-id").and_then(|v| v.as_i64()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assert-default-spec-id missing integer 'default-spec-id'",
                        );
                    };
                    let actual = existing_table
                        .metadata
                        .get("default-spec-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if actual != expected {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-default-spec-id expected {expected}, actual {actual}"
                            ),
                        );
                    }
                }
                "assert-default-sort-order-id" => {
                    let Some(expected) = req
                        .get("default-sort-order-id")
                        .and_then(|v| v.as_i64())
                    else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assert-default-sort-order-id missing integer 'default-sort-order-id'",
                        );
                    };
                    let actual = existing_table
                        .metadata
                        .get("default-sort-order-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if actual != expected {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!(
                                "Requirement failed: assert-default-sort-order-id expected {expected}, actual {actual}"
                            ),
                        );
                    }
                }
                other => {
                    return iceberg_error(
                        400,
                        "BadRequestException",
                        format!("unsupported CommitTableRequest requirement type '{other}'"),
                    );
                }
            }
        }

        if updates.is_empty() {
            return (
                200,
                commit_table_result_json(
                    &existing_table.metadata_location,
                    &existing_table.metadata,
                ),
            );
        }

        let JsonValue::Object(mut updated_meta) = existing_table.metadata.clone() else {
            return iceberg_error(
                500,
                "InternalServerError",
                "corrupt table metadata: root is not a JSON object",
            );
        };
        let mut updated_table_location = existing_table.table_location.clone();
        let now_ms = (now_unix_nanos() / 1_000_000) as i64;
        let prev_updated_ms = updated_meta
            .get("last-updated-ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        // Pre-scan `set-snapshot-ref` targets so `add-snapshot` knows which ref it targets
        // when `parent-snapshot-id` is omitted by the client.
        let mut planned_ref_by_snap: HashMap<i64, String> = HashMap::new();
        for u in updates {
            if u.get("action").and_then(|v| v.as_str()) == Some("set-snapshot-ref")
                && let Some(sid) = u.get("snapshot-id").and_then(|v| v.as_i64())
                && let Some(rname) = u
                    .get("ref-name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            {
                planned_ref_by_snap.insert(sid, rname.to_string());
            }
        }
        let default_fallback_ref = if req_ref_names.len() == 1 {
            req_ref_names[0].clone()
        } else {
            "main".to_string()
        };

        let mut last_added_schema_id: Option<i64> = None;
        let mut last_added_spec_id: Option<i64> = None;
        let mut last_added_sort_order_id: Option<i64> = None;
        let mut added_snapshots: Vec<(i64, i64, Option<i64>)> = Vec::new();
        let mut explicitly_ref_targeted_snaps: HashSet<i64> = HashSet::new();

        // 2. Apply every update in order.
        for u in updates {
            let Some(action) = u.get("action").and_then(|v| v.as_str()) else {
                return iceberg_error(
                    400,
                    "BadRequestException",
                    "CommitTableRequest update missing string 'action'",
                );
            };
            match action {
                "assign-uuid" => {
                    let Some(uuid) = u.get("uuid").and_then(|v| v.as_str()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "assign-uuid update missing string 'uuid'",
                        );
                    };
                    if let Err(e) = reject_control_and_nul(uuid, "table-uuid") {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    updated_meta.insert("table-uuid".into(), JsonValue::String(uuid.to_string()));
                }
                "upgrade-format-version" => {
                    let Some(ver) = u.get("format-version").and_then(|v| v.as_i64()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "upgrade-format-version update missing integer 'format-version'",
                        );
                    };
                    let cur = updated_meta
                        .get("format-version")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(2);
                    if ver < cur || ver > 2 {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            format!("unsupported format-version upgrade from {cur} to {ver}"),
                        );
                    }
                    updated_meta.insert("format-version".into(), JsonValue::Int(ver));
                }
                "add-schema" => {
                    let Some(raw_schema) = u.get("schema") else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "add-schema update missing 'schema' object",
                        );
                    };
                    let mut schemas = updated_meta
                        .get("schemas")
                        .and_then(|v| v.as_array())
                        .map(<[JsonValue]>::to_vec)
                        .unwrap_or_default();
                    let requested_sid = raw_schema.get("schema-id").and_then(|v| v.as_i64());
                    let max_existing_sid = schemas
                        .iter()
                        .filter_map(|s| s.get("schema-id").and_then(|v| v.as_i64()))
                        .max()
                        .unwrap_or(-1);
                    let existing_sids: HashSet<i64> = schemas
                        .iter()
                        .filter_map(|s| s.get("schema-id").and_then(|v| v.as_i64()))
                        .collect();

                    let (mut norm_schema, schema_max_col_id, _) =
                        match normalize_iceberg_schema_json(raw_schema, Some(0)) {
                            Ok(v) => v,
                            Err(e) => {
                                return iceberg_error(400, "BadRequestException", e.to_string());
                            }
                        };

                    // Reuse an identical existing schema if one already matches (fields + identifier-field-ids).
                    let matching_existing_sid = schemas.iter().find_map(|existing| {
                        let same_fields = existing.get("fields") == norm_schema.get("fields");
                        let same_id_fields = existing.get("identifier-field-ids")
                            == norm_schema.get("identifier-field-ids");
                        if same_fields && same_id_fields {
                            existing.get("schema-id").and_then(|v| v.as_i64())
                        } else {
                            None
                        }
                    });

                    let assigned_sid = if let Some(existing_sid) = matching_existing_sid {
                        existing_sid
                    } else {
                        let next_sid = match requested_sid {
                            Some(sid) if sid >= 0 && !existing_sids.contains(&sid) => sid,
                            _ => match max_existing_sid.checked_add(1) {
                                Some(v) => v,
                                None => {
                                    return iceberg_error(
                                        500,
                                        "InternalServerError",
                                        "schema-id overflow",
                                    );
                                }
                            },
                        };
                        if let JsonValue::Object(ref mut sobj) = norm_schema {
                            sobj.insert("schema-id".into(), JsonValue::Int(next_sid));
                        }
                        schemas.push(norm_schema);
                        updated_meta.insert("schemas".into(), JsonValue::Array(schemas));
                        next_sid
                    };

                    let cur_last_col = updated_meta
                        .get("last-column-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let req_last_col = u
                        .get("last-column-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let new_last_col = cur_last_col
                        .max(req_last_col)
                        .max(schema_max_col_id as i64);
                    updated_meta.insert("last-column-id".into(), JsonValue::Int(new_last_col));
                    last_added_schema_id = Some(assigned_sid);
                }
                "set-current-schema" => {
                    let Some(raw_sid) = u.get("schema-id").and_then(|v| v.as_i64()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-current-schema update missing integer 'schema-id'",
                        );
                    };
                    let target_sid = if raw_sid == -1 {
                        let Some(added) = last_added_schema_id else {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "set-current-schema with schema-id -1 requires a preceding add-schema update",
                            );
                        };
                        added
                    } else {
                        raw_sid
                    };
                    let exists = updated_meta
                        .get("schemas")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().any(|s| {
                                s.get("schema-id").and_then(|v| v.as_i64()) == Some(target_sid)
                            })
                        });
                    if !exists {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            format!("set-current-schema references unknown schema-id {target_sid}"),
                        );
                    }
                    updated_meta.insert("current-schema-id".into(), JsonValue::Int(target_sid));
                }
                "add-spec" => {
                    let Some(raw_spec) = u.get("spec") else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "add-spec update missing 'spec' object",
                        );
                    };
                    let mut specs = updated_meta
                        .get("partition-specs")
                        .and_then(|v| v.as_array())
                        .map(<[JsonValue]>::to_vec)
                        .unwrap_or_default();
                    let cur_last_pid = updated_meta
                        .get("last-partition-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(999) as i32;
                    let max_existing_spec_id = specs
                        .iter()
                        .filter_map(|s| s.get("spec-id").and_then(|v| v.as_i64()))
                        .max()
                        .unwrap_or(-1);
                    let existing_spec_ids: HashSet<i64> = specs
                        .iter()
                        .filter_map(|s| s.get("spec-id").and_then(|v| v.as_i64()))
                        .collect();
                    let requested_id = raw_spec.get("spec-id").and_then(|v| v.as_i64());
                    let assigned_spec_id = match requested_id {
                        Some(sid) if sid >= 0 && !existing_spec_ids.contains(&sid) => sid,
                        _ => max_existing_spec_id.saturating_add(1),
                    };
                    let valid_source_ids = collect_all_schema_field_ids(&updated_meta);
                    let (norm_spec, new_last_pid) = match normalize_iceberg_partition_spec_json(
                        raw_spec,
                        &valid_source_ids,
                        Some(assigned_spec_id),
                        cur_last_pid,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return iceberg_error(400, "BadRequestException", e.to_string());
                        }
                    };
                    specs.push(norm_spec);
                    updated_meta.insert("partition-specs".into(), JsonValue::Array(specs));
                    updated_meta.insert(
                        "last-partition-id".into(),
                        JsonValue::Int(new_last_pid as i64),
                    );
                    last_added_spec_id = Some(assigned_spec_id);
                }
                "set-default-spec" => {
                    let Some(raw_sid) = u.get("spec-id").and_then(|v| v.as_i64()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-default-spec update missing integer 'spec-id'",
                        );
                    };
                    let target_sid = if raw_sid == -1 {
                        let Some(added) = last_added_spec_id else {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "set-default-spec with spec-id -1 requires a preceding add-spec update",
                            );
                        };
                        added
                    } else {
                        raw_sid
                    };
                    let exists = updated_meta
                        .get("partition-specs")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().any(|s| {
                                s.get("spec-id").and_then(|v| v.as_i64()) == Some(target_sid)
                            })
                        });
                    if !exists {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            format!("set-default-spec references unknown spec-id {target_sid}"),
                        );
                    }
                    updated_meta.insert("default-spec-id".into(), JsonValue::Int(target_sid));
                }
                "add-sort-order" => {
                    let Some(raw_order) = u.get("sort-order") else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "add-sort-order update missing 'sort-order' object",
                        );
                    };
                    let mut orders = updated_meta
                        .get("sort-orders")
                        .and_then(|v| v.as_array())
                        .map(<[JsonValue]>::to_vec)
                        .unwrap_or_default();
                    let max_oid = orders
                        .iter()
                        .filter_map(|o| o.get("order-id").and_then(|v| v.as_i64()))
                        .max()
                        .unwrap_or(0);
                    let (mut norm_order, requested_oid) = match normalize_iceberg_sort_order_json(
                        raw_order,
                        max_oid.saturating_add(1),
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return iceberg_error(400, "BadRequestException", e.to_string());
                        }
                    };
                    let assigned_oid = if let Some(existing_oid) = orders.iter().find_map(|o| {
                        (o.get("fields") == norm_order.get("fields"))
                            .then(|| o.get("order-id").and_then(|v| v.as_i64()))
                            .flatten()
                    }) {
                        existing_oid
                    } else {
                        let oid_taken = orders.iter().any(|o| {
                            o.get("order-id").and_then(|v| v.as_i64()) == Some(requested_oid)
                        });
                        let next_oid = if oid_taken {
                            match max_oid.checked_add(1) {
                                Some(v) => v,
                                None => {
                                    return iceberg_error(
                                        500,
                                        "InternalServerError",
                                        "sort-order order-id overflow",
                                    );
                                }
                            }
                        } else {
                            requested_oid
                        };
                        if let JsonValue::Object(ref mut oobj) = norm_order {
                            oobj.insert("order-id".into(), JsonValue::Int(next_oid));
                        }
                        orders.push(norm_order);
                        updated_meta.insert("sort-orders".into(), JsonValue::Array(orders));
                        next_oid
                    };
                    last_added_sort_order_id = Some(assigned_oid);
                }
                "set-default-sort-order" => {
                    let Some(raw_oid) = u.get("sort-order-id").and_then(|v| v.as_i64()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-default-sort-order update missing integer 'sort-order-id'",
                        );
                    };
                    let target_oid = if raw_oid == -1 {
                        let Some(added) = last_added_sort_order_id else {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "set-default-sort-order with sort-order-id -1 requires a preceding add-sort-order update",
                            );
                        };
                        added
                    } else {
                        raw_oid
                    };
                    let exists = updated_meta
                        .get("sort-orders")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().any(|o| {
                                o.get("order-id").and_then(|v| v.as_i64()) == Some(target_oid)
                            })
                        });
                    if !exists {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            format!(
                                "set-default-sort-order references unknown sort-order-id {target_oid}"
                            ),
                        );
                    }
                    updated_meta.insert(
                        "default-sort-order-id".into(),
                        JsonValue::Int(target_oid),
                    );
                }
                "set-properties" => {
                    let Some(props_updates) = u.get("updates").and_then(|v| v.as_object()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-properties update missing object 'updates'",
                        );
                    };
                    let mut props = updated_meta
                        .get("properties")
                        .and_then(|v| v.as_object())
                        .cloned()
                        .unwrap_or_default();
                    for (k, v) in props_updates {
                        if let Err(e) = reject_control_and_nul(k, "property key") {
                            return iceberg_error(400, "BadRequestException", e.to_string());
                        }
                        let Some(sv) = v.as_str() else {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                format!("set-properties value for '{k}' must be a string"),
                            );
                        };
                        props.insert(k.clone(), JsonValue::String(sv.to_string()));
                    }
                    updated_meta.insert("properties".into(), JsonValue::Object(props));
                }
                "remove-properties" => {
                    let Some(removals) = u.get("removals").and_then(|v| v.as_array()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "remove-properties update missing array 'removals'",
                        );
                    };
                    let mut props = updated_meta
                        .get("properties")
                        .and_then(|v| v.as_object())
                        .cloned()
                        .unwrap_or_default();
                    for item in removals {
                        let Some(key) = item.as_str() else {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "remove-properties entries must be strings",
                            );
                        };
                        props.remove(key);
                    }
                    updated_meta.insert("properties".into(), JsonValue::Object(props));
                }
                "set-location" => {
                    let Some(loc) = u.get("location").and_then(|v| v.as_str()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-location update missing string 'location'",
                        );
                    };
                    if let Err(e) = validate_catalog_location_uri(loc) {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    if let Some(conflict) =
                        table_overlaps_any(&guard, Some((namespace, name)), loc)
                    {
                        return iceberg_error(
                            409,
                            "AlreadyExistsException",
                            format!(
                                "Table location '{loc}' overlaps existing table {conflict}"
                            ),
                        );
                    }
                    updated_table_location = loc.to_string();
                    updated_meta.insert("location".into(), JsonValue::String(loc.to_string()));
                }
                "add-snapshot" => {
                    let Some(snap) = u.get("snapshot").and_then(|v| v.as_object()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "add-snapshot update missing 'snapshot' object",
                        );
                    };
                    let sid = match snap.get("snapshot-id").and_then(|v| v.as_i64()) {
                        Some(id) if id > 0 => id,
                        _ => {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "snapshot-id must be a positive 64-bit integer",
                            );
                        }
                    };
                    let mlist = snap
                        .get("manifest-list")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Err(e) = reject_control_and_nul(mlist, "manifest_list") {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    if let Err(e) = validate_catalog_location_uri(mlist) {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    let mut snapshots = updated_meta
                        .get("snapshots")
                        .and_then(|v| v.as_array())
                        .map(<[JsonValue]>::to_vec)
                        .unwrap_or_default();
                    if snapshots.iter().any(|s| {
                        s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(sid)
                    }) {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!("Snapshot ID {sid} already exists in table {namespace}.{name}"),
                        );
                    }

                    let prev_seq = updated_meta
                        .get("last-sequence-number")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let Some(new_seq) = prev_seq.checked_add(1) else {
                        return iceberg_error(
                            500,
                            "InternalServerError",
                            "table sequence number overflow",
                        );
                    };
                    let snap_ts = snap
                        .get("timestamp-ms")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(now_ms);
                    let cur_schema_id = updated_meta
                        .get("current-schema-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let schema_id = snap
                        .get("schema-id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(cur_schema_id);

                    let explicit_parent_snap_id = match snap.get("parent-snapshot-id") {
                        Some(JsonValue::Null) => None,
                        Some(v) => v.as_i64().filter(|&id| id >= 0),
                        None => None,
                    };
                    let parent_snap_id = match snap.get("parent-snapshot-id") {
                        Some(JsonValue::Null) => None,
                        Some(v) => v.as_i64().filter(|&id| id >= 0),
                        None => {
                            let target_ref = planned_ref_by_snap
                                .get(&sid)
                                .map(String::as_str)
                                .unwrap_or(default_fallback_ref.as_str());
                            extract_current_snapshot_id(
                                &JsonValue::Object(updated_meta.clone()),
                                target_ref,
                            )
                        }
                    };

                    // Preserve the full client-supplied `summary` map including actual `operation`
                    // (`append`, `overwrite`, `delete`, `replace`, etc.).
                    let mut summary = BTreeMap::new();
                    if let Some(raw_sum) = snap.get("summary").and_then(|v| v.as_object()) {
                        for (k, v) in raw_sum {
                            match v {
                                JsonValue::String(sv) => {
                                    summary.insert(k.clone(), JsonValue::String(sv.clone()));
                                }
                                JsonValue::Null => {}
                                other => {
                                    summary.insert(
                                        k.clone(),
                                        JsonValue::String(other.to_canonical_string()),
                                    );
                                }
                            }
                        }
                    }
                    let has_non_empty_op = summary
                        .get("operation")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.trim().is_empty());
                    if !has_non_empty_op {
                        summary.insert("operation".into(), JsonValue::String("append".into()));
                    }

                    let mut snap_obj = BTreeMap::new();
                    snap_obj.insert("sequence-number".into(), JsonValue::Int(new_seq));
                    snap_obj.insert("snapshot-id".into(), JsonValue::Int(sid));
                    if let Some(pid) = parent_snap_id {
                        snap_obj.insert("parent-snapshot-id".into(), JsonValue::Int(pid));
                    }
                    snap_obj.insert("timestamp-ms".into(), JsonValue::Int(snap_ts));
                    snap_obj.insert("summary".into(), JsonValue::Object(summary));
                    snap_obj.insert("manifest-list".into(), JsonValue::String(mlist.to_string()));
                    snap_obj.insert("schema-id".into(), JsonValue::Int(schema_id));

                    snapshots.push(JsonValue::Object(snap_obj));
                    updated_meta.insert("snapshots".into(), JsonValue::Array(snapshots));
                    updated_meta.insert("last-sequence-number".into(), JsonValue::Int(new_seq));
                    added_snapshots.push((sid, snap_ts, explicit_parent_snap_id));
                }
                "set-snapshot-ref" => {
                    let Some(ref_name) = u.get("ref-name").and_then(|v| v.as_str()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-snapshot-ref update missing string 'ref-name'",
                        );
                    };
                    if let Err(e) = validate_iceberg_ref_name(ref_name) {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    let ref_type = u
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("branch")
                        .trim()
                        .to_ascii_lowercase();
                    if ref_type != "branch" && ref_type != "tag" {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            format!("invalid Iceberg ref type '{ref_type}': expected 'branch' or 'tag'"),
                        );
                    }
                    if ref_name == "main" && ref_type != "branch" {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "protected ref 'main' must have type 'branch'",
                        );
                    }
                    let Some(sid) = u.get("snapshot-id").and_then(|v| v.as_i64()).filter(|&id| id > 0)
                    else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "set-snapshot-ref update missing positive integer 'snapshot-id'",
                        );
                    };
                    let snap_exists = updated_meta
                        .get("snapshots")
                        .and_then(|v| v.as_array())
                        .is_some_and(|snaps| {
                            snaps.iter().any(|s| {
                                s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(sid)
                            })
                        });
                    if !snap_exists {
                        return iceberg_error(
                            404,
                            "NoSuchSnapshotException",
                            format!(
                                "Snapshot ID {sid} does not exist in table {namespace}.{name}"
                            ),
                        );
                    }
                    let mut refs = updated_meta
                        .get("refs")
                        .and_then(|v| v.as_object())
                        .cloned()
                        .unwrap_or_default();
                    if ref_type == "branch"
                        && refs
                            .get(ref_name)
                            .and_then(|e| e.get("type"))
                            .and_then(|v| v.as_str())
                            == Some("tag")
                    {
                        return iceberg_error(
                            409,
                            "CommitFailedException",
                            format!("Cannot commit snapshot to immutable tag ref '{ref_name}'"),
                        );
                    }
                    let mut ref_obj = BTreeMap::new();
                    ref_obj.insert("snapshot-id".into(), JsonValue::Int(sid));
                    ref_obj.insert("type".into(), JsonValue::String(ref_type));
                    if let Some(min_k) = u.get("min-snapshots-to-keep").and_then(|v| v.as_i64()) {
                        if min_k <= 0 {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "min-snapshots-to-keep must be > 0",
                            );
                        }
                        ref_obj.insert("min-snapshots-to-keep".into(), JsonValue::Int(min_k));
                    }
                    if let Some(age_ms) = u.get("max-snapshot-age-ms").and_then(|v| v.as_i64()) {
                        if age_ms <= 0 {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "max-snapshot-age-ms must be > 0",
                            );
                        }
                        ref_obj.insert("max-snapshot-age-ms".into(), JsonValue::Int(age_ms));
                    }
                    if let Some(ref_age_ms) = u.get("max-ref-age-ms").and_then(|v| v.as_i64()) {
                        if ref_age_ms <= 0 {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "max-ref-age-ms must be > 0",
                            );
                        }
                        ref_obj.insert("max-ref-age-ms".into(), JsonValue::Int(ref_age_ms));
                    }
                    refs.insert(ref_name.to_string(), JsonValue::Object(ref_obj));
                    updated_meta.insert("refs".into(), JsonValue::Object(refs));
                    explicitly_ref_targeted_snaps.insert(sid);

                    if ref_name == "main" {
                        updated_meta.insert("current-snapshot-id".into(), JsonValue::Int(sid));
                        let mut snapshot_log = updated_meta
                            .get("snapshot-log")
                            .and_then(|v| v.as_array())
                            .map(<[JsonValue]>::to_vec)
                            .unwrap_or_default();
                        let snap_ts = added_snapshots
                            .iter()
                            .find(|(id, _, _)| *id == sid)
                            .map(|(_, ts, _)| *ts)
                            .unwrap_or(now_ms);
                        let mut log_entry = BTreeMap::new();
                        log_entry.insert("timestamp-ms".into(), JsonValue::Int(snap_ts));
                        log_entry.insert("snapshot-id".into(), JsonValue::Int(sid));
                        snapshot_log.push(JsonValue::Object(log_entry));
                        updated_meta.insert("snapshot-log".into(), JsonValue::Array(snapshot_log));
                    }
                }
                "remove-snapshot-ref" => {
                    let Some(ref_name) = u.get("ref-name").and_then(|v| v.as_str()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "remove-snapshot-ref update missing string 'ref-name'",
                        );
                    };
                    if let Err(e) = validate_iceberg_ref_name(ref_name) {
                        return iceberg_error(400, "BadRequestException", e.to_string());
                    }
                    if ref_name == "main" {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "cannot remove protected Iceberg 'main' branch ref",
                        );
                    }
                    let mut refs = updated_meta
                        .get("refs")
                        .and_then(|v| v.as_object())
                        .cloned()
                        .unwrap_or_default();
                    refs.remove(ref_name);
                    updated_meta.insert("refs".into(), JsonValue::Object(refs));
                }
                "remove-snapshots" => {
                    let Some(ids_arr) = u.get("snapshot-ids").and_then(|v| v.as_array()) else {
                        return iceberg_error(
                            400,
                            "BadRequestException",
                            "remove-snapshots update missing array 'snapshot-ids'",
                        );
                    };
                    let mut to_remove = HashSet::new();
                    for v in ids_arr {
                        let Some(id) = v.as_i64() else {
                            return iceberg_error(
                                400,
                                "BadRequestException",
                                "remove-snapshots entries must be integers",
                            );
                        };
                        to_remove.insert(id);
                    }
                    let mut referenced = HashSet::new();
                    if let Some(cur) = updated_meta
                        .get("current-snapshot-id")
                        .and_then(|v| v.as_i64())
                        .filter(|&id| id >= 0)
                    {
                        referenced.insert(cur);
                    }
                    if let Some(refs_obj) = updated_meta.get("refs").and_then(|v| v.as_object()) {
                        for entry in refs_obj.values() {
                            if let Some(sid) = entry.get("snapshot-id").and_then(|v| v.as_i64()) {
                                referenced.insert(sid);
                            }
                        }
                    }
                    for sid in &to_remove {
                        if referenced.contains(sid) {
                            return iceberg_error(
                                409,
                                "CommitFailedException",
                                format!("Cannot remove referenced snapshot {sid}"),
                            );
                        }
                    }
                    let mut snapshots = updated_meta
                        .get("snapshots")
                        .and_then(|v| v.as_array())
                        .map(<[JsonValue]>::to_vec)
                        .unwrap_or_default();
                    snapshots.retain(|s| {
                        s.get("snapshot-id")
                            .and_then(|v| v.as_i64())
                            .is_none_or(|id| !to_remove.contains(&id))
                    });
                    if staged_commit_v3 {
                        let live_ids: HashSet<i64> = snapshots
                            .iter()
                            .filter_map(|s| s.get("snapshot-id").and_then(|v| v.as_i64()))
                            .collect();
                        updated_meta.insert("snapshots".into(), JsonValue::Array(snapshots));
                        if let Some(log) = updated_meta
                            .get("snapshot-log")
                            .and_then(|v| v.as_array())
                            .map(<[JsonValue]>::to_vec)
                        {
                            let last_missing = log.iter().rposition(|entry| {
                                entry
                                    .get("snapshot-id")
                                    .and_then(|v| v.as_i64())
                                    .is_some_and(|sid| !live_ids.contains(&sid))
                            });
                            if let Some(cut) = last_missing {
                                let trimmed = log.into_iter().skip(cut + 1).collect();
                                updated_meta
                                    .insert("snapshot-log".into(), JsonValue::Array(trimmed));
                            }
                        }
                    } else {
                        updated_meta.insert("snapshots".into(), JsonValue::Array(snapshots));
                    }
                }
                "set-statistics" | "add-statistics" => {
                    if let Some(stats_val) = u.get("statistics") {
                        let mut stats = updated_meta
                            .get("statistics")
                            .and_then(|v| v.as_array())
                            .map(<[JsonValue]>::to_vec)
                            .unwrap_or_default();
                        let sid = stats_val.get("snapshot-id").and_then(|v| v.as_i64());
                        if let Some(sid) = sid {
                            stats.retain(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) != Some(sid));
                        }
                        stats.push(stats_val.clone());
                        updated_meta.insert("statistics".into(), JsonValue::Array(stats));
                    }
                }
                "remove-statistics" => {
                    if let Some(sid) = u.get("snapshot-id").and_then(|v| v.as_i64()) {
                        let mut stats = updated_meta
                            .get("statistics")
                            .and_then(|v| v.as_array())
                            .map(<[JsonValue]>::to_vec)
                            .unwrap_or_default();
                        stats.retain(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) != Some(sid));
                        updated_meta.insert("statistics".into(), JsonValue::Array(stats));
                    }
                }
                "set-partition-statistics" | "add-partition-statistics" => {
                    if let Some(stats_val) = u.get("statistics") {
                        let mut stats = updated_meta
                            .get("partition-statistics")
                            .and_then(|v| v.as_array())
                            .map(<[JsonValue]>::to_vec)
                            .unwrap_or_default();
                        let sid = stats_val.get("snapshot-id").and_then(|v| v.as_i64());
                        if let Some(sid) = sid {
                            stats.retain(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) != Some(sid));
                        }
                        stats.push(stats_val.clone());
                        updated_meta.insert("partition-statistics".into(), JsonValue::Array(stats));
                    }
                }
                "remove-partition-statistics" => {
                    if let Some(sid) = u.get("snapshot-id").and_then(|v| v.as_i64()) {
                        let mut stats = updated_meta
                            .get("partition-statistics")
                            .and_then(|v| v.as_array())
                            .map(<[JsonValue]>::to_vec)
                            .unwrap_or_default();
                        stats.retain(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) != Some(sid));
                        updated_meta.insert("partition-statistics".into(), JsonValue::Array(stats));
                    }
                }
                other => {
                    return iceberg_error(
                        400,
                        "BadRequestException",
                        format!("unsupported CommitTableRequest update action '{other}'"),
                    );
                }
            }
        }

        // 3. Backwards compatibility: advance the target ref ONLY for legacy callers that did not
        // send `set-snapshot-ref` and are not issuing a standard Iceberg REST staged commit
        // (`assert-table-uuid` without `assert-ref-snapshot-id`). Also never silently rewind an
        // existing ref to a snapshot whose explicit `parent-snapshot-id` does not match the
        // current ref head.
        let is_staged_rest_commit =
            staged_commit_v3 && has_assert_table_uuid && req_ref_names.is_empty();
        for &(sid, snap_ts, explicit_parent) in &added_snapshots {
            if explicitly_ref_targeted_snaps.contains(&sid) || is_staged_rest_commit {
                continue;
            }
            let target_ref = default_fallback_ref.as_str();
            if staged_commit_v3
                && req_ref_names.is_empty()
                && let Some(pid) = explicit_parent
                && let Some(cur_head) = extract_current_snapshot_id(
                    &JsonValue::Object(updated_meta.clone()),
                    target_ref,
                )
                && cur_head != pid
            {
                continue;
            }
            let mut refs = updated_meta
                .get("refs")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            if refs
                .get(target_ref)
                .and_then(|e| e.get("type"))
                .and_then(|v| v.as_str())
                == Some("tag")
            {
                return iceberg_error(
                    409,
                    "CommitFailedException",
                    format!("Cannot commit snapshot to immutable tag ref '{target_ref}'"),
                );
            }
            let mut branch_ref = refs
                .get(target_ref)
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            branch_ref.insert("snapshot-id".into(), JsonValue::Int(sid));
            branch_ref.insert("type".into(), JsonValue::String("branch".into()));
            refs.insert(target_ref.to_string(), JsonValue::Object(branch_ref));
            updated_meta.insert("refs".into(), JsonValue::Object(refs));
            if target_ref == "main" {
                updated_meta.insert("current-snapshot-id".into(), JsonValue::Int(sid));
                let mut snapshot_log = updated_meta
                    .get("snapshot-log")
                    .and_then(|v| v.as_array())
                    .map(<[JsonValue]>::to_vec)
                    .unwrap_or_default();
                let mut log_entry = BTreeMap::new();
                log_entry.insert("timestamp-ms".into(), JsonValue::Int(snap_ts));
                log_entry.insert("snapshot-id".into(), JsonValue::Int(sid));
                snapshot_log.push(JsonValue::Object(log_entry));
                updated_meta.insert("snapshot-log".into(), JsonValue::Array(snapshot_log));
            }
        }

        // 4. Append previous metadata location to `metadata-log` and persist atomically.
        let mut meta_log = updated_meta
            .get("metadata-log")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let mut prev_log_entry = BTreeMap::new();
        prev_log_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
        prev_log_entry.insert(
            "metadata-file".into(),
            JsonValue::String(existing_table.metadata_location.clone()),
        );
        meta_log.push(JsonValue::Object(prev_log_entry));
        updated_meta.insert("metadata-log".into(), JsonValue::Array(meta_log));
        updated_meta.insert("last-updated-ms".into(), JsonValue::Int(now_ms));

        let final_seq = updated_meta
            .get("last-sequence-number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let meta_dir = self.effective_local_metadata_dir(
            namespace,
            name,
            &existing_table.metadata_location,
        );
        let next_ver = match next_replicated_metadata_version(
            Some(&existing_table.metadata_location),
            Some(&existing_table.metadata),
            None,
            final_seq,
        ) {
            Ok(v) => v,
            Err(e) => return iceberg_error(500, "InternalServerError", e.to_string()),
        };
        if next_ver > final_seq {
            let delta = next_ver - final_seq;
            let added_ids: HashSet<i64> = added_snapshots.iter().map(|(id, _, _)| *id).collect();
            if !added_ids.is_empty()
                && let Some(JsonValue::Array(snaps)) = updated_meta.get_mut("snapshots")
            {
                for s in snaps.iter_mut() {
                    if let JsonValue::Object(sobj) = s
                        && let Some(sid) = sobj.get("snapshot-id").and_then(|v| v.as_i64())
                        && added_ids.contains(&sid)
                        && let Some(seq) = sobj.get("sequence-number").and_then(|v| v.as_i64())
                    {
                        sobj.insert(
                            "sequence-number".into(),
                            JsonValue::Int(seq.saturating_add(delta)),
                        );
                    }
                }
            }
            updated_meta.insert("last-sequence-number".into(), JsonValue::Int(next_ver));
        }
        let new_metadata_val = JsonValue::Object(updated_meta);
        let new_meta_path = meta_dir.join(format!("v{next_ver}.metadata.json"));
        let hint_path = meta_dir.join("version-hint.text");

        if let Err(e) = atomic_write_file(
            &new_meta_path,
            new_metadata_val.to_canonical_string().as_bytes(),
        ) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        if let Err(e) = atomic_write_file(&hint_path, next_ver.to_string().as_bytes()) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let new_metadata_location = new_meta_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace)
            && let Some(tbl_mut) = ns_mut.tables.get_mut(name)
        {
            tbl_mut.table_location = updated_table_location;
            tbl_mut.metadata_location = new_metadata_location.clone();
            tbl_mut.metadata = new_metadata_val.clone();
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (
            200,
            commit_table_result_json(&new_metadata_location, &new_metadata_val),
        )
    }

    fn effective_local_metadata_dir(
        &self,
        namespace: &str,
        name: &str,
        existing_metadata_location: &str,
    ) -> PathBuf {
        let local_candidate = crate::storage::iceberg::file_uri_local_path(
            existing_metadata_location
                .strip_prefix("file://")
                .unwrap_or(existing_metadata_location),
        );
        if !existing_metadata_location.contains("://")
            || existing_metadata_location.starts_with("file://")
        {
            let p = Path::new(local_candidate);
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
                && parent.exists()
            {
                return parent.to_path_buf();
            }
        }
        self.table_metadata_dir(namespace, name)
    }

    /// Apache Iceberg v2 `set-snapshot-ref` metadata update: create or move a `"branch"` or `"tag"`
    /// ref pointing to an existing `snapshot_id`, with optional branch retention settings
    /// (`min_snapshots_to_keep`, `max_ref_age_ms`).
    #[allow(clippy::too_many_arguments)]
    pub fn set_snapshot_ref(
        &self,
        namespace: &str,
        table: &str,
        ref_name: &str,
        ref_type: &str,
        snapshot_id: i64,
        min_snapshots_to_keep: Option<i32>,
        max_ref_age_ms: Option<i64>,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(table) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ref_name(ref_name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let normalized_type = ref_type.trim().to_ascii_lowercase();
        if normalized_type != "branch" && normalized_type != "tag" {
            return iceberg_error(
                400,
                "BadRequestException",
                format!("invalid Iceberg ref_type '{ref_type}': expected 'branch' or 'tag'"),
            );
        }
        if ref_name == "main" && normalized_type != "branch" {
            return iceberg_error(
                400,
                "BadRequestException",
                "protected ref 'main' must have type 'branch'",
            );
        }
        if snapshot_id <= 0 {
            return iceberg_error(
                400,
                "BadRequestException",
                "snapshot_id must be a positive 64-bit integer",
            );
        }
        if let Some(min_k) = min_snapshots_to_keep {
            if normalized_type != "branch" {
                return iceberg_error(
                    400,
                    "BadRequestException",
                    "min_snapshots_to_keep is only valid on Iceberg branch refs, not tags",
                );
            }
            if min_k <= 0 {
                return iceberg_error(
                    400,
                    "BadRequestException",
                    "min_snapshots_to_keep must be > 0",
                );
            }
        }
        if let Some(age_ms) = max_ref_age_ms
            && age_ms <= 0
        {
            return iceberg_error(400, "BadRequestException", "max_ref_age_ms must be > 0");
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(existing_table) = ns_entry.tables.get(table) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{table}"),
            );
        };

        // Ensure target snapshot_id exists in table snapshots history!
        let snap_exists = existing_table
            .metadata
            .get("snapshots")
            .and_then(|v| v.as_array())
            .is_some_and(|snaps| {
                snaps
                    .iter()
                    .any(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(snapshot_id))
            });
        if !snap_exists {
            return iceberg_error(
                404,
                "NoSuchSnapshotException",
                format!("Snapshot ID {snapshot_id} does not exist in table {namespace}.{table}"),
            );
        }

        let JsonValue::Object(mut updated_meta) = existing_table.metadata.clone() else {
            return iceberg_error(
                500,
                "InternalServerError",
                "corrupt table metadata: root is not a JSON object",
            );
        };

        let cur_seq = updated_meta
            .get("last-sequence-number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prev_updated_ms = updated_meta
            .get("last-updated-ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ts_ms = (now_unix_nanos() / 1_000_000) as i64;

        let mut meta_log = updated_meta
            .get("metadata-log")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let mut prev_log_entry = BTreeMap::new();
        prev_log_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
        prev_log_entry.insert(
            "metadata-file".into(),
            JsonValue::String(existing_table.metadata_location.clone()),
        );
        meta_log.push(JsonValue::Object(prev_log_entry));
        updated_meta.insert("metadata-log".into(), JsonValue::Array(meta_log));

        let mut refs = updated_meta
            .get("refs")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let mut ref_obj = BTreeMap::new();
        ref_obj.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));
        ref_obj.insert("type".into(), JsonValue::String(normalized_type));
        if let Some(min_k) = min_snapshots_to_keep {
            ref_obj.insert("min-snapshots-to-keep".into(), JsonValue::Int(min_k as i64));
        }
        if let Some(age_ms) = max_ref_age_ms {
            ref_obj.insert("max-ref-age-ms".into(), JsonValue::Int(age_ms));
        }
        refs.insert(ref_name.to_string(), JsonValue::Object(ref_obj));
        updated_meta.insert("refs".into(), JsonValue::Object(refs));

        if ref_name == "main" {
            updated_meta.insert("current-snapshot-id".into(), JsonValue::Int(snapshot_id));
            let mut snapshot_log = updated_meta
                .get("snapshot-log")
                .and_then(|v| v.as_array())
                .map(<[JsonValue]>::to_vec)
                .unwrap_or_default();
            let mut snap_log_entry = BTreeMap::new();
            snap_log_entry.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
            snap_log_entry.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));
            snapshot_log.push(JsonValue::Object(snap_log_entry));
            updated_meta.insert("snapshot-log".into(), JsonValue::Array(snapshot_log));
        }
        updated_meta.insert("last-updated-ms".into(), JsonValue::Int(ts_ms));

        let v2_semantics = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
        );
        let meta_dir = self.effective_local_metadata_dir(
            namespace,
            table,
            &existing_table.metadata_location,
        );
        let (new_metadata_val, fname, hint_bytes) = if v2_semantics {
            let next_ver = match next_replicated_metadata_version(
                Some(&existing_table.metadata_location),
                Some(&existing_table.metadata),
                None,
                cur_seq.saturating_add(1),
            ) {
                Ok(v) => v,
                Err(e) => return iceberg_error(500, "InternalServerError", e.to_string()),
            };
            updated_meta.insert("last-sequence-number".into(), JsonValue::Int(next_ver));
            (
                JsonValue::Object(updated_meta),
                format!("v{next_ver}.metadata.json"),
                next_ver.to_string(),
            )
        } else {
            let rev = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let fname = format!("v{cur_seq}-ref-{rev}.metadata.json");
            let hint = format!("{fname}\n");
            (JsonValue::Object(updated_meta), fname, hint)
        };
        let new_meta_path = meta_dir.join(&fname);
        let hint_path = meta_dir.join("version-hint.text");

        if let Err(e) = atomic_write_file(
            &new_meta_path,
            new_metadata_val.to_canonical_string().as_bytes(),
        ) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        if let Err(e) = atomic_write_file(&hint_path, hint_bytes.as_bytes()) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let new_metadata_location = new_meta_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace)
            && let Some(tbl_mut) = ns_mut.tables.get_mut(table)
        {
            tbl_mut.metadata_location = new_metadata_location.clone();
            tbl_mut.metadata = new_metadata_val.clone();
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (
            200,
            commit_table_result_json(&new_metadata_location, &new_metadata_val),
        )
    }

    /// Apache Iceberg v2 `remove-snapshot-ref` metadata update: delete a branch or tag ref from
    /// table metadata. Strictly refuses to remove the protected `"main"` branch!
    pub fn remove_snapshot_ref(
        &self,
        namespace: &str,
        table: &str,
        ref_name: &str,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(table) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ref_name(ref_name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if ref_name == "main" {
            return iceberg_error(
                400,
                "BadRequestException",
                "cannot remove protected Iceberg 'main' branch ref",
            );
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(existing_table) = ns_entry.tables.get(table) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{table}"),
            );
        };

        let JsonValue::Object(mut updated_meta) = existing_table.metadata.clone() else {
            return iceberg_error(
                500,
                "InternalServerError",
                "corrupt table metadata: root is not a JSON object",
            );
        };
        let mut refs = updated_meta
            .get("refs")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        if refs.remove(ref_name).is_none() {
            return iceberg_error(
                404,
                "NoSuchRefException",
                format!("Snapshot ref '{ref_name}' does not exist in table {namespace}.{table}"),
            );
        }

        let cur_seq = updated_meta
            .get("last-sequence-number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prev_updated_ms = updated_meta
            .get("last-updated-ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ts_ms = (now_unix_nanos() / 1_000_000) as i64;

        let mut meta_log = updated_meta
            .get("metadata-log")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let mut prev_log_entry = BTreeMap::new();
        prev_log_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
        prev_log_entry.insert(
            "metadata-file".into(),
            JsonValue::String(existing_table.metadata_location.clone()),
        );
        meta_log.push(JsonValue::Object(prev_log_entry));
        updated_meta.insert("metadata-log".into(), JsonValue::Array(meta_log));
        updated_meta.insert("refs".into(), JsonValue::Object(refs));
        updated_meta.insert("last-updated-ms".into(), JsonValue::Int(ts_ms));

        let v2_semantics = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
        );
        let meta_dir = self.effective_local_metadata_dir(
            namespace,
            table,
            &existing_table.metadata_location,
        );
        let (new_metadata_val, fname, hint_bytes) = if v2_semantics {
            let next_ver = match next_replicated_metadata_version(
                Some(&existing_table.metadata_location),
                Some(&existing_table.metadata),
                None,
                cur_seq.saturating_add(1),
            ) {
                Ok(v) => v,
                Err(e) => return iceberg_error(500, "InternalServerError", e.to_string()),
            };
            updated_meta.insert("last-sequence-number".into(), JsonValue::Int(next_ver));
            (
                JsonValue::Object(updated_meta),
                format!("v{next_ver}.metadata.json"),
                next_ver.to_string(),
            )
        } else {
            let rev = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let fname = format!("v{cur_seq}-ref-{rev}.metadata.json");
            let hint = format!("{fname}\n");
            (JsonValue::Object(updated_meta), fname, hint)
        };
        let new_meta_path = meta_dir.join(&fname);
        let hint_path = meta_dir.join("version-hint.text");

        if let Err(e) = atomic_write_file(
            &new_meta_path,
            new_metadata_val.to_canonical_string().as_bytes(),
        ) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        if let Err(e) = atomic_write_file(&hint_path, hint_bytes.as_bytes()) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let new_metadata_location = new_meta_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace)
            && let Some(tbl_mut) = ns_mut.tables.get_mut(table)
        {
            tbl_mut.metadata_location = new_metadata_location.clone();
            tbl_mut.metadata = new_metadata_val.clone();
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (
            200,
            commit_table_result_json(&new_metadata_location, &new_metadata_val),
        )
    }

    /// Iceberg v2 Time-Travel & Branch/Tag Resolution for a catalog table:
    /// resolves `AS OF SNAPSHOT <id>`, `AS OF VERSION '<branch_or_tag>'`, `AS OF TIMESTAMP <ms>`,
    /// or `Current` (`main`).
    pub fn resolve_snapshot_for_read(
        &self,
        namespace: &str,
        table: &str,
        target: &IcebergReadTarget,
    ) -> Result<IcebergResolvedSnapshot> {
        validate_iceberg_ident(namespace)?;
        validate_iceberg_ident(table)?;
        let guard = self.state.read().map_err(|_| {
            DbError::LockPoisoned("IcebergRestCatalog state lock poisoned".into())
        })?;
        let ns_entry = guard.namespaces.get(namespace).ok_or_else(|| {
            DbError::NotFound(format!("Iceberg namespace '{namespace}' does not exist"))
        })?;
        let tbl_entry = ns_entry.tables.get(table).ok_or_else(|| {
            DbError::NotFound(format!(
                "Iceberg table '{namespace}.{table}' does not exist"
            ))
        })?;
        resolve_snapshot_from_metadata(&tbl_entry.metadata, target)?.ok_or_else(|| {
            DbError::NotFound(format!(
                "Iceberg table '{namespace}.{table}' has no snapshots"
            ))
        })
    }

    /// Read a catalog-registered Iceberg v2 table at any Time-Travel or Branch/Tag target,
    /// automatically applying Position Deletes (`content = 1`) and Equality Deletes (`content = 2`).
    pub fn read_catalog_table_at_target(
        &self,
        namespace: &str,
        table: &str,
        allowed_local_dir: &Path,
        object_store: Option<&Arc<dyn ObjectStore>>,
        projected_columns: Option<&[String]>,
        target: &IcebergReadTarget,
    ) -> Result<ExternalRowSet> {
        validate_iceberg_ident(namespace)?;
        validate_iceberg_ident(table)?;
        let meta_loc = {
            let guard = self.state.read().map_err(|_| {
                DbError::LockPoisoned("IcebergRestCatalog state lock poisoned".into())
            })?;
            let ns_entry = guard.namespaces.get(namespace).ok_or_else(|| {
                DbError::NotFound(format!("Iceberg namespace '{namespace}' does not exist"))
            })?;
            let tbl_entry = ns_entry.tables.get(table).ok_or_else(|| {
                DbError::NotFound(format!(
                    "Iceberg table '{namespace}.{table}' does not exist"
                ))
            })?;
            tbl_entry.metadata_location.clone()
        };
        read_iceberg_table_at_target(
            &meta_loc,
            allowed_local_dir,
            object_store,
            projected_columns,
            target,
        )
    }

    /// CoW Branch Sync bridge helper (`CREATE BRANCH` / `MERGE BRANCH` -> Iceberg v2 `refs`):
    /// creates or fast-forwards an Iceberg v2 `"branch"` ref named `branch_name` on
    /// `(namespace, table)`.
    ///
    /// When `snapshot_id` is `None`, inherits the current snapshot of `source_ref` (default `"main"`),
    /// yielding a zero-copy Iceberg v2 branch pointing to the exact same snapshot!
    /// Returns `Ok(None)` if the table currently has no snapshots (no-op).
    pub fn sync_cow_branch_to_iceberg_ref(
        &self,
        namespace: &str,
        table: &str,
        branch_name: &str,
        source_ref: Option<&str>,
        snapshot_id: Option<i64>,
    ) -> Result<Option<i64>> {
        validate_iceberg_ident(namespace)?;
        validate_iceberg_ident(table)?;
        validate_iceberg_ref_name(branch_name)?;
        let target_snap = match snapshot_id {
            Some(id) => Some(id),
            None => {
                let src = source_ref.filter(|s| !s.is_empty()).unwrap_or("main");
                validate_iceberg_ref_name(src)?;
                let guard = self.state.read().map_err(|_| {
                    DbError::LockPoisoned("IcebergRestCatalog state lock poisoned".into())
                })?;
                let ns_entry = guard.namespaces.get(namespace).ok_or_else(|| {
                    DbError::NotFound(format!("Iceberg namespace '{namespace}' does not exist"))
                })?;
                let tbl_entry = ns_entry.tables.get(table).ok_or_else(|| {
                    DbError::NotFound(format!(
                        "Iceberg table '{namespace}.{table}' does not exist"
                    ))
                })?;
                extract_current_snapshot_id(&tbl_entry.metadata, src)
            }
        };
        let Some(snap_id) = target_snap else {
            return Ok(None);
        };
        let (status, resp) =
            self.set_snapshot_ref(namespace, table, branch_name, "branch", snap_id, None, None);
        if status == 200 {
            Ok(Some(snap_id))
        } else {
            let msg = resp
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("failed to sync CoW branch to Iceberg ref");
            Err(DbError::InvalidArgument(format!(
                "sync_cow_branch_to_iceberg_ref failed ({status}): {msg}"
            )))
        }
    }

    /// CoW Branch Sync bridge helper (`DROP BRANCH` -> Iceberg v2 `remove-snapshot-ref`):
    /// removes the Iceberg v2 ref `branch_name` on `(namespace, table)`.
    ///
    /// Strictly refuses to drop `"main"`. Returns `Ok(true)` if removed, `Ok(false)` if the
    /// namespace, table, or ref was not present (idempotent drop).
    pub fn sync_iceberg_ref_drop(
        &self,
        namespace: &str,
        table: &str,
        branch_name: &str,
    ) -> Result<bool> {
        validate_iceberg_ident(namespace)?;
        validate_iceberg_ident(table)?;
        validate_iceberg_ref_name(branch_name)?;
        if branch_name == "main" {
            return Err(DbError::InvalidArgument(
                "cannot drop protected Iceberg 'main' branch ref".into(),
            ));
        }
        let (status, resp) = self.remove_snapshot_ref(namespace, table, branch_name);
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => {
                let msg = resp
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("failed to drop Iceberg ref");
                Err(DbError::InvalidArgument(format!(
                    "sync_iceberg_ref_drop failed ({status}): {msg}"
                )))
            }
        }
    }

    /// `DELETE /v1/namespaces/{ns}/tables/{table}` — drop a table from the catalog (204 or 404).
    pub fn drop_table(&self, namespace: &str, name: &str) -> (u16, JsonValue) {
        self.drop_table_with_purge(namespace, name, false)
    }

    /// `DELETE /v1/{prefix}/namespaces/{ns}/tables/{table}?purgeRequested=true|false` —
    /// drop a table from the catalog and, when `purge_requested` is true, delete underlying
    /// local data files, manifests, manifest lists, metadata JSON files, and `version-hint.text`.
    /// Retry all pending table purges durably recorded in `catalog_state.json`.
    /// Serializes per pending-purge key via `in_flight_purges` so concurrent callers never
    /// run overlapping filesystem walks against the same entry.
    /// Returns `(completed_count, errors)`.
    pub fn retry_pending_purges(&self) -> (usize, Vec<String>) {
        enum PendingAction<'a> {
            Run {
                ns: String,
                name: String,
                entry: CatalogTableEntry,
                guard: InFlightPurgeGuard<'a>,
            },
            Wait(Arc<InFlightPurge>),
        }

        let mut all_errors = Vec::new();
        let (actions, state_snapshot, snapshot_gen) = {
            let guard = match self.state.read() {
                Ok(g) => g,
                Err(_) => return (0, vec!["catalog lock poisoned".into()]),
            };
            let mut in_flight = match self.in_flight_purges.lock() {
                Ok(m) => m,
                Err(_) => return (0, vec!["in-flight purge lock poisoned".into()]),
            };
            let mut actions = Vec::new();
            for (key, entry) in &guard.pending_purges {
                let Some((ns, name)) = split_pending_purge_key(key) else {
                    all_errors.push(format!("invalid pending purge key '{key}'"));
                    continue;
                };
                if let Some(existing) = in_flight.get(key) {
                    actions.push(PendingAction::Wait(Arc::clone(existing)));
                } else {
                    let inflight = Arc::new(InFlightPurge::new());
                    in_flight.insert(key.clone(), Arc::clone(&inflight));
                    actions.push(PendingAction::Run {
                        ns: ns.to_string(),
                        name: name.to_string(),
                        entry: entry.clone(),
                        guard: InFlightPurgeGuard::new(self, key.clone(), inflight),
                    });
                }
            }
            let snap_gen = self.state_generation.load(Ordering::Acquire);
            (actions, guard.clone(), snap_gen)
        };

        let mut completed = 0usize;
        for action in actions {
            match action {
                PendingAction::Run {
                    ns,
                    name,
                    entry,
                    guard,
                } => {
                    match self.execute_claimed_purge(
                        &ns,
                        &name,
                        &entry,
                        &state_snapshot,
                        snapshot_gen,
                        guard,
                    ) {
                        Ok(()) => completed += 1,
                        Err(msg) => all_errors.push(msg),
                    }
                }
                PendingAction::Wait(inflight) => match inflight.wait() {
                    Ok(()) => completed += 1,
                    Err(msg) => all_errors.push(msg),
                },
            }
        }
        (completed, all_errors)
    }

    fn execute_claimed_purge(
        &self,
        namespace: &str,
        name: &str,
        entry_to_purge: &CatalogTableEntry,
        state_snapshot: &CatalogState,
        snapshot_gen: u64,
        purge_guard: InFlightPurgeGuard<'_>,
    ) -> std::result::Result<(), String> {
        let errs = self.purge_local_table_files(
            namespace,
            name,
            entry_to_purge,
            state_snapshot,
            snapshot_gen,
        );
        if !errs.is_empty() {
            let msg = format!(
                "incomplete purge for {namespace}.{name}: {}",
                errs.join("; ")
            );
            purge_guard.finish(Err(msg.clone()));
            return Err(msg);
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                let msg = "catalog lock poisoned".to_string();
                purge_guard.finish(Err(msg.clone()));
                return Err(msg);
            }
        };
        if guard
            .pending_purges
            .get(&purge_guard.key)
            .is_some_and(|cur| catalog_entry_matches_purge(cur, entry_to_purge))
        {
            let mut cleared = guard.clone();
            cleared.pending_purges.remove(&purge_guard.key);
            let meta_dir = self.effective_local_metadata_dir(
                namespace,
                name,
                &entry_to_purge.metadata_location,
            );
            cleared
                .dropped_metadata_versions
                .remove(&self.deterministic_meta_dir_key(&meta_dir));
            if let Err(e) = self.persist_state(&cleared) {
                let msg = e.to_string();
                purge_guard.finish(Err(msg.clone()));
                return Err(msg);
            }
            *guard = cleared;
        }
        // Release the in-flight slot atomically while still holding `state.write()` so no
        // concurrent caller can observe a cleared pending entry while this purge is still running.
        purge_guard.finish(Ok(()));
        Ok(())
    }

    pub fn drop_table_with_purge(
        &self,
        namespace: &str,
        name: &str,
        purge_requested: bool,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }

        enum DropPurgeWork<'a> {
            Run {
                entry: CatalogTableEntry,
                guard: InFlightPurgeGuard<'a>,
            },
            Wait(Arc<InFlightPurge>),
        }

        let (work_items, state_snapshot, snapshot_gen) = {
            let mut guard = match self.state.write() {
                Ok(g) => g,
                Err(_) => {
                    return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
                }
            };
            let existing_entry = guard
                .namespaces
                .get(namespace)
                .and_then(|ns_entry| ns_entry.tables.get(name))
                .cloned();
            match existing_entry {
                None => {
                    let matching_pending: Vec<(String, CatalogTableEntry)> = if purge_requested {
                        guard
                            .pending_purges
                            .iter()
                            .filter(|(k, _)| pending_purge_key_matches(k, namespace, name))
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    } else {
                        Vec::new()
                    };
                    if !matching_pending.is_empty() {
                        for (_, pending_entry) in &matching_pending {
                            if table_has_remote_uri(pending_entry) {
                                return iceberg_error(
                                    501,
                                    "UnsupportedOperationException",
                                    format!(
                                        "purgeRequested=true is not supported for remote object-store location '{}'",
                                        pending_entry.table_location
                                    ),
                                );
                            }
                        }
                        let mut in_flight = match self.in_flight_purges.lock() {
                            Ok(m) => m,
                            Err(_) => {
                                return iceberg_error(
                                    500,
                                    "InternalServerError",
                                    "in-flight purge lock poisoned",
                                );
                            }
                        };
                        let mut items = Vec::with_capacity(matching_pending.len());
                        for (pp_key, pending_entry) in matching_pending {
                            if let Some(existing_inflight) = in_flight.get(&pp_key) {
                                items.push(DropPurgeWork::Wait(Arc::clone(existing_inflight)));
                            } else {
                                let inflight = Arc::new(InFlightPurge::new());
                                in_flight.insert(pp_key.clone(), Arc::clone(&inflight));
                                items.push(DropPurgeWork::Run {
                                    entry: pending_entry,
                                    guard: InFlightPurgeGuard::new(self, pp_key, inflight),
                                });
                            }
                        }
                        let snap_gen = self.state_generation.load(Ordering::Acquire);
                        (items, guard.clone(), snap_gen)
                    } else if !guard.namespaces.contains_key(namespace) {
                        return iceberg_error(
                            404,
                            "NoSuchNamespaceException",
                            format!("Namespace does not exist: {namespace}"),
                        );
                    } else {
                        return iceberg_error(
                            404,
                            "NoSuchTableException",
                            format!("Table does not exist: {namespace}.{name}"),
                        );
                    }
                }
                Some(removed_entry) => {
                    if purge_requested && table_has_remote_uri(&removed_entry) {
                        return iceberg_error(
                            501,
                            "UnsupportedOperationException",
                            format!(
                                "purgeRequested=true is not supported for remote object-store location '{}'; drop without purgeRequested=true and delete objects via the object store",
                                removed_entry.table_location
                            ),
                        );
                    }

                    let mut in_flight = if purge_requested {
                        match self.in_flight_purges.lock() {
                            Ok(m) => Some(m),
                            Err(_) => {
                                return iceberg_error(
                                    500,
                                    "InternalServerError",
                                    "in-flight purge lock poisoned",
                                );
                            }
                        }
                    } else {
                        None
                    };

                    let mut next = guard.clone();
                    if let Some(ns_mut) = next.namespaces.get_mut(namespace) {
                        ns_mut.tables.remove(name);
                    }
                    let claimed = if purge_requested {
                        let empty_map = HashMap::new();
                        let map_ref = in_flight.as_deref().unwrap_or(&empty_map);
                        let pp_key = allocate_pending_purge_key(
                            &next.pending_purges,
                            map_ref,
                            namespace,
                            name,
                        );
                        // Persist durable purge intent before releasing the lock or deleting any
                        // file so:
                        // (a) concurrent create/set-location at overlapping paths is refused with
                        //     409 by `table_overlaps_any`, without blocking unrelated catalog
                        //     reads/writes,
                        // (b) a crash mid-purge is retryable via `DELETE ...?purgeRequested=true`,
                        //     and
                        // (c) unique keys prevent concurrent purges of the same table name at
                        //     non-overlapping locations from overwriting or clearing each other.
                        next.pending_purges
                            .insert(pp_key.clone(), removed_entry.clone());
                        Some(pp_key)
                    } else {
                        let v2_semantics = crate::cluster::apply_level::apply_semantics_at_least(
                            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
                        );
                        if v2_semantics
                            && let Some(ver) = highest_replicated_metadata_version(
                                Some(&removed_entry.metadata_location),
                                Some(&removed_entry.metadata),
                            )
                        {
                            let meta_dir = self.effective_local_metadata_dir(
                                namespace,
                                name,
                                &removed_entry.metadata_location,
                            );
                            let key = self.deterministic_meta_dir_key(&meta_dir);
                            let cur = next
                                .dropped_metadata_versions
                                .get(&key)
                                .copied()
                                .unwrap_or(i64::MIN);
                            next.dropped_metadata_versions.insert(key, cur.max(ver));
                        }
                        None
                    };
                    if let Err(e) = self.persist_state(&next) {
                        return iceberg_error(500, "InternalServerError", e.to_string());
                    }
                    *guard = next;

                    if !purge_requested {
                        return (204, JsonValue::Null);
                    }
                    let pp_key = claimed.expect("purge_requested allocates a pending purge key");
                    let inflight = Arc::new(InFlightPurge::new());
                    in_flight
                        .as_mut()
                        .expect("purge_requested locks in_flight_purges")
                        .insert(pp_key.clone(), Arc::clone(&inflight));
                    let snap_gen = self.state_generation.load(Ordering::Acquire);
                    (
                        vec![DropPurgeWork::Run {
                            entry: removed_entry,
                            guard: InFlightPurgeGuard::new(self, pp_key, inflight),
                        }],
                        guard.clone(),
                        snap_gen,
                    )
                }
            }
        };

        let mut errors = Vec::new();
        for item in work_items {
            match item {
                DropPurgeWork::Run { entry, guard } => {
                    #[cfg(test)]
                    {
                        let hook = self
                            .after_persist_before_purge_hook
                            .lock()
                            .ok()
                            .and_then(|g| g.clone());
                        if let Some(cb) = hook {
                            cb();
                        }
                    }
                    // Run filesystem I/O outside the catalog write lock; `pending_purges` and
                    // `in_flight_purges` guarantee single-flight execution and block overlapping
                    // creates/moves until the purge finishes and is cleared.
                    if let Err(msg) = self.execute_claimed_purge(
                        namespace,
                        name,
                        &entry,
                        &state_snapshot,
                        snapshot_gen,
                        guard,
                    ) {
                        errors.push(msg);
                    }
                }
                DropPurgeWork::Wait(inflight) => {
                    #[cfg(test)]
                    {
                        let hook = self
                            .on_wait_inflight_purge_hook
                            .lock()
                            .ok()
                            .and_then(|g| g.clone());
                        if let Some(cb) = hook {
                            cb();
                        }
                    }
                    if let Err(msg) = inflight.wait() {
                        errors.push(msg);
                    }
                }
            }
        }

        if !errors.is_empty() {
            return iceberg_error(500, "InternalServerError", errors.join("; "));
        }
        (204, JsonValue::Null)
    }

    fn collect_protected_paths(
        &self,
        state: &CatalogState,
    ) -> (HashSet<PathBuf>, Vec<PathBuf>) {
        let mut protected_files = HashSet::new();
        let mut protected_dirs = Vec::new();
        let mut record_file = |raw: &str, table_dir_opt: Option<&Path>| {
            if let Some(p) = local_path_from_uri(raw) {
                let full = if p.is_absolute() {
                    p
                } else if let Some(td) = table_dir_opt {
                    td.join(p)
                } else {
                    p
                };
                protected_files.insert(canonicalize_best_effort(&full));
            }
        };
        for (ns, ns_entry) in &state.namespaces {
            for (tbl, other) in &ns_entry.tables {
                let td_opt = local_path_from_uri(&other.table_location);
                if let Some(ref td) = td_opt {
                    protected_dirs.push(canonicalize_best_effort(td));
                }
                let meta_dir =
                    self.effective_local_metadata_dir(ns, tbl, &other.metadata_location);
                protected_dirs.push(canonicalize_best_effort(&meta_dir));
                let default_meta = self.table_metadata_dir(ns, tbl);
                protected_dirs.push(canonicalize_best_effort(&default_meta));
                record_file(&other.metadata_location, td_opt.as_deref());
                if let Some(meta_log) =
                    other.metadata.get("metadata-log").and_then(|v| v.as_array())
                {
                    for item in meta_log {
                        if let Some(mf) = item.get("metadata-file").and_then(|v| v.as_str()) {
                            record_file(mf, td_opt.as_deref());
                        }
                    }
                }
                if let Some(snaps) = other.metadata.get("snapshots").and_then(|v| v.as_array()) {
                    for snap in snaps {
                        if let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str()) {
                            record_file(ml_uri, td_opt.as_deref());
                            if let Some(ml_path) = local_path_from_uri(ml_uri) {
                                let ml_full = if ml_path.is_absolute() {
                                    ml_path
                                } else if let Some(ref td) = td_opt {
                                    td.join(ml_path)
                                } else {
                                    continue;
                                };
                                if let Ok(ml_bytes) =
                                    read_file_bounded_nofollow(&ml_full, MAX_EXTERNAL_FILE_BYTES)
                                    && let Ok(ml_ocf) =
                                        decode_avro_ocf(&ml_bytes, MAX_EXTERNAL_CELL_BYTES)
                                {
                                    for ml_rec in &ml_ocf.records {
                                        if let Some(mf_uri) =
                                            ml_rec.get("manifest_path").and_then(|v| v.as_str())
                                        {
                                            record_file(mf_uri, td_opt.as_deref());
                                            if let Some(mf_path) = local_path_from_uri(mf_uri) {
                                                let mf_full = if mf_path.is_absolute() {
                                                    mf_path
                                                } else if let Some(ref td) = td_opt {
                                                    td.join(mf_path)
                                                } else {
                                                    continue;
                                                };
                                                if let Ok(mf_bytes) = read_file_bounded_nofollow(
                                                    &mf_full,
                                                    MAX_EXTERNAL_FILE_BYTES,
                                                ) && let Ok(mf_ocf) = decode_avro_ocf(
                                                    &mf_bytes,
                                                    MAX_EXTERNAL_CELL_BYTES,
                                                ) {
                                                    for mf_rec in &mf_ocf.records {
                                                        if let Some(df_uri) = mf_rec
                                                            .get("data_file")
                                                            .and_then(|df| df.get("file_path"))
                                                            .and_then(|v| v.as_str())
                                                        {
                                                            record_file(df_uri, td_opt.as_deref());
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        (protected_files, protected_dirs)
    }

    fn purge_local_table_files(
        &self,
        namespace: &str,
        name: &str,
        entry: &CatalogTableEntry,
        state: &CatalogState,
        snapshot_gen: u64,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        let mut protected = ProtectedPathTracker::new(self, state, snapshot_gen);

        let canon_cat = fs::canonicalize(&self.catalog_dir).ok();
        let canon_wh = fs::canonicalize(self.catalog_dir.join("warehouse")).ok();
        let is_safe_root = |dir: &Path| -> Option<PathBuf> {
            let md = fs::symlink_metadata(dir).ok()?;
            if md.file_type().is_symlink() || !md.is_dir() {
                return None;
            }
            let canon = fs::canonicalize(dir).ok()?;
            canon.parent()?;
            if canon_cat.as_ref().is_some_and(|c| c == &canon)
                || canon_wh.as_ref().is_some_and(|w| w == &canon)
            {
                return None;
            }
            Some(canon)
        };

        let table_dir_opt = local_path_from_uri(&entry.table_location);
        let explicit_meta_dir_opt = local_path_from_uri(&entry.metadata_location).and_then(|p| {
            p.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
        });
        let default_meta_dir = self.table_metadata_dir(namespace, name);
        let meta_dir = explicit_meta_dir_opt
            .clone()
            .unwrap_or_else(|| default_meta_dir.clone());
        let should_purge_default_meta = match (&explicit_meta_dir_opt, &table_dir_opt) {
            (None, _) => true,
            (Some(md), _)
                if canonicalize_best_effort(md) == canonicalize_best_effort(&default_meta_dir) =>
            {
                true
            }
            (_, Some(td)) => default_meta_dir
                .parent()
                .is_some_and(|p| locations_overlap(&td.to_string_lossy(), &p.to_string_lossy())),
            _ => false,
        };

        let mut allowed_roots: Vec<PathBuf> = Vec::new();
        if let Some(ref td) = table_dir_opt
            && let Some(c) = is_safe_root(td)
        {
            allowed_roots.push(c);
        }
        if let Some(c) = is_safe_root(&meta_dir) {
            allowed_roots.push(c);
        }
        if let Some(parent) = meta_dir.parent()
            && let Some(c) = is_safe_root(parent)
        {
            allowed_roots.push(c);
        }
        if should_purge_default_meta {
            if let Some(c) = is_safe_root(&default_meta_dir) {
                allowed_roots.push(c);
            }
            if let Some(parent) = default_meta_dir.parent()
                && let Some(c) = is_safe_root(parent)
            {
                allowed_roots.push(c);
            }
        }

        if allowed_roots.is_empty() {
            return errors;
        }

        let mut remove_regular_in_roots = |path: &Path| {
            let md = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e) => {
                    errors.push(format!("stat '{}': {e}", path.display()));
                    return;
                }
            };
            if md.file_type().is_symlink() || !md.is_file() {
                return;
            }
            let Some(parent) = path.parent() else {
                return;
            };
            let Ok(canon_parent) = fs::canonicalize(parent) else {
                return;
            };
            if !allowed_roots.iter().any(|r| canon_parent.starts_with(r)) {
                return;
            }
            let canon_file = match path.file_name() {
                Some(fname) => canon_parent.join(fname),
                None => return,
            };
            if protected.file_is_protected(&canon_file, &mut errors) {
                return;
            }
            if let Err(e) = fs::remove_file(path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(format!("remove file '{}': {e}", path.display()));
            }
        };

        let resolve_artifact = |raw_uri: &str| -> Option<PathBuf> {
            let p = local_path_from_uri(raw_uri)?;
            if p.is_absolute() {
                Some(p)
            } else {
                table_dir_opt.as_ref().map(|td| td.join(p))
            }
        };

        // 1. Walk metadata snapshots -> manifest-lists -> manifests -> data/delete files and remove them.
        if let Some(snaps) = entry.metadata.get("snapshots").and_then(|v| v.as_array()) {
            for snap in snaps {
                let Some(ml_uri) = snap.get("manifest-list").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let Some(ml_path) = resolve_artifact(ml_uri) {
                    if let Ok(ml_bytes) = read_file_bounded_nofollow(&ml_path, MAX_EXTERNAL_FILE_BYTES)
                        && let Ok(ml_ocf) = decode_avro_ocf(&ml_bytes, MAX_EXTERNAL_CELL_BYTES)
                    {
                        for ml_rec in &ml_ocf.records {
                            let Some(mf_uri) =
                                ml_rec.get("manifest_path").and_then(|v| v.as_str())
                            else {
                                continue;
                            };
                            if let Some(mf_path) = resolve_artifact(mf_uri) {
                                if let Ok(mf_bytes) =
                                    read_file_bounded_nofollow(&mf_path, MAX_EXTERNAL_FILE_BYTES)
                                    && let Ok(mf_ocf) =
                                        decode_avro_ocf(&mf_bytes, MAX_EXTERNAL_CELL_BYTES)
                                {
                                    for mf_rec in &mf_ocf.records {
                                        if let Some(df_uri) = mf_rec
                                            .get("data_file")
                                            .and_then(|df| df.get("file_path"))
                                            .and_then(|v| v.as_str())
                                            && let Some(df_path) = resolve_artifact(df_uri)
                                        {
                                            remove_regular_in_roots(&df_path);
                                        }
                                    }
                                }
                                remove_regular_in_roots(&mf_path);
                            }
                        }
                    }
                    remove_regular_in_roots(&ml_path);
                }
            }
        }

        // 2. Remove recorded metadata files and metadata-log entries.
        if let Some(mp) = local_path_from_uri(&entry.metadata_location) {
            remove_regular_in_roots(&mp);
        }
        if let Some(meta_log) = entry.metadata.get("metadata-log").and_then(|v| v.as_array()) {
            for item in meta_log {
                if let Some(mf) = item.get("metadata-file").and_then(|v| v.as_str())
                    && let Some(p) = resolve_artifact(mf)
                {
                    remove_regular_in_roots(&p);
                }
            }
        }

        // 3. Remove remaining data/ and metadata/ artifacts inside the table's directories
        // without following symlinks and without touching any directory overlapping another live table.
        if let Some(ref td) = table_dir_opt {
            purge_dir_no_follow(
                &td.join("data"),
                &allowed_roots,
                &mut protected,
                0,
                &mut errors,
            );
            purge_dir_no_follow(
                &td.join("metadata"),
                &allowed_roots,
                &mut protected,
                0,
                &mut errors,
            );
            if let Some(c) = is_safe_root(td)
                && !protected.dir_overlaps_protected(&c, &mut errors)
                && let Err(e) = fs::remove_dir(td)
                && !matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                )
            {
                errors.push(format!("remove dir '{}': {e}", td.display()));
            }
        }
        purge_dir_no_follow(
            &meta_dir,
            &allowed_roots,
            &mut protected,
            0,
            &mut errors,
        );
        if should_purge_default_meta {
            purge_dir_no_follow(
                &default_meta_dir,
                &allowed_roots,
                &mut protected,
                0,
                &mut errors,
            );
            if let Some(parent) = default_meta_dir.parent()
                && let Some(c) = is_safe_root(parent)
                && !protected.dir_overlaps_protected(&c, &mut errors)
                && let Err(e) = fs::remove_dir(parent)
                && !matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                )
            {
                errors.push(format!("remove dir '{}': {e}", parent.display()));
            }
        }

        errors
    }
}

fn purge_dir_no_follow(
    dir: &Path,
    allowed_roots: &[PathBuf],
    protected: &mut ProtectedPathTracker<'_>,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if depth > 16 {
        return;
    }
    let md = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("stat dir '{}': {e}", dir.display()));
            return;
        }
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return;
    }
    let Ok(canon_dir) = fs::canonicalize(dir) else {
        return;
    };
    if !allowed_roots.iter().any(|r| canon_dir.starts_with(r)) {
        return;
    }
    if protected.dir_overlaps_protected(&canon_dir, errors) {
        return;
    }
    let rd = match fs::read_dir(&canon_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("read dir '{}': {e}", canon_dir.display()));
            return;
        }
    };
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("read dir entry in '{}': {e}", canon_dir.display()));
                continue;
            }
        };
        let p = entry.path();
        let emd = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                errors.push(format!("stat '{}': {e}", p.display()));
                continue;
            }
        };
        if emd.file_type().is_symlink() {
            continue;
        }
        if emd.is_dir() {
            purge_dir_no_follow(&p, allowed_roots, protected, depth + 1, errors);
        } else if emd.is_file() {
            if protected.file_is_protected(&canonicalize_best_effort(&p), errors) {
                continue;
            }
            if let Err(e) = fs::remove_file(&p)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(format!("remove file '{}': {e}", p.display()));
            }
        }
    }
    if !protected.dir_overlaps_protected(&canon_dir, errors)
        && let Err(e) = fs::remove_dir(&canon_dir)
        && !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
        )
    {
        errors.push(format!("remove dir '{}': {e}", canon_dir.display()));
    }
}

// =============================================================================
// Part 2: Zero-Copy External Parquet & Iceberg v2 Federation
// =============================================================================

/// Validated external data location after strict SSRF & path-containment enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalLocation {
    /// Canonicalized local filesystem path strictly contained inside `allowed_local_dir`.
    LocalPath(PathBuf),
    /// Cloud object-store URI (`gs://` or `s3://`), strictly dispatched through the DB's `ObjectStore`.
    ObjectStoreUri { scheme: String, key: String },
}

fn validate_local_external_path(path: &Path, allowed_local_dir: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(DbError::InvalidArgument(
            "external local path cannot be empty".into(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DbError::InvalidArgument(
                "external path cannot contain '..' traversal".into(),
            ));
        }
    }
    let canon_allowed = fs::canonicalize(allowed_local_dir).map_err(|e| {
        DbError::InvalidArgument(format!(
            "allowed external directory '{}' is inaccessible: {e}",
            allowed_local_dir.display()
        ))
    })?;
    if !canon_allowed.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "allowed external path '{}' is not a directory",
            canon_allowed.display()
        )));
    }
    // Windows: never touch a network share or device path (opening one can connect to another
    // host) unless the allowed directory itself is on a share, which is then explicit.
    #[cfg(windows)]
    if crate::storage::iceberg::windows_network_or_device_path(path)
        && !crate::storage::iceberg::windows_network_or_device_path(allowed_local_dir)
        && !crate::storage::iceberg::windows_network_or_device_path(&canon_allowed)
    {
        return Err(DbError::InvalidArgument(format!(
            "external path '{}' is a network share or device path outside allowed directory '{}'",
            path.display(),
            canon_allowed.display()
        )));
    }
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canon_allowed.join(path)
    };

    // Inspect leaf directly via `symlink_metadata` so even dangling symlinks are rejected!
    match fs::symlink_metadata(&resolved) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(DbError::InvalidArgument(format!(
                    "external path '{}' cannot follow symlinks",
                    resolved.display()
                )));
            }
            let canon_target = fs::canonicalize(&resolved).map_err(DbError::Io)?;
            if !canon_target.starts_with(&canon_allowed) {
                return Err(DbError::InvalidArgument(format!(
                    "external path '{}' escapes allowed directory '{}'",
                    resolved.display(),
                    canon_allowed.display()
                )));
            }
            Ok(canon_target)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = resolved.parent().ok_or_else(|| {
                DbError::InvalidArgument("external path has no parent directory".into())
            })?;
            if !parent.exists() {
                return Err(DbError::InvalidArgument(format!(
                    "external path parent '{}' does not exist inside allowed directory '{}'",
                    parent.display(),
                    canon_allowed.display()
                )));
            }
            let canon_parent = fs::canonicalize(parent).map_err(DbError::Io)?;
            if !canon_parent.starts_with(&canon_allowed) {
                return Err(DbError::InvalidArgument(format!(
                    "external path '{}' is outside allowed directory '{}'",
                    resolved.display(),
                    canon_allowed.display()
                )));
            }
            let fname = resolved
                .file_name()
                .ok_or_else(|| DbError::InvalidArgument("external path missing filename".into()))?;
            Ok(canon_parent.join(fname))
        }
        Err(e) => Err(DbError::Io(e)),
    }
}

/// Strictly validate an external Parquet/Iceberg location against SSRF, scheme smuggling,
/// path traversal (`..`), and symlink escapes outside `allowed_local_dir`.
///
/// - Rejects null bytes, control chars, `http://`, `https://`, `ftp://`, `gopher://`, and any
///   non-allowlisted URI scheme.
/// - Accepts `gs://...` and `s3://...` strictly as `ExternalLocation::ObjectStoreUri`.
/// - Accepts local paths and `file:///...` ONLY if canonicalized path stays strictly inside
///   canonicalized `allowed_local_dir`.
pub fn validate_external_location(
    location: &str,
    allowed_local_dir: &Path,
) -> Result<ExternalLocation> {
    reject_control_and_nul(location, "external location")?;
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(
            "external location cannot be empty".into(),
        ));
    }

    if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
        let scheme = raw_scheme.to_ascii_lowercase();
        match scheme.as_str() {
            "gs" | "s3" => {
                if rest.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty object-store key in '{trimmed}'"
                    )));
                }
                if rest.contains('\\')
                    || rest.split('/').any(|seg| seg == "..")
                {
                    return Err(DbError::InvalidArgument(format!(
                        "unsafe object-store URI '{trimmed}': path traversal forbidden"
                    )));
                }
                let key = rest.trim_start_matches('/').to_string();
                if key.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty object-store key in '{trimmed}'"
                    )));
                }
                return Ok(ExternalLocation::ObjectStoreUri { scheme, key });
            }
            "file" => {
                if !rest.starts_with('/') {
                    return Err(DbError::InvalidArgument(format!(
                        "file:// external location must have an empty host and absolute path: '{trimmed}'"
                    )));
                }
                let local = crate::storage::iceberg::file_uri_local_path(rest);
                let canon = validate_local_external_path(Path::new(local), allowed_local_dir)?;
                return Ok(ExternalLocation::LocalPath(canon));
            }
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "forbidden or unsupported external URI scheme '{raw_scheme}://' (SSRF protection)"
                )));
            }
        }
    }

    // Reject scheme-without-slashes smuggling (e.g. `http:169.254.169.254`, `file:/etc/passwd`).
    let lower = trimmed.to_ascii_lowercase();
    for blocked in ["http:", "https:", "ftp:", "ftps:", "gopher:", "file:", "data:", "javascript:"] {
        if lower.starts_with(blocked) {
            return Err(DbError::InvalidArgument(format!(
                "forbidden external URI scheme in '{trimmed}'"
            )));
        }
    }

    let canon = validate_local_external_path(Path::new(trimmed), allowed_local_dir)?;
    Ok(ExternalLocation::LocalPath(canon))
}

/// Supported external zero-copy table federation engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalTableEngine {
    Parquet,
    Iceberg,
}

impl ExternalTableEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExternalTableEngine::Parquet => "parquet",
            ExternalTableEngine::Iceberg => "iceberg",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "parquet" => Ok(ExternalTableEngine::Parquet),
            "iceberg" => Ok(ExternalTableEngine::Iceberg),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported external table engine '{other}' (expected Parquet or Iceberg)"
            ))),
        }
    }
}

/// Persisted external table metadata entry (`CREATE EXTERNAL TABLE ... ENGINE = Parquet|Iceberg(...)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalTableDef {
    pub name: String,
    pub engine: ExternalTableEngine,
    pub location: String,
    pub created_ns: u64,
}

impl ExternalTableDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "engine".into(),
            JsonValue::String(self.engine.as_str().into()),
        );
        m.insert("location".into(), JsonValue::String(self.location.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("external table def missing name".into()))?
            .to_string();
        validate_iceberg_ident(&name)?;
        let engine_s = v
            .get("engine")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("external table def missing engine".into()))?;
        let engine = ExternalTableEngine::parse(engine_s)?;
        let location = v
            .get("location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("external table def missing location".into()))?
            .to_string();
        reject_control_and_nul(&location, "external table location")?;
        let created_ns = v
            .get("created_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);
        Ok(Self {
            name,
            engine,
            location,
            created_ns,
        })
    }
}

/// Crash-safe persistent registry of external Parquet & Iceberg v2 tables (`<data_dir>/external_tables.json`).
pub struct ExternalTableRegistry {
    state_path: PathBuf,
    tables: RwLock<BTreeMap<String, ExternalTableDef>>,
}

impl ExternalTableRegistry {
    /// Open or initialize `<data_dir>/external_tables.json`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        ensure_non_symlink_dir(dir)?;
        let state_path = dir.join("external_tables.json");
        let mut tables = BTreeMap::new();
        if state_path.exists() {
            let raw = read_file_bounded_nofollow(&state_path, MAX_EXTERNAL_FILE_BYTES)?;
            let text = std::str::from_utf8(&raw).map_err(|e| {
                DbError::Corruption(format!("external_tables.json UTF-8 error: {e}"))
            })?;
            let parsed = json::parse(text)?;
            if let Some(arr) = parsed.get("tables").and_then(|v| v.as_array()) {
                for item in arr {
                    let def = ExternalTableDef::from_json(item)?;
                    tables.insert(def.name.to_ascii_lowercase(), def);
                }
            }
        }
        Ok(Self {
            state_path,
            tables: RwLock::new(tables),
        })
    }

    fn persist_locked(&self, map: &BTreeMap<String, ExternalTableDef>) -> Result<()> {
        let arr: Vec<JsonValue> = map.values().map(ExternalTableDef::to_json).collect();
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("tables".into(), JsonValue::Array(arr));
        let serialized = JsonValue::Object(root).to_canonical_string();
        atomic_write_file(&self.state_path, serialized.as_bytes())
    }

    /// Register a new external Parquet or Iceberg table after validating identifier, reserved-name
    /// isolation, and strict location security (`validate_external_location`).
    pub fn register(
        &self,
        name: &str,
        engine: ExternalTableEngine,
        location: &str,
        allowed_local_dir: &Path,
    ) -> Result<ExternalTableDef> {
        validate_iceberg_ident(name)?;
        if is_reserved_table_name(name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot shadow reserved built-in table '{name}'"
            )));
        }
        let _ = validate_external_location(location, allowed_local_dir)?;
        let key = name.to_ascii_lowercase();
        let mut guard = self.tables.write().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        if guard.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "external table '{name}' already exists"
            )));
        }
        let def = ExternalTableDef {
            name: name.to_string(),
            engine,
            location: location.to_string(),
            created_ns: now_unix_nanos(),
        };
        let mut next = guard.clone();
        next.insert(key, def.clone());
        self.persist_locked(&next)?;
        *guard = next;
        Ok(def)
    }

    /// Drop an external table registration. Returns `Ok(true)` if removed, `Ok(false)` if absent.
    pub fn drop(&self, name: &str) -> Result<bool> {
        validate_iceberg_ident(name)?;
        let key = name.to_ascii_lowercase();
        let mut guard = self.tables.write().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        if !guard.contains_key(&key) {
            return Ok(false);
        }
        let mut next = guard.clone();
        next.remove(&key);
        self.persist_locked(&next)?;
        *guard = next;
        Ok(true)
    }

    /// Look up an external table definition by name (case-insensitive).
    pub fn get(&self, name: &str) -> Result<Option<ExternalTableDef>> {
        let key = name.trim().to_ascii_lowercase();
        let guard = self.tables.read().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        Ok(guard.get(&key).cloned())
    }

    /// List all registered external tables in deterministic sorted order.
    pub fn list(&self) -> Result<Vec<ExternalTableDef>> {
        let guard = self.tables.read().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        Ok(guard.values().cloned().collect())
    }
}

// =============================================================================
// Official Apache Parquet Reader with Columnar Projection Pushdown & Zip-Bomb Caps
// =============================================================================

fn format_decimal128(val: i128, scale: i8) -> String {
    if scale == 0 {
        return val.to_string();
    }
    if scale < 0 {
        let zeros = (-scale) as usize;
        return format!("{val}{}", "0".repeat(zeros));
    }
    let neg = val < 0;
    let digits = val.unsigned_abs().to_string();
    let s = scale as usize;
    if digits.len() <= s {
        format!(
            "{}0.{}{}",
            if neg { "-" } else { "" },
            "0".repeat(s - digits.len()),
            digits
        )
    } else {
        let split = digits.len() - s;
        format!(
            "{}{}.{}",
            if neg { "-" } else { "" },
            &digits[..split],
            &digits[split..]
        )
    }
}

fn arrow_cell_to_json(
    array: &dyn Array,
    row_idx: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<JsonValue> {
    let charge = |acc: &mut usize, delta: usize| -> Result<()> {
        *acc = acc.saturating_add(delta);
        if *acc > max_cell_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "external Parquet scan exceeded {max_cell_bytes} byte decompressed cell budget (zip-bomb protection)"
            )));
        }
        Ok(())
    };

    if array.is_null(row_idx) {
        charge(cell_bytes_acc, 1)?;
        return Ok(JsonValue::Null);
    }

    match array.data_type() {
        DataType::Null => {
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Null)
        }
        DataType::Boolean => {
            let a = array
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(|| DbError::Codec("Arrow BooleanArray downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Bool(a.value(row_idx)))
        }
        DataType::Int8 => {
            let a = array
                .as_any()
                .downcast_ref::<Int8Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int16 => {
            let a = array
                .as_any()
                .downcast_ref::<Int16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int32 => {
            let a = array
                .as_any()
                .downcast_ref::<Int32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int64 => {
            let a = array
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::UInt8 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt8Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt16 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt16Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt32 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt64 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt64Array downcast failed".into()))?;
            let v = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        DataType::Float16 => {
            let a = array
                .as_any()
                .downcast_ref::<Float16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float16Array downcast failed".into()))?;
            let f = a.value(row_idx).to_f64();
            charge(cell_bytes_acc, 2)?;
            if f.is_finite() {
                Ok(JsonValue::Float(f))
            } else {
                Ok(JsonValue::Null)
            }
        }
        DataType::Float32 => {
            let a = array
                .as_any()
                .downcast_ref::<Float32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float32Array downcast failed".into()))?;
            let f = a.value(row_idx) as f64;
            charge(cell_bytes_acc, 4)?;
            if f.is_finite() {
                Ok(JsonValue::Float(f))
            } else {
                Ok(JsonValue::Null)
            }
        }
        DataType::Float64 => {
            let a = array
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float64Array downcast failed".into()))?;
            let f = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if f.is_finite() {
                Ok(JsonValue::Float(f))
            } else {
                Ok(JsonValue::Null)
            }
        }
        DataType::Utf8 => {
            let a = array
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::LargeUtf8 => {
            let a = array
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeStringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Utf8View => {
            let a = array
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringViewArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Binary => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::LargeBinary => {
            let a = array
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::BinaryView => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryViewArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::FixedSizeBinary(_) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::Timestamp(unit, _) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .ok_or_else(|| DbError::Codec("TimestampSecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampNanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Date32 => {
            let a = array
                .as_any()
                .downcast_ref::<Date32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Date64 => {
            let a = array
                .as_any()
                .downcast_ref::<Date64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::Time32(unit) => {
            charge(cell_bytes_acc, 4)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<Time32SecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32SecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<Time32MillisecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32MillisecondArray downcast failed".into()))?
                    .value(row_idx),
                _ => {
                    return Err(DbError::Codec(format!(
                        "unexpected Time32 unit {unit:?}"
                    )));
                }
            };
            Ok(JsonValue::Int(v as i64))
        }
        DataType::Time64(unit) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<Time64MicrosecondArray>()
                    .ok_or_else(|| DbError::Codec("Time64MicrosecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<Time64NanosecondArray>()
                    .ok_or_else(|| DbError::Codec("Time64NanosecondArray downcast failed".into()))?
                    .value(row_idx),
                _ => {
                    return Err(DbError::Codec(format!(
                        "unexpected Time64 unit {unit:?}"
                    )));
                }
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Decimal128(_, scale) => {
            let a = array
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec("Arrow Decimal128Array downcast failed".into()))?;
            let raw = a.value(row_idx);
            if *scale == 0
                && let Ok(i) = i64::try_from(raw)
            {
                charge(cell_bytes_acc, 16)?;
                return Ok(JsonValue::Int(i));
            }
            let formatted = format_decimal128(raw, *scale);
            charge(cell_bytes_acc, formatted.len().max(16))?;
            Ok(JsonValue::String(formatted))
        }
        DataType::List(_) => {
            let a = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| DbError::Codec("Arrow ListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::LargeList(_) => {
            let a = array
                .as_any()
                .downcast_ref::<LargeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::FixedSizeList(_, _) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::Struct(fields) => {
            let a = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| DbError::Codec("Arrow StructArray downcast failed".into()))?;
            let mut m = BTreeMap::new();
            for (fi, field) in fields.iter().enumerate() {
                let val = arrow_cell_to_json(
                    a.column(fi).as_ref(),
                    row_idx,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                m.insert(field.name().clone(), val);
            }
            Ok(JsonValue::Object(m))
        }
        DataType::Map(_, _) if !legacy => {
            let a = array
                .as_any()
                .downcast_ref::<MapArray>()
                .ok_or_else(|| DbError::Codec("Arrow MapArray downcast failed".into()))?;
            let entries = a.value(row_idx);
            if entries.num_columns() < 2 {
                return Err(DbError::Codec(
                    "Arrow MapArray entries struct missing key/value columns".into(),
                ));
            }
            let keys = entries.column(0);
            let vals = entries.column(1);
            let mut m = BTreeMap::new();
            if entries.is_empty() {
                charge(cell_bytes_acc, 1)?;
            }
            for i in 0..entries.len() {
                if entries.is_null(i) {
                    charge(cell_bytes_acc, 1)?;
                    continue;
                }
                let key_val = arrow_cell_to_json(
                    keys.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                let key_str = match key_val {
                    JsonValue::String(s) => s,
                    JsonValue::Int(n) => n.to_string(),
                    JsonValue::UInt(n) => n.to_string(),
                    JsonValue::Float(f) => f.to_string(),
                    JsonValue::Bool(b) => b.to_string(),
                    JsonValue::Null => "null".to_string(),
                    other => other.to_canonical_string(),
                };
                let val = arrow_cell_to_json(
                    vals.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                m.insert(key_str, val);
            }
            Ok(JsonValue::Object(m))
        }
        other => Err(DbError::Codec(format!(
            "unsupported Parquet/Arrow column data type '{other}'"
        ))),
    }
}

fn append_record_batch_rows_named(
    batch: &RecordBatch,
    col_names: &[Option<&str>],
    out_rows: &mut Vec<BTreeMap<String, JsonValue>>,
    max_rows: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<()> {
    let num_rows = batch.num_rows();
    if out_rows.len().saturating_add(num_rows) > max_rows {
        return Err(DbError::PayloadTooLarge(format!(
            "external Parquet scan exceeded {max_rows} row limit"
        )));
    }
    for r in 0..num_rows {
        let mut row_map = BTreeMap::new();
        for (ci, col_opt) in col_names.iter().enumerate() {
            let Some(col_name) = col_opt else {
                continue;
            };
            let val = arrow_cell_to_json(
                batch.column(ci).as_ref(),
                r,
                cell_bytes_acc,
                max_cell_bytes,
                legacy,
            )?;
            row_map.insert((*col_name).to_string(), val);
        }
        out_rows.push(row_map);
    }
    Ok(())
}

fn extract_parquet_root_field_ids(
    arrow_schema: &arrow_schema::Schema,
    parquet_schema: &parquet::schema::types::SchemaDescriptor,
) -> Vec<Option<i32>> {
    let pq_root_fields = parquet_schema.root_schema().get_fields();
    arrow_schema
        .fields()
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            f.metadata()
                .get(PARQUET_FIELD_ID_META_KEY)
                .and_then(|s| s.parse::<i32>().ok())
                .or_else(|| {
                    pq_root_fields.get(idx).and_then(|pf| {
                        let bi = pf.get_basic_info();
                        if bi.has_id() {
                            Some(bi.id())
                        } else {
                            None
                        }
                    })
                })
        })
        .collect()
}

fn read_parquet_source_to_rows_bounded<T: ChunkReader + 'static>(
    source: T,
    projected_columns: Option<&[String]>,
    allow_missing_projected: bool,
    max_rows: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<ExternalRowSet> {
    read_parquet_source_to_rows_with_field_ids(
        source,
        projected_columns,
        None,
        allow_missing_projected,
        max_rows,
        cell_bytes_acc,
        max_cell_bytes,
        legacy,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_parquet_source_to_rows_with_field_ids<T: ChunkReader + 'static>(
    source: T,
    projected_columns: Option<&[String]>,
    field_id_to_name: Option<&HashMap<i32, String>>,
    allow_missing_projected: bool,
    max_rows: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<ExternalRowSet> {
    let mut builder = ParquetRecordBatchReaderBuilder::try_new(source)
        .map_err(|e| DbError::Corruption(format!("Parquet reader open failed: {e}")))?;

    // Fast O(1) footer pre-check before decompressing any row group.
    let declared_rows = builder.metadata().file_metadata().num_rows();
    if declared_rows > 0 && usize::try_from(declared_rows).is_ok_and(|n| n > max_rows)
        || (declared_rows > 0 && usize::try_from(declared_rows).is_err())
    {
        return Err(DbError::PayloadTooLarge(format!(
            "Parquet file declares {declared_rows} rows, exceeding {max_rows} row limit"
        )));
    }

    let arrow_schema = builder.schema().clone();
    let pq_field_ids = extract_parquet_root_field_ids(&arrow_schema, builder.parquet_schema());
    // Iceberg v2 field-ID resolution: resolve columns by `PARQUET:field_id` first when present,
    // falling back to physical Parquet column name ONLY when `PARQUET:field_id` is absent!
    let logical_names: Vec<Option<String>> = arrow_schema
        .fields()
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            if let Some(id_map) = field_id_to_name
                && !id_map.is_empty()
                && let Some(fid) = pq_field_ids.get(idx).copied().flatten()
            {
                return id_map.get(&fid).cloned();
            }
            Some(f.name().clone())
        })
        .collect();

    let mut missing_projected: Vec<String> = Vec::new();
    let mut selected_physical_indices: Option<Vec<usize>> = None;
    let output_columns: Vec<String> = if let Some(proj) = projected_columns {
        let mut root_indices: Vec<usize> = Vec::new();
        let mut ordered_cols: Vec<String> = Vec::new();
        for wanted in proj {
            let found = logical_names
                .iter()
                .enumerate()
                .find_map(|(idx, opt)| opt.as_deref().filter(|n| *n == wanted).map(|n| (idx, n)))
                .or_else(|| {
                    logical_names.iter().enumerate().find_map(|(idx, opt)| {
                        opt.as_deref()
                            .filter(|n| n.eq_ignore_ascii_case(wanted))
                            .map(|n| (idx, n))
                    })
                });
            if let Some((idx, resolved_name)) = found {
                if !root_indices.contains(&idx) {
                    root_indices.push(idx);
                }
                if !ordered_cols.iter().any(|c| c == resolved_name) {
                    ordered_cols.push(resolved_name.to_string());
                }
            } else if allow_missing_projected {
                if !ordered_cols.iter().any(|c| c == wanted) {
                    ordered_cols.push(wanted.clone());
                    missing_projected.push(wanted.clone());
                }
            } else {
                return Err(DbError::InvalidArgument(format!(
                    "projected column '{wanted}' not found in Parquet schema"
                )));
            }
        }
        if proj.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if root_indices.is_empty() {
            // All requested columns were schema-evolved columns absent from this older file.
            let num_rows = declared_rows.max(0) as usize;
            if num_rows > max_rows {
                return Err(DbError::PayloadTooLarge(format!(
                    "external Parquet scan exceeded {max_rows} row limit"
                )));
            }
            let mut rows = Vec::with_capacity(num_rows);
            for _ in 0..num_rows {
                let mut m = BTreeMap::new();
                for col in &ordered_cols {
                    *cell_bytes_acc = cell_bytes_acc.saturating_add(1);
                    if *cell_bytes_acc > max_cell_bytes {
                        return Err(DbError::PayloadTooLarge(format!(
                            "external Parquet scan exceeded {max_cell_bytes} byte decompressed cell budget"
                        )));
                    }
                    m.insert(col.clone(), JsonValue::Null);
                }
                rows.push(m);
            }
            return Ok((ordered_cols, rows));
        }
        let mut sorted_indices = root_indices.clone();
        sorted_indices.sort_unstable();
        sorted_indices.dedup();
        let mask = ProjectionMask::roots(builder.parquet_schema(), sorted_indices.clone());
        builder = builder.with_projection(mask);
        selected_physical_indices = Some(sorted_indices);
        ordered_cols
    } else {
        logical_names.iter().filter_map(|o| o.clone()).collect()
    };

    // Pre-screen Parquet footer uncompressed size and dynamically size batches so a small
    // Zstd-compressed Parquet file with giant repeated strings/blobs cannot OOM a single batch!
    let mut total_uncompressed_bytes: u64 = 0;
    let mut total_meta_rows: u64 = 0;
    for rg in builder.metadata().row_groups() {
        total_uncompressed_bytes =
            total_uncompressed_bytes.saturating_add(rg.total_byte_size().max(0) as u64);
        total_meta_rows = total_meta_rows.saturating_add(rg.num_rows().max(0) as u64);
    }
    if projected_columns.is_none()
        && max_cell_bytes >= 64 * 1024
        && total_uncompressed_bytes > (max_cell_bytes as u64).saturating_mul(4)
    {
        return Err(DbError::PayloadTooLarge(format!(
            "external Parquet uncompressed footprint ({total_uncompressed_bytes} B) exceeds safety budget"
        )));
    }
    let avg_row_bytes = total_uncompressed_bytes
        .checked_div(total_meta_rows)
        .map_or(64, |v| v.max(1) as usize);
    let safe_batch_rows = ((4 * 1024 * 1024) / avg_row_bytes).clamp(32, PARQUET_READ_BATCH_ROWS);

    let batch_col_names: Vec<Option<&str>> = match &selected_physical_indices {
        Some(indices) => indices
            .iter()
            .map(|&idx| logical_names.get(idx).and_then(|o| o.as_deref()))
            .collect(),
        None => logical_names.iter().map(|o| o.as_deref()).collect(),
    };

    let reader = builder
        .with_batch_size(safe_batch_rows)
        .build()
        .map_err(|e| DbError::Corruption(format!("Parquet batch reader build failed: {e}")))?;

    let mut rows = Vec::new();
    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::Corruption(format!("Parquet batch decode failed: {e}")))?;
        let start_idx = rows.len();
        append_record_batch_rows_named(
            &batch,
            &batch_col_names,
            &mut rows,
            max_rows,
            cell_bytes_acc,
            max_cell_bytes,
            legacy,
        )?;
        if !missing_projected.is_empty() {
            for row in &mut rows[start_idx..] {
                for col in &missing_projected {
                    row.insert(col.clone(), JsonValue::Null);
                }
            }
        }
    }

    Ok((output_columns, rows))
}

/// Read an Apache Parquet byte buffer into `(column_names, row_maps)` with optional zero-copy
/// columnar projection pushdown (`ProjectionMask::roots`), enforcing `MAX_EXTERNAL_FILE_BYTES`,
/// `MAX_EXTERNAL_ROWS`, and `MAX_EXTERNAL_CELL_BYTES`.
pub fn read_parquet_bytes_to_rows(
    bytes: &[u8],
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    if (bytes.len() as u64) > MAX_EXTERNAL_FILE_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "Parquet payload {} bytes exceeds {MAX_EXTERNAL_FILE_BYTES} byte limit",
            bytes.len()
        )));
    }
    read_parquet_bytes_to_rows_bounded(
        bytes,
        projected_columns,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
    )
}

/// Bounded variant of [`read_parquet_bytes_to_rows`] accepting explicit row & cell-byte caps.
pub fn read_parquet_bytes_to_rows_bounded(
    bytes: &[u8],
    projected_columns: Option<&[String]>,
    max_rows: usize,
    max_cell_bytes: usize,
) -> Result<ExternalRowSet> {
    let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
    let mut cell_bytes_acc = 0usize;
    read_parquet_source_to_rows_bounded(
        Bytes::copy_from_slice(bytes),
        projected_columns,
        false,
        max_rows,
        &mut cell_bytes_acc,
        max_cell_bytes,
        legacy,
    )
}

/// Read a local Apache Parquet file directly via OS `File` `ChunkReader` with optional
/// `ProjectionMask::roots` columnar pushdown, enforcing strict confinement inside
/// `allowed_local_dir`, `O_NOFOLLOW`, `MAX_EXTERNAL_FILE_BYTES`, `MAX_EXTERNAL_ROWS`, and
/// `MAX_EXTERNAL_CELL_BYTES`.
pub fn read_parquet_file_to_rows(
    path: impl AsRef<Path>,
    allowed_local_dir: &Path,
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    read_parquet_file_to_rows_bounded(
        path,
        allowed_local_dir,
        projected_columns,
        MAX_EXTERNAL_FILE_BYTES,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
    )
}

/// Bounded variant of [`read_parquet_file_to_rows`] accepting explicit file/row/cell caps.
pub fn read_parquet_file_to_rows_bounded(
    path: impl AsRef<Path>,
    allowed_local_dir: &Path,
    projected_columns: Option<&[String]>,
    max_file_bytes: u64,
    max_rows: usize,
    max_cell_bytes: usize,
) -> Result<ExternalRowSet> {
    let safe_path = validate_local_external_path(path.as_ref(), allowed_local_dir)?;
    let file = open_read_nofollow(&safe_path)?;
    let file_len = file.metadata().map_err(DbError::Io)?.len();
    if file_len > max_file_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "Parquet file '{}' size {file_len} bytes exceeds {max_file_bytes} byte limit",
            safe_path.display()
        )));
    }
    let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
    let mut cell_bytes_acc = 0usize;
    read_parquet_source_to_rows_bounded(
        file,
        projected_columns,
        false,
        max_rows,
        &mut cell_bytes_acc,
        max_cell_bytes,
        legacy,
    )
}

// =============================================================================
// Zero-Crate Pure-Rust Binary Apache Avro OCF 1.11.1 Reader (`Obj\x01`)
// =============================================================================

fn avro_read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len_i64 = decode_i64(data, pos)?;
    if len_i64 < 0 {
        return Err(DbError::Corruption(format!(
            "negative Avro byte/string length {len_i64}"
        )));
    }
    let len = usize::try_from(len_i64)
        .map_err(|_| DbError::Corruption("Avro byte length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("Avro slice offset overflow".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF in Avro bytes/string".into()));
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn avro_read_string(data: &[u8], pos: &mut usize) -> Result<String> {
    let bytes = avro_read_bytes(data, pos)?;
    std::str::from_utf8(bytes)
        .map(|s| s.to_string())
        .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in Avro string: {e}")))
}

fn collect_avro_named_types(
    schema: &JsonValue,
    enclosing_ns: Option<&str>,
    out: &mut BTreeMap<String, JsonValue>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_AVRO_DEPTH {
        return Err(DbError::Corruption("Avro schema nesting exceeds depth cap".into()));
    }
    match schema {
        JsonValue::Array(branches) => {
            for b in branches {
                collect_avro_named_types(b, enclosing_ns, out, depth + 1)?;
            }
        }
        JsonValue::Object(obj) => {
            if let Some(ty) = obj.get("type").and_then(|v| v.as_str()) {
                match ty {
                    "record" => {
                        let ns = obj
                            .get("namespace")
                            .and_then(|v| v.as_str())
                            .or(enclosing_ns);
                        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
                            out.insert(name.to_string(), schema.clone());
                            if let Some(ns_str) = ns
                                && !name.contains('.')
                                && !ns_str.is_empty()
                            {
                                out.insert(format!("{ns_str}.{name}"), schema.clone());
                            }
                        }
                        if let Some(fields) = obj.get("fields").and_then(|v| v.as_array()) {
                            for f in fields {
                                if let Some(ft) = f.get("type") {
                                    collect_avro_named_types(ft, ns, out, depth + 1)?;
                                }
                            }
                        }
                    }
                    "enum" | "fixed" => {
                        let ns = obj
                            .get("namespace")
                            .and_then(|v| v.as_str())
                            .or(enclosing_ns);
                        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
                            out.insert(name.to_string(), schema.clone());
                            if let Some(ns_str) = ns
                                && !name.contains('.')
                                && !ns_str.is_empty()
                            {
                                out.insert(format!("{ns_str}.{name}"), schema.clone());
                            }
                        }
                    }
                    "array" => {
                        if let Some(items) = obj.get("items") {
                            collect_avro_named_types(items, enclosing_ns, out, depth + 1)?;
                        }
                    }
                    "map" => {
                        if let Some(values) = obj.get("values") {
                            collect_avro_named_types(values, enclosing_ns, out, depth + 1)?;
                        }
                    }
                    _ => {}
                }
            } else if let Some(inner) = obj.get("type") {
                collect_avro_named_types(inner, enclosing_ns, out, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Cumulative allocation guardrail across all recursive `decode_avro_datum` calls
/// (blocks zero-byte amplification zip-bombs such as `array<null>` or nested empty records!).
struct AvroDecodeBudget {
    remaining_nodes: usize,
    remaining_bytes: usize,
}

impl AvroDecodeBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            remaining_nodes: 2_000_000,
            remaining_bytes: max_bytes.max(64 * 1024),
        }
    }

    #[inline]
    fn charge_node(&mut self, approx_bytes: usize) -> Result<()> {
        if self.remaining_nodes == 0 {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF cumulative decoded node count exceeds safety cap".into(),
            ));
        }
        self.remaining_nodes -= 1;
        let cost = approx_bytes.max(1);
        if cost > self.remaining_bytes {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF cumulative decoded memory exceeds safety cap".into(),
            ));
        }
        self.remaining_bytes -= cost;
        Ok(())
    }
}

fn decode_avro_datum(
    data: &[u8],
    pos: &mut usize,
    schema: &JsonValue,
    named_types: &BTreeMap<String, JsonValue>,
    depth: usize,
    budget: &mut AvroDecodeBudget,
) -> Result<JsonValue> {
    if depth > MAX_AVRO_DEPTH {
        return Err(DbError::Corruption("Avro datum nesting exceeds depth cap".into()));
    }
    budget.charge_node(16)?;
    match schema {
        JsonValue::String(ty) => match ty.as_str() {
            "null" => Ok(JsonValue::Null),
            "boolean" => {
                if *pos >= data.len() {
                    return Err(DbError::Corruption("unexpected EOF in Avro boolean".into()));
                }
                let b = data[*pos];
                *pos += 1;
                match b {
                    0 => Ok(JsonValue::Bool(false)),
                    1 => Ok(JsonValue::Bool(true)),
                    _ => Err(DbError::Corruption(format!("invalid Avro boolean byte {b}"))),
                }
            }
            "int" => {
                let v = decode_i64(data, pos)?;
                if v < i32::MIN as i64 || v > i32::MAX as i64 {
                    return Err(DbError::Corruption(format!("Avro int out of range: {v}")));
                }
                Ok(JsonValue::Int(v))
            }
            "long" => Ok(JsonValue::Int(decode_i64(data, pos)?)),
            "float" => {
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| DbError::Corruption("Avro float offset overflow".into()))?;
                if end > data.len() {
                    return Err(DbError::Corruption("unexpected EOF in Avro float".into()));
                }
                let arr: [u8; 4] = data[*pos..end]
                    .try_into()
                    .map_err(|_| DbError::Corruption("Avro float slice mismatch".into()))?;
                *pos = end;
                let f = f32::from_le_bytes(arr) as f64;
                Ok(if f.is_finite() {
                    JsonValue::Float(f)
                } else {
                    JsonValue::Null
                })
            }
            "double" => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| DbError::Corruption("Avro double offset overflow".into()))?;
                if end > data.len() {
                    return Err(DbError::Corruption("unexpected EOF in Avro double".into()));
                }
                let arr: [u8; 8] = data[*pos..end]
                    .try_into()
                    .map_err(|_| DbError::Corruption("Avro double slice mismatch".into()))?;
                *pos = end;
                let f = f64::from_le_bytes(arr);
                Ok(if f.is_finite() {
                    JsonValue::Float(f)
                } else {
                    JsonValue::Null
                })
            }
            "string" => {
                let s = avro_read_string(data, pos)?;
                budget.charge_node(s.len())?;
                Ok(JsonValue::String(s))
            }
            "bytes" => {
                let b = avro_read_bytes(data, pos)?;
                budget.charge_node(b.len().saturating_mul(2))?;
                Ok(JsonValue::String(base64_encode(b)))
            }
            named => {
                let target = named_types.get(named).ok_or_else(|| {
                    DbError::Corruption(format!("unknown Avro schema type '{named}'"))
                })?;
                decode_avro_datum(data, pos, target, named_types, depth + 1, budget)
            }
        },
        JsonValue::Array(branches) => {
            let idx = decode_i64(data, pos)?;
            if idx < 0 || (idx as usize) >= branches.len() {
                return Err(DbError::Corruption(format!(
                    "Avro union branch index {idx} out of bounds (len {})",
                    branches.len()
                )));
            }
            decode_avro_datum(
                data,
                pos,
                &branches[idx as usize],
                named_types,
                depth + 1,
                budget,
            )
        }
        JsonValue::Object(obj) => {
            let Some(ty_val) = obj.get("type") else {
                return Err(DbError::Corruption("Avro schema object missing 'type'".into()));
            };
            let Some(ty) = ty_val.as_str() else {
                return decode_avro_datum(data, pos, ty_val, named_types, depth + 1, budget);
            };
            match ty {
                "record" => {
                    let fields = obj
                        .get("fields")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            DbError::Corruption("Avro record schema missing 'fields'".into())
                        })?;
                    let mut record = BTreeMap::new();
                    for f in fields {
                        let fname = f
                            .get("name")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                DbError::Corruption("Avro record field missing 'name'".into())
                            })?;
                        let ftype = f.get("type").ok_or_else(|| {
                            DbError::Corruption("Avro record field missing 'type'".into())
                        })?;
                        let val =
                            decode_avro_datum(data, pos, ftype, named_types, depth + 1, budget)?;
                        record.insert(fname.to_string(), val);
                    }
                    Ok(JsonValue::Object(record))
                }
                "enum" => {
                    let symbols = obj
                        .get("symbols")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            DbError::Corruption("Avro enum schema missing 'symbols'".into())
                        })?;
                    let idx = decode_i64(data, pos)?;
                    if idx < 0 || (idx as usize) >= symbols.len() {
                        return Err(DbError::Corruption(format!(
                            "Avro enum index {idx} out of range"
                        )));
                    }
                    let sym = symbols[idx as usize]
                        .as_str()
                        .ok_or_else(|| DbError::Corruption("Avro enum symbol not string".into()))?;
                    Ok(JsonValue::String(sym.to_string()))
                }
                "fixed" => {
                    let sz_u64 = obj
                        .get("size")
                        .and_then(|v| v.as_u64())
                        .ok_or_else(|| {
                            DbError::Corruption("Avro fixed schema missing 'size'".into())
                        })?;
                    let sz = usize::try_from(sz_u64)
                        .map_err(|_| DbError::Corruption("Avro fixed size overflow".into()))?;
                    let end = pos
                        .checked_add(sz)
                        .ok_or_else(|| DbError::Corruption("Avro fixed offset overflow".into()))?;
                    if end > data.len() {
                        return Err(DbError::Corruption("unexpected EOF in Avro fixed".into()));
                    }
                    let slice = &data[*pos..end];
                    *pos = end;
                    budget.charge_node(slice.len().saturating_mul(2))?;
                    Ok(JsonValue::String(base64_encode(slice)))
                }
                "array" => {
                    let items_schema = obj.get("items").ok_or_else(|| {
                        DbError::Corruption("Avro array schema missing 'items'".into())
                    })?;
                    let mut items = Vec::new();
                    loop {
                        let raw_count = decode_i64(data, pos)?;
                        if raw_count == 0 {
                            break;
                        }
                        let count = if raw_count < 0 {
                            let c = raw_count
                                .checked_neg()
                                .ok_or_else(|| DbError::Corruption("Avro array count overflow".into()))?;
                            let _byte_size = decode_i64(data, pos)?;
                            c as usize
                        } else {
                            raw_count as usize
                        };
                        if items.len().saturating_add(count) > MAX_AVRO_COLLECTION_ELEMS
                            || count > budget.remaining_nodes
                        {
                            return Err(DbError::PayloadTooLarge(
                                "Avro array element count exceeds safety cap".into(),
                            ));
                        }
                        for _ in 0..count {
                            items.push(decode_avro_datum(
                                data,
                                pos,
                                items_schema,
                                named_types,
                                depth + 1,
                                budget,
                            )?);
                        }
                    }
                    Ok(JsonValue::Array(items))
                }
                "map" => {
                    let vals_schema = obj.get("values").ok_or_else(|| {
                        DbError::Corruption("Avro map schema missing 'values'".into())
                    })?;
                    let mut map = BTreeMap::new();
                    loop {
                        let raw_count = decode_i64(data, pos)?;
                        if raw_count == 0 {
                            break;
                        }
                        let count = if raw_count < 0 {
                            let c = raw_count
                                .checked_neg()
                                .ok_or_else(|| DbError::Corruption("Avro map count overflow".into()))?;
                            let _byte_size = decode_i64(data, pos)?;
                            c as usize
                        } else {
                            raw_count as usize
                        };
                        if map.len().saturating_add(count) > MAX_AVRO_COLLECTION_ELEMS
                            || count > budget.remaining_nodes
                        {
                            return Err(DbError::PayloadTooLarge(
                                "Avro map entry count exceeds safety cap".into(),
                            ));
                        }
                        for _ in 0..count {
                            let k = avro_read_string(data, pos)?;
                            budget.charge_node(k.len())?;
                            let v = decode_avro_datum(
                                data,
                                pos,
                                vals_schema,
                                named_types,
                                depth + 1,
                                budget,
                            )?;
                            map.insert(k, v);
                        }
                    }
                    Ok(JsonValue::Object(map))
                }
                primitive => decode_avro_datum(
                    data,
                    pos,
                    &JsonValue::String(primitive.to_string()),
                    named_types,
                    depth + 1,
                    budget,
                ),
            }
        }
        _ => Err(DbError::Corruption("invalid Avro schema node".into())),
    }
}

/// Decoded Apache Avro OCF file header metadata and records.
#[derive(Debug, Clone)]
pub struct AvroOcfFile {
    pub metadata: BTreeMap<String, Vec<u8>>,
    pub records: Vec<JsonValue>,
}

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn decode_avro_snappy_block(raw_block: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if raw_block.len() < 4 {
        return Err(DbError::Corruption(
            "Avro OCF snappy block too short for trailing CRC32".into(),
        ));
    }
    let crc_offset = raw_block.len() - 4;
    let expected_crc = u32::from_be_bytes([
        raw_block[crc_offset],
        raw_block[crc_offset + 1],
        raw_block[crc_offset + 2],
        raw_block[crc_offset + 3],
    ]);
    let data = &raw_block[..crc_offset];

    // Decode leading unsigned varint uncompressed length.
    let mut pos = 0usize;
    let mut uncomp_len_u64 = 0u64;
    let mut shift = 0u32;
    loop {
        if pos >= data.len() || shift > 28 {
            return Err(DbError::Corruption(
                "Avro OCF snappy block has malformed uncompressed length varint".into(),
            ));
        }
        let b = data[pos];
        pos += 1;
        uncomp_len_u64 |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    let uncompressed_len = usize::try_from(uncomp_len_u64)
        .map_err(|_| DbError::PayloadTooLarge("Avro OCF snappy length overflow".into()))?;
    if uncompressed_len > max_out {
        return Err(DbError::PayloadTooLarge(format!(
            "Avro OCF snappy payload ({uncompressed_len} bytes) exceeds {max_out} byte cap"
        )));
    }

    let mut out = Vec::with_capacity(uncompressed_len.min(16 * 1024 * 1024));
    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                let len_code = (tag >> 2) as usize;
                let lit_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let extra = len_code - 59;
                    if pos.checked_add(extra).is_none_or(|end| end > data.len()) {
                        return Err(DbError::Corruption(
                            "Avro OCF snappy truncated literal length".into(),
                        ));
                    }
                    let mut v = 0usize;
                    for (i, &b) in data[pos..pos + extra].iter().enumerate() {
                        v |= (b as usize) << (8 * i);
                    }
                    pos += extra;
                    v.checked_add(1).ok_or_else(|| {
                        DbError::Corruption("Avro OCF snappy literal length overflow".into())
                    })?
                };
                if pos.checked_add(lit_len).is_none_or(|end| end > data.len()) {
                    return Err(DbError::Corruption(
                        "Avro OCF snappy truncated literal payload".into(),
                    ));
                }
                if out
                    .len()
                    .checked_add(lit_len)
                    .is_none_or(|n| n > uncompressed_len)
                {
                    return Err(DbError::Corruption(
                        "Avro OCF snappy literal exceeds declared uncompressed length".into(),
                    ));
                }
                out.extend_from_slice(&data[pos..pos + lit_len]);
                pos += lit_len;
            }
            tag_type => {
                let (copy_len, offset) = match tag_type {
                    1 => {
                        if pos >= data.len() {
                            return Err(DbError::Corruption(
                                "Avro OCF snappy truncated 1-byte copy offset".into(),
                            ));
                        }
                        let len = (((tag >> 2) & 0x07) as usize) + 4;
                        let off = (((tag as usize) & 0xe0) << 3) | (data[pos] as usize);
                        pos += 1;
                        (len, off)
                    }
                    2 => {
                        if pos.checked_add(2).is_none_or(|end| end > data.len()) {
                            return Err(DbError::Corruption(
                                "Avro OCF snappy truncated 2-byte copy offset".into(),
                            ));
                        }
                        let len = ((tag >> 2) as usize) + 1;
                        let off = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
                        pos += 2;
                        (len, off)
                    }
                    3 => {
                        if pos.checked_add(4).is_none_or(|end| end > data.len()) {
                            return Err(DbError::Corruption(
                                "Avro OCF snappy truncated 4-byte copy offset".into(),
                            ));
                        }
                        let len = ((tag >> 2) as usize) + 1;
                        let off = u32::from_le_bytes([
                            data[pos],
                            data[pos + 1],
                            data[pos + 2],
                            data[pos + 3],
                        ]) as usize;
                        pos += 4;
                        (len, off)
                    }
                    _ => unreachable!(),
                };
                if offset == 0 || offset > out.len() {
                    return Err(DbError::Corruption(
                        "Avro OCF snappy copy offset out of bounds".into(),
                    ));
                }
                if out
                    .len()
                    .checked_add(copy_len)
                    .is_none_or(|n| n > uncompressed_len)
                {
                    return Err(DbError::Corruption(
                        "Avro OCF snappy copy exceeds declared uncompressed length".into(),
                    ));
                }
                for _ in 0..copy_len {
                    let b = out[out.len() - offset];
                    out.push(b);
                }
            }
        }
    }
    if out.len() != uncompressed_len {
        return Err(DbError::Corruption(format!(
            "Avro OCF snappy decoded length {} does not match header {}",
            out.len(),
            uncompressed_len
        )));
    }
    let actual_crc = ieee_crc32(&out);
    if actual_crc != expected_crc {
        return Err(DbError::Corruption(format!(
            "Avro OCF snappy CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    Ok(out)
}

/// Pure-Rust binary Apache Avro Object Container File (OCF 1.11.1, `Obj\x01`) decoder.
///
/// Validates `Obj\x01` magic, parses header metadata map (`avro.schema`, `avro.codec`),
/// verifies every block's trailing 16-byte sync marker, supports `"null"`, `"deflate"`,
/// `"snappy"`, and `"zstandard"` codecs with bounded decompression, and decodes every
/// datum using the embedded Avro schema.
pub fn decode_avro_ocf(bytes: &[u8], max_decompressed_bytes: usize) -> Result<AvroOcfFile> {
    if bytes.len() < 20 || &bytes[0..4] != b"Obj\x01" {
        return Err(DbError::Corruption(
            "invalid Avro OCF file: missing 'Obj\\x01' magic header".into(),
        ));
    }
    let mut pos = 4usize;

    // 1. Parse file header metadata map (`map<bytes>`).
    let mut metadata: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    loop {
        let raw_count = decode_i64(bytes, &mut pos)?;
        if raw_count == 0 {
            break;
        }
        let count = if raw_count < 0 {
            let c = raw_count
                .checked_neg()
                .ok_or_else(|| DbError::Corruption("Avro header map count overflow".into()))?;
            let _block_bytes = decode_i64(bytes, &mut pos)?;
            c as usize
        } else {
            raw_count as usize
        };
        if metadata.len().saturating_add(count) > MAX_AVRO_HEADER_ENTRIES {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF header metadata entry count exceeds limit".into(),
            ));
        }
        for _ in 0..count {
            let key = avro_read_string(bytes, &mut pos)?;
            let val = avro_read_bytes(bytes, &mut pos)?.to_vec();
            metadata.insert(key, val);
        }
    }

    // 2. Read 16-byte sync marker.
    if pos.checked_add(16).is_none_or(|end| end > bytes.len()) {
        return Err(DbError::Corruption(
            "truncated Avro OCF header: missing 16-byte sync marker".into(),
        ));
    }
    let mut header_sync = [0u8; 16];
    header_sync.copy_from_slice(&bytes[pos..pos + 16]);
    pos += 16;

    // 3. Parse embedded `avro.schema` & `avro.codec`.
    let schema_bytes = metadata
        .get("avro.schema")
        .ok_or_else(|| DbError::Corruption("Avro OCF header missing 'avro.schema'".into()))?;
    let schema_str = std::str::from_utf8(schema_bytes)
        .map_err(|e| DbError::Corruption(format!("Avro OCF schema UTF-8 error: {e}")))?;
    let schema = json::parse(schema_str)?;
    let mut named_types = BTreeMap::new();
    collect_avro_named_types(&schema, None, &mut named_types, 0)?;

    let codec = metadata
        .get("avro.codec")
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("null");

    // 4. Decode all data blocks until EOF, verifying 16-byte sync marker on every block.
    let mut records = Vec::new();
    let mut total_decompressed = 0usize;
    let mut budget = AvroDecodeBudget::new(max_decompressed_bytes);
    while pos < bytes.len() {
        let obj_count_i64 = decode_i64(bytes, &mut pos)?;
        let block_len_i64 = decode_i64(bytes, &mut pos)?;
        if obj_count_i64 < 0 || block_len_i64 < 0 {
            return Err(DbError::Corruption(
                "negative Avro OCF block object count or byte length".into(),
            ));
        }
        let obj_count = usize::try_from(obj_count_i64)
            .map_err(|_| DbError::Corruption("Avro OCF object count overflow".into()))?;
        let block_len = usize::try_from(block_len_i64)
            .map_err(|_| DbError::Corruption("Avro OCF block length overflow".into()))?;
        if records.len().saturating_add(obj_count) > MAX_AVRO_RECORDS {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF record count exceeds safety cap".into(),
            ));
        }
        let payload_end = pos
            .checked_add(block_len)
            .ok_or_else(|| DbError::Corruption("Avro OCF block offset overflow".into()))?;
        let sync_end = payload_end
            .checked_add(16)
            .ok_or_else(|| DbError::Corruption("Avro OCF sync offset overflow".into()))?;
        if sync_end > bytes.len() {
            return Err(DbError::Corruption(
                "truncated Avro OCF data block or missing sync marker".into(),
            ));
        }
        let raw_block = &bytes[pos..payload_end];
        let block_sync = &bytes[payload_end..sync_end];
        if block_sync != header_sync {
            return Err(DbError::Corruption(
                "Avro OCF block sync marker mismatch".into(),
            ));
        }
        pos = sync_end;

        let decompressed_owned: Vec<u8>;
        let block_slice: &[u8] = match codec {
            "null" => {
                total_decompressed = total_decompressed.saturating_add(raw_block.len());
                if total_decompressed > max_decompressed_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Avro OCF decoded payload exceeds {max_decompressed_bytes} byte cap"
                    )));
                }
                raw_block
            }
            "deflate" => {
                let remaining_cap = max_decompressed_bytes.saturating_sub(total_decompressed);
                let decoder = flate2::read::DeflateDecoder::new(raw_block);
                let mut buf = Vec::new();
                decoder
                    .take((remaining_cap as u64).saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|e| {
                        DbError::Corruption(format!("Avro OCF deflate decode error: {e}"))
                    })?;
                if buf.len() > remaining_cap {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Avro OCF deflate payload exceeds {max_decompressed_bytes} byte cap"
                    )));
                }
                total_decompressed = total_decompressed.saturating_add(buf.len());
                decompressed_owned = buf;
                &decompressed_owned
            }
            "snappy" => {
                let remaining_cap = max_decompressed_bytes.saturating_sub(total_decompressed);
                let buf = decode_avro_snappy_block(raw_block, remaining_cap)?;
                total_decompressed = total_decompressed.saturating_add(buf.len());
                decompressed_owned = buf;
                &decompressed_owned
            }
            "zstandard" | "zstd" => {
                let remaining_cap = max_decompressed_bytes.saturating_sub(total_decompressed);
                let decoder = zstd::stream::read::Decoder::new(raw_block).map_err(|e| {
                    DbError::Corruption(format!("Avro OCF zstandard init error: {e}"))
                })?;
                let mut buf = Vec::new();
                decoder
                    .take((remaining_cap as u64).saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|e| {
                        DbError::Corruption(format!("Avro OCF zstandard decode error: {e}"))
                    })?;
                if buf.len() > remaining_cap {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Avro OCF zstandard payload exceeds {max_decompressed_bytes} byte cap"
                    )));
                }
                total_decompressed = total_decompressed.saturating_add(buf.len());
                decompressed_owned = buf;
                &decompressed_owned
            }
            other => {
                return Err(DbError::Codec(format!(
                    "unsupported Avro OCF codec '{other}'"
                )));
            }
        };

        let mut bpos = 0usize;
        for _ in 0..obj_count {
            let rec =
                decode_avro_datum(block_slice, &mut bpos, &schema, &named_types, 0, &mut budget)?;
            records.push(rec);
        }
    }

    Ok(AvroOcfFile { metadata, records })
}

// =============================================================================
// Zero-Copy Apache Iceberg v2 Table Reader (Local FS & ObjectStore)
// =============================================================================

#[derive(Clone)]
enum IcebergSource {
    Local {
        table_root: PathBuf,
        allowed_local_dir: PathBuf,
    },
    Remote {
        scheme: String,
        // Retain the bucket while validating references and matching deletes.
        table_prefix: String,
        bucket_prefix: String,
        store: Arc<dyn ObjectStore>,
    },
}

fn parse_metadata_version_num_legacy(fname: &str) -> Option<i64> {
    let rest = fname.strip_prefix('v')?.strip_suffix(".metadata.json")?;
    rest.parse::<i64>().ok()
}

fn resolve_local_iceberg_metadata_path(
    target: &Path,
    allowed_local_dir: &Path,
    legacy: bool,
) -> Result<(PathBuf, PathBuf)> {
    let md = fs::symlink_metadata(target).map_err(DbError::Io)?;
    if md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg target '{}'",
            target.display()
        )));
    }
    if md.is_file() {
        let meta_dir = target
            .parent()
            .ok_or_else(|| DbError::InvalidArgument("metadata file has no parent".into()))?;
        let table_root = if meta_dir.file_name().and_then(|n| n.to_str()) == Some("metadata") {
            meta_dir.parent().unwrap_or(meta_dir).to_path_buf()
        } else {
            meta_dir.to_path_buf()
        };
        let safe_root = validate_local_external_path(&table_root, allowed_local_dir)?;
        return Ok((safe_root, target.to_path_buf()));
    }

    let meta_dir = validate_local_external_path(&target.join("metadata"), allowed_local_dir)?;
    let hint_path = meta_dir.join("version-hint.text");
    let hint_bytes = if hint_path.try_exists()? {
        let safe_hint = validate_local_external_path(&hint_path, allowed_local_dir)?;
        Some(read_file_bounded_nofollow(&safe_hint, 4096)?)
    } else {
        None
    };
    let hint = hint_bytes.as_deref().map(std::str::from_utf8).transpose()
        .map_err(|e| DbError::Corruption(format!("version-hint.text UTF-8 error: {e}")))?;
    if let Some(name) = crate::storage::iceberg::latest_iceberg_metadata_name(
        hint, |name| Ok(meta_dir.join(name).try_exists()?),
    )? {
        let candidate = validate_local_external_path(&meta_dir.join(name), allowed_local_dir)?;
        return Ok((target.to_path_buf(), candidate));
    }

    if legacy {
        // Pre-level-3 (v1.13.2): prefer highest `v{N}.metadata.json`, else lexicographical max.
        let mut best_num: Option<(i64, PathBuf)> = None;
        let mut best_lex: Option<(String, PathBuf)> = None;
        for entry in fs::read_dir(&meta_dir).map_err(DbError::Io)? {
            let entry = entry.map_err(DbError::Io)?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.ends_with(".metadata.json") {
                continue;
            }
            let candidate = validate_local_external_path(&entry.path(), allowed_local_dir)?;
            if let Some(num) = parse_metadata_version_num_legacy(&fname) {
                if best_num.as_ref().is_none_or(|(b, _)| num > *b) {
                    best_num = Some((num, candidate));
                }
            } else if best_lex.as_ref().is_none_or(|(b, _)| fname > *b) {
                best_lex = Some((fname, candidate));
            }
        }
        if let Some(p) = best_num
            .map(|(_, p)| p)
            .or_else(|| best_lex.map(|(_, p)| p))
        {
            return Ok((target.to_path_buf(), p));
        }
    } else {
        // Fallback: pick latest metadata file in `metadata/` using shared writer/reader ordering.
        let mut candidates: HashMap<String, PathBuf> = HashMap::new();
        for entry in fs::read_dir(&meta_dir).map_err(DbError::Io)? {
            let entry = entry.map_err(DbError::Io)?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || !fname.ends_with(".metadata.json") {
                continue;
            }
            let candidate = validate_local_external_path(&entry.path(), allowed_local_dir)?;
            candidates.insert(fname, candidate);
        }
        if let Some(best_name) =
            crate::storage::iceberg::pick_latest_metadata_filename(candidates.keys().cloned())
            && let Some(p) = candidates.remove(&best_name)
        {
            return Ok((target.to_path_buf(), p));
        }
    }
    Err(DbError::NotFound(format!(
        "no Iceberg metadata.json found under '{}'",
        meta_dir.display()
    )))
}

fn collapse_remote_object_key(raw: &str) -> String {
    raw.split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn normalize_lexical_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => out.push(pre.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        let Some(parent) = cur.parent() else {
            break;
        };
        tail.push(name.to_os_string());
        cur = parent;
        if let Ok(mut canon_anc) = fs::canonicalize(cur) {
            for seg in tail.into_iter().rev() {
                canon_anc.push(seg);
            }
            return normalize_lexical_path(&canon_anc);
        }
    }
    normalize_lexical_path(path)
}

fn resolve_remote_iceberg_metadata_key(
    store: &Arc<dyn ObjectStore>,
    key: &str,
    legacy: bool,
) -> Result<(String, String)> {
    let trimmed = collapse_remote_object_key(key.trim_matches('/'));
    if trimmed.ends_with(".metadata.json") {
        let prefix = if let Some((p, _)) = trimmed.rsplit_once("/metadata/") {
            p.to_string()
        } else if trimmed.starts_with("metadata/") {
            String::new()
        } else {
            trimmed
                .rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default()
        };
        return Ok((prefix, trimmed));
    }
    let hint_key = format!("{trimmed}/metadata/version-hint.text");
    let hint_bytes = match store.get_bounded(&hint_key, 4096) {
        Ok(bytes) => Some(bytes),
        Err(DbError::NotFound(_)) => None,
        Err(err) => return Err(err),
    };
    let hint = hint_bytes.as_deref().and_then(|raw| std::str::from_utf8(raw).ok());
    if let Some(name) = crate::storage::iceberg::latest_iceberg_metadata_name(
        hint, |name| store.exists(&format!("{trimmed}/metadata/{name}")),
    )? {
        let key = format!("{trimmed}/metadata/{name}");
        return Ok((trimmed, key));
    }
    let meta_prefix = format!("{trimmed}/metadata/");
    let keys = store.list(&meta_prefix)?;
    if legacy {
        let mut best_num: Option<(i64, String)> = None;
        let mut best_lex: Option<String> = None;
        for k in keys {
            if !k.ends_with(".metadata.json") {
                continue;
            }
            let fname = k.rsplit('/').next().unwrap_or(&k);
            if let Some(num) = parse_metadata_version_num_legacy(fname) {
                if best_num.as_ref().is_none_or(|(b, _)| num > *b) {
                    best_num = Some((num, k));
                }
            } else if best_lex.as_ref().is_none_or(|b| k > *b) {
                best_lex = Some(k);
            }
        }
        if let Some(meta_key) = best_num.map(|(_, k)| k).or(best_lex) {
            return Ok((trimmed.to_string(), meta_key));
        }
    } else {
        let trimmed_meta_prefix = meta_prefix.trim_start_matches('/');
        let mut candidates: HashMap<String, String> = HashMap::new();
        for k in keys {
            if !k.ends_with(".metadata.json") {
                continue;
            }
            let clean = k.trim_start_matches('/');
            let Some(fname) = clean.strip_prefix(trimmed_meta_prefix) else {
                continue;
            };
            if fname.is_empty() || fname.starts_with('.') || fname.contains('/') {
                continue;
            }
            candidates.insert(fname.to_string(), k);
        }
        if let Some(best_name) =
            crate::storage::iceberg::pick_latest_metadata_filename(candidates.keys().cloned())
            && let Some(meta_key) = candidates.remove(&best_name)
        {
            return Ok((trimmed.to_string(), meta_key));
        }
    }
    Err(DbError::NotFound(format!(
        "no Iceberg metadata.json found under object-store prefix '{meta_prefix}'"
    )))
}

impl IcebergSource {
    /// Produce a canonical match key for Iceberg v2 Position Delete `file_path` equality matching:
    /// - For `Local`: resolves case-insensitive `file://` / `file://localhost`, anchors relative
    ///   paths to `table_root`, collapses duplicate slashes, and canonicalizes symlinked parent
    ///   directories (e.g. `/tmp` vs `/private/tmp`), falling back to lexical normalization.
    ///   On Windows a network share or device path is only normalized lexically, never opened,
    ///   unless the table itself is on a share.
    /// - For `Remote`: strips case-insensitive `s3://`, `s3a://`, `s3n://`, `gs://`, anchors
    ///   relative paths to `table_prefix`, collapses duplicate slashes, and compares object keys.
    fn canonical_delete_match_key(&self, uri: &str) -> String {
        let trimmed = uri.trim();
        match self {
            IcebergSource::Local { table_root, .. } => {
                let stripped = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://")
                {
                    let rest = &trimmed[7..];
                    if rest.len() >= 9
                        && rest[..9].eq_ignore_ascii_case("localhost")
                        && rest.as_bytes().get(9) == Some(&b'/')
                    {
                        &rest[9..]
                    } else {
                        rest
                    }
                } else {
                    trimmed
                };
                let stripped = crate::storage::iceberg::file_uri_local_path(stripped);
                let canon_root = fs::canonicalize(table_root)
                    .unwrap_or_else(|_| normalize_lexical_path(table_root));
                let raw_path = Path::new(stripped);
                let joined = if raw_path.is_absolute() {
                    raw_path.to_path_buf()
                } else {
                    canon_root.join(raw_path)
                };
                let lex = normalize_lexical_path(&joined);
                // Windows: the path comes from untrusted metadata, and opening a network share or
                // device path can connect to another host. Such a path is keyed lexically without
                // touching the filesystem, unless the table itself is on a share (which
                // `validate_local_external_path` allows); reading such a data file is refused.
                #[cfg(windows)]
                if crate::storage::iceberg::windows_network_or_device_path(&lex)
                    && !crate::storage::iceberg::windows_network_or_device_path(table_root)
                    && !crate::storage::iceberg::windows_network_or_device_path(&canon_root)
                {
                    return lex.to_string_lossy().into_owned();
                }
                canonicalize_existing_ancestor(&lex)
                    .to_string_lossy()
                    .into_owned()
            }
            IcebergSource::Remote { table_prefix, .. } => {
                if let Some((scheme, r)) = trimmed.split_once("://") {
                    let low = scheme.to_ascii_lowercase();
                    let clean_rest = collapse_remote_object_key(r);
                    return if matches!(low.as_str(), "s3" | "s3a" | "s3n" | "gs") {
                        clean_rest
                    } else {
                        format!("{low}://{clean_rest}")
                    };
                }
                let clean_rest = collapse_remote_object_key(trimmed);
                let clean_pfx = collapse_remote_object_key(table_prefix);
                if clean_pfx.is_empty()
                    || clean_rest == clean_pfx
                    || clean_rest.starts_with(&format!("{clean_pfx}/"))
                {
                    clean_rest
                } else if clean_rest.is_empty() {
                    clean_pfx
                } else {
                    format!("{clean_pfx}/{clean_rest}")
                }
            }
        }
    }

    /// Validate and resolve a manifest-list, manifest, or Parquet file URI referenced inside
    /// Iceberg metadata, enforcing strict source-domain pinning, `allowed_local_dir` confinement,
    /// AND table-root/table-prefix containment (blocking cross-tenant sibling-table reads)!
    fn resolve_artifact_location(&self, uri: &str) -> Result<ExternalLocation> {
        reject_control_and_nul(uri, "Iceberg referenced file URI")?;
        let trimmed = uri.trim();
        match self {
            IcebergSource::Local {
                table_root,
                allowed_local_dir,
            } => {
                // Normalize RFC 8089 `file://localhost/...` (case-insensitive) to `file:///...`.
                let normalized_uri =
                    if trimmed.len() >= 17
                        && trimmed[..7].eq_ignore_ascii_case("file://")
                        && trimmed[7..16].eq_ignore_ascii_case("localhost")
                        && trimmed.as_bytes().get(16) == Some(&b'/')
                    {
                        format!("file://{}", &trimmed[16..])
                    } else {
                        trimmed.to_string()
                    };
                // If relative path without scheme, anchor inside `table_root` before validation.
                let candidate = if !normalized_uri.contains("://") && !normalized_uri.starts_with('/')
                {
                    if normalized_uri.contains("..") || normalized_uri.contains('\\') {
                        return Err(DbError::InvalidArgument(
                            "Iceberg manifest path cannot contain '..' traversal".into(),
                        ));
                    }
                    table_root
                        .join(&normalized_uri)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    normalized_uri
                };
                match validate_external_location(&candidate, allowed_local_dir)? {
                    ExternalLocation::LocalPath(p) => {
                        // Enforce strict containment inside canonical `table_root` in addition to
                        // `allowed_local_dir`, preventing cross-tenant sibling-table reads!
                        let pinned = validate_local_external_path(&p, table_root)?;
                        Ok(ExternalLocation::LocalPath(pinned))
                    }
                    ExternalLocation::ObjectStoreUri { .. } => Err(DbError::InvalidArgument(
                        format!(
                            "local Iceberg table cannot reference remote URI '{trimmed}'"
                        ),
                    )),
                }
            }
            IcebergSource::Remote {
                scheme,
                table_prefix,
                bucket_prefix,
                ..
            } => {
                let clean_pfx = collapse_remote_object_key(table_prefix);
                let candidate = if !trimmed.contains("://") && !trimmed.starts_with('/') {
                    if trimmed.contains("..") || trimmed.contains('\\') {
                        return Err(DbError::InvalidArgument(
                            "Iceberg manifest path cannot contain '..' traversal".into(),
                        ));
                    }
                    if clean_pfx.is_empty() {
                        format!("{scheme}://{trimmed}")
                    } else {
                        format!("{scheme}://{clean_pfx}/{trimmed}")
                    }
                } else {
                    trimmed.to_string()
                };
                // Remote tables MUST NEVER access the local filesystem!
                let Some((raw_scheme, rest)) = candidate.split_once("://") else {
                    return Err(DbError::InvalidArgument(format!(
                        "remote Iceberg table cannot reference local path '{trimmed}'"
                    )));
                };
                let lower = raw_scheme.to_ascii_lowercase();
                if !matches!(lower.as_str(), "s3" | "s3a" | "s3n" | "gs") {
                    return Err(DbError::InvalidArgument(format!(
                        "remote Iceberg table cannot reference scheme '{raw_scheme}://'"
                    )));
                }
                if rest.is_empty()
                    || rest.contains('\\')
                    || rest.split('/').any(|seg| seg == "..")
                {
                    return Err(DbError::InvalidArgument(format!(
                        "unsafe remote Iceberg artifact URI '{trimmed}'"
                    )));
                }
                let key = collapse_remote_object_key(rest);
                if key.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty object-store key in '{trimmed}'"
                    )));
                }
                // Pin every remote Iceberg manifest/data artifact strictly beneath `table_prefix`
                // so a crafted manifest can NEVER read sibling tenants' objects or WAL/segments!
                if !clean_pfx.is_empty() {
                    let expected_pfx = format!("{clean_pfx}/");
                    if key != clean_pfx && !key.starts_with(&expected_pfx) {
                        return Err(DbError::InvalidArgument(format!(
                            "remote Iceberg artifact '{key}' escapes table prefix '{clean_pfx}'"
                        )));
                    }
                }
                let canonical_scheme = match lower.as_str() {
                    "s3a" | "s3n" => "s3".to_string(),
                    _ => lower,
                };
                if !bucket_prefix.is_empty() && canonical_scheme != *scheme {
                    return Err(DbError::InvalidArgument("Iceberg URI scheme differs from store".into()));
                }
                let key = key.strip_prefix(bucket_prefix.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("Iceberg URI bucket differs from store".into()))?;
                Ok(ExternalLocation::ObjectStoreUri {
                    scheme: canonical_scheme,
                    key: key.to_string(),
                })
            }
        }
    }

    fn read_artifact_bytes(&self, uri: &str, max_file_bytes: u64) -> Result<Vec<u8>> {
        match (self, self.resolve_artifact_location(uri)?) {
            (IcebergSource::Local { .. }, ExternalLocation::LocalPath(p)) => {
                read_file_bounded_nofollow(&p, max_file_bytes)
            }
            (IcebergSource::Remote { store, .. }, ExternalLocation::ObjectStoreUri { key, .. }) => {
                let bytes = store.get_bounded(&key, max_file_bytes)?;
                if (bytes.len() as u64) > max_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg artifact '{key}' size {} bytes exceeds {max_file_bytes} byte limit",
                        bytes.len()
                    )));
                }
                Ok(bytes)
            }
            _ => Err(DbError::InvalidArgument(
                "Iceberg artifact location domain mismatch".into(),
            )),
        }
    }
}

/// Select the schema id to apply for an Iceberg read target.
///
/// Current table reads (`Current`) and mutable branch refs read using the table's
/// `current-schema-id` (`None`), while historical reads (`SnapshotId`, `TimestampMs`,
/// and immutable tag refs) use the snapshot's schema id (which falls back to
/// `current-schema-id` when the snapshot omits `schema-id`).
pub(crate) fn target_iceberg_schema_id(
    target: &IcebergReadTarget,
    resolved_snap: Option<&IcebergResolvedSnapshot>,
) -> Option<i32> {
    let snap = resolved_snap?;
    match target {
        IcebergReadTarget::Current => None,
        IcebergReadTarget::RefName(_) => {
            if snap
                .ref_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("tag"))
            {
                Some(snap.schema_id)
            } else {
                None
            }
        }
        IcebergReadTarget::SnapshotId(_) | IcebergReadTarget::TimestampMs(_) => {
            Some(snap.schema_id)
        }
    }
}

fn extract_iceberg_schema_fields(
    metadata: &JsonValue,
    explicit_schema_id: Option<i32>,
    legacy: bool,
) -> Vec<(i32, String)> {
    let target_id = explicit_schema_id
        .map(|id| id as i64)
        .unwrap_or_else(|| {
            metadata
                .get("current-schema-id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
        });
    let chosen = if let Some(schemas) = metadata.get("schemas").and_then(|v| v.as_array()) {
        schemas
            .iter()
            .find(|s| s.get("schema-id").and_then(|v| v.as_i64()) == Some(target_id))
            .or_else(|| schemas.first())
    } else if !legacy {
        metadata.get("schema")
    } else {
        None
    };
    let Some(schema_obj) = chosen else {
        return Vec::new();
    };
    schema_obj
        .get("fields")
        .and_then(|v| v.as_array())
        .map(|fields| {
            fields
                .iter()
                .filter_map(|f| {
                    let id = f.get("id").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let name = f.get("name").and_then(|n| n.as_str())?.to_string();
                    Some((id, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Hashable canonical value key for Iceberg v2 Equality Delete matching (supports null == null,
/// int/float canonicalization, booleans, strings, and compound keys).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CanonicalDeleteKey {
    Null,
    Bool(bool),
    Int(i64),
    FloatBits(u64),
    Str(String),
    Json(String),
}

impl CanonicalDeleteKey {
    fn from_json(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Int(i) => Self::Int(*i),
            JsonValue::Float(f) => {
                // Canonicalize exact integral floats within i64 range to `Self::Int` so
                // `Int(42)` and `Float(42.0)` produce the identical equality-delete key!
                if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= -9_223_372_036_854_775_808.0
                    && *f < 9_223_372_036_854_775_808.0
                {
                    let iv = *f as i64;
                    if (iv as f64) == *f {
                        return Self::Int(iv);
                    }
                }
                // Normalize -0.0 to +0.0 and NaN to canonical quiet NaN bits
                let norm = if *f == 0.0 {
                    0.0f64.to_bits()
                } else if f.is_nan() {
                    f64::NAN.to_bits()
                } else {
                    f.to_bits()
                };
                Self::FloatBits(norm)
            }
            JsonValue::String(s) => Self::Str(s.clone()),
            other => Self::Json(other.to_canonical_string()),
        }
    }
}

struct IcebergDataFileEntry {
    file_path: String,
    data_sequence_number: i64,
}

struct LoadedPositionDeleteFile {
    delete_sequence_number: i64,
    /// Map from normalized file path key -> set of 0-based deleted row positions.
    positions_by_file: HashMap<String, HashSet<i64>>,
}

struct LoadedEqualityDeleteFile {
    delete_sequence_number: i64,
    /// Table column names corresponding to `equality_ids`.
    key_columns: Vec<String>,
    /// Set of deleted equality key tuples in `key_columns` order.
    deleted_keys: HashSet<Vec<CanonicalDeleteKey>>,
}

#[allow(clippy::too_many_arguments)]
fn read_iceberg_parquet_artifact_rows(
    source: &IcebergSource,
    uri: &str,
    projected_columns: Option<&[String]>,
    field_id_to_name: Option<&HashMap<i32, String>>,
    allow_missing_projected: bool,
    max_file_bytes: u64,
    max_rows: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    legacy: bool,
) -> Result<ExternalRowSet> {
    match (source, source.resolve_artifact_location(uri)?) {
        (IcebergSource::Local { .. }, ExternalLocation::LocalPath(p)) => {
            let file = open_read_nofollow(&p)?;
            let file_len = file.metadata().map_err(DbError::Io)?.len();
            if file_len > max_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg Parquet file '{}' size {file_len} exceeds {max_file_bytes} byte limit",
                    p.display()
                )));
            }
            read_parquet_source_to_rows_with_field_ids(
                file,
                projected_columns,
                field_id_to_name,
                allow_missing_projected,
                max_rows,
                cell_bytes_acc,
                max_cell_bytes,
                legacy,
            )
        }
        (IcebergSource::Remote { store, .. }, ExternalLocation::ObjectStoreUri { key, .. }) => {
            let bytes = store.get_bounded(&key, max_file_bytes)?;
            if (bytes.len() as u64) > max_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "remote Iceberg Parquet file '{key}' size {} exceeds {max_file_bytes} byte limit",
                    bytes.len()
                )));
            }
            read_parquet_source_to_rows_with_field_ids(
                Bytes::from(bytes),
                projected_columns,
                field_id_to_name,
                allow_missing_projected,
                max_rows,
                cell_bytes_acc,
                max_cell_bytes,
                legacy,
            )
        }
        _ => Err(DbError::InvalidArgument(
            "Iceberg Parquet file domain mismatch".into(),
        )),
    }
}

/// Zero-copy read of an Apache Iceberg v2 table (from local filesystem OR attached `ObjectStore`)
/// returning `(column_names, rows)` with optional columnar projection pushdown, automatically
/// resolving and applying BOTH Position Delete Files (`content = 1`) and Equality Delete Files
/// (`content = 2`) with exact Iceberg v2 sequence-number ordering (`data_seq <= delete_seq`)!
pub fn read_iceberg_table_to_rows(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    read_iceberg_table_at_target_bounded(
        table_location,
        allowed_local_dir,
        object_store,
        projected_columns,
        &IcebergReadTarget::Current,
        MAX_EXTERNAL_FILE_BYTES,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
        MAX_ICEBERG_DATA_FILES,
    )
}

/// Read an Apache Iceberg v2 table at a specific Time-Travel or Branch/Tag target
/// (`AS OF SNAPSHOT`, `AS OF VERSION`, `AS OF TIMESTAMP`, or `Current`), resolving Position
/// Deletes (`content = 1`) and Equality Deletes (`content = 2`).
pub fn read_iceberg_table_rows(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
    target: &IcebergReadTarget,
) -> Result<ExternalRowSet> {
    read_iceberg_table_at_target(
        table_location,
        allowed_local_dir,
        object_store,
        projected_columns,
        target,
    )
}

/// Read an Apache Iceberg v2 table at a specific [`IcebergReadTarget`] with default guardrails.
pub fn read_iceberg_table_at_target(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
    target: &IcebergReadTarget,
) -> Result<ExternalRowSet> {
    read_iceberg_table_at_target_bounded(
        table_location,
        allowed_local_dir,
        object_store,
        projected_columns,
        target,
        MAX_EXTERNAL_FILE_BYTES,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
        MAX_ICEBERG_DATA_FILES,
    )
}

/// Bounded variant of [`read_iceberg_table_to_rows`] accepting explicit file, row, cell, and data-file caps.
#[allow(clippy::too_many_arguments)]
pub fn read_iceberg_table_to_rows_bounded(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
    max_file_bytes: u64,
    max_rows: usize,
    max_cell_bytes: usize,
    max_data_files: usize,
) -> Result<ExternalRowSet> {
    read_iceberg_table_at_target_bounded(
        table_location,
        allowed_local_dir,
        object_store,
        projected_columns,
        &IcebergReadTarget::Current,
        max_file_bytes,
        max_rows,
        max_cell_bytes,
        max_data_files,
    )
}

/// Ergonomic external Iceberg v2 table reader supporting Position Deletes, Equality Deletes,
/// sequence-number isolation, projection pushdown, and Time-Travel / Branch/Tag reads.
#[derive(Clone)]
pub struct IcebergExternalReader {
    allowed_local_dir: PathBuf,
    object_store: Option<Arc<dyn ObjectStore>>,
}

impl IcebergExternalReader {
    pub fn new(
        allowed_local_dir: impl AsRef<Path>,
        object_store: Option<Arc<dyn ObjectStore>>,
    ) -> Self {
        Self {
            allowed_local_dir: allowed_local_dir.as_ref().to_path_buf(),
            object_store,
        }
    }

    pub fn read_table(
        &self,
        table_location: &str,
        projected_columns: Option<&[String]>,
    ) -> Result<ExternalRowSet> {
        read_iceberg_table_at_target(
            table_location,
            &self.allowed_local_dir,
            self.object_store.as_ref(),
            projected_columns,
            &IcebergReadTarget::Current,
        )
    }

    pub fn read_table_at(
        &self,
        table_location: &str,
        projected_columns: Option<&[String]>,
        target: &IcebergReadTarget,
    ) -> Result<ExternalRowSet> {
        read_iceberg_table_at_target(
            table_location,
            &self.allowed_local_dir,
            self.object_store.as_ref(),
            projected_columns,
            target,
        )
    }
}

/// Full bounded Apache Iceberg v2 table reader:
/// 1. Resolves metadata & target snapshot (`Current`, `SnapshotId`, `RefName`, or `TimestampMs`)
/// 2. Decodes `manifest-list.avro` into BOTH DATA manifests (`content = 0`) and DELETE manifests (`content = 1`)
/// 3. Loads active Position Delete Parquet files (`content = 1`) and Equality Delete Parquet files (`content = 2`)
/// 4. Streams active Data Parquet files (`content = 0`) and excludes every deleted row respecting exact
///    Iceberg v2 sequence-number ordering (`data_sequence_number <= delete_sequence_number`; a delete
///    file with `delete_seq < data_seq` NEVER deletes a newer data file!)
#[allow(clippy::too_many_arguments)]
pub fn read_iceberg_table_at_target_bounded(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
    target: &IcebergReadTarget,
    max_file_bytes: u64,
    max_rows: usize,
    max_cell_bytes: usize,
    max_data_files: usize,
) -> Result<ExternalRowSet> {
    let legacy = crate::cluster::apply_level::legacy_lake_reader_active();
    let loc = validate_external_location(table_location, allowed_local_dir)?;
    let (source, metadata_name, metadata_bytes) = match loc {
        ExternalLocation::LocalPath(local_path) => {
            let (table_root, meta_path) =
                resolve_local_iceberg_metadata_path(&local_path, allowed_local_dir, legacy)?;
            let bytes = read_file_bounded_nofollow(&meta_path, max_file_bytes)?;
            let meta_name = meta_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            (
                IcebergSource::Local {
                    table_root,
                    allowed_local_dir: allowed_local_dir.to_path_buf(),
                },
                meta_name,
                bytes,
            )
        }
        ExternalLocation::ObjectStoreUri { scheme, key } => {
            let store = object_store.ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "object_store is required to read remote Iceberg table '{table_location}'"
                ))
            })?;
            let bucket_prefix = if let Some(root) = store.uri_root()? {
                let bucket = root.strip_prefix(&format!("{scheme}://")).ok_or_else(|| {
                    DbError::InvalidArgument("Iceberg URI scheme differs from store".into())
                })?;
                format!("{bucket}/")
            } else {
                String::new()
            };
            let relative_key = key.strip_prefix(&bucket_prefix).ok_or_else(|| {
                DbError::InvalidArgument("Iceberg URI bucket differs from store".into())
            })?;
            let (prefix, meta_key) =
                resolve_remote_iceberg_metadata_key(store, relative_key, legacy)?;
            let table_prefix = format!("{bucket_prefix}{prefix}");
            let bytes = store.get_bounded(&meta_key, max_file_bytes)?;
            if (bytes.len() as u64) > max_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg metadata '{meta_key}' exceeds {max_file_bytes} byte limit"
                )));
            }
            (
                IcebergSource::Remote {
                    scheme,
                    table_prefix,
                    bucket_prefix,
                    store: Arc::clone(store),
                },
                meta_key,
                bytes,
            )
        }
    };

    let decoded_metadata = crate::storage::iceberg::decode_iceberg_metadata_bytes(
        &metadata_name,
        &metadata_bytes,
        max_file_bytes,
    )?;
    let meta_str = std::str::from_utf8(&decoded_metadata)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata.json UTF-8 error: {e}")))?;
    let metadata = json::parse(meta_str)?;
    let fmt_ver = metadata
        .get("format-version")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if fmt_ver != 1 && fmt_ver != 2 {
        return Err(DbError::Corruption(format!(
            "unsupported Iceberg metadata format-version {fmt_ver}"
        )));
    }

    let resolved_snap = resolve_snapshot_from_metadata_with_mode(&metadata, target, legacy)?;
    let explicit_schema_id = if legacy {
        resolved_snap.as_ref().map(|s| s.schema_id)
    } else {
        target_iceberg_schema_id(target, resolved_snap.as_ref())
    };
    let schema_fields = extract_iceberg_schema_fields(&metadata, explicit_schema_id, legacy);
    let schema_columns: Vec<String> = schema_fields.iter().map(|(_, n)| n.clone()).collect();
    let field_id_to_name: HashMap<i32, String> = schema_fields.into_iter().collect();
    let fallback_columns = if let Some(proj) = projected_columns {
        proj.to_vec()
    } else {
        schema_columns.clone()
    };

    let Some(snap) = resolved_snap else {
        return Ok((fallback_columns, Vec::new()));
    };

    // Decode manifest-list binary Avro OCF.
    let ml_bytes = source.read_artifact_bytes(&snap.manifest_list, max_file_bytes)?;
    let ml_ocf = decode_avro_ocf(&ml_bytes, max_cell_bytes.min(max_file_bytes as usize))?;

    let mut data_manifests: Vec<(String, i64)> = Vec::new();
    let mut delete_manifests: Vec<(String, i64)> = Vec::new();
    let max_manifests = max_data_files.max(1).saturating_mul(4);
    for rec in &ml_ocf.records {
        // Iceberg v2: content == 0 is DATA manifest, content == 1 is DELETES manifest.
        let content = rec.get("content").and_then(|v| v.as_i64()).unwrap_or(0);
        let manifest_seq = rec
            .get("sequence_number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if let Some(mpath) = rec
            .get("manifest_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            if data_manifests.len().saturating_add(delete_manifests.len()) >= max_manifests {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg snapshot exceeds {max_manifests} manifest limit"
                )));
            }
            if content == 0 {
                data_manifests.push((mpath.to_string(), manifest_seq));
            } else if content == 1 {
                delete_manifests.push((mpath.to_string(), manifest_seq));
            }
        }
    }

    // Decode every DATA manifest and collect active (`status != 2`) Parquet data files with sequence numbers.
    let mut data_files: Vec<IcebergDataFileEntry> = Vec::new();
    for (m_uri, manifest_seq) in &data_manifests {
        let mf_bytes = source.read_artifact_bytes(m_uri, max_file_bytes)?;
        let mf_ocf = decode_avro_ocf(&mf_bytes, max_cell_bytes.min(max_file_bytes as usize))?;
        for entry in &mf_ocf.records {
            let status = entry.get("status").and_then(|v| v.as_i64()).unwrap_or(1);
            if status == 2 {
                continue;
            }
            let Some(data_file) = entry.get("data_file") else {
                continue;
            };
            let content = data_file
                .get("content")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if content != 0 {
                continue;
            }
            let file_format = data_file
                .get("file_format")
                .and_then(|v| v.as_str())
                .unwrap_or("PARQUET");
            if !file_format.eq_ignore_ascii_case("PARQUET") {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported Iceberg data file format '{file_format}' (only PARQUET supported)"
                )));
            }
            let file_path = data_file
                .get("file_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DbError::Corruption("Iceberg manifest entry missing data_file.file_path".into())
                })?;
            let data_seq = entry
                .get("sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(*manifest_seq);
            if data_files.len() >= max_data_files {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg snapshot exceeds {max_data_files} active data file limit"
                )));
            }
            data_files.push(IcebergDataFileEntry {
                file_path: file_path.to_string(),
                data_sequence_number: data_seq,
            });
        }
    }

    if data_files.is_empty() {
        return Ok((fallback_columns, Vec::new()));
    }

    // Validate projected columns against table schema if schema is known.
    if let Some(proj) = projected_columns
        && !schema_columns.is_empty()
    {
        for col in proj {
            if !schema_columns.iter().any(|sc| sc.eq_ignore_ascii_case(col)) {
                return Err(DbError::InvalidArgument(format!(
                    "projected column '{col}' not found in Iceberg table schema"
                )));
            }
        }
    }

    // Decode every DELETE manifest (`content == 1`) and load active Position Delete (`content == 1`)
    // and Equality Delete (`content == 2`) Parquet files that can apply to the surviving data files!
    let data_norm_paths: Vec<String> = data_files
        .iter()
        .map(|df| source.canonical_delete_match_key(&df.file_path))
        .collect();
    let data_norm_set: HashSet<&str> = data_norm_paths.iter().map(String::as_str).collect();
    let min_data_seq = data_files
        .iter()
        .map(|df| df.data_sequence_number)
        .min()
        .unwrap_or(0);
    let mut norm_path_cache: HashMap<String, String> = HashMap::new();

    let mut cell_bytes_acc = 0usize;
    let mut pos_deletes: Vec<LoadedPositionDeleteFile> = Vec::new();
    let mut eq_deletes: Vec<LoadedEqualityDeleteFile> = Vec::new();
    let max_delete_files = max_data_files.max(1).saturating_mul(4);

    for (dm_uri, manifest_seq) in &delete_manifests {
        let mf_bytes = source.read_artifact_bytes(dm_uri, max_file_bytes)?;
        let mf_ocf = decode_avro_ocf(&mf_bytes, max_cell_bytes.min(max_file_bytes as usize))?;
        for entry in &mf_ocf.records {
            let status = entry.get("status").and_then(|v| v.as_i64()).unwrap_or(1);
            if status == 2 {
                continue;
            }
            let Some(del_file) = entry.get("data_file") else {
                continue;
            };
            let content = del_file.get("content").and_then(|v| v.as_i64()).unwrap_or(0);
            if content != 1 && content != 2 {
                continue;
            }
            let delete_seq = entry
                .get("sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(*manifest_seq);
            if !legacy {
                if (content == 1 && delete_seq < min_data_seq)
                    || (content == 2 && delete_seq <= min_data_seq)
                {
                    continue;
                }
                if content == 1
                    && let Some(target_candidates) =
                        crate::storage::external_lake::extract_single_pos_delete_target_paths(
                            del_file,
                        )
                {
                    let matches_active = target_candidates.into_iter().any(|cand| {
                        let norm = norm_path_cache
                            .entry(cand)
                            .or_insert_with_key(|k| source.canonical_delete_match_key(k));
                        data_norm_set.contains(norm.as_str())
                    });
                    if !matches_active {
                        continue;
                    }
                }
            }
            if pos_deletes.len().saturating_add(eq_deletes.len()) >= max_delete_files {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg snapshot exceeds {max_delete_files} active delete file limit"
                )));
            }
            let file_format = del_file
                .get("file_format")
                .and_then(|v| v.as_str())
                .unwrap_or("PARQUET");
            if !file_format.eq_ignore_ascii_case("PARQUET") {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported Iceberg delete file format '{file_format}' (only PARQUET supported)"
                )));
            }
            let del_path = del_file
                .get("file_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DbError::Corruption(
                        "Iceberg delete manifest entry missing data_file.file_path".into(),
                    )
                })?;

            if content == 1 {
                // Position Delete File (`file_path: Utf8` field_id=2147483546, `pos: Int64` field_id=2147483545)
                let mut pos_field_map = HashMap::with_capacity(2);
                pos_field_map.insert(
                    ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID,
                    "file_path".to_string(),
                );
                pos_field_map.insert(ICEBERG_POS_DELETE_POS_FIELD_ID, "pos".to_string());
                let (_, del_rows) = read_iceberg_parquet_artifact_rows(
                    &source,
                    del_path,
                    None,
                    Some(&pos_field_map),
                    false,
                    max_file_bytes,
                    MAX_EXTERNAL_ROWS,
                    &mut cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                let mut by_file: HashMap<String, HashSet<i64>> = HashMap::new();
                for r in del_rows {
                    let Some(fp) = r.get("file_path").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(pos) = r.get("pos").and_then(|v| v.as_i64()) else {
                        continue;
                    };
                    let norm = if let Some(cached) = norm_path_cache.get(fp) {
                        cached.as_str()
                    } else {
                        let computed = source.canonical_delete_match_key(fp);
                        norm_path_cache
                            .entry(fp.to_string())
                            .or_insert(computed)
                            .as_str()
                    };
                    if !legacy && !data_norm_set.contains(norm) {
                        continue;
                    }
                    if let Some(set) = by_file.get_mut(norm) {
                        set.insert(pos);
                    } else {
                        let mut set = HashSet::new();
                        set.insert(pos);
                        by_file.insert(norm.to_string(), set);
                    }
                }
                pos_deletes.push(LoadedPositionDeleteFile {
                    delete_sequence_number: delete_seq,
                    positions_by_file: by_file,
                });
            } else {
                // Equality Delete File (`content = 2`, `equality_ids` references schema field IDs)
                let eq_ids: Vec<i32> = del_file
                    .get("equality_ids")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_i64().map(|id| id as i32))
                            .collect()
                    })
                    .unwrap_or_default();
                let (del_cols, del_rows) = read_iceberg_parquet_artifact_rows(
                    &source,
                    del_path,
                    None,
                    Some(&field_id_to_name),
                    false,
                    max_file_bytes,
                    MAX_EXTERNAL_ROWS,
                    &mut cell_bytes_acc,
                    max_cell_bytes,
                    legacy,
                )?;
                let key_columns: Vec<String> = if !eq_ids.is_empty() {
                    let mut mapped = Vec::with_capacity(eq_ids.len());
                    for fid in &eq_ids {
                        if let Some(cname) = field_id_to_name.get(fid) {
                            mapped.push(cname.clone());
                        } else {
                            return Err(DbError::Corruption(format!(
                                "Iceberg equality delete field_id {fid} not found in table schema"
                            )));
                        }
                    }
                    mapped
                } else {
                    del_cols.clone()
                };
                if key_columns.is_empty() {
                    continue;
                }
                let mut deleted_keys: HashSet<Vec<CanonicalDeleteKey>> =
                    HashSet::with_capacity(del_rows.len());
                for r in &del_rows {
                    let mut tuple = Vec::with_capacity(key_columns.len());
                    for kc in &key_columns {
                        let val = r
                            .get(kc)
                            .or_else(|| {
                                r.iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case(kc))
                                    .map(|(_, v)| v)
                            })
                            .unwrap_or(&JsonValue::Null);
                        tuple.push(CanonicalDeleteKey::from_json(val));
                    }
                    deleted_keys.insert(tuple);
                }
                eq_deletes.push(LoadedEqualityDeleteFile {
                    delete_sequence_number: delete_seq,
                    key_columns,
                    deleted_keys,
                });
            }
        }
    }

    // Canonicalize projected column names against the Iceberg table schema once (exact match
    // first, then ASCII case-insensitive fallback) so schema-evolved older data files that lack
    // a newly added column still emit the canonical column name matching newer data files!
    let canonical_projected: Option<Vec<String>> = if legacy {
        None
    } else {
        projected_columns.map(|proj| {
            proj.iter()
                .map(|wanted| {
                    schema_columns
                        .iter()
                        .find(|sc| *sc == wanted)
                        .or_else(|| {
                            schema_columns
                                .iter()
                                .find(|sc| sc.eq_ignore_ascii_case(wanted))
                        })
                        .cloned()
                        .unwrap_or_else(|| wanted.clone())
                })
                .collect()
        })
    };
    let canonical_proj_slice: Option<&[String]> = if legacy {
        projected_columns
    } else {
        canonical_projected.as_deref()
    };

    let mut result_columns: Vec<String> = Vec::new();
    let mut all_rows: Vec<BTreeMap<String, JsonValue>> = Vec::new();

    for (df_idx, df) in data_files.iter().enumerate() {
        let df_norm_path = &data_norm_paths[df_idx];

        // Iceberg v2 spec:
        // - Position deletes apply when `data_sequence_number <= delete_sequence_number`.
        // - Equality deletes apply STRICTLY when `data_sequence_number < delete_sequence_number`
        //   so same-sequence UPSERT/MERGE snapshots never wipe their own newly inserted rows!
        let applicable_pos: Vec<&HashSet<i64>> = pos_deletes
            .iter()
            .filter(|pd| df.data_sequence_number <= pd.delete_sequence_number)
            .filter_map(|pd| pd.positions_by_file.get(df_norm_path))
            .collect();

        let applicable_eq: Vec<&LoadedEqualityDeleteFile> = eq_deletes
            .iter()
            .filter(|ed| df.data_sequence_number < ed.delete_sequence_number)
            .collect();

        // If caller projected a subset of columns AND equality deletes apply, temporarily include
        // the equality key columns in the Parquet projection so we can evaluate equality deletes,
        // then strip any unrequested columns before returning!
        let mut extra_eq_proj: Option<Vec<String>> = None;
        if let Some(proj) = canonical_proj_slice
            && !applicable_eq.is_empty()
        {
            let mut merged = proj.to_vec();
            let mut added_extra = false;
            for ed in &applicable_eq {
                for kc in &ed.key_columns {
                    let already = if legacy {
                        merged.iter().any(|c| c.eq_ignore_ascii_case(kc))
                    } else {
                        merged.iter().any(|c| c == kc)
                    };
                    if !already {
                        merged.push(kc.clone());
                        added_extra = true;
                    }
                }
            }
            if added_extra {
                extra_eq_proj = Some(merged);
            }
        }
        let read_proj: Option<&[String]> = match &extra_eq_proj {
            Some(v) => Some(v.as_slice()),
            None => canonical_proj_slice,
        };

        let raw_row_cap = if applicable_pos.is_empty() && applicable_eq.is_empty() {
            max_rows.saturating_sub(all_rows.len())
        } else {
            MAX_EXTERNAL_ROWS
        };
        let (cols, rows) = read_iceberg_parquet_artifact_rows(
            &source,
            &df.file_path,
            read_proj,
            Some(&field_id_to_name),
            true,
            max_file_bytes,
            raw_row_cap,
            &mut cell_bytes_acc,
            max_cell_bytes,
            legacy,
        )?;

        if result_columns.is_empty() {
            result_columns = if let Some(proj) = canonical_proj_slice {
                proj.iter()
                    .map(|wanted| {
                        if legacy {
                            cols.iter().find(|c| c.eq_ignore_ascii_case(wanted))
                        } else {
                            cols.iter()
                                .find(|c| *c == wanted)
                                .or_else(|| cols.iter().find(|c| c.eq_ignore_ascii_case(wanted)))
                        }
                        .cloned()
                        .unwrap_or_else(|| wanted.clone())
                    })
                    .collect()
            } else if !legacy && !schema_columns.is_empty() {
                schema_columns.clone()
            } else {
                cols
            };
        }

        for (row_pos, mut row) in rows.into_iter().enumerate() {
            let pos_i64 = row_pos as i64;
            if applicable_pos.iter().any(|set| set.contains(&pos_i64)) {
                continue;
            }
            if !applicable_eq.is_empty() {
                let mut eq_deleted = false;
                for ed in &applicable_eq {
                    let mut tuple = Vec::with_capacity(ed.key_columns.len());
                    for kc in &ed.key_columns {
                        let val = row
                            .get(kc)
                            .or_else(|| {
                                row.iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case(kc))
                                    .map(|(_, v)| v)
                            })
                            .unwrap_or(&JsonValue::Null);
                        tuple.push(CanonicalDeleteKey::from_json(val));
                    }
                    if ed.deleted_keys.contains(&tuple) {
                        eq_deleted = true;
                        break;
                    }
                }
                if eq_deleted {
                    continue;
                }
            }
            if extra_eq_proj.is_some() {
                if legacy {
                    if let Some(proj) = projected_columns {
                        row.retain(|k, _| proj.iter().any(|p| p.eq_ignore_ascii_case(k)));
                    }
                } else {
                    row.retain(|k, _| result_columns.iter().any(|rc| rc == k));
                }
            } else if !legacy && projected_columns.is_none() && !schema_columns.is_empty() {
                row.retain(|k, _| schema_columns.iter().any(|sc| sc == k));
                for sc in &schema_columns {
                    row.entry(sc.clone()).or_insert(JsonValue::Null);
                }
            }
            if all_rows.len() >= max_rows {
                return Err(DbError::PayloadTooLarge(format!(
                    "external Iceberg scan exceeded {max_rows} row limit"
                )));
            }
            all_rows.push(row);
        }
    }

    if result_columns.is_empty() {
        result_columns = fallback_columns;
    }

    Ok((result_columns, all_rows))
}

/// Dispatch zero-copy external table read for any [`ExternalTableDef`] (`Parquet` or `Iceberg`),
/// supporting both local sandboxed files and attached `ObjectStore` (`s3://`/`gs://`).
pub fn read_external_table_to_rows(
    def: &ExternalTableDef,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    match def.engine {
        ExternalTableEngine::Iceberg => read_iceberg_table_to_rows(
            &def.location,
            allowed_local_dir,
            object_store,
            projected_columns,
        ),
        ExternalTableEngine::Parquet => {
            match validate_external_location(&def.location, allowed_local_dir)? {
                ExternalLocation::LocalPath(p) => {
                    read_parquet_file_to_rows(&p, allowed_local_dir, projected_columns)
                }
                ExternalLocation::ObjectStoreUri { key, .. } => {
                    let store = object_store.ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "object_store is required to read remote Parquet table '{}'",
                            def.name
                        ))
                    })?;
                    let bytes = store.get(&key)?;
                    read_parquet_bytes_to_rows(&bytes, projected_columns)
                }
            }
        }
    }
}

// =============================================================================
// Comprehensive & Adversarial Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::arrow_parquet::{encode_zstd_parquet_bytes, write_zstd_parquet_file};
    use crate::codec::varint::encode_i64;
    use crate::storage::iceberg::{
        export_iceberg_v2_local, export_iceberg_v2_object_store, local_file_uri,
    };
    use crate::storage::object_store::InMemoryObjectStore;
    use arrow_array::builder::{
        BinaryBuilder, Date32Builder, Decimal128Builder, Float32Builder, Int16Builder,
        Int32Builder, Int8Builder, LargeStringBuilder, TimestampMicrosecondBuilder, UInt32Builder,
        UInt64Builder,
    };
    use arrow_schema::{Field, Schema};
    use parquet::arrow::ArrowWriter;

    fn fresh_temp_dir(prefix: &str) -> PathBuf {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_{prefix}_{}_{}_{}",
            std::process::id(),
            seq,
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_iceberg_rest_catalog_full_lifecycle_occ_persistence_and_rbac() {
        let dir = fresh_temp_dir("iceberg_rest_cat");
        let cat_dir = dir.join("iceberg_catalog");
        let warehouse = format!("file://{}", cat_dir.join("warehouse").display());

        let cat = IcebergRestCatalog::open(&cat_dir, &warehouse).unwrap();

        // 1. GET /v1/config
        let (st, cfg) = cat.get_config();
        assert_eq!(st, 200);
        assert_eq!(
            cfg.get("defaults")
                .and_then(|d| d.get("warehouse"))
                .and_then(|w| w.as_str()),
            Some(warehouse.as_str())
        );
        assert_eq!(
            cfg.get("overrides")
                .and_then(|o| o.get("prefix"))
                .and_then(|p| p.as_str()),
            Some("trajectdb")
        );

        // 2. Namespace CRUD + conflict + RBAC tenant ACL
        let mut ns_props = BTreeMap::new();
        ns_props.insert("owner".into(), "team_alpha".into());
        let (st, _) = cat.create_namespace("acme", ns_props.clone());
        assert_eq!(st, 200);
        let (st, _) = cat.create_namespace("acme", BTreeMap::new());
        assert_eq!(st, 409, "duplicate namespace must return 409 Conflict");
        let (st, _) = cat.create_namespace("globex", BTreeMap::new());
        assert_eq!(st, 200);
        let (st, _) = cat.create_namespace("acme_other", BTreeMap::new());
        assert_eq!(st, 200);

        let (st, got_ns) = cat.get_namespace("acme");
        assert_eq!(st, 200);
        assert_eq!(
            got_ns
                .get("properties")
                .and_then(|p| p.get("owner"))
                .and_then(|v| v.as_str()),
            Some("team_alpha")
        );
        assert_eq!(cat.get_namespace("missing_ns").0, 404);

        // Strict RBAC namespace_allowed checks (zero-leak tenant isolation!)
        assert!(IcebergRestCatalog::namespace_allowed("acme", true, &[]));
        assert!(IcebergRestCatalog::namespace_allowed(
            "acme",
            false,
            &["*".into()]
        ));
        assert!(IcebergRestCatalog::namespace_allowed(
            "acme",
            false,
            &["acme".into()]
        ));
        assert!(
            !IcebergRestCatalog::namespace_allowed("ACME", false, &["acme".into()]),
            "case-mismatched tenant must NOT cross into ACME/acme!"
        );
        assert!(
            !IcebergRestCatalog::namespace_allowed("acme", false, &["rls:project_id=ACME".into()]),
            "case-mismatched RLS tenant scope must NOT match!"
        );
        assert!(IcebergRestCatalog::namespace_allowed(
            "acme",
            false,
            &["rls:project_id=acme".into()]
        ));
        assert!(
            !IcebergRestCatalog::namespace_allowed("acme_other", false, &["acme".into()]),
            "prefix-matching tenant must NOT leak into acme_other!"
        );
        assert!(!IcebergRestCatalog::namespace_allowed(
            "globex",
            false,
            &["acme".into()]
        ));
        assert!(!IcebergRestCatalog::namespace_allowed("acme", false, &[]));

        // Tenant-filtered list_namespaces
        let (st, acme_list) = cat.list_namespaces(Some(&["acme".into()]));
        assert_eq!(st, 200);
        assert_eq!(
            acme_list
                .get("namespaces")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            1
        );
        let (st, all_list) = cat.list_namespaces(None);
        assert_eq!(st, 200);
        assert_eq!(
            all_list
                .get("namespaces")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            3
        );
        let (st, wild_list) = cat.list_namespaces(Some(&["*".into()]));
        assert_eq!(st, 200);
        assert_eq!(
            wild_list
                .get("namespaces")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            3
        );

        // 3. Create table + verify metadata.json on disk + duplicate 409
        let fields = vec![
            IcebergFieldDef::new(1, "trace_id", "string", true),
            IcebergFieldDef::new(2, "cost_usd", "double", false),
            IcebergFieldDef::new(3, "tokens", "long", false),
        ];
        let (st, created) =
            cat.create_table("acme", "agent_spans", fields.clone(), BTreeMap::new(), None);
        assert_eq!(st, 200);
        let meta_loc = created
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        assert!(Path::new(&meta_loc).exists(), "v0.metadata.json must exist on disk");
        let meta_obj = created.get("metadata").unwrap();
        assert_eq!(meta_obj.get("format-version").and_then(|v| v.as_i64()), Some(2));
        assert!(meta_obj.get("table-uuid").and_then(|v| v.as_str()).is_some());
        assert_eq!(
            cat.create_table("acme", "agent_spans", fields, BTreeMap::new(), None)
                .0,
            409
        );

        // Non-empty namespace drop returns 409!
        assert_eq!(cat.drop_namespace("acme").0, 409);

        // List & load table
        let (st, tbls) = cat.list_tables("acme");
        assert_eq!(st, 200);
        let ids = tbls.get("identifiers").and_then(|v| v.as_array()).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].get("name").and_then(|v| v.as_str()), Some("agent_spans"));

        let (st, loaded) = cat.load_table("acme", "agent_spans");
        assert_eq!(st, 200);
        assert_eq!(
            loaded.get("metadata-location").and_then(|v| v.as_str()),
            Some(meta_loc.as_str())
        );

        // 4. Optimistic concurrency commit_table_snapshot
        // Wrong expected snapshot on fresh empty table (expected Some(999) when actual None) -> 409!
        let (st, _) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            Some(999),
            IcebergSnapshotCommit::append(1001, "file:///tmp/snap-1001.avro"),
        );
        assert_eq!(st, 409, "mismatched expected snapshot must return 409 Conflict");

        // Correct expected snapshot None -> succeeds with 200, seq = 1!
        let (st, c1) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            None,
            IcebergSnapshotCommit::append(1001, "file:///tmp/snap-1001.avro"),
        );
        assert_eq!(st, 200);
        let c1_meta = c1.get("metadata").unwrap();
        assert_eq!(c1_meta.get("last-sequence-number").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(c1_meta.get("current-snapshot-id").and_then(|v| v.as_i64()), Some(1001));
        assert_eq!(
            c1_meta
                .get("refs")
                .and_then(|r| r.get("main"))
                .and_then(|m| m.get("snapshot-id"))
                .and_then(|v| v.as_i64()),
            Some(1001)
        );
        let c1_loc = c1.get("metadata-location").and_then(|v| v.as_str()).unwrap();
        assert!(c1_loc.ends_with("v1.metadata.json"));
        assert!(Path::new(c1_loc).exists());

        // Stale OCC commit (still passing None instead of Some(1001)) -> 409 Conflict!
        let (st, _) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            None,
            IcebergSnapshotCommit::append(1002, "file:///tmp/snap-1002.avro"),
        );
        assert_eq!(st, 409, "stale snapshot commit must return 409 Conflict");

        // Fresh OCC commit passing Some(1001) -> succeeds with 200, seq = 2!
        let (st, c2) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            Some(1001),
            IcebergSnapshotCommit::append(1002, "file:///tmp/snap-1002.avro"),
        );
        assert_eq!(st, 200);
        assert_eq!(
            c2.get("metadata")
                .and_then(|m| m.get("last-sequence-number"))
                .and_then(|v| v.as_i64()),
            Some(2)
        );
        assert_eq!(
            c2.get("metadata")
                .and_then(|m| m.get("snapshot-log"))
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            2
        );
        let hint_path = cat_dir
            .join("warehouse")
            .join("acme")
            .join("agent_spans")
            .join("metadata")
            .join("version-hint.text");
        assert_eq!(fs::read_to_string(&hint_path).unwrap().trim(), "2");

        // 5. Persistence across reopen!
        drop(cat);
        let reopened = IcebergRestCatalog::open(&cat_dir, &warehouse).unwrap();
        let (st, reloaded) = reopened.load_table("acme", "agent_spans");
        assert_eq!(st, 200);
        assert_eq!(
            reloaded
                .get("metadata")
                .and_then(|m| m.get("current-snapshot-id"))
                .and_then(|v| v.as_i64()),
            Some(1002)
        );

        // 6. Drop table then drop namespace
        assert_eq!(reopened.drop_table("acme", "agent_spans").0, 204);
        assert_eq!(reopened.drop_table("acme", "agent_spans").0, 404);
        assert_eq!(reopened.drop_namespace("acme").0, 204);
        assert_eq!(reopened.drop_namespace("acme").0, 404);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_external_parquet_roundtrip_projection_and_rich_arrow_types() {
        let dir = fresh_temp_dir("ext_parquet_rt");
        let pq_path = dir.join("telemetry.parquet");

        let cols = vec![
            "trace_id".into(),
            "model".into(),
            "tokens".into(),
            "cost_usd".into(),
            "passed".into(),
            "token_ids".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("tr-001".into()),
                JsonValue::String("model-a".into()),
                JsonValue::Int(1250),
                JsonValue::Float(0.015),
                JsonValue::Bool(true),
                JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]),
            ],
            vec![
                JsonValue::String("tr-002".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Float(0.042),
                JsonValue::Bool(false),
                JsonValue::Null,
            ],
        ];
        write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

        // Full scan via ExternalTableRegistry + read_external_table_to_rows
        let reg = ExternalTableRegistry::open(&dir).unwrap();
        let def = reg
            .register(
                "ext_telemetry",
                ExternalTableEngine::Parquet,
                &pq_path.to_string_lossy(),
                &dir,
            )
            .unwrap();
        assert_eq!(reg.list().unwrap().len(), 1);
        assert_eq!(reg.get("EXT_TELEMETRY").unwrap().unwrap().name, "ext_telemetry");

        let (got_cols, got_rows) = read_external_table_to_rows(&def, &dir, None, None).unwrap();
        assert_eq!(got_cols, cols);
        assert_eq!(got_rows.len(), 2);
        assert_eq!(got_rows[0].get("trace_id"), Some(&JsonValue::String("tr-001".into())));
        assert_eq!(got_rows[0].get("tokens"), Some(&JsonValue::Int(1250)));
        assert_eq!(got_rows[0].get("passed"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            got_rows[0].get("token_ids"),
            Some(&JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]))
        );
        assert_eq!(got_rows[1].get("model"), Some(&JsonValue::Null));
        assert_eq!(got_rows[1].get("tokens"), Some(&JsonValue::Null));
        assert_eq!(got_rows[1].get("passed"), Some(&JsonValue::Bool(false)));

        // Column projection pushdown (reversed column order!)
        let proj = vec!["cost_usd".to_string(), "trace_id".to_string()];
        let (p_cols, p_rows) = read_parquet_file_to_rows(&pq_path, &dir, Some(&proj)).unwrap();
        assert_eq!(p_cols, proj);
        assert_eq!(p_rows.len(), 2);
        assert_eq!(p_rows[0].len(), 2);
        assert!(!p_rows[0].contains_key("model"));
        assert_eq!(p_rows[0].get("trace_id"), Some(&JsonValue::String("tr-001".into())));
        assert_eq!(p_rows[1].get("cost_usd"), Some(&JsonValue::Float(0.042)));

        // Rich Arrow types: Int8, Int16, Int32, UInt32, UInt64, Float32, LargeUtf8, Binary, Timestamp, Date32, Decimal128
        let rich_schema = Arc::new(Schema::new(vec![
            Field::new("i8", DataType::Int8, true),
            Field::new("i16", DataType::Int16, true),
            Field::new("i32", DataType::Int32, true),
            Field::new("u32", DataType::UInt32, true),
            Field::new("u64", DataType::UInt64, true),
            Field::new("f32", DataType::Float32, true),
            Field::new("lstr", DataType::LargeUtf8, true),
            Field::new("bin", DataType::Binary, true),
            Field::new("ts", DataType::Timestamp(TimeUnit::Microsecond, None), true),
            Field::new("dt", DataType::Date32, true),
            Field::new("dec", DataType::Decimal128(10, 2), true),
        ]));
        let mut i8b = Int8Builder::new();
        i8b.append_value(-7);
        let mut i16b = Int16Builder::new();
        i16b.append_value(32000);
        let mut i32b = Int32Builder::new();
        i32b.append_value(-123456);
        let mut u32b = UInt32Builder::new();
        u32b.append_value(4_000_000_000);
        let mut u64b = UInt64Builder::new();
        u64b.append_value(u64::MAX);
        let mut f32b = Float32Builder::new();
        f32b.append_value(1.5);
        let mut lsb = LargeStringBuilder::new();
        lsb.append_value("large-hello");
        let mut binb = BinaryBuilder::new();
        binb.append_value(b"\xde\xad\xbe\xef");
        let mut tsb = TimestampMicrosecondBuilder::new();
        tsb.append_value(1_700_000_000_123_456);
        let mut dtb = Date32Builder::new();
        dtb.append_value(19_700);
        let mut decb = Decimal128Builder::new().with_data_type(DataType::Decimal128(10, 2));
        decb.append_value(-12345);

        let batch = RecordBatch::try_new(
            rich_schema.clone(),
            vec![
                Arc::new(i8b.finish()),
                Arc::new(i16b.finish()),
                Arc::new(i32b.finish()),
                Arc::new(u32b.finish()),
                Arc::new(u64b.finish()),
                Arc::new(f32b.finish()),
                Arc::new(lsb.finish()),
                Arc::new(binb.finish()),
                Arc::new(tsb.finish()),
                Arc::new(dtb.finish()),
                Arc::new(decb.finish()),
            ],
        )
        .unwrap();
        let mut pq_buf = Vec::new();
        let mut writer = ArrowWriter::try_new(&mut pq_buf, rich_schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();

        let (_, rich_rows) = read_parquet_bytes_to_rows(&pq_buf, None).unwrap();
        assert_eq!(rich_rows.len(), 1);
        let r0 = &rich_rows[0];
        assert_eq!(r0.get("i8"), Some(&JsonValue::Int(-7)));
        assert_eq!(r0.get("i16"), Some(&JsonValue::Int(32000)));
        assert_eq!(r0.get("i32"), Some(&JsonValue::Int(-123456)));
        assert_eq!(r0.get("u32"), Some(&JsonValue::Int(4_000_000_000)));
        assert_eq!(
            r0.get("u64"),
            Some(&JsonValue::String(u64::MAX.to_string()))
        );
        assert_eq!(r0.get("f32"), Some(&JsonValue::Float(1.5)));
        assert_eq!(r0.get("lstr"), Some(&JsonValue::String("large-hello".into())));
        assert_eq!(
            r0.get("bin"),
            Some(&JsonValue::String(base64_encode(b"\xde\xad\xbe\xef")))
        );
        assert_eq!(r0.get("ts"), Some(&JsonValue::Int(1_700_000_000_123_456)));
        assert_eq!(r0.get("dt"), Some(&JsonValue::Int(19_700)));
        assert_eq!(r0.get("dec"), Some(&JsonValue::String("-123.45".into())));

        // Verify persistence of ExternalTableRegistry across reopen & drop
        drop(reg);
        let reg2 = ExternalTableRegistry::open(&dir).unwrap();
        assert_eq!(reg2.list().unwrap().len(), 1);
        assert!(reg2.drop("ext_telemetry").unwrap());
        assert!(!reg2.drop("ext_telemetry").unwrap());
        assert!(reg2.list().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bidirectional_iceberg_v2_roundtrip_local_and_object_store() {
        let dir = fresh_temp_dir("iceberg_bidir");
        let table_dir = dir.join("spans_lakehouse");
        let cat_dir = dir.join("iceberg_catalog");

        let cols = vec![
            "trace_id".into(),
            "model".into(),
            "latency_ms".into(),
            "cost_usd".into(),
            "ok".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("tr-alpha".into()),
                JsonValue::String("model-v1".into()),
                JsonValue::Int(140),
                JsonValue::Float(0.0125),
                JsonValue::Bool(true),
            ],
            vec![
                JsonValue::String("tr-beta".into()),
                JsonValue::String("model-v2".into()),
                JsonValue::Int(285),
                JsonValue::Float(0.031),
                JsonValue::Bool(false),
            ],
            vec![
                JsonValue::String("tr-gamma".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
        ];

        // 1. Export real Apache Iceberg v2 table (v1.metadata.json + Avro OCF manifest-list & manifest + Zstd Parquet)
        let report = export_iceberg_v2_local(&table_dir, "agent_spans", &cols, &rows).unwrap();
        let meta_text = fs::read_to_string(&report.metadata_path).unwrap();
        let meta_json = json::parse(&meta_text).unwrap();

        // 2. Register exported table live into IcebergRestCatalog
        let catalog = IcebergRestCatalog::open(&cat_dir, local_file_uri(&dir)).unwrap();
        catalog
            .register_exported_table("analytics", "agent_spans", &report, meta_json)
            .unwrap();
        let (st, loaded) = catalog.load_table("analytics", "agent_spans");
        assert_eq!(st, 200);
        assert_eq!(
            loaded
                .get("metadata")
                .and_then(|m| m.get("current-snapshot-id"))
                .and_then(|v| v.as_i64()),
            Some(report.snapshot_id)
        );

        // 3. Read back zero-copy via read_iceberg_table_to_rows (full scan + projection)
        let (read_cols, read_rows) =
            read_iceberg_table_to_rows(&report.table_location, &dir, None, None).unwrap();
        assert_eq!(read_cols, cols);
        assert_eq!(read_rows.len(), 3);
        assert_eq!(
            read_rows[0].get("trace_id"),
            Some(&JsonValue::String("tr-alpha".into()))
        );
        assert_eq!(read_rows[0].get("latency_ms"), Some(&JsonValue::Int(140)));
        assert_eq!(read_rows[0].get("cost_usd"), Some(&JsonValue::Float(0.0125)));
        assert_eq!(read_rows[0].get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            read_rows[1].get("model"),
            Some(&JsonValue::String("model-v2".into()))
        );
        assert_eq!(read_rows[1].get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(
            read_rows[2].get("trace_id"),
            Some(&JsonValue::String("tr-gamma".into()))
        );
        assert_eq!(read_rows[2].get("model"), Some(&JsonValue::Null));
        assert_eq!(read_rows[2].get("latency_ms"), Some(&JsonValue::Null));

        // Projected Iceberg scan
        let proj = vec!["trace_id".into(), "ok".into()];
        let (p_cols, p_rows) =
            read_iceberg_table_to_rows(&report.table_location, &dir, None, Some(&proj)).unwrap();
        assert_eq!(p_cols, proj);
        assert_eq!(p_rows.len(), 3);
        assert_eq!(p_rows[0].len(), 2);
        assert_eq!(p_rows[0].get("ok"), Some(&JsonValue::Bool(true)));

        // 4. Remote ObjectStore bidirectional Iceberg v2 roundtrip (s3:// via InMemoryObjectStore!)
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
        let remote_rep =
            export_iceberg_v2_object_store(&store, "lakehouse", "remote_spans", &cols, &rows)
                .unwrap();
        let (r_cols, r_rows) =
            read_iceberg_table_to_rows(&remote_rep.table_location, &dir, Some(&store), None)
                .unwrap();
        assert_eq!(r_cols, cols);
        assert_eq!(r_rows.len(), 3);
        assert_eq!(r_rows, read_rows);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_adversarial_security_traversal_symlink_ssrf_and_malicious_manifest() {
        let dir = fresh_temp_dir("iceberg_sec");
        let allowed = dir.join("sandbox");
        let outside = dir.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret_pq = outside.join("secret.parquet");
        write_zstd_parquet_file(
            &secret_pq,
            &["secret".into()],
            &[vec![JsonValue::String("top-secret".into())]],
        )
        .unwrap();

        // 1. Invalid Iceberg identifiers MUST be rejected!
        for bad in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "foo%20bar",
            "bad\0null",
            "ctrl\nchar",
            "has.dot",
            "..",
            &"a".repeat(129),
        ] {
            assert!(
                validate_iceberg_ident(bad).is_err(),
                "must reject invalid ident: {bad:?}"
            );
        }
        assert!(validate_iceberg_ident("valid_ns-01").is_ok());

        // 2. Path traversal, outside absolute paths, and SSRF schemes MUST be rejected!
        assert!(validate_external_location("../../etc/passwd", &allowed).is_err());
        assert!(validate_external_location("/etc/passwd", &allowed).is_err());
        assert!(validate_external_location("file:///etc/passwd", &allowed).is_err());
        assert!(validate_external_location("file://localhost/etc/passwd", &allowed).is_err());
        assert!(
            validate_external_location(&secret_pq.to_string_lossy(), &allowed).is_err(),
            "file outside allowed_local_dir must be rejected"
        );
        for ssrf in [
            "http://169.254.169.254/latest/meta-data/",
            "https://example.com/evil.parquet",
            "ftp://example.com/a.parquet",
            "gopher://127.0.0.1:6379/_INFO",
            "http:169.254.169.254",
            "s3://bucket/../../etc/passwd",
            "gs://bucket/a\0b.parquet",
        ] {
            assert!(
                validate_external_location(ssrf, &allowed).is_err(),
                "must reject SSRF/traversal URI: {ssrf}"
            );
        }

        // Valid object store URIs parse cleanly as ObjectStoreUri (never raw HTTP!)
        assert_eq!(
            validate_external_location("gs://demo-bucket/prefix/data.parquet", &allowed).unwrap(),
            ExternalLocation::ObjectStoreUri {
                scheme: "gs".into(),
                key: "demo-bucket/prefix/data.parquet".into()
            }
        );
        assert_eq!(
            validate_external_location("s3://demo-bucket/prefix/data.parquet", &allowed).unwrap(),
            ExternalLocation::ObjectStoreUri {
                scheme: "s3".into(),
                key: "demo-bucket/prefix/data.parquet".into()
            }
        );

        // 3. Symlink escape outside allowed_local_dir MUST be rejected!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let evil_link = allowed.join("escape.parquet");
            symlink(&secret_pq, &evil_link).unwrap();
            assert!(
                validate_external_location(&evil_link.to_string_lossy(), &allowed).is_err(),
                "symlink to outside file must be rejected"
            );
            assert!(
                read_parquet_file_to_rows(&evil_link, &allowed, None).is_err(),
                "read_parquet_file_to_rows must reject symlink escape"
            );

            let evil_dir_link = allowed.join("dir_escape");
            symlink(&outside, &evil_dir_link).unwrap();
            assert!(
                validate_external_location(
                    &evil_dir_link.join("secret.parquet").to_string_lossy(),
                    &allowed
                )
                .is_err(),
                "directory symlink escape must be rejected"
            );
        }

        // 4. Malicious Iceberg manifest pointing `file_path` outside `allowed_local_dir` MUST be rejected!
        let evil_table = allowed.join("evil_iceberg");
        let rep = export_iceberg_v2_local(
            &evil_table,
            "evil_tbl",
            &["k".into()],
            &[vec![JsonValue::String("ok".into())]],
        )
        .unwrap();

        // Forge a syntactically valid Avro OCF manifest whose `data_file.file_path` points to `secret_pq` outside `allowed`!
        let manifest_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"}]}}]}"#;
        let mut datum = Vec::new();
        encode_i64(1, &mut datum); // status = ADDED
        encode_i64(0, &mut datum); // content = DATA
        let evil_uri = local_file_uri(&secret_pq);
        encode_i64(evil_uri.len() as i64, &mut datum);
        datum.extend_from_slice(evil_uri.as_bytes());
        encode_i64(7, &mut datum);
        datum.extend_from_slice(b"PARQUET");

        let sync = [0x42u8; 16];
        let mut evil_ocf = Vec::new();
        evil_ocf.extend_from_slice(b"Obj\x01");
        encode_i64(2, &mut evil_ocf);
        encode_i64(11, &mut evil_ocf);
        evil_ocf.extend_from_slice(b"avro.schema");
        encode_i64(manifest_schema.len() as i64, &mut evil_ocf);
        evil_ocf.extend_from_slice(manifest_schema.as_bytes());
        encode_i64(10, &mut evil_ocf);
        evil_ocf.extend_from_slice(b"avro.codec");
        encode_i64(4, &mut evil_ocf);
        evil_ocf.extend_from_slice(b"null");
        evil_ocf.push(0x00);
        evil_ocf.extend_from_slice(&sync);
        encode_i64(1, &mut evil_ocf);
        encode_i64(datum.len() as i64, &mut evil_ocf);
        evil_ocf.extend_from_slice(&datum);
        evil_ocf.extend_from_slice(&sync);

        fs::write(&rep.manifest_path, &evil_ocf).unwrap();
        let err = read_iceberg_table_to_rows(&rep.table_location, &allowed, None, None)
            .expect_err("malicious Iceberg manifest referencing outside file MUST fail!");
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for sandbox escape, got: {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zip_bomb_row_and_cell_byte_caps_enforced() {
        let cols = vec!["id".into(), "payload".into()];
        let rows: Vec<Vec<JsonValue>> = (0..50)
            .map(|i| vec![JsonValue::Int(i), JsonValue::String("X".repeat(256))])
            .collect();
        let pq_bytes = encode_zstd_parquet_bytes(&cols, &rows).unwrap();

        // Row cap enforcement (50 rows > cap 10)
        let row_err = read_parquet_bytes_to_rows_bounded(&pq_bytes, None, 10, 1024 * 1024)
            .expect_err("must reject when row count exceeds max_rows");
        assert!(matches!(row_err, DbError::PayloadTooLarge(_)));

        // Decompressed cell-byte zip-bomb cap enforcement (50 * ~264 bytes > cap 1024)
        let cell_err = read_parquet_bytes_to_rows_bounded(&pq_bytes, None, 1000, 1024)
            .expect_err("must reject when decompressed cell bytes exceed max_cell_bytes");
        assert!(matches!(cell_err, DbError::PayloadTooLarge(_)));

        // Within bounds succeeds cleanly
        let (_, ok_rows) = read_parquet_bytes_to_rows_bounded(&pq_bytes, None, 100, 65536).unwrap();
        assert_eq!(ok_rows.len(), 50);

        // Corrupt Avro sync marker must be rejected!
        let mut bad_avro = b"Obj\x01".to_vec();
        bad_avro.extend_from_slice(&[0u8; 32]);
        assert!(decode_avro_ocf(&bad_avro, 1024).is_err());
    }

    #[test]
    fn test_concurrent_occ_commits_exactly_one_winner() {
        let dir = fresh_temp_dir("iceberg_occ_race");
        let cat = Arc::new(
            IcebergRestCatalog::open(dir.join("cat"), "file:///tmp/wh").unwrap(),
        );
        assert_eq!(cat.create_namespace("race_ns", BTreeMap::new()).0, 200);
        let fields = vec![IcebergFieldDef::new(0, "id", "long", true)];
        assert_eq!(
            cat.create_table("race_ns", "race_tbl", fields, BTreeMap::new(), None)
                .0,
            200
        );

        // Empty newly-created table is also readable zero-copy with exact schema and 0 rows!
        let (_, loaded) = cat.load_table("race_ns", "race_tbl");
        let meta_loc = loaded
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap();
        let (empty_cols, empty_rows) =
            read_iceberg_table_to_rows(meta_loc, &dir, None, None).unwrap();
        assert_eq!(empty_cols, vec!["id".to_string()]);
        assert!(empty_rows.is_empty());

        // 8 concurrent writers race with expected_snapshot_id = None -> EXACTLY 1 wins (200), 7 get 409!
        let mut handles = Vec::new();
        for tid in 1i64..=8 {
            let c = Arc::clone(&cat);
            handles.push(std::thread::spawn(move || {
                c.commit_table_snapshot(
                    "race_ns",
                    "race_tbl",
                    None,
                    IcebergSnapshotCommit::append(
                        5000 + tid,
                        format!("file:///tmp/snap-{tid}.avro"),
                    ),
                )
                .0
            }));
        }
        let statuses: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners = statuses.iter().filter(|&&s| s == 200).count();
        let conflicts = statuses.iter().filter(|&&s| s == 409).count();
        assert_eq!(winners, 1, "exactly one concurrent OCC writer must win");
        assert_eq!(conflicts, 7, "all 7 losing OCC writers must receive 409 Conflict");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_iceberg_multi_file_deleted_status_zstd_avro_and_cross_domain_pinning() {
        let dir = fresh_temp_dir("iceberg_multi");
        let allowed = dir.join("sandbox");
        let sibling_evil = dir.join("sandbox_evil");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&sibling_evil).unwrap();

        // Sibling prefix directory MUST NOT bypass `starts_with`!
        let sibling_pq = sibling_evil.join("leak.parquet");
        write_zstd_parquet_file(
            &sibling_pq,
            &["x".into()],
            &[vec![JsonValue::Int(999)]],
        )
        .unwrap();
        assert!(
            validate_external_location(&sibling_pq.to_string_lossy(), &allowed).is_err(),
            "sibling prefix dir sandbox_evil must NOT pass sandbox containment!"
        );

        // ExternalTableRegistry rejects reserved built-in table names & SSRF locations!
        let reg = ExternalTableRegistry::open(&allowed).unwrap();
        assert!(reg
            .register("spans", ExternalTableEngine::Parquet, "s3://b/k.parquet", &allowed)
            .is_err());
        assert!(reg
            .register(
                "evil_ssrf",
                ExternalTableEngine::Parquet,
                "http://169.254.169.254/latest/meta-data/",
                &allowed
            )
            .is_err());

        // Multi-file Iceberg v2 table with EXISTING (0), ADDED (1), and DELETED (2) entries in a Zstd Avro OCF manifest!
        let tbl_dir = allowed.join("multi_tbl");
        let data_dir = tbl_dir.join("data");
        let meta_dir = tbl_dir.join("metadata");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&meta_dir).unwrap();

        let p1 = data_dir.join("part1.parquet");
        let p2 = data_dir.join("part2.parquet");
        let p_del = data_dir.join("deleted.parquet");
        let cols = vec!["id".into(), "tag".into()];
        write_zstd_parquet_file(&p1, &cols, &[vec![JsonValue::Int(1), JsonValue::String("existing".into())]]).unwrap();
        write_zstd_parquet_file(&p2, &cols, &[vec![JsonValue::Int(2), JsonValue::String("added".into())]]).unwrap();
        write_zstd_parquet_file(&p_del, &cols, &[vec![JsonValue::Int(99), JsonValue::String("deleted".into())]]).unwrap();

        let write_str = |s: &str, out: &mut Vec<u8>| {
            encode_i64(s.len() as i64, out);
            out.extend_from_slice(s.as_bytes());
        };
        let manifest_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"}]}}]}"#;
        let mut raw_records = Vec::new();
        for (status, path) in [(0i64, &p1), (1i64, &p2), (2i64, &p_del)] {
            encode_i64(status, &mut raw_records);
            encode_i64(0, &mut raw_records); // content = DATA
            let uri = local_file_uri(path);
            write_str(&uri, &mut raw_records);
            write_str("PARQUET", &mut raw_records);
        }
        let zstd_block = zstd::bulk::compress(&raw_records, 3).unwrap();
        let sync = [0x99u8; 16];
        let mut mf_ocf = Vec::new();
        mf_ocf.extend_from_slice(b"Obj\x01");
        encode_i64(2, &mut mf_ocf);
        write_str("avro.schema", &mut mf_ocf);
        write_str(manifest_schema, &mut mf_ocf);
        write_str("avro.codec", &mut mf_ocf);
        write_str("zstandard", &mut mf_ocf);
        mf_ocf.push(0x00);
        mf_ocf.extend_from_slice(&sync);
        encode_i64(3, &mut mf_ocf); // 3 records in block
        encode_i64(zstd_block.len() as i64, &mut mf_ocf);
        mf_ocf.extend_from_slice(&zstd_block);
        mf_ocf.extend_from_slice(&sync);

        let mf_path = meta_dir.join("m0.avro");
        fs::write(&mf_path, &mf_ocf).unwrap();

        let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"content","type":"int"}]}"#;
        let mut ml_datum = Vec::new();
        write_str(&local_file_uri(&mf_path), &mut ml_datum);
        encode_i64(0, &mut ml_datum); // DATA manifest
        let mut ml_ocf = Vec::new();
        ml_ocf.extend_from_slice(b"Obj\x01");
        encode_i64(2, &mut ml_ocf);
        write_str("avro.schema", &mut ml_ocf);
        write_str(ml_schema, &mut ml_ocf);
        write_str("avro.codec", &mut ml_ocf);
        write_str("null", &mut ml_ocf);
        ml_ocf.push(0x00);
        ml_ocf.extend_from_slice(&sync);
        encode_i64(1, &mut ml_ocf);
        encode_i64(ml_datum.len() as i64, &mut ml_ocf);
        ml_ocf.extend_from_slice(&ml_datum);
        ml_ocf.extend_from_slice(&sync);

        let ml_path = meta_dir.join("snap-1.avro");
        fs::write(&ml_path, &ml_ocf).unwrap();

        // The URI goes in as an escaped JSON string, so a `\` or `"` in the path stays valid JSON.
        let ml_uri_json = JsonValue::String(local_file_uri(&ml_path)).to_canonical_string();
        let meta_json = format!(
            r#"{{"format-version":2,"current-schema-id":0,"schemas":[{{"schema-id":0,"type":"struct","fields":[{{"id":1,"name":"id","required":false,"type":"long"}},{{"id":2,"name":"tag","required":false,"type":"string"}}]}}],"current-snapshot-id":777,"snapshots":[{{"snapshot-id":777,"manifest-list":{}}}]}}"#,
            ml_uri_json
        );
        fs::write(meta_dir.join("v1.metadata.json"), meta_json).unwrap();
        fs::write(meta_dir.join("version-hint.text"), "1\n").unwrap();

        let (got_cols, got_rows) =
            read_iceberg_table_to_rows(&tbl_dir.to_string_lossy(), &allowed, None, None).unwrap();
        assert_eq!(got_cols, cols);
        assert_eq!(got_rows.len(), 2, "DELETED (status=2) Parquet file must be excluded!");
        assert_eq!(got_rows[0].get("tag"), Some(&JsonValue::String("existing".into())));
        assert_eq!(got_rows[1].get("tag"), Some(&JsonValue::String("added".into())));

        // Bounded data-file cap enforcement (2 active files > max_data_files 1)
        let cap_err = read_iceberg_table_to_rows_bounded(
            &tbl_dir.to_string_lossy(),
            &allowed,
            None,
            None,
            MAX_EXTERNAL_FILE_BYTES,
            MAX_EXTERNAL_ROWS,
            MAX_EXTERNAL_CELL_BYTES,
            1,
        )
        .expect_err("must reject when active data files exceed max_data_files");
        assert!(matches!(cap_err, DbError::PayloadTooLarge(_)));

        // Cross-domain pinning: remote s3:// Iceberg metadata referencing local file:// MUST be rejected!
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
        let evil_remote_meta = format!(
            r#"{{"format-version":2,"current-schema-id":0,"schemas":[],"current-snapshot-id":1,"snapshots":[{{"snapshot-id":1,"manifest-list":{}}}]}}"#,
            ml_uri_json
        );
        store
            .put("evil_remote/metadata/v1.metadata.json", evil_remote_meta.as_bytes())
            .unwrap();
        store
            .put("evil_remote/metadata/version-hint.text", b"1\n")
            .unwrap();
        let cross_err =
            read_iceberg_table_to_rows("s3://evil_remote", &allowed, Some(&store), None)
                .expect_err("remote s3:// Iceberg table referencing local file:// MUST be rejected!");
        assert!(matches!(cross_err, DbError::InvalidArgument(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_drop_purge_pause_hook_blocks_overlapping_create_and_allows_reads() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_purge_hook_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cat = Arc::new(
            IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open catalog"),
        );
        assert_eq!(cat.create_namespace("acme", BTreeMap::new()).0, 200);
        let tbl_dir = dir.join("race_hook_tbl");
        let tbl_uri = local_file_uri(&tbl_dir);
        let fields = vec![IcebergFieldDef::new(1, "id", "long", true)];
        assert_eq!(
            cat.create_table(
                "acme",
                "target",
                fields.clone(),
                BTreeMap::new(),
                Some(tbl_uri.clone()),
            )
            .0,
            200
        );
        assert_eq!(
            cat.create_table("acme", "other", fields.clone(), BTreeMap::new(), None)
                .0,
            200
        );
        fs::create_dir_all(tbl_dir.join("data")).unwrap();
        let data_file = tbl_dir.join("data/part-0.parquet");
        fs::write(&data_file, b"old-data").unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        cat.set_after_persist_before_purge_hook(Some(Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        })));

        let cat_del = Arc::clone(&cat);
        let t_del = std::thread::spawn(move || cat_del.drop_table_with_purge("acme", "target", true));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("purge must reach pause hook after persisting pending_purges");

        // While purge is paused between persist_state and filesystem unlink:
        // (1) Unrelated catalog reads proceed immediately without blocking on purge I/O.
        assert_eq!(cat.load_table("acme", "other").0, 200);
        // (2) Overlapping create at the same location is refused with 409 (pending purge).
        let (st_conflict, body_conflict) = cat.create_table(
            "acme",
            "target",
            fields.clone(),
            BTreeMap::new(),
            Some(tbl_uri.clone()),
        );
        assert_eq!(
            st_conflict, 409,
            "overlapping create during in-flight purge must return 409: {body_conflict:?}"
        );

        let _ = release_tx.send(());
        let (st_del, body_del) = t_del.join().unwrap();
        assert_eq!(st_del, 204, "{body_del:?}");
        assert!(!data_file.exists(), "purge must delete old data file");
        cat.set_after_persist_before_purge_hook(None);

        // After purge completes and clears pending_purges, re-create succeeds and survives.
        let (st_re, body_re) = cat.create_table(
            "acme",
            "target",
            fields,
            BTreeMap::new(),
            Some(tbl_uri),
        );
        assert_eq!(st_re, 200, "{body_re:?}");
        let meta_loc = body_re
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(Path::new(meta_loc).exists(), "re-created metadata must exist");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_retry_pending_purges_recovers_after_crash() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_retry_pending_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tbl_dir = dir.join("crash_tbl");
        fs::create_dir_all(tbl_dir.join("data")).unwrap();
        fs::create_dir_all(tbl_dir.join("metadata")).unwrap();
        let data_file = tbl_dir.join("data/part-0.parquet");
        let meta_file = tbl_dir.join("metadata/v0.metadata.json");
        fs::write(&data_file, b"pending-bytes").unwrap();
        fs::write(&meta_file, b"{}").unwrap();

        let state_json = format!(
            r#"{{
                "version": 1,
                "namespaces": {{"acme": {{"properties": {{}}, "tables": {{}}}}}},
                "pending_purges": {{
                    "acme.crashed": {{
                        "table_location": "{tbl_uri}",
                        "metadata_location": "{meta_str}",
                        "metadata": {{"format-version": 2, "table-uuid": "u-crash", "location": "{tbl_uri}", "last-sequence-number": 0, "snapshots": [], "metadata-log": []}}
                    }}
                }}
            }}"#,
            tbl_uri = local_file_uri(&tbl_dir),
            meta_str = meta_file.to_string_lossy().replace('\\', "\\\\"),
        );
        fs::write(dir.join("catalog_state.json"), state_json).unwrap();

        let cat = IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open catalog");
        let (completed, errs) = cat.retry_pending_purges();
        assert_eq!(completed, 1);
        assert!(errs.is_empty(), "unexpected retry errors: {errs:?}");
        assert!(!data_file.exists(), "retry_pending_purges must remove data file");
        assert!(!meta_file.exists(), "retry_pending_purges must remove metadata file");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_concurrent_drop_purge_and_recreate_never_deletes_recreated_table() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_concurrent_purge_recreate_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cat = Arc::new(
            IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open catalog"),
        );
        assert_eq!(cat.create_namespace("acme", BTreeMap::new()).0, 200);
        let fields = vec![IcebergFieldDef::new(1, "id", "long", true)];
        let (st_c1, body_c1) =
            cat.create_table("acme", "target", fields.clone(), BTreeMap::new(), None);
        assert_eq!(st_c1, 200, "{body_c1:?}");
        let old_meta_loc = body_c1
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let tbl_dir = dir.join("acme").join("target");
        fs::create_dir_all(tbl_dir.join("data")).unwrap();
        let old_data = tbl_dir.join("data/old-part.parquet");
        fs::write(&old_data, b"old-data").unwrap();

        let (t1_entered_tx, t1_entered_rx) = std::sync::mpsc::channel::<()>();
        let (t1_release_tx, t1_release_rx) = std::sync::mpsc::channel::<()>();
        let t1_release_rx = Arc::new(Mutex::new(t1_release_rx));
        cat.set_after_persist_before_purge_hook(Some(Arc::new(move || {
            let _ = t1_entered_tx.send(());
            let _ = t1_release_rx.lock().unwrap().recv();
        })));

        let (t2_wait_tx, t2_wait_rx) = std::sync::mpsc::channel::<()>();
        cat.set_on_wait_inflight_purge_hook(Some(Arc::new(move || {
            let _ = t2_wait_tx.send(());
        })));

        // T1 begins DROP ?purgeRequested=true and pauses before filesystem walk.
        let cat_t1 = Arc::clone(&cat);
        let t1 = std::thread::spawn(move || cat_t1.drop_table_with_purge("acme", "target", true));
        t1_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("T1 must reach pause hook after persisting pending_purges");

        // T2 concurrently retries DROP ?purgeRequested=true on the same table:
        // it must wait on T1's single-flight purge instead of starting a second walk.
        let cat_t2 = Arc::clone(&cat);
        let t2 = std::thread::spawn(move || cat_t2.drop_table_with_purge("acme", "target", true));
        t2_wait_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("T2 must attach to T1's in-flight purge");

        // While T1 is still running and T2 is waiting, re-creating at the same default location
        // must be refused with 409.
        assert_eq!(
            cat.create_table("acme", "target", fields.clone(), BTreeMap::new(), None)
                .0,
            409
        );

        // Release T1 and immediately re-create `acme.target` at the exact same default location
        // as soon as T1 returns 204 (even concurrently with T2 waking up).
        let _ = t1_release_tx.send(());
        let (st_t1, body_t1) = t1.join().unwrap();
        assert_eq!(st_t1, 204, "{body_t1:?}");
        assert!(!old_data.exists(), "T1 must remove old data file");
        assert!(!Path::new(&old_meta_loc).exists(), "T1 must remove old metadata file");

        cat.set_after_persist_before_purge_hook(None);
        cat.set_on_wait_inflight_purge_hook(None);

        let (st_re, body_re) = cat.create_table("acme", "target", fields, BTreeMap::new(), None);
        assert_eq!(st_re, 200, "re-create after T1 completes must succeed: {body_re:?}");
        let new_meta_loc = body_re
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        let new_meta_dir = Path::new(&new_meta_loc).parent().unwrap().to_path_buf();
        let new_hint = new_meta_dir.join("version-hint.text");
        fs::create_dir_all(tbl_dir.join("data")).unwrap();
        let new_data = tbl_dir.join("data/new-part.parquet");
        fs::write(&new_data, b"new-data").unwrap();

        // T2 must finish cleanly with 204 without unlinking any file of the re-created table.
        let (st_t2, body_t2) = t2.join().unwrap();
        assert_eq!(st_t2, 204, "{body_t2:?}");
        assert_eq!(cat.load_table("acme", "target").0, 200);
        assert!(
            Path::new(&new_meta_loc).exists(),
            "re-created metadata JSON must survive concurrent purge completion"
        );
        assert!(
            new_hint.exists(),
            "re-created version-hint.text must survive concurrent purge completion"
        );
        assert_eq!(
            fs::read(&new_data).expect("re-created data file must survive"),
            b"new-data"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pending_purge_non_overlapping_recreate_does_not_overwrite_or_clear_other_purge() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_non_overlap_pending_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cat = Arc::new(
            IcebergRestCatalog::open(&dir, local_file_uri(&dir)).expect("open catalog"),
        );
        assert_eq!(cat.create_namespace("acme", BTreeMap::new()).0, 200);
        let fields = vec![IcebergFieldDef::new(1, "id", "long", true)];
        let loc1 = dir.join("loc1");
        let loc2 = dir.join("loc2");
        let uri1 = local_file_uri(&loc1);
        let uri2 = local_file_uri(&loc2);

        assert_eq!(
            cat.create_table("acme", "t", fields.clone(), BTreeMap::new(), Some(uri1.clone()))
                .0,
            200
        );
        fs::create_dir_all(loc1.join("data")).unwrap();
        let f1 = loc1.join("data/part-1.parquet");
        fs::write(&f1, b"loc1").unwrap();

        // Pause T1's purge of loc1 after persisting pending_purges.
        let (t1_entered_tx, t1_entered_rx) = std::sync::mpsc::channel::<()>();
        let (t1_release_tx, t1_release_rx) = std::sync::mpsc::channel::<()>();
        let t1_release_rx = Arc::new(Mutex::new(t1_release_rx));
        let hook_calls = Arc::new(AtomicU64::new(0));
        let hook_calls_cb = Arc::clone(&hook_calls);
        cat.set_after_persist_before_purge_hook(Some(Arc::new(move || {
            if hook_calls_cb.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = t1_entered_tx.send(());
                let _ = t1_release_rx.lock().unwrap().recv();
            }
        })));

        let cat_t1 = Arc::clone(&cat);
        let t1 = std::thread::spawn(move || cat_t1.drop_table_with_purge("acme", "t", true));
        t1_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("T1 must pause after persisting loc1 pending purge");

        // While loc1 purge is paused, re-create `acme.t` at non-overlapping loc2.
        assert_eq!(
            cat.create_table("acme", "t", fields.clone(), BTreeMap::new(), Some(uri2.clone()))
                .0,
            200
        );
        fs::create_dir_all(loc2.join("data")).unwrap();
        let f2 = loc2.join("data/part-2.parquet");
        fs::write(&f2, b"loc2").unwrap();

        // Start T2's purge of loc2 (it gets a distinct pending_purges key and must not clobber loc1).
        let (t2_entered_tx, t2_entered_rx) = std::sync::mpsc::channel::<()>();
        let (t2_release_tx, t2_release_rx) = std::sync::mpsc::channel::<()>();
        let t2_release_rx = Arc::new(Mutex::new(t2_release_rx));
        cat.set_after_persist_before_purge_hook(Some(Arc::new(move || {
            let _ = t2_entered_tx.send(());
            let _ = t2_release_rx.lock().unwrap().recv();
        })));

        let cat_t2 = Arc::clone(&cat);
        let t2 = std::thread::spawn(move || cat_t2.drop_table_with_purge("acme", "t", true));
        t2_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("T2 must pause after persisting loc2 pending purge");

        // Both loc1 and loc2 must simultaneously be protected by pending_purges.
        assert_eq!(
            cat.create_table("acme", "t", fields.clone(), BTreeMap::new(), Some(uri1.clone()))
                .0,
            409
        );
        assert_eq!(
            cat.create_table("acme", "t", fields.clone(), BTreeMap::new(), Some(uri2.clone()))
                .0,
            409
        );

        // Release T1 (loc1). Finishing loc1 must clear ONLY loc1's entry, leaving loc2 protected.
        let _ = t1_release_tx.send(());
        assert_eq!(t1.join().unwrap().0, 204);
        assert!(!f1.exists(), "loc1 data file must be purged");
        assert!(f2.exists(), "loc2 data file must remain until T2 runs");
        assert_eq!(
            cat.create_table("acme", "t", fields.clone(), BTreeMap::new(), Some(uri2.clone()))
                .0,
            409,
            "loc2 must remain protected after loc1 completes"
        );

        // Now release T2 (loc2).
        let _ = t2_release_tx.send(());
        assert_eq!(t2.join().unwrap().0, 204);
        assert!(!f2.exists(), "loc2 data file must be purged");
        cat.set_after_persist_before_purge_hook(None);

        // Once both purges complete, loc2 can be re-created cleanly.
        assert_eq!(
            cat.create_table("acme", "t", fields, BTreeMap::new(), Some(uri2))
                .0,
            200
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_level2_metadata_version_deterministic_with_leftover_crashed_files() {
        let dir = fresh_temp_dir("iceberg_l2_replay_det");
        let dir_clean = dir.join("peer_clean");
        let dir_crashed = dir.join("peer_crashed");
        fs::create_dir_all(&dir_clean).unwrap();
        fs::create_dir_all(&dir_crashed).unwrap();

        let peer_clean =
            IcebergRestCatalog::open(&dir_clean, local_file_uri(&dir_clean)).expect("open clean");
        let peer_crashed = IcebergRestCatalog::open(&dir_crashed, local_file_uri(&dir_crashed))
            .expect("open crashed");

        assert_eq!(peer_clean.create_namespace("ns", BTreeMap::new()).0, 200);
        assert_eq!(peer_crashed.create_namespace("ns", BTreeMap::new()).0, 200);

        let fields = vec![IcebergFieldDef::new(1, "id", "long", true)];
        let crashed_meta_dir = dir_crashed.join("ns/tbl/metadata");
        let clean_meta_dir = dir_clean.join("ns/tbl/metadata");

        let assert_peers_match = |label: &str,
                                  r_clean: &JsonValue,
                                  r_crashed: &JsonValue,
                                  expected_ver: i64| {
            let fname = format!("v{expected_ver}.metadata.json");
            let loc_clean = r_clean
                .get("metadata-location")
                .and_then(|v| v.as_str())
                .expect("clean metadata-location");
            let loc_crashed = r_crashed
                .get("metadata-location")
                .and_then(|v| v.as_str())
                .expect("crashed metadata-location");
            assert_eq!(
                Path::new(loc_clean).file_name().and_then(|n| n.to_str()),
                Some(fname.as_str()),
                "{label}: clean peer filename mismatch"
            );
            assert_eq!(
                Path::new(loc_crashed).file_name().and_then(|n| n.to_str()),
                Some(fname.as_str()),
                "{label}: crashed peer filename mismatch"
            );
            let m_clean = r_clean.get("metadata").expect("clean metadata");
            let m_crashed = r_crashed.get("metadata").expect("crashed metadata");
            assert_eq!(
                m_clean.get("last-sequence-number").and_then(|v| v.as_i64()),
                Some(expected_ver),
                "{label}: clean last-sequence-number"
            );
            assert_eq!(
                m_crashed
                    .get("last-sequence-number")
                    .and_then(|v| v.as_i64()),
                Some(expected_ver),
                "{label}: crashed last-sequence-number"
            );
            let snap_seqs = |m: &JsonValue| -> Vec<(i64, i64)> {
                m.get("snapshots")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|s| {
                                Some((
                                    s.get("snapshot-id")?.as_i64()?,
                                    s.get("sequence-number")?.as_i64()?,
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            assert_eq!(
                snap_seqs(m_clean),
                snap_seqs(m_crashed),
                "{label}: snapshot sequence-numbers must match across replicas"
            );
            assert_eq!(
                fs::read_to_string(clean_meta_dir.join("version-hint.text")).unwrap(),
                expected_ver.to_string(),
                "{label}: clean version-hint.text"
            );
            assert_eq!(
                fs::read_to_string(crashed_meta_dir.join("version-hint.text")).unwrap(),
                expected_ver.to_string(),
                "{label}: crashed version-hint.text"
            );
            let written_crashed = fs::read_to_string(loc_crashed).unwrap();
            assert!(
                written_crashed.contains(&format!("\"last-sequence-number\":{expected_ver}")),
                "{label}: leftover file on crashed peer must be overwritten atomically"
            );
        };

        let _lvl_guard = crate::cluster::apply_level::ApplyLevelScope::enter(
            crate::cluster::apply_level::LEVEL_ICEBERG_CATALOG_V2,
        );

        // 1. create_table: plant leftover v0/v1/v9 files on peer_crashed before replay.
        fs::create_dir_all(&crashed_meta_dir).unwrap();
        for n in [0, 1, 9] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-before-persist",
            )
            .unwrap();
        }
        fs::write(crashed_meta_dir.join("version-hint.text"), "9").unwrap();

        let (st1, b1) =
            peer_clean.create_table("ns", "tbl", fields.clone(), BTreeMap::new(), None);
        let (st2, b2) =
            peer_crashed.create_table("ns", "tbl", fields.clone(), BTreeMap::new(), None);
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("create_table", &b1, &b2, 0);

        // 2. commit_table_snapshot: plant leftover v1/v2 on peer_crashed before replay.
        for n in [1, 2] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-snap",
            )
            .unwrap();
        }
        let commit1 = IcebergSnapshotCommit::append(101, "file:///tmp/s101.avro");
        let (st1, b1) = peer_clean.commit_table_snapshot("ns", "tbl", None, commit1.clone());
        let (st2, b2) = peer_crashed.commit_table_snapshot("ns", "tbl", None, commit1);
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("commit_table_snapshot", &b1, &b2, 1);

        // 3. commit_table_updates (add-snapshot + set-snapshot-ref): plant leftover v2/v3.
        for n in [2, 3] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-updates",
            )
            .unwrap();
        }
        let snap_update = json::parse(
            r#"[{"action":"add-snapshot","snapshot":{"snapshot-id":102,"manifest-list":"file:///tmp/s102.avro","summary":{"operation":"append"}}},{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":102}]"#,
        )
        .unwrap();
        let upd_slice = snap_update.as_array().unwrap();
        let (st1, b1) = peer_clean.commit_table_updates("ns", "tbl", &[], upd_slice);
        let (st2, b2) = peer_crashed.commit_table_updates("ns", "tbl", &[], upd_slice);
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("commit_table_updates_snapshot", &b1, &b2, 2);

        // 4. commit_table_updates (metadata-only set-properties): plant leftover v3/v4.
        for n in [3, 4] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-props",
            )
            .unwrap();
        }
        let prop_update = json::parse(
            r#"[{"action":"set-properties","updates":{"owner":"team"}}]"#,
        )
        .unwrap();
        let prop_slice = prop_update.as_array().unwrap();
        let (st1, b1) = peer_clean.commit_table_updates("ns", "tbl", &[], prop_slice);
        let (st2, b2) = peer_crashed.commit_table_updates("ns", "tbl", &[], prop_slice);
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("commit_table_updates_props", &b1, &b2, 3);

        // 5. set_snapshot_ref: plant leftover v4/v5.
        for n in [4, 5] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-setref",
            )
            .unwrap();
        }
        let (st1, b1) =
            peer_clean.set_snapshot_ref("ns", "tbl", "release", "tag", 102, None, None);
        let (st2, b2) =
            peer_crashed.set_snapshot_ref("ns", "tbl", "release", "tag", 102, None, None);
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("set_snapshot_ref", &b1, &b2, 4);

        // 6. remove_snapshot_ref: plant leftover v5/v6.
        for n in [5, 6] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-rmref",
            )
            .unwrap();
        }
        let (st1, b1) = peer_clean.remove_snapshot_ref("ns", "tbl", "release");
        let (st2, b2) = peer_crashed.remove_snapshot_ref("ns", "tbl", "release");
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("remove_snapshot_ref", &b1, &b2, 5);

        // 7. drop without purge + re-create: both peers deterministically advance to v6 from
        //    replicated `dropped_metadata_versions`, ignoring leftover v6/v7 files on peer_crashed.
        assert_eq!(peer_clean.drop_table_with_purge("ns", "tbl", false).0, 204);
        assert_eq!(peer_crashed.drop_table_with_purge("ns", "tbl", false).0, 204);
        for n in [6, 7] {
            fs::write(
                crashed_meta_dir.join(format!("v{n}.metadata.json")),
                b"corrupt-leftover-recreate",
            )
            .unwrap();
        }
        let (st1, b1) = peer_clean.create_table("ns", "tbl", fields.clone(), BTreeMap::new(), None);
        let (st2, b2) = peer_crashed.create_table("ns", "tbl", fields, BTreeMap::new(), None);
        assert_eq!((st1, st2), (200, 200));
        assert_peers_match("recreate_after_unpurged_drop", &b1, &b2, 6);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_iceberg_nested_defaults_and_statistics_preserve_catalog_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_default_depth_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let cat = IcebergRestCatalog::open(&dir, "file:///tmp/wh").unwrap();
        assert_eq!(cat.create_namespace("acme", BTreeMap::new()).0, 200);

        // Positive control: shallow valid initial-default and write-default succeed and reopen.
        let valid_schema = json::parse(
            r#"{"type":"struct","fields":[{"id":1,"name":"a","type":"string","initial-default":"ok","write-default":[1,2]}]}"#,
        )
        .unwrap();
        let (st_ok, _) = cat.create_table_from_spec(
            "acme",
            "valid_tbl",
            Some(&valid_schema),
            None,
            None,
            BTreeMap::new(),
            None,
        );
        assert_eq!(st_ok, 200, "positive control valid defaults must succeed");
        let reopened_ok = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("positive control catalog must reopen cleanly");
        assert_eq!(reopened_ok.load_table("acme", "valid_tbl").0, 200);

        // Build 122 nested empty arrays: parses in request JSON and persists/reopens in catalog_state.json.
        let deep_arrays = format!("{}{}", "[".repeat(122), "]".repeat(122));
        let deep_arrays_val = json::parse(&deep_arrays).unwrap();

        // 1. create_table_from_spec with deeply nested write-default succeeds (200), preserves value, and reopens.
        let deep_write_schema = json::parse(&format!(
            r#"{{"type":"struct","fields":[{{"id":1,"name":"a","type":"string","write-default":{deep_arrays}}}]}}"#
        ))
        .unwrap();
        let (st_wd, _) = cat.create_table_from_spec(
            "acme",
            "deep_wd",
            Some(&deep_write_schema),
            None,
            None,
            BTreeMap::new(),
            None,
        );
        assert_eq!(
            st_wd, 200,
            "deeply nested write-default on create_table must succeed with 200"
        );
        let reopened_wd = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("catalog must reopen cleanly after deeply nested write-default");
        let (st_load_wd, load_wd) = reopened_wd.load_table("acme", "deep_wd");
        assert_eq!(st_load_wd, 200);
        assert_eq!(
            load_wd
                .get("metadata")
                .unwrap()
                .get("schemas")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("fields")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("write-default")
                .unwrap(),
            &deep_arrays_val
        );

        // 2. create_table_from_spec with deeply nested initial-default succeeds (200), preserves value, and reopens.
        let deep_init_schema = json::parse(&format!(
            r#"{{"type":"struct","fields":[{{"id":1,"name":"a","type":"string","initial-default":{deep_arrays}}}]}}"#
        ))
        .unwrap();
        let (st_id, _) = cat.create_table_from_spec(
            "acme",
            "deep_id",
            Some(&deep_init_schema),
            None,
            None,
            BTreeMap::new(),
            None,
        );
        assert_eq!(
            st_id, 200,
            "deeply nested initial-default on create_table must succeed with 200"
        );
        let reopened_id = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("catalog must reopen cleanly after deeply nested initial-default");
        let (st_load_id, load_id) = reopened_id.load_table("acme", "deep_id");
        assert_eq!(st_load_id, 200);
        assert_eq!(
            load_id
                .get("metadata")
                .unwrap()
                .get("schemas")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("fields")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("initial-default")
                .unwrap(),
            &deep_arrays_val
        );

        // 3. commit_table_updates add-schema with deeply nested write-default succeeds (200), preserves value, and reopens.
        let add_schema_updates = json::parse(&format!(
            r#"[{{"action":"add-schema","schema":{{"type":"struct","fields":[{{"id":1,"name":"a","type":"string","write-default":{deep_arrays}}}]}}}}]"#
        ))
        .unwrap();
        let (st_add, _) = cat.commit_table_updates(
            "acme",
            "valid_tbl",
            &[],
            add_schema_updates.as_array().unwrap(),
        );
        assert_eq!(
            st_add, 200,
            "deeply nested write-default on add-schema must succeed with 200"
        );
        let reopened_add = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("catalog must reopen cleanly after deeply nested add-schema");
        let (st_load_add, load_add) = reopened_add.load_table("acme", "valid_tbl");
        assert_eq!(st_load_add, 200);
        let schemas_after_add = load_add
            .get("metadata")
            .unwrap()
            .get("schemas")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            schemas_after_add
                .last()
                .unwrap()
                .get("fields")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("write-default")
                .unwrap(),
            &deep_arrays_val
        );

        // 4. Sibling path: set-statistics and set-partition-statistics with deeply nested JSON succeed (200) and reopen.
        let deep_stats = json::parse(&format!(
            r#"[{{"action":"set-statistics","statistics":{{"snapshot-id":1,"blob":{deep_arrays}}}}}]"#
        ))
        .unwrap();
        let (st_stats, _) = cat.commit_table_updates(
            "acme",
            "valid_tbl",
            &[],
            deep_stats.as_array().unwrap(),
        );
        assert_eq!(
            st_stats, 200,
            "deeply nested statistics payload must succeed with 200"
        );
        let deep_part_stats = json::parse(&format!(
            r#"[{{"action":"set-partition-statistics","statistics":{{"snapshot-id":1,"blob":{deep_arrays}}}}}]"#
        ))
        .unwrap();
        let (st_pstats, _) = cat.commit_table_updates(
            "acme",
            "valid_tbl",
            &[],
            deep_part_stats.as_array().unwrap(),
        );
        assert_eq!(
            st_pstats, 200,
            "deeply nested partition-statistics payload must succeed with 200"
        );
        let reopened_stats = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("catalog must reopen cleanly after deeply nested statistics updates");
        let (_, load_stats) = reopened_stats.load_table("acme", "valid_tbl");
        assert_eq!(
            load_stats
                .get("metadata")
                .unwrap()
                .get("statistics")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("blob")
                .unwrap(),
            &deep_arrays_val
        );
        assert_eq!(
            load_stats
                .get("metadata")
                .unwrap()
                .get("partition-statistics")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("blob")
                .unwrap(),
            &deep_arrays_val
        );

        // 5. Deeply nested struct combined with nested defaults succeeds (200), preserves leaf values, and reopens.
        let arr30 = format!("{}{}", "[".repeat(30), "]".repeat(30));
        let arr30_val = json::parse(&arr30).unwrap();
        let mut nested_struct = format!(
            r#"{{"type":"struct","fields":[{{"id":100,"name":"leaf","type":"string","write-default":{arr30}}}]}}"#
        );
        for lvl in (1..=15).rev() {
            nested_struct = format!(
                r#"{{"type":"struct","fields":[{{"id":{lvl},"name":"s{lvl}","type":{nested_struct}}}]}}"#
            );
        }
        let deep_struct_schema = json::parse(&nested_struct).unwrap();
        let (st_combo, _) = cat.create_table_from_spec(
            "acme",
            "deep_combo_tbl",
            Some(&deep_struct_schema),
            None,
            None,
            BTreeMap::new(),
            None,
        );
        assert_eq!(
            st_combo, 200,
            "nested struct + 30-array default must succeed"
        );
        let arr33 = format!("{}{}", "[".repeat(33), "]".repeat(33));
        let arr33_val = json::parse(&arr33).unwrap();
        let mut over_budget = format!(
            r#"{{"type":"struct","fields":[{{"id":100,"name":"leaf","type":"string","write-default":{arr33}}}]}}"#
        );
        for lvl in (1..=15).rev() {
            over_budget = format!(
                r#"{{"type":"struct","fields":[{{"id":{lvl},"name":"s{lvl}","type":{over_budget}}}]}}"#
            );
        }
        let over_schema = json::parse(&over_budget).unwrap();
        let (st_over, _) = cat.create_table_from_spec(
            "acme",
            "deep_over_tbl",
            Some(&over_schema),
            None,
            None,
            BTreeMap::new(),
            None,
        );
        assert_eq!(
            st_over, 200,
            "nested struct + 33-array default must succeed with 200"
        );
        let reopened_final = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("catalog must reopen cleanly after nested struct default updates");
        let extract_leaf_default = |tbl: &str| -> JsonValue {
            let (st, v) = reopened_final.load_table("acme", tbl);
            assert_eq!(st, 200);
            let mut cur = &v
                .get("metadata")
                .unwrap()
                .get("schemas")
                .unwrap()
                .as_array()
                .unwrap()[0];
            for _ in 0..15 {
                cur = cur
                    .get("fields")
                    .unwrap()
                    .as_array()
                    .unwrap()[0]
                    .get("type")
                    .unwrap();
            }
            cur.get("fields")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("write-default")
                .unwrap()
                .clone()
        };
        assert_eq!(extract_leaf_default("deep_combo_tbl"), arr30_val);
        assert_eq!(extract_leaf_default("deep_over_tbl"), arr33_val);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_second_run_after_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_second_run_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);

        let big_default = "x".repeat(70 * 1024);
        let five_k_nulls = JsonValue::Array(vec![JsonValue::Null; 5_000]);
        let arr40 = json::parse(&format!("{}{}", "[".repeat(40), "]".repeat(40))).unwrap();
        let arr124_one = json::parse(&format!("{}1{}", "[".repeat(124), "]".repeat(124))).unwrap();
        let big_stats = "s".repeat(300 * 1024);
        let seventeen_k_nulls = JsonValue::Array(vec![JsonValue::Null; 17_000]);
        let arr122_one = json::parse(&format!("{}1{}", "[".repeat(122), "]".repeat(122))).unwrap();

        let schema_d = json::parse(&format!(
            r#"{{"type":"struct","fields":[
                {{"id":1,"name":"c1","type":"string","initial-default":"{big_default}"}},
                {{"id":2,"name":"c2","type":"string","write-default":{}}},
                {{"id":3,"name":"c3","type":"string","initial-default":{}}},
                {{"id":4,"name":"c4","type":"string","write-default":{}}}
            ]}}"#,
            five_k_nulls.to_canonical_string(),
            arr40.to_canonical_string(),
            arr124_one.to_canonical_string(),
        ))
        .unwrap();
        let schema_s = json::parse(
            r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
        )
        .unwrap();

        let commit_stats_1 = json::parse(&format!(
            r#"[{{"action":"set-statistics","statistics":{{"snapshot-id":1,"blob":"{big_stats}"}}}}]"#
        ))
        .unwrap();
        let commit_stats_2 = json::parse(&format!(
            r#"[{{"action":"set-statistics","statistics":{{"snapshot-id":2,"blob":{}}}}}]"#,
            arr40.to_canonical_string()
        ))
        .unwrap();
        let commit_pstats_1 = json::parse(&format!(
            r#"[{{"action":"set-partition-statistics","statistics":{{"snapshot-id":1,"blob":{}}}}}]"#,
            seventeen_k_nulls.to_canonical_string()
        ))
        .unwrap();
        let commit_add_schema = json::parse(&format!(
            r#"[{{"action":"add-schema","schema":{{"type":"struct","fields":[{{"id":1,"name":"id","type":"long","required":true}},{{"id":2,"name":"deep","type":"string","write-default":{}}}]}}}}]"#,
            arr122_one.to_canonical_string()
        ))
        .unwrap();

        let run_ops = |cat: &IcebergRestCatalog, expect_create_status: u16| {
            let (st_d, _) = cat.create_table_from_spec(
                "acme",
                "d",
                Some(&schema_d),
                None,
                None,
                BTreeMap::new(),
                None,
            );
            assert_eq!(st_d, expect_create_status, "create d status");
            let (st_s, _) = cat.create_table_from_spec(
                "acme",
                "s",
                Some(&schema_s),
                None,
                None,
                BTreeMap::new(),
                None,
            );
            assert_eq!(st_s, expect_create_status, "create s status");

            for (label, updates) in [
                ("set-statistics-1", &commit_stats_1),
                ("set-statistics-2", &commit_stats_2),
                ("set-partition-statistics-1", &commit_pstats_1),
                ("add-schema", &commit_add_schema),
            ] {
                let (st, body) =
                    cat.commit_table_updates("acme", "s", &[], updates.as_array().unwrap());
                assert_eq!(st, 200, "{label} commit failed: {body:?}");
            }
        };

        let cat1 = IcebergRestCatalog::open(&dir, "file:///tmp/wh").unwrap();
        assert_eq!(cat1.create_namespace("acme", BTreeMap::new()).0, 200);
        run_ops(&cat1, 200);
        drop(cat1);

        let cat2 = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("first reopen must succeed");
        let (_, load_s1) = cat2.load_table("acme", "s");
        let s1_meta = load_s1.get("metadata").unwrap();
        let schemas_len = s1_meta.get("schemas").unwrap().as_array().unwrap().len();
        let stats_len = s1_meta.get("statistics").unwrap().as_array().unwrap().len();
        let pstats_len = s1_meta
            .get("partition-statistics")
            .unwrap()
            .as_array()
            .unwrap()
            .len();
        assert_eq!((schemas_len, stats_len, pstats_len), (2, 2, 1));

        run_ops(&cat2, 409);
        drop(cat2);

        let cat3 = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("second reopen must succeed");
        let (st_d3, load_d3) = cat3.load_table("acme", "d");
        assert_eq!(st_d3, 200);
        let d_fields = load_d3
            .get("metadata")
            .unwrap()
            .get("schemas")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("fields")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            d_fields[0].get("initial-default").unwrap(),
            &JsonValue::String(big_default)
        );
        assert_eq!(d_fields[1].get("write-default").unwrap(), &five_k_nulls);
        assert_eq!(d_fields[2].get("initial-default").unwrap(), &arr40);
        assert_eq!(d_fields[3].get("write-default").unwrap(), &arr124_one);

        let (st_s3, load_s3) = cat3.load_table("acme", "s");
        assert_eq!(st_s3, 200);
        let s3_meta = load_s3.get("metadata").unwrap();
        let s3_schemas = s3_meta.get("schemas").unwrap().as_array().unwrap();
        let s3_stats = s3_meta.get("statistics").unwrap().as_array().unwrap();
        let s3_pstats = s3_meta
            .get("partition-statistics")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(s3_schemas.len(), schemas_len);
        assert_eq!(s3_stats.len(), stats_len);
        assert_eq!(s3_pstats.len(), pstats_len);
        assert_eq!(
            s3_stats[0].get("blob").unwrap(),
            &JsonValue::String(big_stats)
        );
        assert_eq!(s3_stats[1].get("blob").unwrap(), &arr40);
        assert_eq!(s3_pstats[0].get("blob").unwrap(), &seventeen_k_nulls);
        assert_eq!(
            s3_schemas[1].get("fields").unwrap().as_array().unwrap()[1]
                .get("write-default")
                .unwrap(),
            &arr122_one
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_state_opens_at_full_request_depth() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_full_depth_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let arr124_one_str = format!("{}1{}", "[".repeat(124), "]".repeat(124));
        let arr124_one_val = json::parse(&arr124_one_str).unwrap();
        let hand_written = format!(
            r#"{{"version":1,"namespaces":{{"acme":{{"properties":{{}},"tables":{{"deep_t":{{"table_location":"file:///tmp/wh/acme/deep_t","metadata_location":"file:///tmp/wh/acme/deep_t/metadata/v0.metadata.json","metadata":{{"format-version":2,"table-uuid":"11111111-1111-4111-8111-111111111111","location":"file:///tmp/wh/acme/deep_t","last-sequence-number":0,"last-updated-ms":0,"last-column-id":1,"current-schema-id":0,"schemas":[{{"type":"struct","schema-id":0,"fields":[{{"id":1,"name":"a","type":"string","required":false,"write-default":{arr124_one_str}}}]}}],"default-spec-id":0,"partition-specs":[{{"spec-id":0,"fields":[]}}],"last-partition-id":999,"default-sort-order-id":0,"sort-orders":[{{"order-id":0,"fields":[]}}],"properties":{{}},"snapshots":[],"snapshot-log":[],"metadata-log":[],"refs":{{}}}}}}}}}}}}}}"#
        );

        // Global json::parse keeps its 128-level limit and refuses the wrapped state file.
        assert!(
            json::parse(&hand_written).is_err(),
            "global json::parse must still refuse catalog_state.json nested beyond 128 containers"
        );

        let state_path = dir.join("catalog_state.json");
        fs::write(&state_path, hand_written.as_bytes()).unwrap();

        let cat = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("catalog open must accept full request nesting depth in catalog_state.json");
        let (st_load, load_val) = cat.load_table("acme", "deep_t");
        assert_eq!(st_load, 200);
        assert_eq!(
            load_val
                .get("metadata")
                .unwrap()
                .get("schemas")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("fields")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("write-default")
                .unwrap(),
            &arr124_one_val
        );

        // Saving a new namespace persists cleanly and reopens with full fidelity.
        assert_eq!(cat.create_namespace("beta", BTreeMap::new()).0, 200);
        drop(cat);

        let persisted_raw = fs::read_to_string(&state_path).unwrap();
        assert!(
            json::parse(&persisted_raw).is_err(),
            "global json::parse must still refuse persisted catalog_state.json nested beyond 128 containers"
        );

        let reopened = IcebergRestCatalog::open(&dir, "file:///tmp/wh")
            .expect("reopening after saving a new namespace must succeed");
        let (st_ns, ns_val) = reopened.list_namespaces(None);
        assert_eq!(st_ns, 200);
        let ns_list = ns_val.get("namespaces").unwrap().as_array().unwrap();
        assert!(
            ns_list
                .iter()
                .any(|n| n.as_array().and_then(|a| a.first()).and_then(|x| x.as_str()) == Some("beta")),
            "new namespace beta must persist across reopen: {ns_val:?}"
        );
        let (st_load2, load_val2) = reopened.load_table("acme", "deep_t");
        assert_eq!(st_load2, 200);
        assert_eq!(
            load_val2
                .get("metadata")
                .unwrap()
                .get("schemas")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("fields")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("write-default")
                .unwrap(),
            &arr124_one_val
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_state_above_256_mib_persists_reopens_and_shrinks() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_iceberg_above_256m_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cat = IcebergRestCatalog::open(&dir, "").unwrap();
        let mut big_props = BTreeMap::new();
        big_props.insert("pad".into(), "x".repeat(257 * 1024 * 1024));
        let (st_ns, _) = cat.create_namespace("big", big_props);
        assert_eq!(st_ns, 200, "catalog state above 256 MiB must persist");

        let (st_tbl, _) = cat.create_table_from_spec(
            "big",
            "t",
            None,
            None,
            None,
            BTreeMap::new(),
            None,
        );
        assert_eq!(st_tbl, 200, "creating table in >256 MiB catalog must succeed");
        let state_len = fs::metadata(dir.join("catalog_state.json")).unwrap().len();
        assert!(
            state_len > MAX_EXTERNAL_FILE_BYTES,
            "expected catalog_state.json > 256 MiB, got {state_len}"
        );
        drop(cat);

        // Reopen over the >256 MiB state file and verify drop with purgeRequested=true shrinks it.
        let reopened = IcebergRestCatalog::open(&dir, "")
            .expect("IcebergRestCatalog::open must load >256 MiB catalog_state.json");
        assert_eq!(reopened.load_table("big", "t").0, 200);
        assert_eq!(
            reopened.drop_table_with_purge("big", "t", true).0,
            204,
            "drop_table_with_purge on >256 MiB catalog must succeed"
        );
        assert_eq!(reopened.drop_namespace("big").0, 204);
        let shrunk_len = fs::metadata(dir.join("catalog_state.json")).unwrap().len();
        assert!(
            shrunk_len < 1024,
            "expected shrunk catalog_state.json after drops, got {shrunk_len}"
        );
        drop(reopened);

        // Symlinked catalog_state.json must still be refused by O_NOFOLLOW.
        #[cfg(unix)]
        {
            let target = dir.join("real_state.json");
            fs::write(&target, r#"{"namespaces":{}}"#).unwrap();
            let state_file = dir.join("catalog_state.json");
            fs::remove_file(&state_file).unwrap();
            std::os::unix::fs::symlink(&target, &state_file).unwrap();
            assert!(
                IcebergRestCatalog::open(&dir, "").is_err(),
                "symlinked catalog_state.json must still fail open"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
