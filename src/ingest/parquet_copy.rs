//! General-purpose WAL-backed streaming Parquet bulk loader for `COPY <table> FROM '<path>' FORMAT PARQUET`.
//!
//! Honors the target table's already-created schema and `ORDER BY` sort key, validates paths
//! strictly inside `copy_allowed_dir`, streams Parquet row groups in bounded-RSS chunks across
//! worker threads, and commits every `.ctseg` segment through the WAL-backed
//! `CustomTableStore::ingest_columnar_segment` path.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use arrow_array::{
    Array, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array,
    FixedSizeBinaryArray, Float16Array, Float32Array, Float64Array, Int8Array, Int16Array,
    Int32Array, Int64Array, LargeBinaryArray, LargeStringArray, RecordBatch, RecordBatchReader,
    StringArray,
    StringViewArray, TimestampMicrosecondArray, TimestampMillisecondArray,
    TimestampNanosecondArray, TimestampSecondArray, UInt8Array, UInt16Array, UInt32Array,
    UInt64Array,
};
use arrow_schema::{DataType, Schema, TimeUnit};
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use crate::codec::json::JsonValue;
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::security::{RlsPolicy, open_copy_read_nofollow, validate_copy_path};
use crate::storage::custom_tables::{
    BulkColumnInput, CustomColType, CustomRow, CustomTableSchema, StagedSegment,
};

const PARQUET_READ_BATCH_ROWS: usize = 65_536;
const SPLIT_THRESHOLD_ROWS: usize = 2_000_000;
const TARGET_SEGMENT_ROWS: usize = 1_000_000;
const MAX_SEGMENT_ARENA_BYTES: usize = 256 * 1024 * 1024;
const GUARDED_INSERT_BATCH_ROWS: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetColKind {
    Int64,
    Float64,
    Bool,
    DateStr,
    /// Declared `DateTime` / `DateTime64(p)` column with stored tick precision `prec`
    /// (`0` for `DateTime`/`DateTime64(0)`, `p` for `DateTime64(1..=6)`, and `9` for
    /// `DateTime64(7..=9)` matching `CtTemporalKind`).
    DateTime { prec: u8 },
    Str,
}

#[derive(Debug, Clone)]
struct ColPlan {
    /// Target column name as declared in `CREATE TABLE`.
    table_col: String,
    kind: TargetColKind,
    /// Exact integer clamp bounds matching `CustomColType::coerce_value` for narrow integer types.
    int_clamp: Option<(i64, i64)>,
}

#[derive(Debug, Clone)]
struct LoadTask {
    path: PathBuf,
    row_groups: Vec<usize>,
    expected_rows: usize,
}

fn target_kind_and_bounds_for_col_type(ct: &CustomColType) -> (TargetColKind, Option<(i64, i64)>) {
    match ct {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            target_kind_and_bounds_for_col_type(inner)
        }
        CustomColType::Date | CustomColType::Date32 => (TargetColKind::DateStr, None),
        CustomColType::DateTime(_) => (TargetColKind::DateTime { prec: 0 }, None),
        CustomColType::DateTime64(p) | CustomColType::DateTime64Tz(p, _) => {
            let stored_prec = if *p >= 7 { 9 } else { *p };
            (TargetColKind::DateTime { prec: stored_prec }, None)
        }
        CustomColType::Int8 => (TargetColKind::Int64, Some((i8::MIN as i64, i8::MAX as i64))),
        CustomColType::Int16 => (
            TargetColKind::Int64,
            Some((i16::MIN as i64, i16::MAX as i64)),
        ),
        CustomColType::Int32 => (
            TargetColKind::Int64,
            Some((i32::MIN as i64, i32::MAX as i64)),
        ),
        CustomColType::Int64 | CustomColType::Int128 => (TargetColKind::Int64, None),
        CustomColType::UInt8 => (TargetColKind::Int64, Some((0, u8::MAX as i64))),
        CustomColType::UInt16 => (TargetColKind::Int64, Some((0, u16::MAX as i64))),
        CustomColType::UInt32 => (TargetColKind::Int64, Some((0, u32::MAX as i64))),
        CustomColType::UInt64 | CustomColType::UInt128 => {
            (TargetColKind::Int64, Some((0, i64::MAX)))
        }
        CustomColType::Float32 | CustomColType::Float64 | CustomColType::Decimal { .. } => {
            (TargetColKind::Float64, None)
        }
        CustomColType::Bool => (TargetColKind::Bool, None),
        _ => (TargetColKind::Str, None),
    }
}

fn build_col_plans(schema: &CustomTableSchema) -> Vec<ColPlan> {
    schema
        .columns
        .iter()
        .map(|col| {
            let (kind, int_clamp) = target_kind_and_bounds_for_col_type(&col.col_type);
            ColPlan {
                table_col: col.name.clone(),
                kind,
                int_clamp,
            }
        })
        .collect()
}

fn extract_parquet_numeric_key(path: &Path) -> (u8, u64, String) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let digits = stem
        .rsplit('_')
        .next()
        .filter(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .or_else(|| {
            let tail = stem.trim_start_matches(|c: char| !c.is_ascii_digit());
            (!tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())).then_some(tail)
        });
    if let Some(d) = digits
        && let Ok(idx) = d.parse::<u64>()
    {
        return (0, idx, file_name);
    }
    (1, u64::MAX, file_name)
}

fn discover_parquet_files(path: &Path, allowed_dir: &Path) -> Result<Vec<PathBuf>> {
    let safe_path = validate_copy_path(path, allowed_dir)?;
    let meta = fs::symlink_metadata(&safe_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DbError::NotFound(format!("COPY Parquet path '{}' not found", path.display()))
        } else {
            DbError::Io(e)
        }
    })?;

    if meta.is_file() {
        return Ok(vec![safe_path]);
    }

    if meta.is_dir() {
        let mut found = Vec::new();
        for ent in fs::read_dir(&safe_path)? {
            let ent = ent?;
            let p = ent.path();
            if let Some(fname) = p.file_name().and_then(|n| n.to_str())
                && fname.starts_with('.')
            {
                continue;
            }
            let emeta = fs::symlink_metadata(&p)?;
            if emeta.file_type().is_symlink() {
                return Err(DbError::InvalidArgument(format!(
                    "COPY cannot follow symlink '{}' inside directory",
                    p.display()
                )));
            }
            if emeta.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
            {
                found.push(p);
            }
        }
        found.sort_by_key(|p| extract_parquet_numeric_key(p));
        if found.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "no .parquet files found in '{}'",
                safe_path.display()
            )));
        }
        return Ok(found);
    }

    Err(DbError::InvalidArgument(format!(
        "COPY Parquet path '{}' is neither a file nor a directory",
        safe_path.display()
    )))
}

fn build_load_tasks(files: &[PathBuf]) -> Result<Vec<LoadTask>> {
    let mut tasks = Vec::with_capacity(files.len());
    for path in files {
        let f = open_copy_read_nofollow(path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(f).map_err(|e| {
            DbError::Storage(format!("open parquet '{}': {e}", path.display()))
        })?;
        let meta = builder.metadata();
        let num_rgs = meta.num_row_groups();
        let mut rg_rows = Vec::with_capacity(num_rgs);
        let mut total_file_rows: usize = 0;
        for rg_idx in 0..num_rgs {
            let n = meta.row_group(rg_idx).num_rows().max(0) as usize;
            rg_rows.push(n);
            total_file_rows = total_file_rows.saturating_add(n);
        }
        if total_file_rows == 0 {
            continue;
        }

        if total_file_rows <= SPLIT_THRESHOLD_ROWS {
            tasks.push(LoadTask {
                path: path.clone(),
                row_groups: (0..num_rgs).collect(),
                expected_rows: total_file_rows,
            });
        } else {
            let mut cur_rgs = Vec::new();
            let mut cur_rows: usize = 0;
            for (rg_idx, &n) in rg_rows.iter().enumerate() {
                if !cur_rgs.is_empty() && cur_rows.saturating_add(n) > TARGET_SEGMENT_ROWS {
                    tasks.push(LoadTask {
                        path: path.clone(),
                        row_groups: std::mem::take(&mut cur_rgs),
                        expected_rows: cur_rows,
                    });
                    cur_rows = 0;
                }
                cur_rgs.push(rg_idx);
                cur_rows = cur_rows.saturating_add(n);
            }
            if !cur_rgs.is_empty() {
                tasks.push(LoadTask {
                    path: path.clone(),
                    row_groups: cur_rgs,
                    expected_rows: cur_rows,
                });
            }
        }
    }
    Ok(tasks)
}

/// O(1) civil-from-days conversion (Howard Hinnant's algorithm) formatting days since
/// `1970-01-01` into `YYYY-MM-DD` inside a zero-allocation stack buffer when year is 0000..=9999.
#[inline]
fn format_days_since_epoch_bytes(days: i64, out: &mut String) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y0 = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yy = y0 + i64::from(mo <= 2);
    out.clear();
    let _ = write!(out, "{yy:04}-{mo:02}-{dd:02}");
}

#[inline]
fn push_arena_bytes(data: &mut Vec<u8>, offsets: &mut Vec<u32>, bytes: &[u8]) -> Result<()> {
    data.extend_from_slice(bytes);
    let off = u32::try_from(data.len()).map_err(|_| {
        DbError::PayloadTooLarge("COPY string column segment arena exceeds 4 GiB".into())
    })?;
    offsets.push(off);
    Ok(())
}

#[inline]
fn push_arena_empty(data: &[u8], offsets: &mut Vec<u32>) -> Result<()> {
    let off = u32::try_from(data.len()).map_err(|_| {
        DbError::PayloadTooLarge("COPY string column segment arena exceeds 4 GiB".into())
    })?;
    offsets.push(off);
    Ok(())
}

/// L1-resident direct-mapped 64-slot date cache with overflow map (eliminates per-row hashing
/// on date columns during bulk `COPY`, which typically span 1–365 distinct days per segment).
struct FastDateCache {
    slots: [(i64, [u8; 10]); 64],
    valid: u64,
    overflow: HashMap<i64, [u8; 10]>,
}

impl FastDateCache {
    fn new() -> Self {
        Self {
            slots: [(0, [0u8; 10]); 64],
            valid: 0,
            overflow: HashMap::with_capacity(64),
        }
    }
}

#[inline]
fn push_days_cached(
    days: i64,
    data: &mut Vec<u8>,
    offsets: &mut Vec<u32>,
    cache: &mut FastDateCache,
    scratch: &mut String,
) -> Result<()> {
    let slot_idx = (days as usize) & 63;
    let bit = 1u64 << slot_idx;
    if (cache.valid & bit) != 0 && cache.slots[slot_idx].0 == days {
        return push_arena_bytes(data, offsets, &cache.slots[slot_idx].1);
    }
    if let Some(buf) = cache.overflow.get(&days) {
        let arr = *buf;
        cache.slots[slot_idx] = (days, arr);
        cache.valid |= bit;
        return push_arena_bytes(data, offsets, &arr);
    }
    format_days_since_epoch_bytes(days, scratch);
    let bytes = scratch.as_bytes();
    if bytes.len() == 10 {
        let mut arr = [0u8; 10];
        arr.copy_from_slice(bytes);
        cache.slots[slot_idx] = (days, arr);
        cache.valid |= bit;
        if cache.overflow.len() > 8_192 {
            cache.overflow.clear();
        }
        cache.overflow.insert(days, arr);
    }
    push_arena_bytes(data, offsets, bytes)
}

#[inline]
fn convert_ts_prec(col_name: &str, v: i64, src_prec: u8, dst_prec: u8) -> Result<i64> {
    if dst_prec == src_prec {
        return Ok(v);
    }
    if dst_prec > src_prec {
        let factor = 10i64.pow(u32::from(dst_prec - src_prec));
        v.checked_mul(factor).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "column '{col_name}' timestamp value {v} overflows int64 at precision {dst_prec}"
            ))
        })
    } else {
        let divisor = 10i64.pow(u32::from(src_prec - dst_prec));
        Ok(v.div_euclid(divisor))
    }
}

#[inline]
fn parse_ts_str_to_prec(col_name: &str, raw: &str, dst_prec: u8) -> Result<i64> {
    let ns = crate::query::executor::parse_iso_str_to_unix_ns_signed_v2(raw).ok_or_else(|| {
        DbError::InvalidArgument(format!(
            "column '{col_name}' contains invalid timestamp string '{raw}'"
        ))
    })?;
    convert_ts_prec(col_name, ns, 9, dst_prec)
}

#[inline]
fn clamp_int_value(v: i64, bounds: Option<(i64, i64)>) -> i64 {
    if let Some((lo, hi)) = bounds {
        v.clamp(lo, hi)
    } else {
        v
    }
}

enum ColAccumulator {
    Int64 {
        values: Vec<i64>,
        null_bm: Option<Vec<u8>>,
    },
    Float64 {
        values: Vec<f64>,
        null_bm: Option<Vec<u8>>,
    },
    Bool {
        values: Vec<bool>,
        null_bm: Option<Vec<u8>>,
    },
    StrArena {
        data: Vec<u8>,
        offsets: Vec<u32>,
        null_bm: Option<Vec<u8>>,
    },
}

impl ColAccumulator {
    fn with_capacity(kind: TargetColKind, cap: usize) -> Self {
        // Never trust Parquet footer `num_rows` for upfront allocation: cap strictly to a
        // bounded batch size so crafted footers cannot trigger OOM/capacity aborts.
        let bounded = cap.min(PARQUET_READ_BATCH_ROWS);
        match kind {
            TargetColKind::Int64 | TargetColKind::DateTime { .. } => Self::Int64 {
                values: Vec::with_capacity(bounded),
                null_bm: None,
            },
            TargetColKind::Float64 => Self::Float64 {
                values: Vec::with_capacity(bounded),
                null_bm: None,
            },
            TargetColKind::Bool => Self::Bool {
                values: Vec::with_capacity(bounded),
                null_bm: None,
            },
            TargetColKind::DateStr => {
                let mut offsets = Vec::with_capacity(bounded.saturating_add(1));
                offsets.push(0);
                Self::StrArena {
                    data: Vec::with_capacity(bounded.saturating_mul(10)),
                    offsets,
                    null_bm: None,
                }
            }
            TargetColKind::Str => {
                let mut offsets = Vec::with_capacity(bounded.saturating_add(1));
                offsets.push(0);
                Self::StrArena {
                    data: Vec::with_capacity(bounded.saturating_mul(16).min(4 * 1024 * 1024)),
                    offsets,
                    null_bm: None,
                }
            }
        }
    }

    fn approx_bytes(&self) -> usize {
        match self {
            Self::Int64 { values, null_bm } => {
                values.len() * 8 + null_bm.as_ref().map_or(0, Vec::len)
            }
            Self::Float64 { values, null_bm } => {
                values.len() * 8 + null_bm.as_ref().map_or(0, Vec::len)
            }
            Self::Bool { values, null_bm } => values.len() + null_bm.as_ref().map_or(0, Vec::len),
            Self::StrArena {
                data,
                offsets,
                null_bm,
            } => data.len() + offsets.len() * 4 + null_bm.as_ref().map_or(0, Vec::len),
        }
    }

    fn into_bulk_input(self) -> BulkColumnInput {
        match self {
            Self::Int64 { values, null_bm } => BulkColumnInput::Int64 { values, null_bm },
            Self::Float64 { values, null_bm } => BulkColumnInput::Float64 { values, null_bm },
            Self::Bool { values, null_bm } => BulkColumnInput::Bool { values, null_bm },
            Self::StrArena {
                data,
                offsets,
                null_bm,
            } => BulkColumnInput::StrArena {
                data,
                offsets,
                null_bm,
            },
        }
    }
}

fn mark_nulls(null_bm: &mut Option<Vec<u8>>, base_row: usize, arr: &dyn Array) {
    let n = arr.len();
    let needed = (base_row + n).div_ceil(8);
    if arr.null_count() == 0 {
        if let Some(bm) = null_bm.as_mut()
            && bm.len() < needed
        {
            bm.resize(needed, 0);
        }
        return;
    }
    let bm = null_bm.get_or_insert_with(|| vec![0u8; needed]);
    if bm.len() < needed {
        bm.resize(needed, 0);
    }
    for i in 0..n {
        if arr.is_null(i) {
            let row = base_row + i;
            bm[row >> 3] |= 1u8 << (row & 7);
        }
    }
}

fn zero_null_i64_slots(values: &mut [i64], base_row: usize, arr: &dyn Array) {
    if arr.null_count() == 0 {
        return;
    }
    for i in 0..arr.len() {
        if arr.is_null(i) {
            values[base_row + i] = 0;
        }
    }
}

fn zero_null_f64_slots(values: &mut [f64], base_row: usize, arr: &dyn Array) {
    if arr.null_count() == 0 {
        return;
    }
    for i in 0..arr.len() {
        if arr.is_null(i) {
            values[base_row + i] = 0.0;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_date_days<I>(
    data: &mut Vec<u8>,
    offsets: &mut Vec<u32>,
    null_bm: &mut Option<Vec<u8>>,
    base_row: usize,
    arr: &dyn Array,
    iter: I,
    date_cache: &mut FastDateCache,
    scratch: &mut String,
) -> Result<()>
where
    I: Iterator<Item = i64>,
{
    mark_nulls(null_bm, base_row, arr);
    if arr.null_count() == 0 {
        for days in iter {
            push_days_cached(days, data, offsets, date_cache, scratch)?;
        }
    } else {
        for (i, days) in iter.enumerate() {
            if arr.is_null(i) {
                push_arena_empty(data, offsets)?;
            } else {
                push_days_cached(days, data, offsets, date_cache, scratch)?;
            }
        }
    }
    Ok(())
}

fn push_strict_utf8_bytes(
    col_name: &str,
    data: &mut Vec<u8>,
    offsets: &mut Vec<u32>,
    raw: &[u8],
) -> Result<()> {
    let valid = std::str::from_utf8(raw).map_err(|e| {
        DbError::InvalidArgument(format!(
            "column '{col_name}' contains invalid UTF-8 bytes: {e}"
        ))
    })?;
    push_arena_bytes(data, offsets, valid.as_bytes())
}

#[inline]
fn append_contiguous_utf8_i32(
    data: &mut Vec<u8>,
    offsets: &mut Vec<u32>,
    value_data: &[u8],
    arr_offsets: &[i32],
    n: usize,
) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let first = arr_offsets[0] as usize;
    let last = arr_offsets[n] as usize;
    let slice = &value_data[first..last];
    let base = data.len();
    let new_len = base.checked_add(slice.len()).ok_or_else(|| {
        DbError::PayloadTooLarge("COPY string column segment arena exceeds 4 GiB".into())
    })?;
    let _ = u32::try_from(new_len).map_err(|_| {
        DbError::PayloadTooLarge("COPY string column segment arena exceeds 4 GiB".into())
    })?;
    data.extend_from_slice(slice);
    offsets.reserve(n);
    for &o in &arr_offsets[1..=n] {
        offsets.push((base + (o as usize - first)) as u32);
    }
    Ok(())
}

#[inline]
fn append_contiguous_utf8_i64(
    data: &mut Vec<u8>,
    offsets: &mut Vec<u32>,
    value_data: &[u8],
    arr_offsets: &[i64],
    n: usize,
) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let first = arr_offsets[0] as usize;
    let last = arr_offsets[n] as usize;
    let slice = &value_data[first..last];
    let base = data.len();
    let new_len = base.checked_add(slice.len()).ok_or_else(|| {
        DbError::PayloadTooLarge("COPY string column segment arena exceeds 4 GiB".into())
    })?;
    let _ = u32::try_from(new_len).map_err(|_| {
        DbError::PayloadTooLarge("COPY string column segment arena exceeds 4 GiB".into())
    })?;
    data.extend_from_slice(slice);
    offsets.reserve(n);
    for &o in &arr_offsets[1..=n] {
        offsets.push((base + (o as usize - first)) as u32);
    }
    Ok(())
}

fn append_arrow_str_or_bin(
    data: &mut Vec<u8>,
    offsets: &mut Vec<u32>,
    null_bm: &mut Option<Vec<u8>>,
    base_row: usize,
    col_name: &str,
    arr: &dyn Array,
    scratch: &mut String,
) -> Result<()> {
    mark_nulls(null_bm, base_row, arr);
    let n = arr.len();
    let has_nulls = arr.null_count() > 0;
    match arr.data_type() {
        DataType::Utf8 => {
            let a = arr
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' StringArray downcast")))?;
            if !has_nulls {
                append_contiguous_utf8_i32(data, offsets, a.value_data(), a.value_offsets(), n)?;
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_arena_bytes(data, offsets, a.value(i).as_bytes())?;
                    }
                }
            }
        }
        DataType::LargeUtf8 => {
            let a = arr
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| {
                    DbError::Codec(format!("'{col_name}' LargeStringArray downcast"))
                })?;
            if !has_nulls {
                append_contiguous_utf8_i64(data, offsets, a.value_data(), a.value_offsets(), n)?;
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_arena_bytes(data, offsets, a.value(i).as_bytes())?;
                    }
                }
            }
        }
        DataType::Utf8View => {
            let a = arr
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' StringViewArray downcast")))?;
            if !has_nulls {
                for i in 0..n {
                    push_arena_bytes(data, offsets, a.value(i).as_bytes())?;
                }
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_arena_bytes(data, offsets, a.value(i).as_bytes())?;
                    }
                }
            }
        }
        DataType::Binary => {
            let a = arr
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' BinaryArray downcast")))?;
            if !has_nulls {
                let arr_offs = a.value_offsets();
                let first = arr_offs[0] as usize;
                let last = arr_offs[n] as usize;
                let slice = &a.value_data()[first..last];
                if slice.is_ascii() {
                    append_contiguous_utf8_i32(data, offsets, a.value_data(), arr_offs, n)?;
                } else {
                    for i in 0..n {
                        push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                    }
                }
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                    }
                }
            }
        }
        DataType::LargeBinary => {
            let a = arr
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| {
                    DbError::Codec(format!("'{col_name}' LargeBinaryArray downcast"))
                })?;
            if !has_nulls {
                let arr_offs = a.value_offsets();
                let first = arr_offs[0] as usize;
                let last = arr_offs[n] as usize;
                let slice = &a.value_data()[first..last];
                if slice.is_ascii() {
                    append_contiguous_utf8_i64(data, offsets, a.value_data(), arr_offs, n)?;
                } else {
                    for i in 0..n {
                        push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                    }
                }
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                    }
                }
            }
        }
        DataType::BinaryView => {
            let a = arr
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' BinaryViewArray downcast")))?;
            if !has_nulls {
                for i in 0..n {
                    push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                }
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                    }
                }
            }
        }
        DataType::FixedSizeBinary(_) => {
            let a = arr
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| {
                    DbError::Codec(format!("'{col_name}' FixedSizeBinaryArray downcast"))
                })?;
            if !has_nulls {
                for i in 0..n {
                    push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                }
            } else {
                for i in 0..n {
                    if a.is_null(i) {
                        push_arena_empty(data, offsets)?;
                    } else {
                        push_strict_utf8_bytes(col_name, data, offsets, a.value(i))?;
                    }
                }
            }
        }
        DataType::Int8 => {
            let a = arr.as_any().downcast_ref::<Int8Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::Int16 => {
            let a = arr.as_any().downcast_ref::<Int16Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::Int32 => {
            let a = arr.as_any().downcast_ref::<Int32Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::Int64 => {
            let a = arr.as_any().downcast_ref::<Int64Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::UInt8 => {
            let a = arr.as_any().downcast_ref::<UInt8Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::UInt16 => {
            let a = arr.as_any().downcast_ref::<UInt16Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::UInt32 => {
            let a = arr.as_any().downcast_ref::<UInt32Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::UInt64 => {
            let a = arr.as_any().downcast_ref::<UInt64Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::Float32 => {
            let a = arr.as_any().downcast_ref::<Float32Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::Float64 => {
            let a = arr.as_any().downcast_ref::<Float64Array>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else {
                    scratch.clear();
                    let _ = write!(scratch, "{}", a.value(i));
                    push_arena_bytes(data, offsets, scratch.as_bytes())?;
                }
            }
        }
        DataType::Boolean => {
            let a = arr.as_any().downcast_ref::<BooleanArray>().unwrap();
            for i in 0..n {
                if a.is_null(i) {
                    push_arena_empty(data, offsets)?;
                } else if a.value(i) {
                    push_arena_bytes(data, offsets, b"true")?;
                } else {
                    push_arena_bytes(data, offsets, b"false")?;
                }
            }
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported Arrow type {other:?} for string column '{col_name}'"
            )));
        }
    }
    Ok(())
}

fn append_column_batch(
    plan: &ColPlan,
    acc: &mut ColAccumulator,
    arr: &dyn Array,
    base_row: usize,
    date_cache: &mut FastDateCache,
    scratch: &mut String,
) -> Result<()> {
    let col_name = plan.table_col.as_str();
    match (plan.kind, acc) {
        (
            TargetColKind::DateStr,
            ColAccumulator::StrArena {
                data,
                offsets,
                null_bm,
            },
        ) => match arr.data_type() {
            DataType::UInt16 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<UInt16Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt16Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Int16 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Int16Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int16Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Int32 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Int32Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::UInt32 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<UInt32Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt32Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Int64 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().copied(),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::UInt64 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<UInt64Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt64Array downcast")))?;
                for i in 0..a.len() {
                    if !a.is_null(i) && a.value(i) > i64::MAX as u64 {
                        return Err(DbError::InvalidArgument(format!(
                            "column '{col_name}' UInt64 date value {} exceeds i64::MAX",
                            a.value(i)
                        )));
                    }
                }
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Date32 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Date32Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Date32Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Date64 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Date64Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Date64Array downcast")))?;
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&ms| ms.div_euclid(86_400_000)),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Timestamp(TimeUnit::Second, _) => {
                let a = arr.as_any().downcast_ref::<TimestampSecondArray>().unwrap();
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&s| s.div_euclid(86_400)),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Timestamp(TimeUnit::Millisecond, _) => {
                let a = arr.as_any().downcast_ref::<TimestampMillisecondArray>().unwrap();
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&ms| ms.div_euclid(86_400_000)),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Timestamp(TimeUnit::Microsecond, _) => {
                let a = arr.as_any().downcast_ref::<TimestampMicrosecondArray>().unwrap();
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&us| us.div_euclid(86_400_000_000)),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Timestamp(TimeUnit::Nanosecond, _) => {
                let a = arr.as_any().downcast_ref::<TimestampNanosecondArray>().unwrap();
                append_date_days(
                    data,
                    offsets,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&ns| ns.div_euclid(86_400_000_000_000)),
                    date_cache,
                    scratch,
                )?;
            }
            DataType::Utf8
            | DataType::LargeUtf8
            | DataType::Utf8View
            | DataType::Binary
            | DataType::LargeBinary
            | DataType::BinaryView
            | DataType::FixedSizeBinary(_) => {
                append_arrow_str_or_bin(data, offsets, null_bm, base_row, col_name, arr, scratch)?;
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported Arrow type {other:?} for Date column '{col_name}'"
                )));
            }
        },
        (TargetColKind::DateTime { prec }, ColAccumulator::Int64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Timestamp(unit, _) => {
                    let src_prec = match unit {
                        TimeUnit::Second => 0u8,
                        TimeUnit::Millisecond => 3u8,
                        TimeUnit::Microsecond => 6u8,
                        TimeUnit::Nanosecond => 9u8,
                    };
                    let slice: &[i64] = match unit {
                        TimeUnit::Second => arr
                            .as_any()
                            .downcast_ref::<TimestampSecondArray>()
                            .ok_or_else(|| {
                                DbError::Codec(format!("'{col_name}' TimestampSecondArray downcast"))
                            })?
                            .values(),
                        TimeUnit::Millisecond => arr
                            .as_any()
                            .downcast_ref::<TimestampMillisecondArray>()
                            .ok_or_else(|| {
                                DbError::Codec(format!(
                                    "'{col_name}' TimestampMillisecondArray downcast"
                                ))
                            })?
                            .values(),
                        TimeUnit::Microsecond => arr
                            .as_any()
                            .downcast_ref::<TimestampMicrosecondArray>()
                            .ok_or_else(|| {
                                DbError::Codec(format!(
                                    "'{col_name}' TimestampMicrosecondArray downcast"
                                ))
                            })?
                            .values(),
                        TimeUnit::Nanosecond => arr
                            .as_any()
                            .downcast_ref::<TimestampNanosecondArray>()
                            .ok_or_else(|| {
                                DbError::Codec(format!(
                                    "'{col_name}' TimestampNanosecondArray downcast"
                                ))
                            })?
                            .values(),
                    };
                    if prec == src_prec {
                        values.extend_from_slice(slice);
                    } else {
                        values.reserve(arr.len());
                        for (i, &v) in slice.iter().enumerate() {
                            values.push(if arr.is_null(i) {
                                0
                            } else {
                                convert_ts_prec(col_name, v, src_prec, prec)?
                            });
                        }
                    }
                }
                DataType::Date32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Date32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Date32Array downcast")))?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        values.push(if a.is_null(i) {
                            0
                        } else {
                            let secs = (a.value(i) as i64).checked_mul(86_400).ok_or_else(|| {
                                DbError::InvalidArgument(format!(
                                    "column '{col_name}' Date32 value {} overflows int64 seconds",
                                    a.value(i)
                                ))
                            })?;
                            convert_ts_prec(col_name, secs, 0, prec)?
                        });
                    }
                }
                DataType::Date64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Date64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Date64Array downcast")))?;
                    if prec == 3 {
                        values.extend_from_slice(a.values());
                    } else {
                        values.reserve(a.len());
                        for i in 0..a.len() {
                            values.push(if a.is_null(i) {
                                0
                            } else {
                                convert_ts_prec(col_name, a.value(i), 3, prec)?
                            });
                        }
                    }
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    if prec == 0 {
                        values.extend_from_slice(a.values());
                    } else {
                        values.reserve(a.len());
                        for i in 0..a.len() {
                            values.push(if a.is_null(i) {
                                0
                            } else {
                                convert_ts_prec(col_name, a.value(i), 0, prec)?
                            });
                        }
                    }
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        values.push(if a.is_null(i) {
                            0
                        } else {
                            convert_ts_prec(col_name, a.value(i) as i64, 0, prec)?
                        });
                    }
                }
                DataType::UInt32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt32Array downcast"))
                        })?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        values.push(if a.is_null(i) {
                            0
                        } else {
                            convert_ts_prec(col_name, a.value(i) as i64, 0, prec)?
                        });
                    }
                }
                DataType::UInt64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt64Array downcast"))
                        })?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        if a.is_null(i) {
                            values.push(0);
                        } else {
                            let raw = i64::try_from(a.value(i)).map_err(|_| {
                                DbError::InvalidArgument(format!(
                                    "column '{col_name}' UInt64 timestamp value {} exceeds i64::MAX",
                                    a.value(i)
                                ))
                            })?;
                            values.push(convert_ts_prec(col_name, raw, 0, prec)?);
                        }
                    }
                }
                DataType::Utf8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<StringArray>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' StringArray downcast")))?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        values.push(if a.is_null(i) {
                            0
                        } else {
                            parse_ts_str_to_prec(col_name, a.value(i), prec)?
                        });
                    }
                }
                DataType::LargeUtf8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<LargeStringArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' LargeStringArray downcast"))
                        })?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        values.push(if a.is_null(i) {
                            0
                        } else {
                            parse_ts_str_to_prec(col_name, a.value(i), prec)?
                        });
                    }
                }
                DataType::Utf8View => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<StringViewArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' StringViewArray downcast"))
                        })?;
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        values.push(if a.is_null(i) {
                            0
                        } else {
                            parse_ts_str_to_prec(col_name, a.value(i), prec)?
                        });
                    }
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for DateTime column '{col_name}'"
                    )));
                }
            }
            zero_null_i64_slots(values, base_row, arr);
        }
        (TargetColKind::Int64, ColAccumulator::Int64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            let bounds = plan.int_clamp;
            match arr.data_type() {
                DataType::Int8 => {
                    let a = arr.as_any().downcast_ref::<Int8Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| clamp_int_value(v as i64, bounds)));
                }
                DataType::Int16 => {
                    let a = arr.as_any().downcast_ref::<Int16Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| clamp_int_value(v as i64, bounds)));
                }
                DataType::Int32 => {
                    let a = arr.as_any().downcast_ref::<Int32Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| clamp_int_value(v as i64, bounds)));
                }
                DataType::Int64 => {
                    let a = arr.as_any().downcast_ref::<Int64Array>().unwrap();
                    if bounds.is_none() {
                        values.extend_from_slice(a.values());
                    } else {
                        values.extend(a.values().iter().map(|&v| clamp_int_value(v, bounds)));
                    }
                }
                DataType::UInt8 => {
                    let a = arr.as_any().downcast_ref::<UInt8Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| clamp_int_value(v as i64, bounds)));
                }
                DataType::UInt16 => {
                    let a = arr.as_any().downcast_ref::<UInt16Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| clamp_int_value(v as i64, bounds)));
                }
                DataType::UInt32 => {
                    let a = arr.as_any().downcast_ref::<UInt32Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| clamp_int_value(v as i64, bounds)));
                }
                DataType::UInt64 => {
                    let a = arr.as_any().downcast_ref::<UInt64Array>().unwrap();
                    values.reserve(a.len());
                    for i in 0..a.len() {
                        if a.is_null(i) {
                            values.push(0);
                        } else {
                            let v = i64::try_from(a.value(i)).map_err(|_| {
                                DbError::InvalidArgument(format!(
                                    "column '{col_name}' UInt64 value {} exceeds i64::MAX",
                                    a.value(i)
                                ))
                            })?;
                            values.push(clamp_int_value(v, bounds));
                        }
                    }
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for integer column '{col_name}'"
                    )));
                }
            }
            zero_null_i64_slots(values, base_row, arr);
        }
        (TargetColKind::Float64, ColAccumulator::Float64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Float16 => {
                    let a = arr.as_any().downcast_ref::<Float16Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v.to_f64()));
                }
                DataType::Float32 => {
                    let a = arr.as_any().downcast_ref::<Float32Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::Float64 => {
                    let a = arr.as_any().downcast_ref::<Float64Array>().unwrap();
                    values.extend_from_slice(a.values());
                }
                DataType::Int8 => {
                    let a = arr.as_any().downcast_ref::<Int8Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::Int16 => {
                    let a = arr.as_any().downcast_ref::<Int16Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::Int32 => {
                    let a = arr.as_any().downcast_ref::<Int32Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::Int64 => {
                    let a = arr.as_any().downcast_ref::<Int64Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::UInt8 => {
                    let a = arr.as_any().downcast_ref::<UInt8Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::UInt16 => {
                    let a = arr.as_any().downcast_ref::<UInt16Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::UInt32 => {
                    let a = arr.as_any().downcast_ref::<UInt32Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::UInt64 => {
                    let a = arr.as_any().downcast_ref::<UInt64Array>().unwrap();
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for float column '{col_name}'"
                    )));
                }
            }
            zero_null_f64_slots(values, base_row, arr);
        }
        (TargetColKind::Bool, ColAccumulator::Bool { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Boolean => {
                    let a = arr.as_any().downcast_ref::<BooleanArray>().unwrap();
                    if a.null_count() == 0 {
                        for i in 0..a.len() {
                            values.push(a.value(i));
                        }
                    } else {
                        for i in 0..a.len() {
                            values.push(!a.is_null(i) && a.value(i));
                        }
                    }
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for bool column '{col_name}'"
                    )));
                }
            }
        }
        (
            TargetColKind::Str,
            ColAccumulator::StrArena {
                data,
                offsets,
                null_bm,
            },
        ) => {
            append_arrow_str_or_bin(data, offsets, null_bm, base_row, col_name, arr, scratch)?;
        }
        _ => {
            return Err(DbError::Storage(format!(
                "internal accumulator mismatch for column '{col_name}'"
            )));
        }
    }
    Ok(())
}

fn resolve_arrow_col_index(arrow_schema: &Schema, col_name: &str) -> Option<usize> {
    if let Ok(idx) = arrow_schema.index_of(col_name) {
        return Some(idx);
    }
    arrow_schema
        .fields()
        .iter()
        .position(|f| f.name().eq_ignore_ascii_case(col_name))
}

fn stream_task_to_segments<F>(
    task: &LoadTask,
    plans: &[ColPlan],
    max_rows_per_chunk: usize,
    mut on_chunk: F,
) -> Result<()>
where
    F: FnMut(usize, Vec<(String, BulkColumnInput)>) -> Result<()>,
{
    let file = open_copy_read_nofollow(&task.path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| {
        DbError::Storage(format!("open parquet '{}': {e}", task.path.display()))
    })?;
    let parquet_schema = builder.parquet_schema().clone();
    let root_fields = parquet_schema.root_schema().get_fields();
    let mut root_indices: Vec<usize> = Vec::with_capacity(plans.len());
    for plan in plans {
        let pos = root_fields
            .iter()
            .position(|f| f.name() == plan.table_col)
            .or_else(|| {
                root_fields
                    .iter()
                    .position(|f| f.name().eq_ignore_ascii_case(&plan.table_col))
            });
        if let Some(idx) = pos
            && !root_indices.contains(&idx)
        {
            root_indices.push(idx);
        }
    }
    if root_indices.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "parquet '{}' has no columns matching the target table schema",
            task.path.display()
        )));
    }
    root_indices.sort_unstable();
    let proj_mask = ProjectionMask::roots(&parquet_schema, root_indices);

    let reader = builder
        .with_projection(proj_mask)
        .with_row_groups(task.row_groups.clone())
        .with_batch_size(PARQUET_READ_BATCH_ROWS)
        .build()
        .map_err(|e| {
            DbError::Storage(format!(
                "build parquet reader '{}': {e}",
                task.path.display()
            ))
        })?;

    let proj_schema = reader.schema();
    let mut matched: Vec<(usize, &ColPlan)> = Vec::with_capacity(plans.len());
    for plan in plans {
        if let Some(idx) = resolve_arrow_col_index(&proj_schema, &plan.table_col) {
            matched.push((idx, plan));
        }
    }
    if matched.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "parquet '{}' has no columns matching the target table schema",
            task.path.display()
        )));
    }

    let init_cap = task.expected_rows.min(max_rows_per_chunk);
    let mut accs: Vec<ColAccumulator> = matched
        .iter()
        .map(|(_, p)| ColAccumulator::with_capacity(p.kind, init_cap))
        .collect();
    let mut date_cache = FastDateCache::new();
    let mut scratch = String::with_capacity(64);
    let mut row_count: usize = 0;

    for batch_res in reader {
        let batch: RecordBatch = batch_res.map_err(|e| {
            DbError::Storage(format!("read parquet batch '{}': {e}", task.path.display()))
        })?;
        let n = batch.num_rows();
        if n == 0 {
            continue;
        }
        for (&(col_idx, plan), acc) in matched.iter().zip(accs.iter_mut()) {
            let arr = batch.column(col_idx).as_ref();
            append_column_batch(plan, acc, arr, row_count, &mut date_cache, &mut scratch)?;
        }
        row_count += n;
        let mem_bytes: usize = accs.iter().map(ColAccumulator::approx_bytes).sum();
        if row_count >= max_rows_per_chunk || mem_bytes >= MAX_SEGMENT_ARENA_BYTES {
            let taken = std::mem::replace(
                &mut accs,
                matched
                    .iter()
                    .map(|(_, p)| ColAccumulator::with_capacity(p.kind, init_cap))
                    .collect(),
            );
            let columns: Vec<(String, BulkColumnInput)> = matched
                .iter()
                .zip(taken)
                .map(|((_, p), acc)| (p.table_col.clone(), acc.into_bulk_input()))
                .collect();
            let rc = row_count;
            row_count = 0;
            on_chunk(rc, columns)?;
        }
    }

    if row_count > 0 {
        let columns: Vec<(String, BulkColumnInput)> = matched
            .into_iter()
            .zip(accs)
            .map(|((_, p), acc)| (p.table_col.clone(), acc.into_bulk_input()))
            .collect();
        on_chunk(row_count, columns)?;
    }
    Ok(())
}

fn bulk_columns_to_custom_rows(
    row_count: usize,
    columns: Vec<(String, BulkColumnInput)>,
) -> Vec<CustomRow> {
    let mut rows: Vec<CustomRow> = (0..row_count).map(|_| BTreeMap::new()).collect();
    for (col_name, col_input) in columns {
        match col_input {
            BulkColumnInput::Int64 { values, null_bm } => {
                for (i, row) in rows.iter_mut().enumerate() {
                    let is_null = null_bm
                        .as_deref()
                        .is_some_and(|bm| (bm[i >> 3] & (1u8 << (i & 7))) != 0);
                    row.insert(
                        col_name.clone(),
                        if is_null {
                            JsonValue::Null
                        } else {
                            JsonValue::Int(values[i])
                        },
                    );
                }
            }
            BulkColumnInput::Float64 { values, null_bm } => {
                for (i, row) in rows.iter_mut().enumerate() {
                    let is_null = null_bm
                        .as_deref()
                        .is_some_and(|bm| (bm[i >> 3] & (1u8 << (i & 7))) != 0);
                    row.insert(
                        col_name.clone(),
                        if is_null {
                            JsonValue::Null
                        } else {
                            JsonValue::Float(values[i])
                        },
                    );
                }
            }
            BulkColumnInput::Bool { values, null_bm } => {
                for (i, row) in rows.iter_mut().enumerate() {
                    let is_null = null_bm
                        .as_deref()
                        .is_some_and(|bm| (bm[i >> 3] & (1u8 << (i & 7))) != 0);
                    row.insert(
                        col_name.clone(),
                        if is_null {
                            JsonValue::Null
                        } else {
                            JsonValue::Bool(values[i])
                        },
                    );
                }
            }
            BulkColumnInput::Str { values, null_bm } => {
                for (i, row) in rows.iter_mut().enumerate() {
                    let is_null = null_bm
                        .as_deref()
                        .is_some_and(|bm| (bm[i >> 3] & (1u8 << (i & 7))) != 0);
                    row.insert(
                        col_name.clone(),
                        if is_null {
                            JsonValue::Null
                        } else {
                            JsonValue::String(values[i].clone())
                        },
                    );
                }
            }
            BulkColumnInput::StrArena {
                data,
                offsets,
                null_bm,
            } => {
                for (i, row) in rows.iter_mut().enumerate() {
                    let is_null = null_bm
                        .as_deref()
                        .is_some_and(|bm| (bm[i >> 3] & (1u8 << (i & 7))) != 0);
                    if is_null {
                        row.insert(col_name.clone(), JsonValue::Null);
                    } else {
                        let s = &data[offsets[i] as usize..offsets[i + 1] as usize];
                        let txt = String::from_utf8(s.to_vec()).unwrap_or_default();
                        row.insert(col_name.clone(), JsonValue::String(txt));
                    }
                }
            }
        }
    }
    rows
}

/// Stream one or more Parquet files inside `allowed_dir` into an existing custom table
/// using crash-durable group-committed WAL `.ctseg` batches, zero-alloc string arenas,
/// and bounded worker RSS.
pub fn copy_parquet_into_table(
    db: &TrajectDb,
    table: &str,
    path: &str,
    allowed_dir: &Path,
) -> Result<usize> {
    copy_parquet_into_table_checked(db, table, path, allowed_dir, None, true, &[])
}

/// Checked entry point for `COPY <table> FROM '<path>' FORMAT PARQUET`, enforcing
/// `ensure_writable()`, RBAC/RLS policies, geo-residency, materialized view maintenance,
/// and stateless S3 publishing with exact `INSERT` parity.
pub(crate) fn copy_parquet_into_table_checked(
    db: &TrajectDb,
    table: &str,
    path: &str,
    allowed_dir: &Path,
    active_role: Option<&str>,
    is_superuser: bool,
    rls_policies: &[RlsPolicy],
) -> Result<usize> {
    db.ensure_writable()?;
    let files = discover_parquet_files(Path::new(path), allowed_dir)?;

    let actual_table = db
        .custom_tables()
        .resolve_table_name(table)
        .ok_or_else(|| DbError::NotFound(format!("custom table '{table}' not found")))?;
    let schema = db.custom_tables().describe_table(&actual_table)?;
    let plans = build_col_plans(&schema);

    let tasks = build_load_tasks(&files)?;
    if tasks.is_empty() {
        return Ok(0);
    }

    // Acquire the materialized-view source-write barrier BEFORE checking `has_custom_mvs`,
    // matching `insert_custom_rows_idempotent_in` so a concurrent `CREATE MATERIALIZED VIEW ...
    // POPULATE` cannot race a fast-path streaming COPY. Release it before entering the guarded
    // row-insert pipeline (which acquires its own `source_write` per chunk).
    let mv_cut = db
        .mv_catalog()
        .source_write(&crate::storage::materialized_views::MvSourceTable::Custom(
            actual_table.as_str().into(),
        ))?;

    // Whenever per-row security policies (RLS or non-superuser write scope), geo-residency,
    // materialized views, or stateless S3 publishing are active, stream bounded chunks through
    // the exact `INSERT` pipeline (`validate_custom_row_write_scope` + `insert_custom_rows_idempotent_in`).
    let require_row_pipeline = !rls_policies.is_empty()
        || (active_role.is_some() && !is_superuser)
        || db.geo_residency_enforcement_active()
        || db.mv_catalog().has_custom_mvs(&actual_table)
        || db.has_stateless_s3();
    if require_row_pipeline {
        drop(mv_cut);
        // Pass 1: Pre-validate every task's strict types, UTF-8, RLS, write-scope, geo-residency,
        // TDE/KMS write keys, and strict schema/container/vector coercion in bounded
        // `GUARDED_INSERT_BATCH_ROWS` chunks with ZERO writes so a late row-group error never
        // leaves a partial import committed.
        for task in &tasks {
            stream_task_to_segments(task, &plans, GUARDED_INSERT_BATCH_ROWS, |rc, cols| {
                let mut rows = bulk_columns_to_custom_rows(rc, cols);
                if !rls_policies.is_empty() {
                    for row in &rows {
                        if !crate::query::executor::row_satisfies_rls(row, rls_policies) {
                            return Err(DbError::PermissionDenied(format!(
                                "new row violates row-level security policy for table '{actual_table}'"
                            )));
                        }
                    }
                }
                db.validate_custom_row_write_scope(&actual_table, &mut rows, active_role)?;
                db.validate_custom_rows_for_insert_in(&actual_table, None, rows)?;
                Ok(())
            })?;
        }
        // Pass 2: All chunks validated cleanly; insert in bounded batches.
        let mut total = 0usize;
        for task in &tasks {
            stream_task_to_segments(task, &plans, GUARDED_INSERT_BATCH_ROWS, |rc, cols| {
                let mut rows = bulk_columns_to_custom_rows(rc, cols);
                if !rls_policies.is_empty() {
                    for row in &rows {
                        if !crate::query::executor::row_satisfies_rls(row, rls_policies) {
                            return Err(DbError::PermissionDenied(format!(
                                "new row violates row-level security policy for table '{actual_table}'"
                            )));
                        }
                    }
                }
                db.validate_custom_row_write_scope(&actual_table, &mut rows, active_role)?;
                let (n, _) = db.insert_custom_rows_idempotent_in(&actual_table, None, rows, None)?;
                total = total.saturating_add(n);
                Ok(())
            })?;
        }
        db.bump_data_generation();
        return Ok(total);
    }

    let default_workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);
    let workers = default_workers.clamp(1, 16).min(tasks.len());

    let _cache_bypass = db.custom_tables().enter_bulk_load_cache_bypass();
    let total_rows = AtomicUsize::new(0);
    // Stage all `.ctseg.staging` files to disk first (keeping per-worker RAM bounded at
    // `<= MAX_SEGMENT_ARENA_BYTES`), then commit ALL staged segments atomically in a SINGLE
    // `commit_staged_segments` WAL batch ONLY AFTER every Parquet row group succeeds cleanly.
    // On any mid-COPY error, dropping `staged_all` cleans up every `.staging` file and leaves
    // zero partial rows or segments visible.
    let mut all_staged: Vec<StagedSegment> = Vec::with_capacity(tasks.len());
    if workers <= 1 {
        for task in &tasks {
            let res = stream_task_to_segments(task, &plans, TARGET_SEGMENT_ROWS, |rc, cols| {
                if rc == 0 {
                    return Ok(());
                }
                db.ensure_writable()?;
                let staged = db
                    .custom_tables()
                    .prepare_columnar_segment_staged_with_parallelism(
                        &actual_table,
                        rc,
                        cols,
                        true,
                    )?;
                all_staged.push(staged);
                total_rows.fetch_add(rc, Ordering::Relaxed);
                Ok(())
            });
            if let Err(err) = res {
                db.custom_tables()
                    .abort_staged_segments(&actual_table, all_staged);
                return Err(err);
            }
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_err: Mutex<Option<DbError>> = Mutex::new(None);
        let staged_mu: Mutex<Vec<StagedSegment>> = Mutex::new(Vec::with_capacity(tasks.len()));
        let tail_parallel_threshold = workers / 2;

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    let _worker_cache_bypass = db.custom_tables().enter_bulk_load_cache_bypass();
                    loop {
                        if abort.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= tasks.len() {
                            break;
                        }
                        // Activate inner column-level parallelism for small worker counts AND
                        // during the tail wave so final segments fan out across idle cores!
                        let remaining_after = tasks.len().saturating_sub(idx + 1);
                        let use_parallel_cols =
                            workers < 4 || remaining_after < tail_parallel_threshold;
                        let task = &tasks[idx];
                        let task_res = stream_task_to_segments(
                            task,
                            &plans,
                            TARGET_SEGMENT_ROWS,
                            |rc, cols| {
                                if rc == 0 || abort.load(Ordering::Acquire) {
                                    return Ok(());
                                }
                                db.ensure_writable()?;
                                let staged = db
                                    .custom_tables()
                                    .prepare_columnar_segment_staged_with_parallelism(
                                        &actual_table,
                                        rc,
                                        cols,
                                        use_parallel_cols,
                                    )?;
                                total_rows.fetch_add(rc, Ordering::Relaxed);
                                let mut g = staged_mu.lock().unwrap_or_else(|e| e.into_inner());
                                // Always push into `staged_mu` so even segments finished concurrently
                                // with an abort have their `pending_staged_start_seqs` cleared cleanly
                                // via `abort_staged_segments`.
                                g.push(staged);
                                Ok(())
                            },
                        );
                        if let Err(err) = task_res {
                            abort.store(true, Ordering::Release);
                            let mut g = first_err.lock().unwrap_or_else(|e| e.into_inner());
                            if g.is_none() {
                                *g = Some(err);
                            }
                            break;
                        }
                    }
                });
            }
        });

        let collected = staged_mu.into_inner().unwrap_or_else(|e| e.into_inner());
        if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
            db.custom_tables()
                .abort_staged_segments(&actual_table, collected);
            return Err(err);
        }
        all_staged = collected;
    }

    if !all_staged.is_empty() {
        if let Err(err) = db.ensure_writable() {
            db.custom_tables()
                .abort_staged_segments(&actual_table, all_staged);
            return Err(err);
        }
        db.custom_tables()
            .commit_staged_segments(&actual_table, all_staged)?;
    }

    db.bump_data_generation();
    Ok(total_rows.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arrow_array::{
        BooleanArray, Date32Array, Float64Array, Int32Array, Int64Array, RecordBatch, StringArray,
        TimestampSecondArray,
    };
    use arrow_schema::{DataType, Field, Schema, TimeUnit};
    use parquet::arrow::ArrowWriter;

    use crate::codec::json::JsonValue;
    use crate::{DbConfig, TrajectDb};

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_parquet_copy_{tag}_{}_{ts}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_sample_parquet(path: &std::path::Path) {
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("grp", DataType::Int32, false),
            Field::new("event_date", DataType::Date32, false),
            Field::new(
                "event_time",
                DataType::Timestamp(TimeUnit::Second, None),
                false,
            ),
            Field::new("score", DataType::Float64, true),
            Field::new("active", DataType::Boolean, false),
            Field::new("label", DataType::Utf8, true),
        ]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(Int64Array::from(vec![30, 10, 20, 40])),
                Arc::new(Int32Array::from(vec![2, 1, 1, 2])),
                // 2013-07-01 = 15887 days since 1970-01-01
                Arc::new(Date32Array::from(vec![15887, 15887, 15888, 15889])),
                Arc::new(TimestampSecondArray::from(vec![
                    1_372_636_800,
                    1_372_636_860,
                    1_372_723_200,
                    1_372_809_600,
                ])),
                Arc::new(Float64Array::from(vec![Some(1.5), None, Some(3.25), Some(4.0)])),
                Arc::new(BooleanArray::from(vec![true, false, true, false])),
                Arc::new(StringArray::from(vec![
                    Some("gamma"),
                    Some("alpha"),
                    None,
                    Some("delta"),
                ])),
            ],
        )
        .unwrap();
        let f = std::fs::File::create(path).unwrap();
        let mut writer = ArrowWriter::try_new(f, schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    #[test]
    fn copy_parquet_honors_ddl_wal_and_survives_restart() {
        let root = unique_temp_dir("restart");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        std::fs::create_dir_all(&copy_dir).unwrap();
        let pq_path = copy_dir.join("events.parquet");
        write_sample_parquet(&pq_path);

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());

        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query(
                "CREATE TABLE events ( \
                    id BIGINT NOT NULL, \
                    grp INTEGER NOT NULL, \
                    event_date DATE NOT NULL, \
                    event_time TIMESTAMP NOT NULL, \
                    score DOUBLE, \
                    active BOOLEAN NOT NULL, \
                    label TEXT \
                ) ENGINE = MergeTree ORDER BY (grp, id)",
            )
            .unwrap();

            // Both `FORMAT PARQUET` and `(FORMAT PARQUET)` syntax must work.
            let res = db
                .query(&format!(
                    "COPY events FROM '{}' FORMAT PARQUET",
                    pq_path.display()
                ))
                .unwrap();
            assert_eq!(res.rows.len(), 1);
            assert_eq!(res.rows[0][2], JsonValue::Int(4));

            let res2 = db
                .query(&format!(
                    "COPY events FROM '{}' (FORMAT PARQUET)",
                    pq_path.display()
                ))
                .unwrap();
            assert_eq!(res2.rows[0][2], JsonValue::Int(4));

            // WAL file must exist and contain WAL_OP_COMMIT_SEGMENT frames!
            let wal_path = data_dir.join("custom_tables").join("events.wal");
            assert!(wal_path.exists(), "WAL file must be written on COPY PARQUET");
            assert!(
                std::fs::metadata(&wal_path).unwrap().len() > 8,
                "WAL file must contain segment-commit frames"
            );

            let cnt = db.query("SELECT COUNT(*) FROM events").unwrap();
            assert_eq!(cnt.rows[0][0], JsonValue::Int(8));
        }

        // Reopen fresh from disk: prove WAL + segment durability!
        {
            let db = TrajectDb::open(cfg).unwrap();
            let cnt = db.query("SELECT COUNT(*) FROM events").unwrap();
            assert_eq!(cnt.rows[0][0], JsonValue::Int(8));

            let agg = db
                .query("SELECT MIN(event_date), MAX(event_date), SUM(id) FROM events")
                .unwrap();
            assert_eq!(agg.rows[0][0], JsonValue::String("2013-07-01".into()));
            assert_eq!(agg.rows[0][1], JsonValue::String("2013-07-03".into()));
            assert_eq!(agg.rows[0][2], JsonValue::Int(200));

            let filtered = db
                .query("SELECT COUNT(*) FROM events WHERE grp = 1 AND label = 'alpha'")
                .unwrap();
            assert_eq!(filtered.rows[0][0], JsonValue::Int(2));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_wal_crash_recovery_rebuilds_missing_manifest_entry() {
        let root = unique_temp_dir("wal_crash");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        std::fs::create_dir_all(&copy_dir).unwrap();
        let pq_path = copy_dir.join("events.parquet");
        write_sample_parquet(&pq_path);

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());

        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query(
                "CREATE TABLE events ( \
                    id BIGINT NOT NULL, \
                    grp INTEGER NOT NULL, \
                    event_date DATE NOT NULL, \
                    event_time TIMESTAMP NOT NULL, \
                    score DOUBLE, \
                    active BOOLEAN NOT NULL, \
                    label TEXT \
                ) ENGINE = MergeTree ORDER BY (grp, id)",
            )
            .unwrap();
            db.query(&format!(
                "COPY events FROM '{}' FORMAT PARQUET",
                pq_path.display()
            ))
            .unwrap();
        }

        // Simulate a crash right AFTER `.ctseg` + WAL commit frame were fsynced,
        // BEFORE `manifest.json` was updated with seg_id=1: overwrite manifest.json with empty active_seg_ids.
        let manifest_path = data_dir
            .join("custom_tables")
            .join("events")
            .join("manifest.json");
        std::fs::write(
            &manifest_path,
            r#"{"active_seg_ids":[],"next_seg_id":1,"flushed_through_seq":1,"clean_deduped":true}"#,
        )
        .unwrap();

        // Reopen: WAL replay must recover seg_id=1 from `events.wal` instead of deleting it as an orphan!
        {
            let db = TrajectDb::open(cfg).unwrap();
            let cnt = db.query("SELECT COUNT(*) FROM events").unwrap();
            assert_eq!(cnt.rows[0][0], JsonValue::Int(4));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_rejects_path_outside_allowed_dir() {
        let root = unique_temp_dir("sandbox");
        let data_dir = root.join("data");
        let copy_dir = root.join("allowed");
        let outside_dir = root.join("outside");
        std::fs::create_dir_all(&copy_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_pq = outside_dir.join("secret.parquet");
        write_sample_parquet(&outside_pq);

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir);
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE events (id BIGINT NOT NULL) ENGINE = MergeTree ORDER BY (id)")
            .unwrap();

        let err = db
            .query(&format!(
                "COPY events FROM '{}' FORMAT PARQUET",
                outside_pq.display()
            ))
            .unwrap_err();
        assert!(
            err.to_string().contains("outside allowed"),
            "unexpected error: {err}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_multi_file_group_commit_wal_and_inline_pk_order() {
        let root = unique_temp_dir("group_commit_pk");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        let batch_dir = copy_dir.join("batch");
        std::fs::create_dir_all(&batch_dir).unwrap();
        for i in 0..4 {
            write_sample_parquet(&batch_dir.join(format!("part_{i}.parquet")));
        }

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());
        cfg.block_cache_bytes = 256 * 1024 * 1024;

        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            // Verify TrajectDb::open forwards non-zero block_cache_bytes to CustomTableStore!
            assert_eq!(
                db.custom_tables().block_cache_stats_detailed().capacity_bytes,
                256 * 1024 * 1024
            );
            db.query(
                "CREATE TABLE events_pk ( \
                    id BIGINT NOT NULL, \
                    grp INTEGER NOT NULL, \
                    label TEXT \
                ) ENGINE = MergeTree() ORDER BY (grp, id)",
            )
            .unwrap();
            let schema = db.custom_tables().describe_table("events_pk").unwrap();
            assert_eq!(schema.order_by, vec!["grp", "id"]);

            let res = db
                .query(&format!(
                    "COPY events_pk FROM '{}' FORMAT PARQUET",
                    batch_dir.display()
                ))
                .unwrap();
            assert_eq!(res.rows[0][2], JsonValue::Int(16));
            // Bulk COPY must not pollute block cache!
            let d = db.custom_tables().block_cache_stats_detailed();
            assert_eq!(d.raw_entries, 0);
            assert_eq!(d.decoded_entries, 0);
        }

        // Wipe manifest active_seg_ids to prove WAL_OP_COMMIT_SEGMENT_BATCH recovers all 4 segments!
        let manifest_path = data_dir
            .join("custom_tables")
            .join("events_pk")
            .join("manifest.json");
        std::fs::write(
            &manifest_path,
            r#"{"active_seg_ids":[],"next_seg_id":1,"flushed_through_seq":1,"clean_deduped":true}"#,
        )
        .unwrap();

        {
            let db = TrajectDb::open(cfg).unwrap();
            let cnt = db.query("SELECT COUNT(*) FROM events_pk").unwrap();
            assert_eq!(cnt.rows[0][0], JsonValue::Int(16));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_fresh_table_crash_before_commit_leaves_zero_rows() {
        let root = unique_temp_dir("fresh_crash_uncommitted");
        let data_dir = root.join("data");
        let cfg = DbConfig::new(&data_dir);

        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query("CREATE TABLE fresh_t (id BIGINT NOT NULL) ENGINE = MergeTree ORDER BY (id)")
                .unwrap();
            let staged = db
                .custom_tables()
                .prepare_columnar_segment_staged(
                    "fresh_t",
                    3,
                    vec![(
                        "id".into(),
                        crate::storage::custom_tables::BulkColumnInput::Int64 {
                            values: vec![1, 2, 3],
                            null_bm: None,
                        },
                    )],
                )
                .unwrap();
            // Simulate hard crash before `commit_staged_segments` writes WAL frame: leak StagedSegment
            // without running Drop so `.ctseg.staging` remains on disk!
            std::mem::forget(staged);
        }

        // Reopen fresh table: uncommitted `.ctseg.staging` MUST NOT be exposed and MUST be swept!
        {
            let db = TrajectDb::open(cfg).unwrap();
            let cnt = db.query("SELECT COUNT(*) FROM fresh_t").unwrap();
            assert_eq!(cnt.rows[0][0], JsonValue::Int(0));
            let staging = data_dir
                .join("custom_tables")
                .join("fresh_t")
                .join("seg_000001.ctseg.staging");
            assert!(!staging.exists(), "orphan staging file must be swept on open");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_no_resurrection_after_truncate_or_compaction() {
        let root = unique_temp_dir("no_resurrection");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        std::fs::create_dir_all(&copy_dir).unwrap();
        let pq_path = copy_dir.join("events.parquet");
        write_sample_parquet(&pq_path);

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());

        let wal_path = data_dir.join("custom_tables").join("events_tr.wal");
        let seg1_path = data_dir
            .join("custom_tables")
            .join("events_tr")
            .join("seg_000001.ctseg");

        let (saved_wal, saved_seg1) = {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query(
                "CREATE TABLE events_tr ( \
                    id BIGINT NOT NULL, \
                    grp INTEGER NOT NULL, \
                    event_date DATE NOT NULL, \
                    event_time TIMESTAMP NOT NULL, \
                    score DOUBLE, \
                    active BOOLEAN NOT NULL, \
                    label TEXT \
                ) ENGINE = MergeTree ORDER BY (grp, id)",
            )
            .unwrap();
            db.query(&format!(
                "COPY events_tr FROM '{}' FORMAT PARQUET",
                pq_path.display()
            ))
            .unwrap();
            let saved_wal = std::fs::read(&wal_path).unwrap();
            let saved_seg1 = std::fs::read(&seg1_path).unwrap();
            db.query("TRUNCATE TABLE events_tr").unwrap();
            (saved_wal, saved_seg1)
        };

        // Simulate crash window AFTER manifest publish of TRUNCATE, BEFORE WAL reset & retired-file deletion!
        std::fs::write(&wal_path, &saved_wal).unwrap();
        std::fs::write(&seg1_path, &saved_seg1).unwrap();

        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            let cnt = db.query("SELECT COUNT(*) FROM events_tr").unwrap();
            assert_eq!(
                cnt.rows[0][0],
                JsonValue::Int(0),
                "superseded COPY segment MUST NOT resurrect after TRUNCATE"
            );

            // Also verify compaction (`OPTIMIZE TABLE ... FINAL`): COPY twice, snapshot WAL +
            // pre-compaction segment files, compact, restore pre-compaction WAL + old files, and
            // confirm reopen yields exact non-duplicated count (zero resurrection)!
            db.query(&format!(
                "COPY events_tr FROM '{}' FORMAT PARQUET",
                pq_path.display()
            ))
            .unwrap();
            db.query(&format!(
                "COPY events_tr FROM '{}' FORMAT PARQUET",
                pq_path.display()
            ))
            .unwrap();
            let pre_cnt = db.query("SELECT COUNT(*) FROM events_tr").unwrap().rows[0][0].clone();
            let pre_wal = std::fs::read(&wal_path).unwrap();
            let tbl_dir = data_dir.join("custom_tables").join("events_tr");
            let pre_segs: Vec<(std::path::PathBuf, Vec<u8>)> = std::fs::read_dir(&tbl_dir)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
                .map(|p| {
                    let b = std::fs::read(&p).unwrap();
                    (p, b)
                })
                .collect();
            db.query("OPTIMIZE TABLE events_tr FINAL").unwrap();
            drop(db);

            // Simulate crash after compaction manifest publish before WAL reset / retired delete.
            std::fs::write(&wal_path, &pre_wal).unwrap();
            for (p, b) in &pre_segs {
                std::fs::write(p, b).unwrap();
            }

            let db_after = TrajectDb::open(cfg).unwrap();
            let post_cnt = db_after
                .query("SELECT COUNT(*) FROM events_tr")
                .unwrap()
                .rows[0][0]
                .clone();
            assert_eq!(
                post_cnt, pre_cnt,
                "superseded COPY segments MUST NOT resurrect or duplicate rows after compaction"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_strict_type_refusals_narrow_clamp_and_legacy_fallback() {
        use arrow_array::{BinaryArray, Decimal128Array, UInt64Array};

        let root = unique_temp_dir("strict_types");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        std::fs::create_dir_all(&copy_dir).unwrap();

        let write_pq = |name: &str, schema: Arc<Schema>, cols: Vec<Arc<dyn arrow_array::Array>>| {
            let p = copy_dir.join(name);
            let batch = RecordBatch::try_new(schema.clone(), cols).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            let mut w = ArrowWriter::try_new(f, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
            p
        };

        let u64_pq = write_pq(
            "u64_hi.parquet",
            Arc::new(Schema::new(vec![Field::new("id", DataType::UInt64, false)])),
            vec![Arc::new(UInt64Array::from(vec![u64::MAX]))],
        );
        let bad_utf8_pq = write_pq(
            "bad_utf8.parquet",
            Arc::new(Schema::new(vec![Field::new("s", DataType::Binary, false)])),
            vec![Arc::new(BinaryArray::from_vec(vec![&[0xFF, 0xFE, 0xFD]]))],
        );
        let dec_pq = write_pq(
            "dec.parquet",
            Arc::new(Schema::new(vec![Field::new(
                "f",
                DataType::Decimal128(18, 2),
                false,
            )])),
            vec![Arc::new(
                Decimal128Array::from(vec![12345i128])
                    .with_precision_and_scale(18, 2)
                    .unwrap(),
            )],
        );
        let bool_int_pq = write_pq(
            "bool_int.parquet",
            Arc::new(Schema::new(vec![Field::new("id", DataType::Boolean, false)])),
            vec![Arc::new(BooleanArray::from(vec![true]))],
        );
        let narrow_pq = write_pq(
            "narrow.parquet",
            Arc::new(Schema::new(vec![Field::new("tiny", DataType::Int64, false)])),
            vec![Arc::new(Int64Array::from(vec![500, -500]))],
        );

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.query("CREATE TABLE t_int (id UInt64) ENGINE = MergeTree ORDER BY (id)")
            .unwrap();
        db.query("CREATE TABLE t_str (s String) ENGINE = MergeTree ORDER BY (s)")
            .unwrap();
        db.query("CREATE TABLE t_flt (f Float64) ENGINE = MergeTree ORDER BY (f)")
            .unwrap();
        db.query("CREATE TABLE t_tiny (tiny Int8) ENGINE = MergeTree ORDER BY (tiny)")
            .unwrap();

        assert!(
            db.query(&format!("COPY t_int FROM '{}' FORMAT PARQUET", u64_pq.display()))
                .is_err(),
            "UInt64 > i64::MAX must be refused"
        );
        assert!(
            db.query(&format!("COPY t_str FROM '{}' FORMAT PARQUET", bad_utf8_pq.display()))
                .is_err(),
            "invalid UTF-8 binary must be refused"
        );
        assert!(
            db.query(&format!("COPY t_flt FROM '{}' FORMAT PARQUET", dec_pq.display()))
                .is_err(),
            "lossy Decimal128 -> Float64 must be refused"
        );
        assert!(
            db.query(&format!("COPY t_int FROM '{}' FORMAT PARQUET", bool_int_pq.display()))
                .is_err(),
            "Boolean -> Int64 cross-coercion must be refused"
        );

        // Narrow Int8 clamping must match INSERT (`500 -> 127`, `-500 -> -128`).
        db.query(&format!("COPY t_tiny FROM '{}' FORMAT PARQUET", narrow_pq.display()))
            .unwrap();
        let rows = db.query("SELECT tiny FROM t_tiny ORDER BY tiny ASC").unwrap().rows;
        assert_eq!(rows, vec![vec![JsonValue::Int(-128)], vec![JsonValue::Int(127)]]);

        // Read-only mode must refuse COPY PARQUET via `ensure_writable()`.
        drop(db);
        let mut ro_cfg = DbConfig::new(&data_dir);
        ro_cfg.copy_allowed_dir = Some(copy_dir.clone());
        ro_cfg.read_only = true;
        let ro_db = TrajectDb::open(ro_cfg).unwrap();
        assert!(
            ro_db
                .query(&format!("COPY t_tiny FROM '{}' FORMAT PARQUET", narrow_pq.display()))
                .is_err(),
            "read-only database must refuse COPY PARQUET"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_mid_stream_error_leaves_zero_partial_rows() {
        use arrow_array::UInt64Array;
        use parquet::file::properties::WriterProperties;

        let root = unique_temp_dir("mid_stream_atomic");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        std::fs::create_dir_all(&copy_dir).unwrap();

        let u64_schema = Arc::new(Schema::new(vec![Field::new("id", DataType::UInt64, false)]));

        // 1. Parallel bulk columnar directory with 20 valid Parquet files (> old batch cap 16)
        // plus a failing final file `part_20.parquet` (`u64::MAX > i64::MAX`).
        let bulk_20_dir = copy_dir.join("bulk_20_files");
        std::fs::create_dir_all(&bulk_20_dir).unwrap();
        for fidx in 0..20usize {
            let file =
                std::fs::File::create(bulk_20_dir.join(format!("part_{fidx:02}.parquet"))).unwrap();
            let mut w = ArrowWriter::try_new(file, u64_schema.clone(), None).unwrap();
            let base = (fidx as u64) * 100 + 1;
            let vals: Vec<u64> = (0..16u64).map(|k| base + k).collect();
            let b = RecordBatch::try_new(u64_schema.clone(), vec![Arc::new(UInt64Array::from(vals))])
                .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        {
            let file = std::fs::File::create(bulk_20_dir.join("part_20.parquet")).unwrap();
            let mut w = ArrowWriter::try_new(file, u64_schema.clone(), None).unwrap();
            let b = RecordBatch::try_new(
                u64_schema.clone(),
                vec![Arc::new(UInt64Array::from(vec![9_999u64, u64::MAX]))],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }

        // Valid single file for verifying `flushed_through_seq` advances cleanly after an abort!
        let valid_followup = copy_dir.join("valid_followup.parquet");
        {
            let file = std::fs::File::create(&valid_followup).unwrap();
            let mut w = ArrowWriter::try_new(file, u64_schema.clone(), None).unwrap();
            let b = RecordBatch::try_new(
                u64_schema.clone(),
                vec![Arc::new(UInt64Array::from(vec![101u64, 102, 103, 104]))],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.query("CREATE TABLE atomic_t (id UInt64) ENGINE = MergeTree ORDER BY (id)")
            .unwrap();

        // Parallel bulk COPY across 20 valid + 1 failing file MUST return Err, commit 0 rows,
        // clean up all `.staging` files, and clear `pending_staged_start_seqs`!
        assert!(
            db.query(&format!(
                "COPY atomic_t FROM '{}' FORMAT PARQUET",
                bulk_20_dir.display()
            ))
            .is_err()
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM atomic_t").unwrap().rows[0][0],
            JsonValue::Int(0),
            "parallel 20+1 file mid-stream error must commit 0 rows"
        );
        let tbl_dir = data_dir.join("custom_tables").join("atomic_t");
        if tbl_dir.exists() {
            for ent in std::fs::read_dir(&tbl_dir).unwrap().flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.contains(".staging") && !name.contains(".ctseg.c"),
                    "aborted COPY must clean up all staging artifacts: {name}"
                );
            }
        }
        // Follow-up valid COPY MUST advance durable `manifest.json` `flushed_through_seq`
        // (proving `abort_staged_segments` cleared `pending_staged_start_seqs`!).
        db.query(&format!(
            "COPY atomic_t FROM '{}' FORMAT PARQUET",
            valid_followup.display()
        ))
        .unwrap();
        assert_eq!(
            db.query("SELECT COUNT(*) FROM atomic_t").unwrap().rows[0][0],
            JsonValue::Int(4)
        );
        let mf_raw = std::fs::read_to_string(tbl_dir.join("manifest.json")).unwrap();
        let mf_json = crate::codec::json::parse(&mf_raw).unwrap();
        let flushed_seq = mf_json
            .as_object()
            .and_then(|o| o.get("flushed_through_seq"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        assert!(
            flushed_seq >= 4,
            "flushed_through_seq must advance past aborted staged start_seq (got {flushed_seq})"
        );

        // 2. Bulk COPY `.ctidx` sidecar promotion + reopen verification!
        let text_schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("body", DataType::Utf8, false),
        ]));
        let text_pq = copy_dir.join("text_idx.parquet");
        {
            let file = std::fs::File::create(&text_pq).unwrap();
            let mut w = ArrowWriter::try_new(file, text_schema.clone(), None).unwrap();
            let b = RecordBatch::try_new(
                text_schema.clone(),
                vec![
                    Arc::new(Int64Array::from(vec![1i64, 2, 3, 4])),
                    Arc::new(StringArray::from(vec![
                        "alpha bravo charlie",
                        "delta needle echo",
                        "foxtrot golf hotel",
                        "india needle juliet",
                    ])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        db.query(
            "CREATE TABLE ctidx_copy_t (id Int64, body String, INDEX idx_body body TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(body)) GRANULARITY 1) ENGINE = MergeTree ORDER BY (id)",
        )
        .unwrap();
        db.query(&format!(
            "COPY ctidx_copy_t FROM '{}' FORMAT PARQUET",
            text_pq.display()
        ))
        .unwrap();
        let ctidx_dir = data_dir.join("custom_tables").join("ctidx_copy_t");
        let ctidx_files: Vec<String> = std::fs::read_dir(&ctidx_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            ctidx_files.iter().any(|n| n.ends_with(".ctidx") && !n.contains(".ctseg.")),
            "bulk COPY must promote .ctidx sidecar to final seg_NNNNNN.c<col>.ctidx: {ctidx_files:?}"
        );
        assert!(
            ctidx_files.iter().all(|n| !n.contains(".ctseg.c") && !n.contains(".staging")),
            "bulk COPY must leave zero orphan staged .ctidx files: {ctidx_files:?}"
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM ctidx_copy_t WHERE hasToken(body, 'needle')")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(2)
        );
        drop(db);
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_eq!(
            db.query("SELECT COUNT(*) FROM ctidx_copy_t WHERE hasToken(body, 'needle')")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(2),
            "promoted .ctidx sidecar must survive reopen"
        );

        // 3. Guarded row-insert path (active MV):
        // (a) Single file with > 8,192 valid rows (crosses GUARDED_INSERT_BATCH_ROWS = 8,192 so
        //     batch 1 triggers `on_chunk`) followed by a failing row in batch 2!
        let large_guarded_pq = copy_dir.join("large_guarded_9k.parquet");
        {
            let props = WriterProperties::builder()
                .set_max_row_group_row_count(Some(4_500))
                .build();
            let file = std::fs::File::create(&large_guarded_pq).unwrap();
            let mut w = ArrowWriter::try_new(file, u64_schema.clone(), Some(props)).unwrap();
            let b1_vals: Vec<u64> = (1..=8_500u64).collect();
            let b1 = RecordBatch::try_new(
                u64_schema.clone(),
                vec![Arc::new(UInt64Array::from(b1_vals))],
            )
            .unwrap();
            let b2 = RecordBatch::try_new(
                u64_schema.clone(),
                vec![Arc::new(UInt64Array::from(vec![9_001u64, u64::MAX]))],
            )
            .unwrap();
            w.write(&b1).unwrap();
            w.flush().unwrap();
            w.write(&b2).unwrap();
            w.close().unwrap();
        }
        // (b) Multi-file directory where part_0 triggers `on_chunk` before part_1 fails.
        let guarded_multi_dir = copy_dir.join("guarded_multi");
        std::fs::create_dir_all(&guarded_multi_dir).unwrap();
        for (fname, vals) in [
            ("part_0.parquet", vec![10u64, 20, 30, 40]),
            ("part_1.parquet", vec![50u64, u64::MAX]),
        ] {
            let file = std::fs::File::create(guarded_multi_dir.join(fname)).unwrap();
            let mut w = ArrowWriter::try_new(file, u64_schema.clone(), None).unwrap();
            let b = RecordBatch::try_new(
                u64_schema.clone(),
                vec![Arc::new(UInt64Array::from(vals))],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        db.query("CREATE TABLE guarded_mv_t (id UInt64) ENGINE = MergeTree ORDER BY (id)")
            .unwrap();
        db.query("CREATE MATERIALIZED VIEW mv_guarded_t AS SELECT id FROM guarded_mv_t")
            .unwrap();
        assert!(
            db.query(&format!(
                "COPY guarded_mv_t FROM '{}' FORMAT PARQUET",
                large_guarded_pq.display()
            ))
            .is_err()
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM guarded_mv_t").unwrap().rows[0][0],
            JsonValue::Int(0),
            "guarded >8,192-row single-file late failure must commit 0 rows"
        );
        assert!(
            db.query(&format!(
                "COPY guarded_mv_t FROM '{}' FORMAT PARQUET",
                guarded_multi_dir.display()
            ))
            .is_err()
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM guarded_mv_t").unwrap().rows[0][0],
            JsonValue::Int(0),
            "guarded multi-file late failure must commit 0 rows"
        );

        // 4. Guarded row-insert strict container-text (`Array(Int64)`) late-batch failure!
        let container_dir = copy_dir.join("guarded_container");
        std::fs::create_dir_all(&container_dir).unwrap();
        let arr_schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("tags", DataType::Utf8, false),
        ]));
        for (fname, ids, tags) in [
            ("part_0.parquet", vec![1i64, 2], vec!["[1, 2]", "[3, 4]"]),
            ("part_1.parquet", vec![3i64], vec!["not_a_json_array"]),
        ] {
            let file = std::fs::File::create(container_dir.join(fname)).unwrap();
            let mut w = ArrowWriter::try_new(file, arr_schema.clone(), None).unwrap();
            let b = RecordBatch::try_new(
                arr_schema.clone(),
                vec![
                    Arc::new(Int64Array::from(ids)),
                    Arc::new(StringArray::from(tags)),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        db.query(
            "CREATE TABLE guarded_arr_t (id Int64, tags Array(Int64)) ENGINE = MergeTree ORDER BY (id)",
        )
        .unwrap();
        db.query("CREATE MATERIALIZED VIEW mv_guarded_arr AS SELECT id FROM guarded_arr_t")
            .unwrap();
        assert!(
            db.query(&format!(
                "COPY guarded_arr_t FROM '{}' FORMAT PARQUET",
                container_dir.display()
            ))
            .is_err()
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM guarded_arr_t").unwrap().rows[0][0],
            JsonValue::Int(0),
            "guarded container-text late-batch error must commit 0 rows"
        );
        drop(db);

        // 5. Guarded row-insert geo-residency late-batch failure!
        let geo_data_dir = root.join("geo_data");
        let geo_pq_dir = copy_dir.join("guarded_geo");
        std::fs::create_dir_all(&geo_pq_dir).unwrap();
        let geo_schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
        ]));
        for (fname, ids, tenants) in [
            ("part_0.parquet", vec![1i64, 2], vec!["us_tenant", "us_tenant"]),
            ("part_1.parquet", vec![3i64], vec!["eu_tenant"]),
        ] {
            let file = std::fs::File::create(geo_pq_dir.join(fname)).unwrap();
            let mut w = ArrowWriter::try_new(file, geo_schema.clone(), None).unwrap();
            let b = RecordBatch::try_new(
                geo_schema.clone(),
                vec![
                    Arc::new(Int64Array::from(ids)),
                    Arc::new(StringArray::from(tenants)),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        let mut geo_cfg = DbConfig::new(&geo_data_dir);
        geo_cfg.copy_allowed_dir = Some(copy_dir.clone());
        geo_cfg.region_id = Some("us-east-1".to_string());
        let geo_db = TrajectDb::open(geo_cfg).unwrap();
        geo_db
            .set_geo_residency_policy(
                crate::cluster::geo_replication::GeoResidencyPolicy::strict_pinned(
                    "eu_tenant",
                    crate::cluster::geo_replication::RegionId::new("eu-west-1").unwrap(),
                    vec![crate::cluster::geo_replication::RegionId::new("eu-west-1").unwrap()],
                )
                .unwrap(),
            )
            .unwrap();
        geo_db
            .query(
                "CREATE TABLE geo_copy_t (id Int64, tenant_id String) ENGINE = MergeTree ORDER BY (id)",
            )
            .unwrap();
        assert!(
            geo_db
                .query(&format!(
                    "COPY geo_copy_t FROM '{}' FORMAT PARQUET",
                    geo_pq_dir.display()
                ))
                .is_err()
        );
        assert_eq!(
            geo_db
                .query("SELECT COUNT(*) FROM geo_copy_t")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(0),
            "geo-residency late-batch violation must commit 0 rows"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_parquet_datetime_precisions_and_arrow_sources_exact_parity() {
        use arrow_array::{
            Date64Array, LargeStringArray, TimestampMicrosecondArray, TimestampMillisecondArray,
            TimestampNanosecondArray, UInt32Array, UInt64Array,
        };

        let root = unique_temp_dir("datetime_precisions");
        let data_dir = root.join("data");
        let copy_dir = root.join("imports");
        std::fs::create_dir_all(&copy_dir).unwrap();

        // 2013-07-01 20:01:09 UTC = 1_372_708_869 s (ClickBench hits.parquet EventTime)
        // 2013-07-01 21:02:09 UTC = 1_372_712_529 s
        let t1_s: i64 = 1_372_708_869;
        let t2_s: i64 = 1_372_712_529;
        let t1_min_ns: i64 = 1_372_708_860 * 1_000_000_000;
        let t2_min_ns: i64 = 1_372_712_520 * 1_000_000_000;

        // 1. Verify BOTH `Int64` (Unix seconds, ClickBench `hits.parquet` wire type) AND
        //    `Timestamp(Second)` loaded into `DateTime`, `DateTime64(3)`, `TIMESTAMP`
        //    (`DateTime64(6)`), `DateTime64(7)`, `DateTime64(8)`, and `DateTime64(9)`.
        let write_two_row_pq = |name: &str, col_field: Field, col_arr: Arc<dyn arrow_array::Array>| {
            let p = copy_dir.join(name);
            let schema = Arc::new(Schema::new(vec![
                Field::new("id", DataType::Int64, false),
                col_field,
            ]));
            let batch = RecordBatch::try_new(
                schema.clone(),
                vec![Arc::new(Int64Array::from(vec![2i64, 1i64])), col_arr],
            )
            .unwrap();
            let f = std::fs::File::create(&p).unwrap();
            let mut w = ArrowWriter::try_new(f, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
            p
        };

        let int64_pq = write_two_row_pq(
            "hits_int64.parquet",
            Field::new("EventTime", DataType::Int64, false),
            Arc::new(Int64Array::from(vec![t2_s, t1_s])),
        );
        let ts_sec_pq = write_two_row_pq(
            "hits_ts_sec.parquet",
            Field::new(
                "EventTime",
                DataType::Timestamp(TimeUnit::Second, None),
                false,
            ),
            Arc::new(TimestampSecondArray::from(vec![t2_s, t1_s])),
        );

        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(copy_dir.clone());
        let db = TrajectDb::open(cfg).unwrap();

        let ddl_cases: [(&str, &str, i64); 6] = [
            ("dt0", "DateTime", 1),
            ("dt3", "DateTime64(3)", 1_000),
            ("dt6", "TIMESTAMP", 1_000_000),
            ("dt7", "DateTime64(7)", 1_000_000_000),
            ("dt8", "DateTime64(8)", 1_000_000_000),
            ("dt9", "DateTime64(9)", 1_000_000_000),
        ];

        for (src_tag, pq_path) in [("int64", &int64_pq), ("ts_sec", &ts_sec_pq)] {
            for (suffix, sql_ty, tick_mult) in ddl_cases {
                let tbl = format!("ev_{src_tag}_{suffix}");
                db.query(&format!(
                    "CREATE TABLE {tbl} (id Int64, EventTime {sql_ty} NOT NULL) \
                     ENGINE = MergeTree ORDER BY (id)"
                ))
                .unwrap();
                db.query(&format!(
                    "COPY {tbl} FROM '{}' FORMAT PARQUET",
                    pq_path.display()
                ))
                .unwrap();

                let exp1 = t1_s * tick_mult;
                let exp2 = t2_s * tick_mult;

                // SELECT EventTime + CAST(EventTime AS BIGINT) + ORDER BY EventTime LIMIT 10
                let rows = db
                    .query(&format!(
                        "SELECT EventTime, CAST(EventTime AS BIGINT), \
                                EXTRACT(YEAR FROM EventTime), EXTRACT(MINUTE FROM EventTime), \
                                DATE_TRUNC('minute', EventTime) \
                         FROM {tbl} ORDER BY EventTime LIMIT 10"
                    ))
                    .unwrap()
                    .rows;
                assert_eq!(rows.len(), 2, "{tbl}: expected 2 rows");
                assert_eq!(
                    rows[0],
                    vec![
                        JsonValue::Int(exp1),
                        JsonValue::Int(exp1),
                        JsonValue::Int(2013),
                        JsonValue::Int(1),
                        JsonValue::Int(t1_min_ns),
                    ],
                    "{tbl}: row 0 mismatch"
                );
                assert_eq!(
                    rows[1],
                    vec![
                        JsonValue::Int(exp2),
                        JsonValue::Int(exp2),
                        JsonValue::Int(2013),
                        JsonValue::Int(2),
                        JsonValue::Int(t2_min_ns),
                    ],
                    "{tbl}: row 1 mismatch"
                );

                // ISO string range predicates (both full day and sub-hour cutoff)
                let all_day = db
                    .query(&format!(
                        "SELECT COUNT(*) FROM {tbl} WHERE EventTime >= '2013-07-01 00:00:00'"
                    ))
                    .unwrap();
                assert_eq!(all_day.rows[0][0], JsonValue::Int(2), "{tbl}: full-day range");

                let after_half = db
                    .query(&format!(
                        "SELECT id FROM {tbl} WHERE EventTime >= '2013-07-01 20:30:00' ORDER BY EventTime"
                    ))
                    .unwrap();
                assert_eq!(
                    after_half.rows,
                    vec![vec![JsonValue::Int(2)]],
                    "{tbl}: cutoff range"
                );

                // GROUP BY DATE_TRUNC('minute', EventTime) fast-path vs CTE parity
                let fast_gb = db
                    .query(&format!(
                        "SELECT DATE_TRUNC('minute', EventTime) AS m, COUNT(*) AS c \
                         FROM {tbl} GROUP BY m ORDER BY m ASC"
                    ))
                    .unwrap()
                    .rows;
                let cte_gb = db
                    .query(&format!(
                        "WITH x AS (SELECT * FROM {tbl}) \
                         SELECT DATE_TRUNC('minute', EventTime) AS m, COUNT(*) AS c \
                         FROM x GROUP BY m ORDER BY m ASC"
                    ))
                    .unwrap()
                    .rows;
                assert_eq!(fast_gb, cte_gb, "{tbl}: DATE_TRUNC GROUP BY fast vs CTE parity");
                assert_eq!(
                    fast_gb,
                    vec![
                        vec![JsonValue::Int(t1_min_ns), JsonValue::Int(1)],
                        vec![JsonValue::Int(t2_min_ns), JsonValue::Int(1)],
                    ],
                    "{tbl}: DATE_TRUNC GROUP BY values"
                );

                // GROUP BY EXTRACT(MINUTE FROM EventTime) & EXTRACT(HOUR FROM EventTime) fast vs CTE parity
                let fast_min_gb = db
                    .query(&format!(
                        "SELECT EXTRACT(MINUTE FROM EventTime) AS m, COUNT(*) AS c \
                         FROM {tbl} GROUP BY m ORDER BY m ASC"
                    ))
                    .unwrap()
                    .rows;
                let cte_min_gb = db
                    .query(&format!(
                        "WITH x AS (SELECT * FROM {tbl}) \
                         SELECT EXTRACT(MINUTE FROM EventTime) AS m, COUNT(*) AS c \
                         FROM x GROUP BY m ORDER BY m ASC"
                    ))
                    .unwrap()
                    .rows;
                assert_eq!(fast_min_gb, cte_min_gb, "{tbl}: EXTRACT(MINUTE) GROUP BY parity");
                assert_eq!(
                    fast_min_gb,
                    vec![
                        vec![JsonValue::Int(1), JsonValue::Int(1)],
                        vec![JsonValue::Int(2), JsonValue::Int(1)],
                    ],
                    "{tbl}: EXTRACT(MINUTE) GROUP BY values"
                );

                let fast_hr_gb = db
                    .query(&format!(
                        "SELECT EXTRACT(HOUR FROM EventTime) AS h, COUNT(*) AS c \
                         FROM {tbl} GROUP BY h ORDER BY h ASC"
                    ))
                    .unwrap()
                    .rows;
                let cte_hr_gb = db
                    .query(&format!(
                        "WITH x AS (SELECT * FROM {tbl}) \
                         SELECT EXTRACT(HOUR FROM EventTime) AS h, COUNT(*) AS c \
                         FROM x GROUP BY h ORDER BY h ASC"
                    ))
                    .unwrap()
                    .rows;
                assert_eq!(fast_hr_gb, cte_hr_gb, "{tbl}: EXTRACT(HOUR) GROUP BY parity");
                assert_eq!(
                    fast_hr_gb,
                    vec![
                        vec![JsonValue::Int(20), JsonValue::Int(1)],
                        vec![JsonValue::Int(21), JsonValue::Int(1)],
                    ],
                    "{tbl}: EXTRACT(HOUR) GROUP BY values"
                );
            }
        }

        // 2. Verify ALL remaining Arrow temporal sources (`Timestamp(s/ms/us/ns)`, `Date32`,
        //    `Date64`, `Int32`, `UInt32`, `UInt64`, `Utf8`, `LargeUtf8`) across precisions 0, 3, 6, 9,
        //    plus NULL preservation and pre-1970 negative `div_euclid` floor truncation!
        let all_src_pq = copy_dir.join("all_temporal_sources.parquet");
        {
            let schema = Arc::new(Schema::new(vec![
                Field::new("id", DataType::Int64, false),
                Field::new("ts_s", DataType::Timestamp(TimeUnit::Second, None), true),
                Field::new("ts_ms", DataType::Timestamp(TimeUnit::Millisecond, None), true),
                Field::new("ts_us", DataType::Timestamp(TimeUnit::Microsecond, None), true),
                Field::new("ts_ns", DataType::Timestamp(TimeUnit::Nanosecond, None), true),
                Field::new("d32", DataType::Date32, true),
                Field::new("d64", DataType::Date64, true),
                Field::new("i32_s", DataType::Int32, true),
                Field::new("u32_s", DataType::UInt32, true),
                Field::new("u64_s", DataType::UInt64, true),
                Field::new("iso_utf8", DataType::Utf8, true),
                Field::new("iso_large", DataType::LargeUtf8, true),
            ]));
            // Row 0: 2013-07-01 20:01:09.123456789 (Date32/Date64 = 2013-07-01 00:00:00 = 15887d)
            // Row 1: pre-1970 negative timestamp (-500 ms = 1969-12-31 23:59:59.500) / NULLs
            let batch = RecordBatch::try_new(
                schema.clone(),
                vec![
                    Arc::new(Int64Array::from(vec![1i64, 2i64])),
                    Arc::new(TimestampSecondArray::from(vec![Some(t1_s), None])),
                    Arc::new(TimestampMillisecondArray::from(vec![
                        Some(t1_s * 1_000 + 123),
                        Some(-500),
                    ])),
                    Arc::new(TimestampMicrosecondArray::from(vec![
                        Some(t1_s * 1_000_000 + 123_456),
                        Some(-500_000),
                    ])),
                    Arc::new(TimestampNanosecondArray::from(vec![
                        Some(t1_s * 1_000_000_000 + 123_456_789),
                        Some(-500_000_000),
                    ])),
                    Arc::new(Date32Array::from(vec![Some(15_887), None])),
                    Arc::new(Date64Array::from(vec![Some(1_372_636_800_000), Some(-500)])),
                    Arc::new(Int32Array::from(vec![Some(t1_s as i32), Some(-1)])),
                    Arc::new(UInt32Array::from(vec![Some(t1_s as u32), None])),
                    Arc::new(UInt64Array::from(vec![Some(t1_s as u64), None])),
                    Arc::new(StringArray::from(vec![
                        Some("2013-07-01 20:01:09.123456"),
                        None,
                    ])),
                    Arc::new(LargeStringArray::from(vec![
                        Some("2013-07-01T20:01:09.123456789Z"),
                        None,
                    ])),
                ],
            )
            .unwrap();
            let f = std::fs::File::create(&all_src_pq).unwrap();
            let mut w = ArrowWriter::try_new(f, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }

        let day_s: i64 = 1_372_636_800; // 2013-07-01 00:00:00 UTC
        for (tag, sql_ty, exp_r0, exp_r1_neg) in [
            (
                "p0",
                "Nullable(DateTime)",
                (t1_s, t1_s, t1_s, t1_s, day_s, day_s, t1_s, t1_s, t1_s, t1_s, t1_s),
                // -500ms / -500_000us / -500_000_000ns floored to seconds = -1 (1969-12-31 23:59:59)
                (-1i64, -1i64, -1i64, -1i64, -1i64),
            ),
            (
                "p3",
                "Nullable(DateTime64(3))",
                (
                    t1_s * 1_000,
                    t1_s * 1_000 + 123,
                    t1_s * 1_000 + 123,
                    t1_s * 1_000 + 123,
                    day_s * 1_000,
                    day_s * 1_000,
                    t1_s * 1_000,
                    t1_s * 1_000,
                    t1_s * 1_000,
                    t1_s * 1_000 + 123,
                    t1_s * 1_000 + 123,
                ),
                (-500, -500, -500, -500, -1_000),
            ),
            (
                "p6",
                "Nullable(DateTime64(6))",
                (
                    t1_s * 1_000_000,
                    t1_s * 1_000_000 + 123_000,
                    t1_s * 1_000_000 + 123_456,
                    t1_s * 1_000_000 + 123_456,
                    day_s * 1_000_000,
                    day_s * 1_000_000,
                    t1_s * 1_000_000,
                    t1_s * 1_000_000,
                    t1_s * 1_000_000,
                    t1_s * 1_000_000 + 123_456,
                    t1_s * 1_000_000 + 123_456,
                ),
                (-500_000, -500_000, -500_000, -500_000, -1_000_000),
            ),
            (
                "p9",
                "Nullable(DateTime64(9))",
                (
                    t1_s * 1_000_000_000,
                    t1_s * 1_000_000_000 + 123_000_000,
                    t1_s * 1_000_000_000 + 123_456_000,
                    t1_s * 1_000_000_000 + 123_456_789,
                    day_s * 1_000_000_000,
                    day_s * 1_000_000_000,
                    t1_s * 1_000_000_000,
                    t1_s * 1_000_000_000,
                    t1_s * 1_000_000_000,
                    t1_s * 1_000_000_000 + 123_456_000,
                    t1_s * 1_000_000_000 + 123_456_789,
                ),
                (
                    -500_000_000,
                    -500_000_000,
                    -500_000_000,
                    -500_000_000,
                    -1_000_000_000,
                ),
            ),
        ] {
            let tbl = format!("all_src_{tag}");
            db.query(&format!(
                "CREATE TABLE {tbl} ( \
                    id Int64, \
                    ts_s {sql_ty}, ts_ms {sql_ty}, ts_us {sql_ty}, ts_ns {sql_ty}, \
                    d32 {sql_ty}, d64 {sql_ty}, \
                    i32_s {sql_ty}, u32_s {sql_ty}, u64_s {sql_ty}, \
                    iso_utf8 {sql_ty}, iso_large {sql_ty} \
                ) ENGINE = MergeTree ORDER BY (id)"
            ))
            .unwrap();
            db.query(&format!(
                "COPY {tbl} FROM '{}' FORMAT PARQUET",
                all_src_pq.display()
            ))
            .unwrap();

            let rows = db
                .query(&format!(
                    "SELECT ts_s, ts_ms, ts_us, ts_ns, d32, d64, i32_s, u32_s, u64_s, \
                            iso_utf8, iso_large \
                     FROM {tbl} ORDER BY id ASC"
                ))
                .unwrap()
                .rows;
            assert_eq!(rows.len(), 2);
            assert_eq!(
                rows[0],
                vec![
                    JsonValue::Int(exp_r0.0),
                    JsonValue::Int(exp_r0.1),
                    JsonValue::Int(exp_r0.2),
                    JsonValue::Int(exp_r0.3),
                    JsonValue::Int(exp_r0.4),
                    JsonValue::Int(exp_r0.5),
                    JsonValue::Int(exp_r0.6),
                    JsonValue::Int(exp_r0.7),
                    JsonValue::Int(exp_r0.8),
                    JsonValue::Int(exp_r0.9),
                    JsonValue::Int(exp_r0.10),
                ],
                "{tbl}: row 0 precision conversion mismatch"
            );
            assert_eq!(
                rows[1],
                vec![
                    JsonValue::Null,
                    JsonValue::Int(exp_r1_neg.0),
                    JsonValue::Int(exp_r1_neg.1),
                    JsonValue::Int(exp_r1_neg.2),
                    JsonValue::Null,
                    JsonValue::Int(exp_r1_neg.3),
                    JsonValue::Int(exp_r1_neg.4),
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                ],
                "{tbl}: row 1 negative/NULL mismatch"
            );
        }

        // 3. Overflow and malformed ISO timestamp strings must fail closed cleanly.
        let overflow_pq = write_two_row_pq(
            "ts_overflow.parquet",
            Field::new("EventTime", DataType::Int64, false),
            Arc::new(Int64Array::from(vec![t1_s, i64::MAX / 10])),
        );
        let bad_iso_pq = write_two_row_pq(
            "ts_bad_iso.parquet",
            Field::new("EventTime", DataType::Utf8, false),
            Arc::new(StringArray::from(vec!["2013-07-01 20:01:09", "not-a-timestamp"])),
        );
        db.query("CREATE TABLE ev_err (id Int64, EventTime TIMESTAMP NOT NULL) ENGINE = MergeTree ORDER BY (id)")
            .unwrap();
        assert!(
            db.query(&format!(
                "COPY ev_err FROM '{}' FORMAT PARQUET",
                overflow_pq.display()
            ))
            .is_err(),
            "overflowing Int64 timestamp into TIMESTAMP must fail closed"
        );
        assert!(
            db.query(&format!(
                "COPY ev_err FROM '{}' FORMAT PARQUET",
                bad_iso_pq.display()
            ))
            .is_err(),
            "malformed UTF-8 timestamp string into TIMESTAMP must fail closed"
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM ev_err").unwrap().rows[0][0],
            JsonValue::Int(0),
            "failed COPY must commit 0 rows"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
