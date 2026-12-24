//! Production Streaming Zstd Apache Parquet v2 Writer, Zero-Copy Apache Arrow IPC Stream
//! (for PyTorch / JAX / Ray / veRL / DuckDB / PyArrow GPU dataloaders), and Official Apache
//! Parquet Interoperability Verification!

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use arrow_array::builder::{
    BooleanBuilder, Float64Builder, Int64Builder, ListBuilder, NullBufferBuilder, NullBuilder,
    StringBuilder,
};
use arrow_array::{
    Array, ArrayRef, Int64Array, ListArray, MapArray, RecordBatch, StructArray,
    TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
    TimestampSecondArray,
};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::StreamWriter as ArrowIpcStreamWriter;
use arrow_schema::{DataType, Field, Fields, Schema, TimeUnit};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use crate::codec::json::JsonValue;
use crate::codec::parquet::ParquetWriteReport;
use crate::error::{DbError, Result};

/// Default HTTP export memory-safety guardrails (prevents OOM DoS on petabyte tables).
pub const MAX_HTTP_EXPORT_ROWS: usize = 250_000;
pub const MAX_HTTP_EXPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARROW_STRING_BATCH_BYTES: usize = 1024 * 1024 * 1024;
const DEFAULT_STREAM_BATCH_ROWS: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArrowColKind {
    Int64,
    Float64,
    Bool,
    Utf8,
    ListInt64,
    ListFloat64,
    ListUtf8,
}

pub(crate) fn infer_arrow_col_kind(rows: &[Vec<JsonValue>], col_idx: usize) -> ArrowColKind {
    let mut saw_int = false;
    let mut saw_float = false;
    let mut saw_bool = false;
    let mut saw_str = false;
    let mut saw_arr = false;
    let mut arr_int = false;
    let mut arr_float = false;
    let mut arr_other = false;

    for r in rows {
        match r.get(col_idx) {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Int(_)) => saw_int = true,
            Some(JsonValue::Float(_)) => saw_float = true,
            Some(JsonValue::Bool(_)) => saw_bool = true,
            Some(JsonValue::String(_))
            | Some(JsonValue::Object(_))
            | Some(JsonValue::UInt(_)) => saw_str = true,
            Some(JsonValue::Array(elems)) => {
                saw_arr = true;
                for e in elems {
                    match e {
                        JsonValue::Null => {}
                        JsonValue::Int(_) => arr_int = true,
                        JsonValue::Float(_) => arr_float = true,
                        _ => arr_other = true,
                    }
                }
            }
        }
    }

    if saw_arr && !saw_int && !saw_float && !saw_bool && !saw_str {
        if arr_other {
            ArrowColKind::ListUtf8
        } else if arr_float {
            ArrowColKind::ListFloat64
        } else if arr_int {
            ArrowColKind::ListInt64
        } else {
            ArrowColKind::ListUtf8
        }
    } else if saw_arr || saw_str || (saw_bool && (saw_int || saw_float)) {
        ArrowColKind::Utf8
    } else if saw_float {
        ArrowColKind::Float64
    } else if saw_int {
        ArrowColKind::Int64
    } else if saw_bool {
        ArrowColKind::Bool
    } else {
        ArrowColKind::Utf8
    }
}

pub(crate) fn build_arrow_schema(columns: &[String], kinds: &[ArrowColKind]) -> Result<Arc<Schema>> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot build Arrow schema with 0 columns".into(),
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(columns.len());
    let mut fields = Vec::with_capacity(columns.len());
    for (name, &kind) in columns.iter().zip(kinds.iter()) {
        if name.is_empty() {
            return Err(DbError::InvalidArgument(
                "Arrow/Parquet column name cannot be empty".into(),
            ));
        }
        if !seen.insert(name.as_str()) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate Arrow/Parquet column name '{name}'"
            )));
        }
        let dt = match kind {
            ArrowColKind::Int64 => DataType::Int64,
            ArrowColKind::Float64 => DataType::Float64,
            ArrowColKind::Bool => DataType::Boolean,
            ArrowColKind::Utf8 => DataType::Utf8,
            ArrowColKind::ListInt64 => {
                DataType::List(Arc::new(Field::new("item", DataType::Int64, true)))
            }
            ArrowColKind::ListFloat64 => {
                DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
            }
            ArrowColKind::ListUtf8 => {
                DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)))
            }
        };
        fields.push(Field::new(name, dt, true));
    }
    Ok(Arc::new(Schema::new(fields)))
}

fn build_record_batch(
    schema: &Arc<Schema>,
    kinds: &[ArrowColKind],
    rows: &[Vec<JsonValue>],
) -> Result<RecordBatch> {
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(kinds.len());
    for (ci, &kind) in kinds.iter().enumerate() {
        let arr: ArrayRef = match kind {
            ArrowColKind::Int64 => {
                let mut b = Int64Builder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Int(i)) => b.append_value(*i),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::Float64 => {
                let mut b = Float64Builder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Float(f)) => b.append_value(*f),
                        Some(JsonValue::Int(i)) => b.append_value(*i as f64),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::Bool => {
                let mut b = BooleanBuilder::with_capacity(rows.len());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Bool(v)) => b.append_value(*v),
                        _ => b.append_null(),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::Utf8 => {
                let mut b = StringBuilder::with_capacity(rows.len(), rows.len().min(4096) * 16);
                let mut total_bytes = 0usize;
                for r in rows {
                    match r.get(ci) {
                        None | Some(JsonValue::Null) => b.append_null(),
                        Some(JsonValue::String(s)) => {
                            total_bytes = total_bytes.saturating_add(s.len());
                            if total_bytes > MAX_ARROW_STRING_BATCH_BYTES {
                                return Err(DbError::InvalidArgument(
                                    "Arrow Utf8 batch exceeds 1 GiB safety cap; paginate with LIMIT/OFFSET".into(),
                                ));
                            }
                            b.append_value(s);
                        }
                        Some(other) => {
                            let s = other.to_canonical_string();
                            total_bytes = total_bytes.saturating_add(s.len());
                            if total_bytes > MAX_ARROW_STRING_BATCH_BYTES {
                                return Err(DbError::InvalidArgument(
                                    "Arrow Utf8 batch exceeds 1 GiB safety cap; paginate with LIMIT/OFFSET".into(),
                                ));
                            }
                            b.append_value(s);
                        }
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::ListInt64 => {
                let DataType::List(item) = schema.field(ci).data_type() else {
                    return Err(DbError::Storage("expected Arrow list field".into()));
                };
                let mut b = ListBuilder::new(Int64Builder::new()).with_field(item.clone());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Array(elems)) => {
                            for e in elems {
                                match e {
                                    JsonValue::Int(i) => b.values().append_value(*i),
                                    _ => b.values().append_null(),
                                }
                            }
                            b.append(true);
                        }
                        _ => b.append(false),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::ListFloat64 => {
                let DataType::List(item) = schema.field(ci).data_type() else {
                    return Err(DbError::Storage("expected Arrow list field".into()));
                };
                let mut b = ListBuilder::new(Float64Builder::new()).with_field(item.clone());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Array(elems)) => {
                            for e in elems {
                                match e {
                                    JsonValue::Float(f) => b.values().append_value(*f),
                                    JsonValue::Int(i) => b.values().append_value(*i as f64),
                                    _ => b.values().append_null(),
                                }
                            }
                            b.append(true);
                        }
                        _ => b.append(false),
                    }
                }
                Arc::new(b.finish())
            }
            ArrowColKind::ListUtf8 => {
                let DataType::List(item) = schema.field(ci).data_type() else {
                    return Err(DbError::Storage("expected Arrow list field".into()));
                };
                let mut b = ListBuilder::new(StringBuilder::new()).with_field(item.clone());
                for r in rows {
                    match r.get(ci) {
                        Some(JsonValue::Array(elems)) => {
                            for e in elems {
                                match e {
                                    JsonValue::Null => b.values().append_null(),
                                    JsonValue::String(s) => b.values().append_value(s),
                                    other => b.values().append_value(other.to_canonical_string()),
                                }
                            }
                            b.append(true);
                        }
                        _ => b.append(false),
                    }
                }
                Arc::new(b.finish())
            }
        };
        arrays.push(arr);
    }
    RecordBatch::try_new(schema.clone(), arrays)
        .map_err(|e| DbError::Storage(format!("Arrow RecordBatch build error: {e}")))
}

fn zstd_parquet_props(max_row_group_rows: usize) -> Result<WriterProperties> {
    let level = ZstdLevel::try_new(3)
        .map_err(|e| DbError::Storage(format!("invalid Zstd level: {e}")))?;
    Ok(WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(Compression::ZSTD(level))
        .set_dictionary_enabled(true)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_max_row_group_row_count(Some(max_row_group_rows.max(1024)))
        .set_created_by(
            concat!("TrajectDB ", env!("CARGO_PKG_VERSION"), " (Apache Arrow + Zstd Parquet v2)")
                .to_string(),
        )
        .build())
}

/// Stream rows directly to disk as a Zstd-compressed Apache Parquet v2 file with bounded row-group memory,
/// dictionary encoding, page statistics, atomic rename, and checked directory fsync!
pub fn write_zstd_parquet_file(
    path: impl AsRef<Path>,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<ParquetWriteReport> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(rows, ci))
        .collect();
    let schema = build_arrow_schema(columns, &kinds)?;
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;

    let tmp = path.with_extension("parquet.tmp");
    let write_res: Result<u64> = (|| {
        let f = File::create(&tmp)?;
        let mut writer = ArrowWriter::try_new(f, schema.clone(), Some(props))
            .map_err(|e| DbError::Storage(format!("Parquet ArrowWriter init error: {e}")))?;
        if rows.is_empty() {
            let empty_batch = build_record_batch(&schema, &kinds, &[])?;
            writer
                .write(&empty_batch)
                .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
        } else {
            for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
                let batch = build_record_batch(&schema, &kinds, chunk)?;
                writer
                    .write(&batch)
                    .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
            }
        }
        let mut f = writer
            .into_inner()
            .map_err(|e| DbError::Storage(format!("Parquet footer flush error: {e}")))?;
        f.flush()?;
        f.sync_data()?;
        let sz = f.metadata()?.len();
        Ok(sz)
    })();

    let bytes_written = match write_res {
        Ok(sz) => sz,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::storage::kernel_io::sync_dir(parent)?;
    }

    Ok(ParquetWriteReport {
        path: path.display().to_string(),
        num_rows: rows.len(),
        num_columns: columns.len(),
        file_bytes: bytes_written,
    })
}

/// Bounded writer refusing to grow beyond `max_bytes` (prevents HTTP export OOM DoS!).
struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "413 export payload exceeds {} byte HTTP budget; use LIMIT/OFFSET or file export",
                    self.max_bytes
                ),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encode rows into an in-memory Zstd-compressed Apache Parquet v2 byte buffer (bounded by default HTTP limits).
pub fn encode_zstd_parquet_bytes(
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<Vec<u8>> {
    encode_zstd_parquet_bytes_bounded(columns, rows, MAX_HTTP_EXPORT_ROWS, MAX_HTTP_EXPORT_BYTES)
}

/// Encode rows into Zstd Parquet v2 enforcing strict row & output byte budgets (anti-OOM).
pub fn encode_zstd_parquet_bytes_bounded(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    max_rows: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    check_parquet_row_limit(rows, max_rows)?;
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(rows, ci))
        .collect();
    let schema = build_arrow_schema(columns, &kinds)?;
    encode_zstd_parquet_with_schema(schema, &kinds, rows, max_bytes)
}

pub(crate) fn check_parquet_row_limit(rows: &[Vec<JsonValue>], max_rows: usize) -> Result<()> {
    if rows.len() > max_rows {
        return Err(DbError::InvalidArgument(format!(
            "413 export row count {} exceeds HTTP limit {max_rows}; paginate with LIMIT/OFFSET or export to file",
            rows.len()
        )));
    }
    Ok(())
}

/// Encode a planned schema, retaining custom field metadata on list elements.
pub(crate) fn encode_zstd_parquet_with_schema(
    schema: Arc<Schema>,
    kinds: &[ArrowColKind],
    rows: &[Vec<JsonValue>],
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;

    let mut sink = BoundedVecWriter {
        buf: Vec::new(),
        max_bytes,
    };
    let mut writer = ArrowWriter::try_new(&mut sink, schema.clone(), Some(props))
        .map_err(|e| DbError::Storage(format!("Parquet ArrowWriter init error: {e}")))?;
    if rows.is_empty() {
        let empty = build_record_batch(&schema, kinds, &[])?;
        writer
            .write(&empty)
            .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
    } else {
        for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
            let batch = build_record_batch(&schema, kinds, chunk)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
        }
    }
    writer
        .close()
        .map_err(|e| DbError::Storage(format!("Parquet close error: {e}")))?;
    Ok(sink.buf)
}

/// Encode rows into a zero-copy **Apache Arrow IPC Stream** (`application/vnd.apache.arrow.stream`)
/// enforcing strict HTTP row & byte budgets against memory exhaustion!
pub fn encode_arrow_ipc_stream(columns: &[String], rows: &[Vec<JsonValue>]) -> Result<Vec<u8>> {
    encode_arrow_ipc_stream_bounded(columns, rows, MAX_HTTP_EXPORT_ROWS, MAX_HTTP_EXPORT_BYTES)
}

pub fn encode_arrow_ipc_stream_bounded(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    max_rows: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if rows.len() > max_rows {
        return Err(DbError::InvalidArgument(format!(
            "413 Arrow Flight row count {} exceeds HTTP limit {max_rows}; paginate with LIMIT/OFFSET",
            rows.len()
        )));
    }
    let kinds: Vec<ArrowColKind> = (0..columns.len())
        .map(|ci| infer_arrow_col_kind(rows, ci))
        .collect();
    let schema = build_arrow_schema(columns, &kinds)?;

    let mut sink = BoundedVecWriter {
        buf: Vec::new(),
        max_bytes,
    };
    let mut writer = ArrowIpcStreamWriter::try_new(&mut sink, &schema)
        .map_err(|e| DbError::Storage(format!("Arrow IPC StreamWriter init error: {e}")))?;
    if !rows.is_empty() {
        for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
            let batch = build_record_batch(&schema, &kinds, chunk)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
        }
    }
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
    Ok(sink.buf)
}

/// Bounded streaming writer feeding 64 KiB chunks into a backpressured `sync_channel(4)`
/// so Arrow IPC & Zstd Parquet v2 HTTP responses stream via `Transfer-Encoding: chunked`
/// with ~256 KiB peak encoding buffer RAM (zero monolithic 64 MiB response buffering!).
struct ChannelChunkWriter {
    tx: std::sync::mpsc::SyncSender<Result<Vec<u8>>>,
    buf: Vec<u8>,
    flush_threshold: usize,
}

impl ChannelChunkWriter {
    fn new(tx: std::sync::mpsc::SyncSender<Result<Vec<u8>>>, flush_threshold: usize) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(flush_threshold.min(64 * 1024)),
            flush_threshold: flush_threshold.max(4096),
        }
    }

    fn flush_buf(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.tx
                .send(Ok(chunk))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "HTTP stream closed"))?;
        }
        Ok(())
    }
}

impl Write for ChannelChunkWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.flush_threshold {
            self.flush_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_buf()
    }
}

pub type ChunkStreamIter = Box<dyn Iterator<Item = Result<Vec<u8>>> + Send>;

/// Recursive `DateTime64(p)` precision metadata mirroring nested Arrow `List` / `Map` / `Struct`
/// schemas so integer ticks inside composite columns scale with their exact declared precision `p`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ArrowDt64Meta {
    None,
    Prec(u8),
    List(Box<ArrowDt64Meta>),
    Map(Box<ArrowDt64Meta>, Box<ArrowDt64Meta>),
    Struct(Vec<ArrowDt64Meta>),
}

impl ArrowDt64Meta {
    fn from_custom_type(ty: &crate::storage::custom_tables::CustomColType) -> Self {
        use crate::storage::custom_tables::CustomColType;
        match ty {
            CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
                Self::from_custom_type(inner)
            }
            CustomColType::DateTime64(p) | CustomColType::DateTime64Tz(p, _) => Self::Prec(*p),
            CustomColType::Array(inner) => Self::List(Box::new(Self::from_custom_type(inner))),
            CustomColType::Map(k, v) => Self::Map(
                Box::new(Self::from_custom_type(k)),
                Box::new(Self::from_custom_type(v)),
            ),
            CustomColType::Tuple(elems) => {
                Self::Struct(elems.iter().map(Self::from_custom_type).collect())
            }
            _ => Self::None,
        }
    }

    fn prec(&self) -> Option<u8> {
        match self {
            Self::Prec(p) => Some(*p),
            _ => None,
        }
    }

    fn list_item(&self) -> &Self {
        match self {
            Self::List(inner) => inner,
            _ => &Self::None,
        }
    }

    fn map_key(&self) -> &Self {
        match self {
            Self::Map(k, _) => k,
            _ => &Self::None,
        }
    }

    fn map_val(&self) -> &Self {
        match self {
            Self::Map(_, v) => v,
            _ => &Self::None,
        }
    }

    fn struct_field(&self, idx: usize) -> &Self {
        match self {
            Self::Struct(fields) => fields.get(idx).unwrap_or(&Self::None),
            _ => &Self::None,
        }
    }
}

/// Resolved per-column Arrow output specification shared across HTTP Arrow IPC, Parquet v2, and
/// Arrow Flight SQL so every export and Flight surface maps declared schema types identically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedArrowCol {
    pub data_type: DataType,
    pub dt64_meta: ArrowDt64Meta,
}

/// Canonical mapping from a declared TrajectDB / ClickHouse [`CustomColType`] to an Arrow
/// [`DataType`]:
/// - `Map(K, V)` -> `DataType::Map`
/// - `Tuple(T1, ...)` -> `DataType::Struct`
/// - `Nullable(T)` / `LowCardinality(T)` -> inner type (all exported fields are nullable)
/// - `DateTime64(p)` / `DateTime64(p, tz)` -> `DataType::Timestamp(unit, tz)`
/// - `Decimal` -> `DataType::Float64`
/// - `UInt64` / signed & unsigned integers / `Date` / `DateTime` -> `DataType::Int64`
pub(crate) fn custom_col_type_to_arrow_datatype(
    ty: &crate::storage::custom_tables::CustomColType,
) -> DataType {
    use crate::storage::custom_tables::CustomColType;
    match ty {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            custom_col_type_to_arrow_datatype(inner)
        }
        CustomColType::Int8
        | CustomColType::Int16
        | CustomColType::Int32
        | CustomColType::Int64
        | CustomColType::UInt8
        | CustomColType::UInt16
        | CustomColType::UInt32
        | CustomColType::UInt64
        | CustomColType::Date
        | CustomColType::Date32
        | CustomColType::DateTime(_) => DataType::Int64,
        CustomColType::DateTime64(prec) => {
            DataType::Timestamp(dt64_prec_to_time_unit(*prec), None)
        }
        CustomColType::DateTime64Tz(prec, tz) => {
            let tz_opt = if tz.trim().is_empty() {
                None
            } else {
                Some(Arc::from(tz.trim()))
            };
            DataType::Timestamp(dt64_prec_to_time_unit(*prec), tz_opt)
        }
        CustomColType::Float32
        | CustomColType::Float64
        | CustomColType::Decimal { .. } => DataType::Float64,
        CustomColType::Bool => DataType::Boolean,
        CustomColType::Vector(_) => {
            DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
        }
        CustomColType::Array(inner) => DataType::List(Arc::new(Field::new(
            "item",
            custom_col_type_to_arrow_datatype(inner),
            true,
        ))),
        CustomColType::Map(k, v) => {
            let key_dt = custom_col_type_to_arrow_datatype(k);
            let val_dt = custom_col_type_to_arrow_datatype(v);
            let entry_fields = Fields::from(vec![
                Field::new("key", key_dt, false),
                Field::new("value", val_dt, true),
            ]);
            DataType::Map(
                Arc::new(Field::new(
                    "entries",
                    DataType::Struct(entry_fields),
                    false,
                )),
                false,
            )
        }
        CustomColType::Tuple(elems) => {
            let struct_fields: Vec<Field> = elems
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    Field::new(
                        format!("_{}", i + 1),
                        custom_col_type_to_arrow_datatype(e),
                        true,
                    )
                })
                .collect();
            DataType::Struct(Fields::from(struct_fields))
        }
        _ => DataType::Utf8,
    }
}

fn dt64_prec_to_time_unit(prec: u8) -> TimeUnit {
    match prec {
        0 => TimeUnit::Second,
        1..=3 => TimeUnit::Millisecond,
        4..=6 => TimeUnit::Microsecond,
        _ => TimeUnit::Nanosecond,
    }
}

fn arrow_col_kind_to_datatype(kind: ArrowColKind) -> DataType {
    match kind {
        ArrowColKind::Int64 => DataType::Int64,
        ArrowColKind::Float64 => DataType::Float64,
        ArrowColKind::Bool => DataType::Boolean,
        ArrowColKind::Utf8 => DataType::Utf8,
        ArrowColKind::ListInt64 => {
            DataType::List(Arc::new(Field::new("item", DataType::Int64, true)))
        }
        ArrowColKind::ListFloat64 => {
            DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
        }
        ArrowColKind::ListUtf8 => {
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)))
        }
    }
}

fn value_fits_declared_arrow_type(
    val: &JsonValue,
    dt: &DataType,
    dt64_meta: &ArrowDt64Meta,
) -> bool {
    match val {
        JsonValue::Null => true,
        _ => match dt {
            DataType::Utf8 => true,
            DataType::Int64 => match val {
                JsonValue::Int(_) | JsonValue::Bool(_) => true,
                JsonValue::String(s) => s.trim().parse::<i64>().is_ok(),
                _ => false,
            },
            DataType::Float64 => match val {
                JsonValue::Float(_) | JsonValue::Int(_) => true,
                JsonValue::String(s) => s.trim().parse::<f64>().is_ok_and(|f| f.is_finite()),
                _ => false,
            },
            DataType::Boolean => matches!(val, JsonValue::Bool(_) | JsonValue::Int(_)),
            DataType::Timestamp(unit, _) => {
                json_value_to_arrow_timestamp(val, *unit, dt64_meta.prec()).is_some()
            }
            DataType::List(item_field) => {
                let item_meta = dt64_meta.list_item();
                match val {
                    JsonValue::Array(elems) => elems.iter().all(|e| {
                        value_fits_declared_arrow_type(e, item_field.data_type(), item_meta)
                    }),
                    JsonValue::String(s) => crate::codec::json::parse(s.trim()).ok().is_some_and(
                        |parsed| {
                            matches!(parsed, JsonValue::Array(ref elems) if elems.iter().all(|e| value_fits_declared_arrow_type(e, item_field.data_type(), item_meta)))
                        },
                    ),
                    _ => false,
                }
            }
            DataType::Map(entries_field, _) => {
                let DataType::Struct(fields) = entries_field.data_type() else {
                    return false;
                };
                let (Some(kf), Some(vf)) = (fields.first(), fields.get(1)) else {
                    return false;
                };
                let key_meta = dt64_meta.map_key();
                let val_meta = dt64_meta.map_val();
                let check_map = |m: &std::collections::BTreeMap<String, JsonValue>| {
                    m.iter().all(|(k, v)| {
                        value_fits_declared_arrow_type(
                            &JsonValue::String(k.clone()),
                            kf.data_type(),
                            key_meta,
                        ) && value_fits_declared_arrow_type(v, vf.data_type(), val_meta)
                    })
                };
                match val {
                    JsonValue::Object(m) => check_map(m),
                    JsonValue::String(s) => crate::codec::json::parse(s.trim())
                        .ok()
                        .is_some_and(|p| matches!(p, JsonValue::Object(ref m) if check_map(m))),
                    _ => false,
                }
            }
            DataType::Struct(fields) => {
                let check_arr = |elems: &[JsonValue]| {
                    elems.len() == fields.len()
                        && elems.iter().enumerate().zip(fields.iter()).all(|((fi, e), f)| {
                            value_fits_declared_arrow_type(
                                e,
                                f.data_type(),
                                dt64_meta.struct_field(fi),
                            )
                        })
                };
                let check_obj = |m: &std::collections::BTreeMap<String, JsonValue>| {
                    if m.is_empty() {
                        return fields.is_empty();
                    }
                    // Every key in the object must correspond to a declared struct field so
                    // arbitrary JSON objects stored in unnamed `Tuple(...)` columns are never
                    // silently projected as all-NULL structs.
                    m.keys()
                        .all(|k| fields.iter().any(|f| f.name() == k.as_str()))
                        && fields.iter().enumerate().all(|(fi, f)| {
                            m.get(f.name()).is_none_or(|v| {
                                value_fits_declared_arrow_type(
                                    v,
                                    f.data_type(),
                                    dt64_meta.struct_field(fi),
                                )
                            })
                        })
                };
                match val {
                    JsonValue::Array(elems) => check_arr(elems),
                    JsonValue::Object(m) => check_obj(m),
                    JsonValue::String(s) => crate::codec::json::parse(s.trim()).ok().is_some_and(
                        |p| match p {
                            JsonValue::Array(ref elems) => check_arr(elems),
                            JsonValue::Object(ref m) => check_obj(m),
                            _ => false,
                        },
                    ),
                    _ => false,
                }
            }
            _ => true,
        },
    }
}

fn infer_flight_empty_name_fallback(col_name: &str) -> DataType {
    let low = col_name.to_ascii_lowercase();
    if low.ends_with("_ns")
        || low.ends_with("_tokens")
        || low.ends_with("_count")
        || low == "step_index"
        || low == "rows"
        || low == "count"
        || low == "id"
    {
        DataType::Int64
    } else if low.ends_with("_usd")
        || low.ends_with("_ms")
        || low.ends_with("_rate")
        || low.ends_with("_score")
        || low.ends_with("_pct")
        || low == "value_num"
        || low == "confidence"
    {
        DataType::Float64
    } else if low.starts_with("is_") || low == "pass" || low == "value_bool" {
        DataType::Boolean
    } else {
        DataType::Utf8
    }
}

/// Resolve the Arrow [`Schema`] and per-column [`ResolvedArrowCol`] descriptors from declared
/// ClickHouse column type hints + row samples. All-NULL and 0-row declared columns retain their
/// declared Arrow type (including `Map`, `Struct`, `Timestamp`, `Int64`, `Float64`, `Boolean`,
/// `List`). Legacy unparseable strings in a declared column gracefully fall back to `Utf8` so no
/// value is silently lost.
pub(crate) fn resolve_arrow_schema_and_cols(
    columns: &[String],
    type_hints: &[Option<String>],
    rows: &[Vec<JsonValue>],
    flight_name_heuristics: bool,
) -> Result<(Arc<Schema>, Vec<ResolvedArrowCol>)> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot build Arrow schema with 0 columns".into(),
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(columns.len());
    let mut fields = Vec::with_capacity(columns.len());
    let mut resolved = Vec::with_capacity(columns.len());

    for (ci, name) in columns.iter().enumerate() {
        if !flight_name_heuristics {
            if name.is_empty() {
                return Err(DbError::InvalidArgument(
                    "Arrow/Parquet column name cannot be empty".into(),
                ));
            }
            if !seen.insert(name.as_str()) {
                return Err(DbError::InvalidArgument(format!(
                    "duplicate Arrow/Parquet column name '{name}'"
                )));
            }
        }
        let hint_opt = type_hints.get(ci).and_then(|h| h.as_deref());
        let col_spec = if let Some(hint) = hint_opt
            && let Ok(parsed_ty) = crate::storage::custom_tables::CustomColType::parse_ch_type(hint)
        {
            let dt = custom_col_type_to_arrow_datatype(&parsed_ty);
            let dt64_meta = ArrowDt64Meta::from_custom_type(&parsed_ty);
            let all_fit = rows.iter().all(|r| {
                r.get(ci)
                    .is_none_or(|v| value_fits_declared_arrow_type(v, &dt, &dt64_meta))
            });
            if all_fit {
                ResolvedArrowCol {
                    data_type: dt,
                    dt64_meta,
                }
            } else {
                ResolvedArrowCol {
                    data_type: DataType::Utf8,
                    dt64_meta: ArrowDt64Meta::None,
                }
            }
        } else {
            let has_non_null = rows
                .iter()
                .any(|r| !matches!(r.get(ci), None | Some(JsonValue::Null)));
            let dt = if !has_non_null && flight_name_heuristics {
                infer_flight_empty_name_fallback(name)
            } else {
                arrow_col_kind_to_datatype(infer_arrow_col_kind(rows, ci))
            };
            ResolvedArrowCol {
                data_type: dt,
                dt64_meta: ArrowDt64Meta::None,
            }
        };
        fields.push(Field::new(name, col_spec.data_type.clone(), true));
        resolved.push(col_spec);
    }

    Ok((Arc::new(Schema::new(fields)), resolved))
}

fn json_value_to_arrow_timestamp(
    val: &JsonValue,
    unit: TimeUnit,
    dt64_prec: Option<u8>,
) -> Option<i64> {
    let unit_prec: i32 = match unit {
        TimeUnit::Second => 0,
        TimeUnit::Millisecond => 3,
        TimeUnit::Microsecond => 6,
        TimeUnit::Nanosecond => 9,
    };
    let scale_ticks = |ticks: i128, src_prec: i32| -> Option<i64> {
        let diff = unit_prec - src_prec;
        let scaled = if diff >= 0 {
            ticks.checked_mul(10_i128.pow(diff as u32))?
        } else {
            ticks.div_euclid(10_i128.pow((-diff) as u32))
        };
        i64::try_from(scaled).ok()
    };
    let _ = dt64_prec;
    match val {
        JsonValue::Int(i) => {
            // Stored integer `DateTime64(p)` and built-in timestamp cells hold UTC epoch
            // nanoseconds (Int64); scale from nanoseconds (10^-9) to the target Arrow `TimeUnit`.
            scale_ticks(*i as i128, 9)
        }
        JsonValue::String(s) => {
            let t = s.trim();
            if let Ok(i) = t.parse::<i64>() {
                return scale_ticks(i as i128, 9);
            }
            parse_iso_to_unit_ticks(t, unit_prec)
        }
        _ => None,
    }
}

fn parse_iso_to_unit_ticks(t: &str, unit_prec: i32) -> Option<i64> {
    if t.len() < 10 || !t.is_ascii() {
        return None;
    }
    let bytes = t.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let y: i64 = t[0..4].parse().ok()?;
    let mo: u32 = t[5..7].parse().ok()?;
    let d: u32 = t[8..10].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut h: i64 = 0;
    let mut mi: i64 = 0;
    let mut sec: i64 = 0;
    let mut frac_ns: i128 = 0;
    let mut tz_offset_sec: i64 = 0;
    if t.len() > 10 {
        if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
            return None;
        }
        let rest = &t[11..];
        if rest.len() < 8 || rest.as_bytes()[2] != b':' || rest.as_bytes()[5] != b':' {
            return None;
        }
        h = rest[0..2].parse().ok()?;
        mi = rest[3..5].parse().ok()?;
        sec = rest[6..8].parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&mi) || !(0..=59).contains(&sec) {
            return None;
        }
        let mut tail = &rest[8..];
        if let Some(after_dot) = tail.strip_prefix('.') {
            let frac_len = after_dot
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if frac_len == 0 {
                return None;
            }
            let mut mult = 100_000_000_i128;
            for b in after_dot[..frac_len].bytes().take(9) {
                frac_ns += ((b - b'0') as i128) * mult;
                mult /= 10;
            }
            tail = &after_dot[frac_len..];
        }
        if !tail.is_empty() && !tail.eq_ignore_ascii_case("Z") {
            let sign = if let Some(s) = tail.strip_prefix('+') {
                tail = s;
                1i64
            } else {
                tail = tail.strip_prefix('-')?;
                -1i64
            };
            let (hh, mm) = if let Some((hh, mm)) = tail.split_once(':') {
                (hh, mm)
            } else if tail.len() == 4 {
                (&tail[0..2], &tail[2..4])
            } else {
                return None;
            };
            let tzh: i64 = hh.parse().ok()?;
            let tzm: i64 = mm.parse().ok()?;
            if !(0..=23).contains(&tzh) || !(0..=59).contains(&tzm) {
                return None;
            }
            tz_offset_sec = sign * (tzh * 3600 + tzm * 60);
        }
    }
    let y_adj = y - if mo <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400) as u64;
    let m_adj = if mo > 2 { mo - 3 } else { mo + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era as i128) * 146_097 + (doe as i128) - 719_468;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add((h * 3600 + mi * 60 + sec) as i128)?
        .checked_sub(tz_offset_sec as i128)?;
    let scale = 10_i128.pow(unit_prec as u32);
    let frac_scaled = frac_ns.div_euclid(10_i128.pow((9 - unit_prec) as u32));
    let ticks = total_secs.checked_mul(scale)?.checked_add(frac_scaled)?;
    i64::try_from(ticks).ok()
}

fn sanitize_json_for_arrow(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    match v {
        JsonValue::Object(map) => {
            let needs_clean = map.iter().any(|(k, val)| {
                crate::model::ids::is_internal_raw_id_attr(k)
                    || matches!(sanitize_json_for_arrow(val), std::borrow::Cow::Owned(_))
            });
            if needs_clean {
                let cleaned: std::collections::BTreeMap<String, JsonValue> = map
                    .iter()
                    .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
                    .map(|(k, val)| (k.clone(), sanitize_json_for_arrow(val).into_owned()))
                    .collect();
                return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
            }
            std::borrow::Cow::Borrowed(v)
        }
        JsonValue::Array(arr) => {
            let needs_clean = arr
                .iter()
                .any(|el| matches!(sanitize_json_for_arrow(el), std::borrow::Cow::Owned(_)));
            if needs_clean {
                let cleaned: Vec<JsonValue> = arr
                    .iter()
                    .map(|el| sanitize_json_for_arrow(el).into_owned())
                    .collect();
                return std::borrow::Cow::Owned(JsonValue::Array(cleaned));
            }
            std::borrow::Cow::Borrowed(v)
        }
        _ => std::borrow::Cow::Borrowed(v),
    }
}

fn build_arrow_array_from_values(
    dt: &DataType,
    vals: &[JsonValue],
    dt64_meta: &ArrowDt64Meta,
    sanitize: bool,
) -> Result<ArrayRef> {
    match dt {
        DataType::Int64 => {
            let mut b = Int64Builder::with_capacity(vals.len());
            for v in vals {
                match v {
                    JsonValue::Int(i) => b.append_value(*i),
                    JsonValue::Bool(flag) => b.append_value(i64::from(*flag)),
                    JsonValue::String(s) => {
                        if let Ok(i) = s.trim().parse::<i64>() {
                            b.append_value(i);
                        } else {
                            b.append_null();
                        }
                    }
                    _ => b.append_null(),
                }
            }
            Ok(Arc::new(b.finish()))
        }
        DataType::Float64 => {
            let mut b = Float64Builder::with_capacity(vals.len());
            for v in vals {
                match v {
                    JsonValue::Float(f) => b.append_value(*f),
                    JsonValue::Int(i) => b.append_value(*i as f64),
                    JsonValue::String(s) => {
                        if let Ok(f) = s.trim().parse::<f64>()
                            && f.is_finite()
                        {
                            b.append_value(f);
                        } else {
                            b.append_null();
                        }
                    }
                    _ => b.append_null(),
                }
            }
            Ok(Arc::new(b.finish()))
        }
        DataType::Boolean => {
            let mut b = BooleanBuilder::with_capacity(vals.len());
            for v in vals {
                match v {
                    JsonValue::Bool(flag) => b.append_value(*flag),
                    JsonValue::Int(i) => b.append_value(*i != 0),
                    _ => b.append_null(),
                }
            }
            Ok(Arc::new(b.finish()))
        }
        DataType::Timestamp(unit, tz) => {
            let mut raw: Vec<Option<i64>> = Vec::with_capacity(vals.len());
            for v in vals {
                if matches!(v, JsonValue::Null) {
                    raw.push(None);
                } else {
                    raw.push(json_value_to_arrow_timestamp(v, *unit, dt64_meta.prec()));
                }
            }
            let arr: ArrayRef = match unit {
                TimeUnit::Second => Arc::new(
                    TimestampSecondArray::from(raw).with_timezone_opt(tz.clone()),
                ),
                TimeUnit::Millisecond => Arc::new(
                    TimestampMillisecondArray::from(raw).with_timezone_opt(tz.clone()),
                ),
                TimeUnit::Microsecond => Arc::new(
                    TimestampMicrosecondArray::from(raw).with_timezone_opt(tz.clone()),
                ),
                TimeUnit::Nanosecond => Arc::new(
                    TimestampNanosecondArray::from(raw).with_timezone_opt(tz.clone()),
                ),
            };
            Ok(arr)
        }
        DataType::List(item_field) => {
            let mut dummy_offsets = ListBuilder::new(NullBuilder::new());
            let mut nb = NullBufferBuilder::new(vals.len());
            let mut flat: Vec<JsonValue> = Vec::new();
            for v in vals {
                let parsed_opt = match v {
                    JsonValue::Array(elems) => Some(elems.clone()),
                    JsonValue::String(s) => match crate::codec::json::parse(s.trim()).ok() {
                        Some(JsonValue::Array(elems)) => Some(elems),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(elems) = parsed_opt {
                    let count = elems.len();
                    flat.extend(elems);
                    if i32::try_from(flat.len()).is_err() {
                        return Err(DbError::InvalidArgument(
                            "Arrow List batch exceeds i32 offset cap".into(),
                        ));
                    }
                    dummy_offsets.values().append_nulls(count);
                    dummy_offsets.append(true);
                    nb.append(true);
                } else {
                    dummy_offsets.append(true);
                    nb.append(false);
                }
            }
            let child = build_arrow_array_from_values(
                item_field.data_type(),
                &flat,
                dt64_meta.list_item(),
                sanitize,
            )?;
            let (_, offsets, _, _) = dummy_offsets.finish().into_parts();
            let list = ListArray::try_new(item_field.clone(), offsets, child, nb.finish())
                .map_err(|e| DbError::Storage(format!("Arrow ListArray build error: {e}")))?;
            Ok(Arc::new(list))
        }
        DataType::Map(entries_field, sorted) => {
            let DataType::Struct(entry_fields) = entries_field.data_type() else {
                return Err(DbError::Storage("Arrow Map entries must be Struct".into()));
            };
            let (Some(key_field), Some(val_field)) = (entry_fields.first(), entry_fields.get(1))
            else {
                return Err(DbError::Storage(
                    "Arrow Map entries struct must have key and value fields".into(),
                ));
            };
            let mut dummy_offsets = ListBuilder::new(NullBuilder::new());
            let mut nb = NullBufferBuilder::new(vals.len());
            let mut flat_keys: Vec<JsonValue> = Vec::new();
            let mut flat_vals: Vec<JsonValue> = Vec::new();
            for v in vals {
                let parsed_opt = match v {
                    JsonValue::Object(map) => Some(map.clone()),
                    JsonValue::String(s) => match crate::codec::json::parse(s.trim()).ok() {
                        Some(JsonValue::Object(map)) => Some(map),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(map) = parsed_opt {
                    let mut count = 0usize;
                    for (k, mv) in map {
                        if sanitize && crate::model::ids::is_internal_raw_id_attr(&k) {
                            continue;
                        }
                        flat_keys.push(JsonValue::String(k));
                        flat_vals.push(mv);
                        count += 1;
                    }
                    if i32::try_from(flat_keys.len()).is_err() {
                        return Err(DbError::InvalidArgument(
                            "Arrow Map batch exceeds i32 offset cap".into(),
                        ));
                    }
                    dummy_offsets.values().append_nulls(count);
                    dummy_offsets.append(true);
                    nb.append(true);
                } else {
                    dummy_offsets.append(true);
                    nb.append(false);
                }
            }
            let key_arr = build_arrow_array_from_values(
                key_field.data_type(),
                &flat_keys,
                dt64_meta.map_key(),
                sanitize,
            )?;
            let val_arr = build_arrow_array_from_values(
                val_field.data_type(),
                &flat_vals,
                dt64_meta.map_val(),
                sanitize,
            )?;
            let entries = StructArray::try_new(entry_fields.clone(), vec![key_arr, val_arr], None)
                .map_err(|e| DbError::Storage(format!("Arrow Map entries build error: {e}")))?;
            let (_, offsets, _, _) = dummy_offsets.finish().into_parts();
            let map_arr =
                MapArray::try_new(entries_field.clone(), offsets, entries, nb.finish(), *sorted)
                    .map_err(|e| DbError::Storage(format!("Arrow MapArray build error: {e}")))?;
            Ok(Arc::new(map_arr))
        }
        DataType::Struct(fields) => {
            let mut validity: Vec<bool> = Vec::with_capacity(vals.len());
            let mut per_field: Vec<Vec<JsonValue>> = (0..fields.len())
                .map(|_| Vec::with_capacity(vals.len()))
                .collect();
            for v in vals {
                let parsed_owned;
                let effective = match v {
                    JsonValue::String(s) => match crate::codec::json::parse(s.trim()).ok() {
                        Some(p @ (JsonValue::Array(_) | JsonValue::Object(_))) => {
                            parsed_owned = p;
                            &parsed_owned
                        }
                        _ => v,
                    },
                    other => other,
                };
                match effective {
                    JsonValue::Array(elems) if elems.len() == fields.len() => {
                        validity.push(true);
                        for (fi, elem) in elems.iter().enumerate() {
                            per_field[fi].push(elem.clone());
                        }
                    }
                    JsonValue::Object(map) => {
                        validity.push(true);
                        for (fi, f) in fields.iter().enumerate() {
                            per_field[fi].push(
                                map.get(f.name()).cloned().unwrap_or(JsonValue::Null),
                            );
                        }
                    }
                    _ => {
                        validity.push(false);
                        for col in &mut per_field {
                            col.push(JsonValue::Null);
                        }
                    }
                }
            }
            let mut child_arrays: Vec<ArrayRef> = Vec::with_capacity(fields.len());
            for (fi, f) in fields.iter().enumerate() {
                child_arrays.push(build_arrow_array_from_values(
                    f.data_type(),
                    &per_field[fi],
                    dt64_meta.struct_field(fi),
                    sanitize,
                )?);
            }
            let mut nb = NullBufferBuilder::new(validity.len());
            for &v in &validity {
                nb.append(v);
            }
            let struct_arr = StructArray::try_new(fields.clone(), child_arrays, nb.finish())
                .map_err(|e| DbError::Storage(format!("Arrow StructArray build error: {e}")))?;
            Ok(Arc::new(struct_arr))
        }
        _ => {
            let mut b = StringBuilder::with_capacity(vals.len(), vals.len().min(4096) * 16);
            let mut total_bytes = 0usize;
            for v in vals {
                match v {
                    JsonValue::Null => b.append_null(),
                    JsonValue::String(s) => {
                        total_bytes = total_bytes.saturating_add(s.len());
                        if total_bytes > MAX_ARROW_STRING_BATCH_BYTES {
                            return Err(DbError::InvalidArgument(
                                "Arrow Utf8 batch exceeds 1 GiB safety cap; paginate with LIMIT/OFFSET".into(),
                            ));
                        }
                        b.append_value(s);
                    }
                    other => {
                        let s = if sanitize {
                            sanitize_json_for_arrow(other).to_canonical_string()
                        } else {
                            other.to_canonical_string()
                        };
                        total_bytes = total_bytes.saturating_add(s.len());
                        if total_bytes > MAX_ARROW_STRING_BATCH_BYTES {
                            return Err(DbError::InvalidArgument(
                                "Arrow Utf8 batch exceeds 1 GiB safety cap; paginate with LIMIT/OFFSET".into(),
                            ));
                        }
                        b.append_value(s);
                    }
                }
            }
            Ok(Arc::new(b.finish()))
        }
    }
}

pub(crate) fn build_typed_record_batch(
    schema: &Arc<Schema>,
    cols: &[ResolvedArrowCol],
    rows: &[Vec<JsonValue>],
    sanitize: bool,
) -> Result<RecordBatch> {
    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(cols.len());
    for (ci, spec) in cols.iter().enumerate() {
        let col_vals: Vec<JsonValue> = rows
            .iter()
            .map(|r| r.get(ci).cloned().unwrap_or(JsonValue::Null))
            .collect();
        arrays.push(build_arrow_array_from_values(
            &spec.data_type,
            &col_vals,
            &spec.dt64_meta,
            sanitize,
        )?);
    }
    RecordBatch::try_new(schema.clone(), arrays)
        .map_err(|e| DbError::Storage(format!("Arrow RecordBatch build error: {e}")))
}

/// Encode rows into an in-memory **Apache Arrow IPC Stream** using declared column type hints.
pub fn encode_arrow_ipc_stream_with_types(
    columns: &[String],
    type_hints: &[Option<String>],
    rows: &[Vec<JsonValue>],
) -> Result<Vec<u8>> {
    let (schema, cols) = resolve_arrow_schema_and_cols(columns, type_hints, rows, false)?;
    let mut buf = Vec::new();
    {
        let mut writer = ArrowIpcStreamWriter::try_new(&mut buf, &schema)
            .map_err(|e| DbError::Storage(format!("Arrow IPC stream init error: {e}")))?;
        for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
            let batch = build_typed_record_batch(&schema, &cols, chunk, false)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
        }
        writer
            .finish()
            .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
    }
    Ok(buf)
}

/// Encode rows into in-memory Zstd **Apache Parquet v2** bytes using declared column type hints.
pub fn encode_zstd_parquet_bytes_with_types(
    columns: &[String],
    type_hints: &[Option<String>],
    rows: &[Vec<JsonValue>],
) -> Result<Vec<u8>> {
    let (schema, cols) = resolve_arrow_schema_and_cols(columns, type_hints, rows, false)?;
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;
    let mut buf = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut buf, schema.clone(), Some(props))
            .map_err(|e| DbError::Storage(format!("Parquet writer init error: {e}")))?;
        if rows.is_empty() {
            let empty = build_typed_record_batch(&schema, &cols, &[], false)?;
            writer
                .write(&empty)
                .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
        } else {
            for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
                let batch = build_typed_record_batch(&schema, &cols, chunk, false)?;
                writer
                    .write(&batch)
                    .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
            }
        }
        writer
            .close()
            .map_err(|e| DbError::Storage(format!("Parquet close error: {e}")))?;
    }
    Ok(buf)
}

/// Stream rows as an **Apache Arrow IPC Stream** (`application/vnd.apache.arrow.stream`)
/// using declared column type hints.
pub fn stream_arrow_ipc_chunks_with_types(
    columns: Vec<String>,
    type_hints: Vec<Option<String>>,
    rows: Vec<Vec<JsonValue>>,
    batch_rows: usize,
) -> Result<ChunkStreamIter> {
    let (schema, cols) = resolve_arrow_schema_and_cols(&columns, &type_hints, &rows, false)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(4);
    let step = batch_rows.max(256);

    std::thread::Builder::new()
        .name("trajectdb-arrow-stream".into())
        .spawn(move || {
            let run = (|| -> Result<()> {
                let sink = ChannelChunkWriter::new(tx.clone(), 64 * 1024);
                let mut writer = ArrowIpcStreamWriter::try_new(sink, &schema)
                    .map_err(|e| DbError::Storage(format!("Arrow IPC stream init error: {e}")))?;
                for chunk in rows.chunks(step) {
                    let batch = build_typed_record_batch(&schema, &cols, chunk, false)?;
                    writer
                        .write(&batch)
                        .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
                    writer
                        .flush()
                        .map_err(|e| DbError::Storage(format!("Arrow IPC flush error: {e}")))?;
                }
                writer
                    .finish()
                    .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
                let mut sink = writer
                    .into_inner()
                    .map_err(|e| DbError::Storage(format!("Arrow IPC inner error: {e}")))?;
                sink.flush()?;
                Ok(())
            })();
            if let Err(e) = run {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| DbError::Storage(format!("spawn arrow stream producer: {e}")))?;

    Ok(Box::new(rx.into_iter()))
}

/// Stream rows as a **Zstd-compressed Apache Parquet v2** file using declared column type hints.
pub fn stream_zstd_parquet_chunks_with_types(
    columns: Vec<String>,
    type_hints: Vec<Option<String>>,
    rows: Vec<Vec<JsonValue>>,
) -> Result<ChunkStreamIter> {
    let (schema, cols) = resolve_arrow_schema_and_cols(&columns, &type_hints, &rows, false)?;
    let props = zstd_parquet_props(DEFAULT_STREAM_BATCH_ROWS)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(4);

    std::thread::Builder::new()
        .name("trajectdb-parquet-stream".into())
        .spawn(move || {
            let run = (|| -> Result<()> {
                let sink = ChannelChunkWriter::new(tx.clone(), 64 * 1024);
                let mut writer = ArrowWriter::try_new(sink, schema.clone(), Some(props))
                    .map_err(|e| DbError::Storage(format!("Parquet stream init error: {e}")))?;
                if rows.is_empty() {
                    let empty = build_typed_record_batch(&schema, &cols, &[], false)?;
                    writer
                        .write(&empty)
                        .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
                } else {
                    for chunk in rows.chunks(DEFAULT_STREAM_BATCH_ROWS) {
                        let batch = build_typed_record_batch(&schema, &cols, chunk, false)?;
                        writer
                            .write(&batch)
                            .map_err(|e| DbError::Storage(format!("Parquet write error: {e}")))?;
                    }
                }
                let mut sink = writer
                    .into_inner()
                    .map_err(|e| DbError::Storage(format!("Parquet footer flush error: {e}")))?;
                sink.flush()?;
                Ok(())
            })();
            if let Err(e) = run {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| DbError::Storage(format!("spawn parquet stream producer: {e}")))?;

    Ok(Box::new(rx.into_iter()))
}

/// Stream rows as an **Apache Arrow IPC Stream** (`application/vnd.apache.arrow.stream`)
/// emitting one `RecordBatch` per HTTP chunk (`batch_rows` = 4096 default) with zero monolithic buffering!
pub fn stream_arrow_ipc_chunks(
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
    batch_rows: usize,
) -> Result<ChunkStreamIter> {
    stream_arrow_ipc_chunks_with_types(columns, Vec::new(), rows, batch_rows)
}

/// Stream rows as a **Zstd-compressed Apache Parquet v2** file over HTTP `Transfer-Encoding: chunked`,
/// streaming row groups as they compress without a 64 MiB in-memory buffer cap!
pub fn stream_zstd_parquet_chunks(
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
) -> Result<ChunkStreamIter> {
    stream_zstd_parquet_chunks_with_types(columns, Vec::new(), rows)
}

fn unify_two_arrow_data_types(a: &DataType, b: &DataType) -> Option<DataType> {
    if a == b {
        return Some(a.clone());
    }
    if a == &DataType::Null {
        return Some(b.clone());
    }
    if b == &DataType::Null {
        return Some(a.clone());
    }
    if (a == &DataType::Int64 && b == &DataType::Float64)
        || (a == &DataType::Float64 && b == &DataType::Int64)
    {
        return Some(DataType::Float64);
    }
    // Rolling-upgrade & mixed-shard DateTime64 reconciliation: an older/unhinted shard emits
    // `Int64` (UTC epoch nanoseconds) while an upgraded/hinted shard emits `Timestamp(unit, tz)`.
    match (a, b) {
        (DataType::Int64, DataType::Timestamp(u, tz))
        | (DataType::Timestamp(u, tz), DataType::Int64) => {
            return Some(DataType::Timestamp(*u, tz.clone()));
        }
        (DataType::Timestamp(_, _), DataType::Timestamp(_, _)) => {
            return Some(DataType::Timestamp(
                TimeUnit::Nanosecond,
                Some(Arc::from("UTC")),
            ));
        }
        _ => {}
    }
    // Recursive list unification (e.g. `List<Int64>` + `List<Float64>` -> `List<Float64>`,
    // `List<Int64>` + `List<Timestamp>` -> `List<Timestamp>`, `List<Struct>` + `List<Utf8>` ->
    // `List<Utf8>`).
    if let (DataType::List(fa), DataType::List(fb)) = (a, b) {
        if let Some(unified_inner) = unify_two_arrow_data_types(fa.data_type(), fb.data_type()) {
            return Some(DataType::List(Arc::new(Field::new(
                "item",
                unified_inner,
                true,
            ))));
        }
        return Some(DataType::Utf8);
    }
    // When one shard fell back to Utf8 for legacy text / heterogeneous container cells while
    // another produced a typed container, list, or timestamp, reconcile cleanly to Utf8.
    let is_utf8_fallback_target = |dt: &DataType| {
        matches!(
            dt,
            DataType::Map(_, _)
                | DataType::Struct(_)
                | DataType::Timestamp(_, _)
                | DataType::List(_)
        )
    };
    if (a == &DataType::Utf8 && is_utf8_fallback_target(b))
        || (b == &DataType::Utf8 && is_utf8_fallback_target(a))
    {
        return Some(DataType::Utf8);
    }
    // Rolling-upgrade & mixed-shard container reconciliation: an older v1.12.0 shard emits
    // `List<...>` for a Tuple column while an upgraded shard emits `Struct<...>`, and any
    // mismatched container pair or scalar-vs-container pair degrades cleanly to Utf8.
    let is_container = |dt: &DataType| {
        matches!(
            dt,
            DataType::Struct(_) | DataType::Map(_, _) | DataType::List(_)
        )
    };
    if is_container(a) && is_container(b) {
        return Some(DataType::Utf8);
    }
    let is_scalar = |dt: &DataType| {
        matches!(
            dt,
            DataType::Int64 | DataType::Float64 | DataType::Boolean | DataType::Utf8
        )
    };
    if (is_scalar(a) && is_container(b)) || (is_scalar(b) && is_container(a)) {
        return Some(DataType::Utf8);
    }
    None
}

fn unify_arrow_data_types(
    field_name: &str,
    non_null_types: &[DataType],
    fallback: &DataType,
) -> Result<DataType> {
    if non_null_types.is_empty() {
        return Ok(fallback.clone());
    }
    let mut distinct: Vec<&DataType> = Vec::new();
    for dt in non_null_types {
        if !distinct.contains(&dt) {
            distinct.push(dt);
        }
    }
    let mut acc = distinct[0].clone();
    for next in &distinct[1..] {
        let Some(unified) = unify_two_arrow_data_types(&acc, next) else {
            return Err(DbError::Codec(format!(
                "cannot unify incompatible Arrow column '{field_name}' types across shards: {distinct:?}"
            )));
        };
        acc = unified;
    }
    Ok(acc)
}

fn arrow_cell_to_utf8_json(arr: &dyn Array, idx: usize) -> JsonValue {
    if arr.is_null(idx) {
        return JsonValue::Null;
    }
    match arr.data_type() {
        DataType::Int64 => arr
            .as_any()
            .downcast_ref::<Int64Array>()
            .map_or(JsonValue::Null, |a| JsonValue::Int(a.value(idx))),
        DataType::Float64 => arr
            .as_any()
            .downcast_ref::<arrow_array::Float64Array>()
            .map_or(JsonValue::Null, |a| JsonValue::Float(a.value(idx))),
        DataType::Boolean => arr
            .as_any()
            .downcast_ref::<arrow_array::BooleanArray>()
            .map_or(JsonValue::Null, |a| JsonValue::Bool(a.value(idx))),
        DataType::Utf8 => arr
            .as_any()
            .downcast_ref::<arrow_array::StringArray>()
            .map_or(JsonValue::Null, |a| JsonValue::String(a.value(idx).to_string())),
        DataType::Timestamp(TimeUnit::Second, _) => arr
            .as_any()
            .downcast_ref::<TimestampSecondArray>()
            .map_or(JsonValue::Null, |a| JsonValue::Int(a.value(idx))),
        DataType::Timestamp(TimeUnit::Millisecond, _) => arr
            .as_any()
            .downcast_ref::<TimestampMillisecondArray>()
            .map_or(JsonValue::Null, |a| JsonValue::Int(a.value(idx))),
        DataType::Timestamp(TimeUnit::Microsecond, _) => arr
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .map_or(JsonValue::Null, |a| JsonValue::Int(a.value(idx))),
        DataType::Timestamp(TimeUnit::Nanosecond, _) => arr
            .as_any()
            .downcast_ref::<TimestampNanosecondArray>()
            .map_or(JsonValue::Null, |a| JsonValue::Int(a.value(idx))),
        DataType::List(_) => {
            if let Some(la) = arr.as_any().downcast_ref::<ListArray>() {
                let sub = la.value(idx);
                JsonValue::Array(
                    (0..sub.len())
                        .map(|j| arrow_cell_to_utf8_json(sub.as_ref(), j))
                        .collect(),
                )
            } else {
                JsonValue::Null
            }
        }
        DataType::Map(_, _) => {
            if let Some(ma) = arr.as_any().downcast_ref::<MapArray>() {
                let entries = ma.value(idx);
                let mut m = std::collections::BTreeMap::new();
                for j in 0..entries.len() {
                    let k = match arrow_cell_to_utf8_json(entries.column(0).as_ref(), j) {
                        JsonValue::String(s) => s,
                        other => other.to_canonical_string(),
                    };
                    let v = arrow_cell_to_utf8_json(entries.column(1).as_ref(), j);
                    m.insert(k, v);
                }
                JsonValue::Object(m)
            } else {
                JsonValue::Null
            }
        }
        DataType::Struct(_) => {
            if let Some(sa) = arr.as_any().downcast_ref::<StructArray>() {
                JsonValue::Array(
                    (0..sa.num_columns())
                        .map(|ci| arrow_cell_to_utf8_json(sa.column(ci).as_ref(), idx))
                        .collect(),
                )
            } else {
                JsonValue::Null
            }
        }
        _ => JsonValue::Null,
    }
}

fn build_timestamp_array_from_ns_iter(
    unit: TimeUnit,
    tz: &Option<Arc<str>>,
    ns_vals: impl ExactSizeIterator<Item = Option<i64>>,
) -> ArrayRef {
    let scale = |ns: i64| -> i64 {
        match unit {
            TimeUnit::Second => ns.div_euclid(1_000_000_000),
            TimeUnit::Millisecond => ns.div_euclid(1_000_000),
            TimeUnit::Microsecond => ns.div_euclid(1_000),
            TimeUnit::Nanosecond => ns,
        }
    };
    match unit {
        TimeUnit::Second => {
            let a = TimestampSecondArray::from_iter(ns_vals.map(|v| v.map(scale)));
            Arc::new(if let Some(t) = tz.clone() {
                a.with_timezone(t)
            } else {
                a
            })
        }
        TimeUnit::Millisecond => {
            let a = TimestampMillisecondArray::from_iter(ns_vals.map(|v| v.map(scale)));
            Arc::new(if let Some(t) = tz.clone() {
                a.with_timezone(t)
            } else {
                a
            })
        }
        TimeUnit::Microsecond => {
            let a = TimestampMicrosecondArray::from_iter(ns_vals.map(|v| v.map(scale)));
            Arc::new(if let Some(t) = tz.clone() {
                a.with_timezone(t)
            } else {
                a
            })
        }
        TimeUnit::Nanosecond => {
            let a = TimestampNanosecondArray::from_iter(ns_vals);
            Arc::new(if let Some(t) = tz.clone() {
                a.with_timezone(t)
            } else {
                a
            })
        }
    }
}

fn cast_arrow_array(arr: &ArrayRef, target_dt: &DataType) -> Result<ArrayRef> {
    if arr.data_type() == target_dt {
        return Ok(Arc::clone(arr));
    }
    if arr.null_count() == arr.len() || arr.data_type() == &DataType::Null {
        return Ok(arrow_array::new_null_array(target_dt, arr.len()));
    }
    if arr.data_type() == &DataType::Int64 && target_dt == &DataType::Float64 {
        let ia = arr
            .as_any()
            .downcast_ref::<Int64Array>()
            .ok_or_else(|| DbError::Codec("expected Int64Array for Int64->Float64 cast".into()))?;
        let mut b = Float64Builder::with_capacity(ia.len());
        for i in 0..ia.len() {
            if ia.is_null(i) {
                b.append_null();
            } else {
                b.append_value(ia.value(i) as f64);
            }
        }
        return Ok(Arc::new(b.finish()));
    }
    if arr.data_type() == &DataType::Int64
        && let DataType::Timestamp(target_unit, target_tz) = target_dt
    {
        let ia = arr
            .as_any()
            .downcast_ref::<Int64Array>()
            .ok_or_else(|| DbError::Codec("expected Int64Array for Int64->Timestamp cast".into()))?;
        return Ok(build_timestamp_array_from_ns_iter(
            *target_unit,
            target_tz,
            (0..ia.len()).map(|i| (!ia.is_null(i)).then(|| ia.value(i))),
        ));
    }
    if let (DataType::Timestamp(src_unit, _), DataType::Timestamp(target_unit, target_tz)) =
        (arr.data_type(), target_dt)
    {
        let ns_vec: Vec<Option<i64>> = match src_unit {
            TimeUnit::Second => {
                let a = arr
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .ok_or_else(|| DbError::Codec("expected TimestampSecondArray".into()))?;
                (0..a.len())
                    .map(|i| (!a.is_null(i)).then(|| a.value(i).saturating_mul(1_000_000_000)))
                    .collect()
            }
            TimeUnit::Millisecond => {
                let a = arr
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .ok_or_else(|| DbError::Codec("expected TimestampMillisecondArray".into()))?;
                (0..a.len())
                    .map(|i| (!a.is_null(i)).then(|| a.value(i).saturating_mul(1_000_000)))
                    .collect()
            }
            TimeUnit::Microsecond => {
                let a = arr
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .ok_or_else(|| DbError::Codec("expected TimestampMicrosecondArray".into()))?;
                (0..a.len())
                    .map(|i| (!a.is_null(i)).then(|| a.value(i).saturating_mul(1_000)))
                    .collect()
            }
            TimeUnit::Nanosecond => {
                let a = arr
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .ok_or_else(|| DbError::Codec("expected TimestampNanosecondArray".into()))?;
                (0..a.len())
                    .map(|i| (!a.is_null(i)).then(|| a.value(i)))
                    .collect()
            }
        };
        return Ok(build_timestamp_array_from_ns_iter(
            *target_unit,
            target_tz,
            ns_vec.into_iter(),
        ));
    }
    if let (DataType::List(_), DataType::List(target_field)) = (arr.data_type(), target_dt) {
        let la = arr
            .as_any()
            .downcast_ref::<ListArray>()
            .ok_or_else(|| DbError::Codec("expected ListArray for List cast".into()))?;
        let cast_values = cast_arrow_array(la.values(), target_field.data_type())?;
        let new_list = ListArray::try_new(
            Arc::clone(target_field),
            la.offsets().clone(),
            cast_values,
            la.nulls().cloned(),
        )
        .map_err(|e| DbError::Codec(format!("Arrow List cast failed: {e}")))?;
        return Ok(Arc::new(new_list));
    }
    if target_dt == &DataType::Utf8 {
        let mut sb = StringBuilder::with_capacity(arr.len(), arr.len().min(4096) * 24);
        for i in 0..arr.len() {
            if arr.is_null(i) {
                sb.append_null();
            } else {
                let jv = arrow_cell_to_utf8_json(arr.as_ref(), i);
                match jv {
                    JsonValue::String(s) => sb.append_value(s),
                    other => sb.append_value(other.to_canonical_string()),
                }
            }
        }
        return Ok(Arc::new(sb.finish()));
    }
    Err(DbError::Codec(format!(
        "unsupported Arrow column cast from {:?} to {:?}",
        arr.data_type(),
        target_dt
    )))
}

/// Decode all shard Arrow IPC streams, build one order-independent unified schema (treating
/// all-NULL columns as untyped and widening `Int64 + Float64 -> Float64`), and cast every batch
/// synchronously BEFORE any HTTP 200 streaming begins (`TRA-352`).
fn reconcile_and_align_arrow_batches(
    streams: &[Vec<u8>],
) -> Result<Option<(Arc<Schema>, Vec<RecordBatch>)>> {
    let mut fallback_schema: Option<Arc<Schema>> = None;
    let mut raw_batches: Vec<RecordBatch> = Vec::new();
    let mut expected_cols: Option<usize> = None;

    for raw in streams {
        if raw.is_empty() {
            continue;
        }
        let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(raw.as_slice()), None)
            .map_err(|e| DbError::Codec(format!("invalid shard Arrow IPC stream: {e}")))?;
        let schema = reader.schema();
        if fallback_schema.is_none() {
            fallback_schema = Some(schema.clone());
        }
        for batch in reader {
            let b = batch.map_err(|e| DbError::Codec(format!("shard Arrow IPC batch error: {e}")))?;
            if b.num_rows() > 0 {
                let ncols = b.schema().fields().len();
                if let Some(exp) = expected_cols {
                    if exp != ncols {
                        return Err(DbError::Codec(
                            "shard Arrow IPC schema column-count mismatch during cluster merge"
                                .into(),
                        ));
                    }
                } else {
                    expected_cols = Some(ncols);
                }
                raw_batches.push(b);
            }
        }
    }

    if raw_batches.is_empty() {
        return Ok(fallback_schema.map(|s| (s, Vec::new())));
    }

    let ncols = expected_cols.unwrap_or(0);
    let mut unified_fields: Vec<Field> = Vec::with_capacity(ncols);
    for col_idx in 0..ncols {
        let first_field = raw_batches[0].schema().field(col_idx).clone();
        let mut non_null_types: Vec<DataType> = Vec::new();
        let mut nullable = first_field.is_nullable();
        for b in &raw_batches {
            let f = b.schema().field(col_idx).clone();
            let col = b.column(col_idx);
            if f.is_nullable() || col.null_count() > 0 {
                nullable = true;
            }
            if col.null_count() < col.len() && col.data_type() != &DataType::Null {
                non_null_types.push(col.data_type().clone());
            }
        }
        let target_dt =
            unify_arrow_data_types(first_field.name(), &non_null_types, first_field.data_type())?;
        unified_fields.push(Field::new(first_field.name(), target_dt, nullable));
    }
    let unified_schema = Arc::new(Schema::new(unified_fields));

    let mut aligned_batches = Vec::with_capacity(raw_batches.len());
    for b in &raw_batches {
        if b.schema() == unified_schema {
            aligned_batches.push(b.clone());
        } else {
            let mut cols = Vec::with_capacity(ncols);
            for col_idx in 0..ncols {
                let target_dt = unified_schema.field(col_idx).data_type();
                cols.push(cast_arrow_array(b.column(col_idx), target_dt)?);
            }
            let aligned = RecordBatch::try_new(unified_schema.clone(), cols)
                .map_err(|e| DbError::Codec(format!("Arrow schema align error: {e}")))?;
            aligned_batches.push(aligned);
        }
    }
    Ok(Some((unified_schema, aligned_batches)))
}

/// Concatenate multiple per-shard Arrow IPC streams into a single unified Arrow IPC stream
/// (used by the Cluster Coordinator to scatter-gather `/api/v1/flight/query` and `/api/v1/flight/rl`!).
/// Empty shards and all-NULL columns never poison the unified schema (`TRA-352`).
pub fn merge_arrow_ipc_streams(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let Some((schema, aligned_batches)) = reconcile_and_align_arrow_batches(streams)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &schema)
        .map_err(|e| DbError::Storage(format!("merged Arrow IPC init error: {e}")))?;
    for aligned in &aligned_batches {
        writer
            .write(aligned)
            .map_err(|e| DbError::Storage(format!("merged Arrow IPC write error: {e}")))?;
    }
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("merged Arrow IPC finish error: {e}")))?;
    Ok(out)
}

/// Stream merged per-shard Arrow IPC streams over HTTP chunked encoding!
/// Reconciles schemas and casts all batches BEFORE returning `Ok` so HTTP 200 is never sent
/// for unmergeable shard schemas (`TRA-352`).
pub fn stream_merged_arrow_ipc(streams: Vec<Vec<u8>>) -> Result<ChunkStreamIter> {
    let Some((schema, aligned_batches)) = reconcile_and_align_arrow_batches(&streams)? else {
        return Ok(Box::new(std::iter::empty()));
    };
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(4);
    std::thread::Builder::new()
        .name("trajectdb-coord-arrow-merge".into())
        .spawn(move || {
            let run = (|| -> Result<()> {
                let sink = ChannelChunkWriter::new(tx.clone(), 64 * 1024);
                let mut writer = ArrowIpcStreamWriter::try_new(sink, &schema)
                    .map_err(|e| DbError::Storage(format!("merged Arrow IPC init error: {e}")))?;
                for aligned in &aligned_batches {
                    writer
                        .write(aligned)
                        .map_err(|e| DbError::Storage(format!("merged Arrow IPC write error: {e}")))?;
                    writer
                        .flush()
                        .map_err(|e| DbError::Storage(format!("merged Arrow IPC flush error: {e}")))?;
                }
                writer
                    .finish()
                    .map_err(|e| DbError::Storage(format!("merged Arrow IPC finish error: {e}")))?;
                let mut sink = writer
                    .into_inner()
                    .map_err(|e| DbError::Storage(format!("merged Arrow IPC inner error: {e}")))?;
                sink.flush()?;
                Ok(())
            })();
            if let Err(e) = run {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|e| DbError::Storage(format!("spawn merged arrow stream: {e}")))?;
    Ok(Box::new(rx.into_iter()))
}

/// Verify ANY `.parquet` byte slice using the **official Apache Parquet Arrow reader**
/// (identical binary spec parser to PyArrow/DataFusion/DuckDB/Spark) returning `(num_rows, column_names)`!
pub fn verify_with_apache_parquet_reader(bytes: &[u8]) -> Result<(usize, Vec<String>)> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::copy_from_slice(bytes))
        .map_err(|e| DbError::Corruption(format!("Apache Parquet reader rejected file: {e}")))?;
    let col_names: Vec<String> = builder
        .schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    let reader = builder
        .build()
        .map_err(|e| DbError::Corruption(format!("Apache Parquet reader build failed: {e}")))?;
    let mut total_rows = 0usize;
    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::Corruption(format!("Apache Parquet batch decode failed: {e}")))?;
        total_rows += batch.num_rows();
    }
    Ok((total_rows, col_names))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::parquet::encode_parquet_bytes;
    use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;

    #[test]
    fn test_apache_parquet_interop_zstd_v2_pure_rust_v1_and_arrow_ipc_stream() {
        let cols = vec![
            "trace_id".into(),
            "reward".into(),
            "policy_version".into(),
            "passed".into(),
            "token_ids".into(),
            "sampler_logprobs".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("t_001".into()),
                JsonValue::Float(0.95),
                JsonValue::Int(42),
                JsonValue::Bool(true),
                JsonValue::Array(vec![JsonValue::Int(101), JsonValue::Int(202), JsonValue::Int(303)]),
                JsonValue::Array(vec![
                    JsonValue::Float(-0.12),
                    JsonValue::Float(-0.34),
                    JsonValue::Float(-0.05),
                ]),
            ],
            vec![
                JsonValue::String("t_002".into()),
                JsonValue::Null,
                JsonValue::Int(42),
                JsonValue::Bool(false),
                JsonValue::Array(vec![]),
                JsonValue::Null,
            ],
        ];

        // 1. Verify our Zstd Parquet v2 writer with official Apache Parquet reader!
        let zstd_bytes = encode_zstd_parquet_bytes(&cols, &rows).unwrap();
        let (n_zstd, names_zstd) = verify_with_apache_parquet_reader(&zstd_bytes).unwrap();
        assert_eq!(n_zstd, 2);
        assert_eq!(names_zstd, cols);

        // 2. Verify our pure-Rust Parquet v1 writer (including 3-level LIST!) with OFFICIAL Apache Parquet reader!
        let pure_v1_bytes = encode_parquet_bytes(&cols, &rows).unwrap();
        let (n_v1, names_v1) = verify_with_apache_parquet_reader(&pure_v1_bytes).unwrap();
        assert_eq!(n_v1, 2);
        assert_eq!(names_v1, cols);

        // 3. Verify Apache Arrow IPC Flight stream roundtrip!
        let ipc_bytes = encode_arrow_ipc_stream(&cols, &rows).unwrap();
        let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(ipc_bytes), None).unwrap();
        let mut ipc_rows = 0usize;
        for b in reader {
            ipc_rows += b.unwrap().num_rows();
        }
        assert_eq!(ipc_rows, 2);
    }

    #[test]
    fn test_unify_and_cast_arrow_mixed_shard_types() {
        let struct_dt = DataType::Struct(
            vec![
                Field::new("_1", DataType::Int64, true),
                Field::new("_2", DataType::Utf8, true),
            ]
            .into(),
        );
        let list_struct_dt = DataType::List(Arc::new(Field::new("item", struct_dt.clone(), true)));
        let ts_ms_dt = DataType::Timestamp(TimeUnit::Millisecond, Some(Arc::from("UTC")));

        // 1. List(Struct) vs Utf8 -> Utf8 (no 500 on mixed-shard fallback)
        assert_eq!(
            unify_arrow_data_types("tup_arr", &[list_struct_dt.clone(), DataType::Utf8], &DataType::Utf8)
                .unwrap(),
            DataType::Utf8
        );

        // 2. Int64 (older shard epoch ns) vs Timestamp(ms, UTC) -> Timestamp(ms, UTC) with scaling
        assert_eq!(
            unify_arrow_data_types("ts", &[DataType::Int64, ts_ms_dt.clone()], &DataType::Utf8)
                .unwrap(),
            ts_ms_dt
        );
        let ns_arr: ArrayRef = Arc::new(Int64Array::from(vec![Some(1_704_067_200_123_000_000), None]));
        let cast_ts = cast_arrow_array(&ns_arr, &ts_ms_dt).unwrap();
        let ts_out = cast_ts
            .as_any()
            .downcast_ref::<TimestampMillisecondArray>()
            .unwrap();
        assert_eq!(ts_out.value(0), 1_704_067_200_123);
        assert!(ts_out.is_null(1));

        // 3. Int64 vs Struct -> Utf8 fallback
        assert_eq!(
            unify_arrow_data_types("mixed", &[DataType::Int64, struct_dt.clone()], &DataType::Utf8)
                .unwrap(),
            DataType::Utf8
        );

        // 4. Rolling-upgrade Tuple reconciliation: older shard List<Int64>/List<Utf8> vs
        //    upgraded shard Struct<...> unifies to Utf8 and casts cleanly!
        let list_i64 = DataType::List(Arc::new(Field::new("item", DataType::Int64, true)));
        let list_utf8 = DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)));
        assert_eq!(
            unify_arrow_data_types("tup", &[list_i64.clone(), struct_dt.clone()], &DataType::Utf8)
                .unwrap(),
            DataType::Utf8
        );
        assert_eq!(
            unify_arrow_data_types("tup", &[list_utf8, struct_dt.clone()], &DataType::Utf8)
                .unwrap(),
            DataType::Utf8
        );
        let struct_arr: ArrayRef = Arc::new(
            StructArray::try_from(vec![
                (
                    "_1",
                    Arc::new(Int64Array::from(vec![Some(7)])) as ArrayRef,
                ),
                (
                    "_2",
                    Arc::new(arrow_array::StringArray::from(vec![Some("ok")])) as ArrayRef,
                ),
            ])
            .unwrap(),
        );
        let cast_struct_utf8 = cast_arrow_array(&struct_arr, &DataType::Utf8).unwrap();
        let struct_strs = cast_struct_utf8
            .as_any()
            .downcast_ref::<arrow_array::StringArray>()
            .unwrap();
        assert_eq!(struct_strs.value(0), "[7,\"ok\"]");

        let mut lb = ListBuilder::new(Int64Builder::new());
        lb.values().append_value(7);
        lb.values().append_value(8);
        lb.append(true);
        let list_arr: ArrayRef = Arc::new(lb.finish());
        let cast_list_utf8 = cast_arrow_array(&list_arr, &DataType::Utf8).unwrap();
        let list_strs = cast_list_utf8
            .as_any()
            .downcast_ref::<arrow_array::StringArray>()
            .unwrap();
        assert_eq!(list_strs.value(0), "[7,8]");

        // 5. Recursive List(Int64) vs List(Float64) -> List(Float64)
        let list_f64 = DataType::List(Arc::new(Field::new("item", DataType::Float64, true)));
        assert_eq!(
            unify_arrow_data_types("nums", &[list_i64, list_f64.clone()], &DataType::Utf8).unwrap(),
            list_f64
        );
    }
}
