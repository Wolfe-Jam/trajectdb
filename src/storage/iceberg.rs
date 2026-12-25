//! Apache Iceberg Format v2 Zero-ETL Table Catalog & Lakehouse Exporter.
//!
//! Exports TrajectDB telemetry directly into **spec-compliant Apache Iceberg Format Version 2**
//! layouts backed by:
//! - Zstd-compressed **Apache Parquet v2** data files (`parquet 60.2.0`),
//! - Genuine binary **Apache Avro Object Container File (OCF 1.11.1, `Obj\x01`)** manifest &
//!   manifest-list files (zero extra crates), and
//! - Spec-compliant `v{seq}.metadata.json` + `version-hint.text`!
//!
//! Enables zero-ETL reads from **BigQuery BigLake, Snowflake, Databricks, Apache Spark, Trino,
//! DuckDB, PyIceberg, and Ray Data** at petabyte/zettabyte scale.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use arrow_array::builder::{BooleanBuilder, Float64Builder, Int64Builder, StringBuilder};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::arrow::PARQUET_FIELD_ID_META_KEY;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use crate::codec::arrow_parquet::{
    ArrowColKind, MAX_HTTP_EXPORT_BYTES, MAX_HTTP_EXPORT_ROWS, build_arrow_schema,
    check_parquet_row_limit, encode_zstd_parquet_with_schema, infer_arrow_col_kind,
};
use crate::codec::json::{self, JsonValue};
use crate::codec::varint::{encode_u64, zigzag_encode};
use crate::crypto::blake3;
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, now_unix_nanos};
use crate::storage::iceberg_catalog::{decode_avro_ocf, read_file_bounded_nofollow};
use crate::storage::object_store::ObjectStore;

/// Apache Iceberg v2 spec reserved field ID for Position Delete `file_path` (`i32::MAX - 101`).
pub const ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID: i32 = 2_147_483_546;
/// Apache Iceberg v2 spec reserved field ID for Position Delete `pos` (`i32::MAX - 102`).
pub const ICEBERG_POS_DELETE_POS_FIELD_ID: i32 = 2_147_483_545;

/// Iceberg v2 `data_file.content` enum values.
pub const ICEBERG_CONTENT_DATA: i32 = 0;
pub const ICEBERG_CONTENT_POSITION_DELETES: i32 = 1;
pub const ICEBERG_CONTENT_EQUALITY_DELETES: i32 = 2;

/// Iceberg v2 `manifest_file.content` enum values in `manifest-list.avro`.
pub const ICEBERG_MANIFEST_CONTENT_DATA: i32 = 0;
pub const ICEBERG_MANIFEST_CONTENT_DELETES: i32 = 1;

static SNAPSHOT_ID_SEQ: AtomicI64 = AtomicI64::new(1);

fn next_unique_snapshot_id(min_exclusive: Option<i64>) -> i64 {
    let now_id = (now_unix_nanos() & 0x7fff_ffff_ffff_ffff) as i64;
    let seq = SNAPSHOT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let candidate = now_id.max(seq);
    match min_exclusive {
        Some(prev) if candidate <= prev => prev.saturating_add(1),
        _ => candidate.max(1),
    }
}

/// A single Apache Iceberg v2 position delete row `(file_path, pos)` referencing 0-based row `pos`
/// inside Parquet data file `file_path`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IcebergPositionDelete {
    pub file_path: String,
    pub pos: i64,
}

impl IcebergPositionDelete {
    pub fn new(file_path: impl Into<String>, pos: i64) -> Self {
        Self {
            file_path: file_path.into(),
            pos,
        }
    }
}

/// Report returned after committing an Apache Iceberg v2 Position Delete File (`content = 1`)
/// or Equality Delete File (`content = 2`) snapshot.
#[derive(Debug, Clone)]
pub struct IcebergDeleteReport {
    pub table_location: String,
    pub snapshot_id: i64,
    pub sequence_number: i64,
    pub delete_content: i32,
    pub delete_file_path: String,
    pub delete_manifest_path: String,
    pub manifest_list_path: String,
    pub metadata_path: String,
    pub deleted_records: usize,
    pub parquet_bytes: u64,
    pub equality_ids: Vec<i32>,
}

impl IcebergDeleteReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("format_version".into(), JsonValue::Int(2));
        m.insert(
            "table_location".into(),
            JsonValue::String(self.table_location.clone()),
        );
        m.insert("snapshot_id".into(), JsonValue::Int(self.snapshot_id));
        m.insert(
            "sequence_number".into(),
            JsonValue::Int(self.sequence_number),
        );
        m.insert(
            "delete_content".into(),
            JsonValue::Int(self.delete_content as i64),
        );
        m.insert(
            "delete_file".into(),
            JsonValue::String(self.delete_file_path.clone()),
        );
        m.insert(
            "delete_manifest".into(),
            JsonValue::String(self.delete_manifest_path.clone()),
        );
        m.insert(
            "manifest_list".into(),
            JsonValue::String(self.manifest_list_path.clone()),
        );
        m.insert(
            "metadata_file".into(),
            JsonValue::String(self.metadata_path.clone()),
        );
        m.insert(
            "deleted_records".into(),
            JsonValue::Int(self.deleted_records as i64),
        );
        m.insert(
            "parquet_bytes".into(),
            JsonValue::Int(self.parquet_bytes as i64),
        );
        m.insert(
            "equality_ids".into(),
            JsonValue::Array(
                self.equality_ids
                    .iter()
                    .map(|&id| JsonValue::Int(id as i64))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct IcebergSnapshotReport {
    pub table_location: String,
    pub snapshot_id: i64,
    pub sequence_number: i64,
    pub data_file_path: String,
    pub manifest_path: String,
    pub manifest_list_path: String,
    pub metadata_path: String,
    pub rows_exported: usize,
    pub parquet_bytes: u64,
}

impl IcebergSnapshotReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("format_version".into(), JsonValue::Int(2));
        m.insert(
            "table_location".into(),
            JsonValue::String(self.table_location.clone()),
        );
        m.insert("snapshot_id".into(), JsonValue::Int(self.snapshot_id));
        m.insert("sequence_number".into(), JsonValue::Int(self.sequence_number));
        m.insert(
            "data_file".into(),
            JsonValue::String(self.data_file_path.clone()),
        );
        m.insert(
            "manifest_file".into(),
            JsonValue::String(self.manifest_path.clone()),
        );
        m.insert(
            "manifest_list".into(),
            JsonValue::String(self.manifest_list_path.clone()),
        );
        m.insert(
            "metadata_file".into(),
            JsonValue::String(self.metadata_path.clone()),
        );
        m.insert("rows_exported".into(), JsonValue::Int(self.rows_exported as i64));
        m.insert("parquet_bytes".into(), JsonValue::Int(self.parquet_bytes as i64));
        JsonValue::Object(m)
    }
}

// =============================================================================
// Zero-Dependency Binary Apache Avro OCF 1.11.1 Encoder (`Obj\x01`)
// =============================================================================

#[inline]
fn avro_write_long(v: i64, out: &mut Vec<u8>) {
    encode_u64(zigzag_encode(v), out);
}

#[inline]
fn avro_write_int(v: i32, out: &mut Vec<u8>) {
    avro_write_long(v as i64, out);
}

#[inline]
fn avro_write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    avro_write_long(bytes.len() as i64, out);
    out.extend_from_slice(bytes);
}

#[inline]
fn avro_write_str(s: &str, out: &mut Vec<u8>) {
    avro_write_bytes(s.as_bytes(), out);
}

/// Encode a multi-record binary Apache Avro Object Container File (`Obj\x01`, codec `"null"`).
fn encode_avro_ocf_records(
    schema_json: &str,
    extra_meta: &[(&str, &str)],
    datums: &[Vec<u8>],
    sync_seed: &[u8],
) -> Vec<u8> {
    let sync = blake3::hash(sync_seed);
    let sync16 = &sync[0..16];

    let body_len: usize = datums.iter().map(|d| d.len()).sum();
    let mut out = Vec::with_capacity(schema_json.len() + body_len + 256);
    // 1. OCF Magic: ['O', 'b', 'j', 1]
    out.extend_from_slice(b"Obj\x01");
    // 2. File header metadata map (`map<bytes>`)
    let entry_count = 2 + extra_meta.len();
    avro_write_long(entry_count as i64, &mut out);
    avro_write_str("avro.schema", &mut out);
    avro_write_bytes(schema_json.as_bytes(), &mut out);
    avro_write_str("avro.codec", &mut out);
    avro_write_bytes(b"null", &mut out);
    for (k, v) in extra_meta {
        avro_write_str(k, &mut out);
        avro_write_bytes(v.as_bytes(), &mut out);
    }
    out.push(0x00); // end of metadata map
    // 3. 16-byte sync marker
    out.extend_from_slice(sync16);
    // 4. Data block (if non-empty): object count, total payload length, concatenated datums, sync marker
    if !datums.is_empty() {
        avro_write_long(datums.len() as i64, &mut out);
        avro_write_long(body_len as i64, &mut out);
        for d in datums {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(sync16);
    }
    out
}

#[derive(Debug, Clone)]
struct IcebergManifestEntrySpec {
    status: i32,
    snapshot_id: i64,
    sequence_number: i64,
    file_sequence_number: i64,
    content: i32,
    file_path: String,
    record_count: i64,
    file_size_in_bytes: i64,
    equality_ids: Option<Vec<i32>>,
}

#[derive(Debug, Clone)]
struct IcebergManifestListEntrySpec {
    manifest_path: String,
    manifest_length: i64,
    partition_spec_id: i32,
    content: i32,
    sequence_number: i64,
    min_sequence_number: i64,
    added_snapshot_id: i64,
    added_files_count: i32,
    existing_files_count: i32,
    deleted_files_count: i32,
    added_rows_count: i64,
    existing_rows_count: i64,
    deleted_rows_count: i64,
}

/// Build an Apache Iceberg v2 Avro **Manifest File** (`manifest_entry` v2 schema) supporting
/// Data Files (`content = 0`), Position Delete Files (`content = 1`), and Equality Delete Files
/// (`content = 2` with `equality_ids` field-id `135`).
fn encode_iceberg_v2_manifest_entries_avro(
    schema_json: &str,
    is_delete_manifest: bool,
    entries: &[IcebergManifestEntrySpec],
    sync_seed: &[u8],
) -> Vec<u8> {
    const MANIFEST_ENTRY_AVRO_SCHEMA: &str = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int","field-id":0},{"name":"snapshot_id","type":["null","long"],"default":null,"field-id":1},{"name":"sequence_number","type":["null","long"],"default":null,"field-id":3},{"name":"file_sequence_number","type":["null","long"],"default":null,"field-id":4},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int","field-id":134},{"name":"file_path","type":"string","field-id":100},{"name":"file_format","type":"string","field-id":101},{"name":"partition","type":{"type":"record","name":"r102","fields":[]},"field-id":102},{"name":"record_count","type":"long","field-id":103},{"name":"file_size_in_bytes","type":"long","field-id":104},{"name":"equality_ids","type":["null",{"type":"array","items":"int","element-id":136}],"default":null,"field-id":135}]},"field-id":2}]}"#;

    let mut datums = Vec::with_capacity(entries.len());
    for e in entries {
        let mut datum = Vec::with_capacity(e.file_path.len() + 96);
        avro_write_int(e.status, &mut datum);
        avro_write_long(1, &mut datum); // union branch 1 (long) for snapshot_id
        avro_write_long(e.snapshot_id, &mut datum);
        avro_write_long(1, &mut datum); // union branch 1 (long) for sequence_number
        avro_write_long(e.sequence_number, &mut datum);
        avro_write_long(1, &mut datum); // union branch 1 (long) for file_sequence_number
        avro_write_long(e.file_sequence_number, &mut datum);
        // data_file record:
        avro_write_int(e.content, &mut datum);
        avro_write_str(&e.file_path, &mut datum);
        avro_write_str("PARQUET", &mut datum);
        // partition (empty record -> 0 bytes)
        avro_write_long(e.record_count, &mut datum);
        avro_write_long(e.file_size_in_bytes, &mut datum);
        // equality_ids union ["null", array<int>]
        match &e.equality_ids {
            Some(ids) if !ids.is_empty() => {
                avro_write_long(1, &mut datum); // union branch 1 (array<int>)
                avro_write_long(ids.len() as i64, &mut datum);
                for &id in ids {
                    avro_write_int(id, &mut datum);
                }
                avro_write_long(0, &mut datum); // end of array
            }
            _ => {
                avro_write_long(0, &mut datum); // union branch 0 (null)
            }
        }
        datums.push(datum);
    }

    let content_str = if is_delete_manifest { "deletes" } else { "data" };
    let extra = [
        ("schema", schema_json),
        ("schema-id", "0"),
        ("partition-spec", "[]"),
        ("partition-spec-id", "0"),
        ("format-version", "2"),
        ("content", content_str),
    ];
    encode_avro_ocf_records(MANIFEST_ENTRY_AVRO_SCHEMA, &extra, &datums, sync_seed)
}

/// Build an Apache Iceberg v2 Avro **Manifest List** (`manifest_file` v2 schema) containing one or
/// more Data Manifests (`content = 0`) and/or Delete Manifests (`content = 1`).
fn encode_iceberg_v2_manifest_list_entries_avro(
    snapshot_id: i64,
    sequence_number: i64,
    entries: &[IcebergManifestListEntrySpec],
    sync_seed: &[u8],
) -> Vec<u8> {
    const MANIFEST_LIST_AVRO_SCHEMA: &str = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string","field-id":500},{"name":"manifest_length","type":"long","field-id":501},{"name":"partition_spec_id","type":"int","field-id":502},{"name":"content","type":"int","field-id":517},{"name":"sequence_number","type":"long","field-id":515},{"name":"min_sequence_number","type":"long","field-id":516},{"name":"added_snapshot_id","type":"long","field-id":503},{"name":"added_files_count","type":"int","field-id":504},{"name":"existing_files_count","type":"int","field-id":505},{"name":"deleted_files_count","type":"int","field-id":506},{"name":"added_rows_count","type":"long","field-id":512},{"name":"existing_rows_count","type":"long","field-id":513},{"name":"deleted_rows_count","type":"long","field-id":514}]}"#;

    let mut datums = Vec::with_capacity(entries.len());
    for e in entries {
        let mut datum = Vec::with_capacity(e.manifest_path.len() + 64);
        avro_write_str(&e.manifest_path, &mut datum);
        avro_write_long(e.manifest_length, &mut datum);
        avro_write_int(e.partition_spec_id, &mut datum);
        avro_write_int(e.content, &mut datum);
        avro_write_long(e.sequence_number, &mut datum);
        avro_write_long(e.min_sequence_number, &mut datum);
        avro_write_long(e.added_snapshot_id, &mut datum);
        avro_write_int(e.added_files_count, &mut datum);
        avro_write_int(e.existing_files_count, &mut datum);
        avro_write_int(e.deleted_files_count, &mut datum);
        avro_write_long(e.added_rows_count, &mut datum);
        avro_write_long(e.existing_rows_count, &mut datum);
        avro_write_long(e.deleted_rows_count, &mut datum);
        datums.push(datum);
    }

    let snap_s = snapshot_id.to_string();
    let seq_s = sequence_number.to_string();
    let extra = [
        ("snapshot-id", snap_s.as_str()),
        ("sequence-number", seq_s.as_str()),
        ("format-version", "2"),
    ];
    encode_avro_ocf_records(MANIFEST_LIST_AVRO_SCHEMA, &extra, &datums, sync_seed)
}

fn iceberg_parquet_writer_props() -> Result<WriterProperties> {
    let level = ZstdLevel::try_new(3)
        .map_err(|e| DbError::Storage(format!("invalid Zstd compression level: {e}")))?;
    Ok(WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(Compression::ZSTD(level))
        .set_dictionary_enabled(true)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_created_by(
            concat!(
                "TrajectDB ",
                env!("CARGO_PKG_VERSION"),
                " (Apache Iceberg v2)"
            )
            .to_string(),
        )
        .build())
}

/// Encode an official Apache Iceberg v2 **Position Delete File** (`content = 1`) as Zstd Apache
/// Parquet v2 with exact Iceberg spec field IDs:
/// - `file_path: Utf8` (`field_id = 2147483546`, non-null)
/// - `pos: Int64` (`field_id = 2147483545`, non-null)
///
/// Entries are sorted ascending by `(file_path, pos)` and deduplicated per the Iceberg v2 spec.
pub fn encode_position_delete_parquet_bytes(deletes: &[IcebergPositionDelete]) -> Result<Vec<u8>> {
    let mut sorted = deletes.to_vec();
    for d in &sorted {
        if d.file_path.is_empty() {
            return Err(DbError::InvalidArgument(
                "Iceberg position delete file_path cannot be empty".into(),
            ));
        }
        if d.pos < 0 {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg position delete pos must be >= 0, got {}",
                d.pos
            )));
        }
    }
    sorted.sort();
    sorted.dedup();

    let mut fp_meta = HashMap::new();
    fp_meta.insert(
        PARQUET_FIELD_ID_META_KEY.to_string(),
        ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID.to_string(),
    );
    let mut pos_meta = HashMap::new();
    pos_meta.insert(
        PARQUET_FIELD_ID_META_KEY.to_string(),
        ICEBERG_POS_DELETE_POS_FIELD_ID.to_string(),
    );

    let schema = Arc::new(Schema::new(vec![
        Field::new("file_path", DataType::Utf8, false).with_metadata(fp_meta),
        Field::new("pos", DataType::Int64, false).with_metadata(pos_meta),
    ]));

    let mut fp_b = StringBuilder::with_capacity(sorted.len(), sorted.len() * 48);
    let mut pos_b = Int64Builder::with_capacity(sorted.len());
    for d in &sorted {
        fp_b.append_value(&d.file_path);
        pos_b.append_value(d.pos);
    }

    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![Arc::new(fp_b.finish()), Arc::new(pos_b.finish())],
    )
    .map_err(|e| DbError::Storage(format!("Iceberg position delete batch build error: {e}")))?;

    let mut out = Vec::new();
    let props = iceberg_parquet_writer_props()?;
    let mut writer = ArrowWriter::try_new(&mut out, schema, Some(props))
        .map_err(|e| DbError::Storage(format!("Iceberg position delete writer init error: {e}")))?;
    writer
        .write(&batch)
        .map_err(|e| DbError::Storage(format!("Iceberg position delete write error: {e}")))?;
    writer
        .close()
        .map_err(|e| DbError::Storage(format!("Iceberg position delete close error: {e}")))?;
    Ok(out)
}

/// Encode an official Apache Iceberg v2 **Equality Delete File** (`content = 2`) as Zstd Apache
/// Parquet v2 with exact Iceberg `PARQUET:field_id` metadata on every equality key column.
///
/// Each tuple in `columns` is `(iceberg_field_id, column_name, iceberg_type_name)`.
pub fn encode_equality_delete_parquet_bytes(
    columns: &[(i32, String, String)],
    rows: &[Vec<JsonValue>],
) -> Result<Vec<u8>> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "Iceberg equality delete requires at least one key column".into(),
        ));
    }
    let mut fields = Vec::with_capacity(columns.len());
    let mut col_kinds: Vec<&str> = Vec::with_capacity(columns.len());
    for (fid, cname, itype) in columns {
        let low = itype.trim().to_ascii_lowercase();
        let (dt, kind) = match low.as_str() {
            "long" | "int" | "integer" | "timestamp" | "timestamptz" | "date" => {
                (DataType::Int64, "long")
            }
            "double" | "float" => (DataType::Float64, "double"),
            "boolean" | "bool" => (DataType::Boolean, "boolean"),
            _ => (DataType::Utf8, "string"),
        };
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), fid.to_string());
        fields.push(Field::new(cname, dt, true).with_metadata(meta));
        col_kinds.push(kind);
    }
    let schema = Arc::new(Schema::new(fields));

    for (ri, r) in rows.iter().enumerate() {
        if r.len() != columns.len() {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg equality delete row {ri} has {} column(s), expected {}",
                r.len(),
                columns.len()
            )));
        }
    }

    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(columns.len());
    for (ci, &kind) in col_kinds.iter().enumerate() {
        let (_, ref cname, ref itype) = columns[ci];
        let arr: ArrayRef = match kind {
            "long" => {
                let mut b = Int64Builder::with_capacity(rows.len());
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::Int(i) => b.append_value(*i),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected integer or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
            "double" => {
                let mut b = Float64Builder::with_capacity(rows.len());
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::Float(f) if f.is_finite() => b.append_value(*f),
                        JsonValue::Int(i) => b.append_value(*i as f64),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected finite number or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
            "boolean" => {
                let mut b = BooleanBuilder::with_capacity(rows.len());
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::Bool(v) => b.append_value(*v),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected boolean or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
            _ => {
                let mut b = StringBuilder::with_capacity(rows.len(), rows.len() * 16);
                for (ri, r) in rows.iter().enumerate() {
                    match &r[ci] {
                        JsonValue::Null => b.append_null(),
                        JsonValue::String(s) => b.append_value(s),
                        other => {
                            return Err(DbError::InvalidArgument(format!(
                                "Iceberg equality delete row {ri} column '{cname}' (type '{itype}') expected string or null, got {}",
                                other.to_canonical_string()
                            )));
                        }
                    }
                }
                Arc::new(b.finish())
            }
        };
        arrays.push(arr);
    }

    let batch = RecordBatch::try_new(Arc::clone(&schema), arrays)
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete batch build error: {e}")))?;

    let mut out = Vec::new();
    let props = iceberg_parquet_writer_props()?;
    let mut writer = ArrowWriter::try_new(&mut out, schema, Some(props))
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete writer init error: {e}")))?;
    writer
        .write(&batch)
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete write error: {e}")))?;
    writer
        .close()
        .map_err(|e| DbError::Storage(format!("Iceberg equality delete close error: {e}")))?;
    Ok(out)
}

/// Declared Iceberg column kinds for canonical built-in `spans` columns so an all-empty or
/// single-typed initial export tick does not freeze `tags`, `events`, or string attributes to an
/// overly narrow inferred type.
fn builtin_span_iceberg_col_kind(col: &str) -> Option<ArrowColKind> {
    match col {
        "tags" | "events" => Some(ArrowColKind::ListUtf8),
        "embedding" => Some(ArrowColKind::ListFloat64),
        "trace_id"
        | "span_id"
        | "parent_span_id"
        | "user_id"
        | "session_id"
        | "conversation_id"
        | "project_id"
        | "org_id"
        | "workspace_id"
        | "environment"
        | "prompt_name"
        | "prompt_version"
        | "trace_name"
        | "agent_name"
        | "name"
        | "kind"
        | "provider"
        | "model"
        | "tool_name"
        | "status"
        | "mcp_method"
        | "mcp_resource_uri"
        | "attributes"
        | "input_text"
        | "output_text"
        | "tool_args"
        | "tool_result"
        | "experiment_id"
        | "dataset_item_id"
        | "service_name"
        | "guardrail_policy" => Some(ArrowColKind::Utf8),
        "start_ns"
        | "end_ns"
        | "input_tokens"
        | "output_tokens"
        | "cache_read_tokens"
        | "cache_write_tokens"
        | "reasoning_tokens"
        | "context_depth"
        | "total_tokens"
        | "step_index" => Some(ArrowColKind::Int64),
        "duration_ms" | "latency_ms" | "cost_usd" | "cost" => Some(ArrowColKind::Float64),
        _ => None,
    }
}

fn arrow_kind_to_iceberg_type_json(kind: ArrowColKind, existing_element_id: Option<i64>, last_id: &mut i64) -> JsonValue {
    let primitive = match kind {
        ArrowColKind::Int64 | ArrowColKind::ListInt64 => "long",
        ArrowColKind::Float64 | ArrowColKind::ListFloat64 => "double",
        ArrowColKind::Bool => "boolean",
        ArrowColKind::Utf8 | ArrowColKind::ListUtf8 => "string",
    };
    let mut ty = JsonValue::String(primitive.into());
    if matches!(
        kind,
        ArrowColKind::ListInt64 | ArrowColKind::ListFloat64 | ArrowColKind::ListUtf8
    ) {
        let eid = match existing_element_id {
            Some(id) => id,
            None => {
                *last_id += 1;
                *last_id
            }
        };
        ty = JsonValue::Object(BTreeMap::from([
            ("type".into(), JsonValue::String("list".into())),
            ("element".into(), ty),
            ("element-id".into(), JsonValue::Int(eid)),
            ("element-required".into(), JsonValue::Bool(false)),
        ]));
    }
    ty
}

fn widen_arrow_kind_for_value(kind: ArrowColKind, value: &JsonValue) -> ArrowColKind {
    if fits_data_type(kind, value) {
        return kind;
    }
    match kind {
        ArrowColKind::Int64 => {
            if fits_data_type(ArrowColKind::Float64, value) {
                ArrowColKind::Float64
            } else {
                ArrowColKind::Utf8
            }
        }
        ArrowColKind::Float64 | ArrowColKind::Bool => ArrowColKind::Utf8,
        ArrowColKind::Utf8 => ArrowColKind::Utf8,
        ArrowColKind::ListInt64 => {
            if fits_data_type(ArrowColKind::ListFloat64, value) {
                ArrowColKind::ListFloat64
            } else if value.as_array().is_some() {
                ArrowColKind::ListUtf8
            } else {
                ArrowColKind::Utf8
            }
        }
        ArrowColKind::ListFloat64 => {
            if value.as_array().is_some() {
                ArrowColKind::ListUtf8
            } else {
                ArrowColKind::Utf8
            }
        }
        ArrowColKind::ListUtf8 => ArrowColKind::Utf8,
    }
}

fn parse_iceberg_field_kind(name: &str, field: &JsonValue) -> Result<(ArrowColKind, Option<i64>)> {
    let ty = field
        .get("type")
        .ok_or_else(|| DbError::Corruption("Iceberg field missing type".into()))?;
    let list = ty.get("type").and_then(JsonValue::as_str) == Some("list");
    let element_id = if list {
        ty.get("element-id").and_then(JsonValue::as_i64)
    } else {
        None
    };
    let primitive = if list {
        ty.get("element").and_then(JsonValue::as_str)
    } else {
        ty.as_str()
    };
    let kind = match (list, primitive) {
        (false, Some("long")) => ArrowColKind::Int64,
        (false, Some("double")) => ArrowColKind::Float64,
        (false, Some("boolean")) => ArrowColKind::Bool,
        (false, Some("string")) => ArrowColKind::Utf8,
        (true, Some("long")) => ArrowColKind::ListInt64,
        (true, Some("double")) => ArrowColKind::ListFloat64,
        (true, Some("string")) => ArrowColKind::ListUtf8,
        _ => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported Iceberg type for '{name}': {}",
                ty.to_canonical_string()
            )));
        }
    };
    Ok((kind, element_id))
}

/// Widen the current Iceberg schema in `meta` when scheduled refresh rows contain a value whose
/// type is strictly wider than the previously inferred column type (e.g. `long` -> `string` or
/// `list<double>` -> `list<string>`). Preserves field IDs and element IDs and registers a new
/// incremented `schema-id`.
fn maybe_widen_schema_for_scheduled_rows(
    meta: &mut JsonValue,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<bool> {
    let schema = current_schema(meta)?.clone();
    let fields = schema
        .get("fields")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| DbError::Corruption("Iceberg schema missing fields".into()))?;
    if fields.len() != columns.len() || rows.iter().any(|r| r.len() != columns.len()) {
        return Ok(false);
    }

    let mut widened_fields = fields.to_vec();
    let mut changed = false;
    let mut last_id = meta
        .get("last-column-id")
        .and_then(JsonValue::as_i64)
        .unwrap_or(fields.len() as i64);

    for (idx, (name, field)) in columns.iter().zip(fields.iter()).enumerate() {
        if field.get("name").and_then(JsonValue::as_str) != Some(name.as_str()) {
            return Ok(false);
        }
        let (orig_kind, elem_id) = parse_iceberg_field_kind(name, field)?;
        let mut cur_kind = orig_kind;
        for r in rows {
            cur_kind = widen_arrow_kind_for_value(cur_kind, &r[idx]);
        }
        if cur_kind != orig_kind {
            let mut new_field = field
                .as_object()
                .cloned()
                .ok_or_else(|| DbError::Corruption("Iceberg field is not a JSON object".into()))?;
            new_field.insert(
                "type".into(),
                arrow_kind_to_iceberg_type_json(cur_kind, elem_id, &mut last_id),
            );
            widened_fields[idx] = JsonValue::Object(new_field);
            changed = true;
        }
    }

    if !changed {
        return Ok(false);
    }

    let JsonValue::Object(meta_obj) = meta else {
        return Err(DbError::Corruption(
            "existing Iceberg metadata root is not a JSON object".into(),
        ));
    };
    let mut schemas = meta_obj
        .get("schemas")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let max_schema_id = schemas
        .iter()
        .filter_map(|s| s.get("schema-id").and_then(JsonValue::as_i64))
        .max()
        .unwrap_or(0);
    let new_schema_id = max_schema_id.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg schema-id overflow".into())
    })?;
    let new_schema = JsonValue::Object(BTreeMap::from([
        ("type".into(), JsonValue::String("struct".into())),
        ("schema-id".into(), JsonValue::Int(new_schema_id)),
        ("fields".into(), JsonValue::Array(widened_fields)),
    ]));
    schemas.push(new_schema);
    meta_obj.insert("schemas".into(), JsonValue::Array(schemas));
    meta_obj.insert("current-schema-id".into(), JsonValue::Int(new_schema_id));
    meta_obj.insert("last-column-id".into(), JsonValue::Int(last_id));
    Ok(true)
}

/// Infer once, over the whole result. The first writer and appends both plan
/// Parquet from this Iceberg schema, including optional list element IDs.
fn new_data_schema(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
    enforce_http_row_cap: bool,
) -> Result<(JsonValue, i64)> {
    if enforce_http_row_cap {
        check_parquet_row_limit(rows, MAX_HTTP_EXPORT_ROWS)?;
    }
    let mut last_id = columns.len() as i64;
    let mut fields = Vec::with_capacity(columns.len());
    for (idx, col) in columns.iter().enumerate() {
        let inferred = infer_arrow_col_kind(rows, idx);
        let kind = if use_builtin_span_hints {
            match builtin_span_iceberg_col_kind(col) {
                Some(hint)
                    if rows
                        .iter()
                        .all(|r| fits_data_type(hint, r.get(idx).unwrap_or(&JsonValue::Null))) =>
                {
                    hint
                }
                _ => inferred,
            }
        } else {
            inferred
        };
        let ty = arrow_kind_to_iceberg_type_json(kind, None, &mut last_id);
        fields.push(JsonValue::Object(BTreeMap::from([
            ("id".into(), JsonValue::Int((idx + 1) as i64)),
            ("name".into(), JsonValue::String(col.clone())),
            ("required".into(), JsonValue::Bool(false)),
            ("type".into(), ty),
        ])));
    }
    Ok((
        JsonValue::Object(BTreeMap::from([
            ("type".into(), JsonValue::String("struct".into())),
            ("schema-id".into(), JsonValue::Int(0)),
            ("fields".into(), JsonValue::Array(fields)),
        ])),
        last_id,
    ))
}

/// Arrow builders substitute null for unmatched variants. Reject those values
/// before encoding. Strings use the codec's canonical JSON conversion and
/// doubles accept both integer and floating-point inputs.
fn fits_data_type(kind: ArrowColKind, value: &JsonValue) -> bool {
    if matches!(value, JsonValue::Null) {
        return true;
    }
    match kind {
        ArrowColKind::Int64 => matches!(value, JsonValue::Int(_)),
        ArrowColKind::Float64 => matches!(value, JsonValue::Float(_) | JsonValue::Int(_)),
        ArrowColKind::Bool => matches!(value, JsonValue::Bool(_)),
        ArrowColKind::Utf8 => true,
        ArrowColKind::ListInt64 => value
            .as_array()
            .is_some_and(|a| a.iter().all(|v| fits_data_type(ArrowColKind::Int64, v))),
        ArrowColKind::ListFloat64 => value
            .as_array()
            .is_some_and(|a| a.iter().all(|v| fits_data_type(ArrowColKind::Float64, v))),
        ArrowColKind::ListUtf8 => value.as_array().is_some(),
    }
}

fn encode_iceberg_data_chunks(
    schema: &JsonValue,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    allow_multi_file: bool,
) -> Result<Vec<(usize, Vec<u8>)>> {
    if !allow_multi_file {
        check_parquet_row_limit(rows, MAX_HTTP_EXPORT_ROWS)?;
    }
    let fields = schema
        .get("fields")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| DbError::Corruption("Iceberg schema missing fields".into()))?;
    if fields.len() != columns.len() || rows.iter().any(|r| r.len() != columns.len()) {
        return Err(DbError::InvalidArgument(
            "Iceberg result width does not match table schema".into(),
        ));
    }

    let mut seen = std::collections::HashSet::new();
    let mut field_id = |field: &JsonValue, key: &str| {
        field
            .get(key)
            .and_then(JsonValue::as_i64)
            .and_then(|id| i32::try_from(id).ok())
            .filter(|id| *id > 0 && seen.insert(*id))
            .ok_or_else(|| DbError::Corruption(format!("invalid or duplicate Iceberg {key}")))
    };
    let mut kinds = Vec::with_capacity(columns.len());
    let mut ids = Vec::with_capacity(columns.len());
    for (idx, (name, field)) in columns.iter().zip(fields).enumerate() {
        if field.get("name").and_then(JsonValue::as_str) != Some(name.as_str()) {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg column {idx} '{name}' does not match table schema"
            )));
        }
        let id = field_id(field, "id")?;
        let ty = field
            .get("type")
            .ok_or_else(|| DbError::Corruption("Iceberg field missing type".into()))?;
        let list = ty.get("type").and_then(JsonValue::as_str) == Some("list");
        let element_id = if list {
            Some(field_id(ty, "element-id")?)
        } else {
            None
        };
        let primitive = if list {
            ty.get("element").and_then(JsonValue::as_str)
        } else {
            ty.as_str()
        };
        let kind = match (list, primitive) {
            (false, Some("long")) => ArrowColKind::Int64,
            (false, Some("double")) => ArrowColKind::Float64,
            (false, Some("boolean")) => ArrowColKind::Bool,
            (false, Some("string")) => ArrowColKind::Utf8,
            (true, Some("long")) => ArrowColKind::ListInt64,
            (true, Some("double")) => ArrowColKind::ListFloat64,
            (true, Some("string")) => ArrowColKind::ListUtf8,
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported Iceberg type for '{name}': {}",
                    ty.to_canonical_string()
                )));
            }
        };
        if field.get("required") == Some(&JsonValue::Bool(true))
            || ty.get("element-required") == Some(&JsonValue::Bool(true))
        {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg export supports only optional fields and elements, got '{name}'"
            )));
        }
        if let Some(ri) = rows.iter().position(|r| !fits_data_type(kind, &r[idx])) {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg row {ri} column '{name}' does not fit type {}",
                ty.to_canonical_string()
            )));
        }
        kinds.push(kind);
        ids.push((id, element_id));
    }

    let base = build_arrow_schema(columns, &kinds)?;
    let tag = |field: Field, id: i32| {
        field.with_metadata(HashMap::from([(
            PARQUET_FIELD_ID_META_KEY.into(),
            id.to_string(),
        )]))
    };
    let mut tagged = Vec::with_capacity(columns.len());
    for (field, (id, element_id)) in base.fields().iter().zip(ids) {
        let mut field = field.as_ref().clone();
        if let (DataType::List(item), Some(eid)) = (field.data_type(), element_id) {
            let element = tag(item.as_ref().clone().with_name("element"), eid);
            field = field.with_data_type(DataType::List(Arc::new(element)));
        }
        tagged.push(tag(field, id));
    }
    let arrow_schema = Arc::new(Schema::new(tagged));

    if !allow_multi_file || rows.is_empty() {
        let pq = encode_zstd_parquet_with_schema(
            arrow_schema,
            &kinds,
            rows,
            MAX_HTTP_EXPORT_BYTES,
        )?;
        return Ok(vec![(rows.len(), pq)]);
    }

    // Split large scheduled refresh batches across multiple Parquet data files, each within
    // MAX_HTTP_EXPORT_ROWS and MAX_HTTP_EXPORT_BYTES (halving adaptively if a row-capped chunk
    // compresses larger than MAX_HTTP_EXPORT_BYTES).
    let mut out: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut pending: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    while start < rows.len() {
        let end = (start + MAX_HTTP_EXPORT_ROWS).min(rows.len());
        pending.push((start, end));
        start = end;
    }
    pending.reverse();
    while let Some((lo, hi)) = pending.pop() {
        let slice = &rows[lo..hi];
        match encode_zstd_parquet_with_schema(
            Arc::clone(&arrow_schema),
            &kinds,
            slice,
            MAX_HTTP_EXPORT_BYTES,
        ) {
            Ok(pq) => out.push((slice.len(), pq)),
            Err(e) if slice.len() > 1 && e.to_string().contains("exceeds") => {
                let mid = lo + slice.len() / 2;
                pending.push((mid, hi));
                pending.push((lo, mid));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub(crate) fn build_uuid_v4_deterministic(seed: &[u8]) -> String {
    let h = blake3::hash(seed);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        h[0],
        h[1],
        h[2],
        h[3],
        h[4],
        h[5],
        h[6] & 0x0f,
        h[7],
        (h[8] & 0x3f) | 0x80,
        h[9],
        h[10],
        h[11],
        h[12],
        h[13],
        h[14],
        h[15]
    )
}

struct IcebergV2Bundle {
    data_rels: Vec<String>,
    manifest_rel: String,
    manifest_list_rel: String,
    metadata_rel: String,
    manifest_avro: Vec<u8>,
    manifest_list_avro: Vec<u8>,
    metadata_json: String,
}

#[allow(clippy::too_many_arguments)]
fn build_iceberg_v2_bundle(
    table_location: &str,
    table_name: &str,
    schema: JsonValue,
    last_column_id: i64,
    file_specs: &[(usize, u64)],
    snapshot_id: i64,
    sequence_number: i64,
    timestamp_ms: i64,
) -> IcebergV2Bundle {
    let data_rels: Vec<String> = if file_specs.len() <= 1 {
        vec![format!("data/part-{snapshot_id:016x}-zstd.parquet")]
    } else {
        (0..file_specs.len())
            .map(|i| format!("data/part-{snapshot_id:016x}-p{i:04}-zstd.parquet"))
            .collect()
    };
    let manifest_rel = format!("metadata/manifest-{snapshot_id:016x}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{sequence_number}.avro");
    let metadata_rel = format!("metadata/v{sequence_number}.metadata.json");

    let base = table_location.trim_end_matches('/');
    let manifest_uri = format!("{base}/{manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let table_uuid = build_uuid_v4_deterministic(format!("{table_location}:{table_name}").as_bytes());
    let schema_json_str = schema.to_canonical_string();

    let total_rows: usize = file_specs.iter().map(|(r, _)| *r).sum();
    let total_bytes: u64 = file_specs.iter().map(|(_, b)| *b).sum();
    let file_count = file_specs.len().max(1);

    let manifest_entries: Vec<IcebergManifestEntrySpec> = data_rels
        .iter()
        .zip(file_specs.iter())
        .map(|(rel, &(row_cnt, byte_len))| IcebergManifestEntrySpec {
            status: 1,
            snapshot_id,
            sequence_number,
            file_sequence_number: sequence_number,
            content: ICEBERG_CONTENT_DATA,
            file_path: format!("{base}/{rel}"),
            record_count: row_cnt as i64,
            file_size_in_bytes: byte_len as i64,
            equality_ids: None,
        })
        .collect();
    let manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        false,
        &manifest_entries,
        format!("manifest:{snapshot_id}:{sequence_number}:{}", data_rels[0]).as_bytes(),
    );
    let ml_entry = IcebergManifestListEntrySpec {
        manifest_path: manifest_uri.clone(),
        manifest_length: manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DATA,
        sequence_number,
        min_sequence_number: sequence_number,
        added_snapshot_id: snapshot_id,
        added_files_count: file_count as i32,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: total_rows as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    };
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        sequence_number,
        &[ml_entry],
        format!("manifest-list:{snapshot_id}:{sequence_number}:{manifest_uri}").as_bytes(),
    );

    let mut pspec = BTreeMap::new();
    pspec.insert("spec-id".into(), JsonValue::Int(0));
    pspec.insert("fields".into(), JsonValue::Array(Vec::new()));

    let mut sort_order = BTreeMap::new();
    sort_order.insert("order-id".into(), JsonValue::Int(0));
    sort_order.insert("fields".into(), JsonValue::Array(Vec::new()));

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("append".into()));
    summary.insert(
        "added-data-files".into(),
        JsonValue::String(file_count.to_string()),
    );
    summary.insert(
        "added-records".into(),
        JsonValue::String(total_rows.to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(total_bytes.to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_rows.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(file_count.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let mut snap = BTreeMap::new();
    snap.insert("sequence-number".into(), JsonValue::Int(sequence_number));
    snap.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));
    snap.insert("timestamp-ms".into(), JsonValue::Int(timestamp_ms));
    snap.insert("summary".into(), JsonValue::Object(summary));
    snap.insert("manifest-list".into(), JsonValue::String(manifest_list_uri));
    snap.insert("schema-id".into(), JsonValue::Int(0));

    let mut snap_log = BTreeMap::new();
    snap_log.insert("timestamp-ms".into(), JsonValue::Int(timestamp_ms));
    snap_log.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));

    let mut props = BTreeMap::new();
    props.insert(
        "write.format.default".into(),
        JsonValue::String("parquet".into()),
    );
    props.insert(
        "write.parquet.compression-codec".into(),
        JsonValue::String("zstd".into()),
    );
    props.insert(
        "trajectdb.table".into(),
        JsonValue::String(table_name.to_string()),
    );

    let mut meta = BTreeMap::new();
    meta.insert("format-version".into(), JsonValue::Int(2));
    meta.insert("table-uuid".into(), JsonValue::String(table_uuid));
    meta.insert("location".into(), JsonValue::String(table_location.to_string()));
    meta.insert("last-sequence-number".into(), JsonValue::Int(sequence_number));
    meta.insert("last-updated-ms".into(), JsonValue::Int(timestamp_ms));
    meta.insert("last-column-id".into(), JsonValue::Int(last_column_id));
    meta.insert("current-schema-id".into(), JsonValue::Int(0));
    meta.insert("schemas".into(), JsonValue::Array(vec![schema]));
    meta.insert("default-spec-id".into(), JsonValue::Int(0));
    meta.insert(
        "partition-specs".into(),
        JsonValue::Array(vec![JsonValue::Object(pspec)]),
    );
    meta.insert("last-partition-id".into(), JsonValue::Int(999));
    meta.insert("default-sort-order-id".into(), JsonValue::Int(0));
    meta.insert(
        "sort-orders".into(),
        JsonValue::Array(vec![JsonValue::Object(sort_order)]),
    );
    let mut main_ref = BTreeMap::new();
    main_ref.insert("snapshot-id".into(), JsonValue::Int(snapshot_id));
    main_ref.insert("type".into(), JsonValue::String("branch".into()));
    let mut refs = BTreeMap::new();
    refs.insert("main".into(), JsonValue::Object(main_ref));

    meta.insert("properties".into(), JsonValue::Object(props));
    meta.insert("current-snapshot-id".into(), JsonValue::Int(snapshot_id));
    meta.insert(
        "snapshots".into(),
        JsonValue::Array(vec![JsonValue::Object(snap)]),
    );
    meta.insert(
        "snapshot-log".into(),
        JsonValue::Array(vec![JsonValue::Object(snap_log)]),
    );
    meta.insert("metadata-log".into(), JsonValue::Array(Vec::new()));
    meta.insert("refs".into(), JsonValue::Object(refs));

    IcebergV2Bundle {
        data_rels,
        manifest_rel,
        manifest_list_rel,
        metadata_rel,
        manifest_avro,
        manifest_list_avro,
        metadata_json: JsonValue::Object(meta).to_canonical_string(),
    }
}

fn ensure_non_symlink_dir(p: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(p)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg export directory '{}'",
            p.display()
        )));
    }
    fs::create_dir_all(p).map_err(DbError::Io)?;
    if fs::symlink_metadata(p)?.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg export directory '{}'",
            p.display()
        )));
    }
    Ok(())
}

/// Create a new table or append a page to the existing snapshot.
pub fn export_iceberg_v2_local(
    table_dir: impl AsRef<Path>,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    append_iceberg_v2_data_local(table_dir, table_name, columns, rows)
}

fn create_iceberg_v2_local(
    dir: &Path,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
    allow_multi_file: bool,
) -> Result<IcebergSnapshotReport> {
    let meta_dir = dir.join("metadata");
    if !crate::cluster::apply_level::legacy_lake_reader_active()
        && let Some(existing) = list_local_latest_metadata_name(&meta_dir)?
    {
        return Err(commit_conflict(&meta_dir.join(existing).to_string_lossy()));
    }
    let (schema, last_column_id) =
        new_data_schema(columns, rows, use_builtin_span_hints, !allow_multi_file)?;
    let pq_chunks = encode_iceberg_data_chunks(&schema, columns, rows, allow_multi_file)?;
    let file_specs: Vec<(usize, u64)> = pq_chunks
        .iter()
        .map(|(rc, b)| (*rc, b.len() as u64))
        .collect();
    let total_pq_bytes: u64 = file_specs.iter().map(|(_, b)| *b).sum();

    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(None);
    let seq = 1;
    let location = local_file_uri(dir);

    let bundle = build_iceberg_v2_bundle(
        &location,
        table_name,
        schema,
        last_column_id,
        &file_specs,
        snapshot_id,
        seq,
        ts_ms,
    );

    let data_paths: Vec<PathBuf> = bundle.data_rels.iter().map(|rel| dir.join(rel)).collect();
    let manifest_path = dir.join(&bundle.manifest_rel);
    let manifest_list_path = dir.join(&bundle.manifest_list_rel);
    let metadata_path = dir.join(&bundle.metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    let mut artifacts: Vec<(&Path, &[u8])> = Vec::with_capacity(data_paths.len() + 2);
    for (p, (_, bytes)) in data_paths.iter().zip(pq_chunks.iter()) {
        artifacts.push((p.as_path(), bytes.as_slice()));
    }
    artifacts.push((manifest_path.as_path(), bundle.manifest_avro.as_slice()));
    artifacts.push((
        manifest_list_path.as_path(),
        bundle.manifest_list_avro.as_slice(),
    ));

    commit_local_snapshot(
        &metadata_path,
        bundle.metadata_json.as_bytes(),
        &version_hint,
        seq,
        artifacts,
    )?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: seq,
        data_file_path: data_paths[0].to_string_lossy().into_owned(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        rows_exported: rows.len(),
        parquet_bytes: total_pq_bytes,
    })
}

/// Export query results directly to an S3/GCS/MinIO `ObjectStore` in **Apache Iceberg Format v2**!
pub fn export_iceberg_v2_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    append_iceberg_v2_data_object_store(store, prefix, table_name, columns, rows)
}

fn create_iceberg_v2_object_store(
    store: &Arc<dyn ObjectStore>,
    table_prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
    allow_multi_file: bool,
) -> Result<IcebergSnapshotReport> {
    let meta_dir = format!("{table_prefix}/metadata");
    if !crate::cluster::apply_level::legacy_lake_reader_active()
        && let Some(existing) = list_object_store_latest_metadata_name(store, &meta_dir)?
    {
        return Err(commit_conflict(&format!("{meta_dir}/{existing}")));
    }
    let (schema, last_column_id) =
        new_data_schema(columns, rows, use_builtin_span_hints, !allow_multi_file)?;
    let pq_chunks = encode_iceberg_data_chunks(&schema, columns, rows, allow_multi_file)?;
    let file_specs: Vec<(usize, u64)> = pq_chunks
        .iter()
        .map(|(rc, b)| (*rc, b.len() as u64))
        .collect();
    let total_pq_bytes: u64 = file_specs.iter().map(|(_, b)| *b).sum();
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(None);

    let hint_key = format!("{table_prefix}/metadata/version-hint.text");
    let seq = 1;
    let location = store_uri(store, table_prefix)?;
    let bundle = build_iceberg_v2_bundle(
        &location,
        table_name,
        schema,
        last_column_id,
        &file_specs,
        snapshot_id,
        seq,
        ts_ms,
    );

    let data_keys: Vec<String> = bundle
        .data_rels
        .iter()
        .map(|rel| format!("{table_prefix}/{rel}"))
        .collect();
    let manifest_key = format!("{table_prefix}/{}", bundle.manifest_rel);
    let manifest_list_key = format!("{table_prefix}/{}", bundle.manifest_list_rel);
    let metadata_key = format!("{table_prefix}/{}", bundle.metadata_rel);

    let mut artifacts: Vec<(&str, &[u8])> = Vec::with_capacity(data_keys.len() + 2);
    for (k, (_, bytes)) in data_keys.iter().zip(pq_chunks.iter()) {
        artifacts.push((k.as_str(), bytes.as_slice()));
    }
    artifacts.push((manifest_key.as_str(), bundle.manifest_avro.as_slice()));
    artifacts.push((
        manifest_list_key.as_str(),
        bundle.manifest_list_avro.as_slice(),
    ));

    commit_object_snapshot(
        store,
        &metadata_key,
        bundle.metadata_json.as_bytes(),
        &hint_key,
        seq,
        artifacts,
    )?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: seq,
        data_file_path: data_keys[0].clone(),
        manifest_path: manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        rows_exported: rows.len(),
        parquet_bytes: total_pq_bytes,
    })
}

fn store_uri(store: &Arc<dyn ObjectStore>, key: &str) -> Result<String> {
    Ok(match store.uri_root()? {
        Some(root) if root.ends_with('/') => format!("{root}{key}"),
        Some(root) => format!("{root}/{key}"),
        None => format!("s3://{key}"),
    })
}

fn existing_store_location(
    store: &Arc<dyn ObjectStore>,
    table_prefix: &str,
    meta: &JsonValue,
) -> Result<String> {
    let location = store_uri(store, table_prefix)?;
    if let Some(existing) = meta.get("location").and_then(JsonValue::as_str)
        && existing.trim_end_matches('/') != location
    {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg location '{existing}' differs from store location '{location}'. \
             Read legacy bucket-less tables with an IncludeBucket mount and export to a new prefix"
        )));
    }
    Ok(location)
}

// =============================================================================
// Iceberg v2 Incremental Data Append + Position Deletes (content=1) & Equality Deletes (content=2)
// =============================================================================

const MAX_ICEBERG_ARTIFACT_READ_BYTES: u64 = 64 * 1024 * 1024;

/// Returns `true` when an Iceberg metadata filename uses gzip compression
/// (`<stem>.gz.metadata.json`, written when `write.metadata.compression-codec=gzip`).
pub(crate) fn is_gzip_metadata_filename(name: &str) -> bool {
    name.ends_with(".gz.metadata.json")
}

fn is_known_compression_codec_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "gz" | "gzip"
            | "zst"
            | "zstd"
            | "bz2"
            | "bzip2"
            | "lz4"
            | "xz"
            | "snappy"
            | "br"
            | "deflate"
            | "zlib"
            | "lzo"
            | "lzma"
    )
}

fn is_v_or_uuid_versioned_stem(base: &str) -> bool {
    if let Some(rest) = base.strip_prefix('v')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let Some((prefix, rest)) = base.split_once('-')
        && !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && is_uuid_like(rest)
    {
        return true;
    }
    false
}

/// Split an Iceberg metadata filename or path into `(base_stem, Option<compression_codec>)`.
/// Below [`LEVEL_ICEBERG_GZIP_METADATA`] during replicated apply, compression suffixes are not
/// stripped so metadata selection and errors match `v1.13.2` identically.
fn split_metadata_stem_and_codec(name: &str) -> Option<(&str, Option<&str>)> {
    let base_name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let stem = base_name.strip_suffix(".metadata.json")?;
    if crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active() {
        return Some((stem, None));
    }
    if let Some((base, ext)) = stem.rsplit_once('.')
        && !base.is_empty()
        && !ext.is_empty()
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        && (is_known_compression_codec_ext(ext) || is_v_or_uuid_versioned_stem(base))
    {
        return Some((base, Some(ext)));
    }
    Some((stem, None))
}

fn strip_metadata_json_suffix(name: &str) -> Option<&str> {
    split_metadata_stem_and_codec(name).map(|(stem, _)| stem)
}

fn gzip_sibling_metadata_name(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".metadata.json")?;
    if stem.ends_with(".gz") {
        None
    } else {
        Some(format!("{stem}.gz.metadata.json"))
    }
}

/// Decode raw Iceberg metadata file bytes, transparently gunzip-decompressing `.gz.metadata.json`
/// payloads within `max_decompressed_bytes` and returning a clear error for any other compressed
/// metadata codec (such as `.zst.metadata.json`). During replicated apply below
/// [`LEVEL_ICEBERG_GZIP_METADATA`], choice and errors are exactly those of `v1.13.2`.
pub(crate) fn decode_iceberg_metadata_bytes<'a>(
    meta_name: &str,
    raw: &'a [u8],
    max_decompressed_bytes: u64,
) -> Result<std::borrow::Cow<'a, [u8]>> {
    if crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active() {
        return Ok(std::borrow::Cow::Borrowed(raw));
    }
    let Some((_, Some(codec))) = split_metadata_stem_and_codec(meta_name) else {
        return Ok(std::borrow::Cow::Borrowed(raw));
    };
    if codec != "gz" {
        return Err(DbError::Corruption(format!(
            "compressed metadata is not supported for '{meta_name}' (codec '.{codec}')"
        )));
    }
    if raw.len() < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
        return Err(DbError::Corruption(format!(
            "Iceberg gzip metadata '{meta_name}' is missing a valid gzip header"
        )));
    }
    use std::io::Read as _;
    let decoder = flate2::read::MultiGzDecoder::new(raw);
    let mut out = Vec::new();
    decoder
        .take(max_decompressed_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| DbError::Corruption(format!("Iceberg gzip metadata decode error: {e}")))?;
    if (out.len() as u64) > max_decompressed_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "decompressed Iceberg metadata '{meta_name}' exceeds {max_decompressed_bytes} byte limit"
        )));
    }
    Ok(std::borrow::Cow::Owned(out))
}

// The metadata file version can advance without a new snapshot sequence,
// e.g. a metadata-only change or a branch/tag update.
pub(crate) fn metadata_file_version(name: &str) -> Option<i64> {
    let stem = strip_metadata_json_suffix(name)?.strip_prefix('v')?;
    let numeric = stem.split_once("-ref-").map_or(stem, |(v, _)| v);
    numeric.parse::<i64>().ok().filter(|v| *v >= 0)
}

fn is_uuid_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() == 36 {
        return b[8] == b'-'
            && b[13] == b'-'
            && b[18] == b'-'
            && b[23] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit());
    }
    b.len() == 32 && b.iter().all(|c| c.is_ascii_hexdigit())
}

fn parse_uuid_metadata_version(name: &str) -> Option<i64> {
    let stem = strip_metadata_json_suffix(name)?;
    let (prefix, rest) = stem.split_once('-')?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !is_uuid_like(rest) {
        return None;
    }
    prefix.parse::<i64>().ok().filter(|v| *v >= 0)
}

/// Exact `v1.13.2` metadata filename selection used during replicated apply below
/// [`LEVEL_ICEBERG_GZIP_METADATA`]: choose the highest `N` where the entire text between `v` and
/// `.metadata.json` parses as `i64` (ignoring `.gz` and UUID-numbered filenames), else take the
/// last `.metadata.json` filename in lexical order.
fn v1132_metadata_filename(names: impl IntoIterator<Item = String>) -> Option<String> {
    let mut best_num: Option<(i64, String)> = None;
    let mut best_lex: Option<String> = None;

    for fname in names {
        if fname.is_empty() || fname.starts_with('.') || !fname.ends_with(".metadata.json") {
            continue;
        }
        if let Some(num) = fname
            .strip_prefix('v')
            .and_then(|s| s.strip_suffix(".metadata.json"))
            .and_then(|s| s.parse::<i64>().ok())
        {
            if best_num
                .as_ref()
                .is_none_or(|(b_num, b_name)| num > *b_num || (num == *b_num && fname < *b_name))
            {
                best_num = Some((num, fname));
            }
        } else if best_lex.as_ref().is_none_or(|b| fname > *b) {
            best_lex = Some(fname);
        }
    }

    best_num.map(|(_, n)| n).or(best_lex)
}

pub(crate) fn pick_latest_metadata_filename(
    names: impl IntoIterator<Item = String>,
) -> Option<String> {
    if crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active() {
        return v1132_metadata_filename(names);
    }
    let mut best_num: Option<(i64, bool, String)> = None;
    let mut best_lex: Option<String> = None;

    for fname in names {
        if fname.is_empty() || fname.starts_with('.') || !fname.ends_with(".metadata.json") {
            continue;
        }
        let parsed = metadata_file_version(&fname)
            .map(|num| (num, true))
            .or_else(|| parse_uuid_metadata_version(&fname).map(|num| (num, false)));
        if let Some((num, is_v)) = parsed {
            if best_num.as_ref().is_none_or(|(b_num, b_is_v, b_name)| {
                num > *b_num
                    || (num == *b_num
                        && ((is_v && !*b_is_v) || (is_v == *b_is_v && fname > *b_name)))
            }) {
                best_num = Some((num, is_v, fname));
            }
        } else if best_lex.as_ref().is_none_or(|b| fname > *b) {
            best_lex = Some(fname);
        }
    }

    best_num.map(|(_, _, n)| n).or(best_lex)
}

fn list_local_latest_metadata_name(meta_dir: &Path) -> Result<Option<String>> {
    if crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active() {
        return Ok(None);
    }
    if !meta_dir.try_exists()? {
        return Ok(None);
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(meta_dir).map_err(DbError::Io)? {
        let entry = entry.map_err(DbError::Io)?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || !fname.ends_with(".metadata.json") {
            continue;
        }
        let md = fs::symlink_metadata(entry.path()).map_err(DbError::Io)?;
        if md.file_type().is_symlink() {
            return Err(DbError::PermissionDenied(format!(
                "refusing symlinked Iceberg metadata file '{}'",
                entry.path().display()
            )));
        }
        if md.is_file() {
            names.push(fname);
        }
    }
    Ok(pick_latest_metadata_filename(names))
}

fn list_object_store_latest_metadata_name(
    store: &Arc<dyn ObjectStore>,
    meta_dir: &str,
) -> Result<Option<String>> {
    if crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active() {
        return Ok(None);
    }
    let trimmed_dir = meta_dir.trim_matches('/');
    let prefix = format!("{trimmed_dir}/");
    let keys = store.list(&prefix)?;
    let mut names = Vec::new();
    for k in keys {
        let clean = k.trim_start_matches('/');
        let Some(fname) = clean.strip_prefix(&prefix) else {
            continue;
        };
        if fname.is_empty() || fname.contains('/') || !fname.ends_with(".metadata.json") {
            continue;
        }
        names.push(fname.to_string());
    }
    Ok(pick_latest_metadata_filename(names))
}

fn next_metadata_version(name: &Path, sequence: i64) -> Result<i64> {
    let Some(fname) = name.file_name().and_then(|n| n.to_str()) else {
        return Ok(sequence);
    };
    if let Some(previous) = metadata_file_version(fname) {
        return previous
            .checked_add(1)
            .ok_or_else(|| DbError::Corruption("Iceberg metadata version overflow".into()));
    }
    if !crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active()
        && let Some(previous) = parse_uuid_metadata_version(fname)
    {
        let next = previous
            .checked_add(1)
            .ok_or_else(|| DbError::Corruption("Iceberg metadata version overflow".into()))?;
        return Ok(sequence.max(next));
    }
    Ok(sequence)
}

/// The version hint is advisory. An immutable numbered file commits a version
/// even if the writer crashes before moving the hint. Probe consecutive files
/// from the hint, or from the first export when the hint is absent or dangling.
/// Explicit metadata-file reads bypass discovery and remain pinned.
pub(crate) fn latest_iceberg_metadata_name(
    hint: Option<&str>,
    mut exists: impl FnMut(&str) -> Result<bool>,
) -> Result<Option<String>> {
    let probe_gzip = !crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active();
    let mut selected = None;
    if let Some(h) = hint.map(str::trim)
        && !h.is_empty()
        && !h.contains('/')
        && !h.contains('\\')
        && !h.contains("..")
    {
        if let Ok(version) = h.parse::<i64>() {
            let plain = format!("v{version}.metadata.json");
            let gzip = format!("v{version}.gz.metadata.json");
            if exists(&plain)? {
                selected = Some(plain);
            } else if probe_gzip && exists(&gzip)? {
                selected = Some(gzip);
            }
        } else if h.ends_with(".metadata.json") {
            if exists(h)? {
                selected = Some(h.to_owned());
            }
        } else {
            let plain = format!("{h}.metadata.json");
            let gzip = format!("{h}.gz.metadata.json");
            if exists(&plain)? {
                selected = Some(plain);
            } else if probe_gzip && exists(&gzip)? {
                selected = Some(gzip);
            }
        }
    }
    let mut name = if let Some(name) = selected {
        name
    } else if exists("v1.metadata.json")? {
        "v1.metadata.json".to_owned()
    } else if probe_gzip && exists("v1.gz.metadata.json")? {
        "v1.gz.metadata.json".to_owned()
    } else if exists("v0.metadata.json")? {
        "v0.metadata.json".to_owned()
    } else if probe_gzip && exists("v0.gz.metadata.json")? {
        "v0.gz.metadata.json".to_owned()
    } else {
        return Ok(None);
    };
    if let Some(mut version) = metadata_file_version(&name) {
        while let Some(next) = version.checked_add(1) {
            let plain = format!("v{next}.metadata.json");
            let gzip = format!("v{next}.gz.metadata.json");
            let candidate = if exists(&plain)? {
                plain
            } else if probe_gzip && exists(&gzip)? {
                gzip
            } else {
                break;
            };
            name = candidate;
            version = next;
        }
    }
    Ok(Some(name))
}

fn resolve_local_latest_metadata_path_with_mode(
    meta_dir: &Path,
    list_uuid_meta: bool,
) -> Result<Option<PathBuf>> {
    let hint_path = meta_dir.join("version-hint.text");
    let hint = if hint_path.try_exists()? {
        Some(read_file_bounded_nofollow(&hint_path, 4096)?)
    } else {
        None
    };
    let file = resolve_writer_metadata(hint.as_deref(), |name| {
        Ok(meta_dir.join(name).try_exists()?)
    })?;
    if let Some(name) = file {
        return Ok(Some(meta_dir.join(name)));
    }
    if !list_uuid_meta {
        return Ok(None);
    }
    Ok(list_local_latest_metadata_name(meta_dir)?.map(|name| meta_dir.join(name)))
}

fn resolve_local_latest_metadata_path(meta_dir: &Path) -> Result<Option<PathBuf>> {
    resolve_local_latest_metadata_path_with_mode(
        meta_dir,
        !crate::cluster::apply_level::legacy_lake_reader_active(),
    )
}

fn resolve_object_store_latest_metadata_key_with_mode(
    store: &Arc<dyn ObjectStore>,
    table_prefix: &str,
    list_uuid_meta: bool,
) -> Result<Option<String>> {
    let dir = format!("{table_prefix}/metadata");
    let hint_key = format!("{dir}/version-hint.text");
    let hint = if store.exists(&hint_key)? {
        Some(store.get_bounded(&hint_key, 4096)?)
    } else {
        None
    };
    let file = resolve_writer_metadata(hint.as_deref(), |name| {
        store.exists(&format!("{dir}/{name}"))
    })?;
    if let Some(name) = file {
        return Ok(Some(format!("{dir}/{name}")));
    }
    if !list_uuid_meta {
        return Ok(None);
    }
    Ok(list_object_store_latest_metadata_name(store, &dir)?.map(|name| format!("{dir}/{name}")))
}

fn resolve_object_store_latest_metadata_key(
    store: &Arc<dyn ObjectStore>,
    table_prefix: &str,
) -> Result<Option<String>> {
    resolve_object_store_latest_metadata_key_with_mode(
        store,
        table_prefix,
        !crate::cluster::apply_level::legacy_lake_reader_active(),
    )
}

fn resolve_writer_metadata(
    hint: Option<&[u8]>,
    exists: impl FnMut(&str) -> Result<bool>,
) -> Result<Option<String>> {
    let hint = hint
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|e| DbError::Corruption(format!("version-hint.text UTF-8 error: {e}")))?;
    let file = latest_iceberg_metadata_name(hint, exists)?;
    if hint.is_some() && file.is_none() {
        return Err(DbError::Corruption(
            "Iceberg version hint has no matching metadata".into(),
        ));
    }
    Ok(file)
}

fn parse_existing_metadata(meta_name: &str, bytes: &[u8]) -> Result<JsonValue> {
    if !crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active() {
        let base_name = meta_name.rsplit(['/', '\\']).next().unwrap_or(meta_name);
        if is_gzip_metadata_filename(base_name) && metadata_file_version(base_name).is_some() {
            return Err(DbError::InvalidArgument(format!(
                "refusing Iceberg export into gzip-compressed versioned metadata table '{base_name}': writing an uncompressed vN.metadata.json would not serialize with concurrent compressed writers"
            )));
        }
    }
    let decoded =
        decode_iceberg_metadata_bytes(meta_name, bytes, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let text = std::str::from_utf8(&decoded)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata UTF-8 error: {e}")))?;
    json::parse(text).map_err(|e| DbError::Corruption(format!("invalid Iceberg metadata: {e}")))
}

fn decode_manifest_list_entries_from_avro(bytes: &[u8]) -> Result<Vec<IcebergManifestListEntrySpec>> {
    let ocf = decode_avro_ocf(bytes, 64 * 1024 * 1024)?;
    let mut out = Vec::with_capacity(ocf.records.len());
    for rec in &ocf.records {
        let manifest_path = rec
            .get("manifest_path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("manifest-list record missing manifest_path".into()))?
            .to_string();
        out.push(IcebergManifestListEntrySpec {
            manifest_path,
            manifest_length: rec
                .get("manifest_length")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            partition_spec_id: rec
                .get("partition_spec_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            content: rec.get("content").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
            sequence_number: rec
                .get("sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            min_sequence_number: rec
                .get("min_sequence_number")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            added_snapshot_id: rec
                .get("added_snapshot_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            added_files_count: rec
                .get("added_files_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            existing_files_count: rec
                .get("existing_files_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            deleted_files_count: rec
                .get("deleted_files_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            added_rows_count: rec
                .get("added_rows_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            existing_rows_count: rec
                .get("existing_rows_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            deleted_rows_count: rec
                .get("deleted_rows_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
        });
    }
    Ok(out)
}

type IcebergSchemaFieldSpec = (i32, String, String);

fn current_schema(metadata: &JsonValue) -> Result<&JsonValue> {
    let cur_id = metadata
        .get("current-schema-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let schemas = metadata
        .get("schemas")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::Corruption("Iceberg metadata missing 'schemas' array".into()))?;
    schemas.iter()
        .find(|s| s.get("schema-id").and_then(|v| v.as_i64()) == Some(cur_id))
        .ok_or_else(|| DbError::Corruption("Iceberg metadata missing current schema".into()))
}

fn current_schema_json_and_fields(
    metadata: &JsonValue,
) -> Result<(String, Vec<IcebergSchemaFieldSpec>)> {
    let chosen = current_schema(metadata)?;
    let mut cols = Vec::new();
    if let Some(fields) = chosen.get("fields").and_then(|v| v.as_array()) {
        for f in fields {
            let id = f.get("id").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let name = f
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            // List fields cannot be used as primitive equality keys.
            let Some(ftype) = f.get("type").and_then(JsonValue::as_str).map(str::to_owned) else {
                continue;
            };
            if id > 0 && !name.is_empty() {
                cols.push((id, name, ftype));
            }
        }
    }
    Ok((chosen.to_canonical_string(), cols))
}

fn summary_u64(snap: Option<&JsonValue>, key: &str) -> u64 {
    snap.and_then(|s| s.get("summary"))
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn extract_current_snapshot(metadata: &JsonValue) -> Option<(i64, &JsonValue)> {
    let snap_id = metadata
        .get("current-snapshot-id")
        .and_then(|v| v.as_i64())
        .filter(|&id| id > 0)?;
    let snaps = metadata.get("snapshots")?.as_array()?;
    let snap = snaps
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(snap_id))?;
    Some((snap_id, snap))
}

fn current_manifest_list(meta: &JsonValue) -> Result<(i64, &JsonValue, &str)> {
    let (id, snap) = extract_current_snapshot(meta).ok_or_else(|| {
        DbError::Corruption("existing Iceberg table has no current snapshot".into())
    })?;
    let uri = snap.get("manifest-list").and_then(JsonValue::as_str).ok_or_else(|| {
        DbError::Corruption("current Iceberg snapshot has no manifest list".into())
    })?;
    Ok((id, snap, uri))
}

/// `file://` URI for the local absolute path `path`.
///
/// On every target except Windows this is `file://` followed by the path, exactly as earlier
/// releases wrote it (`file:///data/t`), so existing tables and the `table-uuid` derived from
/// their location are unchanged. On Windows the drive path `C:\data\t` becomes
/// `file:///C:/data/t`, as RFC 8089 specifies: an empty authority, a `/` before the drive and
/// forward slashes. The verbatim prefix that `fs::canonicalize` adds (`\\?\C:\data\t`) is
/// dropped first. Any other Windows path (a UNC share or a device path) keeps its own form
/// after `file://`; every reader refuses it, as they accept only a drive after the `/`.
pub fn local_file_uri(path: &Path) -> String {
    #[cfg(not(windows))]
    {
        format!("file://{}", path.display())
    }
    #[cfg(windows)]
    {
        let lossy = path.to_string_lossy();
        let text: &str = match lossy.strip_prefix(r"\\?\") {
            Some(rest) if windows_drive_absolute(rest) => rest,
            _ => &lossy,
        };
        let slashed = text.replace('\\', "/");
        if windows_drive_absolute(&slashed) {
            format!("file:///{slashed}")
        } else {
            format!("file://{slashed}")
        }
    }
}

/// Local path named by the path part of a `file://` URI: the text after `file://` (or
/// `file://localhost`), which starts with `/`.
///
/// On every target except Windows that text is the local path, unchanged. On Windows
/// `/C:/data/t` names the drive path `C:/data/t`. Any other text is returned unchanged; the
/// caller must not open a network share or device path from untrusted input, and must keep
/// everything else inside its allowed directory.
pub(crate) fn file_uri_local_path(uri_path: &str) -> &str {
    #[cfg(windows)]
    if let Some(rest) = uri_path.strip_prefix('/')
        && windows_drive_absolute(rest)
    {
        return rest;
    }
    uri_path
}

/// Windows: `s` starts with a drive letter, `:` and a separator (`C:\` or `C:/`).
#[cfg(windows)]
fn windows_drive_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

/// Windows: `true` when `path` names a network share or a device rather than a file on a
/// drive: `\\server\share\...`, `\\?\UNC\...`, `\\.\...`, and `\\?\` paths without a drive.
/// Opening such a path can connect to another host, so local artifact checks refuse it before
/// any filesystem call. Drive paths, verbatim drive paths (`\\?\C:\`, as `fs::canonicalize`
/// returns them) and paths without a prefix return `false`.
#[cfg(windows)]
pub(crate) fn windows_network_or_device_path(path: &Path) -> bool {
    use std::path::Prefix;
    matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    )
}

/// Form check for a local Iceberg artifact path on Windows, where backslashes are separators.
///
/// Accepted: a relative path, or an absolute drive path (`C:\t\f`, `C:/t/f`, or the verbatim
/// `\\?\C:\t\f`). Rejected: network shares and device paths, a drive without a root (`C:f`,
/// relative to that drive's current directory), a root without a drive (`\t\f`), and a `:`
/// after the drive (an NTFS alternate data stream). The caller then rejects `..` and keeps the
/// canonical path inside the table directory, as on every other target.
#[cfg(windows)]
fn check_windows_artifact_path_form(raw: &str) -> std::result::Result<(), &'static str> {
    let path = Path::new(raw);
    if windows_network_or_device_path(path) {
        return Err("a network share or device path");
    }
    let mut comps = path.components();
    let rest_start = match comps.next() {
        Some(Component::Prefix(prefix)) => {
            if comps.next() != Some(Component::RootDir) {
                return Err("a drive-relative path");
            }
            prefix.as_os_str().len()
        }
        Some(Component::RootDir) => return Err("a path rooted without a drive"),
        _ => 0,
    };
    if raw[rest_start..].contains(':') {
        return Err("an NTFS alternate data stream");
    }
    Ok(())
}

/// Strictly resolve a local Iceberg artifact URI inside canonical `table_dir`, rejecting `..`,
/// symlinks (leaf or intermediate inside `table_dir`), non-`file://` schemes, and oversized files
/// via bounded `O_NOFOLLOW` read.
fn read_local_iceberg_artifact_bounded(
    uri: &str,
    table_dir: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(
            "Iceberg local artifact URI is empty or contains control characters".into(),
        ));
    }
    let raw_local: &str = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("file") {
            return Err(DbError::InvalidArgument(format!(
                "local Iceberg table cannot reference non-file URI scheme '{scheme}://'"
            )));
        }
        if rest.len() >= 10
            && rest[..9].eq_ignore_ascii_case("localhost")
            && rest.as_bytes().get(9) == Some(&b'/')
        {
            &rest[9..]
        } else if rest.starts_with('/') {
            rest
        } else {
            return Err(DbError::InvalidArgument(format!(
                "local Iceberg file:// URI must have an empty or localhost authority: '{trimmed}'"
            )));
        }
    } else {
        let low = trimmed.to_ascii_lowercase();
        for blocked in ["file:", "http:", "https:", "s3:", "gs:", "ftp:"] {
            if low.starts_with(blocked) {
                return Err(DbError::InvalidArgument(format!(
                    "unsafe Iceberg local artifact URI '{trimmed}'"
                )));
            }
        }
        trimmed
    };
    // A backslash is a path separator on Windows only; there the form of the path is checked
    // instead, after `/C:/...` from a URI is turned into the drive path `C:/...`.
    #[cfg(not(windows))]
    if raw_local.contains('\\') {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg local artifact path cannot contain backslashes: '{trimmed}'"
        )));
    }
    #[cfg(windows)]
    let raw_local = file_uri_local_path(raw_local);
    #[cfg(windows)]
    check_windows_artifact_path_form(raw_local).map_err(|what| {
        DbError::InvalidArgument(format!(
            "Iceberg local artifact path cannot be {what}: '{trimmed}'"
        ))
    })?;
    let rel_or_abs = Path::new(raw_local);
    for comp in rel_or_abs.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg local artifact path cannot contain '..' traversal: '{trimmed}'"
            )));
        }
    }

    let root_md = fs::symlink_metadata(table_dir).map_err(DbError::Io)?;
    if root_md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg table directory '{}'",
            table_dir.display()
        )));
    }
    let canon_root = fs::canonicalize(table_dir).map_err(DbError::Io)?;
    let candidate = if rel_or_abs.is_absolute() {
        rel_or_abs.to_path_buf()
    } else {
        canon_root.join(rel_or_abs)
    };

    // Inspect leaf directly before canonicalizing so symlinks are rejected even when pointing inside `table_dir`.
    let leaf_md = fs::symlink_metadata(&candidate).map_err(DbError::Io)?;
    if leaf_md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg artifact '{}'",
            candidate.display()
        )));
    }
    // Check intermediate directory components under `table_dir` / `canon_root` for symlinks as well.
    let suffix_opt = candidate
        .strip_prefix(&canon_root)
        .ok()
        .map(|s| (canon_root.as_path(), s))
        .or_else(|| candidate.strip_prefix(table_dir).ok().map(|s| (table_dir, s)));
    if let Some((base, suffix)) = suffix_opt {
        let mut walk = base.to_path_buf();
        for comp in suffix.components() {
            walk.push(comp);
            let md = fs::symlink_metadata(&walk).map_err(DbError::Io)?;
            if md.file_type().is_symlink() {
                return Err(DbError::InvalidArgument(format!(
                    "refusing symlinked Iceberg artifact path component '{}'",
                    walk.display()
                )));
            }
        }
    }

    let canon_target = fs::canonicalize(&candidate).map_err(DbError::Io)?;
    if !canon_target.starts_with(&canon_root) {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg local artifact '{}' escapes table directory '{}'",
            trimmed,
            canon_root.display()
        )));
    }
    read_file_bounded_nofollow(&canon_target, max_bytes)
}

fn resolve_store_artifact_key(uri: &str, table_prefix: &str, location: &str) -> Result<String> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(
            "Iceberg remote artifact URI is empty or contains control characters".into(),
        ));
    }
    let clean_pfx = table_prefix
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/");
    let key = if trimmed.contains("://") {
        let suffix = trimmed.strip_prefix(&format!("{location}/")).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "Iceberg artifact '{trimmed}' is outside table location '{location}'"
            ))
        })?;
        if suffix.contains('\\') || suffix.split('/').any(|s| s == "..") {
            return Err(DbError::InvalidArgument(format!(
                "unsafe remote Iceberg artifact URI '{trimmed}'"
            )));
        }
        format!("{clean_pfx}/{suffix}")
    } else {
        if trimmed.contains('\\') || trimmed.split('/').any(|s| s == "..") {
            return Err(DbError::InvalidArgument(format!(
                "unsafe remote Iceberg artifact path '{trimmed}'"
            )));
        }
        let rel = trimmed
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect::<Vec<_>>()
            .join("/");
        if clean_pfx.is_empty() || rel == clean_pfx || rel.starts_with(&format!("{clean_pfx}/")) {
            rel
        } else {
            format!("{clean_pfx}/{rel}")
        }
    };
    if key.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "empty remote Iceberg artifact key in '{trimmed}'"
        )));
    }
    if !clean_pfx.is_empty() && key != clean_pfx && !key.starts_with(&format!("{clean_pfx}/")) {
        return Err(DbError::InvalidArgument(format!(
            "remote Iceberg artifact '{key}' escapes table prefix '{clean_pfx}'"
        )));
    }
    Ok(key)
}

#[allow(clippy::too_many_arguments)]
fn build_incremental_metadata(
    existing_meta: &JsonValue,
    prev_meta_location: &str,
    new_snapshot_id: i64,
    new_seq: i64,
    ts_ms: i64,
    manifest_list_uri: String,
    summary: BTreeMap<String, JsonValue>,
) -> Result<String> {
    let JsonValue::Object(mut meta) = existing_meta.clone() else {
        return Err(DbError::Corruption(
            "existing Iceberg metadata root is not a JSON object".into(),
        ));
    };
    let prev_snap_id = meta
        .get("current-snapshot-id")
        .and_then(|v| v.as_i64())
        .filter(|&id| id > 0);
    let prev_updated_ms = meta
        .get("last-updated-ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let cur_schema_id = meta
        .get("current-schema-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);

    let mut snap = BTreeMap::new();
    snap.insert("sequence-number".into(), JsonValue::Int(new_seq));
    snap.insert("snapshot-id".into(), JsonValue::Int(new_snapshot_id));
    if let Some(pid) = prev_snap_id {
        snap.insert("parent-snapshot-id".into(), JsonValue::Int(pid));
    }
    snap.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
    snap.insert("summary".into(), JsonValue::Object(summary));
    snap.insert("manifest-list".into(), JsonValue::String(manifest_list_uri));
    snap.insert("schema-id".into(), JsonValue::Int(cur_schema_id));

    let mut snapshots = meta
        .get("snapshots")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    snapshots.push(JsonValue::Object(snap));
    meta.insert("snapshots".into(), JsonValue::Array(snapshots));

    let mut snap_log = meta
        .get("snapshot-log")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let mut log_entry = BTreeMap::new();
    log_entry.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
    log_entry.insert("snapshot-id".into(), JsonValue::Int(new_snapshot_id));
    snap_log.push(JsonValue::Object(log_entry));
    meta.insert("snapshot-log".into(), JsonValue::Array(snap_log));

    let mut meta_log = meta
        .get("metadata-log")
        .and_then(|v| v.as_array())
        .map(<[JsonValue]>::to_vec)
        .unwrap_or_default();
    let mut prev_meta_entry = BTreeMap::new();
    prev_meta_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
    prev_meta_entry.insert(
        "metadata-file".into(),
        JsonValue::String(prev_meta_location.to_string()),
    );
    meta_log.push(JsonValue::Object(prev_meta_entry));
    meta.insert("metadata-log".into(), JsonValue::Array(meta_log));

    let mut refs = meta
        .get("refs")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let mut main_ref = BTreeMap::new();
    main_ref.insert("snapshot-id".into(), JsonValue::Int(new_snapshot_id));
    main_ref.insert("type".into(), JsonValue::String("branch".into()));
    refs.insert("main".into(), JsonValue::Object(main_ref));
    meta.insert("refs".into(), JsonValue::Object(refs));

    meta.insert("format-version".into(), JsonValue::Int(2));
    meta.insert("last-sequence-number".into(), JsonValue::Int(new_seq));
    meta.insert("last-updated-ms".into(), JsonValue::Int(ts_ms));
    meta.insert("current-snapshot-id".into(), JsonValue::Int(new_snapshot_id));

    Ok(JsonValue::Object(meta).to_canonical_string())
}

/// Append a new Parquet data file as an incremental **Apache Iceberg Format v2** snapshot on the
/// local filesystem, preserving ALL prior snapshots, data manifests, and delete manifests!
///
/// If `table_dir` does not yet contain an Iceberg table, creates the initial v1 snapshot.
pub fn append_iceberg_v2_data_local(
    table_dir: impl AsRef<Path>,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    append_iceberg_v2_data_local_impl(table_dir, table_name, columns, rows, false, false)
}

pub(crate) fn append_iceberg_v2_scheduled_local(
    table_dir: impl AsRef<Path>,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
) -> Result<IcebergSnapshotReport> {
    append_iceberg_v2_data_local_impl(
        table_dir,
        table_name,
        columns,
        rows,
        use_builtin_span_hints,
        true,
    )
}

fn append_iceberg_v2_data_local_impl(
    table_dir: impl AsRef<Path>,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
    widen_schema: bool,
) -> Result<IcebergSnapshotReport> {
    let dir = &std::path::absolute(table_dir)?;
    let meta_dir = dir.join("metadata");
    ensure_non_symlink_dir(dir)?;
    ensure_non_symlink_dir(&dir.join("data"))?;
    ensure_non_symlink_dir(&meta_dir)?;
    let Some(prev_meta_path) = resolve_local_latest_metadata_path(&meta_dir)? else {
        return create_iceberg_v2_local(
            dir,
            table_name,
            columns,
            rows,
            use_builtin_span_hints,
            widen_schema,
        );
    };
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_path.to_string_lossy(),
        dir,
        MAX_ICEBERG_ARTIFACT_READ_BYTES,
    )?;
    let mut existing_meta =
        parse_existing_metadata(&prev_meta_path.to_string_lossy(), &prev_meta_bytes)?;
    if widen_schema {
        maybe_widen_schema_for_scheduled_rows(&mut existing_meta, columns, rows)?;
    }
    let schema = current_schema(&existing_meta)?;
    let schema_json_str = schema.to_canonical_string();

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let (parent, prev_snap, ml_uri) = current_manifest_list(&existing_meta)?;
    let prev_snap_id = Some(parent);
    let mut prior_manifests = {
        let ml_bytes = read_local_iceberg_artifact_bounded(
            ml_uri,
            dir,
            MAX_ICEBERG_ARTIFACT_READ_BYTES,
        )?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    };

    let pq_chunks = encode_iceberg_data_chunks(schema, columns, rows, widen_schema)?;
    let total_pq_bytes: u64 = pq_chunks.iter().map(|(_, b)| b.len() as u64).sum();
    let file_count = pq_chunks.len().max(1);
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| local_file_uri(dir));
    let base = location.trim_end_matches('/');

    let data_rels: Vec<String> = if pq_chunks.len() <= 1 {
        vec![format!("data/part-{snapshot_id:016x}-s{new_seq}-zstd.parquet")]
    } else {
        (0..pq_chunks.len())
            .map(|i| format!("data/part-{snapshot_id:016x}-s{new_seq}-p{i:04}-zstd.parquet"))
            .collect()
    };
    let manifest_rel = format!("metadata/manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let version = next_metadata_version(&prev_meta_path, new_seq)?;
    let metadata_rel = format!("metadata/v{version}.metadata.json");

    let manifest_uri = format!("{base}/{manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let manifest_entries: Vec<IcebergManifestEntrySpec> = data_rels
        .iter()
        .zip(pq_chunks.iter())
        .map(|(rel, (rc, bytes))| IcebergManifestEntrySpec {
            status: 1,
            snapshot_id,
            sequence_number: new_seq,
            file_sequence_number: new_seq,
            content: ICEBERG_CONTENT_DATA,
            file_path: format!("{base}/{rel}"),
            record_count: *rc as i64,
            file_size_in_bytes: bytes.len() as i64,
            equality_ids: None,
        })
        .collect();
    let manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        false,
        &manifest_entries,
        format!("manifest:{snapshot_id}:{new_seq}:{}", data_rels[0]).as_bytes(),
    );
    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: manifest_uri,
        manifest_length: manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DATA,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: file_count as i32,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = Some(prev_snap);
    let total_records = summary_u64(prev_snap_obj, "total-records").saturating_add(rows.len() as u64);
    let total_data_files =
        summary_u64(prev_snap_obj, "total-data-files").saturating_add(file_count as u64);
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files");
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("append".into()));
    summary.insert(
        "added-data-files".into(),
        JsonValue::String(file_count.to_string()),
    );
    summary.insert(
        "added-records".into(),
        JsonValue::String(rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(total_pq_bytes.to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &local_file_uri(&prev_meta_path),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let data_paths: Vec<PathBuf> = data_rels.iter().map(|rel| dir.join(rel)).collect();
    let manifest_path = dir.join(&manifest_rel);
    let manifest_list_path = dir.join(&manifest_list_rel);
    let metadata_path = dir.join(&metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    let mut artifacts: Vec<(&Path, &[u8])> = Vec::with_capacity(data_paths.len() + 2);
    for (p, (_, bytes)) in data_paths.iter().zip(pq_chunks.iter()) {
        artifacts.push((p.as_path(), bytes.as_slice()));
    }
    artifacts.push((manifest_path.as_path(), manifest_avro.as_slice()));
    artifacts.push((manifest_list_path.as_path(), manifest_list_avro.as_slice()));

    commit_local_snapshot(
        &metadata_path,
        new_meta_json.as_bytes(),
        &version_hint,
        version,
        artifacts,
    )?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        data_file_path: data_paths[0].to_string_lossy().into_owned(),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        rows_exported: rows.len(),
        parquet_bytes: total_pq_bytes,
    })
}

/// Append a new Parquet data file as an incremental **Apache Iceberg Format v2** snapshot on an
/// `ObjectStore` (`s3://` / `gs://`), preserving all prior snapshots and manifests!
pub fn append_iceberg_v2_data_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
) -> Result<IcebergSnapshotReport> {
    append_iceberg_v2_data_object_store_impl(store, prefix, table_name, columns, rows, false, false)
}

pub(crate) fn append_iceberg_v2_scheduled_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
) -> Result<IcebergSnapshotReport> {
    append_iceberg_v2_data_object_store_impl(
        store,
        prefix,
        table_name,
        columns,
        rows,
        use_builtin_span_hints,
        true,
    )
}

fn append_iceberg_v2_data_object_store_impl(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    use_builtin_span_hints: bool,
    widen_schema: bool,
) -> Result<IcebergSnapshotReport> {
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");
    let Some(prev_meta_key) = resolve_object_store_latest_metadata_key(store, &table_prefix)? else {
        return create_iceberg_v2_object_store(
            store,
            &table_prefix,
            table_name,
            columns,
            rows,
            use_builtin_span_hints,
            widen_schema,
        );
    };
    let prev_meta_bytes = store.get_bounded(&prev_meta_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let mut existing_meta = parse_existing_metadata(&prev_meta_key, &prev_meta_bytes)?;
    let location = existing_store_location(store, &table_prefix, &existing_meta)?;
    if widen_schema {
        maybe_widen_schema_for_scheduled_rows(&mut existing_meta, columns, rows)?;
    }
    let schema = current_schema(&existing_meta)?;
    let schema_json_str = schema.to_canonical_string();

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let (parent, prev_snap, ml_uri) = current_manifest_list(&existing_meta)?;
    let prev_snap_id = Some(parent);
    let mut prior_manifests = {
        let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix, &location)?;
        let ml_bytes = store.get_bounded(&ml_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    };

    let pq_chunks = encode_iceberg_data_chunks(schema, columns, rows, widen_schema)?;
    let total_pq_bytes: u64 = pq_chunks.iter().map(|(_, b)| b.len() as u64).sum();
    let file_count = pq_chunks.len().max(1);
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);
    let base = location.trim_end_matches('/');

    let data_rels: Vec<String> = if pq_chunks.len() <= 1 {
        vec![format!("data/part-{snapshot_id:016x}-s{new_seq}-zstd.parquet")]
    } else {
        (0..pq_chunks.len())
            .map(|i| format!("data/part-{snapshot_id:016x}-s{new_seq}-p{i:04}-zstd.parquet"))
            .collect()
    };
    let manifest_rel = format!("metadata/manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let version = next_metadata_version(Path::new(&prev_meta_key), new_seq)?;
    let metadata_rel = format!("metadata/v{version}.metadata.json");

    let manifest_uri = format!("{base}/{manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let manifest_entries: Vec<IcebergManifestEntrySpec> = data_rels
        .iter()
        .zip(pq_chunks.iter())
        .map(|(rel, (rc, bytes))| IcebergManifestEntrySpec {
            status: 1,
            snapshot_id,
            sequence_number: new_seq,
            file_sequence_number: new_seq,
            content: ICEBERG_CONTENT_DATA,
            file_path: format!("{base}/{rel}"),
            record_count: *rc as i64,
            file_size_in_bytes: bytes.len() as i64,
            equality_ids: None,
        })
        .collect();
    let manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        false,
        &manifest_entries,
        format!("manifest:{snapshot_id}:{new_seq}:{}", data_rels[0]).as_bytes(),
    );
    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: manifest_uri,
        manifest_length: manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DATA,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: file_count as i32,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = Some(prev_snap);
    let total_records = summary_u64(prev_snap_obj, "total-records").saturating_add(rows.len() as u64);
    let total_data_files =
        summary_u64(prev_snap_obj, "total-data-files").saturating_add(file_count as u64);
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files");
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("append".into()));
    summary.insert(
        "added-data-files".into(),
        JsonValue::String(file_count.to_string()),
    );
    summary.insert(
        "added-records".into(),
        JsonValue::String(rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(total_pq_bytes.to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &store_uri(store, &prev_meta_key)?,
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let data_keys: Vec<String> = data_rels
        .iter()
        .map(|rel| format!("{table_prefix}/{rel}"))
        .collect();
    let manifest_key = format!("{table_prefix}/{manifest_rel}");
    let manifest_list_key = format!("{table_prefix}/{manifest_list_rel}");
    let metadata_key = format!("{table_prefix}/{metadata_rel}");

    let mut artifacts: Vec<(&str, &[u8])> = Vec::with_capacity(data_keys.len() + 2);
    for (k, (_, bytes)) in data_keys.iter().zip(pq_chunks.iter()) {
        artifacts.push((k.as_str(), bytes.as_slice()));
    }
    artifacts.push((manifest_key.as_str(), manifest_avro.as_slice()));
    artifacts.push((manifest_list_key.as_str(), manifest_list_avro.as_slice()));

    commit_object_snapshot(
        store,
        &metadata_key,
        new_meta_json.as_bytes(),
        &hint_key,
        version,
        artifacts,
    )?;

    Ok(IcebergSnapshotReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        data_file_path: data_keys[0].clone(),
        manifest_path: manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        rows_exported: rows.len(),
        parquet_bytes: total_pq_bytes,
    })
}

/// Commit a real Apache Iceberg v2 **Position Delete File** (`content = 1`) and Avro Delete
/// Manifest (`content = 1`) snapshot onto a local Iceberg v2 table!
pub fn write_iceberg_v2_position_deletes_local(
    table_dir: impl AsRef<Path>,
    deletes: &[IcebergPositionDelete],
) -> Result<IcebergDeleteReport> {
    if deletes.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot emit empty Iceberg v2 position delete file".into(),
        ));
    }
    let dir = &std::path::absolute(table_dir)?;
    ensure_non_symlink_dir(dir)?;
    let data_dir = dir.join("data");
    let meta_dir = dir.join("metadata");
    ensure_non_symlink_dir(&data_dir)?;
    ensure_non_symlink_dir(&meta_dir)?;

    let prev_meta_path = resolve_local_latest_metadata_path(&meta_dir)?
        .ok_or_else(|| DbError::NotFound("Iceberg delete requires an existing table".into()))?;
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_path.to_string_lossy(),
        dir,
        MAX_ICEBERG_ARTIFACT_READ_BYTES,
    )?;
    let existing_meta =
        parse_existing_metadata(&prev_meta_path.to_string_lossy(), &prev_meta_bytes)?;
    let schema = current_schema(&existing_meta)?;
    let schema_json_str = schema.to_canonical_string();

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let (parent, prev_snap, ml_uri) = current_manifest_list(&existing_meta)?;
    let prev_snap_id = Some(parent);
    let mut prior_manifests = {
        let ml_bytes = read_local_iceberg_artifact_bounded(
            ml_uri,
            dir,
            MAX_ICEBERG_ARTIFACT_READ_BYTES,
        )?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    };

    // Normalize bare local paths to `file://` URIs matching manifest `data_file.file_path`
    let normalized_deletes: Vec<IcebergPositionDelete> = deletes
        .iter()
        .map(|d| {
            let fp = if d.file_path.contains("://") {
                d.file_path.clone()
            } else if d.file_path.starts_with('/') {
                format!("file://{}", d.file_path)
            } else {
                // A relative path, or on Windows a drive path, which `join` keeps whole.
                local_file_uri(&dir.join(&d.file_path))
            };
            IcebergPositionDelete {
                file_path: fp,
                pos: d.pos,
            }
        })
        .collect();

    let pq_bytes = encode_position_delete_parquet_bytes(&normalized_deletes)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| local_file_uri(dir));
    let base = location.trim_end_matches('/');

    let del_rel = format!("data/pos-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let version = next_metadata_version(&prev_meta_path, new_seq)?;
    let metadata_rel = format!("metadata/v{version}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1, // ADDED
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_POSITION_DELETES,
        file_path: del_uri,
        record_count: normalized_deletes.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: None,
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("pos-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: normalized_deletes.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = Some(prev_snap);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes")
        .saturating_add(normalized_deletes.len() as u64);
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-deletes".into(),
        JsonValue::String(normalized_deletes.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(pq_bytes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &local_file_uri(&prev_meta_path),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_path = dir.join(&del_rel);
    let del_manifest_path = dir.join(&del_manifest_rel);
    let manifest_list_path = dir.join(&manifest_list_rel);
    let metadata_path = dir.join(&metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    commit_local_snapshot(
        &metadata_path,
        new_meta_json.as_bytes(),
        &version_hint,
        version,
        [
            (&del_path, &pq_bytes),
            (&del_manifest_path, &del_manifest_avro),
            (&manifest_list_path, &manifest_list_avro),
        ],
    )?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_POSITION_DELETES,
        delete_file_path: del_path.to_string_lossy().into_owned(),
        delete_manifest_path: del_manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        deleted_records: normalized_deletes.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids: Vec::new(),
    })
}

/// Commit a real Apache Iceberg v2 **Position Delete File** (`content = 1`) and Avro Delete
/// Manifest (`content = 1`) snapshot onto an `ObjectStore`-backed Iceberg v2 table!
pub fn write_iceberg_v2_position_deletes_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    deletes: &[IcebergPositionDelete],
) -> Result<IcebergDeleteReport> {
    if deletes.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot emit empty Iceberg v2 position delete file".into(),
        ));
    }
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let prev_meta_key = resolve_object_store_latest_metadata_key(store, &table_prefix)?
        .ok_or_else(|| DbError::NotFound("Iceberg delete requires an existing table".into()))?;
    let prev_meta_bytes = store.get_bounded(&prev_meta_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let existing_meta = parse_existing_metadata(&prev_meta_key, &prev_meta_bytes)?;
    let location = existing_store_location(store, &table_prefix, &existing_meta)?;
    let schema = current_schema(&existing_meta)?;
    let schema_json_str = schema.to_canonical_string();

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let (parent, prev_snap, ml_uri) = current_manifest_list(&existing_meta)?;
    let prev_snap_id = Some(parent);
    let mut prior_manifests = {
        let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix, &location)?;
        let ml_bytes = store.get_bounded(&ml_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    };

    let base = location.trim_end_matches('/');

    let normalized_deletes: Vec<IcebergPositionDelete> = deletes
        .iter()
        .map(|d| {
            let fp = if d.file_path.contains("://") {
                d.file_path.clone()
            } else if let Some(rel) = d.file_path.strip_prefix(&format!("{table_prefix}/")) {
                format!("{base}/{rel}")
            } else {
                format!("{base}/{}", d.file_path.trim_start_matches('/'))
            };
            IcebergPositionDelete {
                file_path: fp,
                pos: d.pos,
            }
        })
        .collect();

    let pq_bytes = encode_position_delete_parquet_bytes(&normalized_deletes)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let del_rel = format!("data/pos-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let version = next_metadata_version(Path::new(&prev_meta_key), new_seq)?;
    let metadata_rel = format!("metadata/v{version}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1,
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_POSITION_DELETES,
        file_path: del_uri,
        record_count: normalized_deletes.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: None,
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("pos-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: normalized_deletes.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = Some(prev_snap);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes")
        .saturating_add(normalized_deletes.len() as u64);
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes");

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-position-deletes".into(),
        JsonValue::String(normalized_deletes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &store_uri(store, &prev_meta_key)?,
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_key = format!("{table_prefix}/{del_rel}");
    let del_manifest_key = format!("{table_prefix}/{del_manifest_rel}");
    let manifest_list_key = format!("{table_prefix}/{manifest_list_rel}");
    let metadata_key = format!("{table_prefix}/{metadata_rel}");
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");

    commit_object_snapshot(
        store,
        &metadata_key,
        new_meta_json.as_bytes(),
        &hint_key,
        version,
        [
            (&del_key, &pq_bytes),
            (&del_manifest_key, &del_manifest_avro),
            (&manifest_list_key, &manifest_list_avro),
        ],
    )?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_POSITION_DELETES,
        delete_file_path: del_key,
        delete_manifest_path: del_manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        deleted_records: normalized_deletes.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids: Vec::new(),
    })
}

/// Commit a real Apache Iceberg v2 **Equality Delete File** (`content = 2` with `equality_ids`)
/// and Avro Delete Manifest (`content = 1`) snapshot onto a local Iceberg v2 table!
pub fn write_iceberg_v2_equality_deletes_local(
    table_dir: impl AsRef<Path>,
    equality_columns: &[String],
    delete_rows: &[Vec<JsonValue>],
) -> Result<IcebergDeleteReport> {
    if equality_columns.is_empty() || delete_rows.is_empty() {
        return Err(DbError::InvalidArgument(
            "Iceberg v2 equality delete requires non-empty equality_columns and delete_rows".into(),
        ));
    }
    let dir = &std::path::absolute(table_dir)?;
    ensure_non_symlink_dir(dir)?;
    let data_dir = dir.join("data");
    let meta_dir = dir.join("metadata");
    ensure_non_symlink_dir(&data_dir)?;
    ensure_non_symlink_dir(&meta_dir)?;

    let prev_meta_path = resolve_local_latest_metadata_path(&meta_dir)?
        .ok_or_else(|| DbError::NotFound("Iceberg delete requires an existing table".into()))?;
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_path.to_string_lossy(),
        dir,
        MAX_ICEBERG_ARTIFACT_READ_BYTES,
    )?;
    let existing_meta =
        parse_existing_metadata(&prev_meta_path.to_string_lossy(), &prev_meta_bytes)?;
    let (schema_json_str, schema_cols) = current_schema_json_and_fields(&existing_meta)?;

    let mut eq_col_specs = Vec::with_capacity(equality_columns.len());
    let mut equality_ids = Vec::with_capacity(equality_columns.len());
    for wanted in equality_columns {
        let found = schema_cols
            .iter()
            .find(|(_, name, _)| name == wanted)
            .or_else(|| {
                schema_cols
                    .iter()
                    .find(|(_, name, _)| name.eq_ignore_ascii_case(wanted))
            })
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "equality delete column '{wanted}' not found in Iceberg table schema"
                ))
            })?;
        eq_col_specs.push(found.clone());
        equality_ids.push(found.0);
    }

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let (parent, prev_snap, ml_uri) = current_manifest_list(&existing_meta)?;
    let prev_snap_id = Some(parent);
    let mut prior_manifests = {
        let ml_bytes = read_local_iceberg_artifact_bounded(
            ml_uri,
            dir,
            MAX_ICEBERG_ARTIFACT_READ_BYTES,
        )?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    };

    let pq_bytes = encode_equality_delete_parquet_bytes(&eq_col_specs, delete_rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);

    let location = existing_meta
        .get("location")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| local_file_uri(dir));
    let base = location.trim_end_matches('/');

    let del_rel = format!("data/eq-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/eq-del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let version = next_metadata_version(&prev_meta_path, new_seq)?;
    let metadata_rel = format!("metadata/v{version}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1, // ADDED
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_EQUALITY_DELETES,
        file_path: del_uri,
        record_count: delete_rows.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: Some(equality_ids.clone()),
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("eq-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: delete_rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = Some(prev_snap);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes")
        .saturating_add(delete_rows.len() as u64);

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-deletes".into(),
        JsonValue::String(delete_rows.len().to_string()),
    );
    summary.insert(
        "added-files-size".into(),
        JsonValue::String(pq_bytes.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );
    summary.insert(
        "engine".into(),
        JsonValue::String(format!("TrajectDB {}", env!("CARGO_PKG_VERSION"))),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &local_file_uri(&prev_meta_path),
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_path = dir.join(&del_rel);
    let del_manifest_path = dir.join(&del_manifest_rel);
    let manifest_list_path = dir.join(&manifest_list_rel);
    let metadata_path = dir.join(&metadata_rel);
    let version_hint = meta_dir.join("version-hint.text");

    commit_local_snapshot(
        &metadata_path,
        new_meta_json.as_bytes(),
        &version_hint,
        version,
        [
            (&del_path, &pq_bytes),
            (&del_manifest_path, &del_manifest_avro),
            (&manifest_list_path, &manifest_list_avro),
        ],
    )?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_EQUALITY_DELETES,
        delete_file_path: del_path.to_string_lossy().into_owned(),
        delete_manifest_path: del_manifest_path.to_string_lossy().into_owned(),
        manifest_list_path: manifest_list_path.to_string_lossy().into_owned(),
        metadata_path: metadata_path.to_string_lossy().into_owned(),
        deleted_records: delete_rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids,
    })
}

/// Commit a real Apache Iceberg v2 **Equality Delete File** (`content = 2` with `equality_ids`)
/// and Avro Delete Manifest (`content = 1`) snapshot onto an `ObjectStore`-backed Iceberg v2 table!
pub fn write_iceberg_v2_equality_deletes_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    equality_columns: &[String],
    delete_rows: &[Vec<JsonValue>],
) -> Result<IcebergDeleteReport> {
    if equality_columns.is_empty() || delete_rows.is_empty() {
        return Err(DbError::InvalidArgument(
            "Iceberg v2 equality delete requires non-empty equality_columns and delete_rows".into(),
        ));
    }
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let prev_meta_key = resolve_object_store_latest_metadata_key(store, &table_prefix)?
        .ok_or_else(|| DbError::NotFound("Iceberg delete requires an existing table".into()))?;
    let prev_meta_bytes = store.get_bounded(&prev_meta_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let existing_meta = parse_existing_metadata(&prev_meta_key, &prev_meta_bytes)?;
    let location = existing_store_location(store, &table_prefix, &existing_meta)?;
    let (schema_json_str, schema_cols) = current_schema_json_and_fields(&existing_meta)?;

    let mut eq_col_specs = Vec::with_capacity(equality_columns.len());
    let mut equality_ids = Vec::with_capacity(equality_columns.len());
    for wanted in equality_columns {
        let found = schema_cols
            .iter()
            .find(|(_, name, _)| name == wanted)
            .or_else(|| {
                schema_cols
                    .iter()
                    .find(|(_, name, _)| name.eq_ignore_ascii_case(wanted))
            })
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "equality delete column '{wanted}' not found in Iceberg table schema"
                ))
            })?;
        eq_col_specs.push(found.clone());
        equality_ids.push(found.0);
    }

    let prev_seq = existing_meta
        .get("last-sequence-number")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let new_seq = prev_seq.checked_add(1).ok_or_else(|| {
        DbError::InvalidArgument("Iceberg sequence number overflow".into())
    })?;
    let (parent, prev_snap, ml_uri) = current_manifest_list(&existing_meta)?;
    let prev_snap_id = Some(parent);
    let mut prior_manifests = {
        let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix, &location)?;
        let ml_bytes = store.get_bounded(&ml_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
        decode_manifest_list_entries_from_avro(&ml_bytes)?
    };

    let pq_bytes = encode_equality_delete_parquet_bytes(&eq_col_specs, delete_rows)?;
    let now_ns = now_unix_nanos();
    let ts_ms = (now_ns / 1_000_000) as i64;
    let snapshot_id = next_unique_snapshot_id(prev_snap_id);
    let base = location.trim_end_matches('/');

    let del_rel = format!("data/eq-del-{snapshot_id:016x}-s{new_seq}-zstd.parquet");
    let del_manifest_rel = format!("metadata/eq-del-manifest-{snapshot_id:016x}-s{new_seq}-m0.avro");
    let manifest_list_rel = format!("metadata/snap-{snapshot_id:016x}-1-v{new_seq}.avro");
    let version = next_metadata_version(Path::new(&prev_meta_key), new_seq)?;
    let metadata_rel = format!("metadata/v{version}.metadata.json");

    let del_uri = format!("{base}/{del_rel}");
    let del_manifest_uri = format!("{base}/{del_manifest_rel}");
    let manifest_list_uri = format!("{base}/{manifest_list_rel}");

    let del_entry = IcebergManifestEntrySpec {
        status: 1,
        snapshot_id,
        sequence_number: new_seq,
        file_sequence_number: new_seq,
        content: ICEBERG_CONTENT_EQUALITY_DELETES,
        file_path: del_uri,
        record_count: delete_rows.len() as i64,
        file_size_in_bytes: pq_bytes.len() as i64,
        equality_ids: Some(equality_ids.clone()),
    };
    let del_manifest_avro = encode_iceberg_v2_manifest_entries_avro(
        &schema_json_str,
        true,
        &[del_entry],
        format!("eq-del-manifest:{snapshot_id}:{new_seq}").as_bytes(),
    );

    prior_manifests.push(IcebergManifestListEntrySpec {
        manifest_path: del_manifest_uri,
        manifest_length: del_manifest_avro.len() as i64,
        partition_spec_id: 0,
        content: ICEBERG_MANIFEST_CONTENT_DELETES,
        sequence_number: new_seq,
        min_sequence_number: new_seq,
        added_snapshot_id: snapshot_id,
        added_files_count: 1,
        existing_files_count: 0,
        deleted_files_count: 0,
        added_rows_count: delete_rows.len() as i64,
        existing_rows_count: 0,
        deleted_rows_count: 0,
    });
    let manifest_list_avro = encode_iceberg_v2_manifest_list_entries_avro(
        snapshot_id,
        new_seq,
        &prior_manifests,
        format!("manifest-list:{snapshot_id}:{new_seq}").as_bytes(),
    );

    let prev_snap_obj = Some(prev_snap);
    let total_records = summary_u64(prev_snap_obj, "total-records");
    let total_data_files = summary_u64(prev_snap_obj, "total-data-files");
    let total_delete_files = summary_u64(prev_snap_obj, "total-delete-files").saturating_add(1);
    let total_pos_deletes = summary_u64(prev_snap_obj, "total-position-deletes");
    let total_eq_deletes = summary_u64(prev_snap_obj, "total-equality-deletes")
        .saturating_add(delete_rows.len() as u64);

    let mut summary = BTreeMap::new();
    summary.insert("operation".into(), JsonValue::String("delete".into()));
    summary.insert("added-delete-files".into(), JsonValue::String("1".into()));
    summary.insert(
        "added-delete-files-count".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-delete-files".into(),
        JsonValue::String("1".into()),
    );
    summary.insert(
        "added-equality-deletes".into(),
        JsonValue::String(delete_rows.len().to_string()),
    );
    summary.insert(
        "total-records".into(),
        JsonValue::String(total_records.to_string()),
    );
    summary.insert(
        "total-data-files".into(),
        JsonValue::String(total_data_files.to_string()),
    );
    summary.insert(
        "total-delete-files".into(),
        JsonValue::String(total_delete_files.to_string()),
    );
    summary.insert(
        "total-position-deletes".into(),
        JsonValue::String(total_pos_deletes.to_string()),
    );
    summary.insert(
        "total-equality-deletes".into(),
        JsonValue::String(total_eq_deletes.to_string()),
    );

    let new_meta_json = build_incremental_metadata(
        &existing_meta,
        &store_uri(store, &prev_meta_key)?,
        snapshot_id,
        new_seq,
        ts_ms,
        manifest_list_uri,
        summary,
    )?;

    let del_key = format!("{table_prefix}/{del_rel}");
    let del_manifest_key = format!("{table_prefix}/{del_manifest_rel}");
    let manifest_list_key = format!("{table_prefix}/{manifest_list_rel}");
    let metadata_key = format!("{table_prefix}/{metadata_rel}");
    let hint_key = format!("{table_prefix}/metadata/version-hint.text");

    commit_object_snapshot(
        store,
        &metadata_key,
        new_meta_json.as_bytes(),
        &hint_key,
        version,
        [
            (&del_key, &pq_bytes),
            (&del_manifest_key, &del_manifest_avro),
            (&manifest_list_key, &manifest_list_avro),
        ],
    )?;

    Ok(IcebergDeleteReport {
        table_location: location,
        snapshot_id,
        sequence_number: new_seq,
        delete_content: ICEBERG_CONTENT_EQUALITY_DELETES,
        delete_file_path: del_key,
        delete_manifest_path: del_manifest_key,
        manifest_list_path: manifest_list_key,
        metadata_path: metadata_key,
        deleted_records: delete_rows.len(),
        parquet_bytes: pq_bytes.len() as u64,
        equality_ids,
    })
}

fn commit_conflict(path: &str) -> DbError {
    DbError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("Iceberg commit conflict at '{path}'; reload the table version before retrying"),
    ))
}

// Snapshot files are immutable, including the data files staged before metadata.
// A racing writer must not overwrite a winner even if snapshot IDs collide.
fn create_object(store: &Arc<dyn ObjectStore>, key: &str, bytes: &[u8]) -> Result<()> {
    match store.put_if_none_match(key, bytes) {
        Ok(true) => Ok(()),
        Ok(false) => {
            let local = store
                .uri_root()?
                .is_some_and(|root| root.starts_with("file://"));
            if !local
                && store.get_bounded(key, bytes.len() as u64).as_deref().ok() == Some(bytes)
            {
                return Ok(());
            }
            Err(commit_conflict(key))
        }
        Err(error) => {
            let local = store
                .uri_root()?
                .is_some_and(|root| root.starts_with("file://"));
            if !local
                && store.get_bounded(key, bytes.len() as u64).as_deref().ok() == Some(bytes)
            {
                return Ok(());
            }
            Err(error)
        }
    }
}

fn create_local(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_local(path, bytes, false)
}

fn commit_local_snapshot<P: AsRef<Path>, B: AsRef<[u8]>>(
    path: &Path,
    bytes: &[u8],
    hint: &Path,
    version: i64,
    artifacts: impl IntoIterator<Item = (P, B)>,
) -> Result<()> {
    // Avoid staging on a known conflict. The create-only metadata write
    // remains the arbiter when another writer races this check.
    if path.try_exists()? {
        return Err(commit_conflict(&path.to_string_lossy()));
    }
    if !crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active()
        && let Some(gz_name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(gzip_sibling_metadata_name)
    {
        let gz_path = path.with_file_name(gz_name);
        if gz_path.try_exists()? {
            return Err(commit_conflict(&gz_path.to_string_lossy()));
        }
    }
    for (artifact, data) in artifacts {
        create_local(artifact.as_ref(), data.as_ref())?;
    }
    // Keep the durability error if directory sync fails after hard_link. The
    // next operation discovers the linked file even without a newer hint.
    create_local(path, bytes)?;
    if let Err(error) = publish_local(hint, version.to_string().as_bytes(), true) {
        eprintln!("[trajectdb] Iceberg v{version} committed but hint update failed: {error}");
    }
    Ok(())
}

fn commit_object_snapshot<K: AsRef<str>, B: AsRef<[u8]>>(
    store: &Arc<dyn ObjectStore>,
    key: &str,
    bytes: &[u8],
    hint: &str,
    version: i64,
    artifacts: impl IntoIterator<Item = (K, B)>,
) -> Result<()> {
    if store.exists(key)? {
        return Err(commit_conflict(key));
    }
    if !crate::cluster::apply_level::legacy_iceberg_gzip_metadata_active()
        && let Some(gz_key) = gzip_sibling_metadata_name(key)
        && store.exists(&gz_key)?
    {
        return Err(commit_conflict(&gz_key));
    }
    for (artifact, data) in artifacts {
        create_object(store, artifact.as_ref(), data.as_ref())?;
    }
    match store.put_if_none_match(key, bytes) {
        Ok(true) => {}
        Ok(false) => {
            // A lost response that triggered an upstream precondition error can
            // hide our own conditional upload. Only accept our exact bytes on
            // remote object stores; never accept a different writer's bytes.
            let local = store
                .uri_root()?
                .is_some_and(|root| root.starts_with("file://"));
            if local
                || store.get_bounded(key, bytes.len() as u64).as_deref().ok() != Some(bytes)
            {
                return Err(commit_conflict(key));
            }
        }
        Err(error) => {
            // A lost response can hide a successful conditional upload. Only
            // accept our own exact bytes. A local filesystem sync error must
            // still be reported even if the file is currently readable.
            let local = store
                .uri_root()?
                .is_some_and(|root| root.starts_with("file://"));
            if local || store.get_bounded(key, bytes.len() as u64).as_deref().ok() != Some(bytes) {
                return Err(error);
            }
        }
    }
    if let Err(error) = store.put(hint, version.to_string().as_bytes()) {
        eprintln!("[trajectdb] Iceberg v{version} committed but hint update failed: {error}");
    }
    Ok(())
}

fn publish_local(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("iceberg");
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(DbError::Io)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_data()) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    // Only the hint is mutable. Link a fully written file, never a partial JSON document.
    let result = if replace {
        fs::rename(&tmp, path)
    } else {
        fs::hard_link(&tmp, path)
    };
    if !replace || result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    match result {
        Ok(()) => crate::storage::kernel_io::sync_dir(parent).map_err(DbError::Io),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(commit_conflict(&path.to_string_lossy()))
        }
        Err(e) => Err(DbError::Io(e)),
    }
}


const SEEN_FP_MAGIC: &[u8; 4] = b"TDBF";

fn canonical_row_fingerprint(columns: &[String], row: &[JsonValue]) -> [u8; 16] {
    let mut h = blake3::Blake3Hasher::new();
    h.update(b"tdb-iceberg-refresh-row-v1\0");
    h.update(&(columns.len() as u64).to_le_bytes());
    for (idx, val) in row.iter().enumerate() {
        let col = columns.get(idx).map(String::as_str).unwrap_or("");
        h.update(&(col.len() as u64).to_le_bytes());
        h.update(col.as_bytes());
        let encoded = val.to_canonical_string();
        h.update(&(encoded.len() as u64).to_le_bytes());
        h.update(encoded.as_bytes());
    }
    let full = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn fp_to_hex(fp: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for &b in fp {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn fp_from_hex(s: &str) -> Option<[u8; 16]> {
    let bytes = s.trim().as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Maximum deduplication fingerprints cached in RAM and on disk per Iceberg refresh schedule.
/// At 16 B/entry on disk (`iceberg_seen_*.bin`) and ~64 B/entry in RAM (`HashSet` + `VecDeque`),
/// this caps per-schedule overhead at ~1 MiB on disk and ~4 MiB in RAM. Plain `FROM spans`
/// schedules prune flushed entries at or below `watermark_lsn`; unprunable incremental ticks fail
/// closed (`ResourceExhausted`) before export rather than silently evicting and re-exporting rows.
pub const ICEBERG_SEEN_CACHE_CAP: usize = 65_536;

/// Persisted scheduled Apache Iceberg v2 export configuration & incremental watermark.
#[derive(Debug, Clone)]
pub struct IcebergRefreshSchedule {
    pub schedule_id: String,
    pub table_name: String,
    pub target: String,
    pub use_object_store: bool,
    pub query: String,
    pub interval_secs: u64,
    pub incremental: bool,
    pub role: Option<String>,
    pub enabled: bool,
    pub created_ns: u64,
    pub last_run_ns: Option<u64>,
    pub next_run_ns: u64,
    pub last_snapshot_id: Option<i64>,
    pub last_sequence_number: Option<i64>,
    pub last_rows_exported: usize,
    pub total_rows_exported: u64,
    pub runs_total: u64,
    pub last_error: Option<String>,
    /// Highest WAL LSN known committed as of the last successful incremental refresh tick.
    pub watermark_lsn: u64,
    /// Number of active row fingerprints currently retained in the bounded deduplication cache.
    pub tracked_rows: usize,
    last_data_gen: Option<u64>,
}

impl IcebergRefreshSchedule {
    pub fn new(
        schedule_id: impl Into<String>,
        table_name: impl Into<String>,
        target: impl Into<String>,
        use_object_store: bool,
        query: impl Into<String>,
        interval_secs: u64,
    ) -> Result<Self> {
        let schedule_id = schedule_id.into().trim().to_string();
        if schedule_id.is_empty()
            || schedule_id.len() > 128
            || schedule_id
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        {
            return Err(DbError::InvalidArgument(
                "schedule_id must be 1..=128 chars of [A-Za-z0-9._-]".into(),
            ));
        }
        let table_name = table_name.into().trim().to_string();
        if table_name.is_empty() {
            return Err(DbError::InvalidArgument("table_name must not be empty".into()));
        }
        let target = target.into().trim().to_string();
        if target.is_empty() {
            return Err(DbError::InvalidArgument(
                "Iceberg schedule target path/prefix must not be empty".into(),
            ));
        }
        let query = query.into().trim().to_string();
        if query.is_empty() {
            return Err(DbError::InvalidArgument("query must not be empty".into()));
        }
        if interval_secs == 0 {
            return Err(DbError::InvalidArgument(
                "interval_secs must be >= 1".into(),
            ));
        }
        let now = now_unix_nanos();
        Ok(Self {
            schedule_id,
            table_name,
            target,
            use_object_store,
            query,
            interval_secs,
            incremental: true,
            role: None,
            enabled: true,
            created_ns: now,
            last_run_ns: None,
            next_run_ns: now.saturating_add(interval_secs.saturating_mul(1_000_000_000)),
            last_snapshot_id: None,
            last_sequence_number: None,
            last_rows_exported: 0,
            total_rows_exported: 0,
            runs_total: 0,
            last_error: None,
            watermark_lsn: 0,
            tracked_rows: 0,
            last_data_gen: None,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schedule_id".into(), JsonValue::String(self.schedule_id.clone()));
        m.insert("table_name".into(), JsonValue::String(self.table_name.clone()));
        m.insert("target".into(), JsonValue::String(self.target.clone()));
        m.insert("use_object_store".into(), JsonValue::Bool(self.use_object_store));
        m.insert("query".into(), JsonValue::String(self.query.clone()));
        m.insert("interval_secs".into(), JsonValue::Int(self.interval_secs as i64));
        m.insert("incremental".into(), JsonValue::Bool(self.incremental));
        if let Some(ref r) = self.role {
            m.insert("role".into(), JsonValue::String(r.clone()));
        }
        m.insert("enabled".into(), JsonValue::Bool(self.enabled));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        if let Some(v) = self.last_run_ns {
            m.insert("last_run_ns".into(), JsonValue::Int(v as i64));
        }
        m.insert("next_run_ns".into(), JsonValue::Int(self.next_run_ns as i64));
        if let Some(v) = self.last_snapshot_id {
            m.insert("last_snapshot_id".into(), JsonValue::Int(v));
        }
        if let Some(v) = self.last_sequence_number {
            m.insert("last_sequence_number".into(), JsonValue::Int(v));
        }
        m.insert("last_rows_exported".into(), JsonValue::Int(self.last_rows_exported as i64));
        m.insert("total_rows_exported".into(), JsonValue::Int(self.total_rows_exported as i64));
        m.insert("runs_total".into(), JsonValue::Int(self.runs_total as i64));
        m.insert("watermark_lsn".into(), JsonValue::Int(self.watermark_lsn.min(i64::MAX as u64) as i64));
        m.insert("tracked_rows".into(), JsonValue::Int(self.tracked_rows as i64));
        if let Some(ref err) = self.last_error {
            m.insert("last_error".into(), JsonValue::String(err.clone()));
        }
        JsonValue::Object(m)
    }

    fn to_persisted_json(&self) -> JsonValue {
        // Seen row fingerprints are stored separately under the bounded sidecar cache.
        self.to_json()
    }

    fn from_persisted_json(val: &JsonValue) -> Result<(Self, Vec<[u8; 16]>)> {
        let schedule_id = val
            .get("schedule_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("iceberg schedule missing schedule_id".into()))?;
        let table_name = val
            .get("table_name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("iceberg schedule missing table_name".into()))?;
        let target = val
            .get("target")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("iceberg schedule missing target".into()))?;
        let use_object_store = val
            .get("use_object_store")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let query = val
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("SELECT * FROM spans");
        let interval_secs = val
            .get("interval_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600)
            .max(1);
        let mut sched = Self::new(
            schedule_id,
            table_name,
            target,
            use_object_store,
            query,
            interval_secs,
        )?;
        sched.incremental = val
            .get("incremental")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        sched.role = val
            .get("role")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        sched.enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        if let Some(v) = val.get("created_ns").and_then(|v| v.as_u64()) {
            sched.created_ns = v;
        }
        sched.last_run_ns = val.get("last_run_ns").and_then(|v| v.as_u64());
        if let Some(v) = val.get("next_run_ns").and_then(|v| v.as_u64()) {
            sched.next_run_ns = v;
        }
        sched.last_snapshot_id = val.get("last_snapshot_id").and_then(|v| v.as_i64());
        sched.last_sequence_number = val.get("last_sequence_number").and_then(|v| v.as_i64());
        sched.last_rows_exported = val
            .get("last_rows_exported")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        sched.total_rows_exported = val
            .get("total_rows_exported")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        sched.runs_total = val.get("runs_total").and_then(|v| v.as_u64()).unwrap_or(0);
        sched.watermark_lsn = val.get("watermark_lsn").and_then(|v| v.as_u64()).unwrap_or(0);
        sched.last_error = val
            .get("last_error")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let legacy_fps = if let Some(arr) = val.get("seen_fingerprints").and_then(|v| v.as_array()) {
            arr.iter()
                .filter_map(|item| item.as_str().and_then(fp_from_hex))
                .collect()
        } else {
            Vec::new()
        };
        Ok((sched, legacy_fps))
    }
}

#[derive(Debug, Clone)]
pub struct IcebergTickBatch {
    pub rows: Vec<Vec<JsonValue>>,
    pub fingerprints: Vec<[u8; 16]>,
}

#[derive(Default)]
struct SeenFingerprintCache {
    set: HashSet<[u8; 16]>,
    order: std::collections::VecDeque<(u64, [u8; 16])>,
}

impl SeenFingerprintCache {
    fn surviving_len_if_pruned(&self, prune_at_or_below_lsn: u64) -> usize {
        if prune_at_or_below_lsn == 0 {
            return self.set.len();
        }
        self.order
            .iter()
            .filter(|(lsn, _)| *lsn > prune_at_or_below_lsn)
            .count()
    }

    fn collect_pending_unique(&self, fps: &[ [u8; 16] ]) -> Vec<[u8; 16]> {
        let mut pending: Vec<[u8; 16]> = Vec::new();
        let mut pending_set: HashSet<[u8; 16]> = HashSet::new();
        for &fp in fps {
            if self.set.contains(&fp) || !pending_set.insert(fp) {
                continue;
            }
            pending.push(fp);
        }
        pending
    }

    fn check_capacity_with_prune(
        &self,
        lsn: u64,
        fps: &[[u8; 16]],
        prune_at_or_below_lsn: Option<u64>,
    ) -> Result<()> {
        let prune_cap = prune_at_or_below_lsn
            .filter(|&p| p > 0 && lsn > p)
            .unwrap_or(0);
        let surviving = if prune_cap > 0 {
            self.surviving_len_if_pruned(prune_cap)
        } else {
            self.set.len()
        };
        let pending = self.collect_pending_unique(fps);
        let projected = surviving.saturating_add(pending.len());
        if projected > ICEBERG_SEEN_CACHE_CAP {
            return Err(DbError::ResourceExhausted(format!(
                "Iceberg refresh seen-fingerprint cache limit ({ICEBERG_SEEN_CACHE_CAP}) exceeded ({projected} entries); narrow the query or use a plain FROM spans incremental query"
            )));
        }
        Ok(())
    }

    fn try_insert_batch(&mut self, lsn: u64, fps: Vec<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
        let mut pending: Vec<[u8; 16]> = Vec::new();
        let mut pending_set: HashSet<[u8; 16]> = HashSet::new();
        for fp in fps {
            if self.set.contains(&fp) || !pending_set.insert(fp) {
                continue;
            }
            pending.push(fp);
        }
        let projected = self.set.len().saturating_add(pending.len());
        if projected > ICEBERG_SEEN_CACHE_CAP {
            return Err(DbError::ResourceExhausted(format!(
                "Iceberg refresh seen-fingerprint cache limit ({ICEBERG_SEEN_CACHE_CAP}) exceeded ({projected} entries); narrow the query or use a plain FROM spans incremental query"
            )));
        }
        for &fp in &pending {
            self.set.insert(fp);
            self.order.push_back((lsn, fp));
        }
        Ok(pending)
    }

    fn insert_truncated_for_load(&mut self, lsn: u64, fps: Vec<[u8; 16]>) {
        for fp in fps {
            if self.set.contains(&fp) {
                continue;
            }
            if self.set.len() >= ICEBERG_SEEN_CACHE_CAP {
                if let Some((_, oldest)) = self.order.pop_front() {
                    self.set.remove(&oldest);
                } else {
                    break;
                }
            }
            self.set.insert(fp);
            self.order.push_back((lsn, fp));
        }
    }

    fn prune_at_or_below_lsn(&mut self, max_lsn: u64) -> bool {
        let before = self.order.len();
        if before == 0 {
            return false;
        }
        self.order.retain(|(lsn, fp)| {
            if *lsn <= max_lsn {
                self.set.remove(fp);
                false
            } else {
                true
            }
        });
        self.order.len() != before
    }
}

/// RAII guard unregistering active in-flight tick watermark barriers on completion or early exit.
pub(crate) struct PendingIcebergBarrierGuard<'a> {
    scheduler: &'a IcebergRefreshScheduler,
    tokens: Vec<u64>,
}

impl Drop for PendingIcebergBarrierGuard<'_> {
    fn drop(&mut self) {
        self.scheduler.unregister_pending_barriers(&self.tokens);
    }
}

/// Manages scheduled Apache Iceberg v2 refreshes with incremental watermark deduplication.
pub struct IcebergRefreshScheduler {
    schedules: RwLock<BTreeMap<String, IcebergRefreshSchedule>>,
    seen: RwLock<BTreeMap<String, SeenFingerprintCache>>,
    run_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pending_barriers: Mutex<HashMap<u64, u64>>,
    next_barrier_token: AtomicU64,
    state_path: Option<PathBuf>,
}

impl IcebergRefreshScheduler {
    pub fn in_memory() -> Self {
        Self {
            schedules: RwLock::new(BTreeMap::new()),
            seen: RwLock::new(BTreeMap::new()),
            run_locks: Mutex::new(HashMap::new()),
            pending_barriers: Mutex::new(HashMap::new()),
            next_barrier_token: AtomicU64::new(1),
            state_path: None,
        }
    }

    pub fn open(storage_root: impl AsRef<Path>) -> Result<Self> {
        let path = storage_root.as_ref().join("iceberg_schedules.json");
        let mut map = BTreeMap::new();
        let mut seen_map = BTreeMap::new();
        if path.exists() {
            let bytes = fs::read(&path)?;
            if !bytes.is_empty() {
                let s = String::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
                let val = json::parse(&s)?;
                if let Some(arr) = val.get("schedules").and_then(|v| v.as_array()) {
                    for item in arr {
                        let (mut sched, legacy_fps) = IcebergRefreshSchedule::from_persisted_json(item)?;
                        let mut cache = SeenFingerprintCache::default();
                        cache.insert_truncated_for_load(sched.watermark_lsn, legacy_fps);
                        let sidecar = Self::seen_sidecar_path_for(&path, &sched.schedule_id);
                        Self::load_seen_sidecar(&sidecar, sched.watermark_lsn, &mut cache)?;
                        sched.tracked_rows = cache.set.len();
                        seen_map.insert(sched.schedule_id.clone(), cache);
                        map.insert(sched.schedule_id.clone(), sched);
                    }
                }
            }
        }
        Ok(Self {
            schedules: RwLock::new(map),
            seen: RwLock::new(seen_map),
            run_locks: Mutex::new(HashMap::new()),
            pending_barriers: Mutex::new(HashMap::new()),
            next_barrier_token: AtomicU64::new(1),
            state_path: Some(path),
        })
    }

    fn seen_sidecar_path_for(state_path: &Path, schedule_id: &str) -> PathBuf {
        let mut h = blake3::Blake3Hasher::new();
        h.update(b"tdb-iceberg-seen-path-v1\0");
        h.update(schedule_id.as_bytes());
        let dig = h.finalize();
        let mut short = [0u8; 16];
        short.copy_from_slice(&dig[..16]);
        state_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("iceberg_seen_{}.bin", fp_to_hex(&short)))
    }

    fn load_seen_sidecar(
        path: &Path,
        watermark_lsn: u64,
        cache: &mut SeenFingerprintCache,
    ) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let bytes = fs::read(path)?;
        if bytes.len() < SEEN_FP_MAGIC.len() || &bytes[..SEEN_FP_MAGIC.len()] != SEEN_FP_MAGIC {
            return Ok(());
        }
        let payload = &bytes[SEEN_FP_MAGIC.len()..];
        let total = payload.len() / 16;
        let skip = total.saturating_sub(ICEBERG_SEEN_CACHE_CAP);
        let tail = &payload[skip * 16..];
        let fps: Vec<[u8; 16]> = tail.as_chunks::<16>().0.to_vec();
        cache.insert_truncated_for_load(watermark_lsn, fps);
        Ok(())
    }

    fn persist_seen_sidecar(
        &self,
        schedule_id: &str,
        cache: &SeenFingerprintCache,
        new_fps: &[[u8; 16]],
        force_rewrite: bool,
    ) -> Result<()> {
        let Some(ref state_path) = self.state_path else {
            return Ok(());
        };
        let path = Self::seen_sidecar_path_for(state_path, schedule_id);
        if cache.set.is_empty() && force_rewrite {
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
            return Ok(());
        }
        if !force_rewrite && new_fps.is_empty() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let need_full_rewrite = if force_rewrite {
            true
        } else if path.exists() {
            let meta_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0) as usize;
            meta_len < SEEN_FP_MAGIC.len()
                || !(meta_len - SEEN_FP_MAGIC.len()).is_multiple_of(16)
                || ((meta_len - SEEN_FP_MAGIC.len()) / 16).saturating_add(new_fps.len()) > ICEBERG_SEEN_CACHE_CAP
        } else {
            true
        };
        if need_full_rewrite {
            let mut buf = Vec::with_capacity(SEEN_FP_MAGIC.len() + cache.order.len() * 16);
            buf.extend_from_slice(SEEN_FP_MAGIC);
            for (_, fp) in &cache.order {
                buf.extend_from_slice(fp);
            }
            let tmp = path.with_extension(format!("bin.{}.tmp", SpanId::new_random().to_hex()));
            {
                let mut f = fs::File::create(&tmp)?;
                f.write_all(&buf)?;
                f.sync_data()?;
            }
            fs::rename(&tmp, &path)?;
        } else if !new_fps.is_empty() {
            let mut buf = Vec::with_capacity(new_fps.len() * 16);
            for fp in new_fps {
                buf.extend_from_slice(fp);
            }
            let mut f = fs::OpenOptions::new().append(true).open(&path)?;
            f.write_all(&buf)?;
            f.sync_data()?;
        }
        Ok(())
    }

    fn persist_locked(&self, map: &BTreeMap<String, IcebergRefreshSchedule>) -> Result<()> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert(
            "schedules".into(),
            JsonValue::Array(map.values().map(|s| s.to_persisted_json()).collect()),
        );
        let payload = JsonValue::Object(root).to_canonical_string();
        let tmp = path.with_extension(format!("json.{}.tmp", SpanId::new_random().to_hex()));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    pub fn upsert(&self, mut schedule: IcebergRefreshSchedule) -> Result<IcebergRefreshSchedule> {
        let mut g = self
            .schedules
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut clear_seen = false;
        if let Some(prev) = g.get(&schedule.schedule_id) {
            if prev.query != schedule.query || prev.incremental != schedule.incremental {
                clear_seen = true;
                schedule.tracked_rows = 0;
                schedule.watermark_lsn = 0;
                schedule.last_data_gen = None;
            } else {
                schedule.tracked_rows = prev.tracked_rows;
                schedule.watermark_lsn = prev.watermark_lsn;
                schedule.last_data_gen = prev.last_data_gen;
            }
            schedule.created_ns = prev.created_ns;
            if schedule.last_run_ns.is_none() {
                schedule.last_run_ns = prev.last_run_ns;
            }
            if schedule.last_snapshot_id.is_none() {
                schedule.last_snapshot_id = prev.last_snapshot_id;
            }
            if schedule.last_sequence_number.is_none() {
                schedule.last_sequence_number = prev.last_sequence_number;
            }
            if schedule.total_rows_exported == 0 {
                schedule.total_rows_exported = prev.total_rows_exported;
            }
            if schedule.runs_total == 0 {
                schedule.runs_total = prev.runs_total;
            }
        }
        let sid = schedule.schedule_id.clone();
        let out = schedule.clone();
        g.insert(sid.clone(), schedule);
        self.persist_locked(&g)?;
        drop(g);
        if clear_seen {
            if let Ok(mut seen_g) = self.seen.write() {
                seen_g.remove(&sid);
            }
            if let Some(ref state_path) = self.state_path {
                let _ = fs::remove_file(Self::seen_sidecar_path_for(state_path, &sid));
            }
        }
        Ok(out)
    }

    pub fn remove(&self, schedule_id: &str) -> Result<bool> {
        let mut g = self
            .schedules
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let sid = schedule_id.trim();
        let removed = g.remove(sid).is_some();
        if removed {
            if let Ok(mut seen_g) = self.seen.write() {
                seen_g.remove(sid);
            }
            if let Ok(mut locks) = self.run_locks.lock()
                && locks
                    .get(sid)
                    .is_some_and(|m| Arc::strong_count(m) == 1 && m.try_lock().is_ok())
            {
                locks.remove(sid);
            }
            if let Some(ref state_path) = self.state_path {
                let _ = fs::remove_file(Self::seen_sidecar_path_for(state_path, sid));
            }
            self.persist_locked(&g)?;
        }
        Ok(removed)
    }

    pub fn next_deadline_ns(&self) -> Option<u64> {
        self.schedules
            .read()
            .ok()
            .and_then(|g| g.values().filter(|s| s.enabled).map(|s| s.next_run_ns).min())
    }

    pub fn list(&self) -> Vec<IcebergRefreshSchedule> {
        self.schedules
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn get(&self, schedule_id: &str) -> Option<IcebergRefreshSchedule> {
        self.schedules
            .read()
            .ok()
            .and_then(|g| g.get(schedule_id.trim()).cloned())
    }

    pub fn schedule_run_mutex(&self, schedule_id: &str) -> Arc<Mutex<()>> {
        let mut locks = match self.run_locks.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        locks
            .entry(schedule_id.trim().to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn has_schedules(&self) -> bool {
        self.schedules.read().map(|g| !g.is_empty()).unwrap_or(false)
    }

    pub fn due_schedule_ids(&self, now_ns: u64) -> Vec<String> {
        self.schedules
            .read()
            .map(|g| {
                g.values()
                    .filter(|s| s.enabled && s.next_run_ns <= now_ns)
                    .map(|s| s.schedule_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn register_pending_barriers(&self, lsns: &[u64]) -> PendingIcebergBarrierGuard<'_> {
        let mut tokens = Vec::with_capacity(lsns.len());
        let mut guard = match self.pending_barriers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for &lsn in lsns {
            if lsn > 0 {
                let tok = self.next_barrier_token.fetch_add(1, Ordering::Relaxed);
                guard.insert(tok, lsn);
                tokens.push(tok);
            }
        }
        PendingIcebergBarrierGuard {
            scheduler: self,
            tokens,
        }
    }

    fn unregister_pending_barriers(&self, tokens: &[u64]) {
        let mut guard = match self.pending_barriers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for tok in tokens {
            guard.remove(tok);
        }
    }

    pub(crate) fn pending_barrier_lsns(&self) -> Vec<u64> {
        let guard = match self.pending_barriers.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.values().copied().filter(|&lsn| lsn > 0).collect()
    }

    pub fn watermark_queries(&self) -> Vec<(String, u64)> {
        self.schedules
            .read()
            .map(|g| {
                g.values()
                    .filter(|s| s.incremental && s.watermark_lsn > 0)
                    .map(|s| (s.query.clone(), s.watermark_lsn))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn prune_flushed_up_to(&self, schedule_id: &str, max_lsn: u64) -> Result<()> {
        if max_lsn == 0 {
            return Ok(());
        }
        let mut g = self
            .schedules
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(sched) = g.get_mut(schedule_id) else {
            return Ok(());
        };
        let mut seen_g = self
            .seen
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(cache) = seen_g.get_mut(schedule_id)
            && cache.prune_at_or_below_lsn(max_lsn)
        {
            self.persist_seen_sidecar(&sched.schedule_id, cache, &[], true)?;
            sched.tracked_rows = cache.set.len();
            self.persist_locked(&g)?;
        }
        Ok(())
    }

    pub fn filter_rows_for_tick(
        &self,
        schedule_id: &str,
        columns: &[String],
        rows: Vec<Vec<JsonValue>>,
    ) -> Result<IcebergTickBatch> {
        self.filter_rows_for_tick_with_policy(schedule_id, columns, rows, false)
    }

    pub fn filter_rows_for_tick_with_policy(
        &self,
        schedule_id: &str,
        columns: &[String],
        rows: Vec<Vec<JsonValue>>,
        skip_cache_when_immediately_pruned: bool,
    ) -> Result<IcebergTickBatch> {
        self.filter_rows_for_tick_with_prune_cap(
            schedule_id,
            columns,
            rows,
            skip_cache_when_immediately_pruned,
            None,
        )
    }

    pub fn filter_rows_for_tick_with_prune_cap(
        &self,
        schedule_id: &str,
        columns: &[String],
        rows: Vec<Vec<JsonValue>>,
        skip_cache_when_immediately_pruned: bool,
        prune_before_commit_lsn: Option<u64>,
    ) -> Result<IcebergTickBatch> {
        self.filter_rows_for_tick_with_prunable_prefix_and_cap(
            schedule_id,
            columns,
            rows,
            skip_cache_when_immediately_pruned,
            prune_before_commit_lsn,
            0,
        )
    }

    pub fn filter_rows_for_tick_with_prunable_prefix_and_cap(
        &self,
        schedule_id: &str,
        columns: &[String],
        rows: Vec<Vec<JsonValue>>,
        skip_cache_when_immediately_pruned: bool,
        prune_before_commit_lsn: Option<u64>,
        prunable_prefix_rows: usize,
    ) -> Result<IcebergTickBatch> {
        let incremental = {
            let g = self
                .schedules
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let sched = g.get(schedule_id).ok_or_else(|| {
                DbError::NotFound(format!("Iceberg refresh schedule {schedule_id} not found"))
            })?;
            sched.incremental
        };
        if !incremental {
            let fps: Vec<[u8; 16]> = rows
                .iter()
                .map(|r| canonical_row_fingerprint(columns, r))
                .collect();
            return Ok(IcebergTickBatch { rows, fingerprints: fps });
        }
        let seen_g = self
            .seen
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let cache = seen_g.get(schedule_id);
        let mut new_rows = Vec::new();
        let mut new_fps = Vec::new();
        let mut batch_unique: HashSet<[u8; 16]> = HashSet::new();
        for (idx, row) in rows.into_iter().enumerate() {
            let fp = canonical_row_fingerprint(columns, &row);
            if cache.is_none_or(|c| !c.set.contains(&fp)) {
                let pruned_this_tick =
                    skip_cache_when_immediately_pruned || idx < prunable_prefix_rows;
                if !pruned_this_tick {
                    batch_unique.insert(fp);
                    new_fps.push(fp);
                }
                new_rows.push(row);
            }
        }
        if !skip_cache_when_immediately_pruned {
            let existing = cache.map_or(0, |c| match prune_before_commit_lsn {
                Some(cap) if cap > 0 => c.surviving_len_if_pruned(cap),
                _ => c.set.len(),
            });
            let projected = existing.saturating_add(batch_unique.len());
            if projected > ICEBERG_SEEN_CACHE_CAP {
                return Err(DbError::ResourceExhausted(format!(
                    "Iceberg refresh seen-fingerprint cache limit ({ICEBERG_SEEN_CACHE_CAP}) exceeded ({projected} entries); narrow the query or use a plain FROM spans incremental query"
                )));
            }
        }
        Ok(IcebergTickBatch {
            rows: new_rows,
            fingerprints: new_fps,
        })
    }

    pub fn skip_unchanged_tick(
        &self,
        sched: &IcebergRefreshSchedule,
        wal_lsn: u64,
        data_gen: u64,
    ) -> bool {
        if !sched.incremental || sched.runs_total == 0 {
            return false;
        }
        sched.last_data_gen == Some(data_gen) && wal_lsn <= sched.watermark_lsn
    }

    pub fn finish_tick_success(
        &self,
        schedule_id: &str,
        exported_count: usize,
        report: Option<&IcebergSnapshotReport>,
        new_fps: Vec<[u8; 16]>,
        now_ns: u64,
    ) -> Result<IcebergRefreshSchedule> {
        self.finish_tick_success_with_watermarks(
            schedule_id,
            exported_count,
            report,
            new_fps,
            0,
            0,
            None,
            None,
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_tick_success_with_watermarks(
        &self,
        schedule_id: &str,
        exported_count: usize,
        report: Option<&IcebergSnapshotReport>,
        new_fps: Vec<[u8; 16]>,
        watermark_lsn: u64,
        fp_tag_lsn: u64,
        prune_at_or_below_lsn: Option<u64>,
        data_gen: Option<u64>,
        now_ns: u64,
    ) -> Result<IcebergRefreshSchedule> {
        let mut g = self
            .schedules
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(prev_sched) = g.get(schedule_id).cloned() else {
            return Err(DbError::NotFound(format!(
                "Iceberg refresh schedule {schedule_id} not found"
            )));
        };
        let mut seen_g = self
            .seen
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let cache = seen_g.entry(schedule_id.to_string()).or_default();
        if prev_sched.incremental {
            cache.check_capacity_with_prune(fp_tag_lsn, &new_fps, prune_at_or_below_lsn)?;
        }
        let pruned_before = prune_at_or_below_lsn
            .filter(|&lsn| lsn > 0)
            .is_some_and(|lsn| {
                let cap = if fp_tag_lsn > lsn { lsn } else { 0 };
                cap > 0 && cache.prune_at_or_below_lsn(cap)
            });
        let added_fps = if prev_sched.incremental {
            cache.try_insert_batch(fp_tag_lsn, new_fps)?
        } else {
            Vec::new()
        };
        let pruned_after = prune_at_or_below_lsn
            .filter(|&lsn| lsn > 0)
            .is_some_and(|lsn| cache.prune_at_or_below_lsn(lsn));
        let pruned = pruned_before || pruned_after;
        if !added_fps.is_empty() || pruned {
            self.persist_seen_sidecar(&prev_sched.schedule_id, cache, &added_fps, pruned)?;
        }
        let tracked_rows = cache.set.len();
        drop(seen_g);
        let mut next_sched = prev_sched.clone();
        next_sched.watermark_lsn = next_sched.watermark_lsn.max(watermark_lsn);
        next_sched.tracked_rows = tracked_rows;
        if let Some(dg) = data_gen {
            next_sched.last_data_gen = Some(dg);
        }
        next_sched.last_run_ns = Some(now_ns);
        next_sched.next_run_ns =
            now_ns.saturating_add(next_sched.interval_secs.saturating_mul(1_000_000_000));
        next_sched.last_rows_exported = exported_count;
        next_sched.total_rows_exported = next_sched
            .total_rows_exported
            .saturating_add(exported_count as u64);
        next_sched.runs_total = next_sched.runs_total.saturating_add(1);
        next_sched.last_error = None;
        if let Some(rep) = report {
            next_sched.last_snapshot_id = Some(rep.snapshot_id);
            next_sched.last_sequence_number = Some(rep.sequence_number);
        }
        g.insert(schedule_id.to_string(), next_sched.clone());
        if let Err(e) = self.persist_locked(&g) {
            g.insert(schedule_id.to_string(), prev_sched);
            return Err(e);
        }
        Ok(next_sched)
    }

    pub fn finish_tick_error(&self, schedule_id: &str, err_msg: String, now_ns: u64) -> Result<()> {
        let mut g = self
            .schedules
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(sched) = g.get_mut(schedule_id) {
            sched.last_run_ns = Some(now_ns);
            sched.next_run_ns =
                now_ns.saturating_add(sched.interval_secs.saturating_mul(1_000_000_000));
            sched.runs_total = sched.runs_total.saturating_add(1);
            sched.last_error = Some(err_msg);
            self.persist_locked(&g)?;
        }
        Ok(())
    }
}

fn gzip_metadata_version(name: &str) -> Option<i64> {
    let stem = name.strip_suffix(".gz.metadata.json")?;
    let plain = format!("{stem}.metadata.json");
    metadata_file_version(&plain).or_else(|| parse_uuid_metadata_version(&plain))
}

/// Returns `true` when `gz_name` (a `.gz.metadata.json` file in `metadata/`) is the chosen file,
/// is at least as new as `chosen_name`, or sits in a table with no plain metadata selected (e.g. a
/// gzip-only table).
fn is_blocking_gzip_metadata(gz_name: &str, chosen_name: Option<&str>) -> bool {
    let Some(chosen) = chosen_name else {
        return true;
    };
    if chosen.ends_with(".gz.metadata.json") {
        return true;
    }
    let gz_ver = gzip_metadata_version(gz_name);
    let chosen_ver = metadata_file_version(chosen).or_else(|| parse_uuid_metadata_version(chosen));
    match (gz_ver, chosen_ver) {
        (Some(gv), Some(cv)) => gv >= cv,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => gz_name >= chosen,
    }
}

/// Leader-side pre-check for replicated `POST /api/v1/iceberg/export` against a local directory:
/// uses the exact same metadata picker and reader as the export writer (`resolve_local_latest_metadata_path_with_mode`
/// + `parse_existing_metadata`), and refuses `.gz.metadata.json` targets at every apply level.
pub(crate) fn pre_check_iceberg_v2_export_target_local(
    table_dir: impl AsRef<Path>,
    list_uuid_meta: bool,
) -> Result<()> {
    let dir = &std::path::absolute(table_dir)?;
    if !dir.try_exists()? {
        return Ok(());
    }
    let root_md = fs::symlink_metadata(dir).map_err(DbError::Io)?;
    if root_md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg table directory '{}'",
            dir.display()
        )));
    }
    let meta_dir = dir.join("metadata");
    if !meta_dir.try_exists()? {
        return Ok(());
    }
    let meta_md = fs::symlink_metadata(&meta_dir).map_err(DbError::Io)?;
    if meta_md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg metadata directory '{}'",
            meta_dir.display()
        )));
    }
    let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(if list_uuid_meta {
        crate::cluster::apply_level::LEVEL_LAKE_READER_V3
    } else {
        crate::cluster::apply_level::LEVEL_LAKE_READER_V3 - 1
    });
    let chosen_path = resolve_local_latest_metadata_path_with_mode(&meta_dir, list_uuid_meta)?;
    let chosen_name = chosen_path
        .as_deref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    if let Some(name) = chosen_name
        && name.ends_with(".gz.metadata.json")
    {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg export target metadata '{name}' is gzip-compressed and unsupported for export append"
        )));
    }
    for entry in fs::read_dir(&meta_dir).map_err(DbError::Io)? {
        let entry = entry.map_err(DbError::Io)?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || !fname.ends_with(".gz.metadata.json") {
            continue;
        }
        let md = fs::symlink_metadata(entry.path()).map_err(DbError::Io)?;
        if md.file_type().is_symlink() {
            return Err(DbError::InvalidArgument(format!(
                "refusing symlinked Iceberg metadata file '{}'",
                entry.path().display()
            )));
        }
        if md.is_file() && is_blocking_gzip_metadata(&fname, chosen_name) {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg export target metadata '{fname}' is gzip-compressed and unsupported for export append"
            )));
        }
    }
    let Some(prev_meta_path) = chosen_path else {
        return Ok(());
    };
    let prev_meta_str = prev_meta_path.to_string_lossy();
    let prev_meta_bytes = read_local_iceberg_artifact_bounded(
        &prev_meta_str,
        dir,
        MAX_ICEBERG_ARTIFACT_READ_BYTES,
    )?;
    let existing_meta = parse_existing_metadata(&prev_meta_str, &prev_meta_bytes)?;
    let _ = current_schema(&existing_meta)?;
    let (_, _, ml_uri) = current_manifest_list(&existing_meta)?;
    let ml_bytes =
        read_local_iceberg_artifact_bounded(ml_uri, dir, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let _ = decode_manifest_list_entries_from_avro(&ml_bytes)?;
    Ok(())
}

/// Leader-side pre-check for replicated `POST /api/v1/iceberg/export` against an object store:
/// uses the exact same metadata picker and reader as the export writer (`resolve_object_store_latest_metadata_key_with_mode`
/// + `parse_existing_metadata`), and refuses `.gz.metadata.json` targets at every apply level.
pub(crate) fn pre_check_iceberg_v2_export_target_object_store(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    table_name: &str,
    list_uuid_meta: bool,
) -> Result<()> {
    let clean_prefix = prefix.trim_matches('/');
    let table_prefix = if clean_prefix.is_empty() {
        format!("iceberg/{table_name}")
    } else {
        format!("{clean_prefix}/iceberg/{table_name}")
    };
    let dir = format!("{table_prefix}/metadata");
    let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(if list_uuid_meta {
        crate::cluster::apply_level::LEVEL_LAKE_READER_V3
    } else {
        crate::cluster::apply_level::LEVEL_LAKE_READER_V3 - 1
    });
    let chosen_key =
        resolve_object_store_latest_metadata_key_with_mode(store, &table_prefix, list_uuid_meta)?;
    let chosen_name = chosen_key.as_deref().and_then(|k| k.rsplit('/').next());
    if let Some(name) = chosen_name
        && name.ends_with(".gz.metadata.json")
    {
        return Err(DbError::InvalidArgument(format!(
            "Iceberg export target metadata '{name}' is gzip-compressed and unsupported for export append"
        )));
    }
    let trimmed_dir = dir.trim_matches('/');
    let prefix_slash = format!("{trimmed_dir}/");
    for k in store.list(&prefix_slash)? {
        let clean = k.trim_start_matches('/');
        let Some(fname) = clean.strip_prefix(&prefix_slash) else {
            continue;
        };
        if fname.is_empty()
            || fname.contains('/')
            || fname.starts_with('.')
            || !fname.ends_with(".gz.metadata.json")
        {
            continue;
        }
        if is_blocking_gzip_metadata(fname, chosen_name) {
            return Err(DbError::InvalidArgument(format!(
                "Iceberg export target metadata '{fname}' is gzip-compressed and unsupported for export append"
            )));
        }
    }
    let Some(prev_meta_key) = chosen_key else {
        return Ok(());
    };
    let prev_meta_bytes = store.get_bounded(&prev_meta_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let existing_meta = parse_existing_metadata(&prev_meta_key, &prev_meta_bytes)?;
    let location = existing_store_location(store, &table_prefix, &existing_meta)?;
    let _ = current_schema(&existing_meta)?;
    let (_, _, ml_uri) = current_manifest_list(&existing_meta)?;
    let ml_key = resolve_store_artifact_key(ml_uri, &table_prefix, &location)?;
    let ml_bytes = store.get_bounded(&ml_key, MAX_ICEBERG_ARTIFACT_READ_BYTES)?;
    let _ = decode_manifest_list_entries_from_avro(&ml_bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::arrow_parquet::verify_with_apache_parquet_reader;
    use crate::codec::json;

    #[test]
    fn test_iceberg_v2_local_and_object_store_export() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_iceberg_v2_{}",
            now_unix_nanos()
        ));
        let cols = vec!["trace_id".into(), "model".into(), "cost_usd".into()];
        let rows = vec![
            vec![
                JsonValue::String("tr-1".into()),
                JsonValue::String("claude-4-sonnet".into()),
                JsonValue::Float(0.012),
            ],
            vec![
                JsonValue::String("tr-2".into()),
                JsonValue::String("gpt-5.4".into()),
                JsonValue::Float(0.018),
            ],
        ];

        let rep = export_iceberg_v2_local(&dir, "agent_spans", &cols, &rows).unwrap();
        assert_eq!(rep.sequence_number, 1);
        assert_eq!(rep.rows_exported, 2);

        // Verify data file is genuine Zstd Apache Parquet v2 readable by official parquet crate!
        let pq_bytes = fs::read(&rep.data_file_path).unwrap();
        let (rc, _) = verify_with_apache_parquet_reader(&pq_bytes).unwrap();
        assert_eq!(rc, 2);

        // Verify manifest AND manifest-list are genuine binary Apache Avro OCF 1.11.1 (`Obj\x01`)!
        let mf_bytes = fs::read(&rep.manifest_path).unwrap();
        assert_eq!(&mf_bytes[0..4], b"Obj\x01", "manifest must be binary Avro OCF");
        let ml_bytes = fs::read(&rep.manifest_list_path).unwrap();
        assert_eq!(&ml_bytes[0..4], b"Obj\x01", "manifest-list must be binary Avro OCF");
        assert!(rep.manifest_list_path.ends_with(".avro"));

        // Verify Iceberg v2 metadata JSON references the Avro manifest-list cleanly!
        let meta_str = fs::read_to_string(&rep.metadata_path).unwrap();
        let meta = json::parse(&meta_str).unwrap();
        assert_eq!(meta.get("format-version").and_then(|v| v.as_i64()), Some(2));
        let snaps = meta.get("snapshots").and_then(|v| v.as_array()).unwrap();
        let ml_uri = snaps[0].get("manifest-list").and_then(|v| v.as_str()).unwrap();
        assert!(ml_uri.ends_with(".avro"), "Iceberg v2 manifest-list must be .avro: {ml_uri}");

        let rep2 = export_iceberg_v2_local(&dir, "agent_spans", &cols, &rows[..1]).unwrap();
        assert_eq!(rep2.sequence_number, 2);
        let current = fs::read(&rep2.manifest_list_path).unwrap();
        let entries = decode_manifest_list_entries_from_avro(&current).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].manifest_path, local_file_uri(Path::new(&rep.manifest_path)));
        assert_eq!(entries[0].added_rows_count, 2);
        let (_, records) = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
            &rep2.table_location, &dir, None, None,
        ).unwrap();
        assert_eq!(records.len(), 3);
        assert!(records.iter().any(|r| r.get("trace_id") == Some(&rows[1][0])));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_iceberg_refresh_scheduler_incremental_watermarks_and_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "iceberg_refresh_sched_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sched = IcebergRefreshSchedule::new(
            "hourly-spans",
            "spans",
            dir.join("lake").to_string_lossy().as_ref(),
            false,
            "SELECT trace_id, model FROM spans",
            3600,
        )
        .unwrap();
        let scheduler = IcebergRefreshScheduler::open(&dir).unwrap();
        scheduler.upsert(sched).unwrap();

        let cols = vec!["trace_id".into(), "model".into()];
        let r1 = vec![JsonValue::String("t1".into()), JsonValue::String("gpt-5".into())];
        let r2 = vec![JsonValue::String("t2".into()), JsonValue::String("claude-4".into())];

        let batch1 = scheduler
            .filter_rows_for_tick("hourly-spans", &cols, vec![r1.clone()])
            .unwrap();
        assert_eq!(batch1.rows.len(), 1);
        let rep1 = export_iceberg_v2_local(dir.join("lake"), "spans", &cols, &batch1.rows).unwrap();
        scheduler
            .finish_tick_success("hourly-spans", batch1.rows.len(), Some(&rep1), batch1.fingerprints, 100)
            .unwrap();

        let batch_empty = scheduler
            .filter_rows_for_tick("hourly-spans", &cols, vec![r1.clone()])
            .unwrap();
        assert!(batch_empty.rows.is_empty());

        let batch2 = scheduler
            .filter_rows_for_tick("hourly-spans", &cols, vec![r1.clone(), r2.clone()])
            .unwrap();
        assert_eq!(batch2.rows, vec![r2.clone()]);
        let rep2 = export_iceberg_v2_local(dir.join("lake"), "spans", &cols, &batch2.rows).unwrap();
        assert_eq!(rep2.sequence_number, 2);
        scheduler
            .finish_tick_success("hourly-spans", batch2.rows.len(), Some(&rep2), batch2.fingerprints, 200)
            .unwrap();

        let reopened = IcebergRefreshScheduler::open(&dir).unwrap();
        let got = reopened.get("hourly-spans").unwrap();
        assert_eq!(got.last_sequence_number, Some(2));
        assert_eq!(got.total_rows_exported, 2);
        let batch3 = reopened
            .filter_rows_for_tick("hourly-spans", &cols, vec![r1, r2])
            .unwrap();
        assert!(batch3.rows.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pick_latest_metadata_filename_unified_ordering_and_pure_uuid_guard() {
        let names = vec![
            "00000-11111111-2222-3333-4444-555555555555.metadata.json".to_string(),
            "00009-ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb.metadata.json".to_string(),
            "00010-00000000-1111-2222-3333-444444444444.metadata.json".to_string(),
            "99999-ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb.metadata.json".to_string(),
            "100000-00000000-1111-2222-3333-444444444444.metadata.json".to_string(),
            // Pure UUID whose first 8 hex chars are all digits must NOT be misparsed as version 12345678.
            "12345678-1111-2222-3333-444444444444.metadata.json".to_string(),
            ".999999-11111111-2222-3333-4444-555555555555.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(names),
            Some("100000-00000000-1111-2222-3333-444444444444.metadata.json".to_string())
        );

        // Numeric ordering spans vN and NNNNN-<uuid> cleanly in both directions.
        let uuid_wins = vec![
            "v1.metadata.json".to_string(),
            "00002-11111111-2222-3333-4444-555555555555.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(uuid_wins),
            Some("00002-11111111-2222-3333-4444-555555555555.metadata.json".to_string())
        );

        let v_wins = vec![
            "00002-11111111-2222-3333-4444-555555555555.metadata.json".to_string(),
            "v3.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(v_wins),
            Some("v3.metadata.json".to_string())
        );

        // 00010 beats 00009 and 00000 even when UUID suffix is lexicographically smaller.
        let ten_beats_nine = vec![
            "00000-ffffffff-2222-3333-4444-555555555555.metadata.json".to_string(),
            "00009-ffffffff-2222-3333-4444-555555555555.metadata.json".to_string(),
            "00010-00000000-2222-3333-4444-555555555555.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(ten_beats_nine),
            Some("00010-00000000-2222-3333-4444-555555555555.metadata.json".to_string())
        );

        // Pure UUID alone still falls back to lexicographic selection.
        assert_eq!(
            parse_uuid_metadata_version("12345678-1111-2222-3333-444444444444.metadata.json"),
            None
        );
        assert_eq!(
            pick_latest_metadata_filename(vec![
                "12345678-1111-2222-3333-444444444444.metadata.json".to_string(),
            ]),
            Some("12345678-1111-2222-3333-444444444444.metadata.json".to_string())
        );
    }

    #[test]
    fn test_create_iceberg_v2_refuses_non_empty_metadata_dir() {
        let dir = std::env::temp_dir().join(format!(
            "iceberg_create_refuse_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let meta_dir = dir.join("metadata");
        fs::create_dir_all(&meta_dir).unwrap();
        let existing_name = "00000-11111111-2222-3333-4444-555555555555.metadata.json";
        fs::write(meta_dir.join(existing_name), b"{}").unwrap();

        let cols = vec!["id".to_string()];
        let rows = vec![vec![JsonValue::Int(1)]];

        let err = create_iceberg_v2_local(&dir, "events", &cols, &rows, false, false)
            .expect_err("create_iceberg_v2_local must refuse non-empty metadata/ dir");
        assert!(
            matches!(err, DbError::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists)
                && err.to_string().contains("Iceberg commit conflict"),
            "expected AlreadyExists commit conflict, got {err:?}"
        );
        assert!(
            !meta_dir.join("v1.metadata.json").exists(),
            "refused create must not write v1.metadata.json"
        );

        let store: Arc<dyn ObjectStore> = Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        store
            .put(&format!("tbl/metadata/{existing_name}"), b"{}")
            .unwrap();
        let oerr = create_iceberg_v2_object_store(&store, "tbl", "events", &cols, &rows, false, false)
            .expect_err("create_iceberg_v2_object_store must refuse non-empty metadata/ dir");
        assert!(
            matches!(oerr, DbError::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists)
                && oerr.to_string().contains("Iceberg commit conflict"),
            "expected AlreadyExists commit conflict, got {oerr:?}"
        );
        assert!(
            !store.exists("tbl/metadata/v1.metadata.json").unwrap(),
            "refused object-store create must not write v1.metadata.json"
        );

        let _ = fs::remove_dir_all(&dir);
    }


    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn build_catalog_table_with_plain_v4_and_gzip_v5(dir: &Path) {
        let cols = vec!["id".to_string(), "label".to_string()];
        let mut meta_bytes: Vec<Vec<u8>> = Vec::new();
        for seq in 1..=5i64 {
            let rows = vec![vec![
                JsonValue::Int(seq),
                JsonValue::String(format!("row_v{seq}")),
            ]];
            let rep = if seq == 1 {
                export_iceberg_v2_local(dir, "gzip_events", &cols, &rows).unwrap()
            } else {
                append_iceberg_v2_data_local(dir, "gzip_events", &cols, &rows).unwrap()
            };
            meta_bytes.push(fs::read(&rep.metadata_path).unwrap());
        }

        let meta_dir = dir.join("metadata");
        let _ = fs::remove_file(meta_dir.join("version-hint.text"));
        for seq in 1..=5i64 {
            let _ = fs::remove_file(meta_dir.join(format!("v{seq}.metadata.json")));
        }

        // Write 00000..=00004 as plain UUID metadata files (up to snapshot 4).
        fs::write(
            meta_dir.join("00000-11111111-2222-3333-4444-555555555550.metadata.json"),
            &meta_bytes[0],
        )
        .unwrap();
        for idx in 1..=4usize {
            fs::write(
                meta_dir.join(format!(
                    "0000{idx}-11111111-2222-3333-4444-55555555555{idx}.metadata.json"
                )),
                &meta_bytes[idx - 1],
            )
            .unwrap();
        }
        // Write 00005 as gzip-compressed metadata (.gz.metadata.json) holding snapshot 5.
        fs::write(
            meta_dir.join("00005-11111111-2222-3333-4444-555555555555.gz.metadata.json"),
            gzip_bytes(&meta_bytes[4]),
        )
        .unwrap();
    }

    fn build_object_store_table_with_plain_v4_and_gzip_v5(
        store: &Arc<dyn ObjectStore>,
        prefix: &str,
    ) {
        let cols = vec!["id".to_string(), "label".to_string()];
        let mut meta_bytes: Vec<Vec<u8>> = Vec::new();
        for seq in 1..=5i64 {
            let rows = vec![vec![
                JsonValue::Int(seq),
                JsonValue::String(format!("remote_v{seq}")),
            ]];
            if seq == 1 {
                export_iceberg_v2_object_store(store, prefix, "gzip_events", &cols, &rows).unwrap();
            } else {
                append_iceberg_v2_data_object_store(store, prefix, "gzip_events", &cols, &rows)
                    .unwrap();
            }
            let key = format!("{prefix}/iceberg/gzip_events/metadata/v{seq}.metadata.json");
            meta_bytes.push(store.get_bounded(&key, MAX_ICEBERG_ARTIFACT_READ_BYTES).unwrap());
        }

        let meta_pfx = format!("{prefix}/iceberg/gzip_events/metadata");
        let _ = store.delete(&format!("{meta_pfx}/version-hint.text"));
        for seq in 1..=5i64 {
            let _ = store.delete(&format!("{meta_pfx}/v{seq}.metadata.json"));
        }

        store
            .put(
                &format!("{meta_pfx}/00000-11111111-2222-3333-4444-555555555550.metadata.json"),
                &meta_bytes[0],
            )
            .unwrap();
        for idx in 1..=4usize {
            store
                .put(
                    &format!(
                        "{meta_pfx}/0000{idx}-11111111-2222-3333-4444-55555555555{idx}.metadata.json"
                    ),
                    &meta_bytes[idx - 1],
                )
                .unwrap();
        }
        store
            .put(
                &format!("{meta_pfx}/00005-11111111-2222-3333-4444-555555555555.gz.metadata.json"),
                &gzip_bytes(&meta_bytes[4]),
            )
            .unwrap();
    }

    #[test]
    fn test_pick_latest_metadata_filename_selects_higher_version_gzip_metadata() {
        let names = vec![
            "00000-11111111-2222-3333-4444-555555555550.metadata.json".to_string(),
            "00001-11111111-2222-3333-4444-555555555551.metadata.json".to_string(),
            "00002-11111111-2222-3333-4444-555555555552.metadata.json".to_string(),
            "00003-11111111-2222-3333-4444-555555555553.metadata.json".to_string(),
            "00004-11111111-2222-3333-4444-555555555554.metadata.json".to_string(),
            "00005-11111111-2222-3333-4444-555555555555.gz.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(names),
            Some("00005-11111111-2222-3333-4444-555555555555.gz.metadata.json".to_string()),
            "higher-numbered .gz.metadata.json must win over older plain metadata"
        );

        let ten_gz = vec![
            "00009-ffffffff-2222-3333-4444-555555555555.metadata.json".to_string(),
            "00010-00000000-2222-3333-4444-555555555555.gz.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(ten_gz),
            Some("00010-00000000-2222-3333-4444-555555555555.gz.metadata.json".to_string())
        );

        let v_names = vec![
            "v4.metadata.json".to_string(),
            "v5.gz.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(v_names),
            Some("v5.gz.metadata.json".to_string()),
            "higher-numbered vN.gz.metadata.json must win over older plain vN"
        );

        // Pure UUID with leading digits and .gz suffix must still NOT be misparsed as a version.
        assert_eq!(
            parse_uuid_metadata_version("12345678-1111-2222-3333-444444444444.gz.metadata.json"),
            None
        );

        // Consecutive vN probing in latest_iceberg_metadata_name must advance into vN.gz directly
        // and at apply level 3, while preserving pre-level-3 plain probing at apply level 2.
        let v_files: HashSet<&str> = [
            "v1.metadata.json",
            "v2.metadata.json",
            "v3.metadata.json",
            "v4.metadata.json",
            "v5.gz.metadata.json",
        ]
        .into_iter()
        .collect();
        assert_eq!(
            latest_iceberg_metadata_name(None, |n| Ok(v_files.contains(n))).unwrap(),
            Some("v5.gz.metadata.json".to_string())
        );
        assert_eq!(
            latest_iceberg_metadata_name(Some("4"), |n| Ok(v_files.contains(n))).unwrap(),
            Some("v5.gz.metadata.json".to_string())
        );
        assert_eq!(
            latest_iceberg_metadata_name(Some("5"), |n| Ok(v_files.contains(n))).unwrap(),
            Some("v5.gz.metadata.json".to_string())
        );
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 203, || {
            let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_ICEBERG_GZIP_METADATA - 1,
            );
            assert_eq!(
                latest_iceberg_metadata_name(Some("4"), |n| Ok(v_files.contains(n))).unwrap(),
                Some("v4.metadata.json".to_string())
            );
        });
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 204, || {
            let _l3 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_ICEBERG_GZIP_METADATA,
            );
            assert_eq!(
                latest_iceberg_metadata_name(Some("4"), |n| Ok(v_files.contains(n))).unwrap(),
                Some("v5.gz.metadata.json".to_string())
            );
        });

        // Bounded decompression limit and malformed gzip header checks.
        let large_payload = vec![b'a'; 64 * 1024];
        let gz_large = gzip_bytes(&large_payload);
        assert!(matches!(
            decode_iceberg_metadata_bytes("00005-test.gz.metadata.json", &gz_large, 4096),
            Err(DbError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            decode_iceberg_metadata_bytes("00005-test.gz.metadata.json", b"not-gzip", 4096),
            Err(DbError::Corruption(_))
        ));
    }

    #[test]
    fn test_iceberg_gzip_v5_read_and_export_never_downgrade_to_plain_v4() {
        let root = std::env::temp_dir().join(format!(
            "iceberg_gzip_v5_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let tbl_dir = root.join("tbl");
        fs::create_dir_all(&tbl_dir).unwrap();
        build_catalog_table_with_plain_v4_and_gzip_v5(&tbl_dir);

        // 1. SQL SELECT * FROM iceberg('<dir>') via external_lake must read v5 (5 rows), never stale v4.
        let db_dir = root.join("db");
        let db = crate::engine::TrajectDb::open(
            crate::engine::DbConfig::new(&db_dir).with_external_access_policy(
                crate::storage::external_lake::ExternalAccessPolicy::with_local_root(&root),
            ),
        )
        .unwrap();
        let sql_res = db
            .query(&format!(
                "SELECT id, label FROM iceberg('{}') ORDER BY id ASC",
                local_file_uri(&tbl_dir)
            ))
            .expect("SELECT * FROM iceberg(...) must read v5 gzip metadata cleanly");
        assert_eq!(
            sql_res.rows.len(),
            5,
            "directory read must see v5 row from .gz.metadata.json, not stale v4"
        );
        assert_eq!(sql_res.rows[4][0], JsonValue::Int(5));
        assert_eq!(sql_res.rows[4][1], JsonValue::String("row_v5".into()));

        // 2. Catalog reader (iceberg_catalog.rs) must also read v5 (5 rows).
        let (_, cat_rows) = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
            &local_file_uri(&tbl_dir),
            &root,
            None,
            None,
        )
        .expect("read_iceberg_table_to_rows must read v5 gzip metadata cleanly");
        assert_eq!(cat_rows.len(), 5);
        assert!(cat_rows.iter().any(|r| r.get("id") == Some(&JsonValue::Int(5))));

        // 3. Apply-level parity: at levels 1 and 2, replicated apply matches v1.13.2 identically
        //    (lexical selection picks `00005-<uuid>.gz.metadata.json` -> UTF-8 Corruption); at
        //    level 3, replicated apply selects and decodes `00005-<uuid>.gz.metadata.json` cleanly.
        for legacy_level in [1u32, 2u32] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 200 + u64::from(legacy_level), || {
                let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(legacy_level);
                let err = db
                    .query(&format!(
                        "SELECT id, label FROM iceberg('{}') ORDER BY id ASC",
                        local_file_uri(&tbl_dir)
                    ))
                    .expect_err("below level 3, replicated apply must match v1.13.2 Corruption on 00005.gz");
                assert!(
                    matches!(err, DbError::Corruption(ref m) if m.contains("UTF-8")),
                    "level-{legacy_level} replicated apply must fail with UTF-8 corruption matching v1.13.2, got {err:?}"
                );
                let cat_err = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
                    &local_file_uri(&tbl_dir),
                    &root,
                    None,
                    None,
                )
                .expect_err("below level 3, catalog read must match v1.13.2 Corruption on 00005.gz");
                assert!(matches!(cat_err, DbError::Corruption(_)));
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 203, || {
            let _l3 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_ICEBERG_GZIP_METADATA,
            );
            let l3_res = db
                .query(&format!(
                    "SELECT id, label FROM iceberg('{}') ORDER BY id ASC",
                    local_file_uri(&tbl_dir)
                ))
                .expect("level-3 replicated apply must decode gzip metadata cleanly");
            assert_eq!(l3_res.rows.len(), 5);
            assert_eq!(l3_res.rows[4][0], JsonValue::Int(5));
        });

        // 4. Export append must build on v5 (writing v6.metadata.json, NEVER v5.metadata.json).
        let cols = vec!["id".to_string(), "label".to_string()];
        let v6_rows = vec![vec![JsonValue::Int(6), JsonValue::String("row_v6".into())]];
        let rep6 = append_iceberg_v2_data_local(&tbl_dir, "gzip_events", &cols, &v6_rows)
            .expect("append onto gzip v5 table must advance cleanly to v6");
        assert!(
            rep6.metadata_path.ends_with("v6.metadata.json"),
            "export must write v6.metadata.json, not overwrite/fork v5 (got {})",
            rep6.metadata_path
        );
        assert!(
            !tbl_dir.join("metadata/v5.metadata.json").exists(),
            "export must never write v5.metadata.json when 00005-<uuid>.gz.metadata.json exists"
        );
        let after_append = db
            .query(&format!(
                "SELECT id, label FROM iceberg('{}') ORDER BY id ASC",
                local_file_uri(&tbl_dir)
            ))
            .unwrap();
        assert_eq!(
            after_append.rows.len(),
            6,
            "read after append must preserve all v5 gzip rows plus v6 appended row"
        );
        assert_eq!(after_append.rows[4][0], JsonValue::Int(5));
        assert_eq!(after_append.rows[5][0], JsonValue::Int(6));

        // 5. Corrupt 00005.gz on top of valid 00004 plain must fail closed on both read & export.
        let corrupt_dir = root.join("corrupt_tbl");
        fs::create_dir_all(&corrupt_dir).unwrap();
        build_catalog_table_with_plain_v4_and_gzip_v5(&corrupt_dir);
        fs::write(
            corrupt_dir.join("metadata/00005-11111111-2222-3333-4444-555555555555.gz.metadata.json"),
            b"\x1f\x8bcorrupt-gzip-payload",
        )
        .unwrap();
        assert!(
            matches!(
                db.query(&format!("SELECT * FROM iceberg('{}')", local_file_uri(&corrupt_dir))),
                Err(DbError::Corruption(_))
            ),
            "corrupt v5 gzip metadata must error rather than falling back to stale v4"
        );
        assert!(
            matches!(
                append_iceberg_v2_data_local(&corrupt_dir, "gzip_events", &cols, &v6_rows),
                Err(DbError::Corruption(_))
            ),
            "export over corrupt v5 gzip metadata must error rather than appending onto stale v4"
        );
        assert!(!corrupt_dir.join("metadata/v5.metadata.json").exists());
        assert!(!corrupt_dir.join("metadata/v6.metadata.json").exists());

        // 6. Hadoop vN layout with v1..v4 plain and v5.gz.metadata.json (no hint / stale hint).
        let v_dir = root.join("hadoop_v5_gz");
        fs::create_dir_all(&v_dir).unwrap();
        for seq in 1..=5i64 {
            let rows = vec![vec![
                JsonValue::Int(seq),
                JsonValue::String(format!("h_v{seq}")),
            ]];
            if seq == 1 {
                export_iceberg_v2_local(&v_dir, "hadoop_events", &cols, &rows).unwrap();
            } else {
                append_iceberg_v2_data_local(&v_dir, "hadoop_events", &cols, &rows).unwrap();
            }
        }
        let v5_raw = fs::read(v_dir.join("metadata/v5.metadata.json")).unwrap();
        fs::remove_file(v_dir.join("metadata/v5.metadata.json")).unwrap();
        fs::write(v_dir.join("metadata/v5.gz.metadata.json"), gzip_bytes(&v5_raw)).unwrap();
        fs::write(v_dir.join("metadata/version-hint.text"), b"4").unwrap();
        let h_sql = db
            .query(&format!(
                "SELECT id, label FROM iceberg('{}') ORDER BY id ASC",
                local_file_uri(&v_dir)
            ))
            .expect("Hadoop table with v5.gz.metadata.json must read v5 even with stale hint 4");
        assert_eq!(h_sql.rows.len(), 5);
        assert_eq!(h_sql.rows[4][1], JsonValue::String("h_v5".into()));
        let h_err = append_iceberg_v2_data_local(&v_dir, "hadoop_events", &cols, &v6_rows)
            .expect_err("export into v5.gz.metadata.json table must be refused to prevent filename-mismatch races");
        assert!(
            matches!(h_err, DbError::InvalidArgument(ref m) if m.contains("v5.gz.metadata.json")),
            "expected clear InvalidArgument refusal for v5.gz export, got {h_err:?}"
        );
        assert!(!v_dir.join("metadata/v5.metadata.json").exists());
        assert!(!v_dir.join("metadata/v6.metadata.json").exists());

        // 7. Object-store (remote) table with 00000..=00004 plain and 00005 gzip.
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        build_object_store_table_with_plain_v4_and_gzip_v5(&store, "warehouse");

        let remote_db_dir = root.join("remote_db");
        let remote_db = crate::engine::TrajectDb::open(
            crate::engine::DbConfig::new(&remote_db_dir).with_external_access_policy(
                crate::storage::external_lake::ExternalAccessPolicy::with_local_root(&root)
                    .mount_object_store(
                        crate::storage::external_lake::ExternalScheme::S3,
                        "warehouse",
                        crate::storage::external_lake::ObjectStoreMount::include_bucket(Arc::clone(
                            &store,
                        )),
                    ),
            ),
        )
        .unwrap();
        let remote_sql = remote_db
            .query("SELECT id, label FROM iceberg('s3://warehouse/iceberg/gzip_events') ORDER BY id ASC")
            .expect("remote SELECT * FROM iceberg(...) must decode v5 gzip metadata");
        assert_eq!(remote_sql.rows.len(), 5);
        assert_eq!(remote_sql.rows[4][0], JsonValue::Int(5));
        assert_eq!(remote_sql.rows[4][1], JsonValue::String("remote_v5".into()));

        let (_, remote_rows) = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
            "s3://warehouse/iceberg/gzip_events",
            &root,
            Some(&store),
            None,
        )
        .expect("remote catalog read must decode v5 gzip metadata");
        assert_eq!(remote_rows.len(), 5);
        assert!(remote_rows.iter().any(|r| r.get("id") == Some(&JsonValue::Int(5))));

        let remote_rep6 = append_iceberg_v2_data_object_store(
            &store,
            "warehouse",
            "gzip_events",
            &cols,
            &v6_rows,
        )
        .expect("remote export append onto gzip v5 table must advance cleanly to v6");
        assert!(
            remote_rep6.metadata_path.ends_with("v6.metadata.json"),
            "remote export must write v6.metadata.json, got {}",
            remote_rep6.metadata_path
        );
        assert!(
            !store
                .exists("warehouse/iceberg/gzip_events/metadata/v5.metadata.json")
                .unwrap(),
            "remote export must never write v5.metadata.json over 00005 gzip"
        );
        let (_, remote_after) = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
            "s3://warehouse/iceberg/gzip_events",
            &root,
            Some(&store),
            None,
        )
        .unwrap();
        assert_eq!(remote_after.len(), 6);
        let remote_sql_after = remote_db
            .query("SELECT id, label FROM iceberg('s3://warehouse/iceberg/gzip_events') ORDER BY id ASC")
            .unwrap();
        assert_eq!(remote_sql_after.rows.len(), 6);
        assert_eq!(remote_sql_after.rows[4][0], JsonValue::Int(5));
        assert_eq!(remote_sql_after.rows[5][0], JsonValue::Int(6));
        drop(remote_db);

        drop(db);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_iceberg_other_compressed_codecs_never_downgrade_and_error_clearly() {
        let root = std::env::temp_dir().join(format!(
            "tdb_iceberg_zst_test_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&root).unwrap();

        // 1. Version selection preserves numeric version across other codecs (zst, bz2, lz4, vN.zst)
        //    so higher-numbered compressed files always beat older plain files.
        let zst_names = vec![
            "00000-11111111-2222-3333-4444-555555555550.metadata.json".to_string(),
            "00004-11111111-2222-3333-4444-555555555554.metadata.json".to_string(),
            "00005-11111111-2222-3333-4444-555555555555.zst.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(zst_names),
            Some("00005-11111111-2222-3333-4444-555555555555.zst.metadata.json".to_string())
        );
        let bz2_names = vec![
            "v4.metadata.json".to_string(),
            "v5.bz2.metadata.json".to_string(),
        ];
        assert_eq!(
            pick_latest_metadata_filename(bz2_names),
            Some("v5.bz2.metadata.json".to_string())
        );
        // Uncompressed ref names with dots must remain uncompressed.
        assert_eq!(
            split_metadata_stem_and_codec("v5-ref-release.1.metadata.json"),
            Some(("v5-ref-release.1", None))
        );

        // 2. End-to-end read & export on a table whose latest metadata is 00005-<uuid>.zst.metadata.json
        //    must return a clear "compressed metadata is not supported" error (never stale v4).
        let tbl_dir = root.join("zst_tbl");
        fs::create_dir_all(&tbl_dir).unwrap();
        build_catalog_table_with_plain_v4_and_gzip_v5(&tbl_dir);
        fs::remove_file(
            tbl_dir.join("metadata/00005-11111111-2222-3333-4444-555555555555.gz.metadata.json"),
        )
        .unwrap();
        fs::write(
            tbl_dir.join("metadata/00005-11111111-2222-3333-4444-555555555555.zst.metadata.json"),
            b"\x28\xb5\x2f\xfdnot-plain-json",
        )
        .unwrap();

        let db = crate::engine::TrajectDb::open(
            crate::engine::DbConfig::new(root.join("db")).with_external_access_policy(
                crate::storage::external_lake::ExternalAccessPolicy::with_local_root(&root),
            ),
        )
        .unwrap();
        let sql_err = db
            .query(&format!("SELECT * FROM iceberg('{}')", local_file_uri(&tbl_dir)))
            .expect_err("zst metadata must fail with unsupported-codec error, never downgrade to v4");
        assert!(
            matches!(sql_err, DbError::Corruption(ref m) if m.contains("compressed metadata is not supported")),
            "expected 'compressed metadata is not supported', got {sql_err:?}"
        );
        let cat_err = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
            &local_file_uri(&tbl_dir),
            &root,
            None,
            None,
        )
        .expect_err("catalog read of zst metadata must fail cleanly");
        assert!(
            matches!(cat_err, DbError::Corruption(ref m) if m.contains("compressed metadata is not supported")),
            "expected 'compressed metadata is not supported', got {cat_err:?}"
        );
        let cols = vec!["id".to_string(), "label".to_string()];
        let v6_rows = vec![vec![JsonValue::Int(6), JsonValue::String("row_v6".into())]];
        let exp_err = append_iceberg_v2_data_local(&tbl_dir, "gzip_events", &cols, &v6_rows)
            .expect_err("export over zst metadata must fail cleanly");
        assert!(
            matches!(exp_err, DbError::Corruption(ref m) if m.contains("compressed metadata is not supported")),
            "expected 'compressed metadata is not supported', got {exp_err:?}"
        );
        assert!(!tbl_dir.join("metadata/v5.metadata.json").exists());
        assert!(!tbl_dir.join("metadata/v6.metadata.json").exists());

        drop(db);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_iceberg_below_level3_exact_v1132_parity_local_and_object_store() {
        let root = std::env::temp_dir().join(format!(
            "tdb_iceberg_v1132_parity_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let cols = vec!["id".to_string(), "label".to_string()];

        // Helper to create a 5-version local table and return raw metadata bytes for v1..=v5.
        let seed_local_table = |dir: &Path| -> Vec<Vec<u8>> {
            fs::create_dir_all(dir).unwrap();
            let mut metas = Vec::new();
            for seq in 1..=5i64 {
                let rows = vec![vec![
                    JsonValue::Int(seq),
                    JsonValue::String(format!("row_v{seq}")),
                ]];
                let rep = if seq == 1 {
                    export_iceberg_v2_local(dir, "parity_events", &cols, &rows).unwrap()
                } else {
                    append_iceberg_v2_data_local(dir, "parity_events", &cols, &rows).unwrap()
                };
                metas.push(fs::read(&rep.metadata_path).unwrap());
            }
            let meta_dir = dir.join("metadata");
            let _ = fs::remove_file(meta_dir.join("version-hint.text"));
            for seq in 1..=5i64 {
                let _ = fs::remove_file(meta_dir.join(format!("v{seq}.metadata.json")));
            }
            metas
        };

        // Folder 1 (local): 00000..=00004-<uuid>.metadata.json plain + 00005-<uuid>.gz.metadata.json
        let f1_local = root.join("folder1_uuid_gzip");
        fs::create_dir_all(&f1_local).unwrap();
        build_catalog_table_with_plain_v4_and_gzip_v5(&f1_local);

        // Folder 2 (local): v3.metadata.json plain (3 rows) + 00005-<uuid>.gz.metadata.json (5 rows)
        let f2_local = root.join("folder2_v3_and_uuid_gzip");
        let f2_metas = seed_local_table(&f2_local);
        fs::write(f2_local.join("metadata/v3.metadata.json"), &f2_metas[2]).unwrap();
        fs::write(
            f2_local.join("metadata/00005-11111111-2222-3333-4444-555555555555.gz.metadata.json"),
            gzip_bytes(&f2_metas[4]),
        )
        .unwrap();

        // Folder 3 (local): v3.metadata.json plain (3 rows) + 00005-<uuid>.metadata.json plain (5 rows)
        let f3_local = root.join("folder3_v3_and_uuid_plain");
        let f3_metas = seed_local_table(&f3_local);
        fs::write(f3_local.join("metadata/v3.metadata.json"), &f3_metas[2]).unwrap();
        fs::write(
            f3_local.join("metadata/00005-11111111-2222-3333-4444-555555555555.metadata.json"),
            &f3_metas[4],
        )
        .unwrap();

        // Same 3 folders on an ObjectStore.
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let seed_remote_table = |prefix: &str| -> Vec<Vec<u8>> {
            let mut metas = Vec::new();
            for seq in 1..=5i64 {
                let rows = vec![vec![
                    JsonValue::Int(seq),
                    JsonValue::String(format!("remote_v{seq}")),
                ]];
                if seq == 1 {
                    export_iceberg_v2_object_store(&store, prefix, "parity_events", &cols, &rows)
                        .unwrap();
                } else {
                    append_iceberg_v2_data_object_store(
                        &store,
                        prefix,
                        "parity_events",
                        &cols,
                        &rows,
                    )
                    .unwrap();
                }
                let key = format!("{prefix}/iceberg/parity_events/metadata/v{seq}.metadata.json");
                metas.push(store.get_bounded(&key, MAX_ICEBERG_ARTIFACT_READ_BYTES).unwrap());
            }
            let meta_pfx = format!("{prefix}/iceberg/parity_events/metadata");
            let _ = store.delete(&format!("{meta_pfx}/version-hint.text"));
            for seq in 1..=5i64 {
                let _ = store.delete(&format!("{meta_pfx}/v{seq}.metadata.json"));
            }
            metas
        };

        // Folder 1 (object store)
        build_object_store_table_with_plain_v4_and_gzip_v5(&store, "bucket-f1");
        let f1_uri = "s3://bucket-f1/iceberg/gzip_events";

        // Folder 2 (object store)
        let f2_rmetas = seed_remote_table("bucket-f2");
        store
            .put("bucket-f2/iceberg/parity_events/metadata/v3.metadata.json", &f2_rmetas[2])
            .unwrap();
        store
            .put(
                "bucket-f2/iceberg/parity_events/metadata/00005-11111111-2222-3333-4444-555555555555.gz.metadata.json",
                &gzip_bytes(&f2_rmetas[4]),
            )
            .unwrap();
        let f2_uri = "s3://bucket-f2/iceberg/parity_events";

        // Folder 3 (object store)
        let f3_rmetas = seed_remote_table("bucket-f3");
        store
            .put("bucket-f3/iceberg/parity_events/metadata/v3.metadata.json", &f3_rmetas[2])
            .unwrap();
        store
            .put(
                "bucket-f3/iceberg/parity_events/metadata/00005-11111111-2222-3333-4444-555555555555.metadata.json",
                &f3_rmetas[4],
            )
            .unwrap();
        let f3_uri = "s3://bucket-f3/iceberg/parity_events";

        let db = crate::engine::TrajectDb::open(
            crate::engine::DbConfig::new(root.join("db"))
                .with_external_access_policy(
                    crate::storage::external_lake::ExternalAccessPolicy::with_local_root(&root)
                        .mount_object_store(
                            crate::storage::external_lake::ExternalScheme::S3,
                            "bucket-f1",
                            crate::storage::external_lake::ObjectStoreMount::include_bucket(
                                Arc::clone(&store),
                            ),
                        )
                        .mount_object_store(
                            crate::storage::external_lake::ExternalScheme::S3,
                            "bucket-f2",
                            crate::storage::external_lake::ObjectStoreMount::include_bucket(
                                Arc::clone(&store),
                            ),
                        )
                        .mount_object_store(
                            crate::storage::external_lake::ExternalScheme::S3,
                            "bucket-f3",
                            crate::storage::external_lake::ObjectStoreMount::include_bucket(
                                Arc::clone(&store),
                            ),
                        ),
                ),
        )
        .unwrap();

        // Verify all 3 folders at BOTH apply level 1 and apply level 2 through iceberg() AND catalog,
        // on BOTH local filesystem AND object store.
        for legacy_level in [1u32, 2u32] {
            let exp_local = root.join(format!("f1_export_l{legacy_level}"));
            fs::create_dir_all(&exp_local).unwrap();
            build_catalog_table_with_plain_v4_and_gzip_v5(&exp_local);

            let sched_local = root.join(format!("f1_sched_l{legacy_level}"));
            fs::create_dir_all(&sched_local).unwrap();
            build_catalog_table_with_plain_v4_and_gzip_v5(&sched_local);

            let exp_pfx = format!("f1_exp_l{legacy_level}");
            build_object_store_table_with_plain_v4_and_gzip_v5(&store, &exp_pfx);

            let sched_pfx = format!("f1_sched_l{legacy_level}");
            build_object_store_table_with_plain_v4_and_gzip_v5(&store, &sched_pfx);

            crate::cluster::multi_raft::with_raft_apply_entry_for_test(
                0,
                300 + u64::from(legacy_level),
                || {
                    let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(legacy_level);

                    // Folder 1: 00000..00004 plain + 00005.gz -> lexical picks 00005.gz -> Corruption
                    for target in [local_file_uri(&f1_local), f1_uri.to_string()] {
                        let sql_err = db
                            .query(&format!("SELECT id FROM iceberg('{target}') ORDER BY id ASC"))
                            .expect_err("Folder 1 below level 3 must fail with Corruption");
                        assert!(
                            matches!(sql_err, DbError::Corruption(ref m) if m.contains("UTF-8")),
                            "level-{legacy_level} iceberg('{target}') got {sql_err:?}"
                        );
                        let opt_store = target.starts_with("s3://").then_some(&store);
                        let cat_err = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
                            &target, &root, opt_store, None,
                        )
                        .expect_err("Folder 1 catalog read below level 3 must fail with Corruption");
                        assert!(
                            matches!(cat_err, DbError::Corruption(_)),
                            "level-{legacy_level} catalog('{target}') got {cat_err:?}"
                        );
                    }

                    // Folder 2: v3 plain + 00005.gz -> v3 wins -> 3 rows cleanly
                    for target in [local_file_uri(&f2_local), f2_uri.to_string()] {
                        let sql_res = db
                            .query(&format!("SELECT id FROM iceberg('{target}') ORDER BY id ASC"))
                            .expect("Folder 2 below level 3 must read v3 cleanly");
                        assert_eq!(sql_res.rows.len(), 3, "level-{legacy_level} iceberg('{target}')");
                        let opt_store = target.starts_with("s3://").then_some(&store);
                        let (_, cat_rows) =
                            crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
                                &target, &root, opt_store, None,
                            )
                            .expect("Folder 2 catalog read below level 3 must read v3 cleanly");
                        assert_eq!(cat_rows.len(), 3, "level-{legacy_level} catalog('{target}')");
                    }

                    // Folder 3: v3 plain + 00005 plain -> v3 wins -> 3 rows cleanly
                    for target in [local_file_uri(&f3_local), f3_uri.to_string()] {
                        let sql_res = db
                            .query(&format!("SELECT id FROM iceberg('{target}') ORDER BY id ASC"))
                            .expect("Folder 3 below level 3 must read v3 cleanly");
                        assert_eq!(sql_res.rows.len(), 3, "level-{legacy_level} iceberg('{target}')");
                        let opt_store = target.starts_with("s3://").then_some(&store);
                        let (_, cat_rows) =
                            crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
                                &target, &root, opt_store, None,
                            )
                            .expect("Folder 3 catalog read below level 3 must read v3 cleanly");
                        assert_eq!(cat_rows.len(), 3, "level-{legacy_level} catalog('{target}')");
                    }

                    // Export and scheduled run into Folder 1 at levels 1 & 2 must write v1.metadata.json,
                    // matching v1.13.2 (which never listed the metadata directory on export).
                    let exp_rows = vec![vec![JsonValue::Int(99), JsonValue::String("legacy".into())]];

                    let rep_exp = export_iceberg_v2_local(&exp_local, "gzip_events", &cols, &exp_rows)
                        .expect("legacy export into Folder 1 must write v1.metadata.json");
                    assert!(
                        rep_exp.metadata_path.ends_with("v1.metadata.json"),
                        "level-{legacy_level} export wrote {}",
                        rep_exp.metadata_path
                    );

                    let rep_sched = append_iceberg_v2_scheduled_local(
                        &sched_local,
                        "gzip_events",
                        &cols,
                        &exp_rows,
                        false,
                    )
                    .expect("legacy scheduled run into Folder 1 must write v1.metadata.json");
                    assert!(
                        rep_sched.metadata_path.ends_with("v1.metadata.json"),
                        "level-{legacy_level} scheduled run wrote {}",
                        rep_sched.metadata_path
                    );

                    let rep_rexp = export_iceberg_v2_object_store(
                        &store,
                        &exp_pfx,
                        "gzip_events",
                        &cols,
                        &exp_rows,
                    )
                    .expect("legacy remote export into Folder 1 must write v1.metadata.json");
                    assert!(
                        rep_rexp.metadata_path.ends_with("v1.metadata.json"),
                        "level-{legacy_level} remote export wrote {}",
                        rep_rexp.metadata_path
                    );

                    let rep_rsched = append_iceberg_v2_scheduled_object_store(
                        &store,
                        &sched_pfx,
                        "gzip_events",
                        &cols,
                        &exp_rows,
                        false,
                    )
                    .expect("legacy remote scheduled run into Folder 1 must write v1.metadata.json");
                    assert!(
                        rep_rsched.metadata_path.ends_with("v1.metadata.json"),
                        "level-{legacy_level} remote scheduled run wrote {}",
                        rep_rsched.metadata_path
                    );
                },
            );
        }

        // At level 3 and on direct reads, Folders 1, 2, and 3 ALL select and decode version 5 (5 rows)!
        for target in [
            local_file_uri(&f1_local),
            local_file_uri(&f2_local),
            local_file_uri(&f3_local),
            f1_uri.to_string(),
            f2_uri.to_string(),
            f3_uri.to_string(),
        ] {
            let direct = db
                .query(&format!("SELECT id FROM iceberg('{target}') ORDER BY id ASC"))
                .expect("direct read must select version 5");
            assert_eq!(direct.rows.len(), 5, "direct iceberg('{target}')");
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 305, || {
                let _l3 = crate::cluster::apply_level::ApplyLevelScope::enter(
                    crate::cluster::apply_level::LEVEL_ICEBERG_GZIP_METADATA,
                );
                let l3 = db
                    .query(&format!("SELECT id FROM iceberg('{target}') ORDER BY id ASC"))
                    .expect("level-3 read must select version 5");
                assert_eq!(l3.rows.len(), 5, "level-3 iceberg('{target}')");
            });
        }

        // Object-store v5.gz.metadata.json table: reads succeed (5 rows), export refuses cleanly.
        let v_rmetas = seed_remote_table("v5gz_remote");
        store
            .put(
                "v5gz_remote/iceberg/parity_events/metadata/v5.gz.metadata.json",
                &gzip_bytes(&v_rmetas[4]),
            )
            .unwrap();
        let (_, v5gz_rows) = crate::storage::iceberg_catalog::read_iceberg_table_to_rows(
            "s3://v5gz_remote/iceberg/parity_events",
            &root,
            Some(&store),
            None,
        )
        .expect("remote v5.gz.metadata.json read must succeed");
        assert_eq!(v5gz_rows.len(), 5);
        let v5gz_err = append_iceberg_v2_data_object_store(
            &store,
            "v5gz_remote",
            "parity_events",
            &cols,
            &[vec![JsonValue::Int(6), JsonValue::String("six".into())]],
        )
        .expect_err("remote export into v5.gz.metadata.json must be refused");
        assert!(
            matches!(v5gz_err, DbError::InvalidArgument(ref m) if m.contains("v5.gz.metadata.json")),
            "expected clear refusal for remote v5.gz export, got {v5gz_err:?}"
        );
        assert!(
            !store
                .exists("v5gz_remote/iceberg/parity_events/metadata/v6.metadata.json")
                .unwrap()
        );

        drop(db);
        let _ = fs::remove_dir_all(&root);
    }
}
