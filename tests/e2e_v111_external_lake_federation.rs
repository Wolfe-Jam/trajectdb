//! End-to-End Integration Suite for TrajectDB v1.11.0 Track 6:
//! **Zero-ETL External Iceberg v2 & Parquet Lakehouse Federation**.
//!
//! Coverage:
//! 1. Hive-partitioned multi-file Parquet lake (`dt=2026-12-01..05` x `region=us|eu`, 20 columns,
//!    multiple row groups per file, all common Arrow types + nullable nulls): verifies partition
//!    pruning BEFORE footer reads (`files_pruned_by_partition > 0`), row-group min/max pruning
//!    (`row_groups_pruned > 0`), 2-column `ProjectionMask::roots` I/O reduction, S3/GCS glob
//!    object-store federation, and 100% exact parity against unpruned full scans.
//! 2. External Apache Iceberg Format v2 tables with BOTH Position Delete Files (`content = 1`)
//!    AND Equality Delete Files (`content = 2`, `PARQUET:field_id`, strict `<` sequence ordering),
//!    multiple snapshots, and named branches & tags (`refs`): verifies `Latest`, `SnapshotId`,
//!    `RefName`, `AsOfTimestampMs`, row-group pruning with exact global position delete offsets,
//!    projected scans excluding equality key columns, and S3 `ObjectStore` lazy byte-range reads.
//! 3. Live Federated Hybrid Join: joins real hot `TrajectDb` `spans` & `eval_scores` against
//!    external Parquet and Iceberg v2 lakehouse tables (`INNER` and `LEFT` joins with automatic
//!    semi-join predicate pushdown & projection), proving 100% exact join parity with zero ETL copy.
//! 4. Security & Anti-DoS Hardening: path traversal (`..`, `%2e%2e`, NUL), leaf & directory
//!    symlink escapes outside `allowed_local_roots`, SSRF/metadata IPs & invalid buckets,
//!    `max_rows_per_scan` / `max_files_per_scan` / `max_scan_bytes` caps, cross-tenant catalog
//!    isolation, and KMS TDE zero-plaintext + CRC32C + `0600` + downgrade protection on `TEXT01`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arrow_array::builder::{
    BinaryBuilder, BooleanBuilder, Date32Builder, Date64Builder, Decimal128Builder,
    Float32Builder, Float64Builder, Int16Builder, Int32Builder, Int64Builder, Int8Builder,
    LargeStringBuilder, StringBuilder, TimestampMicrosecondBuilder, UInt16Builder, UInt32Builder,
    UInt64Builder, UInt8Builder,
};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema, TimeUnit};
use parquet::arrow::{ArrowWriter, PARQUET_FIELD_ID_META_KEY};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::external_lake::{
    ExternalAccessPolicy, ExternalIcebergScanner, ExternalParquetScanner, ExternalPredicate,
    ExternalScanOptions, ExternalTableCatalog, ExternalTableFormat, ExternalTimeTravel,
    FederatedExternalSource, FederatedJoinSpec, FederatedJoinType, FederatedLakeExecutor,
    EXTERNAL_CATALOG_MAGIC,
};
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, append_iceberg_v2_data_object_store, export_iceberg_v2_local,
    export_iceberg_v2_object_store, write_iceberg_v2_equality_deletes_local,
    write_iceberg_v2_equality_deletes_object_store, write_iceberg_v2_position_deletes_local,
    write_iceberg_v2_position_deletes_object_store, IcebergPositionDelete,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v111_t6_{prefix}_{}_{}_{}",
            std::process::id(),
            seq,
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn writer_props_small_rgs(max_rg_rows: usize) -> WriterProperties {
    WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(1).unwrap()))
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_max_row_group_row_count(Some(max_rg_rows))
        .build()
}

/// Write a 20-column rich-Arrow-type Parquet file with multiple distinct row groups (`rg_count`
/// row groups x `rows_per_rg` rows) whose `id` and `score_f64` ranges are strictly disjoint across
/// row groups so Parquet min/max statistics can prune aggressively.
fn write_20col_multi_rg_parquet(
    base_id: i64,
    rg_count: usize,
    rows_per_rg: usize,
    dt_tag: &str,
    region_tag: &str,
) -> Vec<u8> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("seq_i32", DataType::Int32, false),
        Field::new("small_i16", DataType::Int16, false),
        Field::new("tiny_i8", DataType::Int8, false),
        Field::new("u8_col", DataType::UInt8, false),
        Field::new("u16_col", DataType::UInt16, false),
        Field::new("u32_col", DataType::UInt32, false),
        Field::new("u64_col", DataType::UInt64, false),
        Field::new("score_f64", DataType::Float64, false),
        Field::new("ratio_f32", DataType::Float32, false),
        Field::new("passed", DataType::Boolean, false),
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("notes", DataType::LargeUtf8, true),
        Field::new("payload_bin", DataType::Binary, true),
        Field::new("ts_us", DataType::Timestamp(TimeUnit::Microsecond, None), false),
        Field::new("day_d32", DataType::Date32, false),
        Field::new("day_d64", DataType::Date64, false),
        Field::new("amount_dec", DataType::Decimal128(12, 2), true),
        Field::new("category", DataType::Utf8, true),
        Field::new("wide_blob", DataType::Utf8, false),
    ]));

    let mut out = Vec::new();
    let props = writer_props_small_rgs(rows_per_rg);
    let mut writer = ArrowWriter::try_new(&mut out, Arc::clone(&schema), Some(props)).unwrap();

    for rg in 0..rg_count {
        let mut id_b = Int64Builder::with_capacity(rows_per_rg);
        let mut i32_b = Int32Builder::with_capacity(rows_per_rg);
        let mut i16_b = Int16Builder::with_capacity(rows_per_rg);
        let mut i8_b = Int8Builder::with_capacity(rows_per_rg);
        let mut u8_b = UInt8Builder::with_capacity(rows_per_rg);
        let mut u16_b = UInt16Builder::with_capacity(rows_per_rg);
        let mut u32_b = UInt32Builder::with_capacity(rows_per_rg);
        let mut u64_b = UInt64Builder::with_capacity(rows_per_rg);
        let mut f64_b = Float64Builder::with_capacity(rows_per_rg);
        let mut f32_b = Float32Builder::with_capacity(rows_per_rg);
        let mut bool_b = BooleanBuilder::with_capacity(rows_per_rg);
        let mut trace_b = StringBuilder::new();
        let mut notes_b = LargeStringBuilder::new();
        let mut bin_b = BinaryBuilder::new();
        let mut ts_b = TimestampMicrosecondBuilder::with_capacity(rows_per_rg);
        let mut d32_b = Date32Builder::with_capacity(rows_per_rg);
        let mut d64_b = Date64Builder::with_capacity(rows_per_rg);
        let mut dec_b = Decimal128Builder::with_capacity(rows_per_rg)
            .with_data_type(DataType::Decimal128(12, 2));
        let mut cat_b = StringBuilder::new();
        let mut wide_b = StringBuilder::new();

        for i in 0..rows_per_rg {
            let local_row = (rg * rows_per_rg + i) as i64;
            let id = base_id + local_row;
            id_b.append_value(id);
            i32_b.append_value(-(id as i32));
            i16_b.append_value((local_row % 1000) as i16);
            i8_b.append_value(((local_row % 100) - 50) as i8);
            u8_b.append_value((local_row % 250) as u8);
            u16_b.append_value((local_row % 60_000) as u16);
            u32_b.append_value(3_000_000_000u32 + (local_row as u32));
            u64_b.append_value(if local_row == 0 {
                u64::MAX
            } else {
                10_000_000_000u64 + local_row as u64
            });
            // Disjoint score bands per RG: RG0=[0..10), RG1=[100..110), RG2=[200..210), ...
            let score = (rg as f64) * 100.0 + (i as f64) * 0.05;
            f64_b.append_value(score);
            f32_b.append_value((rg as f32) + 0.25);
            bool_b.append_value(local_row % 2 == 0);
            trace_b.append_value(format!("tr-{dt_tag}-{region_tag}-{id:06}"));
            if local_row % 5 == 0 {
                notes_b.append_null();
                bin_b.append_null();
                dec_b.append_null();
                cat_b.append_null();
            } else {
                notes_b.append_value(format!("note-{id}"));
                bin_b.append_value([0xde, 0xad, (id & 0xff) as u8, 0xef]);
                dec_b.append_value(id as i128 * 100 + 45);
                cat_b.append_value(format!("cat_{rg}"));
            }
            ts_b.append_value(1_765_000_000_000_000 + id * 1_000);
            d32_b.append_value(20_420 + (rg as i32));
            d64_b.append_value(1_765_000_000_000 + id * 1_000);
            wide_b.append_value(format!("wide_payload_{id:08}_{}", "X".repeat(160)));
        }

        let cols: Vec<ArrayRef> = vec![
            Arc::new(id_b.finish()),
            Arc::new(i32_b.finish()),
            Arc::new(i16_b.finish()),
            Arc::new(i8_b.finish()),
            Arc::new(u8_b.finish()),
            Arc::new(u16_b.finish()),
            Arc::new(u32_b.finish()),
            Arc::new(u64_b.finish()),
            Arc::new(f64_b.finish()),
            Arc::new(f32_b.finish()),
            Arc::new(bool_b.finish()),
            Arc::new(trace_b.finish()),
            Arc::new(notes_b.finish()),
            Arc::new(bin_b.finish()),
            Arc::new(ts_b.finish()),
            Arc::new(d32_b.finish()),
            Arc::new(d64_b.finish()),
            Arc::new(dec_b.finish()),
            Arc::new(cat_b.finish()),
            Arc::new(wide_b.finish()),
        ];
        let batch = RecordBatch::try_new(Arc::clone(&schema), cols).unwrap();
        writer.write(&batch).unwrap();
        writer.flush().unwrap();
    }
    writer.close().unwrap();
    out
}

// =============================================================================
// TEST 1: Hive-Partitioned Multi-File Parquet Lake — Pruning, Projection & Parity
// =============================================================================

#[test]
fn decimal_predicates_use_scale_before_display_conversion() {
    let tmp = TempDirGuard::new("decimal_bounds");
    let file = tmp.path().join("amounts.parquet");
    // NULL, 999.45, 1000.45, 1001.45 and 1002.45.
    fs::write(&file, write_20col_multi_rg_parquet(998, 1, 5, "day", "region")).unwrap();
    let cfg = DbConfig::new(tmp.path().join("db"))
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(tmp.path()));
    let db = TrajectDb::open(cfg).unwrap();
    for (predicate, ids) in [
        ("amount_dec >= '999.46'", vec![1000, 1001, 1002]),
        ("amount_dec >= 1000", vec![1000, 1001, 1002]),
        ("amount_dec BETWEEN '999.45' AND '1000.45'", vec![999, 1000]),
        ("amount_dec IN ('01000.450', '1001.451')", vec![1000]),
        ("amount_dec >= '999.46' AND id + 1 = 1002", vec![1001]),
    ] {
        let sql = format!("SELECT id FROM parquet('file://{}') WHERE {predicate} ORDER BY id", file.display());
        let result = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        let expected: Vec<_> = ids.into_iter().map(|id| vec![JsonValue::Int(id)]).collect();
        assert_eq!(result.rows, expected, "{sql}");
    }
    let invalid = format!("SELECT id FROM parquet('file://{}') WHERE amount_dec >= 'bad'", file.display());
    assert!(db.query(&invalid).is_err());
}

#[test]
fn test_hive_partitioned_multi_file_parquet_pruning_projection_and_parity() {
    let tmp = TempDirGuard::new("hive_parquet");
    let lake_dir = tmp.path().join("events");
    let s3_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let gcs_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let dates = [
        "2026-12-01",
        "2026-12-02",
        "2026-12-03",
        "2026-12-04",
        "2026-12-05",
    ];
    let regions = ["us", "eu"];
    let rg_count = 5usize;
    let rows_per_rg = 120usize;
    let rows_per_file = (rg_count * rows_per_rg) as i64; // 600 rows/file -> 6,000 rows total

    let mut file_ordinal = 0i64;
    for dt in &dates {
        for region in &regions {
            let base_id = file_ordinal * 10_000;
            let pq_bytes = write_20col_multi_rg_parquet(base_id, rg_count, rows_per_rg, dt, region);

            let part_dir = lake_dir
                .join(format!("dt={dt}"))
                .join(format!("region={region}"));
            fs::create_dir_all(&part_dir).unwrap();
            fs::write(part_dir.join("part-000.parquet"), &pq_bytes).unwrap();

            let obj_key = format!("events/dt={dt}/region={region}/part-000.parquet");
            s3_store.put(&obj_key, &pq_bytes).unwrap();
            gcs_store.put(&obj_key, &pq_bytes).unwrap();
            file_ordinal += 1;
        }
    }

    let policy = ExternalAccessPolicy::with_local_root(tmp.path())
        .mount_s3_bucket("lake", Arc::clone(&s3_store))
        .mount_gs_bucket("gcs-lake", Arc::clone(&gcs_store));
    let scanner = ExternalParquetScanner::new(policy);

    // 1. Full unpruned scan (golden oracle!)
    let full = scanner
        .scan(
            &format!("file://{}", lake_dir.display()),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(full.rows.len(), (10 * rows_per_file) as usize);
    assert_eq!(
        full.columns.len(),
        22,
        "20 physical + 2 virtual Hive columns (dt, region)"
    );
    assert_eq!(full.stats.files_scanned, 10);
    assert_eq!(full.stats.files_pruned_by_partition, 0);
    assert_eq!(full.stats.row_groups_total, 50);
    assert_eq!(full.stats.row_groups_pruned, 0);

    // Verify rich Arrow type conversions on sample rows (id=0 has u64::MAX and NULLs, id=1 has Decimal128/Binary/LargeUtf8).
    let col_idx = |name: &str| -> usize { full.columns.iter().position(|c| c == name).unwrap() };
    let r0 = full
        .rows
        .iter()
        .find(|r| r[col_idx("id")] == JsonValue::Int(0))
        .unwrap();
    assert_eq!(
        r0[col_idx("u64_col")],
        JsonValue::String(u64::MAX.to_string())
    );
    assert_eq!(r0[col_idx("notes")], JsonValue::Null);
    assert_eq!(r0[col_idx("amount_dec")], JsonValue::Null);
    assert_eq!(r0[col_idx("category")], JsonValue::Null);
    assert_eq!(r0[col_idx("passed")], JsonValue::Bool(true));
    assert_eq!(r0[col_idx("dt")], JsonValue::String("2026-12-01".into()));
    assert_eq!(r0[col_idx("region")], JsonValue::String("us".into()));

    let r1 = full
        .rows
        .iter()
        .find(|r| r[col_idx("id")] == JsonValue::Int(1))
        .unwrap();
    assert_eq!(r1[col_idx("notes")], JsonValue::String("note-1".into()));
    assert_eq!(
        r1[col_idx("payload_bin")],
        JsonValue::String(base64_encode(&[0xde, 0xad, 1, 0xef]))
    );
    assert_eq!(r1[col_idx("amount_dec")], JsonValue::String("1.45".into()));
    assert_eq!(r1[col_idx("u32_col")], JsonValue::Int(3_000_000_001));
    assert_eq!(r1[col_idx("tiny_i8")], JsonValue::Int(-49));

    // 2. Partition-pruned + Row-Group-pruned + 2-column projected scan!
    // Target: dt IN ('2026-12-02', '2026-12-03') AND region = 'eu' AND score_f64 BETWEEN 200.0 AND 205.0
    // (matches ONLY 2 of 10 files -> 8 pruned by partition, and ONLY RG 2 of 5 -> 8 of 10 RGs pruned!)
    let pred = ExternalPredicate::And(vec![
        ExternalPredicate::In(
            "dt".into(),
            vec![
                JsonValue::String("2026-12-02".into()),
                JsonValue::String("2026-12-03".into()),
            ],
        ),
        ExternalPredicate::Eq("region".into(), JsonValue::String("eu".into())),
        ExternalPredicate::Between(
            "score_f64".into(),
            JsonValue::Float(200.0),
            JsonValue::Float(205.0),
        ),
    ]);

    let proj_2col = ExternalScanOptions::full()
        .with_projection(["trace_id", "score_f64"])
        .with_predicate(pred);
    let pruned = scanner
        .scan(&format!("file://{}", lake_dir.display()), &proj_2col)
        .unwrap();

    assert_eq!(pruned.columns, vec!["trace_id", "score_f64"]);
    assert_eq!(
        pruned.stats.files_pruned_by_partition, 8,
        "8 of 10 Hive partition files MUST be pruned before reading footers!"
    );
    assert_eq!(pruned.stats.files_scanned, 2);
    assert_eq!(pruned.stats.row_groups_total, 10);
    assert_eq!(
        pruned.stats.row_groups_pruned, 8,
        "8 of 10 row groups in the 2 surviving files MUST be pruned by min/max stats!"
    );
    assert!(
        pruned.stats.bytes_read * 10 < full.stats.bytes_read,
        "projected + pruned bytes_read ({}) must be >10x smaller than full scan ({})",
        pruned.stats.bytes_read,
        full.stats.bytes_read
    );

    // 100% exact parity against filtering the full unpruned oracle!
    let expected_2col: Vec<Vec<JsonValue>> = full
        .rows
        .iter()
        .filter(|r| {
            let dt = r[col_idx("dt")].as_str().unwrap();
            let reg = r[col_idx("region")].as_str().unwrap();
            let score = r[col_idx("score_f64")].as_f64().unwrap();
            (dt == "2026-12-02" || dt == "2026-12-03")
                && reg == "eu"
                && (200.0..=205.0).contains(&score)
        })
        .map(|r| {
            vec![
                r[col_idx("trace_id")].clone(),
                r[col_idx("score_f64")].clone(),
            ]
        })
        .collect();
    assert!(!expected_2col.is_empty());
    assert_eq!(
        pruned.rows, expected_2col,
        "100% exact parity against unpruned full scan"
    );

    // 3. Test Or / Gt / Ge / Lt / Le predicates + S3 & GCS glob prefix scanning!
    let or_pred = ExternalPredicate::And(vec![
        ExternalPredicate::Or(vec![
            ExternalPredicate::Lt("score_f64".into(), JsonValue::Float(1.0)),
            ExternalPredicate::Ge("score_f64".into(), JsonValue::Float(404.0)),
        ]),
        ExternalPredicate::Gt("dt".into(), JsonValue::String("2026-12-01".into())),
        ExternalPredicate::Le("dt".into(), JsonValue::String("2026-12-04".into())),
    ]);
    let s3_glob_res = scanner
        .scan(
            "s3://lake/events/dt=2026-12-*/*/*.parquet",
            &ExternalScanOptions::full()
                .with_projection(["trace_id", "dt", "score_f64"])
                .with_predicate(or_pred.clone()),
        )
        .unwrap();
    let gcs_glob_res = scanner
        .scan(
            "gs://gcs-lake/events/dt=2026-12-*/*/*.parquet",
            &ExternalScanOptions::full()
                .with_projection(["trace_id", "dt", "score_f64"])
                .with_predicate(or_pred),
        )
        .unwrap();
    assert_eq!(s3_glob_res.rows, gcs_glob_res.rows);
    assert_eq!(s3_glob_res.stats.files_pruned_by_partition, 4); // 12-01 (2) and 12-05 (2)
    assert!(s3_glob_res.stats.row_groups_pruned > 0);

    let expected_or: Vec<Vec<JsonValue>> = full
        .rows
        .iter()
        .filter(|r| {
            let dt = r[col_idx("dt")].as_str().unwrap();
            let score = r[col_idx("score_f64")].as_f64().unwrap();
            dt > "2026-12-01" && dt <= "2026-12-04" && (score < 1.0 || score >= 404.0)
        })
        .map(|r| {
            vec![
                r[col_idx("trace_id")].clone(),
                r[col_idx("dt")].clone(),
                r[col_idx("score_f64")].clone(),
            ]
        })
        .collect();
    assert_eq!(s3_glob_res.rows, expected_or);
}

// =============================================================================
// TEST 2: External Iceberg v2 — Position Deletes, Equality Deletes, Time-Travel & Refs
// =============================================================================

/// Build a multi-row-group Parquet file with explicit Iceberg `PARQUET:field_id` metadata
/// (`id=1`, `trace_id=2`, `score=3`, `tier=4`) so Iceberg v2 field-ID mapping and row-group
/// min/max pruning are exercised together with Position & Equality Deletes!
fn write_iceberg_multi_rg_data_file(path: &Path, ids: &[i64], rg_rows: usize) {
    let f = |fid: i32, name: &str, dt: DataType, nullable: bool| -> Field {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), fid.to_string());
        Field::new(name, dt, nullable).with_metadata(meta)
    };
    let schema = Arc::new(Schema::new(vec![
        f(1, "id", DataType::Int64, false),
        f(2, "trace_id", DataType::Utf8, false),
        f(3, "score", DataType::Float64, false),
        f(4, "tier", DataType::Utf8, false),
    ]));
    let mut out = Vec::new();
    let props = writer_props_small_rgs(rg_rows);
    let mut writer = ArrowWriter::try_new(&mut out, Arc::clone(&schema), Some(props)).unwrap();
    for chunk in ids.chunks(rg_rows) {
        let mut id_b = Int64Builder::with_capacity(chunk.len());
        let mut tr_b = StringBuilder::new();
        let mut sc_b = Float64Builder::with_capacity(chunk.len());
        let mut ti_b = StringBuilder::new();
        for &id in chunk {
            id_b.append_value(id);
            tr_b.append_value(format!("tr-{id:04}"));
            sc_b.append_value((id as f64) * 0.5);
            ti_b.append_value(if id % 2 == 0 { "gold" } else { "silver" });
        }
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(id_b.finish()),
                Arc::new(tr_b.finish()),
                Arc::new(sc_b.finish()),
                Arc::new(ti_b.finish()),
            ],
        )
        .unwrap();
        writer.write(&batch).unwrap();
        writer.flush().unwrap();
    }
    writer.close().unwrap();
    fs::write(path, out).unwrap();
}

#[test]
fn test_external_iceberg_v2_deletes_time_travel_branches_and_pruning() {
    let tmp = TempDirGuard::new("iceberg_v2");
    let table_dir = tmp.path().join("evals_iceberg");

    let cols = vec![
        "id".to_string(),
        "trace_id".to_string(),
        "score".to_string(),
        "tier".to_string(),
    ];

    // Snapshot 1 (seq = 1): 300 rows (id = 0..300)
    let snap1_rows: Vec<Vec<JsonValue>> = (0..300i64)
        .map(|id| {
            vec![
                JsonValue::Int(id),
                JsonValue::String(format!("tr-{id:04}")),
                JsonValue::Float((id as f64) * 0.5),
                JsonValue::String(if id % 2 == 0 { "gold" } else { "silver" }.into()),
            ]
        })
        .collect();
    let rep1 = export_iceberg_v2_local(&table_dir, "evals", &cols, &snap1_rows).unwrap();

    // Replace Snapshot 1's Parquet data file with an identical-content 3-row-group (100 rows/RG)
    // Parquet file carrying explicit `PARQUET:field_id` metadata so row-group pruning across
    // position deletes is rigorously tested!
    let ids_0_300: Vec<i64> = (0..300).collect();
    write_iceberg_multi_rg_data_file(Path::new(&rep1.data_file_path), &ids_0_300, 100);

    // Snapshot 2 (seq = 2): Position Delete File (`content = 1`) deleting pos 5 (RG0),
    // pos 110 & 111 (RG1), and pos 250 (RG2)!
    let pos_del_rep = write_iceberg_v2_position_deletes_local(
        &table_dir,
        &[
            IcebergPositionDelete::new(&rep1.data_file_path, 5),
            IcebergPositionDelete::new(&rep1.data_file_path, 110),
            IcebergPositionDelete::new(&rep1.data_file_path, 111),
            IcebergPositionDelete::new(&rep1.data_file_path, 250),
        ],
    )
    .unwrap();

    // Snapshot 3 (seq = 3): Equality Delete File (`content = 2`, `PARQUET:field_id`) deleting
    // `trace_id` in {"tr-0020", "tr-0150", "tr-0280"}!
    let eq_del_rep = write_iceberg_v2_equality_deletes_local(
        &table_dir,
        &["trace_id".to_string()],
        &[
            vec![JsonValue::String("tr-0020".into())],
            vec![JsonValue::String("tr-0150".into())],
            vec![JsonValue::String("tr-0280".into())],
        ],
    )
    .unwrap();

    // Snapshot 4 (seq = 4 > eq_delete_seq = 3): Append new rows including a RE-INSERTED
    // `trace_id = "tr-0150"` (id = 301) + id = 302 — verifying strict `<` sequence ordering
    // (`data_seq = 4` MUST NOT be deleted by `eq_delete_seq = 3`)!
    let snap4_append = vec![
        vec![
            JsonValue::Int(301),
            JsonValue::String("tr-0150".into()),
            JsonValue::Float(999.0),
            JsonValue::String("platinum".into()),
        ],
        vec![
            JsonValue::Int(302),
            JsonValue::String("tr-0302".into()),
            JsonValue::Float(1000.0),
            JsonValue::String("platinum".into()),
        ],
    ];
    let rep4 = append_iceberg_v2_data_local(&table_dir, "evals", &cols, &snap4_append).unwrap();

    // Inject deterministic distinct timestamps (`T1..T4`) and named branch/tag `refs` into the
    // latest `v4.metadata.json` so `RefName` and `AsOfTimestampMs` time-travel are deterministic!
    let t1 = 1_765_000_100_000i64;
    let t2 = 1_765_000_200_000i64;
    let t3 = 1_765_000_300_000i64;
    let t4 = 1_765_000_400_000i64;
    let ts_by_snap = [
        (rep1.snapshot_id, t1),
        (pos_del_rep.snapshot_id, t2),
        (eq_del_rep.snapshot_id, t3),
        (rep4.snapshot_id, t4),
    ];

    let meta_raw = fs::read_to_string(&rep4.metadata_path).unwrap();
    let JsonValue::Object(mut meta_obj) = json::parse(&meta_raw).unwrap() else {
        panic!("metadata root must be JSON object");
    };
    if let Some(JsonValue::Array(snaps)) = meta_obj.get_mut("snapshots") {
        for s in snaps.iter_mut() {
            if let JsonValue::Object(sm) = s
                && let Some(sid) = sm.get("snapshot-id").and_then(|v| v.as_i64())
                && let Some((_, ts)) = ts_by_snap.iter().find(|(id, _)| *id == sid)
            {
                sm.insert("timestamp-ms".into(), JsonValue::Int(*ts));
            }
        }
    }
    let mut new_snap_log = Vec::new();
    for (sid, ts) in ts_by_snap {
        let mut entry = BTreeMap::new();
        entry.insert("timestamp-ms".into(), JsonValue::Int(ts));
        entry.insert("snapshot-id".into(), JsonValue::Int(sid));
        new_snap_log.push(JsonValue::Object(entry));
    }
    meta_obj.insert("snapshot-log".into(), JsonValue::Array(new_snap_log));

    let mut refs = meta_obj
        .get("refs")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let make_ref = |sid: i64, rtype: &str| {
        let mut m = BTreeMap::new();
        m.insert("snapshot-id".into(), JsonValue::Int(sid));
        m.insert("type".into(), JsonValue::String(rtype.into()));
        JsonValue::Object(m)
    };
    refs.insert("release-v1".into(), make_ref(rep1.snapshot_id, "tag"));
    refs.insert(
        "exp/after-pos-del".into(),
        make_ref(pos_del_rep.snapshot_id, "branch"),
    );
    refs.insert("after-eq-del".into(), make_ref(eq_del_rep.snapshot_id, "tag"));
    meta_obj.insert("refs".into(), JsonValue::Object(refs));
    fs::write(
        &rep4.metadata_path,
        JsonValue::Object(meta_obj).to_canonical_string(),
    )
    .unwrap();

    let policy = ExternalAccessPolicy::with_local_root(tmp.path());
    let scanner = ExternalIcebergScanner::new(policy);
    let loc = format!("file://{}", table_dir.display());

    // A. Latest (Snapshot 4): 300 - 4 pos deletes - 3 eq deletes + 2 seq4 appends = 295 rows!
    let latest = scanner
        .scan(&loc, &ExternalTimeTravel::Latest, &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(latest.rows.len(), 295);
    assert_eq!(latest.stats.delete_files_applied, 2);
    assert_eq!(latest.stats.rows_deleted, 7);
    let latest_ids: HashSet<i64> = latest.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    for deleted in [5, 20, 110, 111, 150, 250, 280] {
        assert!(
            !latest_ids.contains(&deleted),
            "row {deleted} must be deleted in Latest"
        );
    }
    assert!(
        latest_ids.contains(&301),
        "re-inserted tr-0150 at seq=4 (> eq_delete_seq=3) MUST survive!"
    );
    assert!(latest_ids.contains(&302));

    // B. Explicit metadata.json path works too!
    let via_explicit_meta = scanner
        .scan(
            &format!("file://{}", rep4.metadata_path),
            &ExternalTimeTravel::Latest,
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(via_explicit_meta.rows, latest.rows);

    // C. SnapshotId time-travel!
    let at_s1 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::SnapshotId(rep1.snapshot_id),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(at_s1.rows.len(), 300);

    let at_s2 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::SnapshotId(pos_del_rep.snapshot_id),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(at_s2.rows.len(), 296);

    let at_s3 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::SnapshotId(eq_del_rep.snapshot_id),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(at_s3.rows.len(), 293);

    // D. RefName (tags & branches) time-travel!
    let tag_v1 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::RefName("release-v1".into()),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(tag_v1.rows, at_s1.rows);

    let branch_pos = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::RefName("exp/after-pos-del".into()),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(branch_pos.rows, at_s2.rows);

    let tag_eq = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::RefName("after-eq-del".into()),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(tag_eq.rows, at_s3.rows);

    // E. AsOfTimestampMs time-travel!
    let ts_1 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::AsOfTimestampMs(t1),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(ts_1.rows.len(), 300);
    let ts_2 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::AsOfTimestampMs(t2 + 50_000),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(ts_2.rows.len(), 296);
    let ts_3 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::AsOfTimestampMs(t3),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(ts_3.rows.len(), 293);
    let ts_4 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::AsOfTimestampMs(t4 + 999_999),
            &ExternalScanOptions::full(),
        )
        .unwrap();
    assert_eq!(ts_4.rows.len(), 295);

    // F. CRITICAL: Row-group min/max pruning + Position Delete global file_pos accuracy +
    //    Column projection EXCLUDING the equality delete key column (`trace_id`)!
    let pruned_proj = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::Latest,
            &ExternalScanOptions::full()
                .with_projection(["id", "score"])
                .with_predicate(ExternalPredicate::Between(
                    "id".into(),
                    JsonValue::Int(100),
                    JsonValue::Int(199),
                )),
        )
        .unwrap();
    assert_eq!(pruned_proj.columns, vec!["id", "score"]);
    assert!(
        pruned_proj.stats.row_groups_pruned >= 3,
        "expected >=3 row groups pruned (RG0, RG2, and seq4 file), got {}",
        pruned_proj.stats.row_groups_pruned
    );
    assert_eq!(
        pruned_proj.rows.len(),
        97,
        "100 rows in RG1 - 2 pos deletes (110,111) - 1 eq delete (150) = 97"
    );
    let expected_rg1: Vec<Vec<JsonValue>> = latest
        .rows
        .iter()
        .filter(|r| {
            let id = r[0].as_i64().unwrap();
            (100..=199).contains(&id)
        })
        .map(|r| vec![r[0].clone(), r[2].clone()])
        .collect();
    assert_eq!(pruned_proj.rows, expected_rg1);

    // G. Remote ObjectStore (`s3://`) Iceberg v2 table with BOTH Position + Equality Deletes!
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_rows: Vec<Vec<JsonValue>> = (1..=20i64)
        .map(|id| {
            vec![
                JsonValue::Int(id),
                JsonValue::String(format!("s3-tr-{id:02}")),
                JsonValue::Float((id as f64) * 1.5),
            ]
        })
        .collect();
    let s3_cols = vec!["id".into(), "trace_id".into(), "score".into()];
    let s3_rep1 =
        export_iceberg_v2_object_store(&store, "lakehouse", "remote_evals", &s3_cols, &s3_rows)
            .unwrap();
    write_iceberg_v2_position_deletes_object_store(
        &store,
        "lakehouse",
        "remote_evals",
        &[IcebergPositionDelete::new(&s3_rep1.data_file_path, 0)], // deletes id=1
    )
    .unwrap();
    write_iceberg_v2_equality_deletes_object_store(
        &store,
        "lakehouse",
        "remote_evals",
        &["trace_id".into()],
        &[vec![JsonValue::String("s3-tr-05".into())]], // deletes id=5
    )
    .unwrap();
    append_iceberg_v2_data_object_store(
        &store,
        "lakehouse",
        "remote_evals",
        &s3_cols,
        &[vec![
            JsonValue::Int(21),
            JsonValue::String("s3-tr-05".into()), // re-inserted after eq delete -> must survive!
            JsonValue::Float(99.0),
        ]],
    )
    .unwrap();

    let s3_policy = ExternalAccessPolicy::fail_closed().with_default_object_store(store);
    let s3_scanner = ExternalIcebergScanner::new(s3_policy);
    let s3_res = s3_scanner
        .scan_latest(&s3_rep1.table_location, &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(
        s3_res.rows.len(),
        19,
        "20 - 1 pos del - 1 eq del + 1 post-delete append = 19"
    );
    let s3_ids: HashSet<i64> = s3_res.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert!(!s3_ids.contains(&1));
    assert!(!s3_ids.contains(&5));
    assert!(s3_ids.contains(&21));
}

// =============================================================================
// TEST 3: Live Federated Join — Hot TrajectDb Spans/Scores x External Parquet & Iceberg v2
// =============================================================================

#[test]
fn test_live_federated_join_hot_trajectdb_spans_with_external_lake() {
    let tmp = TempDirGuard::new("fed_join");
    let db_dir = tmp.path().join("hot_db");
    let lake_root = tmp.path().join("external_lake");
    let pq_dir = lake_root.join("customer_tiers");
    let iceberg_dir = lake_root.join("eval_benchmarks_iceberg");
    let cat_dir = tmp.path().join("ext_catalog");
    fs::create_dir_all(&pq_dir).unwrap();

    // 1. Open a REAL TrajectDb and ingest live hot agent spans + eval scores!
    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    let now_ns = now_unix_nanos();
    let mut trace_hexes = Vec::new();
    for i in 0..8usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let trace_hex = tid.to_hex();
        trace_hexes.push(trace_hex.clone());

        let start_ns = now_ns + (i as u64) * 1_000_000;
        let span = Span {
            trace_id: tid,
            span_id: sid,
            name: format!("agent_step_{i}"),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 25_000_000,
            status: SpanStatus::Ok,
            model: if i % 2 == 0 {
                "claude-4-sonnet".into()
            } else {
                "gpt-5.4".into()
            },
            user_id: format!("cust_{:03}", i + 1), // cust_001 .. cust_008
            cost_usd: 0.01 * ((i + 1) as f64),
            ..Span::default()
        };
        db.ingest_span(span).unwrap();

        let score = EvalScore {
            score_id: SpanId::new_random().to_hex(),
            trace_id: tid,
            span_id: Some(sid),
            name: "accuracy".into(),
            value_num: Some(0.75 + 0.02 * (i as f64)),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: format!("eval_{i}"),
            experiment_id: "exp_v111".into(),
            dataset_item_id: format!("item_{i}"),
            created_ns: start_ns,
            version_ns: start_ns,
        };
        db.put_score(score).unwrap();
    }

    // Query live hot spans from TrajectDb (NO lake data ever ingested into TrajectDb!).
    let hot_spans = db
        .query("SELECT trace_id, user_id, model, cost_usd FROM spans")
        .unwrap();
    assert_eq!(hot_spans.rows.len(), 8);

    // 2. Build an external multi-row-group Parquet customer lake (1,000 customers across 5 RGs,
    //    where cust_001..cust_006 exist and cust_007..cust_008 do NOT exist -> tests LEFT vs INNER,
    //    plus cust_002 has TWO rows -> tests 1-to-many join expansion!).
    {
        let schema = Arc::new(Schema::new(vec![
            Field::new("customer_id", DataType::Utf8, false),
            Field::new("plan_tier", DataType::Utf8, false),
            Field::new("arr_usd", DataType::Int64, false),
            Field::new("region", DataType::Utf8, false),
            Field::new("secret_unprojected_blob", DataType::Utf8, false),
        ]));
        let mut all_cust_rows: Vec<(String, String, i64, String)> = Vec::new();
        for c in 1..=6 {
            all_cust_rows.push((
                format!("cust_{c:03}"),
                if c <= 3 { "enterprise" } else { "pro" }.into(),
                c * 50_000,
                if c % 2 == 0 { "eu" } else { "us" }.into(),
            ));
            if c == 2 {
                // Second contract row for cust_002 (1-to-many join verification!)
                all_cust_rows.push((
                    "cust_002".into(),
                    "enterprise_addon".into(),
                    25_000,
                    "eu".into(),
                ));
            }
        }
        // Add 993 extra cold lake customers across subsequent row groups (cust_010 .. cust_1002)
        // so semi-join pushdown prunes their row groups!
        for c in 10..=1002 {
            all_cust_rows.push((
                format!("cust_{c:04}"),
                "cold_archive".into(),
                1_000,
                "ap".into(),
            ));
        }

        let mut pq_out = Vec::new();
        let props = writer_props_small_rgs(200);
        let mut writer =
            ArrowWriter::try_new(&mut pq_out, Arc::clone(&schema), Some(props)).unwrap();
        for chunk in all_cust_rows.chunks(200) {
            let mut cid_b = StringBuilder::new();
            let mut tier_b = StringBuilder::new();
            let mut arr_b = Int64Builder::with_capacity(chunk.len());
            let mut reg_b = StringBuilder::new();
            let mut blob_b = StringBuilder::new();
            for (cid, tier, arr, reg) in chunk {
                cid_b.append_value(cid);
                tier_b.append_value(tier);
                arr_b.append_value(*arr);
                reg_b.append_value(reg);
                blob_b.append_value("B".repeat(128));
            }
            let batch = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(cid_b.finish()),
                    Arc::new(tier_b.finish()),
                    Arc::new(arr_b.finish()),
                    Arc::new(reg_b.finish()),
                    Arc::new(blob_b.finish()),
                ],
            )
            .unwrap();
            writer.write(&batch).unwrap();
            writer.flush().unwrap();
        }
        writer.close().unwrap();
        fs::write(pq_dir.join("customers.parquet"), pq_out).unwrap();
    }

    // 3. Build an external Iceberg v2 ground-truth lake table keyed by `trace_id` (matching
    //    traces 0..6, with trace 2 position-deleted and trace 4 equality-deleted!).
    let ice_cols = vec![
        "trace_id".to_string(),
        "ground_truth_label".to_string(),
        "human_score".to_string(),
    ];
    let ice_rows: Vec<Vec<JsonValue>> = (0..6)
        .map(|i| {
            vec![
                JsonValue::String(trace_hexes[i].clone()),
                JsonValue::String(format!("label_{i}")),
                JsonValue::Float(0.90 + (i as f64) * 0.01),
            ]
        })
        .collect();
    let ice_rep =
        export_iceberg_v2_local(&iceberg_dir, "ground_truth", &ice_cols, &ice_rows).unwrap();
    write_iceberg_v2_position_deletes_local(
        &iceberg_dir,
        &[IcebergPositionDelete::new(&ice_rep.data_file_path, 2)], // deletes trace 2
    )
    .unwrap();
    write_iceberg_v2_equality_deletes_local(
        &iceberg_dir,
        &["trace_id".into()],
        &[vec![JsonValue::String(trace_hexes[4].clone())]], // deletes trace 4
    )
    .unwrap();

    // 4. Register BOTH external tables in KMS-encrypted `ExternalTableCatalog`!
    let kr = KeyRing::new(1, [0x7Au8; 32]);
    let policy = ExternalAccessPolicy::with_local_root(&lake_root);
    let catalog = Arc::new(ExternalTableCatalog::open(&cat_dir, Some(kr)).unwrap());
    catalog
        .create_from_ddl(
            "acme",
            &format!(
                "CREATE EXTERNAL TABLE ext_customers FORMAT PARQUET LOCATION 'file://{}'",
                pq_dir.join("customers.parquet").display()
            ),
            &policy,
        )
        .unwrap();
    catalog
        .create_from_ddl(
            "acme",
            &format!(
                "CREATE EXTERNAL TABLE ext_ground_truth FORMAT ICEBERG LOCATION 'file://{}'",
                iceberg_dir.display()
            ),
            &policy,
        )
        .unwrap();

    let executor = FederatedLakeExecutor::new(policy).with_catalog(Arc::clone(&catalog));

    // 5. INNER JOIN hot `spans` x external Parquet `ext_customers` (with semi-join pushdown + projection)!
    let inner_spec = FederatedJoinSpec {
        source: FederatedExternalSource::CatalogTable {
            caller_tenant: "acme".into(),
            is_admin: false,
            table_name: "ext_customers".into(),
            time_travel: ExternalTimeTravel::Latest,
        },
        join_type: FederatedJoinType::Inner,
        hot_join_column: "user_id".into(),
        external_join_column: "customer_id".into(),
        external_projection: Some(vec!["plan_tier".into(), "arr_usd".into()]),
        external_predicate: None,
        external_alias: Some("cust".into()),
        enable_semi_join_pushdown: true,
        max_output_rows: None,
    };
    let inner_res = executor
        .federated_join_query_result(&hot_spans, &inner_spec)
        .unwrap();
    assert_eq!(
        inner_res.columns,
        vec![
            "trace_id",
            "user_id",
            "model",
            "cost_usd",
            "plan_tier",
            "arr_usd"
        ]
    );
    // 6 matched hot rows (cust_001..cust_006), with cust_002 expanding to 2 rows => 7 output rows!
    assert_eq!(inner_res.matched_hot_rows, 6);
    assert_eq!(inner_res.unmatched_hot_rows, 2);
    assert_eq!(inner_res.rows.len(), 7);
    assert!(
        inner_res.external_scan_stats.row_groups_pruned >= 3,
        "semi-join pushdown MUST prune non-matching cold customer row groups (pruned={})",
        inner_res.external_scan_stats.row_groups_pruned
    );

    // 6. LEFT JOIN hot `spans` x external Parquet `ext_customers`!
    let mut left_spec = inner_spec.clone();
    left_spec.join_type = FederatedJoinType::Left;
    let left_res = executor
        .federated_join_query_result(&hot_spans, &left_spec)
        .unwrap();
    // 7 matched rows + 2 NULL-padded unmatched hot rows (cust_007, cust_008) => 9 output rows!
    assert_eq!(left_res.rows.len(), 9);
    assert_eq!(left_res.matched_hot_rows, 6);
    assert_eq!(left_res.unmatched_hot_rows, 2);
    let null_padded_count = left_res
        .rows
        .iter()
        .filter(|r| r[4] == JsonValue::Null && r[5] == JsonValue::Null)
        .count();
    assert_eq!(null_padded_count, 2);

    // 7. LEFT JOIN hot `spans` x external Iceberg v2 `ext_ground_truth` (with active
    //    Position + Equality Deletes)!
    let ice_left_spec = FederatedJoinSpec {
        source: FederatedExternalSource::CatalogTable {
            caller_tenant: "acme".into(),
            is_admin: false,
            table_name: "ext_ground_truth".into(),
            time_travel: ExternalTimeTravel::Latest,
        },
        join_type: FederatedJoinType::Left,
        hot_join_column: "trace_id".into(),
        external_join_column: "trace_id".into(),
        external_projection: Some(vec!["ground_truth_label".into(), "human_score".into()]),
        external_predicate: None,
        external_alias: Some("gt".into()),
        enable_semi_join_pushdown: true,
        max_output_rows: None,
    };
    let ice_join = executor
        .federated_join_query_result(&hot_spans, &ice_left_spec)
        .unwrap();
    // Traces 0, 1, 3, 5 survive Iceberg deletes (4 matched); traces 2 (pos-del), 4 (eq-del), 6, 7 are unmatched!
    assert_eq!(ice_join.rows.len(), 8);
    assert_eq!(ice_join.matched_hot_rows, 4);
    assert_eq!(ice_join.unmatched_hot_rows, 4);
    assert_eq!(ice_join.external_scan_stats.delete_files_applied, 2);

    // Verify exact label for every trace_id!
    let label_by_trace: HashMap<String, JsonValue> = ice_join
        .rows
        .iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), r[4].clone()))
        .collect();
    assert_eq!(
        label_by_trace[&trace_hexes[0]],
        JsonValue::String("label_0".into())
    );
    assert_eq!(
        label_by_trace[&trace_hexes[1]],
        JsonValue::String("label_1".into())
    );
    assert_eq!(
        label_by_trace[&trace_hexes[2]],
        JsonValue::Null,
        "trace 2 position-deleted in Iceberg v2"
    );
    assert_eq!(
        label_by_trace[&trace_hexes[3]],
        JsonValue::String("label_3".into())
    );
    assert_eq!(
        label_by_trace[&trace_hexes[4]],
        JsonValue::Null,
        "trace 4 equality-deleted in Iceberg v2"
    );
    assert_eq!(
        label_by_trace[&trace_hexes[5]],
        JsonValue::String("label_5".into())
    );
    assert_eq!(label_by_trace[&trace_hexes[6]], JsonValue::Null);
    assert_eq!(label_by_trace[&trace_hexes[7]], JsonValue::Null);

    // 8. Also join live hot `scores` table against Iceberg v2 `ext_ground_truth` (INNER join)!
    let hot_scores = db
        .query("SELECT trace_id, name, value_num FROM scores")
        .unwrap();
    assert_eq!(hot_scores.rows.len(), 8);
    let mut ice_inner_scores = ice_left_spec.clone();
    ice_inner_scores.join_type = FederatedJoinType::Inner;
    let scores_join = executor
        .federated_join_query_result(&hot_scores, &ice_inner_scores)
        .unwrap();
    assert_eq!(
        scores_join.rows.len(),
        4,
        "INNER join on live scores x Iceberg v2 must yield exact 4 surviving traces"
    );

    // Verify TrajectDb itself still contains zero external lake tables/copies!
    let hot_check = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(hot_check.rows[0][0], JsonValue::Int(8));
}

// =============================================================================
// TEST 4: Security, Symlink Escape, SSRF, Anti-DoS Caps, Tenant Isolation & KMS TDE TEXT01
// =============================================================================

#[test]
fn test_security_sandbox_dos_caps_tenant_isolation_and_kms_tde_text01() {
    let tmp = TempDirGuard::new("security_tde");
    let sandbox = tmp.path().join("sandbox");
    let outside = tmp.path().join("outside");
    let cat_dir = tmp.path().join("catalog");
    fs::create_dir_all(&sandbox).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Create legitimate Parquet inside sandbox AND secret Parquet outside sandbox.
    let valid_pq = write_20col_multi_rg_parquet(0, 3, 50, "2026-12-07", "us");
    let good_file = sandbox.join("good.parquet");
    let secret_file = outside.join("secret.parquet");
    fs::write(&good_file, &valid_pq).unwrap();
    fs::write(&secret_file, &valid_pq).unwrap();

    let policy = ExternalAccessPolicy::with_local_root(&sandbox);
    // Only the Unix-only symlink checks below use this scanner.
    #[cfg(unix)]
    let scanner = ExternalParquetScanner::new(policy.clone());

    // 1. Path traversal, NUL byte, percent-encoded traversal, and SSRF rejections!
    let bad_uris = [
        "../../etc/passwd",
        &format!("file://{}/../outside/secret.parquet", sandbox.display()),
        &format!("file://{}", secret_file.display()),
        "file://169.254.169.254/etc/passwd",
        "file://evil.example/etc/passwd",
        "file:/etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://evil.com/steal.parquet",
        "gopher://127.0.0.1:6379/_INFO",
        "s3://169.254.169.254/bucket/file.parquet",
        "s3://localhost/file.parquet",
        "s3://metadata.google.internal/computeMetadata/v1/",
        "s3://my-lake/../../etc/passwd",
        "s3://my-lake/%2e%2e/secret.parquet",
        "s3://my-lake/bad\0null.parquet",
        &format!("file://{}/good\0.parquet", sandbox.display()),
    ];
    for uri in bad_uris {
        assert!(
            policy.resolve_location(uri).is_err(),
            "security resolver MUST reject unsafe URI: {uri}"
        );
    }

    // 2. Symlink escapes (both leaf symlink AND intermediate directory symlink)!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let leaf_escape = sandbox.join("escape_leaf.parquet");
        symlink(&secret_file, &leaf_escape).unwrap();
        assert!(
            scanner
                .scan(
                    &format!("file://{}", leaf_escape.display()),
                    &ExternalScanOptions::full()
                )
                .is_err(),
            "leaf symlink escape outside allowed_local_roots MUST fail closed!"
        );

        let dir_escape = sandbox.join("escape_dir");
        symlink(&outside, &dir_escape).unwrap();
        assert!(
            scanner
                .scan(
                    &format!("file://{}/secret.parquet", dir_escape.display()),
                    &ExternalScanOptions::full()
                )
                .is_err(),
            "intermediate directory symlink escape MUST fail closed!"
        );
        // Even scanning the sandbox root directory must fail closed when a symlink is present!
        assert!(
            scanner
                .scan(
                    &format!("file://{}", sandbox.display()),
                    &ExternalScanOptions::full()
                )
                .is_err(),
            "directory walk MUST refuse symlink inside sandbox!"
        );
        let _ = fs::remove_file(&leaf_escape);
        let _ = fs::remove_file(&dir_escape);
    }

    // 3. Anti-DoS caps (`max_rows_per_scan`, `max_files_per_scan`, `max_scan_bytes`)!
    // `good.parquet` has 150 rows.
    let cap_rows_scanner =
        ExternalParquetScanner::new(policy.clone().with_max_rows_per_scan(50));
    let err_rows = cap_rows_scanner
        .scan(
            &format!("file://{}", good_file.display()),
            &ExternalScanOptions::full(),
        )
        .unwrap_err();
    assert!(
        matches!(err_rows, DbError::PayloadTooLarge(_)),
        "max_rows_per_scan violation must return PayloadTooLarge, got {err_rows:?}"
    );

    let cap_bytes_scanner = ExternalParquetScanner::new(policy.clone().with_max_scan_bytes(128));
    let err_bytes = cap_bytes_scanner
        .scan(
            &format!("file://{}", good_file.display()),
            &ExternalScanOptions::full(),
        )
        .unwrap_err();
    assert!(
        matches!(err_bytes, DbError::PayloadTooLarge(_)),
        "max_scan_bytes violation must return PayloadTooLarge, got {err_bytes:?}"
    );

    let multi_dir = sandbox.join("many_files");
    fs::create_dir_all(&multi_dir).unwrap();
    for i in 0..4 {
        fs::write(multi_dir.join(format!("part-{i}.parquet")), &valid_pq).unwrap();
    }
    let cap_files_scanner =
        ExternalParquetScanner::new(policy.clone().with_max_files_per_scan(2));
    let err_files = cap_files_scanner
        .scan(
            &format!("file://{}", multi_dir.display()),
            &ExternalScanOptions::full(),
        )
        .unwrap_err();
    assert!(
        matches!(err_files, DbError::PayloadTooLarge(_)),
        "max_files_per_scan violation must return PayloadTooLarge, got {err_files:?}"
    );

    // 4. KMS TDE Encrypted `TEXT01` Catalog — Zero Plaintext, 0600 Perms, CRC32C, Downgrade & Tenant Isolation!
    let key_ring = KeyRing::new(1, [0xA5u8; 32]);
    let catalog = Arc::new(ExternalTableCatalog::open(&cat_dir, Some(key_ring.clone())).unwrap());

    let s3_policy = ExternalAccessPolicy::with_local_root(&sandbox);
    catalog
        .register_table(
            "tenant_alpha",
            "ultra_secret_lake_table",
            ExternalTableFormat::Parquet,
            &format!("file://{}", good_file.display()),
            &s3_policy,
            BTreeMap::new(),
        )
        .unwrap();

    // Cross-tenant isolation checks!
    let err_get = catalog
        .get_table("tenant_beta", false, "tenant_alpha", "ultra_secret_lake_table")
        .unwrap_err();
    assert!(matches!(err_get, DbError::PermissionDenied(_)));

    let err_resolve = catalog
        .resolve_table("tenant_beta", false, "ultra_secret_lake_table")
        .unwrap_err();
    assert!(matches!(err_resolve, DbError::PermissionDenied(_)));

    let err_drop = catalog
        .drop_table("tenant_beta", false, "tenant_alpha", "ultra_secret_lake_table")
        .unwrap_err();
    assert!(matches!(err_drop, DbError::PermissionDenied(_)));

    assert!(
        catalog.list_tables("tenant_beta", false).unwrap().is_empty(),
        "tenant_beta must see 0 tables from tenant_alpha"
    );
    assert_eq!(
        catalog.list_tables("tenant_alpha", false).unwrap().len(),
        1
    );

    // FederatedLakeExecutor also enforces cross-tenant catalog denial!
    let exec = FederatedLakeExecutor::new(s3_policy.clone()).with_catalog(Arc::clone(&catalog));
    let err_scan = exec
        .scan_catalog_table(
            "tenant_beta",
            false,
            "ultra_secret_lake_table",
            &ExternalTimeTravel::Latest,
            &ExternalScanOptions::full(),
        )
        .unwrap_err();
    assert!(matches!(err_scan, DbError::PermissionDenied(_)));

    // Inspect raw `TEXT01` file on disk: magic, 0600 perms, ZERO plaintext!
    let cat_path = catalog.catalog_path().to_path_buf();
    let raw_bytes = fs::read(&cat_path).unwrap();
    assert_eq!(
        &raw_bytes[0..6],
        EXTERNAL_CATALOG_MAGIC,
        "catalog must start with TEXT01 magic"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cat_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "TEXT01 catalog file must have strict 0600 permissions"
        );
    }

    let raw_lossy = String::from_utf8_lossy(&raw_bytes);
    for forbidden in [
        "ultra_secret_lake_table",
        "tenant_alpha",
        "good.parquet",
        "sandbox",
    ] {
        assert!(
            !raw_lossy.contains(forbidden),
            "KMS TDE TEXT01 catalog leaked plaintext substring '{forbidden}' on disk!"
        );
    }

    // Reopen with valid KeyRing succeeds!
    drop(exec);
    drop(catalog);
    let reopened = ExternalTableCatalog::open(&cat_dir, Some(key_ring.clone())).unwrap();
    let entry = reopened
        .resolve_table("tenant_alpha", false, "ultra_secret_lake_table")
        .unwrap();
    assert_eq!(entry.name, "ultra_secret_lake_table");
    assert_eq!(entry.tenant_id, "tenant_alpha");

    // Reopen with NO KeyRing fails closed with PermissionDenied!
    let err_no_key = ExternalTableCatalog::open(&cat_dir, None).err().unwrap();
    assert!(matches!(err_no_key, DbError::PermissionDenied(_)));

    // Reopen with WRONG KeyRing fails closed!
    let wrong_kr = KeyRing::new(1, [0x11u8; 32]);
    assert!(ExternalTableCatalog::open(&cat_dir, Some(wrong_kr)).is_err());

    // Tamper 1 bit -> fails closed with CRC32C Corruption!
    let mut tampered = raw_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let tampered_path = tmp.path().join("tampered.text01");
    fs::write(&tampered_path, &tampered).unwrap();
    let err_crc = ExternalTableCatalog::open(&tampered_path, Some(key_ring.clone()))
        .err()
        .unwrap();
    assert!(matches!(err_crc, DbError::Corruption(_)));

    // Downgrade attack: plaintext TEXT01 catalog MUST be rejected when KeyRing is configured!
    let plain_dir = tmp.path().join("plain_cat");
    let plain_cat = ExternalTableCatalog::open(&plain_dir, None).unwrap();
    plain_cat
        .register_table(
            "tenant_alpha",
            "plain_tbl",
            ExternalTableFormat::Parquet,
            &format!("file://{}", good_file.display()),
            &s3_policy,
            BTreeMap::new(),
        )
        .unwrap();
    drop(plain_cat);
    let err_downgrade = ExternalTableCatalog::open(&plain_dir, Some(key_ring))
        .err()
        .unwrap();
    assert!(
        matches!(err_downgrade, DbError::Corruption(_)),
        "plaintext TEXT01 downgrade MUST be rejected when KeyRing is configured, got {err_downgrade:?}"
    );
}

// =============================================================================
// TEST 5: LocalFsObjectStore Mount, Zero-Match Pruning, Partition-Only Proj & Null/UInt/String Stats
// =============================================================================

#[test]
fn test_local_fs_mount_null_stats_zero_match_and_partition_only_proj() {
    let tmp = TempDirGuard::new("localfs_mount_edge");
    let obj_root = tmp.path().join("mock_s3_disk");
    let local_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_root).unwrap());

    for (idx, dt) in ["2026-12-01", "2026-12-02", "2026-12-03"].iter().enumerate() {
        let pq = write_20col_multi_rg_parquet((idx as i64) * 10_000, 4, 50, dt, "eu");
        local_store
            .put(&format!("warehouse/dt={dt}/region=eu/part-0.parquet"), &pq)
            .unwrap();
    }

    let policy = ExternalAccessPolicy::fail_closed()
        .mount_s3_bucket("disk-lake", Arc::clone(&local_store))
        .with_allowed_buckets(["disk-lake"]);
    let scanner = ExternalParquetScanner::new(policy.clone());

    // 1. LocalFsObjectStore S3 mount + UInt32 & String min/max row-group pruning!
    let full = scanner
        .scan("s3://disk-lake/warehouse", &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(full.rows.len(), 600);
    let col_idx = |name: &str| full.columns.iter().position(|c| c == name).unwrap();

    // Predicate on String (`trace_id`) + `IsNotNull("category")` + `Ne`!
    let pred = ExternalPredicate::And(vec![
        ExternalPredicate::Eq("dt".into(), JsonValue::String("2026-12-02".into())),
        ExternalPredicate::Between(
            "trace_id".into(),
            JsonValue::String("tr-2026-12-02-eu-010100".into()),
            JsonValue::String("tr-2026-12-02-eu-010149".into()),
        ),
        ExternalPredicate::IsNotNull("category".into()),
    ]);
    let res = scanner
        .scan(
            "s3://disk-lake/warehouse",
            &ExternalScanOptions::full()
                .with_projection(["id", "trace_id", "category"])
                .with_predicate(pred),
        )
        .unwrap();
    assert_eq!(res.stats.files_pruned_by_partition, 2);
    assert_eq!(
        res.stats.row_groups_pruned, 3,
        "String trace_id min/max stats must prune 3 of 4 row groups!"
    );
    let expected: Vec<Vec<JsonValue>> = full
        .rows
        .iter()
        .filter(|r| {
            r[col_idx("dt")].as_str() == Some("2026-12-02")
                && (10100..=10149).contains(&r[col_idx("id")].as_i64().unwrap())
                && r[col_idx("category")] != JsonValue::Null
        })
        .map(|r| {
            vec![
                r[col_idx("id")].clone(),
                r[col_idx("trace_id")].clone(),
                r[col_idx("category")].clone(),
            ]
        })
        .collect();
    assert_eq!(res.rows, expected);

    // 2. Partition-only projection (`["dt", "region"]`) -> zero physical column chunks decoded!
    let part_only = scanner
        .scan(
            "s3://disk-lake/warehouse",
            &ExternalScanOptions::full().with_projection(["dt", "region"]),
        )
        .unwrap();
    assert_eq!(part_only.columns, vec!["dt", "region"]);
    assert_eq!(part_only.rows.len(), 600);

    // 3. Zero-match partition pruning (0 files opened!) & zero-match row-group stats pruning!
    let zero_part = scanner
        .scan(
            "s3://disk-lake/warehouse",
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("dt".into(), JsonValue::String("2099-01-01".into()))),
        )
        .unwrap();
    assert_eq!(zero_part.rows.len(), 0);
    assert_eq!(zero_part.stats.files_pruned_by_partition, 3);
    assert_eq!(zero_part.stats.files_scanned, 0);
    assert_eq!(zero_part.stats.bytes_read, 0);

    let zero_stats = scanner
        .scan(
            "s3://disk-lake/warehouse",
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Gt("id".into(), JsonValue::Int(999_999_999))),
        )
        .unwrap();
    assert_eq!(zero_stats.rows.len(), 0);
    assert_eq!(zero_stats.stats.files_pruned_by_stats, 3);
    assert_eq!(zero_stats.stats.row_groups_pruned, 12);
    assert_eq!(zero_stats.columns.len(), 22);

    // 4. Disallowed bucket rejected by `allowed_buckets`!
    let err_bucket = scanner
        .scan("s3://other-bucket/warehouse", &ExternalScanOptions::full())
        .unwrap_err();
    assert!(matches!(err_bucket, DbError::PermissionDenied(_)));

    // 5. Empty hot rows on FederatedLakeExecutor performs ZERO external I/O!
    let exec = FederatedLakeExecutor::new(policy);
    let empty_join = exec
        .federated_join_with_hot_rows(
            &["id".to_string()],
            &[],
            &FederatedJoinSpec::left_parquet("s3://disk-lake/warehouse", "id", "id")
                .with_projection(["trace_id"]),
        )
        .unwrap();
    assert!(empty_join.rows.is_empty());
    assert_eq!(empty_join.external_scan_stats.files_scanned, 0);
    assert_eq!(empty_join.external_scan_stats.bytes_read, 0);
}

// =============================================================================
// TEST 6: Adversarial Iceberg Manifest Escape & Federated Join Output Cap
// =============================================================================

#[test]
fn test_adversarial_iceberg_manifest_escape_and_join_caps() {
    let tmp = TempDirGuard::new("iceberg_escape");
    let sandbox = tmp.path().join("sandbox");
    let tbl_a = sandbox.join("tenant_a_tbl");
    let tbl_b = sandbox.join("tenant_b_secret");
    fs::create_dir_all(&sandbox).unwrap();

    let cols = vec!["k".to_string(), "v".to_string()];
    let rows_a = vec![vec![JsonValue::String("a".into()), JsonValue::Int(1)]];
    let rows_b = vec![vec![JsonValue::String("secret".into()), JsonValue::Int(999)]];
    let rep_a = export_iceberg_v2_local(&tbl_a, "tbl_a", &cols, &rows_a).unwrap();
    let rep_b = export_iceberg_v2_local(&tbl_b, "tbl_b", &cols, &rows_b).unwrap();

    // Tamper tenant_a's v1.metadata.json so its `manifest-list` points across to tenant_b's manifest-list!
    let meta_raw = fs::read_to_string(&rep_a.metadata_path).unwrap();
    let tampered_meta = meta_raw.replace(
        &format!("file://{}", rep_a.manifest_list_path),
        &format!("file://{}", rep_b.manifest_list_path),
    );
    assert_ne!(meta_raw, tampered_meta);
    fs::write(&rep_a.metadata_path, tampered_meta).unwrap();

    // Even though BOTH tbl_a and tbl_b are inside `sandbox`, `ExternalIcebergScanner` pins
    // every manifest/data artifact strictly inside `tbl_a` -> cross-table manifest escape MUST fail!
    let policy = ExternalAccessPolicy::with_local_root(&sandbox);
    let ice_scanner = ExternalIcebergScanner::new(policy.clone());
    let err = ice_scanner
        .scan_latest(&format!("file://{}", tbl_a.display()), &ExternalScanOptions::full())
        .unwrap_err();
    assert!(
        matches!(err, DbError::PermissionDenied(_)),
        "cross-table Iceberg manifest escape MUST fail closed with PermissionDenied, got {err:?}"
    );

    // Federated join Cartesian explosion DoS cap (`max_output_rows`)!
    let dup_pq = sandbox.join("dup.parquet");
    let dup_bytes = write_20col_multi_rg_parquet(0, 1, 20, "2026-12-07", "us");
    fs::write(&dup_pq, dup_bytes).unwrap();
    let hot_rows: Vec<Vec<JsonValue>> = (0..10)
        .map(|_| vec![JsonValue::Bool(true)])
        .collect();
    let exec = FederatedLakeExecutor::new(policy);
    let err_cap = exec
        .federated_join_with_hot_rows(
            &["flag".to_string()],
            &hot_rows,
            &FederatedJoinSpec::inner_parquet(
                format!("file://{}", dup_pq.display()),
                "flag",
                "passed",
            )
            .with_max_output_rows(15),
        )
        .unwrap_err();
    assert!(
        matches!(err_cap, DbError::PayloadTooLarge(_)),
        "federated join exceeding max_output_rows must fail closed with PayloadTooLarge, got {err_cap:?}"
    );
}

// =============================================================================
// Lake Compatibility & Scaling Regression Suite
// =============================================================================

fn lake_avro_long(v: i64, out: &mut Vec<u8>) {
    let mut n = ((v << 1) ^ (v >> 63)) as u64;
    while (n & !0x7f) != 0 {
        out.push(((n & 0x7f) as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn lake_avro_int(v: i32, out: &mut Vec<u8>) {
    lake_avro_long(i64::from(v), out);
}

fn lake_avro_bytes(b: &[u8], out: &mut Vec<u8>) {
    lake_avro_long(b.len() as i64, out);
    out.extend_from_slice(b);
}

fn lake_avro_str(s: &str, out: &mut Vec<u8>) {
    lake_avro_bytes(s.as_bytes(), out);
}

fn lake_avro_ocf(schema_json: &str, datums: &[Vec<u8>]) -> Vec<u8> {
    let sync16 = *b"0123456789abcdef";
    let mut out = Vec::new();
    out.extend_from_slice(b"Obj\x01");
    lake_avro_long(2, &mut out);
    lake_avro_str("avro.schema", &mut out);
    lake_avro_bytes(schema_json.as_bytes(), &mut out);
    lake_avro_str("avro.codec", &mut out);
    lake_avro_bytes(b"null", &mut out);
    out.push(0x00);
    out.extend_from_slice(&sync16);
    if !datums.is_empty() {
        let body_len: usize = datums.iter().map(|d| d.len()).sum();
        lake_avro_long(datums.len() as i64, &mut out);
        lake_avro_long(body_len as i64, &mut out);
        for d in datums {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&sync16);
    }
    out
}

fn write_arrow_parquet_bytes(schema: Arc<Schema>, batch: &RecordBatch) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut buf, schema, Some(writer_props_small_rgs(4096)))
        .expect("create ArrowWriter");
    writer.write(batch).expect("write batch");
    writer.close().expect("close ArrowWriter");
    buf
}

#[test]
fn test_lake_iceberg_latest_and_branch_use_current_schema_after_evolution() {
    use trajectdb::storage::iceberg_catalog::{
        read_iceberg_table_at_target, read_iceberg_table_to_rows, IcebergReadTarget,
    };

    let tmp = TempDirGuard::new("iceberg_cur_schema");
    let tbl = tmp.path().join("events_evolved");
    fs::create_dir_all(tbl.join("data")).unwrap();
    fs::create_dir_all(tbl.join("metadata")).unwrap();

    let mk_field = |id: i32, name: &str, dt: DataType, nullable: bool| {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, nullable).with_metadata(meta)
    };
    let pq_schema = Arc::new(Schema::new(vec![
        mk_field(1, "id", DataType::Int64, false),
        mk_field(2, "a", DataType::Utf8, false),
        mk_field(3, "legacy_col", DataType::Utf8, true),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&pq_schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![101i64, 102])),
            Arc::new(arrow_array::StringArray::from(vec!["alpha", "beta"])),
            Arc::new(arrow_array::StringArray::from(vec!["old1", "old2"])),
        ],
    )
    .unwrap();
    let data_path = tbl.join("data/part-0.parquet");
    fs::write(&data_path, write_arrow_parquet_bytes(pq_schema, &batch)).unwrap();

    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"}]}}]}"#;
    let mut entry = Vec::new();
    lake_avro_int(1, &mut entry);
    lake_avro_long(1, &mut entry);
    lake_avro_long(100, &mut entry);
    lake_avro_long(1, &mut entry);
    lake_avro_long(1, &mut entry);
    lake_avro_int(0, &mut entry);
    lake_avro_str(&format!("file://{}", data_path.display()), &mut entry);
    lake_avro_str("PARQUET", &mut entry);
    lake_avro_long(2, &mut entry);
    lake_avro_long(fs::metadata(&data_path).unwrap().len() as i64, &mut entry);
    let mf_path = tbl.join("metadata/m0.avro");
    fs::write(&mf_path, lake_avro_ocf(mf_schema, &[entry])).unwrap();

    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let mut ml_entry = Vec::new();
    lake_avro_str(&format!("file://{}", mf_path.display()), &mut ml_entry);
    lake_avro_long(fs::metadata(&mf_path).unwrap().len() as i64, &mut ml_entry);
    lake_avro_int(0, &mut ml_entry);
    lake_avro_int(0, &mut ml_entry);
    lake_avro_long(1, &mut ml_entry);
    let ml_path = tbl.join("metadata/snap-100.avro");
    fs::write(&ml_path, lake_avro_ocf(ml_schema, &[ml_entry])).unwrap();

    // Schema 0 had (id=1, a=2, legacy_col=3). Metadata-only evolution commits schema 1:
    // renames a->b (same field id 2), drops legacy_col (id 3), adds note (id 4) with no new snapshot.
    let meta_json = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "schema-evolution-test",
  "location": "file://{}",
  "last-sequence-number": 1,
  "current-schema-id": 1,
  "schemas": [
    {{"type":"struct","schema-id":0,"fields":[
      {{"id":1,"name":"id","required":true,"type":"long"}},
      {{"id":2,"name":"a","required":true,"type":"string"}},
      {{"id":3,"name":"legacy_col","required":false,"type":"string"}}
    ]}},
    {{"type":"struct","schema-id":1,"fields":[
      {{"id":1,"name":"id","required":true,"type":"long"}},
      {{"id":2,"name":"b","required":true,"type":"string"}},
      {{"id":4,"name":"note","required":false,"type":"string"}}
    ]}}
  ],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 100,
  "refs": {{
    "main": {{"snapshot-id": 100, "type": "branch"}},
    "staging": {{"snapshot-id": 100, "type": "branch"}},
    "release_v0": {{"snapshot-id": 100, "type": "tag"}}
  }},
  "snapshots": [
    {{"snapshot-id":100,"sequence-number":1,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}},
    {{"snapshot-id":101,"sequence-number":1,"timestamp-ms":1750000001000,"manifest-list":"file://{}"}}
  ]
}}"#,
        tbl.display(),
        ml_path.display(),
        ml_path.display()
    );
    fs::write(tbl.join("metadata/v1.metadata.json"), &meta_json).unwrap();
    fs::write(tbl.join("metadata/version-hint.text"), "1").unwrap();

    // 1. SQL iceberg('...') at latest snapshot MUST use current-schema-id=1 (b, note; no legacy_col).
    let db_dir = tmp.path().join("db");
    let db = TrajectDb::open(
        DbConfig::new(&db_dir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(tmp.path())),
    )
    .unwrap();
    let loc = tbl.to_string_lossy().to_string();

    let proj_b = db
        .query(&format!("SELECT b FROM iceberg('{loc}') ORDER BY b"))
        .expect("SELECT renamed column b must succeed at latest snapshot");
    assert_eq!(proj_b.columns, vec!["b"]);
    assert_eq!(
        proj_b.rows,
        vec![
            vec![JsonValue::String("alpha".into())],
            vec![JsonValue::String("beta".into())],
        ]
    );

    let full = db
        .query(&format!("SELECT * FROM iceberg('{loc}') ORDER BY id"))
        .expect("SELECT * must succeed");
    assert_eq!(full.columns, vec!["id", "b", "note"]);
    assert_eq!(
        full.rows,
        vec![
            vec![JsonValue::Int(101), JsonValue::String("alpha".into()), JsonValue::Null],
            vec![JsonValue::Int(102), JsonValue::String("beta".into()), JsonValue::Null],
        ]
    );

    // 2. Branch ref uses current schema; SnapshotId and tag ref keep snapshot's schema-id=0 (positive control).
    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(tmp.path()));
    let branch_res = scanner
        .scan(&loc, &ExternalTimeTravel::RefName("staging".into()), &ExternalScanOptions::full())
        .expect("branch read must use current schema");
    assert_eq!(branch_res.columns, vec!["id", "b", "note"]);

    let snap_res = scanner
        .scan(&loc, &ExternalTimeTravel::SnapshotId(100), &ExternalScanOptions::full())
        .expect("explicit snapshot time-travel must keep snapshot schema 0");
    assert_eq!(snap_res.columns, vec!["id", "a", "legacy_col"]);

    let tag_res = scanner
        .scan(&loc, &ExternalTimeTravel::RefName("release_v0".into()), &ExternalScanOptions::full())
        .expect("tag time-travel must keep snapshot schema 0");
    assert_eq!(tag_res.columns, vec!["id", "a", "legacy_col"]);

    // Snapshot 101 omits schema-id -> must fall back to current-schema-id=1 (not 0).
    let no_sid_res = scanner
        .scan(&loc, &ExternalTimeTravel::SnapshotId(101), &ExternalScanOptions::full())
        .expect("snapshot without schema-id must fall back to current-schema-id");
    assert_eq!(no_sid_res.columns, vec!["id", "b", "note"]);

    // 3. Sibling ENGINE = Iceberg reader (`read_iceberg_table_to_rows` / `read_iceberg_table_at_target`).
    let (eng_cols, eng_rows) = read_iceberg_table_to_rows(&loc, tmp.path(), None, None).unwrap();
    assert_eq!(eng_cols, vec!["id", "b", "note"]);
    assert_eq!(eng_rows.len(), 2);
    assert!(!eng_rows[0].contains_key("legacy_col"));
    assert_eq!(eng_rows[0].get("note"), Some(&JsonValue::Null));

    let (eng_snap_cols, _) = read_iceberg_table_at_target(
        &loc,
        tmp.path(),
        None,
        None,
        &IcebergReadTarget::SnapshotId(100),
    )
    .unwrap();
    assert_eq!(eng_snap_cols, vec!["id", "a", "legacy_col"]);
}

#[test]
fn test_lake_federated_join_hive_uint64_and_decimal_keys() {
    let tmp = TempDirGuard::new("fed_join_keys");
    let root = tmp.path();
    let exec = FederatedLakeExecutor::new(ExternalAccessPolicy::with_local_root(root));

    // Positive control: plain Int64 matches Int(42), and String("0042") does NOT match String("42").
    let ctrl_pq = root.join("ctrl.parquet");
    let ctrl_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("code", DataType::Utf8, false),
        Field::new("val", DataType::Utf8, false),
    ]));
    let ctrl_batch = RecordBatch::try_new(
        Arc::clone(&ctrl_schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![42i64, 99])),
            Arc::new(arrow_array::StringArray::from(vec!["42", "99"])),
            Arc::new(arrow_array::StringArray::from(vec!["hit", "miss"])),
        ],
    )
    .unwrap();
    fs::write(&ctrl_pq, write_arrow_parquet_bytes(ctrl_schema, &ctrl_batch)).unwrap();

    let ctrl_ok = exec
        .federated_join_with_hot_rows(
            &["id".to_string()],
            &[vec![JsonValue::Int(42)]],
            &FederatedJoinSpec::inner_parquet(ctrl_pq.to_string_lossy().to_string(), "id", "id"),
        )
        .unwrap();
    assert_eq!(ctrl_ok.matched_hot_rows, 1);

    let ctrl_str_no_match = exec
        .federated_join_with_hot_rows(
            &["code".to_string()],
            &[vec![JsonValue::String("0042".into())]],
            &FederatedJoinSpec::inner_parquet(ctrl_pq.to_string_lossy().to_string(), "code", "code"),
        )
        .unwrap();
    assert_eq!(ctrl_str_no_match.matched_hot_rows, 0);

    // Case A: Hive integer partition `user_id=42/part.parquet` joined against hot Int(42).
    let hive_dir = root.join("hive_tbl");
    fs::create_dir_all(hive_dir.join("user_id=42")).unwrap();
    fs::create_dir_all(hive_dir.join("user_id=99")).unwrap();
    let payload_schema = Arc::new(Schema::new(vec![Field::new("plan", DataType::Utf8, false)]));
    let b42 = RecordBatch::try_new(
        Arc::clone(&payload_schema),
        vec![Arc::new(arrow_array::StringArray::from(vec!["pro"]))],
    )
    .unwrap();
    let b99 = RecordBatch::try_new(
        Arc::clone(&payload_schema),
        vec![Arc::new(arrow_array::StringArray::from(vec!["free"]))],
    )
    .unwrap();
    fs::write(
        hive_dir.join("user_id=42/part.parquet"),
        write_arrow_parquet_bytes(Arc::clone(&payload_schema), &b42),
    )
    .unwrap();
    fs::write(
        hive_dir.join("user_id=99/part.parquet"),
        write_arrow_parquet_bytes(payload_schema, &b99),
    )
    .unwrap();

    let hive_inner = exec
        .federated_join_with_hot_rows(
            &["user_id".to_string()],
            &[vec![JsonValue::Int(42)]],
            &FederatedJoinSpec::inner_parquet(
                hive_dir.to_string_lossy().to_string(),
                "user_id",
                "user_id",
            ),
        )
        .unwrap();
    assert_eq!(hive_inner.matched_hot_rows, 1, "Hive integer partition key must match hot Int(42)");
    assert_eq!(hive_inner.rows.len(), 1);
    let plan_idx = hive_inner.columns.iter().position(|c| c == "plan").unwrap();
    assert_eq!(hive_inner.rows[0][plan_idx], JsonValue::String("pro".into()));

    let hive_left = exec
        .federated_join_with_hot_rows(
            &["user_id".to_string()],
            &[vec![JsonValue::Int(42)]],
            &FederatedJoinSpec::left_parquet(
                hive_dir.to_string_lossy().to_string(),
                "user_id",
                "user_id",
            ),
        )
        .unwrap();
    assert_eq!(hive_left.matched_hot_rows, 1);

    // Case B: Parquet UInt64 above i64::MAX joined against hot JsonValue::UInt(u64::MAX).
    let u64_pq = root.join("u64_tbl.parquet");
    let u64_schema = Arc::new(Schema::new(vec![
        Field::new("uid", DataType::UInt64, false),
        Field::new("tag", DataType::Utf8, false),
    ]));
    let u64_batch = RecordBatch::try_new(
        Arc::clone(&u64_schema),
        vec![
            Arc::new(arrow_array::UInt64Array::from(vec![u64::MAX, u64::MAX - 1])),
            Arc::new(arrow_array::StringArray::from(vec!["max_row", "prev_row"])),
        ],
    )
    .unwrap();
    fs::write(&u64_pq, write_arrow_parquet_bytes(u64_schema, &u64_batch)).unwrap();

    let u64_inner = exec
        .federated_join_with_hot_rows(
            &["uid".to_string()],
            &[vec![JsonValue::UInt(u64::MAX)]],
            &FederatedJoinSpec::inner_parquet(u64_pq.to_string_lossy().to_string(), "uid", "uid"),
        )
        .unwrap();
    assert_eq!(u64_inner.matched_hot_rows, 1, "UInt64 above i64::MAX must match hot UInt");
    assert_eq!(u64_inner.rows.len(), 1);
    let tag_idx = u64_inner.columns.iter().position(|c| c == "tag").unwrap();
    assert_eq!(u64_inner.rows[0][tag_idx], JsonValue::String("max_row".into()));

    // Positive control for Case B: hot String(u64::MAX.to_string()) still matches.
    let u64_str = exec
        .federated_join_with_hot_rows(
            &["uid".to_string()],
            &[vec![JsonValue::String(u64::MAX.to_string())]],
            &FederatedJoinSpec::inner_parquet(u64_pq.to_string_lossy().to_string(), "uid", "uid"),
        )
        .unwrap();
    assert_eq!(u64_str.matched_hot_rows, 1);

    // Case C: Parquet Decimal128(10, 2) holding 42.00 joined against hot Int(42).
    let dec_pq = root.join("dec_tbl.parquet");
    let dec_schema = Arc::new(Schema::new(vec![
        Field::new("amount", DataType::Decimal128(10, 2), false),
        Field::new("label", DataType::Utf8, false),
    ]));
    let mut dec_b = Decimal128Builder::with_capacity(2).with_data_type(DataType::Decimal128(10, 2));
    dec_b.append_value(4200);
    dec_b.append_value(4201);
    let dec_batch = RecordBatch::try_new(
        Arc::clone(&dec_schema),
        vec![
            Arc::new(dec_b.finish()),
            Arc::new(arrow_array::StringArray::from(vec!["exact_42", "frac_42_01"])),
        ],
    )
    .unwrap();
    fs::write(&dec_pq, write_arrow_parquet_bytes(dec_schema, &dec_batch)).unwrap();

    let dec_inner = exec
        .federated_join_with_hot_rows(
            &["amount".to_string()],
            &[vec![JsonValue::Int(42)]],
            &FederatedJoinSpec::inner_parquet(
                dec_pq.to_string_lossy().to_string(),
                "amount",
                "amount",
            ),
        )
        .unwrap();
    assert_eq!(dec_inner.matched_hot_rows, 1, "Decimal128(10,2) 42.00 must match hot Int(42)");
    assert_eq!(dec_inner.rows.len(), 1);
    let lbl_idx = dec_inner.columns.iter().position(|c| c == "label").unwrap();
    assert_eq!(dec_inner.rows[0][lbl_idx], JsonValue::String("exact_42".into()));

    // Case D: Hive boolean partition `active=true` / `active=false` joined against hot Bool(true/false).
    let bool_hive_dir = root.join("hive_bool_tbl");
    fs::create_dir_all(bool_hive_dir.join("active=true")).unwrap();
    fs::create_dir_all(bool_hive_dir.join("active=false")).unwrap();
    let bool_payload_schema = Arc::new(Schema::new(vec![Field::new("state", DataType::Utf8, false)]));
    let b_true = RecordBatch::try_new(
        Arc::clone(&bool_payload_schema),
        vec![Arc::new(arrow_array::StringArray::from(vec!["enabled_row"]))],
    )
    .unwrap();
    let b_false = RecordBatch::try_new(
        Arc::clone(&bool_payload_schema),
        vec![Arc::new(arrow_array::StringArray::from(vec!["disabled_row"]))],
    )
    .unwrap();
    fs::write(
        bool_hive_dir.join("active=true/part.parquet"),
        write_arrow_parquet_bytes(Arc::clone(&bool_payload_schema), &b_true),
    )
    .unwrap();
    fs::write(
        bool_hive_dir.join("active=false/part.parquet"),
        write_arrow_parquet_bytes(bool_payload_schema, &b_false),
    )
    .unwrap();

    let bool_inner_true = exec
        .federated_join_with_hot_rows(
            &["active".to_string()],
            &[vec![JsonValue::Bool(true)]],
            &FederatedJoinSpec::inner_parquet(
                bool_hive_dir.to_string_lossy().to_string(),
                "active",
                "active",
            ),
        )
        .unwrap();
    assert_eq!(
        bool_inner_true.matched_hot_rows, 1,
        "Hive boolean partition active=true must match hot Bool(true)"
    );
    let state_idx = bool_inner_true.columns.iter().position(|c| c == "state").unwrap();
    assert_eq!(
        bool_inner_true.rows[0][state_idx],
        JsonValue::String("enabled_row".into())
    );

    let bool_left_false = exec
        .federated_join_with_hot_rows(
            &["active".to_string()],
            &[vec![JsonValue::Bool(false)]],
            &FederatedJoinSpec::left_parquet(
                bool_hive_dir.to_string_lossy().to_string(),
                "active",
                "active",
            ),
        )
        .unwrap();
    assert_eq!(bool_left_false.matched_hot_rows, 1);
    let state_idx_f = bool_left_false.columns.iter().position(|c| c == "state").unwrap();
    assert_eq!(
        bool_left_false.rows[0][state_idx_f],
        JsonValue::String("disabled_row".into())
    );
}

#[test]
fn test_lake_parquet_and_iceberg_case_distinct_columns() {
    use trajectdb::storage::iceberg_catalog::read_iceberg_table_to_rows;

    let tmp = TempDirGuard::new("case_distinct_cols");
    let root = tmp.path();
    let pq_path = root.join("mixed_case.parquet");

    let mk_field = |id: i32, name: &str, dt: DataType| {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, false).with_metadata(meta)
    };
    let schema = Arc::new(Schema::new(vec![
        mk_field(1, "ID", DataType::Int64),
        mk_field(2, "id", DataType::Int64),
        mk_field(3, "val", DataType::Utf8),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![1i64, 2, 3])),
            Arc::new(arrow_array::Int64Array::from(vec![10i64, 20, 30])),
            Arc::new(arrow_array::StringArray::from(vec!["r1", "r2", "r3"])),
        ],
    )
    .unwrap();
    let pq_bytes = write_arrow_parquet_bytes(Arc::clone(&schema), &batch);
    fs::write(&pq_path, &pq_bytes).unwrap();

    // Positive control: single-case column queried case-insensitively still resolves.
    let ctrl_path = root.join("single_case.parquet");
    let ctrl_schema = Arc::new(Schema::new(vec![Field::new("Score", DataType::Int64, false)]));
    let ctrl_batch = RecordBatch::try_new(
        Arc::clone(&ctrl_schema),
        vec![Arc::new(arrow_array::Int64Array::from(vec![5i64, 8]))],
    )
    .unwrap();
    fs::write(&ctrl_path, write_arrow_parquet_bytes(ctrl_schema, &ctrl_batch)).unwrap();

    let db_dir = root.join("db");
    let db = TrajectDb::open(
        DbConfig::new(&db_dir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(root)),
    )
    .unwrap();
    let pq_str = pq_path.to_string_lossy().to_string();
    let ctrl_str = ctrl_path.to_string_lossy().to_string();

    let ctrl_res = db
        .query(&format!("SELECT score FROM parquet('{ctrl_str}') WHERE score = 5"))
        .unwrap();
    assert_eq!(ctrl_res.rows, vec![vec![JsonValue::Int(5)]]);

    // 1. SELECT * must return distinct data for ID (1,2,3), id (10,20,30), and val.
    let star = db
        .query(&format!("SELECT * FROM parquet('{pq_str}') ORDER BY ID"))
        .unwrap();
    assert_eq!(star.columns, vec!["ID", "id", "val"]);
    assert_eq!(
        star.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(10), JsonValue::String("r1".into())],
            vec![JsonValue::Int(2), JsonValue::Int(20), JsonValue::String("r2".into())],
            vec![JsonValue::Int(3), JsonValue::Int(30), JsonValue::String("r3".into())],
        ]
    );

    // 2. SELECT id must read lowercase `id` (10,20,30), NOT uppercase `ID` (1,2,3).
    let lower_only = db
        .query(&format!("SELECT id FROM parquet('{pq_str}') ORDER BY id"))
        .unwrap();
    assert_eq!(
        lower_only.rows,
        vec![
            vec![JsonValue::Int(10)],
            vec![JsonValue::Int(20)],
            vec![JsonValue::Int(30)],
        ]
    );

    // 3. SELECT ID, id must preserve both columns in projection pushdown.
    let both_proj = db
        .query(&format!("SELECT ID, id FROM parquet('{pq_str}') ORDER BY ID"))
        .unwrap();
    assert_eq!(
        both_proj.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(10)],
            vec![JsonValue::Int(2), JsonValue::Int(20)],
            vec![JsonValue::Int(3), JsonValue::Int(30)],
        ]
    );

    // 4. WHERE ID = 1 and WHERE id = 20 target their exact case-distinct columns.
    let filter_upper = db
        .query(&format!("SELECT ID, id FROM parquet('{pq_str}') WHERE ID = 1"))
        .unwrap();
    assert_eq!(filter_upper.rows, vec![vec![JsonValue::Int(1), JsonValue::Int(10)]]);

    let filter_lower = db
        .query(&format!("SELECT ID, id FROM parquet('{pq_str}') WHERE id = 20"))
        .unwrap();
    assert_eq!(filter_lower.rows, vec![vec![JsonValue::Int(2), JsonValue::Int(20)]]);

    // 5. Compound predicate on BOTH `ID` and `id` with disjoint projection `["val"]`:
    //    `ExternalPredicate::referenced_columns` must retain both `ID` and `id` cleanly!
    let scanner = ExternalParquetScanner::new(ExternalAccessPolicy::with_local_root(root));
    let compound_hit = scanner
        .scan(
            &pq_str,
            &ExternalScanOptions::full()
                .with_projection(["val"])
                .with_predicate(ExternalPredicate::and(vec![
                    ExternalPredicate::Eq("ID".into(), JsonValue::Int(1)),
                    ExternalPredicate::Eq("id".into(), JsonValue::Int(10)),
                ])),
        )
        .unwrap();
    assert_eq!(compound_hit.columns, vec!["val"]);
    assert_eq!(compound_hit.rows, vec![vec![JsonValue::String("r1".into())]]);

    let compound_miss = scanner
        .scan(
            &pq_str,
            &ExternalScanOptions::full()
                .with_projection(["val"])
                .with_predicate(ExternalPredicate::and(vec![
                    ExternalPredicate::Eq("ID".into(), JsonValue::Int(1)),
                    ExternalPredicate::Eq("id".into(), JsonValue::Int(20)),
                ])),
        )
        .unwrap();
    assert!(
        compound_miss.rows.is_empty(),
        "ID = 1 AND id = 20 must match 0 rows under disjoint projection ['val']"
    );

    let sql_compound = db
        .query(&format!(
            "SELECT val FROM parquet('{pq_str}') WHERE ID = 1 AND id = 10"
        ))
        .unwrap();
    assert_eq!(sql_compound.rows, vec![vec![JsonValue::String("r1".into())]]);

    // 6. Iceberg v2 equality deletes on case-distinct columns (`ID` vs `id`) across BOTH
    //    `iceberg()` SQL and `read_iceberg_table_to_rows` with disjoint / opposite-case projection!
    let itbl = root.join("ice_case_eq");
    fs::create_dir_all(itbl.join("data")).unwrap();
    fs::create_dir_all(itbl.join("metadata")).unwrap();
    let idata = itbl.join("data/part-0.parquet");
    fs::write(&idata, &pq_bytes).unwrap();

    // Equality delete targeting field_id 1 (`ID` = 2), NOT `id` = 20.
    let eq_schema = Arc::new(Schema::new(vec![mk_field(1, "ID", DataType::Int64)]));
    let eq_batch = RecordBatch::try_new(
        Arc::clone(&eq_schema),
        vec![Arc::new(arrow_array::Int64Array::from(vec![2i64]))],
    )
    .unwrap();
    let eq_file = itbl.join("data/eq-del-ID.parquet");
    let eq_bytes = write_arrow_parquet_bytes(eq_schema, &eq_batch);
    fs::write(&eq_file, &eq_bytes).unwrap();

    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"},{"name":"equality_ids","type":["null",{"type":"array","items":"int"}]}]}}]}"#;
    let enc_mf = |seq: i64, content: i32, p: &Path, cnt: i64, eq_ids: Option<&[i32]>| {
        let mut d = Vec::new();
        lake_avro_int(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(seq, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_str(&format!("file://{}", p.display()), &mut d);
        lake_avro_str("PARQUET", &mut d);
        lake_avro_long(cnt, &mut d);
        lake_avro_long(fs::metadata(p).unwrap().len() as i64, &mut d);
        if let Some(ids) = eq_ids {
            lake_avro_long(1, &mut d);
            lake_avro_long(ids.len() as i64, &mut d);
            for &id in ids {
                lake_avro_int(id, &mut d);
            }
            lake_avro_long(0, &mut d);
        } else {
            lake_avro_long(0, &mut d);
        }
        d
    };
    let dmf = itbl.join("metadata/d0.avro");
    fs::write(&dmf, lake_avro_ocf(mf_schema, &[enc_mf(1, 0, &idata, 3, None)])).unwrap();
    let em = itbl.join("metadata/e0.avro");
    fs::write(&em, lake_avro_ocf(mf_schema, &[enc_mf(2, 2, &eq_file, 1, Some(&[1]))])).unwrap();

    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let enc_ml = |p: &Path, content: i32, seq: i64| {
        let mut d = Vec::new();
        lake_avro_str(&format!("file://{}", p.display()), &mut d);
        lake_avro_long(fs::metadata(p).unwrap().len() as i64, &mut d);
        lake_avro_int(0, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_long(seq, &mut d);
        d
    };
    let ml = itbl.join("metadata/snap-1.avro");
    fs::write(&ml, lake_avro_ocf(ml_schema, &[enc_ml(&dmf, 0, 1), enc_ml(&em, 1, 2)])).unwrap();
    let meta = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "ice-case-eq-del",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"ID","required":true,"type":"long"}},
    {{"id":2,"name":"id","required":true,"type":"long"}},
    {{"id":3,"name":"val","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":2,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        itbl.display(),
        ml.display()
    );
    fs::write(itbl.join("metadata/v1.metadata.json"), meta).unwrap();

    // `iceberg()` SQL projecting only `id` (opposite case of equality-delete key `ID`) must delete
    // row (ID=2, id=20) and keep rows (10, 30)!
    let ice_sql = db
        .query(&format!(
            "SELECT id FROM iceberg('{}') ORDER BY id",
            itbl.display()
        ))
        .unwrap();
    assert_eq!(
        ice_sql.rows,
        vec![vec![JsonValue::Int(10)], vec![JsonValue::Int(30)]]
    );

    // `read_iceberg_table_to_rows` projecting only `["id"]` must also load `ID` to apply equality
    // deletes, delete (ID=2, id=20), AND strip `ID` so each returned row contains ONLY `"id"`!
    let (cat_cols, cat_rows) = read_iceberg_table_to_rows(
        itbl.to_str().unwrap(),
        root,
        None,
        Some(&["id".to_string()]),
    )
    .unwrap();
    assert_eq!(cat_cols, vec!["id"]);
    assert_eq!(cat_rows.len(), 2);
    let mut got_ids: Vec<i64> = Vec::new();
    for row in &cat_rows {
        assert_eq!(
            row.keys().cloned().collect::<Vec<_>>(),
            vec!["id".to_string()],
            "extra equality-delete column 'ID' must be stripped when only 'id' was projected"
        );
        got_ids.push(row.get("id").and_then(|v| v.as_i64()).unwrap());
    }
    got_ids.sort_unstable();
    assert_eq!(got_ids, vec![10, 30]);

    // 7. Federated join on case-distinct join key `ID` while projecting only lowercase `id` & `val`:
    //    `federated_join_with_hot_rows` must merge `ID` with exact equality so `id` does not mask it.
    let fed_exec = FederatedLakeExecutor::new(ExternalAccessPolicy::with_local_root(root));
    let mut case_join = FederatedJoinSpec::inner_parquet(pq_str.clone(), "hot_id", "ID");
    case_join.external_projection = Some(vec!["id".to_string(), "val".to_string()]);
    let cj_res = fed_exec
        .federated_join_with_hot_rows(
            &["hot_id".to_string()],
            &[vec![JsonValue::Int(2)]],
            &case_join,
        )
        .unwrap();
    assert_eq!(cj_res.matched_hot_rows, 1);
    assert_eq!(cj_res.columns, vec!["hot_id", "id", "val"]);
    assert_eq!(
        cj_res.rows,
        vec![vec![
            JsonValue::Int(2),
            JsonValue::Int(20),
            JsonValue::String("r2".into()),
        ]]
    );

    // 8. Two-file Iceberg schema evolution + equality deletes + case-insensitive projection:
    //    File 0 lacks evolved column `AddedCol`, File 1 has `AddedCol`, equality delete targets `ID`,
    //    and caller projects lowercase `["addedcol", "name"]`. Both files must retain canonical
    //    `AddedCol` and `Name` (null on File 0, real value on File 1) and strip `ID`!
    let evtbl = root.join("ice_schema_evo_eq_proj");
    fs::create_dir_all(evtbl.join("data")).unwrap();
    fs::create_dir_all(evtbl.join("metadata")).unwrap();
    let old_schema = Arc::new(Schema::new(vec![
        mk_field(1, "ID", DataType::Int64),
        mk_field(2, "Name", DataType::Utf8),
    ]));
    let new_schema = Arc::new(Schema::new(vec![
        mk_field(1, "ID", DataType::Int64),
        mk_field(2, "Name", DataType::Utf8),
        mk_field(3, "AddedCol", DataType::Utf8),
    ]));
    let f0_path = evtbl.join("data/f0_old.parquet");
    let f1_path = evtbl.join("data/f1_new.parquet");
    let f0_batch = RecordBatch::try_new(
        Arc::clone(&old_schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![1i64, 2])),
            Arc::new(arrow_array::StringArray::from(vec!["old_keep", "old_del"])),
        ],
    )
    .unwrap();
    let f1_batch = RecordBatch::try_new(
        Arc::clone(&new_schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![3i64, 4])),
            Arc::new(arrow_array::StringArray::from(vec!["new_keep", "new_del"])),
            Arc::new(arrow_array::StringArray::from(vec!["evo_v3", "evo_v4"])),
        ],
    )
    .unwrap();
    fs::write(&f0_path, write_arrow_parquet_bytes(old_schema, &f0_batch)).unwrap();
    fs::write(&f1_path, write_arrow_parquet_bytes(new_schema, &f1_batch)).unwrap();

    let ev_eq_schema = Arc::new(Schema::new(vec![mk_field(1, "ID", DataType::Int64)]));
    let ev_eq_batch = RecordBatch::try_new(
        Arc::clone(&ev_eq_schema),
        vec![Arc::new(arrow_array::Int64Array::from(vec![2i64, 4]))],
    )
    .unwrap();
    let ev_eq_path = evtbl.join("data/eq_del.parquet");
    fs::write(&ev_eq_path, write_arrow_parquet_bytes(ev_eq_schema, &ev_eq_batch)).unwrap();

    let ev_dmf = evtbl.join("metadata/d0.avro");
    fs::write(
        &ev_dmf,
        lake_avro_ocf(
            mf_schema,
            &[
                enc_mf(1, 0, &f0_path, 2, None),
                enc_mf(1, 0, &f1_path, 2, None),
            ],
        ),
    )
    .unwrap();
    let ev_em = evtbl.join("metadata/e0.avro");
    fs::write(
        &ev_em,
        lake_avro_ocf(mf_schema, &[enc_mf(2, 2, &ev_eq_path, 2, Some(&[1]))]),
    )
    .unwrap();
    let ev_ml = evtbl.join("metadata/snap-1.avro");
    fs::write(
        &ev_ml,
        lake_avro_ocf(ml_schema, &[enc_ml(&ev_dmf, 0, 1), enc_ml(&ev_em, 1, 2)]),
    )
    .unwrap();
    let ev_meta = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "ice-schema-evo-eq-proj",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 1,
  "schemas": [
    {{"type":"struct","schema-id":0,"fields":[
      {{"id":1,"name":"ID","required":true,"type":"long"}},
      {{"id":2,"name":"Name","required":true,"type":"string"}}
    ]}},
    {{"type":"struct","schema-id":1,"fields":[
      {{"id":1,"name":"ID","required":true,"type":"long"}},
      {{"id":2,"name":"Name","required":true,"type":"string"}},
      {{"id":3,"name":"AddedCol","required":false,"type":"string"}}
    ]}}
  ],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":2,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":1}}]
}}"#,
        evtbl.display(),
        ev_ml.display()
    );
    fs::write(evtbl.join("metadata/v1.metadata.json"), ev_meta).unwrap();

    let (ev_cols, ev_rows) = read_iceberg_table_to_rows(
        evtbl.to_str().unwrap(),
        root,
        None,
        Some(&["addedcol".to_string(), "name".to_string()]),
    )
    .unwrap();
    assert_eq!(ev_cols, vec!["AddedCol", "Name"]);
    assert_eq!(ev_rows.len(), 2);
    for row in &ev_rows {
        assert_eq!(
            row.keys().cloned().collect::<Vec<_>>(),
            vec!["AddedCol".to_string(), "Name".to_string()],
            "extra equality-delete key 'ID' must be stripped and canonical AddedCol/Name retained"
        );
    }
    let by_name: HashMap<&str, &JsonValue> = ev_rows
        .iter()
        .map(|r| {
            (
                r.get("Name").and_then(|v| v.as_str()).unwrap(),
                r.get("AddedCol").unwrap(),
            )
        })
        .collect();
    assert_eq!(by_name.get("old_keep"), Some(&&JsonValue::Null));
    assert_eq!(
        by_name.get("new_keep"),
        Some(&&JsonValue::String("evo_v3".into()))
    );
}

#[test]
fn test_lake_iceberg_many_equality_deletes_and_partition_pruned_deletes() {
    let tmp = TempDirGuard::new("many_eq_del");
    let root = tmp.path();

    // Part 1: 100,000-row table keyed by 36-char UUID string + 80 equality-delete files.
    // Positive control at 5 delete files, then full 80 delete files under default 256 MiB budget.
    let tbl = root.join("stream_upsert");
    fs::create_dir_all(tbl.join("data")).unwrap();
    fs::create_dir_all(tbl.join("metadata")).unwrap();

    let mk_field = |id: i32, name: &str, dt: DataType, nullable: bool| {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, nullable).with_metadata(meta)
    };
    let n_rows: usize = 100_000;
    let data_schema = Arc::new(Schema::new(vec![
        mk_field(1, "uuid_key", DataType::Utf8, false),
        mk_field(2, "v", DataType::Int64, false),
    ]));
    let mut kb = StringBuilder::with_capacity(n_rows, n_rows * 36);
    let mut vb = Int64Builder::with_capacity(n_rows);
    for i in 0..n_rows {
        kb.append_value(format!("00000000-0000-4000-8000-{i:012}"));
        vb.append_value(i as i64);
    }
    let batch = RecordBatch::try_new(
        Arc::clone(&data_schema),
        vec![Arc::new(kb.finish()), Arc::new(vb.finish())],
    )
    .unwrap();
    let data_file = tbl.join("data/part-0.parquet");
    fs::write(&data_file, write_arrow_parquet_bytes(data_schema, &batch)).unwrap();

    let eq_schema = Arc::new(Schema::new(vec![mk_field(1, "uuid_key", DataType::Utf8, false)]));
    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"},{"name":"equality_ids","type":["null",{"type":"array","items":"int"}]}]}}]}"#;
    let encode_entry = |seq: i64, content: i32, path: &Path, count: i64, eq_ids: Option<&[i32]>| {
        let mut d = Vec::new();
        lake_avro_int(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(100, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(seq, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_str(&format!("file://{}", path.display()), &mut d);
        lake_avro_str("PARQUET", &mut d);
        lake_avro_long(count, &mut d);
        lake_avro_long(fs::metadata(path).unwrap().len() as i64, &mut d);
        if let Some(ids) = eq_ids {
            lake_avro_long(1, &mut d);
            lake_avro_long(ids.len() as i64, &mut d);
            for &id in ids {
                lake_avro_int(id, &mut d);
            }
            lake_avro_long(0, &mut d);
        } else {
            lake_avro_long(0, &mut d);
        }
        d
    };

    let data_mf = tbl.join("metadata/data-m0.avro");
    fs::write(
        &data_mf,
        lake_avro_ocf(mf_schema, &[encode_entry(1, 0, &data_file, n_rows as i64, None)]),
    )
    .unwrap();

    let mut del_entries_5 = Vec::new();
    let mut del_entries_80 = Vec::new();
    for d_idx in 0..80usize {
        let mut sb = StringBuilder::new();
        sb.append_value(format!("00000000-0000-4000-8000-{d_idx:012}"));
        let b = RecordBatch::try_new(Arc::clone(&eq_schema), vec![Arc::new(sb.finish())]).unwrap();
        let dp = tbl.join(format!("data/eq-del-{d_idx:03}.parquet"));
        fs::write(&dp, write_arrow_parquet_bytes(Arc::clone(&eq_schema), &b)).unwrap();
        let enc = encode_entry((d_idx + 2) as i64, 2, &dp, 1, Some(&[1]));
        if d_idx < 5 {
            del_entries_5.push(enc.clone());
        }
        del_entries_80.push(enc);
    }

    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let encode_ml = |p: &Path, content: i32, seq: i64| {
        let mut d = Vec::new();
        lake_avro_str(&format!("file://{}", p.display()), &mut d);
        lake_avro_long(fs::metadata(p).unwrap().len() as i64, &mut d);
        lake_avro_int(0, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_long(seq, &mut d);
        d
    };

    let del_mf_5 = tbl.join("metadata/del-m5.avro");
    fs::write(&del_mf_5, lake_avro_ocf(mf_schema, &del_entries_5)).unwrap();
    let ml_5 = tbl.join("metadata/snap-5.avro");
    fs::write(
        &ml_5,
        lake_avro_ocf(ml_schema, &[encode_ml(&data_mf, 0, 1), encode_ml(&del_mf_5, 1, 6)]),
    )
    .unwrap();

    let del_mf_80 = tbl.join("metadata/del-m80.avro");
    fs::write(&del_mf_80, lake_avro_ocf(mf_schema, &del_entries_80)).unwrap();
    let ml_80 = tbl.join("metadata/snap-80.avro");
    fs::write(
        &ml_80,
        lake_avro_ocf(ml_schema, &[encode_ml(&data_mf, 0, 1), encode_ml(&del_mf_80, 1, 81)]),
    )
    .unwrap();

    let meta_json = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "many-eq-deletes",
  "location": "file://{}",
  "last-sequence-number": 81,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"uuid_key","required":true,"type":"string"}},
    {{"id":2,"name":"v","required":true,"type":"long"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 80,
  "snapshots": [
    {{"snapshot-id":5,"sequence-number":6,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}},
    {{"snapshot-id":80,"sequence-number":81,"timestamp-ms":1750000001000,"manifest-list":"file://{}","schema-id":0}}
  ]
}}"#,
        tbl.display(),
        ml_5.display(),
        ml_80.display()
    );
    fs::write(tbl.join("metadata/v1.metadata.json"), &meta_json).unwrap();
    fs::write(tbl.join("metadata/version-hint.text"), "1").unwrap();

    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(root));
    let loc = tbl.to_string_lossy().to_string();

    // Positive control: 5 equality-delete files succeeds with 99,995 rows.
    let res_5 = scanner
        .scan(
            &loc,
            &ExternalTimeTravel::SnapshotId(5),
            &ExternalScanOptions::full().with_projection(["v"]),
        )
        .expect("5 equality-delete files must succeed");
    assert_eq!(res_5.rows.len(), n_rows - 5);
    assert_eq!(res_5.stats.rows_deleted, 5);

    // 80 equality-delete files must also succeed within default 256 MiB cell budget.
    let res_80 = scanner
        .scan_latest(&loc, &ExternalScanOptions::full().with_projection(["v"]))
        .expect("80 equality-delete files must not exhaust cell budget");
    assert_eq!(res_80.rows.len(), n_rows - 80);
    assert_eq!(res_80.stats.rows_deleted, 80);

    // Part 2: Partition-pruned delete skipping — deletes in pruned partition must not be loaded.
    let ptbl = root.join("part_prune_del");
    fs::create_dir_all(ptbl.join("data")).unwrap();
    fs::create_dir_all(ptbl.join("metadata")).unwrap();
    let pschema = Arc::new(Schema::new(vec![
        mk_field(1, "id", DataType::Int64, false),
        mk_field(2, "day", DataType::Utf8, false),
    ]));
    let mk_part_batch = |day: &str| {
        RecordBatch::try_new(
            Arc::clone(&pschema),
            vec![
                Arc::new(arrow_array::Int64Array::from(vec![1i64, 2])),
                Arc::new(arrow_array::StringArray::from(vec![day, day])),
            ],
        )
        .unwrap()
    };
    let d_old = ptbl.join("data/old.parquet");
    let d_new = ptbl.join("data/new.parquet");
    fs::write(&d_old, write_arrow_parquet_bytes(Arc::clone(&pschema), &mk_part_batch("2026-12-01"))).unwrap();
    fs::write(&d_new, write_arrow_parquet_bytes(Arc::clone(&pschema), &mk_part_batch("2026-12-02"))).unwrap();

    let eq_id_schema = Arc::new(Schema::new(vec![mk_field(1, "id", DataType::Int64, false)]));
    let eq_old = ptbl.join("data/eq_old.parquet");
    fs::write(
        &eq_old,
        write_arrow_parquet_bytes(
            Arc::clone(&eq_id_schema),
            &RecordBatch::try_new(eq_id_schema, vec![Arc::new(arrow_array::Int64Array::from(vec![1i64]))]).unwrap(),
        ),
    )
    .unwrap();

    let pmf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"partition","type":{"type":"record","name":"r102","fields":[{"name":"day","type":["null","string"]}]}},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"},{"name":"equality_ids","type":["null",{"type":"array","items":"int"}]}]}}]}"#;
    let enc_p = |seq: i64, content: i32, path: &Path, day: &str, eq_ids: Option<&[i32]>| {
        let mut d = Vec::new();
        lake_avro_int(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(seq, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_str(&format!("file://{}", path.display()), &mut d);
        lake_avro_str("PARQUET", &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_str(day, &mut d);
        lake_avro_long(2, &mut d);
        lake_avro_long(fs::metadata(path).unwrap().len() as i64, &mut d);
        if let Some(ids) = eq_ids {
            lake_avro_long(1, &mut d);
            lake_avro_long(ids.len() as i64, &mut d);
            for &id in ids {
                lake_avro_int(id, &mut d);
            }
            lake_avro_long(0, &mut d);
        } else {
            lake_avro_long(0, &mut d);
        }
        d
    };
    let p_data_mf = ptbl.join("metadata/p-data.avro");
    fs::write(
        &p_data_mf,
        lake_avro_ocf(
            pmf_schema,
            &[
                enc_p(1, 0, &d_old, "2026-12-01", None),
                enc_p(1, 0, &d_new, "2026-12-02", None),
            ],
        ),
    )
    .unwrap();
    let p_del_mf = ptbl.join("metadata/p-del.avro");
    fs::write(&p_del_mf, lake_avro_ocf(pmf_schema, &[enc_p(2, 2, &eq_old, "2026-12-01", Some(&[1]))])).unwrap();
    let p_ml = ptbl.join("metadata/p-snap.avro");
    fs::write(&p_ml, lake_avro_ocf(ml_schema, &[encode_ml(&p_data_mf, 0, 1), encode_ml(&p_del_mf, 1, 2)])).unwrap();
    let p_meta = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "part-prune-del",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"day","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[
    {{"name":"day","transform":"identity","source-id":2,"field-id":1000}}
  ]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":2,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        ptbl.display(),
        p_ml.display()
    );
    fs::write(ptbl.join("metadata/v1.metadata.json"), p_meta).unwrap();
    fs::write(ptbl.join("metadata/version-hint.text"), "1").unwrap();

    let only_new = scanner
        .scan_latest(
            ptbl.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("day".into(), JsonValue::String("2026-12-02".into()))),
        )
        .unwrap();
    assert_eq!(only_new.rows.len(), 2);
    assert_eq!(
        only_new.stats.delete_files_applied, 0,
        "delete files from pruned partitions must be skipped before loading"
    );

    let only_old = scanner
        .scan_latest(
            ptbl.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("day".into(), JsonValue::String("2026-12-01".into()))),
        )
        .unwrap();
    assert_eq!(only_old.rows.len(), 1);
    assert_eq!(only_old.stats.delete_files_applied, 1);
}

#[test]
fn test_lake_iceberg_and_parquet_percent_encoded_slash_paths() {
    let tmp = TempDirGuard::new("pct_encoded_paths");
    let root = tmp.path();

    // Local Iceberg table with `%2F` and `%5C` in partition directory paths.
    let tbl = root.join("runs");
    let dir_slash = tbl.join("data/model=openai%2Fgpt-4o");
    let dir_bslash = tbl.join("data/model=win%5Cmodel");
    fs::create_dir_all(&dir_slash).unwrap();
    fs::create_dir_all(&dir_bslash).unwrap();
    fs::create_dir_all(tbl.join("metadata")).unwrap();

    let mk_field = |id: i32, name: &str, dt: DataType| {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, false).with_metadata(meta)
    };
    let schema = Arc::new(Schema::new(vec![
        mk_field(1, "id", DataType::Int64),
        mk_field(2, "model", DataType::Utf8),
    ]));
    let b1 = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![1i64, 2])),
            Arc::new(arrow_array::StringArray::from(vec!["openai/gpt-4o", "openai/gpt-4o"])),
        ],
    )
    .unwrap();
    let b2 = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![3i64])),
            Arc::new(arrow_array::StringArray::from(vec![r"win\model"])),
        ],
    )
    .unwrap();
    let p1 = dir_slash.join("00000-0.parquet");
    let p2 = dir_bslash.join("00001-0.parquet");
    let p1_bytes = write_arrow_parquet_bytes(Arc::clone(&schema), &b1);
    let p2_bytes = write_arrow_parquet_bytes(schema, &b2);
    fs::write(&p1, &p1_bytes).unwrap();
    fs::write(&p2, &p2_bytes).unwrap();

    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"}]}}]}"#;
    let enc = |uri: &str, cnt: i64, sz: i64| {
        let mut d = Vec::new();
        lake_avro_int(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d);
        lake_avro_int(0, &mut d);
        lake_avro_str(uri, &mut d);
        lake_avro_str("PARQUET", &mut d);
        lake_avro_long(cnt, &mut d);
        lake_avro_long(sz, &mut d);
        d
    };
    let mf_path = tbl.join("metadata/m0.avro");
    fs::write(
        &mf_path,
        lake_avro_ocf(
            mf_schema,
            &[
                enc(&format!("file://{}", p1.display()), 2, p1_bytes.len() as i64),
                enc(&format!("file://{}", p2.display()), 1, p2_bytes.len() as i64),
            ],
        ),
    )
    .unwrap();
    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let mut ml_e = Vec::new();
    lake_avro_str(&format!("file://{}", mf_path.display()), &mut ml_e);
    lake_avro_long(fs::metadata(&mf_path).unwrap().len() as i64, &mut ml_e);
    lake_avro_int(0, &mut ml_e);
    lake_avro_int(0, &mut ml_e);
    lake_avro_long(1, &mut ml_e);
    let ml_path = tbl.join("metadata/snap-1.avro");
    fs::write(&ml_path, lake_avro_ocf(ml_schema, &[ml_e])).unwrap();
    let meta = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "pct-encoded-local",
  "location": "file://{}",
  "last-sequence-number": 1,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"model","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":1,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        tbl.display(),
        ml_path.display()
    );
    fs::write(tbl.join("metadata/v1.metadata.json"), &meta).unwrap();

    // Remote S3 Iceberg + direct parquet() location with `%2F` and `%5C`.
    let mem_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    mem_store
        .put("runs/data/model=openai%2Fgpt-4o/00000-0.parquet", &p1_bytes)
        .unwrap();
    mem_store
        .put("runs/data/model=win%5Cmodel/00001-0.parquet", &p2_bytes)
        .unwrap();
    let r_mf = lake_avro_ocf(
        mf_schema,
        &[
            enc("s3://lake/runs/data/model=openai%2Fgpt-4o/00000-0.parquet", 2, p1_bytes.len() as i64),
            enc("s3://lake/runs/data/model=win%5Cmodel/00001-0.parquet", 1, p2_bytes.len() as i64),
        ],
    );
    mem_store.put("runs/metadata/m0.avro", &r_mf).unwrap();
    let mut r_ml_e = Vec::new();
    lake_avro_str("s3://lake/runs/metadata/m0.avro", &mut r_ml_e);
    lake_avro_long(r_mf.len() as i64, &mut r_ml_e);
    lake_avro_int(0, &mut r_ml_e);
    lake_avro_int(0, &mut r_ml_e);
    lake_avro_long(1, &mut r_ml_e);
    let r_ml = lake_avro_ocf(ml_schema, &[r_ml_e]);
    mem_store.put("runs/metadata/snap-1.avro", &r_ml).unwrap();
    let r_meta = r#"{
  "format-version": 2,
  "table-uuid": "pct-encoded-remote",
  "location": "s3://lake/runs",
  "last-sequence-number": 1,
  "current-schema-id": 0,
  "schemas": [{"type":"struct","schema-id":0,"fields":[
    {"id":1,"name":"id","required":true,"type":"long"},
    {"id":2,"name":"model","required":true,"type":"string"}
  ]}],
  "default-spec-id": 0,
  "partition-specs": [{"spec-id":0,"fields":[]}],
  "current-snapshot-id": 1,
  "snapshots": [{"snapshot-id":1,"sequence-number":1,"timestamp-ms":1750000000000,"manifest-list":"s3://lake/runs/metadata/snap-1.avro","schema-id":0}]
}"#;
    mem_store
        .put("runs/metadata/v1.metadata.json", r_meta.as_bytes())
        .unwrap();

    let policy = ExternalAccessPolicy::with_local_root(root)
        .mount_s3_bucket("lake", Arc::clone(&mem_store));

    // Positive control: `..`, `%2e%2e`, and `%00` remain strictly rejected.
    for bad in [
        "s3://lake/%2e%2e/secret.parquet",
        "s3://lake/../../secret.parquet",
        "s3://lake/runs/a%00b.parquet",
    ] {
        assert!(policy.resolve_location(bad).is_err(), "must still reject {bad}");
    }

    let ice_scanner = ExternalIcebergScanner::new(policy.clone());
    let local_res = ice_scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .expect("local Iceberg with %2F and %5C data paths must scan");
    assert_eq!(local_res.rows.len(), 3);

    let remote_res = ice_scanner
        .scan_latest("s3://lake/runs", &ExternalScanOptions::full())
        .expect("remote Iceberg with %2F and %5C data paths must scan");
    assert_eq!(remote_res.rows.len(), 3);

    let pq_scanner = ExternalParquetScanner::new(policy);
    let pq_direct = pq_scanner
        .scan(
            "s3://lake/runs/data/model=openai%2Fgpt-4o/*.parquet",
            &ExternalScanOptions::full(),
        )
        .expect("parquet() URI containing %2F must scan");
    assert_eq!(pq_direct.rows.len(), 2);
}

#[test]
fn test_lake_hive_partition_percent_decoding_and_pruning() {
    let tmp = TempDirGuard::new("hive_pct_decode");
    let root = tmp.path();

    let p_openai = root.join("events/model=openai%2Fgpt-4o/part-0.parquet");
    let p_claude = root.join("events/model=anthropic%2Fclaude/part-0.parquet");
    let p_ts = root.join("events_ts/ts=2026-12-01 10%3A00%3A00/part-0.parquet");
    let p_plus = root.join("events_plus/tag=gpt-4+mini/part-0.parquet");
    for p in [&p_openai, &p_claude, &p_ts, &p_plus] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }

    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
    let b2 = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![Arc::new(arrow_array::Int64Array::from(vec![1i64, 2]))],
    )
    .unwrap();
    let b1 = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![Arc::new(arrow_array::Int64Array::from(vec![3i64]))],
    )
    .unwrap();
    fs::write(&p_openai, write_arrow_parquet_bytes(Arc::clone(&schema), &b2)).unwrap();
    fs::write(&p_claude, write_arrow_parquet_bytes(Arc::clone(&schema), &b1)).unwrap();
    fs::write(&p_ts, write_arrow_parquet_bytes(Arc::clone(&schema), &b1)).unwrap();
    fs::write(&p_plus, write_arrow_parquet_bytes(schema, &b1)).unwrap();

    let db_dir = root.join("db");
    let db = TrajectDb::open(
        DbConfig::new(&db_dir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(root)),
    )
    .unwrap();

    let ev_dir = root.join("events").to_string_lossy().to_string();
    let ts_dir = root.join("events_ts").to_string_lossy().to_string();
    let plus_dir = root.join("events_plus").to_string_lossy().to_string();

    let cnt = db
        .query(&format!(
            "SELECT count(*) FROM parquet('{ev_dir}') WHERE model = 'openai/gpt-4o'"
        ))
        .unwrap();
    assert_eq!(cnt.rows, vec![vec![JsonValue::Int(2)]]);

    let distinct = db
        .query(&format!("SELECT DISTINCT model FROM parquet('{ev_dir}') ORDER BY model"))
        .unwrap();
    assert_eq!(
        distinct.rows,
        vec![
            vec![JsonValue::String("anthropic/claude".into())],
            vec![JsonValue::String("openai/gpt-4o".into())],
        ]
    );

    let ts_cnt = db
        .query(&format!(
            "SELECT count(*) FROM parquet('{ts_dir}') WHERE ts = '2026-12-01 10:00:00'"
        ))
        .unwrap();
    assert_eq!(ts_cnt.rows, vec![vec![JsonValue::Int(1)]]);

    // Literal `+` in Hive partition values must remain `+` (not converted to space).
    let plus_res = db
        .query(&format!("SELECT tag FROM parquet('{plus_dir}')"))
        .unwrap();
    assert_eq!(plus_res.rows, vec![vec![JsonValue::String("gpt-4+mini".into())]]);

    // Positive control: non-matching decoded value still prunes all files cleanly.
    let scanner = ExternalParquetScanner::new(ExternalAccessPolicy::with_local_root(root));
    let pruned = scanner
        .scan(
            &ev_dir,
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "model".into(),
                JsonValue::String("other/model".into()),
            )),
        )
        .unwrap();
    assert_eq!(pruned.rows.len(), 0);
    assert_eq!(pruned.stats.files_pruned_by_partition, 2);
}

#[test]
fn test_lake_iceberg_export_appends_to_uuid_named_metadata_table() {
    use trajectdb::storage::iceberg_catalog::read_iceberg_table_to_rows;

    let tmp = TempDirGuard::new("uuid_meta_export");
    let root = tmp.path();
    let tbl = root.join("events");
    let cols = vec!["id".to_string(), "msg".to_string()];
    let initial_rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("first".into())],
        vec![JsonValue::Int(2), JsonValue::String("second".into())],
    ];

    // 1. Local table: rename v1.metadata.json -> 00000-<uuid>.metadata.json and remove version-hint.text.
    let rep1 = export_iceberg_v2_local(&tbl, "events", &cols, &initial_rows).unwrap();
    assert_eq!(rep1.sequence_number, 1);
    let meta_dir = tbl.join("metadata");
    let uuid_meta = meta_dir.join("00000-11111111-2222-3333-4444-555555555555.metadata.json");
    fs::rename(meta_dir.join("v1.metadata.json"), &uuid_meta).unwrap();
    fs::remove_file(meta_dir.join("version-hint.text")).unwrap();

    // Positive control: readers see the original 2 rows before export.
    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(root));
    let before = scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(before.rows.len(), 2);

    // Export one more row: MUST append as sequence 2 and preserve the original 2 rows.
    let new_rows = vec![vec![JsonValue::Int(3), JsonValue::String("third".into())]];
    let rep2 = export_iceberg_v2_local(&tbl, "events", &cols, &new_rows).unwrap();
    assert_eq!(
        rep2.sequence_number, 2,
        "export into NNNNN-<uuid>.metadata.json table must append (sequence 2), not restart at 1"
    );

    let after = scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(after.rows.len(), 3, "all 3 rows must be readable after append");
    let (_, eng_rows) = read_iceberg_table_to_rows(tbl.to_str().unwrap(), root, None, None).unwrap();
    assert_eq!(eng_rows.len(), 3);

    // 2. Sibling object-store path: rename v1.metadata.json -> 00000-<uuid>.metadata.json and remove hint.
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let orep1 = export_iceberg_v2_object_store(&store, "pfx", "events", &cols, &initial_rows).unwrap();
    assert_eq!(orep1.sequence_number, 1);
    let v1_bytes = store.get("pfx/iceberg/events/metadata/v1.metadata.json").unwrap();
    store
        .put(
            "pfx/iceberg/events/metadata/00000-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.metadata.json",
            &v1_bytes,
        )
        .unwrap();
    store.delete("pfx/iceberg/events/metadata/v1.metadata.json").unwrap();
    store.delete("pfx/iceberg/events/metadata/version-hint.text").unwrap();

    let orep2 = export_iceberg_v2_object_store(&store, "pfx", "events", &cols, &new_rows).unwrap();
    assert_eq!(
        orep2.sequence_number, 2,
        "object-store export into NNNNN-<uuid>.metadata.json table must append as sequence 2"
    );
    let (_, remote_rows) = read_iceberg_table_to_rows(
        &orep2.table_location,
        root,
        Some(&store),
        None,
    )
    .unwrap();
    assert_eq!(remote_rows.len(), 3);
}

#[test]
fn test_lake_parquet_and_iceberg_map_and_tuple_roundtrip() {
    use trajectdb::storage::iceberg_catalog::read_iceberg_table_to_rows;

    let tmp = TempDirGuard::new("map_tuple_roundtrip");
    let root = tmp.path();
    let db_dir = root.join("db");
    let db = TrajectDb::open(
        DbConfig::new(&db_dir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(root)),
    )
    .unwrap();

    db.query("CREATE TABLE m (id Int64, tags Map(String, String), p Tuple(Int64, String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO m VALUES (1, map('a','b','k2','v2'), (7, 'x'))")
        .unwrap();
    db.query("INSERT INTO m VALUES (2, map(), (NULL, 'y'))")
        .unwrap();

    // Export using the exact streaming v2 Parquet export path used by POST /api/v1/export/parquet.
    let mut exported = Vec::new();
    for chunk in db
        .stream_query_to_parquet_zstd_as_role("SELECT id, tags, p FROM m ORDER BY id", None)
        .unwrap()
    {
        exported.extend_from_slice(&chunk.unwrap());
    }
    let pq_path = root.join("m.parquet");
    fs::write(&pq_path, &exported).unwrap();
    let pq_str = pq_path.to_string_lossy().to_string();

    // 1. SELECT * must succeed on Map columns and preserve map contents.
    let star = db
        .query(&format!("SELECT * FROM parquet('{pq_str}') ORDER BY id"))
        .expect("SELECT * from Parquet with Map column must succeed");
    assert_eq!(star.rows.len(), 2);
    let mut expected_tags = BTreeMap::new();
    expected_tags.insert("a".to_string(), JsonValue::String("b".into()));
    expected_tags.insert("k2".to_string(), JsonValue::String("v2".into()));
    assert_eq!(star.rows[0][1], JsonValue::Object(expected_tags));
    assert_eq!(star.rows[1][1], JsonValue::Object(BTreeMap::new()));

    // 2. Tuple element indexing p.1 / p.2 and map lookup must return real values, not NULL.
    let elems = db
        .query(&format!(
            "SELECT id, tags['a'], p.1, p.2, tupleElement(p, 3, 'fallback') FROM parquet('{pq_str}') ORDER BY id"
        ))
        .expect("SELECT p.1 / p.2 from exported Parquet must succeed");
    assert_eq!(
        elems.rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::String("b".into()),
                JsonValue::Int(7),
                JsonValue::String("x".into()),
                JsonValue::String("fallback".into()),
            ],
            vec![
                JsonValue::Int(2),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::String("y".into()),
                JsonValue::String("fallback".into()),
            ],
        ]
    );

    // 3. NULL Map and NULL Tuple cells remain NULL (positive control).
    let entry_struct_fields = arrow_schema::Fields::from(vec![
        Field::new("key", DataType::Utf8, false),
        Field::new("value", DataType::Utf8, true),
    ]);
    let map_field = Field::new(
        "tags",
        DataType::Map(
            Arc::new(Field::new("entries", DataType::Struct(entry_struct_fields), false)),
            false,
        ),
        true,
    );
    let tup_fields = arrow_schema::Fields::from(vec![
        Field::new("_1", DataType::Int64, true),
        Field::new("_2", DataType::Utf8, true),
    ]);
    let tup_field = Field::new("p", DataType::Struct(tup_fields.clone()), true);
    let null_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        map_field,
        tup_field,
    ]));
    let mut map_b = arrow_array::builder::MapBuilder::new(
        None,
        StringBuilder::new(),
        StringBuilder::new(),
    );
    map_b.keys().append_value("k");
    map_b.values().append_value("v");
    map_b.append(true).unwrap();
    map_b.append(false).unwrap(); // NULL map on row 2
    let mut sb = arrow_array::builder::StructBuilder::from_fields(tup_fields, 2);
    sb.field_builder::<Int64Builder>(0).unwrap().append_value(9);
    sb.field_builder::<StringBuilder>(1).unwrap().append_value("z");
    sb.append(true);
    sb.field_builder::<Int64Builder>(0).unwrap().append_null();
    sb.field_builder::<StringBuilder>(1).unwrap().append_null();
    sb.append(false);
    let struct_arr = sb.finish();
    let null_batch = RecordBatch::try_new(
        Arc::clone(&null_schema),
        vec![
            Arc::new(arrow_array::Int64Array::from(vec![1i64, 2])),
            Arc::new(map_b.finish()),
            Arc::new(struct_arr),
        ],
    )
    .unwrap();
    let null_pq = root.join("null_map_tup.parquet");
    let null_pq_bytes = write_arrow_parquet_bytes(null_schema, &null_batch);
    fs::write(&null_pq, &null_pq_bytes).unwrap();
    let null_res = db
        .query(&format!(
            "SELECT id, tags, p.1 FROM parquet('{}') ORDER BY id",
            null_pq.display()
        ))
        .unwrap();
    assert_eq!(null_res.rows[0][2], JsonValue::Int(9));
    assert_eq!(null_res.rows[1][1], JsonValue::Null);
    assert_eq!(null_res.rows[1][2], JsonValue::Null);

    // 4. Sibling Iceberg reader (`iceberg()` and `read_iceberg_table_to_rows` in iceberg_catalog.rs) with Map column.
    let ice_tbl = root.join("ice_map");
    fs::create_dir_all(ice_tbl.join("data")).unwrap();
    fs::create_dir_all(ice_tbl.join("metadata")).unwrap();
    let ice_data = ice_tbl.join("data/part-0.parquet");
    fs::write(&ice_data, &exported).unwrap();
    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"}]}}]}"#;
    let mut e = Vec::new();
    lake_avro_int(1, &mut e);
    lake_avro_long(1, &mut e);
    lake_avro_long(1, &mut e);
    lake_avro_long(1, &mut e);
    lake_avro_long(1, &mut e);
    lake_avro_int(0, &mut e);
    lake_avro_str(&format!("file://{}", ice_data.display()), &mut e);
    lake_avro_str("PARQUET", &mut e);
    lake_avro_long(2, &mut e);
    lake_avro_long(exported.len() as i64, &mut e);
    let mf_p = ice_tbl.join("metadata/m0.avro");
    fs::write(&mf_p, lake_avro_ocf(mf_schema, &[e])).unwrap();
    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let mut ml_e = Vec::new();
    lake_avro_str(&format!("file://{}", mf_p.display()), &mut ml_e);
    lake_avro_long(fs::metadata(&mf_p).unwrap().len() as i64, &mut ml_e);
    lake_avro_int(0, &mut ml_e);
    lake_avro_int(0, &mut ml_e);
    lake_avro_long(1, &mut ml_e);
    let ml_p = ice_tbl.join("metadata/snap-1.avro");
    fs::write(&ml_p, lake_avro_ocf(ml_schema, &[ml_e])).unwrap();
    let ice_meta = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "ice-map-test",
  "location": "file://{}",
  "last-sequence-number": 1,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"tags","required":false,"type":"string"}},
    {{"id":3,"name":"p","required":false,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":1,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        ice_tbl.display(),
        ml_p.display()
    );
    fs::write(ice_tbl.join("metadata/v1.metadata.json"), ice_meta).unwrap();

    let ice_sql = db
        .query(&format!(
            "SELECT id, tags['a'], p.1 FROM iceberg('{}') ORDER BY id",
            ice_tbl.display()
        ))
        .expect("iceberg() with Map and Tuple columns must succeed");
    assert_eq!(ice_sql.rows[0], vec![JsonValue::Int(1), JsonValue::String("b".into()), JsonValue::Int(7)]);

    let (_, legacy_rows) =
        read_iceberg_table_to_rows(ice_tbl.to_str().unwrap(), root, None, None)
            .expect("read_iceberg_table_to_rows must support Map columns");
    assert_eq!(legacy_rows.len(), 2);

    // 5. Large Map with null values must charge cell budget per entry in both scanners.
    let map_budget_field = Field::new(
        "m",
        DataType::Map(
            Arc::new(Field::new(
                "entries",
                DataType::Struct(arrow_schema::Fields::from(vec![
                    Field::new("key", DataType::Utf8, false),
                    Field::new("value", DataType::Utf8, true),
                ])),
                false,
            )),
            false,
        ),
        true,
    );
    let null_entries_schema = Arc::new(Schema::new(vec![map_budget_field]));
    let n_null_entries = 256usize;
    let mut mb = arrow_array::builder::MapBuilder::new(
        None,
        StringBuilder::new(),
        StringBuilder::new(),
    );
    for i in 0..n_null_entries {
        mb.keys().append_value(format!("k{i}"));
        mb.values().append_null();
    }
    mb.append(true).unwrap();
    let null_entries_batch =
        RecordBatch::try_new(Arc::clone(&null_entries_schema), vec![Arc::new(mb.finish())])
            .unwrap();
    let null_entries_pq = root.join("null_map_entries.parquet");
    let null_entries_bytes = write_arrow_parquet_bytes(null_entries_schema, &null_entries_batch);
    fs::write(&null_entries_pq, &null_entries_bytes).unwrap();

    let mut tight_policy = ExternalAccessPolicy::with_local_root(root);
    tight_policy.max_cell_bytes = 64;
    let tight_scanner = ExternalParquetScanner::new(tight_policy);
    let budget_err = tight_scanner
        .scan(null_entries_pq.to_str().unwrap(), &ExternalScanOptions::full())
        .expect_err("256 Map entries must exceed 64-byte cell budget");
    assert!(
        matches!(budget_err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge, got {budget_err:?}"
    );
    let cat_budget_err = trajectdb::storage::iceberg_catalog::read_parquet_bytes_to_rows_bounded(
        &null_entries_bytes,
        None,
        1024,
        64,
    )
    .expect_err("iceberg_catalog Map decoder must also charge Map entries");
    assert!(
        matches!(cat_budget_err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge, got {cat_budget_err:?}"
    );

    // 6. Many rows of empty Map values must also charge cell budget (exercising entries.is_empty()).
    let empty_map_schema = Arc::new(Schema::new(vec![Field::new(
        "m",
        DataType::Map(
            Arc::new(Field::new(
                "entries",
                DataType::Struct(arrow_schema::Fields::from(vec![
                    Field::new("key", DataType::Utf8, false),
                    Field::new("value", DataType::Utf8, true),
                ])),
                false,
            )),
            false,
        ),
        true,
    )]));
    let mut emb = arrow_array::builder::MapBuilder::new(
        None,
        StringBuilder::new(),
        StringBuilder::new(),
    );
    for _ in 0..128usize {
        emb.append(true).unwrap();
    }
    let empty_map_batch =
        RecordBatch::try_new(Arc::clone(&empty_map_schema), vec![Arc::new(emb.finish())]).unwrap();
    let empty_map_pq = root.join("empty_maps.parquet");
    let empty_map_bytes = write_arrow_parquet_bytes(empty_map_schema, &empty_map_batch);
    fs::write(&empty_map_pq, &empty_map_bytes).unwrap();

    let empty_budget_err = tight_scanner
        .scan(empty_map_pq.to_str().unwrap(), &ExternalScanOptions::full())
        .expect_err("128 empty Map rows must exceed 64-byte cell budget");
    assert!(
        matches!(empty_budget_err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge for empty maps, got {empty_budget_err:?}"
    );
    let cat_empty_budget_err =
        trajectdb::storage::iceberg_catalog::read_parquet_bytes_to_rows_bounded(
            &empty_map_bytes,
            None,
            1024,
            64,
        )
        .expect_err("iceberg_catalog Map decoder must also charge empty Map rows");
    assert!(
        matches!(cat_empty_budget_err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge for empty maps, got {cat_empty_budget_err:?}"
    );
}

#[test]
fn test_lake_iceberg_single_file_pos_deletes_avro_bytes_and_spec_evolution() {
    use trajectdb::storage::iceberg_catalog::{
        read_iceberg_table_at_target_bounded, IcebergReadTarget,
    };

    let tmp = TempDirGuard::new("pos_del_avro_bytes");
    let root = tmp.path();
    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(root));

    let mk_field = |id: i32, name: &str, dt: DataType| {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, false).with_metadata(meta)
    };
    let data_schema = Arc::new(Schema::new(vec![
        mk_field(1, "id", DataType::Int64),
        mk_field(2, "day", DataType::Utf8),
    ]));
    let pos_schema = Arc::new(Schema::new(vec![
        mk_field(2147483546, "file_path", DataType::Utf8),
        mk_field(2147483545, "pos", DataType::Int64),
    ]));

    let write_data = |path: &Path, ids: &[i64], day: &str| {
        let b = RecordBatch::try_new(
            Arc::clone(&data_schema),
            vec![
                Arc::new(arrow_array::Int64Array::from(ids.to_vec())),
                Arc::new(arrow_array::StringArray::from(vec![day; ids.len()])),
            ],
        )
        .unwrap();
        fs::write(path, write_arrow_parquet_bytes(Arc::clone(&data_schema), &b)).unwrap();
    };
    let write_pos_del = |path: &Path, target_uri: &str, positions: &[i64]| {
        let b = RecordBatch::try_new(
            Arc::clone(&pos_schema),
            vec![
                Arc::new(arrow_array::StringArray::from(vec![target_uri; positions.len()])),
                Arc::new(arrow_array::Int64Array::from(positions.to_vec())),
            ],
        )
        .unwrap();
        fs::write(path, write_arrow_parquet_bytes(Arc::clone(&pos_schema), &b)).unwrap();
    };

    // --- Case 1: Standard Iceberg v2 Avro "bytes" lower_bounds/upper_bounds (2147483546) ---
    // Active partition `day=2026-12-01` has a position delete with Avro "bytes" bounds;
    // Pruned partition `day=2026-12-02` has a position delete whose Parquet file does NOT exist,
    // proving skipped deletes never touch disk!
    let tbl1 = root.join("avro_bytes_bounds");
    fs::create_dir_all(tbl1.join("data")).unwrap();
    fs::create_dir_all(tbl1.join("metadata")).unwrap();
    let d1 = tbl1.join("data/d1.parquet");
    let d2 = tbl1.join("data/d2.parquet");
    write_data(&d1, &[10, 20, 30], "2026-12-01");
    write_data(&d2, &[40, 50], "2026-12-02");
    let d1_uri = format!("file://{}", d1.display());
    let d2_uri = format!("file://{}", d2.display());
    let pd1 = tbl1.join("data/pd1.parquet");
    write_pos_del(&pd1, &d1_uri, &[1]); // deletes id=20 from d1
    let pd2_missing = tbl1.join("data/pd2_missing.parquet"); // intentionally NOT created!

    let mf_bytes_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"partition","type":{"type":"record","name":"r102","fields":[{"name":"day","type":["null","string"]}]}},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"},{"name":"lower_bounds","type":["null",{"type":"array","items":{"type":"record","name":"k119_v120","fields":[{"name":"key","type":"int"},{"name":"value","type":"bytes"}]}}]},{"name":"upper_bounds","type":["null",{"type":"array","items":{"type":"record","name":"k120_v121","fields":[{"name":"key","type":"int"},{"name":"value","type":"bytes"}]}}]},{"name":"referenced_data_file","type":["null","string"]}]}}]}"#;
    let enc_bounds_entry = |seq: i64,
                            content: i32,
                            file_uri: &str,
                            sz: i64,
                            day: Option<&str>,
                            bounds_target: Option<&str>,
                            ref_data_file: Option<&str>| {
        let mut d = Vec::new();
        lake_avro_int(1, &mut d); // status = ADDED
        lake_avro_long(1, &mut d);
        lake_avro_long(1, &mut d); // snapshot_id
        lake_avro_long(1, &mut d);
        lake_avro_long(seq, &mut d); // sequence_number
        lake_avro_int(content, &mut d);
        lake_avro_str(file_uri, &mut d);
        lake_avro_str("PARQUET", &mut d);
        if let Some(day_v) = day {
            lake_avro_long(1, &mut d);
            lake_avro_str(day_v, &mut d);
        } else {
            lake_avro_long(0, &mut d);
        }
        lake_avro_long(3, &mut d);
        lake_avro_long(sz, &mut d);
        // lower_bounds (Avro bytes!)
        if let Some(t) = bounds_target {
            lake_avro_long(1, &mut d);
            lake_avro_long(1, &mut d);
            lake_avro_int(2147483546, &mut d);
            lake_avro_bytes(t.as_bytes(), &mut d);
            lake_avro_long(0, &mut d);
            // upper_bounds (Avro bytes!)
            lake_avro_long(1, &mut d);
            lake_avro_long(1, &mut d);
            lake_avro_int(2147483546, &mut d);
            lake_avro_bytes(t.as_bytes(), &mut d);
            lake_avro_long(0, &mut d);
        } else {
            lake_avro_long(0, &mut d);
            lake_avro_long(0, &mut d);
        }
        // referenced_data_file (Avro string)
        if let Some(r) = ref_data_file {
            lake_avro_long(1, &mut d);
            lake_avro_str(r, &mut d);
        } else {
            lake_avro_long(0, &mut d);
        }
        d
    };

    let d1_sz = fs::metadata(&d1).unwrap().len() as i64;
    let d2_sz = fs::metadata(&d2).unwrap().len() as i64;
    let pd1_sz = fs::metadata(&pd1).unwrap().len() as i64;

    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let enc_ml = |p: &Path, spec_id: i32, content: i32, seq: i64| {
        let mut d = Vec::new();
        lake_avro_str(&format!("file://{}", p.display()), &mut d);
        lake_avro_long(fs::metadata(p).unwrap().len() as i64, &mut d);
        lake_avro_int(spec_id, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_long(seq, &mut d);
        d
    };

    // Snapshot 1: Avro "bytes" lower_bounds/upper_bounds (no referenced_data_file),
    // with all-null partition struct on the delete entries so ONLY bounds decide skipping!
    let data_mf1 = tbl1.join("metadata/d1.avro");
    fs::write(
        &data_mf1,
        lake_avro_ocf(
            mf_bytes_schema,
            &[
                enc_bounds_entry(1, 0, &d1_uri, d1_sz, Some("2026-12-01"), None, None),
                enc_bounds_entry(1, 0, &d2_uri, d2_sz, Some("2026-12-02"), None, None),
            ],
        ),
    )
    .unwrap();
    let del_mf1 = tbl1.join("metadata/pd1.avro");
    fs::write(
        &del_mf1,
        lake_avro_ocf(
            mf_bytes_schema,
            &[
                // Targets d1 via Avro "bytes" bounds, with all-null partition record!
                enc_bounds_entry(
                    2,
                    1,
                    &format!("file://{}", pd1.display()),
                    pd1_sz,
                    None,
                    Some(&d1_uri),
                    None,
                ),
                // Targets d2 via Avro "bytes" bounds, pointing to missing Parquet file!
                enc_bounds_entry(
                    2,
                    1,
                    &format!("file://{}", pd2_missing.display()),
                    128,
                    None,
                    Some(&d2_uri),
                    None,
                ),
            ],
        ),
    )
    .unwrap();
    let ml1 = tbl1.join("metadata/ml1.avro");
    fs::write(
        &ml1,
        lake_avro_ocf(ml_schema, &[enc_ml(&data_mf1, 0, 0, 1), enc_ml(&del_mf1, 0, 1, 2)]),
    )
    .unwrap();

    // Snapshot 2: `referenced_data_file` Avro "string" (no bounds).
    let del_mf2 = tbl1.join("metadata/pd2.avro");
    fs::write(
        &del_mf2,
        lake_avro_ocf(
            mf_bytes_schema,
            &[
                enc_bounds_entry(
                    2,
                    1,
                    &format!("file://{}", pd1.display()),
                    pd1_sz,
                    None,
                    None,
                    Some(&d1_uri),
                ),
                enc_bounds_entry(
                    2,
                    1,
                    &format!("file://{}", pd2_missing.display()),
                    128,
                    None,
                    None,
                    Some(&d2_uri),
                ),
            ],
        ),
    )
    .unwrap();
    let ml2 = tbl1.join("metadata/ml2.avro");
    fs::write(
        &ml2,
        lake_avro_ocf(ml_schema, &[enc_ml(&data_mf1, 0, 0, 1), enc_ml(&del_mf2, 0, 1, 2)]),
    )
    .unwrap();

    // Snapshot 3: Spec evolution (data under spec_id=0, position delete under spec_id=1)
    // targeting d1 via Avro "bytes" bounds.
    let del_mf3 = tbl1.join("metadata/pd3.avro");
    fs::write(
        &del_mf3,
        lake_avro_ocf(
            mf_bytes_schema,
            &[enc_bounds_entry(
                2,
                1,
                &format!("file://{}", pd1.display()),
                pd1_sz,
                Some("2026-12-99"),
                Some(&d1_uri),
                None,
            )],
        ),
    )
    .unwrap();
    let ml3 = tbl1.join("metadata/ml3.avro");
    fs::write(
        &ml3,
        lake_avro_ocf(ml_schema, &[enc_ml(&data_mf1, 0, 0, 1), enc_ml(&del_mf3, 1, 1, 2)]),
    )
    .unwrap();

    let meta1 = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "pos-del-avro-bytes",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"day","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 1,
  "partition-specs": [
    {{"spec-id":0,"fields":[{{"name":"day","transform":"identity","source-id":2,"field-id":1000}}]}},
    {{"spec-id":1,"fields":[{{"name":"day","transform":"identity","source-id":2,"field-id":1001}}]}}
  ],
  "current-snapshot-id": 1,
  "snapshots": [
    {{"snapshot-id":1,"sequence-number":2,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}},
    {{"snapshot-id":2,"sequence-number":2,"timestamp-ms":1750000001000,"manifest-list":"file://{}","schema-id":0}},
    {{"snapshot-id":3,"sequence-number":2,"timestamp-ms":1750000002000,"manifest-list":"file://{}","schema-id":0}}
  ]
}}"#,
        tbl1.display(),
        ml1.display(),
        ml2.display(),
        ml3.display()
    );
    fs::write(tbl1.join("metadata/v1.metadata.json"), meta1).unwrap();

    // 1a. Avro "bytes" bounds targeting active d1 MUST apply (id=20 deleted, zero resurrection!),
    //     while Avro "bytes" bounds targeting pruned d2 MUST skip pd2_missing without I/O!
    let res_active = scanner
        .scan(
            tbl1.to_str().unwrap(),
            &ExternalTimeTravel::SnapshotId(1),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "day".into(),
                JsonValue::String("2026-12-01".into()),
            )),
        )
        .expect("scan of day=2026-12-01 must skip pruned d2's missing delete file and apply d1's");
    assert_eq!(res_active.stats.delete_files_applied, 1);
    assert_eq!(res_active.stats.rows_deleted, 1);
    assert_eq!(
        res_active.rows,
        vec![
            vec![JsonValue::Int(10), JsonValue::String("2026-12-01".into())],
            vec![JsonValue::Int(30), JsonValue::String("2026-12-01".into())],
        ]
    );

    // 1b. Querying day=2026-12-02 when ONLY d1 has a delete file skips d1's Avro "bytes" delete
    //     (`delete_files_applied == 0`)!
    let del_only_d1 = tbl1.join("metadata/pd_only_d1.avro");
    fs::write(
        &del_only_d1,
        lake_avro_ocf(
            mf_bytes_schema,
            &[enc_bounds_entry(
                2,
                1,
                &format!("file://{}", pd1.display()),
                pd1_sz,
                None,
                Some(&d1_uri),
                None,
            )],
        ),
    )
    .unwrap();
    let ml_skip = tbl1.join("metadata/ml_skip.avro");
    fs::write(
        &ml_skip,
        lake_avro_ocf(ml_schema, &[enc_ml(&data_mf1, 0, 0, 1), enc_ml(&del_only_d1, 0, 1, 2)]),
    )
    .unwrap();
    let meta_skip = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "pos-del-avro-bytes",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"day","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[{{"name":"day","transform":"identity","source-id":2,"field-id":1000}}]}}],
  "current-snapshot-id": 4,
  "snapshots": [{{"snapshot-id":4,"sequence-number":2,"timestamp-ms":1750000003000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        tbl1.display(),
        ml_skip.display()
    );
    fs::write(tbl1.join("metadata/v2.metadata.json"), meta_skip).unwrap();
    let res_skipped = scanner
        .scan_latest(
            tbl1.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "day".into(),
                JsonValue::String("2026-12-02".into()),
            )),
        )
        .unwrap();
    assert_eq!(res_skipped.rows.len(), 2);
    assert_eq!(
        res_skipped.stats.delete_files_applied, 0,
        "Avro bytes lower/upper bounds targeting pruned d1 must be skipped when scanning d2"
    );

    // 2. `referenced_data_file` (Avro string) on Snapshot 2: applies d1 delete, skips d2 missing.
    let res_ref = scanner
        .scan(
            tbl1.join("metadata/v1.metadata.json").to_str().unwrap(),
            &ExternalTimeTravel::SnapshotId(2),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "day".into(),
                JsonValue::String("2026-12-01".into()),
            )),
        )
        .expect("referenced_data_file must apply active delete and skip pruned delete");
    assert_eq!(res_ref.stats.delete_files_applied, 1);
    assert_eq!(res_ref.stats.rows_deleted, 1);
    assert_eq!(res_ref.rows.len(), 2);

    // 3. Cross-spec position delete (Snapshot 3: data spec_id=0, delete spec_id=1):
    //    must NOT be partition-pruned across differing spec_ids!
    let res_spec_evo = scanner
        .scan(
            tbl1.join("metadata/v1.metadata.json").to_str().unwrap(),
            &ExternalTimeTravel::SnapshotId(3),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "day".into(),
                JsonValue::String("2026-12-01".into()),
            )),
        )
        .expect("cross-spec position delete must still apply");
    assert_eq!(res_spec_evo.stats.delete_files_applied, 1);
    assert_eq!(res_spec_evo.stats.rows_deleted, 1);
    assert_eq!(res_spec_evo.rows.len(), 2);

    // 3b. Fallback spec_id (manifest omits `partition_spec_id`, data_file omits `spec_id`):
    //     must NOT partition-prune position delete even when its partition tuple differs!
    let ml_no_spec_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let enc_ml_no_spec = |p: &Path, content: i32, seq: i64| {
        let mut d = Vec::new();
        lake_avro_str(&format!("file://{}", p.display()), &mut d);
        lake_avro_long(fs::metadata(p).unwrap().len() as i64, &mut d);
        lake_avro_int(content, &mut d);
        lake_avro_long(seq, &mut d);
        d
    };
    let ml_fallback = tbl1.join("metadata/ml_fallback.avro");
    fs::write(
        &ml_fallback,
        lake_avro_ocf(
            ml_no_spec_schema,
            &[
                enc_ml_no_spec(&data_mf1, 0, 1),
                enc_ml_no_spec(&del_mf3, 1, 2),
            ],
        ),
    )
    .unwrap();
    let meta_fb = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "pos-del-fallback-spec",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"day","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[{{"name":"day","transform":"identity","source-id":2,"field-id":1000}}]}}],
  "current-snapshot-id": 5,
  "snapshots": [{{"snapshot-id":5,"sequence-number":2,"timestamp-ms":1750000004000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        tbl1.display(),
        ml_fallback.display()
    );
    let meta_fb_path = tbl1.join("metadata/fallback.metadata.json");
    fs::write(&meta_fb_path, meta_fb).unwrap();
    let res_fallback = scanner
        .scan_latest(
            meta_fb_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "day".into(),
                JsonValue::String("2026-12-01".into()),
            )),
        )
        .expect("position delete with fallback spec_id must still apply");
    assert_eq!(res_fallback.stats.delete_files_applied, 1);
    assert_eq!(res_fallback.stats.rows_deleted, 1);
    assert_eq!(res_fallback.rows.len(), 2);

    // 4. Sibling `iceberg_catalog::read_iceberg_table_at_target_bounded` delete skipping:
    //    Snapshot has data at seq=5 (only d1), an inapplicable old equality delete (seq=5 <= 5,
    //    missing file), an inapplicable old position delete (seq=4 < 5, missing file), a
    //    single-target position delete targeting non-active d2 (missing file), AND an active
    //    single-target position delete targeting d1 via Avro "bytes" bounds!
    let tbl_cat = root.join("cat_del_skip");
    fs::create_dir_all(tbl_cat.join("data")).unwrap();
    fs::create_dir_all(tbl_cat.join("metadata")).unwrap();
    let cd1 = tbl_cat.join("data/d1.parquet");
    write_data(&cd1, &[100, 200, 300], "2026-12-01");
    let cd1_uri = format!("file://{}", cd1.display());
    let cd1_sz = fs::metadata(&cd1).unwrap().len() as i64;
    let cpd1 = tbl_cat.join("data/pd1.parquet");
    write_pos_del(&cpd1, &cd1_uri, &[0]); // deletes id=100
    let cpd1_sz = fs::metadata(&cpd1).unwrap().len() as i64;

    let cd_mf = tbl_cat.join("metadata/cd.avro");
    fs::write(
        &cd_mf,
        lake_avro_ocf(
            mf_bytes_schema,
            &[enc_bounds_entry(5, 0, &cd1_uri, cd1_sz, Some("2026-12-01"), None, None)],
        ),
    )
    .unwrap();
    let missing_uri = format!("file://{}", tbl_cat.join("data/does_not_exist.parquet").display());
    let other_data_uri = format!("file://{}", tbl_cat.join("data/pruned_other.parquet").display());
    let cdel_mf = tbl_cat.join("metadata/cdel.avro");
    fs::write(
        &cdel_mf,
        lake_avro_ocf(
            mf_bytes_schema,
            &[
                // Old equality delete (seq 5 <= min_data_seq 5) -> MUST skip without opening!
                enc_bounds_entry(5, 2, &missing_uri, 64, None, None, None),
                // Old position delete (seq 4 < min_data_seq 5) -> MUST skip without opening!
                enc_bounds_entry(4, 1, &missing_uri, 64, None, None, None),
                // Single-target position delete for non-active file -> MUST skip without opening!
                enc_bounds_entry(6, 1, &missing_uri, 64, None, Some(&other_data_uri), None),
                // Active single-target position delete via Avro "bytes" bounds -> MUST apply!
                enc_bounds_entry(
                    6,
                    1,
                    &format!("file://{}", cpd1.display()),
                    cpd1_sz,
                    None,
                    Some(&cd1_uri),
                    None,
                ),
            ],
        ),
    )
    .unwrap();
    let cml = tbl_cat.join("metadata/cml.avro");
    fs::write(
        &cml,
        lake_avro_ocf(ml_schema, &[enc_ml(&cd_mf, 0, 0, 5), enc_ml(&cdel_mf, 0, 1, 6)]),
    )
    .unwrap();
    let cmeta = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "cat-del-skip",
  "location": "file://{}",
  "last-sequence-number": 6,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"day","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":6,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        tbl_cat.display(),
        cml.display()
    );
    fs::write(tbl_cat.join("metadata/v1.metadata.json"), cmeta).unwrap();

    let (_, cat_rows) = read_iceberg_table_at_target_bounded(
        tbl_cat.to_str().unwrap(),
        root,
        None,
        None,
        &IcebergReadTarget::Current,
        16 * 1024 * 1024,
        1024,
        16 * 1024 * 1024,
        64,
    )
    .expect("read_iceberg_table_at_target_bounded must skip inapplicable deletes and apply active Avro-bytes delete");
    let ids: Vec<i64> = cat_rows
        .iter()
        .map(|r| r.get("id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(ids, vec![200, 300]);
}

#[test]
fn test_lake_iceberg_multi_file_uuid_metadata_ordering_parity() {
    use trajectdb::storage::iceberg_catalog::read_iceberg_table_to_rows;

    let tmp = TempDirGuard::new("multi_uuid_meta_order");
    let root = tmp.path();
    let tbl = root.join("versioned");
    let cols = vec!["id".to_string()];

    // Create 4 snapshots cleanly via export_iceberg_v2_local, then rename them to
    // 00000-<uuid>, 00009-<uuid>, 00010-<uuid>, and 100000-<uuid> (where lexicographic
    // sorting would wrongly pick 00010 or 00009 over 100000!).
    let r1 = export_iceberg_v2_local(&tbl, "versioned", &cols, &[vec![JsonValue::Int(1)]]).unwrap();
    let r2 = export_iceberg_v2_local(&tbl, "versioned", &cols, &[vec![JsonValue::Int(2)]]).unwrap();
    let r3 = export_iceberg_v2_local(&tbl, "versioned", &cols, &[vec![JsonValue::Int(3)]]).unwrap();
    let r4 = export_iceberg_v2_local(&tbl, "versioned", &cols, &[vec![JsonValue::Int(4)]]).unwrap();
    assert_eq!(r4.sequence_number, 4);

    let meta_dir = tbl.join("metadata");
    fs::rename(
        &r1.metadata_path,
        meta_dir.join("00000-ffffffff-2222-3333-4444-555555555555.metadata.json"),
    )
    .unwrap();
    fs::rename(
        &r2.metadata_path,
        meta_dir.join("00009-ffffffff-2222-3333-4444-555555555555.metadata.json"),
    )
    .unwrap();
    fs::rename(
        &r3.metadata_path,
        meta_dir.join("00010-ffffffff-2222-3333-4444-555555555555.metadata.json"),
    )
    .unwrap();
    fs::rename(
        &r4.metadata_path,
        meta_dir.join("100000-00000000-2222-3333-4444-555555555555.metadata.json"),
    )
    .unwrap();
    fs::remove_file(meta_dir.join("version-hint.text")).unwrap();

    // Both readers MUST select 100000-<uuid> (all 4 rows), NOT 00010-<uuid> (3 rows)!
    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(root));
    let scan_res = scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(scan_res.rows.len(), 4, "ExternalIcebergScanner must pick 100000-<uuid>");

    let (_, cat_rows) = read_iceberg_table_to_rows(tbl.to_str().unwrap(), root, None, None).unwrap();
    assert_eq!(cat_rows.len(), 4, "iceberg_catalog reader must pick 100000-<uuid>");

    // Appending via writer MUST build on 100000-<uuid> (sequence 5, metadata version 100001)!
    let r5 = export_iceberg_v2_local(&tbl, "versioned", &cols, &[vec![JsonValue::Int(5)]]).unwrap();
    assert_eq!(r5.sequence_number, 5);
    assert!(
        r5.metadata_path.ends_with("v100001.metadata.json"),
        "expected v100001.metadata.json, got {}",
        r5.metadata_path
    );
    let after = scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(after.rows.len(), 5);
}

#[test]
fn test_lake_tuple_element_object_apply_level_2_vs_3_determinism() {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX, LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT};

    assert_eq!(LEVEL_TUPLE_ELEMENT_STRUCT_OBJECT, 3);
    const { assert!(APPLY_LEVEL_MAX >= 3) };

    let tmp = TempDirGuard::new("tuple_elem_apply_lvl");
    let root = tmp.path();
    let db = TrajectDb::open(
        DbConfig::new(root.join("db"))
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(root)),
    )
    .unwrap();

    db.query("CREATE TABLE src_t (id Int64, p Tuple(Int64, String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO src_t VALUES (1, (7, 'x'))").unwrap();
    let mut exported = Vec::new();
    for chunk in db
        .stream_query_to_parquet_zstd_as_role("SELECT id, p FROM src_t ORDER BY id", None)
        .unwrap()
    {
        exported.extend_from_slice(&chunk.unwrap());
    }
    let pq_path = root.join("tup_obj.parquet");
    fs::write(&pq_path, &exported).unwrap();

    db.query(
        "CREATE TABLE dst_t (lvl Int64, e1 Nullable(Int64), e2 String, named Nullable(Int64)) ENGINE = MergeTree ORDER BY lvl",
    )
    .unwrap();

    let pq = pq_path.display();
    let select_pq = format!(
        "SELECT tupleElement(p, 1), tupleElement(p, 2, 'fb'), tupleElement(p, '_1') FROM parquet('{pq}')"
    );
    let insert_sql = |lvl: i64| {
        format!(
            "INSERT INTO dst_t VALUES ({lvl}, tupleElement(map('_1', 7, '_2', 'x'), 1), tupleElement(map('_1', 7, '_2', 'x'), 2, 'fb'), tupleElement(map('_1', 7, '_2', 'x'), '_1'))"
        )
    };

    // Direct query outside replicated apply resolves _1 and _2 on both Parquet Struct objects and maps.
    let direct_pq = db.query(&select_pq).unwrap().rows;
    assert_eq!(
        direct_pq,
        vec![vec![JsonValue::Int(7), JsonValue::String("x".into()), JsonValue::Int(7)]]
    );
    db.query(&insert_sql(0)).unwrap();

    // Simulated level-2 replicated apply (v1.13.2 rolling-upgrade window): integer index on Object
    // MUST return default_v (NULL / 'fb'), while named string key '_1' still resolves to 7!
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let l2_pq = db.query(&select_pq).unwrap().rows;
        assert_eq!(
            l2_pq,
            vec![vec![JsonValue::Null, JsonValue::String("fb".into()), JsonValue::Int(7)]]
        );
        db.query(&insert_sql(2)).unwrap();
    }

    // Simulated level-3 replicated apply: integer index on Object resolves _1 and _2!
    {
        let _lvl3 = ApplyLevelScope::enter(3);
        let l3_pq = db.query(&select_pq).unwrap().rows;
        assert_eq!(
            l3_pq,
            vec![vec![JsonValue::Int(7), JsonValue::String("x".into()), JsonValue::Int(7)]]
        );
        db.query(&insert_sql(3)).unwrap();
    }

    let rows = db
        .query("SELECT lvl, e1, e2, named FROM dst_t ORDER BY lvl")
        .unwrap()
        .rows;
    assert_eq!(
        rows,
        vec![
            vec![JsonValue::Int(0), JsonValue::Int(7), JsonValue::String("x".into()), JsonValue::Int(7)],
            vec![JsonValue::Int(2), JsonValue::Null, JsonValue::String("fb".into()), JsonValue::Int(7)],
            vec![JsonValue::Int(3), JsonValue::Int(7), JsonValue::String("x".into()), JsonValue::Int(7)],
        ]
    );

    // Array TUPLEELEMENT parity with Float (1.0) and numeric String ('1') indices must hold
    // identically across direct queries and apply levels 1, 2, and 3!
    let arr_sql = "SELECT tupleElement([10, 20], 1.0), tupleElement([10, 20], '1'), tupleElement([10, 20], 2.0)";
    let expected_arr = vec![vec![JsonValue::Int(10), JsonValue::Int(10), JsonValue::Int(20)]];
    assert_eq!(db.query(arr_sql).unwrap().rows, expected_arr);
    for lvl in [1u32, 2, 3] {
        let _scope = ApplyLevelScope::enter(lvl);
        assert_eq!(
            db.query(arr_sql).unwrap().rows,
            expected_arr,
            "TUPLEELEMENT(Array, Float/String) must keep parity at apply level {lvl}"
        );
    }
}
