//! Inspect Iceberg metadata and the physical Parquet footer independently.
use std::{fs, path::PathBuf, sync::Arc};

use arrow_schema::DataType;
use bytes::Bytes;
use parquet::{arrow::arrow_reader::ParquetRecordBatchReaderBuilder, basic::Type};
use trajectdb::{
    codec::json::{self, JsonValue as J},
    model::ids::SpanId,
    storage::{
        iceberg::{
            append_iceberg_v2_data_local, append_iceberg_v2_data_object_store,
            export_iceberg_v2_local, export_iceberg_v2_object_store,
        },
        iceberg_catalog::read_iceberg_table_to_rows,
        object_store::{InMemoryObjectStore, ObjectStore},
    },
};

fn temp_dir() -> PathBuf {
    std::env::temp_dir().join(format!("tra273-{}", SpanId::new_random().to_hex()))
}

fn fixture() -> (Vec<String>, Vec<Vec<J>>) {
    let rows = (1..=2150)
        .map(|i| {
            vec![
                J::Int(i),
                if i <= 2100 { J::Null } else { J::Int(i) },
                if i == 2101 { J::Float(2.5) } else { J::Int(1) },
                J::Array(vec![J::Int(i), J::Null]),
                J::Null,
            ]
        })
        .collect();
    (
        ["id", "sparse", "mixed", "arr", "empty"]
            .map(String::from)
            .to_vec(),
        rows,
    )
}

fn metadata(data: Vec<u8>) -> J {
    json::parse(std::str::from_utf8(&data).unwrap()).unwrap()
}

fn fields(meta: &J) -> &[J] {
    meta.get("schemas").unwrap().as_array().unwrap()[0]
        .get("fields")
        .unwrap()
        .as_array()
        .unwrap()
}

fn assert_schema(meta: &J, data: Vec<u8>) {
    let fields = fields(meta);
    let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(data)).unwrap();
    let footer = reader.parquet_schema();
    assert_eq!(fields.len(), 5);
    assert_eq!(footer.num_columns(), 5);
    for (i, (name, ty)) in [
        ("long", Type::INT64),
        ("long", Type::INT64),
        ("double", Type::DOUBLE),
        ("list", Type::INT64),
        ("string", Type::BYTE_ARRAY),
    ]
    .into_iter()
    .enumerate()
    {
        let t = fields[i].get("type").unwrap();
        assert_eq!(
            t.as_str().or_else(|| t.get("type")?.as_str()),
            Some(name),
            "field {i}"
        );
        assert_eq!(footer.column(i).physical_type(), ty);
    }
    let list = fields[3].get("type").unwrap();
    assert_eq!(list.get("element").unwrap().as_str(), Some("long"));
    assert_eq!(list.get("element-required"), Some(&J::Bool(false)));
    assert!(
        matches!(reader.schema().field(3).data_type(), DataType::List(e) if *e.data_type() == DataType::Int64)
    );
    assert_eq!(reader.schema().field(4).data_type(), &DataType::Utf8);
    assert_eq!(meta.get("last-column-id"), Some(&J::Int(6)));

    let mut ids = std::collections::BTreeSet::new();
    for (i, field) in footer.root_schema().get_fields().iter().enumerate() {
        let info = field.get_basic_info();
        assert!(info.has_id(), "missing id for field {i}");
        assert_eq!(fields[i].get("id"), Some(&J::Int(info.id().into())));
        assert!(ids.insert(info.id()));
    }
    let element_id = footer.column(3).self_type().get_basic_info().id();
    assert_eq!(list.get("element-id"), Some(&J::Int(element_id.into())));
    assert!(ids.insert(element_id));
    assert_eq!(ids, (1..=6).collect());
}

#[test]
fn sparse_mixed_and_list_local() {
    let dir = temp_dir();
    let (cols, rows) = fixture();
    let rep = export_iceberg_v2_local(&dir, "events", &cols, &rows).unwrap();
    let meta = metadata(fs::read(&rep.metadata_path).unwrap());
    assert_schema(&meta, fs::read(&rep.data_file_path).unwrap());
    let append = append_iceberg_v2_data_local(
        &dir,
        "events",
        &cols,
        &[vec![
            J::Int(2151),
            J::Null,
            J::Int(3),
            J::Array(vec![]),
            J::Null,
        ]],
    )
    .unwrap();
    assert_schema(&meta, fs::read(&append.data_file_path).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sparse_mixed_and_list_object_store() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let (cols, rows) = fixture();
    let rep = export_iceberg_v2_object_store(&store, "lake", "events", &cols, &rows).unwrap();
    let meta = metadata(store.get(&rep.metadata_path).unwrap());
    assert_schema(&meta, store.get(&rep.data_file_path).unwrap());
    let append = append_iceberg_v2_data_object_store(
        &store,
        "lake",
        "events",
        &cols,
        &[vec![J::Int(2151), J::Null, J::Int(3), J::Null, J::Null]],
    )
    .unwrap();
    assert_schema(&meta, store.get(&append.data_file_path).unwrap());
}

#[test]
fn data_fields_have_ids_even_for_primitive_only_tables() {
    let dir = temp_dir();
    let rep = export_iceberg_v2_local(&dir, "events", &["id".into()], &[vec![J::Int(1)]]).unwrap();
    let meta = metadata(fs::read(&rep.metadata_path).unwrap());
    let data = fs::read(&rep.data_file_path).unwrap();
    fs::remove_dir_all(dir).unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(data)).unwrap();
    let field = reader.parquet_schema().column(0);
    let info = field.self_type().get_basic_info();
    assert!(info.has_id());
    assert_eq!(fields(&meta)[0].get("id"), Some(&J::Int(info.id().into())));
}

#[test]
fn reject_incompatible_append_before_writing() {
    let dir = temp_dir();
    let cols = ["id".into(), "tags".into()];
    let rows = [vec![J::Int(1), J::Array(vec![J::Int(1)])]];
    export_iceberg_v2_local(&dir, "events", &cols, &rows).unwrap();
    for row in [
        vec![J::Float(1.5), J::Null],
        vec![J::Int(2), J::Array(vec![J::String("x".into())])],
        vec![J::Int(3)],
    ] {
        let error = append_iceberg_v2_data_local(&dir, "events", &cols, &[row]).unwrap_err();
        assert!(error.to_string().contains("Iceberg"), "{error}");
    }
    assert!(
        append_iceberg_v2_data_local(&dir, "events", &["bad".into(), "tags".into()], &rows)
            .is_err()
    );
    assert_eq!(fs::read_dir(dir.join("data")).unwrap().count(), 1);
    assert!(!dir.join("metadata/v2.metadata.json").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reject_incompatible_append_on_object_store() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let cols = ["id".into()];
    export_iceberg_v2_object_store(&store, "lake", "events", &cols, &[vec![J::Int(1)]]).unwrap();
    let error = append_iceberg_v2_data_object_store(
        &store,
        "lake",
        "events",
        &cols,
        &[vec![J::Bool(true)]],
    )
    .unwrap_err();
    assert!(error.to_string().contains("Iceberg"), "{error}");
    assert_eq!(store.list("lake/iceberg/events/data/").unwrap().len(), 1);
}

#[test]
fn primitive_round_trip_control() {
    let dir = temp_dir();
    let cols = ["trace_id".into(), "cost".into()];
    let rows = [
        vec![J::String("a".into()), J::Float(0.125)],
        vec![J::String("b".into()), J::Float(0.25)],
    ];
    let rep = export_iceberg_v2_local(&dir, "events", &cols, &rows).unwrap();
    let meta = metadata(fs::read(&rep.metadata_path).unwrap());
    let data = fs::read(&rep.data_file_path).unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(data)).unwrap();
    for (i, (name, ty)) in [("string", DataType::Utf8), ("double", DataType::Float64)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(fields(&meta)[i].get("type").unwrap().as_str(), Some(name));
        assert_eq!(reader.schema().field(i).data_type(), &ty);
    }
    let (_, read) = read_iceberg_table_to_rows(&rep.table_location, &dir, None, None).unwrap();
    assert_eq!(read.len(), 2);
    for (row, expected) in read.iter().zip(rows.iter()) {
        assert_eq!(row.get("trace_id"), Some(&expected[0]));
        assert_eq!(row.get("cost"), Some(&expected[1]));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn scheduled_refresh_select_star_handles_empty_tags_events_and_attr_types() {
    use std::collections::BTreeMap;
    use trajectdb::engine::{DbConfig, TrajectDb};
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::span::{Span, SpanEvent};
    use trajectdb::storage::iceberg::IcebergRefreshSchedule;

    let dir = temp_dir();
    let lake_dir = dir.join("exports").join("lake_default");
    fs::create_dir_all(&lake_dir).unwrap();

    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    let sched = IcebergRefreshSchedule::new(
        "default-spans-refresh",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT * FROM spans",
        60,
    )
    .unwrap();
    db.add_iceberg_refresh_schedule(sched).unwrap();

    // Tick 1: span with empty tags [], empty events [], and integer prompt_version=3.
    let mut sp1 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "first_untagged".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        ..Default::default()
    };
    sp1.attributes.insert("prompt_version".into(), J::Int(3));
    db.ingest_span(sp1).unwrap();

    let s1 = db
        .run_iceberg_refresh_schedule_now("default-spans-refresh")
        .expect("tick 1 must succeed");
    assert_eq!(s1.last_error, None);
    assert_eq!(s1.last_rows_exported, 1);
    let wm1 = s1.watermark_lsn;
    assert!(wm1 > 0);

    // Tick 2: span with non-empty tags, an event, and string prompt_version="v4".
    let mut sp2 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "second_tagged".into(),
        start_ns: 1_760_000_000_002_000_000,
        end_ns: 1_760_000_000_003_000_000,
        tags: vec!["prod".into()],
        events: vec![SpanEvent {
            name: "exception".into(),
            timestamp_ns: 1_760_000_000_002_500_000,
            attributes: BTreeMap::from([("message".into(), J::String("timeout".into()))]),
        }],
        ..Default::default()
    };
    sp2.attributes
        .insert("prompt_version".into(), J::String("v4".into()));
    db.ingest_span(sp2).unwrap();

    let s2 = db
        .run_iceberg_refresh_schedule_now("default-spans-refresh")
        .expect("tick 2 with tags, events, and string prompt_version must succeed");
    assert_eq!(s2.last_error, None);
    assert_eq!(s2.last_rows_exported, 1);
    assert!(s2.watermark_lsn > wm1, "watermark must advance after tick 2");

    // Tick 3 (positive control): subsequent untagged span also exports cleanly.
    let sp3 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "third_untagged".into(),
        start_ns: 1_760_000_000_004_000_000,
        end_ns: 1_760_000_000_005_000_000,
        ..Default::default()
    };
    db.ingest_span(sp3).unwrap();
    let s3 = db
        .run_iceberg_refresh_schedule_now("default-spans-refresh")
        .expect("tick 3 must succeed");
    assert_eq!(s3.last_error, None);
    assert_eq!(s3.total_rows_exported, 3);
    assert!(s3.watermark_lsn > s2.watermark_lsn);

    // Read exported Iceberg table and verify all 3 spans are readable.
    let loc = format!("file://{}", lake_dir.display());
    let (_, read_rows) = read_iceberg_table_to_rows(&loc, &lake_dir, None, None).unwrap();
    assert_eq!(read_rows.len(), 3);

    // Explicit non-builtin column Int -> String schema widening across scheduled refresh ticks
    // (`maybe_widen_schema_for_scheduled_rows`).
    let custom_dir = dir.join("exports").join("lake_custom_widen");
    fs::create_dir_all(&custom_dir).unwrap();
    let custom_sched = IcebergRefreshSchedule::new(
        "custom-widen-refresh",
        "custom_spans",
        custom_dir.to_string_lossy().as_ref(),
        false,
        "SELECT span_id, attributes.custom_ver AS custom_ver FROM spans WHERE name LIKE 'widen_%'",
        60,
    )
    .unwrap();
    db.add_iceberg_refresh_schedule(custom_sched).unwrap();

    let mut w1 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "widen_1".into(),
        start_ns: 1_760_000_000_010_000_000,
        end_ns: 1_760_000_000_011_000_000,
        ..Default::default()
    };
    w1.attributes.insert("custom_ver".into(), J::Int(7));
    db.ingest_span(w1).unwrap();
    let ws1 = db
        .run_iceberg_refresh_schedule_now("custom-widen-refresh")
        .expect("custom tick 1 (Int) must succeed");
    assert_eq!(ws1.last_rows_exported, 1);

    let mut w2 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "widen_2".into(),
        start_ns: 1_760_000_000_012_000_000,
        end_ns: 1_760_000_000_013_000_000,
        ..Default::default()
    };
    w2.attributes
        .insert("custom_ver".into(), J::String("v8".into()));
    db.ingest_span(w2).unwrap();
    let ws2 = db
        .run_iceberg_refresh_schedule_now("custom-widen-refresh")
        .expect("custom tick 2 (String widening Int -> String) must succeed");
    assert_eq!(ws2.last_error, None);
    assert_eq!(ws2.total_rows_exported, 2);

    let custom_loc = format!("file://{}", custom_dir.display());
    let (_, widen_rows) = read_iceberg_table_to_rows(&custom_loc, &custom_dir, None, None).unwrap();
    assert_eq!(widen_rows.len(), 2);

    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn scheduled_refresh_splits_backlog_above_http_export_cap() {
    use trajectdb::engine::{DbConfig, TrajectDb};
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::span::Span;
    use trajectdb::storage::iceberg::IcebergRefreshSchedule;

    let dir = temp_dir();
    let lake_dir = dir.join("exports").join("lake_backlog");
    fs::create_dir_all(&lake_dir).unwrap();

    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 2 * 1024 * 1024 * 1024;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    let db = TrajectDb::open(cfg).unwrap();

    // Ingest and flush 250,001 minimal spans so the backlog exceeds MAX_HTTP_EXPORT_ROWS (250,000).
    let total_spans = 250_001usize;
    let chunk_size = 50_000usize;
    let mut idx = 0usize;
    while idx < total_spans {
        let end = (idx + chunk_size).min(total_spans);
        let batch: Vec<Span> = (idx..end)
            .map(|n| Span {
                trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                name: "b".into(),
                start_ns: 1_760_000_000_000_000_000 + n as u64,
                end_ns: 1_760_000_000_000_001_000 + n as u64,
                ..Default::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        idx = end;
    }
    db.flush().unwrap();

    let sched = IcebergRefreshSchedule::new(
        "large-backlog-refresh",
        "spans",
        lake_dir.to_string_lossy().as_ref(),
        false,
        "SELECT trace_id, span_id FROM spans",
        3600,
    )
    .unwrap();
    db.add_iceberg_refresh_schedule(sched).unwrap();

    let after = db
        .run_iceberg_refresh_schedule_now("large-backlog-refresh")
        .expect("scheduled refresh must split >250,000 rows into multiple data files");
    assert_eq!(after.last_error, None);
    assert_eq!(after.last_rows_exported, total_spans);
    assert!(after.watermark_lsn > 0, "watermark must advance after backlog export");

    let data_files: Vec<_> = fs::read_dir(lake_dir.join("data"))
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        data_files.len() >= 2,
        "expected >= 2 Parquet data files for 250,001 rows, found {}",
        data_files.len()
    );

    // Positive control: one-shot HTTP export still enforces the 250,000-row cap.
    let one_shot_dir = dir.join("exports").join("one_shot_cap");
    let cols = vec!["id".to_string()];
    let rows: Vec<Vec<J>> = (0..250_001i64).map(|i| vec![J::Int(i)]).collect();
    let err = export_iceberg_v2_local(&one_shot_dir, "cap", &cols, &rows).unwrap_err();
    assert!(
        err.to_string().contains("413") || err.to_string().contains("250000"),
        "one-shot export must preserve HTTP row cap, got: {err}"
    );

    drop(db);
    let _ = fs::remove_dir_all(dir);
}
